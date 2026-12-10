//! SDK self-diagnostics: [`Stats`], the [`DiagnosticError`] callback,
//! and the [`Signal`] a diagnostic belongs to.
//!
//! The OpenTelemetry Rust SDK 0.33.1 counts queue-full drops in private
//! counters (`BatchSpanProcessor::dropped_spans_count`,
//! `BatchLogProcessor::dropped_logs_count`, in
//! `opentelemetry_sdk-0.33.1/src/trace/span_processor.rs` and
//! `src/logs/batch_log_processor.rs`) and exposes no getter for them.
//! The totals surface only as `tracing` events at shutdown —
//! `BatchSpanProcessor.SpansDropped` and `BatchLogProcessor.LogsDropped`
//! — emitted through the SDK's `otel_warn!` macros, which the `tracing`
//! feature `internal-logs` (a default feature of the SDK) turns into
//! real events with target `opentelemetry_sdk`. Export and shutdown
//! failures surface the same way (`BatchSpanProcessor.ExportError`,
//! `BatchLogProcessor.ExportError`, `PeriodicReader.ExportError`,
//! `BatchSpanProcessor.Shutdown.Timeout` / `.Shutdown.Error` and the
//! log equivalents), and through the `Result` of [`Guard::flush`](crate::guard::Guard::flush) /
//! [`Guard::shutdown`](crate::guard::Guard::shutdown) (see [`Guard`](crate::guard::Guard)).
//!
//! spectro therefore surfaces diagnostics by *listening* to the SDK's
//! own events: [`init_with_config`](crate::init_with_config) installs
//! a `DiagnosticsLayer` in the subscriber, and the layer feeds a
//! shared `DiagnosticsState`. [`Guard::stats`](crate::guard::Guard::stats) snapshots that
//! state. Nothing here is invented: a count the SDK has not reported
//! yet is `None`, never zero and never estimated.
//!
//! The layer is deliberately a plain layer, not wrapped in
//! `.with_filter(...)`: it checks the event target itself in
//! `on_event`. The SDK emits its drop warnings reentrantly — a log
//! event forwarded by the log bridge fills the queue, and the bridge's
//! `on_event` then warns about the drop while the outer event is still
//! being dispatched — and a filtered layer that disabled the outer
//! event trips tracing-subscriber's per-layer filter bookkeeping when
//! that nested event dispatches (its debug assertion fails). A plain
//! layer has no such bookkeeping, so its position in the layer list
//! does not matter.
//!
//! What this deliberately does **not** report:
//!
//! * **Exported counts.** The SDK exposes no counter for records
//!   successfully exported, and the debug events it emits per batch
//!   carry no batch size, so there is no honest source for one.
//!   Counting exports would need a wrapper exporter around every
//!   exporter spectro builds; that is out of scope for this change.
//! * **Metrics drops.** The SDK's periodic reader has no queue and
//!   drops nothing (`periodic_reader.rs` has no drop path), so
//!   [`Stats::metrics_dropped`] is `Some(0)` whenever a metrics
//!   pipeline exists — a structural fact verified in the SDK source,
//!   not a measurement. Metrics export failures are counted in
//!   [`Stats::metrics_export_errors`] instead.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use tracing_subscriber::Layer;
use tracing_subscriber::layer::Context;

/// The telemetry signal a diagnostic belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signal {
    /// Distributed traces.
    Traces,
    /// Log records.
    Logs,
    /// Metrics.
    Metrics,
}

/// One failure the SDK reported while exporting or shutting down.
///
/// Delivered to the callback set with
/// [`ConfigBuilder::on_error`](crate::config::ConfigBuilder::on_error).
/// The message is the SDK's own error text (or, for a shutdown failure,
/// the shutdown step that failed); it is a notification, not a typed
/// error — match on [`signal`](Self::signal) to decide what to do.
///
/// # Example
///
/// ```
/// use spectro::diagnostics::{DiagnosticError, Signal};
///
/// let event = DiagnosticError { signal: Signal::Traces, message: "trace export failed".to_string() };
/// assert_eq!(event.signal, Signal::Traces);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagnosticError {
    /// Which signal the failure belongs to.
    pub signal: Signal,
    /// What failed, in the SDK's own words.
    pub message: String,
}

/// A user-supplied hook invoked when the SDK reports an export or
/// shutdown failure.
///
/// Set it with
/// [`ConfigBuilder::on_error`](crate::config::ConfigBuilder::on_error).
/// It is invoked with one [`DiagnosticError`] per failure the SDK
/// reports, from whichever thread the SDK reports it on — usually an
/// SDK background worker thread during a scheduled export, or the
/// thread calling [`Guard::flush`](crate::guard::Guard::flush) / [`Guard::shutdown`](crate::guard::Guard::shutdown) when the
/// failure surfaces through their `Result`
/// (see [`Guard`](crate::guard::Guard)). The callback may therefore be
/// invoked more than once for a single underlying failure: once when
/// the SDK's worker reports it, and once when the flush or shutdown
/// that observed it returns. Treat invocations as notifications, not
/// as a count of distinct failures; use [`Stats`] for counts.
///
/// The callback must be cheap and non-blocking: it runs on the SDK's
/// worker thread, so blocking it stalls exports. It must not call
/// [`Guard::flush`](crate::guard::Guard::flush), [`Guard::shutdown`](crate::guard::Guard::shutdown), or
/// [`Guard::shutdown_async`](crate::guard::Guard::shutdown_async); reading [`Guard::stats`](crate::guard::Guard::stats) from it is
/// safe. A callback that panics cannot panic the library: the panic
/// is caught and swallowed (a panicking callback is a caller bug, and
/// the SDK worker thread must stay alive).
#[derive(Clone)]
pub(crate) struct ErrorCallback(Arc<dyn Fn(DiagnosticError) + Send + Sync>);

impl std::fmt::Debug for ErrorCallback {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ErrorCallback")
    }
}

impl ErrorCallback {
    /// Wrap a closure as an error callback.
    pub(crate) fn new(callback: impl Fn(DiagnosticError) + Send + Sync + 'static) -> Self {
        Self(Arc::new(callback))
    }

    /// Invoke the callback, catching any panic so it can never unwind
    /// into the SDK worker thread or the subscriber dispatch.
    fn invoke(&self, event: DiagnosticError) {
        let _ = catch_unwind(AssertUnwindSafe(|| (self.0)(event)));
    }
}

/// Self-diagnostics snapshot, from [`Guard::stats`](crate::guard::Guard::stats).
///
/// Every count names its source in its docs. Drop counts are `None`
/// until the SDK has reported them — which happens only at shutdown,
/// when the batch processors emit their drop totals — or when the
/// signal has no pipeline at all (disabled, or a kind with no batch
/// processor). `None` means "unknown", never "zero".
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Stats {
    /// Spans dropped because the trace batch queue was full, as
    /// reported by the SDK's `BatchSpanProcessor.SpansDropped`
    /// shutdown event. `None` until the trace provider has shut down,
    /// or when tracing has no batch provider (disabled, or the
    /// Console kind, which uses a simple processor with no queue).
    /// After shutdown, `Some(0)` means the SDK reported no drops.
    pub spans_dropped: Option<u64>,
    /// Log records dropped because the log batch queue was full, as
    /// reported by the SDK's `BatchLogProcessor.LogsDropped` shutdown
    /// event. `None` until the log provider has shut down, or when
    /// logging has no batch provider (disabled, or the Console kind).
    /// After shutdown, `Some(0)` means the SDK reported no drops.
    pub logs_dropped: Option<u64>,
    /// Metrics dropped because a queue was full. The SDK's periodic
    /// reader has no queue and drops nothing, so this is `Some(0)`
    /// whenever a metrics pipeline exists and `None` when metrics are
    /// disabled — a structural fact verified in the SDK source, not a
    /// measurement. Metrics export failures are counted in
    /// [`metrics_export_errors`](Self::metrics_export_errors) instead.
    pub metrics_dropped: Option<u64>,
    /// Failed trace export attempts observed since init, counted from
    /// the SDK's `BatchSpanProcessor.ExportError` events — one failed
    /// export call each. A failing export that also surfaces through
    /// [`Guard::flush`](crate::guard::Guard::flush) / [`Guard::shutdown`](crate::guard::Guard::shutdown) does not add to this
    /// count; only the SDK event does.
    pub trace_export_errors: u64,
    /// Failed log export attempts observed since init, counted from
    /// the SDK's `BatchLogProcessor.ExportError` events.
    pub log_export_errors: u64,
    /// Failed metrics export attempts observed since init, counted
    /// from the SDK's `PeriodicReader.ExportError` events.
    pub metrics_export_errors: u64,
}

/// Shared diagnostics state: the counters the `DiagnosticsLayer`
/// feeds, the callback [`Guard::flush`](crate::guard::Guard::flush) / [`Guard::shutdown`](crate::guard::Guard::shutdown) report
/// to, and the snapshot [`Guard::stats`](crate::guard::Guard::stats) reads.
///
/// Created once by [`init_with_config`](crate::init_with_config) and
/// shared between the layer (which owns no copy of the providers) and
/// the [`Guard`](crate::guard::Guard).
#[derive(Debug)]
pub(crate) struct DiagnosticsState {
    on_error: Option<ErrorCallback>,
    has_metrics: bool,
    spans_dropped: Mutex<Option<u64>>,
    logs_dropped: Mutex<Option<u64>>,
    trace_export_errors: AtomicU64,
    log_export_errors: AtomicU64,
    metrics_export_errors: AtomicU64,
}

impl DiagnosticsState {
    /// Create the state for one initialization: the user's error
    /// callback, if any, and whether a metrics pipeline exists (so
    /// [`Stats::metrics_dropped`] can report `Some(0)` from the start
    /// — the periodic reader drops nothing by construction).
    pub(crate) fn new(on_error: Option<ErrorCallback>, has_metrics: bool) -> Self {
        Self {
            on_error,
            has_metrics,
            spans_dropped: Mutex::new(None),
            logs_dropped: Mutex::new(None),
            trace_export_errors: AtomicU64::new(0),
            log_export_errors: AtomicU64::new(0),
            metrics_export_errors: AtomicU64::new(0),
        }
    }

    /// Invoke the user's error callback, if one is set, for one
    /// failure. Called for export/shutdown failures observed outside
    /// the SDK's own events — the `Result` of a flush or shutdown.
    /// The callback runs synchronously on the caller's thread; a
    /// panic in it is caught and swallowed (see `ErrorCallback`).
    pub(crate) fn report(&self, error: DiagnosticError) {
        if let Some(callback) = &self.on_error {
            callback.invoke(error);
        }
    }

    /// Record one failed export the SDK reported as an event: count
    /// it, then invoke the callback. The count is updated before the
    /// callback runs, so a callback that reads [`Guard::stats`](crate::guard::Guard::stats) sees
    /// this failure.
    pub(crate) fn record_export_error(&self, signal: Signal, message: String) {
        let counter = match signal {
            Signal::Traces => &self.trace_export_errors,
            Signal::Logs => &self.log_export_errors,
            Signal::Metrics => &self.metrics_export_errors,
        };
        counter.fetch_add(1, Ordering::Relaxed);
        self.report(DiagnosticError { signal, message });
    }

    /// Record a drop total the SDK reported at shutdown.
    pub(crate) fn record_drops(&self, signal: Signal, count: u64) {
        let slot = match signal {
            Signal::Traces => &self.spans_dropped,
            Signal::Logs => &self.logs_dropped,
            // The periodic reader drops nothing and emits no drop
            // event; this arm is unreachable from the layer, which
            // only calls it for the two batch processors.
            Signal::Metrics => return,
        };
        *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(count);
    }

    /// After the trace and log providers have shut down, fill in
    /// `Some(0)` for any present provider whose drop event never
    /// fired: the SDK emits the event only when drops are greater
    /// than zero, so a completed shutdown with no event means no
    /// drops. The event fires at the start of the SDK's shutdown,
    /// before any failure point in it, so this is safe to call even
    /// when the shutdown itself returned an error.
    pub(crate) fn finalize(&self, had_traces: bool, had_logs: bool) {
        if had_traces {
            let mut slot = self.spans_dropped.lock().unwrap_or_else(PoisonError::into_inner);
            if slot.is_none() {
                *slot = Some(0);
            }
        }
        if had_logs {
            let mut slot = self.logs_dropped.lock().unwrap_or_else(PoisonError::into_inner);
            if slot.is_none() {
                *slot = Some(0);
            }
        }
    }

    /// Snapshot the current counts.
    pub(crate) fn snapshot(&self) -> Stats {
        Stats {
            spans_dropped: *self.spans_dropped.lock().unwrap_or_else(PoisonError::into_inner),
            logs_dropped: *self.logs_dropped.lock().unwrap_or_else(PoisonError::into_inner),
            metrics_dropped: self.has_metrics.then_some(0),
            trace_export_errors: self.trace_export_errors.load(Ordering::Relaxed),
            log_export_errors: self.log_export_errors.load(Ordering::Relaxed),
            metrics_export_errors: self.metrics_export_errors.load(Ordering::Relaxed),
        }
    }
}

/// The `tracing` layer that captures the SDK's own diagnostic events.
///
/// Installed by [`init_with_config`](crate::init_with_config) as a
/// plain layer. It records only events with the `opentelemetry_sdk`
/// target (checked in `on_event`), so it sees the SDK's drop totals
/// and export/shutdown failures and nothing else — user spans and log
/// events never reach its counters.
///
/// Two deliberate non-choices, both learned the hard way:
/// * It is not wrapped in `.with_filter(...)`: see the module docs
///   for why a filtered layer breaks here.
/// * It does not override `enabled()`: `Vec`'s `enabled` is `all()`,
///   so one layer returning `false` for a callsite vetoes that
///   callsite for every other layer in the subscriber — a target
///   filter here would silently stop all spans and logs from reaching
///   the OpenTelemetry layers. The target check in `on_event` is the
///   only gate this layer needs.
#[derive(Debug)]
pub(crate) struct DiagnosticsLayer {
    state: Arc<DiagnosticsState>,
}

impl DiagnosticsLayer {
    /// Create the layer over shared diagnostics state.
    pub(crate) fn new(state: Arc<DiagnosticsState>) -> Self {
        Self { state }
    }
}

/// The fields of one SDK diagnostic event.
#[derive(Default)]
struct EventVisitor {
    name: Option<String>,
    error: Option<String>,
    message: Option<String>,
    dropped_span_count: Option<u64>,
    dropped_logs_count: Option<u64>,
}

impl tracing::field::Visit for EventVisitor {
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        match field.name() {
            "name" => self.name = Some(value.to_string()),
            // The SDK formats its export errors with `format!`, and
            // `tracing` records a `String` value through `record_str`.
            "error" => self.error = Some(value.to_string()),
            "message" => self.message = Some(value.to_string()),
            _ => {}
        }
    }

    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        match field.name() {
            "dropped_span_count" => self.dropped_span_count = Some(value),
            "dropped_logs_count" => self.dropped_logs_count = Some(value),
            _ => {}
        }
    }

    fn record_debug(&mut self, _field: &tracing::field::Field, _value: &dyn std::fmt::Debug) {}
}

impl<S> Layer<S> for DiagnosticsLayer
where
    S: tracing::Subscriber,
{
    fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
        // The SDK emits its diagnostics with target `opentelemetry_sdk`
        // (`env!("CARGO_PKG_NAME")` in its `otel_*` macros); anything
        // else is not an SDK diagnostic, whatever its name.
        if event.metadata().target() != "opentelemetry_sdk" {
            return;
        }
        let mut visitor = EventVisitor::default();
        event.record(&mut visitor);
        // The SDK sets the event name both as the metadata name and as
        // a `name` field; either is accepted.
        let name = visitor.name.as_deref().unwrap_or_else(|| event.metadata().name());
        match name {
            "BatchSpanProcessor.SpansDropped" => {
                // No count field means the event is not the SDK's
                // shape; never invent a number from it.
                if let Some(count) = visitor.dropped_span_count {
                    self.state.record_drops(Signal::Traces, count);
                }
            }
            "BatchLogProcessor.LogsDropped" => {
                if let Some(count) = visitor.dropped_logs_count {
                    self.state.record_drops(Signal::Logs, count);
                }
            }
            "BatchSpanProcessor.ExportError" => {
                self.state.record_export_error(Signal::Traces, visitor.detail(name));
            }
            "BatchLogProcessor.ExportError" => {
                self.state.record_export_error(Signal::Logs, visitor.detail(name));
            }
            "PeriodicReader.ExportError" => {
                self.state.record_export_error(Signal::Metrics, visitor.detail(name));
            }
            "BatchSpanProcessor.Shutdown.Timeout" | "BatchSpanProcessor.Shutdown.Error" => {
                self.state.report(DiagnosticError {
                    signal: Signal::Traces,
                    message: visitor.detail(name),
                });
            }
            "BatchLogProcessor.Shutdown.Timeout" | "BatchLogProcessor.Shutdown.Error" => {
                self.state.report(DiagnosticError {
                    signal: Signal::Logs,
                    message: visitor.detail(name),
                });
            }
            _ => {}
        }
    }
}

impl EventVisitor {
    /// The SDK's detail for an error event: its `error` field, else
    /// its `message` field, else a fallback that says no detail was
    /// reported rather than inventing one.
    fn detail(&self, name: &str) -> String {
        if let Some(error) = &self.error {
            error.clone()
        } else if let Some(message) = &self.message {
            message.clone()
        } else {
            format!("{name} (no detail reported by the SDK)")
        }
    }
}

#[cfg(test)]
mod tests;
