//! Unit tests for the diagnostics state and layer.
//!
//! The layer tests emit synthetic SDK events through a scoped
//! subscriber: the real SDK events have the same shape (a `name`
//! field, `dropped_*_count` u64 fields, an `error` string field) and
//! the same target (`opentelemetry_sdk`), so parsing synthetic events
//! pins the parsing the layer does on the real ones. The end-to-end
//! behaviour against the real SDK is pinned by
//! `tests/diagnostics.rs`.

use std::sync::{Arc, Mutex};

use tracing_subscriber::layer::SubscriberExt as _;

use super::*;

fn state_with_callback() -> (Arc<DiagnosticsState>, Arc<Mutex<Vec<DiagnosticError>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_in_callback = Arc::clone(&seen);
    let state = Arc::new(DiagnosticsState::new(
        Some(ErrorCallback::new(move |event| {
            seen_in_callback.lock().expect("callback lock is never poisoned").push(event);
        })),
        true,
    ));
    (state, seen)
}

fn seen_events(seen: &Arc<Mutex<Vec<DiagnosticError>>>) -> Vec<DiagnosticError> {
    seen.lock().expect("seen lock is never poisoned").clone()
}

#[test]
fn stats_start_unknown_until_shutdown() {
    let no_metrics = DiagnosticsState::new(None, false);
    let stats = no_metrics.snapshot();
    assert_eq!(stats.spans_dropped, None, "spans unknown before shutdown");
    assert_eq!(stats.logs_dropped, None, "logs unknown before shutdown");
    assert_eq!(stats.metrics_dropped, None, "no metrics pipeline");
    assert_eq!(stats.trace_export_errors, 0);
    assert_eq!(stats.log_export_errors, 0);
    assert_eq!(stats.metrics_export_errors, 0);

    let with_metrics = DiagnosticsState::new(None, true);
    assert_eq!(
        with_metrics.snapshot().metrics_dropped,
        Some(0),
        "the periodic reader drops nothing by construction"
    );
}

#[test]
fn finalize_fills_zero_for_present_providers_only() {
    let state = DiagnosticsState::new(None, false);
    state.finalize(true, false);
    let stats = state.snapshot();
    assert_eq!(stats.spans_dropped, Some(0), "shutdown with no drop event means no drops");
    assert_eq!(stats.logs_dropped, None, "no log provider, still unknown");
}

#[test]
fn recorded_drops_survive_finalize() {
    let state = DiagnosticsState::new(None, false);
    state.record_drops(Signal::Traces, 7);
    state.finalize(true, true);
    let stats = state.snapshot();
    assert_eq!(stats.spans_dropped, Some(7), "a reported total is kept, not zeroed");
    assert_eq!(stats.logs_dropped, Some(0), "logs had no drops");
}

#[test]
fn export_error_counts_and_fires_callback() {
    let (state, seen) = state_with_callback();
    state.record_export_error(Signal::Traces, "trace export failed: 500".to_string());
    state.record_export_error(Signal::Metrics, "metrics export failed: timeout".to_string());
    let stats = state.snapshot();
    assert_eq!(stats.trace_export_errors, 1);
    assert_eq!(stats.log_export_errors, 0);
    assert_eq!(stats.metrics_export_errors, 1);
    assert_eq!(
        seen_events(&seen),
        vec![
            DiagnosticError {
                signal: Signal::Traces,
                message: "trace export failed: 500".to_string()
            },
            DiagnosticError {
                signal: Signal::Metrics,
                message: "metrics export failed: timeout".to_string()
            },
        ]
    );
}

#[test]
fn panicking_callback_is_swallowed() {
    // The panic message on stderr is expected: the callback panics on
    // purpose, and the library must catch it, not die with it.
    let state =
        DiagnosticsState::new(Some(ErrorCallback::new(|_| panic!("callback blew up"))), false);
    state.report(DiagnosticError { signal: Signal::Logs, message: "boom".to_string() });
    // A second report still runs: the first panic did not poison any state.
    state.report(DiagnosticError { signal: Signal::Logs, message: "boom again".to_string() });
}

#[test]
fn callback_reading_snapshot_does_not_deadlock() {
    let state = Arc::new(DiagnosticsState::new(None, false));
    let state_in_callback = Arc::clone(&state);
    let state = Arc::new(DiagnosticsState::new(
        Some(ErrorCallback::new(move |_| {
            // No lock is held while the callback runs, so reading stats
            // from inside it must not block.
            let _ = state_in_callback.snapshot();
        })),
        false,
    ));
    state.report(DiagnosticError { signal: Signal::Traces, message: "x".to_string() });
}

#[test]
fn error_callback_debug_hides_closure() {
    let callback = ErrorCallback::new(|_| {});
    assert_eq!(format!("{callback:?}"), "ErrorCallback");
}

/// A subscriber holding only the diagnostics layer, for feeding it
/// synthetic SDK events.
fn layer_subscriber(state: Arc<DiagnosticsState>) -> impl tracing::Subscriber {
    tracing_subscriber::registry().with(DiagnosticsLayer::new(state))
}

#[test]
fn layer_records_sdk_drop_events() {
    let state = Arc::new(DiagnosticsState::new(None, false));
    let subscriber = layer_subscriber(Arc::clone(&state));
    tracing::subscriber::with_default(subscriber, || {
        tracing::warn!(
            target: "opentelemetry_sdk",
            name = "BatchSpanProcessor.SpansDropped",
            dropped_span_count = 7u64,
            "synthetic drop event",
        );
        tracing::warn!(
            target: "opentelemetry_sdk",
            name = "BatchLogProcessor.LogsDropped",
            dropped_logs_count = 3u64,
            "synthetic drop event",
        );
    });
    let stats = state.snapshot();
    assert_eq!(stats.spans_dropped, Some(7));
    assert_eq!(stats.logs_dropped, Some(3));
}

#[test]
fn layer_ignores_drop_event_without_count() {
    let state = Arc::new(DiagnosticsState::new(None, false));
    let subscriber = layer_subscriber(Arc::clone(&state));
    tracing::subscriber::with_default(subscriber, || {
        tracing::warn!(
            target: "opentelemetry_sdk",
            name = "BatchSpanProcessor.SpansDropped",
            "malformed drop event: no count field",
        );
    });
    assert_eq!(
        state.snapshot().spans_dropped,
        None,
        "a count the SDK did not report is unknown, never invented"
    );
}

#[test]
fn layer_ignores_other_targets() {
    let state = Arc::new(DiagnosticsState::new(None, false));
    let subscriber = layer_subscriber(Arc::clone(&state));
    tracing::subscriber::with_default(subscriber, || {
        tracing::warn!(
            target: "some_other_crate",
            name = "BatchSpanProcessor.SpansDropped",
            dropped_span_count = 7u64,
            "same name, wrong target",
        );
    });
    assert_eq!(state.snapshot().spans_dropped, None, "only SDK events count");
}

#[test]
fn layer_counts_export_errors_and_fires_callback() {
    let (state, seen) = state_with_callback();
    let subscriber = layer_subscriber(Arc::clone(&state));
    tracing::subscriber::with_default(subscriber, || {
        tracing::error!(
            target: "opentelemetry_sdk",
            name = "BatchSpanProcessor.ExportError",
            error = "trace export failed: 500",
            "synthetic export error",
        );
        tracing::error!(
            target: "opentelemetry_sdk",
            name = "PeriodicReader.ExportError",
            error = "metrics export failed: timeout",
            "synthetic export error",
        );
    });
    let stats = state.snapshot();
    assert_eq!(stats.trace_export_errors, 1);
    assert_eq!(stats.metrics_export_errors, 1);
    assert_eq!(
        seen_events(&seen),
        vec![
            DiagnosticError {
                signal: Signal::Traces,
                message: "trace export failed: 500".to_string()
            },
            DiagnosticError {
                signal: Signal::Metrics,
                message: "metrics export failed: timeout".to_string()
            },
        ]
    );
}

#[test]
fn layer_reports_shutdown_timeout() {
    let (state, seen) = state_with_callback();
    let subscriber = layer_subscriber(Arc::clone(&state));
    tracing::subscriber::with_default(subscriber, || {
        tracing::error!(
            target: "opentelemetry_sdk",
            name = "BatchSpanProcessor.Shutdown.Timeout",
            message = "BatchSpanProcessor shutdown timing out.",
            "synthetic shutdown failure",
        );
    });
    // A shutdown failure is a callback notification, not an export
    // failure: it does not touch the export-error counts.
    assert_eq!(state.snapshot().trace_export_errors, 0);
    assert_eq!(
        seen_events(&seen),
        vec![DiagnosticError {
            signal: Signal::Traces,
            message: "BatchSpanProcessor shutdown timing out.".to_string()
        }]
    );
}
