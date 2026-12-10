//! Batch processor settings shared by the trace and log pipelines.
//!
//! Every field is optional: `None` means "use the SDK default", which is
//! the spec default unless the matching `OTEL_BSP_*` / `OTEL_BLRP_*`
//! environment variable sets it. Builder methods and environment variables
//! write the same fields, so precedence stays builder > env > default.
//!
//! Drop counting: a full queue drops the record and never backpressures
//! the request path, and export never does I/O on the request path (the
//! processors enqueue and return; a worker thread exports). The SDK
//! counts those drops internally — `opentelemetry_sdk` 0.33.1 keeps a
//! private `AtomicUsize` in each processor
//! (`BatchSpanProcessor::dropped_spans_count`,
//! `BatchLogProcessor::dropped_logs_count`) — and reports the total only
//! as a `tracing` log event at shutdown. There is no public API to read
//! the count, so spectro captures the shutdown events instead (see
//! `crate::diagnostics`): [`Guard::stats`](crate::guard::Guard::stats)
//! reports the totals after shutdown. The periodic metrics reader has no
//! queue and drops nothing.

use std::time::Duration;

/// Batch processor settings for one signal pipeline.
///
/// Constructed by the signal builders or from environment variables; see
/// [`TracingConfigBuilder`](super::TracingConfigBuilder) and
/// [`LogsConfigBuilder`](super::LogsConfigBuilder).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct BatchSettings {
    /// Delay between consecutive batch exports (`OTEL_BSP_SCHEDULE_DELAY`
    /// for traces, `OTEL_BLRP_SCHEDULE_DELAY` for logs).
    pub(crate) schedule_delay: Option<Duration>,
    /// Maximum time to export one batch (`OTEL_BSP_EXPORT_TIMEOUT`).
    ///
    /// Traces only: SDK 0.33 exposes a log export timeout only behind the
    /// experimental `experimental_logs_batch_log_processor_with_async_runtime`
    /// feature, so the log pipeline has
    /// no equivalent field and `OTEL_BLRP_EXPORT_TIMEOUT` is not read at
    /// all. And even for traces the value is validated but not applied:
    /// the thread-based batch processor ignores it (see `batch_config`
    /// in `crate::tracing`).
    pub(crate) export_timeout: Option<Duration>,
    /// Maximum queued spans or logs (`OTEL_BSP_MAX_QUEUE_SIZE` /
    /// `OTEL_BLRP_MAX_QUEUE_SIZE`). A full queue drops the record; it
    /// never backpressures the request path. The SDK counts drops
    /// internally but exposes no count to read (see the module docs).
    pub(crate) max_queue_size: Option<usize>,
    /// Maximum spans or logs per batch (`OTEL_BSP_MAX_EXPORT_BATCH_SIZE` /
    /// `OTEL_BLRP_MAX_EXPORT_BATCH_SIZE`).
    pub(crate) max_export_batch_size: Option<usize>,
    /// Maximum concurrent exports, traces only
    /// (`OTEL_BSP_MAX_CONCURRENT_EXPORTS`). Validated but not applied:
    /// the thread-based batch processor ignores it, like
    /// `export_timeout` above.
    pub(crate) max_concurrent_exports: Option<usize>,
}
