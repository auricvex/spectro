//! Provider builders for the test harness.
//!
//! The in-memory exporters behind [`TestTelemetry`](super::TestTelemetry).

use super::*;

/// Always samples: a test harness must capture everything. Span
/// attributes (and event/link attributes) are redacted on span end,
/// before the batch processor exports them.
#[cfg(feature = "traces")]
pub(crate) fn build_trace_provider(
    resource: &Resource,
    deterministic_ids: bool,
    redactor: &Arc<dyn Redactor>,
) -> (SdkTracerProvider, InMemorySpanExporter) {
    let exporter = InMemorySpanExporterBuilder::new().build();
    let processor = crate::redaction::processors::RedactingSpanProcessor::new(
        BatchSpanProcessor::builder(exporter.clone()).build(),
        redactor.clone(),
    );
    let mut provider = SdkTracerProvider::builder()
        .with_resource(resource.clone())
        .with_sampler(Sampler::AlwaysOn)
        .with_span_processor(processor);
    if deterministic_ids {
        provider = provider.with_id_generator(SequentialIdGenerator::default());
    }
    (provider.build(), exporter)
}

/// Build the logger provider behind an in-memory log exporter.
#[cfg(feature = "logs")]
pub(crate) fn build_log_provider(resource: &Resource) -> (SdkLoggerProvider, InMemoryLogExporter) {
    let exporter = InMemoryLogExporterBuilder::new().build();
    let provider = SdkLoggerProvider::builder()
        .with_resource(resource.clone())
        .with_log_processor(BatchLogProcessor::builder(exporter.clone()).build())
        .build();
    (provider, exporter)
}

/// Build the metrics handle behind an in-memory metric exporter.
///
/// The periodic reader exports on flush: a `ManualReader` would not,
/// because its `force_flush` is a no-op, so tests would have to call
/// `collect` explicitly.
#[cfg(feature = "metrics")]
pub(crate) fn build_metrics(
    resource: &Resource,
    redactor: &Arc<dyn Redactor>,
) -> Result<(Metrics, InMemoryMetricExporter)> {
    let exporter = InMemoryMetricExporterBuilder::new().build();
    let provider =
        crate::metrics::provider::provider_builder(resource.clone(), &MetricsConfig::default())?
            .with_periodic_exporter(exporter.clone())
            .build();
    Ok((Metrics::from_provider(provider, redactor.clone()), exporter))
}

/// Sequential trace/span ID generator, for deterministic IDs in tests.
///
/// Two counters, one per ID kind, each counting up from 1. Separate
/// counters keep trace IDs and span IDs in step with the number of
/// spans created, instead of interleaving them.
#[cfg(feature = "traces")]
#[derive(Debug, Default)]
pub(crate) struct SequentialIdGenerator {
    next_trace_id: AtomicU64,
    next_span_id: AtomicU64,
}

#[cfg(feature = "traces")]
impl IdGenerator for SequentialIdGenerator {
    fn new_trace_id(&self) -> TraceId {
        TraceId::from(u128::from(self.next_trace_id.fetch_add(1, Ordering::Relaxed) + 1))
    }

    fn new_span_id(&self) -> SpanId {
        SpanId::from(self.next_span_id.fetch_add(1, Ordering::Relaxed) + 1)
    }
}
