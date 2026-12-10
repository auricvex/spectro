//! Tracing-specific configuration: sampling, batching, span limits.

use std::time::Duration;

use opentelemetry_sdk::trace::ShouldSample;

use super::ExporterKind;
use crate::config::batch::BatchSettings;
use crate::config::sampling::CustomSampler;
use crate::config::{Exporter, Sampling, SamplingRules};

/// Span collection limits.
///
/// `None` on a field means "use the SDK default" (128 for every limit).
/// The generic `OTEL_ATTRIBUTE_COUNT_LIMIT` fills the three attribute
/// limits unless the specific `OTEL_SPAN_ATTRIBUTE_COUNT_LIMIT` overrides
/// the span one; see [`TracingConfigBuilder::attribute_count_limit`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct SpanLimits {
    /// Maximum attributes per span (`OTEL_SPAN_ATTRIBUTE_COUNT_LIMIT`).
    pub(crate) attributes_per_span: Option<u32>,
    /// Maximum events per span (`OTEL_SPAN_EVENT_COUNT_LIMIT`).
    pub(crate) events_per_span: Option<u32>,
    /// Maximum links per span (`OTEL_SPAN_LINK_COUNT_LIMIT`).
    pub(crate) links_per_span: Option<u32>,
    /// Maximum attributes per span event (`OTEL_ATTRIBUTE_COUNT_LIMIT`).
    pub(crate) attributes_per_event: Option<u32>,
    /// Maximum attributes per span link (`OTEL_ATTRIBUTE_COUNT_LIMIT`).
    pub(crate) attributes_per_link: Option<u32>,
}

/// Tracing-specific configuration.
#[derive(Debug, Clone, Default)]
pub struct TracingConfig {
    pub(crate) sampling: Sampling,
    /// Rule-based sampling (experimental, non-spec): rules that drop or
    /// keep spans by route, status code, or error, wrapped around the
    /// sampler above. Empty by default: with no rules the sampler above
    /// decides every span.
    pub(crate) sampling_rules: SamplingRules,
    /// Per-signal exporter override; `None` means "use the global exporter".
    pub(crate) exporter: Option<Exporter>,
    /// Per-signal export kind; `None` means "from the environment, else OTLP".
    pub(crate) exporter_kind: Option<ExporterKind>,
    /// Batch processor settings; unset fields use the SDK defaults.
    pub(crate) batch: BatchSettings,
    /// Span collection limits; unset fields use the SDK defaults.
    pub(crate) span_limits: SpanLimits,
    /// User-supplied sampler; takes precedence over [`Self::sampling`].
    pub(crate) custom_sampler: Option<CustomSampler>,
}

impl TracingConfig {
    /// Create a builder.
    #[must_use]
    pub fn builder() -> TracingConfigBuilder {
        TracingConfigBuilder::new()
    }
}

/// Builder for [`TracingConfig`].
#[derive(Debug, Clone, Default)]
pub struct TracingConfigBuilder {
    config: TracingConfig,
}

impl TracingConfigBuilder {
    /// Create a new builder with defaults.
    #[must_use]
    pub fn new() -> Self {
        Self { config: TracingConfig::default() }
    }

    /// Set the sampling strategy.
    #[must_use]
    pub fn sampling(mut self, strategy: Sampling) -> Self {
        self.config.sampling = strategy;
        self
    }

    /// Set rule-based sampling: drop or keep spans by route, status
    /// code, or error, wrapped around the sampler from
    /// [`Self::sampling`] (or the custom sampler from
    /// [`Self::custom_sampler`]).
    ///
    /// Experimental and clearly non-spec (v1.1, S4): see
    /// [`SamplingRules`] for the composition semantics — drop rules win
    /// over the inner sampler, the error rule keeps 100% of error
    /// spans, and other keep rules defer to the inner sampler. Rules
    /// are validated when built ([`SamplingRules::new`]) and again at
    /// init, so an invalid rule fails with a typed error, never a panic.
    ///
    /// # Example
    ///
    /// ```rust
    /// use spectro::{Rule, SamplingRules, TracingConfig};
    ///
    /// let rules = SamplingRules::new(vec![
    ///     Rule::drop_route("/healthz")?,
    ///     Rule::drop_route("/metrics")?,
    ///     Rule::keep_errors(),
    /// ])?;
    /// let _tracing = TracingConfig::builder().sampling_rules(rules).build();
    /// # Ok::<(), spectro::Error>(())
    /// ```
    #[must_use]
    pub fn sampling_rules(mut self, rules: SamplingRules) -> Self {
        self.config.sampling_rules = rules;
        self
    }

    /// Set a custom sampler. It takes precedence over any [`Sampling`]
    /// strategy set with [`Self::sampling`] (or from the environment).
    ///
    /// The sampler must implement the SDK's [`ShouldSample`] trait, which
    /// requires `Clone` plus `Debug`; spectro re-exports the trait and its
    /// result types so no direct SDK dependency is needed to use it.
    #[must_use]
    pub fn custom_sampler(mut self, sampler: Box<dyn ShouldSample>) -> Self {
        self.config.custom_sampler = Some(CustomSampler::new(sampler));
        self
    }

    /// Override the exporter for traces only. Without this, traces use
    /// the global exporter (builder or `OTEL_EXPORTER_OTLP_*`).
    #[must_use]
    pub fn exporter(mut self, exporter: Exporter) -> Self {
        self.config.exporter = Some(exporter);
        self
    }

    /// Set how traces are exported (`otlp`, `console`, or `none`).
    #[must_use]
    pub fn exporter_kind(mut self, kind: ExporterKind) -> Self {
        self.config.exporter_kind = Some(kind);
        self
    }

    /// Set the delay between consecutive span batch exports.
    #[must_use]
    pub fn batch_schedule_delay(mut self, delay: Duration) -> Self {
        self.config.batch.schedule_delay = Some(delay);
        self
    }

    /// Set the maximum time to export one span batch.
    ///
    /// Accepted but currently not honoured: SDK 0.33 gates the batch
    /// export timeout behind its experimental async-runtime batch
    /// processor, and the thread-based processor spectro uses ignores it.
    /// The value is stored and validated (so a future processor can
    /// honour it), but it changes nothing today — same for the
    /// `OTEL_BSP_EXPORT_TIMEOUT` environment variable.
    #[must_use]
    pub fn batch_export_timeout(mut self, timeout: Duration) -> Self {
        self.config.batch.export_timeout = Some(timeout);
        self
    }

    /// Set the maximum queued spans.
    #[must_use]
    pub fn batch_max_queue_size(mut self, size: usize) -> Self {
        self.config.batch.max_queue_size = Some(size);
        self
    }

    /// Set the maximum spans per batch.
    #[must_use]
    pub fn batch_max_export_batch_size(mut self, size: usize) -> Self {
        self.config.batch.max_export_batch_size = Some(size);
        self
    }

    /// Set the maximum concurrent span exports.
    ///
    /// Accepted but currently not honoured: SDK 0.33 gates concurrent
    /// exports behind its experimental async-runtime batch processor,
    /// and the thread-based processor spectro uses ignores the setting.
    /// The value is stored and validated, but it changes nothing today
    /// — same for the `OTEL_BSP_MAX_CONCURRENT_EXPORTS` environment
    /// variable.
    #[must_use]
    pub fn batch_max_concurrent_exports(mut self, count: usize) -> Self {
        self.config.batch.max_concurrent_exports = Some(count);
        self
    }

    /// Set the maximum attributes per span.
    #[must_use]
    pub fn span_attribute_count_limit(mut self, limit: u32) -> Self {
        self.config.span_limits.attributes_per_span = Some(limit);
        self
    }

    /// Set the maximum events per span.
    #[must_use]
    pub fn span_event_count_limit(mut self, limit: u32) -> Self {
        self.config.span_limits.events_per_span = Some(limit);
        self
    }

    /// Set the maximum links per span.
    #[must_use]
    pub fn span_link_count_limit(mut self, limit: u32) -> Self {
        self.config.span_limits.links_per_span = Some(limit);
        self
    }

    /// Set the generic attribute count limit: the maximum attributes per
    /// span, per span event, and per span link, unless a specific limit
    /// above overrides one of them.
    #[must_use]
    pub fn attribute_count_limit(mut self, limit: u32) -> Self {
        self.config.span_limits.attributes_per_span = Some(limit);
        self.config.span_limits.attributes_per_event = Some(limit);
        self.config.span_limits.attributes_per_link = Some(limit);
        self
    }

    /// Build the tracing configuration.
    #[must_use]
    pub fn build(self) -> TracingConfig {
        self.config
    }
}
