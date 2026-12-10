//! Trace provider construction.
//!
//! Turns the tracing section of [`Config`](crate::config::Config) into an
//! SDK tracer provider: the sampler from [`sampler_from`] plus the OTLP
//! span exporter built by the transport module, behind the SDK batch
//! processor configured from the resolved batch settings. The
//! `tracing-opentelemetry` layer itself is wired up by the crate facade,
//! not here.

use opentelemetry_sdk::Resource;
use opentelemetry_sdk::trace::{
    BatchConfigBuilder, BatchSpanProcessor, ParentBasedSampler, Sampler, SdkTracerProvider,
    ShouldSample, SpanLimits as SdkSpanLimits, TracerProviderBuilder,
};

use crate::config::batch::BatchSettings;
use crate::config::signals::SpanLimits;
use crate::config::{Config, Sampling, TracingConfig};
use crate::error::{Error, Result};

/// Translate the tracing config's sampler into an SDK sampler.
///
/// A custom sampler (see
/// [`TracingConfigBuilder::custom_sampler`](crate::config::TracingConfigBuilder::custom_sampler))
/// takes precedence over the [`Sampling`] strategy. Rule-based sampling
/// (see
/// [`TracingConfigBuilder::sampling_rules`](crate::config::TracingConfigBuilder::sampling_rules))
/// wraps whichever sampler wins here: drop rules win over it, the error
/// rule keeps error spans whatever it says, and other keep rules defer
/// to it.
///
/// # Errors
///
/// Returns [`Error::InvalidConfig`] when a configured sampling rule is
/// invalid.
pub(crate) fn sampler_from(tracing: &TracingConfig) -> Result<Box<dyn ShouldSample>> {
    tracing.sampling_rules.validate()?;
    let inner = if let Some(custom) = &tracing.custom_sampler {
        Box::new(custom.clone())
    } else {
        sampler_value_from(&tracing.sampling)
    };
    Ok(tracing.sampling_rules.wrap(inner))
}

/// Translate a [`Sampling`] strategy into an SDK sampler.
///
/// The translation is recursive: a [`Sampling::ParentBased`] sampler nests
/// one child sampler per branch, each translated the same way.
fn sampler_value_from(sampling: &Sampling) -> Box<dyn ShouldSample> {
    match sampling {
        Sampling::AlwaysOn => Box::new(Sampler::AlwaysOn),
        Sampling::AlwaysOff => Box::new(Sampler::AlwaysOff),
        Sampling::TraceIdRatio(ratio) => Box::new(Sampler::TraceIdRatioBased(*ratio)),
        Sampling::ParentBased(parent) => Box::new(Sampler::ParentBased(Box::new(
            ParentBasedSampler::new(sampler_value_from(&parent.root))
                .with_remote_parent_sampled(sampler_value_from(&parent.remote_parent_sampled))
                .with_remote_parent_not_sampled(sampler_value_from(
                    &parent.remote_parent_not_sampled,
                ))
                .with_local_parent_sampled(sampler_value_from(&parent.local_parent_sampled))
                .with_local_parent_not_sampled(sampler_value_from(
                    &parent.local_parent_not_sampled,
                )),
        ))),
    }
}

/// Translate spectro span limits into SDK span limits, starting from the
/// SDK defaults and overriding only the limits that were set.
fn sdk_span_limits(limits: &SpanLimits) -> SdkSpanLimits {
    let mut sdk = SdkSpanLimits::default();
    if let Some(limit) = limits.attributes_per_span {
        sdk.max_attributes_per_span = limit;
    }
    if let Some(limit) = limits.events_per_span {
        sdk.max_events_per_span = limit;
    }
    if let Some(limit) = limits.links_per_span {
        sdk.max_links_per_span = limit;
    }
    if let Some(limit) = limits.attributes_per_event {
        sdk.max_attributes_per_event = limit;
    }
    if let Some(limit) = limits.attributes_per_link {
        sdk.max_attributes_per_link = limit;
    }
    sdk
}

/// Translate spectro batch settings into an SDK batch config, starting from
/// the SDK defaults (which already reflect the `OTEL_BSP_*` environment
/// variables — spectro validates those first, in
/// [`ConfigBuilder::build`](crate::config::ConfigBuilder::build)) and
/// overriding only the settings that were set.
///
/// Two settings are validated but cannot be applied here: SDK 0.33 gates
/// `with_max_export_timeout` and `with_max_concurrent_exports` behind the
/// experimental `experimental_trace_batch_span_processor_with_async_runtime`
/// feature, and the thread-based `BatchSpanProcessor` spectro uses ignores
/// both fields. They stay in [`BatchSettings`] so bad values still fail
/// validation, and so a future async processor can honour them.
fn batch_config(settings: &BatchSettings) -> opentelemetry_sdk::trace::BatchConfig {
    let mut builder = BatchConfigBuilder::default();
    if let Some(delay) = settings.schedule_delay {
        builder = builder.with_scheduled_delay(delay);
    }
    if let Some(size) = settings.max_queue_size {
        builder = builder.with_max_queue_size(size);
    }
    if let Some(size) = settings.max_export_batch_size {
        builder = builder.with_max_export_batch_size(size);
    }
    let _ = (settings.export_timeout, settings.max_concurrent_exports);
    builder.build()
}

/// Shared provider setup: resource, sampler, and span limits. The caller
/// adds the span processor (batch exporter, or none for console output).
fn base_provider(resource: &Resource, tracing: &TracingConfig) -> Result<TracerProviderBuilder> {
    Ok(SdkTracerProvider::builder()
        .with_resource(resource.clone())
        .with_sampler(sampler_from(tracing)?)
        .with_span_limits(sdk_span_limits(&tracing.span_limits)))
}

/// Build the SDK tracer provider for the given configuration.
///
/// The provider uses the configured sampler, span limits, and the OTLP
/// span exporter for the configured exporter, behind the SDK batch
/// processor. No span processor other than the batch processor is
/// configured here, and the default (random) ID generator is kept.
///
/// Fails with [`Error::InvalidConfig`] when tracing or the exporter is not
/// configured, or when no transport feature is enabled to export with. The
/// transport check is a backstop: the facade also fails fast in that
/// configuration, so direct callers of this function see the same error.
pub(crate) fn build_tracer_provider(
    config: &Config,
    resource: &Resource,
) -> Result<SdkTracerProvider> {
    let Some(tracing) = config.tracing.as_ref() else {
        return Err(Error::invalid_config("tracing", "tracing is not configured"));
    };
    let Some(exporter) = tracing.exporter.as_ref().or(config.exporter.as_ref()) else {
        return Err(Error::invalid_config("exporter", "no exporter configured"));
    };
    // Without a transport feature there is no exporter to build, so the
    // provider cannot be constructed. This block must stay cfg-gated along
    // with the construction below: the `span_exporter` binding only exists
    // when a transport feature is enabled.
    #[cfg(not(any(feature = "otlp-http", feature = "otlp-grpc", feature = "otlp-json")))]
    {
        let _ = (tracing, exporter);
        return Err(Error::invalid_config(
            "exporter",
            "OTLP export requires a transport feature (otlp-http, otlp-grpc, or otlp-json)",
        ));
    }
    #[cfg(any(feature = "otlp-http", feature = "otlp-grpc", feature = "otlp-json"))]
    {
        let span_exporter = crate::transport::build_span_exporter(exporter)?;
        let processor = BatchSpanProcessor::builder(span_exporter)
            .with_batch_config(batch_config(&tracing.batch))
            .build();
        // Redact span attributes (and event/link attributes) on span
        // end, before the batch processor exports them.
        let processor = crate::redaction::processors::RedactingSpanProcessor::new(
            processor,
            config.redactor.clone(),
        );
        Ok(base_provider(resource, tracing)?.with_span_processor(processor).build())
    }
}

#[cfg(test)]
mod tests {
    use opentelemetry::trace::{
        SpanContext, SpanId, SpanKind, TraceContextExt, TraceFlags, TraceId, TraceState,
    };
    use opentelemetry::{Context, KeyValue};
    use opentelemetry_sdk::trace::{SamplingDecision, SamplingResult};

    use super::*;
    use crate::config::ParentBased;

    /// A parent-based sampler with a distinct child per branch, so the
    /// recursive translation is exercised on every branch.
    fn full_parent_based() -> Sampling {
        Sampling::ParentBased(ParentBased {
            root: Box::new(Sampling::TraceIdRatio(0.5)),
            remote_parent_sampled: Box::new(Sampling::AlwaysOn),
            remote_parent_not_sampled: Box::new(Sampling::AlwaysOff),
            local_parent_sampled: Box::new(Sampling::AlwaysOn),
            local_parent_not_sampled: Box::new(Sampling::AlwaysOff),
        })
    }

    /// Ask a sampler for its decision on a fresh root span.
    fn decide(sampler: &dyn ShouldSample, parent: Option<&Context>) -> SamplingDecision {
        sampler
            .should_sample(
                parent,
                TraceId::from(0x1234_u128),
                "test-span",
                &SpanKind::Internal,
                &[],
                &[],
            )
            .decision
    }

    /// A parent context whose remote parent was sampled (or not).
    fn parent_context(sampled: bool) -> Context {
        let flags = if sampled { TraceFlags::SAMPLED } else { TraceFlags::default() };
        let span_context = SpanContext::new(
            TraceId::from(1_u128),
            SpanId::from(1_u64),
            flags,
            true,
            TraceState::default(),
        );
        Context::default().with_remote_span_context(span_context)
    }

    #[test]
    fn always_on_samples_and_always_off_drops() {
        assert_eq!(
            decide(&*sampler_value_from(&Sampling::AlwaysOn), None),
            SamplingDecision::RecordAndSample
        );
        assert_eq!(
            decide(&*sampler_value_from(&Sampling::AlwaysOff), None),
            SamplingDecision::Drop
        );
    }

    #[test]
    fn trace_id_ratio_boundaries_decide() {
        assert_eq!(
            decide(&*sampler_value_from(&Sampling::TraceIdRatio(1.0)), None),
            SamplingDecision::RecordAndSample
        );
        assert_eq!(
            decide(&*sampler_value_from(&Sampling::TraceIdRatio(0.0)), None),
            SamplingDecision::Drop
        );
    }

    #[test]
    fn parent_based_follows_the_parent_branches() {
        let sampler = sampler_value_from(&full_parent_based());
        let sampled = parent_context(true);
        let unsampled = parent_context(false);
        assert_eq!(decide(&*sampler, Some(&sampled)), SamplingDecision::RecordAndSample);
        assert_eq!(decide(&*sampler, Some(&unsampled)), SamplingDecision::Drop);
    }

    #[test]
    fn parent_based_default_samples_root_spans() {
        let sampler = sampler_value_from(&Sampling::default());
        assert_eq!(decide(&*sampler, None), SamplingDecision::RecordAndSample);
    }

    /// A sampler that drops everything, used to exercise the custom hook.
    #[derive(Debug, Clone)]
    struct NeverSampler;

    impl ShouldSample for NeverSampler {
        fn should_sample(
            &self,
            _parent_context: Option<&Context>,
            _trace_id: TraceId,
            _name: &str,
            _span_kind: &SpanKind,
            _attributes: &[KeyValue],
            _links: &[opentelemetry::trace::Link],
        ) -> SamplingResult {
            SamplingResult {
                decision: SamplingDecision::Drop,
                attributes: Vec::new(),
                trace_state: TraceState::default(),
            }
        }
    }

    #[test]
    fn custom_sampler_takes_precedence_over_the_strategy() {
        let tracing = TracingConfig::builder()
            .sampling(Sampling::AlwaysOn)
            .custom_sampler(Box::new(NeverSampler))
            .build();
        let sampler = sampler_from(&tracing).expect("test tracing config must be valid");
        assert_eq!(decide(&*sampler, None), SamplingDecision::Drop);
    }

    #[test]
    fn span_limits_translate_only_set_fields() {
        let limits = SpanLimits { attributes_per_span: Some(64), ..Default::default() };
        let sdk = sdk_span_limits(&limits);
        assert_eq!(sdk.max_attributes_per_span, 64);
        // Unset fields keep the SDK defaults (128).
        assert_eq!(sdk.max_events_per_span, 128);
        assert_eq!(sdk.max_links_per_span, 128);
    }

    #[test]
    fn batch_config_defaults_match_the_spec() {
        // With nothing set, the SDK defaults apply: 5s delay, 2048 queue,
        // 512 batch, 30s timeout, 1 concurrent export. `BatchConfig`
        // fields are private, so assert through the debug rendering,
        // qualified by field name so one value cannot match another.
        let debug = format!("{:?}", batch_config(&BatchSettings::default()));
        assert!(debug.contains("scheduled_delay: 5s"), "{debug}");
        assert!(debug.contains("max_queue_size: 2048"), "{debug}");
        assert!(debug.contains("max_export_batch_size: 512"), "{debug}");
        assert!(debug.contains("max_export_timeout: 30s"), "{debug}");
        assert!(debug.contains("max_concurrent_exports: 1"), "{debug}");
    }

    #[test]
    fn batch_config_applies_set_fields_but_not_unwirable_ones() {
        // The three fields the thread-based processor honours take the
        // set values; export timeout and concurrent exports stay at the
        // SDK defaults — SDK 0.33 gates them behind the experimental
        // async batch processor, so setting them is validated but has no
        // effect here (see `batch_config`).
        let settings = BatchSettings {
            schedule_delay: Some(std::time::Duration::from_millis(250)),
            export_timeout: Some(std::time::Duration::from_secs(5)),
            max_queue_size: Some(512),
            max_export_batch_size: Some(128),
            max_concurrent_exports: Some(4),
        };
        let debug = format!("{:?}", batch_config(&settings));
        assert!(debug.contains("scheduled_delay: 250ms"), "{debug}");
        assert!(debug.contains("max_queue_size: 512"), "{debug}");
        assert!(debug.contains("max_export_batch_size: 128"), "{debug}");
        assert!(debug.contains("max_export_timeout: 30s"), "{debug}");
        assert!(debug.contains("max_concurrent_exports: 1"), "{debug}");
    }

    #[test]
    #[cfg(all(feature = "otlp-http", feature = "traces"))]
    fn tracer_provider_builds_with_custom_batch_settings() {
        let config = Config::builder()
            .service_name("test-svc")
            .exporter(crate::config::Exporter::builder().endpoint("http://localhost:4318").build())
            .tracing(
                TracingConfig::builder()
                    .batch_schedule_delay(std::time::Duration::from_millis(250))
                    .batch_max_queue_size(512)
                    .build(),
            )
            .build()
            .unwrap();
        let resource = Resource::builder().with_service_name("test-svc").build();
        let _provider = build_tracer_provider(&config, &resource)
            .expect("a provider with custom batch settings must build");
    }
}
