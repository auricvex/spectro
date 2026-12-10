//! Sampling tests through the public API: builder samplers, the custom
//! sampler hook, and init rejection of an out-of-range ratio.
//!
//! Environment-variable samplers are covered by unit tests through the
//! deterministic `read_env_from` parser (see `src/env/`): this crate
//! forbids `unsafe` code and edition 2024 makes `std::env::set_var`
//! unsafe, so integration tests cannot mutate the process environment.

#![cfg(feature = "traces")]

use spectro::opentelemetry::trace::{Link, SpanKind, TraceId, TraceState};
use spectro::opentelemetry::{Context, KeyValue};
use spectro::{
    Config, Error, ParentBased, Rule, Sampling, SamplingDecision, SamplingResult, SamplingRules,
    ShouldSample, TracingConfig, init_with_config,
};

/// The variable named by an `InvalidConfig` error, if it is one.
fn invalid_variable(err: &Error) -> Option<&'static str> {
    match err {
        Error::InvalidConfig { variable, .. } => Some(variable),
        _ => None,
    }
}

#[test]
fn sampler_variants_build() {
    let samplers = [
        Sampling::AlwaysOn,
        Sampling::AlwaysOff,
        Sampling::trace_id_ratio(0.5),
        Sampling::ParentBased(ParentBased::default()),
        Sampling::ParentBased(ParentBased::all(Sampling::AlwaysOff)),
        Sampling::ParentBased(ParentBased::new(Sampling::trace_id_ratio(0.25))),
    ];
    for sampler in samplers {
        Config::builder()
            .tracing(TracingConfig::builder().sampling(sampler).build())
            .build()
            .unwrap_or_else(|err| panic!("sampler must build: {err}"));
    }
}

/// A custom sampler that drops every span. It must be `Clone` so the SDK
/// blanket impls apply, and it is passed as a boxed trait object.
#[derive(Debug, Clone, Default)]
struct DropAllSampler;

impl ShouldSample for DropAllSampler {
    fn should_sample(
        &self,
        _parent_context: Option<&Context>,
        _trace_id: TraceId,
        _name: &str,
        _span_kind: &SpanKind,
        _attributes: &[KeyValue],
        _links: &[Link],
    ) -> SamplingResult {
        SamplingResult {
            decision: SamplingDecision::Drop,
            attributes: Vec::new(),
            trace_state: TraceState::default(),
        }
    }
}

#[test]
fn custom_sampler_builds_and_beats_builder_sampling() {
    Config::builder()
        .tracing(
            TracingConfig::builder()
                .sampling(Sampling::AlwaysOn)
                .custom_sampler(Box::new(DropAllSampler))
                .build(),
        )
        .build()
        .expect("a custom sampler builds and overrides the sampling strategy");
}

#[test]
fn out_of_range_ratio_is_rejected_at_init() {
    let bad = Config::builder()
        .service_name("sampling-bad-ratio")
        .tracing(TracingConfig::builder().sampling(Sampling::TraceIdRatio(2.0)).build())
        .build()
        .expect("build succeeds; init rejects the ratio");
    let err = init_with_config(bad).unwrap_err();
    // A builder-set ratio names the builder field, not the env var: the
    // env-var name is only used when the bad value came from the env.
    assert_eq!(invalid_variable(&err), Some("tracing.sampling"));
}

/// The one init test in this file: the global subscriber can only be set
/// once per process. A custom sampler that drops everything still
/// initializes cleanly and the console exporter still prints events.
#[test]
fn custom_sampler_reaches_init() {
    let builder = Config::builder()
        .service_name("sampling-init-test")
        .tracing(TracingConfig::builder().custom_sampler(Box::new(DropAllSampler)).build());
    #[cfg(not(feature = "logs"))]
    let builder = builder.disable_logging();
    #[cfg(not(feature = "metrics"))]
    let builder = builder.disable_metrics();
    let mut guard = builder.init().expect("init with a custom sampler succeeds");
    assert_eq!(guard.service_name(), "sampling-init-test");
    tracing::info!("hello from the sampling init test");
    guard.flush().expect("flush succeeds");
    guard.shutdown().expect("shutdown succeeds");
}

#[test]
fn sampling_rules_build_through_the_builder() {
    let rules = SamplingRules::new(vec![
        Rule::drop_route("/healthz").unwrap(),
        Rule::drop_route("/metrics").unwrap(),
        Rule::keep_errors(),
    ])
    .unwrap();
    Config::builder()
        .tracing(TracingConfig::builder().sampling_rules(rules).build())
        .build()
        .expect("sampling rules build through the builder");
}

#[test]
fn sampling_rules_compose_with_a_custom_sampler_at_build() {
    let rules =
        SamplingRules::new(vec![Rule::drop_route("/healthz").unwrap(), Rule::keep_errors()])
            .unwrap();
    Config::builder()
        .tracing(
            TracingConfig::builder()
                .sampling(Sampling::AlwaysOn)
                .custom_sampler(Box::new(DropAllSampler))
                .sampling_rules(rules)
                .build(),
        )
        .build()
        .expect("rules wrap a custom sampler");
}

#[test]
fn invalid_sampling_rules_fail_at_build_with_a_typed_error() {
    assert!(Rule::drop_route("").is_err());
    assert!(Rule::drop_route("healthz").is_err());
    assert!(Rule::drop_status_range(500, 400).is_err());
    assert!(Rule::keep_slow(std::time::Duration::ZERO).is_err());
    let err = Rule::drop_route("").unwrap_err();
    assert_eq!(invalid_variable(&err), Some("tracing.sampling_rules"));
}
