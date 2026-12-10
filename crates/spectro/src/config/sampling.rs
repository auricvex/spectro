//! Sampling strategy for traces.

use std::sync::Arc;

use opentelemetry::trace::{Link, SpanKind, TraceId};
use opentelemetry::{Context, KeyValue};
use opentelemetry_sdk::trace::{SamplingResult, ShouldSample};

mod rules;

pub use rules::{Rule, SamplingRules};

/// Sampling strategy for traces.
///
/// Non-exhaustive: new strategies may be added in a minor release, so
/// match on it with a wildcard arm.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
pub enum Sampling {
    /// Always sample all traces.
    AlwaysOn,
    /// Never sample.
    AlwaysOff,
    /// Sample based on trace ID ratio (0.0 to 1.0).
    TraceIdRatio(f64),
    /// Sample based on the parent span's decision, with a configurable
    /// sampler for each branch (default).
    ParentBased(ParentBased),
}

impl Default for Sampling {
    fn default() -> Self {
        Self::ParentBased(ParentBased::default())
    }
}

impl Sampling {
    /// Sample every trace.
    #[must_use]
    pub const fn always_on() -> Self {
        Self::AlwaysOn
    }

    /// Sample no traces.
    #[must_use]
    pub const fn always_off() -> Self {
        Self::AlwaysOff
    }

    /// Sample a fraction of traces based on the trace ID.
    #[must_use]
    pub const fn trace_id_ratio(ratio: f64) -> Self {
        Self::TraceIdRatio(ratio)
    }

    /// Sample based on the parent span's decision.
    #[must_use]
    pub const fn parent_based(parent_based: ParentBased) -> Self {
        Self::ParentBased(parent_based)
    }
}

/// Parent-based sampling: delegates to a different sampler per branch.
///
/// The defaults follow the spec's `parentbased_always_on`: sample when
/// there is no parent or the parent was sampled, drop when the parent
/// was not sampled.
#[derive(Debug, Clone, PartialEq)]
pub struct ParentBased {
    /// Sampler used when there is no parent span.
    pub root: Box<Sampling>,
    /// Sampler used when the remote parent was sampled.
    pub remote_parent_sampled: Box<Sampling>,
    /// Sampler used when the remote parent was not sampled.
    pub remote_parent_not_sampled: Box<Sampling>,
    /// Sampler used when the local parent was sampled.
    pub local_parent_sampled: Box<Sampling>,
    /// Sampler used when the local parent was not sampled.
    pub local_parent_not_sampled: Box<Sampling>,
}

impl Default for ParentBased {
    fn default() -> Self {
        Self {
            root: Box::new(Sampling::AlwaysOn),
            remote_parent_sampled: Box::new(Sampling::AlwaysOn),
            remote_parent_not_sampled: Box::new(Sampling::AlwaysOff),
            local_parent_sampled: Box::new(Sampling::AlwaysOn),
            local_parent_not_sampled: Box::new(Sampling::AlwaysOff),
        }
    }
}

impl ParentBased {
    /// Create a parent-based sampler with the given root sampler and the
    /// spec defaults for the four parent branches (sampled parents sample,
    /// unsampled parents drop).
    #[must_use]
    pub fn new(root: Sampling) -> Self {
        Self { root: Box::new(root), ..Self::default() }
    }

    /// Create a parent-based sampler that uses the same sampler for all
    /// five branches. `all(Sampling::AlwaysOff)` is the spec's
    /// `parentbased_always_off`.
    #[must_use]
    pub fn all(sampler: Sampling) -> Self {
        Self {
            root: Box::new(sampler.clone()),
            remote_parent_sampled: Box::new(sampler.clone()),
            remote_parent_not_sampled: Box::new(sampler.clone()),
            local_parent_sampled: Box::new(sampler.clone()),
            local_parent_not_sampled: Box::new(sampler),
        }
    }
}

/// A user-supplied sampler, held as a shared trait object.
///
/// Built by [`TracingConfigBuilder::custom_sampler`](super::TracingConfigBuilder::custom_sampler).
/// It delegates every decision to the wrapped sampler, so any type that
/// implements the SDK's [`ShouldSample`] trait (which requires `Clone`
/// plus `Debug`) can be plugged in. When one is set it takes precedence
/// over the [`Sampling`] strategy on the same tracing config.
#[derive(Debug, Clone)]
pub(crate) struct CustomSampler {
    inner: Arc<dyn ShouldSample>,
}

impl CustomSampler {
    /// Wrap a boxed sampler for storage on the tracing config.
    pub(crate) fn new(sampler: Box<dyn ShouldSample>) -> Self {
        Self { inner: Arc::from(sampler) }
    }
}

impl ShouldSample for CustomSampler {
    fn should_sample(
        &self,
        parent_context: Option<&Context>,
        trace_id: TraceId,
        name: &str,
        span_kind: &SpanKind,
        attributes: &[KeyValue],
        links: &[Link],
    ) -> SamplingResult {
        self.inner.should_sample(parent_context, trace_id, name, span_kind, attributes, links)
    }
}

#[cfg(test)]
mod tests {
    use opentelemetry::trace::TraceState;
    use opentelemetry_sdk::trace::SamplingDecision;

    use super::*;

    #[test]
    fn parent_based_defaults() {
        let parent = ParentBased::default();
        assert_eq!(*parent.root, Sampling::AlwaysOn);
        assert_eq!(*parent.remote_parent_sampled, Sampling::AlwaysOn);
        assert_eq!(*parent.remote_parent_not_sampled, Sampling::AlwaysOff);
        assert_eq!(*parent.local_parent_sampled, Sampling::AlwaysOn);
        assert_eq!(*parent.local_parent_not_sampled, Sampling::AlwaysOff);
    }

    #[test]
    fn parent_based_all_uses_one_sampler_everywhere() {
        let parent = ParentBased::all(Sampling::AlwaysOff);
        assert_eq!(*parent.root, Sampling::AlwaysOff);
        assert_eq!(*parent.remote_parent_sampled, Sampling::AlwaysOff);
        assert_eq!(*parent.remote_parent_not_sampled, Sampling::AlwaysOff);
        assert_eq!(*parent.local_parent_sampled, Sampling::AlwaysOff);
        assert_eq!(*parent.local_parent_not_sampled, Sampling::AlwaysOff);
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
    fn custom_sampler_delegates_decisions() {
        let sampler = CustomSampler::new(Box::new(NeverSampler));
        let result = sampler.should_sample(
            None,
            TraceId::from(1_u128),
            "test-span",
            &SpanKind::Internal,
            &[],
            &[],
        );
        assert_eq!(result.decision, SamplingDecision::Drop);

        // The wrapper is cheaply cloneable: boxing the clone consumes it
        // by value, and the original is still usable afterwards.
        let cloned = sampler.clone();
        let boxed: Box<dyn ShouldSample> = Box::new(cloned);
        let result = boxed.should_sample(
            None,
            TraceId::from(1_u128),
            "test-span",
            &SpanKind::Internal,
            &[],
            &[],
        );
        assert_eq!(result.decision, SamplingDecision::Drop);
        let result = sampler.should_sample(
            None,
            TraceId::from(1_u128),
            "test-span",
            &SpanKind::Internal,
            &[],
            &[],
        );
        assert_eq!(result.decision, SamplingDecision::Drop);
    }
}
