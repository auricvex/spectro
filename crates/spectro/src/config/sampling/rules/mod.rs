//! Rule-based sampling: drop or keep spans by route, status code, or error.
//!
//! **Experimental and clearly non-spec** (v1.1, S4). The OpenTelemetry
//! specification defines only the built-in samplers
//! ([`Sampling`]); nothing in it drops `/healthz`, keeps errors, or
//! samples by route. This module adds that as an opt-in layer on top of
//! them, for services whose health and metrics
//! endpoints would otherwise drown the trace backend in noise.
//!
//! # Composition
//!
//! Rules wrap an inner sampler instead of replacing it: the inner
//! sampler is whatever [`TracingConfigBuilder::sampling_rules`] finds
//! configured — the [`Sampling`] strategy, or the custom
//! [`ShouldSample`] hook, which takes precedence over the strategy.
//! Rules are evaluated in order; the first matching rule decides:
//!
//! * a drop rule ([`Rule::DropRoute`], [`Rule::DropStatusRange`]) drops
//!   the span whatever the inner sampler says;
//! * [`Rule::KeepErrors`] keeps the span — 100% of error spans,
//!   whatever the inner sampler says;
//! * any other keep rule ([`Rule::KeepStatusRange`],
//!   [`Rule::KeepSlow`]) does **not** drop the span, and defers the
//!   decision to the inner sampler. It shields the span from later drop
//!   rules — put a keep rule before a drop rule to exempt matching spans
//!   from that drop — but it does not override the inner sampler.
//!
//! With no rules configured, behaviour is exactly the inner sampler's:
//! existing samplers are unchanged.
//!
//! # What a rule can see
//!
//! Sampling decides when a span starts, so a rule sees only the span
//! name and the attributes set at creation — never the span's measured
//! duration, and never its status, which is set after creation. Two
//! consequences, both deliberate:
//!
//! * **Errors** are detected from error *attributes*, not from
//!   [`Status::Error`]: an `error.type`, `exception.type`, or
//!   `exception.message` attribute, an `error` attribute set to `true`,
//!   or an HTTP status code of 500 or above. `SpanExt::record_error`
//!   writes `error.type` and the `exception` event, so spans recorded
//!   that way are kept. A span whose status is set to Error with no
//!   error attribute is invisible to these rules.
//! * **Slow spans** are detected from a `duration_ms` span attribute
//!   (milliseconds, integer or float) that the span creator supplies:
//!   a span created after the work it describes, or one whose creator
//!   already knows the elapsed time. A span with no `duration_ms`
//!   attribute is never kept by [`Rule::KeepSlow`].
//!
//! Routes match the `http.route` attribute (the matched route pattern,
//! never the concrete URL), or the span name when it is the route or
//! ends in ` {route}` (the `{method} {route}` naming common in HTTP
//! frameworks). Status codes match the `http.response.status_code`
//! attribute (integer), with the legacy `http.status_code` accepted
//! where the newer name is absent.
//!
//! # Example
//!
//! ```rust
//! use std::time::Duration;
//!
//! use spectro::{Rule, SamplingRules, TracingConfig};
//!
//! let rules = SamplingRules::new(vec![
//!     Rule::drop_route("/healthz")?,
//!     Rule::drop_route("/metrics")?,
//!     Rule::keep_errors(),
//!     Rule::keep_slow(Duration::from_millis(500))?,
//! ])?;
//! let _tracing = TracingConfig::builder().sampling_rules(rules).build();
//! # Ok::<(), spectro::Error>(())
//! ```
//!
//!   [`Status::Error`]: opentelemetry::trace::Status::Error
//!
//! [`Sampling`]: super::Sampling
//! [`TracingConfigBuilder::sampling_rules`]: crate::config::TracingConfigBuilder::sampling_rules

#[cfg(feature = "traces")]
use std::sync::Arc;
use std::time::Duration;

#[cfg(feature = "traces")]
use opentelemetry::Context;
#[cfg(feature = "traces")]
use opentelemetry::trace::{Link, SpanKind, TraceId, TraceState};
use opentelemetry::{KeyValue, Value};
#[cfg(feature = "traces")]
use opentelemetry_sdk::trace::{SamplingDecision, SamplingResult, ShouldSample};

use crate::error::{Error, Result};

/// Attribute carrying the HTTP route pattern (`http.route`).
const ROUTE_ATTRIBUTE: &str = "http.route";
/// Attribute carrying the HTTP response status code.
const STATUS_ATTRIBUTE: &str = "http.response.status_code";
/// Legacy status code attribute, accepted where the newer name is absent.
const LEGACY_STATUS_ATTRIBUTE: &str = "http.status_code";
/// Attribute carrying a span's elapsed time in milliseconds.
const DURATION_ATTRIBUTE: &str = "duration_ms";
/// Error signal: an error type was recorded on the span.
const ERROR_TYPE_ATTRIBUTE: &str = "error.type";
/// Error signal: a boolean error flag on the span.
const ERROR_ATTRIBUTE: &str = "error";
/// Error signal: an exception type was recorded on the span.
const EXCEPTION_TYPE_ATTRIBUTE: &str = "exception.type";
/// Error signal: an exception message was recorded on the span.
const EXCEPTION_MESSAGE_ATTRIBUTE: &str = "exception.message";
/// HTTP status codes at or above this value count as errors.
const SERVER_ERROR_STATUS: u16 = 500;
/// Lowest valid HTTP status code.
const MIN_STATUS_CODE: u16 = 100;
/// Highest valid HTTP status code.
const MAX_STATUS_CODE: u16 = 599;

/// The configuration field named by rule validation errors.
const RULES_FIELD: &str = "tracing.sampling_rules";

/// One sampling rule.
///
/// Non-exhaustive: new rules may be added in a minor release, so match
/// on it with a wildcard arm. Construct rules with the fallible
/// constructors ([`Rule::drop_route`], [`Rule::drop_status_range`],
/// [`Rule::keep_status_range`], [`Rule::keep_slow`]) or
/// [`Rule::keep_errors`]: they reject invalid rules with a typed
/// [`Error`] instead of panicking. A rule built by naming a variant
/// directly is re-validated by [`SamplingRules::new`] and at init, so
/// an invalid rule can never reach a sampler silently.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
pub enum Rule {
    /// Drop spans for the given route (for example `"/healthz"`).
    ///
    /// Matches the `http.route` attribute, or a span named the route
    /// or `{method} {route}`.
    DropRoute(String),
    /// Drop spans whose HTTP status code falls in the inclusive range.
    DropStatusRange {
        /// Lowest status code to drop.
        min: u16,
        /// Highest status code to drop.
        max: u16,
    },
    /// Keep spans whose HTTP status code falls in the inclusive range:
    /// do not drop them for this rule, and let the inner sampler decide.
    KeepStatusRange {
        /// Lowest status code to keep.
        min: u16,
        /// Highest status code to keep.
        max: u16,
    },
    /// Keep every span carrying an error signal, whatever the inner
    /// sampler says.
    KeepErrors,
    /// Keep spans slower than `threshold`: do not drop them for this
    /// rule, and let the inner sampler decide.
    ///
    /// Reads the `duration_ms` span attribute (see the module docs):
    /// spans without that attribute never match.
    KeepSlow {
        /// Spans at or above this duration match.
        threshold: Duration,
    },
}

/// What one matching rule decides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    /// Drop the span, whatever the inner sampler says.
    Drop,
    /// Keep the span, whatever the inner sampler says.
    ForceKeep,
    /// Do not drop the span for this rule; ask the inner sampler.
    Defer,
}

impl Rule {
    /// Drop spans for the given route (for example `"/healthz"`).
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidConfig`] when the route is empty or
    /// does not start with `'/'`.
    pub fn drop_route(route: impl Into<String>) -> Result<Self> {
        let route = route.into();
        Self::validate_route(&route)?;
        Ok(Self::DropRoute(route))
    }

    /// Drop spans whose HTTP status code falls in the inclusive range
    /// `min..=max`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidConfig`] when the range is not within
    /// `100..=599` or `min` is above `max`.
    pub fn drop_status_range(min: u16, max: u16) -> Result<Self> {
        Self::validate_status_range(min, max)?;
        Ok(Self::DropStatusRange { min, max })
    }

    /// Keep spans whose HTTP status code falls in the inclusive range
    /// `min..=max`: do not drop them for this rule, and let the inner
    /// sampler decide.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidConfig`] when the range is not within
    /// `100..=599` or `min` is above `max`.
    pub fn keep_status_range(min: u16, max: u16) -> Result<Self> {
        Self::validate_status_range(min, max)?;
        Ok(Self::KeepStatusRange { min, max })
    }

    /// Keep every span carrying an error signal, whatever the inner
    /// sampler says.
    #[must_use]
    pub const fn keep_errors() -> Self {
        Self::KeepErrors
    }

    /// Keep spans slower than `threshold`: do not drop them for this
    /// rule, and let the inner sampler decide.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidConfig`] when the threshold is zero.
    pub fn keep_slow(threshold: Duration) -> Result<Self> {
        if threshold.is_zero() {
            return Err(Error::invalid_config(RULES_FIELD, "slow threshold must be positive"));
        }
        Ok(Self::KeepSlow { threshold })
    }

    /// Check that this rule is valid: the same checks the constructors
    /// run, so a rule built by naming a variant directly is caught too.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidConfig`] naming
    /// `"tracing.sampling_rules"` when the rule is invalid.
    pub(crate) fn validate(&self) -> Result<()> {
        match self {
            Self::DropRoute(route) => Self::validate_route(route),
            Self::DropStatusRange { min, max } | Self::KeepStatusRange { min, max } => {
                Self::validate_status_range(*min, *max)
            }
            Self::KeepErrors => Ok(()),
            Self::KeepSlow { threshold } => {
                if threshold.is_zero() {
                    Err(Error::invalid_config(RULES_FIELD, "slow threshold must be positive"))
                } else {
                    Ok(())
                }
            }
        }
    }

    /// Reject an empty route, or one that is not a path.
    fn validate_route(route: &str) -> Result<()> {
        if route.trim().is_empty() {
            return Err(Error::invalid_config(RULES_FIELD, "drop route must not be empty"));
        }
        if !route.starts_with('/') {
            return Err(Error::invalid_config(
                RULES_FIELD,
                format!("drop route {route:?} must start with '/'"),
            ));
        }
        Ok(())
    }

    /// Reject a status range outside `100..=599` or with `min` above `max`.
    fn validate_status_range(min: u16, max: u16) -> Result<()> {
        if min < MIN_STATUS_CODE || max > MAX_STATUS_CODE || min > max {
            return Err(Error::invalid_config(
                RULES_FIELD,
                format!("status range {min}..={max} is not valid: use 100..=599 with min <= max"),
            ));
        }
        Ok(())
    }

    /// The outcome when this rule matches the span, or `None` when it
    /// does not match.
    fn outcome(&self, name: &str, attributes: &[KeyValue]) -> Option<Outcome> {
        match self {
            Self::DropRoute(route) => {
                route_matches(name, attributes, route).then_some(Outcome::Drop)
            }
            Self::DropStatusRange { min, max } => {
                status_matches(attributes, *min, *max).then_some(Outcome::Drop)
            }
            Self::KeepStatusRange { min, max } => {
                status_matches(attributes, *min, *max).then_some(Outcome::Defer)
            }
            Self::KeepErrors => has_error(attributes).then_some(Outcome::ForceKeep),
            Self::KeepSlow { threshold } => span_duration(attributes)
                .is_some_and(|duration| duration >= *threshold)
                .then_some(Outcome::Defer),
        }
    }

    /// The name of this rule when it drops a span (for example
    /// `"drop_route /healthz"`), or `None` when it is not a drop rule.
    /// The relay reports the name in its `partial_success` response.
    #[cfg(feature = "relay")]
    fn drop_description(&self) -> Option<String> {
        match self {
            Self::DropRoute(route) => Some(format!("drop_route {route}")),
            Self::DropStatusRange { min, max } => Some(format!("drop_status_range {min}..={max}")),
            _ => None,
        }
    }
}

/// An ordered set of sampling rules, evaluated first-match-wins.
///
/// Build with [`SamplingRules::new`], which rejects invalid rules with
/// a typed [`Error`]. An empty set means "no rules": the inner sampler
/// decides every span, exactly as if no rules were configured.
///
/// # Example
///
/// ```rust
/// use spectro::{Rule, SamplingRules};
///
/// let rules = SamplingRules::new(vec![
///     Rule::drop_route("/healthz")?,
///     Rule::drop_route("/metrics")?,
///     Rule::keep_errors(),
/// ])?;
/// assert!(!rules.is_empty());
/// # Ok::<(), spectro::Error>(())
/// ```
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SamplingRules {
    rules: Vec<Rule>,
}

impl SamplingRules {
    /// Build a rule set from the given rules, in evaluation order.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidConfig`] naming
    /// `"tracing.sampling_rules"` when any rule is invalid — an empty
    /// route, a route not starting with `'/'`, a status range outside
    /// `100..=599` or with `min` above `max`, or a zero slow threshold.
    pub fn new(rules: Vec<Rule>) -> Result<Self> {
        let rules = Self { rules };
        rules.validate()?;
        Ok(rules)
    }

    /// Whether the set holds no rules.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// The rules, in evaluation order.
    #[must_use]
    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// Check that every rule in the set is valid.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidConfig`] naming
    /// `"tracing.sampling_rules"` when any rule is invalid.
    pub(crate) fn validate(&self) -> Result<()> {
        for rule in &self.rules {
            rule.validate()?;
        }
        Ok(())
    }

    /// The rule that drops a span with this name and attributes (for
    /// example `"drop_route /healthz"`), or `None` when the span is
    /// kept: the first matching rule decides, so a force-keep or a
    /// deferring keep before a drop rule shields the span from it.
    #[cfg(feature = "relay")]
    #[must_use]
    pub(crate) fn dropped_rule(&self, name: &str, attributes: &[KeyValue]) -> Option<String> {
        for rule in &self.rules {
            match rule.outcome(name, attributes) {
                Some(Outcome::Drop) => return rule.drop_description(),
                Some(Outcome::ForceKeep | Outcome::Defer) => return None,
                None => {}
            }
        }
        None
    }

    /// Wrap an inner sampler with these rules. With no rules the inner
    /// sampler is returned unchanged.
    #[cfg(feature = "traces")]
    pub(crate) fn wrap(&self, inner: Box<dyn ShouldSample>) -> Box<dyn ShouldSample> {
        if self.is_empty() { inner } else { Box::new(RuleSampler::new(self.clone(), inner)) }
    }
}

#[cfg(feature = "traces")]
/// A sampler that applies [`SamplingRules`] around an inner sampler.
///
/// See the module docs for the composition semantics. Cheaply
/// cloneable: the inner sampler is shared, and the rule set is cloned
/// only when the wrapper itself is cloned.
#[derive(Debug, Clone)]
pub(crate) struct RuleSampler {
    rules: SamplingRules,
    inner: Arc<dyn ShouldSample>,
}

#[cfg(feature = "traces")]
impl RuleSampler {
    /// Wrap an inner sampler with the given rules.
    pub(crate) fn new(rules: SamplingRules, inner: Box<dyn ShouldSample>) -> Self {
        Self { rules, inner: Arc::from(inner) }
    }
}

#[cfg(feature = "traces")]
impl ShouldSample for RuleSampler {
    fn should_sample(
        &self,
        parent_context: Option<&Context>,
        trace_id: TraceId,
        name: &str,
        span_kind: &SpanKind,
        attributes: &[KeyValue],
        links: &[Link],
    ) -> SamplingResult {
        for rule in self.rules.rules() {
            match rule.outcome(name, attributes) {
                Some(Outcome::Drop) => {
                    return SamplingResult {
                        decision: SamplingDecision::Drop,
                        attributes: Vec::new(),
                        trace_state: TraceState::default(),
                    };
                }
                Some(Outcome::ForceKeep) => {
                    return SamplingResult {
                        decision: SamplingDecision::RecordAndSample,
                        attributes: Vec::new(),
                        trace_state: TraceState::default(),
                    };
                }
                // A deferring keep exempts the span from later drop
                // rules: the inner sampler decides now.
                Some(Outcome::Defer) => {
                    return self.inner.should_sample(
                        parent_context,
                        trace_id,
                        name,
                        span_kind,
                        attributes,
                        links,
                    );
                }
                None => {}
            }
        }
        self.inner.should_sample(parent_context, trace_id, name, span_kind, attributes, links)
    }
}

/// The `http.route` attribute, if the span carries a string one.
fn route_attribute(attributes: &[KeyValue]) -> Option<&str> {
    attributes.iter().find(|attr| attr.key.as_str() == ROUTE_ATTRIBUTE).and_then(|attr| match &attr
        .value
    {
        Value::String(route) => Some(route.as_str()),
        _ => None,
    })
}

/// Whether the span is for the given route: the `http.route` attribute,
/// or a span named the route or `{method} {route}`.
fn route_matches(name: &str, attributes: &[KeyValue], route: &str) -> bool {
    route_attribute(attributes).is_some_and(|attr| attr == route)
        || name == route
        || name.strip_suffix(route).is_some_and(|prefix| prefix.ends_with(' '))
}

/// The HTTP status code, if the span carries an integer one under the
/// current or the legacy attribute name.
fn status_code(attributes: &[KeyValue]) -> Option<u16> {
    attributes
        .iter()
        .find(|attr| {
            attr.key.as_str() == STATUS_ATTRIBUTE || attr.key.as_str() == LEGACY_STATUS_ATTRIBUTE
        })
        .and_then(|attr| match attr.value {
            Value::I64(code) => u16::try_from(code).ok(),
            _ => None,
        })
}

/// Whether the span's status code falls in the inclusive range.
fn status_matches(attributes: &[KeyValue], min: u16, max: u16) -> bool {
    status_code(attributes).is_some_and(|code| code >= min && code <= max)
}

/// Whether the span carries an error signal: an error or exception
/// attribute, an `error` flag set to `true`, or a 5xx status code.
fn has_error(attributes: &[KeyValue]) -> bool {
    attributes.iter().any(|attr| match attr.key.as_str() {
        ERROR_TYPE_ATTRIBUTE | EXCEPTION_TYPE_ATTRIBUTE | EXCEPTION_MESSAGE_ATTRIBUTE => true,
        ERROR_ATTRIBUTE => matches!(attr.value, Value::Bool(true)),
        _ => false,
    }) || status_code(attributes).is_some_and(|code| code >= SERVER_ERROR_STATUS)
}

/// The span's `duration_ms` attribute as a duration, if present and
/// non-negative.
fn span_duration(attributes: &[KeyValue]) -> Option<Duration> {
    attributes.iter().find(|attr| attr.key.as_str() == DURATION_ATTRIBUTE).and_then(|attr| {
        match attr.value {
            Value::I64(millis) => u64::try_from(millis).ok().map(Duration::from_millis),
            Value::F64(millis) => Duration::try_from_secs_f64(millis / 1000.0).ok(),
            _ => None,
        }
    })
}

#[cfg(all(test, feature = "traces"))]
mod tests;
