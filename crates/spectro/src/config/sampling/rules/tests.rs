use opentelemetry::trace::{SpanContext, SpanId, TraceContextExt, TraceFlags};
use opentelemetry_sdk::trace::Sampler;

use super::*;

/// Ask a sampler for its decision on a root span with the given
/// name and attributes.
fn decide(sampler: &dyn ShouldSample, name: &str, attributes: &[KeyValue]) -> SamplingDecision {
    decide_with_id(sampler, TraceId::from(0x1234_u128), name, attributes)
}

/// Ask a sampler for its decision on a root span with the given trace
/// id, name, and attributes.
fn decide_with_id(
    sampler: &dyn ShouldSample,
    trace_id: TraceId,
    name: &str,
    attributes: &[KeyValue],
) -> SamplingDecision {
    sampler.should_sample(None, trace_id, name, &SpanKind::Server, attributes, &[]).decision
}

/// Ask a sampler with a remote parent that was sampled (or not).
fn decide_with_parent(
    sampler: &dyn ShouldSample,
    sampled: bool,
    attributes: &[KeyValue],
) -> SamplingDecision {
    let flags = if sampled { TraceFlags::SAMPLED } else { TraceFlags::default() };
    let span_context = SpanContext::new(
        TraceId::from(1_u128),
        SpanId::from(1_u64),
        flags,
        true,
        TraceState::default(),
    );
    let parent = Context::default().with_remote_span_context(span_context);
    sampler
        .should_sample(
            Some(&parent),
            TraceId::from(0x1234_u128),
            "test-span",
            &SpanKind::Server,
            attributes,
            &[],
        )
        .decision
}

/// Build a rule sampler over the given inner sampler.
/// Build a rule sampler over the given inner sampler. The rules are
/// placed directly instead of going through `SamplingRules::new`: this
/// helper is not a test function, so it cannot unwrap, and rule
/// validation has its own tests below.
fn ruled(rules: Vec<Rule>, inner: Box<dyn ShouldSample>) -> RuleSampler {
    RuleSampler::new(SamplingRules { rules }, inner)
}

/// An HTTP server span's attributes: route plus status code.
fn http_attrs(route: &str, status: i64) -> Vec<KeyValue> {
    vec![
        KeyValue::new("http.route", route.to_string()),
        KeyValue::new("http.response.status_code", status),
    ]
}

#[test]
fn health_and_metrics_routes_drop_even_when_inner_samples() {
    let sampler = ruled(
        vec![Rule::drop_route("/healthz").unwrap(), Rule::drop_route("/metrics").unwrap()],
        Box::new(Sampler::AlwaysOn),
    );
    assert_eq!(
        decide(&sampler, "HTTP request", &http_attrs("/healthz", 200)),
        SamplingDecision::Drop
    );
    assert_eq!(
        decide(&sampler, "HTTP request", &http_attrs("/metrics", 200)),
        SamplingDecision::Drop
    );
    assert_eq!(
        decide(&sampler, "HTTP request", &http_attrs("/api/users", 200)),
        SamplingDecision::RecordAndSample
    );
}

#[test]
fn drop_route_matches_method_route_span_name() {
    let sampler = ruled(vec![Rule::drop_route("/healthz").unwrap()], Box::new(Sampler::AlwaysOn));
    assert_eq!(decide(&sampler, "GET /healthz", &[]), SamplingDecision::Drop);
    assert_eq!(decide(&sampler, "GET /api/users", &[]), SamplingDecision::RecordAndSample);
}

#[test]
fn error_spans_kept_even_when_inner_is_always_off() {
    let sampler = ruled(vec![Rule::keep_errors()], Box::new(Sampler::AlwaysOff));
    // An error.type attribute keeps the span.
    assert_eq!(
        decide(
            &sampler,
            "HTTP request",
            &[
                KeyValue::new("http.route", "/api/users".to_string()),
                KeyValue::new("error.type", "timeout".to_string()),
            ],
        ),
        SamplingDecision::RecordAndSample
    );
    // A 5xx status keeps the span, with no error attribute at all.
    assert_eq!(
        decide(&sampler, "HTTP request", &http_attrs("/api/users", 500)),
        SamplingDecision::RecordAndSample
    );
    // An explicit error flag keeps the span.
    assert_eq!(
        decide(
            &sampler,
            "work",
            &[KeyValue::new("error", true), KeyValue::new("http.response.status_code", 200_i64)],
        ),
        SamplingDecision::RecordAndSample
    );
    // A healthy span still follows the inner sampler: dropped.
    assert_eq!(
        decide(&sampler, "HTTP request", &http_attrs("/api/users", 200)),
        SamplingDecision::Drop
    );
}

#[test]
fn healthy_traffic_follows_the_inner_sampler_ratio() {
    let sampler = ruled(
        vec![Rule::drop_route("/healthz").unwrap(), Rule::keep_errors()],
        Box::new(Sampler::TraceIdRatioBased(0.0)),
    );
    assert_eq!(
        decide(&sampler, "HTTP request", &http_attrs("/api/users", 200)),
        SamplingDecision::Drop
    );
    let sampler = ruled(
        vec![Rule::drop_route("/healthz").unwrap(), Rule::keep_errors()],
        Box::new(Sampler::TraceIdRatioBased(1.0)),
    );
    assert_eq!(
        decide(&sampler, "HTTP request", &http_attrs("/api/users", 200)),
        SamplingDecision::RecordAndSample
    );
}

#[test]
fn slow_spans_are_kept_even_when_the_inner_sampler_drops() {
    // A slow span on a dropped route is exempt from the drop when
    // the keep rule comes first, and is kept whatever the inner
    // sampler says.
    let sampler = ruled(
        vec![
            Rule::keep_slow(Duration::from_millis(100)).unwrap(),
            Rule::drop_route("/healthz").unwrap(),
        ],
        Box::new(Sampler::AlwaysOn),
    );
    let slow = vec![
        KeyValue::new("http.route", "/healthz".to_string()),
        KeyValue::new("http.response.status_code", 200_i64),
        KeyValue::new("duration_ms", 250_i64),
    ];
    assert_eq!(decide(&sampler, "HTTP request", &slow), SamplingDecision::RecordAndSample);
    // A fast span on the same route is still dropped.
    let fast = vec![
        KeyValue::new("http.route", "/healthz".to_string()),
        KeyValue::new("http.response.status_code", 200_i64),
        KeyValue::new("duration_ms", 10_i64),
    ];
    assert_eq!(decide(&sampler, "HTTP request", &fast), SamplingDecision::Drop);
    // A span with no duration attribute never matches the slow rule.
    assert_eq!(
        decide(&sampler, "HTTP request", &http_attrs("/healthz", 200)),
        SamplingDecision::Drop
    );
    // Force-keep is real: with an inner sampler that drops
    // everything, a slow span is still kept.
    let sampler = ruled(
        vec![
            Rule::keep_slow(Duration::from_millis(100)).unwrap(),
            Rule::drop_route("/healthz").unwrap(),
        ],
        Box::new(Sampler::AlwaysOff),
    );
    assert_eq!(decide(&sampler, "HTTP request", &slow), SamplingDecision::RecordAndSample);
    // First match wins: a drop rule before the slow rule drops slow
    // spans on that route too.
    let sampler = ruled(
        vec![
            Rule::drop_route("/healthz").unwrap(),
            Rule::keep_slow(Duration::from_millis(100)).unwrap(),
        ],
        Box::new(Sampler::AlwaysOn),
    );
    assert_eq!(decide(&sampler, "HTTP request", &slow), SamplingDecision::Drop);
}

#[test]
fn slow_span_under_a_one_percent_ratio_is_kept() {
    let sampler = ruled(
        vec![Rule::keep_slow(Duration::from_millis(100)).unwrap()],
        Box::new(Sampler::TraceIdRatioBased(0.01)),
    );
    let slow = vec![
        KeyValue::new("http.route", "/api/users".to_string()),
        KeyValue::new("http.response.status_code", 200_i64),
        KeyValue::new("duration_ms", 250_i64),
    ];
    // A trace id at the top of the range is dropped by a 1% ratio
    // sampler on its own; the matching slow rule keeps it anyway.
    assert_eq!(
        decide_with_id(&sampler, TraceId::from(u128::MAX), "HTTP request", &slow),
        SamplingDecision::RecordAndSample
    );
    let bare = Sampler::TraceIdRatioBased(0.01);
    assert_eq!(
        decide_with_id(&bare, TraceId::from(u128::MAX), "HTTP request", &slow),
        SamplingDecision::Drop
    );
}

#[test]
fn status_range_keep_forces_keep_even_when_the_inner_sampler_drops() {
    let sampler =
        ruled(vec![Rule::keep_status_range(200, 299).unwrap()], Box::new(Sampler::AlwaysOff));
    assert_eq!(
        decide(&sampler, "HTTP request", &http_attrs("/api/users", 200)),
        SamplingDecision::RecordAndSample
    );
    // A status outside the range does not match and follows the
    // inner sampler: dropped.
    assert_eq!(
        decide(&sampler, "HTTP request", &http_attrs("/api/users", 404)),
        SamplingDecision::Drop
    );
    // The same keep holds under a 1% ratio for a trace id the ratio
    // sampler drops on its own.
    let sampler = ruled(
        vec![Rule::keep_status_range(200, 299).unwrap()],
        Box::new(Sampler::TraceIdRatioBased(0.01)),
    );
    assert_eq!(
        decide_with_id(
            &sampler,
            TraceId::from(u128::MAX),
            "HTTP request",
            &http_attrs("/api/users", 200)
        ),
        SamplingDecision::RecordAndSample
    );
    // Ordering still holds: a keep rule before a drop rule exempts
    // matching spans from the drop.
    let sampler = ruled(
        vec![Rule::keep_status_range(200, 299).unwrap(), Rule::drop_route("/api/users").unwrap()],
        Box::new(Sampler::AlwaysOff),
    );
    assert_eq!(
        decide(&sampler, "HTTP request", &http_attrs("/api/users", 200)),
        SamplingDecision::RecordAndSample
    );
    // And a drop rule before the keep rule still drops.
    let sampler = ruled(
        vec![Rule::drop_route("/api/users").unwrap(), Rule::keep_status_range(200, 299).unwrap()],
        Box::new(Sampler::AlwaysOn),
    );
    assert_eq!(
        decide(&sampler, "HTTP request", &http_attrs("/api/users", 200)),
        SamplingDecision::Drop
    );
}

#[test]
fn drop_status_range_drops_even_when_inner_samples() {
    let sampler =
        ruled(vec![Rule::drop_status_range(400, 499).unwrap()], Box::new(Sampler::AlwaysOn));
    assert_eq!(
        decide(&sampler, "HTTP request", &http_attrs("/api/users", 404)),
        SamplingDecision::Drop
    );
    assert_eq!(
        decide(&sampler, "HTTP request", &http_attrs("/api/users", 200)),
        SamplingDecision::RecordAndSample
    );
}

#[test]
#[cfg(feature = "traces")]
fn rules_compose_with_parent_based_inner() {
    use crate::config::{ParentBased, Sampling};

    // A parent-based inner sampler, wrapped in rules: build it
    // through the tracing translation so the composition is the
    // real one init uses.
    let tracing = crate::config::TracingConfig::builder()
        .sampling(Sampling::ParentBased(ParentBased::default()))
        .sampling_rules(
            SamplingRules::new(vec![Rule::drop_route("/healthz").unwrap(), Rule::keep_errors()])
                .unwrap(),
        )
        .build();
    let sampler = crate::tracing::sampler_from(&tracing).expect("test rules must be valid");
    // A healthy root span follows the parent-based inner sampler.
    assert_eq!(
        decide(&*sampler, "HTTP request", &http_attrs("/api/users", 200)),
        SamplingDecision::RecordAndSample
    );
    // A dropped route is dropped even for a root span.
    assert_eq!(
        decide(&*sampler, "HTTP request", &http_attrs("/healthz", 200)),
        SamplingDecision::Drop
    );
    // An error span is kept even under an unsampled parent, which
    // the parent-based inner sampler would drop.
    assert_eq!(
        decide_with_parent(&*sampler, false, &http_attrs("/api/users", 500)),
        SamplingDecision::RecordAndSample
    );
    // A healthy span under an unsampled parent follows the inner
    // sampler: dropped.
    assert_eq!(
        decide_with_parent(&*sampler, false, &http_attrs("/api/users", 200)),
        SamplingDecision::Drop
    );
}

#[test]
fn empty_rules_defer_entirely_to_the_inner_sampler() {
    let rules = SamplingRules::default();
    assert!(rules.is_empty());
    let sampler = rules.wrap(Box::new(Sampler::AlwaysOff));
    assert_eq!(
        decide(&*sampler, "HTTP request", &http_attrs("/api/users", 200)),
        SamplingDecision::Drop
    );
    let sampler = rules.wrap(Box::new(Sampler::AlwaysOn));
    assert_eq!(
        decide(&*sampler, "HTTP request", &http_attrs("/api/users", 200)),
        SamplingDecision::RecordAndSample
    );
}

#[test]
fn invalid_rules_fail_with_a_typed_error() {
    assert!(Rule::drop_route("").is_err());
    assert!(Rule::drop_route("   ").is_err());
    assert!(Rule::drop_route("healthz").is_err());
    assert!(Rule::drop_status_range(500, 400).is_err());
    assert!(Rule::drop_status_range(99, 200).is_err());
    assert!(Rule::drop_status_range(200, 600).is_err());
    assert!(Rule::keep_status_range(600, 700).is_err());
    assert!(Rule::keep_slow(Duration::ZERO).is_err());
    // A hand-built invalid rule is caught by the set constructor.
    assert!(SamplingRules::new(vec![Rule::DropRoute(String::new())]).is_err());
    assert!(SamplingRules::new(vec![Rule::DropStatusRange { min: 500, max: 400 }]).is_err());
    // The error names the field.
    let err = Rule::drop_route("").unwrap_err();
    assert!(
        matches!(err, Error::InvalidConfig { variable, .. } if variable == "tracing.sampling_rules")
    );
}

#[test]
fn valid_rules_build() {
    let rules = SamplingRules::new(vec![
        Rule::drop_route("/healthz").unwrap(),
        Rule::drop_status_range(400, 499).unwrap(),
        Rule::keep_status_range(200, 299).unwrap(),
        Rule::keep_errors(),
        Rule::keep_slow(Duration::from_millis(1)).unwrap(),
    ])
    .unwrap();
    assert_eq!(rules.rules().len(), 5);
}
