//! Unit tests for the metrics handle: instruments, views, bound handles,
//! and the `metrics`-crate bridge, asserting on exported values through
//! the SDK's in-memory exporter.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use opentelemetry::KeyValue;
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::metrics::data::{
    AggregatedMetrics, Metric, MetricData, ResourceMetrics, ScopeMetrics,
};
use opentelemetry_sdk::metrics::{
    Aggregation, InMemoryMetricExporter, InMemoryMetricExporterBuilder, InstrumentKind,
};

use super::{Bound, Metrics, MetricsRecorder};
use crate::config::MetricsConfig;
use crate::config::signals::View;

/// Build a [`Metrics`] handle backed by an in-memory exporter, using the
/// given metrics config (views and cardinality limit included).
fn test_metrics(config: &MetricsConfig) -> (Metrics, InMemoryMetricExporter) {
    let exporter = InMemoryMetricExporterBuilder::new().build();
    let provider = super::provider::provider_builder(Resource::builder().build(), config)
        .expect("test provider builds")
        .with_periodic_exporter(exporter.clone())
        .build();
    (Metrics::from_provider(provider, crate::redaction::default_redactor()), exporter)
}

/// Flush and return everything the exporter collected.
fn collect(metrics: &Metrics, exporter: &InMemoryMetricExporter) -> Vec<ResourceMetrics> {
    metrics.flush().expect("flush succeeds");
    exporter.get_finished_metrics().expect("exporter returns metrics")
}

/// Find one exported metric by name.
fn find_metric<'a>(collected: &'a [ResourceMetrics], name: &str) -> Option<&'a Metric> {
    collected
        .iter()
        .flat_map(ResourceMetrics::scope_metrics)
        .flat_map(ScopeMetrics::metrics)
        .find(|metric| metric.name() == name)
}

/// The SDK stores attribute sets key-sorted, so exported points arrive in
/// key order, not insertion order. Collect in that canonical order so
/// assertions compare like with like.
fn sorted<'a>(attrs: impl Iterator<Item = &'a KeyValue>) -> Vec<KeyValue> {
    let mut attrs: Vec<KeyValue> = attrs.cloned().collect();
    attrs.sort_by(|a, b| a.key.as_str().cmp(b.key.as_str()));
    attrs
}

/// The `u64` sum data points of a metric, as (attributes, value) pairs.
fn u64_sum_points(metric: &Metric) -> Vec<(Vec<KeyValue>, u64)> {
    let AggregatedMetrics::U64(MetricData::Sum(sum)) = metric.data() else {
        panic!("expected u64 sum data for {}", metric.name());
    };
    sum.data_points().map(|point| (sorted(point.attributes()), point.value())).collect()
}

/// The `u64` gauge data points of a metric, as (attributes, value) pairs.
fn u64_gauge_points(metric: &Metric) -> Vec<(Vec<KeyValue>, u64)> {
    let AggregatedMetrics::U64(MetricData::Gauge(gauge)) = metric.data() else {
        panic!("expected u64 gauge data for {}", metric.name());
    };
    gauge.data_points().map(|point| (sorted(point.attributes()), point.value())).collect()
}

/// The `i64` sum data points of a metric, as (attributes, value) pairs.
fn i64_sum_points(metric: &Metric) -> Vec<(Vec<KeyValue>, i64)> {
    let AggregatedMetrics::I64(MetricData::Sum(sum)) = metric.data() else {
        panic!("expected i64 sum data for {}", metric.name());
    };
    sum.data_points().map(|point| (sorted(point.attributes()), point.value())).collect()
}

/// The `f64` gauge data points of a metric, as (attributes, value) pairs.
fn f64_gauge_points(metric: &Metric) -> Vec<(Vec<KeyValue>, f64)> {
    let AggregatedMetrics::F64(MetricData::Gauge(gauge)) = metric.data() else {
        panic!("expected f64 gauge data for {}", metric.name());
    };
    gauge.data_points().map(|point| (sorted(point.attributes()), point.value())).collect()
}

/// The `f64` histogram data points of a metric, as (attributes, count, sum).
fn f64_histogram_points(metric: &Metric) -> Vec<(Vec<KeyValue>, u64, f64)> {
    let AggregatedMetrics::F64(MetricData::Histogram(histogram)) = metric.data() else {
        panic!("expected f64 histogram data for {}", metric.name());
    };
    histogram
        .data_points()
        .map(|point| (sorted(point.attributes()), point.count(), point.sum()))
        .collect()
}

/// Whether any point carries the SDK's overflow marker attribute.
fn has_overflow(points: &[(Vec<KeyValue>, u64)]) -> bool {
    let overflow = KeyValue::new("otel.metric.overflow", true);
    points.iter().any(|(attributes, _)| attributes.contains(&overflow))
}

#[test]
fn config_builder_stores_views_and_limit() {
    let config = MetricsConfig::builder()
        .cardinality_limit(500)
        .view(
            View::new().name("http_requests").kind(InstrumentKind::Counter).cardinality_limit(100),
        )
        .view(View::new().rename("renamed").attribute_keys(&["route", "method"]))
        .build();
    assert_eq!(config.cardinality_limit, Some(500));
    assert_eq!(config.views.len(), 2);
    let first = config.views.first().expect("first view");
    assert_eq!(first.name.as_deref(), Some("http_requests"));
    assert_eq!(first.kind, Some(InstrumentKind::Counter));
    assert_eq!(first.cardinality_limit, Some(100));
    let second = config.views.get(1).expect("second view");
    assert_eq!(second.rename.as_deref(), Some("renamed"));
    assert_eq!(second.attribute_keys, Some(vec!["route".to_string(), "method".to_string()]));
}

#[test]
fn counter_and_gauge_record_values() {
    let (metrics, exporter) = test_metrics(&MetricsConfig::default());
    let route = [KeyValue::new("route", "/api")];
    metrics.counter("requests_total").add(3, &route);
    metrics.counter("requests_total").add(2, &route);
    metrics.gauge("queue_depth").record(7, &[]);
    let collected = collect(&metrics, &exporter);
    let requests = find_metric(&collected, "requests_total").expect("counter exported");
    assert_eq!(u64_sum_points(requests), vec![(vec![KeyValue::new("route", "/api")], 5)]);
    let queue = find_metric(&collected, "queue_depth").expect("gauge exported");
    assert_eq!(u64_gauge_points(queue), vec![(vec![], 7)]);
}

#[test]
fn histogram_records_count_and_sum() {
    let (metrics, exporter) = test_metrics(&MetricsConfig::default());
    let histogram = metrics.histogram("request_duration");
    histogram.record(0.25, &[]);
    histogram.record(0.5, &[]);
    histogram.record(0.25, &[]);
    let collected = collect(&metrics, &exporter);
    let metric = find_metric(&collected, "request_duration").expect("histogram exported");
    assert_eq!(f64_histogram_points(metric), vec![(vec![], 3, 1.0)]);
}

#[test]
fn observable_instruments_report_on_collect() {
    let (metrics, exporter) = test_metrics(&MetricsConfig::default());
    let source = Arc::new(AtomicU64::new(42));
    let observed = Arc::clone(&source);
    let _counter = metrics.observable_counter("observed_total", move |observer| {
        observer.observe(observed.load(Ordering::SeqCst), &[]);
    });
    let _gauge = metrics.observable_f64_gauge("observed_temperature", |observer| {
        observer.observe(7.5, &[]);
    });
    let _up_down =
        metrics.observable_up_down_counter("observed_delta", |observer| observer.observe(-3, &[]));
    let collected = collect(&metrics, &exporter);
    let counter = find_metric(&collected, "observed_total").expect("observable counter exported");
    assert_eq!(u64_sum_points(counter), vec![(vec![], 42)]);
    let gauge = find_metric(&collected, "observed_temperature").expect("observable gauge exported");
    assert_eq!(f64_gauge_points(gauge), vec![(vec![], 7.5)]);
    let up_down = find_metric(&collected, "observed_delta").expect("observable up-down exported");
    assert_eq!(i64_sum_points(up_down), vec![(vec![], -3)]);
}

#[test]
fn described_instruments_carry_unit_and_description() {
    let (metrics, exporter) = test_metrics(&MetricsConfig::default());
    metrics
        .histogram_builder("request_duration")
        .with_unit("s")
        .with_description("Duration of HTTP server requests")
        .build()
        .record(0.5, &[]);
    metrics
        .counter_builder("requests_total")
        .with_unit("1")
        .with_description("Total requests")
        .build()
        .add(1, &[]);
    let collected = collect(&metrics, &exporter);
    let histogram = find_metric(&collected, "request_duration").expect("histogram exported");
    assert_eq!(histogram.unit(), "s");
    assert_eq!(histogram.description(), "Duration of HTTP server requests");
    let counter = find_metric(&collected, "requests_total").expect("counter exported");
    assert_eq!(counter.unit(), "1");
    assert_eq!(counter.description(), "Total requests");
}

#[test]
fn bound_handles_reuse_fixed_attributes() {
    let (metrics, exporter) = test_metrics(&MetricsConfig::default());
    let attrs = vec![KeyValue::new("route", "/api"), KeyValue::new("method", "GET")];
    let bound = metrics.bound_counter("bound_requests", attrs.clone());
    assert_eq!(bound.attributes(), attrs.as_slice());
    bound.add(1);
    bound.add(2);
    let histogram = metrics.bound_histogram("bound_duration", vec![KeyValue::new("route", "/api")]);
    histogram.record(0.5);
    histogram.record(0.25);
    let described = metrics.counter_builder("bound_described").with_unit("1").build();
    let bound_described = Bound::new(described, vec![KeyValue::new("route", "/api")]);
    bound_described.add(4);
    let collected = collect(&metrics, &exporter);
    let counter = find_metric(&collected, "bound_requests").expect("bound counter exported");
    let expected = vec![KeyValue::new("method", "GET"), KeyValue::new("route", "/api")];
    assert_eq!(u64_sum_points(counter), vec![(expected, 3)]);
    let histogram_metric =
        find_metric(&collected, "bound_duration").expect("bound histogram exported");
    assert_eq!(
        f64_histogram_points(histogram_metric),
        vec![(vec![KeyValue::new("route", "/api")], 2, 0.75)]
    );
    let described_metric =
        find_metric(&collected, "bound_described").expect("bound described counter exported");
    assert_eq!(described_metric.unit(), "1");
    assert_eq!(u64_sum_points(described_metric), vec![(vec![KeyValue::new("route", "/api")], 4)]);
}

#[test]
fn named_meter_instruments_are_scoped() {
    let (metrics, exporter) = test_metrics(&MetricsConfig::default());
    metrics.meter("my_crate").u64_counter("scoped_total").build().add(5, &[]);
    let collected = collect(&metrics, &exporter);
    let metric = find_metric(&collected, "scoped_total").expect("scoped counter exported");
    assert_eq!(u64_sum_points(metric), vec![(vec![], 5)]);
    let scope = collected
        .iter()
        .flat_map(ResourceMetrics::scope_metrics)
        .find(|scope_metrics| scope_metrics.metrics().any(|metric| metric.name() == "scoped_total"))
        .expect("scope present");
    assert_eq!(scope.scope().name(), "my_crate");
}

#[test]
fn view_rename_and_attribute_allowlist() {
    let config = MetricsConfig::builder()
        .view(
            View::new()
                .name("requests_total")
                .rename("requests_renamed")
                .attribute_keys(&["route"]),
        )
        .build();
    let (metrics, exporter) = test_metrics(&config);
    metrics.counter("requests_total").add(
        1,
        &[
            KeyValue::new("route", "/api"),
            KeyValue::new("method", "GET"),
            KeyValue::new("status", "200"),
        ],
    );
    let collected = collect(&metrics, &exporter);
    assert!(find_metric(&collected, "requests_total").is_none());
    let renamed = find_metric(&collected, "requests_renamed").expect("renamed metric exported");
    let points = u64_sum_points(renamed);
    assert_eq!(points.len(), 1);
    let (attributes, value) = points.first().expect("one point");
    assert_eq!(*value, 1);
    assert!(attributes.contains(&KeyValue::new("route", "/api")));
    assert!(!attributes.contains(&KeyValue::new("method", "GET")));
    assert!(!attributes.contains(&KeyValue::new("status", "200")));
}

#[test]
fn view_cardinality_overflow_folds_into_overflow_point() {
    let config = MetricsConfig::builder()
        .view(View::new().name("limited_counter").cardinality_limit(2))
        .build();
    let (metrics, exporter) = test_metrics(&config);
    let counter = metrics.counter("limited_counter");
    counter.add(1, &[KeyValue::new("id", "a")]);
    counter.add(2, &[KeyValue::new("id", "b")]);
    counter.add(4, &[KeyValue::new("id", "c")]);
    counter.add(8, &[KeyValue::new("id", "d")]);
    let collected = collect(&metrics, &exporter);
    let metric = find_metric(&collected, "limited_counter").expect("counter exported");
    let points = u64_sum_points(metric);
    assert_eq!(points.len(), 3);
    let overflow = KeyValue::new("otel.metric.overflow", true);
    let overflow_point =
        points.iter().find(|(attrs, _)| attrs.contains(&overflow)).expect("overflow point present");
    assert_eq!(overflow_point.1, 12);
}

#[test]
fn global_cardinality_limit_applies_without_views() {
    let config = MetricsConfig::builder().cardinality_limit(2).build();
    let (metrics, exporter) = test_metrics(&config);
    let counter = metrics.counter("global_limited");
    counter.add(1, &[KeyValue::new("id", "a")]);
    counter.add(1, &[KeyValue::new("id", "b")]);
    counter.add(1, &[KeyValue::new("id", "c")]);
    let collected = collect(&metrics, &exporter);
    let metric = find_metric(&collected, "global_limited").expect("counter exported");
    let points = u64_sum_points(metric);
    assert_eq!(points.len(), 3);
    assert!(has_overflow(&points));
}

#[test]
fn view_inherits_global_cardinality_limit() {
    let config = MetricsConfig::builder()
        .cardinality_limit(2)
        .view(View::new().name("inherited_limited"))
        .build();
    let (metrics, exporter) = test_metrics(&config);
    let counter = metrics.counter("inherited_limited");
    counter.add(1, &[KeyValue::new("id", "a")]);
    counter.add(1, &[KeyValue::new("id", "b")]);
    counter.add(1, &[KeyValue::new("id", "c")]);
    let collected = collect(&metrics, &exporter);
    let metric = find_metric(&collected, "inherited_limited").expect("counter exported");
    let points = u64_sum_points(metric);
    assert_eq!(points.len(), 3);
    assert!(has_overflow(&points));
}

#[test]
fn view_aggregation_drop_ignores_instrument() {
    let config = MetricsConfig::builder()
        .view(View::new().name("dropped_counter").aggregation(Aggregation::Drop))
        .build();
    let (metrics, exporter) = test_metrics(&config);
    metrics.counter("dropped_counter").add(1, &[]);
    metrics.counter("kept_counter").add(1, &[]);
    let collected = collect(&metrics, &exporter);
    assert!(find_metric(&collected, "dropped_counter").is_none());
    assert!(find_metric(&collected, "kept_counter").is_some());
}

#[test]
fn invalid_view_fails_provider_build() {
    let zero = MetricsConfig::builder().view(View::new().name("bad").cardinality_limit(0)).build();
    let error = super::provider::provider_builder(Resource::builder().build(), &zero)
        .expect_err("zero cardinality limit is rejected");
    assert!(error.to_string().contains("metrics view"));

    let bad_unit = MetricsConfig::builder().view(View::new().name("bad").unit("μs")).build();
    assert!(super::provider::provider_builder(Resource::builder().build(), &bad_unit).is_err());
}

#[test]
fn exemplars_are_empty_on_sdk_033() {
    // SDK 0.33 has no exemplar filter and never attaches exemplars;
    // this pins that behaviour so a future SDK change is noticed.
    let (metrics, exporter) = test_metrics(&MetricsConfig::default());
    metrics.counter("plain_counter").add(1, &[]);
    let collected = collect(&metrics, &exporter);
    let metric = find_metric(&collected, "plain_counter").expect("counter exported");
    let AggregatedMetrics::U64(MetricData::Sum(sum)) = metric.data() else {
        panic!("expected u64 sum data");
    };
    assert!(sum.data_points().all(|point| point.exemplars().next().is_none()));
}

#[test]
fn metrics_recorder_forwards_to_otel() {
    let (metrics, exporter) = test_metrics(&MetricsConfig::default());
    let recorder = MetricsRecorder::new(&metrics);
    ::metrics::with_local_recorder(&recorder, || {
        ::metrics::describe_counter!(
            "bridge_requests",
            ::metrics::Unit::Seconds,
            "Bridge requests"
        );
        ::metrics::counter!("bridge_requests", "route" => "/api").increment(3);
        ::metrics::counter!("bridge_requests", "route" => "/api").absolute(10);
        ::metrics::gauge!("bridge_temperature").set(21.5);
        ::metrics::gauge!("bridge_temperature").increment(0.5);
        ::metrics::histogram!("bridge_latency").record(0.25);
        ::metrics::histogram!("bridge_latency").record(0.75);
    });
    let collected = collect(&metrics, &exporter);
    let requests = find_metric(&collected, "bridge_requests").expect("counter exported");
    assert_eq!(requests.unit(), "s");
    assert_eq!(requests.description(), "Bridge requests");
    assert_eq!(u64_sum_points(requests), vec![(vec![KeyValue::new("route", "/api")], 10)]);
    let temperature = find_metric(&collected, "bridge_temperature").expect("gauge exported");
    assert_eq!(f64_gauge_points(temperature), vec![(vec![], 22.0)]);
    let latency = find_metric(&collected, "bridge_latency").expect("histogram exported");
    assert_eq!(f64_histogram_points(latency), vec![(vec![], 2, 1.0)]);
}
