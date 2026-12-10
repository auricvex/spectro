//! `metrics`-crate recorder bridge.
//!
//! [`MetricsRecorder`] implements the `metrics` crate's `Recorder` by
//! forwarding `counter!`/`gauge!`/`histogram!` calls to OpenTelemetry
//! instruments on a [`Metrics`] handle. Install it globally with
//! [`Metrics::install_metrics_recorder`], or scope it to one closure
//! with `metrics::with_local_recorder` (handy in tests, where the global
//! recorder can only be installed once per process).
//!
//! Mapping notes:
//! - A `metrics` key's labels become the instrument's fixed attributes:
//!   each registered key gets one bound instrument, so labels are
//!   converted once at registration, never per measurement.
//! - `describe_counter!`/`describe_gauge!`/`describe_histogram!` set
//!   the unit and description, but only when they run *before* the first
//!   `counter!`/`gauge!`/`histogram!` call for that name: OpenTelemetry
//!   instruments are immutable after creation. The unit is the
//!   `metrics::Unit` canonical label (`s` for seconds); the one
//!   non-ASCII label (`μs`) falls back to `microseconds`, which the SDK
//!   accepts.
//! - `Counter::absolute` is implemented as a delta against the highest
//!   value seen, because an OpenTelemetry counter can only increase.
//! - `Gauge::increment`/`decrement` track the current value, because an
//!   OpenTelemetry gauge only records absolute values.
//! - The tracked counter/gauge state is shared per metric key (name plus
//!   labels) across handles: the `metrics` macros cache one handle per
//!   call site, so two call sites for the same key must still agree on
//!   the current value.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use ::metrics::{
    CounterFn, GaugeFn, HistogramFn, Key, KeyName, Metadata, Recorder, SharedString, Unit,
};
use opentelemetry::KeyValue;
use opentelemetry::metrics::{Counter, Gauge, Histogram};

use super::{Bound, Metrics};

/// A `metrics`-crate recorder that forwards to OpenTelemetry instruments.
///
/// Build one with [`MetricsRecorder::new`] and install it globally with
/// [`Metrics::install_metrics_recorder`], or pass it to
/// `metrics::with_local_recorder` to scope it to one closure. The
/// recorder is cheap to clone: it shares the underlying meter provider
/// with the [`Metrics`] handle it was built from.
/// A metric key for the shared counter/gauge state: the name plus the
/// labels, sorted, so two call sites for the same key share one entry.
/// A plain tuple is used instead of `metrics::Key` as the map key to
/// keep clippy's `mutable_key_type` lint quiet (`Key` carries interior
/// mutability that its `Hash` does not depend on).
type SharedKey = (String, Vec<(String, String)>);

/// Remembered unit and description per metric name.
type Descriptions = Arc<Mutex<HashMap<String, (Option<Unit>, SharedString)>>>;

/// Highest value seen per counter key.
type CounterStates = Arc<Mutex<HashMap<SharedKey, Arc<AtomicU64>>>>;

/// Current value per gauge key.
type GaugeStates = Arc<Mutex<HashMap<SharedKey, Arc<Mutex<f64>>>>>;

/// A `metrics`-crate recorder that forwards to OpenTelemetry instruments.
///
/// Build one with [`MetricsRecorder::new`] and install it globally with
/// [`Metrics::install_metrics_recorder`], or pass it to
/// `metrics::with_local_recorder` to scope it to one closure. The
/// recorder is cheap to clone: it shares the underlying meter provider
/// with the [`Metrics`] handle it was built from.
#[derive(Debug, Clone)]
pub struct MetricsRecorder {
    metrics: Metrics,
    descriptions: Descriptions,
    /// Highest value seen per counter key; shared across handles so
    /// `absolute` composes with `increment` from other call sites.
    counters: CounterStates,
    /// Current value per gauge key; shared across handles so relative
    /// updates compose with `set` from other call sites.
    gauges: GaugeStates,
}

impl MetricsRecorder {
    /// Create a recorder forwarding to the given metrics handle.
    #[must_use]
    pub fn new(metrics: &Metrics) -> Self {
        Self {
            metrics: metrics.clone(),
            descriptions: Arc::new(Mutex::new(HashMap::new())),
            counters: Arc::new(Mutex::new(HashMap::new())),
            gauges: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Remember a unit and description for a metric name, from a
    /// `describe_*` call, so the next `register_*` for that name builds
    /// the instrument with them.
    fn remember(&self, name: &str, unit: Option<Unit>, description: SharedString) {
        let mut descriptions = self.descriptions.lock().unwrap_or_else(PoisonError::into_inner);
        descriptions.insert(name.to_string(), (unit, description));
    }

    /// The remembered unit and description for a metric name: the mapped
    /// unit (if any) and the description, or nothing remembered.
    fn described(&self, name: &str) -> (Option<&'static str>, SharedString) {
        let descriptions = self.descriptions.lock().unwrap_or_else(PoisonError::into_inner);
        match descriptions.get(name) {
            Some((unit, description)) => (unit.map(otel_unit), description.clone()),
            None => (None, SharedString::default()),
        }
    }

    /// The shared highest-value tracker for a counter key, creating it
    /// on first use.
    fn counter_state(&self, key: &Key) -> Arc<AtomicU64> {
        let mut counters = self.counters.lock().unwrap_or_else(PoisonError::into_inner);
        counters.entry(shared_key(key)).or_default().clone()
    }

    /// The shared current-value tracker for a gauge key, creating it on
    /// first use.
    fn gauge_state(&self, key: &Key) -> Arc<Mutex<f64>> {
        let mut gauges = self.gauges.lock().unwrap_or_else(PoisonError::into_inner);
        gauges.entry(shared_key(key)).or_default().clone()
    }

    /// Convert a `metrics` key's labels to OpenTelemetry attributes,
    /// once at registration time; the bound handle reuses them for
    /// every measurement. Labels are redacted with the handle's
    /// redactor, so a secret label value never reaches the provider.
    fn key_attributes(&self, key: &Key) -> Vec<KeyValue> {
        let attributes: Vec<KeyValue> = key
            .labels()
            .map(|label| KeyValue::new(label.key().to_string(), label.value().to_string()))
            .collect();
        self.metrics.redacted_attributes(attributes)
    }
}

impl Recorder for MetricsRecorder {
    fn describe_counter(&self, key: KeyName, unit: Option<Unit>, description: SharedString) {
        self.remember(key.as_str(), unit, description);
    }

    fn describe_gauge(&self, key: KeyName, unit: Option<Unit>, description: SharedString) {
        self.remember(key.as_str(), unit, description);
    }

    fn describe_histogram(&self, key: KeyName, unit: Option<Unit>, description: SharedString) {
        self.remember(key.as_str(), unit, description);
    }

    fn register_counter(&self, key: &Key, _metadata: &Metadata<'_>) -> ::metrics::Counter {
        let attributes = self.key_attributes(key);
        let (unit, description) = self.described(key.name());
        let mut builder = self.metrics.meter.u64_counter(key.name().to_string());
        if let Some(unit) = unit {
            builder = builder.with_unit(unit);
        }
        if !description.is_empty() {
            builder = builder.with_description(description);
        }
        let state = self.counter_state(key);
        let handle = CounterHandle::new(Bound::new(builder.build(), attributes), state);
        ::metrics::Counter::from_arc(Arc::new(handle))
    }

    fn register_gauge(&self, key: &Key, _metadata: &Metadata<'_>) -> ::metrics::Gauge {
        let attributes = self.key_attributes(key);
        let (unit, description) = self.described(key.name());
        let mut builder = self.metrics.meter.f64_gauge(key.name().to_string());
        if let Some(unit) = unit {
            builder = builder.with_unit(unit);
        }
        if !description.is_empty() {
            builder = builder.with_description(description);
        }
        let state = self.gauge_state(key);
        let handle = GaugeHandle::new(Bound::new(builder.build(), attributes), state);
        ::metrics::Gauge::from_arc(Arc::new(handle))
    }

    fn register_histogram(&self, key: &Key, _metadata: &Metadata<'_>) -> ::metrics::Histogram {
        let attributes = self.key_attributes(key);
        let (unit, description) = self.described(key.name());
        let mut builder = self.metrics.meter.f64_histogram(key.name().to_string());
        if let Some(unit) = unit {
            builder = builder.with_unit(unit);
        }
        if !description.is_empty() {
            builder = builder.with_description(description);
        }
        let handle = HistogramHandle::new(Bound::new(builder.build(), attributes));
        ::metrics::Histogram::from_arc(Arc::new(handle))
    }
}

/// Map a `metrics` unit to the OpenTelemetry unit string: the canonical
/// label (`s`, `ms`, `%`) when it is ASCII, else the spelled-out name
/// (`microseconds` — the canonical `μs` is not ASCII, which the SDK
/// rejects). `Count` has no canonical label, so it maps to `count`.
fn otel_unit(unit: Unit) -> &'static str {
    let canonical = unit.as_canonical_label();
    if !canonical.is_empty() && canonical.is_ascii() { canonical } else { unit.as_str() }
}

/// The shared-state key for a `metrics` key: its name plus its labels,
/// sorted, so the same key spelled in a different label order still
/// shares one entry.
fn shared_key(key: &Key) -> SharedKey {
    let mut labels: Vec<(String, String)> =
        key.labels().map(|label| (label.key().to_string(), label.value().to_string())).collect();
    labels.sort();
    (key.name().to_string(), labels)
}

/// A `metrics` counter backed by a bound OpenTelemetry counter.
#[derive(Debug)]
struct CounterHandle {
    counter: Bound<Counter<u64>>,
    /// Highest value recorded so far, shared with every other handle for
    /// the same key; `absolute` only adds the delta above it.
    last: Arc<AtomicU64>,
}

impl CounterHandle {
    /// Create a counter handle from a bound counter and its shared state.
    fn new(counter: Bound<Counter<u64>>, last: Arc<AtomicU64>) -> Self {
        Self { counter, last }
    }
}

impl CounterFn for CounterHandle {
    fn increment(&self, value: u64) {
        self.last.fetch_add(value, Ordering::SeqCst);
        self.counter.add(value);
    }

    fn absolute(&self, value: u64) {
        let previous = self.last.fetch_max(value, Ordering::SeqCst);
        if value > previous {
            self.counter.add(value - previous);
        }
    }
}

/// A `metrics` gauge backed by a bound OpenTelemetry gauge.
///
/// An OpenTelemetry gauge only records absolute values, so relative
/// `increment`/`decrement` calls track the current value under a lock;
/// the lock also serializes the update with the record, so a stale
/// value can never overwrite a newer one. The tracked value is shared
/// with every other handle for the same key.
#[derive(Debug)]
struct GaugeHandle {
    gauge: Bound<Gauge<f64>>,
    current: Arc<Mutex<f64>>,
}

impl GaugeHandle {
    /// Create a gauge handle from a bound gauge and its shared state.
    fn new(gauge: Bound<Gauge<f64>>, current: Arc<Mutex<f64>>) -> Self {
        Self { gauge, current }
    }

    /// Apply `update` to the tracked value and record the result.
    fn update(&self, update: impl FnOnce(f64) -> f64) {
        let mut current = self.current.lock().unwrap_or_else(PoisonError::into_inner);
        *current = update(*current);
        self.gauge.record(*current);
    }
}

impl GaugeFn for GaugeHandle {
    fn increment(&self, value: f64) {
        self.update(|current| current + value);
    }

    fn decrement(&self, value: f64) {
        self.update(|current| current - value);
    }

    fn set(&self, value: f64) {
        self.update(|_| value);
    }
}

/// A `metrics` histogram backed by a bound OpenTelemetry histogram.
#[derive(Debug)]
struct HistogramHandle {
    histogram: Bound<Histogram<f64>>,
}

impl HistogramHandle {
    /// Create a histogram handle from a bound histogram.
    fn new(histogram: Bound<Histogram<f64>>) -> Self {
        Self { histogram }
    }
}

impl HistogramFn for HistogramHandle {
    fn record(&self, value: f64) {
        self.histogram.record(value);
    }
}
