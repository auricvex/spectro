//! Per-identity abuse controls for the OTLP relay.
//!
//! The relay owns the policy ([`Limits`]); the store owns only the
//! counters. Limits are on by default and can be tuned, not turned off:
//! the builder rejects a zero value in any field.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use async_trait::async_trait;

/// Per-identity abuse controls. All fields are enforced; there is no
/// unlimited mode — a host that wants effectively no limits must set
/// very large numbers explicitly, and owns that risk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    /// Maximum request body, bytes. Default 1 MiB (`1_048_576`).
    pub max_body_bytes: usize,
    /// Maximum spans in one `/v1/traces` request. Default `2_000`.
    /// Over the cap: 429.
    pub max_spans_per_request: usize,
    /// Maximum log records in one `/v1/logs` request. Default `2_000`.
    /// Over the cap: 429.
    pub max_logs_per_request: usize,
    /// Sustained requests per minute per identity. Default 60.
    pub max_requests_per_minute: u32,
    /// Burst capacity of the per-identity token bucket. Default 120.
    pub max_burst_requests: u32,
    /// Maximum bytes accepted per identity per rolling 24 h window.
    /// Default 10 MiB (`10_485_760`).
    pub max_bytes_per_day: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_body_bytes: 1_048_576,
            max_spans_per_request: 2_000,
            max_logs_per_request: 2_000,
            max_requests_per_minute: 60,
            max_burst_requests: 120,
            max_bytes_per_day: 10_485_760,
        }
    }
}

/// Per-identity rate-limit state.
///
/// The relay owns the policy ([`Limits`]); the store owns only the
/// counters. The trait is one method so a custom store is trivial to
/// write; it is `#[async_trait]` so a future shared store (Redis) is
/// possible without changing the trait.
#[async_trait]
pub trait LimitStore: Send + Sync + std::fmt::Debug {
    /// Atomically checks the per-identity token bucket
    /// (`max_requests_per_minute` / `max_burst_requests`) and the
    /// rolling-24 h byte budget (`max_bytes_per_day`) for a request of
    /// `bytes` bytes, recording the request when allowed. Returns
    /// `true` when the request is within `limits`. Called once per
    /// request, after auth, before decode. The `identity`
    /// key is the authenticated `device_id`.
    async fn allow(&self, identity: &str, limits: &Limits, bytes: usize) -> bool;
}

/// One identity's token bucket plus its rolling-24 h byte budget.
#[derive(Debug)]
struct Bucket {
    /// Tokens currently available in the burst bucket.
    tokens: f64,
    /// When the token bucket was last refilled.
    last_refill: Instant,
    /// Bytes accepted in the current rolling 24 h window.
    bytes_used: u64,
    /// Start of the current rolling 24 h window.
    window_start: Instant,
    /// Last time this bucket was touched, for pruning.
    last_seen: Instant,
}

impl Bucket {
    /// Creates a full bucket at `now`.
    fn new(now: Instant, burst: u32) -> Self {
        Self {
            tokens: f64::from(burst),
            last_refill: now,
            bytes_used: 0,
            window_start: now,
            last_seen: now,
        }
    }

    /// Checks the bucket at `now`, consuming one token and `bytes` of
    /// the daily budget when allowed. A refused request consumes nothing.
    fn allow(&mut self, limits: &Limits, bytes: usize, now: Instant) -> bool {
        self.last_seen = now;
        let elapsed = now.checked_duration_since(self.last_refill).unwrap_or(Duration::ZERO);
        let refill = elapsed.as_secs_f64() * f64::from(limits.max_requests_per_minute) / 60.0;
        self.tokens = (self.tokens + refill).min(f64::from(limits.max_burst_requests));
        self.last_refill = now;
        if now.checked_duration_since(self.window_start).unwrap_or(Duration::ZERO)
            >= Duration::from_secs(24 * 60 * 60)
        {
            self.bytes_used = 0;
            self.window_start = now;
        }
        let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
        if self.tokens < 1.0 || self.bytes_used.saturating_add(bytes) > limits.max_bytes_per_day {
            return false;
        }
        self.tokens -= 1.0;
        self.bytes_used = self.bytes_used.saturating_add(bytes);
        true
    }
}

/// The default store: `Mutex<HashMap<String, Bucket>>` in memory.
///
/// Correct for a single-process host. With several instances, each
/// enforces its own budget — still safe, just per-instance rather than
/// global.
/// Entries untouched for over 25 h are pruned when the map grows past
/// `10_000` entries, so the map cannot grow without bound.
#[derive(Debug, Default)]
pub struct InMemoryLimitStore {
    /// Per-identity buckets, keyed by authenticated `device_id`.
    buckets: Mutex<HashMap<String, Bucket>>,
}

impl InMemoryLimitStore {
    /// Creates an empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Checks the limits for `identity` at `now`, for tests.
    ///
    /// Production callers use [`LimitStore::allow`], which passes
    /// [`Instant::now`]; tests pass an explicit clock so refill and
    /// window rollover can be exercised without sleeping.
    pub(crate) fn allow_at(
        &self,
        identity: &str,
        limits: &Limits,
        bytes: usize,
        now: Instant,
    ) -> bool {
        let Ok(mut buckets) = self.buckets.lock() else {
            // A poisoned mutex means a previous holder panicked; fail
            // closed rather than serving unlimited requests.
            return false;
        };
        if buckets.len() > 10_000 {
            buckets.retain(|_, bucket| {
                now.checked_duration_since(bucket.last_seen).unwrap_or(Duration::ZERO)
                    <= Duration::from_secs(25 * 60 * 60)
            });
        }
        buckets
            .entry(identity.to_owned())
            .or_insert_with(|| Bucket::new(now, limits.max_burst_requests))
            .allow(limits, bytes, now)
    }
}

#[async_trait]
impl LimitStore for InMemoryLimitStore {
    async fn allow(&self, identity: &str, limits: &Limits, bytes: usize) -> bool {
        self.allow_at(identity, limits, bytes, Instant::now())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits_for_burst() -> Limits {
        Limits { max_bytes_per_day: u64::MAX, ..Limits::default() }
    }

    #[test]
    fn burst_refuses_the_121st_request_and_refills() {
        let store = InMemoryLimitStore::new();
        let limits = limits_for_burst();
        let start = Instant::now();
        for _ in 0..120 {
            assert!(store.allow_at("device-1", &limits, 0, start));
        }
        assert!(!store.allow_at("device-1", &limits, 0, start));
        // One minute later the sustained rate has refilled 60 tokens.
        let later = start + Duration::from_secs(60);
        assert!(store.allow_at("device-1", &limits, 0, later));
        // A second identity has its own full bucket.
        assert!(store.allow_at("device-2", &limits, 0, start));
    }

    #[test]
    fn daily_budget_refuses_past_the_cap_and_resets_after_a_day() {
        let store = InMemoryLimitStore::new();
        let limits = Limits { max_bytes_per_day: 100, ..limits_for_burst() };
        let start = Instant::now();
        assert!(store.allow_at("device-1", &limits, 60, start));
        assert!(!store.allow_at("device-1", &limits, 60, start));
        assert!(store.allow_at("device-1", &limits, 40, start));
        assert!(!store.allow_at("device-1", &limits, 1, start));
        // Past the 24 h window the budget starts over.
        let next_day = start + Duration::from_secs(25 * 60 * 60);
        assert!(store.allow_at("device-1", &limits, 60, next_day));
    }

    #[test]
    fn stale_entries_are_pruned_past_ten_thousand() {
        let store = InMemoryLimitStore::new();
        let limits = limits_for_burst();
        let start = Instant::now();
        for n in 0..10_001 {
            assert!(store.allow_at(&format!("device-{n}"), &limits, 0, start));
        }
        let later = start + Duration::from_secs(26 * 60 * 60);
        assert!(store.allow_at("device-new", &limits, 0, later));
        let buckets = store.buckets.lock().expect("test lock");
        assert_eq!(buckets.len(), 1);
    }
}
