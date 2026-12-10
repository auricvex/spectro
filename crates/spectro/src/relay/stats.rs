//! Exact counters for the OTLP relay, all measured by the relay itself.
//!
//! Contrast [`crate::diagnostics::Stats`], whose counts come from SDK
//! events and are `None` until reported: every value here is known,
//! never estimated, so the fields are plain `u64`.

use std::sync::atomic::{AtomicU64, Ordering};

/// Exact counters for the relay, all measured by the relay itself.
///
/// Contrast `diagnostics::Stats`, whose counts come from SDK events
/// and are `None` until reported. Plain `u64`: every value here is
/// known, never estimated.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RelayStats {
    /// Requests accepted and forwarded upstream (including empty batches).
    pub requests_accepted: u64,
    /// Requests rejected by authentication (401/403/503).
    pub requests_rejected_auth: u64,
    /// Requests rejected by limits (413/429).
    pub requests_rejected_limits: u64,
    /// Requests rejected as malformed (400/415/404/405).
    pub requests_rejected_malformed: u64,
    /// Spans forwarded upstream.
    pub spans_forwarded: u64,
    /// Spans dropped by sampling rules.
    pub spans_dropped_sampling: u64,
    /// Log records forwarded upstream.
    pub logs_forwarded: u64,
    /// Upstream attempts that failed after retries.
    pub upstream_errors: u64,
    /// Bytes forwarded upstream (re-encoded request bodies).
    pub bytes_forwarded: u64,
}

/// The relay's live counters, behind atomics so the service can update
/// them from request tasks and snapshot them without locking.
///
/// This type is `pub(crate)`: hosts only ever see the [`RelayStats`]
/// snapshot, never the counters themselves.
#[derive(Debug, Default)]
pub(crate) struct Counters {
    /// Requests accepted and forwarded upstream.
    requests_accepted: AtomicU64,
    /// Requests rejected by authentication.
    requests_rejected_auth: AtomicU64,
    /// Requests rejected by limits.
    requests_rejected_limits: AtomicU64,
    /// Requests rejected as malformed.
    requests_rejected_malformed: AtomicU64,
    /// Spans forwarded upstream.
    spans_forwarded: AtomicU64,
    /// Spans dropped by sampling rules.
    spans_dropped_sampling: AtomicU64,
    /// Log records forwarded upstream.
    logs_forwarded: AtomicU64,
    /// Upstream attempts that failed after retries.
    upstream_errors: AtomicU64,
    /// Bytes forwarded upstream.
    bytes_forwarded: AtomicU64,
}

impl Counters {
    /// Creates counters starting at zero.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Snapshots the counters into the public [`RelayStats`] struct.
    pub(crate) fn snapshot(&self) -> RelayStats {
        RelayStats {
            requests_accepted: self.requests_accepted.load(Ordering::Relaxed),
            requests_rejected_auth: self.requests_rejected_auth.load(Ordering::Relaxed),
            requests_rejected_limits: self.requests_rejected_limits.load(Ordering::Relaxed),
            requests_rejected_malformed: self.requests_rejected_malformed.load(Ordering::Relaxed),
            spans_forwarded: self.spans_forwarded.load(Ordering::Relaxed),
            spans_dropped_sampling: self.spans_dropped_sampling.load(Ordering::Relaxed),
            logs_forwarded: self.logs_forwarded.load(Ordering::Relaxed),
            upstream_errors: self.upstream_errors.load(Ordering::Relaxed),
            bytes_forwarded: self.bytes_forwarded.load(Ordering::Relaxed),
        }
    }

    /// Records one request accepted and forwarded upstream.
    pub(crate) fn inc_accepted(&self) {
        self.requests_accepted.fetch_add(1, Ordering::Relaxed);
    }

    /// Records one request rejected by authentication.
    pub(crate) fn inc_rejected_auth(&self) {
        self.requests_rejected_auth.fetch_add(1, Ordering::Relaxed);
    }

    /// Records one request rejected by limits.
    pub(crate) fn inc_rejected_limits(&self) {
        self.requests_rejected_limits.fetch_add(1, Ordering::Relaxed);
    }

    /// Records one request rejected as malformed.
    pub(crate) fn inc_rejected_malformed(&self) {
        self.requests_rejected_malformed.fetch_add(1, Ordering::Relaxed);
    }

    /// Adds `count` spans forwarded upstream.
    pub(crate) fn add_spans_forwarded(&self, count: u64) {
        self.spans_forwarded.fetch_add(count, Ordering::Relaxed);
    }

    /// Adds `count` spans dropped by sampling rules.
    pub(crate) fn add_spans_dropped_sampling(&self, count: u64) {
        self.spans_dropped_sampling.fetch_add(count, Ordering::Relaxed);
    }

    /// Adds `count` log records forwarded upstream.
    pub(crate) fn add_logs_forwarded(&self, count: u64) {
        self.logs_forwarded.fetch_add(count, Ordering::Relaxed);
    }

    /// Records one upstream attempt that failed after retries.
    pub(crate) fn inc_upstream_errors(&self) {
        self.upstream_errors.fetch_add(1, Ordering::Relaxed);
    }

    /// Adds `count` bytes forwarded upstream.
    pub(crate) fn add_bytes_forwarded(&self, count: u64) {
        self.bytes_forwarded.fetch_add(count, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_reflects_every_counter() {
        let counters = Counters::new();
        counters.inc_accepted();
        counters.inc_rejected_auth();
        counters.inc_rejected_limits();
        counters.inc_rejected_malformed();
        counters.add_spans_forwarded(3);
        counters.add_spans_dropped_sampling(2);
        counters.add_logs_forwarded(5);
        counters.inc_upstream_errors();
        counters.add_bytes_forwarded(1024);

        assert_eq!(
            counters.snapshot(),
            RelayStats {
                requests_accepted: 1,
                requests_rejected_auth: 1,
                requests_rejected_limits: 1,
                requests_rejected_malformed: 1,
                spans_forwarded: 3,
                spans_dropped_sampling: 2,
                logs_forwarded: 5,
                upstream_errors: 1,
                bytes_forwarded: 1024,
            }
        );
    }
}
