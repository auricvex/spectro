//! The relay builder: required authenticator and upstream, optional
//! limits, limit store, redactor, and sampling rules.
//!
//! The authenticator and the upstream exporter are required: `build()`
//! fails without them, because the relay never runs unauthenticated
//! and never runs without somewhere to forward to. Limits, the limit
//! store, the redactor, and the sampling rules are optional and take
//! the spec defaults when unset.

use std::sync::Arc;

use super::auth::Authenticator;
use super::limits::{InMemoryLimitStore, LimitStore, Limits};
use super::service::{RelayService, Shared};
use super::stats::Counters;
use super::upstream::UpstreamClient;
use crate::error::{Error, Result};
use crate::redaction::{BuiltInRedactor, Redactor};
use crate::{Exporter, SamplingRules};

/// Builds a [`RelayService`].
///
/// The authenticator and the upstream exporter are required; limits,
/// the limit store, the redactor, and the sampling rules are optional
/// and take the spec defaults.
#[derive(Debug, Default)]
pub struct RelayBuilder {
    /// The host's authenticator. Required.
    authenticator: Option<Arc<dyn Authenticator>>,
    /// The upstream exporter (endpoint, credentials, TLS, retry,
    /// compression). Required.
    upstream: Option<Exporter>,
    /// Per-identity abuse controls. Default: [`Limits::default()`].
    limits: Limits,
    /// Per-identity rate-limit state. Default: [`InMemoryLimitStore`].
    limit_store: Option<Arc<dyn LimitStore>>,
    /// The redactor applied to relayed batches. Default:
    /// [`BuiltInRedactor::default()`] (Standard mode).
    redactor: Option<Arc<dyn Redactor>>,
    /// Sampling rules applied post-hoc to relayed spans. Default: none
    /// (forward everything that passes the limits).
    sampling_rules: Option<SamplingRules>,
}

impl RelayBuilder {
    /// Creates a builder with the spec defaults.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the authenticator. **Required**: `build()` returns
    /// `Err(Error::invalid_config("relay.authenticator", ...))` when it
    /// is missing — the relay never runs without authentication.
    #[must_use]
    pub fn authenticator(mut self, authenticator: Arc<dyn Authenticator>) -> Self {
        self.authenticator = Some(authenticator);
        self
    }

    /// Sets the upstream as a spectro [`Exporter`] (endpoint +
    /// credentials + TLS + retry + compression). **Required**:
    /// `build()` returns `Err(Error::invalid_config(
    /// "relay.upstream.endpoint", ...))` when no endpoint is set. The
    /// protocol must be `HttpProtobuf`; `Grpc` or `HttpJson` is
    /// `Err(Error::invalid_config("relay.upstream.protocol", ...))`.
    #[must_use]
    pub fn upstream(mut self, exporter: Exporter) -> Self {
        self.upstream = Some(exporter);
        self
    }

    /// Overrides the limits. Default: [`Limits::default()`].
    #[must_use]
    pub fn limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// Overrides the limit store. Default: [`InMemoryLimitStore`].
    #[must_use]
    pub fn limit_store(mut self, store: Arc<dyn LimitStore>) -> Self {
        self.limit_store = Some(store);
        self
    }

    /// Overrides the redactor. Default: [`BuiltInRedactor::default()`]
    /// (Standard mode). The same redactor the host's own telemetry uses
    /// can be passed here for consistent rules.
    #[must_use]
    pub fn redactor(mut self, redactor: Arc<dyn Redactor>) -> Self {
        self.redactor = Some(redactor);
        self
    }

    /// Sampling rules applied post-hoc to relayed spans. Default: none
    /// (forward everything that passes the limits).
    #[must_use]
    pub fn sampling_rules(mut self, rules: SamplingRules) -> Self {
        self.sampling_rules = Some(rules);
        self
    }

    /// Builds the service, including the upstream async reqwest client
    /// (TLS loaded from the `Exporter`'s `TlsConfig`, same validation
    /// as `transport::build_http_client`: TLS with a non-`https://`
    /// endpoint and a malformed CA/identity PEM fail here). No Tokio
    /// runtime is needed at build time; one is required at request
    /// time, which any axum server provides.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidConfig`] naming `"relay.authenticator"`
    /// when no authenticator was set, `"relay.upstream.endpoint"` when
    /// no upstream exporter or endpoint was set, `"relay.limits.*"`.
    /// when a limit is zero, or `"relay.upstream.protocol"` when the
    /// upstream protocol is not `HttpProtobuf`; returns
    /// [`Error::ExporterBuild`] when the upstream HTTP client could not
    /// be built (malformed CA or identity PEM).
    pub fn build(self) -> Result<RelayService> {
        let authenticator = self.authenticator.ok_or_else(|| {
            Error::invalid_config(
                "relay.authenticator",
                "an authenticator is required; the relay never runs without authentication",
            )
        })?;
        let exporter = self.upstream.ok_or_else(|| {
            Error::invalid_config(
                "relay.upstream.endpoint",
                "the relay needs an upstream exporter; set one with .upstream(...)",
            )
        })?;
        check_limits(&self.limits)?;
        let upstream = UpstreamClient::new(&exporter)?;
        Ok(RelayService::from_shared(Shared {
            authenticator,
            upstream,
            limits: self.limits,
            limit_store: self.limit_store.unwrap_or_else(|| Arc::new(InMemoryLimitStore::new())),
            redactor: self.redactor.unwrap_or_else(|| Arc::new(BuiltInRedactor::default())),
            sampling: self.sampling_rules,
            counters: Counters::new(),
        }))
    }
}

/// Rejects a zero value in any limit field: limits can be tuned, not
/// turned off. Each failure names its field.
fn check_limits(limits: &Limits) -> Result<()> {
    if limits.max_body_bytes == 0 {
        return Err(Error::invalid_config(
            "relay.limits.max_body_bytes",
            "max_body_bytes must be greater than zero",
        ));
    }
    if limits.max_spans_per_request == 0 {
        return Err(Error::invalid_config(
            "relay.limits.max_spans_per_request",
            "max_spans_per_request must be greater than zero",
        ));
    }
    if limits.max_logs_per_request == 0 {
        return Err(Error::invalid_config(
            "relay.limits.max_logs_per_request",
            "max_logs_per_request must be greater than zero",
        ));
    }
    if limits.max_requests_per_minute == 0 {
        return Err(Error::invalid_config(
            "relay.limits.max_requests_per_minute",
            "max_requests_per_minute must be greater than zero",
        ));
    }
    if limits.max_burst_requests == 0 {
        return Err(Error::invalid_config(
            "relay.limits.max_burst_requests",
            "max_burst_requests must be greater than zero",
        ));
    }
    if limits.max_bytes_per_day == 0 {
        return Err(Error::invalid_config(
            "relay.limits.max_bytes_per_day",
            "max_bytes_per_day must be greater than zero",
        ));
    }
    Ok(())
}
