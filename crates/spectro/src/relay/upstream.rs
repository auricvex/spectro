//! Async upstream client: POST re-encoded batches to the OTLP/HTTP
//! collector with the exporter's credentials, TLS, compression, and
//! retry policy.
//!
//! Client headers are never forwarded upstream; the headers on every
//! attempt are built from the [`Exporter`]'s [`Credentials`] alone.
//! Upstream response bodies are never logged or returned to the client:
//! a final failure is logged at WARN with the status only.

use std::collections::hash_map::DefaultHasher;
use std::hash::Hasher;
use std::io::Write;
use std::str::FromStr;
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use reqwest::StatusCode;
use reqwest::header::{AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE, RETRY_AFTER};

use super::decode::Signal;
use crate::config::{Compression, Credentials, Exporter, Protocol, RetryPolicy};
use crate::error::{Error, Result};
use crate::transport::{build_async_reqwest_client, check_tls_endpoint, http_endpoint};

/// Maximum duration a server-provided throttle delay (`Retry-After`)
/// may sleep for: any single throttle sleep is capped at 30 s, as in
/// the SDK's retry loop.
const MAX_THROTTLE_SLEEP: Duration = Duration::from_secs(30);

/// What one upstream POST produced, after retries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UpstreamOutcome {
    /// The upstream answered (any status, including 2xx and 4xx).
    Delivered(StatusCode),
    /// No response arrived after retries: a transport failure.
    Failed,
}

/// The async client that forwards re-encoded batches upstream.
///
/// Clone is cheap: the inner reqwest client and the credentials are
/// shared. The `Debug` implementation never prints secret material:
/// [`Credentials`] redacts tokens, passwords, and header values.
#[derive(Debug, Clone)]
pub(crate) struct UpstreamClient {
    /// Async reqwest client with the exporter's TLS settings.
    client: reqwest::Client,
    /// `{endpoint}/v1/traces`, built once.
    traces_url: String,
    /// `{endpoint}/v1/logs`, built once.
    logs_url: String,
    /// Upstream credentials, applied per attempt.
    credentials: Credentials,
    /// Upstream compression; `Some(Gzip)` gzips every body.
    compression: Option<Compression>,
    /// Retry policy; the recommended policy when the exporter sets none.
    retry_policy: RetryPolicy,
}

impl UpstreamClient {
    /// Build the upstream client from an [`Exporter`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidConfig`] naming
    /// `"relay.upstream.protocol"` when the protocol is not
    /// `HttpProtobuf`, naming `"relay.upstream.endpoint"` when no
    /// endpoint is set or it is not a valid URL, or naming the TLS field
    /// when TLS is configured for a non-`https://` endpoint; returns
    /// [`Error::ExporterBuild`] when the HTTP client cannot be built
    /// (malformed CA or identity PEM).
    pub(crate) fn new(exporter: &Exporter) -> Result<Self> {
        if !matches!(exporter.protocol, Protocol::HttpProtobuf) {
            return Err(Error::invalid_config(
                "relay.upstream.protocol",
                "the relay forwards over OTLP/HTTP+protobuf only; configure the upstream exporter with Protocol::HttpProtobuf",
            ));
        }
        let Some(endpoint) = &exporter.endpoint else {
            return Err(Error::invalid_config(
                "relay.upstream.endpoint",
                "the relay needs an upstream endpoint; set one on the upstream exporter",
            ));
        };
        check_tls_endpoint(endpoint, &exporter.tls)?;
        let loaded = exporter.tls.load()?;
        let client = build_async_reqwest_client(exporter.timeout, loaded)?;
        let traces_url = http_endpoint(endpoint, Signal::Traces.as_str());
        let logs_url = http_endpoint(endpoint, Signal::Logs.as_str());
        for url in [&traces_url, &logs_url] {
            reqwest::Url::parse(url).map_err(|_| {
                Error::invalid_config(
                    "relay.upstream.endpoint",
                    format!("upstream endpoint {endpoint:?} is not a valid URL"),
                )
            })?;
        }
        Ok(Self {
            client,
            traces_url,
            logs_url,
            credentials: exporter.credentials.clone(),
            compression: exporter.compression,
            retry_policy: exporter.retry_policy.unwrap_or_default(),
        })
    }

    /// POST a re-encoded batch upstream, retrying under the exporter's
    /// retry policy.
    ///
    /// Returns [`UpstreamOutcome::Delivered`] for any HTTP response
    /// after retries are exhausted or a non-retryable status, and
    /// [`UpstreamOutcome::Failed`] only for transport failure after
    /// retries.
    pub(crate) async fn post(&self, signal: Signal, body: &[u8]) -> UpstreamOutcome {
        let url = match signal {
            Signal::Traces => self.traces_url.as_str(),
            Signal::Logs => self.logs_url.as_str(),
        };
        let Some(payload) = self.compress(body) else {
            return UpstreamOutcome::Failed;
        };
        let policy = self.retry_policy;
        let mut delay = policy.initial_delay;
        let mut attempts = 0_usize;
        loop {
            let outcome = self.attempt(url, &payload).await;
            let throttle = match &outcome {
                AttemptOutcome::Responded(status, retry_after) => {
                    if !is_retryable_status(*status) {
                        return delivered(*status);
                    }
                    if *status == StatusCode::TOO_MANY_REQUESTS
                        || *status == StatusCode::SERVICE_UNAVAILABLE
                    {
                        parse_retry_after(retry_after.as_deref())
                    } else {
                        None
                    }
                }
                AttemptOutcome::Failed => None,
            };
            if attempts >= policy.max_retries {
                return match outcome {
                    AttemptOutcome::Responded(status, _) => delivered(status),
                    AttemptOutcome::Failed => {
                        tracing::warn!("relay upstream request failed after retries: no response");
                        UpstreamOutcome::Failed
                    }
                };
            }
            // A throttle delay seeds the backoff; any single throttle
            // sleep is capped at 30 s.
            let throttled = throttle.map(|throttle| throttle.min(MAX_THROTTLE_SLEEP));
            let base = delay.max(throttled.unwrap_or(Duration::ZERO));
            tokio::time::sleep(base.saturating_add(jitter(policy.max_jitter))).await;
            // The backoff doubles from the seeded delay; when the server
            // asked for more than the configured cap, the cap rises to
            // the 30 s throttle cap instead.
            let cap = if throttled.is_some_and(|throttled| throttled > policy.max_delay) {
                MAX_THROTTLE_SLEEP
            } else {
                policy.max_delay
            };
            delay = base.saturating_mul(2).min(cap);
            attempts += 1;
        }
    }

    /// One upstream attempt: build the request from the exporter's
    /// credentials alone, send it, and report the status with its
    /// `Retry-After` header when the upstream sent one.
    async fn attempt(&self, url: &str, payload: &Bytes) -> AttemptOutcome {
        let mut request = self
            .client
            .post(url)
            .header(CONTENT_TYPE, "application/x-protobuf")
            .body(payload.clone());
        if matches!(self.compression, Some(Compression::Gzip)) {
            request = request.header(CONTENT_ENCODING, "gzip");
        }
        let request = self.apply_credentials(request);
        match request.send().await {
            Ok(response) => {
                let retry_after = response
                    .headers()
                    .get(RETRY_AFTER)
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_string);
                AttemptOutcome::Responded(response.status(), retry_after)
            }
            Err(_) => AttemptOutcome::Failed,
        }
    }

    /// Apply the exporter's credentials to one attempt's request. A
    /// rotating callback is invoked on every attempt; a token or header
    /// value that fails to parse is skipped, never logged, and never
    /// fails the request.
    fn apply_credentials(&self, request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        match &self.credentials {
            Credentials::None => request,
            Credentials::Bearer(token) => bearer(request, token.as_str()),
            Credentials::Basic { username, password } => {
                let encoded =
                    data_encoding::BASE64.encode(format!("{username}:{password}").as_bytes());
                bearer(request, &format!("Basic {encoded}"))
            }
            Credentials::Headers(headers) => {
                let mut request = request;
                for (name, value) in headers {
                    if let (Ok(name), Ok(value)) = (
                        reqwest::header::HeaderName::from_str(name),
                        reqwest::header::HeaderValue::from_str(value),
                    ) {
                        request = request.header(name, value);
                    }
                }
                request
            }
            Credentials::Rotating(callback) => match callback() {
                Some(token) => bearer(request, &format!("Bearer {token}")),
                None => request,
            },
        }
    }

    /// Gzip `body` when the exporter compresses, or return it unchanged.
    /// A gzip failure is logged at WARN (no body bytes) and the request
    /// is not sent.
    fn compress(&self, body: &[u8]) -> Option<Bytes> {
        if !matches!(self.compression, Some(Compression::Gzip)) {
            return Some(Bytes::copy_from_slice(body));
        }
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        if encoder.write_all(body).is_err() {
            tracing::warn!("relay upstream gzip failed");
            return None;
        }
        if let Ok(gzipped) = encoder.finish() {
            Some(Bytes::from(gzipped))
        } else {
            tracing::warn!("relay upstream gzip failed");
            None
        }
    }
}

/// Set the `Authorization` header to `value`, or leave the request
/// unchanged when the value fails to parse as a header value.
fn bearer(request: reqwest::RequestBuilder, value: &str) -> reqwest::RequestBuilder {
    match reqwest::header::HeaderValue::from_str(value) {
        Ok(value) => request.header(AUTHORIZATION, value),
        Err(_) => request,
    }
}

/// What one upstream attempt produced.
#[derive(Debug)]
enum AttemptOutcome {
    /// The upstream answered with this status; the string is its
    /// `Retry-After` header when it sent one.
    Responded(StatusCode, Option<String>),
    /// No response arrived: a transport failure.
    Failed,
}

/// Whether an upstream HTTP status is retried: 429 and 503 (throttled),
/// 502 and 504, and transport errors. 401 and every other 4xx are never
/// retried.
fn is_retryable_status(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::TOO_MANY_REQUESTS
            | StatusCode::SERVICE_UNAVAILABLE
            | StatusCode::BAD_GATEWAY
            | StatusCode::GATEWAY_TIMEOUT
    )
}

/// Log a final non-2xx upstream status at WARN (status only, never a
/// body) and report it as delivered.
fn delivered(status: StatusCode) -> UpstreamOutcome {
    if !status.is_success() {
        tracing::warn!(status = status.as_u16(), "relay upstream request failed");
    }
    UpstreamOutcome::Delivered(status)
}

/// Parse a `Retry-After` value: delay seconds, or an HTTP date
/// (IMF-fixdate) as the delay until that date. Returns `None` when the
/// value parses as neither, or the date is in the past.
fn parse_retry_after(value: Option<&str>) -> Option<Duration> {
    let value = value?.trim();
    if let Ok(seconds) = value.parse::<u64>() {
        return Some(Duration::from_secs(seconds));
    }
    let target = parse_http_date(value)?;
    target.duration_since(SystemTime::now()).ok()
}

/// Parse an IMF-fixdate (`Fri, 31 Dec 1999 23:59:59 GMT`) to a
/// `SystemTime`, or `None` when the value is not one. The weekday is
/// not validated — only the date and time fields matter for the delay.
fn parse_http_date(value: &str) -> Option<SystemTime> {
    let (weekday, rest) = value.split_once(", ")?;
    if weekday.len() != 3 {
        return None;
    }
    let mut parts = rest.split(' ');
    let day: u32 = parts.next()?.parse().ok()?;
    let month = match parts.next()? {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year: i64 = parts.next()?.parse().ok()?;
    let time = parts.next()?;
    if parts.next()? != "GMT" || parts.next().is_some() {
        return None;
    }
    let mut time_parts = time.split(':');
    let hour: u32 = time_parts.next()?.parse().ok()?;
    let minute: u32 = time_parts.next()?.parse().ok()?;
    let second: u32 = time_parts.next()?.parse().ok()?;
    if time_parts.next().is_some()
        || day == 0
        || day > 31
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let days = days_from_civil(year, month, day);
    let seconds =
        days * 86_400 + i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second);
    SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(u64::try_from(seconds).ok()?))
}

/// Days from 1970-01-01 to the given civil date (Howard Hinnant's
/// algorithm), so an HTTP date can be compared to `now` without a date
/// crate.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = year - era * 400;
    let mp = (i64::from(month) + 9) % 12;
    let doy = (153 * mp + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Jitter up to `max_jitter`, derived from the wall clock like the SDK's
/// retry loop does: the SDK hashes `SystemTime` nanos with
/// `DefaultHasher` because no random crate is in the lock for this path,
/// and the relay follows it rather than adding a dependency.
fn jitter(max_jitter: Duration) -> Duration {
    if max_jitter.is_zero() {
        return Duration::ZERO;
    }
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.subsec_nanos());
    let mut hasher = DefaultHasher::new();
    hasher.write_u32(nanos);
    let max_jitter_ms =
        u64::try_from(max_jitter.as_millis().min(u128::from(u64::MAX))).unwrap_or(u64::MAX);
    let jitter_ms = if max_jitter_ms == u64::MAX {
        hasher.finish()
    } else {
        hasher.finish() % (max_jitter_ms + 1)
    };
    Duration::from_millis(jitter_ms)
}

#[cfg(test)]
#[path = "upstream_tests.rs"]
mod tests;
