//! OTLP exporter construction.
//!
//! All span, log, and metric exporters are built here with shared
//! credential and TLS handling, so the per-signal modules never duplicate
//! the protocol and authentication logic. The per-signal builders live in
//! [`builders`]; this module holds the shared helpers. The HTTP client
//! wrapper (rotating auth, TLS) lives in [`http_client`]; the tests live
//! in `tests.rs`.
//!
//! This module is only compiled when at least one transport feature is
//! enabled (`otlp-http`, `otlp-grpc`, or `otlp-json`) and at least one
//! signal feature is on: it is only called from the signal modules, and
//! each exporter type only exists when its signal feature enables the
//! matching SDK feature. Without a transport there is nothing to export
//! to, and the signal modules fail fast with a typed error instead of
//! referencing this module.

#[cfg(any(feature = "otlp-http", feature = "otlp-json", feature = "otlp-grpc"))]
mod builders;
#[cfg(any(feature = "otlp-http", feature = "otlp-json", feature = "relay"))]
mod http_client;
#[cfg(test)]
mod tests;

#[cfg(all(
    feature = "logs",
    any(feature = "otlp-http", feature = "otlp-json", feature = "otlp-grpc")
))]
pub(crate) use builders::build_log_exporter;
#[cfg(all(
    feature = "metrics",
    any(feature = "otlp-http", feature = "otlp-json", feature = "otlp-grpc")
))]
pub(crate) use builders::build_metric_exporter;
#[cfg(all(
    feature = "traces",
    any(feature = "otlp-http", feature = "otlp-json", feature = "otlp-grpc")
))]
pub(crate) use builders::build_span_exporter;
#[cfg(feature = "relay")]
pub(crate) use http_client::build_async_reqwest_client;
#[cfg(any(feature = "otlp-http", feature = "otlp-json"))]
pub(crate) use http_client::build_http_client;
// Only the relay imports this through `transport`: the SDK builder
// calls it directly inside `http_client`, so without the relay the
// re-export is unused.
#[cfg(feature = "relay")]
pub(crate) use http_client::check_tls_endpoint;

#[cfg(any(feature = "otlp-http", feature = "otlp-json", feature = "otlp-grpc"))]
use crate::config::RetryPolicy;
#[cfg(any(feature = "otlp-http", feature = "otlp-json", feature = "otlp-grpc"))]
use crate::config::{Compression, Credentials};
#[cfg(feature = "otlp-grpc")]
use crate::config::{TlsConfig, TokenCallback};
#[cfg(feature = "otlp-grpc")]
use crate::error::{Error, Result};

/// Require a running Tokio runtime before building a gRPC exporter.
///
/// tonic's channel spawns on a Tokio runtime at build time, so building
/// one without a runtime panics inside hyper-util. Return a typed error
/// naming the protocol instead, so `init()` never panics on this.
#[cfg(feature = "otlp-grpc")]
fn require_tokio_runtime() -> Result<()> {
    if tokio::runtime::Handle::try_current().is_err() {
        return Err(Error::invalid_config(
            "exporter.protocol",
            "OTLP/gRPC requires a running Tokio runtime; call init() from within a Tokio runtime (for example under #[tokio::main]) or use HTTP+protobuf/JSON",
        ));
    }
    Ok(())
}

/// Append the per-signal OTLP/HTTP path to a generic endpoint.
///
/// The SDK uses the endpoint verbatim, so the `/v1/<signal>` suffix must be
/// added here. A trailing slash on the endpoint is removed first, so the
/// result never contains a double slash.
#[cfg(any(feature = "otlp-http", feature = "otlp-json", feature = "relay"))]
pub(crate) fn http_endpoint(endpoint: &str, signal: &str) -> String {
    format!("{}/v1/{signal}", endpoint.trim_end_matches('/'))
}

/// Apply credentials to an OTLP/HTTP exporter builder as headers.
///
/// Header values are never logged; they are only placed on the request.
/// A rotating callback is not a static header: it is applied per request
/// by the custom HTTP client (see [`http_client`]), so this function
/// leaves it alone.
#[cfg(any(feature = "otlp-http", feature = "otlp-json"))]
fn apply_http_credentials<T>(builder: T, credentials: &Credentials) -> T
where
    T: opentelemetry_otlp::WithHttpConfig,
{
    use std::collections::HashMap;

    match credentials {
        Credentials::None | Credentials::Rotating(_) => builder,
        Credentials::Bearer(token) => {
            let mut headers = HashMap::new();
            headers.insert("authorization".to_string(), format!("Bearer {token}"));
            builder.with_headers(headers)
        }
        Credentials::Basic { username, password } => {
            let mut headers = HashMap::new();
            let encoded = data_encoding::BASE64.encode(format!("{username}:{password}").as_bytes());
            headers.insert("authorization".to_string(), format!("Basic {encoded}"));
            builder.with_headers(headers)
        }
        Credentials::Headers(headers) => builder.with_headers(headers.clone()),
    }
}

/// Apply compression to an OTLP/HTTP exporter builder.
///
/// `None` and `Compression::None` both mean "no compression".
#[cfg(any(feature = "otlp-http", feature = "otlp-json"))]
fn apply_http_compression<T>(builder: T, compression: Option<Compression>) -> T
where
    T: opentelemetry_otlp::WithHttpConfig,
{
    match compression {
        Some(Compression::Gzip) => builder.with_compression(opentelemetry_otlp::Compression::Gzip),
        Some(Compression::None) | None => builder,
    }
}

/// Apply compression to an OTLP/gRPC exporter builder.
///
/// `None` and `Compression::None` both mean "no compression".
#[cfg(feature = "otlp-grpc")]
fn apply_grpc_compression<T>(builder: T, compression: Option<Compression>) -> T
where
    T: opentelemetry_otlp::WithTonicConfig,
{
    match compression {
        Some(Compression::Gzip) => builder.with_compression(opentelemetry_otlp::Compression::Gzip),
        Some(Compression::None) | None => builder,
    }
}

/// Apply credentials to an OTLP/gRPC exporter builder as metadata.
///
/// Pairs whose key or value fail to parse as gRPC metadata are skipped, so
/// one bad header cannot fail exporter setup. Header values are never
/// logged; they are only placed on the request. A rotating callback is
/// not static metadata: it is applied per request by an interceptor
/// (see [`apply_grpc_rotating`]), so this function leaves it alone.
#[cfg(feature = "otlp-grpc")]
fn apply_grpc_credentials<T>(builder: T, credentials: &Credentials) -> T
where
    T: opentelemetry_otlp::WithTonicConfig,
{
    use tonic::metadata::{Ascii, MetadataKey, MetadataMap, MetadataValue};

    match credentials {
        Credentials::None | Credentials::Rotating(_) => builder,
        Credentials::Bearer(token) => {
            let mut metadata = MetadataMap::new();
            if let Ok(value) = format!("Bearer {token}").parse::<MetadataValue<Ascii>>() {
                metadata.insert("authorization", value);
            }
            builder.with_metadata(metadata)
        }
        Credentials::Basic { username, password } => {
            let mut metadata = MetadataMap::new();
            let encoded = data_encoding::BASE64.encode(format!("{username}:{password}").as_bytes());
            if let Ok(value) = format!("Basic {encoded}").parse::<MetadataValue<Ascii>>() {
                metadata.insert("authorization", value);
            }
            builder.with_metadata(metadata)
        }
        Credentials::Headers(headers) => {
            let mut metadata = MetadataMap::new();
            for (name, value) in headers {
                if let (Ok(key), Ok(parsed)) =
                    (name.parse::<MetadataKey<Ascii>>(), value.parse::<MetadataValue<Ascii>>())
                {
                    metadata.insert(key, parsed);
                }
            }
            builder.with_metadata(metadata)
        }
    }
}

/// Apply a rotating bearer-token callback to an OTLP/gRPC exporter
/// builder as a per-request interceptor.
///
/// The callback runs on every export attempt (including SDK retries) from
/// the exporter thread. A token that fails to parse as metadata is
/// skipped for that attempt, never logged, and never fails the export.
#[cfg(feature = "otlp-grpc")]
fn apply_grpc_rotating<T>(builder: T, callback: &TokenCallback) -> T
where
    T: opentelemetry_otlp::WithTonicConfig,
{
    use std::sync::Arc;

    use tonic::metadata::{Ascii, MetadataValue};
    use tonic::{Request, Status};

    let callback = Arc::clone(callback);
    builder.with_interceptor(
        move |mut req: Request<()>| -> std::result::Result<Request<()>, Status> {
            if let Some(token) = callback() {
                if let Ok(value) = format!("Bearer {token}").parse::<MetadataValue<Ascii>>() {
                    req.metadata_mut().insert("authorization", value);
                }
            }
            Ok(req)
        },
    )
}

/// Map spectro's [`RetryPolicy`] onto the SDK's policy.
#[cfg(any(feature = "otlp-http", feature = "otlp-json", feature = "otlp-grpc"))]
fn sdk_retry_policy(policy: &RetryPolicy) -> opentelemetry_otlp::RetryPolicy {
    opentelemetry_otlp::RetryPolicy::default()
        .with_max_retries(policy.max_retries)
        .with_initial_delay(policy.initial_delay)
        .with_max_delay(policy.max_delay)
        .with_max_jitter(policy.max_jitter)
}

/// Apply a retry policy to an OTLP/HTTP exporter builder, if one is set.
/// Unset, the SDK default (recommended policy) applies.
#[cfg(any(feature = "otlp-http", feature = "otlp-json"))]
fn apply_http_retry<T>(builder: T, policy: Option<&RetryPolicy>) -> T
where
    T: opentelemetry_otlp::WithHttpConfig,
{
    match policy {
        Some(policy) => builder.with_retry_policy(sdk_retry_policy(policy)),
        None => builder,
    }
}

/// Apply a retry policy to an OTLP/gRPC exporter builder, if one is set.
/// Unset, the SDK default (recommended policy) applies.
#[cfg(feature = "otlp-grpc")]
fn apply_grpc_retry<T>(builder: T, policy: Option<&RetryPolicy>) -> T
where
    T: opentelemetry_otlp::WithTonicConfig,
{
    match policy {
        Some(policy) => builder.with_retry_policy(sdk_retry_policy(policy)),
        None => builder,
    }
}

/// Build the tonic TLS config for an `https://` endpoint, or `None` for
/// plaintext.
///
/// A custom CA is added to the webpki roots, and an mTLS identity is
/// presented when configured. TLS settings with a non-`https://` endpoint
/// and `insecure_skip_verify` with gRPC are both
/// [`Error::InvalidConfig`]: tonic offers no skip-verify option, so
/// plaintext gRPC in development means an `http://` endpoint.
///
/// A malformed CA or identity PEM fails here, at exporter build: tonic
/// parses the TLS config eagerly when the endpoint is built.
#[cfg(feature = "otlp-grpc")]
fn build_grpc_tls_config(
    endpoint: &str,
    tls: &TlsConfig,
) -> Result<Option<tonic::transport::ClientTlsConfig>> {
    if !endpoint.starts_with("https://") {
        if !tls.is_default() {
            return Err(Error::invalid_config(
                "exporter.tls",
                "TLS is configured but the endpoint is not https://; use an https:// endpoint or remove the TLS settings",
            ));
        }
        return Ok(None);
    }
    if tls.insecure_skip_verify {
        return Err(Error::invalid_config(
            "exporter.tls.insecure_skip_verify",
            "skipping server certificate verification is not supported for gRPC (tonic offers no such option); use an http:// endpoint for plaintext gRPC in development, or a custom CA for a test collector",
        ));
    }
    let loaded = tls.load()?;
    let mut config = tonic::transport::ClientTlsConfig::new().with_webpki_roots();
    if let Some(ca_pem) = &loaded.ca_pem {
        config = config.ca_certificate(tonic::transport::Certificate::from_pem(ca_pem.as_slice()));
    }
    if let (Some(cert_pem), Some(key_pem)) = (&loaded.client_cert_pem, &loaded.client_key_pem) {
        config = config.identity(tonic::transport::Identity::from_pem(
            cert_pem.as_slice(),
            key_pem.as_slice(),
        ));
    }
    Ok(Some(config))
}
