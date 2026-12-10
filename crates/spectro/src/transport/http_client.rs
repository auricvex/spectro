//! Custom OTLP/HTTP client: TLS settings and rotating auth.
//!
//! The SDK's HTTP exporter takes static headers at build time, so two
//! things need a custom client here instead of `with_headers`:
//!
//! * TLS settings (custom CA, mTLS identity, dev-only skip-verify), which
//!   reqwest only exposes on its own client builder, and
//! * rotating bearer tokens, which must be fetched fresh on every request
//!   — [`RotatingClient`] injects the token per request, then delegates to
//!   the inner reqwest blocking client, so the SDK's retry, timeout, and
//!   body handling are reused unchanged.
//!
//! No custom client is built when neither is configured: the SDK default
//! client is used instead. The client is built on a dedicated thread,
//! mirroring the SDK: building a blocking client inside a Tokio runtime
//! context can panic, and `init()` may run under one.

#[cfg(any(feature = "otlp-http", feature = "otlp-json"))]
use std::sync::Arc;
use std::time::Duration;

#[cfg(any(feature = "otlp-http", feature = "otlp-json"))]
use async_trait::async_trait;
#[cfg(any(feature = "otlp-http", feature = "otlp-json"))]
use opentelemetry_http::{Bytes, HttpClient, HttpError, Request, Response};

#[cfg(any(feature = "otlp-http", feature = "otlp-json"))]
use crate::config::{Credentials, Exporter, TokenCallback};
use crate::config::{LoadedTls, TlsConfig};
use crate::error::{Error, Result};

/// An [`HttpClient`] that injects a fresh bearer token on every request.
///
/// The callback runs on every export attempt (including SDK retries)
/// from the exporter thread. A token that fails to parse as a header
/// value is skipped for that attempt, never logged, and never fails the
/// export. The `Debug` implementation never prints the token.
#[cfg(any(feature = "otlp-http", feature = "otlp-json"))]
pub(crate) struct RotatingClient {
    inner: reqwest::blocking::Client,
    callback: TokenCallback,
}

#[cfg(any(feature = "otlp-http", feature = "otlp-json"))]
impl std::fmt::Debug for RotatingClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RotatingClient").field("callback", &"***").finish_non_exhaustive()
    }
}

#[cfg(any(feature = "otlp-http", feature = "otlp-json"))]
#[async_trait]
impl HttpClient for RotatingClient {
    async fn send_bytes(
        &self,
        mut request: Request<Bytes>,
    ) -> std::result::Result<Response<Bytes>, HttpError> {
        if let Some(token) = (self.callback)() {
            if let Ok(value) = reqwest::header::HeaderValue::from_str(&format!("Bearer {token}")) {
                request.headers_mut().insert("authorization", value);
            }
        }
        HttpClient::send_bytes(&self.inner, request).await
    }
}

/// Build a custom HTTP client when rotating credentials or TLS settings
/// are configured, or `None` to use the SDK default client.
///
/// TLS settings with a non-`https://` endpoint are
/// [`Error::InvalidConfig`]; a malformed CA or identity PEM fails here,
/// at exporter build, because reqwest parses them eagerly.
#[cfg(any(feature = "otlp-http", feature = "otlp-json"))]
pub(crate) fn build_http_client(
    endpoint: &str,
    config: &Exporter,
) -> Result<Option<Arc<dyn HttpClient>>> {
    let rotating = match &config.credentials {
        Credentials::Rotating(callback) => Some(Arc::clone(callback)),
        _ => None,
    };
    if rotating.is_none() && config.tls.is_default() {
        return Ok(None);
    }
    check_tls_endpoint(endpoint, &config.tls)?;
    let loaded = config.tls.load()?;
    let client = build_reqwest_client(config.timeout, loaded)?;
    Ok(Some(match rotating {
        Some(callback) => Arc::new(RotatingClient { inner: client, callback }),
        None => Arc::new(client),
    }))
}

/// Build a reqwest blocking client with the loaded TLS settings, on a
/// dedicated thread (see the module docs).
#[cfg(any(feature = "otlp-http", feature = "otlp-json"))]
fn build_reqwest_client(timeout: Duration, loaded: LoadedTls) -> Result<reqwest::blocking::Client> {
    let LoadedTls { ca_pem, client_cert_pem, client_key_pem, insecure_skip_verify } = loaded;
    let build = move || -> std::result::Result<reqwest::blocking::Client, reqwest::Error> {
        let mut builder = reqwest::blocking::Client::builder().timeout(timeout);
        if let Some(ca_pem) = &ca_pem {
            for cert in reqwest::Certificate::from_pem_bundle(ca_pem)? {
                builder = builder.add_root_certificate(cert);
            }
        }
        if let (Some(cert_pem), Some(key_pem)) = (&client_cert_pem, &client_key_pem) {
            // reqwest takes the identity as one buffer holding both the
            // certificate and the private key.
            let mut identity_pem = cert_pem.clone();
            identity_pem.extend_from_slice(key_pem);
            builder = builder.identity(reqwest::Identity::from_pem(&identity_pem)?);
        }
        if insecure_skip_verify {
            builder = builder.danger_accept_invalid_certs(true);
        }
        builder.build()
    };
    std::thread::Builder::new()
        .spawn(build)
        .map_err(|e| {
            Error::exporter_build(format!("failed to spawn thread for the HTTP client: {e}"))
        })?
        .join()
        .map_err(|_| Error::exporter_build("thread building the HTTP client panicked"))?
        .map_err(|e| Error::exporter_build(format!("failed to build HTTP client: {e}")))
}

/// Reject TLS settings with a non-`https://` endpoint, naming the TLS
/// field. Shared by the SDK exporter builder and the relay's upstream
/// client, so both fail the same way on the same misconfiguration.
pub(crate) fn check_tls_endpoint(endpoint: &str, tls: &TlsConfig) -> Result<()> {
    if !tls.is_default() && !endpoint.starts_with("https://") {
        return Err(Error::invalid_config(
            "exporter.tls",
            "TLS is configured but the endpoint is not https://; use an https:// endpoint or remove the TLS settings",
        ));
    }
    Ok(())
}

/// Build an async reqwest client with the loaded TLS settings, for the
/// relay's upstream POSTs.
///
/// This mirrors [`build_reqwest_client`] with the async builder: reqwest
/// exposes no shared builder trait, so the two differ only in the
/// builder type. The TLS *loading* (PEM parsing and validation) is
/// shared — it lives in [`TlsConfig::load`] — and the non-`https://`
/// endpoint check is shared in [`check_tls_endpoint`]; only the
/// application of the loaded material to a builder is repeated. Unlike
/// the blocking client, no dedicated thread is needed: building an
/// async client inside a Tokio runtime does not panic.
#[cfg(feature = "relay")]
pub(crate) fn build_async_reqwest_client(
    timeout: Duration,
    loaded: LoadedTls,
) -> Result<reqwest::Client> {
    let LoadedTls { ca_pem, client_cert_pem, client_key_pem, insecure_skip_verify } = loaded;
    let mut builder = reqwest::Client::builder().timeout(timeout);
    if let Some(ca_pem) = &ca_pem {
        let certs = reqwest::Certificate::from_pem_bundle(ca_pem)
            .map_err(|e| Error::exporter_build(format!("failed to parse CA certificate: {e}")))?;
        for cert in certs {
            builder = builder.add_root_certificate(cert);
        }
    }
    if let (Some(cert_pem), Some(key_pem)) = (&client_cert_pem, &client_key_pem) {
        // reqwest takes the identity as one buffer holding both the
        // certificate and the private key.
        let mut identity_pem = cert_pem.clone();
        identity_pem.extend_from_slice(key_pem);
        let identity = reqwest::Identity::from_pem(&identity_pem)
            .map_err(|e| Error::exporter_build(format!("failed to parse mTLS identity: {e}")))?;
        builder = builder.identity(identity);
    }
    if insecure_skip_verify {
        builder = builder.danger_accept_invalid_certs(true);
    }
    builder.build().map_err(|e| Error::exporter_build(format!("failed to build HTTP client: {e}")))
}
