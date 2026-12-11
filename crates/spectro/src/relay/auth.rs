//! Authentication for the OTLP relay: what the relay hands to the host's
//! authenticator, the authenticator trait itself, the authenticated
//! identity, and why authentication failed.
//!
//! The relay imposes no auth scheme: which header carries the credential,
//! and how it is validated, is the authenticator's business. A host
//! implementation reads `Authorization: Bearer <access token>` and
//! validates the device token it carries.
//!
//! When the host's tokens are `DPoP`-bound (proof-of-possession), the
//! authenticator must also require and validate the `DPoP` proof header:
//! a bearer token alone is not proof the caller holds the device key,
//! so accepting it without the proof would let a stolen token send
//! telemetry. The relay does not validate `DPoP` itself — it holds no
//! device keys — the host validates the proof with the server's existing
//! `DPoP` validator (signature against the registered device key, `htm` /
//! `htu` matching this request, `jti` replay protection, `iat`
//! freshness), reading the header from [`RelayRequest::headers`]. A
//! missing or invalid proof is [`AuthError::Unauthorized`]: the relay
//! answers 401 and nothing reaches the upstream.

use async_trait::async_trait;
use opentelemetry::KeyValue;

/// What the relay hands to the authenticator: the request line facts,
/// the headers, and the already size-capped body.
///
/// The body is read under the size cap before auth runs, so the trait
/// can support body-bound schemes later; the cap bounds the wasted work
/// on an unauthenticated request to [`crate::relay::Limits::max_body_bytes`].
#[derive(Debug)]
pub struct RelayRequest<'a> {
    /// `POST` (any other method is rejected by the relay before auth).
    pub method: &'a http::Method,
    /// `/v1/traces` or `/v1/logs` (any other path is rejected before auth).
    pub path: &'a str,
    /// Request headers, including `authorization`, `dpop`, and
    /// `content-type`.
    pub headers: &'a http::HeaderMap,
    /// Raw request body, already capped at `Limits::max_body_bytes`.
    pub body: &'a [u8],
}

impl<'a> RelayRequest<'a> {
    /// Creates a relay request from its parts.
    pub fn new(
        method: &'a http::Method,
        path: &'a str,
        headers: &'a http::HeaderMap,
        body: &'a [u8],
    ) -> Self {
        Self { method, path, headers, body }
    }

    /// Returns the request headers.
    ///
    /// A host implementation reads the bearer token from here
    /// (`request.headers()`), and the `DPoP` proof header when its tokens
    /// are `DPoP`-bound (see the module docs); the same headers are also
    /// available as the public `headers` field.
    pub fn headers(&self) -> &'a http::HeaderMap {
        self.headers
    }
}

/// Authenticates one relay request.
///
/// Implementations must be cheap and non-blocking per call beyond their
/// own lookup (token validation, device lookup): the relay calls this
/// on every request.
#[async_trait]
pub trait Authenticator: Send + Sync + std::fmt::Debug {
    /// Returns the authenticated identity, or an [`AuthError`] the relay
    /// maps to an HTTP status. A missing or malformed credential is
    /// [`AuthError::Unauthorized`]; a valid credential that must not
    /// send telemetry — revoked or killed device, missing scope — is
    /// [`AuthError::Forbidden`].
    ///
    /// For `DPoP`-bound tokens the implementation must also require and
    /// validate the `DPoP` proof header (see the module docs); a missing
    /// or invalid proof is [`AuthError::Unauthorized`].
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Unauthorized`] when no credential is present
    /// or the credential is invalid or expired,
    /// [`AuthError::Forbidden`] when the credential is valid but the
    /// device must not send telemetry, and [`AuthError::Unavailable`]
    /// when the auth backend itself fails.
    async fn authenticate(&self, request: &RelayRequest<'_>) -> Result<Identity, AuthError>;
}

/// An authenticated sender: one device.
#[derive(Debug, Clone)]
pub struct Identity {
    /// The device's stable id. Stamped onto every resource as
    /// `device.id`, overriding whatever the client claimed.
    pub device_id: String,
    /// Signals this identity may send, from the conventional values
    /// `"telemetry:traces"` and `"telemetry:logs"`. A signal not in
    /// this list is rejected with 403. An empty list allows nothing.
    pub scopes: Vec<String>,
    /// Extra resource attributes the relay stamps alongside `device.id`
    /// (host-chosen, host-namespaced — e.g. `example.family.id`).
    /// Client-claimed attributes with the same
    /// keys are dropped first.
    pub attributes: Vec<KeyValue>,
}

impl Identity {
    /// Creates an identity with no scopes and no extra attributes.
    ///
    /// ```rust
    /// use spectro::relay::Identity;
    ///
    /// let identity = Identity::new("device-1").with_scope("telemetry:traces");
    /// assert_eq!(identity.device_id, "device-1");
    /// assert_eq!(identity.scopes, ["telemetry:traces"]);
    /// ```
    pub fn new(device_id: impl Into<String>) -> Self {
        Self { device_id: device_id.into(), scopes: Vec::new(), attributes: Vec::new() }
    }

    /// Adds one scope.
    #[must_use]
    pub fn with_scope(mut self, scope: impl Into<String>) -> Self {
        self.scopes.push(scope.into());
        self
    }

    /// Adds several scopes.
    #[must_use]
    pub fn with_scopes(mut self, scopes: impl Into<Vec<String>>) -> Self {
        self.scopes.extend(scopes.into());
        self
    }

    /// Adds one extra resource attribute to stamp.
    #[must_use]
    pub fn with_attribute(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.attributes.push(KeyValue::new(key.into(), value.into()));
        self
    }
}

/// Why authentication failed. Mapped to HTTP statuses by the relay.
///
/// Non-exhaustive: new failure modes may be added in a minor release.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    /// No credential, or an invalid or expired one. Relay answers 401.
    Unauthorized,
    /// Valid credential, not allowed: revoked or killed device, or a
    /// scope the identity does not hold. Relay answers 403.
    Forbidden,
    /// The auth backend itself failed (store down, lookup error).
    /// Relay answers 503. The client treats it as best-effort loss.
    Unavailable,
}
