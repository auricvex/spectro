//! OTLP relay: authenticated, limited, attributed forwarding of
//! OTLP/HTTP protobuf traces and logs from untrusted clients.
//!
//! The relay is a tower [`RelayService`] mounted inside the host server
//! (typically axum). The host's only job is authentication:
//! it implements [`Authenticator`] and mounts the service; all OTLP
//! plumbing — decode, identity stamping, redaction, limits, forwarding,
//! retries — lives here, in the library.
//!
//! # Safety defaults
//!
//! Authentication is mandatory: [`RelayService::builder`] fails without
//! an authenticator, and there is no anonymous mode. When the host's
//! tokens are `DPoP`-bound, the authenticator must also require and
//! validate the `DPoP` proof header — a bearer token alone does not
//! prove the caller holds the device key (see [`Authenticator`] for the
//! contract). Limits are on by
//! default ([`Limits::default()`]: 1 MiB max body, 2,000 spans/logs per
//! request, 60 requests/minute sustained with a 120-request burst,
//! 10 MiB per device per rolling 24 h) and can be tuned, not turned off.
//!
//! # What the relay is not
//!
//! It is not a byte-preserving proxy: prost drops unknown fields on
//! decode, so a re-encoded batch may differ from the client's bytes.
//! It serves `/v1/traces` and `/v1/logs` only — no metrics, no
//! OTLP/JSON inbound, no gRPC upstream in v1. Bodies may be
//! gzip-compressed (`Content-Encoding: gzip`) or uncompressed.
//!
//! The relay decodes OTLP protobuf directly and never touches the SDK's
//! trace/log providers, so it builds with `--no-default-features
//! --features relay` even though the `relay` feature implies `tower`
//! (and therefore `traces` and `metrics`, for the tower traits and
//! types).
//!
//! [`RelayService`]: service::RelayService

pub mod auth;
pub mod builder;
mod decode;
pub mod limits;
mod read;
mod respond;
pub mod service;
pub mod stats;
mod upstream;

pub use auth::{AuthError, Authenticator, Identity, RelayRequest};
pub use builder::RelayBuilder;
pub use limits::{InMemoryLimitStore, LimitStore, Limits};
pub use service::RelayService;
pub use stats::RelayStats;
