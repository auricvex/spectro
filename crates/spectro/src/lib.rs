//! Modern, modular observability helpers for Rust.
//!
//! spectro wraps the official OpenTelemetry Rust SDK (0.33.1, pinned exactly)
//! behind one-call initialization: traces, metrics, and logs over OTLP,
//! with sane defaults a beginner cannot get wrong and knobs an operator
//! can reach. It never re-implements the SDK — it adds init, config,
//! bridges, and guardrails around it.
//!
//! This is version 0.4.0, the fourth public release. It needs Rust 1.85
//! or newer (the edition-2024 minimum) and pins the whole OpenTelemetry
//! family exactly, so an upstream pre-1.0 change can never leak into
//! your build.
//!
//! # Quick start
//!
//! ```rust
//! use spectro::Config;
//!
//! let builder = Config::builder()
//!     .service_name("my-service")
//!     .service_version("1.0.0")
//!     .environment("production")
//!     .allow_crate("my_service");
//! // Without its feature, a signal is rejected at init, so this example
//! // disables any signal whose feature is off (hidden lines, so the
//! // rendered example shows the default-feature form).
//! # #[cfg(not(feature = "traces"))]
//! # let builder = builder.disable_tracing();
//! # #[cfg(not(feature = "logs"))]
//! # let builder = builder.disable_logging();
//! # #[cfg(not(feature = "metrics"))]
//! # let builder = builder.disable_metrics();
//! let mut guard = builder.init()?;
//!
//! tracing::info!("Hello from my-service!");
//!
//! // Metrics, only if a metrics handle exists: OTLP with an endpoint
//! // set, or the Console / Prometheus exporter kind.
//! # #[cfg(feature = "metrics")]
//! if let Some(metrics) = guard.metrics() {
//!     metrics.counter("requests_total").add(1, &[]);
//! }
//!
//! guard.shutdown()?;
//! # Ok::<(), spectro::Error>(())
//! ```
//!
//! # Sending is opt-in
//!
//! spectro sends nothing until an OTLP endpoint is set — on the builder, or
//! via `OTEL_EXPORTER_OTLP_ENDPOINT`. With no endpoint, initialization
//! still succeeds with console-only output and logs one clear line saying
//! telemetry is not being exported. Nothing is ever sent to the spec's
//! `localhost:4318` default silently. An endpoint set on one signal's
//! exporter enables export for that signal alone; signals without an
//! endpoint (global or per-signal) stay console-only. Enabling the
//! `prometheus` feature alone starts no listener: one starts only when
//! metrics use the Prometheus exporter and the listener is enabled, so
//! OTLP-only export never binds a port.
//!
//! # Configuration
//!
//! Precedence is builder > config file > environment variables >
//! defaults. The builder takes a [`Config`], the file is a TOML subset
//! of the `OTel` declarative schema loaded with
//! [`ConfigBuilder::from_file`] (or named by `SPECTRO_CONFIG_FILE` /
//! `OTEL_CONFIG_FILE`), the environment takes the standard `OTEL_*`
//! variables, and the defaults are all three signals over OTLP/HTTP+protobuf.
//!
//! `allow_crate` / `allow_crates` filter console and file output: only
//! the named crates' logs are written, at the configured level.
//! `spectro` and `opentelemetry_sdk` are always allowed, so the startup
//! line and the SDK's shutdown drop events stay visible; `RUST_LOG`
//! takes full precedence over the built filter when set. Sampling — not
//! this filter — decides which spans export.
//!
//! The environment covers identity (`OTEL_SERVICE_NAME`,
//! `OTEL_RESOURCE_ATTRIBUTES`, `OTEL_SDK_DISABLED`), exporters (generic
//! `OTEL_EXPORTER_OTLP_*` plus per-signal `OTEL_EXPORTER_OTLP_{TRACES,
//! METRICS,LOGS}_*` and `OTEL_{TRACES,METRICS,LOGS}_EXPORTER`),
//! sampling (`OTEL_TRACES_SAMPLER`, `OTEL_TRACES_SAMPLER_ARG`),
//! propagation (`OTEL_PROPAGATORS`, default `tracecontext,baggage`),
//! batching (`OTEL_BSP_*`, `OTEL_BLRP_*`), metrics
//! (`OTEL_METRIC_EXPORT_INTERVAL`), and span limits (`OTEL_SPAN_*_LIMIT`,
//! `OTEL_ATTRIBUTE_COUNT_LIMIT`). Redaction is the one spectro-specific
//! variable: `SPECTRO_PII_REDACTION_MODE` (`off` / `standard` / `strict`,
//! default `standard`). A bad value in a variable spectro reads
//! fails `build()`/`init()` with a typed error naming the variable —
//! never a panic, never a silent fallback. Six spec variables cannot
//! be honoured, because SDK 0.33 exposes no way to apply them — split
//! into two groups, because they fail differently:
//!
//! * **Validated but not applied** (a bad value still fails init with
//!   a typed error naming the variable; a good value is accepted and
//!   then has no effect): `OTEL_BSP_EXPORT_TIMEOUT` and
//!   `OTEL_BSP_MAX_CONCURRENT_EXPORTS`. The SDK gates both setters
//!   behind the experimental
//!   `experimental_trace_batch_span_processor_with_async_runtime` feature,
//!   and the thread-based processor spectro uses ignores both fields. The
//!   matching
//!   builder methods (`TracingConfigBuilder::batch_export_timeout`,
//!   `batch_max_concurrent_exports`) accept a value the same way and
//!   likewise have no effect yet.
//! * **Not read at all** (setting them, to any value, has no effect
//!   and produces no error): `OTEL_BLRP_EXPORT_TIMEOUT` (the log batch
//!   timeout field itself only exists behind the experimental
//!   `experimental_logs_batch_log_processor_with_async_runtime` feature),
//!   `OTEL_METRIC_EXPORT_TIMEOUT` (the periodic reader has no timeout
//!   setter — its docs say the exporter enforces timeouts),
//!   `OTEL_SPAN_ATTRIBUTE_VALUE_LENGTH_LIMIT` (no such field in SDK
//!   `SpanLimits`; spectro does not truncate values itself, because the
//!   SDK enforces the other span limits at record time inside `Span` and
//!   an export-time rewrite would be a second limit layer the SDK cannot
//!   see), and `OTEL_METRICS_EXEMPLAR_FILTER` (no exemplar-filter API in
//!   the SDK — all metric aggregators in SDK 0.33 hardcode empty
//!   exemplars, so no exemplar is ever exported, whatever the filter
//!   setting). When the SDK gains a filter, spectro will default it to
//!   trace-based, keeping only the `trace_id`/`span_id` labels and a
//!   label budget of 128 code points. There is no builder field for any
//!   of them either: claiming a setting without wiring it would be
//!   dead config.
//!
//! Batching defaults are the spec defaults: traces export every 5 s
//! from a queue of 2048 spans in batches of up to 512; logs every 1 s
//! from a queue of 2048 records in batches of up to 512; metrics every
//! 60 s. A full batch queue drops the record and never backpressures
//! the request path, and export never does I/O on it. The SDK counts
//! those drops internally but exposes no count to read — the total
//! appears only in the SDK's own shutdown log events — so spectro
//! captures those events itself: [`Guard::stats`] reports the dropped
//! spans/logs after shutdown (and `0` for metrics, whose periodic
//! reader has no queue and drops nothing), plus failed export
//! attempts per signal, and
//! [`ConfigBuilder::on_error`](crate::config::ConfigBuilder::on_error)
//! registers a callback invoked when an export or shutdown fails
//! (see the [`diagnostics`] module for the exact
//! sources and limits — in particular, there is no exported count:
//! the SDK exposes no counter for successful exports).
//!
//! Resources are detected best-effort at init (env, host, OS, process,
//! container, Kubernetes) and never fail init; `service.name` is
//! required and comes from the builder or the environment, never from a
//! hardcoded default in code, and `service.instance.id` is generated
//! when unset.
//!
//! # Features
//!
//! The default features are `traces`, `logs`, `metrics`, and `otlp-http`
//! — all three signals over OTLP/HTTP+protobuf, with no async runtime
//! required. `otlp-grpc` and `otlp-json` are opt-in transports; `tokio`
//! adds [`Guard::shutdown_async`]; `prometheus` adds the Prometheus
//! scrape endpoint (a mountable handler plus a standalone `:9464`
//! listener). `test` adds the `TestTelemetry` harness for asserting on emitted
//! spans, logs, and metrics in downstream tests. `tower` adds the
//! tower/axum HTTP server + client middleware (implies `traces` and
//! `metrics`). `relay` adds the OTLP relay (`spectro::relay`): a tower
//! `Service` that accepts OTLP/HTTP protobuf traces and logs from
//! untrusted clients, authenticates them through a host-provided
//! [`Authenticator`], enforces per-identity
//! limits, stamps the authenticated identity, redacts, and forwards
//! upstream. Authentication is mandatory; there is no anonymous mode.
//! It implies `tower` (and therefore `traces` and `metrics`) and
//! `tokio`, but the relay module itself never touches the SDK trace/log
//! providers, so `--no-default-features --features relay` still builds.
//! `--no-default-features` still builds. Redaction has no
//! feature flag: the [`Redactor`] trait shipped ungated in v1.0, and
//! the built-ins ship the same way in v1.1 (gating the module now
//! would break the v1.0 import path) — there is no new dependency and
//! no cost when it is not used.
//!
//! # Migrating from otel-rs
//!
//! spectro is the successor to otel-rs. The migration guide
//! (`docs/migration-from-otel-rs.md` in the repository) covers every
//! rename, the sync `init()`, and the behaviour changes — most
//! importantly that spectro sends nothing until an endpoint is set,
//! where otel-rs silently exported to `localhost:4317`.
//!
//! # Layout
//!
//! `lib.rs` is a facade: docs plus re-exports. The real code lives in one
//! module per concern (`config`, `env`, `transport`, `tracing`, `metrics`,
//! `logs`, `span`, `filter`, `macros`, `redaction`, `relay`, `guard`, `init`,
//! `diagnostics`, `propagate`, `console`, `file_appender`, `prometheus`,
//! `semconv`, `test`, `tower`), and a crate is only split out when a
//! trigger fires (see `AGENTS.md` §9).
//!
//! # Redaction
//!
//! Span attributes, log fields, and metric labels are redacted before
//! export and before local output with the built-in redactor
//! ([`BuiltInRedactor`], [`RedactionMode`]): sensitive-named fields
//! (`password`, `Authorization`, `x-api-key`, …) and secret-shaped
//! values (`Bearer <redacted>`, JWTs, API keys, AWS keys, emails, Luhn-checked
//! card numbers, PEM blocks, blobs) are replaced with `[redacted]`.
//! Configure it with
//! [`ConfigBuilder::redaction_mode`](crate::config::ConfigBuilder::redaction_mode),
//! [`ConfigBuilder::allow_field`](crate::config::ConfigBuilder::allow_field),
//! [`ConfigBuilder::redactor`](crate::config::ConfigBuilder::redactor),
//! or the `SPECTRO_PII_REDACTION_MODE` environment variable
//! (`off` / `standard` / `strict`, default `standard`). Bring your own
//! rules by implementing [`Redactor`] and passing it to
//! [`ConfigBuilder::redactor`](crate::config::ConfigBuilder::redactor).

pub mod config;
pub(crate) mod console;
pub mod diagnostics;
pub(crate) mod env;
pub mod error;
pub mod file_appender;
pub mod filter;
pub mod guard;
pub(crate) mod init;
#[cfg(feature = "traces")]
pub(crate) mod propagate;
#[cfg(feature = "traces")]
#[macro_use]
pub mod macros;
#[cfg(feature = "logs")]
pub(crate) mod logs;
#[cfg(feature = "metrics")]
pub mod metrics;
#[cfg(all(feature = "metrics", feature = "prometheus"))]
pub mod prometheus;
pub mod redaction;
#[cfg(feature = "relay")]
pub mod relay;
pub mod semconv;
#[cfg(feature = "traces")]
pub mod span;
#[cfg(feature = "test")]
pub mod test;
#[cfg(feature = "tower")]
pub mod tower;
#[cfg(feature = "traces")]
pub(crate) mod tracing;
#[cfg(all(
    any(feature = "otlp-http", feature = "otlp-grpc", feature = "otlp-json", feature = "relay"),
    any(feature = "traces", feature = "logs", feature = "metrics"),
))]
pub(crate) mod transport;

// Re-export the OpenTelemetry API crate, so users never need to depend on
// it directly to name the types in spectro's public API (meters,
// instruments, `KeyValue`).
pub use config::{
    Compression, Config, ConfigBuilder, Credentials, Exporter, ExporterBuilder, ExporterKind,
    FileAppenderConfig, FileAppenderConfigBuilder, Format, Level, LogsConfig, LogsConfigBuilder,
    MetricsConfig, MetricsConfigBuilder, ParentBased, PrometheusConfig, PrometheusConfigBuilder,
    Propagator, Protocol, RetryPolicy, Rotation, Rule, Sampling, SamplingRules, TlsConfig,
    TokenCallback, TracingConfig, TracingConfigBuilder, View, resolve_format,
};
pub use diagnostics::{DiagnosticError, Signal, Stats};
pub use error::{Error, Result};
pub use file_appender::FileAppender;
pub use filter::FilterBuilder;
pub use guard::Guard;
pub use init::init_with_config;
#[cfg(feature = "metrics")]
pub use metrics::{Bound, Metrics, MetricsRecorder};
pub use opentelemetry;
// Re-exported so a view can name its selector kind and aggregation
// without a direct SDK dependency: `View::kind` takes an
// `InstrumentKind`, `View::aggregation` takes an `Aggregation`.
#[cfg(feature = "metrics")]
pub use opentelemetry_sdk::metrics::{Aggregation, InstrumentKind};
// Re-exported so a custom sampler can be written against spectro alone:
// implement `ShouldSample` and pass it to
// `TracingConfigBuilder::custom_sampler`. These are the only SDK types
// in spectro's public API; everything else stays behind the facade.
pub use opentelemetry_sdk::trace::{SamplingDecision, SamplingResult, ShouldSample};
#[cfg(all(feature = "metrics", feature = "prometheus"))]
pub use prometheus::{Listener, ScrapeResponse, Scraper};
pub use redaction::{BuiltInRedactor, RedactionMode, Redactor};
#[cfg(feature = "relay")]
pub use relay::{
    AuthError, Authenticator, Identity, InMemoryLimitStore, LimitStore, Limits, RelayBuilder,
    RelayRequest, RelayService, RelayStats,
};
#[cfg(feature = "metrics")]
pub use semconv::record_http_server_exchange;
pub use semconv::{HttpServerExchange, http_server_span};
#[cfg(feature = "traces")]
pub use span::{InstrumentedResult, SpanExt, TimingContext, record_error};
#[cfg(feature = "test")]
pub use test::TestTelemetry;
#[cfg(feature = "tower")]
pub use tower::{
    ClientTelemetryLayer, ClientTelemetryService, TelemetryLayer, TelemetryService,
    inject_trace_headers,
};
