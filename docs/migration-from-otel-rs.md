# Migrating from otel-rs to spectro

spectro 0.1.0 is the successor to otel-rs 0.1.x. Same idea — one call sets
up traces, metrics, and logs over OTLP — with the rough edges fixed:
the default no longer sends anything anywhere, `init()` no longer
needs a Tokio runtime, the batch settings otel-rs silently ignored are now honoured,
and bad environment variables fail loudly instead of being
silently ignored.

otel-rs will be archived (not yanked) once spectro 0.1.0 ships, so existing builds keep working. New
work should use spectro. This guide covers everything you must change,
and everything that changed under you.

## At a glance

| | otel-rs 0.1.x | spectro 0.3.0 |
|---|---|---|
| Crate | `otel-rs = "0.1"` | `spectro = "0.3"` |
| OTel SDK underneath | 0.32 | 0.33.1, pinned exactly |
| MSRV | Rust 1.93 | Rust 1.85 |
| Default transport | gRPC (`grpc` feature, on by default) | OTLP/HTTP+protobuf (`otlp-http`, on by default) |
| Default endpoint | `http://localhost:4317` (gRPC) | none — sends nothing until you set one |
| `init()` | `async`, needs a Tokio runtime | sync, no runtime needed |
| Default sampler | `AlwaysOn` | `ParentBased` with an `AlwaysOn` root (`parentbased_always_on`) |
| Default console format | `Pretty` | JSON when stdout is not a TTY, pretty when it is |
| `flush()` | `()`, traces + logs only, errors swallowed | `Result<()>`, all three signals, first error reported |
| `record_error` | span status + one `tracing::error!` event (one span event + one log record); no real `exception` event | span-only: status + `exception` event + `error.type`, no log record |

## 1. Swap the dependency

```toml
# Before
[dependencies]
otel-rs = "0.1"

# After
[dependencies]
spectro = "0.3"
```

Feature flags are renamed, and the defaults are flipped:

| otel-rs feature | spectro equivalent |
|---|---|
| `grpc` (default on) | `otlp-grpc` (opt-in; pulls Tokio) |
| `http` (opt-in) | `otlp-http` (default on) |
| `tracing` | `traces` |
| `logs` | `logs` |
| `metrics` | `metrics` |

```toml
# Before: HTTP instead of gRPC
otel-rs = { version = "0.1", default-features = false, features = ["tracing", "logs", "metrics", "http"] }

# After: HTTP is already the default, so this is just the plain dependency
spectro = "0.3"

# After: gRPC, if you still want it (needs a Tokio runtime at init time)
spectro = { version = "0.3", features = ["otlp-grpc"] }
```

New opt-in features with no otel-rs equivalent: `otlp-json`
(OTLP/HTTP+JSON), `prometheus` (scrape endpoint: mountable handler
plus a standalone `:9464` listener), `tokio` (`shutdown_async`),
`test` (`TestTelemetry` harness). See the README feature table.

## 2. Rename the API

Mechanical renames — same builder style, shorter names (the crate
name qualifies them now, so `spectro::Config`, not `spectro::SpectroConfig`):

| otel-rs | spectro | Note |
|---|---|---|
| `OtelConfig` / `OtelConfigBuilder` | `Config` / `ConfigBuilder` | `build()` now returns `Result<Config>` — it can fail with a typed error |
| `OtelGuard` | `Guard` | |
| `OtelError` / `OtelResult` | `Error` / `Result<T>` | See §5 |
| `ExporterConfig` / `ExporterConfigBuilder` | `Exporter` / `ExporterBuilder` | |
| `OtlpProtocol::{Grpc, Http}` | `Protocol::{Grpc, HttpProtobuf, HttpJson}` | Default flipped: `HttpProtobuf` |
| `OtlpCredentials` | `Credentials` | Same variants, plus `Rotating` for short-lived tokens |
| `SamplingStrategy` | `Sampling` | See §4 |
| `LogLevel` | `Level` | Same variants |
| `OutputFormat` | `Format` | Same variants |
| `TracingConfig`, `MetricsConfig` | Same names | Plus new `LogsConfig` (otel-rs had none) |
| `Metrics`, `SpanExt`, `InstrumentedResult`, `TimingContext`, `FilterBuilder`, `try_record!`, `try_record_return!` | Same names | Kept unchanged |
| `OtelConfigBuilder::init().await` | `ConfigBuilder::init()` | Sync — see §3 |
| `init_with_config(config).await` | `init_with_config(config)` | Sync |
| `ErrorContext` trait | Removed | See §5 |

Methods that keep their names: `service_name`, `service_version`,
`environment`, `namespace`, `instance_id`, `exporter`, `tracing`,
`disable_tracing`, `metrics`, `disable_metrics`, `console_output`,
`log_level`, `output_format`, `allow_crate`, `allow_crates`,
`custom_filter`, `attribute`, `metrics()`, `service_name()`,
`shutdown` (but see §3 — it is sync now).

Two renames to watch for:

```rust
// Before
OtelConfig::builder()
    .logging(false)              // disable log export
    .log_level(LogLevel::Info)
    .output_format(OutputFormat::Json)

// After
Config::builder()
    .disable_logging()           // logging(bool) is gone
    .log_level(Level::Info)
    .output_format(Format::Json)
```

## 3. `init()` and `shutdown()` are sync now

This is the one change that touches your `main`. The default path
needs no async runtime at all.

```rust
// Before
use otel_rs::OtelConfig;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut guard = OtelConfig::builder()
        .service_name("my-service")
        .service_version("1.0.0")
        .allow_crate("my_service")
        .init()
        .await?;

    tracing::info!("Hello from my-service!");

    guard.shutdown().await?;
    Ok(())
}
```

```rust
// After
use spectro::Config;

fn main() -> Result<(), spectro::Error> {
    let mut guard = Config::builder()
        .service_name("my-service")
        .service_version("1.0.0")
        .allow_crate("my_service")
        .init()?;

    tracing::info!("Hello from my-service!");

    guard.shutdown()?;
    Ok(())
}
```

Notes:

- Drop the `#[tokio::main]` wrapper unless the rest of your program
  needs Tokio. If you do run under Tokio, `init()` still works — it
  just does not need the runtime.
- `Guard::shutdown()` is sync, idempotent, and reports the first
  export error. If you are inside async code and want the async form,
  enable the `tokio` feature and call `guard.shutdown_async().await?`
  instead — it moves the blocking shutdown onto `spawn_blocking` and
  never blocks a Tokio worker thread.
- `Drop` still does a best-effort flush and never panics, but explicit
  `shutdown()` is the reporting path. A second `init()` returns
  `Err(Error::SubscriberAlreadySet)`, exactly as otel-rs returned
  `Err(OtelError::SubscriberAlreadySet)` — that behaviour is preserved,
  it never panics.
- otel-rs's `flush()` returned `()` and only flushed traces and logs,
  swallowing errors. spectro's `flush()` returns `Result<()>` and flushes
  **all three** providers — traces, logs, *and* metrics — reporting the
  first error:

```rust
// Before
guard.flush();           // traces + logs only, errors swallowed

// After
guard.flush()?;          // traces + logs + metrics, errors reported
```

## 4. Sampling: the default changed, `ParentBased` is real now

otel-rs defaulted to `AlwaysOn` and its `ParentBased` variant was a
unit variant that hard-coded an `AlwaysOn` root — you could not
configure any branch. spectro defaults to `parentbased_always_on` (the
spec default) and `ParentBased` takes all five branches.

```rust
// Before
use otel_rs::{SamplingStrategy, TracingConfig};

TracingConfig::builder()
    .sampling(SamplingStrategy::TraceIdRatio(0.1))
    .build()

// After
use spectro::{Sampling, TracingConfig};

TracingConfig::builder()
    .sampling(Sampling::trace_id_ratio(0.1))
    .build()
```

```rust
// Before: ParentBased meant "AlwaysOn root", nothing configurable
SamplingStrategy::ParentBased

// After: every branch configurable; ParentBased::all is the shortcut
// when every branch should use the same sampler
use spectro::{ParentBased, Sampling};

Sampling::ParentBased(ParentBased::new(Sampling::trace_id_ratio(0.1)))
Sampling::ParentBased(ParentBased::all(Sampling::AlwaysOn))
```

`Sampling` also gains a custom-sampler hook:
`TracingConfigBuilder::custom_sampler(Box<dyn ShouldSample>)` takes
precedence over any `Sampling` strategy. `ShouldSample`,
`SamplingResult`, and `SamplingDecision` are re-exported from the spectro
root, so no direct SDK dependency is needed to write one.

Env vars: `OTEL_TRACES_SAMPLER` now accepts `parentbased_always_off`
and `parentbased_traceidratio` in addition to the four values otel-rs
accepted, `jaeger_remote` / `parentbased_jaeger_remote` are rejected
with a typed error, and sampler ratios are validated to `0.0..=1.0` at
parse time.

## 5. Errors: one enum, no leaked SDK types, no `ErrorContext`

```rust
// Before
use otel_rs::{OtelError, OtelResult};

fn f() -> OtelResult<()> {
    fallible().context("starting telemetry")?;
    Ok(())
}

// After
use spectro::{Error, Result};

fn f() -> Result<()> {
    fallible().map_err(|e| Error::initialization(format!("starting telemetry: {e}")))?;
    Ok(())
}
```

- `OtelError` → `Error`, with five variants: `InvalidConfig`
  (names the bad variable or field and why), `ExporterBuild`,
  `Initialization`, `SubscriberAlreadySet`, `Shutdown`.
- `OtelError::ExporterBuildError(#[from] ExporterBuildError)` leaked
  an SDK error type into the public API; spectro's `ExporterBuild` holds
  a `String`, so no OTel type leaks out.
- `OtelError::UnknownProtocol` is gone: an unknown protocol in
  `OTEL_EXPORTER_OTLP_PROTOCOL` (or a per-signal sibling) is now
  `Error::InvalidConfig` naming the variable. The builder takes a
  typed `Protocol`, so there is no builder path to an unknown
  protocol.
- `OtelError::MetricsShutdown` is gone, folded into `Error::Shutdown`.
- The `ErrorContext` trait (`.context()` / `.with_context()`) is
  removed. Use `Error::invalid_config` / `Error::initialization` /
  `Error::exporter_build` / `Error::shutdown` constructors with
  `map_err`, as above.
- `ConfigBuilder::build()` now returns `Result<Config>`: a bad env
  var fails there with `Error::InvalidConfig` instead of being
  silently ignored. A bad builder value fails later, at `init()`:
  an out-of-range sampling ratio, for example, is rejected by
  `init()`'s validation, not by `build()`. otel-rs's `build()` was
  infallible and its env parsing swallowed bad values
  (`.parse().ok()`, sampler ratio defaulting to `1.0` on bad input).

## 6. Behaviour changes that will surprise you

### No endpoint means console-only — never `localhost:4317`

otel-rs defaulted to `http://localhost:4317` over gRPC: if you forgot
to set an endpoint, it silently exported to a collector that probably
was not there. spectro sends nothing until an endpoint is set, on the
builder or via `OTEL_EXPORTER_OTLP_ENDPOINT`. A per-signal endpoint
overrides the global one for that signal — and it enables export for
that signal on its own: with no global endpoint, a signal with its own
endpoint still exports via OTLP, while signals without any endpoint
stay console-only. With no endpoint at all, `init()` still succeeds
with console-only output and logs one clear line saying telemetry is
not being exported.

If you relied on the implicit localhost default, set it explicitly:

```rust
// Before: no endpoint set anywhere — otel-rs exported to http://localhost:4317
OtelConfig::builder().service_name("my-service").init().await?;

// After: same behaviour, stated explicitly
Config::builder()
    .service_name("my-service")
    .exporter(
        spectro::Exporter::builder()
            .endpoint("http://localhost:4318") // HTTP/protobuf default port
            .build(),
    )
    .init()?;
```

Note the port: the default protocol is HTTP/protobuf now, so the
spec's HTTP port is `4318`, not the gRPC `4317`. For HTTP, spectro always
appends `/v1/<signal>` to the endpoint — generic or per-signal — so
set the base URL with no signal path (`http://localhost:4318`, not
`http://localhost:4318/v1/traces`); otel-rs did the same. For gRPC the
endpoint is used verbatim.

### Spec batch defaults, and your batch settings now apply

otel-rs shipped `TracingConfig` fields — `batch_schedule_delay`,
`max_export_batch_size`, `max_queue_size`, `record_exceptions` —
that were never read: the provider was built with a bare
`with_batch_exporter`, so whatever you configured was silently
ignored. spectro wires three batch fields to the processors — schedule
delay, max queue size, max export batch size — with the spec defaults
pinned by tests (batch span processor: 5000 ms schedule delay /
2048 queue / 512 batch / 30 s timeout; batch log processor: 1000 ms /
2048 / 512; the log timeout has no knob in the thread-based
processor, the spec default is 30 s; metrics export every 60 s).
Two more fields exist but are validated, not applied:
`batch_export_timeout` and `batch_max_concurrent_exports` (and the
matching `OTEL_BSP_EXPORT_TIMEOUT` /
`OTEL_BSP_MAX_CONCURRENT_EXPORTS` variables) are accepted and
checked, then ignored — SDK 0.33 gates those setters behind its
experimental async-runtime batch processor, which spectro does not use.

```rust
// Before: these three setters existed but did nothing
TracingConfig::builder()
    .batch_schedule_delay(Duration::from_secs(5))
    .max_export_batch_size(512)
    .max_queue_size(2048)
    .build()

// After: same setters, now honoured
spectro::TracingConfig::builder()
    .batch_schedule_delay(Duration::from_secs(5))
    .batch_max_queue_size(2048)
    .batch_max_export_batch_size(512)
    .build()

// `batch_export_timeout` and `batch_max_concurrent_exports` also
// exist as setters, but setting them has no effect yet — see above.
```

`record_exceptions` has no equivalent: exception recording is always
available through `record_error` (§7), not a toggle. A full queue
still drops and counts rather than backpressuring the request path,
and export never does I/O on the request path.

### JSON logs by default when not a TTY

otel-rs defaulted to `OutputFormat::Pretty` everywhere. spectro resolves
the format from the terminal: JSON when stdout is not a TTY (servers,
containers, CI), pretty when it is. An explicitly configured `Format`
always wins. Every JSON line carries `trace_id` and `span_id` when the
event is inside a span.

```rust
// Before: pretty output even in production, unless you set Json
OtelConfig::builder().output_format(OutputFormat::Json)

// After: Json is the non-TTY default, so this line is usually unneeded;
// set it only to force a format regardless of TTY
Config::builder().output_format(Format::Json)
```

### `record_error` is span-only now

otel-rs's `record_error` set the span status to Error and emitted a
`tracing::error!` event — which the OpenTelemetry layer turned into
a span event and the log bridge turned into a log record you never
asked for. It also tried to record `exception.message` /
`exception.type` as tracing span fields, but those only stick when
the span declared them up front, which ordinary `#[instrument]`
spans do not — so the exported span normally carried no `exception`
event and no exception attributes at all. spectro records span-only:
Error status, a real OTel `exception` event (`exception.message`,
`exception.type`, `exception.stacktrace` when supplied), and the
`error.type` attribute. If the error belongs in logs too, log it at
the call site.

```rust
// Before: one call, one span event + one log record, no exception event
Span::current().record_error(&err);

// After: one call, one exception span event, no log record
Span::current().record_error(&err);
tracing::error!(%err, "request failed"); // only if it belongs in logs
```

`SpanExt`, `InstrumentedResult`, `TimingContext`, `try_record!`, and
`try_record_return!` are unchanged and delegate to the new behaviour.
`SpanExt::record_exception` is unchanged.

### Environment variables: the full set, validated

otel-rs read seven variables (`OTEL_SERVICE_NAME`,
`OTEL_EXPORTER_OTLP_ENDPOINT`, `OTEL_EXPORTER_OTLP_PROTOCOL`,
`OTEL_EXPORTER_OTLP_HEADERS`, `OTEL_EXPORTER_OTLP_TIMEOUT`,
`OTEL_TRACES_SAMPLER`, `OTEL_TRACES_SAMPLER_ARG`) and silently
ignored bad values. spectro implements the full `OTEL_*` set — per-signal
exporter settings, signal selection (`OTEL_{TRACES,METRICS,LOGS}_EXPORTER`,
including `prometheus` for metrics), propagation
(`OTEL_PROPAGATORS`), batching (`OTEL_BSP_*`, `OTEL_BLRP_*`),
`OTEL_METRIC_EXPORT_INTERVAL`, span limits, `OTEL_SDK_DISABLED`,
`OTEL_RESOURCE_ATTRIBUTES` — with builder > env > defaults
precedence, and bad values fail `build()`/`init()` with
`Error::InvalidConfig` naming the variable. See the README's
environment-variable table for the full list.

Two precedence nuances. First, a builder-set value wins over a
*valid* env value — but a *bad* env value fails `build()` with
`Error::InvalidConfig` even when the builder overrides that setting,
so unset or fix the variable rather than relying on the builder to
mask it. Second, an explicitly built sub-config wins over
`OTEL_SDK_DISABLED=true`.

## 7. Metrics: named meters, and the `metrics`-crate bridge

The convenience constructors (`counter`, `f64_counter`, `histogram`,
`gauge`, `up_down_counter`) keep their names and signatures. What
changed:

- otel-rs used one meter, `"otel-rs"`, for everything.
  `Metrics::meter(name)` gives a named instrumentation scope per
  crate or module; `*_builder` constructors add units and
  descriptions (use `s` for durations, per semconv).
- New instrument kinds: observable variants with callbacks and
  `bound_*` handles that cache a fixed attribute set for hot paths.
- New: Views (`MetricsConfigBuilder::view`) for instrument selection,
  rename, attribute keys, aggregation, and a per-stream cardinality
  limit (default 2000 distinct attribute combinations; overflow folds
  into one point marked `otel.metric.overflow=true`).
- New: a `metrics`-crate recorder bridge —
  `metrics.install_metrics_recorder()?` on the handle — so existing
  `counter!` / `gauge!` / `histogram!` call sites work unchanged.
- Exemplars: SDK 0.33 has no exemplar-filter API and exports none, so
  no exemplar filter is configurable in spectro either. When the SDK
  gains a filter, spectro will default it to trace-based, keeping only
  the `trace_id`/`span_id` labels and a label budget of 128 code points.

## 8. What is new in spectro (no otel-rs equivalent)

- **Per-signal exporter overrides** (`TracingConfig` / `LogsConfig` /
  `MetricsConfig` each take their own `Exporter`, or an
  `ExporterKind`: `otlp` / `console` / `none`, plus `prometheus` for
  metrics). A per-signal `Exporter` overrides the global one for
  that signal (endpoint, credentials, timeout) — and a per-signal
  endpoint enables export for that signal on its own, with no global
  endpoint needed.
- **Auth & TLS**: `Credentials::Rotating` (a callback re-invoked on
  every export attempt for short-lived tokens, never logged),
  `TlsConfig` (custom CA file, mTLS client cert/key, dev-only
  `insecure_skip_verify` for HTTP), `RetryPolicy` (default max 3,
  exponential backoff + jitter, 429/502/503/504, honours
  `Retry-After`).
- **Console exporters** via the official `opentelemetry-stdout`:
  per-signal stdout export — `Console` now really exports (logs
  appear twice: the `fmt` line plus the OTel record; escape hatch
  `.console_output(false)`).
- **Rolling file log appender** (`FileAppenderConfig`: directory,
  prefix, `Daily` / `Never` rotation, keep-N retention), flushed on
  `Guard` shutdown.
- **Prometheus** (`prometheus` feature): `Scraper` / `ScrapeResponse`
  / `Listener`, a mountable `/metrics` handler and a standalone
  listener (`:9464` by default).
- **Resource detection**: env, host, OS, process, container, and
  Kubernetes detectors run best-effort at init and never fail it;
  `service.instance.id` is generated (UUID v4) when unset; a custom
  detector hook is available as
  `ConfigBuilder::resource_detector(|| vec![("region".to_string(),
  "ap-southeast-1".to_string())])`.
- **Propagation**: B3, B3-multi, Jaeger, and X-Ray as opt-in legacy
  formats alongside the default W3C TraceContext + Baggage.
- **`TestTelemetry`** (`test` feature): in-memory capture of spans,
  logs, and metrics for downstream tests, with `init_test()`, a scoped
  `subscriber()`, and `spans()` / `logs()` / `metrics()` accessors.
  Assert *before* shutting down — shutdown wipes the captured spans
  and logs.
- **Semconv HTTP helpers**: `spectro::semconv` records a finished HTTP
  server exchange as a span plus one `http.server.request.duration`
  histogram measurement. Labels carry the route pattern, never the
  concrete URL, user IDs, or request bodies.
- **`Redactor` trait**: the redaction extension point ships in v1.0;
  built-in patterns arrive in v1.1.
- **Known gaps, documented in the README**: six spec variables
  cannot be honoured, and they fail in two different ways.
  **Validated but not applied** (a bad value still fails `init()`
  with a typed error naming the variable; a good value is accepted
  and then has no effect): `OTEL_BSP_EXPORT_TIMEOUT` and
  `OTEL_BSP_MAX_CONCURRENT_EXPORTS` — the SDK gates both setters
  behind the experimental
  `experimental_trace_batch_span_processor_with_async_runtime` feature,
  and the thread-based batch processor spectro uses ignores both
  fields. **Not read at all** (setting them has no effect and produces
  no error): `OTEL_BLRP_EXPORT_TIMEOUT` (the log batch timeout field
  itself only exists behind the experimental
  `experimental_logs_batch_log_processor_with_async_runtime` feature),
  `OTEL_METRIC_EXPORT_TIMEOUT` (the periodic reader has no timeout
  setter — its docs say the exporter enforces timeouts),
  `OTEL_SPAN_ATTRIBUTE_VALUE_LENGTH_LIMIT` (no such field in SDK
  `SpanLimits`; spectro does not truncate values itself, because the
  SDK enforces the other span limits at record time inside `Span` and
  an export-time rewrite would be a second limit layer the SDK cannot
  see), and `OTEL_METRICS_EXEMPLAR_FILTER` (no exemplar-filter API in
  the SDK — all metric aggregators in SDK 0.33 hardcode empty
  exemplars, so no exemplar is ever exported, whatever the filter
  setting). When the SDK gains a filter, spectro will default it to
  trace-based, keeping only the `trace_id`/`span_id` labels and a
  label budget of 128 code points. OTLP/gRPC requires a running Tokio
  runtime at exporter-build time; drop counts are log-only in SDK
  0.33, so `shutdown()` cannot yet report them (S6, v1.1).

## 9. Checklist

1. `otel-rs` → `spectro` in `Cargo.toml`; rename `grpc`/`http`/`tracing`
   features to `otlp-grpc`/`otlp-http`/`traces` (or drop them — HTTP
   is the default now).
2. Rename `OtelConfig` → `Config`, `OtelGuard` → `Guard`,
   `OtelError` → `Error`, `ExporterConfig` → `Exporter`,
   `OtlpProtocol` → `Protocol`, `OtlpCredentials` → `Credentials`,
   `SamplingStrategy` → `Sampling`, `LogLevel` → `Level`,
   `OutputFormat` → `Format`.
3. Remove `.await` from `init()` and `shutdown()`; remove
   `#[tokio::main]` unless the rest of your program needs Tokio.
4. `.logging(false)` → `.disable_logging()`.
5. Set an endpoint explicitly if you relied on the implicit
   `localhost:4317` — and use port `4318` for HTTP/protobuf. Set it
   on the global exporter (or `OTEL_EXPORTER_OTLP_ENDPOINT`), or on
   a signal's own exporter to export just that signal.
6. `guard.flush()` → `guard.flush()?` (it now returns `Result` and
   covers metrics too).
7. Replace `ErrorContext` (`.context()` / `.with_context()`) with
   `map_err` into `Error::initialization` / `Error::invalid_config`.
8. If you set batch fields, check the effective values: schedule
   delay, max queue size, and max export batch size are honoured
   now, where otel-rs ignored them — but `batch_export_timeout`
   and `batch_max_concurrent_exports` are validated and then
   ignored, so don't rely on them yet.
9. If you depended on the `tracing::error!` event from
   `record_error`, add an explicit `tracing::error!` at the call site.
10. Run your tests: a bad env var that otel-rs silently ignored now
    fails `init()` with a typed error naming the variable — that is
    the fix working, not a regression.
