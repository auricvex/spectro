//! Subscriber layers: the console fmt layer and the file appender
//! layer, each with the allow-list filter applied per layer (Option A,
//! docs/allow-crate-option.md), and the JSON formatter that adds the
//! current span's trace and span IDs to every line.

use std::io::IsTerminal;

use tracing_subscriber::fmt::FmtContext;
use tracing_subscriber::fmt::format::{FormatEvent, JsonFields, Writer};
use tracing_subscriber::fmt::writer::MakeWriter;
use tracing_subscriber::{Layer, Registry, fmt};

use crate::config::level::resolve_format;
use crate::config::{Config, Format};
use crate::error::Result;
use crate::filter::build_env_filter;
use crate::redaction::format::RedactingFormatEvent;

/// The always-present subscriber layers: when enabled, the console fmt
/// layer, with the allow-list filter applied to it (Option A,
/// docs/allow-crate-option.md).
///
/// The filter is applied per layer with `.with_filter(...)`, not as a
/// sibling layer: a `Vec` of layers returns the maximum callsite
/// interest across its elements, and the fmt layer's `always()` would
/// defeat a sibling `EnvFilter`, so `allow_crate` had no observable
/// effect on console output until this change. The OpenTelemetry span
/// and log layers are pushed separately in `init.rs` and stay
/// unfiltered — sampling, not the log filter, decides what traces are
/// kept.
pub(crate) fn base_layers(config: &Config) -> Vec<Box<dyn Layer<Registry> + Send + Sync>> {
    let mut layers: Vec<Box<dyn Layer<Registry> + Send + Sync>> = Vec::new();

    if config.enable_console_output {
        layers.push(console_layer(config, std::io::stdout));
    }
    layers
}

/// The console fmt layer for `config`, writing to `writer`, with the
/// allow-list filter applied.
///
/// `base_layers` passes `std::io::stdout`; tests pass a capturing
/// writer to pin the filtering behaviour.
pub(crate) fn console_layer<W>(config: &Config, writer: W) -> Box<dyn Layer<Registry> + Send + Sync>
where
    W: for<'a> MakeWriter<'a> + Send + Sync + 'static,
{
    // The console layer writes to stdout, so TTY detection reads
    // stdout: pretty for a human, JSON for a pipe or collector.
    let format = resolve_format(std::io::stdout().is_terminal(), config.output_format);
    let filter = build_env_filter(config);
    // Every rendered line is scrubbed by the redactor before it is
    // written, whatever the format — see `RedactingFormatEvent`.
    let redactor = config.redactor.clone();
    match format {
        Format::Pretty => Box::new(
            fmt::layer()
                .event_format(RedactingFormatEvent::new(fmt::format().pretty(), redactor))
                .with_writer(writer)
                .with_filter(filter),
        ),
        Format::Compact => Box::new(
            fmt::layer()
                .event_format(RedactingFormatEvent::new(fmt::format().compact(), redactor))
                .with_writer(writer)
                .with_filter(filter),
        ),
        Format::Json => Box::new(
            fmt::layer()
                .json()
                .event_format(RedactingFormatEvent::new(
                    JsonWithTraceIds { inner: fmt::format::json() },
                    redactor,
                ))
                .with_writer(writer)
                .with_filter(filter),
        ),
    }
}

/// Open the file appender and push its JSON layer, if configured.
///
/// Returns the appender — kept alive by the guard for flushing — or
/// `None` when no file appender is configured. The layer writes JSON
/// lines (with trace/span IDs, like the console JSON format) to
/// rolling daily files; see `crate::file_appender`.
///
/// # Errors
///
/// Returns an error when the appender cannot be built (for example a
/// missing directory or an unopenable log file).
pub(crate) fn file_appender_layer(
    config: &Config,
    layers: &mut Vec<Box<dyn Layer<Registry> + Send + Sync>>,
) -> Result<Option<crate::file_appender::FileAppender>> {
    let Some(file_config) = &config.file_appender else { return Ok(None) };
    let appender = crate::file_appender::FileAppender::new(file_config)?;
    let format = RedactingFormatEvent::new(
        JsonWithTraceIds { inner: fmt::format::json() },
        config.redactor.clone(),
    );
    // Same per-layer filter as the console layer (Option A,
    // docs/allow-crate-option.md): the file layer is gated by
    // `allow_crate` / `RUST_LOG` exactly like the console layer.
    let layer = fmt::layer()
        .json()
        .event_format(format)
        .with_writer(appender.clone())
        .with_ansi(false)
        .with_filter(build_env_filter(config));
    layers.push(Box::new(layer));
    Ok(Some(appender))
}

/// JSON console formatter that adds the current span's OpenTelemetry
/// `trace_id` and `span_id` to every line.
///
/// `tracing_subscriber`'s stock JSON formatter has no hook for extra
/// top-level keys, so this formats each event with it into a buffer and
/// inserts the two keys right after the opening `{`. The stock output
/// always starts with `{`; if it ever did not, the line is written
/// unchanged. When the event is outside any span — or the `traces`
/// feature is off — the keys are omitted entirely rather than emitted
/// as null.
///
/// The `FormatEvent` impl is concrete over `(Registry, JsonFields)`:
/// `base_layers` always boxes layers over `Registry`, so that is the
/// only composition this formatter ever needs. Make it generic if it is
/// ever reused in another composition.
#[derive(Debug)]
pub(crate) struct JsonWithTraceIds {
    pub(crate) inner: fmt::format::Format<fmt::format::Json>,
}

impl FormatEvent<Registry, JsonFields> for JsonWithTraceIds {
    fn format_event(
        &self,
        ctx: &FmtContext<'_, Registry, JsonFields>,
        mut writer: Writer<'_>,
        event: &tracing::Event<'_>,
    ) -> std::fmt::Result {
        let mut line = String::new();
        self.inner.format_event(ctx, Writer::new(&mut line), event)?;
        // Insert only into a real JSON object (the stock output always
        // starts with `{`); otherwise write the line unchanged.
        if let Some((trace_id, span_id)) = current_span_context().filter(|_| line.starts_with('{'))
        {
            line.insert_str(1, &format!("\"trace_id\":\"{trace_id}\",\"span_id\":\"{span_id}\","));
        }
        writer.write_str(&line)
    }
}

/// The OpenTelemetry trace and span IDs for the span an event belongs
/// to, if any.
///
/// This reads the ambient OpenTelemetry context — `Context::current()`
/// — rather than asking the tracing dispatcher for the current span.
/// That distinction matters: the dispatcher is unavailable inside a
/// layer callback. Event dispatch runs inside a `get_default` closure,
/// which holds the dispatcher's reentrancy guard, so any nested
/// `get_default` — and therefore `Span::current()`,
/// `dispatch.current_span()`, and `get_otel_context` — returns an empty
/// dispatcher while an event is being formatted (verified
/// empirically: all three come back empty inside `format_event`,
/// while they work from ordinary code). The ambient context, by
/// contrast, is attached to the thread by the OpenTelemetry layer's
/// `on_enter` (its default `context_activation` is on) and detached
/// on exit, so it is exactly the entered span's context while an
/// event inside that span is formatted — with no dispatcher involved
/// and no private `tracing-opentelemetry` types needed.
///
/// With the `traces` feature off there is no `OpenTelemetryLayer`, so
/// there is never a context to report. The IDs are the 32- and 16-digit
/// lowercase hex of the trace and span IDs.
fn current_span_context() -> Option<(String, String)> {
    #[cfg(feature = "traces")]
    {
        use opentelemetry::trace::TraceContextExt as _;
        let span_context = opentelemetry::Context::current().span().span_context().clone();
        if span_context.is_valid() {
            return Some((span_context.trace_id().to_string(), span_context.span_id().to_string()));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex, MutexGuard};

    use tracing_subscriber::layer::SubscriberExt as _;

    use super::*;
    use crate::filter::build_env_filter_with_rust_log;

    fn test_config() -> Config {
        Config::builder()
            .service_name("layers-test")
            .allow_crate("my_service")
            .build()
            .expect("config builds")
    }

    /// A capturing writer: `Arc<Mutex<Vec<u8>>>` does not implement
    /// `MakeWriter` (`&Mutex` is not `io::Write`), so this small
    /// wrapper locks the buffer per write instead.
    #[derive(Clone, Debug)]
    struct SharedWriter(Arc<Mutex<Vec<u8>>>);

    struct SharedWriterGuard<'a>(MutexGuard<'a, Vec<u8>>);

    impl std::io::Write for SharedWriterGuard<'_> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.write(buf)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.0.flush()
        }
    }

    impl<'a> MakeWriter<'a> for SharedWriter {
        type Writer = SharedWriterGuard<'a>;

        fn make_writer(&'a self) -> Self::Writer {
            SharedWriterGuard(self.0.lock().expect("writer lock is never poisoned"))
        }
    }

    /// Read what a capturing writer received.
    fn captured_text(writer: &SharedWriter) -> String {
        let bytes = writer.0.lock().expect("writer lock is never poisoned").clone();
        String::from_utf8(bytes).expect("fmt output is valid UTF-8")
    }

    #[test]
    fn per_layer_filter_blocks_unallowed_crates() {
        let config = test_config();
        let writer = SharedWriter(Arc::new(Mutex::new(Vec::new())));
        let layer = console_layer(&config, writer.clone());
        let subscriber = tracing_subscriber::registry().with(layer);
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(target: "my_service", "allowed line");
            tracing::info!(target: "other_crate", "blocked line");
            tracing::info!(target: "spectro", "spectro default line");
            tracing::info!(target: "opentelemetry_sdk", "sdk default line");
        });
        let text = captured_text(&writer);
        assert!(text.contains("allowed line"), "allowed crate reaches the writer: {text}");
        assert!(!text.contains("blocked line"), "blocked crate is filtered out: {text}");
        assert!(text.contains("spectro default line"), "spectro stays visible by default: {text}");
        assert!(
            text.contains("sdk default line"),
            "opentelemetry_sdk stays visible by default: {text}"
        );
    }

    #[test]
    fn rust_log_overrides_the_built_filter() {
        let config = test_config();
        let writer = SharedWriter(Arc::new(Mutex::new(Vec::new())));
        let filter = build_env_filter_with_rust_log(&config, Some("trace".to_string()));
        let layer = fmt::layer().with_writer(writer.clone()).with_filter(filter);
        let subscriber = tracing_subscriber::registry().with(layer);
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(target: "other_crate", "blocked without RUST_LOG, visible with it");
        });
        let text = captured_text(&writer);
        assert!(
            text.contains("blocked without RUST_LOG, visible with it"),
            "RUST_LOG=trace lets the blocked crate through: {text}"
        );
    }

    #[test]
    fn console_layer_redacts_secrets_in_json_and_pretty_lines() {
        for format in [Format::Json, Format::Pretty] {
            let config = Config::builder()
                .service_name("layers-test")
                .allow_crate("my_service")
                .output_format(format)
                .build()
                .expect("config builds");
            let writer = SharedWriter(Arc::new(Mutex::new(Vec::new())));
            let layer = console_layer(&config, writer.clone());
            let subscriber = tracing_subscriber::registry().with(layer);
            tracing::subscriber::with_default(subscriber, || {
                tracing::info!(
                    target: "my_service",
                    password = "hunter2",
                    user_email = "ade@example.com",
                    "login for ade@example.com"
                );
            });
            let text = captured_text(&writer);
            assert!(!text.contains("hunter2"), "password must be redacted ({format:?}): {text}");
            assert!(
                !text.contains("ade@example.com"),
                "email must be redacted ({format:?}): {text}"
            );
            assert!(text.contains("[redacted]"), "redaction must be visible ({format:?}): {text}");
            assert!(text.contains("login for"), "the message itself stays ({format:?}): {text}");
        }
    }

    #[test]
    fn console_layer_with_redaction_off_passes_secrets_through() {
        use crate::redaction::RedactionMode;

        let config = Config::builder()
            .service_name("layers-test")
            .allow_crate("my_service")
            .output_format(Format::Json)
            .redaction_mode(RedactionMode::Off)
            .build()
            .expect("config builds");
        let writer = SharedWriter(Arc::new(Mutex::new(Vec::new())));
        let layer = console_layer(&config, writer.clone());
        let subscriber = tracing_subscriber::registry().with(layer);
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(target: "my_service", password = "hunter2", "login");
        });
        let text = captured_text(&writer);
        assert!(text.contains("hunter2"), "off mode passes values through: {text}");
    }
}
