//! A redacting event formatter for console and file output.
//!
//! [`RedactingFormatEvent`] wraps any [`FormatEvent`] implementation:
//! the inner formatter renders the event into a buffer, the redactor
//! scrubs the rendered text, and the scrubbed text is written out.
//! This is the pre-local-log redaction point — it covers the pretty,
//! compact, and JSON console formats and the JSON file appender,
//! including the trace/span IDs the JSON formatter adds.

use std::sync::Arc;

use tracing_subscriber::fmt::FmtContext;
use tracing_subscriber::fmt::format::{FormatEvent, Writer};
use tracing_subscriber::registry::LookupSpan;

use super::Redactor;

/// Wraps `inner`, scrubbing every rendered event with `redactor`
/// before it is written.
///
/// The inner formatter is usually the pretty/compact formatter or the
/// [`JsonWithTraceIds`](crate::init::JsonWithTraceIds) JSON formatter;
/// the wrapper is format-agnostic.
#[derive(Debug)]
pub(crate) struct RedactingFormatEvent<F> {
    inner: F,
    redactor: Arc<dyn Redactor>,
}

impl<F> RedactingFormatEvent<F> {
    /// Wrap `inner` so rendered events are scrubbed with `redactor`.
    pub(crate) fn new(inner: F, redactor: Arc<dyn Redactor>) -> Self {
        Self { inner, redactor }
    }
}

impl<S, N, F> FormatEvent<S, N> for RedactingFormatEvent<F>
where
    S: tracing::Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> tracing_subscriber::fmt::format::FormatFields<'a> + 'static,
    F: FormatEvent<S, N>,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &tracing::Event<'_>,
    ) -> std::fmt::Result {
        let mut rendered = String::new();
        self.inner.format_event(ctx, Writer::new(&mut rendered), event)?;
        writer.write_str(&self.redactor.redact_text(&rendered))
    }
}
