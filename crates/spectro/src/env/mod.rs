//! Standard `OTel` environment variable parsing.
//!
//! Reads the following variables (all optional, builder values take
//! precedence). An empty value behaves as unset.
//!
//! | Variable | Maps to |
//! |---|
//! | `OTEL_SERVICE_NAME` | service name |
//! | `OTEL_RESOURCE_ATTRIBUTES` | resource attributes (`key=value,...`) |
//! | `OTEL_SDK_DISABLED` | disable all signals (`true` / `false`) |
//! | `OTEL_EXPORTER_OTLP_ENDPOINT` | collector endpoint |
//! | `OTEL_EXPORTER_OTLP_PROTOCOL` | `grpc`, `http/protobuf`, or `http/json` |
//! | `OTEL_EXPORTER_OTLP_HEADERS` | comma-separated `key=value` pairs |
//! | `OTEL_EXPORTER_OTLP_TIMEOUT` | export timeout in milliseconds |
//! | `OTEL_EXPORTER_OTLP_COMPRESSION` | `gzip` or `none` |
//! | `OTEL_EXPORTER_OTLP_{TRACES,METRICS,LOGS}_ENDPOINT` | per-signal endpoint |
//! | `OTEL_EXPORTER_OTLP_{TRACES,METRICS,LOGS}_HEADERS` | per-signal headers |
//! | `OTEL_EXPORTER_OTLP_{TRACES,METRICS,LOGS}_PROTOCOL` | per-signal protocol |
//! | `OTEL_EXPORTER_OTLP_{TRACES,METRICS,LOGS}_TIMEOUT` | per-signal timeout (ms) |
//! | `OTEL_EXPORTER_OTLP_{TRACES,METRICS,LOGS}_COMPRESSION` | per-signal compression |
//! | `OTEL_TRACES_EXPORTER`, `OTEL_METRICS_EXPORTER`, `OTEL_LOGS_EXPORTER` | `otlp`, `console`, `none` (+ `prometheus` for metrics) |
//! | `OTEL_TRACES_SAMPLER` | sampling strategy name |
//! | `OTEL_TRACES_SAMPLER_ARG` | sampler argument (e.g., ratio) |
//! | `OTEL_PROPAGATORS` | comma-separated propagator names |
//! | `OTEL_BSP_SCHEDULE_DELAY`, `OTEL_BSP_EXPORT_TIMEOUT`, `OTEL_BSP_MAX_QUEUE_SIZE`, `OTEL_BSP_MAX_EXPORT_BATCH_SIZE`, `OTEL_BSP_MAX_CONCURRENT_EXPORTS` | trace batching |
//! | `OTEL_BLRP_SCHEDULE_DELAY`, `OTEL_BLRP_MAX_QUEUE_SIZE`, `OTEL_BLRP_MAX_EXPORT_BATCH_SIZE` | log batching |
//! | `OTEL_METRIC_EXPORT_INTERVAL` | metric export interval (ms) |
//! | `OTEL_SPAN_ATTRIBUTE_COUNT_LIMIT`, `OTEL_SPAN_EVENT_COUNT_LIMIT`, `OTEL_SPAN_LINK_COUNT_LIMIT`, `OTEL_ATTRIBUTE_COUNT_LIMIT` | span limits |
//! | `SPECTRO_PII_REDACTION_MODE` | redaction mode: `off`, `standard` (default), or `strict` |
//!
//! Parsing is strict: a set variable with a value that cannot be parsed
//! fails with [`Error::InvalidConfig`] naming the variable, instead of
//! being silently ignored. The one exception is the `*_HEADERS`
//! variables, where malformed `key=value` pairs are skipped and the rest
//! are kept.
//!
//! Four spec variables are deliberately *not* read, because SDK 0.33
//! exposes no way to wire them: `OTEL_BLRP_EXPORT_TIMEOUT` (the log
//! batch timeout field itself only exists behind the experimental
//! `experimental_logs_batch_log_processor_with_async_runtime` feature),
//! `OTEL_METRIC_EXPORT_TIMEOUT` (the periodic reader has no timeout
//! setter — its docs say the exporter enforces timeouts),
//! `OTEL_SPAN_ATTRIBUTE_VALUE_LENGTH_LIMIT` (no such field in SDK
//! `SpanLimits`; spectro does not truncate values itself, because the
//! SDK enforces the other span limits at record time inside `Span` and
//! an export-time rewrite would be a second limit layer the SDK cannot
//! see), and `OTEL_METRICS_EXEMPLAR_FILTER` (no exemplar-filter API
//! exists). Claiming them without wiring them would be dead config.

mod parse;

use std::collections::HashMap;
use std::time::Duration;

use parse::{
    parse_bool, parse_compression_value, parse_exporter_kind, parse_headers_value, parse_millis,
    parse_propagators_value, parse_protocol_value, parse_redaction_mode_value,
    parse_resource_attributes, parse_sampler_value, parse_u32, parse_usize,
};

use crate::config::batch::BatchSettings;
use crate::config::signals::SpanLimits;
use crate::config::{Compression, ExporterKind, Propagator, Protocol, Sampling};
use crate::error::Error;
use crate::redaction::RedactionMode;

/// Per-signal exporter environment variables.
#[derive(Debug, Default, Clone)]
pub(crate) struct SignalEnv {
    /// Endpoint from `OTEL_EXPORTER_OTLP_<SIGNAL>_ENDPOINT`.
    pub endpoint: Option<String>,
    /// Headers from `OTEL_EXPORTER_OTLP_<SIGNAL>_HEADERS`.
    pub headers: Option<HashMap<String, String>>,
    /// Protocol from `OTEL_EXPORTER_OTLP_<SIGNAL>_PROTOCOL`.
    pub protocol: Option<Protocol>,
    /// Timeout from `OTEL_EXPORTER_OTLP_<SIGNAL>_TIMEOUT` (milliseconds).
    pub timeout: Option<Duration>,
    /// Compression from `OTEL_EXPORTER_OTLP_<SIGNAL>_COMPRESSION`.
    pub compression: Option<Compression>,
}

/// Parsed `OTel` environment variables (all optional).
#[derive(Debug, Default, Clone)]
pub(crate) struct EnvConfig {
    /// Service name from `OTEL_SERVICE_NAME`.
    pub service_name: Option<String>,
    /// Resource attributes from `OTEL_RESOURCE_ATTRIBUTES`.
    pub resource_attributes: Vec<(String, String)>,
    /// Whether `OTEL_SDK_DISABLED` is `true`.
    pub sdk_disabled: bool,
    /// Collector endpoint from `OTEL_EXPORTER_OTLP_ENDPOINT`.
    pub endpoint: Option<String>,
    /// OTLP protocol from `OTEL_EXPORTER_OTLP_PROTOCOL`.
    pub protocol: Option<Protocol>,
    /// Export headers from `OTEL_EXPORTER_OTLP_HEADERS`.
    pub headers: Option<HashMap<String, String>>,
    /// Export timeout from `OTEL_EXPORTER_OTLP_TIMEOUT` (milliseconds).
    pub timeout: Option<Duration>,
    /// Compression from `OTEL_EXPORTER_OTLP_COMPRESSION`.
    pub compression: Option<Compression>,
    /// Per-signal exporter variables for traces.
    pub traces: SignalEnv,
    /// Per-signal exporter variables for metrics.
    pub metrics: SignalEnv,
    /// Per-signal exporter variables for logs.
    pub logs: SignalEnv,
    /// Signal selection from `OTEL_TRACES_EXPORTER`.
    pub traces_kind: Option<ExporterKind>,
    /// Signal selection from `OTEL_METRICS_EXPORTER`.
    pub metrics_kind: Option<ExporterKind>,
    /// Signal selection from `OTEL_LOGS_EXPORTER`.
    pub logs_kind: Option<ExporterKind>,
    /// Sampling strategy from `OTEL_TRACES_SAMPLER` (+ `_ARG`).
    pub sampler: Option<Sampling>,
    /// Propagators from `OTEL_PROPAGATORS`.
    pub propagators: Option<Vec<Propagator>>,
    /// Trace batch settings from `OTEL_BSP_*`.
    pub traces_batch: BatchSettings,
    /// Log batch settings from `OTEL_BLRP_*`.
    pub logs_batch: BatchSettings,
    /// Metric export interval from `OTEL_METRIC_EXPORT_INTERVAL` (ms).
    pub metric_export_interval: Option<Duration>,
    /// Span limits from `OTEL_SPAN_*_LIMIT` / `OTEL_ATTRIBUTE_COUNT_LIMIT`.
    pub span_limits: SpanLimits,
    /// Redaction mode from `SPECTRO_PII_REDACTION_MODE`.
    pub redaction_mode: Option<RedactionMode>,
}

/// Read standard `OTel` environment variables from the process.
///
/// # Errors
///
/// Returns [`Error::InvalidConfig`] naming the variable when a set value
/// cannot be parsed.
pub(crate) fn read_env() -> Result<EnvConfig, Error> {
    read_env_from_fn(&|name| std::env::var(name).ok())
}

/// Read standard `OTel` environment variables from an explicit map.
///
/// The same parsing as [`read_env`], but deterministic: tests build a
/// map instead of mutating the process environment (which is shared by
/// every test in the process).
///
/// # Errors
///
/// Returns [`Error::InvalidConfig`] naming the variable when a set value
/// cannot be parsed.
#[cfg(test)]
pub(crate) fn read_env_from(vars: &HashMap<String, String>) -> Result<EnvConfig, Error> {
    read_env_from_fn(&|name| vars.get(name).cloned())
}

/// Read the per-signal exporter variables for one signal (`TRACES`,
/// `METRICS`, or `LOGS`). `get` must already treat empty values as
/// unset (see [`read_env_from_fn`]).
fn read_signal_env(get: &dyn Fn(&str) -> Option<String>, signal: &str) -> Result<SignalEnv, Error> {
    // Error messages must name the variable, and variable names are
    // `&'static str` in [`Error`], so resolve them up front.
    let (protocol_var, timeout_var, compression_var) = match signal {
        "TRACES" => (
            "OTEL_EXPORTER_OTLP_TRACES_PROTOCOL",
            "OTEL_EXPORTER_OTLP_TRACES_TIMEOUT",
            "OTEL_EXPORTER_OTLP_TRACES_COMPRESSION",
        ),
        "METRICS" => (
            "OTEL_EXPORTER_OTLP_METRICS_PROTOCOL",
            "OTEL_EXPORTER_OTLP_METRICS_TIMEOUT",
            "OTEL_EXPORTER_OTLP_METRICS_COMPRESSION",
        ),
        _ => (
            "OTEL_EXPORTER_OTLP_LOGS_PROTOCOL",
            "OTEL_EXPORTER_OTLP_LOGS_TIMEOUT",
            "OTEL_EXPORTER_OTLP_LOGS_COMPRESSION",
        ),
    };
    let endpoint = get(&format!("OTEL_EXPORTER_OTLP_{signal}_ENDPOINT"));
    let headers = get(&format!("OTEL_EXPORTER_OTLP_{signal}_HEADERS"))
        .map(|raw| parse_headers_value(&raw))
        .filter(|headers| !headers.is_empty());
    let protocol = match get(&format!("OTEL_EXPORTER_OTLP_{signal}_PROTOCOL")) {
        Some(raw) => Some(parse_protocol_value(protocol_var, &raw)?),
        None => None,
    };
    let timeout = match get(&format!("OTEL_EXPORTER_OTLP_{signal}_TIMEOUT")) {
        Some(raw) => Some(parse_millis(timeout_var, &raw)?),
        None => None,
    };
    let compression = match get(&format!("OTEL_EXPORTER_OTLP_{signal}_COMPRESSION")) {
        Some(raw) => parse_compression_value(compression_var, &raw)?,
        None => None,
    };
    Ok(SignalEnv { endpoint, headers, protocol, timeout, compression })
}

/// Read standard `OTel` environment variables through a lookup function.
///
/// Empty values behave as unset.
/// Look up one variable; a set-but-empty value behaves as unset.
fn lookup(get: &dyn Fn(&str) -> Option<String>, name: &str) -> Option<String> {
    get(name).filter(|raw| !raw.trim().is_empty())
}

/// Parse an optional millisecond duration from an env var.
fn opt_millis(
    get: &dyn Fn(&str) -> Option<String>,
    name: &'static str,
) -> Result<Option<Duration>, Error> {
    match lookup(get, name) {
        Some(raw) => Ok(Some(parse_millis(name, &raw)?)),
        None => Ok(None),
    }
}

/// Parse an optional non-negative integer from an env var.
fn opt_usize(
    get: &dyn Fn(&str) -> Option<String>,
    name: &'static str,
) -> Result<Option<usize>, Error> {
    match lookup(get, name) {
        Some(raw) => Ok(Some(parse_usize(name, &raw)?)),
        None => Ok(None),
    }
}

/// Parse an optional non-negative `u32` from an env var.
fn opt_u32(get: &dyn Fn(&str) -> Option<String>, name: &'static str) -> Result<Option<u32>, Error> {
    match lookup(get, name) {
        Some(raw) => Ok(Some(parse_u32(name, &raw)?)),
        None => Ok(None),
    }
}

/// Read the span limits, with the generic attribute limit filling the
/// three attribute limits unless a specific variable overrides one.
fn read_span_limits(get: &dyn Fn(&str) -> Option<String>) -> Result<SpanLimits, Error> {
    let mut limits = SpanLimits {
        attributes_per_span: opt_u32(get, "OTEL_SPAN_ATTRIBUTE_COUNT_LIMIT")?,
        events_per_span: opt_u32(get, "OTEL_SPAN_EVENT_COUNT_LIMIT")?,
        links_per_span: opt_u32(get, "OTEL_SPAN_LINK_COUNT_LIMIT")?,
        attributes_per_event: None,
        attributes_per_link: None,
    };
    if let Some(generic) = opt_u32(get, "OTEL_ATTRIBUTE_COUNT_LIMIT")? {
        if limits.attributes_per_span.is_none() {
            limits.attributes_per_span = Some(generic);
        }
        if limits.attributes_per_event.is_none() {
            limits.attributes_per_event = Some(generic);
        }
        if limits.attributes_per_link.is_none() {
            limits.attributes_per_link = Some(generic);
        }
    }
    Ok(limits)
}

fn read_env_from_fn(get: &dyn Fn(&str) -> Option<String>) -> Result<EnvConfig, Error> {
    // Set-but-empty values behave as unset.
    let present = |name: &str| -> Option<String> { lookup(get, name) };

    let protocol = match present("OTEL_EXPORTER_OTLP_PROTOCOL") {
        Some(raw) => Some(parse_protocol_value("OTEL_EXPORTER_OTLP_PROTOCOL", &raw)?),
        None => None,
    };
    let timeout = opt_millis(get, "OTEL_EXPORTER_OTLP_TIMEOUT")?;
    let compression = match present("OTEL_EXPORTER_OTLP_COMPRESSION") {
        Some(raw) => parse_compression_value("OTEL_EXPORTER_OTLP_COMPRESSION", &raw)?,
        None => None,
    };
    let sampler = match present("OTEL_TRACES_SAMPLER") {
        Some(raw) => {
            let arg = present("OTEL_TRACES_SAMPLER_ARG");
            parse_sampler_value(&raw, arg.as_deref())?
        }
        None => None,
    };
    let headers = present("OTEL_EXPORTER_OTLP_HEADERS")
        .map(|raw| parse_headers_value(&raw))
        .filter(|headers| !headers.is_empty());
    let resource_attributes = match present("OTEL_RESOURCE_ATTRIBUTES") {
        Some(raw) => parse_resource_attributes(&raw)?,
        None => Vec::new(),
    };
    let sdk_disabled = match present("OTEL_SDK_DISABLED") {
        Some(raw) => parse_bool("OTEL_SDK_DISABLED", &raw)?,
        None => false,
    };
    let traces_kind = match present("OTEL_TRACES_EXPORTER") {
        Some(raw) => Some(parse_exporter_kind("OTEL_TRACES_EXPORTER", &raw, false)?),
        None => None,
    };
    let metrics_kind = match present("OTEL_METRICS_EXPORTER") {
        Some(raw) => Some(parse_exporter_kind("OTEL_METRICS_EXPORTER", &raw, true)?),
        None => None,
    };
    let logs_kind = match present("OTEL_LOGS_EXPORTER") {
        Some(raw) => Some(parse_exporter_kind("OTEL_LOGS_EXPORTER", &raw, false)?),
        None => None,
    };
    let propagators = match present("OTEL_PROPAGATORS") {
        Some(raw) => parse_propagators_value(&raw)?,
        None => None,
    };

    let traces_batch = BatchSettings {
        schedule_delay: opt_millis(get, "OTEL_BSP_SCHEDULE_DELAY")?,
        export_timeout: opt_millis(get, "OTEL_BSP_EXPORT_TIMEOUT")?,
        max_queue_size: opt_usize(get, "OTEL_BSP_MAX_QUEUE_SIZE")?,
        max_export_batch_size: opt_usize(get, "OTEL_BSP_MAX_EXPORT_BATCH_SIZE")?,
        max_concurrent_exports: opt_usize(get, "OTEL_BSP_MAX_CONCURRENT_EXPORTS")?,
    };
    let logs_batch = BatchSettings {
        schedule_delay: opt_millis(get, "OTEL_BLRP_SCHEDULE_DELAY")?,
        export_timeout: None,
        max_queue_size: opt_usize(get, "OTEL_BLRP_MAX_QUEUE_SIZE")?,
        max_export_batch_size: opt_usize(get, "OTEL_BLRP_MAX_EXPORT_BATCH_SIZE")?,
        max_concurrent_exports: None,
    };
    let metric_export_interval = opt_millis(get, "OTEL_METRIC_EXPORT_INTERVAL")?;

    let span_limits = read_span_limits(get)?;

    let redaction_mode = match present("SPECTRO_PII_REDACTION_MODE") {
        Some(raw) => parse_redaction_mode_value(&raw)?,
        None => None,
    };

    Ok(EnvConfig {
        service_name: present("OTEL_SERVICE_NAME"),
        resource_attributes,
        sdk_disabled,
        endpoint: present("OTEL_EXPORTER_OTLP_ENDPOINT"),
        protocol,
        headers,
        timeout,
        compression,
        traces: read_signal_env(&present, "TRACES")?,
        metrics: read_signal_env(&present, "METRICS")?,
        logs: read_signal_env(&present, "LOGS")?,
        traces_kind,
        metrics_kind,
        logs_kind,
        sampler,
        propagators,
        traces_batch,
        logs_batch,
        metric_export_interval,
        span_limits,
        redaction_mode,
    })
}

#[cfg(test)]
mod tests;
