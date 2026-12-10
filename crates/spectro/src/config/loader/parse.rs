//! Map a parsed TOML document onto [`FileConfig`](super::FileConfig).
//!
//! The supported schema is the subset documented on
//! [`ConfigBuilder::from_file`](crate::config::ConfigBuilder::from_file):
//! a global `[exporter]` table, `[resource]` attributes,
//! `[propagator]`, and one table per signal (`tracer_provider`,
//! `meter_provider`, `logger_provider`) holding the export kind, the
//! per-signal OTLP exporter, batch settings, and — for traces — the
//! sampler and span limits.
//!
//! This module is strict on purpose: an unknown field, a value of the
//! wrong type, or a value the SDK cannot honour fails the load with a
//! [`Error::ConfigFile`] naming the field, instead of being silently
//! ignored. Values are already substituted (see `super::substitute`)
//! by the time they arrive here.

use toml::{Table, Value};

use super::values::{
    self, check_keys, opt_ms, opt_number, opt_string, opt_table, opt_u32, opt_usize,
    parse_exporter_kind, parse_headers, parse_sampler,
};
use super::{FileConfig, FileExporter, FileSignal};
use crate::config::batch::BatchSettings;
use crate::config::signals::SpanLimits;
use crate::config::{Compression, Propagator};
use crate::error::Error;

/// Which signal a table configures: the allowed keys differ per signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Signal {
    /// Traces (`tracer_provider`).
    Traces,
    /// Metrics (`meter_provider`).
    Metrics,
    /// Logs (`logger_provider`).
    Logs,
}

/// Parse an already-substituted TOML document into a [`FileConfig`].
///
/// # Errors
///
/// Returns [`Error::ConfigFile`] naming the field when the document is
/// not a table, holds an unknown field, or holds a value of the wrong
/// type or an unsupported value.
pub(crate) fn parse_file_config(doc: &Value, path: &str) -> Result<FileConfig, Error> {
    let top = match doc {
        Value::Table(top) => top,
        other => {
            return Err(Error::config_file(
                path,
                format!("expected a TOML document, got {}", values::kind_of(other)),
            ));
        }
    };
    check_keys(
        top,
        &[
            "exporter",
            "resource",
            "propagator",
            "tracer_provider",
            "meter_provider",
            "logger_provider",
        ],
        "",
        path,
    )?;
    let mut file = FileConfig::default();
    if let Some(table) = opt_table(top, "exporter", "config", path)? {
        file.exporter = parse_exporter_table(table, "exporter", path)?;
    }
    if let Some(table) = opt_table(top, "resource", "config", path)? {
        file.resource_attributes = parse_resource(table, "resource", path)?;
    }
    if let Some(table) = opt_table(top, "propagator", "config", path)? {
        file.propagators = parse_propagators(table, "propagator", path)?;
    }
    if let Some(table) = opt_table(top, "tracer_provider", "config", path)? {
        file.traces = parse_signal(table, "tracer_provider", path, Signal::Traces)?;
    }
    if let Some(table) = opt_table(top, "meter_provider", "config", path)? {
        file.metrics = parse_signal(table, "meter_provider", path, Signal::Metrics)?;
    }
    if let Some(table) = opt_table(top, "logger_provider", "config", path)? {
        file.logs = parse_signal(table, "logger_provider", path, Signal::Logs)?;
    }
    Ok(file)
}

/// Parse the `[resource]` table: the only supported key is `attributes`,
/// a list of `{ name, value }` tables in the `OTel` declarative shape.
fn parse_resource(table: &Table, field: &str, path: &str) -> Result<Vec<(String, String)>, Error> {
    check_keys(table, &["attributes"], field, path)?;
    let Some(value) = table.get("attributes") else {
        return Ok(Vec::new());
    };
    let Value::Array(items) = value else {
        return Err(Error::config_file(
            path,
            format!("{field}.attributes: expected an array, got {}", values::kind_of(value)),
        ));
    };
    let mut attributes = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let entry_field = format!("{field}.attributes[{index}]");
        let entry = match item {
            Value::Table(entry) => entry,
            other => {
                return Err(Error::config_file(
                    path,
                    format!("{entry_field}: expected a table, got {}", values::kind_of(other)),
                ));
            }
        };
        check_keys(entry, &["name", "value"], &entry_field, path)?;
        let name = match entry.get("name") {
            Some(Value::String(name)) if !name.trim().is_empty() => name.clone(),
            _ => {
                return Err(Error::config_file(
                    path,
                    format!("{entry_field}: `name` is required and must be a non-empty string"),
                ));
            }
        };
        let value = match entry.get("value") {
            Some(Value::String(value)) => value.clone(),
            Some(Value::Integer(value)) => value.to_string(),
            Some(Value::Float(value)) => value.to_string(),
            Some(Value::Boolean(value)) => value.to_string(),
            _ => {
                return Err(Error::config_file(
                    path,
                    format!(
                        "{entry_field}: `value` is required and must be a string, number, or boolean"
                    ),
                ));
            }
        };
        if attributes.iter().any(|(key, _)| key == &name) {
            return Err(Error::config_file(
                path,
                format!("{entry_field}: duplicate resource attribute `{name}`"),
            ));
        }
        attributes.push((name, value));
    }
    Ok(attributes)
}

/// Parse the `[propagator]` table: `composite` is a list of propagator
/// names, mirroring `OTEL_PROPAGATORS` (including `none` on its own).
fn parse_propagators(
    table: &Table,
    field: &str,
    path: &str,
) -> Result<Option<Vec<Propagator>>, Error> {
    check_keys(table, &["composite"], field, path)?;
    let Some(value) = table.get("composite") else { return Ok(None) };
    let items = match value {
        Value::Array(items) => items,
        other => {
            return Err(Error::config_file(
                path,
                format!(
                    "{field}.composite: expected an array of strings, got {}",
                    values::kind_of(other)
                ),
            ));
        }
    };
    let mut propagators = Vec::with_capacity(items.len());
    let mut saw_none = false;
    for (index, item) in items.iter().enumerate() {
        let name = match item {
            Value::String(name) => name.as_str(),
            other => {
                return Err(Error::config_file(
                    path,
                    format!(
                        "{field}.composite[{index}]: expected a string, got {}",
                        values::kind_of(other)
                    ),
                ));
            }
        };
        if name.eq_ignore_ascii_case("none") {
            saw_none = true;
            continue;
        }
        let propagator: Propagator = name.parse().map_err(|reason| {
            Error::config_file(path, format!("{field}.composite[{index}]: {reason}"))
        })?;
        if !propagators.contains(&propagator) {
            propagators.push(propagator);
        }
    }
    if saw_none && !propagators.is_empty() {
        return Err(Error::config_file(
            path,
            format!("{field}.composite: `\"none\"` cannot be combined with other propagators"),
        ));
    }
    Ok(Some(propagators))
}

/// Parse one signal table (`tracer_provider`, `meter_provider`, or
/// `logger_provider`).
fn parse_signal(
    table: &Table,
    field: &str,
    path: &str,
    signal: Signal,
) -> Result<FileSignal, Error> {
    let allowed: &[&str] = match signal {
        Signal::Traces => &["exporter", "otlp", "batch", "sampler", "sampler_arg", "span_limits"],
        Signal::Metrics => &["exporter", "otlp", "export_interval_ms"],
        Signal::Logs => &["exporter", "otlp", "batch"],
    };
    check_keys(table, allowed, field, path)?;
    let mut file_signal = FileSignal::default();
    if let Some(kind) = opt_string(table, "exporter", field, path)? {
        file_signal.kind = Some(parse_exporter_kind(
            &kind,
            &format!("{field}.exporter"),
            path,
            signal == Signal::Metrics,
        )?);
    }
    if let Some(otlp) = opt_table(table, "otlp", field, path)? {
        file_signal.exporter = parse_exporter_table(otlp, &format!("{field}.otlp"), path)?;
    }
    if let Some(batch) = opt_table(table, "batch", field, path)? {
        file_signal.batch =
            parse_batch(batch, &format!("{field}.batch"), path, signal == Signal::Traces)?;
    }
    if signal == Signal::Traces {
        let sampler = opt_string(table, "sampler", field, path)?;
        let sampler_arg = opt_number(table, "sampler_arg", field, path)?;
        if sampler.is_none() && sampler_arg.is_some() {
            return Err(Error::config_file(
                path,
                format!("{field}.sampler_arg: set without `sampler`"),
            ));
        }
        if let Some(name) = sampler {
            file_signal.sampler =
                Some(parse_sampler(&name, sampler_arg, &format!("{field}.sampler"), path)?);
        }
        if let Some(limits) = opt_table(table, "span_limits", field, path)? {
            file_signal.span_limits =
                parse_span_limits(limits, &format!("{field}.span_limits"), path)?;
        }
    }
    if signal == Signal::Metrics {
        file_signal.export_interval = opt_ms(table, "export_interval_ms", field, path)?;
    }
    Ok(file_signal)
}

/// Parse an OTLP exporter table: the global `[exporter]` table and each
/// signal's `[<signal>.otlp]` table share these fields.
fn parse_exporter_table(table: &Table, field: &str, path: &str) -> Result<FileExporter, Error> {
    check_keys(
        table,
        &["endpoint", "protocol", "timeout_ms", "headers", "compression"],
        field,
        path,
    )?;
    let protocol =
        match opt_string(table, "protocol", field, path)? {
            Some(raw) => Some(raw.parse().map_err(|reason| {
                Error::config_file(path, format!("{field}.protocol: {reason}"))
            })?),
            None => None,
        };
    let headers = match opt_table(table, "headers", field, path)? {
        Some(headers) => Some(parse_headers(headers, &format!("{field}.headers"), path)?),
        None => None,
    };
    let compression = match opt_string(table, "compression", field, path)? {
        Some(raw) => {
            let parsed: Compression = raw.parse().map_err(|reason| {
                Error::config_file(path, format!("{field}.compression: {reason}"))
            })?;
            // `none` is the same as leaving compression unset, like the
            // env var: there is no compression to override with.
            match parsed {
                Compression::None => None,
                Compression::Gzip => Some(Compression::Gzip),
            }
        }
        None => None,
    };
    Ok(FileExporter {
        endpoint: opt_string(table, "endpoint", field, path)?,
        protocol,
        timeout: opt_ms(table, "timeout_ms", field, path)?,
        headers,
        compression,
    })
}

/// Parse a batch-processor table. `export_timeout_ms` and
/// `max_concurrent_exports` are traces-only: the log pipeline has no
/// such knobs in SDK 0.33, so they are rejected there instead of being
/// stored and silently ignored.
fn parse_batch(
    table: &Table,
    field: &str,
    path: &str,
    traces: bool,
) -> Result<BatchSettings, Error> {
    let allowed: &[&str] = if traces {
        &[
            "schedule_delay_ms",
            "export_timeout_ms",
            "max_queue_size",
            "max_export_batch_size",
            "max_concurrent_exports",
        ]
    } else {
        &["schedule_delay_ms", "max_queue_size", "max_export_batch_size"]
    };
    check_keys(table, allowed, field, path)?;
    Ok(BatchSettings {
        schedule_delay: opt_ms(table, "schedule_delay_ms", field, path)?,
        export_timeout: opt_ms(table, "export_timeout_ms", field, path)?,
        max_queue_size: opt_usize(table, "max_queue_size", field, path)?,
        max_export_batch_size: opt_usize(table, "max_export_batch_size", field, path)?,
        max_concurrent_exports: opt_usize(table, "max_concurrent_exports", field, path)?,
    })
}

/// Parse a `[tracer_provider.span_limits]` table. The generic
/// `attribute_count_limit` fills the three attribute limits unless a
/// specific limit overrides one, mirroring the env vars and the builder.
fn parse_span_limits(table: &Table, field: &str, path: &str) -> Result<SpanLimits, Error> {
    check_keys(
        table,
        &[
            "attributes_per_span",
            "events_per_span",
            "links_per_span",
            "attributes_per_event",
            "attributes_per_link",
            "attribute_count_limit",
        ],
        field,
        path,
    )?;
    let mut limits = SpanLimits {
        attributes_per_span: opt_u32(table, "attributes_per_span", field, path)?,
        events_per_span: opt_u32(table, "events_per_span", field, path)?,
        links_per_span: opt_u32(table, "links_per_span", field, path)?,
        attributes_per_event: opt_u32(table, "attributes_per_event", field, path)?,
        attributes_per_link: opt_u32(table, "attributes_per_link", field, path)?,
    };
    if let Some(generic) = opt_u32(table, "attribute_count_limit", field, path)? {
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
