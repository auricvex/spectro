//! Typed readers for single TOML values in a config file.
//!
//! Each reader takes the table, the key, and the field path, and fails
//! with [`Error::ConfigFile`] naming the field when the value has the
//! wrong type or an unsupported value. Table-level mapping lives in
//! `super::parse`; this module only knows how to read one value at a
//! time (strings, tables, durations, counts, headers, samplers, and
//! exporter kinds).

use std::collections::HashMap;
use std::time::Duration;

use toml::{Table, Value};

use crate::config::{ExporterKind, ParentBased, Sampling};
use crate::error::Error;

/// Parse a headers table: every value must be a string. An empty table
/// means "no headers", like an unset value.
pub(crate) fn parse_headers(
    table: &Table,
    field: &str,
    path: &str,
) -> Result<HashMap<String, String>, Error> {
    let mut headers = HashMap::with_capacity(table.len());
    for (key, value) in table {
        match value {
            Value::String(header) => {
                headers.insert(key.clone(), header.clone());
            }
            other => {
                return Err(Error::config_file(
                    path,
                    format!("{field}.{key}: expected a string, got {}", kind_of(other)),
                ));
            }
        }
    }
    Ok(headers)
}

/// Parse a sampler name with its optional ratio argument, using the same
/// names as `OTEL_TRACES_SAMPLER` (`always_on`, `always_off`,
/// `traceidratio`, `parentbased_*`). The argument is only valid with a
/// ratio sampler; `jaeger_remote` is rejected, like the env var.
pub(crate) fn parse_sampler(
    name: &str,
    arg: Option<f64>,
    field: &str,
    path: &str,
) -> Result<Sampling, Error> {
    let ratio = |arg: Option<f64>| -> Result<f64, Error> {
        let ratio = arg.unwrap_or(1.0);
        if ratio.is_finite() && (0.0..=1.0).contains(&ratio) {
            Ok(ratio)
        } else {
            Err(Error::config_file(
                path,
                format!("{field}: sampler ratio must be a number between 0.0 and 1.0"),
            ))
        }
    };
    let arg_error = || {
        Error::config_file(
            path,
            format!("{field}: `sampler_arg` is only valid with a ratio sampler"),
        )
    };
    match name.to_lowercase().as_str() {
        "always_on" => {
            if arg.is_some() {
                return Err(arg_error());
            }
            Ok(Sampling::AlwaysOn)
        }
        "always_off" => {
            if arg.is_some() {
                return Err(arg_error());
            }
            Ok(Sampling::AlwaysOff)
        }
        "traceidratio" => Ok(Sampling::trace_id_ratio(ratio(arg)?)),
        "parentbased_always_on" | "parentbased" => {
            if arg.is_some() {
                return Err(arg_error());
            }
            Ok(Sampling::ParentBased(ParentBased::default()))
        }
        "parentbased_always_off" => {
            if arg.is_some() {
                return Err(arg_error());
            }
            Ok(Sampling::ParentBased(ParentBased::all(Sampling::AlwaysOff)))
        }
        "parentbased_traceidratio" => {
            Ok(Sampling::ParentBased(ParentBased::new(Sampling::trace_id_ratio(ratio(arg)?))))
        }
        "jaeger_remote" | "parentbased_jaeger_remote" => Err(Error::config_file(
            path,
            format!("{field}: jaeger_remote sampling is not supported"),
        )),
        _ => Err(Error::config_file(path, format!("{field}: unknown sampler: {name}"))),
    }
}

/// Parse a per-signal exporter selection. `prometheus` is only valid for
/// metrics, mirroring `OTEL_METRICS_EXPORTER`.
pub(crate) fn parse_exporter_kind(
    raw: &str,
    field: &str,
    path: &str,
    allow_prometheus: bool,
) -> Result<ExporterKind, Error> {
    let kind: ExporterKind =
        raw.parse().map_err(|reason| Error::config_file(path, format!("{field}: {reason}")))?;
    if kind == ExporterKind::Prometheus && !allow_prometheus {
        return Err(Error::config_file(
            path,
            format!("{field}: prometheus is only valid for meter_provider"),
        ));
    }
    Ok(kind)
}

/// Fail when `table` holds a key outside `allowed`, naming the field and
/// listing what it accepts.
pub(crate) fn check_keys(
    table: &Table,
    allowed: &[&str],
    field: &str,
    path: &str,
) -> Result<(), Error> {
    for key in table.keys() {
        if !allowed.contains(&key.as_str()) {
            let where_ =
                if field.is_empty() { "top level".to_string() } else { format!("`{field}`") };
            return Err(Error::config_file(
                path,
                format!(
                    "unknown field `{key}` at {where_} (supported fields: {})",
                    allowed.join(", ")
                ),
            ));
        }
    }
    Ok(())
}

/// Read an optional string value; any other type is an error naming the field.
pub(crate) fn opt_string(
    table: &Table,
    key: &str,
    field: &str,
    path: &str,
) -> Result<Option<String>, Error> {
    match table.get(key) {
        None => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.clone())),
        Some(other) => Err(Error::config_file(
            path,
            format!("{field}.{key}: expected a string, got {}", kind_of(other)),
        )),
    }
}

/// Read an optional table value; any other type is an error naming the field.
pub(crate) fn opt_table<'a>(
    table: &'a Table,
    key: &str,
    field: &str,
    path: &str,
) -> Result<Option<&'a Table>, Error> {
    match table.get(key) {
        None => Ok(None),
        Some(Value::Table(nested)) => Ok(Some(nested)),
        Some(other) => Err(Error::config_file(
            path,
            format!("{field}.{key}: expected a table, got {}", kind_of(other)),
        )),
    }
}

/// Read an optional non-negative integer number of milliseconds.
pub(crate) fn opt_ms(
    table: &Table,
    key: &str,
    field: &str,
    path: &str,
) -> Result<Option<Duration>, Error> {
    match opt_integer(table, key, field, path)? {
        None => Ok(None),
        Some(millis) => Ok(Some(Duration::from_millis(millis))),
    }
}

/// Read an optional non-negative integer as a `usize`.
pub(crate) fn opt_usize(
    table: &Table,
    key: &str,
    field: &str,
    path: &str,
) -> Result<Option<usize>, Error> {
    match opt_integer(table, key, field, path)? {
        None => Ok(None),
        Some(value) => usize::try_from(value).map(Some).map_err(|_| {
            Error::config_file(path, format!("{field}.{key}: expected a non-negative integer"))
        }),
    }
}

/// Read an optional non-negative integer as a `u32`.
pub(crate) fn opt_u32(
    table: &Table,
    key: &str,
    field: &str,
    path: &str,
) -> Result<Option<u32>, Error> {
    match table.get(key) {
        None => Ok(None),
        Some(Value::Integer(value)) if *value >= 0 => {
            Ok(Some(u32::try_from(*value).map_err(|_| {
                Error::config_file(
                    path,
                    format!("{field}.{key}: expected a non-negative integer that fits in a u32"),
                )
            })?))
        }
        Some(_) => {
            Err(Error::config_file(path, format!("{field}.{key}: expected a non-negative integer")))
        }
    }
}

/// Read an optional non-negative integer, shared by the millisecond and
/// count readers. TOML integers are `i64`; a negative value is an error.
pub(crate) fn opt_integer(
    table: &Table,
    key: &str,
    field: &str,
    path: &str,
) -> Result<Option<u64>, Error> {
    match table.get(key) {
        None => Ok(None),
        Some(Value::Integer(value)) if *value >= 0 => {
            u64::try_from(*value).map(Some).map_err(|_| {
                Error::config_file(path, format!("{field}.{key}: expected a non-negative integer"))
            })
        }
        Some(_) => {
            Err(Error::config_file(path, format!("{field}.{key}: expected a non-negative integer")))
        }
    }
}

/// Read an optional number (integer or float) as an `f64`, for the
/// sampler ratio. An integer ratio (`sampler_arg = 1`) is accepted.
#[allow(clippy::cast_precision_loss)] // a 0.0..=1.0 ratio never nears 2^53
pub(crate) fn opt_number(
    table: &Table,
    key: &str,
    field: &str,
    path: &str,
) -> Result<Option<f64>, Error> {
    match table.get(key) {
        None => Ok(None),
        Some(Value::Float(value)) => Ok(Some(*value)),
        Some(Value::Integer(value)) => Ok(Some(*value as f64)),
        Some(other) => Err(Error::config_file(
            path,
            format!("{field}.{key}: expected a number, got {}", kind_of(other)),
        )),
    }
}

/// A short name for a TOML value's type, for error messages.
pub(crate) fn kind_of(value: &Value) -> &'static str {
    match value {
        Value::String(_) => "a string",
        Value::Integer(_) => "an integer",
        Value::Float(_) => "a number",
        Value::Boolean(_) => "a boolean",
        Value::Datetime(_) => "a datetime",
        Value::Array(_) => "an array",
        Value::Table(_) => "a table",
    }
}
