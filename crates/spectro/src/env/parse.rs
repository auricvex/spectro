//! Pure parsers for individual `OTel` environment variable values.
//!
//! Every parser here is a pure function of its input string, so unit
//! tests exercise them without touching the process environment. A set
//! variable with an unparseable value fails with
//! [`Error::InvalidConfig`] naming the variable; an empty value behaves
//! as unset. The one lenient case is `OTEL_EXPORTER_OTLP_HEADERS` (and
//! its per-signal siblings), where malformed `key=value` pairs are
//! skipped and the rest are kept.

use std::collections::HashMap;
use std::time::Duration;

use crate::config::{Compression, ExporterKind, ParentBased, Propagator, Protocol, Sampling};
use crate::error::Error;
use crate::redaction::RedactionMode;

/// Parse a boolean (`"true"` / `"false"`, case-insensitive).
///
/// # Errors
///
/// Returns [`Error::InvalidConfig`] naming `var` for any other value.
pub(crate) fn parse_bool(var: &'static str, raw: &str) -> Result<bool, Error> {
    match raw.to_lowercase().as_str() {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(Error::invalid_config(var, "expected \"true\" or \"false\"")),
    }
}

/// Parse a millisecond count into a [`Duration`].
///
/// # Errors
///
/// Returns [`Error::InvalidConfig`] naming `var` when the value is not
/// a non-negative integer number of milliseconds.
pub(crate) fn parse_millis(var: &'static str, raw: &str) -> Result<Duration, Error> {
    raw.trim()
        .parse::<u64>()
        .map(Duration::from_millis)
        .map_err(|_| Error::invalid_config(var, "expected an integer number of milliseconds"))
}

/// Parse a non-negative integer.
///
/// # Errors
///
/// Returns [`Error::InvalidConfig`] naming `var` when the value is not
/// a non-negative integer.
pub(crate) fn parse_usize(var: &'static str, raw: &str) -> Result<usize, Error> {
    raw.trim()
        .parse::<usize>()
        .map_err(|_| Error::invalid_config(var, "expected a non-negative integer"))
}

/// Parse a non-negative integer as `u32`.
///
/// # Errors
///
/// Returns [`Error::InvalidConfig`] naming `var` when the value is not
/// a non-negative integer that fits in a `u32`.
pub(crate) fn parse_u32(var: &'static str, raw: &str) -> Result<u32, Error> {
    raw.trim()
        .parse::<u32>()
        .map_err(|_| Error::invalid_config(var, "expected a non-negative integer"))
}

/// Parse a sampling ratio in `0.0..=1.0`.
///
/// # Errors
///
/// Returns [`Error::InvalidConfig`] naming `var` when the value is not
/// a number in range.
pub(crate) fn parse_ratio(var: &'static str, raw: &str) -> Result<f64, Error> {
    let ratio: f64 = raw
        .trim()
        .parse()
        .map_err(|_| Error::invalid_config(var, "expected a number between 0.0 and 1.0"))?;
    if ratio.is_finite() && (0.0..=1.0).contains(&ratio) {
        Ok(ratio)
    } else {
        Err(Error::invalid_config(var, "expected a number between 0.0 and 1.0"))
    }
}

/// Parse a sampler name (`OTEL_TRACES_SAMPLER`) with its optional argument
/// (`OTEL_TRACES_SAMPLER_ARG`).
///
/// Returns `Ok(None)` for an empty name, so a set-but-empty variable
/// behaves as unset.
///
/// # Errors
///
/// Returns [`Error::InvalidConfig`] naming `OTEL_TRACES_SAMPLER` for an
/// unknown sampler name or for `jaeger_remote` (not supported), or
/// `OTEL_TRACES_SAMPLER_ARG` for a ratio argument that is not a number
/// in `0.0..=1.0`.
pub(crate) fn parse_sampler_value(
    name: &str,
    arg: Option<&str>,
) -> Result<Option<Sampling>, Error> {
    let ratio = |arg: Option<&str>| -> Result<f64, Error> {
        match arg {
            None => Ok(1.0),
            Some(raw) => parse_ratio("OTEL_TRACES_SAMPLER_ARG", raw),
        }
    };
    match name.to_lowercase().as_str() {
        "" => Ok(None),
        "always_on" => Ok(Some(Sampling::AlwaysOn)),
        "always_off" => Ok(Some(Sampling::AlwaysOff)),
        "traceidratio" => Ok(Some(Sampling::trace_id_ratio(ratio(arg)?))),
        "parentbased_always_on" | "parentbased" => {
            Ok(Some(Sampling::ParentBased(ParentBased::default())))
        }
        "parentbased_always_off" => {
            Ok(Some(Sampling::ParentBased(ParentBased::all(Sampling::AlwaysOff))))
        }
        "parentbased_traceidratio" => {
            Ok(Some(Sampling::ParentBased(ParentBased::new(Sampling::trace_id_ratio(ratio(arg)?)))))
        }
        "jaeger_remote" | "parentbased_jaeger_remote" => Err(Error::invalid_config(
            "OTEL_TRACES_SAMPLER",
            "jaeger_remote sampling is not supported; use always_on, always_off, \
             traceidratio, or a parentbased sampler instead",
        )),
        _ => Err(Error::invalid_config("OTEL_TRACES_SAMPLER", format!("unknown sampler: {name}"))),
    }
}

/// Parse `OTEL_PROPAGATORS` as a comma-separated list.
///
/// Returns `Ok(None)` for an empty value (unset). The value `none` on
/// its own means "no propagators" (`Some(vec![])`); mixed with anything
/// else it is an error.
///
/// # Errors
///
/// Returns [`Error::InvalidConfig`] naming `OTEL_PROPAGATORS` for an
/// unknown propagator name or for `none` mixed with other propagators.
pub(crate) fn parse_propagators_value(raw: &str) -> Result<Option<Vec<Propagator>>, Error> {
    let mut propagators = Vec::new();
    let mut saw_none = false;
    for part in raw.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if part.eq_ignore_ascii_case("none") {
            saw_none = true;
            continue;
        }
        let propagator: Propagator =
            part.parse().map_err(|reason| Error::invalid_config("OTEL_PROPAGATORS", reason))?;
        if !propagators.contains(&propagator) {
            propagators.push(propagator);
        }
    }
    if saw_none && !propagators.is_empty() {
        return Err(Error::invalid_config(
            "OTEL_PROPAGATORS",
            "\"none\" cannot be combined with other propagators",
        ));
    }
    if saw_none {
        return Ok(Some(Vec::new()));
    }
    if propagators.is_empty() {
        return Ok(None);
    }
    Ok(Some(propagators))
}

/// Parse a per-signal exporter selection (`OTEL_TRACES_EXPORTER`,
/// `OTEL_METRICS_EXPORTER`, `OTEL_LOGS_EXPORTER`).
///
/// `prometheus` is only valid for metrics; for traces and logs it is an
/// error naming the variable.
///
/// # Errors
///
/// Returns [`Error::InvalidConfig`] naming `var` for an unknown value
/// or for `prometheus` on a signal that does not support it.
pub(crate) fn parse_exporter_kind(
    var: &'static str,
    raw: &str,
    allow_prometheus: bool,
) -> Result<ExporterKind, Error> {
    let kind: ExporterKind = raw.parse().map_err(|reason| Error::invalid_config(var, reason))?;
    if kind == ExporterKind::Prometheus && !allow_prometheus {
        return Err(Error::invalid_config(
            var,
            "prometheus is only valid for OTEL_METRICS_EXPORTER",
        ));
    }
    Ok(kind)
}

/// Parse an OTLP compression value (`OTEL_EXPORTER_OTLP_COMPRESSION` and
/// its per-signal siblings).
///
/// Returns `Ok(None)` for `"none"` (no compression) and for an empty
/// value (unset).
///
/// # Errors
///
/// Returns [`Error::InvalidConfig`] naming `var` for a value other than
/// `gzip` or `none`.
pub(crate) fn parse_compression_value(
    var: &'static str,
    raw: &str,
) -> Result<Option<Compression>, Error> {
    match raw.to_lowercase().as_str() {
        "" | "none" => Ok(None),
        "gzip" => Ok(Some(Compression::Gzip)),
        _ => Err(Error::invalid_config(
            var,
            format!("unknown compression: {raw} (expected \"gzip\" or \"none\")"),
        )),
    }
}

/// Parse an OTLP protocol value (`OTEL_EXPORTER_OTLP_PROTOCOL` and its
/// per-signal siblings).
///
/// # Errors
///
/// Returns [`Error::InvalidConfig`] naming `var` for an unknown protocol.
pub(crate) fn parse_protocol_value(var: &'static str, raw: &str) -> Result<Protocol, Error> {
    raw.parse().map_err(|reason| Error::invalid_config(var, reason))
}

/// Parse `SPECTRO_PII_REDACTION_MODE` as a [`RedactionMode`].
///
/// Returns `Ok(None)` for an empty value (unset).
///
/// # Errors
///
/// Returns [`Error::InvalidConfig`] naming
/// `SPECTRO_PII_REDACTION_MODE` for a value other than `off`,
/// `standard`, or `strict`.
pub(crate) fn parse_redaction_mode_value(raw: &str) -> Result<Option<RedactionMode>, Error> {
    if raw.trim().is_empty() {
        return Ok(None);
    }
    raw.parse().map(Some).map_err(|_| {
        Error::invalid_config(
            "SPECTRO_PII_REDACTION_MODE",
            format!("unknown redaction mode: {raw} (expected \\\"off\\\", \\\"standard\\\", or \\\"strict\\\")"),
        )
    })
}

/// Parse `OTEL_EXPORTER_OTLP_HEADERS` (and per-signal siblings) as
/// comma-separated `key=value` pairs.
///
/// Malformed pairs (no `=`) are skipped; keys and values are trimmed.
pub(crate) fn parse_headers_value(raw: &str) -> HashMap<String, String> {
    let mut headers = HashMap::new();
    for pair in raw.split(',') {
        if let Some((key, value)) = pair.split_once('=') {
            headers.insert(key.trim().to_string(), value.trim().to_string());
        }
    }
    headers
}

/// Parse `OTEL_RESOURCE_ATTRIBUTES` as comma-separated `key=value` pairs.
///
/// Keys are trimmed; values keep their text after the first `=`, so a
/// value may itself contain `=`. An empty value behaves as unset.
///
/// # Errors
///
/// Returns [`Error::InvalidConfig`] naming
/// `OTEL_RESOURCE_ATTRIBUTES` for a pair without `=` or with an empty key.
pub(crate) fn parse_resource_attributes(raw: &str) -> Result<Vec<(String, String)>, Error> {
    const VAR: &str = "OTEL_RESOURCE_ATTRIBUTES";
    let mut attributes = Vec::new();
    for pair in raw.split(',') {
        let pair = pair.trim();
        if pair.is_empty() {
            continue;
        }
        let Some((key, value)) = pair.split_once('=') else {
            return Err(Error::invalid_config(
                VAR,
                format!("expected key=value pairs, found {pair:?}"),
            ));
        };
        let key = key.trim();
        if key.is_empty() {
            return Err(Error::invalid_config(VAR, "resource attribute key must not be empty"));
        }
        attributes.push((key.to_string(), value.trim().to_string()));
    }
    Ok(attributes)
}

#[cfg(test)]
mod tests;
