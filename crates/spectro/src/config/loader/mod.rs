//! Config file loader: a TOML subset of the `OTel` declarative schema.
//!
//! A file is loaded with [`ConfigBuilder::from_file`](super::ConfigBuilder::from_file),
//! or automatically by [`ConfigBuilder::build`](super::ConfigBuilder::build)
//! when `SPECTRO_CONFIG_FILE` (preferred) or `OTEL_CONFIG_FILE` names a
//! path. Precedence is **builder > file > env > defaults**: file values
//! fill what the builder leaves unset and override environment
//! variables, which in turn override the hardcoded defaults.
//!
//! The supported schema — a subset, not spec parity — is documented on
//! [`ConfigBuilder::from_file`](super::ConfigBuilder::from_file). This
//! module holds the parsed form ([`FileConfig`]): values are already
//! validated and substituted when they arrive here, so merging a file
//! over the parsed environment is a field-by-field override (see
//! [`FileConfig::apply_to_env`]) and the builder's existing resolution
//! in `build_with_env` needs no other change.
//!
//! A file that sets no endpoint still means console-only: nothing is
//! ever sent until an endpoint is configured somewhere (builder, file,
//! or environment).

mod parse;
mod substitute;
#[cfg(test)]
mod tests;
mod values;

use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;

use parse::parse_file_config;
use substitute::substitute_value;

use crate::config::batch::BatchSettings;
use crate::config::signals::SpanLimits;
use crate::config::{Compression, ExporterKind, Propagator, Protocol, Sampling};
use crate::env::{EnvConfig, SignalEnv};
use crate::error::Error;

/// The OTLP exporter settings a file can set, globally or per signal.
///
/// Every field is optional: `None` means "the file does not set this",
/// so the environment variable (then the default) still applies.
#[derive(Debug, Clone, Default)]
pub(crate) struct FileExporter {
    /// Collector endpoint.
    pub endpoint: Option<String>,
    /// OTLP protocol.
    pub protocol: Option<Protocol>,
    /// Export timeout.
    pub timeout: Option<Duration>,
    /// Export headers.
    pub headers: Option<HashMap<String, String>>,
    /// Compression; `None` also covers an explicit `compression = "none"`.
    pub compression: Option<Compression>,
}

impl FileExporter {
    /// Build from parsed environment values, for merging file-over-env.
    fn from_env(
        endpoint: Option<String>,
        protocol: Option<Protocol>,
        timeout: Option<Duration>,
        headers: Option<HashMap<String, String>>,
        compression: Option<Compression>,
    ) -> Self {
        Self { endpoint, protocol, timeout, headers, compression }
    }

    /// Merge two exporter settings: `self` wins field by field, `lower`
    /// fills what `self` leaves unset.
    fn merged(&self, lower: &Self) -> Self {
        Self {
            endpoint: self.endpoint.clone().or_else(|| lower.endpoint.clone()),
            protocol: self.protocol.or(lower.protocol),
            timeout: self.timeout.or(lower.timeout),
            headers: self.headers.clone().or_else(|| lower.headers.clone()),
            compression: self.compression.or(lower.compression),
        }
    }
}

/// The per-signal settings a file can set for one signal.
///
/// Fields that only apply to one signal are rejected for the others at
/// parse time (`sampler` / `span_limits` are traces-only,
/// `export_interval` is metrics-only, `batch` is traces- and logs-only),
/// so the merge below never has to guess.
#[derive(Debug, Clone, Default)]
pub(crate) struct FileSignal {
    /// How the signal is exported (`otlp`, `console`, `none`, plus
    /// `prometheus` for metrics).
    pub kind: Option<ExporterKind>,
    /// Per-signal OTLP exporter override.
    pub exporter: FileExporter,
    /// Batch processor settings; unset fields use the SDK defaults.
    pub batch: BatchSettings,
    /// Sampling strategy (traces only).
    pub sampler: Option<Sampling>,
    /// Span collection limits (traces only).
    pub span_limits: SpanLimits,
    /// Metrics export interval (metrics only).
    pub export_interval: Option<Duration>,
}

/// A parsed config file: every value is already validated, substituted,
/// and converted to the types the builder resolves.
#[derive(Debug, Clone, Default)]
pub(crate) struct FileConfig {
    /// Resource attributes, in file order. Identity keys
    /// (`service.name`, `service.version`, ...) are extracted from here
    /// by the builder, exactly like `OTEL_RESOURCE_ATTRIBUTES`.
    pub resource_attributes: Vec<(String, String)>,
    /// Context propagators, in order.
    pub propagators: Option<Vec<Propagator>>,
    /// Global OTLP exporter: the file analogue of the generic
    /// `OTEL_EXPORTER_OTLP_*` variables.
    pub exporter: FileExporter,
    /// Tracing settings (`tracer_provider`).
    pub traces: FileSignal,
    /// Metrics settings (`meter_provider`).
    pub metrics: FileSignal,
    /// Log settings (`logger_provider`).
    pub logs: FileSignal,
}

impl FileConfig {
    /// Merge this file over parsed environment variables: file values
    /// win field by field, env values fill what the file leaves unset.
    /// The result feeds the builder's existing env resolution unchanged,
    /// so builder values still win over both.
    pub(crate) fn apply_to_env(&self, env: &EnvConfig) -> EnvConfig {
        let mut merged = env.clone();
        // File attributes first, so the builder's identity extraction
        // finds the file's `service.name` before the env var's; dedup
        // keeps the first occurrence, so a file attribute also wins over
        // an env attribute with the same key.
        let mut attrs = self.resource_attributes.clone();
        attrs.extend(env.resource_attributes.iter().cloned());
        merged.resource_attributes = dedup_attrs(attrs);
        // The file's `service.name` beats `OTEL_SERVICE_NAME`: the
        // builder reads `env.service_name` before the resource
        // attributes (per spec, the env var beats the env attribute), so
        // the file value is promoted to that field instead, and removed
        // from the attribute list so it cannot leak back in as a custom
        // attribute. The other identity keys live only in the attribute
        // list, where file-first order already makes the file win.
        if let Some(name) = attr_value(&self.resource_attributes, "service.name") {
            merged.service_name = Some(name);
            merged.resource_attributes.retain(|(key, _)| key != "service.name");
        }
        if let Some(propagators) = &self.propagators {
            merged.propagators = Some(propagators.clone());
        }
        if let Some(sampler) = &self.traces.sampler {
            merged.sampler = Some(sampler.clone());
        }
        if let Some(kind) = self.traces.kind {
            merged.traces_kind = Some(kind);
        }
        if let Some(kind) = self.metrics.kind {
            merged.metrics_kind = Some(kind);
        }
        if let Some(kind) = self.logs.kind {
            merged.logs_kind = Some(kind);
        }
        let global = self.exporter.merged(&FileExporter::from_env(
            env.endpoint.clone(),
            env.protocol,
            env.timeout,
            env.headers.clone(),
            env.compression,
        ));
        merged.endpoint = global.endpoint;
        merged.protocol = global.protocol;
        merged.timeout = global.timeout;
        merged.headers = global.headers;
        merged.compression = global.compression;
        merged.traces = merge_signal_env(&env.traces, &self.traces);
        merged.metrics = merge_signal_env(&env.metrics, &self.metrics);
        merged.logs = merge_signal_env(&env.logs, &self.logs);
        merged.traces_batch = merge_batch(env.traces_batch, self.traces.batch);
        merged.logs_batch = merge_batch(env.logs_batch, self.logs.batch);
        merged.span_limits = merge_span_limits(env.span_limits, self.traces.span_limits);
        if let Some(interval) = self.metrics.export_interval {
            merged.metric_export_interval = Some(interval);
        }
        merged
    }
}

/// Load and parse the config file at `path`.
///
/// # Errors
///
/// Returns [`Error::ConfigFile`] when the path names a YAML/JSON file
/// (only TOML is supported), the file cannot be read, the TOML cannot be
/// parsed, a `${VAR}` has no value, or a field is unknown or invalid.
pub(crate) fn load_file(path: &Path) -> Result<FileConfig, Error> {
    let path_str = path.to_string_lossy().into_owned();
    let extension = path.extension().and_then(|ext| ext.to_str()).map(str::to_lowercase);
    if matches!(extension.as_deref(), Some("yaml" | "yml" | "json")) {
        return Err(Error::config_file(
            path_str,
            "only TOML (.toml) config files are supported; YAML and JSON are not",
        ));
    }
    let text = std::fs::read_to_string(path).map_err(|reason| {
        Error::config_file(path_str.clone(), format!("could not be read: {reason}"))
    })?;
    load_file_text(&text, &path_str, &|name| std::env::var(name).ok())
}

/// Parse config file text that has already been read.
///
/// `lookup` supplies environment values for `${VAR:-default}`
/// substitution; the process environment in production, an explicit map
/// in tests.
///
/// # Errors
///
/// Returns [`Error::ConfigFile`] when the TOML cannot be parsed, a
/// `${VAR}` has no value, or a field is unknown or invalid.
pub(crate) fn load_file_text(
    text: &str,
    path: &str,
    lookup: &dyn Fn(&str) -> Option<String>,
) -> Result<FileConfig, Error> {
    let mut doc: toml::Value = toml::from_str(text).map_err(|reason| {
        Error::config_file(path, format!("could not be parsed as TOML: {reason}"))
    })?;
    substitute_value(&mut doc, "", path, lookup)?;
    parse_file_config(&doc, path)
}

/// The config file path named by the environment, if any.
/// `SPECTRO_CONFIG_FILE` wins over `OTEL_CONFIG_FILE`; a set-but-empty
/// value behaves as unset.
pub(crate) fn file_path_from_env(get: &dyn Fn(&str) -> Option<String>) -> Option<String> {
    let present = |name: &str| get(name).filter(|value| !value.trim().is_empty());
    present("SPECTRO_CONFIG_FILE").or_else(|| present("OTEL_CONFIG_FILE"))
}

/// Load the file named by the environment, if any.
///
/// # Errors
///
/// Returns [`Error::ConfigFile`] when a named file cannot be loaded;
/// see [`load_file`]. No variable set means no file (`Ok(None)`).
pub(crate) fn load_file_from_env() -> Result<Option<FileConfig>, Error> {
    let Some(path) = file_path_from_env(&|name| std::env::var(name).ok()) else {
        return Ok(None);
    };
    load_file(Path::new(&path)).map(Some)
}

/// Merge one signal's file exporter over its parsed env exporter.
fn merge_signal_env(env: &SignalEnv, file: &FileSignal) -> SignalEnv {
    let exporter = file.exporter.merged(&FileExporter::from_env(
        env.endpoint.clone(),
        env.protocol,
        env.timeout,
        env.headers.clone(),
        env.compression,
    ));
    SignalEnv {
        endpoint: exporter.endpoint,
        headers: exporter.headers,
        protocol: exporter.protocol,
        timeout: exporter.timeout,
        compression: exporter.compression,
    }
}

/// Merge batch settings: file values win field by field.
fn merge_batch(env: BatchSettings, file: BatchSettings) -> BatchSettings {
    BatchSettings {
        schedule_delay: file.schedule_delay.or(env.schedule_delay),
        export_timeout: file.export_timeout.or(env.export_timeout),
        max_queue_size: file.max_queue_size.or(env.max_queue_size),
        max_export_batch_size: file.max_export_batch_size.or(env.max_export_batch_size),
        max_concurrent_exports: file.max_concurrent_exports.or(env.max_concurrent_exports),
    }
}

/// Merge span limits: file values win field by field.
fn merge_span_limits(env: SpanLimits, file: SpanLimits) -> SpanLimits {
    SpanLimits {
        attributes_per_span: file.attributes_per_span.or(env.attributes_per_span),
        events_per_span: file.events_per_span.or(env.events_per_span),
        links_per_span: file.links_per_span.or(env.links_per_span),
        attributes_per_event: file.attributes_per_event.or(env.attributes_per_event),
        attributes_per_link: file.attributes_per_link.or(env.attributes_per_link),
    }
}

/// Drop duplicate attribute keys, keeping the first occurrence.
fn dedup_attrs(attrs: Vec<(String, String)>) -> Vec<(String, String)> {
    let mut kept: Vec<(String, String)> = Vec::with_capacity(attrs.len());
    for (key, value) in attrs {
        if !kept.iter().any(|(kept_key, _)| kept_key == &key) {
            kept.push((key, value));
        }
    }
    kept
}

/// The value of one attribute key, if present.
fn attr_value(attrs: &[(String, String)], key: &str) -> Option<String> {
    attrs.iter().find(|(attr_key, _)| attr_key == key).map(|(_, value)| value.clone())
}
