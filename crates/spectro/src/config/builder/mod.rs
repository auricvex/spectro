//! Builder for [`Config`].

#[cfg(test)]
mod tests;

use super::loader::FileConfig;
use super::resolve::{
    exporter_from_env, logs_from_env, metrics_from_env, take_attr, tracing_from_env,
};
use super::{
    Config, Exporter, FileAppenderConfig, Format, Level, LogsConfig, MetricsConfig,
    PrometheusConfig, Propagator, TracingConfig,
};
use crate::env::EnvConfig;
use crate::redaction::{BuiltInRedactor, RedactionMode, Redactor};

/// Builder for [`Config`].
///
/// Resolution order: **builder values > file values > env vars >
/// hardcoded defaults**. A file loaded with [`Self::from_file`] — or
/// named by the `SPECTRO_CONFIG_FILE` / `OTEL_CONFIG_FILE` environment
/// variables and picked up by [`Self::build`] — fills what the builder
/// leaves unset and overrides the standard `OTel` environment variables
/// (`OTEL_SERVICE_NAME`, `OTEL_EXPORTER_OTLP_ENDPOINT`, etc.), which
/// are themselves defaults the builder methods can override.
///
/// # Example
///
/// ```
/// use spectro::Config;
///
/// let _config = Config::builder()
///     .service_name("my-service")
///     .service_version("1.0.0")
///     .allow_crate("my_service")
///     .build()?;
/// # Ok::<(), spectro::Error>(())
/// ```
#[derive(Debug, Clone, Default)]
pub struct ConfigBuilder {
    service_name: Option<String>,
    service_version: Option<String>,
    environment: Option<String>,
    service_namespace: Option<String>,
    service_instance_id: Option<String>,
    exporter: Option<Exporter>,
    /// Unset = use defaults, disabled, or a custom config.
    tracing: Maybe<TracingConfig>,
    logs: Maybe<LogsConfig>,
    metrics: Maybe<MetricsConfig>,
    prometheus: Option<PrometheusConfig>,
    propagators: Option<Vec<Propagator>>,
    enable_console_output: Option<bool>,
    log_level: Option<Level>,
    output_format: Option<Format>,
    allowed_crates: Vec<String>,
    custom_filters: Vec<String>,
    custom_attributes: Vec<(String, String)>,
    /// Rolling file log appender settings; `None` = console only.
    file_appender: Option<FileAppenderConfig>,
    /// Error callback, set by [`Self::on_error`]; `None` = no callback.
    on_error: Option<crate::diagnostics::ErrorCallback>,
    /// An explicitly set redactor, which wins over mode + allowlist.
    redactor: Option<std::sync::Arc<dyn Redactor>>,
    /// Redaction mode for the built-in redactor, when no explicit
    /// redactor is set. Builder wins over `SPECTRO_PII_REDACTION_MODE`.
    redaction_mode: Option<RedactionMode>,
    /// Allowlisted field names for the built-in redactor.
    allowlist: Vec<String>,
    /// Parsed config file, if one was loaded with [`Self::from_file`]
    /// or picked up from the environment by [`Self::build`].
    file: Option<FileConfig>,
}

/// Tri-state for an optional sub-config: unset (use defaults),
/// disabled, or set to a custom value.
#[derive(Debug, Clone, Default)]
enum Maybe<T> {
    /// Not set: fall back to environment variables, then defaults.
    #[default]
    Unset,
    /// Explicitly disabled.
    Disabled,
    /// Set to a custom value.
    Set(T),
}

impl ConfigBuilder {
    /// Create a new builder. All fields start unset and will fall back
    /// to environment variables, then hardcoded defaults.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Load configuration from a TOML file.
    ///
    /// The file is a **TOML subset of the `OTel` declarative schema — a
    /// subset, not spec parity**. Only TOML is supported: a `.yaml`,
    /// `.yml`, or `.json` path fails outright, and the file must parse
    /// as TOML. The declarative schema itself is YAML-first; this loader
    /// deliberately does not implement it, and does not accept YAML.
    ///
    /// # Supported fields
    ///
    /// Anything not listed here is an error (see below), never silently
    /// ignored. Durations and counts are non-negative integers in
    /// milliseconds / items; `compression = "none"` is the same as
    /// leaving compression unset.
    ///
    /// * `[exporter]` — the global OTLP exporter, the file analogue of
    ///   the generic `OTEL_EXPORTER_OTLP_*` variables: `endpoint`,
    ///   `protocol` (`grpc`, `http/protobuf`, `http/json`), `timeout_ms`,
    ///   `headers` (an inline table of strings), `compression`
    ///   (`gzip` or `none`).
    /// * `[resource]` — `attributes`, a list of `{ name, value }`
    ///   tables in the declarative shape. Values may be strings,
    ///   numbers, or booleans (stringified). Identity keys
    ///   (`service.name`, `service.version`,
    ///   `deployment.environment.name`, `service.namespace`,
    ///   `service.instance.id`) fill the dedicated fields, exactly like
    ///   `OTEL_RESOURCE_ATTRIBUTES`.
    /// * `[propagator]` — `composite`, a list of propagator names
    ///   (`tracecontext`, `baggage`, `b3`, `b3multi`, `jaeger`, `xray`;
    ///   `none` on its own means no propagators).
    /// * `[tracer_provider]`, `[meter_provider]`, `[logger_provider]` —
    ///   one table per signal: `exporter` (`otlp`, `console`, `none`,
    ///   plus `prometheus` for metrics only), an `[<signal>.otlp]`
    ///   table with the same fields as `[exporter]`, and a
    ///   `[<signal>.batch]` table (`schedule_delay_ms`,
    ///   `max_queue_size`, `max_export_batch_size`; traces also
    ///   `export_timeout_ms` and `max_concurrent_exports`, which are
    ///   validated but not applied, like the matching env vars).
    ///   Traces also take `sampler` (`always_on`, `always_off`,
    ///   `traceidratio`, `parentbased_always_on`, `parentbased_always_off`,
    ///   `parentbased_traceidratio`; `jaeger_remote` is rejected) with an
    ///   optional `sampler_arg` ratio in `0.0..=1.0`, and a
    ///   `[tracer_provider.span_limits]` table (`attributes_per_span`,
    ///   `events_per_span`, `links_per_span`, `attributes_per_event`,
    ///   `attributes_per_link`, `attribute_count_limit`). Metrics also
    ///   take `export_interval_ms`.
    ///
    /// # Not supported
    ///
    /// * Multiple processors per signal: each signal has one (batch)
    ///   processor, configured by the signal's `batch` table and its
    ///   `otlp` exporter table. A `processors` key is rejected as an
    ///   unknown field, and there is no `simple`-processor form.
    /// * Anything outside the list above: TLS settings, retry policies,
    ///   custom samplers, metric views, cardinality limits, the
    ///   Prometheus listener, the file appender, console settings, log
    ///   levels, and `allow_crate` are builder-only. There is no global
    ///   disable flag — disable a signal with `exporter = "none"`.
    /// * Bearer tokens and basic auth: use `headers` (for example an
    ///   `Authorization` header). Secrets in a config file are the
    ///   caller's responsibility.
    ///
    /// # Environment substitution
    ///
    /// Every string value supports `${VAR}` and `${VAR:-default}`
    /// substitution from the process environment (`$${VAR}` writes a
    /// literal `${VAR}`). `${VAR}` with no value set fails the load,
    /// naming the variable; `:-default` applies when the variable is
    /// unset or empty. Keys are never substituted.
    ///
    /// # Precedence
    ///
    /// Builder values beat file values beat env vars beat defaults.
    /// Calling `from_file` twice keeps the last file; a builder value
    /// set after `from_file` still wins over the file. Without an
    /// explicit `from_file` call, [`Self::build`] (and therefore
    /// [`Self::init`]) loads the file named by `SPECTRO_CONFIG_FILE`
    /// when set, else `OTEL_CONFIG_FILE` — an explicit `from_file` wins
    /// over both variables. A file that sets no endpoint still means
    /// console-only: nothing is sent until an endpoint is configured
    /// somewhere (builder, file, or environment).
    ///
    /// # Errors
    ///
    /// Returns [`crate::error::Error::ConfigFile`] naming the file when
    /// it cannot be read, is not TOML, names an unset `${VAR}`, or holds
    /// an unknown field or an invalid value (the field is named in the
    /// reason).
    ///
    /// # Example
    ///
    /// ```rust
    /// use std::io::Write;
    ///
    /// use spectro::Config;
    ///
    /// let path = std::env::temp_dir()
    ///     .join(format!("spectro-from-file-{}.toml", std::process::id()));
    /// let mut file = std::fs::File::create(&path)?;
    /// writeln!(file, "[resource]")?;
    /// writeln!(file, "attributes = [{{ name = \"service.name\", value = \"file-svc\" }}]")?;
    /// drop(file);
    /// let _config = Config::builder().from_file(&path)?.build()?;
    /// std::fs::remove_file(&path)?;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn from_file(mut self, path: impl AsRef<std::path::Path>) -> crate::error::Result<Self> {
        self.file = Some(super::loader::load_file(path.as_ref())?);
        Ok(self)
    }

    // ── Service identity ───────────────────────────────────────────

    /// Set the service name.
    #[must_use]
    pub fn service_name(mut self, name: impl Into<String>) -> Self {
        self.service_name = Some(name.into());
        self
    }

    /// Set the service version.
    #[must_use]
    pub fn service_version(mut self, version: impl Into<String>) -> Self {
        self.service_version = Some(version.into());
        self
    }

    /// Set the deployment environment (e.g., `"production"`, `"staging"`).
    #[must_use]
    pub fn environment(mut self, env: impl Into<String>) -> Self {
        self.environment = Some(env.into());
        self
    }

    /// Set the service namespace for grouping related services.
    #[must_use]
    pub fn namespace(mut self, ns: impl Into<String>) -> Self {
        self.service_namespace = Some(ns.into());
        self
    }

    /// Set a unique instance identifier for this service instance.
    #[must_use]
    pub fn instance_id(mut self, id: impl Into<String>) -> Self {
        self.service_instance_id = Some(id.into());
        self
    }

    // ── Sub-configs ────────────────────────────────────────────────

    /// Set the exporter configuration. Overrides any env var defaults
    /// for endpoint, protocol, timeout, and credentials.
    #[must_use]
    pub fn exporter(mut self, config: Exporter) -> Self {
        self.exporter = Some(config);
        self
    }

    /// Set the tracing configuration. Implicitly enables tracing.
    #[must_use]
    pub fn tracing(mut self, config: TracingConfig) -> Self {
        self.tracing = Maybe::Set(config);
        self
    }

    /// Disable distributed tracing.
    #[must_use]
    pub fn disable_tracing(mut self) -> Self {
        self.tracing = Maybe::Disabled;
        self
    }

    /// Set the log configuration. Implicitly enables log export.
    #[must_use]
    pub fn logs(mut self, logs: LogsConfig) -> Self {
        self.logs = Maybe::Set(logs);
        self
    }

    /// Disable OTLP log export.
    #[must_use]
    pub fn disable_logging(mut self) -> Self {
        self.logs = Maybe::Disabled;
        self
    }

    /// Set the metrics configuration. Implicitly enables metrics.
    #[must_use]
    pub fn metrics(mut self, config: MetricsConfig) -> Self {
        self.metrics = Maybe::Set(config);
        self
    }

    /// Disable metrics.
    #[must_use]
    pub fn disable_metrics(mut self) -> Self {
        self.metrics = Maybe::Disabled;
        self
    }

    /// Set the Prometheus scrape configuration: the standalone
    /// listener's address and path, and whether `init()` starts it.
    /// Only applies when the metrics exporter is Prometheus; without
    /// this call the defaults apply (listener enabled, `0.0.0.0:9464`,
    /// `/metrics`).
    #[must_use]
    pub fn prometheus(mut self, config: PrometheusConfig) -> Self {
        self.prometheus = Some(config);
        self
    }

    /// Also write JSON log lines to rolling files, with the given
    /// settings. Without this call there is no file output. The files
    /// get the same events (and the same env-filter) as the console.
    #[must_use]
    pub fn file_appender(mut self, config: FileAppenderConfig) -> Self {
        self.file_appender = Some(config);
        self
    }

    // ── Diagnostics ────────────────────────────────────────────────

    /// Set the callback invoked when the SDK reports an export or
    /// shutdown failure.
    ///
    /// The callback receives one [`DiagnosticError`](crate::diagnostics::DiagnosticError)
    /// per failure, from whichever thread the SDK reports it on —
    /// usually an SDK background worker thread, or the thread calling
    /// [`Guard::flush`](crate::guard::Guard::flush) /
    /// [`Guard::shutdown`](crate::guard::Guard::shutdown) when the
    /// failure surfaces through their `Result`. It must be cheap and
    /// non-blocking, must not call `flush` or `shutdown`, and cannot
    /// panic the library (a panic is caught and swallowed). It may
    /// fire more than once for a single underlying failure; use
    /// [`Guard::stats`](crate::guard::Guard::stats) for counts.
    ///
    /// # Example
    ///
    /// ```
    /// use std::sync::atomic::{AtomicUsize, Ordering};
    ///
    /// static ERRORS: AtomicUsize = AtomicUsize::new(0);
    ///
    /// let _config = spectro::Config::builder()
    ///     .service_name("my-service")
    ///     .on_error(|_error| {
    ///         ERRORS.fetch_add(1, Ordering::Relaxed);
    ///     })
    ///     .build()?;
    /// # Ok::<(), spectro::Error>(())
    /// ```
    #[must_use]
    pub fn on_error(
        mut self,
        callback: impl Fn(crate::diagnostics::DiagnosticError) + Send + Sync + 'static,
    ) -> Self {
        self.on_error = Some(crate::diagnostics::ErrorCallback::new(callback));
        self
    }

    /// Set the context propagators, in order (default `TraceContext` +
    /// `Baggage`). Replaces the `OTEL_PROPAGATORS` default.
    #[must_use]
    pub fn propagators(mut self, propagators: impl IntoIterator<Item = Propagator>) -> Self {
        self.propagators = Some(propagators.into_iter().collect());
        self
    }

    // ── Console & filtering ────────────────────────────────────────

    /// Enable or disable console/stdout output.
    #[must_use]
    pub fn console_output(mut self, enabled: bool) -> Self {
        self.enable_console_output = Some(enabled);
        self
    }

    /// Set the minimum log level.
    #[must_use]
    pub fn log_level(mut self, level: Level) -> Self {
        self.log_level = Some(level);
        self
    }

    /// Set the console output format. An explicitly set format always
    /// wins; without this call the format is auto-detected at init
    /// (pretty on a TTY, JSON otherwise).
    #[must_use]
    pub fn output_format(mut self, format: Format) -> Self {
        self.output_format = Some(format);
        self
    }

    /// Allow a crate to emit logs at the configured level.
    ///
    /// By default all crates are silenced. Call this for each crate
    /// whose logs you want to see.
    #[must_use]
    pub fn allow_crate(mut self, name: impl Into<String>) -> Self {
        self.allowed_crates.push(name.into());
        self
    }

    /// Allow multiple crates to emit logs.
    #[must_use]
    pub fn allow_crates(mut self, names: impl IntoIterator<Item = impl Into<String>>) -> Self {
        for name in names {
            self.allowed_crates.push(name.into());
        }
        self
    }

    /// Add a custom filter directive (tracing-subscriber `EnvFilter` syntax).
    #[must_use]
    pub fn custom_filter(mut self, directive: impl Into<String>) -> Self {
        self.custom_filters.push(directive.into());
        self
    }

    /// Add a custom resource attribute.
    ///
    /// Attributes are applied to the resource after the built-in
    /// detectors and the dedicated identity fields, so an attribute
    /// whose key duplicates an identity key (for example
    /// `service.name`) wins over the dedicated field.
    #[must_use]
    pub fn attribute(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.custom_attributes.push((key.into(), value.into()));
        self
    }

    // ── Redaction ────────────────────────────────────────────────

    /// Set the redactor applied to span attributes, log fields, and
    /// metric labels before export and before local output.
    ///
    /// This wins over [`Self::redaction_mode`] and [`Self::allow_field`]:
    /// a custom redactor replaces the built-in one entirely. Without
    /// this call, the built-in redactor is used with the configured
    /// mode (builder, then `SPECTRO_PII_REDACTION_MODE`, then
    /// `Standard`) and allowlist.
    ///
    /// # Example
    ///
    /// ```rust
    /// use spectro::redaction::{BuiltInRedactor, RedactionMode};
    /// use spectro::Config;
    /// use std::sync::Arc;
    ///
    /// let _config = Config::builder()
    ///     .service_name("my-service")
    ///     .redactor(Arc::new(BuiltInRedactor::new(RedactionMode::Strict, ["http.route"])))
    ///     .build()?;
    /// # Ok::<(), spectro::Error>(())
    /// ```
    #[must_use]
    pub fn redactor(mut self, redactor: std::sync::Arc<dyn Redactor>) -> Self {
        self.redactor = Some(redactor);
        self
    }

    /// Set the redaction mode for the built-in redactor (`Off`,
    /// `Standard`, `Strict`; default `Standard`).
    ///
    /// A builder mode wins over `SPECTRO_PII_REDACTION_MODE`. Has no
    /// effect when [`Self::redactor`] sets an explicit redactor.
    #[must_use]
    pub fn redaction_mode(mut self, mode: RedactionMode) -> Self {
        self.redaction_mode = Some(mode);
        self
    }

    /// Allow a field to pass through redaction unredacted, even when
    /// its value looks secret-like — for example a `user.email` field
    /// the operator has decided is safe to record.
    ///
    /// Matched case-insensitively on the field name, ignoring `.` /
    /// `_` / `-` differences. Has no effect when [`Self::redactor`]
    /// sets an explicit redactor.
    #[must_use]
    pub fn allow_field(mut self, field: impl Into<String>) -> Self {
        self.allowlist.push(field.into());
        self
    }

    /// Allow several fields to pass through redaction unredacted.
    /// See [`Self::allow_field`].
    #[must_use]
    pub fn allow_fields(mut self, fields: impl IntoIterator<Item = impl Into<String>>) -> Self {
        for field in fields {
            self.allowlist.push(field.into());
        }
        self
    }

    /// Run a custom resource detector and add the attributes it returns.
    ///
    /// This is the hook for resource attributes spectro does not detect
    /// itself (for example, reading deployment metadata from a file):
    /// the function runs immediately, when this method is called, and
    /// its pairs are stored as custom attributes, applied after the
    /// built-in detectors. Returning an empty list is fine. The function
    /// must not panic: a panicking detector would panic the builder.
    #[must_use]
    pub fn resource_detector(mut self, detect: impl FnOnce() -> Vec<(String, String)>) -> Self {
        self.custom_attributes.extend(detect());
        self
    }

    // ── Build ──────────────────────────────────────────────────────

    /// Build the resolved configuration.
    ///
    /// Resolution: builder values → file values → env vars → hardcoded
    /// defaults. Without an explicit [`Self::from_file`] call, the file
    /// named by `SPECTRO_CONFIG_FILE` (else `OTEL_CONFIG_FILE`) is
    /// loaded here; a bad env var still fails the build even when the
    /// builder or the file overrides that setting.
    ///
    /// # Errors
    ///
    /// Returns [`crate::error::Error::InvalidConfig`] when a set `OTel`
    /// environment variable cannot be parsed, or
    /// [`crate::error::Error::ConfigFile`] when a config file named by
    /// the environment cannot be loaded.
    pub fn build(mut self) -> crate::error::Result<Config> {
        if self.file.is_none() {
            self.file = super::loader::load_file_from_env()?;
        }
        let env = crate::env::read_env()?;
        self.build_with_env(&env)
    }

    /// Build the resolved configuration from explicitly parsed env vars.
    ///
    /// The same resolution as [`Self::build`], but deterministic: tests
    /// pass a parsed map instead of reading the process environment. A
    /// file loaded with [`Self::from_file`] is merged over `env` first,
    /// so file values beat env values here too.
    pub(crate) fn build_with_env(self, env: &EnvConfig) -> crate::error::Result<Config> {
        // A loaded file sits between the builder and the env vars: merge
        // it over the parsed env first, then resolve exactly as before —
        // builder values still win, and a file value beats the env var
        // it replaces.
        let merged_env;
        let env = match &self.file {
            Some(file) => {
                merged_env = file.apply_to_env(env);
                &merged_env
            }
            None => env,
        };
        // Identity keys in OTEL_RESOURCE_ATTRIBUTES fill the dedicated
        // fields when the builder and OTEL_SERVICE_NAME leave them unset,
        // and are removed from the attribute list so they cannot later
        // override the dedicated fields.
        let mut resource_attrs = env.resource_attributes.clone();
        let service_name = self
            .service_name
            .or_else(|| env.service_name.clone())
            .or_else(|| take_attr(&mut resource_attrs, "service.name"))
            .unwrap_or_else(|| "unknown-service".to_string());
        let service_version = self
            .service_version
            .or_else(|| take_attr(&mut resource_attrs, "service.version"))
            .unwrap_or_else(|| "0.0.0".to_string());
        let environment = self
            .environment
            .or_else(|| take_attr(&mut resource_attrs, "deployment.environment.name"))
            .unwrap_or_else(|| "development".to_string());
        let service_namespace =
            self.service_namespace.or_else(|| take_attr(&mut resource_attrs, "service.namespace"));
        let service_instance_id = self
            .service_instance_id
            .or_else(|| take_attr(&mut resource_attrs, "service.instance.id"));
        let mut custom_attributes = resource_attrs;
        custom_attributes.extend(self.custom_attributes);

        // Exporter: if explicitly set, use as-is; otherwise build one
        // from env vars when any exporter value is set, else None
        // (send nothing until an endpoint is set).
        let exporter = self.exporter.or_else(|| exporter_from_env(env));

        // Tracing: set → as-is, disabled → None, unset → env/defaults.
        // OTEL_SDK_DISABLED and OTEL_TRACES_EXPORTER=none disable an
        // unset signal; an explicitly built tracing config wins over both.
        let tracing = match self.tracing {
            Maybe::Set(tracing) => Some(tracing),
            Maybe::Disabled => None,
            Maybe::Unset => tracing_from_env(env, exporter.as_ref()),
        };

        // Logs.
        let logs = match self.logs {
            Maybe::Set(logs) => Some(logs),
            Maybe::Disabled => None,
            Maybe::Unset => logs_from_env(env, exporter.as_ref()),
        };

        // Metrics.
        let metrics = match self.metrics {
            Maybe::Set(metrics) => Some(metrics),
            Maybe::Disabled => None,
            Maybe::Unset => metrics_from_env(env, exporter.as_ref()),
        };

        // Redaction: an explicit redactor wins; otherwise the built-in
        // redactor with the builder mode, the env mode, or Standard,
        // plus the builder allowlist.
        let redactor = match self.redactor {
            Some(redactor) => redactor,
            None => std::sync::Arc::new(BuiltInRedactor::new(
                self.redaction_mode.or(env.redaction_mode).unwrap_or_default(),
                self.allowlist,
            )),
        };

        Ok(Config {
            service_name,
            service_version,
            environment,
            service_namespace,
            service_instance_id,
            exporter,
            tracing,
            logs,
            metrics,
            prometheus: self.prometheus.unwrap_or_default(),
            propagators: self
                .propagators
                .or_else(|| env.propagators.clone())
                .unwrap_or_else(|| vec![Propagator::TraceContext, Propagator::Baggage]),
            enable_console_output: self.enable_console_output.unwrap_or(true),
            log_level: self.log_level.unwrap_or_default(),
            output_format: self.output_format,
            allowed_crates: self.allowed_crates,
            custom_filters: self.custom_filters,
            custom_attributes,
            file_appender: self.file_appender,
            on_error: self.on_error,
            redactor,
        })
    }
}
