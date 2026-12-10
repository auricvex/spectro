//! Allow-list based log filtering.
//!
//! By default all crates are silenced. Only explicitly allowed crates
//! emit logs at the configured level — plus `spectro` itself and
//! `opentelemetry_sdk`, which are always allowed so the startup line and
//! the SDK's shutdown drop events stay visible (see `build_env_filter`).

use tracing_subscriber::filter::EnvFilter;

use crate::config::{Config, Level};

/// Build the filter-directive string for `config`.
///
/// `off`, then `spectro` and `opentelemetry_sdk` at the configured level
/// (always allowed — see `build_env_filter`), then the user's allowed
/// crates, then any custom directives last.
pub(crate) fn filter_string(config: &Config) -> String {
    let mut directives = vec!["off".to_string()];

    let level = config.log_level.as_str();
    // Always allowed at the configured level: spectro's own lines (the
    // "Observability initialized" startup line has target `spectro`) and
    // the SDK's internal logs (including the
    // `BatchSpanProcessor.SpansDropped` / `BatchLogProcessor.LogsDropped`
    // shutdown events that the diagnostics layer captures for
    // `Guard::stats`, and that stay visible in console output).
    // Option A, docs/allow-crate-option.md: without these,
    // per-layer filtering would silence spectro's own output.
    for crate_name in ["spectro", "opentelemetry_sdk"] {
        directives.push(format!("{crate_name}={level}"));
    }
    for crate_name in &config.allowed_crates {
        directives.push(format!("{crate_name}={level}"));
    }

    for custom in &config.custom_filters {
        directives.push(custom.clone());
    }

    directives.join(",")
}

/// Build an [`EnvFilter`] from the resolved configuration.
///
/// Creates an allow-list filter:
/// 1. Defaults to `off` — all crates are silenced
/// 2. `spectro` and `opentelemetry_sdk` always emit logs at the configured level
/// 3. Only crates in `allowed_crates` emit logs at the configured level
/// 4. Custom filter directives are applied last
/// 5. `RUST_LOG` env var takes full precedence if set
pub fn build_env_filter(config: &Config) -> EnvFilter {
    build_env_filter_with_rust_log(config, std::env::var("RUST_LOG").ok())
}

/// Build the filter with an explicit `RUST_LOG` value.
///
/// Test seam for [`build_env_filter`]: the crate forbids `unsafe` code
/// and edition 2024 makes `std::env::set_var` unsafe, so tests cannot
/// mutate the process environment (see `tests/env.rs`). The only
/// environment-dependent step is isolated here: a set, parseable
/// `RUST_LOG` wins outright; an unset or unparseable one falls through
/// to the built filter — exactly `EnvFilter::try_from_default_env`'s
/// behaviour.
pub(crate) fn build_env_filter_with_rust_log(
    config: &Config,
    rust_log: Option<String>,
) -> EnvFilter {
    if let Some(value) = rust_log {
        if let Ok(filter) = EnvFilter::try_new(&value) {
            return filter;
        }
    }
    EnvFilter::try_new(filter_string(config)).unwrap_or_else(|_| EnvFilter::new("off"))
}

/// Fine-grained filter builder for advanced use cases.
///
/// # Example
///
/// ```
/// use spectro::filter::FilterBuilder;
///
/// let _filter = FilterBuilder::new()
///     .default_level("info")
///     .allow("my_app")
///     .allow_at("my_lib", "trace")
///     .build();
/// ```
#[derive(Debug, Clone, Default)]
pub struct FilterBuilder {
    default_level: String,
    allowed: Vec<(String, String)>,
    directives: Vec<String>,
}

impl FilterBuilder {
    /// Create a new filter builder (`info` default level).
    #[must_use]
    pub fn new() -> Self {
        Self { default_level: "info".to_string(), allowed: Vec::new(), directives: Vec::new() }
    }

    /// Set the default level for allowed crates.
    #[must_use]
    pub fn default_level(mut self, level: impl Into<String>) -> Self {
        self.default_level = level.into();
        self
    }

    /// Allow a crate at the default level.
    #[must_use]
    pub fn allow(mut self, crate_name: impl Into<String>) -> Self {
        let name = crate_name.into();
        let level = self.default_level.clone();
        self.allowed.push((name, level));
        self
    }

    /// Allow a crate at a specific level.
    #[must_use]
    pub fn allow_at(mut self, crate_name: impl Into<String>, level: impl Into<String>) -> Self {
        self.allowed.push((crate_name.into(), level.into()));
        self
    }

    /// Add a raw filter directive.
    #[must_use]
    pub fn directive(mut self, directive: impl Into<String>) -> Self {
        self.directives.push(directive.into());
        self
    }

    /// Build the [`EnvFilter`].
    #[must_use]
    pub fn build(self) -> EnvFilter {
        let mut all = vec!["off".to_string()];

        for (name, level) in self.allowed {
            all.push(format!("{name}={level}"));
        }

        all.extend(self.directives);

        let filter_string = all.join(",");
        EnvFilter::try_new(&filter_string).unwrap_or_else(|_| EnvFilter::new("off"))
    }
}

/// Convenience: convert a [`Level`] to its filter directive string.
pub const fn level_to_directive(level: Level) -> &'static str {
    level.as_str()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_builder_basic() {
        let filter = FilterBuilder::new()
            .default_level("debug")
            .allow("my_app")
            .allow_at("my_lib", "trace")
            .build();

        assert_ne!(format!("{filter:?}"), "");
    }

    #[test]
    fn filter_builder_with_directives() {
        let filter = FilterBuilder::new().allow("my_app").directive("hyper=warn").build();

        assert_ne!(format!("{filter:?}"), "");
    }

    #[test]
    fn filter_string_allows_spectro_and_sdk_by_default() {
        let config = Config::builder()
            .service_name("filter-test")
            .allow_crate("my_service")
            .build()
            .expect("config builds");
        assert_eq!(
            filter_string(&config),
            "off,spectro=info,opentelemetry_sdk=info,my_service=info"
        );
    }

    #[test]
    fn filter_string_honours_level_and_custom_filters() {
        let config = Config::builder()
            .service_name("filter-test")
            .log_level(Level::Debug)
            .allow_crate("my_service")
            .custom_filter("hyper=warn")
            .build()
            .expect("config builds");
        assert_eq!(
            filter_string(&config),
            "off,spectro=debug,opentelemetry_sdk=debug,my_service=debug,hyper=warn"
        );
    }
}
