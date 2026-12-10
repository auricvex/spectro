//! Typed errors returned by this library.
//!
//! Failures are modelled as types, never as panics or stringly-typed
//! errors: callers match on [`enum@Error`] (with a wildcard arm, since
//! it is non-exhaustive) and decide what to do. Add a variant here — with
//! a doc comment — whenever a public function gains a new failure mode;
//! adding a variant is a minor, non-breaking change.

use thiserror::Error;

/// Errors that can occur when configuring or initializing spectro.
///
/// Non-exhaustive: new failure modes may be added in a minor release, so
/// match on it with a wildcard arm.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum Error {
    /// Invalid configuration: names the bad variable or field and why
    /// its value was rejected.
    #[error("invalid config for {variable}: {reason}")]
    InvalidConfig {
        /// The environment variable or configuration field that was invalid.
        variable: &'static str,
        /// Why the value was rejected.
        reason: String,
    },
    /// A config file could not be loaded: names the file and why it was
    /// rejected (unreadable, unparseable, an unset `${VAR}`, or an
    /// unknown or invalid field).
    #[error("invalid config file {path}: {reason}")]
    ConfigFile {
        /// Path of the config file that failed to load.
        path: String,
        /// Why the file was rejected.
        reason: String,
    },
    /// The OTLP exporter could not be built from the supplied configuration.
    #[error("failed to build exporter: {0}")]
    ExporterBuild(String),
    /// Initialization of the observability stack failed.
    #[error("initialization failed: {0}")]
    Initialization(String),
    /// A tracing subscriber was already set globally; only one can exist.
    #[error("tracing subscriber already initialized — only one can be set globally")]
    SubscriberAlreadySet,
    /// Shutdown (or the final flush) failed with the first export error.
    #[error("shutdown failed: {0}")]
    Shutdown(String),
}

impl Error {
    /// Create an invalid-configuration error naming the bad variable.
    #[must_use]
    pub fn invalid_config(variable: &'static str, reason: impl Into<String>) -> Self {
        Self::InvalidConfig { variable, reason: reason.into() }
    }

    /// Create a config-file error naming the file and why it was rejected.
    #[must_use]
    pub fn config_file(path: impl Into<String>, reason: impl Into<String>) -> Self {
        Self::ConfigFile { path: path.into(), reason: reason.into() }
    }

    /// Create an exporter-build error.
    #[must_use]
    pub fn exporter_build(msg: impl Into<String>) -> Self {
        Self::ExporterBuild(msg.into())
    }

    /// Create an initialization error.
    #[must_use]
    pub fn initialization(msg: impl Into<String>) -> Self {
        Self::Initialization(msg.into())
    }

    /// Create a shutdown error.
    #[must_use]
    pub fn shutdown(msg: impl Into<String>) -> Self {
        Self::Shutdown(msg.into())
    }
}

/// Result type alias for spectro operations.
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_config_displays_variable_and_reason() {
        let err = Error::invalid_config("OTEL_EXPORTER_OTLP_PROTOCOL", "unknown protocol");
        assert_eq!(
            err.to_string(),
            "invalid config for OTEL_EXPORTER_OTLP_PROTOCOL: unknown protocol"
        );
    }

    #[test]
    fn config_file_displays_path_and_reason() {
        let err = Error::config_file("spectro.toml", "unknown field `foo` at top level");
        assert_eq!(
            err.to_string(),
            "invalid config file spectro.toml: unknown field `foo` at top level"
        );
    }

    #[test]
    fn exporter_build_displays_message() {
        assert_eq!(
            Error::exporter_build("no endpoint").to_string(),
            "failed to build exporter: no endpoint"
        );
    }

    #[test]
    fn initialization_displays_message() {
        assert_eq!(Error::initialization("boom").to_string(), "initialization failed: boom");
    }

    #[test]
    fn subscriber_already_set_displays_message() {
        assert_eq!(
            Error::SubscriberAlreadySet.to_string(),
            "tracing subscriber already initialized — only one can be set globally"
        );
    }

    #[test]
    fn shutdown_displays_message() {
        assert_eq!(Error::shutdown("flush failed").to_string(), "shutdown failed: flush failed");
    }
}
