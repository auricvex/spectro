//! Integration tests for the public config-file API: what a downstream
//! user sees. Unit tests inside `src/config/loader/` cover parsing,
//! substitution, and merging; unit tests in `src/config/builder/`
//! cover precedence through the resolved `Config`. No test in this file
//! calls `init()`: the global subscriber can only be initialized once
//! per process, and that is covered by the init tests.
//!
//! Environment-variable file lookup (`SPECTRO_CONFIG_FILE` /
//! `OTEL_CONFIG_FILE` in `build()`) is not exercised here: this crate
//! forbids `unsafe` code and edition 2024 makes `std::env::set_var`
//! unsafe, so integration tests cannot mutate the process environment.
//! The lookup itself is unit-tested with an explicit map.

use spectro::{Config, Error};

/// The file path named by a `ConfigFile` error, if it is one.
fn config_file_error(err: &Error) -> Option<(&str, &str)> {
    match err {
        Error::ConfigFile { path, reason } => Some((path, reason)),
        _ => None,
    }
}

/// Write TOML text to a per-test temp file; the caller removes it.
fn write_temp_file(name: &str, text: &str) -> std::io::Result<std::path::PathBuf> {
    let path = std::env::temp_dir().join(format!("spectro-it-{name}-{}.toml", std::process::id()));
    std::fs::write(&path, text)?;
    Ok(path)
}

#[test]
fn from_file_builds() -> std::io::Result<()> {
    let path = write_temp_file(
        "builds",
        "[resource]\nattributes = [{ name = \"service.name\", value = \"file-svc\" }]\n",
    )?;
    let config = Config::builder().from_file(&path).unwrap().build();
    std::fs::remove_file(&path)?;
    assert!(config.is_ok());
    Ok(())
}

#[test]
fn from_file_with_full_config_builds() -> std::io::Result<()> {
    let path = write_temp_file(
        "full",
        r#"
        [exporter]
        endpoint = "http://localhost:4318"
        [resource]
        attributes = [{ name = "service.name", value = "file-svc" }]
        [propagator]
        composite = ["tracecontext", "baggage"]
        [tracer_provider]
        sampler = "traceidratio"
        sampler_arg = 0.25
        [meter_provider]
        exporter = "prometheus"
        [logger_provider]
        exporter = "none"
        "#,
    )?;
    let config = Config::builder().from_file(&path).unwrap().build();
    std::fs::remove_file(&path)?;
    assert!(config.is_ok());
    Ok(())
}

#[test]
fn from_file_missing_file_fails_naming_the_path() {
    let err = Config::builder().from_file("/nonexistent/spectro.toml").unwrap_err();
    let (path, reason) = config_file_error(&err).expect("a ConfigFile error");
    assert_eq!(path, "/nonexistent/spectro.toml");
    assert!(reason.contains("could not be read"), "got {reason}");
}

#[test]
fn from_file_unparseable_toml_fails_naming_the_file() -> std::io::Result<()> {
    let path = write_temp_file("unparseable", "[exporter\nendpoint = ")?;
    let err = Config::builder().from_file(&path).unwrap_err();
    std::fs::remove_file(&path)?;
    let (error_path, reason) = config_file_error(&err).expect("a ConfigFile error");
    assert_eq!(error_path, path.to_str().unwrap());
    assert!(reason.contains("could not be parsed as TOML"), "got {reason}");
    Ok(())
}

#[test]
fn from_file_unknown_field_fails_naming_the_field() -> std::io::Result<()> {
    let path =
        write_temp_file("unknown-field", "[exporter]\nendpoint = \"http://x\"\nretries = 3\n")?;
    let err = Config::builder().from_file(&path).unwrap_err();
    std::fs::remove_file(&path)?;
    let (_, reason) = config_file_error(&err).expect("a ConfigFile error");
    assert!(reason.contains("unknown field `retries`"), "got {reason}");
    assert!(reason.contains("exporter"), "got {reason}");
    Ok(())
}

#[test]
fn from_file_unknown_sampler_fails_naming_the_field() -> std::io::Result<()> {
    let path = write_temp_file("bad-sampler", "[tracer_provider]\nsampler = \"sometimes\"\n")?;
    let err = Config::builder().from_file(&path).unwrap_err();
    std::fs::remove_file(&path)?;
    let (_, reason) = config_file_error(&err).expect("a ConfigFile error");
    assert!(reason.contains("tracer_provider.sampler"), "got {reason}");
    Ok(())
}

#[test]
fn from_file_yaml_path_fails_as_unsupported() {
    let err = Config::builder().from_file("spectro.yaml").unwrap_err();
    let (path, reason) = config_file_error(&err).expect("a ConfigFile error");
    assert_eq!(path, "spectro.yaml");
    assert!(reason.contains("only TOML"), "got {reason}");
}

#[test]
// The `${...}` in the TOML text below is substitution syntax for the
// loader, not a formatting placeholder.
#[allow(clippy::literal_string_with_formatting_args)]
fn from_file_unset_substitution_variable_fails_naming_the_variable() -> std::io::Result<()> {
    let path = write_temp_file(
        "unset-var",
        "[exporter]\nendpoint = \"http://${SPECTRO_TEST_NO_SUCH_VAR_7F3A}:4318\"\n",
    )?;
    let err = Config::builder().from_file(&path).unwrap_err();
    std::fs::remove_file(&path)?;
    let (_, reason) = config_file_error(&err).expect("a ConfigFile error");
    assert!(reason.contains("SPECTRO_TEST_NO_SUCH_VAR_7F3A"), "got {reason}");
    Ok(())
}

#[test]
fn from_file_without_endpoint_builds_console_only() -> std::io::Result<()> {
    // A file that sets no endpoint must still build: console-only, never
    // silently sending. (Resolved values are asserted in the builder
    // unit tests, which can read the crate-private fields.)
    let path = write_temp_file(
        "no-endpoint",
        "[resource]\nattributes = [{ name = \"service.name\", value = \"file-svc\" }]\n",
    )?;
    let config = Config::builder().from_file(&path).unwrap().build();
    std::fs::remove_file(&path)?;
    assert!(config.is_ok());
    Ok(())
}
