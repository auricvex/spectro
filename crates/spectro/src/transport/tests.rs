//! Tests for OTLP exporter construction.
//!
//! The build tests assert construction only: building an exporter never
//! connects to a collector. Live export behaviour (rotating tokens,
//! retries) is covered by the integration tests in `tests/auth_tls.rs`.

use super::*;
use crate::Error;
use crate::config::{Exporter, Protocol, RetryPolicy, TlsConfig};

/// Build an exporter config pointed at a local collector.
#[cfg(feature = "otlp-http")]
fn exporter_with_endpoint() -> Exporter {
    Exporter::builder().endpoint("http://localhost:4318").build()
}

#[test]
#[cfg(all(feature = "otlp-http", feature = "traces"))]
fn span_exporter_builds_without_connecting() {
    let _exporter = build_span_exporter(&exporter_with_endpoint())
        .expect("building a span exporter must succeed");
}

#[test]
#[cfg(all(feature = "otlp-http", feature = "logs"))]
fn log_exporter_builds_without_connecting() {
    let _exporter = build_log_exporter(&exporter_with_endpoint())
        .expect("building a log exporter must succeed");
}

#[test]
#[cfg(all(feature = "otlp-http", feature = "metrics"))]
fn metric_exporter_builds_without_connecting() {
    let _exporter = build_metric_exporter(&exporter_with_endpoint())
        .expect("building a metric exporter must succeed");
}

#[test]
#[cfg(all(
    feature = "traces",
    any(feature = "otlp-http", feature = "otlp-json", feature = "otlp-grpc")
))]
fn span_exporter_without_endpoint_is_an_error() {
    let config = Exporter::builder().build();
    assert!(build_span_exporter(&config).is_err());
}

/// Build an exporter config with gzip compression pointed at a local collector.
#[cfg(any(feature = "otlp-http", feature = "otlp-json", feature = "otlp-grpc"))]
fn exporter_with_gzip(protocol: Protocol) -> Exporter {
    Exporter::builder()
        .endpoint("http://localhost:4318")
        .protocol(protocol)
        .compression(Compression::Gzip)
        .build()
}

#[test]
#[cfg(all(feature = "otlp-http", feature = "traces"))]
fn span_exporter_builds_with_gzip_http() {
    let _exporter = build_span_exporter(&exporter_with_gzip(Protocol::HttpProtobuf))
        .expect("gzip over HTTP+protobuf must build");
}

#[test]
#[cfg(all(feature = "otlp-json", feature = "traces"))]
fn span_exporter_builds_with_gzip_json() {
    let _exporter = build_span_exporter(&exporter_with_gzip(Protocol::HttpJson))
        .expect("gzip over HTTP+JSON must build");
}

/// Enter a Tokio runtime for a gRPC exporter build (tonic needs one).
#[cfg(all(feature = "otlp-grpc", feature = "traces"))]
fn enter_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a test runtime builds")
}

#[test]
#[cfg(all(feature = "otlp-grpc", feature = "traces"))]
fn span_exporter_builds_with_grpc_plain() {
    let runtime = enter_runtime();
    let _guard = runtime.enter();
    let config =
        Exporter::builder().endpoint("http://localhost:4318").protocol(Protocol::Grpc).build();
    let _exporter = build_span_exporter(&config).expect("plain gRPC must build");
}

#[test]
#[cfg(all(feature = "otlp-grpc", feature = "traces"))]
fn span_exporter_grpc_without_runtime_is_an_error() {
    // No runtime is entered on this test thread, so the build must
    // fail with a typed error, not panic inside tonic/hyper-util.
    let config =
        Exporter::builder().endpoint("http://localhost:4318").protocol(Protocol::Grpc).build();
    let err = build_span_exporter(&config).unwrap_err();
    assert!(
        matches!(err, Error::InvalidConfig { variable, .. } if variable == "exporter.protocol"),
        "unexpected error: {err:?}"
    );
}

#[test]
#[cfg(all(feature = "otlp-grpc", feature = "traces"))]
fn span_exporter_builds_with_gzip_grpc() {
    let runtime = enter_runtime();
    let _guard = runtime.enter();
    let _exporter = build_span_exporter(&exporter_with_gzip(Protocol::Grpc))
        .expect("gzip over gRPC must build");
}

#[test]
#[cfg(all(
    feature = "logs",
    any(feature = "otlp-http", feature = "otlp-json", feature = "otlp-grpc")
))]
fn log_exporter_without_endpoint_is_an_error() {
    let config = Exporter::builder().build();
    assert!(build_log_exporter(&config).is_err());
}

#[test]
#[cfg(all(
    feature = "metrics",
    any(feature = "otlp-http", feature = "otlp-json", feature = "otlp-grpc")
))]
fn metric_exporter_without_endpoint_is_an_error() {
    let config = Exporter::builder().build();
    assert!(build_metric_exporter(&config).is_err());
}

// ── MS4 M11: rotating credentials, retry policy, TLS ───────────────────────

#[test]
#[cfg(all(feature = "otlp-http", feature = "traces"))]
fn span_exporter_builds_with_rotating_http() {
    let config = Exporter::builder()
        .endpoint("http://localhost:4318")
        .bearer_token_callback(|| Some("fresh-token".to_string()))
        .build();
    let _exporter =
        build_span_exporter(&config).expect("rotating credentials over HTTP must build");
}

#[test]
#[cfg(all(feature = "otlp-grpc", feature = "traces"))]
fn span_exporter_builds_with_rotating_grpc() {
    let runtime = enter_runtime();
    let _guard = runtime.enter();
    let config = Exporter::builder()
        .endpoint("http://localhost:4318")
        .protocol(Protocol::Grpc)
        .bearer_token_callback(|| Some("fresh-token".to_string()))
        .build();
    let _exporter =
        build_span_exporter(&config).expect("rotating credentials over gRPC must build");
}

#[test]
#[cfg(all(feature = "otlp-http", feature = "traces"))]
fn span_exporter_builds_with_retry_policy_http() {
    let config = Exporter::builder()
        .endpoint("http://localhost:4318")
        .retry_policy(RetryPolicy::disabled())
        .build();
    let _exporter =
        build_span_exporter(&config).expect("a custom retry policy over HTTP must build");
}

#[test]
#[cfg(all(feature = "otlp-grpc", feature = "traces"))]
fn span_exporter_builds_with_retry_policy_grpc() {
    let runtime = enter_runtime();
    let _guard = runtime.enter();
    let config = Exporter::builder()
        .endpoint("http://localhost:4318")
        .protocol(Protocol::Grpc)
        .retry_policy(RetryPolicy::recommended().with_max_retries(5))
        .build();
    let _exporter =
        build_span_exporter(&config).expect("a custom retry policy over gRPC must build");
}

/// Self-signed CA certificate for the TLS build tests. Test-only material,
/// generated with `openssl req -x509` (CN=spectro-test-ca); the matching
/// private key was discarded and is not needed for these tests.
const TEST_CA_PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIDDzCCAfegAwIBAgIUYLMb0swOVb8TuEJNqigpeye35ZEwDQYJKoZIhvcNAQEL\nBQAwFzEVMBMGA1UEAwwMaXJpcy10ZXN0LWNhMB4XDTI2MTIwNTIyMzUyNVoXDTM2\nMTIwMjIyMzUyNVowFzEVMBMGA1UEAwwMaXJpcy10ZXN0LWNhMIIBIjANBgkqhkiG\n9w0BAQEFAAOCAQ8AMIIBCgKCAQEAytZzIXUg73XJ9DV4sPGqNlfvWyW/v8YoiPXW\ngBPI3ax24dm8oOuFVmt8mUkqL5wuY+kVM+IYW8uvi6khHJFvrrtjeDpolUk9itIP\nqRk7VjYgYP8nGOpv7R4JqZjDYSN5rJdTACn10XFV9xbKKplEh8fLeKT8Ykt8tmOd\njvBJ/grQe8w9UMoabc5fmw175kwM7tc3Zwedc2YXubpNVJ6MQg4tNfkY9uricRAX\nLau0wyZbulA7jSan3I5JYcEH01uy4PmoXb9zPwHJXUm00KfA7K7Lu+8B6239iMTR\nX7Vscnr2ZJyWc34pkgH/ZhlxmRcTU9qT7BhLz8m5oMZrVpvdfwIDAQABo1MwUTAd\nBgNVHQ4EFgQU8n6AZoeD0fFUfUqFdAUegHlJIjEwHwYDVR0jBBgwFoAU8n6AZoeD\n0fFUfUqFdAUegHlJIjEwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOC\nAQEAmtrMzMLz/UiDGzV+f4TJ3iXuHJqxB151E6SXH/3qBsHEHiJIAJTW/X1APoXF\n0DKPNP+D/noFgkQ2aoQpYBIOPakgpTFHy/xil6MdL2gNhStvX5Eh15Tj7j3+fIez\n0LHB3Jph9FUl20n1JkV3Fy7+VoieVfhs5DkcIowjD9TAKpYAX/UhixVrNbYnE2wX\nMJGlZGQbcGBwlkwj3ZQmwVCHqI/RpdWyE1rQkU4NBW5A+v99OyTR7bk2XVp36aU/\nEz+AjdHWH+4Oum2OEY0mLAh63zfzQuLL0D7fD+QfqGzcCkCy+a8Kn5zfpZTMUJ6f\n50ljpb9SV7mCT5H1KKGK6tiK3w==\n-----END CERTIFICATE-----\n";

/// Client certificate for the mTLS build tests, signed by the test CA.
/// Test-only material, generated with openssl (CN=spectro-test-client).
const TEST_CLIENT_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIDAjCCAeqgAwIBAgIUb4ml80YsUXFzVacV+9TPSFZSdmQwDQYJKoZIhvcNAQEL\nBQAwFzEVMBMGA1UEAwwMaXJpcy10ZXN0LWNhMB4XDTI2MTIwNTIyMzUyNVoXDTM2\nMTIwMjIyMzUyNVowGzEZMBcGA1UEAwwQaXJpcy10ZXN0LWNsaWVudDCCASIwDQYJ\nKoZIhvcNAQEBBQADggEPADCCAQoCggEBALWKGdRSWgxGVgNL0RCBUW8meszhBTXa\nDfcBs+OEMuiHEZM7rop+2raNiqph+VMR4Wywh01zpQ8ddb8TeP0ClEI2R01R/Pah\nHfmoV8UWtit6gkBj4Y+K2W8JUujyCPVNETYkSHE1HMmmi1z0NJKGHt+t731u8KdZ\nrsHpaF6h4M/5zh5rJ2x3eIl+Yw3jEHOiK4a+WOlfjI+TottV05Bk8qPIRjH8GWNg\nMq6hR5hyiXHQdvVc8cSz+mvAV/T32jj4utZor2eoRbFV90kKBAjeTWVp6uRNYZAM\nrHNyh0iOuivCKwp4esLCAVjcJ9hrXCHdXxIMh1tj1BMngUerjpl4+6ECAwEAAaNC\nMEAwHQYDVR0OBBYEFIIdqJh7CxaT8/xXrN0odU2PGPX8MB8GA1UdIwQYMBaAFPJ+\ngGaHg9HxVH1KhXQFHoB5SSIxMA0GCSqGSIb3DQEBCwUAA4IBAQBMgKnFF7f9ysSs\n3uNo4T8ZB0m8pvwC9WX94uJW7SQ2yjsU0EKvs9FgvmXH6erBFnL6cR/cDLnmhpmK\naTvnfHT0XBjkAelNIrIbnZcsGKDXKkg721ysyf9I/d/gfoIGNxmOZ8FvL3C7Y95m\ndHj/WTDLRmPmtcdwHPZIz5VbymvrlPt+D57toV/u0f3F5PAyUJOTS0iBVmknACKT\nA9jG6aDXZJnbYlP5R7CVkGbRlP9S9YHWLToaV5G3vQ1zui8DyHqDj9bqphc/qFHC\nS5or5IIxdbazwWY/MVwZzXQjQ2wTRytaVooWMRwcktJnDgcW2YOWde88NLn/AvEu\nNNyU/hh3\n-----END CERTIFICATE-----\n";

/// Client private key matching [`TEST_CLIENT_CERT_PEM`]. Test-only
/// material: it authenticates as "spectro-test-client" against a test-only
/// CA and must never be used outside these tests.
const TEST_CLIENT_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC1ihnUUloMRlYD\nS9EQgVFvJnrM4QU12g33AbPjhDLohxGTO66Kftq2jYqqYflTEeFssIdNc6UPHXW/\nE3j9ApRCNkdNUfz2oR35qFfFFrYreoJAY+GPitlvCVLo8gj1TRE2JEhxNRzJpotc\n9DSShh7fre99bvCnWa7B6WheoeDP+c4eaydsd3iJfmMN4xBzoiuGvljpX4yPk6Lb\nVdOQZPKjyEYx/BljYDKuoUeYcolx0Hb1XPHEs/prwFf099o4+LrWaK9nqEWxVfdJ\nCgQI3k1laerkTWGQDKxzcodIjrorwisKeHrCwgFY3CfYa1wh3V8SDIdbY9QTJ4FH\nq46ZePuhAgMBAAECggEACqOF5qbPgXn7FG+0WCPxTR2Tg2o0efbGFrxSJHqHg+UB\nJ1W6DC0UTYUh+TY1/E5HSFgCteFEbQxW7X8LT23VQ8QWjaDJEv2s2gf+4h1LSQ+s\nORshXt4jkUREnZjW5DlDUZ7yt9+wSN5VEHonPTxVltovTMncRJJsPA+c/t68ZAkF\nvHSjzyQdQPPI+oi9FlRmRNQf0/+Nb8iSsudRyJd+QVDO1466euGZdbzfiZoRIeKR\ntW15Hssh4rDPJGN+xcjOBqmWJobyvpBe5wcUBU3ck334YqWBSC33C7+nGz7VLCH6\nZTHS8Ngch8qCvqJEuCnFRYGYZPL/k43W0qvBIW7OIQKBgQDg0TP+GmByHjIGdo2U\nCynAVyQiMlm6Uf/2MKrvc4gbv0+q9fbMpBjsTt83QqPmbD4S1E/DID4Qd0gSAh9J\n6FJga78Od76F4vHZnB1J3jfyZlUGmeTVWDebOcmTn3dhdfai5fHI2ajJ0Ot36IRn\nUtlZw6a3Y1oSMSgFtb5e2QWX1QKBgQDOuDGtlDeGxStCy+vilfafoNhtAil/Ruht\nd9SpBI89qkbqZXbgqJxCdp7rEMdjnR74ucpm1k1A4o9Y19/zonxq5MzyNFEc+mXi\nb960RoT9z6z2YTY0p4Hu8G0VPT9PzYlUj/Wk+rbUzJHplYoJqkc/KqhAfafIpRHa\nuDFG3lxmnQKBgGwdj5Bq5Ojchpg/GTUR7UE3ZwQfDLGiz6J4oyvGdrVJWqnP4aFm\nZSn3gDdWD/Y3Jd7uRXGEJvTKOFmYta1YUY1XI6l0gqZmjoJlJlyoxmUHO2qSRc8n\nvo4iy0L4FHRFQ5fxV0aNDjQICcU/h7UczbPyeFGHMQDArQuZ7HQ2kA8FAoGABfvM\n7FJS/SKt6uQOMuPWXK6CNT2Px/Bcf/atACtynf1Uyiofs8cNptraJMG6k8aTg+2U\nzz86wzsLnS26fMniQhHXYNdk1arl0hUc5Cj6ZoJhZkxQDlwe5bSt46R/NackZ383\nRAxByI0XWCSM91SndUudzSgV+DfW+XbFbmC3Wf0CgYEAmCdypd7S1aFiDnyIy464\nMN65DhmgewH1g8+9t/9t7KAxBJYm82psjFQy5Dz5FgiaYc/IsozmCCb+hRfpRFRo\n395mgGM4/w0SN44XPMYjtqnrccRzKG4FyP8SVd5tvB9JPM/406W1SrvYiBGKqEd2\n3VGUfEBT1n7KSy+wiX1kELo=\n-----END PRIVATE KEY-----\n";

/// Write PEM contents to a temp file unique to this test process.
#[cfg(all(any(feature = "otlp-http", feature = "otlp-grpc"), feature = "traces"))]
fn write_temp_pem(name: &str, contents: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!("spectro-test-{name}-{}", std::process::id()));
    std::fs::write(&path, contents).expect("write test PEM file");
    path
}

/// Build a span exporter config for an https endpoint with TLS settings.
#[cfg(all(any(feature = "otlp-http", feature = "otlp-grpc"), feature = "traces"))]
fn exporter_with_tls(protocol: Protocol, tls: TlsConfig) -> Exporter {
    Exporter::builder().endpoint("https://localhost:4318").protocol(protocol).tls(tls).build()
}

#[test]
#[cfg(all(feature = "otlp-http", feature = "traces"))]
fn span_exporter_http_tls_on_plain_endpoint_is_an_error() {
    let config = Exporter::builder()
        .endpoint("http://localhost:4318")
        .tls(TlsConfig::new().ca_certificate("/etc/ssl/ca.pem"))
        .build();
    let err = build_span_exporter(&config).unwrap_err();
    assert!(
        matches!(err, Error::InvalidConfig { variable, .. } if variable == "exporter.tls"),
        "unexpected error: {err:?}"
    );
}

#[test]
#[cfg(all(feature = "otlp-grpc", feature = "traces"))]
fn span_exporter_grpc_tls_on_plain_endpoint_is_an_error() {
    let runtime = enter_runtime();
    let _guard = runtime.enter();
    let config = Exporter::builder()
        .endpoint("http://localhost:4318")
        .protocol(Protocol::Grpc)
        .tls(TlsConfig::new().ca_certificate("/etc/ssl/ca.pem"))
        .build();
    let err = build_span_exporter(&config).unwrap_err();
    assert!(
        matches!(err, Error::InvalidConfig { variable, .. } if variable == "exporter.tls"),
        "unexpected error: {err:?}"
    );
}

#[test]
#[cfg(all(feature = "otlp-grpc", feature = "traces"))]
fn span_exporter_grpc_insecure_skip_verify_is_an_error() {
    let runtime = enter_runtime();
    let _guard = runtime.enter();
    let config = exporter_with_tls(Protocol::Grpc, TlsConfig::new().insecure_skip_verify());
    let err = build_span_exporter(&config).unwrap_err();
    assert!(
        matches!(err, Error::InvalidConfig { variable, .. }
            if variable == "exporter.tls.insecure_skip_verify"),
        "unexpected error: {err:?}"
    );
}

#[test]
#[cfg(all(feature = "otlp-http", feature = "traces"))]
fn span_exporter_http_insecure_skip_verify_builds() {
    let config = exporter_with_tls(Protocol::HttpProtobuf, TlsConfig::new().insecure_skip_verify());
    let _exporter =
        build_span_exporter(&config).expect("insecure skip-verify over HTTP must build");
}

#[test]
#[cfg(all(feature = "otlp-http", feature = "traces"))]
fn span_exporter_http_with_valid_ca_builds() {
    let ca = write_temp_pem("ca", TEST_CA_PEM);
    let config = exporter_with_tls(Protocol::HttpProtobuf, TlsConfig::new().ca_certificate(&ca));
    let _exporter = build_span_exporter(&config).expect("valid CA over HTTP must build");
    let _ = std::fs::remove_file(&ca);
}

#[test]
#[cfg(all(feature = "otlp-http", feature = "traces"))]
fn span_exporter_http_with_garbage_ca_is_an_error() {
    let ca = write_temp_pem("garbage-ca", "not a pem");
    let config = exporter_with_tls(Protocol::HttpProtobuf, TlsConfig::new().ca_certificate(&ca));
    let err = build_span_exporter(&config).unwrap_err();
    assert!(
        matches!(err, Error::InvalidConfig { variable, .. }
            if variable == "exporter.tls.ca_certificate"),
        "unexpected error: {err:?}"
    );
    let _ = std::fs::remove_file(&ca);
}

#[test]
#[cfg(all(feature = "otlp-grpc", feature = "traces"))]
fn span_exporter_grpc_with_valid_ca_builds() {
    let runtime = enter_runtime();
    let _guard = runtime.enter();
    let ca = write_temp_pem("ca-grpc", TEST_CA_PEM);
    let config = exporter_with_tls(Protocol::Grpc, TlsConfig::new().ca_certificate(&ca));
    let _exporter = build_span_exporter(&config).expect("valid CA over gRPC must build");
    let _ = std::fs::remove_file(&ca);
}

#[test]
#[cfg(all(feature = "otlp-grpc", feature = "traces"))]
fn span_exporter_grpc_with_garbage_ca_is_an_error() {
    let runtime = enter_runtime();
    let _guard = runtime.enter();
    let ca = write_temp_pem("garbage-ca-grpc", "not a pem");
    let config = exporter_with_tls(Protocol::Grpc, TlsConfig::new().ca_certificate(&ca));
    let err = build_span_exporter(&config).unwrap_err();
    assert!(
        matches!(err, Error::InvalidConfig { variable, .. }
            if variable == "exporter.tls.ca_certificate"),
        "unexpected error: {err:?}"
    );
    let _ = std::fs::remove_file(&ca);
}

#[test]
#[cfg(all(feature = "otlp-grpc", feature = "traces"))]
fn span_exporter_grpc_with_mtls_identity_builds() {
    let runtime = enter_runtime();
    let _guard = runtime.enter();
    let cert = write_temp_pem("client-cert", TEST_CLIENT_CERT_PEM);
    let key = write_temp_pem("client-key", TEST_CLIENT_KEY_PEM);
    let config = exporter_with_tls(
        Protocol::Grpc,
        TlsConfig::new().client_certificate(&cert).client_key(&key),
    );
    let _exporter = build_span_exporter(&config).expect("mTLS identity over gRPC must build");
    let _ = std::fs::remove_file(&cert);
    let _ = std::fs::remove_file(&key);
}

#[test]
#[cfg(all(feature = "otlp-http", feature = "traces"))]
fn span_exporter_http_with_mtls_identity_builds() {
    let cert = write_temp_pem("client-cert-http", TEST_CLIENT_CERT_PEM);
    let key = write_temp_pem("client-key-http", TEST_CLIENT_KEY_PEM);
    let config = exporter_with_tls(
        Protocol::HttpProtobuf,
        TlsConfig::new().client_certificate(&cert).client_key(&key),
    );
    let _exporter = build_span_exporter(&config).expect("mTLS identity over HTTP must build");
    let _ = std::fs::remove_file(&cert);
    let _ = std::fs::remove_file(&key);
}

#[test]
#[cfg(all(feature = "otlp-http", feature = "traces"))]
fn span_exporter_http_with_half_identity_is_an_error() {
    let cert = write_temp_pem("client-cert-half", TEST_CLIENT_CERT_PEM);
    let config =
        exporter_with_tls(Protocol::HttpProtobuf, TlsConfig::new().client_certificate(&cert));
    let err = build_span_exporter(&config).unwrap_err();
    assert!(
        matches!(err, Error::InvalidConfig { variable, .. }
            if variable == "exporter.tls.client_certificate"),
        "unexpected error: {err:?}"
    );
    let _ = std::fs::remove_file(&cert);
}
