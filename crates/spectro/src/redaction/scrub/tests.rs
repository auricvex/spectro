//! Unit tests for free-text scrubbing: embedded secrets,
//! assignments, Bearer tokens, and PEM blocks.

use super::*;

#[test]
fn scrub_text_replaces_embedded_secrets() {
    let scrubbed = scrub_text(
        "login for ade@example.com with token AKIAIOSFODNN7EXAMPLE failed, \
         card 4111 1111 1111 1111, call https://example.com/ok",
    );
    assert!(!scrubbed.contains("ade@example.com"), "{scrubbed}");
    assert!(!scrubbed.contains("AKIAIOSFODNN7EXAMPLE"), "{scrubbed}");
    assert!(!scrubbed.contains("4111"), "{scrubbed}");
    assert!(scrubbed.contains("https://example.com/ok"), "{scrubbed}");
    assert_eq!(scrub_text(&scrubbed), scrubbed, "scrubbing is idempotent");
}

#[test]
fn scrub_text_redacts_assignments_and_keeps_json_valid() {
    let scrubbed = scrub_text(r#"{"password": "hunter2", "user": "ade", "pin": 1234}"#);
    assert!(scrubbed.contains(r#""password": "[redacted]""#), "{scrubbed}");
    assert!(scrubbed.contains(r#""user": "ade""#), "{scrubbed}");
    assert!(scrubbed.contains(r#""pin": "[redacted]""#), "{scrubbed}");
    let scrubbed = scrub_text("password=hunter2 user=ade");
    assert_eq!(scrubbed, "password=\"[redacted]\" user=ade");
}

#[test]
fn scrub_text_redacts_bearer_and_pem() {
    // The whole header value is sensitive, so the assignment pass
    // redacts `Bearer <token>` as one value.
    let scrubbed = scrub_text("Authorization: Bearer abcdef123456, done");
    assert_eq!(scrubbed, "Authorization: \"[redacted]\", done");
    // Without a sensitive field name, the Bearer pass keeps the
    // scheme word and redacts only the token.
    let scrubbed = scrub_text("saw Bearer abcdef123456 in the wild");
    assert_eq!(scrubbed, "saw Bearer [redacted] in the wild");
    let scrubbed =
        scrub_text("key:\n-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\ntail");
    assert_eq!(scrubbed, "key:\n[redacted]\ntail");
}
