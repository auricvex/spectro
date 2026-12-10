//! Pure, dependency-free matchers for secret-like values.
//!
//! Everything here is a pure function over strings — no I/O, no
//! allocation beyond the scrubbed output — so the behaviour is easy to
//! pin with tests. There is deliberately no `regex` dependency: every
//! pattern is a small hand-rolled scan, which keeps the crate's
//! dependency list (and its MSRV) unchanged.
//!
//! The entry point is [`whole_value_is_secret`], which decides
//! whether an entire attribute value is a secret. Free-text
//! scrubbing — replacing secret-like spans embedded in a log
//! message or a rendered line — lives in the sibling
//! [`scrub`](super::scrub) module, which reuses the matchers here.

/// Known secret-key prefixes: a token starting with one of these is a
/// secret whatever follows. Longest first, so `sk_live_` wins over `sk-`.
pub(crate) const SECRET_PREFIXES: &[&str] = &[
    "github_pat_",
    "sk_live_",
    "sk_test_",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxr-",
    "xoxs-",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "AIza",
    "sq0atp-",
    "sq0csp-",
    "sk-",
];

/// AWS access-key prefixes: `AKIA` (long-term), `ASIA` (temporary),
/// `ABIA` (AWS STS?), `ACCA` (context-specific credentials).
pub(crate) const AWS_KEY_PREFIXES: &[&str] = &["AKIA", "ASIA", "ABIA", "ACCA"];

/// Field-name fragments that are sensitive wherever they appear.
/// These words rarely occur in an innocent field name, so a substring
/// match is safe: `http.request.header.authorization`,
/// `db.password`, `x-api-key` all match.
const SENSITIVE_SUBSTRINGS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "credential",
    "private_key",
    "privatekey",
    "private-key",
    "authorization",
    "cookie",
    "api_key",
    "api-key",
    "apikey",
    "access_token",
    "refresh_token",
    "id_token",
    "client_secret",
    "sessionid",
    "session_id",
    "access_key",
    "secret_key",
    "encryption_key",
    "signing_key",
    "security_token",
    "card_number",
    "cardnumber",
    "credit_card",
    "aws_secret",
    "api_secret",
    "passcode",
    "set-cookie",
];

/// Field-name segments that are sensitive only as a whole segment
/// (split on `.`, `_`, `-`, space). Short words need the boundary:
/// `author` must not match `auth`, `tokenizer` must not match `token`.
const SENSITIVE_SEGMENTS: &[&str] =
    &["pwd", "token", "auth", "bearer", "jwt", "ssn", "cvv", "cvc", "otp", "csrf"];

/// Whether the field name looks sensitive, case-insensitively.
///
/// A field named exactly `pin` or `session` also counts: a field
/// literally called that almost always holds a PIN or a session token.
/// Compound names (`pin_code`, `session_duration_ms`) do not count on
/// the bare word alone — they need one of the substrings above.
pub(crate) fn is_sensitive_field(field: &str) -> bool {
    let lower = field.to_lowercase();
    if lower == "pin" || lower == "session" {
        return true;
    }
    if SENSITIVE_SUBSTRINGS.iter().any(|needle| lower.contains(needle)) {
        return true;
    }
    lower
        .split(|c: char| ['.', '_', '-', ' '].contains(&c))
        .any(|segment| SENSITIVE_SEGMENTS.contains(&segment))
}

/// Whether `digits` (digits only) is a card-like number: 13–19 digits
/// that pass the Luhn check. Ordinary long numbers fail Luhn and pass
/// through.
pub(crate) fn luhn_valid(digits: &str) -> bool {
    if !(13..=19).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let mut sum: u32 = 0;
    let mut double = false;
    for byte in digits.bytes().rev() {
        let mut digit = u32::from(byte - b'0');
        if double {
            digit *= 2;
            if digit > 9 {
                digit -= 9;
            }
        }
        sum += digit;
        double = !double;
    }
    sum % 10 == 0
}

/// Whether `value`, as a whole, is a secret shape: email, JWT, AWS
/// access key, Bearer token, PEM block, `data:` URI, known secret-key
/// prefix, card-like number, or a long high-entropy token.
pub(crate) fn whole_value_is_secret(value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    is_email(value)
        || is_jwt(value)
        || is_aws_access_key(value)
        || is_bearer_token(value)
        || value.contains("-----BEGIN ")
        || value.starts_with("data:")
        || SECRET_PREFIXES.iter().any(|prefix| value.starts_with(prefix))
        || is_card_like(value)
        || is_high_entropy_secret(value)
}

/// Whether `value` is an email address (`local@domain.tld`).
pub(crate) fn is_email(value: &str) -> bool {
    let Some((local, domain)) = value.split_once('@') else {
        return false;
    };
    if local.is_empty()
        || domain.is_empty()
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || domain.contains("..")
        || !local.chars().all(|c| c.is_ascii_alphanumeric() || "._%+-".contains(c))
        || !domain.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
    {
        return false;
    }
    let Some((_, tld)) = domain.rsplit_once('.') else {
        return false;
    };
    tld.len() >= 2 && tld.chars().all(|c| c.is_ascii_alphabetic())
}

/// Whether `value` is a JWT: three base64url segments, the first
/// decoding to JSON (`{"` → `eyJ`), at least 32 characters in total.
/// A dotted version string or `a.b.c` never matches.
pub(crate) fn is_jwt(value: &str) -> bool {
    if value.len() < 32 || !value.starts_with("eyJ") {
        return false;
    }
    let mut segments = value.split('.');
    let mut count = 0;
    for segment in &mut segments {
        count += 1;
        if segment.len() < 8
            || !segment.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return false;
        }
    }
    count == 3
}

/// Whether `value` is an AWS access key: a known prefix plus 16
/// uppercase letters/digits (20 characters in total).
pub(crate) fn is_aws_access_key(value: &str) -> bool {
    value.len() == 20
        && AWS_KEY_PREFIXES.iter().any(|prefix| value.starts_with(prefix))
        && value.bytes().skip(4).all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

/// Whether `value` is a `Bearer <token>` authorization value.
fn is_bearer_token(value: &str) -> bool {
    value.len() > 7
        && value.get(..7).is_some_and(|scheme| scheme.eq_ignore_ascii_case("bearer "))
        && value[7..].chars().all(|c| !c.is_whitespace())
}

/// Whether `value` is a card-like number: only digits, spaces, and
/// dashes, with 13–19 digits that pass the Luhn check.
fn is_card_like(value: &str) -> bool {
    if !value.chars().all(|c| c.is_ascii_digit() || c == ' ' || c == '-') {
        return false;
    }
    let digits: String = value.chars().filter(char::is_ascii_digit).collect();
    luhn_valid(&digits)
}

/// Whether `value` is a UUID (`8-4-4-4-12` hex). UUIDs are identifiers,
/// not secrets, so they are exempt from the high-entropy rule.
fn is_uuid(value: &str) -> bool {
    let parts: Vec<&str> = value.split('-').collect();
    parts.len() == 5
        && [8, 4, 4, 4, 12].iter().zip(&parts).all(|(len, part)| part.len() == *len)
        && value.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
}

/// Whether `value` is all hex digits (a hash or an ID), which passes
/// through: trace/span IDs and hashes are hex by construction.
fn is_hex_string(value: &str) -> bool {
    value.len() >= 16 && value.chars().all(|c| c.is_ascii_hexdigit())
}

/// Whether `value` looks like a generic high-entropy API key: at least
/// 20 characters of base64 alphabet with upper case, lower case, and a
/// digit, and no whitespace. URLs, absolute paths, UUIDs, and pure-hex
/// strings are exempt — a URL's embedded token is still caught by the
/// assignment scan in [`crate::redaction::scrub::scrub_text`].
pub(crate) fn is_high_entropy_secret(value: &str) -> bool {
    if value.len() < 20
        || value.starts_with('/')
        || value.contains("://")
        || value.contains(char::is_whitespace)
        || is_uuid(value)
        || is_hex_string(value)
    {
        return false;
    }
    let mut has_upper = false;
    let mut has_lower = false;
    let mut has_digit = false;
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' => has_upper = true,
            b'a'..=b'z' => has_lower = true,
            b'0'..=b'9' => has_digit = true,
            b'-' | b'_' | b'+' | b'/' | b'=' => {}
            _ => return false,
        }
    }
    has_upper && has_lower && has_digit
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensitive_field_names() {
        for field in [
            "password",
            "db.password",
            "http.request.header.authorization",
            "Authorization",
            "cookie",
            "set-cookie",
            "x-api-key",
            "api_key",
            "api-key",
            "access_token",
            "aws_secret_access_key",
            "private_key",
            "privateKey",
            "session",
            "pin",
            "user.password_hash",
            "client_secret",
            "card_number",
            "cvv",
            "otp",
            "csrf_token",
        ] {
            assert!(is_sensitive_field(field), "{field} must be sensitive");
        }
        for field in [
            "username",
            "user.email",
            "author",
            "tokenizer",
            "cache.key",
            "partition_key",
            "http.route",
            "session_duration_ms",
            "pin_location",
            "card_count",
            "api_version",
            "key_id",
        ] {
            assert!(!is_sensitive_field(field), "{field} must not be sensitive");
        }
    }

    #[test]
    fn luhn_accepts_valid_cards_and_rejects_ordinary_numbers() {
        assert!(luhn_valid("4111111111111111"));
        assert!(luhn_valid("5500005555555559"));
        assert!(luhn_valid("378282246310005"));
        assert!(!luhn_valid("4111111111111112"));
        assert!(!luhn_valid("1234567890123"));
        assert!(!luhn_valid("1234567890123456"));
        assert!(!luhn_valid("20261210"));
        assert!(!luhn_valid("411111111111111"));
    }

    #[test]
    fn whole_value_patterns() {
        // Positives: each pattern redacts the whole value.
        for value in [
            "ade@example.com",
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsP50",
            "AKIAIOSFODNN7EXAMPLE",
            "ASIAIOSFODNN7EXAMPLE",
            "Bearer abcdef123456",
            "-----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBg==\n-----END PRIVATE KEY-----",
            "data:image/png;base64,iVBORw0KGgo=",
            "sk_live_51H7example9s8df7s9df",
            "ghp_abcdefghij1234567890",
            "4111 1111 1111 1111",
            "4111-1111-1111-1111",
            "Ab3dEf6hIj9kLm2nOp4qRs7t",
        ] {
            assert!(whole_value_is_secret(value), "{value} must be secret");
        }
        // Negatives: innocent values pass through.
        for value in [
            "ade",
            "hello world",
            "1.2.3",
            "2026-12-10",
            "550e8400-e29b-41d4-a716-446655440000",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "https://example.com/api?x=1",
            "/home/ubuntu/projects/spectro",
            "1234567890123456",
            "4111111111111112",
            "not-an-email",
            "user@",
            "@example.com",
            "a.b.c",
        ] {
            assert!(!whole_value_is_secret(value), "{value} must not be secret");
        }
    }
}
