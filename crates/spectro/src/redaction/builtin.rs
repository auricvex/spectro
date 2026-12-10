//! The built-in [`Redactor`]: [`BuiltInRedactor`] and [`RedactionMode`].

use std::str::FromStr;

use super::patterns::{is_sensitive_field, whole_value_is_secret};
use super::scrub::scrub_text;
use super::{REDACTED, Redactor};

/// How aggressive the built-in redactor is.
///
/// Set it on the builder
/// ([`ConfigBuilder::redaction_mode`](crate::config::ConfigBuilder::redaction_mode))
/// or with the `SPECTRO_PII_REDACTION_MODE` environment variable
/// (`off` / `standard` / `strict`, default `standard`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RedactionMode {
    /// No redaction: every value passes through unchanged, even on
    /// sensitive-named fields. Opt out explicitly, for tests or for
    /// data already known to be safe.
    Off,
    /// Redact sensitive-named fields and secret-shaped values
    /// (email, JWT, Bearer token, AWS key, API key, card-like number,
    /// PEM block, blob), and scrub secret-like spans out of free text.
    /// Innocent values pass through.
    #[default]
    Standard,
    /// `Standard`, plus fail-closed field gating: every string value
    /// whose field is not on the allowlist is redacted, whether or not
    /// it looks secret-like. Numbers and booleans still pass through
    /// (except card-like integers), and free text — log bodies and
    /// rendered lines — is scrubbed for secret spans rather than
    /// blanked, so logs stay readable.
    Strict,
}

impl RedactionMode {
    /// The mode's name, as accepted by the environment variable.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Standard => "standard",
            Self::Strict => "strict",
        }
    }
}

impl FromStr for RedactionMode {
    /// Parse a mode name, case-insensitively.
    ///
    /// # Errors
    ///
    /// Returns the input string for anything other than `off`,
    /// `standard`, or `strict`.
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_lowercase().as_str() {
            "off" => Ok(Self::Off),
            "standard" => Ok(Self::Standard),
            "strict" => Ok(Self::Strict),
            _ => Err(raw.to_string()),
        }
    }
}

/// The built-in redactor: sensitive field names, secret-shaped values,
/// and free-text scrubbing, in one place.
///
/// See the [module docs](super) for the modes and the allowlist.
/// Construct with [`BuiltInRedactor::new`] or the [`Default`]
/// (`Standard`, no allowlisted fields), or through the config builder
/// ([`ConfigBuilder::redaction_mode`](crate::config::ConfigBuilder::redaction_mode)
/// and [`ConfigBuilder::allow_field`](crate::config::ConfigBuilder::allow_field)).
///
/// # Example
///
/// ```rust
/// use spectro::redaction::{BuiltInRedactor, RedactionMode, Redactor};
///
/// let redactor = BuiltInRedactor::new(RedactionMode::Standard, ["user.email"]);
/// assert_eq!(redactor.redact("user.email", "ade@example.com"), "ade@example.com");
/// assert_eq!(redactor.redact("password", "hunter2"), "[redacted]");
/// assert_eq!(redactor.redact("note", "reach ade@example.com"), "reach [redacted]");
/// ```
#[derive(Debug, Clone, Default)]
pub struct BuiltInRedactor {
    mode: RedactionMode,
    /// Allowlisted field names, normalized (see `normalize_field`).
    allowlist: Vec<String>,
}

/// Normalize a field name for allowlist matching: lowercase, and fold
/// `.`, `_`, and `-` to `.`, so the same field matches under the `OTel`
/// dotted form (`user.email`), the `tracing` form (`user_email`), and
/// the header form (`user-email`). Without this, an operator who
/// allowlists `user.email` would silently miss the `user_email`
/// attribute a `tracing` span actually carries.
fn normalize_field(field: &str) -> String {
    field
        .chars()
        .map(|c| match c {
            '.' | '_' | '-' => '.',
            c => c.to_ascii_lowercase(),
        })
        .collect()
}

impl BuiltInRedactor {
    /// Create a redactor with the given mode and allowlist.
    ///
    /// Allowlist entries are matched case-insensitively on the field
    /// name, ignoring `.` / `_` / `-` differences (see
    /// `normalize_field`); a field on the allowlist always passes
    /// through unredacted, in every mode.
    #[must_use]
    pub fn new(
        mode: RedactionMode,
        allowlist: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            mode,
            allowlist: allowlist
                .into_iter()
                .map(|field| {
                    let field: String = field.into();
                    normalize_field(&field)
                })
                .collect(),
        }
    }

    /// The redactor's mode.
    #[must_use]
    pub const fn mode(&self) -> RedactionMode {
        self.mode
    }

    /// Whether `field` is on the allowlist (normalized match).
    fn is_allowlisted(&self, field: &str) -> bool {
        let field = normalize_field(field);
        self.allowlist.iter().any(|allowed| allowed == &field)
    }

    /// Scrub secret spans out of a rendered line, mode-aware.
    ///
    /// In `Strict` mode this also redacts the quoted values of
    /// non-allowlisted named fields (`"password": "x"` in JSON,
    /// `password="x"` in pretty output), so a strict console line
    /// cannot leak a field the structured path would have redacted.
    /// The message itself (`message` / `msg`) is only scrubbed for
    /// secret spans, never blanked — otherwise strict mode would make
    /// every log line unreadable.
    fn redact_line_strict(&self, line: &str) -> String {
        let scrubbed = scrub_text(line);
        let mut out = String::with_capacity(scrubbed.len());
        let mut cursor = 0;
        let bytes = scrubbed.as_bytes();
        let mut index = 0;
        while let Some(&byte) = bytes.get(index) {
            if byte != b'=' && byte != b':' {
                index += 1;
                continue;
            }
            let separator = index;
            // The word before the separator, ignoring a quote before it.
            let mut word_end = separator;
            while word_end > 0 && matches!(bytes.get(word_end - 1), Some(b'"' | b'\'')) {
                word_end -= 1;
            }
            let mut word_start = word_end;
            while word_start > 0 {
                match bytes.get(word_start - 1) {
                    Some(b)
                        if b.is_ascii_alphanumeric() || *b == b'.' || *b == b'_' || *b == b'-' =>
                    {
                        word_start -= 1;
                    }
                    _ => break,
                }
            }
            // The word boundaries are ASCII-derived, so this slice
            // always exists; a `None` only skips the assignment.
            let Some(word) = scrubbed.get(word_start..word_end) else {
                index += 1;
                continue;
            };
            // Only named string values, and never the message itself.
            if word.is_empty()
                || word.eq_ignore_ascii_case("message")
                || word.eq_ignore_ascii_case("msg")
                || self.is_allowlisted(word)
            {
                index += 1;
                continue;
            }
            let mut value_start = separator + 1;
            while matches!(bytes.get(value_start), Some(b) if b.is_ascii_whitespace()) {
                value_start += 1;
            }
            if value_start >= bytes.len() || bytes.get(value_start) != Some(&b'"') {
                index += 1;
                continue;
            }
            let mut value_end = value_start + 1;
            while let Some(&byte) = bytes.get(value_end) {
                if byte == b'\\' {
                    value_end += 2;
                    continue;
                }
                if byte == b'"' {
                    break;
                }
                value_end += 1;
            }
            if value_end >= bytes.len() || value_end <= value_start + 1 {
                index += 1;
                continue;
            }
            // Keep the opening quote, replace the value, keep the
            // closing quote (via `cursor = value_end`).
            if let Some(head) = scrubbed.get(cursor..=value_start) {
                out.push_str(head);
            }
            out.push_str(REDACTED);
            cursor = value_end;
            index = value_end;
        }
        if let Some(tail) = scrubbed.get(cursor..) {
            out.push_str(tail);
        }
        out
    }
}

impl Redactor for BuiltInRedactor {
    fn redact(&self, field: &str, value: &str) -> String {
        if self.mode == RedactionMode::Off || self.is_allowlisted(field) {
            return value.to_string();
        }
        // An empty field name means free text (a log body, a rendered
        // line): there is no field to gate on, so scrub secret spans
        // instead of blanking the whole text — in every mode.
        if field.is_empty() {
            return scrub_text(value);
        }
        if self.mode == RedactionMode::Strict {
            return REDACTED.to_string();
        }
        if is_sensitive_field(field) || whole_value_is_secret(value) {
            return REDACTED.to_string();
        }
        scrub_text(value)
    }

    fn redact_text(&self, text: &str) -> String {
        match self.mode {
            RedactionMode::Off => text.to_string(),
            RedactionMode::Standard => scrub_text(text),
            RedactionMode::Strict => self.redact_line_strict(text),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_parses_case_insensitively_and_rejects_unknown() {
        assert_eq!("off".parse::<RedactionMode>(), Ok(RedactionMode::Off));
        assert_eq!("STANDARD".parse::<RedactionMode>(), Ok(RedactionMode::Standard));
        assert_eq!("Strict".parse::<RedactionMode>(), Ok(RedactionMode::Strict));
        assert!("sometimes".parse::<RedactionMode>().is_err());
        assert_eq!(RedactionMode::Strict.as_str(), "strict");
    }

    #[test]
    fn standard_redacts_sensitive_fields_and_secret_values() {
        let redactor = BuiltInRedactor::default();
        assert_eq!(redactor.redact("password", "hunter2"), REDACTED);
        assert_eq!(redactor.redact("http.request.header.authorization", "Bearer x"), REDACTED);
        assert_eq!(redactor.redact("user.email", "ade@example.com"), REDACTED);
        assert_eq!(redactor.redact("note", "ade@example.com"), REDACTED);
        assert_eq!(redactor.redact("note", "call 4111 1111 1111 1111"), format!("call {REDACTED}"));
        assert_eq!(redactor.redact("username", "ade"), "ade");
        assert_eq!(redactor.redact("count", "42"), "42");
        assert_eq!(redactor.redact("http.route", "/users/{id}"), "/users/{id}");
    }

    #[test]
    fn allowlist_passes_listed_fields_through() {
        let redactor = BuiltInRedactor::new(RedactionMode::Standard, ["user.email", "Team"]);
        assert_eq!(redactor.redact("user.email", "ade@example.com"), "ade@example.com");
        assert_eq!(redactor.redact("USER.EMAIL", "ade@example.com"), "ade@example.com");
        // Same field under the `tracing` and header spellings.
        assert_eq!(redactor.redact("user_email", "ade@example.com"), "ade@example.com");
        assert_eq!(redactor.redact("user-email", "ade@example.com"), "ade@example.com");
        assert_eq!(redactor.redact("team", "sekretariat"), "sekretariat");
        assert_eq!(redactor.redact("password", "hunter2"), REDACTED);
    }

    #[test]
    fn off_passes_everything_through() {
        let redactor = BuiltInRedactor::new(RedactionMode::Off, Vec::<String>::new());
        assert_eq!(redactor.redact("password", "hunter2"), "hunter2");
        assert_eq!(redactor.redact("note", "ade@example.com"), "ade@example.com");
        assert_eq!(redactor.redact_text("ade@example.com"), "ade@example.com");
    }

    #[test]
    fn strict_redacts_non_allowlisted_strings_but_keeps_messages_readable() {
        let redactor = BuiltInRedactor::new(RedactionMode::Strict, ["http.route"]);
        assert_eq!(redactor.redact("username", "ade"), REDACTED);
        assert_eq!(redactor.redact("http.route", "/users/{id}"), "/users/{id}");
        // Free text is scrubbed, not blanked.
        assert_eq!(redactor.redact("", "hello ade@example.com"), format!("hello {REDACTED}"));
        assert_eq!(redactor.redact_text("hello ade@example.com"), format!("hello {REDACTED}"));
        // A strict rendered line redacts named values but keeps the message.
        let line = r#"{"message": "hello ade", "username": "ade", "http.route": "/x"}"#;
        let redacted = redactor.redact_text(line);
        assert!(redacted.contains(r#""message": "hello ade""#), "{redacted}");
        assert!(redacted.contains(r#""username": "[redacted]""#), "{redacted}");
        assert!(redacted.contains(r#""http.route": "/x""#), "{redacted}");
    }
}
