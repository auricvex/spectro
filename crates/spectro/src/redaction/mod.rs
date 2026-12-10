//! Redaction of sensitive values before they are recorded.
//!
//! A redactor decides what value is recorded for a field, before export
//! or local logging. The [`Redactor`] trait is the extension point: bring
//! your own implementation for custom rules, or use the built-in
//! [`BuiltInRedactor`] (v1.1, S3), which knows the common secret shapes:
//! `Authorization` / `Cookie` / `x-api-key` header values, Bearer tokens,
//! JWTs, generic API keys, AWS access keys, email addresses, and
//! Luhn-checked card-like numbers. Passwords, private keys (PEM blocks),
//! and opaque blobs are never logged.
//!
//! # Modes
//!
//! [`RedactionMode`] selects how aggressive the built-in redactor is:
//! [`RedactionMode::Off`] passes everything through, `Standard` (the
//! default) redacts sensitive-named fields and secret-shaped values, and
//! `Strict` additionally redacts every string value whose field is not
//! on the allowlist. The mode comes from the builder
//! ([`ConfigBuilder::redaction_mode`](crate::config::ConfigBuilder::redaction_mode))
//! or the `SPECTRO_PII_REDACTION_MODE` environment variable
//! (`off` / `standard` / `strict`, default `standard`); a bad value
//! fails init with a typed error naming the variable.
//!
//! # Field allowlist
//!
//! Fields on the allowlist pass through unredacted, even when their
//! value looks secret-like — for example a `user.email` field the
//! operator has decided is safe to record. Add fields with
//! [`ConfigBuilder::allow_field`](crate::config::ConfigBuilder::allow_field).
//! The allowlist is matched case-insensitively on the field name,
//! ignoring `.` / `_` / `-` differences, so `user.email`,
//! `user_email`, and `user-email` are the same field.
//!
//! # Where redaction applies
//!
//! The configured redactor is applied everywhere spectro controls the
//! data path, before export *and* before local output:
//!
//! * **Span attributes** (including span-event and span-link attributes):
//!   a redacting span processor wraps the batch/simple processor, so
//!   attributes are scrubbed when the span ends — however they were set
//!   (`tracing` macros, the `OTel` API, or [`SpanExt`](crate::span::SpanExt)).
//! * **Log fields**: the `tracing`-to-`OTel` bridge is built over a
//!   redacting logger, so field values and the message body are scrubbed
//!   as the record is built, before any processor or exporter sees it.
//!   Console and file output go through a redacting event formatter, so
//!   rendered lines are scrubbed too.
//! * **Metric labels**: [`Metrics::bound_counter`](crate::metrics::Metrics::bound_counter)
//!   and the other `bound_*` constructors, plus the `metrics`-crate
//!   recorder bridge, redact label values at bind time. Use
//!   [`Metrics::redacted_attributes`](crate::metrics::Metrics::redacted_attributes)
//!   for labels on instruments built directly from a meter.
//!
//! # Boundaries
//!
//! Redaction covers what spectro controls. It does *not* cover values
//! recorded straight through the raw `OTel` APIs — instruments built
//! from [`Metrics::meter`](crate::metrics::Metrics::meter), log records
//! emitted through a logger taken directly from the provider, or
//! [`Bound::new`](crate::metrics::Bound::new) (whose attributes are
//! used exactly as given). Resource attributes and exporter credentials
//! are operator configuration, not telemetry, and are not redacted
//! either. A value spectro cannot classify conservatively is redacted
//! when it looks secret-like; pure-hex strings (hashes, trace/span IDs)
//! and UUIDs pass through, so name a field sensitively — or use
//! `Strict` mode — when a hex value is itself a secret.

use std::sync::Arc;

#[cfg(any(feature = "logs", test))]
use opentelemetry::logs::AnyValue;
use opentelemetry::{KeyValue, Value};

pub(crate) mod assignments;
pub(crate) mod builtin;
pub(crate) mod format;
#[cfg(feature = "logs")]
pub(crate) mod logger;
pub(crate) mod patterns;
#[cfg(feature = "traces")]
pub(crate) mod processors;
pub(crate) mod scrub;

pub use builtin::{BuiltInRedactor, RedactionMode};

/// The replacement written over a redacted value.
pub const REDACTED: &str = "[redacted]";

/// Decides what value is recorded for a field.
///
/// Implementations must never return secrets (tokens, passwords, keys)
/// unchanged when the field or value looks sensitive.
///
/// # Free text
///
/// [`Redactor::redact_text`] scrubs secret-like spans out of free text
/// (log messages, rendered lines) without blanking the whole text. The
/// default implementation delegates to [`Redactor::redact`] with an
/// empty field name; the built-in redactor overrides it so strict mode
/// still only scrubs spans in free text instead of blanking it.
pub trait Redactor: Send + Sync + std::fmt::Debug {
    /// Returns the value to record for `field`: the original value, or a
    /// redacted replacement.
    fn redact(&self, field: &str, value: &str) -> String;

    /// Returns `text` with secret-like spans replaced by
    /// [`REDACTED`], leaving the surrounding text intact.
    ///
    /// The default implementation calls [`Redactor::redact`] with an
    /// empty field name, so a custom redactor gets text scrubbing
    /// consistent with its own `redact` logic for free.
    fn redact_text(&self, text: &str) -> String {
        self.redact("", text)
    }
}

/// Redact one `OTel` attribute value with `redactor`.
///
/// String values go through [`Redactor::redact`] for the field; array
/// elements are redacted individually; a 13–19 digit integer that passes
/// the Luhn check is a card-like number and is redacted; any other value
/// on a sensitive-named field is replaced with [`REDACTED`].
/// Non-string values on innocuous fields pass through unchanged.
pub fn redact_value(redactor: &dyn Redactor, field: &str, value: &Value) -> Value {
    match value {
        Value::String(text) => Value::String(redactor.redact(field, text.as_str()).into()),
        Value::Array(array) => Value::Array(redact_array(redactor, field, array)),
        Value::I64(number) => {
            if patterns::is_sensitive_field(field) || is_card_number(*number) {
                Value::String(REDACTED.into())
            } else {
                Value::I64(*number)
            }
        }
        // `Value` is non-exhaustive, so a wildcard covers `F64`/`Bool`
        // and any future variant.
        _ => {
            if patterns::is_sensitive_field(field) {
                Value::String(REDACTED.into())
            } else {
                value.clone()
            }
        }
    }
}

/// Redact every attribute in `attributes` with `redactor`, keeping the
/// keys and the order. See [`redact_value`].
pub fn redact_attributes(redactor: &dyn Redactor, attributes: &[KeyValue]) -> Vec<KeyValue> {
    attributes
        .iter()
        .map(|attribute| {
            KeyValue::new(
                attribute.key.clone(),
                redact_value(redactor, attribute.key.as_str(), &attribute.value),
            )
        })
        .collect()
}

/// Redact one log-record [`AnyValue`] with `redactor`.
///
/// String values go through [`Redactor::redact`] for the field; map
/// values are redacted per key (so a nested `password` key is caught);
/// list elements are redacted with the enclosing field; byte blobs are
/// opaque and are always replaced with [`REDACTED`]; other values pass
/// through unless the field itself is sensitive.
#[cfg(any(feature = "logs", test))]
pub(crate) fn redact_any_value(redactor: &dyn Redactor, field: &str, value: &AnyValue) -> AnyValue {
    match value {
        AnyValue::String(text) => AnyValue::String(redactor.redact(field, text.as_str()).into()),
        AnyValue::Map(map) => AnyValue::Map(Box::new(
            map.iter()
                .map(|(key, nested)| {
                    (key.clone(), redact_any_value(redactor, key.as_str(), nested))
                })
                .collect(),
        )),
        AnyValue::ListAny(list) => AnyValue::ListAny(Box::new(
            list.iter().map(|nested| redact_any_value(redactor, field, nested)).collect(),
        )),
        AnyValue::Bytes(_) => AnyValue::String(REDACTED.into()),
        AnyValue::Int(number) => {
            if patterns::is_sensitive_field(field) || is_card_number(*number) {
                AnyValue::String(REDACTED.into())
            } else {
                AnyValue::Int(*number)
            }
        }
        // `AnyValue` is non-exhaustive, so a wildcard covers `Double` /
        // `Boolean` and any future variant.
        _ => {
            if patterns::is_sensitive_field(field) {
                AnyValue::String(REDACTED.into())
            } else {
                value.clone()
            }
        }
    }
}

/// Whether `number` looks like a card number: 13–19 decimal digits that
/// pass the Luhn check.
pub(crate) fn is_card_number(number: i64) -> bool {
    number > 0 && patterns::luhn_valid(&number.to_string())
}

/// Redact the string elements of an [`opentelemetry::Array`] with
/// `redactor` for `field`; other element kinds pass through (an integer
/// element that looks like a card number is still redacted).
fn redact_array(
    redactor: &dyn Redactor,
    field: &str,
    array: &opentelemetry::Array,
) -> opentelemetry::Array {
    use opentelemetry::Array;
    match array {
        Array::String(values) => Array::String(
            values.iter().map(|text| redactor.redact(field, text.as_str()).into()).collect(),
        ),
        Array::I64(values) => Array::I64(
            values
                .iter()
                .map(|number| {
                    if patterns::is_sensitive_field(field) || is_card_number(*number) {
                        // A redacted integer element has no integer form;
                        // the array kind cannot change, so keep the
                        // element count with a sentinel that cannot be a
                        // card number. String arrays above carry the real
                        // replacement; integer arrays cannot, so this arm
                        // only fires for card-like integers, which are
                        // replaced by zero — never a valid card number.
                        0
                    } else {
                        *number
                    }
                })
                .collect(),
        ),
        Array::F64(values) => {
            if patterns::is_sensitive_field(field) {
                // No redacted form exists for float elements; drop the
                // values rather than leak them.
                Array::F64(Vec::new())
            } else {
                Array::F64(values.clone())
            }
        }
        Array::Bool(values) => {
            if patterns::is_sensitive_field(field) {
                Array::Bool(Vec::new())
            } else {
                Array::Bool(values.clone())
            }
        }
        // `Array` is non-exhaustive: a future element kind has no
        // redacted form here, so it passes through unchanged.
        _ => array.clone(),
    }
}

/// The default built-in redactor: [`RedactionMode::Standard`], no
/// allowlisted fields.
#[must_use]
pub fn default_redactor() -> Arc<dyn Redactor> {
    Arc::new(BuiltInRedactor::default())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Toy redactor used only to exercise the trait contract.
    #[derive(Debug)]
    struct PasswordRedactor;

    impl Redactor for PasswordRedactor {
        fn redact(&self, field: &str, value: &str) -> String {
            if field == "password" { REDACTED.to_string() } else { value.to_string() }
        }
    }

    #[test]
    fn redacts_sensitive_field_and_passes_other_fields_through() {
        let redactor = PasswordRedactor;
        assert_eq!(redactor.redact("password", "hunter2"), REDACTED);
        assert_eq!(redactor.redact("username", "ade"), "ade");
    }

    #[test]
    fn redact_text_default_delegates_to_redact() {
        // The default `redact_text` calls `redact` with an empty field,
        // so this redactor — which only cares about `password` — leaves
        // free text alone.
        let redactor = PasswordRedactor;
        assert_eq!(redactor.redact_text("hello hunter2"), "hello hunter2");
    }

    #[test]
    fn redact_attributes_redacts_strings_and_card_integers() {
        let redactor = BuiltInRedactor::default();
        let attributes = vec![
            KeyValue::new("user.email", "ade@example.com"),
            KeyValue::new("http.status_code", 200),
            KeyValue::new("card_number", 4111_1111_1111_1111_i64),
            KeyValue::new("count", 7),
        ];
        let redacted = redact_attributes(&redactor, &attributes);
        assert_eq!(redacted[0].value.as_str().as_ref(), REDACTED);
        assert_eq!(redacted[1].value, Value::I64(200));
        assert_eq!(redacted[2].value.as_str().as_ref(), REDACTED);
        assert_eq!(redacted[3].value, Value::I64(7));
    }

    #[test]
    fn redact_any_value_redacts_nested_maps_by_key() {
        let redactor = BuiltInRedactor::default();
        let value = AnyValue::Map(Box::new(
            [
                (opentelemetry::Key::from("user"), AnyValue::String("ade".into())),
                (opentelemetry::Key::from("password"), AnyValue::String("hunter2".into())),
            ]
            .into_iter()
            .collect(),
        ));
        let redacted = redact_any_value(&redactor, "details", &value);
        let AnyValue::Map(map) = redacted else {
            panic!("a map must stay a map");
        };
        assert_eq!(
            map.get(&opentelemetry::Key::from("user")).and_then(|value| match value {
                AnyValue::String(text) => Some(text.as_str()),
                _ => None,
            }),
            Some("ade")
        );
        assert_eq!(
            map.get(&opentelemetry::Key::from("password")).and_then(|value| match value {
                AnyValue::String(text) => Some(text.as_str()),
                _ => None,
            }),
            Some(REDACTED)
        );
    }
}
