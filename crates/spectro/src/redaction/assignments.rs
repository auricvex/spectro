//! Assignment scrubbing: replace the values of sensitive
//! `name=value` / `name: value` assignments in free text.
//!
//! The entry point is [`scrub_assignments`], used by [`scrub_text`](super::scrub::scrub_text)
//! after the span passes. Quoted values keep their quotes, so JSON
//! stays valid; a `Bearer` / `Basic` scheme word extends the value
//! over the following token.

use super::REDACTED;
use super::patterns::is_sensitive_field;

/// Whether `byte` ends an unquoted assignment value.
fn is_value_delimiter(byte: u8) -> bool {
    byte.is_ascii_whitespace() || matches!(byte, b',' | b';' | b'&' | b'}' | b']')
}

/// The index of the closing quote of the quoted value whose opening
/// quote is at `value_start`; the text end when unterminated.
/// Backslash escapes skip the next byte.
fn quoted_value_end(bytes: &[u8], value_start: usize) -> usize {
    let Some(&quote) = bytes.get(value_start) else {
        return bytes.len();
    };
    let mut end = value_start + 1;
    while let Some(&byte) = bytes.get(end) {
        if byte == b'\\' {
            end += 2;
            continue;
        }
        if byte == quote {
            return end;
        }
        end += 1;
    }
    bytes.len()
}

/// The end index of an unquoted value starting at `value_start`.
/// A `Bearer` / `Basic` scheme word extends the value over the
/// following token, so the token — not just the scheme word — is
/// redacted.
fn unquoted_value_end(text: &str, value_start: usize) -> usize {
    let bytes = text.as_bytes();
    let mut end = value_start;
    while let Some(&byte) = bytes.get(end) {
        if is_value_delimiter(byte) {
            break;
        }
        end += 1;
    }
    let is_scheme = text.get(value_start..end).is_some_and(|word| {
        word.eq_ignore_ascii_case("bearer") || word.eq_ignore_ascii_case("basic")
    });
    if is_scheme {
        let mut next = end;
        while let Some(&byte) = bytes.get(next) {
            if byte.is_ascii_whitespace() {
                next += 1;
            } else {
                break;
            }
        }
        while let Some(&byte) = bytes.get(next) {
            if is_value_delimiter(byte) {
                break;
            }
            next += 1;
        }
        end = next;
    }
    end
}

/// Replace the values of sensitive `name=value` / `name: value`
/// assignments in `text` — `password=hunter2`, `"password": "hunter2"`,
/// `password: hunter2` — with `"[redacted]"` (quotes kept when the
/// original was quoted, so JSON stays valid).
pub(crate) fn scrub_assignments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    let mut index = 0;
    let bytes = text.as_bytes();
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
                Some(b) if b.is_ascii_alphanumeric() || *b == b'.' || *b == b'_' || *b == b'-' => {
                    word_start -= 1;
                }
                _ => break,
            }
        }
        // The word boundaries are ASCII-derived, so this slice
        // always exists; a `None` only skips the assignment.
        let Some(word) = text.get(word_start..word_end) else {
            index += 1;
            continue;
        };
        if word.is_empty() || !is_sensitive_field(word) {
            index += 1;
            continue;
        }
        // The value after the separator, skipping whitespace.
        let mut value_start = separator + 1;
        while matches!(bytes.get(value_start), Some(b) if b.is_ascii_whitespace()) {
            value_start += 1;
        }
        let Some(&first) = bytes.get(value_start) else {
            break;
        };
        let (value_end, quoted) = if first == b'"' || first == b'\'' {
            (quoted_value_end(bytes, value_start), true)
        } else {
            (unquoted_value_end(text, value_start), false)
        };
        if value_end <= value_start {
            index += 1;
            continue;
        }
        let Some(head) = text.get(cursor..value_start) else {
            index += 1;
            continue;
        };
        out.push_str(head);
        if quoted {
            // Replace the inner content, keeping both quotes.
            out.push(first as char);
            out.push_str(REDACTED);
            let after = (value_end + 1).min(bytes.len());
            if let Some(close) = text.get(value_end..after) {
                out.push_str(close);
            }
            cursor = after;
            index = after;
        } else {
            out.push('"');
            out.push_str(REDACTED);
            out.push('"');
            cursor = value_end;
            index = value_end;
        }
    }
    if let Some(tail) = text.get(cursor..) {
        out.push_str(tail);
    }
    out
}
