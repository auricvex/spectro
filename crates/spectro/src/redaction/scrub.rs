//! Free-text scrubbing: replace secret-like spans inside a rendered
//! line with [`REDACTED`](super::REDACTED).
//!
//! The entry point is [`scrub_text`]. The whole-value matchers it
//! relies on (email, JWT, AWS keys, high-entropy tokens) live in the
//! sibling [`patterns`](super::patterns) module; this module only
//! finds *spans* of secrets embedded in longer text (a log message,
//! a rendered console/file line) and replaces them, leaving the
//! surrounding text intact.

use super::REDACTED;
use super::assignments::scrub_assignments;
use super::patterns::{
    AWS_KEY_PREFIXES, SECRET_PREFIXES, is_aws_access_key, is_email, is_high_entropy_secret, is_jwt,
    luhn_valid,
};

/// Replace every secret-like span in `text` with [`REDACTED`],
/// leaving the surrounding text intact.
///
/// Passes, in order: PEM blocks, emails, JWTs, AWS access keys,
/// sensitive `name=value` / `name: value` assignments, Bearer tokens,
/// known secret-key prefixes, card-like numbers, and high-entropy
/// tokens. Each pass is idempotent — a second scrub changes nothing —
/// because [`REDACTED`] itself matches no pattern.
pub(crate) fn scrub_text(text: &str) -> String {
    let mut scrubbed = text.to_string();
    scrubbed = scrub_pem_blocks(&scrubbed);
    scrubbed = scrub_with_spans(&scrubbed, &find_emails);
    scrubbed = scrub_with_spans(&scrubbed, &find_jwts);
    scrubbed = scrub_with_spans(&scrubbed, &find_aws_keys);
    scrubbed = scrub_assignments(&scrubbed);
    scrubbed = scrub_bearer_tokens(&scrubbed);
    scrubbed = scrub_with_spans(&scrubbed, &find_prefixed_keys);
    scrubbed = scrub_with_spans(&scrubbed, &find_cards);
    scrubbed = scrub_with_spans(&scrubbed, &find_high_entropy_tokens);
    scrubbed
}

/// Replace the byte spans from `find(text)` with [`REDACTED`].
/// Spans must be sorted and non-overlapping; overlaps are skipped
/// rather than panicking.
fn scrub_with_spans(text: &str, find: &dyn Fn(&str) -> Vec<(usize, usize)>) -> String {
    let spans = find(text);
    if spans.is_empty() {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    for (start, end) in spans {
        if start < cursor || end <= start || end > text.len() {
            continue;
        }
        // The span bounds were validated above, so this slice exists.
        let Some(head) = text.get(cursor..start) else { continue };
        out.push_str(head);
        out.push_str(REDACTED);
        cursor = end;
    }
    if let Some(tail) = text.get(cursor..) {
        out.push_str(tail);
    }
    out
}

/// Replace PEM blocks (`-----BEGIN …-----` to `-----END …-----`) with
/// [`REDACTED`]. A block with no `END` marker is redacted to the end of
/// its line instead.
fn scrub_pem_blocks(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(begin) = rest.find("-----BEGIN ") {
        // `begin` comes from `find`, so this slice always exists.
        let Some(after_begin) = rest.get(begin..) else { break };
        // Search past the `-----END ` marker itself: its own opening
        // dashes are the first `-----` in the remainder, not the close.
        let end = after_begin.find("-----END ").and_then(|end| {
            let after_end = after_begin.get(end + 9..)?;
            after_end.find("-----").map(|close| begin + end + 9 + close + 5)
        });
        let cut = match end {
            Some(end) => end,
            None => {
                // No END marker: redact to the end of the line.
                rest.get(begin..)
                    .and_then(|tail| tail.find('\n'))
                    .map_or(rest.len(), |line| begin + line)
            }
        };
        if let Some(head) = rest.get(..begin) {
            out.push_str(head);
        }
        out.push_str(REDACTED);
        let Some(next) = rest.get(cut..) else { break };
        rest = next;
    }
    out.push_str(rest);
    out
}

/// Byte spans of email addresses in `text`.
fn find_emails(text: &str) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let bytes = text.as_bytes();
    let mut search_from = 0;
    while let Some(at) =
        text.get(search_from..).and_then(|tail| tail.find('@')).map(|at| at + search_from)
    {
        // Byte-wise expansion: the local/domain alphabets are ASCII,
        // so every boundary found this way is a char boundary.
        let mut start = at;
        while start > 0
            && matches!(bytes.get(start - 1),
                Some(b) if b.is_ascii_alphanumeric() || b"._%+-".contains(b))
        {
            start -= 1;
        }
        let mut end = at + 1;
        while let Some(&byte) = bytes.get(end) {
            if !(byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.') {
                break;
            }
            end += 1;
        }
        if text.get(start..end).is_some_and(is_email) {
            spans.push((start, end));
        }
        search_from = end.max(at + 1);
    }
    spans
}

/// Byte spans of JWTs in `text`: a token starting with `eyJ`.
fn find_jwts(text: &str) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let mut search_from = 0;
    while let Some(start) =
        text.get(search_from..).and_then(|tail| tail.find("eyJ")).map(|at| at + search_from)
    {
        let end = text
            .get(start..)
            .and_then(|tail| {
                tail.find(|c: char| !(c.is_ascii_alphanumeric() || ['-', '_', '.'].contains(&c)))
            })
            .map_or(text.len(), |boundary| start + boundary);
        // A trailing sentence dot is not part of the token.
        let end =
            text.get(start..end).map_or(start, |token| token.trim_end_matches('.').len() + start);
        if text.get(start..end).is_some_and(is_jwt) {
            spans.push((start, end));
        }
        search_from = end.max(start + 3);
    }
    spans
}

/// Byte spans of AWS access keys in `text`.
fn find_aws_keys(text: &str) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    for prefix in AWS_KEY_PREFIXES {
        let mut search_from = 0;
        while let Some(start) =
            text.get(search_from..).and_then(|tail| tail.find(prefix)).map(|at| at + search_from)
        {
            let end = start + 20;
            if text.get(start..end).is_some_and(is_aws_access_key) {
                spans.push((start, end));
            }
            search_from = start + prefix.len();
        }
    }
    spans.sort_unstable();
    spans
}

/// Replace Bearer tokens in `text` with `Bearer [redacted]`, keeping
/// the scheme word so the line stays readable.
fn scrub_bearer_tokens(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(found) = find_bearer(rest) {
        let (token_start, token_end) = found;
        if let Some(head) = rest.get(..token_start) {
            out.push_str(head);
        }
        out.push_str(REDACTED);
        let Some(next) = rest.get(token_end..) else { break };
        rest = next;
    }
    out.push_str(rest);
    out
}

/// The token span after the next `Bearer ` in `text`, if any.
fn find_bearer(text: &str) -> Option<(usize, usize)> {
    let mut search_from = 0;
    while let Some(at) = text
        .get(search_from..)
        .and_then(|tail| tail.find(|c: char| ['b', 'B'].contains(&c)))
        .map(|at| at + search_from)
    {
        if text.get(at..at + 7).is_some_and(|scheme| scheme.eq_ignore_ascii_case("bearer ")) {
            let token_start = at + 7;
            let token_end = text
                .get(token_start..)
                .and_then(|tail| {
                    tail.find(|c: char| c.is_whitespace() || ['"', '\'', ',', ';'].contains(&c))
                })
                .map_or(text.len(), |boundary| token_start + boundary);
            if token_end > token_start {
                return Some((token_start, token_end));
            }
        }
        search_from = at + 1;
    }
    None
}

/// Byte spans of tokens starting with a known secret-key prefix.
fn find_prefixed_keys(text: &str) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    for prefix in SECRET_PREFIXES {
        let mut search_from = 0;
        while let Some(start) =
            text.get(search_from..).and_then(|tail| tail.find(prefix)).map(|at| at + search_from)
        {
            let end = text
                .get(start..)
                .and_then(|tail| {
                    tail.find(|c: char| !(c.is_ascii_alphanumeric() || "-_+/=".contains(c)))
                })
                .map_or(text.len(), |boundary| start + boundary);
            if end - start >= 16 {
                spans.push((start, end));
            }
            search_from = end.max(start + prefix.len());
        }
    }
    spans.sort_unstable();
    spans
}

/// Byte spans of card-like digit runs in `text`: runs of digits,
/// spaces, and dashes with 13–19 digits that pass the Luhn check.
fn find_cards(text: &str) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let bytes = text.as_bytes();
    let mut index = 0;
    while let Some(&byte) = bytes.get(index) {
        if !byte.is_ascii_digit() {
            index += 1;
            continue;
        }
        let start = index;
        let mut digits = 0;
        while let Some(&byte) = bytes.get(index) {
            if !(byte.is_ascii_digit() || byte == b' ' || byte == b'-') {
                break;
            }
            if byte.is_ascii_digit() {
                digits += 1;
            }
            index += 1;
        }
        // Trim separators the run swallowed at its end.
        let mut end = index;
        while end > start && matches!(bytes.get(end - 1), Some(b' ' | b'-')) {
            end -= 1;
        }
        // The run boundaries are ASCII-derived, so this slice
        // always exists; a `None` ends the scan defensively.
        let Some(run) = text.get(start..end) else { break };
        let stripped: String = run.chars().filter(char::is_ascii_digit).collect();
        if digits == stripped.len() && luhn_valid(&stripped) {
            spans.push((start, end));
        }
    }
    spans
}

/// Byte spans of high-entropy tokens in `text`.
fn find_high_entropy_tokens(text: &str) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let bytes = text.as_bytes();
    let mut index = 0;
    while let Some(&byte) = bytes.get(index) {
        if !(byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'+' | b'/' | b'=')) {
            index += 1;
            continue;
        }
        let start = index;
        while let Some(&byte) = bytes.get(index) {
            if !(byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'+' | b'/' | b'=')) {
                break;
            }
            index += 1;
        }
        if text.get(start..index).is_some_and(is_high_entropy_secret) {
            spans.push((start, index));
        }
    }
    spans
}

#[cfg(test)]
mod tests;
