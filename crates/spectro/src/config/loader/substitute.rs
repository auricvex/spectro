//! `${VAR:-default}` substitution for config file values.
//!
//! Substitution runs on every string value in the parsed file, before
//! the values are mapped onto [`FileConfig`](super::FileConfig). Keys are
//! never substituted: they name schema fields, not values.
//!
//! Supported forms, mirroring the shell:
//!
//! * `${VAR}` — replaced with the variable's value; an unset variable is
//!   an error naming the variable.
//! * `${VAR:-default}` — the default when the variable is unset or empty.
//! * `$${VAR}` — an escape hatch for a literal `${VAR}` in a value.
//!
//! A bare `$VAR` is not substituted, and `${...}` with anything other
//! than a variable name (optionally followed by `:-default`) is an error.

use crate::error::Error;

/// Substitute environment variables in one string value.
///
/// `lookup` returns the variable's value, or `None` when it is unset.
/// `field` names the file field the value came from, so an error can say
/// which value failed; `path` is the config file, for the error.
///
/// # Errors
///
/// Returns [`Error::ConfigFile`] naming the variable when `${VAR}` names
/// an unset variable, or when a `${...}` expression is malformed.
pub(crate) fn substitute(
    raw: &str,
    field: &str,
    path: &str,
    lookup: &dyn Fn(&str) -> Option<String>,
) -> Result<String, Error> {
    // Fast path: most values contain no substitution at all.
    if !raw.contains("${") {
        return Ok(raw.to_string());
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find('$') {
        let (before, after) = rest.split_at(start);
        out.push_str(before);
        if let Some(escaped) = after.strip_prefix("$${") {
            // `$${` is a literal `${`: emit it and keep scanning after it.
            out.push_str("${");
            rest = escaped;
            continue;
        }
        let Some(inner) = after.strip_prefix("${") else {
            // A lone `$` (not followed by `{`): keep it literally.
            out.push('$');
            rest = &after[1..];
            continue;
        };
        let Some(end) = inner.find('}') else {
            return Err(Error::config_file(
                path,
                format!("{field}: unterminated substitution in value {raw:?}"),
            ));
        };
        let (expr, tail) = inner.split_at(end);
        let rest_after = &tail[1..];
        out.push_str(&resolve_expr(expr, field, path, raw, lookup)?);
        rest = rest_after;
    }
    out.push_str(rest);
    Ok(out)
}

/// Resolve one `${...}` expression (without the braces).
fn resolve_expr(
    expr: &str,
    field: &str,
    path: &str,
    raw: &str,
    lookup: &dyn Fn(&str) -> Option<String>,
) -> Result<String, Error> {
    let (name, default) = match expr.split_once(":-") {
        Some((name, default)) => (name, Some(default)),
        None => (expr, None),
    };
    if !is_var_name(name) {
        return Err(Error::config_file(
            path,
            format!("{field}: invalid substitution ${{{expr}}} in value {raw:?}"),
        ));
    }
    match lookup(name) {
        Some(value) => {
            if value.is_empty() {
                match default {
                    Some(default) => Ok(default.to_string()),
                    None => Ok(value),
                }
            } else {
                Ok(value)
            }
        }
        None => match default {
            Some(default) => Ok(default.to_string()),
            None => Err(Error::config_file(
                path,
                format!("{field}: environment variable ${name} is not set (no default given)"),
            )),
        },
    }
}

/// Whether `name` is a valid environment variable name.
fn is_var_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .enumerate()
            .all(|(i, c)| c.is_ascii_alphabetic() || c == '_' || (i > 0 && c.is_ascii_digit()))
}

/// Substitute in every string in a TOML value tree, in place.
///
/// Tables, arrays, and string values are walked; numbers, booleans,
/// and datetimes pass through unchanged. The field path is tracked so
/// an error names the value that failed.
///
/// # Errors
///
/// Returns [`Error::ConfigFile`] when a string value's substitution fails.
pub(crate) fn substitute_value(
    value: &mut toml::Value,
    field: &str,
    path: &str,
    lookup: &dyn Fn(&str) -> Option<String>,
) -> Result<(), Error> {
    match value {
        toml::Value::String(text) => {
            *text = substitute(text, field, path, lookup)?;
            Ok(())
        }
        toml::Value::Array(items) => {
            for (index, item) in items.iter_mut().enumerate() {
                substitute_value(item, &format!("{field}[{index}]"), path, lookup)?;
            }
            Ok(())
        }
        toml::Value::Table(table) => {
            for (key, item) in table.iter_mut() {
                let child = if field.is_empty() { key.clone() } else { format!("{field}.{key}") };
                substitute_value(item, &child, path, lookup)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    /// Lookup from an explicit map, so tests never touch the process env.
    fn lookup(vars: &HashMap<String, String>) -> impl Fn(&str) -> Option<String> + '_ {
        move |name| vars.get(name).cloned()
    }

    #[test]
    fn plain_values_pass_through() {
        let vars = HashMap::new();
        assert_eq!(
            substitute("http://localhost:4318", "f", "p", &lookup(&vars)).unwrap(),
            "http://localhost:4318"
        );
        assert_eq!(
            substitute("no dollars here", "f", "p", &lookup(&vars)).unwrap(),
            "no dollars here"
        );
        assert_eq!(substitute("price $5", "f", "p", &lookup(&vars)).unwrap(), "price $5");
    }

    #[test]
    fn var_and_default_forms() {
        let vars = HashMap::from([("HOST".to_string(), "collector".to_string())]);
        let get = lookup(&vars);
        assert_eq!(
            substitute("http://${HOST}:4318", "f", "p", &get).unwrap(),
            "http://collector:4318"
        );
        assert_eq!(substitute("${MISSING:-fallback}", "f", "p", &get).unwrap(), "fallback");
        assert_eq!(substitute("${HOST:-fallback}", "f", "p", &get).unwrap(), "collector");
        // An empty value takes the `:-` default, like the shell.
        let vars = HashMap::from([("EMPTY".to_string(), String::new())]);
        assert_eq!(substitute("${EMPTY:-fallback}", "f", "p", &lookup(&vars)).unwrap(), "fallback");
        // ... but not the plain form, which keeps the empty value.
        assert_eq!(substitute("[${EMPTY}]", "f", "p", &lookup(&vars)).unwrap(), "[]");
    }

    #[test]
    fn escape_hatch_keeps_literal() {
        let vars = HashMap::new();
        assert_eq!(
            substitute("$${HOST} stays literal", "f", "p", &lookup(&vars)).unwrap(),
            "${HOST} stays literal"
        );
    }

    #[test]
    fn unset_var_without_default_fails_naming_the_variable() {
        let vars = HashMap::new();
        let err = substitute("${NO_SUCH_VAR}", "endpoint", "cfg.toml", &lookup(&vars)).unwrap_err();
        assert!(
            matches!(err, Error::ConfigFile { ref path, ref reason } if path == "cfg.toml" && reason.contains("NO_SUCH_VAR")),
            "got {err}"
        );
    }

    #[test]
    fn malformed_substitution_fails() {
        let vars = HashMap::new();
        for raw in ["${}", "${1BAD}", "${VAR", "${VAR-default}"] {
            assert!(substitute(raw, "f", "p", &lookup(&vars)).is_err(), "{raw} must fail");
        }
    }
}
