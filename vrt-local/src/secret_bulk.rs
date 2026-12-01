//! `wrangler secret bulk` input parsing, ported from the upstream reference
//! CLI (`openflare cli/src/secretsBulk.ts`) with wrangler's `null`-means-delete
//! JSON extension. Everything is parsed and validated BEFORE the first write:
//! one bad entry aborts the whole import with zero writes. Secret values are
//! never embedded in error messages.

/// One parsed entry; `value: None` deletes the key (JSON `null` only — dotenv
/// cannot express deletion, matching wrangler).
#[derive(Debug, Clone, PartialEq)]
pub struct BulkSecretEntry {
    pub key: String,
    pub value: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum BulkFormat {
    Json,
    Dotenv,
}

pub const MAX_BULK_SECRETS: usize = 100;
pub const MAX_BULK_SECRET_BYTES: usize = 64 * 1024;
/// Whole-input cap (entries × value cap would be 6.4 MiB; keep it bounded).
pub const MAX_BULK_INPUT_BYTES: usize = 1024 * 1024;

/// Pick the format: explicit flag > file extension (`.json`) > first
/// non-whitespace char `{`. Mirrors the reference CLI.
pub fn detect_format(
    text: &str,
    explicit: Option<&str>,
    file: Option<&str>,
) -> Result<BulkFormat, String> {
    if let Some(format) = explicit {
        return match format {
            "json" => Ok(BulkFormat::Json),
            "dotenv" => Ok(BulkFormat::Dotenv),
            other => Err(format!(
                "--format must be 'json' or 'dotenv' (got '{other}')"
            )),
        };
    }
    if file.is_some_and(|f| f.to_ascii_lowercase().ends_with(".json")) {
        return Ok(BulkFormat::Json);
    }
    Ok(if text.trim_start().starts_with('{') {
        BulkFormat::Json
    } else {
        BulkFormat::Dotenv
    })
}

fn check_name(key: &str) -> Result<(), String> {
    crate::plane::validate_binding_name(key).map_err(|_| {
        // char-wise truncation: a byte slice could split a multibyte
        // character and panic.
        let shown: String = key.chars().take(80).collect();
        format!(
            "invalid secret name '{shown}' (letters, digits, '_' and '$'; not starting with a digit; at most 64 characters)"
        )
    })
}

fn check_value(key: &str, value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err(format!(
            "secret '{key}' has an empty value (empty secrets are rejected)"
        ));
    }
    if value.len() > MAX_BULK_SECRET_BYTES {
        return Err(format!("secret '{key}' exceeds 64 KiB"));
    }
    Ok(())
}

/// Parse + validate a whole bulk input. Errs before anything is sent; error
/// messages never include secret values.
pub fn parse_bulk_secrets(
    text: &str,
    explicit_format: Option<&str>,
    file: Option<&str>,
) -> Result<Vec<BulkSecretEntry>, String> {
    if text.len() > MAX_BULK_INPUT_BYTES {
        return Err("bulk input exceeds 1 MiB".into());
    }
    let format = detect_format(text, explicit_format, file)?;
    let entries = match format {
        BulkFormat::Json => parse_json_entries(text)?,
        BulkFormat::Dotenv => parse_dotenv_entries(text)?,
    };
    if entries.is_empty() {
        return Err("no secrets found in the input".into());
    }
    if entries.len() > MAX_BULK_SECRETS {
        return Err(format!(
            "too many secrets ({}); the per-run limit is {MAX_BULK_SECRETS}",
            entries.len()
        ));
    }
    for entry in &entries {
        check_name(&entry.key)?;
        if let Some(value) = &entry.value {
            check_value(&entry.key, value)?;
        }
    }
    Ok(entries)
}

/// JSON object of `NAME: "value"` or `NAME: null` (delete). Non-string,
/// non-null values are rejected.
fn parse_json_entries(text: &str) -> Result<Vec<BulkSecretEntry>, String> {
    let raw: serde_json::Value = serde_json::from_str(text)
        .map_err(|_| "invalid JSON (expected an object of NAME: \"value\")".to_string())?;
    let object = raw
        .as_object()
        .ok_or("JSON input must be an object of NAME: \"value\"".to_string())?;
    let mut entries: Vec<BulkSecretEntry> = Vec::with_capacity(object.len());
    for (key, value) in object {
        let value = match value {
            serde_json::Value::Null => None,
            serde_json::Value::String(value) => Some(value.clone()),
            other => {
                return Err(format!(
                    "secret '{key}' must be a string or null value (got {})",
                    match other {
                        serde_json::Value::Bool(_) => "a boolean",
                        serde_json::Value::Number(_) => "a number",
                        serde_json::Value::Array(_) => "an array",
                        serde_json::Value::Object(_) => "an object",
                        _ => "a non-string value",
                    }
                ))
            }
        };
        entries.push(BulkSecretEntry {
            key: key.clone(),
            value,
        });
    }
    entries.sort_by(|a, b| a.key.cmp(&b.key));
    Ok(entries)
}

/// Minimal `.dev.vars` / dotenv parser: `KEY=VALUE`, optional `export `,
/// `#` comment lines, single quotes (literal), double quotes (`\n`, `\r`,
/// `\t`, `\"`, `\\` escapes). No variable interpolation, no multi-line.
/// Last assignment wins; the order stays first-seen.
fn parse_dotenv_entries(text: &str) -> Result<Vec<BulkSecretEntry>, String> {
    let mut order: Vec<String> = Vec::new();
    let mut values: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for (idx, line) in text.trim_start_matches('\u{feff}').split('\n').enumerate() {
        let where_ = format!("line {}", idx + 1);
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        // optional `export` prefix followed by whitespace (`export\s+`,
        // matching the reference regex); `exportA=1` is a key named exportA.
        let body = match trimmed.strip_prefix("export") {
            Some(rest) if rest.bytes().next().is_some_and(|b| b.is_ascii_whitespace()) => {
                rest.trim_start()
            }
            _ => trimmed,
        };
        let Some(eq) = body.find('=') else {
            return Err(format!("{where_}: expected KEY=VALUE"));
        };
        let key = body[..eq].trim_end();
        if key.is_empty() || key.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(format!("{where_}: expected KEY=VALUE"));
        }
        check_name_lenient(key, &where_)?;
        let raw_value = body[eq + 1..].trim_start();
        let value = parse_dotenv_value(raw_value, &where_)?;
        if !values.contains_key(key) {
            order.push(key.to_string());
        }
        values.insert(key.to_string(), value);
    }
    Ok(order
        .into_iter()
        .map(|key| {
            let value = values.get(&key).cloned().unwrap_or_default();
            BulkSecretEntry {
                key,
                value: Some(value),
            }
        })
        .collect())
}

/// Keys are validated fully in `parse_bulk_secrets`; this early check only
/// rejects empty names so a malformed line errors at its own position.
fn check_name_lenient(key: &str, where_: &str) -> Result<(), String> {
    if key.is_empty() {
        return Err(format!("{where_}: empty secret name"));
    }
    Ok(())
}

fn parse_dotenv_value(raw: &str, where_: &str) -> Result<String, String> {
    if let Some(rest) = raw.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = rest.chars().peekable();
        loop {
            match chars.next() {
                None => return Err(format!("{where_}: unterminated double quote")),
                Some('"') => break,
                Some('\\') => match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => return Err(format!("{where_}: unterminated double quote")),
                },
                Some(c) => out.push(c),
            }
        }
        let trailing: String = chars.collect();
        assert_trailing_ok(&trailing, where_)?;
        return Ok(out);
    }
    if let Some(rest) = raw.strip_prefix('\'') {
        let Some(end) = rest.find('\'') else {
            return Err(format!("{where_}: unterminated single quote"));
        };
        assert_trailing_ok(&rest[end + 1..], where_)?;
        return Ok(rest[..end].to_string());
    }
    // unquoted: a whitespace-then-`#` starts an inline comment
    let mut value = raw.to_string();
    let bytes = value.as_bytes();
    for i in 0..bytes.len().saturating_sub(1) {
        if bytes[i].is_ascii_whitespace() && bytes[i + 1] == b'#' {
            value.truncate(i);
            break;
        }
    }
    Ok(value.trim_end().to_string())
}

fn assert_trailing_ok(rest: &str, where_: &str) -> Result<(), String> {
    let trimmed = rest.trim();
    if !trimmed.is_empty() && !trimmed.starts_with('#') {
        return Err(format!(
            "{where_}: unexpected characters after the closing quote"
        ));
    }
    Ok(())
}

/// Error text for the per-key failure report: bounded and scrubbed of the
/// secret value itself (the plane never echoes values, but the write path
/// must not rely on that).
pub fn scrub_error_text(error: &str, value: Option<&str>) -> String {
    let mut msg = error.to_string();
    if let Some(value) = value {
        if value.len() >= 4 {
            msg = msg.split(value).collect::<Vec<_>>().join("[redacted]");
        }
    }
    msg.chars().take(300).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(entries: &[BulkSecretEntry]) -> Vec<(&str, Option<&str>)> {
        entries
            .iter()
            .map(|e| (e.key.as_str(), e.value.as_deref()))
            .collect()
    }

    #[test]
    fn json_entries_parse_strings_and_null_deletes() {
        let entries = parse_bulk_secrets(
            r#"{"API_KEY":"abc","OLD_KEY":null,"OTHER":"x"}"#,
            None,
            None,
        )
        .unwrap();
        assert_eq!(
            keys(&entries),
            vec![
                ("API_KEY", Some("abc")),
                ("OLD_KEY", None),
                ("OTHER", Some("x"))
            ]
        );
    }

    #[test]
    fn json_rejects_non_string_values_and_non_objects() {
        assert!(parse_bulk_secrets(r#"{"A":1}"#, None, None)
            .unwrap_err()
            .contains("must be a string or null"));
        assert!(parse_bulk_secrets(r#"{"A":true}"#, None, None)
            .unwrap_err()
            .contains("must be a string or null"));
        assert!(parse_bulk_secrets(r#"{"A":{"x":1}}"#, None, None)
            .unwrap_err()
            .contains("must be a string or null"));
        // arrays never start with `{`, so format detection treats them as dotenv;
        // with an explicit json format the object check fires.
        assert!(parse_bulk_secrets("[1,2]", Some("json"), None)
            .unwrap_err()
            .contains("must be an object"));
        assert!(parse_bulk_secrets("{bad json", Some("json"), None)
            .unwrap_err()
            .contains("invalid JSON"));
    }

    #[test]
    fn json_entries_are_sorted_for_deterministic_runs() {
        let entries = parse_bulk_secrets(r#"{"Z":"1","A":"2"}"#, None, None).unwrap();
        assert_eq!(keys(&entries), vec![("A", Some("2")), ("Z", Some("1"))]);
    }

    #[test]
    fn dotenv_parsing_follows_reference_semantics() {
        let text = "\u{feff}# comment\n\nexport API_KEY=abc\nQUOTED=\"a\\nb\\t\\\"c\\\\\"\nSINGLE='lit \\n raw'\nINLINE=value  # trailing\nSPACED = spaced value  \nDUP=first\nDUP=second\n";
        let entries = parse_bulk_secrets(text, Some("dotenv"), None).unwrap();
        assert_eq!(
            keys(&entries),
            vec![
                ("API_KEY", Some("abc")),
                ("QUOTED", Some("a\nb\t\"c\\")),
                ("SINGLE", Some("lit \\n raw")),
                ("INLINE", Some("value")),
                ("SPACED", Some("spaced value")),
                ("DUP", Some("second")),
            ]
        );
    }

    #[test]
    fn dotenv_export_prefix_matches_reference_regex() {
        let entries =
            parse_bulk_secrets("export  DOUBLE=1\nexportA=2\n", Some("dotenv"), None).unwrap();
        assert_eq!(keys(&entries), vec![("DOUBLE", Some("1")), ("exportA", Some("2"))]);
    }

    #[test]
    fn dotenv_rejects_malformed_lines() {
        assert!(parse_bulk_secrets("NOEQUALS", Some("dotenv"), None)
            .unwrap_err()
            .contains("expected KEY=VALUE"));
        assert!(parse_bulk_secrets("A=\"unterminated", Some("dotenv"), None)
            .unwrap_err()
            .contains("unterminated double quote"));
        assert!(parse_bulk_secrets("A='unterminated", Some("dotenv"), None)
            .unwrap_err()
            .contains("unterminated single quote"));
        assert!(parse_bulk_secrets("A=\"x\" junk", Some("dotenv"), None)
            .unwrap_err()
            .contains("unexpected characters after the closing quote"));
        assert!(parse_bulk_secrets("A=\"ok\" # fine", Some("dotenv"), None).is_ok());
    }

    #[test]
    fn multibyte_key_rejection_does_not_panic() {
        let wide = format!("{{\"{}\":\"v\"}}", "\u{4e16}".repeat(100));
        assert!(parse_bulk_secrets(&wide, None, None)
            .unwrap_err()
            .contains("invalid secret name"));
    }

    #[test]
    fn validation_happens_before_any_write() {
        // bad key shape
        assert!(parse_bulk_secrets(r#"{"1BAD":"x"}"#, None, None)
            .unwrap_err()
            .contains("invalid secret name"));
        // empty value
        assert!(parse_bulk_secrets(r#"{"A":""}"#, None, None)
            .unwrap_err()
            .contains("empty value"));
        // oversized value
        let big = format!("{{\"A\":\"{}\"}}", "x".repeat(64 * 1024 + 1));
        assert!(parse_bulk_secrets(&big, None, None)
            .unwrap_err()
            .contains("exceeds 64 KiB"));
        // too many entries
        let many: String = format!(
            "{{{}}}",
            (0..101)
                .map(|i| format!("\"K{i}\":\"v\""))
                .collect::<Vec<_>>()
                .join(",")
        );
        assert!(parse_bulk_secrets(&many, None, None)
            .unwrap_err()
            .contains("per-run limit is 100"));
        // empty input
        assert!(parse_bulk_secrets("", None, None)
            .unwrap_err()
            .contains("no secrets found"));
        assert!(
            parse_bulk_secrets("# only comments\n", Some("dotenv"), None)
                .unwrap_err()
                .contains("no secrets found")
        );
    }

    #[test]
    fn format_detection_order() {
        assert_eq!(
            detect_format("{}", Some("json"), None).unwrap(),
            BulkFormat::Json
        );
        assert_eq!(
            detect_format("A=1", Some("dotenv"), Some("x.json")).unwrap(),
            BulkFormat::Dotenv
        );
        assert_eq!(
            detect_format("A=1", None, Some("secrets.json")).unwrap(),
            BulkFormat::Json
        );
        assert_eq!(
            detect_format("  {\"A\":\"1\"}", None, None).unwrap(),
            BulkFormat::Json
        );
        assert_eq!(
            detect_format("A=1", None, None).unwrap(),
            BulkFormat::Dotenv
        );
        assert!(detect_format("A=1", Some("yaml"), None).is_err());
    }

    #[test]
    fn error_scrubbing_redacts_values() {
        assert_eq!(
            scrub_error_text("auth failed for hunter2", Some("hunter2")),
            "auth failed for [redacted]"
        );
        assert_eq!(scrub_error_text("plain error", Some("abc")), "plain error");
        assert_eq!(scrub_error_text("plain error", None), "plain error");
        let long = "x".repeat(400);
        assert_eq!(scrub_error_text(&long, None).len(), 300);
    }
}
