//! Pre-deploy vars diff for control-plane `of deploy`.
//!
//! A control-plane deploy replaces the worker's plain vars with the local
//! config unless the config sets `keep_vars = true`. Before uploading, the
//! CLI compares the worker detail's remote vars, typed JSON vars and secret
//! keys with the local deploy inputs, prints a redacted diff, and gates
//! destructive changes (interactive confirmation, `--strict`, or `--yes`).
//! Values that look like secrets or are longer than a small bound are shown
//! only as a redacted length and digest.

use crate::terminal_text::sanitize_terminal_text;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

const MAX_VISIBLE_VALUE_LEN: usize = 32;

/// Remote worker state relevant to the vars/secret pre-deploy diff.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RemoteVarsSnapshot {
    pub vars: BTreeMap<String, Value>,
    pub secret_keys: BTreeSet<String>,
    pub vars_revision: Option<Value>,
    /// True when the detail carried any vars/secret projection field so an
    /// older plane without those fields is not mistaken for an empty worker.
    pub has_vars_projection: bool,
}

/// One changed var: the remote value and the local value that would replace it.
#[derive(Debug, Clone, PartialEq)]
pub struct VarChange {
    pub old: Value,
    pub new: Value,
}

/// Actionable remote/local vars difference for a control-plane deploy.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct VarsDiff {
    pub removed: BTreeMap<String, Value>,
    pub changed: BTreeMap<String, VarChange>,
    pub added: BTreeMap<String, Value>,
    pub missing_secrets: Vec<String>,
}

impl VarsDiff {
    pub fn is_empty(&self) -> bool {
        self.removed.is_empty()
            && self.changed.is_empty()
            && self.added.is_empty()
            && self.missing_secrets.is_empty()
    }

    /// Only removals and changes gate an interactive confirmation; pure
    /// additions and missing secret references are informational.
    pub fn needs_confirmation(&self) -> bool {
        !self.removed.is_empty() || !self.changed.is_empty()
    }

    pub fn would_remove(&self) -> bool {
        !self.removed.is_empty()
    }
}

fn field_alias<'a>(obj: &'a serde_json::Map<String, Value>, names: &[&str]) -> Option<&'a Value> {
    names.iter().find_map(|name| obj.get(*name))
}

fn parse_remote_vars_into(
    out: &mut BTreeMap<String, Value>,
    value: &Value,
    label: &str,
) -> Result<bool, String> {
    match value {
        Value::Object(map) => {
            for (key, value) in map {
                out.insert(key.clone(), value.clone());
            }
            Ok(true)
        }
        Value::Array(rows) => {
            for row in rows {
                let Some(row) = row.as_object() else {
                    return Err(format!(
                        "worker detail {label} array contains a non-object entry"
                    ));
                };
                let key = field_alias(row, &["name", "key"])
                    .and_then(Value::as_str)
                    .filter(|key| !key.is_empty())
                    .ok_or_else(|| format!("worker detail {label} entry is missing its key"))?;
                let value = row.get("value").cloned().unwrap_or(Value::Null);
                out.insert(key.to_string(), value);
            }
            Ok(true)
        }
        Value::Null => Ok(false),
        _ => Err(format!(
            "worker detail {label} must be an object, an array of entries, or null"
        )),
    }
}

/// Parse the vars/secret projection from a worker detail document.
pub fn parse_worker_detail(detail: &Value) -> Result<RemoteVarsSnapshot, String> {
    let mut snapshot = RemoteVarsSnapshot::default();
    let Some(obj) = detail.as_object() else {
        return Ok(snapshot);
    };
    let worker = obj.get("worker").and_then(Value::as_object);
    if let Some(vars) = obj.get("vars") {
        snapshot.has_vars_projection |= parse_remote_vars_into(&mut snapshot.vars, vars, "vars")?;
    }
    if let Some(json_vars) = obj.get("jsonVars") {
        snapshot.has_vars_projection |=
            parse_remote_vars_into(&mut snapshot.vars, json_vars, "jsonVars")?;
    }
    if let Some(keys) = obj.get("secretKeys") {
        snapshot.has_vars_projection = true;
        match keys {
            Value::Array(rows) => {
                for key in rows {
                    let key = key
                        .as_str()
                        .filter(|key| !key.is_empty())
                        .ok_or("worker detail secretKeys entries must be non-empty strings")?;
                    snapshot.secret_keys.insert(key.to_string());
                }
            }
            Value::Object(map) => {
                snapshot.secret_keys.extend(map.keys().cloned());
            }
            Value::Null => {}
            _ => return Err("worker detail secretKeys must be an array or object".into()),
        }
    }
    snapshot.vars_revision = obj
        .get("varsRevision")
        .or_else(|| obj.get("vars_revision"))
        .filter(|value| !value.is_null())
        .cloned()
        .or_else(|| {
            worker.and_then(|worker| {
                field_alias(worker, &["varsRevision", "vars_revision"])
                    .filter(|value| !value.is_null())
                    .cloned()
            })
        });
    Ok(snapshot)
}

/// Compute the vars diff between the remote snapshot and the local deploy
/// inputs. `keep_vars` suppresses removals because the plane merges per key
/// and keeps remote-only vars.
pub fn compute_vars_diff(
    remote: &RemoteVarsSnapshot,
    local_vars: &BTreeMap<String, Value>,
    local_secret_keys: &BTreeSet<String>,
    keep_vars: bool,
) -> VarsDiff {
    let mut diff = VarsDiff::default();
    for (key, remote_value) in &remote.vars {
        match local_vars.get(key) {
            Some(local_value) if local_value != remote_value => {
                diff.changed.insert(
                    key.clone(),
                    VarChange {
                        old: remote_value.clone(),
                        new: local_value.clone(),
                    },
                );
            }
            Some(_) => {}
            None if !keep_vars => {
                diff.removed.insert(key.clone(), remote_value.clone());
            }
            None => {}
        }
    }
    for (key, local_value) in local_vars {
        if !remote.vars.contains_key(key) {
            diff.added.insert(key.clone(), local_value.clone());
        }
    }
    for key in local_secret_keys {
        if !remote.secret_keys.contains(key) {
            diff.missing_secrets.push(key.clone());
        }
    }
    diff
}

fn sensitive_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    upper
        .split(|ch: char| !ch.is_ascii_alphanumeric())
        .filter(|token| !token.is_empty())
        .any(|token| {
            matches!(
                token,
                "SECRET"
                    | "SECRETS"
                    | "TOKEN"
                    | "PASSWORD"
                    | "PASSWD"
                    | "PWD"
                    | "KEY"
                    | "APIKEY"
                    | "PRIVATE"
                    | "CREDENTIAL"
                    | "CREDENTIALS"
                    | "AUTH"
                    | "AUTHORIZATION"
                    | "SIGNATURE"
                    | "CERT"
                    | "COOKIE"
            ) || token.ends_with("SECRET")
                || token.ends_with("TOKEN")
                || token.ends_with("PASSWORD")
        })
}

fn secret_looking_value(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if [
        "secret",
        "password",
        "passwd",
        "api_key",
        "apikey",
        "private_key",
        "credential",
        "bearer ",
        "authorization",
    ]
    .iter()
    .any(|word| lower.contains(word))
    {
        return true;
    }
    const PREFIXES: &[&str] = &[
        "sk_",
        "sk-",
        "pk_",
        "pk_live_",
        "pk_test_",
        "ghp_",
        "gho_",
        "github_pat_",
        "xoxb-",
        "xoxp-",
        "AKIA",
        "eyJ",
        "ofk_",
        "ofm_",
        "ofw_",
        "-----BEGIN",
        "Bearer ",
    ];
    if PREFIXES.iter().any(|prefix| trimmed.starts_with(prefix)) {
        return true;
    }
    if trimmed.len() >= 32
        && !trimmed.chars().any(char::is_whitespace)
        && trimmed.chars().any(|ch| ch.is_ascii_digit())
        && trimmed.chars().any(|ch| ch.is_ascii_alphabetic())
    {
        return true;
    }
    false
}

fn inline_escape(text: &str) -> String {
    let mut out = String::new();
    for ch in sanitize_terminal_text(text).chars() {
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out
}

fn redacted_value(raw: &str) -> String {
    use sha2::Digest;
    let digest = hex::encode(sha2::Sha256::digest(raw.as_bytes()));
    format!(
        "<redacted: {} chars, sha256:{}>",
        raw.chars().count(),
        &digest[..12]
    )
}

/// Display a var value safely for the pre-deploy diff. Sensitive-looking
/// keys/values and long values show only a length and digest.
pub fn display_var_value(key: &str, value: &Value) -> String {
    let raw = match value {
        Value::String(text) => text.clone(),
        other => serde_json::to_string(other).unwrap_or_default(),
    };
    if sensitive_key(key)
        || secret_looking_value(&raw)
        || raw.chars().count() > MAX_VISIBLE_VALUE_LEN
    {
        return redacted_value(&raw);
    }
    match value {
        Value::String(_) => serde_json::to_string(&raw).unwrap_or_else(|_| "\"\"".into()),
        _ => inline_escape(&raw),
    }
}

/// Format the human-readable vars diff. Every name/value is escaped for
/// terminal output; secret values are never printed.
pub fn format_vars_diff(worker: &str, diff: &VarsDiff, keep_vars: bool) -> Option<String> {
    if diff.is_empty() {
        return None;
    }
    let mut out = String::new();
    out.push_str(&format!(
        "of: vars diff for worker '{}'{}\n",
        inline_escape(worker),
        if keep_vars {
            " (keep_vars = true; remote-only vars are kept)"
        } else {
            ""
        }
    ));
    for (key, value) in &diff.removed {
        out.push_str(&format!(
            "  will be removed: {}={}\n",
            inline_escape(key),
            display_var_value(key, value)
        ));
    }
    for (key, change) in &diff.changed {
        out.push_str(&format!(
            "  will be changed: {}: {} -> {}\n",
            inline_escape(key),
            display_var_value(key, &change.old),
            display_var_value(key, &change.new)
        ));
    }
    for (key, value) in &diff.added {
        out.push_str(&format!(
            "  will be added: {}={}\n",
            inline_escape(key),
            display_var_value(key, value)
        ));
    }
    for key in &diff.missing_secrets {
        out.push_str(&format!(
            "  secret missing remotely: {}\n",
            inline_escape(key)
        ));
    }
    Some(out)
}

/// Error returned when `--strict` refuses a deploy that would remove vars.
pub fn strict_removal_error(worker: &str, diff: &VarsDiff) -> Option<String> {
    if !diff.would_remove() {
        return None;
    }
    let keys = diff
        .removed
        .keys()
        .map(|key| inline_escape(key))
        .collect::<Vec<_>>()
        .join(", ");
    Some(format!(
        "of deploy --strict: vars would be removed from worker '{}' ({}); set keep_vars = true to keep remote-only vars or drop --strict",
        inline_escape(worker),
        keys
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn map(pairs: &[(&str, Value)]) -> BTreeMap<String, Value> {
        pairs
            .iter()
            .map(|(key, value)| ((*key).to_string(), value.clone()))
            .collect()
    }

    fn set(keys: &[&str]) -> BTreeSet<String> {
        keys.iter().map(|key| (*key).to_string()).collect()
    }

    #[test]
    fn parses_detail_vars_json_vars_secrets_and_revision() {
        let detail = json!({
            "worker": {"name": "web"},
            "vars": {"MODE": "prod", "NUM": "42"},
            "jsonVars": {"NUM": 42, "OBJ": {"x": true}},
            "secretKeys": ["API_KEY"],
            "varsRevision": 7,
        });
        let snapshot = parse_worker_detail(&detail).unwrap();
        assert_eq!(snapshot.vars_revision, Some(json!(7)));
        assert_eq!(snapshot.vars.get("MODE"), Some(&json!("prod")));
        assert_eq!(snapshot.vars.get("NUM"), Some(&json!(42)));
        assert_eq!(snapshot.vars.get("OBJ"), Some(&json!({"x": true})));
        assert!(snapshot.secret_keys.contains("API_KEY"));
        assert!(snapshot.has_vars_projection);
    }

    #[test]
    fn empty_array_legacy_vars_shapes_are_tolerated() {
        let detail = json!({
            "worker": {"name": "web"},
            "vars": [],
            "secretKeys": [],
        });
        let snapshot = parse_worker_detail(&detail).unwrap();
        assert!(snapshot.vars.is_empty());
        assert!(snapshot.has_vars_projection);
    }

    #[test]
    fn diffs_removed_changed_added_and_missing_secrets() {
        let remote = RemoteVarsSnapshot {
            vars: map(&[
                ("SAME", json!("same")),
                ("CHANGED", json!("old")),
                ("REMOVED", json!("gone")),
                ("TYPED", json!(1)),
            ]),
            secret_keys: set(&["PRESENT_SECRET"]),
            vars_revision: Some(json!("r1")),
            has_vars_projection: true,
        };
        let local = map(&[
            ("SAME", json!("same")),
            ("CHANGED", json!("new")),
            ("ADDED", json!("new")),
            ("TYPED", json!(2)),
        ]);
        let diff = compute_vars_diff(&remote, &local, &set(&["PRESENT_SECRET", "MISSING"]), false);
        assert_eq!(diff.removed.keys().collect::<Vec<_>>(), vec!["REMOVED"]);
        assert_eq!(
            diff.changed.keys().collect::<Vec<_>>(),
            vec!["CHANGED", "TYPED"]
        );
        assert_eq!(diff.changed["CHANGED"].old, json!("old"));
        assert_eq!(diff.changed["CHANGED"].new, json!("new"));
        assert_eq!(diff.added.keys().collect::<Vec<_>>(), vec!["ADDED"]);
        assert_eq!(diff.missing_secrets, vec!["MISSING"]);
        assert!(diff.needs_confirmation());
        assert!(diff.would_remove());
    }

    #[test]
    fn keep_vars_suppresses_removal_but_keeps_changes_and_additions() {
        let remote = RemoteVarsSnapshot {
            vars: map(&[("CHANGED", json!("old")), ("REMOTE_ONLY", json!("keep"))]),
            secret_keys: set(&[]),
            vars_revision: None,
            has_vars_projection: true,
        };
        let local = map(&[("CHANGED", json!("new")), ("ADDED", json!("x"))]);
        let diff = compute_vars_diff(&remote, &local, &set(&[]), true);
        assert!(diff.removed.is_empty());
        assert_eq!(diff.changed.keys().collect::<Vec<_>>(), vec!["CHANGED"]);
        assert_eq!(diff.added.keys().collect::<Vec<_>>(), vec!["ADDED"]);
        assert!(diff.needs_confirmation());
        assert!(!diff.would_remove());
    }

    #[test]
    fn added_only_diff_does_not_require_confirmation() {
        let remote = RemoteVarsSnapshot {
            has_vars_projection: true,
            ..Default::default()
        };
        let local = map(&[("NEW", json!("x"))]);
        let diff = compute_vars_diff(&remote, &local, &set(&["S"]), false);
        assert!(!diff.is_empty());
        assert!(!diff.needs_confirmation());
        assert!(!diff.would_remove());
        assert_eq!(diff.missing_secrets, vec!["S"]);
    }

    #[test]
    fn rendering_redacts_sensitive_and_long_values() {
        let secret = "super-secret-value";
        let rendered = display_var_value("API_KEY", &json!(secret));
        assert!(!rendered.contains(secret), "{rendered}");
        assert!(rendered.contains("redacted"), "{rendered}");

        let token_value = "sk_live_0123456789abcdef";
        let rendered = display_var_value("MODE", &json!(token_value));
        assert!(!rendered.contains(token_value), "{rendered}");

        let keyword_value = "super-secret-value";
        let rendered = display_var_value("MODE", &json!(keyword_value));
        assert!(!rendered.contains(keyword_value), "{rendered}");

        let long = "x".repeat(200);
        let rendered = display_var_value("MODE", &json!(long));
        assert!(!rendered.contains(&long), "{rendered}");
        assert!(rendered.contains("200 chars"), "{rendered}");

        assert_eq!(display_var_value("LOG_LEVEL", &json!("info")), "\"info\"");
        assert_eq!(display_var_value("NUM", &json!(42)), "42");
    }

    #[test]
    fn formatted_diff_names_every_action() {
        let diff = VarsDiff {
            removed: map(&[("OLD", json!("v"))]),
            changed: BTreeMap::from([(
                "MODE".to_string(),
                VarChange {
                    old: json!("dev"),
                    new: json!("prod"),
                },
            )]),
            added: map(&[("NEW", json!("x"))]),
            missing_secrets: vec!["API_KEY".into()],
        };
        let text = format_vars_diff("web", &diff, false).unwrap();
        assert!(text.contains("will be removed: OLD=\"v\""), "{text}");
        assert!(
            text.contains("will be changed: MODE: \"dev\" -> \"prod\""),
            "{text}"
        );
        assert!(text.contains("will be added: NEW=\"x\""), "{text}");
        assert!(text.contains("secret missing remotely: API_KEY"), "{text}");
        assert!(strict_removal_error("web", &diff)
            .unwrap()
            .contains("--strict"));
    }
}
