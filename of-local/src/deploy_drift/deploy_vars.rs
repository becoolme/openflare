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

fn local_vars_btree(vars: &serde_json::Map<String, Value>) -> BTreeMap<String, Value> {
    vars.iter()
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect()
}

fn diff_from_json(
    remote: &RemoteVarsSnapshot,
    local_vars: &serde_json::Map<String, Value>,
    local_secret_keys: &[String],
    keep_vars: bool,
) -> VarsDiff {
    let local = local_vars_btree(local_vars);
    let secrets: BTreeSet<String> = local_secret_keys.iter().cloned().collect();
    compute_vars_diff(remote, &local, &secrets, keep_vars)
}

/// How a control-plane deploy treats a vars diff: `keep_vars` merges per
/// key instead of replacing the remote set, `strict` fails on removals,
/// `assume_yes` skips the confirmation prompt, and `interactive` says
/// whether stdin can answer one.
#[derive(Clone, Copy, Debug)]
pub struct VarsGate {
    pub keep_vars: bool,
    pub strict: bool,
    pub assume_yes: bool,
    pub interactive: bool,
}

/// Parse the worker detail and, when it carries a vars/secret projection,
/// print the pre-deploy diff and enforce `--strict` / interactive
/// confirmation. Returns the parsed snapshot for the upload body.
pub fn pre_deploy_vars_gate(
    detail: &Value,
    worker: &str,
    local_vars: &serde_json::Map<String, Value>,
    local_secret_keys: &[String],
    gate: VarsGate,
) -> Result<RemoteVarsSnapshot, String> {
    let snapshot = parse_worker_detail(detail)?;
    if snapshot.has_vars_projection {
        let diff = diff_from_json(&snapshot, local_vars, local_secret_keys, gate.keep_vars);
        show_and_gate_vars_diff(worker, &diff, gate)?;
    }
    Ok(snapshot)
}

/// Print the pre-deploy vars diff and enforce `--strict` / interactive
/// confirmation. Returns an error before any mutation when the deploy must
/// not proceed; non-interactive mode prints and continues by default.
pub fn show_and_gate_vars_diff(
    worker: &str,
    diff: &VarsDiff,
    gate: VarsGate,
) -> Result<(), String> {
    if let Some(text) = format_vars_diff(worker, diff, gate.keep_vars) {
        eprint!("{text}");
    }
    if gate.strict {
        if let Some(error) = strict_removal_error(worker, diff) {
            return Err(error);
        }
    }
    if diff.needs_confirmation() && !gate.assume_yes && gate.interactive {
        use std::io::Write as _;
        eprint!(
            "of: deploy would remove or change vars on worker '{}'; type 'yes' to continue: ",
            sanitize_terminal_text(worker)
        );
        let _ = std::io::stderr().flush();
        let mut answer = String::new();
        std::io::stdin()
            .read_line(&mut answer)
            .map_err(|e| format!("read confirmation: {e}"))?;
        if answer.trim() != "yes" {
            return Err(format!(
                "deploy aborted: vars changes on worker '{}' were not confirmed",
                sanitize_terminal_text(worker)
            ));
        }
    }
    Ok(())
}

/// Add the vars/keepVars/expectedVarsRevision fields to the deploy-source
/// version body.
pub fn apply_body_vars(
    body: &mut Value,
    vars: &serde_json::Map<String, Value>,
    keep_vars: bool,
    snapshot: Option<&RemoteVarsSnapshot>,
) {
    let Some(body) = body.as_object_mut() else {
        return;
    };
    // Without keep_vars the local config is authoritative for the whole
    // vars set (including an explicit empty map). With keep_vars the plane
    // merges per key, so remote-only vars survive.
    if keep_vars {
        body.insert("keepVars".into(), Value::Bool(true));
        if !vars.is_empty() {
            body.insert("vars".into(), Value::Object(vars.clone()));
        }
    } else {
        body.insert("vars".into(), Value::Object(vars.clone()));
    }
    if let Some(rev) = snapshot.and_then(|snapshot| snapshot.vars_revision.clone()) {
        body.insert("expectedVarsRevision".into(), rev);
    }
}

/// POST deploy-source with the vars revision fence. A 409 fails closed
/// under `--yes` or a non-interactive stdin; on an interactive terminal it
/// refetches the worker detail, re-shows the diff, re-confirms, and retries
/// with the refreshed revision (bounded conflict rounds).
#[allow(clippy::too_many_arguments)]
pub async fn post_deploy_source(
    client: &crate::plane::PlaneClient,
    deploy_path: &str,
    worker_path: &str,
    worker: &str,
    mut body: Value,
    local_vars: &serde_json::Map<String, Value>,
    local_secret_keys: &[String],
    gate: VarsGate,
) -> Result<Value, String> {
    let mut conflict_rounds = 0usize;
    loop {
        let (status, raw, text) = client
            .request_raw(reqwest::Method::POST, deploy_path, Some(body.clone()), &[])
            .await?;
        if status == 409 {
            if gate.assume_yes || !gate.interactive {
                let detail = crate::plane::plane_error_str(status, &raw, &text);
                return Err(format!(
                    "worker '{}' vars changed concurrently while deploying (HTTP 409); review the vars diff and retry the deploy: {detail}",
                    sanitize_terminal_text(worker)
                ));
            }
            conflict_rounds += 1;
            if conflict_rounds > 2 {
                return Err(format!(
                    "worker '{}' vars kept changing concurrently (HTTP 409); review the vars diff and retry the deploy",
                    sanitize_terminal_text(worker)
                ));
            }
            let existing = client.get(worker_path).await?;
            let snapshot = parse_worker_detail(&existing)?;
            let diff = diff_from_json(&snapshot, local_vars, local_secret_keys, gate.keep_vars);
            let reconfirm = VarsGate {
                assume_yes: false,
                ..gate
            };
            show_and_gate_vars_diff(worker, &diff, reconfirm)?;
            match snapshot.vars_revision {
                Some(rev) => {
                    if let Some(obj) = body.as_object_mut() {
                        obj.insert("expectedVarsRevision".into(), rev);
                    }
                }
                None => {
                    if let Some(obj) = body.as_object_mut() {
                        obj.remove("expectedVarsRevision");
                    }
                }
            }
            continue;
        }
        if !(200..300).contains(&status) {
            return Err(crate::plane::plane_error_str(status, &raw, &text));
        }
        return Ok(raw.get("data").cloned().unwrap_or(raw));
    }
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

/// Repeated `--var KEY:VALUE` — non-secret vars only; values MAY
/// contain `:` (first colon splits). Secret values must never travel
/// argv — they come via `--secrets-file` or stdin.
pub fn collect_vars(args: &[String]) -> Result<std::collections::BTreeMap<String, String>, String> {
    let mut out = std::collections::BTreeMap::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--var" {
            let kv = args.get(i + 1).ok_or("--var requires KEY:VALUE")?;
            let Some((k, v)) = kv.split_once(':') else {
                return Err("--var requires KEY:VALUE".into());
            };
            if k.is_empty() {
                return Err("--var key must not be empty".into());
            }
            out.insert(k.to_string(), v.to_string());
            i += 2;
        } else {
            i += 1;
        }
    }
    Ok(out)
}

/// `--secrets-file <path>` (`-` = stdin), `.dev.vars` format —
/// `KEY=VALUE` lines, `#` comments. Secret VALUES are read from the
/// file/stream only and flow into the upload body or `put_secret`;
/// they never appear in errors, logs, or argv.
pub fn collect_secrets(
    args: &[String],
) -> Result<std::collections::BTreeMap<String, String>, String> {
    use std::io::Read as _;
    let Some(path) = crate::cli::args::arg(args, "--secrets-file") else {
        return Ok(std::collections::BTreeMap::new());
    };
    let text = if path == "-" {
        let mut s = String::new();
        std::io::stdin()
            .read_to_string(&mut s)
            .map_err(|e| format!("read secrets stdin: {e}"))?;
        s
    } else {
        std::fs::read_to_string(path).map_err(|e| format!("read secrets file: {e}"))?
    };
    crate::devvars::parse(&text).map_err(|e| e.to_string())
}

/// Minimal sync HTTP POST (JSON) for the remote mgmt API — mirrors
/// `unix_http`: bounded connect/rw timeouts, one request, one
/// response. `http://` only — remote deployments should reach the
/// listener over an SSH tunnel or TLS-terminating proxy.
pub fn http_post_json(
    base_url: &str,
    path: &str,
    token: &[u8],
    body: &[u8],
) -> Result<(u16, String), String> {
    use std::io::{Read, Write};
    let authority = base_url
        .strip_prefix("http://")
        .ok_or("deploy --url supports http:// only (use an SSH tunnel or TLS proxy for remote targets)")?
        .trim_end_matches('/');
    let authority = authority.split('/').next().unwrap_or("");
    if authority.is_empty() {
        return Err("--url must be http://host:port".into());
    }
    let sock_addr = std::net::ToSocketAddrs::to_socket_addrs(authority)
        .map_err(|e| format!("resolve {authority}: {e}"))?
        .next()
        .ok_or("url resolves to nothing")?;
    let mut stream =
        std::net::TcpStream::connect_timeout(&sock_addr, std::time::Duration::from_secs(10))
            .map_err(|e| format!("connect {authority}: {e}"))?;
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(60)))
        .and_then(|_| stream.set_write_timeout(Some(std::time::Duration::from_secs(60))))
        .map_err(|e| e.to_string())?;
    let head = format!(
        "POST {path} HTTP/1.1\r\nhost: {authority}\r\nauthorization: Bearer {}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        String::from_utf8_lossy(token),
        body.len()
    );
    stream
        .write_all(head.as_bytes())
        .and_then(|_| stream.write_all(body))
        .map_err(|e| format!("send: {e}"))?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&buf);
    let (head, body_out) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    Ok((status, body_out.to_string()))
}
