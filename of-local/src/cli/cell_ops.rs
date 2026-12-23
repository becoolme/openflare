//! Resource option parsing shared by the plane data commands, and the scoped cell-op request helpers.

use super::plane::wait_plane_op;

pub fn split_resource_option(token: &str) -> (&str, bool) {
    match token.split_once('=') {
        Some((name, _)) => (name, true),
        None => (token, false),
    }
}

/// Options end at the first `--`; after it every token is positional, even
/// when it is spelled like an option. Resource lookup helpers receive this
/// slice so a key named `--namespace` or `--bucket` cannot be mistaken for a
/// selector.
pub(crate) fn resource_option_args(args: &[String]) -> &[String] {
    match args.iter().position(|a| a == "--") {
        Some(index) => &args[..index],
        None => args,
    }
}

/// Fail closed on misspelled, duplicated, valueless, or irrelevant resource
/// options. The legacy positional scanner intentionally knows nothing about
/// individual resource commands; without this boundary a misspelled option or
/// an ignored write option used to be silently swallowed.
pub(crate) fn validate_resource_option_syntax(
    args: &[String],
    value_options: &[&str],
    bare_options: &[&str],
    label: &str,
) -> Result<(), String> {
    validate_resource_option_syntax_repeatable(args, value_options, bare_options, label, &[])
}

/// Strict resource option syntax with a small explicit allowlist for flags
/// whose repetition is part of the command contract (D1's repeated
/// `--migration name=path`). Repetition is not a generic escape hatch: every
/// occurrence is still syntax-checked, and all other duplicates fail closed.
pub(crate) fn validate_resource_option_syntax_repeatable(
    args: &[String],
    value_options: &[&str],
    bare_options: &[&str],
    label: &str,
    repeatable: &[&str],
) -> Result<(), String> {
    let mut seen = std::collections::BTreeSet::new();
    let mut end_of_options = false;
    for (index, token) in args.iter().enumerate() {
        if end_of_options {
            break;
        }
        if token == "--" {
            end_of_options = true;
            continue;
        }
        if !token.starts_with("--") {
            continue;
        }
        let (name, has_inline_value) = split_resource_option(token);
        // Destructive commands are confirmed once at dispatch; individual
        // resource parsers must not reject the confirmation flag.
        if name == "--yes" {
            continue;
        }
        if bare_options.contains(&name) {
            if has_inline_value {
                return Err(format!("{name} does not take a value"));
            }
        } else if value_options.contains(&name) {
            if !has_inline_value {
                match args.get(index + 1) {
                    None => return Err(format!("{name} requires a value")),
                    Some(next) if next == "--" || next.starts_with("--") => {
                        return Err(format!(
                            "{name} requires a value (use {name}=<value> for a value starting with '--')"
                        ));
                    }
                    _ => {}
                }
            }
        } else {
            return Err(format!("unknown {label} option '{name}'"));
        }
        if !repeatable.contains(&name) && !seen.insert(name.to_string()) {
            return Err(format!("duplicate {name}"));
        }
    }
    Ok(())
}

pub(crate) fn validate_resource_action_options(
    args: &[String],
    allowed: &[&str],
    usage: &str,
) -> Result<(), String> {
    let mut end_of_options = false;
    for token in args {
        if end_of_options {
            break;
        }
        if token == "--" {
            end_of_options = true;
            continue;
        }
        if !token.starts_with("--") {
            continue;
        }
        let (name, _) = split_resource_option(token);
        if matches!(name, "--profile" | "--json" | "--yes") || allowed.contains(&name) {
            continue;
        }
        return Err(format!("{name} is not valid for {usage}"));
    }
    Ok(())
}

/// Current default plane admin API JSON request cap (`MAX_JSON` in the
/// plane). Some cell-side budgets are intentionally larger, but requests
/// above this serialized size cannot cross the default ingress boundary.
pub(crate) const PLANE_JSON_BODY_MAX_BYTES: usize = 1024 * 1024;

/// The R2 object-op route deliberately reads up to 6 MiB because a 4 MiB
/// object inflates to about 5.6 MiB of base64 inside the op envelope.
pub(crate) const PLANE_R2_OP_JSON_BODY_MAX_BYTES: usize = 6 * 1024 * 1024;

pub(crate) fn scoped_cell_op_body(
    kind: &str,
    payload: serde_json::Value,
    max_bytes: usize,
    label: &str,
) -> Result<serde_json::Value, String> {
    let body = serde_json::json!({"kind": kind, "payload": payload});
    let body_len = serde_json::to_vec(&body)
        .map_err(|e| format!("serialize {label} {kind} op request: {e}"))?
        .len();
    if body_len > max_bytes {
        return Err(format!(
            "{label} {kind} op request is {body_len} bytes; plane JSON body limit is {max_bytes} bytes"
        ));
    }
    Ok(body)
}

/// Submit one resource-scoped op and use the plane's bounded unified op
/// lookup to wait for a terminal cell result. The op is asynchronous: a
/// timeout means the outcome is unknown, not that a write was rolled back,
/// so the error deliberately includes the op id and status.
pub(crate) async fn scoped_cell_op_with_options(
    client: &crate::plane::PlaneClient,
    cell: &str,
    scope_path: &str,
    kind: &str,
    payload: serde_json::Value,
    wait_ms: u64,
    label: &str,
    max_bytes: usize,
    idempotent_submit: bool,
) -> Result<serde_json::Value, String> {
    let body = scoped_cell_op_body(kind, payload, max_bytes, label)?;
    let path = format!("/api/v1/cells/{cell}/{scope_path}/ops");
    let submitted = if idempotent_submit {
        client.post_idempotent(&path, body).await?
    } else {
        client.post(&path, body).await?
    };
    let op_id = submitted
        .get("opId")
        .or_else(|| submitted.get("id"))
        .and_then(|v| v.as_str())
        .ok_or("plane response has no op id")?;
    wait_plane_op(client, cell, op_id, wait_ms, label, kind).await
}

pub(crate) async fn scoped_cell_op(
    client: &crate::plane::PlaneClient,
    cell: &str,
    scope_path: &str,
    kind: &str,
    payload: serde_json::Value,
    wait_ms: u64,
    label: &str,
) -> Result<serde_json::Value, String> {
    scoped_cell_op_with_options(
        client,
        cell,
        scope_path,
        kind,
        payload,
        wait_ms,
        label,
        PLANE_JSON_BODY_MAX_BYTES,
        false,
    )
    .await
}
