//! `of kv`: namespaces, keys and bulk operations.

use super::args::{arg, num_flag, positional};
use super::cell_ops::{
    resource_option_args, scoped_cell_op, validate_resource_action_options,
    validate_resource_option_syntax,
};
use super::output::print_json;
use super::plane::{cell_op_wait_ms, plane_context, resource_list};
use std::io::Read;

const KV_VALUE_OPTIONS: &[&str] = &[
    "--profile",
    "--namespace-id",
    "--namespace",
    "--prefix",
    "--cursor",
    "--limit",
    "--wait-ms",
    "--path",
    "--expiration",
    "--expiration-ttl",
    "--ttl",
    "--metadata",
];

const KV_BARE_OPTIONS: &[&str] = &["--json", "--yes"];

fn kv_option_args(args: &[String]) -> &[String] {
    resource_option_args(args)
}

fn validate_kv_option_syntax(args: &[String]) -> Result<(), String> {
    validate_resource_option_syntax(args, KV_VALUE_OPTIONS, KV_BARE_OPTIONS, "kv")
}

fn validate_kv_action_options(
    args: &[String],
    allowed: &[&str],
    usage: &str,
) -> Result<(), String> {
    validate_resource_action_options(args, allowed, usage)
}

fn validate_kv_namespace_title(title: &str) -> Result<(), String> {
    // The plane uses JavaScript/zod string length semantics: UTF-16 code
    // units, not UTF-8 bytes. Keep the client-side rejection exactly aligned
    // for non-ASCII titles instead of being accidentally stricter.
    let units = title.encode_utf16().count();
    if title.is_empty() || units > 63 {
        return Err("kv namespace title must be 1-63 characters".into());
    }
    Ok(())
}

fn validate_kv_namespace_id(id: &str) -> Result<(), String> {
    // OpenFlare resource ids match the plane's 26 lowercase alphanumeric
    // `resourceId` schema. Reject impossible ids before a network
    // round trip; titles belong in --namespace, never in --namespace-id.
    if id.len() == 26
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        Ok(())
    } else {
        Err("kv namespace id must be the server-minted 26-character lowercase id".into())
    }
}

pub async fn cmd_kv(args: &[String]) -> Result<(), String> {
    validate_kv_option_syntax(args)?;
    let pos = positional(args);
    if pos.first().is_some_and(|v| v == "key") {
        return cmd_kv_key(args, &pos).await;
    }
    if pos.first().is_some_and(|v| v == "bulk") {
        return cmd_kv_bulk(args, &pos).await;
    }
    if pos
        .first()
        .is_some_and(|v| v != "namespace" && v != "namespaces")
    {
        return Err("usage: of kv namespace list|create|delete [args] | of kv key list|get|put|delete [args] | of kv bulk put|delete [args]".into());
    }
    let action = pos.get(1).map(String::as_str).unwrap_or("");
    let arity_ok = match action {
        "list" | "ls" => pos.len() == 2,
        "create" | "delete" | "rm" => pos.len() == 3,
        _ => false,
    };
    if !arity_ok {
        return Err("usage: of kv namespace list|create <title>|delete <title|namespace-id> [--profile <name>] [--json]".into());
    }
    validate_kv_action_options(args, &[], "of kv namespace")?;
    let options = kv_option_args(args);
    let (client, cell, team) = plane_context(options).await?;
    let base = format!("/api/v1/cells/{cell}/kv/namespaces");
    match action {
        "list" | "ls" => print_json(&resource_list(&client, &format!("{base}?teamId={team}")).await?),
        "create" => {
            let title = pos.get(2).expect("arity checked");
            validate_kv_namespace_title(title)?;
            print_json(
                &client
                    .post(&base, serde_json::json!({"teamId": team, "title": title}))
                    .await?,
            );
        }
        "delete" | "rm" => {
            let wanted = pos.get(2).expect("arity checked");
            let list = resource_list(&client, &format!("{base}?teamId={team}")).await?;
            let id = crate::plane::resolve_named_resource(&list, "namespaces", "namespace_id", "title", wanted)?;
            print_json(&client.delete(&format!("{base}/{id}")).await?);
        }
        _ => return Err("usage: of kv namespace list|create|delete [args] | of kv key list|get|put|delete [args] | of kv bulk put|delete [args]".into()),
    }
    Ok(())
}

fn validate_kv_key(key: &str) -> Result<(), String> {
    if key.is_empty() || key == "." || key == ".." {
        return Err("kv key must be non-empty and not '.' or '..'".into());
    }
    if key.len() > 512 {
        return Err("kv key must be at most 512 bytes".into());
    }
    Ok(())
}

async fn kv_namespace_id(
    args: &[String],
    client: &crate::plane::PlaneClient,
    base: &str,
    team: &str,
) -> Result<String, String> {
    let by_id = arg(args, "--namespace-id");
    let by_name = arg(args, "--namespace");
    match (by_id, by_name) {
        (Some(_), Some(_)) => Err("use exactly one of --namespace-id or --namespace".into()),
        (None, None) => {
            Err("kv key commands require --namespace-id <id> or --namespace <title|id>".into())
        }
        (Some(id), None) => {
            validate_kv_namespace_id(id)?;
            Ok(id.to_string())
        }
        (None, Some(wanted)) => {
            if wanted.is_empty() {
                return Err("--namespace must be a non-empty title or id".into());
            }
            let list = resource_list(client, &format!("{base}?teamId={team}")).await?;
            crate::plane::resolve_named_resource(
                &list,
                "namespaces",
                "namespace_id",
                "title",
                wanted,
            )
        }
    }
}

async fn kv_cell_op(
    client: &crate::plane::PlaneClient,
    cell: &str,
    namespace_id: &str,
    kind: &str,
    payload: serde_json::Value,
    wait_ms: u64,
) -> Result<serde_json::Value, String> {
    let ns = crate::plane::id_segment(namespace_id)?;
    scoped_cell_op(
        client,
        cell,
        &format!("kv/namespaces/{ns}"),
        kind,
        payload,
        wait_ms,
        "kv",
    )
    .await
}

fn kv_put_value(args: &[String], pos: &[String]) -> Result<String, String> {
    let inline = pos.get(3);
    let path = arg(args, "--path");
    let value = match (inline, path) {
        (Some(_), Some(_)) => return Err("use either an inline value or --path, not both".into()),
        (Some(value), None) => value.clone(),
        (None, Some("-")) | (None, None) => {
            let mut value = String::new();
            std::io::stdin()
                .read_to_string(&mut value)
                .map_err(|e| format!("read kv value from stdin: {e}"))?;
            value
        }
        (None, Some(path)) => std::fs::read_to_string(path)
            .map_err(|e| format!("read kv value file '{path}': {e}"))?,
    };
    if value.len() > 1024 * 1024 {
        return Err("kv value must be at most 1 MiB for control-plane ops".into());
    }
    Ok(value)
}

fn kv_put_payload(args: &[String], key: &str, value: String) -> Result<serde_json::Value, String> {
    validate_kv_key(key)?;
    let expiration = num_flag::<u64>(args, "--expiration")?;
    let expiration_ttl_long = num_flag::<u64>(args, "--expiration-ttl")?;
    let expiration_ttl_wrangler = num_flag::<u64>(args, "--ttl")?;
    if expiration_ttl_long.is_some() && expiration_ttl_wrangler.is_some() {
        return Err("use only one of --expiration-ttl or --ttl".into());
    }
    let expiration_ttl = expiration_ttl_long.or(expiration_ttl_wrangler);
    if expiration.is_some() && expiration_ttl.is_some() {
        return Err("use either --expiration or --expiration-ttl/--ttl, not both".into());
    }
    if let Some(ttl) = expiration_ttl {
        if ttl < 60 {
            return Err("--expiration-ttl must be at least 60 seconds".into());
        }
    }
    if let Some(at) = expiration {
        let minimum = chrono::Utc::now().timestamp().max(0) as u64 + 60;
        if at < minimum {
            return Err("--expiration must be at least 60 seconds in the future".into());
        }
    }
    let mut payload = serde_json::json!({"key": key, "value": value});
    if let Some(at) = expiration {
        payload["expiration"] = serde_json::json!(at);
    }
    if let Some(ttl) = expiration_ttl {
        payload["expirationTtl"] = serde_json::json!(ttl);
    }
    if let Some(raw) = arg(args, "--metadata") {
        let metadata: serde_json::Value = serde_json::from_str(raw)
            .map_err(|e| format!("--metadata must be a JSON object: {e}"))?;
        if !metadata.is_object() {
            return Err("--metadata must be a JSON object".into());
        }
        if serde_json::to_vec(&metadata)
            .map_err(|e| e.to_string())?
            .len()
            > 1024
        {
            return Err("--metadata must be at most 1024 bytes when serialized".into());
        }
        payload["metadata"] = metadata;
    }
    Ok(payload)
}

fn validate_kv_key_arity(action: &str, len: usize) -> Result<(), String> {
    let ok = match action {
        "get" | "delete" | "rm" => len == 3,
        "put" => (3..=4).contains(&len),
        "list" | "ls" => len == 2,
        _ => false,
    };
    if ok {
        Ok(())
    } else {
        Err("usage: of kv key list|get|put|delete [args]".into())
    }
}

fn kv_bulk_input(pos: &[String]) -> Result<String, String> {
    if !(2..=3).contains(&pos.len()) {
        return Err("usage: of kv bulk put|delete [json-file|-] [namespace args]".into());
    }
    let raw = match pos.get(2).map(String::as_str) {
        None | Some("-") => {
            let mut raw = String::new();
            std::io::stdin()
                .read_to_string(&mut raw)
                .map_err(|e| format!("read kv bulk JSON from stdin: {e}"))?;
            raw
        }
        Some(path) => std::fs::read_to_string(path)
            .map_err(|e| format!("read kv bulk JSON file '{path}': {e}"))?,
    };
    if raw.is_empty() {
        return Err("kv bulk input must be a non-empty JSON array".into());
    }
    Ok(raw)
}

fn kv_bulk_json_array(raw: &str, action: &str) -> Result<Vec<serde_json::Value>, String> {
    let parsed: serde_json::Value = serde_json::from_str(raw)
        .map_err(|e| format!("kv bulk {action} input must be a JSON array: {e}"))?;
    let values = parsed
        .as_array()
        .ok_or_else(|| format!("kv bulk {action} input must be a JSON array"))?
        .clone();
    if values.is_empty() || values.len() > 1000 {
        return Err(format!("kv bulk {action} accepts 1-1000 entries"));
    }
    Ok(values)
}

fn validate_kv_entry_options(
    entry: &serde_json::Map<String, serde_json::Value>,
    index: usize,
) -> Result<(), String> {
    let expiration = entry.get("expiration");
    let ttl = entry.get("expirationTtl");
    if expiration.is_some() && ttl.is_some() {
        return Err(format!(
            "entries[{index}] uses both expiration and expirationTtl"
        ));
    }
    if let Some(v) = expiration {
        let at = v
            .as_u64()
            .ok_or_else(|| format!("entries[{index}].expiration must be an integer"))?;
        if at > 9_007_199_254_740_991 {
            return Err(format!(
                "entries[{index}].expiration must be a JSON safe integer"
            ));
        }
        let minimum = chrono::Utc::now().timestamp().max(0) as u64 + 60;
        if at < minimum {
            return Err(format!(
                "entries[{index}].expiration must be at least 60 seconds in the future"
            ));
        }
    }
    if let Some(v) = ttl {
        let ttl = v
            .as_u64()
            .ok_or_else(|| format!("entries[{index}].expirationTtl must be an integer"))?;
        if ttl > 9_007_199_254_740_991 {
            return Err(format!(
                "entries[{index}].expirationTtl must be a JSON safe integer"
            ));
        }
        if ttl < 60 {
            return Err(format!(
                "entries[{index}].expirationTtl must be at least 60 seconds"
            ));
        }
    }
    if let Some(metadata) = entry.get("metadata") {
        if !metadata.is_object() {
            return Err(format!("entries[{index}].metadata must be a JSON object"));
        }
        if serde_json::to_vec(metadata)
            .map_err(|e| e.to_string())?
            .len()
            > 1024
        {
            return Err(format!(
                "entries[{index}].metadata must be at most 1024 bytes"
            ));
        }
    }
    Ok(())
}

fn normalize_kv_bulk_put_entry(
    object: &serde_json::Map<String, serde_json::Value>,
    index: usize,
) -> Result<serde_json::Map<String, serde_json::Value>, String> {
    for key in object.keys() {
        if !matches!(
            key.as_str(),
            "key"
                | "value"
                | "expiration"
                | "expirationTtl"
                | "expiration_ttl"
                | "metadata"
                | "base64"
        ) {
            return Err(format!("entries[{index}] has unknown field '{key}'"));
        }
    }
    let mut normalized = object.clone();
    match normalized.remove("base64") {
        None => {}
        Some(serde_json::Value::Bool(false)) => {}
        Some(serde_json::Value::Bool(true)) => {
            return Err(format!(
                "entries[{index}].base64 is not supported: control-plane KV ops accept UTF-8 text values"
            ));
        }
        Some(_) => return Err(format!("entries[{index}].base64 must be a boolean")),
    }
    let snake_ttl = normalized.remove("expiration_ttl");
    if snake_ttl.is_some() && normalized.contains_key("expirationTtl") {
        return Err(format!(
            "entries[{index}] uses both expiration_ttl and expirationTtl"
        ));
    }
    if let Some(ttl) = snake_ttl {
        normalized.insert("expirationTtl".into(), ttl);
    }
    validate_kv_entry_options(&normalized, index)?;
    Ok(normalized)
}

fn kv_bulk_put_payload(raw: &str) -> Result<serde_json::Value, String> {
    let values = kv_bulk_json_array(raw, "put")?;
    let mut entries = Vec::with_capacity(values.len());
    let mut seen = std::collections::BTreeSet::new();
    let mut total = 0usize;
    for (index, value) in values.into_iter().enumerate() {
        let object = value
            .as_object()
            .ok_or_else(|| format!("entries[{index}] must be an object"))?;
        let normalized = normalize_kv_bulk_put_entry(object, index)?;
        let key = normalized
            .get("key")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("entries[{index}].key must be a string"))?;
        validate_kv_key(key).map_err(|e| format!("entries[{index}]: {e}"))?;
        if !seen.insert(key.to_string()) {
            return Err(format!("duplicate kv bulk key '{key}'"));
        }
        let value = normalized
            .get("value")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("entries[{index}].value must be a string"))?;
        if value.len() > 1024 * 1024 {
            return Err(format!("entries[{index}].value must be at most 1 MiB"));
        }
        total += value.len();
        if total > 8 * 1024 * 1024 {
            return Err("kv bulk put aggregate values must be at most 8 MiB".into());
        }
        entries.push(serde_json::Value::Object(normalized));
    }
    Ok(serde_json::json!({"entries": entries}))
}

fn kv_bulk_delete_payload(raw: &str) -> Result<serde_json::Value, String> {
    let values = kv_bulk_json_array(raw, "delete")?;
    let mut keys = Vec::with_capacity(values.len());
    let mut seen = std::collections::BTreeSet::new();
    for (index, value) in values.into_iter().enumerate() {
        let key = if let Some(key) = value.as_str() {
            key
        } else if let Some(object) = value.as_object() {
            if object.len() != 1 || (object.contains_key("key") == object.contains_key("name")) {
                return Err(format!(
                    "entries[{index}] object may only contain key or name"
                ));
            }
            object
                .get("key")
                .or_else(|| object.get("name"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| format!("entries[{index}].key must be a string"))?
        } else {
            return Err(format!(
                "entries[{index}] must be a key string or object with key or name"
            ));
        };
        validate_kv_key(key).map_err(|e| format!("entries[{index}]: {e}"))?;
        if !seen.insert(key.to_string()) {
            return Err(format!("duplicate kv bulk key '{key}'"));
        }
        keys.push(serde_json::json!(key));
    }
    Ok(serde_json::json!({"keys": keys}))
}

async fn cmd_kv_bulk(args: &[String], pos: &[String]) -> Result<(), String> {
    let action = pos.get(1).map(String::as_str).unwrap_or("");
    if !matches!(action, "put" | "delete" | "rm") {
        return Err("usage: of kv bulk put|delete [json-file|-] [namespace args]".into());
    }
    validate_kv_action_options(
        args,
        &["--namespace-id", "--namespace", "--wait-ms"],
        "of kv bulk",
    )?;
    let raw = kv_bulk_input(pos)?;
    let payload = if action == "put" {
        kv_bulk_put_payload(&raw)?
    } else {
        kv_bulk_delete_payload(&raw)?
    };
    let options = kv_option_args(args);
    let (client, cell, team) = plane_context(options).await?;
    let base = format!("/api/v1/cells/{cell}/kv/namespaces");
    let namespace_id = kv_namespace_id(options, &client, &base, &team).await?;
    let wait_ms = cell_op_wait_ms(options)?;
    let kind = if action == "put" {
        "KV_BULK_PUT"
    } else {
        "KV_BULK_DELETE"
    };
    print_json(&kv_cell_op(&client, &cell, &namespace_id, kind, payload, wait_ms).await?);
    Ok(())
}

async fn cmd_kv_key(args: &[String], pos: &[String]) -> Result<(), String> {
    let action = pos.get(1).map(String::as_str).unwrap_or("");
    validate_kv_key_arity(action, pos.len())?;
    let allowed: &[&str] = match action {
        "list" | "ls" => &[
            "--namespace-id",
            "--namespace",
            "--prefix",
            "--cursor",
            "--limit",
            "--wait-ms",
        ],
        "get" | "delete" | "rm" => &["--namespace-id", "--namespace", "--wait-ms"],
        "put" => &[
            "--namespace-id",
            "--namespace",
            "--path",
            "--expiration",
            "--expiration-ttl",
            "--ttl",
            "--metadata",
            "--wait-ms",
        ],
        _ => return Err("usage: of kv key list|get|put|delete [args]".into()),
    };
    validate_kv_action_options(args, allowed, "of kv key")?;
    let options = kv_option_args(args);
    let (client, cell, team) = plane_context(options).await?;
    let base = format!("/api/v1/cells/{cell}/kv/namespaces");
    let namespace_id = kv_namespace_id(options, &client, &base, &team).await?;
    let wait_ms = cell_op_wait_ms(options)?;
    match action {
        "get" => {
            let key = pos.get(2).expect("len checked");
            validate_kv_key(key)?;
            print_json(
                &kv_cell_op(
                    &client,
                    &cell,
                    &namespace_id,
                    "KV_GET",
                    serde_json::json!({"key": key}),
                    wait_ms,
                )
                .await?,
            );
        }
        "put" => {
            let key = pos.get(2).expect("len checked");
            let value = kv_put_value(options, pos)?;
            let payload = kv_put_payload(options, key, value)?;
            print_json(
                &kv_cell_op(&client, &cell, &namespace_id, "KV_PUT", payload, wait_ms).await?,
            );
        }
        "delete" | "rm" => {
            let key = pos.get(2).expect("len checked");
            validate_kv_key(key)?;
            print_json(
                &kv_cell_op(
                    &client,
                    &cell,
                    &namespace_id,
                    "KV_DELETE",
                    serde_json::json!({"key": key}),
                    wait_ms,
                )
                .await?,
            );
        }
        "list" | "ls" => {
            let mut payload = serde_json::json!({});
            if let Some(prefix) = arg(options, "--prefix") {
                if prefix.len() > 512 {
                    return Err("--prefix must be at most 512 bytes".into());
                }
                payload["prefix"] = serde_json::json!(prefix);
            }
            if let Some(cursor) = arg(options, "--cursor") {
                if cursor.len() > 512 {
                    return Err("--cursor must be at most 512 bytes".into());
                }
                payload["cursor"] = serde_json::json!(cursor);
            }
            if let Some(limit) = num_flag::<u16>(options, "--limit")? {
                if limit == 0 || limit > 1000 {
                    return Err("--limit must be 1-1000".into());
                }
                payload["limit"] = serde_json::json!(limit);
            }
            print_json(
                &kv_cell_op(&client, &cell, &namespace_id, "KV_LIST", payload, wait_ms).await?,
            );
        }
        _ => return Err("usage: of kv key list|get|put|delete [args]".into()),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::args::argv;

    #[test]
    fn kv_option_syntax_is_strict() {
        let unknown = validate_kv_option_syntax(&argv(&["key", "get", "k", "--namespaec-id", "x"]))
            .unwrap_err();
        assert!(unknown.contains("unknown kv option"), "{unknown}");
        let missing =
            validate_kv_option_syntax(&argv(&["key", "get", "k", "--namespace"])).unwrap_err();
        assert!(missing.contains("requires a value"), "{missing}");
        let duplicate = validate_kv_option_syntax(&argv(&[
            "key",
            "get",
            "k",
            "--namespace",
            "one",
            "--namespace=two",
        ]))
        .unwrap_err();
        assert!(duplicate.contains("duplicate --namespace"), "{duplicate}");
        let irrelevant = validate_kv_action_options(
            &argv(&[
                "key",
                "get",
                "k",
                "--namespace",
                "cache",
                "--expiration",
                "9999999999",
            ]),
            &["--namespace-id", "--namespace", "--wait-ms"],
            "of kv key",
        )
        .unwrap_err();
        assert!(
            irrelevant.contains("--expiration is not valid"),
            "{irrelevant}"
        );
    }

    #[test]
    fn kv_namespace_shapes_match_plane_contract() {
        validate_kv_namespace_title(&"e".repeat(63)).unwrap();
        // 63 non-ASCII BMP characters are 63 UTF-16 units even though they
        // are 126 UTF-8 bytes; zod's max(63) accepts them.
        validate_kv_namespace_title(&"\u{e9}".repeat(63)).unwrap();
        assert!(validate_kv_namespace_title(&"e".repeat(64)).is_err());
        validate_kv_namespace_id("aaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap();
        assert!(validate_kv_namespace_id("cache").is_err());
        assert!(validate_kv_namespace_id("AAAAAAAAAAAAAAAAAAAAAAAAAA").is_err());
    }

    #[test]
    fn kv_put_accepts_wrangler_ttl_alias_and_rejects_conflicts() {
        let payload = kv_put_payload(&argv(&["--ttl", "60"]), "k", "v".into()).unwrap();
        assert_eq!(payload["expirationTtl"], 60);
        let conflict = kv_put_payload(
            &argv(&["--ttl", "60", "--expiration-ttl", "120"]),
            "k",
            "v".into(),
        )
        .unwrap_err();
        assert!(conflict.contains("only one"), "{conflict}");
    }

    #[test]
    fn kv_bulk_accepts_wrangler_field_names_and_stays_text_only() {
        let payload =
            kv_bulk_put_payload(r#"[{"key":"a","value":"v","expiration_ttl":60,"base64":false}]"#)
                .unwrap();
        let entry = &payload["entries"][0];
        assert_eq!(entry["expirationTtl"], 60);
        assert!(entry.get("expiration_ttl").is_none());
        assert!(entry.get("base64").is_none());

        let conflict = kv_bulk_put_payload(
            r#"[{"key":"a","value":"v","expiration_ttl":60,"expirationTtl":120}]"#,
        )
        .unwrap_err();
        assert!(
            conflict.contains("both expiration_ttl and expirationTtl"),
            "{conflict}"
        );
        let binary =
            kv_bulk_put_payload(r#"[{"key":"a","value":"AA==","base64":true}]"#).unwrap_err();
        assert!(binary.contains("not supported"), "{binary}");

        let delete = kv_bulk_delete_payload(r#"["a",{"name":"b"}]"#).unwrap();
        assert_eq!(delete["keys"], serde_json::json!(["a", "b"]));
    }
}
