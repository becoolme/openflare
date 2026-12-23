//! `of r2`: buckets and objects.

use super::args::{arg, num_flag, positional};
use super::cell_ops::{
    resource_option_args, scoped_cell_op_with_options, validate_resource_action_options,
    validate_resource_option_syntax, PLANE_R2_OP_JSON_BODY_MAX_BYTES,
};
use super::output::{json_mode, print_json};
use super::plane::{cell_op_wait_ms, plane_context, resource_list, wait_plane_op};
use std::io::Read;
use std::path::Path;

async fn r2_cell_op(
    client: &crate::plane::PlaneClient,
    cell: &str,
    bucket: &str,
    kind: &str,
    payload: serde_json::Value,
    wait_ms: u64,
) -> Result<serde_json::Value, String> {
    let bucket = crate::plane::id_segment(bucket)?;
    scoped_cell_op_with_options(
        client,
        cell,
        &format!("r2/buckets/{bucket}"),
        kind,
        payload,
        wait_ms,
        "r2",
        PLANE_R2_OP_JSON_BODY_MAX_BYTES,
        kind == "R2_PUT",
    )
    .await
}

const R2_VALUE_OPTIONS: &[&str] = &[
    "--profile",
    "--bucket",
    "--prefix",
    "--cursor",
    "--limit",
    "--delimiter",
    "--output",
    "--file",
    "--content-type",
    "--metadata",
    "--wait-ms",
];

const R2_BARE_OPTIONS: &[&str] = &["--json", "--yes", "--pipe"];

fn r2_option_args(args: &[String]) -> &[String] {
    resource_option_args(args)
}

fn validate_r2_option_syntax(args: &[String]) -> Result<(), String> {
    validate_resource_option_syntax(args, R2_VALUE_OPTIONS, R2_BARE_OPTIONS, "r2")
}

fn valid_r2_bucket_name(value: &str) -> Result<(), String> {
    crate::plane::valid_plane_id("r2 bucket name", value)?;
    if value.len() < 3 {
        return Err("r2 bucket name must be at least 3 characters".into());
    }
    Ok(())
}

pub async fn cmd_r2(args: &[String]) -> Result<(), String> {
    validate_r2_option_syntax(args)?;
    let pos = positional(args);
    if pos.first().is_some_and(|v| v == "object") {
        return cmd_r2_object(args, &pos).await;
    }
    if pos.first().is_some_and(|v| v != "bucket" && v != "buckets") {
        return Err("usage: of r2 bucket list|create|delete [args] | of r2 object list|head|get|put|delete [args]".into());
    }
    let action = pos.get(1).map(String::as_str).unwrap_or("");
    let arity_ok = match action {
        "list" | "ls" => pos.len() == 2,
        "create" | "delete" | "rm" => pos.len() == 3,
        _ => false,
    };
    if !arity_ok {
        return Err(
            "usage: of r2 bucket list|create <name>|delete <name> [--profile <name>] [--json]"
                .into(),
        );
    }
    let allowed: &[&str] = if matches!(action, "delete" | "rm") {
        &["--wait-ms"]
    } else {
        &[]
    };
    validate_resource_action_options(args, allowed, "of r2 bucket")?;
    let options = r2_option_args(args);
    let (client, cell, team) = plane_context(options).await?;
    let base = format!("/api/v1/cells/{cell}/r2/buckets");
    match action {
        "list" | "ls" => {
            print_json(&resource_list(&client, &format!("{base}?teamId={team}")).await?)
        }
        "create" => {
            let name = pos.get(2).expect("arity checked");
            valid_r2_bucket_name(name)?;
            print_json(
                &client
                    .post(
                        &base,
                        serde_json::json!({"teamId": team, "bucketName": name}),
                    )
                    .await?,
            );
        }
        "delete" | "rm" => {
            let name = pos.get(2).expect("arity checked");
            valid_r2_bucket_name(name)?;
            let segment = crate::plane::id_segment(name)?;
            let submitted = client.delete(&format!("{base}/{segment}")).await?;
            if let Some(op_id) = submitted.get("opId").and_then(|v| v.as_str()) {
                // Proxy-backed buckets detach asynchronously. The catalog row
                // disappears only after the cell reports that no multipart
                // upload is still using the remote mapping, so wait and print
                // the terminal result instead of implying synchronous deletion.
                let wait_ms = cell_op_wait_ms(options)?;
                print_json(
                    &wait_plane_op(&client, &cell, op_id, wait_ms, "r2", "R2_PROXY_DETACH").await?,
                );
            } else {
                print_json(&submitted);
            }
        }
        _ => unreachable!("r2 bucket arity validation rejects unknown actions"),
    }
    Ok(())
}

fn validate_r2_key(key: &str) -> Result<(), String> {
    if key.is_empty() || key.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("r2 object key must be non-empty and contain no control bytes".into());
    }
    if key.len() > 1024 {
        return Err("r2 object key must be at most 1024 bytes".into());
    }
    if key
        .split('/')
        .any(|segment| segment == "." || segment == "..")
    {
        return Err("r2 object key must not contain '.' or '..' path segments".into());
    }
    Ok(())
}

fn validate_r2_object_arity(action: &str, len: usize) -> Result<(), String> {
    let ok = match action {
        "list" | "ls" => len == 2,
        "head" | "get" => len == 3,
        "put" => (3..=4).contains(&len),
        "delete" | "rm" => len >= 3,
        _ => false,
    };
    if ok {
        Ok(())
    } else {
        Err("usage: of r2 object list|head|get|put|delete [args]".into())
    }
}

fn r2_bucket_arg(args: &[String]) -> Result<String, String> {
    let bucket = arg(args, "--bucket")
        .ok_or("r2 object commands require --bucket <name> or an object path <bucket>/<key>")?;
    valid_r2_bucket_name(bucket)?;
    Ok(bucket.to_string())
}

fn r2_object_target(args: &[String], pos: &[String]) -> Result<(String, Vec<String>), String> {
    if let Some(bucket) = arg(args, "--bucket") {
        valid_r2_bucket_name(bucket)?;
        return Ok((bucket.to_string(), pos[2..].to_vec()));
    }
    let object_path = pos
        .get(2)
        .ok_or("usage: of r2 object list|head|get|put|delete [args]")?;
    let Some((bucket, first_key)) = object_path.split_once('/') else {
        return Err(
            "r2 object commands require --bucket <name> or an object path <bucket>/<key>".into(),
        );
    };
    valid_r2_bucket_name(bucket)?;
    let mut keys = Vec::with_capacity(pos.len().saturating_sub(2));
    keys.push(first_key.to_string());
    keys.extend(pos[3..].iter().cloned());
    Ok((bucket.to_string(), keys))
}

fn bare_option(args: &[String], name: &str) -> bool {
    args.iter().any(|token| token == name)
}

fn r2_put_body(args: &[String], pos: &[String]) -> Result<Vec<u8>, String> {
    let inline = pos.get(3);
    let file = arg(args, "--file");
    let pipe = bare_option(args, "--pipe");
    let input_count =
        usize::from(inline.is_some()) + usize::from(file.is_some()) + usize::from(pipe);
    if input_count > 1 {
        return Err("use only one of an inline body, --file, or --pipe".into());
    }
    let body = match (inline, file) {
        (Some(body), None) if !pipe => body.as_bytes().to_vec(),
        (None, Some("-")) | (None, None) => {
            // `--pipe` is the explicit wrangler spelling of this same stdin
            // mode; keeping stdin as the default preserves the original `of`
            // contract and makes `--file -` unambiguous.
            let mut body = Vec::new();
            std::io::stdin()
                .read_to_end(&mut body)
                .map_err(|e| format!("read r2 object body from stdin: {e}"))?;
            body
        }
        (None, Some(path)) if !pipe => {
            std::fs::read(path).map_err(|e| format!("read r2 object file '{path}': {e}"))?
        }
        _ => unreachable!("conflicting r2 put inputs rejected above"),
    };
    if body.len() > 4 * 1024 * 1024 {
        return Err("r2 object body must be at most 4 MiB for control-plane ops".into());
    }
    Ok(body)
}

fn r2_put_payload(args: &[String], key: &str, body: Vec<u8>) -> Result<serde_json::Value, String> {
    validate_r2_key(key)?;
    use base64::Engine;
    let mut payload = serde_json::json!({
        "key": key,
        "bodyBase64": base64::engine::general_purpose::STANDARD.encode(body),
    });
    if let Some(content_type) = arg(args, "--content-type") {
        if content_type.is_empty()
            || content_type.len() > 256
            || content_type.bytes().any(|b| b < 0x20)
        {
            return Err("--content-type must be 1-256 bytes and contain no control bytes".into());
        }
        payload["contentType"] = serde_json::json!(content_type);
    }
    if let Some(raw) = arg(args, "--metadata") {
        let metadata: serde_json::Value = serde_json::from_str(raw)
            .map_err(|e| format!("--metadata must be a JSON object of string values: {e}"))?;
        let object = metadata
            .as_object()
            .ok_or("--metadata must be a JSON object of string values")?;
        if object.values().any(|v| !v.is_string()) {
            return Err("--metadata values must be strings".into());
        }
        if serde_json::to_vec(&metadata)
            .map_err(|e| e.to_string())?
            .len()
            > 4096
        {
            return Err("--metadata must be at most 4096 bytes when serialized".into());
        }
        payload["customMetadata"] = metadata;
    }
    Ok(payload)
}

fn r2_get_output(args: &[String]) -> Result<Option<String>, String> {
    let output = arg(args, "--output");
    let file = arg(args, "--file");
    let pipe = bare_option(args, "--pipe");
    let selected = usize::from(output.is_some()) + usize::from(file.is_some()) + usize::from(pipe);
    if selected > 1 {
        return Err("use only one of --output, --file, or --pipe for r2 object get".into());
    }
    if pipe {
        return Ok(Some("-".into()));
    }
    Ok(output.or(file).map(str::to_string))
}

fn print_r2_get_result(result: &serde_json::Value, output: Option<&str>) -> Result<(), String> {
    let Some(output) = output else {
        print_json(result);
        return Ok(());
    };
    if result.get("found").and_then(|v| v.as_bool()) != Some(true) {
        print_json(result);
        return Ok(());
    }
    let encoded = result
        .get("bodyBase64")
        .and_then(|v| v.as_str())
        .ok_or("plane R2_GET result has no bodyBase64")?;
    use base64::Engine;
    let body = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|e| format!("decode plane R2_GET bodyBase64: {e}"))?;
    if output == "-" {
        use std::io::Write;
        let mut stdout = std::io::stdout().lock();
        stdout
            .write_all(&body)
            .and_then(|()| stdout.flush())
            .map_err(|e| format!("write r2 object body to stdout: {e}"))?;
        return Ok(());
    }
    let path = Path::new(output);
    of_securefs::atomic_write(path, &body, 0o600)
        .map_err(|e| format!("write r2 object output '{output}': {e}"))?;
    let mut sanitized = result.clone();
    if let Some(object) = sanitized.as_object_mut() {
        object.remove("body");
        object.remove("bodyBase64");
        object.insert("output".into(), serde_json::json!(output));
        object.insert("bytesWritten".into(), serde_json::json!(body.len()));
    }
    print_json(&sanitized);
    Ok(())
}

async fn cmd_r2_object(args: &[String], pos: &[String]) -> Result<(), String> {
    let action = pos.get(1).map(String::as_str).unwrap_or("");
    validate_r2_object_arity(action, pos.len())?;
    let list_action = matches!(action, "list" | "ls");
    let allowed: &[&str] = match action {
        "list" | "ls" => &[
            "--bucket",
            "--prefix",
            "--cursor",
            "--limit",
            "--delimiter",
            "--wait-ms",
        ],
        "head" => &["--bucket", "--wait-ms"],
        "get" => &["--bucket", "--output", "--file", "--pipe", "--wait-ms"],
        "put" => &[
            "--bucket",
            "--file",
            "--pipe",
            "--content-type",
            "--metadata",
            "--wait-ms",
        ],
        "delete" | "rm" => &["--bucket", "--wait-ms"],
        _ => return Err("usage: of r2 object list|head|get|put|delete [args]".into()),
    };
    let usage_action = if list_action { "list" } else { action };
    validate_resource_action_options(args, allowed, &format!("of r2 object {usage_action}"))?;
    let options = r2_option_args(args);
    let (bucket, operands) = if list_action {
        (r2_bucket_arg(options)?, Vec::new())
    } else {
        r2_object_target(options, pos)?
    };
    let output = if action == "get" {
        r2_get_output(options)?
    } else {
        None
    };
    if output.as_deref() == Some("-") && json_mode(options) {
        return Err(
            "--json cannot be combined with raw object output (--output -, --file -, or --pipe)"
                .into(),
        );
    }
    let (client, cell, _team) = plane_context(options).await?;
    let wait_ms = cell_op_wait_ms(options)?;
    match action {
        "list" | "ls" => {
            let mut payload = serde_json::json!({});
            if let Some(prefix) = arg(options, "--prefix") {
                if prefix.len() > 1024 || prefix.bytes().any(|b| b == 0) {
                    return Err("--prefix must be at most 1024 bytes and contain no NUL".into());
                }
                payload["prefix"] = serde_json::json!(prefix);
            }
            if let Some(cursor) = arg(options, "--cursor") {
                if cursor.len() > 1024 || cursor.bytes().any(|b| b == 0) {
                    return Err("--cursor must be at most 1024 bytes and contain no NUL".into());
                }
                payload["cursor"] = serde_json::json!(cursor);
            }
            if let Some(delimiter) = arg(options, "--delimiter") {
                if delimiter.is_empty() || delimiter.len() > 16 || delimiter.bytes().any(|b| b == 0)
                {
                    return Err("--delimiter must be 1-16 bytes and contain no NUL".into());
                }
                payload["delimiter"] = serde_json::json!(delimiter);
            }
            if let Some(limit) = num_flag::<u16>(options, "--limit")? {
                if limit == 0 || limit > 1000 {
                    return Err("--limit must be 1-1000".into());
                }
                payload["limit"] = serde_json::json!(limit);
            }
            print_json(&r2_cell_op(&client, &cell, &bucket, "R2_LIST", payload, wait_ms).await?);
        }
        "head" | "get" => {
            let key = operands.first().expect("head/get target checked");
            validate_r2_key(key)?;
            let kind = if action == "head" {
                "R2_HEAD"
            } else {
                "R2_GET"
            };
            let result = r2_cell_op(
                &client,
                &cell,
                &bucket,
                kind,
                serde_json::json!({"key": key}),
                wait_ms,
            )
            .await?;
            if action == "get" {
                print_r2_get_result(&result, output.as_deref())?;
            } else {
                print_json(&result);
            }
        }
        "put" => {
            let key = operands.first().expect("put target checked");
            let body = r2_put_body(options, pos)?;
            let payload = r2_put_payload(options, key, body)?;
            print_json(&r2_cell_op(&client, &cell, &bucket, "R2_PUT", payload, wait_ms).await?);
        }
        "delete" | "rm" => {
            if operands.len() > 1000 {
                return Err("r2 object delete accepts at most 1000 keys".into());
            }
            let mut seen = std::collections::BTreeSet::new();
            for key in &operands {
                validate_r2_key(key)?;
                if !seen.insert(key) {
                    return Err(format!("duplicate r2 object key '{key}'"));
                }
            }
            print_json(
                &r2_cell_op(
                    &client,
                    &cell,
                    &bucket,
                    "R2_DELETE",
                    serde_json::json!({"keys": operands}),
                    wait_ms,
                )
                .await?,
            );
        }
        _ => unreachable!("r2 object arity validation rejects unknown actions"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::args::argv;
    use crate::cli::cell_ops::{scoped_cell_op_body, PLANE_JSON_BODY_MAX_BYTES};

    #[test]
    fn r2_option_syntax_is_strict_and_action_aware() {
        let unknown =
            validate_r2_option_syntax(&argv(&["object", "get", "k", "--buckt", "x"])).unwrap_err();
        assert!(unknown.contains("unknown r2 option"), "{unknown}");
        let missing =
            validate_r2_option_syntax(&argv(&["object", "get", "k", "--bucket"])).unwrap_err();
        assert!(missing.contains("--bucket requires a value"), "{missing}");
        let duplicate = validate_r2_option_syntax(&argv(&[
            "object",
            "get",
            "k",
            "--bucket",
            "one",
            "--bucket=two",
        ]))
        .unwrap_err();
        assert!(duplicate.contains("duplicate --bucket"), "{duplicate}");
        let bare_value =
            validate_r2_option_syntax(&argv(&["object", "put", "k", "--pipe=true"])).unwrap_err();
        assert!(bare_value.contains("does not take a value"), "{bare_value}");
        let irrelevant = validate_resource_action_options(
            &argv(&[
                "object",
                "get",
                "k",
                "--bucket",
                "media",
                "--content-type",
                "text/plain",
            ]),
            &["--bucket", "--output", "--file", "--pipe", "--wait-ms"],
            "of r2 object get",
        )
        .unwrap_err();
        assert!(
            irrelevant.contains("--content-type is not valid"),
            "{irrelevant}"
        );
    }

    #[test]
    fn r2_object_target_supports_wrangler_object_path_and_end_of_options() {
        let args = argv(&["object", "get", "media/dir/file.bin"]);
        let pos = positional(&args);
        let (bucket, operands) = r2_object_target(r2_option_args(&args), &pos).unwrap();
        assert_eq!(bucket, "media");
        assert_eq!(operands, vec!["dir/file.bin"]);

        let args = argv(&["object", "get", "--bucket", "media", "--", "--dash-key"]);
        let pos = positional(&args);
        assert_eq!(pos, vec!["object", "get", "--dash-key"]);
        let (bucket, operands) = r2_object_target(r2_option_args(&args), &pos).unwrap();
        assert_eq!(bucket, "media");
        assert_eq!(operands, vec!["--dash-key"]);

        let args = argv(&["object", "get", "key-without-slash"]);
        let pos = positional(&args);
        let err = r2_object_target(r2_option_args(&args), &pos).unwrap_err();
        assert!(err.contains("require --bucket"), "{err}");
    }

    #[test]
    fn r2_put_payload_is_byte_exact_and_validates_metadata() {
        use base64::Engine;
        let bytes = [0, 1, 2, 0xff, 0xfe, b'z'];
        let payload = r2_put_payload(
            &argv(&[
                "--content-type",
                "application/octet-stream",
                "--metadata",
                "{\"a\":\"b\"}",
            ]),
            "bin.dat",
            bytes.to_vec(),
        )
        .unwrap();
        let encoded = payload["bodyBase64"].as_str().unwrap();
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .unwrap(),
            bytes
        );
        assert_eq!(payload["contentType"], "application/octet-stream");
        assert_eq!(payload["customMetadata"]["a"], "b");

        let bad =
            r2_put_payload(&argv(&["--metadata", "{\"n\":1}"]), "bin.dat", vec![]).unwrap_err();
        assert!(bad.contains("values must be strings"), "{bad}");
        let bad_type =
            r2_put_payload(&argv(&["--content-type", "bad\ntype"]), "bin.dat", vec![]).unwrap_err();
        assert!(bad_type.contains("--content-type"), "{bad_type}");
    }

    #[test]
    fn r2_input_and_output_mode_conflicts_are_explicit() {
        let pos = argv(&["object", "put", "key", "inline"]);
        let err = r2_put_body(&argv(&["--file", "x", "--pipe"]), &pos).unwrap_err();
        assert!(err.contains("use only one"), "{err}");
        let err = r2_get_output(&argv(&["--output", "x", "--pipe"])).unwrap_err();
        assert!(err.contains("use only one"), "{err}");
        assert_eq!(r2_get_output(&argv(&["--pipe"])).unwrap(), Some("-".into()));
        assert_eq!(
            r2_get_output(&argv(&["--file", "out.bin"])).unwrap(),
            Some("out.bin".into())
        );
    }

    #[test]
    fn r2_max_inline_object_crosses_the_route_specific_json_budget() {
        let body = vec![0xa5; 4 * 1024 * 1024];
        let payload = r2_put_payload(&argv(&[]), "large.bin", body).unwrap();
        let encoded_len = payload["bodyBase64"].as_str().unwrap().len();
        assert!(encoded_len > PLANE_JSON_BODY_MAX_BYTES);
        let body =
            scoped_cell_op_body("R2_PUT", payload, PLANE_R2_OP_JSON_BODY_MAX_BYTES, "r2").unwrap();
        let serialized = serde_json::to_vec(&body).unwrap().len();
        assert!(serialized < PLANE_R2_OP_JSON_BODY_MAX_BYTES);
    }
}
