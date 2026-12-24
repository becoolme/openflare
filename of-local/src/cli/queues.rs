//! `of queues`: queue management and message operations, on the plane or over local HTTP.

use super::args::{arg, num_flag, positional};
use super::cell_ops::{
    resource_option_args, validate_resource_action_options, validate_resource_option_syntax,
    PLANE_JSON_BODY_MAX_BYTES,
};
use super::d1::{read_bounded_file_utf8, read_bounded_stdin_utf8, utf16_units};
use super::output::print_json;
use super::plane::{cell_op_wait_ms, plane_context, resource_list, wait_plane_op};
use std::path::Path;

async fn queue_resource_id(
    client: &crate::plane::PlaneClient,
    base: &str,
    team: &str,
    wanted: &str,
) -> Result<String, String> {
    let list = resource_list(client, &format!("{base}?teamId={team}")).await?;
    crate::plane::resolve_named_resource(&list, "queues", "queue_id", "name", wanted)
}

const QUEUE_VALUE_OPTIONS: &[&str] = &[
    "--profile",
    "--wait-ms",
    "--delivery-delay-seconds",
    "--delivery-delay-secs",
    "--file",
    "--content-type",
    "--delay-secs",
    "--max-retries",
    "--message-retries",
    "--dead-letter-queue",
    "--batch-size",
    "--visibility-timeout-ms",
];

const QUEUE_BARE_OPTIONS: &[&str] = &["--json", "--yes"];

const QUEUE_MESSAGE_MAX_BYTES: usize = 128_000;

const QUEUE_MAX_DELAY_SECS: u32 = 86_400;

const QUEUE_MAX_BATCH_SIZE: u32 = 100;

const QUEUE_MAX_VISIBILITY_TIMEOUT_MS: u64 = 43_200_000;

const QUEUE_MAX_RETRIES: u32 = 100;

fn queue_option_args(args: &[String]) -> &[String] {
    resource_option_args(args)
}

fn validate_queue_option_syntax(args: &[String]) -> Result<(), String> {
    validate_resource_option_syntax(args, QUEUE_VALUE_OPTIONS, QUEUE_BARE_OPTIONS, "queues")
}

fn validate_queue_action_arity(pos: &[String], action: &str) -> Result<(), String> {
    let ok = match action {
        "list" | "ls" => pos.len() == 1,
        "create" | "delete" | "rm" | "update" | "stats" | "pull" | "ack" => pos.len() == 2,
        "send" => (2..=3).contains(&pos.len()),
        "consumer" => {
            pos.len() == 4
                && pos.get(1).is_some_and(|v| v == "http")
                && pos.get(2).is_some_and(|v| v == "add" || v == "remove")
        }
        _ => false,
    };
    if ok {
        Ok(())
    } else {
        Err("usage: of queues list|create <name>|delete <name|queue-id>|update <name|queue-id>|send <name|queue-id> [body]|stats <name|queue-id>|consumer http add|remove <name|queue-id>|pull <name|queue-id>|ack <name|queue-id> [args]".into())
    }
}

fn validate_queue_action_options(
    args: &[String],
    pos: &[String],
    action: &str,
) -> Result<(), String> {
    let usage = "usage: of queues list|create|delete|update|send|stats|consumer http add|remove|pull|ack [args]";
    let allowed: &[&str] = match action {
        "list" | "ls" | "stats" => &[],
        "create" | "update" => &["--delivery-delay-seconds", "--delivery-delay-secs"],
        "delete" | "rm" => &["--wait-ms"],
        "send" => &["--file", "--content-type", "--delay-secs", "--wait-ms"],
        "pull" => &["--batch-size", "--visibility-timeout-ms", "--wait-ms"],
        "ack" => &["--file", "--wait-ms"],
        "consumer" => match pos.get(2).map(String::as_str) {
            Some("add") => &[
                "--max-retries",
                "--message-retries",
                "--dead-letter-queue",
                "--wait-ms",
            ],
            Some("remove") => &["--wait-ms"],
            _ => return Err(usage.into()),
        },
        _ => return Err(usage.into()),
    };
    validate_resource_action_options(args, allowed, usage)
}

fn queue_delivery_delay(args: &[String]) -> Result<Option<u32>, String> {
    let plane = num_flag::<u32>(args, "--delivery-delay-seconds")?;
    let wrangler = num_flag::<u32>(args, "--delivery-delay-secs")?;
    if plane.is_some() && wrangler.is_some() {
        return Err(
            "use either --delivery-delay-seconds or --delivery-delay-secs, not both".into(),
        );
    }
    let delay = plane.or(wrangler);
    if delay.is_some_and(|value| value > QUEUE_MAX_DELAY_SECS) {
        return Err("delivery delay must be 0-86400 seconds".into());
    }
    Ok(delay)
}

fn queue_send_body(args: &[String], pos: &[String]) -> Result<String, String> {
    let inline = pos.get(2);
    let file = arg(args, "--file");
    let body = match (inline, file) {
        (Some(_), Some(_)) => return Err("use either an inline body or --file, not both".into()),
        (Some(body), None) => body.clone(),
        (None, Some("-")) | (None, None) => {
            read_bounded_stdin_utf8(QUEUE_MESSAGE_MAX_BYTES, "queue message from stdin")?
        }
        (None, Some(path)) => read_bounded_file_utf8(
            Path::new(path),
            QUEUE_MESSAGE_MAX_BYTES,
            "queue message file",
        )?,
    };
    // The plane schema's larger JSON-string limit is not the end-to-end
    // constraint: of-sql enforces the Cloudflare decimal 128000-byte single
    // message cap after UTF-8 encoding. Bytes are therefore the honest CLI
    // boundary; UTF-16 code units can never exceed UTF-8 bytes for a string.
    if body.is_empty() || body.len() > QUEUE_MESSAGE_MAX_BYTES {
        return Err("queue message body must be UTF-8 text of 1-128000 bytes".into());
    }
    Ok(body)
}

fn queue_send_parts(args: &[String], pos: &[String]) -> Result<(String, String, u32), String> {
    let body = queue_send_body(args, pos)?;
    let content_type = arg(args, "--content-type").unwrap_or("text");
    if !matches!(content_type, "text" | "json" | "bytes") {
        return Err("--content-type must be text, json, or bytes".into());
    }
    if content_type == "json" {
        serde_json::from_str::<serde_json::Value>(&body)
            .map_err(|e| format!("queue message body is not valid JSON: {e}"))?;
    }
    let delay = num_flag::<u32>(args, "--delay-secs")?.unwrap_or(0);
    if delay > QUEUE_MAX_DELAY_SECS {
        return Err("--delay-secs must be 0-86400".into());
    }
    Ok((body, content_type.to_string(), delay))
}

fn validate_queue_receipt(
    entry: &serde_json::Value,
    kind: &str,
    index: usize,
) -> Result<(), String> {
    let object = entry
        .as_object()
        .ok_or_else(|| format!("queues ack {kind}[{index}] must be an object"))?;
    for key in object.keys() {
        let valid = key == "lease_id" || (kind == "retries" && key == "delay_seconds");
        if !valid {
            return Err(format!(
                "queues ack {kind}[{index}] has unknown field '{key}'"
            ));
        }
    }
    let lease = object
        .get("lease_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("queues ack {kind}[{index}].lease_id must be a string"))?;
    if lease.is_empty() || utf16_units(lease) > 512 {
        return Err(format!(
            "queues ack {kind}[{index}].lease_id must be 1-512 UTF-16 code units"
        ));
    }
    if kind == "retries" {
        if let Some(delay) = object.get("delay_seconds") {
            let valid = delay
                .as_u64()
                .is_some_and(|value| value <= QUEUE_MAX_DELAY_SECS as u64);
            if !valid {
                return Err(format!(
                    "queues ack retries[{index}].delay_seconds must be an integer 0-86400"
                ));
            }
        }
    }
    Ok(())
}

fn normalize_queue_ack_payload(value: serde_json::Value) -> Result<serde_json::Value, String> {
    let object = value
        .as_object()
        .ok_or("queues acknowledgements must be a JSON object")?;
    for key in object.keys() {
        if key != "acks" && key != "retries" {
            return Err(format!(
                "queues acknowledgements have unknown field '{key}'"
            ));
        }
    }
    let normalized = serde_json::json!({
        "acks": object.get("acks").cloned().unwrap_or_else(|| serde_json::json!([])),
        "retries": object.get("retries").cloned().unwrap_or_else(|| serde_json::json!([])),
    });
    for kind in ["acks", "retries"] {
        let entries = normalized
            .get(kind)
            .and_then(|v| v.as_array())
            .ok_or_else(|| format!("queues acknowledgements.{kind} must be an array"))?;
        if entries.len() > 100 {
            return Err(format!(
                "queues acknowledgements.{kind} accepts at most 100 receipts"
            ));
        }
        for (index, entry) in entries.iter().enumerate() {
            validate_queue_receipt(entry, kind, index)?;
        }
    }
    // serde_json objects are maps; reassign through normalized so missing
    // arrays become explicit, matching the plane schema's defaulted wire body.
    Ok(normalized)
}

fn queue_ack_payload(args: &[String]) -> Result<serde_json::Value, String> {
    let file = arg(args, "--file").ok_or("queues ack requires --file <json|->")?;
    let raw = if file == "-" {
        read_bounded_stdin_utf8(
            PLANE_JSON_BODY_MAX_BYTES,
            "queue acknowledgements JSON from stdin",
        )?
    } else {
        read_bounded_file_utf8(
            Path::new(file),
            PLANE_JSON_BODY_MAX_BYTES,
            "queue acknowledgements JSON file",
        )?
    };
    let parsed: serde_json::Value =
        serde_json::from_str(&raw).map_err(|error| format!("acknowledgements JSON: {error}"))?;
    normalize_queue_ack_payload(parsed)
}

fn queue_op_submit_error(action: &str, err: String, idempotent: bool) -> String {
    if err.contains("plane request failed") || err.contains("read plane response") {
        let retry_note = if idempotent {
            "bounded idempotent retries were already exhausted; inspect the plane op ledger before changing the desired state"
        } else {
            "this CLI does not retry that submission automatically (send can duplicate messages and pull can lease additional messages)"
        };
        format!(
            "queues {action} submission transport failed; outcome is unknown because the plane may have accepted the op before the failure; {retry_note}. Details: {err}"
        )
    } else {
        err
    }
}

async fn submit_queue_op(
    client: &crate::plane::PlaneClient,
    path: &str,
    body: serde_json::Value,
    action: &str,
    idempotent: bool,
) -> Result<serde_json::Value, String> {
    let submitted = if idempotent {
        client.post_idempotent(path, body).await
    } else {
        client.post(path, body).await
    };
    submitted.map_err(|err| queue_op_submit_error(action, err, idempotent))
}

async fn wait_submitted_queue_op(
    client: &crate::plane::PlaneClient,
    cell: &str,
    submitted: &serde_json::Value,
    wait_ms: u64,
    kind: &str,
) -> Result<serde_json::Value, String> {
    let op_id = submitted
        .get("opId")
        .or_else(|| submitted.get("id"))
        .and_then(|v| v.as_str())
        .ok_or("plane response has no op id")?;
    wait_plane_op(client, cell, op_id, wait_ms, "queues", kind).await
}

async fn cmd_queue_data(args: &[String], pos: &[String]) -> Result<(), String> {
    let action = pos.first().map(String::as_str).unwrap_or("");
    validate_queue_action_arity(pos, action)?;
    let options = queue_option_args(args);
    validate_queue_action_options(options, pos, action)?;
    let (client, cell, team) = plane_context(options).await?;
    let base = format!("/api/v1/cells/{cell}/queues");
    let wanted = pos.get(1).expect("arity checked");
    let queue_id = queue_resource_id(&client, &base, &team, wanted).await?;
    let queue_seg = crate::plane::id_segment(&queue_id)?;
    match action {
        "update" => {
            let delay = queue_delivery_delay(options)?
                .ok_or("queues update requires --delivery-delay-seconds <n>")?;
            print_json(
                &client
                    .patch(
                        &format!("{base}/{queue_seg}"),
                        serde_json::json!({"deliveryDelaySeconds": delay}),
                    )
                    .await?,
            );
        }
        "send" => {
            let (body, content_type, delay) = queue_send_parts(options, pos)?;
            let wait_ms = cell_op_wait_ms(options)?;
            let submitted = submit_queue_op(
                &client,
                &format!("{base}/{queue_seg}/messages"),
                serde_json::json!({
                    "messages": [{
                        "body": body,
                        "contentType": content_type,
                        "delaySecs": delay,
                    }]
                }),
                "send",
                false,
            )
            .await?;
            print_json(
                &wait_submitted_queue_op(&client, &cell, &submitted, wait_ms, "QUEUE_SEND").await?,
            );
        }
        "stats" => {
            print_json(&client.get(&format!("{base}/{queue_seg}/stats")).await?);
        }
        _ => unreachable!("queue arity validation rejects unknown actions"),
    }
    Ok(())
}

pub async fn cmd_queues(args: &[String]) -> Result<(), String> {
    validate_queue_option_syntax(args)?;
    let pos = positional(args);
    let action = pos.first().map(String::as_str).unwrap_or("");
    if matches!(action, "consumer" | "pull" | "ack") {
        return cmd_queue_http(args, &pos).await;
    }
    if matches!(action, "update" | "send" | "stats") {
        return cmd_queue_data(args, &pos).await;
    }
    validate_queue_action_arity(&pos, action)?;
    let options = queue_option_args(args);
    validate_queue_action_options(options, &pos, action)?;
    let (client, cell, team) = plane_context(options).await?;
    let base = format!("/api/v1/cells/{cell}/queues");
    match action {
        "list" | "ls" => {
            print_json(&resource_list(&client, &format!("{base}?teamId={team}")).await?)
        }
        "create" => {
            let name = pos.get(1).expect("arity checked");
            crate::plane::valid_plane_id("queue name", name)?;
            let mut body = serde_json::json!({"teamId": team, "name": name});
            if let Some(delay) = queue_delivery_delay(options)? {
                body["deliveryDelaySeconds"] = serde_json::json!(delay);
            }
            print_json(&client.post(&base, body).await?);
        }
        "delete" | "rm" => {
            let wanted = pos.get(1).expect("arity checked");
            let list = resource_list(&client, &format!("{base}?teamId={team}")).await?;
            let id =
                crate::plane::resolve_named_resource(&list, "queues", "queue_id", "name", wanted)?;
            let segment = crate::plane::id_segment(&id)?;
            let submitted = client.delete(&format!("{base}/{segment}")).await?;
            if let Some(op_id) = submitted.get("opId").and_then(|v| v.as_str()) {
                let wait_ms = cell_op_wait_ms(options)?;
                print_json(&wait_plane_op(&client, &cell, op_id, wait_ms, "queues", "DROP").await?);
            } else {
                print_json(&submitted);
            }
        }
        _ => unreachable!("queue arity validation rejects unknown actions"),
    }
    Ok(())
}

async fn cmd_queue_http(args: &[String], pos: &[String]) -> Result<(), String> {
    let action = pos.first().map(String::as_str).unwrap_or("");
    validate_queue_action_arity(pos, action)?;
    let options = queue_option_args(args);
    validate_queue_action_options(options, pos, action)?;
    let queue_pos = if action == "consumer" { 3 } else { 1 };
    let (endpoint, body, kind, idempotent) = match action {
        "consumer" => {
            let enabled = pos.get(2).expect("arity checked") == "add";
            let plane_retries = num_flag::<u32>(options, "--max-retries")?;
            let wrangler_retries = num_flag::<u32>(options, "--message-retries")?;
            if plane_retries.is_some() && wrangler_retries.is_some() {
                return Err("use either --max-retries or --message-retries, not both".into());
            }
            let max_retries = plane_retries.or(wrangler_retries).unwrap_or(3);
            if max_retries > QUEUE_MAX_RETRIES {
                return Err("--max-retries/--message-retries must be 0-100".into());
            }
            let dead_letter_queue = arg(options, "--dead-letter-queue");
            if let Some(name) = dead_letter_queue {
                crate::plane::valid_plane_id("dead-letter queue name", name)?;
            }
            (
                "consumer/http",
                serde_json::json!({
                    "enabled": enabled,
                    "max_retries": max_retries,
                    "dead_letter_queue": dead_letter_queue,
                }),
                "QUEUE_HTTP_CONFIG",
                // HTTP consumer configuration is desired-state assignment:
                // replaying the same body converges to the same catalog/cell
                // state, including the on-conflict DLQ catalog row.
                true,
            )
        }
        "pull" => {
            let batch_size = num_flag::<u32>(options, "--batch-size")?.unwrap_or(5);
            if batch_size == 0 || batch_size > QUEUE_MAX_BATCH_SIZE {
                return Err("--batch-size must be 1-100".into());
            }
            let visibility_timeout_ms =
                num_flag::<u64>(options, "--visibility-timeout-ms")?.unwrap_or(30_000);
            if visibility_timeout_ms == 0 || visibility_timeout_ms > QUEUE_MAX_VISIBILITY_TIMEOUT_MS
            {
                return Err("--visibility-timeout-ms must be 1-43200000".into());
            }
            (
                "messages/pull",
                serde_json::json!({
                    "batch_size": batch_size,
                    "visibility_timeout_ms": visibility_timeout_ms,
                }),
                "QUEUE_PULL",
                false,
            )
        }
        "ack" => (
            "messages/ack",
            queue_ack_payload(options)?,
            "QUEUE_ACK",
            false,
        ),
        _ => unreachable!("queue arity validation rejects unknown HTTP actions"),
    };
    let (client, cell, team) = plane_context(options).await?;
    let base = format!("/api/v1/cells/{cell}/queues");
    let id = queue_resource_id(
        &client,
        &base,
        &team,
        pos.get(queue_pos).expect("arity checked"),
    )
    .await?;
    let segment = crate::plane::id_segment(&id)?;
    let submitted = submit_queue_op(
        &client,
        &format!("{base}/{segment}/{endpoint}"),
        body,
        kind,
        idempotent,
    )
    .await?;
    print_json(
        &wait_submitted_queue_op(&client, &cell, &submitted, cell_op_wait_ms(options)?, kind)
            .await?,
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::args::argv;

    #[test]
    fn queue_option_syntax_action_matrix_and_end_of_options_are_strict() {
        let duplicate = validate_queue_option_syntax(&argv(&[
            "send",
            "q",
            "body",
            "--content-type",
            "text",
            "--content-type=json",
        ]))
        .unwrap_err();
        assert!(
            duplicate.contains("duplicate --content-type"),
            "{duplicate}"
        );
        let unknown =
            validate_queue_option_syntax(&argv(&["pull", "q", "--batch-siz", "2"])).unwrap_err();
        assert!(unknown.contains("unknown queues option"), "{unknown}");
        let irrelevant = validate_queue_action_options(
            &argv(&["stats", "q", "--wait-ms", "1"]),
            &positional(&argv(&["stats", "q", "--wait-ms", "1"])),
            "stats",
        )
        .unwrap_err();
        assert!(
            irrelevant.contains("--wait-ms is not valid"),
            "{irrelevant}"
        );
        let dashed = argv(&["send", "--", "cli-queue", "--dash-body"]);
        assert!(validate_queue_option_syntax(&dashed).is_ok());
        assert_eq!(
            positional(&dashed),
            vec!["send", "cli-queue", "--dash-body"]
        );
        assert!(arg(queue_option_args(&dashed), "--content-type").is_none());
    }

    #[test]
    fn queue_send_uses_runtime_utf8_byte_boundary() {
        let exact = "x".repeat(QUEUE_MESSAGE_MAX_BYTES);
        let ok = queue_send_parts(
            &argv(&["send", "q", &exact, "--content-type", "text"]),
            &positional(&argv(&["send", "q", &exact, "--content-type", "text"])),
        );
        assert!(ok.is_ok(), "{ok:?}");
        let oversized = "x".repeat(QUEUE_MESSAGE_MAX_BYTES + 1);
        let err = queue_send_parts(
            &argv(&["send", "q", &oversized]),
            &positional(&argv(&["send", "q", &oversized])),
        )
        .unwrap_err();
        assert!(err.contains("1-128000 bytes"), "{err}");
        // A non-ASCII string is constrained by encoded UTF-8 bytes, not by
        // character count or the plane schema's larger UTF-16-unit cap.
        let unicode = "\u{1f600}".repeat(32_001);
        assert!(queue_send_parts(
            &argv(&["send", "q", &unicode]),
            &positional(&argv(&["send", "q", &unicode])),
        )
        .is_err());
        let json = queue_send_parts(
            &argv(&["send", "q", "{broken", "--content-type", "json"]),
            &positional(&argv(&["send", "q", "{broken", "--content-type", "json"])),
        )
        .unwrap_err();
        assert!(json.contains("not valid JSON"), "{json}");
    }

    #[test]
    fn queue_delivery_delay_aliases_are_mutually_exclusive_and_bounded() {
        let one =
            queue_delivery_delay(&argv(&["create", "q", "--delivery-delay-secs", "7"])).unwrap();
        assert_eq!(one, Some(7));
        let other =
            queue_delivery_delay(&argv(&["create", "q", "--delivery-delay-seconds", "8"])).unwrap();
        assert_eq!(other, Some(8));
        assert!(queue_delivery_delay(&argv(&[
            "create",
            "q",
            "--delivery-delay-secs",
            "7",
            "--delivery-delay-seconds",
            "7",
        ]))
        .unwrap_err()
        .contains("not both"));
        assert!(
            queue_delivery_delay(&argv(&["create", "q", "--delivery-delay-secs", "86401"]))
                .unwrap_err()
                .contains("0-86400")
        );
    }

    #[test]
    fn queue_ack_payload_shape_is_strict_and_defaults_are_explicit() {
        let normalized = normalize_queue_ack_payload(serde_json::json!({
            "acks": [{"lease_id": "lease-1"}],
            "retries": [{"lease_id": "lease-2", "delay_seconds": 7}],
        }))
        .unwrap();
        assert_eq!(normalized["acks"][0]["lease_id"], "lease-1");
        assert_eq!(normalized["retries"][0]["delay_seconds"], 7);
        let defaulted = normalize_queue_ack_payload(serde_json::json!({})).unwrap();
        assert_eq!(defaulted, serde_json::json!({"acks": [], "retries": []}));
        for (value, needle) in [
            (
                serde_json::json!({"acks": [{"lease_id": "x", "delay_seconds": 1}]}),
                "unknown field",
            ),
            (
                serde_json::json!({"retries": [{"lease_id": "x", "delay_seconds": 86401}]}),
                "0-86400",
            ),
            (serde_json::json!({"acks": [{"lease_id": ""}]}), "1-512"),
            (serde_json::json!({"extra": true}), "unknown field"),
        ] {
            let err = normalize_queue_ack_payload(value).unwrap_err();
            assert!(err.contains(needle), "{err}");
        }
    }

    #[test]
    fn queue_submission_errors_distinguish_transport_from_typed_plane_errors() {
        let transport = queue_op_submit_error(
            "send",
            "plane request failed: connection reset".to_string(),
            false,
        );
        assert!(transport.contains("outcome is unknown"), "{transport}");
        assert!(transport.contains("does not retry"), "{transport}");
        let retried = queue_op_submit_error(
            "QUEUE_HTTP_CONFIG",
            "plane request failed after 3 idempotent POST attempts (submission outcome unknown): timeout".to_string(),
            true,
        );
        assert!(
            retried.contains("retries were already exhausted"),
            "{retried}"
        );
        let typed = queue_op_submit_error(
            "send",
            "plane API HTTP 400 [E2E]: Invalid request".to_string(),
            false,
        );
        assert_eq!(typed, "plane API HTTP 400 [E2E]: Invalid request");
    }
}
