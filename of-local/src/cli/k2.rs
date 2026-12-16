//! `of k2` command implementation.

use super::args::{arg, num_flag, positional};
use super::output::print_json;
use super::plane::{cell_op_wait_ms, plane_context, resource_list, wait_plane_op};

struct K2StreamRef {
    id: String,
    name: Option<String>,
}

fn row_string<'a>(row: &'a serde_json::Value, snake: &str, camel: &str) -> Option<&'a str> {
    row.get(snake)
        .or_else(|| row.get(camel))
        .and_then(|v| v.as_str())
}

async fn k2_stream_ref(
    client: &crate::plane::PlaneClient,
    base: &str,
    team: &str,
    wanted: &str,
) -> Result<K2StreamRef, String> {
    let list = resource_list(client, &format!("{base}?teamId={team}")).await?;
    let id = crate::plane::resolve_named_resource(&list, "streams", "stream_id", "name", wanted)?;
    let name = list
        .get("streams")
        .and_then(|v| v.as_array())
        .and_then(|rows| {
            rows.iter()
                .find(|row| row_string(row, "stream_id", "streamId") == Some(id.as_str()))
        })
        .and_then(|row| row.get("name"))
        .and_then(|v| v.as_str())
        .map(str::to_string);
    Ok(K2StreamRef { id, name })
}

#[derive(Clone, Copy)]
struct K2ResultContext<'a> {
    action: &'a str,
    batch_id: Option<&'a str>,
    stream_name: Option<&'a str>,
    retention_seconds: Option<u64>,
}

impl<'a> K2ResultContext<'a> {
    fn new(action: &'a str) -> Self {
        Self {
            action,
            batch_id: None,
            stream_name: None,
            retention_seconds: None,
        }
    }

    fn batch(mut self, batch_id: &'a str) -> Self {
        self.batch_id = Some(batch_id);
        self
    }

    fn configure(mut self, stream_name: Option<&'a str>, retention_seconds: u64) -> Self {
        self.stream_name = stream_name;
        self.retention_seconds = Some(retention_seconds);
        self
    }
}

/// Wait out a 202 cell-op acceptance when the plane did not finish inline.
/// Only the completed cell result is normalized; an inline plane response is
/// already the documented response shape. The operation is never resubmitted:
/// normalization works from the DONE result plus the action inputs the plane
/// itself uses when constructing that documented shape.
async fn k2_finish(
    client: &crate::plane::PlaneClient,
    cell: &str,
    args: &[String],
    submitted: serde_json::Value,
    context: K2ResultContext<'_>,
) -> Result<serde_json::Value, String> {
    let (value, completed_async) =
        if let Some(op_id) = submitted.get("opId").and_then(|v| v.as_str()) {
            let wait_ms = cell_op_wait_ms(args)?;
            (
                wait_plane_op(client, cell, op_id, wait_ms, "k2", "K2_OP").await?,
                true,
            )
        } else {
            (submitted, false)
        };
    if value.get("success") == Some(&serde_json::json!(false)) {
        return Err(k2_backend_error(&value));
    }
    if !completed_async {
        return Ok(value);
    }
    normalize_completed_k2_result(&value, context)
}

fn k2_error_status(code: &str) -> u16 {
    match code {
        "OF_K2_INVALID" => 400,
        "OF_K2_NOT_FOUND" => 404,
        "OF_K2_CONFLICT" => 422,
        "OF_K2_SLOTS_FULL" => 429,
        "OF_K2_LEASE_LOST" => 409,
        "OF_K2_TOO_LARGE" => 413,
        "OF_K2_DROPPED" => 410,
        "OF_UNAVAILABLE" | "OF_FENCED" => 503,
        _ => 502,
    }
}

fn k2_plane_error(status: u16, code: &str, message: &str) -> String {
    let body = serde_json::json!({"error": {"code": code, "message": message}});
    crate::plane::plane_error_str(status, &body, "")
}

fn k2_backend_error(value: &serde_json::Value) -> String {
    let message = value
        .get("error")
        .and_then(|v| v.as_str())
        .unwrap_or("K2 backend error");
    let code = value
        .get("code")
        .and_then(|v| v.as_str())
        .unwrap_or("OF_K2_BACKEND_ERROR");
    k2_plane_error(k2_error_status(code), code, message)
}

fn number_or_null(value: Option<&serde_json::Value>) -> serde_json::Value {
    match value {
        Some(serde_json::Value::Number(n)) => serde_json::Value::Number(n.clone()),
        _ => serde_json::Value::Null,
    }
}

fn string_or_null(value: Option<&serde_json::Value>) -> serde_json::Value {
    value
        .and_then(|v| v.as_str())
        .map(serde_json::Value::from)
        .unwrap_or(serde_json::Value::Null)
}

fn number_or_zero(value: Option<&serde_json::Value>) -> serde_json::Value {
    match value {
        Some(serde_json::Value::Number(n)) => serde_json::Value::Number(n.clone()),
        _ => serde_json::json!(0),
    }
}

/// Translate one cell consume batch to the plane's synchronous wire shape:
/// record content crosses the cell-op channel as hex and leaves the plane as
/// base64. Missing or malformed fields take the plane translation's defaults
/// instead of passing through as a different shape.
fn translate_k2_batch(batch: Option<&serde_json::Value>) -> serde_json::Value {
    let empty = serde_json::json!({});
    let batch = batch.unwrap_or(&empty);
    let records = batch
        .get("records")
        .and_then(|r| r.as_array())
        .map(|rows| {
            rows.iter()
                .map(|row| {
                    let content = row.get("content").and_then(|c| c.as_str()).unwrap_or("");
                    let lowercase_hex = content
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
                    let content = if lowercase_hex {
                        let even_len = content.len() - (content.len() % 2);
                        hex_decode(&content[..even_len])
                            .map(|bytes| base64_encode(&bytes))
                            .unwrap_or_else(|_| content.to_string())
                    } else {
                        content.to_string()
                    };
                    let headers = match row.get("headers") {
                        Some(
                            headers @ (serde_json::Value::Object(_) | serde_json::Value::Array(_)),
                        ) => headers.clone(),
                        _ => serde_json::json!({}),
                    };
                    serde_json::json!({
                        "seq": number_or_zero(row.get("seq")),
                        "timestampMs": number_or_zero(row.get("timestampMs")),
                        "content": content,
                        "headers": headers,
                    })
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    serde_json::json!({
        "batchId": string_or_null(batch.get("batchId")),
        "leasedUntilMs": number_or_null(batch.get("leasedUntilMs")),
        "records": records,
    })
}

/// Rebuild the response the plane would have returned inline from one
/// completed cell operation. Some operations carry their result in the cell
/// envelope (consume, subscribe, extend, config); ack/nack/configure are
/// reconstructed from the validated request inputs exactly as the plane does.
fn normalize_completed_k2_result(
    value: &serde_json::Value,
    context: K2ResultContext<'_>,
) -> Result<serde_json::Value, String> {
    let empty = serde_json::Map::new();
    let obj = value.as_object().unwrap_or(&empty);
    match context.action {
        "consume" => Ok(translate_k2_batch(obj.get("batch"))),
        "ack" | "nack" => {
            let batch_id = context
                .batch_id
                .ok_or("internal error: k2 batch normalization missing batch id")?;
            let flag = if context.action == "ack" {
                "acked"
            } else {
                "released"
            };
            Ok(serde_json::json!({"batchId": batch_id, flag: true}))
        }
        "configure" => {
            let name = context
                .stream_name
                .ok_or("plane k2 stream row has no name")?;
            let retention_seconds = context
                .retention_seconds
                .ok_or("internal error: k2 configure normalization missing retention")?;
            Ok(serde_json::json!({
                "config": {"name": name, "retentionSeconds": retention_seconds}
            }))
        }
        "unsubscribe" => {
            if obj.get("deleted") == Some(&serde_json::json!(true)) {
                Ok(serde_json::json!({"deleted": true}))
            } else {
                Err(k2_plane_error(
                    404,
                    "OF_K2_SUBSCRIPTION_NOT_FOUND",
                    "K2 subscription not found",
                ))
            }
        }
        "subscribe" => Ok(serde_json::json!({
            "subscription": obj.get("subscription").cloned().unwrap_or(serde_json::Value::Null)
        })),
        "subscriptions" => Ok(serde_json::json!({
            "subscriptions": obj
                .get("subscriptions")
                .filter(|v| !v.is_null())
                .cloned()
                .unwrap_or_else(|| serde_json::json!([]))
        })),
        "extend" => Ok(serde_json::json!({
            "leasedUntilMs": obj
                .get("leasedUntilMs")
                .cloned()
                .unwrap_or(serde_json::Value::Null)
        })),
        "config" => Ok(serde_json::json!({
            "config": obj.get("config").cloned().unwrap_or(serde_json::Value::Null)
        })),
        _ => {
            let mut out = obj.clone();
            out.remove("success");
            Ok(serde_json::Value::Object(out))
        }
    }
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid hex".into());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = (bytes[i] as char).to_digit(16).ok_or("invalid hex")? as u8;
        let lo = (bytes[i + 1] as char).to_digit(16).ok_or("invalid hex")? as u8;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

const USAGE: &str = "usage: of k2 list|create <stream>|get <name|stream-id>|delete <name|stream-id> \
|subscribe <stream> <name> [--start-at earliest|latest]|subscriptions <stream> \
|unsubscribe <stream> <subscription-id>|consume <stream> <subscription-id> --worker <id> [--max-records <n>] \
|ack|nack <stream> <subscription-id> <batch-id> [--worker <id>] \
|extend <stream> <subscription-id> <batch-id> --worker <id> \
|config <stream>|configure <stream> --retention-seconds <n> \
[--wait-ms <n>] [--profile <name>]";

pub async fn cmd_k2(args: &[String]) -> Result<(), String> {
    let pos = positional(args);
    let action = pos.first().map(String::as_str).unwrap_or("");
    let arity_ok = match action {
        "list" | "ls" => pos.len() == 1,
        "create" | "get" | "delete" | "rm" | "subscriptions" | "config" | "configure" => {
            pos.len() == 2
        }
        "subscribe" | "unsubscribe" | "consume" => pos.len() == 3,
        "ack" | "nack" | "extend" => pos.len() == 4,
        _ => false,
    };
    if !arity_ok {
        return Err(USAGE.into());
    }
    let (client, cell, team) = plane_context(args).await?;
    let base = format!("/api/v1/cells/{cell}/k2/streams");
    match action {
        "list" | "ls" => {
            print_json(&resource_list(&client, &format!("{base}?teamId={team}")).await?)
        }
        "create" => {
            let name = pos.get(1).expect("arity checked");
            if !crate::plane::valid_plane_k2_stream_name(name) {
                return Err("K2 stream name must match [A-Za-z0-9_-]{1,256}".into());
            }
            print_json(
                &client
                    .post(&base, serde_json::json!({"teamId": team, "name": name}))
                    .await?,
            );
        }
        "get" => {
            let wanted = pos.get(1).expect("arity checked");
            let stream = k2_stream_ref(&client, &base, &team, wanted).await?;
            let segment = crate::plane::id_segment(&stream.id)?;
            print_json(&client.get(&format!("{base}/{segment}")).await?);
        }
        "delete" | "rm" => {
            let wanted = pos.get(1).expect("arity checked");
            let stream = k2_stream_ref(&client, &base, &team, wanted).await?;
            let segment = crate::plane::id_segment(&stream.id)?;
            let submitted = client.delete(&format!("{base}/{segment}")).await?;
            if let Some(op_id) = submitted.get("opId").and_then(|v| v.as_str()) {
                let wait_ms = cell_op_wait_ms(args)?;
                print_json(&wait_plane_op(&client, &cell, op_id, wait_ms, "k2", "DROP").await?);
            } else {
                print_json(&submitted);
            }
        }
        "subscribe" => {
            let stream =
                k2_stream_ref(&client, &base, &team, pos.get(1).expect("arity checked")).await?;
            let segment = crate::plane::id_segment(&stream.id)?;
            let name = pos.get(2).expect("arity checked");
            let start_at = arg(args, "--start-at").unwrap_or("earliest");
            if start_at != "earliest" && start_at != "latest" {
                return Err("--start-at must be earliest or latest".into());
            }
            let wait_ms = cell_op_wait_ms(args)?;
            let submitted = client
                .post(
                    &format!("{base}/{segment}/subscriptions?waitMs={wait_ms}"),
                    serde_json::json!({"name": name, "startAt": start_at}),
                )
                .await?;
            print_json(
                &k2_finish(
                    &client,
                    &cell,
                    args,
                    submitted,
                    K2ResultContext::new(action),
                )
                .await?,
            );
        }
        "subscriptions" => {
            let stream =
                k2_stream_ref(&client, &base, &team, pos.get(1).expect("arity checked")).await?;
            let segment = crate::plane::id_segment(&stream.id)?;
            let wait_ms = cell_op_wait_ms(args)?;
            let submitted = client
                .get(&format!("{base}/{segment}/subscriptions?waitMs={wait_ms}"))
                .await?;
            print_json(
                &k2_finish(
                    &client,
                    &cell,
                    args,
                    submitted,
                    K2ResultContext::new(action),
                )
                .await?,
            );
        }
        "unsubscribe" => {
            let stream =
                k2_stream_ref(&client, &base, &team, pos.get(1).expect("arity checked")).await?;
            let segment = crate::plane::id_segment(&stream.id)?;
            let sub = crate::plane::id_segment(pos.get(2).expect("arity checked"))?;
            let wait_ms = cell_op_wait_ms(args)?;
            let submitted = client
                .delete(&format!(
                    "{base}/{segment}/subscriptions/{sub}?waitMs={wait_ms}"
                ))
                .await?;
            print_json(
                &k2_finish(
                    &client,
                    &cell,
                    args,
                    submitted,
                    K2ResultContext::new(action),
                )
                .await?,
            );
        }
        "consume" => {
            let worker = arg(args, "--worker")
                .ok_or("of k2 consume requires --worker <id> (one lease per worker id)")?;
            let max_records: u64 = num_flag(args, "--max-records")?.unwrap_or(100);
            if !(1..=10_000).contains(&max_records) {
                return Err("--max-records must be between 1 and 10000".into());
            }
            let stream =
                k2_stream_ref(&client, &base, &team, pos.get(1).expect("arity checked")).await?;
            let segment = crate::plane::id_segment(&stream.id)?;
            let sub = crate::plane::id_segment(pos.get(2).expect("arity checked"))?;
            let wait_ms = cell_op_wait_ms(args)?;
            let submitted = client
                .post(
                    &format!("{base}/{segment}/subscriptions/{sub}/consume?waitMs={wait_ms}"),
                    serde_json::json!({"workerId": worker, "maxRecords": max_records}),
                )
                .await?;
            print_json(
                &k2_finish(
                    &client,
                    &cell,
                    args,
                    submitted,
                    K2ResultContext::new(action),
                )
                .await?,
            );
        }
        "ack" | "nack" | "extend" => {
            let worker = arg(args, "--worker");
            if action == "extend" && worker.is_none() {
                return Err("of k2 extend requires --worker <id> (the lease holder)".into());
            }
            let stream =
                k2_stream_ref(&client, &base, &team, pos.get(1).expect("arity checked")).await?;
            let segment = crate::plane::id_segment(&stream.id)?;
            let sub = crate::plane::id_segment(pos.get(2).expect("arity checked"))?;
            let batch = crate::plane::id_segment(pos.get(3).expect("arity checked"))?;
            let wait_ms = cell_op_wait_ms(args)?;
            let body = match worker {
                Some(w) => serde_json::json!({"workerId": w}),
                None => serde_json::json!({}),
            };
            let submitted = client
                .post(
                    &format!("{base}/{segment}/subscriptions/{sub}/batches/{batch}/{action}?waitMs={wait_ms}"),
                    body,
                )
                .await?;
            print_json(
                &k2_finish(
                    &client,
                    &cell,
                    args,
                    submitted,
                    K2ResultContext::new(action).batch(pos.get(3).expect("arity checked")),
                )
                .await?,
            );
        }
        "config" => {
            let stream =
                k2_stream_ref(&client, &base, &team, pos.get(1).expect("arity checked")).await?;
            let segment = crate::plane::id_segment(&stream.id)?;
            let wait_ms = cell_op_wait_ms(args)?;
            let submitted = client
                .get(&format!("{base}/{segment}/config?waitMs={wait_ms}"))
                .await?;
            print_json(
                &k2_finish(
                    &client,
                    &cell,
                    args,
                    submitted,
                    K2ResultContext::new(action),
                )
                .await?,
            );
        }
        "configure" => {
            let retention: u64 = num_flag(args, "--retention-seconds")?
                .ok_or("of k2 configure requires --retention-seconds <n>")?;
            if !(3_600..=2_592_000).contains(&retention) {
                return Err(
                    "--retention-seconds must be between 3600 and 2592000 (1h..30d)".into(),
                );
            }
            let stream =
                k2_stream_ref(&client, &base, &team, pos.get(1).expect("arity checked")).await?;
            let segment = crate::plane::id_segment(&stream.id)?;
            let wait_ms = cell_op_wait_ms(args)?;
            let submitted = client
                .put(
                    &format!("{base}/{segment}/config?waitMs={wait_ms}"),
                    serde_json::json!({"retentionSeconds": retention}),
                )
                .await?;
            print_json(
                &k2_finish(
                    &client,
                    &cell,
                    args,
                    submitted,
                    K2ResultContext::new(action).configure(stream.name.as_deref(), retention),
                )
                .await?,
            );
        }
        _ => unreachable!("k2 arity validation rejects unknown actions"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn completed_consume_translates_hex_records_and_empty_batches() {
        let waited = serde_json::json!({
            "success": true,
            "batch": {
                "batchId": "abc",
                "leasedUntilMs": 42,
                "records": [
                    {"seq": 1, "timestampMs": 7, "content": "68656c6c6f", "headers": {"a": "b"}},
                    {"seq": 2, "timestampMs": 8, "content": "00ff", "headers": {}}
                ]
            }
        });
        let out = normalize_completed_k2_result(&waited, K2ResultContext::new("consume")).unwrap();
        assert_eq!(
            out,
            serde_json::json!({
                "batchId": "abc",
                "leasedUntilMs": 42,
                "records": [
                    {"seq": 1, "timestampMs": 7, "content": "aGVsbG8=", "headers": {"a": "b"}},
                    {"seq": 2, "timestampMs": 8, "content": "AP8=", "headers": {}}
                ]
            })
        );

        let empty = serde_json::json!({
            "success": true,
            "batch": {"batchId": null, "leasedUntilMs": null, "records": []}
        });
        assert_eq!(
            normalize_completed_k2_result(&empty, K2ResultContext::new("consume")).unwrap(),
            serde_json::json!({"batchId": null, "leasedUntilMs": null, "records": []})
        );
        assert_eq!(
            normalize_completed_k2_result(
                &serde_json::Value::Null,
                K2ResultContext::new("consume")
            )
            .unwrap(),
            serde_json::json!({"batchId": null, "leasedUntilMs": null, "records": []})
        );
    }

    #[test]
    fn completed_ack_and_nack_reconstruct_batch_acknowledgement() {
        let raw = serde_json::json!({"success": true});
        assert_eq!(
            normalize_completed_k2_result(&raw, K2ResultContext::new("ack").batch("batch-1"))
                .unwrap(),
            serde_json::json!({"batchId": "batch-1", "acked": true})
        );
        assert_eq!(
            normalize_completed_k2_result(&raw, K2ResultContext::new("nack").batch("batch-1"))
                .unwrap(),
            serde_json::json!({"batchId": "batch-1", "released": true})
        );
    }

    #[test]
    fn completed_configure_uses_canonical_stream_name_and_requested_retention() {
        let raw = serde_json::json!({"success": true});
        let out = normalize_completed_k2_result(
            &raw,
            K2ResultContext::new("configure").configure(Some("events"), 7_200),
        )
        .unwrap();
        assert_eq!(
            out,
            serde_json::json!({"config": {"name": "events", "retentionSeconds": 7_200}})
        );
    }

    #[test]
    fn completed_unsubscribe_missing_subscription_is_the_inline_plane_error() {
        let raw = serde_json::json!({"success": true, "deleted": false});
        let err =
            normalize_completed_k2_result(&raw, K2ResultContext::new("unsubscribe")).unwrap_err();
        assert_eq!(
            err,
            "plane API HTTP 404 [OF_K2_SUBSCRIPTION_NOT_FOUND]: K2 subscription not found"
        );
        let deleted = serde_json::json!({"success": true, "deleted": true});
        assert_eq!(
            normalize_completed_k2_result(&deleted, K2ResultContext::new("unsubscribe")).unwrap(),
            serde_json::json!({"deleted": true})
        );
    }

    #[test]
    fn completed_backend_failure_uses_the_plane_status_and_code_shape() {
        let raw = serde_json::json!({
            "success": false,
            "error": "k2 lease lost",
            "code": "OF_K2_LEASE_LOST"
        });
        assert_eq!(
            k2_backend_error(&raw),
            "plane API HTTP 409 [OF_K2_LEASE_LOST]: k2 lease lost"
        );
    }

    #[test]
    fn completed_envelope_operations_strip_success_and_keep_documented_payloads() {
        let subscription = serde_json::json!({
            "success": true,
            "subscription": {"id": "sub", "name": "events", "startAt": "earliest", "createdMs": 1}
        });
        assert_eq!(
            normalize_completed_k2_result(&subscription, K2ResultContext::new("subscribe"))
                .unwrap(),
            serde_json::json!({
                "subscription": {"id": "sub", "name": "events", "startAt": "earliest", "createdMs": 1}
            })
        );
        let null_subscriptions = serde_json::json!({"success": true, "subscriptions": null});
        assert_eq!(
            normalize_completed_k2_result(
                &null_subscriptions,
                K2ResultContext::new("subscriptions")
            )
            .unwrap(),
            serde_json::json!({"subscriptions": []})
        );
        let extend = serde_json::json!({"success": true, "leasedUntilMs": 99});
        assert_eq!(
            normalize_completed_k2_result(&extend, K2ResultContext::new("extend")).unwrap(),
            serde_json::json!({"leasedUntilMs": 99})
        );
        let config = serde_json::json!({
            "success": true,
            "config": {"name": "events", "retentionSeconds": 3_600}
        });
        assert_eq!(
            normalize_completed_k2_result(&config, K2ResultContext::new("config")).unwrap(),
            serde_json::json!({"config": {"name": "events", "retentionSeconds": 3_600}})
        );
    }

    #[test]
    fn base64_encode_matches_rfc4648_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"hello k2"), "aGVsbG8gazI=");
    }
}
