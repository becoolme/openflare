//! `of k2` command implementation.

use super::args::{arg, num_flag, positional};
use super::output::print_json;
use super::plane::{cell_op_wait_ms, plane_context, resource_list, wait_plane_op};

async fn k2_stream_id(
    client: &crate::plane::PlaneClient,
    base: &str,
    team: &str,
    wanted: &str,
) -> Result<String, String> {
    let list = resource_list(client, &format!("{base}?teamId={team}")).await?;
    crate::plane::resolve_named_resource(&list, "streams", "stream_id", "name", wanted)
}

/// Wait out a 202 cell-op acceptance when the plane did not finish inline,
/// then normalize the shape: synchronous plane responses already carry the
/// documented fields, while a waited op result is the raw cell envelope
/// (`{success, batch|subscription|...}`) whose record content is hex.
async fn k2_finish(
    client: &crate::plane::PlaneClient,
    cell: &str,
    args: &[String],
    submitted: serde_json::Value,
) -> Result<serde_json::Value, String> {
    let value = if let Some(op_id) = submitted.get("opId").and_then(|v| v.as_str()) {
        let wait_ms = cell_op_wait_ms(args)?;
        wait_plane_op(client, cell, op_id, wait_ms, "k2", "K2_OP").await?
    } else {
        submitted
    };
    if value.get("success") == Some(&serde_json::json!(false)) {
        let error = value
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("k2 backend error");
        let code = value
            .get("code")
            .and_then(|v| v.as_str())
            .unwrap_or("OF_K2_BACKEND_ERROR");
        return Err(format!("{error} ({code})"));
    }
    Ok(normalize_k2_result(&value))
}

/// Strip the cell envelope and translate hex record content to the base64
/// shape the plane returns synchronously, so both paths print identically.
fn normalize_k2_result(value: &serde_json::Value) -> serde_json::Value {
    let Some(obj) = value.as_object() else {
        return value.clone();
    };
    if let Some(batch) = obj.get("batch") {
        let records = batch
            .get("records")
            .and_then(|r| r.as_array())
            .map(|rows| {
                rows.iter()
                    .map(|row| {
                        let content = row.get("content").and_then(|c| c.as_str()).unwrap_or("");
                        let mut out = row.clone();
                        if let Ok(bytes) = hex_decode(content) {
                            out["content"] = serde_json::json!(base64_encode(&bytes));
                        }
                        out
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        return serde_json::json!({
            "batchId": batch.get("batchId").cloned().unwrap_or(serde_json::Value::Null),
            "leasedUntilMs": batch.get("leasedUntilMs").cloned().unwrap_or(serde_json::Value::Null),
            "records": records,
        });
    }
    let mut out = obj.clone();
    out.remove("success");
    serde_json::Value::Object(out)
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
            let id = k2_stream_id(&client, &base, &team, wanted).await?;
            let segment = crate::plane::id_segment(&id)?;
            print_json(&client.get(&format!("{base}/{segment}")).await?);
        }
        "delete" | "rm" => {
            let wanted = pos.get(1).expect("arity checked");
            let id = k2_stream_id(&client, &base, &team, wanted).await?;
            let segment = crate::plane::id_segment(&id)?;
            let submitted = client.delete(&format!("{base}/{segment}")).await?;
            if let Some(op_id) = submitted.get("opId").and_then(|v| v.as_str()) {
                let wait_ms = cell_op_wait_ms(args)?;
                print_json(&wait_plane_op(&client, &cell, op_id, wait_ms, "k2", "DROP").await?);
            } else {
                print_json(&submitted);
            }
        }
        "subscribe" => {
            let id =
                k2_stream_id(&client, &base, &team, pos.get(1).expect("arity checked")).await?;
            let segment = crate::plane::id_segment(&id)?;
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
            print_json(&k2_finish(&client, &cell, args, submitted).await?);
        }
        "subscriptions" => {
            let id =
                k2_stream_id(&client, &base, &team, pos.get(1).expect("arity checked")).await?;
            let segment = crate::plane::id_segment(&id)?;
            let wait_ms = cell_op_wait_ms(args)?;
            let submitted = client
                .get(&format!("{base}/{segment}/subscriptions?waitMs={wait_ms}"))
                .await?;
            print_json(&k2_finish(&client, &cell, args, submitted).await?);
        }
        "unsubscribe" => {
            let id =
                k2_stream_id(&client, &base, &team, pos.get(1).expect("arity checked")).await?;
            let segment = crate::plane::id_segment(&id)?;
            let sub = crate::plane::id_segment(pos.get(2).expect("arity checked"))?;
            let wait_ms = cell_op_wait_ms(args)?;
            let submitted = client
                .delete(&format!(
                    "{base}/{segment}/subscriptions/{sub}?waitMs={wait_ms}"
                ))
                .await?;
            print_json(&k2_finish(&client, &cell, args, submitted).await?);
        }
        "consume" => {
            let worker = arg(args, "--worker")
                .ok_or("of k2 consume requires --worker <id> (one lease per worker id)")?;
            let max_records: u64 = num_flag(args, "--max-records")?.unwrap_or(100);
            if !(1..=10_000).contains(&max_records) {
                return Err("--max-records must be between 1 and 10000".into());
            }
            let id =
                k2_stream_id(&client, &base, &team, pos.get(1).expect("arity checked")).await?;
            let segment = crate::plane::id_segment(&id)?;
            let sub = crate::plane::id_segment(pos.get(2).expect("arity checked"))?;
            let wait_ms = cell_op_wait_ms(args)?;
            let submitted = client
                .post(
                    &format!("{base}/{segment}/subscriptions/{sub}/consume?waitMs={wait_ms}"),
                    serde_json::json!({"workerId": worker, "maxRecords": max_records}),
                )
                .await?;
            print_json(&k2_finish(&client, &cell, args, submitted).await?);
        }
        "ack" | "nack" | "extend" => {
            let worker = arg(args, "--worker");
            if action == "extend" && worker.is_none() {
                return Err("of k2 extend requires --worker <id> (the lease holder)".into());
            }
            let id =
                k2_stream_id(&client, &base, &team, pos.get(1).expect("arity checked")).await?;
            let segment = crate::plane::id_segment(&id)?;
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
            print_json(&k2_finish(&client, &cell, args, submitted).await?);
        }
        "config" => {
            let id =
                k2_stream_id(&client, &base, &team, pos.get(1).expect("arity checked")).await?;
            let segment = crate::plane::id_segment(&id)?;
            let wait_ms = cell_op_wait_ms(args)?;
            let submitted = client
                .get(&format!("{base}/{segment}/config?waitMs={wait_ms}"))
                .await?;
            print_json(&k2_finish(&client, &cell, args, submitted).await?);
        }
        "configure" => {
            let retention: u64 = num_flag(args, "--retention-seconds")?
                .ok_or("of k2 configure requires --retention-seconds <n>")?;
            if !(3_600..=2_592_000).contains(&retention) {
                return Err(
                    "--retention-seconds must be between 3600 and 2592000 (1h..30d)".into(),
                );
            }
            let id =
                k2_stream_id(&client, &base, &team, pos.get(1).expect("arity checked")).await?;
            let segment = crate::plane::id_segment(&id)?;
            let wait_ms = cell_op_wait_ms(args)?;
            let submitted = client
                .put(
                    &format!("{base}/{segment}/config?waitMs={wait_ms}"),
                    serde_json::json!({"retentionSeconds": retention}),
                )
                .await?;
            print_json(&k2_finish(&client, &cell, args, submitted).await?);
        }
        _ => unreachable!("k2 arity validation rejects unknown actions"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_strips_envelope_and_translates_hex_records() {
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
        let out = normalize_k2_result(&waited);
        assert_eq!(out["batchId"], "abc");
        assert_eq!(out["records"][0]["content"], "aGVsbG8=");
        assert_eq!(out["records"][1]["content"], "AP8=");

        // Synchronous plane shape passes through untouched.
        let sync = serde_json::json!({"batchId": null, "leasedUntilMs": null, "records": []});
        assert_eq!(normalize_k2_result(&sync), sync);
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
