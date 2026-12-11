//! `of k2` command implementation.

use super::args::positional;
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

pub async fn cmd_k2(args: &[String]) -> Result<(), String> {
    let pos = positional(args);
    let action = pos.first().map(String::as_str).unwrap_or("");
    let arity_ok = match action {
        "list" | "ls" => pos.len() == 1,
        "create" | "get" | "delete" | "rm" => pos.len() == 2,
        _ => false,
    };
    if !arity_ok {
        return Err("usage: of k2 list|create <stream>|get <name|stream-id>|delete <name|stream-id> [--wait-ms <n>] [--profile <name>]".into());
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
        _ => unreachable!("k2 arity validation rejects unknown actions"),
    }
    Ok(())
}
