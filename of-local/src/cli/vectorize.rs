//! `of vectorize` command implementation.

use super::args::{arg, num_flag, positional};
use super::output::print_json;
use super::plane::{cell_op_wait_ms, plane_context, resource_list, wait_plane_op};

fn valid_vectorize_index_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-')
}

async fn vectorize_index_id(
    client: &crate::plane::PlaneClient,
    base: &str,
    team: &str,
    wanted: &str,
) -> Result<String, String> {
    let list = resource_list(client, &format!("{base}?teamId={team}")).await?;
    crate::plane::resolve_named_resource(&list, "indexes", "index_id", "name", wanted)
}

pub async fn cmd_vectorize(args: &[String]) -> Result<(), String> {
    let pos = positional(args);
    let action = pos.first().map(String::as_str).unwrap_or("");
    // The control-plane API exposes index administration only. The Vectorize
    // data plane lives behind the runtime binding, so these wrangler-parity
    // commands are blocked on a plane data-plane API rather than guessing
    // endpoints that do not exist.
    if matches!(
        action,
        "insert"
            | "upsert"
            | "query"
            | "get-by-ids"
            | "delete-vectors"
            | "create-metadata-index"
            | "delete-metadata-index"
            | "list-metadata-index"
    ) {
        return Err(format!(
            "of vectorize {action} is not available: the control plane has no Vectorize data-plane API yet; use `of vectorize list`, `create`, or `delete` for index administration, or a Worker Vectorize binding for data operations"
        ));
    }
    let arity_ok = match action {
        "list" | "ls" => pos.len() == 1,
        "create" => pos.len() == 2,
        "delete" | "rm" => pos.len() == 2,
        _ => false,
    };
    if !arity_ok {
        return Err("usage: of vectorize list|create <name> --dimensions <n> --metric <cosine|euclidean|dot-product>|delete <name|index-id> [--wait-ms <n>] [--profile <name>]".into());
    }
    let (client, cell, team) = plane_context(args).await?;
    let base = format!("/api/v1/cells/{cell}/vectorize/indexes");
    match action {
        "list" | "ls" => {
            print_json(&resource_list(&client, &format!("{base}?teamId={team}")).await?)
        }
        "create" => {
            let name = pos.get(1).expect("arity checked");
            if !valid_vectorize_index_name(name) {
                return Err(
                    "Vectorize index name must be 1-64 lowercase kebab-case characters".into(),
                );
            }
            let dimensions = num_flag::<u32>(args, "--dimensions")?
                .ok_or("vectorize create requires --dimensions <n>")?;
            if !(1..=1536).contains(&dimensions) {
                return Err("--dimensions must be within 1..=1536".into());
            }
            let metric = arg(args, "--metric")
                .ok_or("vectorize create requires --metric <cosine|euclidean|dot-product>")?;
            if !matches!(metric, "cosine" | "euclidean" | "dot-product") {
                return Err("--metric must be cosine, euclidean, or dot-product".into());
            }
            print_json(
                &client
                    .post(
                        &base,
                        serde_json::json!({
                            "teamId": team,
                            "name": name,
                            "dimensions": dimensions,
                            "metric": metric,
                        }),
                    )
                    .await?,
            );
        }
        "delete" | "rm" => {
            let wanted = pos.get(1).expect("arity checked");
            let index_id = vectorize_index_id(&client, &base, &team, wanted).await?;
            let segment = crate::plane::id_segment(&index_id)?;
            let submitted = client.delete(&format!("{base}/{segment}")).await?;
            if let Some(op_id) = submitted.get("opId").and_then(|v| v.as_str()) {
                let wait_ms = cell_op_wait_ms(args)?;
                print_json(
                    &wait_plane_op(&client, &cell, op_id, wait_ms, "vectorize", "STORAGE_PURGE")
                        .await?,
                );
            } else {
                print_json(&submitted);
            }
        }
        _ => unreachable!("vectorize arity validation rejects unknown actions"),
    }
    Ok(())
}
