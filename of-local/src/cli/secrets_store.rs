//! `of secrets-store` command implementation.

use super::args::positional;
use super::output::print_json;
use super::plane::plane_context;
use std::io::Read;

async fn publish_secrets_store_change(
    client: &crate::plane::PlaneClient,
    cell: &str,
) -> Result<serde_json::Value, String> {
    client
        .post(
            &format!("/api/v1/cells/{cell}/publish"),
            serde_json::json!({"cause": "SECRETS_STORE"}),
        )
        .await
        .map_err(|e| {
            format!(
                "Secrets Store changed, but publishing the cell failed: {e}; retry the command or run `of secrets-store publish` before relying on the change"
            )
        })
}

fn valid_secrets_store_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 100
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

pub async fn cmd_secrets_store(args: &[String]) -> Result<(), String> {
    let pos = positional(args);
    let action = pos.first().map(String::as_str).unwrap_or("");
    let arity_ok = match action {
        "list" | "ls" | "publish" => pos.len() == 1,
        "put" | "delete" | "rm" => pos.len() == 3,
        _ => false,
    };
    if !arity_ok {
        return Err("usage: of secrets-store list|put <store-id> <secret-name>|delete <store-id> <secret-name>|publish [--profile <name>] (put reads the value from stdin)".into());
    }
    let (client, cell, team) = plane_context(args).await?;
    let base = format!("/api/v1/cells/{cell}/teams/{team}/secrets-store");
    match action {
        "list" | "ls" => print_json(&client.get(&base).await?),
        "publish" => {
            let published = client
                .post(
                    &format!("/api/v1/cells/{cell}/publish"),
                    serde_json::json!({"cause": "SECRETS_STORE"}),
                )
                .await?;
            print_json(&serde_json::json!({
                "published": true,
                "revision": published.get("revision"),
            }));
        }
        "put" => {
            let store_id = pos.get(1).expect("arity checked");
            let secret_name = pos.get(2).expect("arity checked");
            if !valid_secrets_store_identifier(store_id)
                || !valid_secrets_store_identifier(secret_name)
            {
                return Err(
                    "Secrets Store store-id and secret-name must match [A-Za-z0-9_.-]{1,100}"
                        .into(),
                );
            }
            let mut value = String::new();
            std::io::stdin()
                .read_to_string(&mut value)
                .map_err(|e| format!("read secret value from stdin: {e}"))?;
            let value = value.trim_end_matches(['\n', '\r']).to_string();
            if value.is_empty() || value.len() > 64 * 1024 {
                return Err("Secrets Store value must be UTF-8 text of 1 byte to 64 KiB".into());
            }
            let store_seg = crate::plane::id_segment(store_id)?;
            let secret_seg = crate::plane::id_segment(secret_name)?;
            client
                .put(
                    &format!("{base}/{store_seg}/{secret_seg}"),
                    serde_json::json!({"value": value}),
                )
                .await?;
            let published = publish_secrets_store_change(&client, &cell).await?;
            print_json(&serde_json::json!({
                "storeId": store_id,
                "secretName": secret_name,
                "published": true,
                "revision": published.get("revision"),
            }));
        }
        "delete" | "rm" => {
            let store_id = pos.get(1).expect("arity checked");
            let secret_name = pos.get(2).expect("arity checked");
            if !valid_secrets_store_identifier(store_id)
                || !valid_secrets_store_identifier(secret_name)
            {
                return Err(
                    "Secrets Store store-id and secret-name must match [A-Za-z0-9_.-]{1,100}"
                        .into(),
                );
            }
            let store_seg = crate::plane::id_segment(store_id)?;
            let secret_seg = crate::plane::id_segment(secret_name)?;
            client
                .delete(&format!("{base}/{store_seg}/{secret_seg}"))
                .await?;
            let published = publish_secrets_store_change(&client, &cell).await?;
            print_json(&serde_json::json!({
                "storeId": store_id,
                "secretName": secret_name,
                "deleted": true,
                "published": true,
                "revision": published.get("revision"),
            }));
        }
        _ => unreachable!("secrets-store arity validation rejects unknown actions"),
    }
    Ok(())
}
