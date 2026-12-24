//! `of flagship`: feature flag configuration on the plane.

use super::args::positional;
use super::output::print_json;
use super::plane::plane_context;
use std::io::Read;

fn read_flagship_config_input(path: &str, app_id: &str) -> Result<serde_json::Value, String> {
    let raw = if path == "-" {
        let mut bytes = Vec::new();
        std::io::stdin()
            .read_to_end(&mut bytes)
            .map_err(|e| format!("read Flagship config from stdin: {e}"))?;
        bytes
    } else {
        std::fs::read(path).map_err(|e| format!("read Flagship config '{path}': {e}"))?
    };
    if raw.is_empty() || raw.len() > 1024 * 1024 {
        return Err("Flagship config input must be 1 byte to 1 MiB of JSON".into());
    }
    let value: serde_json::Value = serde_json::from_slice(&raw)
        .map_err(|e| format!("Flagship config is not valid JSON: {e}"))?;
    let object = value
        .as_object()
        .ok_or("Flagship config must be a JSON object")?;
    if let Some(existing) = object.get("appId") {
        if existing.as_str() != Some(app_id) {
            return Err("Flagship config appId does not match the command app id".into());
        }
    }
    let mut validation_object = object.clone();
    validation_object.insert("appId".into(), serde_json::Value::String(app_id.into()));
    let serialized = serde_json::to_string(&serde_json::Value::Object(validation_object))
        .map_err(|_| "Flagship config cannot be encoded as JSON".to_string())?;
    snapshot_protocol::compute_desired::validate_flagship_config(&serialized)
        .map_err(|e| format!("invalid Flagship config: {e}"))?;
    Ok(value)
}

async fn publish_flagship_change(
    client: &crate::plane::PlaneClient,
    cell: &str,
) -> Result<serde_json::Value, String> {
    client
        .post(
            &format!("/api/v1/cells/{cell}/publish"),
            serde_json::json!({"cause": "FLAGSHIP"}),
        )
        .await
        .map_err(|e| {
            format!(
                "Flagship store changed, but publishing the cell failed: {e}; retry the command or run `of flagship publish` before relying on the change"
            )
        })
}

pub async fn cmd_flagship(args: &[String]) -> Result<(), String> {
    let pos = positional(args);
    let action = pos.first().map(String::as_str).unwrap_or("");
    let arity_ok = match action {
        "list" | "ls" | "publish" => pos.len() == 1,
        "get" | "delete" | "rm" => pos.len() == 2,
        "put" => pos.len() == 3,
        _ => false,
    };
    if !arity_ok {
        return Err("usage: of flagship list|get <app-id>|put <app-id> <config-file|->|delete <app-id>|publish [--profile <name>]".into());
    }
    let (client, cell, team) = plane_context(args).await?;
    let base = format!("/api/v1/cells/{cell}/teams/{team}/flagship/apps");
    match action {
        "list" | "ls" => print_json(&client.get(&base).await?),
        "publish" => {
            let published = client
                .post(
                    &format!("/api/v1/cells/{cell}/publish"),
                    serde_json::json!({"cause": "FLAGSHIP"}),
                )
                .await?;
            print_json(&serde_json::json!({
                "published": true,
                "revision": published.get("revision"),
            }));
        }
        "get" => {
            let app_id = pos.get(1).expect("arity checked");
            if !crate::plane::valid_plane_flagship_app_id(app_id) {
                return Err("Flagship app id must match [A-Za-z0-9_.:-]{1,128}".into());
            }
            let list = client.get(&base).await?;
            let app = list
                .get("apps")
                .and_then(|v| v.as_array())
                .and_then(|apps| {
                    apps.iter()
                        .find(|app| app.get("appId").and_then(|v| v.as_str()) == Some(app_id))
                })
                .cloned()
                .ok_or_else(|| format!("Flagship app '{app_id}' not found"))?;
            print_json(&app);
        }
        "put" => {
            let app_id = pos.get(1).expect("arity checked");
            if !crate::plane::valid_plane_flagship_app_id(app_id) {
                return Err("Flagship app id must match [A-Za-z0-9_.:-]{1,128}".into());
            }
            let config = read_flagship_config_input(pos.get(2).expect("arity checked"), app_id)?;
            let segment = crate::plane::id_segment(app_id)?;
            client
                .put(
                    &format!("{base}/{segment}"),
                    serde_json::json!({"config": config}),
                )
                .await?;
            let published = publish_flagship_change(&client, &cell).await?;
            print_json(&serde_json::json!({
                "appId": app_id,
                "published": true,
                "revision": published.get("revision"),
            }));
        }
        "delete" | "rm" => {
            let app_id = pos.get(1).expect("arity checked");
            if !crate::plane::valid_plane_flagship_app_id(app_id) {
                return Err("Flagship app id must match [A-Za-z0-9_.:-]{1,128}".into());
            }
            let segment = crate::plane::id_segment(app_id)?;
            client.delete(&format!("{base}/{segment}")).await?;
            let published = publish_flagship_change(&client, &cell).await?;
            print_json(&serde_json::json!({
                "appId": app_id,
                "deleted": true,
                "published": true,
                "revision": published.get("revision"),
            }));
        }
        _ => unreachable!("flagship arity validation rejects unknown actions"),
    }
    Ok(())
}
