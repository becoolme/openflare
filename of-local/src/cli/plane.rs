//! Shared control-plane profile resolution for CLI command modules.

pub const INVALID_CREDENTIAL_HINT: &str = "the plane rejected this credential; check the token, or mint a fresh API key (console, or POST /api/v1/api-keys with the master admin token)";

use std::path::PathBuf;

use super::args::{arg, num_flag};

pub fn plane_config_path() -> Result<PathBuf, String> {
    crate::plane::config_path()
}

pub fn load_plane_config() -> Result<crate::plane::PlaneConfig, String> {
    crate::plane::load_config(&plane_config_path()?)
}

pub fn selected_plane_profile(
    args: &[String],
) -> Result<(String, crate::plane::PlaneProfile), String> {
    let cfg = load_plane_config()?;
    let (name, profile) = crate::plane::resolve_profile(&cfg, arg(args, "--profile"))?;
    Ok((name, profile.clone()))
}

pub async fn plane_context(
    args: &[String],
) -> Result<(crate::plane::PlaneClient, String, String), String> {
    let (_, profile) = selected_plane_profile(args)?;
    let cell = profile
        .cell_id
        .clone()
        .ok_or("selected profile has no cellId; run `of login` again")?;
    let team = profile
        .team_id
        .clone()
        .ok_or("selected profile has no teamId; run `of login` again")?;
    crate::plane::valid_plane_id("cell id", &cell)?;
    crate::plane::valid_plane_id("team id", &team)?;
    let client = crate::plane::PlaneClient::new(&profile)?;
    Ok((client, cell, team))
}

pub fn plane_worker_name(args: &[String]) -> Result<String, String> {
    let worker = arg(args, "--worker")
        .or_else(|| arg(args, "--name"))
        .ok_or("control-plane secret commands require --worker <name> (or --name <name>)")?;
    crate::plane::valid_plane_id("worker name", worker)?;
    Ok(worker.to_string())
}

pub async fn plane_worker_base(
    args: &[String],
) -> Result<(crate::plane::PlaneClient, String), String> {
    let worker = plane_worker_name(args)?;
    let (client, cell, team) = plane_context(args).await?;
    Ok((
        client,
        format!(
            "/api/v1/cells/{cell}/teams/{team}/workers/{}",
            crate::plane::id_segment(&worker)?
        ),
    ))
}

pub async fn resource_list(
    client: &crate::plane::PlaneClient,
    path: &str,
) -> Result<serde_json::Value, String> {
    client.get(path).await
}

pub fn cell_op_wait_ms(args: &[String]) -> Result<u64, String> {
    let wait = num_flag::<u64>(args, "--wait-ms")?.unwrap_or(10_000);
    if wait > 30_000 {
        return Err("--wait-ms must be at most 30000 (the plane's long-poll limit)".into());
    }
    Ok(wait)
}

/// Wait for one already-submitted plane op through the unified lookup.
/// The caller owns the submit endpoint shape; this helper owns the terminal
/// status semantics shared by D1, KV, R2 and workflow-style async ops.
pub async fn wait_plane_op(
    client: &crate::plane::PlaneClient,
    cell: &str,
    op_id: &str,
    wait_ms: u64,
    label: &str,
    kind: &str,
) -> Result<serde_json::Value, String> {
    let op_seg = crate::plane::id_segment(op_id)?;
    let found = client
        .get(&format!(
            "/api/v1/cells/{cell}/ops/{op_seg}?waitMs={wait_ms}"
        ))
        .await?;
    let op = found
        .get("op")
        .ok_or("plane op response has no op object")?;
    let status = op
        .get("status")
        .and_then(|v| v.as_str())
        .unwrap_or("UNKNOWN");
    match status {
        "DONE" => Ok(op.get("result").cloned().unwrap_or(serde_json::Value::Null)),
        "FAILED" | "EXPIRED" => {
            let detail = op
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("no error detail");
            let mut message = format!("{label} {kind} op {op_id} {status}: {detail}");
            if kind == "MIGRATIONS_APPLY" {
                if let Some(applied) = op
                    .get("result")
                    .and_then(|v| v.get("applied"))
                    .and_then(|v| v.as_array())
                {
                    let prefix = serde_json::to_string(applied)
                        .unwrap_or_else(|_| "<unrepresentable>".to_string());
                    message.push_str(&format!(
                        "; committed migration prefix before failure: {prefix}"
                    ));
                }
            }
            Err(message)
        }
        "PENDING" => Err(format!(
            "{label} {kind} op {op_id} is still PENDING after {wait_ms}ms; the cell may be offline or lack the storage backend (the operation may still complete later)"
        )),
        other => Err(format!(
            "{label} {kind} op {op_id} returned unknown status {other}"
        )),
    }
}
