//! `of wfop` control-plane command implementation.

use super::args::{arg, num_flag};
use super::output::print_json;
use super::plane::{cell_op_wait_ms, plane_context, wait_plane_op};

pub async fn cmd_wfop_plane(args: &[String]) -> Result<(), String> {
    let worker = arg(args, "--worker").ok_or("--worker required")?;
    crate::plane::valid_plane_id("worker name", worker)?;
    let workflow = arg(args, "--workflow").ok_or("--workflow required")?;
    if !crate::plane::valid_plane_workflow_name(workflow) {
        return Err("workflow name must match [A-Za-z0-9_-]{1,64}".into());
    }
    let op = arg(args, "--op").ok_or("--op required")?;
    let kind = match op {
        "create" => "WF_CREATE",
        "get" => "WF_GET",
        "action" => "WF_ACTION",
        "delete" => "WF_DELETE",
        "sendEvent" => "WF_EVENT",
        _ => return Err("--op must be create|get|action|delete|sendEvent".into()),
    };
    let instance = arg(args, "--instance");
    if let Some(id) = instance {
        if id.is_empty() || id.len() > 256 {
            return Err("--instance must be 1-256 characters".into());
        }
    }
    let action = arg(args, "--action");
    if let Some(value) = action {
        if !matches!(value, "pause" | "resume" | "restart" | "terminate") {
            return Err("--action must be pause|resume|restart|terminate".into());
        }
    }
    let event_type = arg(args, "--event-type");
    if let Some(value) = event_type {
        if value.is_empty() || value.len() > 128 {
            return Err("--event-type must be 1-128 characters".into());
        }
    }
    let has_params = arg(args, "--params").is_some();
    let has_payload = arg(args, "--payload").is_some();
    match op {
        "create" => {
            if action.is_some() || event_type.is_some() || has_payload {
                return Err("create accepts only optional --instance and --params".into());
            }
        }
        "get" | "delete" => {
            if instance.is_none() {
                return Err(format!("{op} requires --instance <id>"));
            }
            if action.is_some() || event_type.is_some() || has_params || has_payload {
                return Err(format!("{op} accepts only --instance"));
            }
        }
        "action" => {
            if instance.is_none() || action.is_none() {
                return Err(
                    "action requires --instance <id> and --action <pause|resume|restart|terminate>"
                        .into(),
                );
            }
            if event_type.is_some() || has_params || has_payload {
                return Err("action accepts only --instance and --action".into());
            }
        }
        "sendEvent" => {
            if instance.is_none() || event_type.is_none() {
                return Err("sendEvent requires --instance <id> and --event-type <type>".into());
            }
            if action.is_some() || has_params {
                return Err("sendEvent accepts only --instance, --event-type and --payload".into());
            }
        }
        _ => unreachable!("validated workflow op"),
    }

    let mut body = serde_json::json!({ "kind": kind });
    if let Some(id) = instance {
        body["instanceId"] = serde_json::json!(id);
    }
    if let Some(value) = action {
        body["action"] = serde_json::json!(value);
    }
    if let Some(value) = event_type {
        body["eventType"] = serde_json::json!(value);
    }
    if let Some(raw) = arg(args, "--params") {
        body["params"] = serde_json::from_str(raw).map_err(|e| format!("--params json: {e}"))?;
    }
    if let Some(raw) = arg(args, "--payload") {
        body["payload"] = serde_json::from_str(raw).map_err(|e| format!("--payload json: {e}"))?;
    }

    let (client, cell, team) = plane_context(args).await?;
    let worker_segment = crate::plane::id_segment(worker)?;
    let workflow_segment = crate::plane::id_segment(workflow)?;
    let submitted = client
        .post(
            &format!(
                "/api/v1/cells/{cell}/teams/{team}/workers/{worker_segment}/workflows/{workflow_segment}/ops"
            ),
            body,
        )
        .await?;
    let op_id = submitted
        .get("opId")
        .and_then(|v| v.as_str())
        .ok_or("plane response has no op id")?;
    let wait_ms = cell_op_wait_ms(args)?;
    print_json(&wait_plane_op(&client, &cell, op_id, wait_ms, "workflows", kind).await?);
    Ok(())
}
