//! `of workflows` control-plane command implementation.

use super::args::{arg, num_flag, positional};
use super::output::print_json;
use super::plane::plane_context;

pub async fn cmd_workflows_plane(args: &[String]) -> Result<(), String> {
    let pos = positional(args);
    let action = pos.first().map(String::as_str).unwrap_or("");
    let arity_ok = match action {
        "list" | "ls" => pos.len() == 1,
        "upsert" | "create" | "delete" | "rm" | "stats" => pos.len() == 2,
        "instances" => pos.len() == 2,
        _ => false,
    };
    if !arity_ok {
        return Err("usage: of workflows list --worker <worker>|upsert <workflow> --worker <worker> --class-name <class> --binding <env> [--admission-mode reject|queue] [--queue-depth-limit <n>]|delete <workflow> --worker <worker>|stats <workflow> --worker <worker>|instances <workflow> [--profile <name>]".into());
    }
    let (client, cell, team) = plane_context(args).await?;
    // `instances` is a cell-scoped observability read keyed by the workflow
    // name alone (the plane endpoint has no worker path segment); every
    // other action is worker-scoped and requires --worker.
    if action == "instances" {
        let workflow = pos.get(1).expect("arity checked");
        if !crate::plane::valid_plane_workflow_name(workflow) {
            return Err("workflow name must match [A-Za-z0-9_-]{1,64}".into());
        }
        let segment = crate::plane::id_segment(workflow)?;
        print_json(
            &client
                .get(&format!(
                    "/api/v1/cells/{cell}/workflows/{segment}/instances"
                ))
                .await?,
        );
        return Ok(());
    }
    let worker = arg(args, "--worker").ok_or("of workflows requires --worker <name>")?;
    crate::plane::valid_plane_id("worker name", worker)?;
    let worker_segment = crate::plane::id_segment(worker)?;
    let base = format!("/api/v1/cells/{cell}/teams/{team}/workers/{worker_segment}/workflows");
    match action {
        "list" | "ls" => print_json(&client.get(&base).await?),
        "stats" => {
            let workflow = pos.get(1).expect("arity checked");
            if !crate::plane::valid_plane_workflow_name(workflow) {
                return Err("workflow name must match [A-Za-z0-9_-]{1,64}".into());
            }
            let segment = crate::plane::id_segment(workflow)?;
            print_json(&client.get(&format!("{base}/{segment}/stats")).await?);
        }
        "upsert" | "create" => {
            let workflow = pos.get(1).expect("arity checked");
            if !crate::plane::valid_plane_workflow_name(workflow) {
                return Err("workflow name must match [A-Za-z0-9_-]{1,64}".into());
            }
            let class_name =
                arg(args, "--class-name").ok_or("workflow upsert requires --class-name <class>")?;
            crate::plane::validate_binding_name(class_name)?;
            let binding =
                arg(args, "--binding").ok_or("workflow upsert requires --binding <env>")?;
            crate::plane::validate_binding_name(binding)?;
            let limits_steps = num_flag::<u32>(args, "--limits-steps")?;
            if let Some(steps) = limits_steps {
                if !(1..=100_000).contains(&steps) {
                    return Err("--limits-steps must be within 1..=100000".into());
                }
            }
            let script_name = arg(args, "--script-name");
            if let Some(script) = script_name {
                crate::plane::valid_plane_id("scriptName worker", script)?;
            }
            let admission_mode = arg(args, "--admission-mode");
            if let Some(mode) = admission_mode {
                if mode != "reject" && mode != "queue" {
                    return Err("--admission-mode must be 'reject' or 'queue'".into());
                }
            }
            let queue_depth_limit = num_flag::<u32>(args, "--queue-depth-limit")?;
            if let Some(limit) = queue_depth_limit {
                if !(1..=100_000).contains(&limit) {
                    return Err("--queue-depth-limit must be within 1..=100000".into());
                }
            }
            let mut body = serde_json::json!({
                "name": workflow,
                "className": class_name,
                "binding": binding,
            });
            if let Some(steps) = limits_steps {
                body["limitsSteps"] = serde_json::json!(steps);
            }
            if let Some(mode) = admission_mode {
                body["admissionMode"] = serde_json::json!(mode);
            }
            if let Some(limit) = queue_depth_limit {
                body["queueDepthLimit"] = serde_json::json!(limit);
            }
            if let Some(script) = script_name {
                if script != worker {
                    body["scriptName"] = serde_json::json!(script);
                }
            }
            print_json(&client.post(&base, body).await?);
        }
        "delete" | "rm" => {
            let workflow = pos.get(1).expect("arity checked");
            if !crate::plane::valid_plane_workflow_name(workflow) {
                return Err("workflow name must match [A-Za-z0-9_-]{1,64}".into());
            }
            let segment = crate::plane::id_segment(workflow)?;
            print_json(&client.delete(&format!("{base}/{segment}")).await?);
        }
        _ => unreachable!("workflow arity validation rejects unknown actions"),
    }
    Ok(())
}
