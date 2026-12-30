//! Control-plane workflow declaration validation and upsert helpers.

use super::{id_segment, valid_plane_worker_name, validate_binding_name, PlaneClient};
use crate::worker_pkg::workflow_inputs::{MAX_WORKFLOW_CONCURRENCY, MAX_WORKFLOW_RETENTION_MS};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaneWorkflowDeclaration {
    pub name: String,
    pub binding: String,
    pub class_name: String,
    pub script_name: Option<String>,
    pub limits_steps: Option<u32>,
    pub admission_mode: Option<String>,
    pub queue_depth_limit: Option<u32>,
    pub concurrency_limit: Option<u32>,
    pub success_retention_ms: Option<u64>,
    pub error_retention_ms: Option<u64>,
}

pub fn valid_plane_workflow_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Validate the normalized `[[workflows]]` array for the control-plane
/// resource API. The plane owns authoritative capability/cycle checks; this
/// local mirror exists so malformed config fails before any worker/resource
/// mutation.
pub fn plane_workflow_declarations(
    value: Option<&serde_json::Value>,
) -> Result<Vec<PlaneWorkflowDeclaration>, String> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    if value.is_null() {
        return Ok(Vec::new());
    }
    let entries = value
        .as_array()
        .ok_or("workflows must be an array of declaration objects")?;
    if entries.len() > 32 {
        return Err("control-plane deploy accepts at most 32 workflows per worker".into());
    }
    let mut out = Vec::with_capacity(entries.len());
    let mut names = std::collections::BTreeSet::new();
    let mut bindings = std::collections::BTreeSet::new();
    for (index, entry) in entries.iter().enumerate() {
        let object = entry
            .as_object()
            .ok_or_else(|| format!("workflows[{index}] must be an object"))?;
        for key in object.keys() {
            if !matches!(
                key.as_str(),
                "name"
                    | "binding"
                    | "className"
                    | "scriptName"
                    | "limitsSteps"
                    | "admissionMode"
                    | "queueDepthLimit"
                    | "concurrencyLimit"
                    | "successRetentionMs"
                    | "errorRetentionMs"
            ) {
                return Err(format!("workflows[{index}] has unknown field '{key}'"));
            }
        }
        let name = object
            .get("name")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("workflows[{index}].name must be a string"))?;
        if !valid_plane_workflow_name(name) {
            return Err(format!(
                "workflows[{index}].name must match [A-Za-z0-9_-]{{1,64}}"
            ));
        }
        let binding = object
            .get("binding")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("workflows[{index}].binding must be a string"))?;
        validate_binding_name(binding).map_err(|e| format!("workflows[{index}].binding: {e}"))?;
        let class_name = object
            .get("className")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("workflows[{index}].className must be a string"))?;
        validate_binding_name(class_name)
            .map_err(|e| format!("workflows[{index}].className: {e}"))?;
        let script_name = match object.get("scriptName") {
            None | Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::String(value)) => Some(value.clone()),
            _ => return Err(format!("workflows[{index}].scriptName must be a string")),
        };
        if let Some(script) = &script_name {
            if !valid_plane_worker_name(script) {
                return Err(format!(
                    "workflows[{index}].scriptName is not a valid control-plane worker name"
                ));
            }
        }
        let limits_steps = match object.get("limitsSteps") {
            None | Some(serde_json::Value::Null) => None,
            Some(value) => {
                let steps = value
                    .as_u64()
                    .ok_or_else(|| format!("workflows[{index}].limitsSteps must be an integer"))?;
                if !(1..=100_000).contains(&steps) {
                    return Err(format!(
                        "workflows[{index}].limitsSteps must be within 1..=100000"
                    ));
                }
                Some(u32::try_from(steps).expect("bounded by validation"))
            }
        };
        let admission_mode = match object.get("admissionMode") {
            None | Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::String(value)) => {
                if value != "reject" && value != "queue" {
                    return Err(format!(
                        "workflows[{index}].admissionMode must be 'reject' or 'queue'"
                    ));
                }
                Some(value.clone())
            }
            _ => return Err(format!("workflows[{index}].admissionMode must be a string")),
        };
        let queue_depth_limit = match object.get("queueDepthLimit") {
            None | Some(serde_json::Value::Null) => None,
            Some(value) => {
                let limit = value.as_u64().ok_or_else(|| {
                    format!("workflows[{index}].queueDepthLimit must be an integer")
                })?;
                if !(1..=100_000).contains(&limit) {
                    return Err(format!(
                        "workflows[{index}].queueDepthLimit must be within 1..=100000"
                    ));
                }
                Some(u32::try_from(limit).expect("bounded by validation"))
            }
        };
        let bounded = |key: &str, min: u64, max: u64| match object.get(key) {
            None | Some(serde_json::Value::Null) => Ok(None),
            Some(value) => match value.as_u64() {
                Some(n) if (min..=max).contains(&n) => Ok(Some(n)),
                _ => Err(format!(
                    "workflows[{index}].{key} must be an integer within {min}..={max}"
                )),
            },
        };
        let concurrency_limit = bounded("concurrencyLimit", 1, MAX_WORKFLOW_CONCURRENCY)?
            .map(|n| u32::try_from(n).expect("bounded by validation"));
        let success_retention_ms = bounded("successRetentionMs", 0, MAX_WORKFLOW_RETENTION_MS)?;
        let error_retention_ms = bounded("errorRetentionMs", 0, MAX_WORKFLOW_RETENTION_MS)?;
        if !names.insert(name.to_string()) {
            return Err(format!("workflow name '{name}' is declared more than once"));
        }
        if !bindings.insert(binding.to_string()) {
            return Err(format!(
                "workflow binding '{binding}' is declared more than once"
            ));
        }
        out.push(PlaneWorkflowDeclaration {
            name: name.to_string(),
            binding: binding.to_string(),
            class_name: class_name.to_string(),
            script_name,
            limits_steps,
            admission_mode,
            queue_depth_limit,
            concurrency_limit,
            success_retention_ms,
            error_retention_ms,
        });
    }
    Ok(out)
}

/// Upsert workflow declarations through the plane's worker-scoped resource
/// API. Deploy deliberately never deletes rows absent from the config:
/// workflows own instance state, so removal is an explicit operator action.
pub async fn upsert_plane_workflows(
    client: &PlaneClient,
    cell: &str,
    team: &str,
    worker: &str,
    declarations: &[PlaneWorkflowDeclaration],
) -> Result<usize, String> {
    let worker_segment = id_segment(worker)?;
    let base = format!("/api/v1/cells/{cell}/teams/{team}/workers/{worker_segment}/workflows");
    for declaration in declarations {
        client.post(&base, upsert_body(worker, declaration)).await?;
    }
    Ok(declarations.len())
}

/// The plane's upsert body. A field the config leaves out stays absent.
fn upsert_body(worker: &str, declaration: &PlaneWorkflowDeclaration) -> serde_json::Value {
    let mut body = serde_json::json!({
        "name": declaration.name,
        "className": declaration.class_name,
        "binding": declaration.binding,
    });
    if let Some(steps) = declaration.limits_steps {
        body["limitsSteps"] = serde_json::json!(steps);
    }
    if let Some(mode) = &declaration.admission_mode {
        body["admissionMode"] = serde_json::json!(mode);
    }
    if let Some(limit) = declaration.queue_depth_limit {
        body["queueDepthLimit"] = serde_json::json!(limit);
    }
    if let Some(script) = &declaration.script_name {
        if script != worker {
            body["scriptName"] = serde_json::json!(script);
        }
    }
    if let Some(limit) = declaration.concurrency_limit {
        body["concurrencyLimit"] = serde_json::json!(limit);
    }
    // The plane reads a number as milliseconds.
    for (key, ms) in [
        ("successRetention", declaration.success_retention_ms),
        ("errorRetention", declaration.error_retention_ms),
    ] {
        if let Some(ms) = ms {
            body["defaultRetention"][key] = serde_json::json!(ms);
        }
    }
    body
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workflow_declaration_validation_is_fail_closed() {
        assert!(plane_workflow_declarations(None).unwrap().is_empty());
        let valid = serde_json::json!([
            {"name":"order-flow","binding":"WF","className":"OrderFlow","limitsSteps":10,"admissionMode":"queue","queueDepthLimit":250,"concurrencyLimit":3,"successRetentionMs":0,"errorRetentionMs":86400000}
        ]);
        let parsed = plane_workflow_declarations(Some(&valid)).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].limits_steps, Some(10));
        assert_eq!(parsed[0].admission_mode.as_deref(), Some("queue"));
        assert_eq!(parsed[0].queue_depth_limit, Some(250));
        let body = upsert_body("worker", &parsed[0]);
        assert_eq!(body["concurrencyLimit"], 3);
        assert_eq!(
            body["defaultRetention"],
            serde_json::json!({"successRetention": 0, "errorRetention": 86_400_000})
        );
        let bare = serde_json::json!([{"name":"wf","binding":"WF","className":"OrderFlow"}]);
        let bare_parsed = plane_workflow_declarations(Some(&bare)).unwrap();
        assert_eq!(upsert_body("worker", &bare_parsed[0]), bare[0]);
        for value in [
            serde_json::json!([{"name":"bad space","binding":"WF","className":"OrderFlow"}]),
            serde_json::json!([{"name":"wf","binding":"1WF","className":"OrderFlow"}]),
            serde_json::json!([{"name":"wf","binding":"WF","className":"OrderFlow","limitsSteps":0}]),
            serde_json::json!([{"name":"wf","binding":"WF","className":"OrderFlow","admissionMode":"sometimes"}]),
            serde_json::json!([{"name":"wf","binding":"WF","className":"OrderFlow","queueDepthLimit":0}]),
            serde_json::json!([{"name":"wf","binding":"WF","className":"OrderFlow","concurrencyLimit":0}]),
            serde_json::json!([{"name":"wf","binding":"WF","className":"OrderFlow","concurrencyLimit":4501}]),
            serde_json::json!([{"name":"wf","binding":"WF","className":"OrderFlow","successRetentionMs":2592000001u64}]),
            serde_json::json!([{"name":"wf","binding":"WF","className":"OrderFlow","errorRetentionMs":"1 day"}]),
            serde_json::json!([{"name":"wf","binding":"WF","className":"OrderFlow","extra":true}]),
            serde_json::json!([
                {"name":"a","binding":"WF","className":"A"},
                {"name":"a","binding":"WF2","className":"A"}
            ]),
        ] {
            assert!(
                plane_workflow_declarations(Some(&value)).is_err(),
                "{value}"
            );
        }
    }
}
