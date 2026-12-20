use super::{invalid, opt_str, opt_u64, req_str, unsupported, ProjectConfigError};
use serde_json::{Map, Value};

pub(super) fn normalize(value: &Value) -> Result<Option<Value>, ProjectConfigError> {
    // W1: `[[workflows]]` → `workflows` normalized entries.
    // Allowed keys per entry: name/binding/class_name/
    // script_name/limits{steps}; anything else fails closed
    // (same policy as durable_objects/migrations).
    let arr = value
        .as_array()
        .ok_or_else(|| invalid("workflows", "must be an array of tables"))?;
    let mut out_arr = Vec::with_capacity(arr.len());
    for (i, e) in arr.iter().enumerate() {
        let e = e
            .as_object()
            .ok_or_else(|| invalid(&format!("workflows[{i}]"), "must be a table"))?;
        for k in e.keys() {
            match k.as_str() {
                "name" | "binding" | "class_name" | "script_name" | "limits" | "admission_mode"
                | "queue_depth_limit" => {}
                _ => return Err(unsupported(&format!("workflows[{i}].{k}"), None)),
            }
        }
        let mut w = Map::new();
        w.insert(
            "name".into(),
            Value::from(req_str(
                e.get("name").unwrap_or(&Value::Null),
                &format!("workflows[{i}].name"),
            )?),
        );
        w.insert(
            "binding".into(),
            Value::from(req_str(
                e.get("binding").unwrap_or(&Value::Null),
                &format!("workflows[{i}].binding"),
            )?),
        );
        w.insert(
            "className".into(),
            Value::from(req_str(
                e.get("class_name").unwrap_or(&Value::Null),
                &format!("workflows[{i}].class_name"),
            )?),
        );
        if let Some(sn) = opt_str(e.get("script_name"), &format!("workflows[{i}].script_name"))? {
            w.insert("scriptName".into(), Value::from(sn));
        }
        if let Some(mode) = opt_str(
            e.get("admission_mode"),
            &format!("workflows[{i}].admission_mode"),
        )? {
            if mode != "reject" && mode != "queue" {
                return Err(invalid(
                    &format!("workflows[{i}].admission_mode"),
                    "must be 'reject' or 'queue'",
                ));
            }
            w.insert("admissionMode".into(), Value::from(mode));
        }
        if let Some(limit) = opt_u64(
            e.get("queue_depth_limit"),
            &format!("workflows[{i}].queue_depth_limit"),
        )? {
            if !(1..=100_000).contains(&limit) {
                return Err(invalid(
                    &format!("workflows[{i}].queue_depth_limit"),
                    "must be in 1..=100000",
                ));
            }
            w.insert("queueDepthLimit".into(), Value::from(limit));
        }
        if let Some(lim) = e.get("limits") {
            let lim = lim
                .as_object()
                .ok_or_else(|| invalid(&format!("workflows[{i}].limits"), "must be a table"))?;
            for k in lim.keys() {
                if k.as_str() != "steps" {
                    return Err(unsupported(&format!("workflows[{i}].limits.{k}"), None));
                }
            }
            if let Some(steps) = lim.get("steps") {
                let steps = steps.as_i64().ok_or_else(|| {
                    invalid(
                        &format!("workflows[{i}].limits.steps"),
                        "must be a positive integer",
                    )
                })?;
                if steps <= 0 || steps > 100_000 {
                    return Err(invalid(
                        &format!("workflows[{i}].limits.steps"),
                        "must be in 1..=100000",
                    ));
                }
                w.insert("limitsSteps".into(), Value::from(steps));
            }
        }
        out_arr.push(Value::Object(w));
    }
    Ok((!out_arr.is_empty()).then_some(Value::Array(out_arr)))
}
