use super::{invalid, opt_str, opt_u64, req_str, unsupported, ProjectConfigError};
use crate::worker_pkg::workflow_inputs::{MAX_WORKFLOW_CONCURRENCY, MAX_WORKFLOW_RETENTION_MS};
use serde_json::{Map, Value};

pub(super) fn normalize(value: &Value) -> Result<Option<Value>, ProjectConfigError> {
    // W1: `[[workflows]]` → `workflows` normalized entries.
    // Allowed keys per entry: name/binding/class_name/
    // script_name/limits{steps}/concurrency{limit}/
    // default_retention{success_retention,error_retention} plus the
    // OpenFlare admission keys; anything else fails closed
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
                | "queue_depth_limit" | "concurrency" | "default_retention" => {}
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
        if let Some(table) = sub_table(e, i, "concurrency", &["limit"])? {
            let field = format!("workflows[{i}].concurrency.limit");
            if let Some(limit) = opt_u64(table.get("limit"), &field)? {
                if !(1..=MAX_WORKFLOW_CONCURRENCY).contains(&limit) {
                    return Err(invalid(&field, "must be in 1..=4500"));
                }
                w.insert("concurrencyLimit".into(), Value::from(limit));
            }
        }
        let retention_keys = ["success_retention", "error_retention"];
        if let Some(table) = sub_table(e, i, "default_retention", &retention_keys)? {
            for (key, out) in [
                ("success_retention", "successRetentionMs"),
                ("error_retention", "errorRetentionMs"),
            ] {
                if let Some(value) = table.get(key) {
                    let field = format!("workflows[{i}].default_retention.{key}");
                    let ms = retention_ms(value).map_err(|what| invalid(&field, what))?;
                    w.insert(out.into(), Value::from(ms));
                }
            }
        }
        out_arr.push(Value::Object(w));
    }
    Ok((!out_arr.is_empty()).then_some(Value::Array(out_arr)))
}

/// An optional nested table that accepts only `keys`.
fn sub_table<'a>(
    entry: &'a Map<String, Value>,
    index: usize,
    name: &str,
    keys: &[&str],
) -> Result<Option<&'a Map<String, Value>>, ProjectConfigError> {
    let Some(value) = entry.get(name) else {
        return Ok(None);
    };
    let field = format!("workflows[{index}].{name}");
    let table = value
        .as_object()
        .ok_or_else(|| invalid(&field, "must be a table"))?;
    match table.keys().find(|key| !keys.contains(&key.as_str())) {
        Some(key) => Err(unsupported(&format!("{field}.{key}"), None)),
        None => Ok(Some(table)),
    }
}

/// A retention is whole milliseconds or a duration string such as
/// `"3 days"`. Units match the control plane's parser.
fn retention_ms(value: &Value) -> Result<u64, &'static str> {
    const SHAPE: &str = "must be whole milliseconds or a duration such as \"3 days\"";
    let ms = match value {
        Value::Number(n) => n.as_u64().ok_or(SHAPE)?,
        Value::String(text) => {
            let text = text.trim();
            let digits = text.bytes().take_while(u8::is_ascii_digit).count();
            let (count, unit) = text.split_at(digits);
            if digits > 9 {
                return Err(SHAPE);
            }
            let unit_ms = match unit.trim_start().to_ascii_lowercase().as_str() {
                "ms" | "millisecond" | "milliseconds" => 1,
                "s" | "second" | "seconds" => 1_000,
                "m" | "minute" | "minutes" => 60_000,
                "h" | "hour" | "hours" => 3_600_000,
                "d" | "day" | "days" => 86_400_000,
                "w" | "week" | "weeks" => 604_800_000,
                _ => return Err(SHAPE),
            };
            count.parse::<u64>().map_err(|_| SHAPE)? * unit_ms
        }
        _ => return Err(SHAPE),
    };
    if ms > MAX_WORKFLOW_RETENTION_MS {
        return Err("must be at most 30 days");
    }
    Ok(ms)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn retention_accepts_milliseconds_and_durations() {
        for (value, ms) in [
            (json!(0), 0),
            (json!(1_500), 1_500),
            (json!("3 days"), 259_200_000),
            (json!("1day"), 86_400_000),
            (json!(" 2 Weeks "), 1_209_600_000),
            (json!("30 days"), MAX_WORKFLOW_RETENTION_MS),
        ] {
            assert_eq!(retention_ms(&value), Ok(ms), "{value}");
        }
        for value in [
            json!(-1),
            json!(1.5),
            json!(true),
            json!(null),
            json!(""),
            json!("days"),
            json!("3"),
            json!("3 fortnights"),
            json!("-3 days"),
            json!("1.5 days"),
            json!("1234567890 ms"),
            json!("31 days"),
        ] {
            assert!(retention_ms(&value).is_err(), "{value}");
        }
    }
}
