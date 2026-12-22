//! Image build history and build-log output shared by `of containers builds`
//! and `of apps deploy`.

use std::io::Write;

/// Build rows are deployment rows with a linked image build (image build
/// pipeline section 9.5). Image-only deployments are not builds and are
/// omitted, so `builds` never repeats the deployment history for them.
pub fn container_build_projection(deployment: &serde_json::Value) -> Option<serde_json::Value> {
    let build = deployment.get("build").filter(|value| !value.is_null())?;
    let build_id = build.get("buildId").and_then(serde_json::Value::as_str)?;
    let field = |object: &serde_json::Value, key: &str| {
        object.get(key).cloned().unwrap_or(serde_json::Value::Null)
    };
    Some(serde_json::json!({
        "buildId": build_id,
        "deploymentId": field(deployment, "deploymentId"),
        "status": build
            .get("status")
            .or_else(|| deployment.get("status"))
            .cloned()
            .unwrap_or(serde_json::Value::Null),
        "active": deployment
            .get("active")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
        "sourceKind": field(build, "sourceKind"),
        "sourceRef": field(build, "sourceRef"),
        "sourceCommit": field(build, "sourceCommit"),
        "createdAt": deployment
            .get("createdAt")
            .or_else(|| build.get("createdAt"))
            .cloned()
            .unwrap_or(serde_json::Value::Null),
        "imageDigest": field(deployment, "imageDigest"),
        "error": field(deployment, "error"),
    }))
}

pub fn container_builds(
    deployments: &serde_json::Value,
    limit: Option<usize>,
) -> Vec<serde_json::Value> {
    let mut builds: Vec<serde_json::Value> = deployments
        .get("deployments")
        .and_then(serde_json::Value::as_array)
        .map(|rows| rows.iter().filter_map(container_build_projection).collect())
        .unwrap_or_default();
    if let Some(limit) = limit {
        builds.truncate(limit);
    }
    builds
}

pub fn container_build_deployment<'a>(
    deployments: &'a serde_json::Value,
    build_id: &str,
) -> Option<&'a serde_json::Value> {
    deployments
        .get("deployments")?
        .as_array()?
        .iter()
        .find(|deployment| {
            deployment
                .pointer("/build/buildId")
                .and_then(serde_json::Value::as_str)
                == Some(build_id)
        })
}

pub fn container_build_status(deployment: &serde_json::Value) -> Option<&str> {
    deployment
        .pointer("/build/status")
        .and_then(serde_json::Value::as_str)
        .or_else(|| deployment.get("status").and_then(serde_json::Value::as_str))
}

pub fn container_build_status_is_terminal(status: &str) -> bool {
    matches!(
        status,
        "SUCCEEDED" | "ACTIVE" | "FAILED" | "CANCELED" | "SUPERSEDED"
    )
}

pub fn valid_container_build_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

pub fn map_container_build_error(err: String, action: &str) -> String {
    let guidance = if err.contains("OF_IMAGE_BUILDS_DISABLED") {
        Some(
            "image builds are disabled on this control plane; enable image builds before using build history or logs",
        )
    } else if err.contains("OF_CONTAINER_NOT_FOUND") {
        Some("the container is not on this control plane; check `of containers list`")
    } else if err.contains("OF_BUILD_NOT_FOUND") {
        Some("the deployment has no linked image build; only build-backed deployments have logs")
    } else if err.contains("OF_DEPLOYMENT_NOT_FOUND") {
        Some(
            "the build deployment is no longer retained; run `of containers builds <name>` to list recent builds",
        )
    } else if err.contains("OF_BUILD_STAGE_LOG_NOT_FOUND") {
        Some("the stage log is no longer retained")
    } else {
        None
    };
    match guidance {
        Some(guidance) => format!("cannot {action}: {guidance} ({err})"),
        None => err,
    }
}

pub fn container_build_stage_fields(stage: &serde_json::Value) -> Result<(u32, String), String> {
    let attempt = stage
        .get("attempt")
        .and_then(serde_json::Value::as_u64)
        .and_then(|value| u32::try_from(value).ok())
        .filter(|value| *value > 0)
        .ok_or("plane build stage has no valid attempt number")?;
    let name = stage
        .get("stage")
        .and_then(serde_json::Value::as_str)
        .ok_or("plane build stage has no stage name")?;
    if !matches!(name, "prepare" | "build" | "push") {
        return Err(format!("plane build stage '{name}' is not supported"));
    }
    Ok((attempt, name.to_string()))
}

/// Build stdout and stderr are tenant-controlled text returned by the control
/// plane. Escape terminal control characters before writing them for an
/// operator, while preserving newline and tab as ordinary log layout. The
/// escaped form keeps the evidence visible without letting ESC, C0, or C1
/// characters drive the terminal.
pub fn escape_build_log_control_chars(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\n' | '\t' => out.push(ch),
            '\r' => out.push_str("\\r"),
            c if c.is_control() => out.push_str(&format!("\\u{{{:x}}}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

pub fn container_build_stage_sort_key(stage: &serde_json::Value) -> (u64, String, u8) {
    let attempt = stage
        .get("attempt")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let created = stage
        .get("createdAt")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_string();
    let order = match stage.get("stage").and_then(serde_json::Value::as_str) {
        Some("prepare") => 0,
        Some("build") => 1,
        Some("push") => 2,
        _ => 3,
    };
    (attempt, created, order)
}

pub fn print_container_build_stage(stage: &serde_json::Value) -> Result<(), String> {
    let (attempt, name) = container_build_stage_fields(stage)?;
    let truncated = stage
        .get("truncated")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let stdout = stage
        .get("stdout")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let stderr = stage
        .get("stderr")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let mut out = std::io::stdout().lock();
    write!(out, "==> attempt {attempt} {name}").map_err(|e| format!("write build log: {e}"))?;
    if truncated {
        write!(out, " (truncated)").map_err(|e| format!("write build log: {e}"))?;
    }
    writeln!(out).map_err(|e| format!("write build log: {e}"))?;
    for raw in [stdout, stderr] {
        if raw.is_empty() {
            continue;
        }
        let text = escape_build_log_control_chars(raw);
        out.write_all(text.as_bytes())
            .map_err(|e| format!("write build log: {e}"))?;
        if !text.ends_with('\n') {
            writeln!(out).map_err(|e| format!("write build log: {e}"))?;
        }
    }
    out.flush().map_err(|e| format!("write build log: {e}"))
}

pub async fn print_new_container_build_stages(
    client: &crate::plane::PlaneClient,
    logs_path: &str,
    printed: &mut Vec<(u32, String)>,
) -> Result<(), String> {
    let summaries = client
        .get(logs_path)
        .await
        .map_err(|e| map_container_build_error(e, "read the image build log"))?;
    let rows = summaries
        .get("logs")
        .and_then(serde_json::Value::as_array)
        .ok_or("plane build log response has no logs array")?;
    let mut stages: Vec<&serde_json::Value> = rows.iter().collect();
    stages.sort_by_key(|stage| container_build_stage_sort_key(stage));
    for summary in stages {
        let (attempt, name) = container_build_stage_fields(summary)?;
        let key = (attempt, name.clone());
        if printed.contains(&key) {
            continue;
        }
        let path = format!("{logs_path}/{attempt}/{name}");
        match client.get(&path).await {
            Ok(value) => {
                let stage = value
                    .get("log")
                    .ok_or("plane build stage response has no log object")?;
                print_container_build_stage(stage)?;
                printed.push(key);
            }
            // A summary can land before its capture. Follow mode retries on
            // the next poll; a single read simply omits the missing stage.
            Err(err) if err.contains("OF_BUILD_STAGE_LOG_NOT_FOUND") => continue,
            Err(err) => return Err(map_container_build_error(err, "read the image build log")),
        }
    }
    Ok(())
}

pub async fn print_container_build_logs(
    client: &crate::plane::PlaneClient,
    base: &str,
    name: &str,
    build_id: &str,
    follow: bool,
) -> Result<(), String> {
    let deployments_path = format!("{base}/{name}/deployments");
    let mut printed = Vec::new();
    loop {
        let deployments = client
            .get(&deployments_path)
            .await
            .map_err(|e| map_container_build_error(e, "read the image build log"))?;
        let deployment = container_build_deployment(&deployments, build_id).ok_or_else(|| {
            format!(
                "image build '{build_id}' was not found under container '{name}'; run `of containers builds {name}` to list recent builds"
            )
        })?;
        let status = container_build_status(deployment).ok_or(
            "plane build deployment has no status; image build history may be unavailable",
        )?;
        let terminal = container_build_status_is_terminal(status);
        let deployment_id = deployment
            .get("deploymentId")
            .and_then(serde_json::Value::as_str)
            .ok_or("plane build deployment has no deploymentId")?;
        let logs_path = format!(
            "{base}/{name}/deployments/{}/logs",
            super::args::url_component(deployment_id)
        );
        print_new_container_build_stages(client, &logs_path, &mut printed).await?;
        if !follow || terminal {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    Ok(())
}
