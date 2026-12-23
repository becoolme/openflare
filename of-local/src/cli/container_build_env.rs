//! `of containers build-env`: build-time environment variables and secrets for container image builds.

use super::args::positional_with_bare;
use super::cell_ops::{resource_option_args, validate_resource_option_syntax_repeatable};
use super::d1::utf16_units;
use super::output::print_json;
use super::plane::plane_context;
use crate::hidden_input::prompt_hidden_line;
use std::io::Read;

fn valid_container_build_env_name(name: &str) -> Result<(), String> {
    let valid = !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if !valid {
        return Err("build variable names must match [A-Za-z_][A-Za-z0-9_]{0,127}".into());
    }
    let reserved = matches!(
        name,
        "CI" | "HOME" | "PATH" | "IFS" | "ENV" | "BASH_ENV" | "SHELLOPTS" | "BASHOPTS" | "PS4"
    ) || name.starts_with("OPENFLARE_")
        || name.starts_with("PLANE_")
        || name.starts_with("GIT_RUNNER_")
        || name.starts_with("DOCKER_");
    if reserved {
        return Err("reserved build variable name".into());
    }
    Ok(())
}

fn valid_container_build_env_value(value: &str) -> Result<(), String> {
    if utf16_units(value) > 8192 {
        return Err("build variable values must be at most 8192 UTF-16 code units".into());
    }
    if value.contains('\0') {
        return Err("build variable values must not contain NUL".into());
    }
    Ok(())
}

fn parse_container_build_env_spec(
    spec: &str,
    secret: bool,
) -> Result<(String, Option<String>), String> {
    if secret {
        if spec.contains('=') {
            return Err(
                "build secret values must not be passed in argv; use KEY --secret and provide the value on stdin"
                    .into(),
            );
        }
        valid_container_build_env_name(spec)?;
        return Ok((spec.to_string(), None));
    }
    let Some((name, value)) = spec.split_once('=') else {
        return Err("containers build-env set requires KEY=VALUE (or KEY --secret)".into());
    };
    valid_container_build_env_name(name)?;
    valid_container_build_env_value(value)?;
    Ok((name.to_string(), Some(value.to_string())))
}

fn read_container_build_env_secret(key: &str) -> Result<String, String> {
    let mut value = if std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        prompt_hidden_line(&format!("Build secret value for {key} (input hidden): "))?
    } else {
        let mut value = String::new();
        std::io::stdin()
            .read_to_string(&mut value)
            .map_err(|e| format!("read build secret value from stdin: {e}"))?;
        value
    };
    while value.ends_with('\n') || value.ends_with('\r') {
        value.pop();
    }
    if value.is_empty() {
        return Err("build secret value is empty".into());
    }
    valid_container_build_env_value(&value)?;
    Ok(value)
}

fn redact_container_build_env_error(error: String, secret: Option<&str>) -> String {
    match secret.filter(|value| !value.is_empty()) {
        Some(value) => error.replace(value, "<redacted>"),
        None => error,
    }
}

fn container_build_env_updated_variables(
    current: &serde_json::Value,
    key: &str,
    secret: bool,
    value: &str,
) -> Result<Vec<serde_json::Value>, String> {
    let rows = current
        .get("variables")
        .and_then(|v| v.as_array())
        .ok_or("plane build-environment response has no variables array")?;
    let replacement = if secret {
        serde_json::json!({"name": key, "secret": true, "value": value})
    } else {
        serde_json::json!({"name": key, "secret": false, "value": value})
    };
    let mut out = Vec::new();
    let mut replaced = false;
    for row in rows {
        let object = row
            .as_object()
            .ok_or("plane build-environment response has a malformed variable entry")?;
        let name = object
            .get("name")
            .and_then(|v| v.as_str())
            .ok_or("plane build-environment response has a variable without a name")?;
        let row_secret = object
            .get("secret")
            .and_then(|v| v.as_bool())
            .ok_or("plane build-environment response has a variable without a secret flag")?;
        if name == key {
            out.push(replacement.clone());
            replaced = true;
        } else if row_secret {
            out.push(serde_json::json!({"name": name, "secret": true}));
        } else {
            let existing = object
                .get("value")
                .and_then(|v| v.as_str())
                .ok_or("plane build-environment response has a public variable without a value")?;
            out.push(serde_json::json!({
                "name": name,
                "secret": false,
                "value": existing,
            }));
        }
    }
    if !replaced {
        out.push(replacement);
    }
    if out.len() > 64 {
        return Err("build environment accepts at most 64 variables".into());
    }
    out.sort_by(|a, b| {
        a.get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .cmp(b.get("name").and_then(|v| v.as_str()).unwrap_or(""))
    });
    Ok(out)
}

fn redact_container_build_env_response(value: &serde_json::Value) -> serde_json::Value {
    let mut redacted = value.clone();
    if let Some(rows) = redacted.get_mut("variables").and_then(|v| v.as_array_mut()) {
        for row in rows {
            if row.get("secret").and_then(|v| v.as_bool()) == Some(true) {
                if let Some(object) = row.as_object_mut() {
                    object.remove("value");
                }
            }
        }
    }
    redacted
}

fn container_build_env_revision(current: &serde_json::Value) -> Result<&str, String> {
    let revision = current
        .get("revision")
        .and_then(|v| v.as_str())
        .ok_or("plane build-environment response has no revision")?;
    if revision.is_empty() {
        return Err("plane build-environment response has an empty revision".into());
    }
    Ok(revision)
}

fn container_build_env_step_up_error(value: &serde_json::Value) -> Option<String> {
    let error = value.get("error")?;
    if error.get("code").and_then(|v| v.as_str()) != Some("OF_STEP_UP_REQUIRED") {
        return None;
    }
    let message = error
        .get("message")
        .and_then(|v| v.as_str())
        .unwrap_or("Confirm it is you to continue.")
        .trim_end_matches('.');
    Some(format!(
        "{message}. of cannot perform a console second-factor step-up; use a scoped API key for CLI access, or confirm this action in the console."
    ))
}

fn plane_response_data(value: &serde_json::Value) -> serde_json::Value {
    value.get("data").cloned().unwrap_or_else(|| value.clone())
}

async fn container_build_env_write(
    client: &crate::plane::PlaneClient,
    method: reqwest::Method,
    path: &str,
    body: Option<serde_json::Value>,
    revision: &str,
    build_secret: Option<&str>,
) -> Result<serde_json::Value, String> {
    let mut if_match = String::with_capacity(revision.len() + 2);
    if_match.push('"');
    if_match.push_str(revision);
    if_match.push('"');
    let headers = [("if-match", if_match.as_str())];
    let (status, json, raw) = client
        .request_raw(method, path, body, &headers)
        .await
        .map_err(|e| redact_container_build_env_error(e, build_secret))?;

    if status == 403 {
        if let Some(error) = container_build_env_step_up_error(&json) {
            return Err(redact_container_build_env_error(error, build_secret));
        }
    }

    if (200..300).contains(&status) {
        return Ok(plane_response_data(&json));
    }
    let error = crate::plane::plane_error_str(status, &json, &raw);
    let error = if status == 412 {
        format!(
            "{error}; the build environment changed concurrently, so no change was made; list it again and retry the command"
        )
    } else {
        error
    };
    Err(redact_container_build_env_error(error, build_secret))
}

pub(crate) async fn cmd_containers_build_env(args: &[String]) -> Result<(), String> {
    let pos = positional_with_bare(args, &["--secret"]);
    let action = pos.get(1).map(String::as_str).unwrap_or("");
    let arity_ok = match action {
        "list" | "ls" => pos.len() == 3,
        "set" | "delete" | "rm" => pos.len() == 4,
        _ => false,
    };
    if !arity_ok {
        return Err("usage: of containers build-env list <name>|set <name> KEY=VALUE|set <name> KEY --secret|delete <name> KEY [--profile <name>]".into());
    }
    let bare: &[&str] = match action {
        "set" => &["--secret"],
        "list" | "ls" => &["--json"],
        _ => &[],
    };
    validate_resource_option_syntax_repeatable(
        resource_option_args(args),
        &["--profile"],
        bare,
        "of containers build-env",
        &[],
    )?;
    let (client, cell, team) = plane_context(args).await?;
    let name = pos.get(2).expect("arity checked");
    let name_segment = crate::plane::id_segment(name)?;
    let path =
        format!("/api/v1/cells/{cell}/teams/{team}/containers/{name_segment}/build-environment");
    match action {
        "list" | "ls" => {
            let current = client.get(&path).await?;
            print_json(&redact_container_build_env_response(&current));
        }
        "set" => {
            let secret = args.iter().any(|a| a == "--secret");
            let spec = pos.get(3).expect("arity checked");
            let (key, inline_value) = parse_container_build_env_spec(spec, secret)?;
            let value = if secret {
                read_container_build_env_secret(&key)?
            } else {
                inline_value.expect("non-secret parse carries a value")
            };
            let current = client.get(&path).await?;
            let revision = container_build_env_revision(&current)?.to_string();
            let variables = container_build_env_updated_variables(&current, &key, secret, &value)?;
            let secret_value = secret.then_some(value.as_str());
            let out = container_build_env_write(
                &client,
                reqwest::Method::PUT,
                &path,
                Some(serde_json::json!({"variables": variables})),
                &revision,
                secret_value,
            )
            .await?;
            print_json(&redact_container_build_env_response(&out));
        }
        "delete" | "rm" => {
            let key = pos.get(3).expect("arity checked");
            valid_container_build_env_name(key)?;
            let current = client.get(&path).await?;
            let revision = container_build_env_revision(&current)?.to_string();
            let key_segment = crate::plane::id_segment(key)?;
            let out = container_build_env_write(
                &client,
                reqwest::Method::DELETE,
                &format!("{path}/{key_segment}"),
                None,
                &revision,
                None,
            )
            .await?;
            print_json(&redact_container_build_env_response(&out));
        }
        _ => unreachable!("build-env arity validation rejects unknown actions"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn container_build_env_spec_validation_and_secret_shape() {
        let (name, value) = parse_container_build_env_spec("PUBLIC=value", false).unwrap();
        assert_eq!(name, "PUBLIC");
        assert_eq!(value.as_deref(), Some("value"));
        let (secret_name, secret_value) =
            parse_container_build_env_spec("NPM_TOKEN", true).unwrap();
        assert_eq!(secret_name, "NPM_TOKEN");
        assert_eq!(secret_value, None);
        assert!(parse_container_build_env_spec("NPM_TOKEN=inline", true)
            .unwrap_err()
            .contains("must not be passed in argv"));
        assert!(parse_container_build_env_spec("NO_EQUALS", false)
            .unwrap_err()
            .contains("KEY=VALUE"));
        for reserved in [
            "CI",
            "PATH",
            "OPENFLARE_X",
            "PLANE_X",
            "GIT_RUNNER_X",
            "DOCKER_X",
        ] {
            assert!(
                valid_container_build_env_name(reserved).is_err(),
                "{reserved}"
            );
        }
        assert!(valid_container_build_env_name("VALID_NAME_123").is_ok());
        assert!(valid_container_build_env_name("1BAD").is_err());
    }

    #[test]
    fn container_build_env_whole_set_preserves_stored_secrets_by_omission() {
        let current = serde_json::json!({
            "revision": "rev-1",
            "variables": [
                {"name": "NPM_TOKEN", "secret": true},
                {"name": "RELEASE_CHANNEL", "secret": false, "value": "stable"},
            ],
        });
        let updated =
            container_build_env_updated_variables(&current, "RELEASE_CHANNEL", false, "beta")
                .unwrap();
        assert_eq!(
            updated,
            vec![
                serde_json::json!({"name": "NPM_TOKEN", "secret": true}),
                serde_json::json!({"name": "RELEASE_CHANNEL", "secret": false, "value": "beta"}),
            ]
        );
        let new_secret =
            container_build_env_updated_variables(&current, "NEW_SECRET", true, "shh").unwrap();
        assert!(new_secret.iter().any(|row| {
            row.get("name").and_then(|v| v.as_str()) == Some("NEW_SECRET")
                && row.get("value").and_then(|v| v.as_str()) == Some("shh")
        }));
    }

    #[test]
    fn container_build_env_response_redacts_secret_values_even_when_malformed() {
        let response = serde_json::json!({
            "revision": "rev-1",
            "variables": [
                {"name": "NPM_TOKEN", "secret": true, "value": "must-not-print"},
                {"name": "PUBLIC", "secret": false, "value": "visible"},
            ],
        });
        let redacted = redact_container_build_env_response(&response);
        assert!(!serde_json::to_string(&redacted)
            .unwrap()
            .contains("must-not-print"));
        assert_eq!(redacted["variables"][1]["value"].as_str(), Some("visible"));
    }

    #[test]
    fn step_up_challenge_is_an_actionable_cli_error() {
        let envelope = serde_json::json!({
            "data": null,
            "error": {
                "code": "OF_STEP_UP_REQUIRED",
                "message": "Confirm it is you to continue.",
                "action": "containers.build_environment.set",
                "label": "Set the sealed container build environment",
                "methods": ["totp"],
                "mode": "always",
                "resource": "/api/v1/cells/local/teams/e2e/containers/web/build-environment",
            },
        });
        let error = container_build_env_step_up_error(&envelope).unwrap();
        assert!(error.contains("cannot perform a console second-factor step-up"));
        assert!(error.contains("scoped API key"));
        assert!(container_build_env_step_up_error(&serde_json::json!({
            "error": {"code": "E2E", "message": "plain"}
        }))
        .is_none());
    }
}
