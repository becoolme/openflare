//! `of containers` and `of apps`: container create/update argument parsing, source connections and the command dispatch.

use super::args::{
    arg, num_flag, positional, positional_with_bare, url_component as urlencoding_encode,
};
use super::cell_ops::{
    resource_option_args, validate_resource_option_syntax_repeatable, PLANE_JSON_BODY_MAX_BYTES,
};
use super::container_build_env::cmd_containers_build_env;
use super::container_builds::{
    container_builds, map_container_build_error, print_container_build_logs,
    valid_container_build_id,
};
use super::d1::{read_bounded_file_utf8, read_bounded_stdin_utf8};
use super::output::print_json;
use super::plane::plane_context;
use std::path::Path;

// ------------------------------------------------------------- containers
//
// Standalone container verbs over the plane REST API. The plane owns every
// mutation as a signed publish transaction, so these verbs are thin,
// strictly-validated client calls: no local state, no op waiting.
const CONTAINERS_USAGE: &str = concat!(
    "usage: of containers list|info <name>|templates|",
    "build-env list <name>|build-env set <name> KEY=VALUE|build-env set <name> KEY --secret|",
    "build-env delete <name> KEY|",
    "create <name> --image <ref> --port <name:port[:http|tcp]>... [--env K=V]... ",
    "[--secret-file <path|->] [--instance <preset>] [--replicas <n>] ",
    "[--volume <name:mount:sizeGb[:ro]>]... [--project <slug>] [--environment <slug>] ",
    "[--restart-policy always|onFailure] [--auto-domain] [--credential <ref>]|",
    "create <name> --file <json|->|delete <name> [--purge-volumes]|restart <name>|",
    "rollback <name> --deployment <id>|deployments <name>|",
    "logs <name> [--limit <n>] [--level <lvl>] [--q <text>]|",
    "builds <name> [--limit <n>]|",
    "builds logs <name> <build-id> [--follow]|",
    "source show <name>|",
    "source connect <name> --installation <id> --repo <owner/name> --branch <b> ",
    "[--root <dir>] [--dockerfile <path>] [--target <t>] [--build-arg K=V]...|",
    "source disconnect <name> [--profile <name>]"
);

/// repeatable `--port name:containerPort[:http|tcp]`; protocol defaults to http.
fn parse_container_port(spec: &str) -> Result<serde_json::Value, String> {
    let parts: Vec<&str> = spec.split(':').collect();
    if !(2..=3).contains(&parts.len()) {
        return Err(format!(
            "--port '{spec}' must be name:containerPort[:http|tcp]"
        ));
    }
    let (name, port, protocol) = (parts[0], parts[1], parts.get(2).copied().unwrap_or("http"));
    if name.is_empty()
        || name.len() > 32
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(format!(
            "--port '{spec}' has an invalid port name (lowercase kebab-case)"
        ));
    }
    let container_port: u32 = port
        .parse()
        .map_err(|_| format!("--port '{spec}' has a non-numeric containerPort"))?;
    if !(1..=65535).contains(&container_port) {
        return Err(format!(
            "--port '{spec}' containerPort must be within 1..=65535"
        ));
    }
    if protocol != "http" && protocol != "tcp" {
        return Err(format!("--port '{spec}' protocol must be http or tcp"));
    }
    Ok(serde_json::json!({
        "name": name,
        "containerPort": container_port,
        "protocol": protocol,
    }))
}

/// repeatable `--env`/`--var` KEY=VALUE. Secret values use
/// `--secret-file` instead so they never appear in argv.
fn parse_container_env(spec: &str, flag: &str) -> Result<serde_json::Value, String> {
    let Some((name, value)) = spec.split_once('=') else {
        return Err(format!("{flag} '{spec}' must be KEY=VALUE"));
    };
    if name.is_empty() {
        return Err(format!("{flag} '{spec}' has an empty key"));
    }
    Ok(serde_json::json!({ "name": name, "value": value }))
}

const CONTAINER_SECRET_MAX_ENTRIES: usize = 256;

const CONTAINER_SECRET_VALUE_MAX_BYTES: usize = 32 * 1024;

fn parse_container_secret_entries(text: &str) -> Result<Vec<serde_json::Value>, String> {
    let entries = crate::devvars::parse(text)
        .map_err(|e| format!("container secret file is invalid: {e}"))?;
    if entries.is_empty() {
        return Err("container secret file must contain at least one KEY=VALUE entry".into());
    }
    if entries.len() > CONTAINER_SECRET_MAX_ENTRIES {
        return Err(format!(
            "container secret file accepts at most {CONTAINER_SECRET_MAX_ENTRIES} entries"
        ));
    }
    let mut out = Vec::with_capacity(entries.len());
    for (name, value) in entries {
        if name.len() > 128 {
            return Err("container secret names must be at most 128 bytes".into());
        }
        if value.is_empty() {
            return Err(format!("container secret '{name}' has an empty value"));
        }
        if value.len() > CONTAINER_SECRET_VALUE_MAX_BYTES || value.contains('\0') {
            return Err(format!(
                "container secret '{name}' value must be at most {CONTAINER_SECRET_VALUE_MAX_BYTES} bytes without NUL"
            ));
        }
        out.push(serde_json::json!({ "name": name, "value": value }));
    }
    Ok(out)
}

fn read_container_secret_file(path: &str) -> Result<Vec<serde_json::Value>, String> {
    let text = if path == "-" {
        read_bounded_stdin_utf8(
            PLANE_JSON_BODY_MAX_BYTES,
            "container secret file from stdin",
        )?
    } else {
        read_bounded_file_utf8(
            Path::new(path),
            PLANE_JSON_BODY_MAX_BYTES,
            "container secret file",
        )?
    };
    parse_container_secret_entries(&text)
}

pub fn reject_container_create_argv_secret(args: &[String]) -> Result<(), String> {
    if resource_option_args(args)
        .iter()
        .any(|token| token.as_str() == "--secret" || token.starts_with("--secret="))
    {
        return Err(
            "container secret values must not be passed in argv; use --secret-file <path|->".into(),
        );
    }
    Ok(())
}

fn redact_container_create_error(error: String, secret_values: &[String]) -> String {
    let mut redacted = error;
    for value in secret_values.iter().filter(|value| !value.is_empty()) {
        redacted = redacted.replace(value, "<redacted>");
    }
    redacted
}

fn parse_container_build_arg(spec: &str) -> Result<(String, String), String> {
    let Some((name, value)) = spec.split_once('=') else {
        return Err(format!("--build-arg '{spec}' must be KEY=VALUE"));
    };
    let valid_name = !name.is_empty()
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_uppercase() || b.is_ascii_lowercase() || b == b'_')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if !valid_name {
        return Err(format!(
            "--build-arg '{spec}' key must match [A-Za-z_][A-Za-z0-9_]*"
        ));
    }
    if value.len() > 4096 || value.contains('\0') {
        return Err(format!(
            "--build-arg '{name}' value must be at most 4096 bytes without NUL"
        ));
    }
    Ok((name.to_string(), value.to_string()))
}

fn valid_container_git_installation(value: &str) -> bool {
    !value.is_empty() && value.len() <= 39 && value.bytes().all(|b| b.is_ascii_digit())
}

fn valid_github_repository(value: &str) -> bool {
    let Some((owner, name)) = value.split_once('/') else {
        return false;
    };
    let valid_owner = !owner.is_empty()
        && owner.len() <= 39
        && owner
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        && owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !owner.ends_with('-');
    let valid_name = !name.is_empty()
        && name.len() <= 100
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && name != "."
        && name != "..";
    valid_owner && valid_name && !name.contains('/')
}

/// Strict subset of the `git check-ref-format --branch` grammar, without
/// shelling out to Git. The leading-dash rejection stops an option-like value
/// from reaching a downstream Git command that forgot a `--` separator; the
/// rest mirrors Git's ref grammar so the CLI never forwards a name Git rejects.
fn valid_container_git_branch(value: &str) -> bool {
    if value.is_empty()
        || value.encode_utf16().count() > 255
        || value.starts_with('-')
        || value.chars().any(|c| c.is_whitespace() || c.is_control())
        || value
            .chars()
            .any(|c| matches!(c, '~' | '^' | ':' | '?' | '*' | '[' | ']' | '\\'))
        || value.starts_with('/')
        || value.ends_with('/')
        || value.ends_with('.')
        || value.contains("//")
        || value.contains("..")
        || value.contains("@{")
        || value == "@"
    {
        return false;
    }
    value
        .split('/')
        .all(|part| !part.is_empty() && !part.starts_with('.') && !part.ends_with(".lock"))
}

fn valid_container_root_directory(value: &str) -> bool {
    if value == "." {
        return true;
    }
    if value.is_empty()
        || value.encode_utf16().count() > 1024
        || value.starts_with('/')
        || value.ends_with('/')
        || value.contains('\\')
        || value.chars().any(char::is_control)
    {
        return false;
    }
    value
        .split('/')
        .all(|part| !part.is_empty() && part != "." && part != "..")
}

fn valid_container_dockerfile_path(value: &str) -> bool {
    let windows_drive = value.len() >= 2
        && value.as_bytes()[0].is_ascii_alphabetic()
        && value.as_bytes()[1] == b':';
    !value.is_empty()
        && value.encode_utf16().count() <= 256
        && !value.contains('\0')
        && !value.starts_with('/')
        && !windows_drive
        && !value.split('/').any(|part| part == "..")
}

fn valid_container_build_target(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn container_source_connect_body(args: &[String]) -> Result<serde_json::Value, String> {
    let installation = arg(args, "--installation")
        .ok_or("containers source connect requires --installation <id>")?;
    if !valid_container_git_installation(installation) {
        return Err("--installation must be a numeric GitHub installation id".into());
    }
    let repository =
        arg(args, "--repo").ok_or("containers source connect requires --repo <owner/name>")?;
    if !valid_github_repository(repository) {
        return Err("--repo must be a GitHub repository in owner/name form".into());
    }
    let branch = arg(args, "--branch").ok_or("containers source connect requires --branch <b>")?;
    if !valid_container_git_branch(branch) {
        return Err("--branch is not a valid managed git branch name".into());
    }

    let mut body = serde_json::json!({
        "installationId": installation,
        "repository": repository,
        "branch": branch,
    });
    let object = body.as_object_mut().expect("json object literal");
    if let Some(root) = arg(args, "--root") {
        if !valid_container_root_directory(root) {
            return Err("--root must be a relative POSIX directory inside the repository".into());
        }
        object.insert("rootDirectory".into(), serde_json::json!(root));
    }
    if let Some(dockerfile) = arg(args, "--dockerfile") {
        if !valid_container_dockerfile_path(dockerfile) {
            return Err("--dockerfile must be a relative path inside the build context".into());
        }
        object.insert("dockerfilePath".into(), serde_json::json!(dockerfile));
    }
    if let Some(target) = arg(args, "--target") {
        if !valid_container_build_target(target) {
            return Err("--target must match [A-Za-z0-9_.-]{1,128}".into());
        }
        object.insert("buildTarget".into(), serde_json::json!(target));
    }

    let mut build_args = std::collections::BTreeMap::new();
    for spec in repeated_flags(args, "--build-arg") {
        let (name, value) = parse_container_build_arg(spec)?;
        if build_args.insert(name.clone(), value).is_some() {
            return Err(format!("duplicate --build-arg key '{name}'"));
        }
    }
    if build_args.len() > 32 {
        return Err("at most 32 --build-arg flags are allowed".into());
    }
    if !build_args.is_empty() {
        let encoded = serde_json::to_string(&build_args).map_err(|e| e.to_string())?;
        if encoded.len() > 65_536 {
            return Err("--build-arg values are too large in aggregate".into());
        }
        object.insert("buildArgs".into(), serde_json::json!(build_args));
    }
    Ok(body)
}

fn map_container_source_error(err: String, action: &str) -> String {
    let guidance = if err.contains("OF_GIT_INSTALLATION_NOT_OWNED") {
        Some(
            "the GitHub installation is owned by another team; choose an installation already bound to this team",
        )
    } else if err.contains("OF_GIT_REPOSITORY_NOT_OWNED") {
        Some(
            "the repository is outside the GitHub installation account; choose a repository owned by that account",
        )
    } else if err.contains("OF_IMAGE_BUILDS_DISABLED") {
        Some(
            "image builds are disabled on this control plane; enable image builds before connecting a source",
        )
    } else if err.contains("OF_BUILD_ARG_SECRET_COLLISION") {
        Some(
            "a build argument has the same name as a sealed build secret; rename the build argument or the secret",
        )
    } else {
        None
    };
    match guidance {
        Some(guidance) => format!("cannot {action} the app's GitHub source: {guidance} ({err})"),
        None => err,
    }
}

/// repeatable `--volume name:mountPath:sizeGb[:ro]`.
fn parse_container_volume(spec: &str) -> Result<serde_json::Value, String> {
    let parts: Vec<&str> = spec.split(':').collect();
    if !(3..=4).contains(&parts.len()) {
        return Err(format!(
            "--volume '{spec}' must be name:mountPath:sizeGb[:ro]"
        ));
    }
    let read_only = match parts.get(3).copied() {
        None => false,
        Some("ro") => true,
        Some(other) => {
            return Err(format!(
                "--volume '{spec}' has unknown modifier '{other}' (use 'ro')"
            ))
        }
    };
    let size_gb: u32 = parts[2]
        .parse()
        .map_err(|_| format!("--volume '{spec}' has a non-numeric sizeGb"))?;
    Ok(serde_json::json!({
        "name": parts[0],
        "mountPath": parts[1],
        "sizeGb": size_gb,
        "readOnly": read_only,
    }))
}

fn repeated_flags<'a>(args: &'a [String], name: &str) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut iter = args.iter().enumerate();
    while let Some((index, token)) = iter.next() {
        if token == "--" {
            break;
        }
        if token == name {
            if let Some(value) = args.get(index + 1) {
                out.push(value.as_str());
                iter.next();
            }
        } else if let Some(inline) = token.strip_prefix(name).and_then(|t| t.strip_prefix('=')) {
            out.push(inline);
        }
    }
    out
}

fn read_json_file_or_stdin(path: &str, label: &str) -> Result<serde_json::Value, String> {
    let raw = if path == "-" {
        let mut buf = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut buf)
            .map_err(|e| format!("read {label} from stdin: {e}"))?;
        buf
    } else {
        std::fs::read_to_string(path).map_err(|e| format!("read {label} '{path}': {e}"))?
    };
    if raw.len() > 1024 * 1024 {
        return Err(format!("{label} must be at most 1 MiB of JSON"));
    }
    serde_json::from_str(&raw).map_err(|e| format!("{label} is not valid JSON: {e}"))
}

pub async fn cmd_apps(args: &[String]) -> Result<(), String> {
    use crate::cli::apps::{APPS_BARE_FLAGS, APPS_USAGE};
    let pos = positional_with_bare(args, APPS_BARE_FLAGS);
    let action = pos.first().map(String::as_str).unwrap_or("");
    let arity_ok = match action {
        "deploy" => pos.len() <= 2,
        "list" | "ls" => pos.len() == 1,
        "deployments" | "logs" => pos.len() == 2,
        _ => false,
    };
    if !arity_ok {
        return Err(APPS_USAGE.into());
    }
    let (value_options, bare_options): (&[&str], &[&str]) = match action {
        "deploy" => (
            &[
                "--profile",
                "--name",
                "--dockerfile",
                "--target",
                "--build-arg",
                "--port",
                "--instance",
                "--timeout",
            ],
            &[
                "--include-secrets",
                "--detach",
                "--print-dockerfile",
                "--eject",
            ],
        ),
        "logs" => (
            &["--profile", "--limit", "--level", "--q"],
            &["--follow", "--json"],
        ),
        _ => (&["--profile"], &["--json"]),
    };
    validate_resource_option_syntax_repeatable(
        resource_option_args(args),
        value_options,
        bare_options,
        "of apps",
        &["--build-arg"],
    )?;
    crate::cli::apps::cmd_apps(args, &pos).await
}

pub async fn cmd_containers(args: &[String]) -> Result<(), String> {
    let pos = positional(args);
    let action = pos.first().map(String::as_str).unwrap_or("");
    if action == "build-env" {
        return cmd_containers_build_env(args).await;
    }
    // Refuse secret values in argv before any other parsing, including the
    // arity check, so every `create` invocation gets the same actionable
    // error and no request can be attempted with a value typed on the
    // command line.
    if action == "create" {
        reject_container_create_argv_secret(args)?;
    }
    let arity_ok = match action {
        "list" | "ls" | "templates" => pos.len() == 1,
        "info" | "delete" | "rm" | "restart" | "deployments" | "logs" => pos.len() == 2,
        "rollback" => pos.len() == 2,
        "create" => pos.len() == 2,
        "builds" => {
            (pos.len() == 2) || (pos.get(1).map(String::as_str) == Some("logs") && pos.len() == 4)
        }
        "source" => {
            matches!(
                pos.get(1).map(String::as_str),
                Some("show" | "connect" | "disconnect")
            ) && pos.len() == 3
        }
        _ => false,
    };
    if !arity_ok {
        return Err(CONTAINERS_USAGE.into());
    }
    // Strict option syntax per action; everything else fails closed.
    let (value_options, bare_options): (&[&str], &[&str]) = match action {
        "create" => (
            &[
                "--profile",
                "--file",
                "--image",
                "--port",
                "--env",
                "--var",
                "--secret-file",
                "--instance",
                "--replicas",
                "--volume",
                "--project",
                "--environment",
                "--restart-policy",
                "--credential",
            ],
            &["--auto-domain"],
        ),
        "delete" | "rm" => (&["--profile"], &["--purge-volumes"]),
        "rollback" => (&["--profile", "--deployment"], &[]),
        "logs" => (&["--profile", "--limit", "--level", "--q"], &["--json"]),
        "builds" if pos.get(1).map(String::as_str) == Some("logs") => {
            (&["--profile"], &["--follow"])
        }
        "builds" => (&["--profile", "--limit"], &["--json"]),
        "source" if pos.get(1).map(String::as_str) == Some("connect") => (
            &[
                "--profile",
                "--installation",
                "--repo",
                "--branch",
                "--root",
                "--dockerfile",
                "--target",
                "--build-arg",
            ],
            &[],
        ),
        "source" if pos.get(1).map(String::as_str) == Some("show") => (&["--profile"], &["--json"]),
        "source" if pos.get(1).map(String::as_str) == Some("disconnect") => (&["--profile"], &[]),
        _ => (&["--profile"], &["--json"]),
    };
    validate_resource_option_syntax_repeatable(
        resource_option_args(args),
        value_options,
        bare_options,
        "of containers",
        &["--port", "--env", "--var", "--volume", "--build-arg"],
    )?;
    let (client, cell, team) = plane_context(args).await?;
    let base = format!("/api/v1/cells/{cell}/teams/{team}/containers");
    match action {
        "list" | "ls" => print_json(&client.get(&base).await?),
        "templates" => print_json(
            &client
                .get(&format!(
                    "/api/v1/cells/{cell}/teams/{team}/container-templates"
                ))
                .await?,
        ),
        "info" => {
            let name = crate::plane::id_segment(pos.get(1).expect("arity checked"))?;
            print_json(&client.get(&format!("{base}/{name}")).await?)
        }
        "deployments" => {
            let name = crate::plane::id_segment(pos.get(1).expect("arity checked"))?;
            print_json(&client.get(&format!("{base}/{name}/deployments")).await?)
        }
        "builds" => {
            if pos.get(1).map(String::as_str) == Some("logs") {
                let name = crate::plane::id_segment(pos.get(2).expect("arity checked"))?;
                let build_id = pos.get(3).expect("arity checked");
                if !valid_container_build_id(build_id) {
                    return Err(
                        "containers builds logs requires a build id of 1-64 letters, digits, '_' or '-'"
                            .into(),
                    );
                }
                let follow = args.iter().any(|a| a == "--follow");
                print_container_build_logs(&client, &base, &name, build_id, follow).await?;
                return Ok(());
            }
            let name = crate::plane::id_segment(pos.get(1).expect("arity checked"))?;
            let limit = num_flag::<u32>(args, "--limit")?;
            if let Some(limit) = limit {
                if !(1..=100).contains(&limit) {
                    return Err("--limit must be within 1..=100 for container builds".into());
                }
            }
            let deployments = client
                .get(&format!("{base}/{name}/deployments"))
                .await
                .map_err(|e| map_container_build_error(e, "list image builds for the app"))?;
            let builds = container_builds(&deployments, limit.map(|value| value as usize));
            print_json(&serde_json::json!({ "builds": builds }));
        }
        "logs" => {
            let name = crate::plane::id_segment(pos.get(1).expect("arity checked"))?;
            let mut query = Vec::new();
            if let Some(limit) = num_flag::<u32>(args, "--limit")? {
                query.push(format!("limit={limit}"));
            }
            if let Some(level) = arg(args, "--level") {
                query.push(format!("level={}", urlencoding_encode(level)));
            }
            if let Some(q) = arg(args, "--q") {
                query.push(format!("q={}", urlencoding_encode(q)));
            }
            let suffix = if query.is_empty() {
                String::new()
            } else {
                format!("?{}", query.join("&"))
            };
            print_json(&client.get(&format!("{base}/{name}/logs{suffix}")).await?)
        }
        "create" => {
            let name = pos.get(1).expect("arity checked");
            let body = if let Some(file) = arg(args, "--file") {
                let rejected: Vec<&str> = [
                    "--image",
                    "--port",
                    "--env",
                    "--var",
                    "--secret-file",
                    "--instance",
                    "--replicas",
                    "--volume",
                    "--project",
                    "--environment",
                    "--restart-policy",
                    "--credential",
                ]
                .into_iter()
                .filter(|flag| arg(args, flag).is_some() || !repeated_flags(args, flag).is_empty())
                .collect();
                if !rejected.is_empty() {
                    return Err(format!(
                        "--file cannot be combined with {}",
                        rejected.join(", ")
                    ));
                }
                if args.iter().any(|a| a == "--auto-domain") {
                    return Err("--file cannot be combined with --auto-domain".into());
                }
                let mut body = read_json_file_or_stdin(file, "container create file")?;
                let object = body
                    .as_object_mut()
                    .ok_or("container create file must be a JSON object")?;
                match object.get("name").and_then(|v| v.as_str()) {
                    Some(existing) if existing != name => {
                        return Err(format!(
                            "container create file name '{existing}' does not match '{name}'"
                        ));
                    }
                    Some(_) => {}
                    None => {
                        object.insert("name".into(), serde_json::Value::String(name.to_string()));
                    }
                }
                body
            } else {
                let image = arg(args, "--image")
                    .ok_or("containers create requires --image <ref> (or --file <json|->)")?;
                let ports: Vec<serde_json::Value> = repeated_flags(args, "--port")
                    .into_iter()
                    .map(parse_container_port)
                    .collect::<Result<_, _>>()?;
                if ports.is_empty() {
                    return Err(
                        "containers create requires at least one --port <name:containerPort[:http|tcp]>"
                            .into(),
                    );
                }
                let env: Vec<serde_json::Value> = repeated_flags(args, "--env")
                    .into_iter()
                    .chain(repeated_flags(args, "--var"))
                    .map(|spec| parse_container_env(spec, "--env"))
                    .collect::<Result<_, _>>()?;
                let secrets = match arg(args, "--secret-file") {
                    Some(path) => read_container_secret_file(path)?,
                    None => Vec::new(),
                };
                let volumes: Vec<serde_json::Value> = repeated_flags(args, "--volume")
                    .into_iter()
                    .map(parse_container_volume)
                    .collect::<Result<_, _>>()?;
                let restart_policy = match arg(args, "--restart-policy") {
                    None => None,
                    Some(policy @ ("always" | "onFailure")) => Some(policy),
                    Some(_) => {
                        return Err("--restart-policy must be always or onFailure".into());
                    }
                };
                let mut body = serde_json::json!({
                    "name": name,
                    "image": image,
                    "ports": ports,
                });
                let object = body.as_object_mut().expect("json object literal");
                if !env.is_empty() {
                    object.insert("env".into(), serde_json::Value::Array(env));
                }
                if !secrets.is_empty() {
                    object.insert("secrets".into(), serde_json::Value::Array(secrets));
                }
                if !volumes.is_empty() {
                    object.insert("volumes".into(), serde_json::Value::Array(volumes));
                }
                // The plane requires `instance`; default to the `basic` preset.
                let instance = arg(args, "--instance").unwrap_or("basic");
                object.insert("instance".into(), serde_json::json!(instance));
                if let Some(replicas) = num_flag::<u32>(args, "--replicas")? {
                    object.insert("replicas".into(), serde_json::json!(replicas));
                }
                if let Some(project) = arg(args, "--project") {
                    object.insert("project".into(), serde_json::json!(project));
                }
                if let Some(environment) = arg(args, "--environment") {
                    object.insert("environment".into(), serde_json::json!(environment));
                }
                if let Some(policy) = restart_policy {
                    object.insert("restartPolicy".into(), serde_json::json!(policy));
                }
                if args.iter().any(|a| a == "--auto-domain") {
                    object.insert("autoDomain".into(), serde_json::json!(true));
                }
                if let Some(credential) = arg(args, "--credential") {
                    object.insert("imageCredentialRef".into(), serde_json::json!(credential));
                }
                body
            };
            let secret_values: Vec<String> = body
                .get("secrets")
                .and_then(|entries| entries.as_array())
                .map(|entries| {
                    entries
                        .iter()
                        .filter_map(|entry| entry.get("value").and_then(|value| value.as_str()))
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            print_json(
                &client
                    .post(&base, body)
                    .await
                    .map_err(|e| redact_container_create_error(e, &secret_values))?,
            )
        }
        "source" => {
            let subaction = pos.get(1).expect("arity checked").as_str();
            let name = crate::plane::id_segment(pos.get(2).expect("arity checked"))?;
            let binding = format!("{base}/{name}/git-deploy/binding");
            match subaction {
                "show" => print_json(
                    &client
                        .get(&binding)
                        .await
                        .map_err(|e| map_container_source_error(e, "show"))?,
                ),
                "connect" => {
                    let body = container_source_connect_body(args)?;
                    print_json(
                        &client
                            .put(&binding, body)
                            .await
                            .map_err(|e| map_container_source_error(e, "connect"))?,
                    )
                }
                "disconnect" => print_json(
                    &client
                        .delete(&binding)
                        .await
                        .map_err(|e| map_container_source_error(e, "disconnect"))?,
                ),
                _ => unreachable!("containers source arity validation rejects unknown actions"),
            }
        }
        "delete" | "rm" => {
            let name = crate::plane::id_segment(pos.get(1).expect("arity checked"))?;
            let suffix = if args.iter().any(|a| a == "--purge-volumes") {
                "?purgeVolumes=1"
            } else {
                ""
            };
            print_json(&client.delete(&format!("{base}/{name}{suffix}")).await?)
        }
        "restart" => {
            let name = crate::plane::id_segment(pos.get(1).expect("arity checked"))?;
            print_json(
                &client
                    .post(&format!("{base}/{name}/restart"), serde_json::json!({}))
                    .await?,
            )
        }
        "rollback" => {
            let name = crate::plane::id_segment(pos.get(1).expect("arity checked"))?;
            let deployment = arg(args, "--deployment")
                .ok_or("containers rollback requires --deployment <id>")?;
            print_json(
                &client
                    .post(
                        &format!("{base}/{name}/rollback"),
                        serde_json::json!({ "deploymentId": deployment }),
                    )
                    .await?,
            )
        }
        _ => unreachable!("containers arity validation rejects unknown actions"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::args::argv;

    #[test]
    fn container_source_connect_body_shape_and_validation() {
        let body = container_source_connect_body(&argv(&[
            "source",
            "connect",
            "web",
            "--installation",
            "123456789",
            "--repo",
            "OpenFlare-Test/app-source",
            "--branch",
            "main",
            "--root",
            "apps/web",
            "--dockerfile",
            "apps/web/Dockerfile",
            "--target",
            "production",
            "--build-arg",
            "NODE_ENV=production",
            "--build-arg=PUBLIC_HINT=yes",
        ]))
        .unwrap();
        assert_eq!(
            body,
            serde_json::json!({
                "installationId": "123456789",
                "repository": "OpenFlare-Test/app-source",
                "branch": "main",
                "rootDirectory": "apps/web",
                "dockerfilePath": "apps/web/Dockerfile",
                "buildTarget": "production",
                "buildArgs": {
                    "NODE_ENV": "production",
                    "PUBLIC_HINT": "yes",
                },
            })
        );

        let minimal = container_source_connect_body(&argv(&[
            "source",
            "connect",
            "web",
            "--installation",
            "123456789",
            "--repo",
            "OpenFlare-Test/app-source",
            "--branch",
            "release/2026-12",
        ]))
        .unwrap();
        assert_eq!(
            minimal,
            serde_json::json!({
                "installationId": "123456789",
                "repository": "OpenFlare-Test/app-source",
                "branch": "release/2026-12",
            })
        );

        for (args, needle) in [
            (
                argv(&[
                    "source", "connect", "web", "--repo", "o/r", "--branch", "main",
                ]),
                "--installation",
            ),
            (
                argv(&[
                    "source",
                    "connect",
                    "web",
                    "--installation",
                    "abc",
                    "--repo",
                    "o/r",
                    "--branch",
                    "main",
                ]),
                "numeric",
            ),
            (
                argv(&[
                    "source",
                    "connect",
                    "web",
                    "--installation",
                    "1",
                    "--repo",
                    "owner/repo/extra",
                    "--branch",
                    "main",
                ]),
                "owner/name",
            ),
            (
                argv(&[
                    "source",
                    "connect",
                    "web",
                    "--installation",
                    "1",
                    "--repo",
                    "owner/repo",
                    "--branch",
                    "bad..branch",
                ]),
                "branch",
            ),
            (
                argv(&[
                    "source",
                    "connect",
                    "web",
                    "--installation",
                    "1",
                    "--repo",
                    "owner/repo",
                    "--branch",
                    "main",
                    "--root",
                    "../outside",
                ]),
                "--root",
            ),
            (
                argv(&[
                    "source",
                    "connect",
                    "web",
                    "--installation",
                    "1",
                    "--repo",
                    "owner/repo",
                    "--branch",
                    "main",
                    "--build-arg",
                    "1BAD=x",
                ]),
                "[A-Za-z_]",
            ),
        ] {
            let err = container_source_connect_body(&args).unwrap_err();
            assert!(err.contains(needle), "{err} does not contain {needle}");
        }

        let duplicate = container_source_connect_body(&argv(&[
            "source",
            "connect",
            "web",
            "--installation",
            "1",
            "--repo",
            "owner/repo",
            "--branch",
            "main",
            "--build-arg",
            "A=one",
            "--build-arg",
            "A=two",
        ]))
        .unwrap_err();
        assert!(
            duplicate.contains("duplicate --build-arg key"),
            "{duplicate}"
        );
    }

    #[test]
    fn container_source_connect_rejects_option_like_and_malformed_branches() {
        let connect = |branch: &str| {
            container_source_connect_body(&argv(&[
                "source",
                "connect",
                "web",
                "--installation",
                "1",
                "--repo",
                "owner/repo",
                "--branch",
                branch,
            ]))
        };

        // A branch beginning with '-' is read as a Git option by any
        // downstream command that does not put the value after '--'. The
        // body builder must fail before the request is sent, so no binding
        // is created, replaced or looked up for these values.
        for branch in [
            "-main",
            "--upload-pack=evil",
            "-",
            "release/topic.",
            "feature/.hidden",
            "feature/topic.lock",
            "feature/topic.lock/sub",
            "feature/topic@{1}",
        ] {
            let err = connect(branch).expect_err(branch);
            assert!(err.contains("--branch"), "{branch}: {err}");
        }

        for branch in [
            "main",
            "release/2026-12",
            "feature/login",
            "refs/heads/main",
            "v1.0",
            "a-",
        ] {
            let body = connect(branch).unwrap_or_else(|err| panic!("{branch}: {err}"));
            assert_eq!(
                body.get("branch").and_then(serde_json::Value::as_str),
                Some(branch)
            );
        }
    }

    #[test]
    fn container_source_error_mapping_is_actionable() {
        let err = map_container_source_error(
            "plane API HTTP 403 [OF_GIT_INSTALLATION_NOT_OWNED]: GitHub installation is not owned by this team".to_string(),
            "connect",
        );
        assert!(
            err.contains("cannot connect the app's GitHub source"),
            "{err}"
        );
        assert!(err.contains("owned by another team"), "{err}");
        assert!(err.contains("choose an installation"), "{err}");
        let collision = map_container_source_error(
            "plane API HTTP 400 [OF_BUILD_ARG_SECRET_COLLISION]: Build argument TOKEN collides"
                .to_string(),
            "connect",
        );
        assert!(collision.contains("sealed build secret"), "{collision}");
        let unknown = "plane API HTTP 404 [OF_GIT_BINDING_NOT_FOUND]: missing".to_string();
        assert_eq!(map_container_source_error(unknown.clone(), "show"), unknown);
    }

    #[test]
    fn container_build_env_secret_is_an_action_local_bare_flag() {
        let create = argv(&["create", "web", "--secret-file", "-"]);
        assert_eq!(positional(&create), vec!["create", "web"]);
        let build_env = argv(&["build-env", "set", "web", "NPM_TOKEN", "--secret"]);
        assert_eq!(
            positional_with_bare(&build_env, &["--secret"]),
            vec!["build-env", "set", "web", "NPM_TOKEN"]
        );
    }

    #[test]
    fn container_create_secret_file_entries_are_bounded_without_value_leaks() {
        let entries =
            parse_container_secret_entries("TOKEN=shh\nexport SECOND='two words'\n").unwrap();
        assert_eq!(
            entries,
            vec![
                serde_json::json!({"name": "SECOND", "value": "two words"}),
                serde_json::json!({"name": "TOKEN", "value": "shh"}),
            ]
        );
        assert!(parse_container_secret_entries("# no entries\n")
            .unwrap_err()
            .contains("at least one"));
        let malformed = parse_container_secret_entries("TOKEN=shh\nBROKEN\n").unwrap_err();
        assert!(malformed.contains("line 2"), "{malformed}");
        assert!(!malformed.contains("shh"), "{malformed}");
        assert!(parse_container_secret_entries("TOKEN=\n")
            .unwrap_err()
            .contains("empty value"));
        assert!(parse_container_secret_entries("TOKEN=a\0b\n")
            .unwrap_err()
            .contains("without NUL"));
        let oversized = format!(
            "TOKEN={}\n",
            "x".repeat(CONTAINER_SECRET_VALUE_MAX_BYTES + 1)
        );
        assert!(parse_container_secret_entries(&oversized)
            .unwrap_err()
            .contains("at most"));
        let redacted = redact_container_create_error(
            "plane echoed shh back".to_string(),
            &["shh".to_string()],
        );
        assert_eq!(redacted, "plane echoed <redacted> back");
    }

    #[test]
    fn container_create_rejects_legacy_secret_argv_without_echoing_it() {
        for args in [
            argv(&["create", "web", "--secret", "TOKEN=needless-secret"]),
            argv(&["create", "web", "--secret=TOKEN=needless-secret"]),
        ] {
            let err = reject_container_create_argv_secret(&args).unwrap_err();
            assert!(err.contains("must not be passed in argv"), "{err}");
            assert!(!err.contains("needless-secret"), "{err}");
        }
        assert!(reject_container_create_argv_secret(&argv(&[
            "create",
            "web",
            "--secret-file",
            "-",
        ]))
        .is_ok());
    }

    #[tokio::test]
    async fn container_create_refuses_argv_secret_before_plane_context() {
        for args in [
            argv(&[
                "create",
                "web",
                "--image",
                "nginx:latest",
                "--port",
                "http:80",
                "--secret",
                "TOKEN=dispatch-secret",
            ]),
            argv(&[
                "create",
                "web",
                "--image",
                "nginx:latest",
                "--port",
                "http:80",
                "--secret=TOKEN=dispatch-secret",
            ]),
            // Malformed arity must not fall back to a usage error that hides
            // the argv exposure.
            argv(&["create", "--secret", "TOKEN=dispatch-secret"]),
        ] {
            let err = cmd_containers(&args)
                .await
                .expect_err("secret values in argv must be refused");
            assert!(err.contains("must not be passed in argv"), "{err}");
            assert!(!err.contains("dispatch-secret"), "{err}");
        }
    }
}
