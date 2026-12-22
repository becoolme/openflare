//! `of apps`: deploy a local directory as a standalone container app and
//! inspect it.
//!
//! An "app" is what the plane API calls a team container. `of apps deploy`
//! packs the directory (honouring `.dockerignore`), uploads it as a build
//! context, creates the app when it does not exist yet, queues an image build
//! and follows the build and rollout until the app is live or fails.

use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::build_context::{self, DockerIgnore};
use crate::plane::PlaneClient;

use super::args::{arg, num_flag, url_component};
use super::container_builds::{map_container_build_error, print_new_container_build_stages};
use super::output::print_json;
use super::plane::plane_context;

/// Options that take no value, for `positional_with_bare`.
pub const APPS_BARE_FLAGS: &[&str] = &[
    "--detach",
    "--print-dockerfile",
    "--eject",
    "--include-secrets",
    "--follow",
    "--json",
];

/// How long a deploy waits for the new revision to report ready replicas
/// after its image build succeeded.
const DEFAULT_READY_TIMEOUT_SECS: u64 = 300;
/// Ceiling for one build context upload request.
const UPLOAD_TIMEOUT: Duration = Duration::from_secs(15 * 60);
const POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Options accepted by `of apps deploy`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DeployOptions {
    pub path: PathBuf,
    pub name: Option<String>,
    pub dockerfile: Option<String>,
    pub target: Option<String>,
    pub build_args: Vec<(String, String)>,
    pub port: Option<u16>,
    pub instance: Option<String>,
    pub include_secrets: bool,
    pub detach: bool,
    pub print_dockerfile: bool,
    pub eject: bool,
    pub ready_timeout: Duration,
}

/// Parse a `--build-arg KEY=VALUE` value the way the plane validates it.
pub fn parse_build_arg(raw: &str) -> Result<(String, String), String> {
    let (key, value) = raw
        .split_once('=')
        .ok_or_else(|| format!("--build-arg '{raw}' must be KEY=VALUE"))?;
    let mut chars = key.chars();
    let valid_key = chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !valid_key {
        return Err(format!(
            "--build-arg key '{key}' must start with a letter or '_' and use only letters, digits and '_'"
        ));
    }
    if value.len() > 4096 || value.contains('\0') {
        return Err(format!(
            "--build-arg {key} value must be at most 4096 bytes with no NUL"
        ));
    }
    Ok((key.to_string(), value.to_string()))
}

/// Validate a `--target` build stage name.
pub fn valid_build_target(target: &str) -> bool {
    (1..=128).contains(&target.len())
        && target
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// Whether `name` is a valid app (container) name.
pub fn valid_app_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (1..=63).contains(&bytes.len())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        && bytes[0] != b'-'
        && bytes[bytes.len() - 1] != b'-'
}

/// Derive an app name from a directory name: lower-case it, turn every run
/// of other characters into a single '-', and trim to 63 characters.
pub fn app_name_from_dir(dir: &str) -> Option<String> {
    let mut out = String::new();
    for c in dir.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    let trimmed: String = out.trim_matches('-').chars().take(63).collect();
    let trimmed = trimmed.trim_end_matches('-').to_string();
    valid_app_name(&trimmed).then_some(trimmed)
}

/// Parse the `of apps deploy` arguments. Option syntax (unknown and
/// duplicated flags) is validated by the dispatcher before this runs.
pub fn parse_deploy_options(
    args: &[String],
    positional: &[String],
) -> Result<DeployOptions, String> {
    if positional.len() > 2 {
        return Err("of apps deploy takes at most one path".into());
    }
    let path = PathBuf::from(positional.get(1).map(String::as_str).unwrap_or("."));
    let name = arg(args, "--name").map(str::to_string);
    if let Some(name) = &name {
        if !valid_app_name(name) {
            return Err(format!(
                "--name '{name}' must be 1-63 lower-case letters, digits or '-', starting and ending with a letter or digit"
            ));
        }
    }
    let target = arg(args, "--target").map(str::to_string);
    if let Some(target) = &target {
        if !valid_build_target(target) {
            return Err("--target must be 1-128 letters, digits, '_', '.' or '-'".into());
        }
    }
    let mut build_args = Vec::new();
    for raw in repeated(args, "--build-arg") {
        let (key, value) = parse_build_arg(raw)?;
        if build_args.iter().any(|(k, _)| *k == key) {
            return Err(format!("--build-arg {key} is given more than once"));
        }
        build_args.push((key, value));
    }
    if build_args.len() > 32 {
        return Err("at most 32 --build-arg values are allowed".into());
    }
    let port = match num_flag::<u32>(args, "--port")? {
        Some(port) if (1..=65535).contains(&port) => Some(port as u16),
        Some(_) => return Err("--port must be within 1..=65535".into()),
        None => None,
    };
    let ready_timeout = match num_flag::<u64>(args, "--timeout")? {
        Some(0) => return Err("--timeout must be at least 1 second".into()),
        Some(secs) => Duration::from_secs(secs),
        None => Duration::from_secs(DEFAULT_READY_TIMEOUT_SECS),
    };
    let flag = |name: &str| {
        args.iter()
            .take_while(|a| a.as_str() != "--")
            .any(|a| a == name)
    };
    let opts = DeployOptions {
        path,
        name,
        dockerfile: arg(args, "--dockerfile").map(str::to_string),
        target,
        build_args,
        port,
        instance: arg(args, "--instance").map(str::to_string),
        include_secrets: flag("--include-secrets"),
        detach: flag("--detach"),
        print_dockerfile: flag("--print-dockerfile"),
        eject: flag("--eject"),
        ready_timeout,
    };
    if opts.print_dockerfile && opts.eject {
        return Err("--print-dockerfile and --eject cannot be combined".into());
    }
    if (opts.print_dockerfile || opts.eject) && opts.dockerfile.is_some() {
        return Err(
            "--print-dockerfile and --eject show the generated Dockerfile; they cannot be combined with --dockerfile"
                .into(),
        );
    }
    Ok(opts)
}

fn repeated<'a>(args: &'a [String], name: &str) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let token = &args[i];
        if token == "--" {
            break;
        }
        if token == name {
            if let Some(value) = args.get(i + 1) {
                out.push(value.as_str());
                i += 1;
            }
        } else if let Some(inline) = token.strip_prefix(name).and_then(|t| t.strip_prefix('=')) {
            out.push(inline);
        }
        i += 1;
    }
    out
}

/// Entry point for `of apps <action> ...`.
pub async fn cmd_apps(args: &[String], positional: &[String]) -> Result<(), String> {
    let action = positional.first().map(String::as_str).unwrap_or("");
    match action {
        "deploy" => {
            let opts = parse_deploy_options(args, positional)?;
            let (client, cell, team) = plane_context(args).await?;
            deploy(&client, &cell, &team, &opts).await
        }
        "list" | "ls" => {
            let (client, cell, team) = plane_context(args).await?;
            let data = client
                .get(&containers_base(&cell, &team))
                .await
                .map_err(map_auth_error)?;
            if super::output::json_mode(args) {
                print_json(&data);
            } else {
                print_app_table(&data);
            }
            Ok(())
        }
        "deployments" => {
            let name = crate::plane::id_segment(&positional[1])?;
            let (client, cell, team) = plane_context(args).await?;
            let data = client
                .get(&format!(
                    "{}/{name}/deployments",
                    containers_base(&cell, &team)
                ))
                .await
                .map_err(map_auth_error)?;
            if super::output::json_mode(args) {
                print_json(&data);
            } else {
                print_deployment_table(&data);
            }
            Ok(())
        }
        "logs" => {
            let name = crate::plane::id_segment(&positional[1])?;
            let (client, cell, team) = plane_context(args).await?;
            app_logs(&client, &containers_base(&cell, &team), &name, args).await
        }
        _ => Err(APPS_USAGE.into()),
    }
}

pub const APPS_USAGE: &str = "usage: of apps deploy [path] [--name <app>] [--dockerfile <path>] [--target <stage>] [--build-arg K=V]... [--port <n>] [--instance <preset>] [--include-secrets] [--detach] [--timeout <secs>] [--print-dockerfile|--eject]
       of apps list [--json]
       of apps deployments <name> [--json]
       of apps logs <name> [--limit <n>] [--level <level>] [--q <text>] [--follow] [--json]";

fn containers_base(cell: &str, team: &str) -> String {
    format!("/api/v1/cells/{cell}/teams/{team}/containers")
}

/// Rewrite authentication failures into a sign-in hint; leave other plane
/// errors untouched.
pub fn map_auth_error(err: String) -> String {
    if err.contains("plane API HTTP 401") {
        format!(
            "{err}\nthe plane rejected the saved credential; {}",
            crate::plane::sign_in_hint()
        )
    } else if err.contains("plane API HTTP 403") {
        format!(
            "{err}\nthe signed-in credential is not allowed to do this; deploying apps needs the containers:write scope (members also need the deployer role and container deploys enabled for the team)"
        )
    } else {
        err
    }
}

/// Image build settings advertised by the plane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildSettings {
    pub enabled: bool,
    pub max_upload_bytes: u64,
}

pub fn parse_build_settings(data: &serde_json::Value) -> Result<BuildSettings, String> {
    let enabled = data
        .get("enabled")
        .and_then(serde_json::Value::as_bool)
        .ok_or("plane image build settings have no 'enabled' flag")?;
    let max_upload_bytes = data
        .get("maxUploadBytes")
        .and_then(serde_json::Value::as_u64)
        .filter(|n| *n > 0)
        .ok_or("plane image build settings have no positive 'maxUploadBytes'")?;
    Ok(BuildSettings {
        enabled,
        max_upload_bytes,
    })
}

fn mib(bytes: u64) -> String {
    format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
}

/// Which build strategy the deploy pins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Strategy {
    /// Build the given context-relative Dockerfile.
    Dockerfile(String),
    /// Let the plane generate a Dockerfile from the detected framework.
    Generated,
}

/// Build the `source` object for create and deploy requests.
pub fn upload_source(
    upload_id: &str,
    strategy: &Strategy,
    opts: &DeployOptions,
) -> serde_json::Value {
    let mut source = serde_json::Map::new();
    source.insert("upload".into(), serde_json::json!(upload_id));
    match strategy {
        Strategy::Dockerfile(path) => {
            source.insert("strategy".into(), serde_json::json!("dockerfile"));
            source.insert("dockerfile".into(), serde_json::json!(path));
            if let Some(target) = &opts.target {
                source.insert("target".into(), serde_json::json!(target));
            }
        }
        Strategy::Generated => {
            source.insert("strategy".into(), serde_json::json!("generated"));
            if let Some(port) = opts.port {
                source.insert("overrides".into(), serde_json::json!({ "port": port }));
            }
        }
    }
    if !opts.build_args.is_empty() {
        let args: serde_json::Map<String, serde_json::Value> = opts
            .build_args
            .iter()
            .map(|(k, v)| (k.clone(), serde_json::json!(v)))
            .collect();
        source.insert("buildArgs".into(), serde_json::Value::Object(args));
    }
    serde_json::Value::Object(source)
}

/// Build the create-app request body for an upload-backed app.
pub fn create_app_body(
    name: &str,
    port: u16,
    instance: &str,
    source: serde_json::Value,
) -> serde_json::Value {
    serde_json::json!({
        "name": name,
        "ports": [{ "name": "http", "containerPort": port, "protocol": "http" }],
        "instance": instance,
        "autoDomain": true,
        "source": source,
    })
}

/// What the detection preview says about the upload.
#[derive(Debug, Clone, PartialEq)]
pub enum Detection {
    Plan {
        strategy: String,
        framework: Option<String>,
        confidence: Option<String>,
        evidence: Vec<String>,
        dockerfile: Option<String>,
        dockerignore: Option<String>,
        port: Option<u16>,
    },
    Failed {
        code: String,
        message: String,
        checked: Vec<String>,
    },
}

fn strings(value: Option<&serde_json::Value>) -> Vec<String> {
    value
        .and_then(serde_json::Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(serde_json::Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn port_value(value: Option<&serde_json::Value>) -> Option<u16> {
    value
        .and_then(serde_json::Value::as_u64)
        .filter(|p| (1..=65535).contains(p))
        .map(|p| p as u16)
}

/// Parse a `detection-preview` response. Returns the detection plus the
/// plane's port hint (from detection or the Dockerfile's `EXPOSE`).
pub fn parse_detection(data: &serde_json::Value) -> Result<(Detection, Option<u16>), String> {
    let port_hint = port_value(data.get("portHint"));
    let outer = data
        .get("plan")
        .ok_or("plane detection preview has no plan")?;
    let ok = outer
        .get("ok")
        .and_then(serde_json::Value::as_bool)
        .ok_or("plane detection preview plan has no 'ok' flag")?;
    if !ok {
        let error = outer.get("error").cloned().unwrap_or_default();
        let field = |key: &str| {
            error
                .get(key)
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_string()
        };
        return Ok((
            Detection::Failed {
                code: field("code"),
                message: field("message"),
                checked: strings(error.get("checked")),
            },
            port_hint,
        ));
    }
    let plan = outer
        .get("plan")
        .ok_or("plane detection preview has no plan body")?;
    let text =
        |v: Option<&serde_json::Value>| v.and_then(serde_json::Value::as_str).map(str::to_string);
    let detection = plan.get("detection");
    let mut evidence = strings(plan.get("evidence"));
    if evidence.is_empty() {
        evidence = strings(detection.and_then(|d| d.get("evidence")));
    }
    Ok((
        Detection::Plan {
            strategy: text(plan.get("strategy")).unwrap_or_default(),
            framework: text(detection.and_then(|d| d.get("framework"))),
            confidence: text(detection.and_then(|d| d.get("confidence"))),
            evidence,
            dockerfile: text(plan.get("dockerfile")),
            dockerignore: text(plan.get("dockerignore")),
            port: port_value(plan.get("port")),
        },
        port_hint,
    ))
}

/// The error shown when neither a Dockerfile nor a framework was found.
pub fn detection_failure_message(code: &str, message: &str, checked: &[String]) -> String {
    let mut out = String::from("no Dockerfile was found and the plane could not generate one");
    if !code.is_empty() {
        out.push_str(&format!(" [{code}]"));
    }
    if !message.is_empty() {
        out.push_str(&format!(": {message}"));
    }
    if !checked.is_empty() {
        out.push_str(&format!("\nchecked: {}", checked.join(", ")));
    }
    out.push_str("\nadd a Dockerfile to the directory, or pass --dockerfile <path>");
    out
}

async fn detection_preview(
    client: &PlaneClient,
    base: &str,
    name: &str,
    upload_id: &str,
) -> Result<(Detection, Option<u16>), String> {
    let path = format!(
        "{base}/{name}/uploads/{}/detection-preview",
        url_component(upload_id)
    );
    let mut attempt = 0;
    loop {
        attempt += 1;
        match client.get(&path).await {
            Ok(data) => return parse_detection(&data),
            Err(err) if err.contains("OF_BUILD_CONTEXT_DETECTION_BUSY") && attempt < 10 => {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            Err(err) => return Err(map_auth_error(err)),
        }
    }
}

fn print_detection(detection: &Detection) {
    if let Detection::Plan {
        framework,
        confidence,
        evidence,
        ..
    } = detection
    {
        let framework = framework.as_deref().unwrap_or("unknown framework");
        let confidence = confidence
            .as_deref()
            .map(|c| format!(" ({c} confidence)"))
            .unwrap_or_default();
        eprintln!("No Dockerfile found; detected {framework}{confidence}.");
        for line in evidence {
            eprintln!(
                "  - {}",
                super::container_builds::escape_build_log_control_chars(line)
            );
        }
        eprintln!("Building with the Dockerfile the plane generates for it (see it with --print-dockerfile).");
    }
}

fn map_upload_error(err: String, max_upload_bytes: u64) -> String {
    if err.contains("OF_BUILD_CONTEXT_TOO_LARGE") {
        format!(
            "{err}\nthe packed build context is larger than this plane's upload limit of {}; add large or generated folders to .dockerignore",
            mib(max_upload_bytes)
        )
    } else if err.contains("OF_IMAGE_BUILDS_DISABLED") {
        format!("{err}\nimage builds are turned off on this plane; ask the operator to enable them")
    } else if err.contains("OF_BUILD_QUOTA_EXCEEDED") {
        format!("{err}\nthe team's build storage or build quota is used up; wait for earlier uploads to expire or ask the operator to raise it")
    } else {
        map_auth_error(err)
    }
}

/// Ask for the app's HTTP port on an interactive terminal.
fn prompt_port(hint: Option<u16>) -> Result<u16, String> {
    let stdin = std::io::stdin();
    loop {
        match hint {
            Some(hint) => eprint!("Port the app listens on [{hint}]: "),
            None => eprint!("Port the app listens on: "),
        }
        std::io::stderr().flush().ok();
        let mut line = String::new();
        if stdin
            .lock()
            .read_line(&mut line)
            .map_err(|e| format!("read port: {e}"))?
            == 0
        {
            return Err("no port entered; pass --port <n>".into());
        }
        let line = line.trim();
        if line.is_empty() {
            if let Some(hint) = hint {
                return Ok(hint);
            }
            continue;
        }
        match line.parse::<u16>() {
            Ok(port) if port > 0 => return Ok(port),
            _ => eprintln!("enter a port number between 1 and 65535"),
        }
    }
}

fn resolve_context(path: &Path) -> Result<PathBuf, String> {
    let root = std::fs::canonicalize(path)
        .map_err(|e| format!("build context {}: {e}", path.display()))?;
    if !root.is_dir() {
        return Err(format!(
            "build context {} is not a directory",
            path.display()
        ));
    }
    Ok(root)
}

/// Run `of apps deploy`.
pub async fn deploy(
    client: &PlaneClient,
    cell: &str,
    team: &str,
    opts: &DeployOptions,
) -> Result<(), String> {
    let root = resolve_context(&opts.path)?;
    let name = match &opts.name {
        Some(name) => name.clone(),
        None => root
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(app_name_from_dir)
            .ok_or_else(|| {
                format!(
                    "cannot derive an app name from {}; pass --name <app>",
                    root.display()
                )
            })?,
    };
    let base = containers_base(cell, team);

    // Strategy: an explicit --dockerfile, else ./Dockerfile, else generated.
    let strategy = match &opts.dockerfile {
        Some(path) => {
            let rel = build_context::context_relative_dockerfile(&root, path)?;
            if rel.len() > 256 {
                return Err("--dockerfile path must be at most 256 bytes".into());
            }
            if !root.join(&rel).is_file() {
                return Err(format!(
                    "--dockerfile '{path}' does not exist in the build context"
                ));
            }
            Strategy::Dockerfile(rel)
        }
        None if root.join("Dockerfile").is_file() && !(opts.print_dockerfile || opts.eject) => {
            Strategy::Dockerfile("Dockerfile".into())
        }
        None => Strategy::Generated,
    };
    if (opts.print_dockerfile || opts.eject) && root.join("Dockerfile").exists() {
        return Err(format!(
            "{} already has a Dockerfile; --print-dockerfile and --eject only apply when the plane generates one",
            root.display()
        ));
    }
    if strategy == Strategy::Generated && opts.target.is_some() {
        return Err(
            "--target selects a stage in your own Dockerfile; there is no Dockerfile here".into(),
        );
    }

    let settings = parse_build_settings(
        &client
            .get("/api/v1/image-builds/settings")
            .await
            .map_err(map_auth_error)?,
    )?;
    if !settings.enabled {
        return Err(
            "image builds are turned off on this plane; ask the operator to enable them".into(),
        );
    }

    let ignore = DockerIgnore::load(&root)?;
    let mut always_include = Vec::new();
    if let Strategy::Dockerfile(path) = &strategy {
        always_include.push(path.clone());
    }
    if root.join(".dockerignore").is_file() {
        always_include.push(".dockerignore".to_string());
    }
    let packed = build_context::pack(
        &root,
        &ignore,
        &always_include,
        opts.include_secrets,
        settings.max_upload_bytes,
    )
    .map_err(|err| {
        if err.contains("exceeds the upload limit") {
            format!(
                "the build context in {} is larger than this plane's upload limit of {} after applying .dockerignore; add large or generated folders (node_modules, target, .git, build output) to .dockerignore",
                root.display(),
                mib(settings.max_upload_bytes)
            )
        } else {
            err
        }
    })?;
    if packed.files == 0 {
        return Err(format!(
            "nothing to upload: every file in {} is excluded by .dockerignore",
            root.display()
        ));
    }
    if !packed.secrets.is_empty() {
        if opts.include_secrets {
            eprintln!(
                "warning: uploading {} file(s) that look like secrets: {}",
                packed.secrets.len(),
                packed.secrets.join(", ")
            );
        } else {
            eprintln!(
                "Left out {} file(s) that look like secrets: {} (pass --include-secrets to upload them; prefer app secrets instead)",
                packed.secrets.len(),
                packed.secrets.join(", ")
            );
        }
    }
    eprintln!(
        "Packed {} file(s) from {} ({} -> {} compressed).",
        packed.files,
        root.display(),
        mib(packed.uncompressed_bytes),
        mib(packed.bytes.len() as u64)
    );

    let upload = client
        .upload_bytes(
            &format!("{base}/{name}/uploads"),
            packed.bytes,
            "application/gzip",
            UPLOAD_TIMEOUT,
        )
        .await
        .map_err(|e| map_upload_error(e, settings.max_upload_bytes))?;
    let upload_id = upload
        .get("uploadId")
        .and_then(serde_json::Value::as_str)
        .ok_or("plane upload response has no uploadId")?
        .to_string();

    // Does the app exist already?
    let (status, existing, raw) = client
        .get_raw(&format!("{base}/{name}"))
        .await
        .map_err(map_auth_error)?;
    let exists = match status {
        200..=299 => true,
        404 => false,
        _ => {
            return Err(map_auth_error(crate::plane::plane_error_str(
                status, &existing, &raw,
            )))
        }
    };

    // Ask the plane what it detected when it matters: a generated build, or a
    // new app whose port may come from the Dockerfile's EXPOSE.
    let mut port_hint = None;
    if strategy == Strategy::Generated || (!exists && opts.port.is_none()) {
        let (detection, hint) = detection_preview(client, &base, &name, &upload_id).await?;
        port_hint = hint;
        if strategy == Strategy::Generated {
            match &detection {
                Detection::Failed {
                    code,
                    message,
                    checked,
                } => return Err(detection_failure_message(code, message, checked)),
                Detection::Plan {
                    dockerfile,
                    dockerignore,
                    port,
                    ..
                } => {
                    if port_hint.is_none() {
                        port_hint = *port;
                    }
                    if opts.print_dockerfile {
                        let text = dockerfile
                            .as_deref()
                            .ok_or("the plane did not return the generated Dockerfile")?;
                        print!("{text}");
                        if !text.ends_with('\n') {
                            println!();
                        }
                        return Ok(());
                    }
                    if opts.eject {
                        return eject(&root, dockerfile.as_deref(), dockerignore.as_deref());
                    }
                    print_detection(&detection);
                }
            }
        }
    }

    let source = upload_source(&upload_id, &strategy, opts);
    let response = if exists {
        if opts.port.is_some() && strategy != Strategy::Generated {
            eprintln!(
                "note: --port only applies when the app is created; app '{name}' keeps its ports"
            );
        }
        client
            .post(
                &format!("{base}/{name}/deployments"),
                serde_json::json!({ "source": source }),
            )
            .await
            .map_err(map_deploy_error)?
    } else {
        let port = match opts.port {
            Some(port) => port,
            None if std::io::stdin().is_terminal() => prompt_port(port_hint)?,
            None => match port_hint {
                Some(hint) => {
                    eprintln!("Using port {hint} reported by the plane's detection (pass --port to override).");
                    hint
                }
                None => return Err(
                    "this creates a new app and the port it listens on is unknown; pass --port <n>"
                        .into(),
                ),
            },
        };
        let instance = opts.instance.as_deref().unwrap_or("basic");
        eprintln!("Creating app '{name}' (port {port}, instance {instance}).");
        match client
            .post(
                &base,
                create_app_body(&name, port, instance, source.clone()),
            )
            .await
        {
            Ok(value) => value,
            // Someone created it between the existence check and now.
            Err(err) if err.contains("OF_CONTAINER_EXISTS") => client
                .post(
                    &format!("{base}/{name}/deployments"),
                    serde_json::json!({ "source": source }),
                )
                .await
                .map_err(map_deploy_error)?,
            Err(err) => return Err(map_deploy_error(err)),
        }
    };

    let deployment_id = response
        .pointer("/deployment/deploymentId")
        .and_then(serde_json::Value::as_str)
        .ok_or("plane deploy response has no deployment id")?
        .to_string();
    let build_id = response
        .pointer("/build/buildId")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("-")
        .to_string();
    eprintln!("Queued build {build_id} (deployment {deployment_id}) for app '{name}'.");
    if opts.detach {
        print_json(&serde_json::json!({
            "app": name,
            "deploymentId": deployment_id,
            "buildId": build_id,
            "uploadId": upload_id,
        }));
        return Ok(());
    }
    follow_deployment(client, &base, &name, &deployment_id, opts.ready_timeout).await
}

fn map_deploy_error(err: String) -> String {
    if err.contains("OF_BUILD_CONTEXT_EXPIRED") {
        format!("{err}\nthe uploaded build context expired before the build was queued; run the deploy again")
    } else if err.contains("OF_BUILD_ARG_SECRET_COLLISION") {
        format!("{err}\na --build-arg uses the name of a sealed build secret; rename the build argument")
    } else if err.contains("OF_BUILD_QUOTA_EXCEEDED") {
        format!("{err}\nthe team's build quota is used up; wait for running builds to finish")
    } else if err.contains("standalone_containers_unsupported") {
        format!("{err}\nthis cell cannot run standalone container apps")
    } else {
        map_auth_error(err)
    }
}

fn eject(root: &Path, dockerfile: Option<&str>, dockerignore: Option<&str>) -> Result<(), String> {
    let dockerfile = dockerfile.ok_or("the plane did not return the generated Dockerfile")?;
    let path = root.join("Dockerfile");
    write_new(&path, dockerfile)?;
    eprintln!("Wrote {}.", path.display());
    if let Some(ignore) = dockerignore {
        let path = root.join(".dockerignore");
        if path.exists() {
            eprintln!("Kept the existing {}.", path.display());
        } else {
            write_new(&path, ignore)?;
            eprintln!("Wrote {}.", path.display());
        }
    }
    eprintln!("Nothing was deployed. Edit the files, then run `of apps deploy`.");
    Ok(())
}

fn write_new(path: &Path, text: &str) -> Result<(), String> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| format!("write {}: {e}", path.display()))?;
    file.write_all(text.as_bytes())
        .map_err(|e| format!("write {}: {e}", path.display()))
}

/// Outcome of one poll of a deployment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RolloutState {
    Building,
    Built,
    Failed(String),
}

/// Classify a deployment row from `GET .../deployments`.
pub fn deployment_state(deployment: &serde_json::Value) -> RolloutState {
    let status = deployment
        .get("status")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    match status {
        "ACTIVE" => RolloutState::Built,
        "FAILED" | "CANCELED" | "SUPERSEDED" => {
            let detail = deployment
                .get("error")
                .filter(|e| !e.is_null())
                .map(|e| {
                    let code = e
                        .get("code")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("");
                    let message = e
                        .get("message")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("");
                    match (code.is_empty(), message.is_empty()) {
                        (false, false) => format!(" [{code}]: {message}"),
                        (false, true) => format!(" [{code}]"),
                        (true, false) => format!(": {message}"),
                        (true, true) => String::new(),
                    }
                })
                .unwrap_or_default();
            RolloutState::Failed(format!(
                "deployment {}{}",
                status.to_ascii_lowercase(),
                super::container_builds::escape_build_log_control_chars(&detail)
            ))
        }
        _ => RolloutState::Building,
    }
}

/// Whether a container reports the given deployment running with all its
/// replicas ready. `Err` carries a runtime error to fail on.
pub fn runtime_ready(container: &serde_json::Value, deployment_id: &str) -> Result<bool, String> {
    let Some(runtime) = container.get("runtime").filter(|r| !r.is_null()) else {
        return Ok(false);
    };
    if runtime
        .get("deploymentId")
        .and_then(serde_json::Value::as_str)
        != Some(deployment_id)
    {
        return Ok(false);
    }
    if let Some(error) = runtime.get("error").filter(|e| !e.is_null()) {
        let text = error
            .as_str()
            .map(str::to_string)
            .or_else(|| {
                error
                    .get("message")
                    .and_then(|m| m.as_str())
                    .map(str::to_string)
            })
            .unwrap_or_else(|| error.to_string());
        return Err(format!(
            "the app failed to start: {}",
            super::container_builds::escape_build_log_control_chars(&text)
        ));
    }
    let desired = runtime
        .get("desiredReplicas")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(1);
    let ready = runtime
        .get("readyReplicas")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    Ok(desired > 0 && ready >= desired)
}

async fn follow_deployment(
    client: &PlaneClient,
    base: &str,
    name: &str,
    deployment_id: &str,
    ready_timeout: Duration,
) -> Result<(), String> {
    let deployments_path = format!("{base}/{name}/deployments");
    let logs_path = format!(
        "{base}/{name}/deployments/{}/logs",
        url_component(deployment_id)
    );
    let mut printed = Vec::new();
    let deployment = loop {
        let deployments = client
            .get(&deployments_path)
            .await
            .map_err(|e| map_container_build_error(e, "follow the deployment"))?;
        let deployment = deployments
            .get("deployments")
            .and_then(serde_json::Value::as_array)
            .and_then(|rows| {
                rows.iter().find(|row| {
                    row.get("deploymentId").and_then(serde_json::Value::as_str)
                        == Some(deployment_id)
                })
            })
            .cloned()
            .ok_or_else(|| {
                format!("deployment {deployment_id} is no longer listed for app '{name}'")
            })?;
        let has_build = deployment.get("build").is_some_and(|b| !b.is_null());
        if has_build {
            print_new_container_build_stages(client, &logs_path, &mut printed).await?;
        }
        match deployment_state(&deployment) {
            RolloutState::Building => tokio::time::sleep(POLL_INTERVAL).await,
            RolloutState::Built => break deployment,
            RolloutState::Failed(reason) => {
                if has_build {
                    // A stage log can land just after the status flips.
                    let _ =
                        print_new_container_build_stages(client, &logs_path, &mut printed).await;
                }
                return Err(format!(
                    "{reason}\nsee `of apps deployments {name}` and `of containers builds logs {name} <build-id>`"
                ));
            }
        }
    };
    if let Some(digest) = deployment
        .get("imageDigest")
        .and_then(serde_json::Value::as_str)
    {
        eprintln!("Image built: {digest}");
    }
    eprintln!("Waiting for the new revision to become ready...");
    let started = Instant::now();
    loop {
        let data = client
            .get(&format!("{base}/{name}"))
            .await
            .map_err(map_auth_error)?;
        let container = data.get("container").unwrap_or(&data);
        if runtime_ready(container, deployment_id)? {
            let hostnames = strings(container.get("hostnames"));
            match hostnames.first() {
                Some(host) => eprintln!("App '{name}' is live at https://{host}"),
                None => eprintln!("App '{name}' is live."),
            }
            return Ok(());
        }
        if started.elapsed() >= ready_timeout {
            return Err(format!(
                "the image for app '{name}' was built, but the new revision was not ready after {}s; check `of apps logs {name}`",
                ready_timeout.as_secs()
            ));
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

fn cell(value: Option<&serde_json::Value>) -> String {
    let text = match value {
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(serde_json::Value::Null) | None => "-".into(),
        Some(other) => other.to_string(),
    };
    super::container_builds::escape_build_log_control_chars(&text)
}

fn print_table(headers: &[&str], rows: &[Vec<String>]) {
    let mut widths: Vec<usize> = headers.iter().map(|h| h.len()).collect();
    for row in rows {
        for (i, value) in row.iter().enumerate() {
            widths[i] = widths[i].max(value.chars().count());
        }
    }
    let line = |values: Vec<String>| {
        let parts: Vec<String> = values
            .iter()
            .enumerate()
            .map(|(i, v)| format!("{v:<width$}", width = widths[i]))
            .collect();
        println!("{}", parts.join("  ").trim_end());
    };
    line(headers.iter().map(|h| h.to_string()).collect());
    for row in rows {
        line(row.clone());
    }
}

fn print_app_table(data: &serde_json::Value) {
    let rows: Vec<Vec<String>> = data
        .get("containers")
        .and_then(serde_json::Value::as_array)
        .map(|items| {
            items
                .iter()
                .map(|c| {
                    vec![
                        cell(c.get("name")),
                        cell(c.get("status")),
                        cell(c.get("activeDeploymentId")),
                        strings(c.get("hostnames"))
                            .first()
                            .cloned()
                            .unwrap_or_else(|| "-".into()),
                        cell(c.get("updatedAt")),
                    ]
                })
                .collect()
        })
        .unwrap_or_default();
    if rows.is_empty() {
        println!("No apps.");
        return;
    }
    print_table(
        &["NAME", "STATUS", "ACTIVE DEPLOYMENT", "HOSTNAME", "UPDATED"],
        &rows,
    );
}

fn print_deployment_table(data: &serde_json::Value) {
    let rows: Vec<Vec<String>> = data
        .get("deployments")
        .and_then(serde_json::Value::as_array)
        .map(|items| {
            items
                .iter()
                .map(|d| {
                    let active =
                        if d.get("active").and_then(serde_json::Value::as_bool) == Some(true) {
                            "*"
                        } else {
                            ""
                        };
                    vec![
                        format!("{}{active}", cell(d.get("deploymentId"))),
                        cell(d.get("status")),
                        cell(d.get("source")),
                        cell(d.pointer("/build/buildId")),
                        cell(d.get("imageDigest")),
                        cell(d.get("createdAt")),
                    ]
                })
                .collect()
        })
        .unwrap_or_default();
    if rows.is_empty() {
        println!("No deployments.");
        return;
    }
    print_table(
        &[
            "DEPLOYMENT",
            "STATUS",
            "SOURCE",
            "BUILD",
            "IMAGE DIGEST",
            "CREATED",
        ],
        &rows,
    );
}

/// Format one runtime log row for terminal output.
pub fn format_log_row(row: &serde_json::Value) -> String {
    let ts = row
        .get("tsMs")
        .and_then(serde_json::Value::as_i64)
        .and_then(chrono::DateTime::from_timestamp_millis)
        .map(|t| t.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string())
        .unwrap_or_else(|| "-".into());
    let level = row
        .get("level")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("-");
    let message = row
        .get("message")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    super::container_builds::escape_build_log_control_chars(&format!("{ts} {level:<5} {message}"))
}

async fn app_logs(
    client: &PlaneClient,
    base: &str,
    name: &str,
    args: &[String],
) -> Result<(), String> {
    let json = super::output::json_mode(args);
    let follow = args
        .iter()
        .take_while(|a| a.as_str() != "--")
        .any(|a| a == "--follow");
    let mut filters = Vec::new();
    if let Some(level) = arg(args, "--level") {
        filters.push(format!("level={}", url_component(level)));
    }
    if let Some(q) = arg(args, "--q") {
        filters.push(format!("q={}", url_component(q)));
    }
    let limit = num_flag::<u32>(args, "--limit")?.unwrap_or(100);
    if !(1..=1000).contains(&limit) {
        return Err("--limit must be within 1..=1000".into());
    }
    let query = |extra: &[String]| {
        let mut parts = vec![format!("limit={limit}")];
        parts.extend(filters.iter().cloned());
        parts.extend(extra.iter().cloned());
        format!("{base}/{name}/logs?{}", parts.join("&"))
    };
    let first = client.get(&query(&[])).await.map_err(map_auth_error)?;
    if json && !follow {
        print_json(&first);
        return Ok(());
    }
    // The first page is newest first; print it oldest first.
    let mut rows: Vec<serde_json::Value> = first
        .get("logs")
        .and_then(serde_json::Value::as_array)
        .cloned()
        .unwrap_or_default();
    rows.reverse();
    let emit = |row: &serde_json::Value| {
        if json {
            println!("{}", serde_json::to_string(row).unwrap_or_default());
        } else {
            println!("{}", format_log_row(row));
        }
    };
    let mut last_id = rows.last().and_then(|r| r.get("id")).cloned();
    for row in &rows {
        emit(row);
    }
    if !follow {
        return Ok(());
    }
    loop {
        tokio::time::sleep(POLL_INTERVAL).await;
        let extra = match &last_id {
            Some(id) => {
                let id = id
                    .as_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| id.to_string());
                vec![format!("afterId={}", url_component(&id))]
            }
            None => Vec::new(),
        };
        let page = client.get(&query(&extra)).await.map_err(map_auth_error)?;
        let mut rows: Vec<serde_json::Value> = page
            .get("logs")
            .and_then(serde_json::Value::as_array)
            .cloned()
            .unwrap_or_default();
        if last_id.is_none() {
            rows.reverse();
        }
        for row in &rows {
            emit(row);
        }
        if let Some(id) = rows.last().and_then(|r| r.get("id")) {
            last_id = Some(id.clone());
        }
        std::io::stdout().flush().ok();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(values: &[&str]) -> Vec<String> {
        values.iter().map(|v| v.to_string()).collect()
    }

    #[test]
    fn app_names() {
        assert!(valid_app_name("my-app"));
        assert!(!valid_app_name("-a"));
        assert!(!valid_app_name("A"));
        assert_eq!(
            app_name_from_dir("My_Cool App").as_deref(),
            Some("my-cool-app")
        );
        assert_eq!(app_name_from_dir("__x__").as_deref(), Some("x"));
        assert_eq!(app_name_from_dir("___"), None);
        let long = "a".repeat(70);
        assert_eq!(app_name_from_dir(&long).unwrap().len(), 63);
    }

    #[test]
    fn build_args_are_validated() {
        assert_eq!(
            parse_build_arg("NODE_ENV=production").unwrap(),
            ("NODE_ENV".into(), "production".into())
        );
        assert_eq!(parse_build_arg("A=").unwrap(), ("A".into(), String::new()));
        assert!(parse_build_arg("1A=x").is_err());
        assert!(parse_build_arg("NOVALUE").is_err());
        assert!(parse_build_arg("A-B=x").is_err());
    }

    #[test]
    fn deploy_options_parse() {
        let args = s(&[
            "deploy",
            "./site",
            "--name",
            "web",
            "--build-arg",
            "A=1",
            "--build-arg=B=2",
            "--port",
            "3000",
            "--detach",
        ]);
        let pos = s(&["deploy", "./site"]);
        let opts = parse_deploy_options(&args, &pos).unwrap();
        assert_eq!(opts.path, PathBuf::from("./site"));
        assert_eq!(opts.name.as_deref(), Some("web"));
        assert_eq!(
            opts.build_args,
            vec![("A".into(), "1".into()), ("B".into(), "2".into())]
        );
        assert_eq!(opts.port, Some(3000));
        assert!(opts.detach);
        assert_eq!(
            opts.ready_timeout,
            Duration::from_secs(DEFAULT_READY_TIMEOUT_SECS)
        );

        let dup = s(&["deploy", "--build-arg", "A=1", "--build-arg", "A=2"]);
        assert!(parse_deploy_options(&dup, &s(&["deploy"])).is_err());
        let bad_port = s(&["deploy", "--port", "70000"]);
        assert!(parse_deploy_options(&bad_port, &s(&["deploy"])).is_err());
        let both = s(&["deploy", "--eject", "--print-dockerfile"]);
        assert!(parse_deploy_options(&both, &s(&["deploy"])).is_err());
        let bad_name = s(&["deploy", "--name", "Web"]);
        assert!(parse_deploy_options(&bad_name, &s(&["deploy"])).is_err());
    }

    #[test]
    fn source_bodies_match_the_plane_schema() {
        let mut opts = DeployOptions {
            target: Some("runtime".into()),
            build_args: vec![("A".into(), "1".into())],
            port: Some(8080),
            ..Default::default()
        };
        assert_eq!(
            upload_source(
                "upl_1",
                &Strategy::Dockerfile("docker/Dockerfile".into()),
                &opts
            ),
            serde_json::json!({
                "upload": "upl_1",
                "strategy": "dockerfile",
                "dockerfile": "docker/Dockerfile",
                "target": "runtime",
                "buildArgs": {"A": "1"},
            })
        );
        opts.target = None;
        opts.build_args.clear();
        assert_eq!(
            upload_source("upl_1", &Strategy::Generated, &opts),
            serde_json::json!({
                "upload": "upl_1",
                "strategy": "generated",
                "overrides": {"port": 8080},
            })
        );
        opts.port = None;
        assert_eq!(
            upload_source("upl_1", &Strategy::Generated, &opts),
            serde_json::json!({"upload": "upl_1", "strategy": "generated"})
        );
        assert_eq!(
            create_app_body("web", 3000, "basic", serde_json::json!({"upload": "upl_1"})),
            serde_json::json!({
                "name": "web",
                "ports": [{"name": "http", "containerPort": 3000, "protocol": "http"}],
                "instance": "basic",
                "autoDomain": true,
                "source": {"upload": "upl_1"},
            })
        );
    }

    #[test]
    fn build_settings_parse() {
        let settings = parse_build_settings(&serde_json::json!({
            "enabled": true, "maxUploadBytes": 1024, "uploadTtlMs": 1
        }))
        .unwrap();
        assert_eq!(
            settings,
            BuildSettings {
                enabled: true,
                max_upload_bytes: 1024
            }
        );
        assert!(parse_build_settings(&serde_json::json!({"enabled": true})).is_err());
    }

    #[test]
    fn detection_preview_parses_plan_and_failure() {
        let plan = serde_json::json!({
            "plan": {"ok": true, "plan": {
                "strategy": "generated",
                "dockerfile": "FROM node:22\n",
                "dockerignore": "node_modules\n",
                "evidence": ["package.json depends on next"],
                "port": 3000,
                "detection": {"framework": "next", "confidence": "high", "evidence": []}
            }},
            "dockerfilePresent": false,
            "portHint": 3000,
            "portHintSource": "detection"
        });
        let (detection, hint) = parse_detection(&plan).unwrap();
        assert_eq!(hint, Some(3000));
        assert_eq!(
            detection,
            Detection::Plan {
                strategy: "generated".into(),
                framework: Some("next".into()),
                confidence: Some("high".into()),
                evidence: vec!["package.json depends on next".into()],
                dockerfile: Some("FROM node:22\n".into()),
                dockerignore: Some("node_modules\n".into()),
                port: Some(3000),
            }
        );

        let failed = serde_json::json!({
            "plan": {"ok": false, "error": {
                "code": "NO_FRAMEWORK_DETECTED",
                "message": "nothing matched",
                "checked": ["Dockerfile", "package.json", "go.mod"]
            }},
            "dockerfilePresent": false, "portHint": null, "portHintSource": null
        });
        let (detection, hint) = parse_detection(&failed).unwrap();
        assert_eq!(hint, None);
        let Detection::Failed {
            code,
            message,
            checked,
        } = detection
        else {
            panic!("expected failure");
        };
        let text = detection_failure_message(&code, &message, &checked);
        assert!(text.contains("[NO_FRAMEWORK_DETECTED]"), "{text}");
        assert!(
            text.contains("checked: Dockerfile, package.json, go.mod"),
            "{text}"
        );
    }

    #[test]
    fn deployment_states() {
        assert_eq!(
            deployment_state(&serde_json::json!({"status": "BUILDING"})),
            RolloutState::Building
        );
        assert_eq!(
            deployment_state(&serde_json::json!({"status": "ACTIVE"})),
            RolloutState::Built
        );
        assert_eq!(
            deployment_state(&serde_json::json!({
                "status": "FAILED",
                "error": {"code": "OF_BUILD_FAILED", "message": "exit 1"}
            })),
            RolloutState::Failed("deployment failed [OF_BUILD_FAILED]: exit 1".into())
        );
    }

    #[test]
    fn runtime_readiness() {
        let ready = serde_json::json!({"runtime": {
            "deploymentId": "d1", "desiredReplicas": 1, "readyReplicas": 1, "error": null
        }});
        assert_eq!(runtime_ready(&ready, "d1"), Ok(true));
        assert_eq!(runtime_ready(&ready, "d2"), Ok(false));
        let pending = serde_json::json!({"runtime": {
            "deploymentId": "d1", "desiredReplicas": 2, "readyReplicas": 1
        }});
        assert_eq!(runtime_ready(&pending, "d1"), Ok(false));
        assert_eq!(
            runtime_ready(&serde_json::json!({"runtime": null}), "d1"),
            Ok(false)
        );
        let broken = serde_json::json!({"runtime": {
            "deploymentId": "d1", "desiredReplicas": 1, "readyReplicas": 0,
            "error": "CrashLoopBackOff"
        }});
        assert!(runtime_ready(&broken, "d1")
            .unwrap_err()
            .contains("CrashLoopBackOff"));
    }

    #[test]
    fn auth_errors_get_a_hint() {
        let err = map_auth_error("plane API HTTP 401: unauthorized".into());
        assert!(err.contains("of login"), "{err}");
        let err = map_auth_error("plane API HTTP 403: forbidden".into());
        assert!(err.contains("containers:write"), "{err}");
        assert_eq!(map_auth_error("other".into()), "other");
    }

    #[test]
    fn log_rows_format() {
        let row = serde_json::json!({"tsMs": 0, "level": "info", "message": "hi\u{1b}[31m"});
        let text = format_log_row(&row);
        assert!(
            text.starts_with("1970-01-01T00:00:00.000Z info  hi"),
            "{text}"
        );
        assert!(!text.contains('\u{1b}'), "{text}");
    }
}
