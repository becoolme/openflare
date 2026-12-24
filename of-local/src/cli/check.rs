//! `of logs`, `of check`, `of build` and `of artifact`.

use super::args::{arg, positional};
use super::local::{config_sandbox, direct, worker_dir_arg};
use super::plane::load_plane_config;
use super::plane_token::read_plane_token_file;
use super::workers::cmd_logs_plane;
use crate::deploy_drift::deploy_vars;
use std::path::Path;

/// `of logs` — read-only tail of the host log hub for ONE worker
/// (name or workerId). The cursor lives on the wire as
/// `(bootId, nextSeq)`; `--follow` polls until Ctrl+C.
pub async fn cmd_logs(args: &[String]) -> Result<(), String> {
    if arg(args, "--root").is_none() {
        return cmd_logs_plane(args).await;
    }
    let root_s = arg(args, "--root").ok_or("--root required")?;
    let root = std::path::Path::new(root_s);
    let pos = positional(args);
    let worker = pos.first().ok_or("worker name|workerId required")?;
    let level = arg(args, "--level").map(String::from);
    if let Some(l) = &level {
        if !matches!(
            l.as_str(),
            "debug" | "info" | "log" | "warn" | "error" | "platform"
        ) {
            return Err("--level must be debug|info|log|warn|error|platform".into());
        }
    }
    let cutoff = arg(args, "--since")
        .map(|s| {
            let ms = crate::logtail::parse_since(s).map_err(|e| e.to_string())?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0);
            Ok::<i64, String>(now - ms)
        })
        .transpose()?
        .unwrap_or(i64::MIN);
    let worker_id = direct(root, |l| l.resolve_worker_id(worker))?;
    let base = crate::logtail::control_listen_addr(root)
        .map_err(|_| "of-host.toml has no controlListen".to_string())?;
    let opts = crate::logtail::LogsOpts {
        follow: args.iter().any(|a| a == "--follow"),
        json: args.iter().any(|a| a == "--json"),
        level,
        since_ms: cutoff,
        color: false,
        token_file: Some(super::control_auth::token_path(root)),
        ..Default::default()
    };
    let mut out = std::io::stdout().lock();
    crate::logtail::logs_run(&mut out, &base, &worker_id, &opts).map_err(|e| e.to_string())
}

/// `of check [--env <name>] [--var K:V]… [--tag <t>] <worker_dir>` —
/// offline "can this deploy" gate: same normalization/pack/desired
/// validation a real deploy runs; `of` itself writes no deployment, artifact,
/// or OpenFlare state. An applicable project `[build] command` still runs
/// first and may write files. Exit 0 + JSON report on pass; typed error on any
/// deploy-blocking violation. Unverifiable-offline checks (service-binding
/// targets, secret values, cell capabilities) stay server-side.
pub fn cmd_check(args: &[String]) -> Result<(), String> {
    cmd_check_as(args, OfflineValidationMode::Check)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OfflineValidationMode {
    Check,
    Build,
}

impl OfflineValidationMode {
    fn command(self) -> &'static str {
        match self {
            Self::Check => "of check",
            Self::Build => "of build",
        }
    }

    fn report_mode(self) -> &'static str {
        match self {
            Self::Check => "check",
            Self::Build => "build",
        }
    }

    fn success_label(self) -> &'static str {
        match self {
            Self::Check => "validation passed",
            Self::Build => "build passed",
        }
    }

    fn artifact_location(self) -> &'static str {
        match self {
            Self::Check => "none",
            Self::Build => "memory",
        }
    }
}

/// vite-plugin projects: run the project build and swap the worker
/// dir for the emitted-config output root (`{dist,build}/`); anything
/// else passes through unchanged. Applies to check/build/deploy —
/// the vite build output IS the production artifact. Framework
/// adapters whose build output is missing (opennext, astro, remix
/// shims) get their `build` script run first, as `of dev` does.
pub(crate) fn vite_prepare_dir(
    dir: String,
    env_name: Option<&str>,
    sandbox: crate::ConfigSandbox,
) -> Result<String, String> {
    let path = std::path::Path::new(&dir);
    match crate::viteproj::prepare(path) {
        Ok(Some(out)) => {
            eprintln!("of: vite project — built, consuming emitted output");
            Ok(out.to_string_lossy().into_owned())
        }
        Ok(None) => {
            // wrangler `[build] command` custom builds run before
            // deploy exactly like the vite build does — the output is
            // already where `main` expects it, so the dir passes
            // through unchanged.
            match crate::custombuild::prepare(path) {
                Ok(true) => eprintln!("of: custom build ran ([build] command)"),
                Ok(false) => {
                    crate::viteproj::build_if_output_missing_for(path, env_name, sandbox, "of")
                        .map_err(|e| e.to_string())?;
                }
                Err(e) => return Err(e.to_string()),
            }
            Ok(dir)
        }
        Err(e) => Err(e.to_string()),
    }
}

fn cmd_check_as(args: &[String], mode: OfflineValidationMode) -> Result<(), String> {
    use crate::worker_pkg::DeployOverrides;
    let pos = positional(args);
    let worker_dir = worker_dir_arg(&pos, mode.command())?;
    let sandbox = config_sandbox(args)?;
    let dir = vite_prepare_dir(worker_dir, arg(args, "--env"), sandbox)?;
    let dir = &dir;
    let overrides = DeployOverrides {
        env_name: arg(args, "--env").map(String::from),
        vars: deploy_vars::collect_vars(args)?,
        tag: arg(args, "--tag").map(String::from),
        config_sandbox: sandbox,
        ..Default::default()
    };
    let report =
        crate::check::check_worker(Path::new(dir), &overrides).map_err(|e| e.to_string())?;
    if args.iter().any(|a| a == "--json") {
        let mut value = serde_json::to_value(&report).map_err(|e| e.to_string())?;
        let object = value
            .as_object_mut()
            .ok_or("internal error: check report is not a JSON object")?;
        object.insert("mode".into(), mode.report_mode().into());
        object.insert("artifactWritten".into(), false.into());
        object.insert("artifactLocation".into(), mode.artifact_location().into());
        println!(
            "{}",
            serde_json::to_string_pretty(&value).unwrap_or_default()
        );
        return Ok(());
    }
    let files = if report.files == 1 { "file" } else { "files" };
    println!(
        "✓ {} {} ({} {files})",
        report.name,
        mode.success_label(),
        report.files
    );
    println!("  checked: configuration, bundle assembly, bindings, and desired-state validation");
    match mode {
        OfflineValidationMode::Check => {
            println!("  artifact: none (validation-only; no artifact file written)")
        }
        OfflineValidationMode::Build => {
            let byte_unit = if report.bundle_bytes == 1 {
                "byte"
            } else {
                "bytes"
            };
            println!(
                "  artifact: bundle digest {} ({} {byte_unit}); in-memory only, no artifact file written",
                report.bundle_digest, report.bundle_bytes
            );
        }
    }
    if !report.bindings.is_empty() {
        println!("bindings:");
        for b in &report.bindings {
            let (kind, name) = b.split_once(':').unwrap_or(("", b));
            println!("  {kind:<16} {name}");
        }
    }
    Ok(())
}

/// `of build` shares the offline validation pipeline with `of check`, but its
/// report centers on the in-memory bundle it assembled: no artifact file is
/// written unless an explicit artifact format is requested. Artifact
/// publication is limited to the `openflare-artifact` contract so a typoed
/// format never silently turns into a different build mode.
pub fn cmd_build(args: &[String]) -> Result<(), String> {
    match arg(args, "--format") {
        None => {
            if arg(args, "--output").is_some() {
                return Err("--output requires --format openflare-artifact".into());
            }
            cmd_check_as(args, OfflineValidationMode::Build)
        }
        Some(crate::artifact::ARTIFACT_FORMAT) => cmd_build_openflare_artifact(args),
        Some(other) => Err(format!(
            "unknown build format '{other}' (supported: openflare-artifact)"
        )),
    }
}

fn cmd_build_openflare_artifact(args: &[String]) -> Result<(), String> {
    use crate::worker_pkg::DeployOverrides;
    if args.iter().any(|a| a == "--preview") {
        return Err("openflare-artifact does not support --preview".into());
    }
    if arg(args, "--secrets-file").is_some() {
        return Err(
            "openflare-artifact never accepts secret values; secret bindings are deploy-time references"
                .into(),
        );
    }
    let output = arg(args, "--output")
        .filter(|v| !v.is_empty())
        .ok_or("--output <dir> required for --format openflare-artifact")?;
    let pos = positional(args);
    let worker_dir = worker_dir_arg(&pos, "of build")?;
    let sandbox = config_sandbox(args)?;
    let dir = vite_prepare_dir(worker_dir, arg(args, "--env"), sandbox)?;
    let dir = &dir;
    let overrides = DeployOverrides {
        name: arg(args, "--name").map(String::from),
        env_name: arg(args, "--env").map(String::from),
        vars: deploy_vars::collect_vars(args)?,
        tag: arg(args, "--tag").map(String::from),
        config_sandbox: sandbox,
        ..Default::default()
    };
    let report =
        crate::artifact::build_openflare_artifact(Path::new(dir), Path::new(output), &overrides)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&report).unwrap_or_default()
    );
    Ok(())
}

fn count_logical_binding_entries(bindings: &serde_json::Value) -> usize {
    let mut count = 0;
    for key in [
        "kv",
        "r2",
        "d1",
        "queue",
        "k2",
        "sendEmail",
        "secretsStore",
        "pg",
        "hyperdrive",
        "ratelimit",
        "service",
        "assets",
        "vectorize",
        "flagship",
        "analyticsEngine",
    ] {
        if let Some(map) = bindings.get(key).and_then(|value| value.as_object()) {
            count += map.len();
        }
    }
    for key in ["workerLoaders", "unsafeEvals", "images", "browser"] {
        if let Some(rows) = bindings.get(key).and_then(|v| v.as_array()) {
            count += rows.len();
        }
    }
    count
}

fn artifact_verify_json(manifest: &crate::artifact::ArtifactManifest) -> serde_json::Value {
    let assets = manifest.assets.as_ref().map(|assets| {
        serde_json::json!({
            "manifestSha256": assets.manifest.sha256,
            "manifestSize": assets.manifest.size,
            "fileCount": assets.manifest.files,
            "objectCount": assets.objects.len(),
            "objectBytes": assets.objects.iter().map(|object| object.size).sum::<u64>(),
        })
    });
    serde_json::json!({
        "ok": true,
        "format": manifest.format,
        "schemaVersion": manifest.schema_version,
        "artifactDigest": manifest.integrity.artifact,
        "worker": {
            "name": manifest.worker.name,
            "tag": manifest.worker.tag,
        },
        "producer": {
            "tool": manifest.producer.tool,
            "version": manifest.producer.version,
            "crateVersion": manifest.producer.crate_version,
            "revision": manifest.producer.revision,
        },
        "compatibility": {
            "date": manifest.compatibility.date,
            "flags": manifest.compatibility.flags,
        },
        "mainModule": manifest.main_module,
        "bundle": {
            "digest": manifest.bundle.digest,
            "sha256": manifest.bundle.sha256,
            "size": manifest.bundle.size,
        },
        "modules": {
            "moduleCount": manifest.modules.len(),
            "moduleBytes": manifest.modules.iter().map(|module| module.size).sum::<u64>(),
        },
        "deployment": {
            "varCount": manifest.deployment.vars.len(),
            "secretBindingCount": manifest.deployment.secret_bindings.len(),
            "resourceBindingCount": count_logical_binding_entries(&manifest.deployment.bindings)
                + manifest.deployment.durable_object_bindings.len()
                + usize::from(manifest.assets.is_some()),
            "cronCount": manifest.deployment.crons.len(),
            "queueConsumerCount": manifest.deployment.queue_consumers.len(),
            "tailConsumerCount": manifest.deployment.tail_consumers.len(),
            "streamingTailConsumerCount": manifest.deployment.streaming_tail_consumers.len(),
            "hasVersionMetadata": manifest.deployment.version_metadata.is_some(),
            "assetsRouting": manifest.deployment.assets_routing,
            "assetsRunWorkerFirstRuleCount": manifest.deployment.assets_run_worker_first.len(),
        },
        "assets": assets,
    })
}

/// Verifier errors can mention attacker-controlled artifact path segments.
/// Keep admission failures single-line and bounded without hiding whether
/// verification failed: control characters are escaped and very long detail
/// is truncated. No artifact content is ever included here.
fn concise_safe_verify_error(error: &str) -> String {
    const MAX_ERROR_BYTES: usize = 400;
    let mut out = String::new();
    let mut truncated = false;
    for ch in error.chars() {
        let piece = match ch {
            '\n' => "\\n".to_string(),
            '\r' => "\\r".to_string(),
            '\t' => "\\t".to_string(),
            c if c.is_control() => format!("\\u{{{:x}}}", c as u32),
            c => c.to_string(),
        };
        if out.len() + piece.len() > MAX_ERROR_BYTES {
            truncated = true;
            break;
        }
        out.push_str(&piece);
    }
    if truncated {
        out.push('…');
    }
    out
}

pub fn cmd_artifact(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("verify") => cmd_artifact_verify(&args[1..]),
        _ => Err("usage: of artifact verify [--json] <artifact-dir>".into()),
    }
}

/// Trusted-side artifact admission check. The default output is deliberately
/// only a small key=value digest summary; `--json` adds machine-readable
/// counts and digests but never prints the raw manifest, module source, vars,
/// binding names, or asset paths.
fn cmd_artifact_verify(args: &[String]) -> Result<(), String> {
    let usage = "usage: of artifact verify [--json] <artifact-dir>";
    let mut json = false;
    let mut dir: Option<&str> = None;
    let mut positional_only = false;
    for arg in args {
        if !positional_only && arg == "--" {
            positional_only = true;
            continue;
        }
        if !positional_only && arg == "--json" {
            if json {
                return Err(format!("duplicate --json; {usage}"));
            }
            json = true;
            continue;
        }
        if !positional_only && arg.starts_with('-') {
            return Err(format!("unknown artifact verify option; {usage}"));
        }
        if dir.is_some() {
            return Err(format!("too many artifact directories; {usage}"));
        }
        dir = Some(arg);
    }
    let dir = dir.ok_or_else(|| usage.to_string())?;
    let manifest = crate::artifact::verify_openflare_artifact(Path::new(dir))
        .map_err(|error| concise_safe_verify_error(&error))?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&artifact_verify_json(&manifest)).unwrap_or_default()
        );
    } else {
        println!("ok=true");
        println!("format={}", manifest.format);
        println!("schemaVersion={}", manifest.schema_version);
        println!("artifactDigest={}", manifest.integrity.artifact);
        println!("worker={}", manifest.worker.name);
        println!("bundleDigest={}", manifest.bundle.digest);
        println!("modules={}", manifest.modules.len());
        match &manifest.assets {
            Some(assets) => {
                println!("assetManifest={}", assets.manifest.sha256);
                println!("assetObjects={}", assets.objects.len());
            }
            None => {
                println!("assetManifest=none");
                println!("assetObjects=0");
            }
        }
    }
    Ok(())
}

/// Deploy has one additional dimension over ordinary plane commands: the
/// credential itself may be overridden for this invocation through
/// `--token-file`. Read it here (never log it) and merge it with the
/// selected profile in the pure resolver.
pub(crate) fn selected_deploy_plane_profile(
    args: &[String],
) -> Result<(Option<String>, crate::plane::PlaneProfile), String> {
    let cfg = load_plane_config()?;
    let token = match arg(args, "--token-file") {
        Some(path) => Some(read_plane_token_file(path)?),
        None => None,
    };
    let overrides = crate::plane::PlaneDeployOverrides {
        site: arg(args, "--site").map(str::to_string),
        token,
        cell_id: arg(args, "--cell").map(str::to_string),
        team_id: arg(args, "--team").map(str::to_string),
    };
    crate::plane::resolve_deploy_profile(&cfg, arg(args, "--profile"), &overrides)
}
