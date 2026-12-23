//! `of deploy`: local and plane deploys.

use super::args::{arg, has_option, positional};
use super::check::{selected_deploy_plane_profile, vite_prepare_dir};
use super::local::{config_sandbox, direct, root_of, worker_dir_arg};
use super::output::json_mode;
use super::plane::INVALID_CREDENTIAL_HINT;
use super::plane_token::check_deploy_target_flag_mix;
use crate::deploy_drift::{deploy_vars, warn_worker_shape_drift};
use crate::terminal_text::sanitize_terminal_text;
use std::path::Path;

fn fresh_version_id() -> Result<String, String> {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut bytes = [0u8; 8];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| "system randomness unavailable".to_string())?;
    Ok(format!(
        "of-{}-{}",
        chrono::Utc::now().timestamp_millis(),
        hex::encode(bytes)
    ))
}

/// Add operator-actionable context to plane transport/auth failures without
/// hiding local validation errors. The plane client never includes the
/// bearer token in these strings, and this wrapper must preserve that.
fn deploy_plane_error(profile: &crate::plane::PlaneProfile, err: &str) -> String {
    if err.contains("plane request failed:") {
        return format!(
            "control-plane deploy could not reach the plane at {}: {err}; check the target site and network, then retry (deploy steps are idempotent)",
            profile.url
        );
    }
    if err.contains("plane API HTTP 401") {
        return format!(
            "control-plane deploy failed: {INVALID_CREDENTIAL_HINT}; run `of login` again with a valid credential. Details: {err}"
        );
    }
    if err.contains("plane API HTTP 403") {
        return format!(
            "control-plane deploy failed: the selected credential is missing permission for a deploy step; use a key with the scope named by the plane (a minimal worker deploy needs workers:read and workers:write) or run `of login` with a broader credential. Details: {err}"
        );
    }
    err.to_string()
}

async fn cmd_deploy_plane(
    args: &[String],
    dir: &str,
    preview: bool,
    overrides: &crate::worker_pkg::DeployOverrides,
    secrets: &std::collections::BTreeMap<String, String>,
    dry_run: bool,
    profile: &crate::plane::PlaneProfile,
) -> Result<(), String> {
    cmd_deploy_plane_inner(args, dir, preview, overrides, secrets, dry_run, profile)
        .await
        .map_err(|e| deploy_plane_error(profile, &e))
}

/// Minimal control-plane deploy path. The client still performs the wrangler
/// normalization/bundling pipeline (`gather_dir...`), then uploads runnable
/// JavaScript module sources for the plane's canonical server-side bundle.
/// Features that need resource-id translation or asset upload are rejected
/// explicitly rather than silently dropped.
async fn cmd_deploy_plane_inner(
    args: &[String],
    dir: &str,
    preview: bool,
    overrides: &crate::worker_pkg::DeployOverrides,
    secrets: &std::collections::BTreeMap<String, String>,
    dry_run: bool,
    profile: &crate::plane::PlaneProfile,
) -> Result<(), String> {
    if preview {
        return Err("control-plane deploy does not support --preview yet".into());
    }
    if let Some(tag) = &overrides.tag {
        crate::plane::validate_plane_version_tag(tag)?;
    }
    let g = crate::worker_pkg::gather_dir_for_env_preview_sandbox(
        Path::new(dir),
        overrides.env_name.as_deref(),
        preview,
        overrides.config_sandbox,
    )
    .map_err(|e| e.to_string())?;
    let meta = serde_json::to_value(&g.meta).map_err(|e| e.to_string())?;
    let keep_vars = g.meta.keep_vars_enabled();
    let vars_gate = deploy_vars::VarsGate {
        keep_vars,
        strict: args.iter().any(|a| a == "--strict"),
        assume_yes: has_option(args, "--yes"),
        interactive: !json_mode(args) && std::io::IsTerminal::is_terminal(&std::io::stdin()),
    };
    if meta.get("containers").and_then(|c| c.get(0)).is_some() {
        return Err("control-plane deploy does not support worker container declarations".into());
    }
    if dry_run {
        let s = crate::worker_pkg::summarize(&g, overrides).map_err(|e| e.to_string())?;
        println!("{}", serde_json::to_string_pretty(&s).unwrap_or_default());
        return Ok(());
    }
    let (config_hostnames, route_hostnames, custom_domains) =
        g.meta.control_plane_hostname_inputs();
    let hostname_plan =
        crate::plane::plane_hostname_plan(&config_hostnames, &route_hostnames, &custom_domains)?;
    let name = overrides
        .name
        .clone()
        .or_else(|| {
            meta.get("name")
                .and_then(|v| v.as_str())
                .map(str::to_string)
        })
        .ok_or("worker name missing after config normalization")?;
    crate::plane::valid_plane_id("worker name", &name)?;
    let cell = profile
        .cell_id
        .as_deref()
        .ok_or("control-plane deploy has no cell; pass --cell <id> or run `of login` again")?;
    let team = profile
        .team_id
        .as_deref()
        .ok_or("control-plane deploy has no team; pass --team <id> or run `of login` again")?;
    crate::plane::valid_plane_id("cell id", cell)?;
    crate::plane::valid_plane_id("team id", team)?;

    let empty_map = serde_json::Map::new();
    let explicit_modules = meta
        .get("modules")
        .and_then(|v| v.as_object())
        .unwrap_or(&empty_map);
    let mut modules = Vec::new();
    for (path, bytes) in &g.files {
        let explicit = explicit_modules.get(path).and_then(|v| v.as_str());
        let ty = crate::plane::module_type_for(path, explicit)?;
        if bytes.is_empty() {
            return Err(format!(
                "module '{path}' is empty; the plane requires non-empty source text"
            ));
        }
        let text = String::from_utf8(bytes.clone())
            .map_err(|_| format!("module '{path}' is not valid UTF-8"))?;
        modules.push(serde_json::json!({"name": path, "type": ty, "text": text}));
    }
    modules.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    let workflow_declarations = crate::plane::plane_workflow_declarations(meta.get("workflows"))?;
    if !workflow_declarations.is_empty() {
        let esm_sources = modules
            .iter()
            .filter(|module| module.get("type").and_then(|v| v.as_str()) == Some("esModule"))
            .filter_map(|module| module.get("text").and_then(|v| v.as_str()))
            .collect::<Vec<_>>()
            .join("\n");
        for declaration in &workflow_declarations {
            if declaration
                .script_name
                .as_deref()
                .is_none_or(|script| script == name)
            {
                crate::worker_pkg::validate_workflow_entrypoint_class(
                    &esm_sources,
                    &declaration.class_name,
                )
                .map_err(|e| format!("workflow '{}': {e}", declaration.name))?;
            }
        }
    }

    let vars = crate::plane::plane_vars_from_meta(&meta, &overrides.vars)?;
    let secret_uploads = crate::plane::secret_upload_plan(meta.get("secrets"), secrets)?;
    let required_secret_keys: Vec<String> = meta
        .get("secrets")
        .and_then(|v| v.as_object())
        .map(|obj| obj.keys().cloned().collect())
        .unwrap_or_default();
    for key in secret_uploads.keys().chain(required_secret_keys.iter()) {
        if vars.contains_key(key) {
            return Err(format!(
                "secret binding '{key}' conflicts with a vars binding in this deploy"
            ));
        }
    }
    let main_module = meta
        .get("mainModule")
        .and_then(|v| v.as_str())
        .ok_or("mainModule missing after config normalization")?;
    let client = crate::plane::PlaneClient::new(profile)?;
    let mut resource_plan = crate::plane::plan_plane_bindings(
        &client,
        cell,
        team,
        &name,
        meta.get("bindings").unwrap_or(&serde_json::Value::Null),
    )
    .await?;
    let durable_objects = crate::plane::translate_plane_durable_objects(
        &client,
        cell,
        team,
        &name,
        meta.get("durableObjectBindings"),
        meta.get("durableObjectMigrations"),
    )
    .await?;
    crate::plane::plan_plane_queue_consumers(
        &client,
        cell,
        team,
        meta.get("queueConsumers"),
        &mut resource_plan,
    )
    .await?;
    let version_metadata = crate::plane::plane_version_metadata(
        meta.get("bindings").unwrap_or(&serde_json::Value::Null),
    )?;
    let tail_consumers = crate::plane::translate_plane_tail_consumers(
        &client,
        cell,
        team,
        &name,
        meta.get("tailConsumers"),
        "tailConsumers",
    )
    .await?;
    let streaming_tail_consumers = crate::plane::translate_plane_tail_consumers(
        &client,
        cell,
        team,
        &name,
        meta.get("streamingTailConsumers"),
        "streamingTailConsumers",
    )
    .await?;
    if let Some(dup) = tail_consumers
        .iter()
        .find(|id| streaming_tail_consumers.contains(id))
    {
        return Err(format!(
            "worker '{dup}' cannot be both a tail consumer and a streaming tail consumer"
        ));
    }
    let observability = meta
        .get("observability")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    crate::plane::validate_plane_observability(&observability)?;
    let quotas = meta
        .get("quotas")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    crate::plane::validate_plane_quotas(&quotas)?;
    let assets_config = crate::plane::plane_assets_config(meta.get("assets"))?;
    if let Some(pending) = &g.pending_assets {
        crate::plane::validate_plane_assets_payload(pending)?;
    }
    let planned_bindings = resource_plan.bindings();
    if let Some(assets) = &assets_config {
        g.pending_assets
            .as_ref()
            .ok_or("internal error: assets config without scanned asset content")?;
        if planned_bindings
            .iter()
            .chain(durable_objects.bindings.iter())
            .any(|b| b.get("name").and_then(|v| v.as_str()) == Some(assets.binding.as_str()))
        {
            return Err(format!(
                "binding name '{}' is declared more than once",
                assets.binding
            ));
        }
        if planned_bindings.len() + durable_objects.bindings.len() >= 64 {
            return Err("control-plane deploy accepts at most 64 resource bindings".into());
        }
    }
    let planned_assets_bindings = planned_bindings
        .iter()
        .chain(durable_objects.bindings.iter())
        .filter(|binding| binding.get("type").and_then(|v| v.as_str()) == Some("ASSETS"))
        .count()
        + usize::from(assets_config.is_some());
    if assets_config
        .as_ref()
        .is_some_and(|assets| assets.routing.is_some())
        && planned_assets_bindings > 1
    {
        return Err(
            "control-plane deploy cannot combine precomputed asset bindings with assetsFirst/runWorkerFirst routing yet; deploy them without routing or use a single directory assets binding"
                .into(),
        );
    }
    let mut env_names = std::collections::BTreeSet::new();
    {
        for key in vars.keys() {
            env_names.insert(key.clone());
        }
        for key in secret_uploads.keys().chain(required_secret_keys.iter()) {
            env_names.insert(key.clone());
        }
        if let Some(version_metadata) = &version_metadata {
            if !env_names.insert(version_metadata.clone()) {
                return Err("versionMetadata binding conflicts with another env binding".into());
            }
        }
        for binding in planned_bindings
            .iter()
            .chain(durable_objects.bindings.iter())
        {
            let name = binding
                .get("name")
                .and_then(|v| v.as_str())
                .ok_or("internal error: binding without name")?;
            if !env_names.insert(name.to_string()) {
                return Err(format!(
                    "binding name '{name}' conflicts with another env binding"
                ));
            }
        }
        if let Some(assets) = &assets_config {
            if !env_names.insert(assets.binding.clone()) {
                return Err(format!(
                    "binding name '{}' conflicts with another env binding",
                    assets.binding
                ));
            }
        }
        for workflow in &workflow_declarations {
            if !env_names.insert(workflow.binding.clone()) {
                return Err(format!(
                    "workflow binding '{}' conflicts with another env binding",
                    workflow.binding
                ));
            }
        }
    }
    let worker_path = format!("/api/v1/cells/{cell}/teams/{team}/workers/{name}");
    let mut worker_exists = false;
    let mut worker_has_active_version = false;
    let mut existing_hostname_rows: Vec<serde_json::Value> = Vec::new();
    let mut vars_snapshot: Option<deploy_vars::RemoteVarsSnapshot> = None;
    match client.get(&worker_path).await {
        Ok(existing) => {
            worker_exists = true;
            if let Some(rows) = existing.get("hostnames").and_then(|v| v.as_array()) {
                existing_hostname_rows = rows.clone();
            }
            let active_id = existing
                .get("worker")
                .and_then(|w| w.get("activeVersionId"))
                .and_then(|v| v.as_str());
            worker_has_active_version = active_id.is_some();
            let active_version = active_id.and_then(|id| {
                existing
                    .get("versions")
                    .and_then(|v| v.as_array())
                    .and_then(|versions| {
                        versions
                            .iter()
                            .find(|v| v.get("versionId").and_then(|x| x.as_str()) == Some(id))
                    })
            });
            let rich_active_version = active_version.is_some_and(|version| {
                let unsupported_binding = version
                    .get("bindings")
                    .and_then(|v| v.as_array())
                    .is_some_and(|bindings| {
                        bindings.iter().any(|binding| {
                            !matches!(
                                binding.get("type").and_then(|v| v.as_str()),
                                Some("KV")
                                    | Some("R2")
                                    | Some("D1")
                                    | Some("QUEUE")
                                    | Some("K2")
                                    | Some("SERVICE")
                                    | Some("ASSETS")
                                    | Some("WORKER_LOADER")
                                    | Some("UNSAFE_EVAL")
                                    | Some("IMAGES")
                                    | Some("BROWSER")
                                    | Some("ANALYTICS_ENGINE")
                                    | Some("RATELIMIT")
                                    | Some("SEND_EMAIL")
                                    | Some("FLAGSHIP")
                                    | Some("VECTORIZE")
                                    | Some("SECRETS_STORE")
                                    | Some("DO")
                            )
                        })
                    });
                unsupported_binding || version.get("cache").is_some_and(|v| !v.is_null())
            });
            if rich_active_version {
                return Err(
                    "existing worker has control-plane features this CLI cannot reproduce yet; refusing to replace them"
                        .into(),
                );
            }
            // Workflow declarations are mutable plane rows outside the
            // version body. Check rows that will survive this deploy
            // before any mutation so a stale declaration cannot fail
            // activation after assets/secrets were already changed.
            let declared_workflows: std::collections::BTreeSet<&str> = workflow_declarations
                .iter()
                .map(|workflow| workflow.name.as_str())
                .collect();
            let existing_workflows = client
                .get(&format!(
                    "/api/v1/cells/{cell}/teams/{team}/workers/{name}/workflows"
                ))
                .await?;
            if let Some(rows) = existing_workflows
                .get("workflows")
                .and_then(|v| v.as_array())
            {
                for row in rows {
                    let row_name = row.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    if declared_workflows.contains(row_name) {
                        continue;
                    }
                    if let Some(binding) = row.get("binding").and_then(|v| v.as_str()) {
                        if env_names.contains(binding) {
                            return Err(format!(
                                "existing workflow declaration '{row_name}' uses binding '{binding}', which conflicts with the new version env bindings; remove it with `of workflows delete` or change the config before deploying"
                            ));
                        }
                    }
                }
            }
            warn_worker_shape_drift(&name, &existing, &meta, &env_names, &vars, &secret_uploads);
            vars_snapshot = Some(deploy_vars::pre_deploy_vars_gate(
                &existing,
                &name,
                &vars,
                &required_secret_keys,
                vars_gate,
            )?);
        }
        Err(err) if err.contains("HTTP 404") => {}
        Err(err) => return Err(err),
    }
    let hostnames_to_claim = crate::plane::reconcile_plane_hostnames(
        &hostname_plan,
        worker_exists,
        &existing_hostname_rows,
    )?;
    if !required_secret_keys.is_empty() {
        let mut available: std::collections::BTreeSet<String> =
            secret_uploads.keys().cloned().collect();
        if worker_exists {
            let secret_base = format!("/api/v1/cells/{cell}/teams/{team}/workers/{name}/secrets");
            let existing = client.get(&secret_base).await?;
            if let Some(keys) = existing.get("keys").and_then(|v| v.as_array()) {
                for key in keys.iter().filter_map(|v| v.as_str()) {
                    available.insert(key.to_string());
                }
            }
        }
        for key in &required_secret_keys {
            if !available.contains(key) {
                return Err(format!(
                    "secret binding '{key}' has no control-plane value; provide its ref in --secrets-file or run `of secret put --worker {name} {key}` first"
                ));
            }
        }
    }
    let flagship_bindings = crate::plane::plane_flagship_binding_apps(
        meta.get("bindings").unwrap_or(&serde_json::Value::Null),
    )?;
    let local_flagship_ids: std::collections::BTreeSet<String> = g
        .flagship_apps
        .as_ref()
        .map(|apps| {
            apps.iter()
                .map(|app| app.app_id.clone())
                .collect::<std::collections::BTreeSet<_>>()
        })
        .unwrap_or_default();
    for app_id in &local_flagship_ids {
        if !crate::plane::valid_plane_flagship_app_id(app_id) {
            return Err(format!(
                "flagship app '{app_id}' does not match the plane app-id charset"
            ));
        }
    }
    if !flagship_bindings.is_empty() {
        let required: std::collections::BTreeSet<String> =
            flagship_bindings.values().cloned().collect();
        let missing = crate::plane::missing_plane_flagship_apps(
            &client,
            cell,
            team,
            &required,
            &local_flagship_ids,
        )
        .await?;
        if !missing.is_empty() {
            return Err(format!(
                "Flagship app '{}' is not declared in the control-plane app store; create it first or provide it in flagship.json",
                missing.join("', '")
            ));
        }
    }
    let mut script_targets = std::collections::BTreeSet::new();
    for declaration in &workflow_declarations {
        if let Some(script) = &declaration.script_name {
            if script != &name {
                script_targets.insert(script.as_str());
            }
        }
    }
    for target in script_targets {
        let target_detail = client
            .get(&format!("/api/v1/cells/{cell}/teams/{team}/workers/{target}"))
            .await
            .map_err(|e| {
                format!("workflow scriptName worker '{target}' is not an active control-plane worker: {e}")
            })?;
        let active = target_detail.get("worker").is_some_and(|worker| {
            worker.get("status").and_then(|v| v.as_str()) == Some("ACTIVE")
                && worker
                    .get("activeVersionId")
                    .and_then(|v| v.as_str())
                    .is_some()
        });
        if !active {
            return Err(format!(
                "workflow scriptName worker '{target}' must be an ACTIVE control-plane worker with an active version before it can define a workflow"
            ));
        }
    }
    let version_id = fresh_version_id()?;
    // Every validation and read-only lookup above has passed. Provision only
    // the missing resources planned from the fetched metadata, then build the
    // version body with the resolved ids.
    let provisioning =
        crate::plane::execute_plane_resource_plan(&client, cell, team, &mut resource_plan).await?;
    macro_rules! deploy_step {
        ($expr:expr) => {
            match $expr {
                Ok(value) => value,
                Err(err) => return Err(provisioning.append_error_context(err)),
            }
        };
    }
    let mut bindings = resource_plan.bindings();
    bindings.extend(durable_objects.bindings.clone());
    if let Some(assets) = &assets_config {
        let pending = g
            .pending_assets
            .as_ref()
            .ok_or("internal error: assets config without scanned asset content")?;
        bindings.push(serde_json::json!({
            "name": assets.binding,
            "type": "ASSETS",
            "resourceId": pending.manifest_digest,
            "permissionRead": true,
            "permissionWrite": false,
        }));
    }
    let queue_consumers = resource_plan.queue_consumers();
    let mut body = serde_json::json!({
        "versionId": version_id,
        "mainModule": main_module,
        "modules": modules,
        "compatibilityDate": meta.get("compatibilityDate").cloned().unwrap_or_else(|| serde_json::json!("2025-01-01")),
        "compatibilityFlags": meta.get("compatibilityFlags").cloned().unwrap_or_else(|| serde_json::json!([])),
        "crons": meta.get("crons").cloned().unwrap_or_else(|| serde_json::json!([])),
        "queueConsumers": queue_consumers,
        "tailConsumers": tail_consumers,
        "streamingTailConsumers": streaming_tail_consumers,
        "versionMetadata": version_metadata,
        "observability": observability,
        "bindings": bindings,
        "activate": true,
        "publish": true,
    });
    if let Some(warning) =
        crate::source_map::set_version_body_source_map(&mut body, g.source_map.as_deref())?
    {
        eprintln!("of: warning: {warning}");
    }
    if let Some(tag) = overrides.tag.as_deref().filter(|tag| !tag.is_empty()) {
        body["tag"] = serde_json::json!(tag);
    }
    if !quotas.is_null() {
        body["quotas"] = quotas;
    }
    if !durable_objects.classes.is_empty() {
        body["durableObjectClasses"] = serde_json::json!(durable_objects
            .classes
            .iter()
            .map(|class| serde_json::json!({
                "className": class.class_name,
                "enableSql": class.enable_sql,
            }))
            .collect::<Vec<_>>());
    }
    if let Some(assets) = &assets_config {
        if let Some(routing) = assets.routing {
            body["assetsRouting"] = serde_json::json!(routing);
        }
        if !assets.run_worker_first.is_empty() {
            body["assetsRunWorkerFirst"] = serde_json::json!(assets.run_worker_first);
        }
        if let Some(base_path) = &assets.base_path {
            body["assetsBasePath"] = serde_json::json!(base_path);
        }
    }
    deploy_vars::apply_body_vars(&mut body, &vars, keep_vars, vars_snapshot.as_ref());
    // The plane answers a repeat create with 409 OF_WORKER_CONFLICT, so only
    // create a worker the lookup above did not find; a redeploy goes straight
    // to deploy-source, which uploads and activates a new version.
    if !worker_exists {
        deploy_step!(
            client
                .post(
                    &format!("/api/v1/cells/{cell}/workers"),
                    serde_json::json!({
                        "teamId": team,
                        "name": name,
                        "entrypoint": main_module,
                        "compatibilityDate": body["compatibilityDate"],
                    }),
                )
                .await
        );
    }
    let mut hostnames_attached = 0usize;
    let mut hostnames_pending: Vec<&String> = hostnames_to_claim.iter().collect();
    // With no active version there is no old deployment that could start
    // receiving traffic at a new hostname. Attach before activation so a
    // hostname conflict fails before the new version becomes live.
    if !worker_has_active_version {
        for hostname in hostnames_pending.drain(..) {
            deploy_step!(
                client
                    .post(
                        &format!("{worker_path}/hostnames"),
                        serde_json::json!({"hostname": hostname}),
                    )
                    .await
            );
            hostnames_attached += 1;
        }
    }
    let workflows_synced = deploy_step!(
        crate::plane::upsert_plane_workflows(&client, cell, team, &name, &workflow_declarations)
            .await
    );
    let flagship_apps_synced = if let Some(apps) = &g.flagship_apps {
        deploy_step!(crate::plane::upsert_plane_flagship_apps(&client, cell, team, apps).await)
    } else {
        0
    };
    let asset_object_count = g.pending_assets.as_ref().map(|pending| {
        pending
            .objects
            .iter()
            .map(|(digest, _)| digest)
            .collect::<std::collections::BTreeSet<_>>()
            .len()
    });
    if let Some(pending) = &g.pending_assets {
        let mut objects = std::collections::BTreeMap::new();
        for (digest, bytes) in &pending.objects {
            objects.insert(digest.clone(), bytes);
        }
        for (digest, bytes) in objects {
            deploy_step!(
                client
                    .put_bytes(
                        &format!("/api/v1/cells/{cell}/teams/{team}/assets/objects/{digest}"),
                        bytes,
                        "application/octet-stream",
                    )
                    .await
            );
        }
        deploy_step!(
            client
                .put_bytes(
                    &format!(
                        "/api/v1/cells/{cell}/teams/{team}/assets/manifests/{}",
                        pending.manifest_digest
                    ),
                    &pending.manifest_bytes,
                    "application/json",
                )
                .await
        );
    }
    if !secret_uploads.is_empty() {
        let secret_base = format!("/api/v1/cells/{cell}/teams/{team}/workers/{name}/secrets");
        for (key, value) in &secret_uploads {
            let segment = deploy_step!(crate::plane::id_segment(key));
            deploy_step!(
                client
                    .put(
                        &format!("{secret_base}/{segment}"),
                        serde_json::json!({"value": value}),
                    )
                    .await
            );
        }
    }
    let deploy_path = format!("/api/v1/cells/{cell}/teams/{team}/workers/{name}/deploy-source");
    let deployed = deploy_vars::post_deploy_source(
        &client,
        &deploy_path,
        &worker_path,
        &name,
        body,
        &vars,
        &required_secret_keys,
        vars_gate,
    )
    .await
    .map_err(|error| provisioning.append_error_context(error))?;
    let urls: Vec<String> = hostname_plan
        .desired
        .iter()
        .map(|h| format!("https://{h}"))
        .collect();
    for hostname in hostnames_pending {
        deploy_step!(
            client
                .post(
                    &format!("{worker_path}/hostnames"),
                    serde_json::json!({"hostname": hostname}),
                )
                .await
        );
        hostnames_attached += 1;
    }
    if !args.iter().any(|a| a == "--json") {
        let version = deployed
            .get("version")
            .and_then(|v| v.get("versionId"))
            .and_then(|v| v.as_str())
            .unwrap_or("?");
        let activated = deployed.get("activated").and_then(|v| v.as_bool()) != Some(false);
        if activated {
            println!("✓ Deployed {name}");
        } else {
            println!("✓ Uploaded {name} (not activated)");
        }
        println!("  version    {}", sanitize_terminal_text(version));
        for url in &urls {
            println!("  url        {url}");
        }
        if !secret_uploads.is_empty() {
            println!("  secrets    {} updated", secret_uploads.len());
        }
        if let Some(n) = asset_object_count.filter(|n| *n > 0) {
            println!("  assets     {n} files");
        }
        return Ok(());
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "worker": name,
            "cellId": cell,
            "teamId": team,
            "versionId": deployed.get("version").and_then(|v| v.get("versionId")),
            "bundleDigest": deployed.get("bundleDigest"),
            "activated": deployed.get("activated"),
            "revision": deployed.get("revision"),
            "secretsUploaded": secret_uploads.len(),
            "flagshipAppsSynced": flagship_apps_synced,
            "workflowsSynced": workflows_synced,
            "durableObjectClassesDeclared": durable_objects.classes.len(),
            "assetManifest": g.pending_assets.as_ref().map(|p| p.manifest_digest.clone()),
            "assetObjects": asset_object_count,
            "hostnamesAttached": hostnames_attached,
        }))
        .unwrap_or_default()
    );
    Ok(())
}

/// `of deploy` — two modes:
///   local   `of deploy --root <dir> <worker_dir>` (unchanged)
///   remote  `of deploy --url <http://host:port> --token-file <p>
///            [--secrets-file <path|->] [--var KEY:VALUE]…
///            [--name <n>] [--dry-run] <worker_dir>`
/// Secrets never appear in argv, logs, or error text.
pub async fn cmd_deploy(args: &[String]) -> Result<(), String> {
    use crate::worker_pkg::{DeployOverrides, DeployUpload, UploadAssets};
    let pos = positional(args);
    let worker_dir = worker_dir_arg(&pos, "of deploy")?;
    let sandbox = config_sandbox(args)?;
    let dir = vite_prepare_dir(worker_dir, arg(args, "--env"), sandbox)?;
    let preview = args.iter().any(|a| a == "--preview");
    let overrides = DeployOverrides {
        name: arg(args, "--name").map(String::from),
        env_name: arg(args, "--env").map(String::from),
        vars: deploy_vars::collect_vars(args)?,
        tag: arg(args, "--tag").map(String::from),
        is_preview: preview,
        config_sandbox: sandbox,
        ..Default::default()
    };
    let secrets = deploy_vars::collect_secrets(args)?;
    let dry_run = args.iter().any(|a| a == "--dry-run");
    if preview && !secrets.is_empty() {
        // Secret values are tenant-level, not versioned: applying them
        // during a preview would change the currently serving version.
        return Err(
            "--preview cannot apply secret values (use `of secret put` or a normal deploy)".into(),
        );
    }
    if arg(args, "--url").is_some() && arg(args, "--root").is_some() {
        return Err("--url and --root are mutually exclusive".into());
    }
    check_deploy_target_flag_mix(args)?;

    if let Some(url) = arg(args, "--url") {
        // ---- remote mode: pack client-side, upload, server verifies
        let token_path =
            arg(args, "--token-file").ok_or("--url requires --token-file <path> (0600, 64-hex)")?;
        let token = crate::keys::load_token_file(Path::new(token_path))
            .map_err(|e| format!("token file: {e}"))?;
        let g = crate::worker_pkg::gather_dir_for_env_preview_sandbox(
            Path::new(&dir),
            overrides.env_name.as_deref(),
            preview,
            overrides.config_sandbox,
        )
        .map_err(|e| e.to_string())?;
        if dry_run {
            let s = crate::worker_pkg::summarize(&g, &overrides).map_err(|e| e.to_string())?;
            println!("{}", serde_json::to_string_pretty(&s).unwrap_or_default());
            return Ok(());
        }
        let body = DeployUpload {
            modules: g
                .files
                .iter()
                .map(|(k, v)| {
                    use base64::Engine;
                    (
                        k.clone(),
                        base64::engine::general_purpose::STANDARD.encode(v),
                    )
                })
                .collect(),
            assets: g.pending_assets.as_ref().map(|p| {
                use base64::Engine;
                UploadAssets {
                    manifest: base64::engine::general_purpose::STANDARD.encode(&p.manifest_bytes),
                    objects: p
                        .objects
                        .iter()
                        .map(|(d, b)| {
                            (
                                d.clone(),
                                base64::engine::general_purpose::STANDARD.encode(b),
                            )
                        })
                        .collect(),
                }
            }),
            vars: overrides.vars.clone(),
            secrets,
            name: overrides.name.clone(),
            tag: overrides.tag.clone(),
            preview,
            meta: g.meta.clone(),
            flagship_apps: g.flagship_apps.clone(),
        };
        let wire = serde_json::to_vec(&body).map_err(|e| e.to_string())?;
        let (status, text) = deploy_vars::http_post_json(url, "/v1/deploy/upload", &token, &wire)?;
        if status != 200 {
            return Err(format!(
                "deploy rejected ({status}): {}",
                sanitize_terminal_text(&text)
            ));
        }
        println!("{}", sanitize_terminal_text(&text));
        return Ok(());
    }

    // ---- control-plane profile mode: `of deploy` without --root/--url.
    // Explicit per-invocation target fields win over the active profile;
    // the resolver errors instead of guessing when neither is complete.
    if arg(args, "--root").is_none() {
        let (_, profile) = selected_deploy_plane_profile(args)?;
        return cmd_deploy_plane(args, &dir, preview, &overrides, &secrets, dry_run, &profile)
            .await;
    }

    // ---- local mode (unchanged semantics + the new options)
    let root = root_of(args)?;
    let g = if dry_run {
        Some(
            crate::worker_pkg::gather_dir_for_env_preview_sandbox(
                Path::new(&dir),
                overrides.env_name.as_deref(),
                preview,
                overrides.config_sandbox,
            )
            .map_err(|e| e.to_string())?,
        )
    } else {
        None
    };
    if let Some(g) = g {
        let s = crate::worker_pkg::summarize(&g, &overrides).map_err(|e| e.to_string())?;
        println!("{}", serde_json::to_string_pretty(&s).unwrap_or_default());
        return Ok(());
    }
    let r = direct(&root, |l| {
        if !secrets.is_empty() {
            let tenant = l.status()?.tenant_id.to_string();
            for (sref, value) in &secrets {
                l.put_secret(&tenant, sref, value)?;
            }
        }
        let deployed = if preview {
            l.deploy_preview(Path::new(&dir), &overrides)
        } else {
            l.deploy(Path::new(&dir), &overrides)
        };
        deployed.map(|r| {
            serde_json::json!({
                "versionId": r.version_id,
                "artifactDigest": r.artifact_digest,
                "revision": r.revision,
                "previewUrl": r.preview_url,
                "previewUrlExpiresAtUnixS": r.preview_url_expires_at_unix_s,
            })
        })
    })?;
    println!("{}", serde_json::to_string_pretty(&r).unwrap_or_default());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deploy_plane_error_classes_auth_scope_and_transport_without_tokens() {
        let profile = crate::plane::PlaneProfile {
            url: "http://127.0.0.1:8787".into(),
            token: "credential-that-must-not-leak-0123456789abcdef".into(),
            cell_id: Some("local".into()),
            team_id: Some("ci".into()),
        };
        let auth = deploy_plane_error(&profile, "plane API HTTP 401 [E2E]: bad token");
        assert!(auth.contains("of login"), "{auth}");
        assert!(auth.contains("rejected"), "{auth}");
        let scope = deploy_plane_error(
            &profile,
            "plane API HTTP 403 [E2E]: API key lacks the required scope 'workers:read'",
        );
        assert!(scope.contains("workers:read"), "{scope}");
        assert!(scope.contains("workers:write"), "{scope}");
        let transport = deploy_plane_error(&profile, "plane request failed: connection refused");
        assert!(transport.contains("could not reach"), "{transport}");
        assert!(transport.contains("127.0.0.1:8787"), "{transport}");
        for rendered in [auth, scope, transport] {
            assert!(!rendered.contains(&profile.token), "{rendered}");
        }
    }
}
