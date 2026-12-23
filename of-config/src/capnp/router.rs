//! Assets-first routing: the router worker and its config, and the queue consumer worker.

use super::*;

// ------------------------------------------------------------------
// T31c: Cloudflare-compatible assets-first routing
// ------------------------------------------------------------------

/// The worker's `assets` binding carrying `assetsFirst: true`, when
/// unique. More than one opted-in assets binding is a fail-closed
/// ambiguity — Wrangler supports at most one `assets` block, and the
/// router could never tell which manifest/index to consult.
pub(super) fn worker_assets_first_checked(
    worker: &WorkerDesired,
) -> Result<Option<&snapshot_protocol::compute_desired::AssetsBinding>, ConfigError> {
    let mut found = worker.bindings.iter().filter_map(|b| match b {
        BindingDesired::Assets(a) if a.assets_first_enabled() => Some(a),
        _ => None,
    });
    let first = found.next();
    if first.is_some() && found.next().is_some() {
        return Err(ConfigError::ServiceReference("bindings.assetsFirst"));
    }
    Ok(first)
}

/// Non-failing variant used by the socket/service-name sweeps — the
/// checked variant runs during emission and reports the ambiguity.
pub(super) fn worker_assets_first(
    worker: &WorkerDesired,
) -> Option<&snapshot_protocol::compute_desired::AssetsBinding> {
    worker.bindings.iter().find_map(|b| match b {
        BindingDesired::Assets(a) if a.assets_first_enabled() => Some(a),
        _ => None,
    })
}

/// Router policy JSON for `OF_ROUTER_CFG` — mirrors Miniflare's
/// router `static_routing`/`invoke_user_worker_ahead_of_assets`
/// contract (router.worker.js:248–258).
pub(super) fn router_cfg_json(
    assets: &snapshot_protocol::compute_desired::AssetsBinding,
) -> Result<String, ConfigError> {
    let mut user_worker = Vec::new();
    let mut asset_worker = Vec::new();
    let mut invoke_ahead = false;
    match &assets.run_worker_first {
        Some(RunWorkerFirst::Bool(b)) => invoke_ahead = *b,
        Some(RunWorkerFirst::Rules(rules)) => {
            for rule in rules {
                if let Some(asset) = rule.strip_prefix('!') {
                    asset_worker.push(asset.to_string());
                } else {
                    user_worker.push(rule.clone());
                }
            }
        }
        None => {}
    }
    String::from_utf8(canonical_bytes(&json!({
        "invokeUserWorkerAhead": invoke_ahead,
        "userWorker": user_worker,
        "assetWorker": asset_worker,
        "manifestDigest": assets.manifest_digest,
        // `assets.base_path` rides the per-binding cfg rather than the
        // route-index response: the router's index cache keys on the
        // manifest digest, and two bindings sharing a digest may mount
        // it under different prefixes.
        "basePath": assets.base_path.as_deref().unwrap_or("/"),
    })))
    .map_err(|_| ConfigError::Identifier("routerConfig"))
}

/// Emit `(name = "router-<id>", worker = (…))` — a system worker that
/// sits between the ingress socket and `worker-<id>`, serving
/// asset-first requests via the facade-assets transport and falling
/// back to the user worker on a miss (T31c).
pub(super) fn emit_router_worker(
    out: &mut String,
    worker: &WorkerDesired,
    assets: &snapshot_protocol::compute_desired::AssetsBinding,
    input: &TenantRenderInput<'_>,
    embeds: &mut Vec<EmbedRef>,
) -> Result<(), ConfigError> {
    // Fail-closed ambiguity check (two opted-in assets bindings).
    let checked = worker_assets_first_checked(worker)?;
    debug_assert!(checked.map(|a| a.name.as_str()) == Some(assets.name.as_str()));
    let system = input
        .params
        .system_workers
        .iter()
        .find(|s| s.service_name == ROUTER_SYSTEM_SERVICE)
        .ok_or(ConfigError::ServiceReference("facades.router"))?;
    out.push_str(&format!(
        "    (name = {}, worker = (\n      compatibilityDate = {},\n",
        capnp_text(&router_service_name(&worker.worker_id)),
        capnp_text(&input.params.system_compat_date),
    ));
    let router_flags = crate::compat_flags::flags_for_compat_date(
        input.params.system_compat_flags.iter().map(|f| f.as_str()),
        &input.params.system_compat_date,
    );
    if !router_flags.is_empty() {
        out.push_str(&format!(
            "      compatibilityFlags = [{}],\n",
            router_flags
                .iter()
                .map(|f| capnp_text(f))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    // Same story as the qconsumer: the `facade-router` manifest entry
    // supplies the platform-declared budgets.
    out.push_str(&limits_line(
        system.cpu_ms,
        system.memory_mb,
        system.sub_requests,
    ));
    let mut modules: Vec<&SystemModuleRef> = system.modules.iter().collect();
    modules.sort_by(|a, b| utf16_cmp(&a.name, &b.name));
    let main = system.main_module.as_str();
    modules.sort_by_key(|m| if m.name == main { 0 } else { 1 });
    out.push_str("      modules = [\n");
    for module in modules {
        let path = format!("{SYS_DIR_PREFIX}/{}", module.digest);
        embeds.push(EmbedRef {
            path: path.clone(),
            digest: module.digest.clone(),
            kind: EmbedKind::SystemModule {
                // The manifest entry that owns these module bytes —
                // `params.system_workers` lookup during assembly keys on
                // this name; `router-<id>` exists only in capnp output.
                service_name: ROUTER_SYSTEM_SERVICE.to_string(),
                module_name: module.name.clone(),
            },
        });
        out.push_str(&format!(
            "        (name = {}, {} = embed {}),\n",
            capnp_text(&module.name),
            module.module_type.capnp_field(),
            capnp_text(&path),
        ));
    }
    out.push_str("      ],\n");
    out.push_str("      bindings = [\n");
    // The user worker the router falls back to.
    out.push_str(&format!(
        "        (name = {}, service = (name = {})),\n",
        capnp_text(ROUTER_USER_WORKER_BINDING),
        capnp_text(&worker_service_name(&worker.worker_id)),
    ));
    // The declared assets binding — identical facade endpoint + props
    // the user worker itself would get (same authorized identity).
    emit_facade_binding(
        out,
        ROUTER_ASSETS_BINDING,
        &input.params.facades.assets,
        &assets.manifest_digest,
        worker,
        input,
        &assets.permissions,
        &assets.name,
    )?;
    out.push_str(&format!(
        "        (name = {}, text = {}),\n",
        capnp_text(ROUTER_CFG_BINDING),
        capnp_text(&router_cfg_json(assets)?),
    ));
    out.push_str("      ],\n");
    // Routers only talk to BINDING_BACKEND via the assets facade and
    // the user worker service — deny-all outbound like every other
    // non-egress system worker.
    out.push_str(&format!(
        "      globalOutbound = (name = {}, entrypoint = {}),\n    )),\n",
        capnp_text(&input.params.deny_outbound.service),
        capnp_text(&input.params.deny_outbound.entrypoint),
    ));
    Ok(())
}

/// Emit `(name = "facade-qconsumer-<id>", worker = (…))` — a system
/// worker that receives dispatch batches from of-host
/// `/v1/queue/dispatch` over `sock-qconsumer-<id>` and invokes the
/// consumer's `queue(batch)` handler via the `CONSUMER` service
/// binding (`Fetcher.queue()` RPC — the only workerd-internal way to
/// deliver a queue event; capnp :406 `queue @15 :ServiceDesignator`
/// covers producer bindings only, there is no consumer wire type).
pub(super) fn emit_qconsumer_worker(
    out: &mut String,
    worker: &WorkerDesired,
    input: &TenantRenderInput<'_>,
    embeds: &mut Vec<EmbedRef>,
) -> Result<(), ConfigError> {
    let system = input
        .params
        .system_workers
        .iter()
        .find(|s| s.service_name == QCONSUMER_SYSTEM_SERVICE)
        .ok_or(ConfigError::ServiceReference("facades.qconsumer"))?;
    out.push_str(&format!(
        "    (name = {}, worker = (\n      compatibilityDate = {},\n",
        capnp_text(&qconsumer_service_name(&worker.worker_id)),
        capnp_text(&input.params.system_compat_date),
    ));
    // T37b-r: `service_binding_extra_handlers` is MANDATORY here —
    // `Fetcher.queue()` throws "queue event not supported" without it
    // (workerd api/queue.h; miniflare sets the same flag on its queue
    // workers, miniflare index.js:107672). Emit-layer invariant, not
    // an operator choice — union into the configured flags, dedup'd.
    let mut flags: Vec<&str> = input
        .params
        .system_compat_flags
        .iter()
        .map(|f| f.as_str())
        .collect();
    if !flags.contains(&"service_binding_extra_handlers") {
        flags.push("service_binding_extra_handlers");
    }
    let flags = crate::compat_flags::flags_for_compat_date(flags, &input.params.system_compat_date);
    out.push_str(&format!(
        "      compatibilityFlags = [{}],\n",
        flags
            .iter()
            .map(|f| capnp_text(f))
            .collect::<Vec<_>>()
            .join(", ")
    ));
    // Budgets come from the `facade-qconsumer` manifest entry — the
    // per-tenant instance inherits the same platform declaration as the
    // manifest-defined system workers.
    out.push_str(&limits_line(
        system.cpu_ms,
        system.memory_mb,
        system.sub_requests,
    ));
    let mut modules: Vec<&SystemModuleRef> = system.modules.iter().collect();
    modules.sort_by(|a, b| utf16_cmp(&a.name, &b.name));
    let main = system.main_module.as_str();
    modules.sort_by_key(|m| if m.name == main { 0 } else { 1 });
    out.push_str("      modules = [\n");
    for module in modules {
        let path = format!("{SYS_DIR_PREFIX}/{}", module.digest);
        embeds.push(EmbedRef {
            path: path.clone(),
            digest: module.digest.clone(),
            kind: EmbedKind::SystemModule {
                service_name: QCONSUMER_SYSTEM_SERVICE.to_string(),
                module_name: module.name.clone(),
            },
        });
        out.push_str(&format!(
            "        (name = {}, {} = embed {}),\n",
            capnp_text(&module.name),
            module.module_type.capnp_field(),
            capnp_text(&path),
        ));
    }
    out.push_str("      ],\n");
    out.push_str("      bindings = [\n");
    out.push_str(&format!(
        "        (name = {}, service = (name = {})),\n",
        capnp_text(QCONSUMER_BINDING),
        capnp_text(&worker_service_name(&worker.worker_id)),
    ));
    out.push_str("      ],\n");
    // The facade is a pure RPC bridge — it never needs binding-backend
    // or network: deny-all outbound like every non-egress system worker.
    out.push_str(&format!(
        "      globalOutbound = (name = {}, entrypoint = {}),\n    )),\n",
        capnp_text(&input.params.deny_outbound.service),
        capnp_text(&input.params.deny_outbound.entrypoint),
    ));
    Ok(())
}
