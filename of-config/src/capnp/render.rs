//! The `render_tenant_config` entry point, which assembles the tenant's `config.capnp` document.

use super::*;

/// Render the deterministic workerd `config.capnp` for one tenant
/// process. All checks fail closed before any output is produced.
pub fn render_tenant_config(input: &TenantRenderInput<'_>) -> Result<RenderedConfig, ConfigError> {
    validate_params(input.params)?;
    let expanded = expand_traffic_split_tenant(input.tenant);
    let input = &TenantRenderInput {
        tenant: &expanded,
        revision: input.revision,
        bundles: input.bundles,
        params: input.params,
    };
    validate_tenant(input.tenant)?;
    crate::do_unavailable::validate(input.tenant, &input.params.unavailable_do_classes)?;

    let bundles = match_bundles(input.tenant, input.bundles)?;

    // Service-name universe: tenant workers, system workers, fixed
    // internal services. Collisions fail closed.
    let mut service_names = HashSet::new();
    service_names.insert(BINDING_BACKEND_SERVICE.to_string());
    service_names.insert(OUTBOUND_NETWORK_SERVICE.to_string());
    for worker in &input.tenant.workers {
        if !service_names.insert(worker_service_name(&worker.worker_id)) {
            return Err(ConfigError::ServiceReference("services"));
        }
        // `worker-<id>-secrets-store` is emitted for workers carrying
        // `secretsStore` bindings — reserve the name so a defined
        // system worker can never shadow it.
        if worker
            .bindings
            .iter()
            .any(|b| matches!(b, BindingDesired::SecretsStore(_)))
            && !service_names.insert(secrets_store_service_name(&worker.worker_id))
        {
            return Err(ConfigError::ServiceReference("services"));
        }
        if attaches_platform_tail(worker, input.params)
            && !service_names.insert(crate::logs::tail_service_name(&worker.worker_id))
        {
            return Err(ConfigError::ServiceReference("services"));
        }
        if worker_assets_first(worker).is_some()
            && !service_names.insert(router_service_name(&worker.worker_id))
        {
            return Err(ConfigError::ServiceReference("services"));
        }
    }
    // Standalone containers: one `external` service per resolvable
    // (container, port) target. The `ctr/` prefix carries a `/`, which no
    // worker id, system service, or AE dataset name can contain.
    for (ctr, port) in container_service_targets(input.tenant) {
        service_names.insert(container_service_name(&ctr.container_id, &port.name));
    }
    for system in &input.params.system_workers {
        if !service_names.insert(system.service_name.clone()) {
            return Err(ConfigError::ServiceReference("systemWorkers.serviceName"));
        }
        // Defense in depth behind the manifest bound: a params path that
        // skipped `parse_facade_manifest` (host TOML) must still refuse a
        // budget outside the protocol cap rather than render an
        // effectively-unlimited huge number. `0` is "not declared".
        if system.cpu_ms > snapshot_protocol::compute_desired::MAX_CPU_MS {
            return Err(ConfigError::Quotas("cpuMs"));
        }
        if system.memory_mb > snapshot_protocol::compute_desired::MAX_MEMORY_MB {
            return Err(ConfigError::Quotas("memoryMb"));
        }
        if system.sub_requests > snapshot_protocol::compute_desired::MAX_SUBREQUESTS {
            return Err(ConfigError::Quotas("subRequests"));
        }
    }
    // PT1: a defined system worker may never shadow the watchdog
    // service when the heartbeat is emitted.
    if !input.params.heartbeat_socket.is_empty()
        && !service_names.insert(HEARTBEAT_SERVICE.to_string())
    {
        return Err(ConfigError::ServiceReference("heartbeat"));
    }
    // MIG-12: the waitUntil probe service is platform-reserved — a
    // system worker may never shadow it when the probe is emitted.
    if !input.params.waituntil_socket.is_empty()
        && !service_names.insert(crate::waituntil::PROBE_SERVICE.to_string())
    {
        return Err(ConfigError::ServiceReference("waituntilProbe"));
    }

    // Every referenced facade/egress endpoint must resolve to a defined
    // system worker (or an internal service for `binding-backend`).
    for (field, endpoint) in [
        ("egress", &input.params.egress),
        ("denyOutbound", &input.params.deny_outbound),
        ("facades.kv", &input.params.facades.kv),
        ("facades.r2", &input.params.facades.r2),
        ("facades.assets", &input.params.facades.assets),
        ("facades.pg", &input.params.facades.pg),
        ("facades.d1", &input.params.facades.d1),
        ("facades.ratelimit", &input.params.facades.ratelimit),
        ("facades.vectorize", &input.params.facades.vectorize),
        ("facades.browser", &input.params.facades.browser),
        ("facades.ai", &input.params.facades.ai),
        ("facades.mtls", &input.params.facades.mtls),
    ] {
        // An endpoint must resolve to a defined system worker — and can
        // never be an internal service (`binding-backend`/`outbound-network`
        // are reserved and not defined as system workers, so the reserved
        // check below is belt and braces behind the collision check).
        if endpoint.service == BINDING_BACKEND_SERVICE
            || endpoint.service == OUTBOUND_NETWORK_SERVICE
            || !input
                .params
                .system_workers
                .iter()
                .any(|s| s.service_name == endpoint.service)
        {
            return Err(ConfigError::ServiceReference(field));
        }
    }

    // P3c-1: DO declarations require a configured per-tenant storage
    // root — emitting namespaces without a DiskDirectory would produce
    // a config workerd rejects anyway; failing here keeps the previous
    // generation serving (fail closed at assemble depth).
    if input
        .tenant
        .workers
        .iter()
        .any(|w| !w.durable_object_classes.is_empty() || !w.workflows.is_empty())
        && input.params.do_storage_dir.is_empty()
    {
        return Err(ConfigError::Identifier("doStorageDir"));
    }

    // M2.2: container declarations need the complete platform container
    // runtime triple. A partial configuration is a host misconfig and must
    // never produce a workerd config that silently uses a wrong daemon,
    // unpinned sidecar, or another session scope.
    if input
        .tenant
        .workers
        .iter()
        .any(|w| !w.containers.is_empty())
        && (input.params.container_agent_socket.is_empty()
            || input.params.container_egress_interceptor_image.is_empty()
            || input.params.container_session_id.is_empty())
    {
        return Err(ConfigError::Identifier("containerRuntime"));
    }

    // AE: `analyticsEngine` bindings need the tenant ingest socket —
    // without it the dataset-named `external` service would have no
    // `--external-addr` and workerd could not resolve the designator
    // (fail closed at assemble depth, same as `doStorageDir`).
    if !ae_datasets(input.tenant).is_empty() && input.params.ae_addr.is_empty() {
        return Err(ConfigError::Identifier("aeAddr"));
    }

    // W3-r2 P0: per-worker fault isolation. Every worker in a tenant
    // shares one workerd process, so a render-fatal error inside ANY
    // worker's emit surface would otherwise kill the whole generation
    // (the standalone e2e cascade: one broken workflow worker → every
    // route `worker_unavailable`). Dry-run each worker's complete emit
    // surface into scratch first; a worker that fails is excluded —
    // its routes answer `worker_unavailable`, siblings keep serving —
    // and the exclusion is surfaced via `skipped_workers`. Iterate to
    // a fixpoint: worker B may only fail BECAUSE worker A was dropped
    // (e.g. a service binding targeting A).
    let mut desired_workers = input.tenant.workers.clone();
    let mut skipped_workers: Vec<String> = Vec::new();
    let mut skipped_reasons: Vec<SkippedWorkerReason> = Vec::new();
    loop {
        let filtered_tenant = TenantDesired {
            workers: desired_workers.clone(),
            ..input.tenant.clone()
        };
        let filtered_input = TenantRenderInput {
            tenant: &filtered_tenant,
            revision: input.revision,
            bundles: input.bundles,
            params: input.params,
        };
        let mut dropped: Vec<String> = Vec::new();
        for worker in &desired_workers {
            let mut scratch = String::new();
            let mut scratch_embeds = Vec::new();
            let mut scratch_env = BTreeMap::new();
            let bundle = bundles.get(worker.worker_id.as_str()).copied();
            if let Err(e) = emit_worker_surface(
                &mut scratch,
                worker,
                &filtered_input,
                bundle,
                &mut scratch_embeds,
                &mut scratch_env,
            ) {
                dropped.push(worker.worker_id.clone());
                // W4-r2 P1: keep the typed reason — the operator needs
                // to know WHICH worker died and WHY, not just a count.
                let mut detail = e.to_string();
                detail.truncate(512);
                skipped_reasons.push(SkippedWorkerReason {
                    worker_id: worker.worker_id.clone(),
                    code: e.code(),
                    detail,
                });
            }
        }
        if dropped.is_empty() {
            break;
        }
        skipped_workers.extend(dropped.iter().cloned());
        let drop_set: HashSet<&str> = dropped.iter().map(|d| d.as_str()).collect();
        desired_workers.retain(|w| !drop_set.contains(w.worker_id.as_str()));
    }
    if !skipped_workers.is_empty() && desired_workers.is_empty() {
        // Nothing servable would remain — keep the previous
        // generation serving instead of launching an empty workerd.
        return Err(ConfigError::AllWorkersExcluded);
    }
    // Render over the filtered worker set. When nothing was skipped
    // the filtered tenant is identical to the desired one, so output
    // stays byte-for-byte stable (golden-render contract).
    let filtered_tenant = TenantDesired {
        workers: desired_workers,
        ..input.tenant.clone()
    };
    let filtered_input = TenantRenderInput {
        tenant: &filtered_tenant,
        revision: input.revision,
        bundles: input.bundles,
        params: input.params,
    };
    let input = &filtered_input;

    let mut out = String::new();
    out.push_str("using Workerd = import \"/workerd/workerd.capnp\";\n\n");
    out.push_str(&format!(
        "# of tenant config; tenant={} revision={}\n",
        input.tenant.tenant_id, input.revision
    ));
    out.push_str("const config :Workerd.Config = (\n");
    out.push_str("  structuredLogging = true,\n");
    out.push_str("  services = [\n");

    let mut embeds = Vec::new();
    let mut env = BTreeMap::new();
    for worker in &input.tenant.workers {
        emit_tenant_worker(
            &mut out,
            worker,
            input,
            bundles[worker.worker_id.as_str()],
            &mut embeds,
            &mut env,
        )?;
    }

    // T31c: per-worker `router-<id>` services for assets-first
    // workers — emitted between tenant workers and system workers so
    // opted-out manifests render byte-identically to before.
    for worker in &input.tenant.workers {
        if let Some(assets) = worker_assets_first(worker) {
            emit_router_worker(&mut out, worker, assets, input, &mut embeds)?;
        }
    }

    // Logs: per-worker platform tail collectors (after routers so the
    // disabled path stays byte-identical).
    if input.params.log_tail.enabled() {
        for worker in &input.tenant.workers {
            emit_tail_worker(&mut out, worker, input)?;
        }
    }

    // T37b: per-worker `facade-qconsumer-<id>` services for workers
    // carrying queueConsumers — the dispatcher's delivery endpoint
    // (`env.CONSUMER.queue()` service-binding RPC); absent consumers
    // ⇒ byte-identical legacy output.
    for worker in &input.tenant.workers {
        if !worker.queue_consumers.is_empty() {
            emit_qconsumer_worker(&mut out, worker, input, &mut embeds)?;
        }
    }

    // P3c-1: per-worker `do-storage-<workerId>` DiskDirectory services —
    // the ActorStorage localDisk target (workerd.capnp Config.Service
    // `disk` variant). `<doStorageDir>/<workerId>` is created by
    // of-host (0700, tenant uid) BEFORE compile; absent dir ⇒ workerd
    // fails closed at startup. workerId is validated FS-safe (valid_
    // identifier charset has no `/`; `.`/`..` rejected in
    // validate_tenant) so the join cannot escape the tenant dir.
    for worker in &input.tenant.workers {
        emit_do_storage_service(&mut out, worker, input);
    }

    // W1: per-workflow `wf-engine-<definingId>-<name>` services —
    // each is a Worker carrying the vendored engine module + an
    // `Engine` DO namespace on the DEFINING worker's localDisk (W7:
    // `script_name` targets another same-tenant worker — storage and
    // ops follow CF ownership, not the binding's home). Internal
    // services: nothing routes a socket to them (ingress can only
    // reach `*.sock` endpoints) and their globalOutbound is deny-all.
    let mut any_workflow = false;
    for worker in &input.tenant.workers {
        let targets = wf_targets(input, &worker.worker_id);
        for (decl_worker, wf) in &targets {
            emit_workflow_engine(&mut out, decl_worker, wf, input, &mut embeds)?;
            any_workflow = true;
        }
        // W3: one platform wfops facade per DEFINING worker carrying
        // any workflow — the only channel the cell's op executor may
        // use (ops belong to `script_name`'s worker, W7).
        if !targets.is_empty() {
            emit_wfops_facade(&mut out, worker, &targets, input, &mut embeds)?;
            any_workflow = true;
        }
    }
    if any_workflow {
        for worker in &input.tenant.workers {
            let targets = wf_targets(input, &worker.worker_id);
            if targets.is_empty() {
                continue;
            }
            emit_workflow_loopback(&mut out, worker, &targets, input, &mut embeds)?;
        }
        // W6: the shared `of-wfdel` external designator — emitted
        // only when a control-listen address exists; unreferenced
        // externals would force a spurious --external-addr.
        if !input.params.wf_delete_addr.is_empty() {
            out.push_str(&format!(
                "    (name = {}, external = (http = ())),\n",
                capnp_text(crate::workflows::WFDEL_SERVICE)
            ));
        }
    }

    // Logs: shared `of-logsink` external designator for the per-worker
    // tail workers (emitted only when at least one tail exists).
    if input.params.log_tail.enabled() && !input.tenant.workers.is_empty() {
        out.push_str(&format!(
            "    (name = {}, external = (http = ())),\n",
            capnp_text(crate::logs::LOGSINK_SERVICE)
        ));
    }

    // CR1/MANUAL-RUN: every active worker gets a `facade-cron-<id>`
    // service — even with zero configured schedules — so an ad hoc
    // control-plane "Run now" can never be wedged behind the next
    // deploy. The facade is loopback-only and reaches the worker solely
    // through of-host's authenticated trigger path.
    for worker in &input.tenant.workers {
        emit_cron_facade(&mut out, worker, input, &mut embeds)?;
    }

    // Secrets Store: per-worker `worker-<id>-secrets-store` service —
    // the bundled `/workerd/secrets-store.js` worker whose `env:<name>`
    // bindings carry the resolved secret values via `fromEnvironment`
    // (values stay out of the config; upstream `secrets_service`
    // convention). Emitted only for workers that declare bindings.
    for worker in &input.tenant.workers {
        emit_secrets_store_service(&mut out, worker, input)?;
    }

    // Workers Cache: per-worker `ctx.cache` control shims. The tenant
    // binding referencing them is emitted with the worker surface.
    for worker in &input.tenant.workers {
        if cache_enabled(worker) {
            emit_cachectl_shim(&mut out, worker, input);
        }
    }

    let mut systems: Vec<&SystemWorkerRef> = input
        .params
        .system_workers
        .iter()
        // `facade-router`/`facade-qconsumer` are TEMPLATES — only
        // materialized as `router-<workerId>`/`facade-qconsumer-<id>`
        // for opted-in workers above; emitting them unconditionally
        // would change legacy renders byte-for-byte.
        .filter(|s| {
            s.service_name != ROUTER_SYSTEM_SERVICE && s.service_name != QCONSUMER_SYSTEM_SERVICE
        })
        .collect();
    systems.sort_by(|a, b| utf16_cmp(&a.service_name, &b.service_name));
    for system in &systems {
        emit_system_worker(&mut out, system, input.params, &mut embeds, input)?;
    }

    // `disk` services declared by the facade manifest — vendored
    // read-only file trees (e.g. the kitesurf `public/` payload) served
    // by workerd's DiskDirectory HTTP surface. `writable` stays unset:
    // the payload is image-owned and immutable.
    let mut disk_services: Vec<&SystemDiskService> = input.params.disk_services.iter().collect();
    disk_services.sort_by(|a, b| utf16_cmp(&a.service_name, &b.service_name));
    for disk in disk_services {
        out.push_str(&format!(
            "    (name = {}, disk = (path = {})),\n",
            capnp_text(&disk.service_name),
            capnp_text(&disk.path),
        ));
    }

    // PT1: watchdog heartbeat worker — same-process event-loop probe.
    // No bindings, no sockets on ingress, `globalOutbound` deny-all:
    // it can only answer the private liveness GET. Thin-tier cpu/mem
    // (it is a static responder) and no subRequests — it makes zero
    // outbound calls by construction.
    if !input.params.heartbeat_socket.is_empty() {
        out.push_str(&format!(
            "    (name = {}, worker = (\n      compatibilityDate = {},\n{}      modules = [\n        (name = \"of-heartbeat.mjs\", esModule = {}),\n      ],\n      globalOutbound = (name = {}, entrypoint = {}),\n    )),\n",
            capnp_text(HEARTBEAT_SERVICE),
            capnp_text(&input.params.system_compat_date),
            limits_line(DYN_CPU_MS, DYN_MEMORY_MB, 0),
            capnp_text(crate::heartbeat::HEARTBEAT_JS),
            capnp_text(&input.params.deny_outbound.service),
            capnp_text(&input.params.deny_outbound.entrypoint),
        ));
    }

    // MIG-12: per-generation waitUntil aggregate probe — one
    // supervisor GET fans out to every emitted worker's
    // `OfWaituntilProbe` named entrypoint (the proven facade
    // service-binding mechanism). Deny-all outbound, no tenant
    // bindings: the count is platform-readable only.
    if !input.params.waituntil_socket.is_empty() && !input.tenant.workers.is_empty() {
        // The per-tenant DO-usage token rides these platform-owned
        // bindings as service-binding props (#592): workerd delivers
        // it to each per-worker probe invocation as `ctx.props`,
        // and the probe authorizes against the token's SHA-256 hash
        // baked into the entry. The token itself never appears in
        // tenant-reachable module source.
        let do_token =
            crate::waituntil::do_usage_token(&input.params.wfop_pepper, &input.tenant.tenant_id);
        let mut do_props_obj = serde_json::Map::new();
        do_props_obj.insert(
            crate::waituntil::DO_USAGE_PROPS_KEY.to_string(),
            serde_json::Value::String(do_token),
        );
        let do_props = capnp_text(
            &String::from_utf8(canonical_bytes(&serde_json::Value::Object(do_props_obj)))
                .expect("canonical props are utf8"),
        );
        let mut wu_bindings = String::new();
        let mut wu_names = Vec::new();
        for (i, worker) in input.tenant.workers.iter().enumerate() {
            let bname = format!("{}{i}", crate::waituntil::PROBE_BINDING_PREFIX);
            wu_bindings.push_str(&format!(
                "        (name = {}, service = (name = {}, entrypoint = {}, props = (json = {}))),\n",
                capnp_text(&bname),
                capnp_text(&worker_service_name(&worker.worker_id)),
                capnp_text(crate::waituntil::PROBE_ENTRYPOINT),
                do_props,
            ));
            wu_names.push((bname, worker.worker_id.clone()));
        }
        out.push_str(&format!(
            "    (name = {}, worker = (\n      compatibilityDate = {},\n{}      modules = [\n        (name = {}, esModule = {}),\n      ],\n      bindings = [\n{}      ],\n      globalOutbound = (name = {}, entrypoint = {}),\n    )),\n",
            capnp_text(crate::waituntil::PROBE_SERVICE),
            capnp_text(&input.params.system_compat_date),
            // The probe fans out one service-binding call per tenant
            // worker — bound at 2× the fan-out (workers are themselves
            // capped upstream) and never below a useful floor. Twice
            // the thin CPU tier covers parsing N small JSON responses.
            limits_line(
                DYN_CPU_MS * 2,
                DYN_MEMORY_MB,
                (input.tenant.workers.len() as u32 * 2).max(16),
            ),
            capnp_text(crate::waituntil::PROBE_MODULE),
            capnp_text(&crate::waituntil::probe_js_for(&wu_names)),
            wu_bindings,
            capnp_text(&input.params.deny_outbound.service),
            capnp_text(&input.params.deny_outbound.entrypoint),
        ));
    }

    // `binding-backend` is declared ONLY when some system worker binds
    // it (`BINDING_BACKEND` emits under the same predicate) — an
    // unreferenced external would still force every spawn to carry
    // `--external-addr` for a service nothing can call (fail closed:
    // emit only what is declared).
    let needs_backend = systems.iter().any(|s| s.needs_binding_backend);
    if needs_backend {
        out.push_str(&format!(
            "    (name = {}, external = (http = ())),\n",
            capnp_text(BINDING_BACKEND_SERVICE)
        ));
    }
    // C1: per-tenant Cache API service — emitted only when the
    // render carries a `cache_addr`; an unreferenced external would
    // still force every spawn to carry a spurious --external-addr.
    if !input.params.cache_addr.is_empty() {
        out.push_str(&format!(
            "    (name = {}, external = (http = ())),\n",
            capnp_text(CACHE_SERVICE)
        ));
    }
    // Workers Cache: the per-worker `of-cachectl-*` shims forward to the
    // host's private control listener. Emitted only when a cache-enabled
    // worker exists and the host configured that listener.
    let any_cache_facade = input.tenant.workers.iter().any(cache_enabled);
    if any_cache_facade && !input.params.wf_delete_addr.is_empty() {
        out.push_str(&format!(
            "    (name = {}, external = (http = ())),\n",
            capnp_text(crate::cachectl::DEL_SERVICE)
        ));
    }
    // AE: one `external` service per DISTINCT dataset name — workerd
    // copies the designator's service name into the event's `dataset`
    // field (server/bindings.rs `engine.set_dataset(name)`), so the
    // service must be named verbatim after the dataset. All of them
    // resolve to this tenant's single AE ingest socket. Dataset
    // charset `[A-Za-z0-9_]` can never collide with platform service
    // names, which are all hyphenated (`worker-*`, `of-*`, `facade-*`).
    for ds in ae_datasets(input.tenant) {
        out.push_str(&format!(
            "    (name = {}, external = (http = ())),\n",
            capnp_text(ds)
        ));
    }
    // Standalone containers: each bound (container, port) is an HTTP
    // `external` whose `--external-addr` is the runner's per-port unix
    // socket. Iterates the post-exclusion tenant, so every target here
    // already passed the network / existence / port checks in
    // `emit_binding`.
    let container_targets = container_service_targets(input.tenant);
    for (ctr, port) in &container_targets {
        out.push_str(&format!(
            "    (name = {}, external = (http = ())),\n",
            capnp_text(&container_service_name(&ctr.container_id, &port.name))
        ));
    }
    out.push_str(&format!(
        "    (name = {}, network = (\n      allow = [\"public\"],\n      deny = [\"private\", \"local\", \"unix\", \"unix-abstract\"],\n      tlsOptions = (trustBrowserCas = true),\n    )),\n    (name = {}, network = (\n      allow = [\"local\"],\n      deny = [\"unix\", \"unix-abstract\"],\n    )),\n",
        capnp_text(OUTBOUND_NETWORK_SERVICE),
        capnp_text(INTERNAL_NETWORK_SERVICE)
    ));
    out.push_str("  ],\n");

    // W1: extension modules. The wrapped-binding module MUST be
    // `internal = true` — workerd requires wrapped-binding moduleName
    // to resolve to an extension-internal module, never a tenant one,
    // so user code cannot import or shadow it. `miniflare:zod` must
    // NOT be internal: the engine service's `workflows.mjs` is an
    // ordinary worker module, and internal modules are invisible to
    // non-internal importers (W1-r2 P0 — this is also exactly how
    // miniflare registers it: no internal flag). Privileged extension
    // modules may import `node-internal:*` without `nodejs_compat`.
    // `extensions` is one capnp list field, so the workflow modules and
    // the unavailable-DO stand-in module share it.
    let mut extension_modules = String::new();
    if any_workflow {
        extension_modules.push_str(&format!(
            "    (name = {}, internal = true, esModule = {}),\n    (name = {}, esModule = {}),\n",
            capnp_text(crate::workflows::WRAPPED_BINDING_MODULE),
            capnp_text(
                std::str::from_utf8(crate::workflows::WRAPPED_BINDING_OF_JS)
                    .map_err(|_| ConfigError::Identifier("wfWrappedUtf8"))?
            ),
            capnp_text(crate::workflows::ZOD_MODULE_NAME),
            capnp_text(
                std::str::from_utf8(crate::workflows::ZOD_WORKER_JS)
                    .map_err(|_| ConfigError::Identifier("wfZodUtf8"))?
            ),
        ));
    }
    if !input.params.unavailable_do_classes.is_empty() {
        extension_modules.push_str(&crate::do_unavailable::extension_module());
    }
    if !extension_modules.is_empty() {
        out.push_str(&format!(
            "  extensions = [ (modules = [\n{extension_modules}  ]) ],\n"
        ));
    }

    out.push_str("  sockets = [\n");
    for worker in &input.tenant.workers {
        emit_worker_sockets(&mut out, worker, input)?;
    }
    // PT1: private heartbeat socket — same socket_dir (private perms
    // by F1), never registered in `worker_endpoints`, so ingress can
    // never map a Host onto it.
    if !input.params.heartbeat_socket.is_empty() {
        out.push_str(&format!(
            "    (name = {}, address = {}, http = (), service = {}),\n",
            capnp_text(HEARTBEAT_SOCKET_NAME),
            capnp_text(&format!("unix:{}", input.params.heartbeat_socket)),
            capnp_text(HEARTBEAT_SERVICE),
        ));
    }
    // MIG-12: private waitUntil probe socket — same socket_dir
    // (0700) as the heartbeat, never registered in worker_endpoints,
    // so tenant ingress can never route onto it.
    if !input.params.waituntil_socket.is_empty() && !input.tenant.workers.is_empty() {
        out.push_str(&format!(
            "    (name = {}, address = {}, http = (), service = {}),\n",
            capnp_text(crate::waituntil::PROBE_SOCKET_NAME),
            capnp_text(&format!("unix:{}", input.params.waituntil_socket)),
            capnp_text(crate::waituntil::PROBE_SERVICE),
        ));
    }
    // MIG-13: switch-completion marker — emitted only when the render
    // carries DO storage (same predicate as the `do-storage-*` disk
    // services — the only case the serialized-switch prewarm swaps
    // configs on) AND a waitUntil probe socket exists. The marker
    // lives in the SAME private dir as the probe
    // (`<dir of waituntil_socket>/of-sw.sock`, bound to the probe
    // service) — never a tenant worker service, never `socket_dir`
    // itself: a render outside `assemble_capnp` may carry a relative
    // `socket_dir` whose directory does not exist (`unix:sock/
    // of-sw.sock` was the r1 gate regression), while the probe
    // dir is materialized+length-checked wherever the probe socket is
    // real. An empty `waituntil_socket` therefore means NO marker —
    // prewarm cannot prove reload completion and the supervisor falls
    // back to the classic serialized switch.
    let has_do_storage = input.tenant.workers.iter().any(|w| {
        !w.durable_object_classes.is_empty() || !wf_targets(input, &w.worker_id).is_empty()
    });
    if has_do_storage
        && !input.params.waituntil_socket.is_empty()
        && !input.tenant.workers.is_empty()
    {
        let probe_dir = std::path::Path::new(&input.params.waituntil_socket)
            .parent()
            .unwrap_or_else(|| std::path::Path::new(""));
        let marker_path = probe_dir.join(SWITCH_MARKER_FILE);
        out.push_str(&format!(
            "    (name = {}, address = {}, http = (), service = {}),\n",
            capnp_text(SWITCH_MARKER_SOCKET),
            capnp_text(&format!("unix:{}", marker_path.display())),
            capnp_text(crate::waituntil::PROBE_SERVICE),
        ));
    }
    out.push_str("  ],\n);\n");

    // W3-r2: per-(worker, workflow) facade tokens — the hop's lookup
    // table. Derived from the SAME pepper + uniqueKeys the facade's
    // WFOP_TABLE embeds, so hop-injected headers always match.
    let mut wfop_tokens: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    for worker in &input.tenant.workers {
        for wf in &worker.workflows {
            // W7: tokens keyed by the DEFINING worker — the op hop
            // injects on `sock-wfops-<definingId>` (ops belong to
            // `script_name`'s worker, never the declaring one).
            wfop_tokens
                .entry(wf_defining_id(worker, wf).to_string())
                .or_default()
                .insert(
                    wf.name.clone(),
                    crate::workflows::wfop_token(&input.params.wfop_pepper, &wf.unique_key),
                );
        }
    }

    Ok(RenderedConfig {
        digest: hex::encode(Sha256::digest(out.as_bytes())),
        text: out,
        embeds,
        external_addrs: {
            let mut v = Vec::new();
            if needs_backend {
                v.push(ExternalAddr {
                    service: BINDING_BACKEND_SERVICE.into(),
                    address: format!("unix:{}", input.params.binding_backend_socket),
                });
            }
            if any_workflow && !input.params.wf_delete_addr.is_empty() {
                v.push(ExternalAddr {
                    service: crate::workflows::WFDEL_SERVICE.into(),
                    address: input.params.wf_delete_addr.clone(),
                });
            }
            if input.params.log_tail.enabled() && !input.tenant.workers.is_empty() {
                v.push(ExternalAddr {
                    service: crate::logs::LOGSINK_SERVICE.into(),
                    address: input.params.log_tail.sink_addr.clone(),
                });
            }
            if !input.params.cache_addr.is_empty() {
                v.push(ExternalAddr {
                    service: CACHE_SERVICE.into(),
                    address: input.params.cache_addr.clone(),
                });
            }
            if any_cache_facade && !input.params.wf_delete_addr.is_empty() {
                v.push(ExternalAddr {
                    service: crate::cachectl::DEL_SERVICE.into(),
                    address: input.params.wf_delete_addr.clone(),
                });
            }
            for ds in ae_datasets(input.tenant) {
                v.push(ExternalAddr {
                    service: ds.to_string(),
                    address: input.params.ae_addr.clone(),
                });
            }
            for (ctr, port) in &container_targets {
                v.push(ExternalAddr {
                    service: container_service_name(&ctr.container_id, &port.name),
                    address: format!(
                        "unix:{}",
                        container_socket_path(
                            &input.params.container_runtime_dir,
                            &input.tenant.tenant_id,
                            &ctr.container_id,
                            &port.name,
                        )?
                    ),
                });
            }
            v
        },
        env,
        skipped_workers,
        skipped_reasons,
        wfop_tokens,
    })
}
