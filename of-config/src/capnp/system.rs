//! System worker services: facade and egress workers, container targets, the cron and wfops facades, the secrets store, the workflow engine, the cache shim and the router names.

use super::*;

/// Thin-tier budgets for dynamic dispatch workers rendered outside
/// `emit_system_worker` (vendored modules with no manifest entry).
/// Same shape as the manifest thin-facade tier; `subRequests` is a
/// per-site decision because the fan-out differs (the waituntil probe
/// calls one binding per tenant worker; the dispatchers call once).
pub(super) const DYN_CPU_MS: u32 = 1_000;
pub(super) const DYN_MEMORY_MB: u32 = 128;

/// Emit one system (facade/egress) worker placeholder.
pub(super) fn emit_system_worker(
    out: &mut String,
    system: &SystemWorkerRef,
    params: &RuntimeParams,
    embeds: &mut Vec<EmbedRef>,
    input: &TenantRenderInput<'_>,
) -> Result<(), ConfigError> {
    // A vendored engine may pin its own `compatibilityDate` (upstream
    // `compatibility_date`); every other system worker shares
    // `system_compat_date`.
    let compat_date = system
        .compatibility_date
        .as_deref()
        .unwrap_or(&params.system_compat_date);
    out.push_str(&format!(
        "    (name = {}, worker = (\n      compatibilityDate = {},\n",
        capnp_text(&system.service_name),
        capnp_text(compat_date),
    ));
    let mut seen_flags = std::collections::BTreeSet::new();
    let merged_flags: Vec<&str> = params
        .system_compat_flags
        .iter()
        .map(|f| f.as_str())
        .chain(system.compatibility_flags.iter().map(|f| f.as_str()))
        .filter(|flag| seen_flags.insert(*flag))
        .collect();
    let system_flags = crate::compat_flags::flags_for_compat_date(merged_flags, compat_date);
    if !system_flags.is_empty() {
        out.push_str(&format!(
            "      compatibilityFlags = [{}],\n",
            system_flags
                .iter()
                .map(|f| capnp_text(f))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    // Platform-declared budgets — the same `limits` group tenant
    // workers get from declared quotas, but sourced from the facade
    // manifest instead of a tenant declaration. System workers run
    // tenant-driven work (image decode/encode, text rasterization,
    // multipart scans, buffered egress payloads) on otherwise
    // unbounded isolates; a `0` dimension stays unlimited and is
    // never emitted.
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
                service_name: system.service_name.clone(),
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
    let mut bindings = Vec::new();
    if system.needs_binding_backend {
        bindings.push(format!(
            "(name = \"BINDING_BACKEND\", service = {})",
            capnp_text(BINDING_BACKEND_SERVICE),
        ));
    }
    let is_egress = system.service_name == params.egress.service;
    // facade-mtls evaluates the same egress policy for its relayed
    // upstream fetches — the policy is meaningless if the mTLS path
    // could bypass it.
    let is_mtls = system.service_name == params.facades.mtls.service;
    if is_egress || is_mtls {
        // The egress worker gets the typed policy as canonical JSON in a
        // text binding; it re-validates the document and fails closed.
        bindings.push(format!(
            "(name = {}, text = {})",
            capnp_text(EGRESS_POLICY_BINDING),
            capnp_text(&egress_policy_json(input)?),
        ));
    }
    if is_egress {
        // IMG2: `cf.image` fetch options transform through the shared
        // facade-images worker — wired unconditionally because cf.image
        // is a fetch option, not a declared binding (a tenant that never
        // declares `images` must not get a silently untransformed image).
        bindings.push(format!(
            "(name = \"OF_IMAGES\", service = (name = {}, entrypoint = {}))",
            capnp_text(&params.facades.images.service),
            capnp_text(&params.facades.images.entrypoint),
        ));
    }
    for binding in &system.bindings {
        match binding {
            SystemBinding::WorkerLoader { name, max_workers } => bindings.push(format!(
                "(name = {}, workerLoader = (maxWorkers = {}))",
                capnp_text(name),
                max_workers,
            )),
            SystemBinding::Service {
                name,
                service,
                entrypoint,
            } => {
                // Empty entrypoint = the target's default export (and
                // the only legal form for `disk` service targets).
                let designator = if entrypoint.is_empty() {
                    format!("(name = {})", capnp_text(service))
                } else {
                    format!(
                        "(name = {}, entrypoint = {})",
                        capnp_text(service),
                        capnp_text(entrypoint)
                    )
                };
                bindings.push(format!(
                    "(name = {}, service = {})",
                    capnp_text(name),
                    designator,
                ));
            }
            SystemBinding::Text { name, value } => bindings.push(format!(
                "(name = {}, text = {})",
                capnp_text(name),
                capnp_text(value),
            )),
            SystemBinding::Json { name, value } => bindings.push(format!(
                "(name = {}, json = {})",
                capnp_text(name),
                capnp_text(value),
            )),
        }
    }
    if system.service_name == params.egress.service && !internal_tcp_targets(input).is_empty() {
        // MIG-15: `connect()` to a synthetic internal host is routed
        // through this service binding to the loopback-only network
        // that terminates at the provider's pg-wire proxy.
        bindings.push(format!(
            "(name = \"INTERNAL_NET\", service = (name = {}))",
            capnp_text(INTERNAL_NETWORK_SERVICE),
        ));
    }
    if !bindings.is_empty() {
        out.push_str("      bindings = [\n");
        for binding in bindings {
            out.push_str(&format!("        {binding},\n"));
        }
        out.push_str("      ],\n");
    }
    // Outbound split (T6 review): the egress worker gets the raw
    // `outbound-network`; EVERY other system worker — facades included —
    // gets the deny-all `of-no-network` entrypoint. Facades only talk
    // to `binding-backend` over unix; giving them the tenant egress
    // path would grant public network access they never need. workerd
    // defaults `globalOutbound` to `internet`, so the deny designator
    // must be emitted explicitly.
    if system.service_name == params.egress.service {
        out.push_str(&format!(
            "      globalOutbound = {},\n    )),\n",
            capnp_text(OUTBOUND_NETWORK_SERVICE),
        ));
    } else if system.outbound == SystemOutbound::PublicOnly {
        // Fetch engines (facade-kitesurf): bind explicitly to
        // `outbound-network` (allow = ["public"], deny = ["private",
        // "local", "unix", "unix-abstract"]) rather than omitting
        // globalOutbound and relying on `global_fetch_strictly_public`
        // (which is documented as a no-op in workerd).
        out.push_str(&format!(
            "      globalOutbound = {},\n    )),\n",
            capnp_text(OUTBOUND_NETWORK_SERVICE),
        ));
    } else {
        out.push_str(&format!(
            "      globalOutbound = (name = {}, entrypoint = {}),\n    )),\n",
            capnp_text(&params.deny_outbound.service),
            capnp_text(&params.deny_outbound.entrypoint),
        ));
    }
    Ok(())
}

/// `worker-<workerId>` capnp service name.
pub(super) fn worker_service_name(worker_id: &str) -> String {
    format!("worker-{worker_id}")
}

/// Sorted unique dataset names across a tenant's `analyticsEngine`
/// bindings — one `external` service + one `--external-addr` entry per
/// distinct name (the designator name doubles as the event `dataset`).
pub(super) fn ae_datasets(tenant: &TenantDesired) -> Vec<&str> {
    let mut out: Vec<&str> = Vec::new();
    for worker in &tenant.workers {
        for binding in &worker.bindings {
            if let BindingDesired::AnalyticsEngine(ae) = binding {
                out.push(ae.dataset.as_str());
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// Standalone containers: capnp service name for one (container, port)
/// target. Container ids are `[A-Za-z0-9_.:-]` and port names DNS
/// labels, so the `/` separators make the join collision-free and
/// disjoint from every other service-name family.
pub fn container_service_name(container_id: &str, port_name: &str) -> String {
    format!("ctr/{container_id}/{port_name}")
}

/// Standalone containers: runner per-port socket path
/// `<runtimeDir>/<tenantId>/<containerId>/<portName>.sock`, under the
/// same SUN_LEN budget as every other workerd unix address.
pub fn container_socket_path(
    runtime_dir: &str,
    tenant_id: &str,
    container_id: &str,
    port_name: &str,
) -> Result<String, ConfigError> {
    if !valid_identifier(tenant_id, MAX_IDENTIFIER_LEN) {
        return Err(ConfigError::Identifier("containerSocket.tenantId"));
    }
    if !valid_identifier(container_id, MAX_IDENTIFIER_LEN) {
        return Err(ConfigError::Identifier("containerSocket.containerId"));
    }
    if !valid_dns_label(port_name) {
        return Err(ConfigError::Identifier("containerSocket.portName"));
    }
    unix_socket_addr(
        runtime_dir.trim_end_matches('/'),
        &format!("{tenant_id}/{container_id}/{port_name}.sock"),
    )
}

/// S11: resolve a `containerService` binding against its tenant. The
/// container must exist, the port must resolve (named, or the first http
/// port), and the worker must sit on the container's network — a
/// project-less worker (`networkId` absent) can never reach a container.
pub(super) fn resolve_container_service<'t>(
    tenant: &'t TenantDesired,
    worker: &WorkerDesired,
    binding: &ContainerServiceBinding,
) -> Result<(&'t StandaloneContainerDesired, &'t ContainerPortDesired), ConfigError> {
    let ctr = tenant
        .standalone_containers
        .iter()
        .find(|c| c.container_id == binding.container_id)
        .ok_or(ConfigError::ContainerServiceTarget("container"))?;
    match worker.network_id.as_deref() {
        Some(net) if net == ctr.network_id => {}
        _ => return Err(ConfigError::ContainerServiceTarget("networkId")),
    }
    let port = ctr
        .resolve_port(binding.port_name.as_deref())
        .ok_or(ConfigError::ContainerServiceTarget("portName"))?;
    Ok((ctr, port))
}

/// Sorted unique, resolvable `containerService` targets across a tenant's
/// workers — one `external` service + `--external-addr` each. Bindings
/// that fail [`resolve_container_service`] are skipped here; their worker
/// fails its own emit surface and is excluded.
pub(super) fn container_service_targets(
    tenant: &TenantDesired,
) -> Vec<(&StandaloneContainerDesired, &ContainerPortDesired)> {
    let mut out: Vec<(&StandaloneContainerDesired, &ContainerPortDesired)> = Vec::new();
    for worker in &tenant.workers {
        for binding in &worker.bindings {
            if let BindingDesired::ContainerService(b) = binding {
                if let Ok(t) = resolve_container_service(tenant, worker, b) {
                    out.push(t);
                }
            }
        }
    }
    out.sort_unstable_by(|a, b| {
        (a.0.container_id.as_str(), a.1.name.as_str())
            .cmp(&(b.0.container_id.as_str(), b.1.name.as_str()))
    });
    out.dedup_by(|a, b| a.0.container_id == b.0.container_id && a.1.name == b.1.name);
    out
}

/// P3c-1: `do-storage-<workerId>` capnp service name — the worker's
/// `durableObjectStorage.localDisk` target (a `disk`-backed service).
/// W1: `wf-engine-<workerId>-<wfName>` capnp service name. Both
/// components are already identifier-validated in desired::validate
/// (`w_[0-9a-f]{16}` / `[A-Za-z0-9_-]`), so the join is deterministic
/// and collision-free per (worker, workflow).
/// W3: `facade-wfops-<workerId>` capnp service name — of-host's
/// `/v1/wfops` handler resolves this via the endpoint slot map.
pub fn wfops_service_name(worker_id: &str) -> String {
    format!("facade-wfops-{worker_id}")
}

/// W3: `sock-wfops-<workerId>` socket name (of-host endpoint key).
pub(super) fn wfops_socket_name(worker_id: &str) -> String {
    format!("sock-wfops-{worker_id}")
}

/// CR1: `facade-cron-<workerId>` capnp service name — the
/// platform-owned dispatcher that calls `env.TARGET.scheduled()`.
pub fn cron_facade_service_name(worker_id: &str) -> String {
    format!("facade-cron-{worker_id}")
}

/// CR1: `sock-cron-<workerId>` socket name (of-host endpoint key) —
/// unix-only, `<id>-cron.sock`; never on tenant ingress.
pub(super) fn cron_socket_name(worker_id: &str) -> String {
    format!("sock-cron-{worker_id}")
}

/// CR1: emit `facade-cron-<workerId>` — the trusted scheduled()
/// dispatcher. `TARGET` points at the tenant worker's DEFAULT
/// entrypoint; `Fetcher.scheduled()` is the only channel that
/// produces a real scheduled event in workerd. It is emitted for every
/// worker — including zero-cron workers — so manual ad hoc triggers are
/// deliverable without waiting for a redeploy; loopback placement and
/// of-host's lease/idempotency gates remain the trust boundary.
/// `service_binding_extra_handlers` is mandatory (it is what enables
/// `.scheduled()` on the caller side — `$experimental`, so the tenant
/// argv derivation adds `--experimental` for every active-worker
/// generation) and unioned in like the qconsumer surface.
pub(super) fn emit_cron_facade(
    out: &mut String,
    worker: &WorkerDesired,
    input: &TenantRenderInput<'_>,
    embeds: &mut Vec<EmbedRef>,
) -> Result<(), ConfigError> {
    let digest = crate::workflows::cron_dispatcher_sha256();
    let path = format!("{SYS_DIR_PREFIX}/{digest}");
    embeds.push(EmbedRef {
        path: path.clone(),
        digest,
        kind: EmbedKind::VendoredModule {
            name: "cron-dispatcher".to_string(),
        },
    });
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
        "    (name = {}, worker = (
      compatibilityDate = {},
      compatibilityFlags = [{}],
{}      modules = [
        (name = {}, esModule = embed {}),
      ],
      bindings = [
        (name = \"TARGET\", service = {}),
      ],
      globalOutbound = (name = {}, entrypoint = {}),
    )),
",
        capnp_text(&cron_facade_service_name(&worker.worker_id)),
        capnp_text(&input.params.system_compat_date),
        flags
            .iter()
            .map(|f| capnp_text(f))
            .collect::<Vec<_>>()
            .join(", "),
        // Dispatch glue: one TARGET service-binding call per trigger.
        limits_line(DYN_CPU_MS, DYN_MEMORY_MB, 2),
        capnp_text("cron-dispatcher.js"),
        capnp_text(&path),
        capnp_text(&worker_service_name(&worker.worker_id)),
        capnp_text(&input.params.deny_outbound.service),
        capnp_text(&input.params.deny_outbound.entrypoint),
    ));
    Ok(())
}

/// Secrets Store: emit `worker-<workerId>-secrets-store` — the bundled
/// `/workerd/secrets-store.js` worker serving `SecretsStoreSecret`
/// entrypoints. One `env:<secret_name>` `fromEnvironment` binding per
/// distinct secret_name the worker's `secretsStore` bindings declare
/// (upstream `secrets_service` shape; the value arrives through the
/// child process env, never the config). Two bindings naming the same
/// `secret_name` must resolve the same ref — a name can only have one
/// value per worker, as on Cloudflare.
pub(super) fn emit_secrets_store_service(
    out: &mut String,
    worker: &WorkerDesired,
    input: &TenantRenderInput<'_>,
) -> Result<(), ConfigError> {
    let mut by_secret: std::collections::BTreeMap<&str, &str> = std::collections::BTreeMap::new();
    for binding in &worker.bindings {
        if let BindingDesired::SecretsStore(ss) = binding {
            match by_secret.insert(ss.secret_name.as_str(), ss.secret_ref.as_str()) {
                Some(prev) if prev != ss.secret_ref => {
                    return Err(ConfigError::Identifier("secretsStoreSecretName"));
                }
                _ => {}
            }
        }
    }
    if by_secret.is_empty() {
        return Ok(());
    }
    let mut bindings = String::new();
    for secret_name in by_secret.keys() {
        bindings.push_str(&format!(
            "        (name = {}, fromEnvironment = {}),\n",
            capnp_text(&format!("env:{secret_name}")),
            capnp_text(&secrets_store_env_name(&worker.worker_id, secret_name)),
        ));
    }
    out.push_str(&format!(
        "    (name = {}, worker = (\n      compatibilityDate = {},\n      modules = [\n        (name = \"secrets-store.js\", bundled = \"/workerd/secrets-store.js\"),\n      ],\n      bindings = [\n{}      ],\n      globalOutbound = (name = {}, entrypoint = {}),\n    )),\n",
        capnp_text(&secrets_store_service_name(&worker.worker_id)),
        capnp_text(&input.params.system_compat_date),
        bindings,
        capnp_text(&input.params.deny_outbound.service),
        capnp_text(&input.params.deny_outbound.entrypoint),
    ));
    Ok(())
}

/// W3: emit the platform wfops facade service for a worker. Bindings:
/// `WFOP_TABLE` json = {workflowName: {binding, token}} where token =
/// sha256("of-wfop:" + uniqueKey) — the cell executor derives the same
/// token from the op payload's wfUniqueKey; `WFB_<binding>` service
/// designators point at the SAME engine `WorkflowBinding` entrypoint
/// the tenant's `env.<binding>` wrapped binding uses.
pub(super) fn emit_wfops_facade(
    out: &mut String,
    worker: &WorkerDesired,
    targets: &[(
        &WorkerDesired,
        &snapshot_protocol::compute_desired::WorkflowDesired,
    )],
    input: &TenantRenderInput<'_>,
    embeds: &mut Vec<EmbedRef>,
) -> Result<(), ConfigError> {
    let digest = crate::workflows::wfops_facade_sha256();
    let path = format!("{SYS_DIR_PREFIX}/{digest}");
    embeds.push(EmbedRef {
        path: path.clone(),
        digest: digest.clone(),
        kind: EmbedKind::VendoredModule {
            name: "wfops-facade".to_string(),
        },
    });
    out.push_str(&format!(
        "    (name = {}, worker = (
      compatibilityDate = {},
      compatibilityFlags = [{}],
{}      modules = [
        (name = {}, esModule = embed {}),
      ],
",
        capnp_text(&wfops_service_name(&worker.worker_id)),
        capnp_text(crate::workflows::ENGINE_COMPAT_DATE),
        crate::compat_flags::flags_for_compat_date(
            crate::workflows::ENGINE_COMPAT_FLAGS.iter().copied(),
            crate::workflows::ENGINE_COMPAT_DATE,
        )
        .iter()
        .map(|f| capnp_text(f))
        .collect::<Vec<_>>()
        .join(", "),
        // Ops bridge: one workflow-binding call per op.
        limits_line(DYN_CPU_MS, DYN_MEMORY_MB, 2),
        capnp_text("wfops-facade.js"),
        capnp_text(&path),
    ));
    out.push_str(
        "      bindings = [
",
    );
    // WFOP_TABLE: workflow name → {binding, token}. Token input is the
    // declaration uniqueKey — unguessable storage identity; rendered
    // only here (this service's env), never into the tenant worker.
    // W3-r2: tokens are HMAC'd with the host-process pepper — an
    // empty pepper means the assembler never wired one (misconfig),
    // so this worker's emit fails closed rather than rendering a
    // forgeable token.
    if input.params.wfop_pepper.is_empty() {
        return Err(ConfigError::Identifier("wfopPepper"));
    }
    let mut table = String::from("{");
    for (i, (_, wf)) in targets.iter().enumerate() {
        let token = crate::workflows::wfop_token(&input.params.wfop_pepper, &wf.unique_key);
        table.push_str(&format!(
            "{}\"{}\":{{\"binding\":\"{}\",\"token\":\"{}\"}}",
            if i == 0 { "" } else { "," },
            wf.name.replace('\\', "\\\\").replace('"', "\\\""),
            wf.binding.replace('\\', "\\\\").replace('"', "\\\""),
            token
        ));
    }
    table.push('}');
    out.push_str(&format!(
        "        (name = \"WFOP_TABLE\", json = {}),
",
        capnp_text(&table)
    ));
    // W3-r4: create-confirm budget (ms) rendered into the facade env —
    // bounded hold so a wedge in engine init can NEVER hang the op.
    out.push_str(&format!(
        "        (name = \"WF_CREATE_CONFIRM_MS\", text = {}),
",
        capnp_text("10000")
    ));
    // W6-r2: delete-confirm budget (ms) — bounded get() poll until
    // instance.not_found after the engine committed deleteAll(). The
    // facade no longer touches the loopback: physical unlink is the
    // host reclaimer's job at a proven no-actor safe point.
    out.push_str(&format!(
        "        (name = \"WF_DELETE_CONFIRM_MS\", text = {}),
",
        capnp_text("10000")
    ));
    let mut wfs: Vec<(
        &WorkerDesired,
        &snapshot_protocol::compute_desired::WorkflowDesired,
    )> = targets.to_vec();
    wfs.sort_by(|a, b| utf16_cmp(&a.1.name, &b.1.name));
    for (decl_worker, wf) in wfs {
        out.push_str(&format!(
            "        (name = {}, service = (name = {}, entrypoint = \"WorkflowBinding\")),
",
            capnp_text(&format!("WFB_{}", wf.binding)),
            capnp_text(&wf_engine_service_name(
                wf_defining_id(decl_worker, wf),
                &wf.name,
            )),
        ));
    }
    out.push_str(
        "      ],
",
    );
    out.push_str(&format!(
        "      globalOutbound = (name = {}, entrypoint = {}),
    )),
",
        capnp_text(&input.params.deny_outbound.service),
        capnp_text(&input.params.deny_outbound.entrypoint),
    ));
    Ok(())
}

/// W1: emit one internal workflows Engine service. Mirrors miniflare
/// WORKFLOWS_PLUGIN wiring: vendored `binding.worker.js` as
/// `workflows.mjs`, an `Engine` DO namespace (`enableSql`,
/// `preventEviction`, server-minted uniqueKey), and the five engine
/// bindings. `durableObjectStorage` reuses the DEFINING worker's
/// `do-storage-<workerId>` disk service (`service_worker_id`, else
/// the declarer — W7) → engine SQLite lands in the tenant DO dir
/// under that worker's class set (placement, fencing and snapshots
/// all apply — no parallel storage path).
pub(super) fn emit_workflow_engine(
    out: &mut String,
    worker: &WorkerDesired,
    wf: &snapshot_protocol::compute_desired::WorkflowDesired,
    input: &TenantRenderInput<'_>,
    embeds: &mut Vec<EmbedRef>,
) -> Result<(), ConfigError> {
    let digest = crate::workflows::engine_worker_sha256();
    let path = format!("{SYS_DIR_PREFIX}/{digest}");
    embeds.push(EmbedRef {
        path: path.clone(),
        digest: digest.clone(),
        kind: EmbedKind::VendoredModule {
            name: "workflows-engine".to_string(),
        },
    });
    out.push_str(&format!(
        "    (name = {}, worker = (\n      compatibilityDate = {},\n      compatibilityFlags = [{}],\n      modules = [\n        (name = {}, esModule = embed {}),\n      ],\n",
        capnp_text(&wf_engine_service_name(
            wf_defining_id(worker, wf),
            &wf.name,
        )),
        capnp_text(crate::workflows::ENGINE_COMPAT_DATE),
        crate::compat_flags::flags_for_compat_date(
            crate::workflows::ENGINE_COMPAT_FLAGS.iter().copied(),
            crate::workflows::ENGINE_COMPAT_DATE,
        )
        .iter()
        .map(|f| capnp_text(f))
        .collect::<Vec<_>>()
        .join(", "),
        capnp_text(crate::workflows::ENGINE_MODULE_NAME),
        capnp_text(&path),
    ));
    out.push_str("      bindings = [\n");
    out.push_str(
        "        (name = \"ENGINE\", durableObjectNamespace = (className = \"Engine\")),\n",
    );
    out.push_str(
        "        (name = \"COORDINATOR\", durableObjectNamespace = (className = \"Coordinator\")),\n",
    );
    // USER_WORKFLOW — service designator points at the DEFINING
    // worker's service + declared entrypoint (W7: `script_name`
    // targets another same-tenant worker's service — workerd service
    // designators are config-global, no loopback hop needed).
    out.push_str(&format!(
        "        (name = \"USER_WORKFLOW\", service = (name = {}, entrypoint = {})),\n",
        capnp_text(&worker_service_name(wf_defining_id(worker, wf))),
        capnp_text(&wf.class_name),
    ));
    out.push_str(&format!(
        "        (name = \"BINDING_NAME\", text = {}),\n",
        capnp_text(&wf.binding),
    ));
    out.push_str(&format!(
        "        (name = \"WORKFLOW_NAME\", text = {}),\n",
        capnp_text(&wf.name),
    ));
    // W6-r2: `env.MINIFLARE_LOOPBACK` → per-worker shim Worker —
    // DELETE records a durable tombstone in the host (physical unlink
    // happens later at the supervisor safe point, never while an
    // actor can hold the db); GET wait returns 204. The engine
    // swallows shim failures, so the FACADE's own bounded get() poll
    // is the op-level confirmation.
    out.push_str(&format!(
        "        (name = {}, service = {}),\n",
        capnp_text(crate::workflows::LOOPBACK_BINDING),
        capnp_text(&crate::workflows::loopback_service_name(wf_defining_id(
            worker, wf,
        ))),
    ));
    out.push_str(&crate::workflows::engine_env_overrides(wf));
    out.push_str("      ],\n");
    out.push_str(&format!(
        "      durableObjectNamespaces = [\n        (className = \"Engine\", uniqueKey = {}, enableSql = true, preventEviction = true),\n        (className = \"Coordinator\", uniqueKey = {}, enableSql = true, preventEviction = true),\n      ],\n",
        capnp_text(&wf.unique_key),
        capnp_text(&crate::workflows::coordinator_unique_key(&wf.unique_key)),
    ));
    out.push_str(&format!(
        "      durableObjectStorage = (localDisk = {}),\n",
        capnp_text(&do_storage_service_name(wf_defining_id(worker, wf))),
    ));
    // The engine talks ONLY to its DO storage + the declaring worker
    // via service bindings — no outbound network.
    out.push_str(&format!(
        "      globalOutbound = (name = {}, entrypoint = {}),\n    )),\n",
        capnp_text(&input.params.deny_outbound.service),
        capnp_text(&input.params.deny_outbound.entrypoint),
    ));
    Ok(())
}

/// Workers Cache: whether a worker's version enables the entrypoint cache.
pub(super) fn cache_enabled(worker: &WorkerDesired) -> bool {
    worker.cache.as_ref().is_some_and(|c| c.enabled)
}

/// Workers Cache: emit the per-worker `of-cachectl-<workerId>` shim that
/// backs `ctx.cache.purge()`. The scope is platform-injected; the token is a
/// `fromEnvironment` binding (never in the config text); the host address is
/// the same private control listener as `of-cachedel`. Internal only:
/// no socket, deny-all outbound — tenant ingress can never reach it.
pub(super) fn emit_cachectl_shim(
    out: &mut String,
    worker: &WorkerDesired,
    input: &TenantRenderInput<'_>,
) {
    let scope = serde_json::json!({
        "tenantId": input.tenant.tenant_id,
        "workerId": log_worker_id(input.tenant, worker),
    });
    let mut bindings = format!(
        "        (name = \"OF_CACHE_SCOPE\", json = {}),\n        (name = \"OF_CACHE_TOKEN\", fromEnvironment = {}),\n",
        capnp_text(&scope.to_string()),
        capnp_text(crate::cachectl::TOKEN_ENV),
    );
    if !input.params.wf_delete_addr.is_empty() {
        bindings.push_str(&format!(
            "        (name = \"OF_CACHEDEL\", service = {}),\n",
            capnp_text(crate::cachectl::DEL_SERVICE),
        ));
    }
    out.push_str(&format!(
        "    (name = {},\n      worker = (\n      compatibilityDate = {},\n      modules = [\n        (name = \"cachectl.mjs\", esModule = {}),\n      ],\n      bindings = [\n{}      ],\n      globalOutbound = (name = {}, entrypoint = {}),\n    )),\n",
        capnp_text(&crate::cachectl::shim_service_name(&worker.worker_id)),
        capnp_text(&input.params.system_compat_date),
        capnp_text(crate::cachectl::SHIM_JS),
        bindings,
        capnp_text(&input.params.deny_outbound.service),
        capnp_text(&input.params.deny_outbound.entrypoint),
    ));
}

/// W6-r2: emit the per-worker `of-wf-loopback-<workerId>` shim —
/// answers the vendored engine's MINIFLARE_LOOPBACK calls by
/// forwarding `DELETE`/`waitForPendingDelete` to the host's
/// tombstone service via `OF_WFDEL`. Without a host control
/// address the shim degrades to explicit 501 on DELETE and
/// 200 {pending:false} on GET. Internal only: no socket, deny-all
/// outbound — tenant workers can never reach it.
pub(super) fn emit_workflow_loopback(
    out: &mut String,
    worker: &WorkerDesired,
    targets: &[(
        &WorkerDesired,
        &snapshot_protocol::compute_desired::WorkflowDesired,
    )],
    input: &TenantRenderInput<'_>,
    embeds: &mut Vec<EmbedRef>,
) -> Result<(), ConfigError> {
    let digest = crate::workflows::loopback_worker_sha256();
    let path = format!("{SYS_DIR_PREFIX}/{digest}");
    embeds.push(EmbedRef {
        path: path.clone(),
        digest: digest.clone(),
        kind: EmbedKind::VendoredModule {
            name: "workflows-loopback".to_string(),
        },
    });
    // WF_UK: tenant-facing workflow name → storage uniqueKey (all
    // declarations DEFINING on this worker — the shim can never mint
    // a path for a name no declaration resolved onto it).
    let mut uk_map = serde_json::Map::new();
    for (_, wf) in targets {
        uk_map.insert(
            wf.name.clone(),
            serde_json::Value::String(wf.unique_key.clone()),
        );
    }
    let mut bindings = format!(
        "        (name = \"WF_UK\", json = {}),\n",
        capnp_text(&serde_json::Value::Object(uk_map).to_string()),
    );
    if !input.params.wf_delete_addr.is_empty() {
        bindings.push_str(&format!(
            "        (name = \"OF_WFDEL\", service = {}),\n",
            capnp_text(crate::workflows::WFDEL_SERVICE),
        ));
    }
    out.push_str(&format!(
        "    (name = {}, worker = (\n      compatibilityDate = {},\n      modules = [\n        (name = \"loopback.mjs\", esModule = embed {}),\n      ],\n      bindings = [\n{}      ],\n      globalOutbound = (name = {}, entrypoint = {}),\n    )),\n",
        capnp_text(&crate::workflows::loopback_service_name(
            &worker.worker_id,
        )),
        capnp_text(&input.params.system_compat_date),
        capnp_text(&path),
        bindings,
        capnp_text(&input.params.deny_outbound.service),
        capnp_text(&input.params.deny_outbound.entrypoint),
    ));
    Ok(())
}

pub(super) fn do_storage_service_name(worker_id: &str) -> String {
    format!("do-storage-{worker_id}")
}

/// T31c: `router-<workerId>` capnp service name — the Cloudflare
/// assets-first router system worker emitted between the ingress
/// socket and the user worker when the worker's assets binding
/// carries `assetsFirst`. Absent field ⇒ no router service and the
/// socket points at `worker-<id>` — byte-identical legacy output.
pub(super) fn router_service_name(worker_id: &str) -> String {
    format!("router-{worker_id}")
}

/// Service name of the assets-first router system worker — resolved
/// from `system_workers` by name (its module set ships in the facade
/// manifest like every other system worker).
pub(super) const ROUTER_SYSTEM_SERVICE: &str = "facade-router";
/// Text binding carrying the router policy JSON.
pub(super) const ROUTER_CFG_BINDING: &str = "OF_ROUTER_CFG";
/// Service binding through which the router invokes the user worker.
pub(super) const ROUTER_USER_WORKER_BINDING: &str = "USER_WORKER";
/// Fixed env binding name the router uses for the assets facade —
/// decoupled from the user's *declared* binding name (wrangler
/// `"assets": {"binding": "STATIC"}` must never rename the router's
/// own env key; `facade-router.ts` reads `env.ASSETS`). The three
/// router binding names are pinned one-to-one with
/// `facade/router-wire.ts` by `router_binding_names_match_ts_wire`.
pub(super) const ROUTER_ASSETS_BINDING: &str = "ASSETS";
