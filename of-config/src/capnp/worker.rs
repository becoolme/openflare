//! Tenant worker services: the worker surface, limits and quota checks, sockets, Durable Object storage, request body capture and tail workers.

use super::*;

/// W3-r2: one worker's complete emit surface, run into scratch during
/// the pre-render dry-run. Covers every per-worker fragment so a
/// render-fatal error anywhere in the worker's config marks exactly
/// that worker for exclusion — siblings are never poisoned.
#[allow(clippy::too_many_arguments)]
pub(super) fn emit_worker_surface(
    out: &mut String,
    worker: &WorkerDesired,
    input: &TenantRenderInput<'_>,
    bundle: Option<&VersionBundle>,
    embeds: &mut Vec<EmbedRef>,
    env: &mut BTreeMap<String, SecretValue>,
) -> Result<(), ConfigError> {
    let bundle = bundle.ok_or(ConfigError::BundleMismatch("missing"))?;
    emit_tenant_worker(out, worker, input, bundle, embeds, env)?;
    if input.params.log_tail.enabled() {
        emit_tail_worker(out, worker, input)?;
    }
    if let Some(assets) = worker_assets_first(worker) {
        emit_router_worker(out, worker, assets, input, embeds)?;
    }
    if !worker.queue_consumers.is_empty() {
        emit_qconsumer_worker(out, worker, input, embeds)?;
    }
    emit_do_storage_service(out, worker, input);
    // W7: engines/facade of declarations DEFINING on this worker —
    // the dry-run surface covers the exact emit a defining worker
    // carries (a foreign `script_name` decl adds its engine here).
    let targets = wf_targets(input, &worker.worker_id);
    for (decl_worker, wf) in &targets {
        emit_workflow_engine(out, decl_worker, wf, input, embeds)?;
    }
    if !targets.is_empty() {
        emit_wfops_facade(out, worker, &targets, input, embeds)?;
    }
    // CR1/MANUAL-RUN: cron dispatcher facade — same trusted-socket
    // pattern as wfops/qconsumer; unconditional so ad hoc manual runs
    // do not require a scheduled trigger to be configured first.
    emit_cron_facade(out, worker, input, embeds)?;
    // Secrets Store bundled worker — the worker's own surface (a
    // divergent `env:<name>` mapping or an unresolvable ref is a
    // per-worker fault, not a render-fatal one).
    emit_secrets_store_service(out, worker, input)?;
    if cache_enabled(worker) {
        emit_cachectl_shim(out, worker, input);
    }
    emit_worker_sockets(out, worker, input)
}

/// Emit the workerd `limits` group (`Worker.limits` — an OF fork
/// extension) for a worker's declared quotas.
///
/// Semantics (see `doc/platform/workers-runtime-quotas.md`):
/// - All four dimensions are emitted when declared away from the
///   platform default: `cpuMs`, `memoryMb`, `subRequests`,
///   `outboundConnections`.
/// - A dimension equal to the platform default is "not declared" and is
///   omitted, so a worker without explicit limits renders byte-for-byte
///   like stock workerd (no behaviour change on upgrade).
/// - `0` is never emitted (workerd reads an absent dimension as
///   unlimited; `subrequests = 0` is the protocol's "no budget").
pub(super) fn emit_worker_limits(out: &mut String, quotas: &WorkerQuotas) {
    let mut dims: Vec<String> = Vec::new();
    if quotas.cpu_ms > 0 && quotas.cpu_ms != snapshot_protocol::compute_desired::DEFAULT_CPU_MS {
        dims.push(format!("cpuMs = {}", quotas.cpu_ms));
    }
    if quotas.memory_mb > 0
        && quotas.memory_mb != snapshot_protocol::compute_desired::DEFAULT_MEMORY_MB
    {
        dims.push(format!("memoryMb = {}", quotas.memory_mb));
    }
    if quotas.subrequests > 0
        && quotas.subrequests != snapshot_protocol::compute_desired::DEFAULT_SUBREQUESTS
    {
        dims.push(format!("subRequests = {}", quotas.subrequests));
    }
    if quotas.outbound_connections > 0
        && quotas.outbound_connections
            != snapshot_protocol::compute_desired::DEFAULT_OUTBOUND_CONNECTIONS
    {
        dims.push(format!(
            "outboundConnections = {}",
            quotas.outbound_connections
        ));
    }
    if !dims.is_empty() {
        out.push_str(&format!("      limits = ({}),\n", dims.join(", ")));
    }
}

/// Fail closed when the target cell cannot enforce per-worker quotas.
///
/// A worker that declares an enforceable limit (`cpuMs`/`memoryMb`/
/// `subRequests` away from the platform default) on a cell whose
/// `quotas` capability is absent must not be served: rendering would
/// either omit the declared limit silently or hand workerd a config it
/// rejects. Callers (of-host assemble, of-local preflight) pass the
/// cell capability bit; `of-config` itself cannot know it.
pub fn ensure_quotas_enforceable(
    tenant: &TenantDesired,
    enforced: bool,
) -> Result<(), ConfigError> {
    if enforced {
        return Ok(());
    }
    for worker in &tenant.workers {
        if worker.quotas.declares_enforceable_limit() {
            return Err(ConfigError::Quotas(
                worker.quotas.declared_deviation().unwrap_or("quotas"),
            ));
        }
    }
    Ok(())
}

/// Emit the `sock-*` socket entries for one worker (main + optional
/// qconsumer/wfops endpoints) — extracted so the dry-run surface can
/// cover them too (capnp_text identifier failures).
pub(super) fn emit_worker_sockets(
    out: &mut String,
    worker: &WorkerDesired,
    input: &TenantRenderInput<'_>,
) -> Result<(), ConfigError> {
    // MIG-7: the tenant-ingress socket derives `request.url`'s scheme
    // from `x-forwarded-proto`, which of-host always overwrites with
    // the protocol resolved from its trusted-source policy (default
    // fail-closed `http`) — client-supplied values never pass through.
    // Queue/cron/wfops sockets only see host-synthesized requests, so
    // their `http = ()` stays untouched.
    // MIG-10: `cfBlobHeader` makes `request.cf` the host-synthesized
    // JSON of-host injects (validated country/colo/httpProtocol, or a
    // minimal blob when the CF chain is untrusted). Without it
    // workerd fills `request.cf` with the unix-socket peer
    // credentials — of-host's own pid/uid as clientPid/clientUid.
    out.push_str(&format!(
        "    (name = {}, address = {}, http = (forwardedProtoHeader = \"x-forwarded-proto\", cfBlobHeader = {}), service = {}),\n",
        capnp_text(&worker_socket_name(&worker.worker_id)),
        capnp_text(&format!(
            "unix:{}",
            unix_socket_addr(&input.params.socket_dir, &socket_file(&worker.worker_id))?
        )),
        capnp_text(CF_BLOB_HEADER),
        capnp_text(&if worker_assets_first(worker).is_some() {
            router_service_name(&worker.worker_id)
        } else {
            worker_service_name(&worker.worker_id)
        }),
    ));
    // T37b: consumer dispatch endpoint socket -- of-host `/v1/queue/dispatch`
    // proxies to it; `*.qconsumer.sock` sits alongside `*.sock` in the same directory.
    if !worker.queue_consumers.is_empty() {
        out.push_str(&format!(
            "    (name = {}, address = {}, http = (), service = {}),\n",
            capnp_text(&qconsumer_socket_name(&worker.worker_id)),
            capnp_text(&format!(
                "unix:{}",
                unix_socket_addr(
                    &input.params.socket_dir,
                    &socket_file(&format!("{}-qconsumer", worker.worker_id))
                )?
            )),
            capnp_text(&qconsumer_service_name(&worker.worker_id)),
        ));
    }
    // W3: `<id>-wfops.sock` — of-host `/v1/wfops` proxies here;
    // loopback unix only, never on tenant ingress. W7: on the
    // DEFINING worker (ops belong to `script_name`'s worker).
    if !wf_targets(input, &worker.worker_id).is_empty() {
        out.push_str(&format!(
            "    (name = {}, address = {}, http = (), service = {}),\n",
            capnp_text(&wfops_socket_name(&worker.worker_id)),
            capnp_text(&format!(
                "unix:{}",
                unix_socket_addr(
                    &input.params.socket_dir,
                    &socket_file(&format!("{}-wfops", worker.worker_id))
                )?
            )),
            capnp_text(&wfops_service_name(&worker.worker_id)),
        ));
    }
    // CR1: `<id>-cron.sock` — of-host `/v1/cron/trigger` dispatches
    // here; loopback unix only. Public traffic can never reach it,
    // and `Fetcher.scheduled()` (the sole scheduled-event channel)
    // requires `service_binding_extra_handlers` — a flag tenants
    // cannot declare — so the event is unforgeable end to end.
    out.push_str(&format!(
        "    (name = {}, address = {}, http = (), service = {}),\n",
        capnp_text(&cron_socket_name(&worker.worker_id)),
        capnp_text(&format!(
            "unix:{}",
            unix_socket_addr(
                &input.params.socket_dir,
                &socket_file(&format!("{}-cron", worker.worker_id))
            )?
        )),
        capnp_text(&cron_facade_service_name(&worker.worker_id)),
    ));
    // `<id>-tcp.sock` — raw TCP. of-host splices accepted public TCP
    // connections (the worker's `tcpRoutes`) here and workerd hands each
    // one to the worker's `connect(socket, env, ctx)` handler. Present iff
    // the worker declares a route, so a worker without one renders
    // byte-identically. Loopback unix only, in the private socket dir.
    if !worker.tcp_routes.is_empty() {
        out.push_str(&format!(
            "    (name = {}, address = {}, tcp = (), service = {}),\n",
            capnp_text(&format!("sock-tcp-{}", worker.worker_id)),
            capnp_text(&format!(
                "unix:{}",
                unix_socket_addr(
                    &input.params.socket_dir,
                    &socket_file(&format!("{}-tcp", worker.worker_id))
                )?
            )),
            capnp_text(&worker_service_name(&worker.worker_id)),
        ));
    }
    // IMG1: `<id>-images.sock` — the ingress intercepts `/cdn-cgi/image/`
    // on this worker's hostnames and POSTs multipart transform requests
    // here. Loopback unix only; present iff the worker declares an
    // `images` binding (capability-gated like every other facade).
    if worker.bindings.iter().any(|b| {
        matches!(
            b,
            snapshot_protocol::compute_desired::BindingDesired::Images(_)
        )
    }) {
        out.push_str(&format!(
            "    (name = {}, address = {}, http = (), service = {}),\n",
            capnp_text(&format!("sock-images-{}", worker.worker_id)),
            capnp_text(&format!(
                "unix:{}",
                unix_socket_addr(
                    &input.params.socket_dir,
                    &socket_file(&format!("{}-images", worker.worker_id))
                )?
            )),
            capnp_text(&input.params.facades.images.service),
        ));
    }
    Ok(())
}

/// Emit the per-worker `do-storage-<workerId>` DiskDirectory service
/// (P3c-1) — shared by the real emit and the dry-run surface.
pub(super) fn emit_do_storage_service(
    out: &mut String,
    worker: &WorkerDesired,
    input: &TenantRenderInput<'_>,
) {
    // W7: engine SQLite lives under the DEFINING worker — a worker
    // with no own DO/workflow decls still needs its disk service when
    // another worker's `script_name` lands an engine here.
    if !worker.durable_object_classes.is_empty() || !wf_targets(input, &worker.worker_id).is_empty()
    {
        out.push_str(&format!(
            "    (name = {}, disk = (path = {}, writable = true)),\n",
            capnp_text(&do_storage_service_name(&worker.worker_id)),
            capnp_text(&format!(
                "{}/{}",
                input.params.do_storage_dir.trim_end_matches('/'),
                worker.worker_id
            )),
        ));
    }
}

/// Emit `(name = "worker-<id>", worker = (…))`.
pub(super) fn emit_tenant_worker(
    out: &mut String,
    worker: &WorkerDesired,
    input: &TenantRenderInput<'_>,
    bundle: &VersionBundle,
    embeds: &mut Vec<EmbedRef>,
    env: &mut BTreeMap<String, SecretValue>,
) -> Result<(), ConfigError> {
    let service = worker_service_name(&worker.worker_id);
    // workerd enables Fetcher RPC from 2024-04-03, or earlier with the
    // explicit `rpc` flag; `no_rpc` opts out even on newer dates. The
    // obsolete `workflows_bindings_rpc` flag has no effect. Workflow
    // bindings always use JSRPC, so this worker is unrenderable without it.
    let version = &worker.active_version;
    let rpc_enabled = version.compatibility_date.as_str() >= "2024-04-03"
        || version.compatibility_flags.iter().any(|f| f == "rpc");
    let rpc_disabled = version.compatibility_flags.iter().any(|f| f == "no_rpc");
    if !worker.workflows.is_empty() && (!rpc_enabled || rpc_disabled) {
        return Err(ConfigError::WorkflowCompatibility);
    }
    out.push_str(&format!(
        "    (name = {}, worker = (\n      compatibilityDate = {},\n",
        capnp_text(&service),
        capnp_text(&worker.active_version.compatibility_date),
    ));
    // MIG-1: flags already defaulted at this compat date are stripped —
    // workerd warns on the redundant declaration and `check` refuses.
    let compat_flags = crate::compat_flags::flags_for_compat_date(
        worker
            .active_version
            .compatibility_flags
            .iter()
            .map(|f| f.as_str()),
        &worker.active_version.compatibility_date,
    );
    if !compat_flags.is_empty() {
        out.push_str(&format!(
            "      compatibilityFlags = [{}],\n",
            compat_flags
                .iter()
                .map(|f| capnp_text(f))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    emit_worker_limits(out, &worker.quotas);
    // Modules: main module first (workerd treats modules[0] as the entry),
    // the rest sorted by name for deterministic output.
    let mut modules: Vec<&crate::manifest::Module> = bundle.manifest().modules.iter().collect();
    modules.sort_by(|a, b| utf16_cmp(a.name(), b.name()));
    let main = bundle.manifest().main_module.clone();
    modules.sort_by_key(|m| if m.name() == main { 0 } else { 1 });
    // MIG-12: the platform entry wrapper takes modules[0]/modules[1]
    // — a generated module that re-exports the tenant graph behind a
    // ctx.waitUntil-counting shim, plus the shared prelude. Tenant
    // bundle modules may never shadow the reserved pair, and no DO/
    // workflow class may shadow the `OfWaituntilProbe` entrypoint
    // (fail closed, per-worker — the dry-run surface converts this to
    // a skipped worker, never a poisoned sibling).
    // The wrapper is also the `ctx.cache` injection point, so emit it when
    // any worker enables caching even if this host has no waitUntil probe.
    // #462: a worker declaring DO classes always gets the wrapper —
    // its DO storage/request counters live there even when this host
    // did not configure the waitUntil probe socket.
    // #478: effective request body capture for this worker (per-worker
    // setting AND log collection on AND no instance kill switch).
    // Capture needs the entry wrapper even when no other feature does.
    let reqbody = request_body_capture(worker, &input.params);
    let wu_wrap = !input.params.waituntil_socket.is_empty()
        || input.tenant.workers.iter().any(cache_enabled)
        || !worker.durable_object_classes.is_empty()
        || worker
            .bindings
            .iter()
            .any(|b| matches!(b, BindingDesired::DurableObject(_)))
        || reqbody.is_some();
    if wu_wrap {
        for m in &modules {
            if m.name() == crate::waituntil::ENTRY_MODULE
                || m.name() == crate::waituntil::PRELUDE_MODULE
                || m.name() == crate::request_body::REQUEST_BODY_MODULE
            {
                return Err(ConfigError::Identifier("waitUntilModule"));
            }
            // #462: tenant code may not import the platform wrapper
            // modules by name (that would expose the counters).
            // A literal reference to either reserved module name in
            // any module body fails the render closed. #478: the
            // capture module name is reserved the same way.
            if let Ok(bytes) = m.content_bytes() {
                let hits_reserved =
                    |needle: &[u8]| bytes.windows(needle.len()).any(|w| w == needle);
                if hits_reserved(crate::waituntil::ENTRY_MODULE.as_bytes())
                    || hits_reserved(crate::waituntil::PRELUDE_MODULE.as_bytes())
                    || hits_reserved(crate::request_body::REQUEST_BODY_MODULE.as_bytes())
                {
                    return Err(ConfigError::Identifier("waitUntilModule"));
                }
            }
        }
    }
    out.push_str("      modules = [\n");
    if wu_wrap {
        // Locally-defined entrypoint classes whose constructor ctx may
        // see ctx.waitUntil: this worker's DO classes + the workflow
        // classes DEFINED on it (W7: script_name resolution). DO
        // classes additionally carry #462 metering; workflow classes
        // keep the legacy wrapping only.
        let mut do_classes: Vec<String> = worker
            .durable_object_classes
            .iter()
            .map(|c| c.class_name.clone())
            .collect();
        do_classes.sort();
        do_classes.dedup();
        let mut other_classes: Vec<String> = wf_targets(input, &worker.worker_id)
            .iter()
            .map(|(_, wf)| wf.class_name.clone())
            .collect();
        other_classes.sort();
        other_classes.dedup();
        other_classes.retain(|c| !do_classes.contains(c));
        if do_classes
            .iter()
            .chain(other_classes.iter())
            .any(|c| c == crate::waituntil::PROBE_ENTRYPOINT)
        {
            return Err(ConfigError::Identifier("waitUntilEntrypoint"));
        }
        let do_token =
            crate::waituntil::do_usage_token(&input.params.wfop_pepper, &input.tenant.tenant_id);
        // #592: tenant-reachable modules carry only the token's
        // SHA-256 hex (probe authorization), never the token.
        let do_hash = crate::waituntil::do_usage_token_hash(&do_token);
        out.push_str(&format!(
            "        (name = {}, esModule = {}),\n        (name = {}, esModule = {}),\n",
            capnp_text(crate::waituntil::ENTRY_MODULE),
            capnp_text(&crate::waituntil::entry_js_do_body(
                &main,
                &do_classes,
                &other_classes,
                &do_hash,
                reqbody.is_some(),
            )),
            capnp_text(crate::waituntil::PRELUDE_MODULE),
            capnp_text(&crate::waituntil::prelude_js()),
        ));
        if let Some(cfg) = reqbody {
            // #478: the capture module rides modules[2] only when
            // capture is effective for this worker; its carrier token
            // matches the tail worker's BODY_TOKEN binding.
            let token = crate::request_body::capture_token(
                &input.params.log_tail.pepper,
                log_worker_id(input.tenant, worker),
            );
            out.push_str(&format!(
                "        (name = {}, esModule = {}),\n",
                capnp_text(crate::request_body::REQUEST_BODY_MODULE),
                capnp_text(&crate::request_body::module_js(&cfg, &token)),
            ));
        }
    }
    for module in modules {
        let path = format!("{BUNDLE_DIR_PREFIX}/{}/{}", bundle.digest(), module.name());
        embeds.push(EmbedRef {
            path: path.clone(),
            digest: hex::encode(Sha256::digest(
                module
                    .content_bytes()
                    .map_err(|_| ConfigError::BundleMismatch("moduleContent"))?,
            )),
            kind: EmbedKind::BundleModule {
                worker_id: worker.worker_id.clone(),
                module_name: module.name().to_owned(),
            },
        });
        out.push_str(&format!(
            "        (name = {}, {} = embed {}),\n",
            capnp_text(module.name()),
            module.module_type().capnp_field(),
            capnp_text(&path),
        ));
    }
    out.push_str("      ],\n");

    // M2.2: only container-declaring workers receive a container engine.
    // The socket is the per-tenant agent (never the host Docker socket), and
    // the session is platform-derived so reaper/lease cleanup uses the same
    // Docker label scope.
    if !worker.containers.is_empty() {
        out.push_str(&format!(
            "      containerEngine = (localDocker = (socketPath = {}, containerEgressInterceptorImage = {}, sessionId = {})),\n",
            capnp_text(&format!("unix:{}", input.params.container_agent_socket)),
            capnp_text(&input.params.container_egress_interceptor_image),
            capnp_text(&input.params.container_session_id),
        ));
    }

    out.push_str("      bindings = [\n");
    for binding in &worker.bindings {
        emit_binding(out, binding, worker, input, env)?;
    }
    // Workers Cache: the wrapper attaches `ctx.cache` when this binding is
    // present; the shim owns the token/scope and the host gate.
    if cache_enabled(worker) {
        out.push_str(&format!(
            "        (name = {}, service = {}),\n",
            capnp_text(crate::cachectl::SHIM_BINDING),
            capnp_text(&crate::cachectl::shim_service_name(&worker.worker_id)),
        ));
    }
    // W1: `env.<binding>` — workerd `wrapped` binding whose inner
    // `binding` service points at this workflow's engine service and
    // its `WorkflowBinding` entrypoint (miniflare wrapped-binding
    // wiring). The module itself resolves via config.extensions.
    for wf in &worker.workflows {
        let admission_inner =
            crate::workflows::wrapped_admission_inner(wf.admission_mode.as_deref());
        out.push_str(&format!(
            "        (name = {}, wrapped = (moduleName = {}, innerBindings = [
            (name = \"binding\", service = (name = {}, entrypoint = \"WorkflowBinding\")),
            (name = \"createConfirmMs\", json = \"\\\"10000\\\"\"){admission_inner}
        ])),\n",
            capnp_text(&wf.binding),
            capnp_text(crate::workflows::WRAPPED_BINDING_MODULE),
            capnp_text(&wf_engine_service_name(
                wf_defining_id(worker, wf),
                &wf.name,
            )),
        ));
    }
    out.push_str("      ],\n");

    // P3c-1: DO namespaces — `durableObjectNamespaces` (worker.capnp
    // Worker.durableObjectNamespaces @7) + `durableObjectStorage`
    // (ActorStorageConfig @8) pointing at the per-worker DiskDirectory
    // service emitted in render_tenant_config. uniqueKey is the
    // server-minted storage identity; enableSql gates `storage.sql`.
    // A class this generation launches without (`do_unavailable`) is
    // left out, so workerd never opens its storage dir; its bindings
    // render as stand-ins.
    let mut classes: Vec<&snapshot_protocol::compute_desired::DoClassDesired> = worker
        .durable_object_classes
        .iter()
        .filter(|c| !input.params.unavailable_do_classes.contains(&c.unique_key))
        .collect();
    if !classes.is_empty() {
        classes.sort_by(|a, b| utf16_cmp(&a.class_name, &b.class_name));
        out.push_str("      durableObjectNamespaces = [\n");
        for class in classes {
            let container_options = worker
                .containers
                .iter()
                .find(|container| container.class_name == class.class_name)
                .map(|container| {
                    let mut options = String::from("container = (");
                    if let Some(image) = &container.image_name {
                        options.push_str(&format!("imageName = {}, ", capnp_text(image)));
                    }
                    if !container.named_images.is_empty() {
                        let mut named_images = container.named_images.iter().collect::<Vec<_>>();
                        named_images.sort_by(|a, b| utf16_cmp(&a.name, &b.name));
                        let images = named_images
                            .into_iter()
                            .map(|image| {
                                format!(
                                    "(name = {}, image = {})",
                                    capnp_text(&image.name),
                                    capnp_text(&image.image)
                                )
                            })
                            .collect::<Vec<_>>()
                            .join(", ");
                        options.push_str(&format!("images = [{images}], "));
                    }
                    options.push_str(crate::containers::EMPTY_PRIVILEGES_CAPNP);
                    options.push(')');
                    options
                });
            out.push_str(&format!(
                "        (className = {}, uniqueKey = {}, enableSql = {}{}),\n",
                capnp_text(&class.class_name),
                capnp_text(&class.unique_key),
                if class.enable_sql { "true" } else { "false" },
                container_options
                    .map(|options| format!(", {options}"))
                    .unwrap_or_default(),
            ));
        }
        out.push_str("      ],\n");
        out.push_str(&format!(
            "      durableObjectStorage = (localDisk = {}),\n",
            capnp_text(&do_storage_service_name(&worker.worker_id)),
        ));
    }

    // C1: `cacheApiOutbound` is per-WORKER inside this tenant — every
    // worker of the tenant shares the tenant key space (CF per-zone
    // semantic). Empty addr ⇒ omitted ⇒ workerd throws
    // `No Cache was configured` on `caches.*` (explicit, fail closed).
    if !input.params.cache_addr.is_empty() {
        out.push_str(&format!(
            "      cacheApiOutbound = (name = {}),\n",
            capnp_text(CACHE_SERVICE)
        ));
    }
    // One `tails` list per worker: the platform log collector (when
    // enabled) shares it with user-declared Tail Workers
    // (`tail_consumers`). workerd accepts a list, so declaring a user
    // consumer never replaces the internal collector. The internal one
    // is always first; user entries keep declaration order (validated
    // unique, resolved to same-tenant worker ids at pack time).
    let mut tails: Vec<String> = Vec::new();
    if attaches_platform_tail(worker, input.params) {
        tails.push(crate::logs::tail_service_name(&worker.worker_id));
    }
    for tail in &worker.tail_consumers {
        // Per-worker fault isolation (`skipped_workers`) can remove a
        // worker AFTER `validate_tenant`; emitting a designator to it
        // would fail the whole generation. Treat a dropped consumer as
        // a render error so the fixpoint also drops its producers
        // instead of handing workerd a dangling `tails` entry.
        if !input
            .tenant
            .workers
            .iter()
            .any(|w| w.worker_id == tail.worker_id)
        {
            return Err(ConfigError::ServiceReference("tailConsumers"));
        }
        let name = worker_service_name(&tail.worker_id);
        if !tails.contains(&name) {
            tails.push(name);
        }
    }
    if !tails.is_empty() {
        out.push_str("      tails = [");
        out.push_str(
            &tails
                .iter()
                .map(|name| format!("(name = {})", capnp_text(name)))
                .collect::<Vec<_>>()
                .join(", "),
        );
        out.push_str("],\n");
    }
    // `streamingTails` designators: the worker's declared
    // `streamingTailConsumers` — same same-tenant resolution rule as
    // `tails`, but consumers get TailStream events via `tailStream()`
    // instead of batched `tail()` calls.
    if !worker.streaming_tail_consumers.is_empty() {
        let mut names: Vec<String> = Vec::new();
        for consumer in &worker.streaming_tail_consumers {
            if !input
                .tenant
                .workers
                .iter()
                .any(|w| w.worker_id == consumer.worker_id)
            {
                return Err(ConfigError::Identifier("streamingTailConsumers.workerId"));
            }
            names.push(worker_service_name(&consumer.worker_id));
        }
        let designators = names
            .iter()
            .map(|n| format!("(name = {})", capnp_text(n)))
            .collect::<Vec<_>>()
            .join(", ");
        out.push_str(&format!("      streamingTails = [{designators}],\n"));
    }
    out.push_str(&format!(
        "      globalOutbound = (name = {}, entrypoint = {}),\n    )),\n",
        capnp_text(&input.params.egress.service),
        capnp_text(&input.params.egress.entrypoint),
    ));
    Ok(())
}

/// Whether this worker gets a `of-tail` collector: platform-wide log
/// collection AND the worker's own `[observability]` gates
/// (`enabled`/`logs.enabled` false => no collector, CF semantics).
/// Effective request body capture (#478) for one worker: the
/// per-worker setting, log collection actually on for this host
/// (sink + pepper), the worker's observability gates open, and the
/// instance-wide kill switch off. `None` renders exactly the legacy
/// config (no capture module, no tail `BODY_TOKEN`).
pub(super) fn request_body_capture(
    worker: &WorkerDesired,
    params: &RuntimeParams,
) -> Option<crate::request_body::RequestBodyCapture> {
    let obs = worker.observability.as_ref()?;
    if !obs.request_body_capture || !obs.enabled || !obs.logs_enabled {
        return None;
    }
    if params.log_tail.request_body_kill_switch
        || !params.log_tail.enabled()
        || params.log_tail.pepper.is_empty()
    {
        return None;
    }
    Some(crate::request_body::RequestBodyCapture::effective(
        obs.request_body_max_bytes,
        obs.request_body_mask_contact,
    ))
}

pub(super) fn attaches_platform_tail(_worker: &WorkerDesired, params: &RuntimeParams) -> bool {
    // The platform tail is also the per-invocation CPU metering
    // channel, so it exists even when tenant log collection is off.
    // `logsEnabled` inside OBS still suppresses every tenant log
    // record for that worker; only the platform meter sideband rides
    // the channel then.
    params.log_tail.enabled()
}

/// Emit the platform-owned `of-tail-<workerId>` collector for one
/// tenant worker (see [`crate::logs`]). Identity (`WORKER_ID`,
/// `TOKEN`) is rendered from trusted config; outbound is deny-all and
/// the only reachable service is the `of-logsink` external. Fails
/// closed without a pepper (a forgeable token must never render).
pub(super) fn emit_tail_worker(
    out: &mut String,
    worker: &WorkerDesired,
    input: &TenantRenderInput<'_>,
) -> Result<(), ConfigError> {
    // `[observability]` gates tenant LOG collection inside the
    // collector, never the collector itself: the same platform channel
    // carries workerd's CPU outcome even when logs are disabled.
    if input.params.log_tail.pepper.is_empty() {
        return Err(ConfigError::Identifier("logTailPepper"));
    }
    let log_id = log_worker_id(input.tenant, worker);
    let token = crate::logs::log_token(&input.params.log_tail.pepper, log_id);
    // OBS carries the sampling/gate settings the collector applies
    // per-invocation; absent `observability` renders no binding and
    // the JS defaults (rate 1, invocation logs on) keep legacy
    // renders byte-identical.
    let obs_binding = worker
        .observability
        .as_ref()
        .map(|o| {
            format!(
                "        (name = \"OBS\", text = {}),\n",
                capnp_text(
                    &json!({
                        "headSamplingRate": o.head_sampling_rate_ppm as f64 / 1e6,
                        "invocationLogs": o.invocation_logs,
                        "logsEnabled": o.enabled && o.logs_enabled,
                    })
                    .to_string()
                )
            )
        })
        .unwrap_or_default();
    // #478: carrier token binding, present exactly when capture is
    // effective for this worker (same predicate as the entry module).
    let body_binding = match request_body_capture(worker, &input.params) {
        Some(_) => format!(
            "        (name = \"BODY_TOKEN\", text = {}),\n",
            capnp_text(&crate::request_body::capture_token(
                &input.params.log_tail.pepper,
                log_id,
            ))
        ),
        None => String::new(),
    };
    let cell_binding = if input.params.log_tail.cell_id.is_empty() {
        String::new()
    } else {
        format!(
            "        (name = \"CELL_ID\", text = {}),\n",
            capnp_text(&input.params.log_tail.cell_id)
        )
    };
    out.push_str(&format!(
        "    (name = {}, worker = (\n      compatibilityDate = {},\n      modules = [\n        (name = \"of-tail.mjs\", esModule = {}),\n      ],\n      bindings = [\n        (name = \"SINK\", service = {}),\n        (name = \"WORKER_ID\", text = {}),\n        (name = \"TOKEN\", text = {}),\n{}{}{}      ],\n      globalOutbound = (name = {}, entrypoint = {}),\n    )),\n",
        capnp_text(&crate::logs::tail_service_name(&worker.worker_id)),
        capnp_text(&input.params.system_compat_date),
        capnp_text(crate::logs::TAIL_WORKER_JS),
        capnp_text(crate::logs::LOGSINK_SERVICE),
        capnp_text(log_id),
        capnp_text(&token),
        cell_binding,
        obs_binding,
        body_binding,
        capnp_text(&input.params.deny_outbound.service),
        capnp_text(&input.params.deny_outbound.entrypoint),
    ));
    Ok(())
}
