//! Tenant binding emission (`emit_binding`) and the per-kind helpers for rate limit, D1, queue, K2, email, images, Vectorize and AI bindings.

use super::*;

/// Emit one `bindings` entry.
pub(super) fn emit_binding(
    out: &mut String,
    binding: &BindingDesired,
    worker: &WorkerDesired,
    input: &TenantRenderInput<'_>,
    env: &mut BTreeMap<String, SecretValue>,
) -> Result<(), ConfigError> {
    match binding {
        BindingDesired::Var(var) => {
            let value = resolve_var(&input.params.vars, &input.tenant.tenant_id, &var.var_ref)?;
            out.push_str(&format!(
                "        (name = {}, text = {}),\n",
                capnp_text(&var.name),
                capnp_text(value),
            ));
        }
        BindingDesired::Json(json) => {
            // Typed wrangler var: the signed value is JSON text already
            // validated and bounded by compute.desired; workerd parses it
            // once and exposes the real JS value on `env`.
            out.push_str(&format!(
                "        (name = {}, json = {}),\n",
                capnp_text(&json.name),
                capnp_text(&json.value),
            ));
        }
        BindingDesired::Secret(secret) => {
            // T13/M6: resolve ONLY inside this tenant's namespace —
            // another tenant's ref never resolves (fail closed).
            let value = resolve_secret(
                &input.params.secrets,
                &input.tenant.tenant_id,
                &secret.secret_ref,
            )?;
            // Secrets never enter the config text/digest: the binding is
            // `fromEnvironment` and of-host injects `env` into the
            // child process (main doc §2.3/§3).
            let env_name = secret_env_name(&worker.worker_id, &secret.name);
            if env.insert(env_name.clone(), value.clone()).is_some() {
                return Err(ConfigError::Identifier("secretEnv"));
            }
            out.push_str(&format!(
                "        (name = {}, fromEnvironment = {}),\n",
                capnp_text(&secret.name),
                capnp_text(&env_name),
            ));
        }
        BindingDesired::Kv(kv) => {
            emit_facade_binding(
                out,
                &kv.name,
                &input.params.facades.kv,
                &kv.namespace_id,
                worker,
                input,
                &kv.permissions,
                &kv.name,
            )?;
        }
        BindingDesired::R2(r2) => {
            emit_r2_bucket_binding(
                out,
                &r2.name,
                &input.params.facades.r2,
                &r2.bucket,
                worker,
                input,
                &r2.permissions,
                &r2.name,
            )?;
        }
        BindingDesired::D1(d1) => {
            emit_d1_binding(out, d1, worker, input)?;
        }
        BindingDesired::Assets(assets) => {
            emit_facade_binding(
                out,
                &assets.name,
                &input.params.facades.assets,
                &assets.manifest_digest,
                worker,
                input,
                &assets.permissions,
                &assets.name,
            )?;
        }
        BindingDesired::Service(service) => {
            if !input
                .tenant
                .workers
                .iter()
                .any(|w| w.worker_id == service.worker_id)
            {
                return Err(ConfigError::ServiceTarget);
            }
            // Last trusted boundary for tenant-supplied props: a non-object
            // or over-bound payload must never reach the capnp document.
            if let Some(props) = &service.props {
                if !snapshot_protocol::compute_desired::valid_service_props(props) {
                    return Err(ConfigError::Capacity("serviceProps"));
                }
            }
            let props = service
                .props
                .as_ref()
                .map(|p| String::from_utf8(canonical_bytes(p)).expect("canonical props are utf8"));
            match (service.entrypoint.as_deref(), props.as_deref()) {
                // Legacy bytes: a default-export binding renders exactly
                // as before the field existed.
                (None, None) => out.push_str(&format!(
                    "        (name = {}, service = (name = {})),\n",
                    capnp_text(&service.name),
                    capnp_text(&worker_service_name(&service.worker_id)),
                )),
                (Some(ep), None) => {
                    // Re-checked here (the render is the last trusted
                    // boundary): never route a tenant onto a
                    // platform-injected entrypoint such as the probe.
                    if !snapshot_protocol::compute_desired::valid_service_entrypoint(ep)
                        || ep == crate::waituntil::PROBE_ENTRYPOINT
                    {
                        return Err(ConfigError::ServiceTarget);
                    }
                    out.push_str(&format!(
                        "        (name = {}, service = (name = {}, entrypoint = {})),\n",
                        capnp_text(&service.name),
                        capnp_text(&worker_service_name(&service.worker_id)),
                        capnp_text(ep),
                    ));
                }
                (None, Some(props)) => out.push_str(&format!(
                    "        (name = {}, service = (name = {}, props = (json = {}))),\n",
                    capnp_text(&service.name),
                    capnp_text(&worker_service_name(&service.worker_id)),
                    capnp_text(props),
                )),
                (Some(ep), Some(props)) => {
                    if !snapshot_protocol::compute_desired::valid_service_entrypoint(ep)
                        || ep == crate::waituntil::PROBE_ENTRYPOINT
                    {
                        return Err(ConfigError::ServiceTarget);
                    }
                    out.push_str(&format!(
                        "        (name = {}, service = (name = {}, entrypoint = {}, props = (json = {}))),\n",
                        capnp_text(&service.name),
                        capnp_text(&worker_service_name(&service.worker_id)),
                        capnp_text(ep),
                        capnp_text(props),
                    ));
                }
            }
        }
        BindingDesired::Queue(q) => {
            emit_queue_binding(out, q, worker, input)?;
        }
        BindingDesired::K2(k) => {
            emit_k2_binding(out, k, worker, input)?;
        }
        BindingDesired::SendEmail(e) => {
            emit_email_binding(out, e, worker, input)?;
        }
        BindingDesired::Images(img) => {
            emit_images_binding(out, img, worker, input)?;
        }
        BindingDesired::Vectorize(v) => {
            emit_vectorize_binding(out, v, worker, input)?;
        }
        BindingDesired::Ai(a) => {
            emit_ai_binding(out, a, worker, input)?;
        }
        BindingDesired::Ratelimit(r) => {
            emit_ratelimit_binding(out, r, worker, input)?;
        }
        BindingDesired::ContainerService(b) => {
            let (ctr, port) = resolve_container_service(input.tenant, worker, b)?;
            if input.params.container_runtime_dir.is_empty() {
                return Err(ConfigError::Identifier("containerRuntimeDir"));
            }
            // SUN_LEN guard here (per-worker) so the external-addr build
            // after exclusion can never fail the whole tenant.
            container_socket_path(
                &input.params.container_runtime_dir,
                &input.tenant.tenant_id,
                &ctr.container_id,
                &port.name,
            )?;
            out.push_str(&format!(
                "        (name = {}, service = (name = {})),\n",
                capnp_text(&b.name),
                capnp_text(&container_service_name(&ctr.container_id, &port.name)),
            ));
        }
        BindingDesired::Browser(b) => {
            // `env.<name>` is the Fetcher @cloudflare/puppeteer drives —
            // a plain service binding to facade-browser's BrowserBinding
            // entrypoint. No provider resource: `namespaceResourceId` is
            // the constant "browser" (sessions scope by instanceId).
            emit_facade_binding(
                out,
                &b.name,
                &input.params.facades.browser,
                "browser",
                worker,
                input,
                &snapshot_protocol::compute_desired::BindingPermissions {
                    read: true,
                    write: true,
                },
                &b.name,
            )?;
        }
        BindingDesired::DurableObject(d) => {
            // P3c-1: `durableObjectNamespace` (Worker.Binding @10) —
            // same-worker designator omits serviceName (workerd
            // default: the actor class lives in this worker); a
            // `serviceWorkerId` names the DECLARING worker's service.
            // A traffic-split version instance owns no DO classes of its
            // own: its same-worker binding resolves back to the declaring
            // production worker's service.
            let svc = d.service_worker_id.as_deref();
            let declares_here = worker
                .durable_object_classes
                .iter()
                .any(|c| c.class_name == d.class_name);
            if let Some(unique_key) = crate::do_unavailable::unavailable_key(
                input.tenant,
                &input.params.unavailable_do_classes,
                do_binding_declaring_worker(input, worker, svc, declares_here, &d.class_name),
                &d.class_name,
            ) {
                out.push_str(&crate::do_unavailable::binding_entry(
                    &d.name,
                    &d.class_name,
                    unique_key,
                ));
            } else if (svc.is_none() || svc == Some(worker.worker_id.as_str())) && declares_here {
                out.push_str(&format!(
                    "        (name = {}, durableObjectNamespace = (className = {})),\n",
                    capnp_text(&d.name),
                    capnp_text(&d.class_name),
                ));
            } else {
                let declaring = if svc.is_none() || svc == Some(worker.worker_id.as_str()) {
                    traffic_split_origin(input.tenant, &worker.worker_id)
                        .filter(|origin| {
                            origin
                                .durable_object_classes
                                .iter()
                                .any(|c| c.class_name == d.class_name)
                        })
                        .map(|origin| origin.worker_id.as_str())
                        .unwrap_or_default()
                } else {
                    svc.unwrap_or_default()
                };
                out.push_str(&format!(
                    "        (name = {}, durableObjectNamespace = (className = {}, serviceName = {})),\n",
                    capnp_text(&d.name),
                    capnp_text(&d.class_name),
                    capnp_text(&worker_service_name(declaring)),
                ));
            }
        }
        BindingDesired::Hyperdrive(hd) => {
            // MIG-15: worker-visible Hyperdrive-shaped object as a
            // plain `json` binding — placeholder credentials only;
            // real credentials never enter the isolate (the provider
            // holds them under `credentialRef`). The host is the
            // platform-minted unresolvable synthetic name.
            let conn = format!("postgres://of-hd:of-hd@{}:5432/of", hd.synthetic_host);
            let obj = format!(
                "{{\"connectionString\":\"{}\",\"host\":\"{}\",\"port\":5432,\"user\":\"of-hd\",\"password\":\"of-hd\",\"database\":\"of\"}}",
                conn, hd.synthetic_host
            );
            out.push_str(&format!(
                "        (name = {}, json = {}),\n",
                capnp_text(&hd.name),
                capnp_text(&obj),
            ));
        }
        BindingDesired::MtlsCertificate(m) => {
            // Same privilege rule as PG: the tenant's binding is a plain
            // service binding to facade-mtls, which alone holds
            // BINDING_BACKEND. `namespaceResourceId` pins the certificate
            // id; the rotation fence (`certificateRevision`) is verified
            // provider-side against the credential file — it never
            // travels the facade wire.
            emit_facade_binding(
                out,
                &m.name,
                &input.params.facades.mtls,
                &m.certificate_id,
                worker,
                input,
                &m.permissions,
                &m.name,
            )?;
        }
        BindingDesired::Pg(pg) => {
            // Tenant workers never hold `binding-backend` directly —
            // they would be able to forge `x-open-compute-*` identity
            // headers against the private protocol. PG goes through the
            // pg facade (a system worker with `needs_binding_backend`),
            // whose props pin this binding's database identity.
            emit_facade_binding(
                out,
                &pg.name,
                &input.params.facades.pg,
                &pg.database_id,
                worker,
                input,
                &pg.permissions,
                &pg.name,
            )?;
        }
        BindingDesired::AnalyticsEngine(ae) => {
            // `analyticsEngine` (@17 :ServiceDesignator) — the
            // designator NAME becomes the event's `dataset` field
            // (workerd `engine.set_dataset(designator.get_name())`),
            // so the dataset-named `external` service emitted above is
            // the verbatim target. `$experimental`-gated upstream —
            // assemble derives `--experimental` from the binding.
            out.push_str(&format!(
                "        (name = {}, analyticsEngine = {}),\n",
                capnp_text(&ae.name),
                capnp_text(&ae.dataset),
            ));
        }
        BindingDesired::WorkerLoader(loader) => {
            // workerLoader is `$experimental`-gated upstream — assemble
            // adds `--experimental` to argv when a tenant declares one.
            // `maxWorkers` is the fork's quota field: bounds how many
            // dynamic workers this loader may hold live at once (named
            // cache entries and one-shot `load()` alike). Absent on a
            // stock binary the config would not parse — the platform
            // pins the fork release that defines it.
            out.push_str(&format!(
                "        (name = {}, workerLoader = (maxWorkers = {})),\n",
                capnp_text(&loader.name),
                WORKER_LOADER_MAX_WORKERS,
            ));
        }
        BindingDesired::UnsafeEval(u) => {
            // CF `unsafe.bindings[type="unsafe_eval"]` — workerd's
            // native `unsafeEval` (@23 :Void): `env.<name>` is the
            // `UnsafeEval` object (`.eval`/`.newFunction`/
            // `.newWasmModule`); global eval stays blocked in handlers.
            out.push_str(&format!(
                "        (name = {}, unsafeEval = void),\n",
                capnp_text(&u.name),
            ));
        }
        BindingDesired::Flagship(f) => {
            // CF `[[flagship]]` — `env.<name>` is the async Flagship
            // evaluation API. Rendered as a `wrapped` binding over the
            // `cloudflare-internal:flagship` internal module; the
            // app's serialized flag config rides the `config`
            // innerBinding so evaluation stays inside the isolate
            // (Flagship semantics: no central-service round trip).
            let app = input
                .tenant
                .flagship_apps
                .iter()
                .find(|a| a.app_id == f.app_id)
                .ok_or(ConfigError::UnresolvedReference("flagshipAppId"))?;
            out.push_str(&format!(
                "        (name = {}, wrapped = (\n          moduleName = {},\n          innerBindings = [(\n            name = \"config\",\n            json = {}\n          )],\n        )),\n",
                capnp_text(&f.name),
                capnp_text("cloudflare-internal:flagship"),
                capnp_text(&app.config),
            ));
        }
        BindingDesired::SecretsStore(ss) => {
            // CF `[[secrets_store_secrets]] — `env.<name>` is a
            // `SecretsStoreSecret` RPC stub on the per-worker
            // `secrets-store` bundled-module worker; `get()` resolves
            // to the value (read-only, as on Cloudflare). The value
            // never enters the config: it resolves against this
            // tenant's secret map and rides an `env:<secret_name>`
            // `fromEnvironment` binding on that worker (upstream
            // wrangler.rs `secrets_service` convention).
            let value = resolve_secret(
                &input.params.secrets,
                &input.tenant.tenant_id,
                &ss.secret_ref,
            )?;
            let env_name = secrets_store_env_name(&worker.worker_id, &ss.secret_name);
            match env.entry(env_name) {
                std::collections::btree_map::Entry::Vacant(v) => {
                    v.insert(value.clone());
                }
                // Same secret_name via two bindings shares the env
                // slot — emit_secrets_store_service refused divergent
                // refs for one name.
                std::collections::btree_map::Entry::Occupied(o) if o.get() == value => {}
                std::collections::btree_map::Entry::Occupied(_) => {
                    return Err(ConfigError::Identifier("secretEnv"));
                }
            }
            let props = String::from_utf8(canonical_bytes(&json!({
                "store_id": ss.store_id,
                "secret_name": ss.secret_name,
            })))
            .expect("canonical props are utf8");
            out.push_str(&format!(
                "        (name = {}, service = (name = {}, entrypoint = {}, props = (json = {}))),\n",
                capnp_text(&ss.name),
                capnp_text(&secrets_store_service_name(&worker.worker_id)),
                capnp_text("SecretsStoreSecret"),
                capnp_text(&props),
            ));
        }
        BindingDesired::VersionMetadata(vm) => {
            // CF `[version_metadata]` — `env.<name>` is
            // `{id, tag, timestamp}` (`WorkerVersionMetadata`) for
            // the worker's ACTIVE version. Rendered as a `json`
            // binding; the values are version-scoped
            // (`active_version.*`), never binding-carried — keeping
            // them out of the binding preserves content-addressed
            // version dedup (a timestamp inside bindings would mint
            // a new versionId on every identical re-deploy).
            let meta = String::from_utf8(canonical_bytes(&json!({
                "id": worker.active_version.version_id,
                "tag": worker.active_version.tag,
                "timestamp": worker.active_version.created_at,
            })))
            .expect("canonical version metadata is utf8");
            out.push_str(&format!(
                "        (name = {}, json = {}),\n",
                capnp_text(&vm.name),
                capnp_text(&meta),
            ));
        }
    }
    Ok(())
}

/// Platform cap on live workers one `workerLoader` binding may hold —
/// the binding carries no tenant knob (Cloudflare exposes none), so a
/// single platform constant guards a tenant workerd's memory: each
/// live worker holds a compiled isolate. Cloudflare documents no
/// public bound; 32 leaves room for per-user plugin/dispatch use cases
/// while still bounding a runaway `get()` loop.
pub(crate) const WORKER_LOADER_MAX_WORKERS: u32 = 32;

/// MIG-15: synthetic internal TCP targets derived from this tenant's
/// hyperdrive bindings — the ONLY producer of
/// `EgressPolicy::internal_tcp_targets` (platform Rust only; the
/// params/TOML surface cannot carry it).
pub(super) fn internal_tcp_targets(
    input: &TenantRenderInput<'_>,
) -> Vec<crate::egress::EgressAllowEntry> {
    let mut out: Vec<crate::egress::EgressAllowEntry> = Vec::new();
    for worker in &input.tenant.workers {
        for binding in &worker.bindings {
            if let BindingDesired::Hyperdrive(hd) = binding {
                out.push(crate::egress::EgressAllowEntry {
                    host: hd.synthetic_host.clone(),
                    port: 5432,
                });
            }
        }
    }
    out.sort_by(|a, b| a.host.cmp(&b.host));
    out.dedup_by(|a, b| a.host == b.host && a.port == b.port);
    out
}

/// Egress policy JSON for THIS render — the params policy plus the
/// tenant-derived internal TCP targets (fail closed on validate).
pub(super) fn egress_policy_json(input: &TenantRenderInput<'_>) -> Result<String, ConfigError> {
    let mut policy = input.params.egress_policy.clone();
    policy.internal_tcp_targets = internal_tcp_targets(input);
    policy.to_policy_json()
}

/// MIG-16: emit a `ratelimit` binding as a plain service binding to the
/// facade-ratelimit `RateLimiter` entrypoint. The counter scope is
/// derived by the facade from `instanceId` (tenant) + `workerId` +
/// `namespaceId`, all host-injected props - a tenant can supply only the
/// `key` argument, so two tenants never share a counter.
pub(super) fn emit_ratelimit_binding(
    out: &mut String,
    r: &snapshot_protocol::compute_desired::RatelimitBinding,
    worker: &WorkerDesired,
    input: &TenantRenderInput<'_>,
) -> Result<(), ConfigError> {
    let props = String::from_utf8(canonical_bytes(&json!({
        "instanceId": input.tenant.tenant_id,
        "limit": r.limit,
        "namespaceId": r.namespace_id,
        "period": r.period,
        "workerId": worker.worker_id,
    })))
    .expect("canonical props are utf8");
    let facade = &input.params.facades.ratelimit;
    out.push_str(&format!(
        "        (name = {}, service = (name = {}, entrypoint = {}, props = (json = {}))),\n",
        capnp_text(&r.name),
        capnp_text(&facade.service),
        capnp_text(&facade.entrypoint),
        capnp_text(&props),
    ));
    Ok(())
}

/// Emit a `d1` binding as a workerd `wrapped` binding:
/// `moduleName = "cloudflare-internal:d1-api"`, inner `fetcher` → the
/// facade-d1 system worker with signed props (the same props payload
/// facade bindings carry — `bindingId` names the DECLARED binding).
/// workerd d1-api needs no compat flag on the pinned workerd; that
/// stays verified by the OF_WORKERD_BIN smoke.
pub(super) fn emit_d1_binding(
    out: &mut String,
    d1: &snapshot_protocol::compute_desired::D1Binding,
    worker: &WorkerDesired,
    input: &TenantRenderInput<'_>,
) -> Result<(), ConfigError> {
    let props = String::from_utf8(canonical_bytes(&json!({
        "bindingId": format!("{}~{}", worker.worker_id, d1.name),
        "descriptorSha256": worker.active_version.artifact_digest,
        "instanceId": input.tenant.tenant_id,
        "namespaceResourceId": d1.database_id,
        "permissions": {"read": d1.permissions.read, "write": d1.permissions.write},
        "resourceSpecGeneration": input.revision,
        "versionId": worker.active_version.version_id,
        "workerId": worker.worker_id,
    })))
    .expect("canonical props are utf8");
    let facade = &input.params.facades.d1;
    out.push_str(&format!(
        "        (name = {}, wrapped = (moduleName = {}, innerBindings = [
            (name = \"fetcher\", service = (name = {}, entrypoint = {}, props = (json = {})))
        ])),
",
        capnp_text(&d1.name),
        capnp_text("cloudflare-internal:d1-api"),
        capnp_text(&facade.service),
        capnp_text(&facade.entrypoint),
        capnp_text(&props),
    ));
    Ok(())
}

/// Emit a `queue` binding (T37): `Worker.Binding.queue` IS a
/// `ServiceDesignator` (workerd.capnp:406 `queue @15 :ServiceDesignator`)
/// — the binding points straight at the facade-queue system worker,
/// which receives the broker wire (`POST /message|/batch`, `GET
/// /metrics`) and forwards to the provider's queue route. Routing uses
/// `namespaceResourceId` = queueId in props (request-supplied queue
/// names never reach routing); `queueName` rides in props as worker-
/// facing display metadata only (miniflare: producerEntries →
/// `{name, queue:{name: serviceName}}` — same designator shape).
pub(super) fn emit_queue_binding(
    out: &mut String,
    q: &snapshot_protocol::compute_desired::QueueBinding,
    worker: &WorkerDesired,
    input: &TenantRenderInput<'_>,
) -> Result<(), ConfigError> {
    let mut props = json!({
        "bindingId": format!("{}~{}", worker.worker_id, q.name),
        "descriptorSha256": worker.active_version.artifact_digest,
        "instanceId": input.tenant.tenant_id,
        "namespaceResourceId": q.queue_id,
        "permissions": {"read": q.permissions.read, "write": q.permissions.write},
        "queueName": q.queue_name,
        "resourceSpecGeneration": input.revision,
        "versionId": worker.active_version.version_id,
        "workerId": worker.worker_id,
    });
    // Queue-level default send delay: emitted only when declared, so a
    // queue without `delivery_delay` keeps the exact props bytes it had
    // before the field existed. The facade treats an absent value as
    // "no default"; an explicit per-message delay always wins.
    if let Some(delay) = q.delivery_delay_seconds {
        props
            .as_object_mut()
            .expect("queue props are an object")
            .insert("deliveryDelaySeconds".into(), json!(delay));
    }
    let props = String::from_utf8(canonical_bytes(&props)).expect("canonical props are utf8");
    let facade = &input.params.facades.queue;
    out.push_str(&format!(
        "        (name = {}, queue = (name = {}, entrypoint = {}, props = (json = {}))),
",
        capnp_text(&q.name),
        capnp_text(&facade.service),
        capnp_text(&facade.entrypoint),
        capnp_text(&props),
    ));
    Ok(())
}

/// Emit a `k2` binding (K2 durable event log): `env.<name>` is a
/// `wrapped` binding over the `cloudflare-internal:k2` internal module;
/// the inner `fetcher` points at the facade-k2 system worker, which
/// signs the request and forwards it to the provider's k2 route.
/// Routing uses `namespaceResourceId` = streamId in props — a
/// client-supplied stream id never reaches routing (T37 precedent).
pub(super) fn emit_k2_binding(
    out: &mut String,
    k: &snapshot_protocol::compute_desired::K2Binding,
    worker: &WorkerDesired,
    input: &TenantRenderInput<'_>,
) -> Result<(), ConfigError> {
    let props = String::from_utf8(canonical_bytes(&json!({
        "bindingId": format!("{}~{}", worker.worker_id, k.name),
        "descriptorSha256": worker.active_version.artifact_digest,
        "instanceId": input.tenant.tenant_id,
        "namespaceResourceId": k.stream_id,
        "permissions": {"read": k.permissions.read, "write": k.permissions.write},
        "resourceSpecGeneration": input.revision,
        "versionId": worker.active_version.version_id,
        "workerId": worker.worker_id,
    })))
    .expect("canonical props are utf8");
    let facade = &input.params.facades.k2;
    out.push_str(&format!(
        "        (name = {}, wrapped = (moduleName = {}, innerBindings = [
            (name = \"fetcher\", service = (name = {}, entrypoint = {}, props = (json = {})))
        ])),
",
        capnp_text(&k.name),
        capnp_text("cloudflare-internal:k2"),
        capnp_text(&facade.service),
        capnp_text(&facade.entrypoint),
        capnp_text(&props),
    ));
    Ok(())
}

/// Emit a `send_email` binding (CF Email Service): `env.<name>` is a
/// `wrapped` binding over `cloudflare-internal:send-email`; the inner
/// `fetcher` is facade-email, which signs and forwards to the
/// provider's email route. The binding name doubles as the resource
/// key — restrictions travel in signed desired state, not props.
pub(super) fn emit_email_binding(
    out: &mut String,
    e: &snapshot_protocol::compute_desired::SendEmailBinding,
    worker: &WorkerDesired,
    input: &TenantRenderInput<'_>,
) -> Result<(), ConfigError> {
    let props = String::from_utf8(canonical_bytes(&json!({
        "bindingId": format!("{}~{}", worker.worker_id, e.name),
        "descriptorSha256": worker.active_version.artifact_digest,
        "instanceId": input.tenant.tenant_id,
        "namespaceResourceId": e.name,
        "permissions": {"read": e.permissions.read, "write": e.permissions.write},
        "resourceSpecGeneration": input.revision,
        "versionId": worker.active_version.version_id,
        "workerId": worker.worker_id,
    })))
    .expect("canonical props are utf8");
    let facade = &input.params.facades.email;
    out.push_str(&format!(
        "        (name = {}, wrapped = (moduleName = {}, innerBindings = [
            (name = \"fetcher\", service = (name = {}, entrypoint = {}, props = (json = {})))
        ])),
",
        capnp_text(&e.name),
        capnp_text("cloudflare-internal:send-email"),
        capnp_text(&facade.service),
        capnp_text(&facade.entrypoint),
        capnp_text(&props),
    ));
    Ok(())
}

/// `images` — `wrapped` binding over `cloudflare-internal:images-api`
/// (the upstream Miniflare module name); the inner `fetcher` points at
/// the egress worker, which relays `js.images.cloudflare.com` posts to
/// facade-images — for `/transform` it resolves text-source `font.url`
/// into `text_font`/`draw_font` bytes under the egress policy first
/// (the facade is deny-routed and cannot fetch; the upstream service
/// resolved font URLs service-side too). Non-transform posts pass
/// through raw.
pub(super) fn emit_images_binding(
    out: &mut String,
    img: &snapshot_protocol::compute_desired::ImagesBinding,
    _worker: &WorkerDesired,
    input: &TenantRenderInput<'_>,
) -> Result<(), ConfigError> {
    let egress = &input.params.egress;
    out.push_str(&format!(
        "        (name = {}, wrapped = (moduleName = {}, innerBindings = [
            (name = \"fetcher\", service = (name = {}, entrypoint = {}))
        ])),
",
        capnp_text(&img.name),
        capnp_text("cloudflare-internal:images-api"),
        capnp_text(&egress.service),
        capnp_text(&egress.entrypoint),
    ));
    Ok(())
}

/// `vectorize` — `wrapped` binding over `cloudflare-internal:vectorize-api`.
/// innerBindings: `fetcher` → facade-vectorize (signed props like k2/d1 —
/// `namespaceResourceId` = indexId), `indexVersion` = "v2" (the current
/// GA wire; v1 is the deprecated beta surface with the same user API).
/// `useNdJson` is omitted so the shim always posts `{vectors:[...]}`
/// JSON — the backend accepts exactly that shape.
pub(super) fn emit_vectorize_binding(
    out: &mut String,
    v: &snapshot_protocol::compute_desired::VectorizeBinding,
    worker: &WorkerDesired,
    input: &TenantRenderInput<'_>,
) -> Result<(), ConfigError> {
    let props = String::from_utf8(canonical_bytes(&json!({
        "bindingId": format!("{}~{}", worker.worker_id, v.name),
        "descriptorSha256": worker.active_version.artifact_digest,
        "instanceId": input.tenant.tenant_id,
        "namespaceResourceId": v.index_id,
        "permissions": {"read": v.permissions.read, "write": v.permissions.write},
        "resourceSpecGeneration": input.revision,
        "versionId": worker.active_version.version_id,
        "workerId": worker.worker_id,
    })))
    .expect("canonical props are utf8");
    let facade = &input.params.facades.vectorize;
    out.push_str(&format!(
        "        (name = {}, wrapped = (moduleName = {}, innerBindings = [
            (name = \"fetcher\", service = (name = {}, entrypoint = {}, props = (json = {}))),
            (name = \"indexId\", text = {}),
            (name = \"indexVersion\", text = \"v2\")
        ])),
",
        capnp_text(&v.name),
        capnp_text("cloudflare-internal:vectorize-api"),
        capnp_text(&facade.service),
        capnp_text(&facade.entrypoint),
        capnp_text(&props),
        capnp_text(&v.index_id),
    ));
    Ok(())
}

/// `ai` — `wrapped` binding over `cloudflare-internal:ai-api`; the
/// inner `fetcher` is facade-ai, which signs and forwards inference
/// calls to the provider's ai route. No resource id travels in props
/// (like send-email): the upstream model map and credentials are
/// operator-level provider configuration, so the binding name alone
/// is the resource key and `namespaceResourceId` carries the name.
pub(super) fn emit_ai_binding(
    out: &mut String,
    a: &snapshot_protocol::compute_desired::AiBinding,
    worker: &WorkerDesired,
    input: &TenantRenderInput<'_>,
) -> Result<(), ConfigError> {
    let props = String::from_utf8(canonical_bytes(&json!({
        "bindingId": format!("{}~{}", worker.worker_id, a.name),
        "descriptorSha256": worker.active_version.artifact_digest,
        "instanceId": input.tenant.tenant_id,
        "namespaceResourceId": a.name,
        "permissions": {"read": a.permissions.read, "write": a.permissions.write},
        "resourceSpecGeneration": input.revision,
        "versionId": worker.active_version.version_id,
        "workerId": worker.worker_id,
    })))
    .expect("canonical props are utf8");
    let facade = &input.params.facades.ai;
    out.push_str(&format!(
        "        (name = {}, wrapped = (moduleName = {}, innerBindings = [
            (name = \"fetcher\", service = (name = {}, entrypoint = {}, props = (json = {})))
        ])),
",
        capnp_text(&a.name),
        capnp_text("cloudflare-internal:ai-api"),
        capnp_text(&facade.service),
        capnp_text(&facade.entrypoint),
        capnp_text(&props),
    ));
    Ok(())
}

/// Render one `limits = (...)` group line for a system worker, or ""
/// when every dimension is 0 (stock behaviour — workerd's 0 means
/// unlimited, so an explicit `0` limit would lie about intent). Shared
/// by `emit_system_worker` (manifest-sourced budgets) and the dynamic
/// dispatch emitters (emit-site budgets).
pub(super) fn limits_line(cpu_ms: u32, memory_mb: u32, sub_requests: u32) -> String {
    let mut dims = Vec::new();
    if cpu_ms > 0 {
        dims.push(format!("cpuMs = {cpu_ms}"));
    }
    if memory_mb > 0 {
        dims.push(format!("memoryMb = {memory_mb}"));
    }
    if sub_requests > 0 {
        dims.push(format!("subRequests = {sub_requests}"));
    }
    if dims.is_empty() {
        String::new()
    } else {
        format!("      limits = ({}),\n", dims.join(", "))
    }
}

/// The worker id that declares the class a DO binding targets: this
/// worker for a same-worker binding, the production worker for a
/// traffic-split instance, else the named `serviceWorkerId`.
fn do_binding_declaring_worker<'a>(
    input: &'a TenantRenderInput<'_>,
    worker: &'a WorkerDesired,
    svc: Option<&'a str>,
    declares_here: bool,
    class_name: &str,
) -> &'a str {
    let same_worker = svc.is_none() || svc == Some(worker.worker_id.as_str());
    if same_worker && declares_here {
        return &worker.worker_id;
    }
    if same_worker {
        return traffic_split_origin(input.tenant, &worker.worker_id)
            .filter(|origin| {
                origin
                    .durable_object_classes
                    .iter()
                    .any(|c| c.class_name == class_name)
            })
            .map(|origin| origin.worker_id.as_str())
            .unwrap_or_default();
    }
    svc.unwrap_or_default()
}
