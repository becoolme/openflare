//! Tenant and runtime parameter validation, and the identifier, service name, entrypoint, binding name and path whitelists.

use super::*;

/// Re-check the tenant fragment's fields that render depends on
/// (identifiers, digests, worker/binding names, compat fields, service
/// targets). `compute.desired::validate` is the authoritative gate; this
/// is defense in depth for callers that hold an already-decoded value.
pub(super) fn validate_tenant(tenant: &TenantDesired) -> Result<(), ConfigError> {
    if !valid_identifier(&tenant.tenant_id, MAX_IDENTIFIER_LEN) {
        return Err(ConfigError::Identifier("tenantId"));
    }
    let mut worker_ids = HashSet::new();
    for worker in &tenant.workers {
        if !valid_identifier(&worker.worker_id, MAX_IDENTIFIER_LEN)
            || !worker_ids.insert(worker.worker_id.as_str())
        {
            return Err(ConfigError::Identifier("workerId"));
        }
        validate_traffic_split_for_render(worker)?;
        let version = &worker.active_version;
        if !is_lower_hex(&version.artifact_digest) {
            return Err(ConfigError::Digest("artifactDigest"));
        }
        if !valid_compat_date(&version.compatibility_date)
            || version.compatibility_flags.len() > MAX_COMPAT_FLAGS
            || version
                .compatibility_flags
                .iter()
                .any(|f| !valid_compat_flag(f))
        {
            return Err(ConfigError::Identifier("compatibility"));
        }
        // T37b-r2: tenant flags must be KNOWN STABLE — experimental
        // (`service_binding_extra_handlers`, `experimental`, …) or
        // unknown names are rejected at emit depth too (control-plane
        // zod is the first gate). Consumer generations run workerd with
        // `--experimental`, so a slipped flag would silently APPLY to
        // tenant code otherwise. System/facade workers are exempt —
        // the platform emits them itself.
        if version
            .compatibility_flags
            .iter()
            .any(|f| !crate::compat_flags::is_tenant_allowed_compat_flag(f))
        {
            return Err(ConfigError::CompatFlag(
                if version
                    .compatibility_flags
                    .iter()
                    .any(|f| crate::compat_flags::is_experimental_compat_flag(f))
                {
                    "compatFlag.experimental"
                } else {
                    "compatFlag.unknown"
                },
            ));
        }
        if !valid_identifier(&version.version_id, MAX_IDENTIFIER_LEN) {
            return Err(ConfigError::Identifier("versionId"));
        }
        // Per-worker quotas: bounds are re-checked at emit depth
        // (compute.desired validation is the first gate). All four
        // dimensions are enforceable on the pinned fork.
        let quotas = &worker.quotas;
        if !(snapshot_protocol::compute_desired::MIN_CPU_MS
            ..=snapshot_protocol::compute_desired::MAX_CPU_MS)
            .contains(&quotas.cpu_ms)
        {
            return Err(ConfigError::Quotas("cpuMs"));
        }
        if !(snapshot_protocol::compute_desired::MIN_MEMORY_MB
            ..=snapshot_protocol::compute_desired::MAX_MEMORY_MB)
            .contains(&quotas.memory_mb)
        {
            return Err(ConfigError::Quotas("memoryMb"));
        }
        if quotas.subrequests > snapshot_protocol::compute_desired::MAX_SUBREQUESTS {
            return Err(ConfigError::Quotas("subrequests"));
        }
        if quotas.outbound_connections
            > snapshot_protocol::compute_desired::MAX_OUTBOUND_CONNECTIONS
        {
            return Err(ConfigError::Quotas("outboundConnections"));
        }
        let mut names = HashSet::new();
        for binding in &worker.bindings {
            // PREVIEW: tenant secrets are not version-scoped, so a
            // preview instance must never resolve one — re-checked at
            // render depth (defense in depth behind compute.desired
            // validation and of-local preview admission). Both the
            // direct `secret` binding and the `secretsStore` stub
            // deliver the tenant secret value.
            if worker.preview.is_some() && binding.delivers_tenant_secret() {
                return Err(ConfigError::Identifier("previewSecretBinding"));
            }
            if !valid_binding_name(binding.name()) || !names.insert(binding.name()) {
                return Err(ConfigError::Identifier("bindingName"));
            }
            // AE: `dataset` becomes an `--external-addr` service token
            // AND a spool/parquet path segment — the `[A-Za-z0-9_]`
            // bound must hold at emit depth too (defense-in-depth
            // behind compute.desired validation).
            if let BindingDesired::AnalyticsEngine(ae) = binding {
                if ae.dataset.is_empty()
                    || ae.dataset.len() > 256
                    || !ae
                        .dataset
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    return Err(ConfigError::Identifier("bindings.dataset"));
                }
            }
        }
        // P3c-1: DO class declarations — format + uniqueness at emit
        // depth (defense-in-depth behind compute.desired validation).
        // A storage-owning worker's id also becomes a DIRECTORY
        // segment (`<doStorageDir>/<workerId>`): a pure-dot id
        // (`"."`, `".."`, or a `:`-carrying name that encodes oddly on
        // some filesystems) must never reach the join — fail closed.
        // Issue #551: storage ownership is not only "declares DO
        // classes" — a workflow's DEFINING worker (`service_worker_id`,
        // else the declarer) owns the Engine's storage dir and disk
        // service while declaring nothing itself, so the check must
        // cover workflow-defining workers too, or a `.`/`..` defining
        // worker slips past validate_tenant into the emitted disk path
        // and of-host's prepare/chown step.
        let is_workflow_defining = tenant.workers.iter().any(|w| {
            w.workflows
                .iter()
                .any(|wf| wf_defining_id(w, wf) == worker.worker_id)
        });
        if (!worker.durable_object_classes.is_empty() || is_workflow_defining)
            && (worker.worker_id.bytes().all(|b| b == b'.')
                || worker.worker_id.contains('/')
                || worker.worker_id.contains('\0'))
        {
            return Err(ConfigError::Identifier("workerId.doPath"));
        }
        let mut class_names = HashSet::new();
        for class in &worker.durable_object_classes {
            if !valid_binding_name(&class.class_name)
                || !class_names.insert(class.class_name.as_str())
            {
                return Err(ConfigError::Identifier("durableObjectClasses"));
            }
            if !is_lower_hex(&class.unique_key) {
                return Err(ConfigError::Digest("durableObjectClasses.uniqueKey"));
            }
        }
    }
    // M2.2: container declarations bind only SQLite DO classes declared by
    // the SAME worker. The wire carries immutable digest references only;
    // privileges are not representable at all, so there is no tenant-controlled
    // capability/device/security-opt surface to validate here.
    for worker in &tenant.workers {
        if worker.containers.len() > snapshot_protocol::compute_desired::MAX_CONTAINERS_PER_WORKER {
            return Err(ConfigError::Capacity("containers"));
        }
        let mut container_classes = HashSet::new();
        for container in &worker.containers {
            if !valid_binding_name(&container.class_name)
                || !container_classes.insert(container.class_name.as_str())
            {
                return Err(ConfigError::Identifier("containers.className"));
            }
            let class = worker
                .durable_object_classes
                .iter()
                .find(|class| class.class_name == container.class_name)
                .ok_or(ConfigError::ServiceReference("containers"))?;
            if !class.enable_sql {
                return Err(ConfigError::Identifier("containers.className"));
            }
            match container.scheduling_policy {
                snapshot_protocol::compute_desired::ContainerSchedulingPolicy::Default => {
                    let image = container
                        .image_name
                        .as_deref()
                        .ok_or(ConfigError::Identifier("containers.imageName"))?;
                    if !crate::containers::valid_digest_image_reference(image)
                        || !container.named_images.is_empty()
                    {
                        return Err(ConfigError::Identifier("containers.imageName"));
                    }
                    if container.max_instances.is_some_and(|max| max > 1024) {
                        return Err(ConfigError::Identifier("containers.maxInstances"));
                    }
                }
                snapshot_protocol::compute_desired::ContainerSchedulingPolicy::DurableObject => {
                    if container.image_name.is_some() || container.max_instances.is_some() {
                        return Err(ConfigError::Identifier("containers.maxInstances"));
                    }
                    if container.named_images.len()
                        > snapshot_protocol::compute_desired::MAX_CONTAINER_NAMED_IMAGES
                    {
                        return Err(ConfigError::Identifier("containers.namedImages"));
                    }
                    let mut names = HashSet::new();
                    for image in &container.named_images {
                        if image.name.is_empty()
                            || image.name.len() > 128
                            || image.name.bytes().any(|b| b < 0x20 || b == 0x7f)
                            || !names.insert(image.name.as_str())
                            || !crate::containers::valid_digest_image_reference(&image.image)
                        {
                            return Err(ConfigError::Identifier("containers.namedImages"));
                        }
                    }
                }
            }
        }
    }
    // P3c-1: DO binding resolution — every `durableObject` binding's
    // (className, serviceWorkerId) must resolve to a class DECLARED by
    // a worker in THIS tenant; anything else binds nothing and fails
    // closed (mirrors the snapshot-layer check, one depth lower).
    for worker in &tenant.workers {
        for binding in &worker.bindings {
            if let BindingDesired::DurableObject(d) = binding {
                if !valid_binding_name(&d.class_name) {
                    return Err(ConfigError::Identifier("bindings.className"));
                }
                let target = d.service_worker_id.as_deref().unwrap_or(&worker.worker_id);
                let origin_id = traffic_split_origin(tenant, &worker.worker_id)
                    .map(|origin| origin.worker_id.as_str());
                let declares = tenant.workers.iter().any(|w| {
                    (w.worker_id == target
                        || (d.service_worker_id.is_none()
                            && origin_id.is_some_and(|id| w.worker_id == id)))
                        && w.durable_object_classes
                            .iter()
                            .any(|c| c.class_name == d.class_name)
                });
                if !declares {
                    return Err(ConfigError::ServiceReference("durableObject"));
                }
            }
        }
    }
    // Tail consumers (`tail_consumers`): same-tenant, different worker,
    // unique per producer. workerd rejects a `tails` designator that
    // names no service, so any dangling/self entry fails the render
    // before a config is written (the snapshot layer already rejects it;
    // this is the last trusted boundary).
    for worker in &tenant.workers {
        if worker.tail_consumers.len()
            > snapshot_protocol::compute_desired::MAX_TAIL_CONSUMERS_PER_WORKER
        {
            return Err(ConfigError::Capacity("tailConsumers"));
        }
        let mut targets = HashSet::new();
        for tail in &worker.tail_consumers {
            if !valid_identifier(&tail.worker_id, MAX_IDENTIFIER_LEN)
                || tail.worker_id == worker.worker_id
                || !worker_ids.contains(tail.worker_id.as_str())
            {
                return Err(ConfigError::ServiceReference("tailConsumers"));
            }
            if !targets.insert(tail.worker_id.as_str()) {
                return Err(ConfigError::Identifier("tailConsumers"));
            }
        }
    }
    Ok(())
}

/// Validate runtime parameters.
pub(super) fn validate_params(params: &RuntimeParams) -> Result<(), ConfigError> {
    // Policy validity is render-blocking: an invalid policy must not
    // produce a config that leaves the egress worker silently open.
    params.egress_policy.validate()?;
    if params.log_tail.enabled() && params.log_tail.pepper.is_empty() {
        return Err(ConfigError::Identifier("logTailPepper"));
    }
    for (field, path) in [
        ("socketDir", &params.socket_dir),
        ("bindingBackendSocket", &params.binding_backend_socket),
    ] {
        if !valid_path(path) {
            return Err(ConfigError::Identifier(field));
        }
    }
    // P3c-1: an empty `doStorageDir` means "no DO storage configured";
    // a non-empty one must be a traversal-free absolute path (the
    // per-tenant root of-host pre-creates).
    if !params.do_storage_dir.is_empty()
        && (!params.do_storage_dir.starts_with('/') || !valid_path(&params.do_storage_dir))
    {
        return Err(ConfigError::Identifier("doStorageDir"));
    }
    // Container runtime params are all-or-nothing when present. The socket
    // is a raw absolute unix path; workerd receives the `unix:` prefix only
    // in rendered config text. Sidecar images are digest-pinned just like
    // tenant runtime images.
    let container_parts = [
        params.container_agent_socket.is_empty(),
        params.container_egress_interceptor_image.is_empty(),
        params.container_session_id.is_empty(),
    ];
    if container_parts.iter().any(|empty| *empty) && container_parts.iter().any(|empty| !*empty) {
        return Err(ConfigError::Identifier("containerRuntime"));
    }
    if !params.container_agent_socket.is_empty() {
        if !params.container_agent_socket.starts_with('/')
            || params.container_agent_socket.starts_with("unix:")
            || !valid_path(&params.container_agent_socket)
        {
            return Err(ConfigError::Identifier("containerAgentSocket"));
        }
        if !crate::containers::valid_digest_image_reference(
            &params.container_egress_interceptor_image,
        ) {
            return Err(ConfigError::Identifier("containerEgressInterceptorImage"));
        }
        if !crate::containers::valid_session_id(&params.container_session_id) {
            return Err(ConfigError::Identifier("containerSessionId"));
        }
    }
    for (field, endpoint) in [
        ("egress", &params.egress),
        ("denyOutbound", &params.deny_outbound),
        ("facades.kv", &params.facades.kv),
        ("facades.r2", &params.facades.r2),
        ("facades.assets", &params.facades.assets),
        ("facades.pg", &params.facades.pg),
        ("facades.vectorize", &params.facades.vectorize),
        ("facades.ai", &params.facades.ai),
        ("facades.mtls", &params.facades.mtls),
    ] {
        if !valid_service_name(&endpoint.service) {
            return Err(ConfigError::Identifier(field));
        }
        if !valid_entrypoint(&endpoint.entrypoint) {
            return Err(ConfigError::Identifier(field));
        }
    }
    let mut names = BTreeSet::new();
    for system in &params.system_workers {
        if !valid_service_name(&system.service_name) || !names.insert(&system.service_name) {
            return Err(ConfigError::Identifier("systemWorkers.serviceName"));
        }
        if system.modules.is_empty() {
            return Err(ConfigError::Identifier("systemWorkers.modules"));
        }
        if !valid_module_name(&system.main_module)
            || !system.modules.iter().any(|m| m.name == system.main_module)
        {
            return Err(ConfigError::Identifier("systemWorkers.mainModule"));
        }
        for module in &system.modules {
            if !valid_module_name(&module.name) {
                return Err(ConfigError::Identifier("systemWorkers.moduleName"));
            }
            if !is_lower_hex(&module.digest) {
                return Err(ConfigError::Digest("systemWorkers.digest"));
            }
        }
    }
    if !valid_compat_date(&params.system_compat_date)
        || params.system_compat_flags.len() > MAX_COMPAT_FLAGS
        || params
            .system_compat_flags
            .iter()
            .any(|f| !valid_compat_flag(f))
    {
        return Err(ConfigError::Identifier("systemCompatibility"));
    }
    // MIG-14: `connect_pass_through` on the egress worker would bypass
    // `EgressProxy.connect()` entirely — workerd forwards the CONNECT
    // to the worker's own `globalOutbound` (`outbound-network`), i.e.
    // public TCP with no port/name policy. It must never be renderable.
    if params
        .system_compat_flags
        .iter()
        .any(|f| f == "connect_pass_through")
    {
        return Err(ConfigError::Identifier("systemCompatibility"));
    }
    for (tenant_id, map) in &params.vars {
        if !valid_identifier(tenant_id, MAX_IDENTIFIER_LEN * 2) || map.len() > 4096 {
            return Err(ConfigError::Identifier("vars"));
        }
        for (key, value) in map {
            if !valid_identifier(key, MAX_IDENTIFIER_LEN * 2) {
                return Err(ConfigError::Identifier("vars"));
            }
            if value.len() > MAX_VALUE_LEN {
                return Err(ConfigError::Capacity("vars"));
            }
        }
    }
    for (tenant_id, map) in &params.secrets {
        if !valid_identifier(tenant_id, MAX_IDENTIFIER_LEN * 2) || map.len() > 4096 {
            return Err(ConfigError::Identifier("secrets"));
        }
        for (key, value) in map {
            if !valid_identifier(key, MAX_IDENTIFIER_LEN * 2) {
                return Err(ConfigError::Identifier("secrets"));
            }
            if value.expose().len() > MAX_VALUE_LEN {
                return Err(ConfigError::Capacity("secrets"));
            }
        }
    }
    Ok(())
}

/// `[A-Za-z0-9_.:-]` identifier — same charset as `compute_desired`.
pub(super) fn valid_identifier(value: &str, max_len: usize) -> bool {
    !value.is_empty()
        // `.` and `..` pass the charset check but are path components,
        // not identifiers: a worker id is joined under the tenant DO
        // dir (`<doStorageDir>/<workerId>`), where `..` escapes it.
        // Mirrors `compute_desired::valid_identifier` (issue #551).
        && value != "."
        && value != ".."
        && value.len() <= max_len
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
}

/// capnp service names for platform-defined services.
pub(crate) fn valid_service_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_SERVICE_NAME_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Exported entrypoint class names (JS identifier).
pub(crate) fn valid_entrypoint(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_ENTRYPOINT_LEN
        && (value
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_' || b == b'$'))
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
}

/// Binding names — same rule as `compute_desired::valid_binding_name`.
pub(crate) fn valid_binding_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && (value
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_' || b == b'$'))
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
}

/// Filesystem path parameter: `[A-Za-z0-9._/-]` only, bounded, absolute or
/// relative, no empty, `.` or `..` segments and no trailing `/`. This is
/// deliberately stricter than POSIX: socket/dir paths are host-controlled
/// config, so anything outside the whitelist fails closed.
pub(super) fn valid_path(value: &str) -> bool {
    let body = value.strip_prefix('/').unwrap_or(value);
    value.len() <= MAX_PATH_LEN
        && !body.is_empty()
        && !value.ends_with('/')
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-'))
        && body
            .split('/')
            .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

pub(crate) fn is_lower_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
