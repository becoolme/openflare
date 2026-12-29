//! Signed snapshot verification (`verify_compute_desired`) and the document, tenant and standalone container validation.

use super::*;

/// Envelope `scope` value for a `compute.desired` snapshot addressed to
/// `cell_id`.
pub fn cell_scope(cell_id: &str) -> String {
    format!("cell:{cell_id}")
}

/// Full fail-closed verification of a `compute.desired` snapshot:
///
/// 1. envelope verification for `kind = "compute.desired"`,
///    `scope = "cell:<cell_id>"` ([`verify`]);
/// 2. typed decode (`deny_unknown_fields`);
/// 3. [`ComputeDesired::validate`] semantic checks;
/// 4. envelope binding — payload `cellId`/`revision` must equal the
///    envelope `scope`/`revision`;
/// 5. revision fence via `guard.accept(...)` — only after 1–4 pass.
pub fn verify_compute_desired(
    raw: &[u8],
    cell_id: &str,
    trusted_keys: &[TrustedKey],
    guard: &mut RevisionGuard,
    now: DateTime<Utc>,
) -> Result<Verified<ComputeDesired>, ComputeDesiredError> {
    let scope = cell_scope(cell_id);
    let verified = verify::<ComputeDesired>(
        raw,
        &ExpectedScope {
            kind: KIND,
            scope: &scope,
        },
        trusted_keys,
        now,
    )?;
    verified.payload.validate()?;
    if verified.payload.cell_id != cell_id || verified.payload.revision != verified.revision {
        return Err(DesiredError::EnvelopeBinding.into());
    }
    guard.accept(verified.revision, &verified.envelope_digest)?;
    Ok(verified)
}

impl ComputeDesired {
    /// Semantic validation beyond typed decode. All bounds fail closed and
    /// every field named in errors is a `'static` identifier — no input
    /// data is embedded in errors.
    pub fn validate(&self) -> Result<(), DesiredError> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(DesiredError::SchemaVersion);
        }
        if self.revision == 0 || self.revision > MAX_SAFE_INTEGER {
            return Err(DesiredError::InvalidRevision);
        }
        if !valid_identifier(&self.cell_id, MAX_IDENTIFIER_LEN) {
            return Err(DesiredError::Identifier("cellId"));
        }
        if self.tenants.len() > MAX_TENANTS {
            return Err(DesiredError::Capacity("tenants"));
        }

        let mut tenant_ids = HashSet::new();
        let mut worker_ids = HashSet::new();
        let mut hostnames = HashSet::new();
        // T37b: CF semantics -- a queue has at most one consumer globally (unique across tenants
        // too: queueId is a platform-wide unique namespace, so two teams' consumer
        // relations pointing at the same queueId must be a config error).
        let mut consumed_queues = HashSet::new();
        // Queue id -> owning tenant, built from producer bindings and consumer
        // targets. A queue id may never appear under two tenants.
        let mut queue_tenant: HashMap<&str, &str> = HashMap::new();
        // Dead-letter targets, checked against `queue_tenant` once every
        // tenant has been seen (the owner may be listed later).
        let mut dead_letters: Vec<(&str, &str)> = Vec::new();
        let mut container_ids = HashSet::new();
        // Inbound TCP: a public port names exactly one worker route on
        // the cell (entry-level problems are the host's skip-and-report).
        let mut tcp_ports = HashSet::new();
        // networkId -> owning tenant. The runner keys an `ofn-<hash>`
        // bridge by networkId alone, so an id reused by another tenant
        // would make it refuse the whole assignment (blocking every
        // tenant's containers on the cell). Reject the snapshot here.
        let mut network_owners: HashMap<&str, &str> = HashMap::new();
        for tenant in &self.tenants {
            if tenant.edge_security.as_ref().is_some_and(|p| !p.valid()) {
                return Err(DesiredError::Identifier("edgeSecurity"));
            }
            if !tenant_ids.insert(&tenant.tenant_id) {
                return Err(DesiredError::Duplicate("tenantId"));
            }
            if !valid_identifier(&tenant.tenant_id, MAX_IDENTIFIER_LEN) {
                return Err(DesiredError::Identifier("tenantId"));
            }
            if tenant.workers.len() > MAX_WORKERS_PER_TENANT {
                return Err(DesiredError::Capacity("workers"));
            }

            let mut tenant_worker_ids = HashSet::new();
            let mut worker_names = HashSet::new();
            for worker in &tenant.workers {
                if !tenant_worker_ids.insert(&worker.worker_id)
                    || !worker_ids.insert(&worker.worker_id)
                {
                    return Err(DesiredError::Duplicate("workerId"));
                }
                if !worker_names.insert(&worker.name) {
                    return Err(DesiredError::Duplicate("workerName"));
                }
                if !valid_identifier(&worker.worker_id, MAX_IDENTIFIER_LEN)
                    || worker
                        .worker_id
                        .starts_with(crate::traffic_split::TRAFFIC_SPLIT_INSTANCE_PREFIX)
                {
                    return Err(DesiredError::Identifier("workerId"));
                }
                if !valid_worker_name(&worker.name) {
                    return Err(DesiredError::WorkerName);
                }
                if worker.placement_generation > MAX_SAFE_INTEGER {
                    return Err(DesiredError::PlacementGeneration);
                }
                worker.active_version.validate()?;
                crate::traffic_split::validate_worker_traffic_split(worker)?;
                worker.validate_bindings()?;
                worker.validate_queue_consumers()?;
                worker.validate_do_classes()?;
                for c in &worker.queue_consumers {
                    if !consumed_queues.insert(&c.queue_id) {
                        return Err(DesiredError::Duplicate("queueConsumers.queueId"));
                    }
                }
                worker.validate_routes(&mut hostnames)?;
                worker.validate_crons()?;
                worker.quotas.validate()?;
                if worker.tcp_routes.len() > MAX_WORKER_TCP_ROUTES {
                    return Err(DesiredError::Capacity("tcpRoutes"));
                }
                for route in &worker.tcp_routes {
                    if !tcp_ports.insert(route.port) {
                        return Err(DesiredError::Duplicate("tcpRoutes.port"));
                    }
                }
            }

            // Queue ownership: a tenant owns every queue it binds as a
            // producer or consumes. A dead-letter target may be any queue of
            // the same team (it need not be bound anywhere), but never one
            // this snapshot attributes to another tenant.
            for worker in &tenant.workers {
                for binding in &worker.bindings {
                    if let BindingDesired::Queue(queue) = binding {
                        let owner =
                            queue_tenant.insert(queue.queue_id.as_str(), tenant.tenant_id.as_str());
                        if owner.is_some_and(|owner| owner != tenant.tenant_id.as_str()) {
                            return Err(DesiredError::QueueScope);
                        }
                    }
                }
                for consumer in &worker.queue_consumers {
                    let owner =
                        queue_tenant.insert(consumer.queue_id.as_str(), tenant.tenant_id.as_str());
                    if owner.is_some_and(|owner| owner != tenant.tenant_id.as_str()) {
                        return Err(DesiredError::QueueScope);
                    }
                    if let Some(dlq) = consumer.dead_letter_queue_id.as_deref() {
                        dead_letters.push((tenant.tenant_id.as_str(), dlq));
                    }
                }
            }

            // Standalone containers: networks, containers, their routes
            // (sharing the snapshot-wide hostname set), and worker
            // network membership.
            let networks = tenant.validate_networks(&mut network_owners)?;
            for worker in &tenant.workers {
                if let Some(network_id) = &worker.network_id {
                    if !valid_identifier(network_id, MAX_IDENTIFIER_LEN) {
                        return Err(DesiredError::Identifier("networkId"));
                    }
                    if !networks.contains(network_id) {
                        return Err(DesiredError::NetworkScope);
                    }
                }
            }
            tenant.validate_standalone_containers(&networks, &mut container_ids, &mut hostnames)?;

            // PREVIEW: preview instances ride in the same worker list (so
            // the renderer/supervisor/provider see a complete tenant), but
            // they may never look like production: no routes (the host
            // derives the preview hostname), no production-side effects,
            // no tenant secrets, and a real production lineage.
            let mut previews_per_worker: std::collections::HashMap<&str, usize> =
                std::collections::HashMap::new();
            for worker in &tenant.workers {
                let Some(preview) = &worker.preview else {
                    continue;
                };
                let target = tenant
                    .workers
                    .iter()
                    .find(|w| w.worker_id == preview.worker_id)
                    .filter(|w| w.worker_id != worker.worker_id && w.preview.is_none());
                if !valid_identifier(&preview.worker_id, MAX_IDENTIFIER_LEN) || target.is_none() {
                    return Err(DesiredError::PreviewTarget);
                }
                if !valid_identifier(&preview.version_id, MAX_IDENTIFIER_LEN)
                    || preview.version_id != worker.active_version.version_id
                {
                    return Err(DesiredError::PreviewVersion);
                }
                if !worker.routes.is_empty() {
                    return Err(DesiredError::PreviewRoutes);
                }
                if !worker.crons.is_empty()
                    || !worker.queue_consumers.is_empty()
                    || !worker.workflows.is_empty()
                    || !worker.tail_consumers.is_empty()
                    || !worker.streaming_tail_consumers.is_empty()
                    || !worker.durable_object_classes.is_empty()
                    || !worker.tcp_routes.is_empty()
                {
                    return Err(DesiredError::PreviewSideEffects);
                }
                // Both variants resolve the tenant secret map: `secret`
                // injects the value directly and `secretsStore` exposes
                // it through the per-worker `SecretsStoreSecret` stub.
                if worker.bindings.iter().any(|b| b.delivers_tenant_secret()) {
                    return Err(DesiredError::PreviewSecretBinding);
                }
                let count = previews_per_worker
                    .entry(preview.worker_id.as_str())
                    .or_default();
                *count += 1;
                if *count > MAX_PREVIEWS_PER_WORKER {
                    return Err(DesiredError::Capacity("previews"));
                }
            }

            // Flagship apps: ids unique per tenant, and every app's
            // serialized flag config must carry a well-formed flag
            // model — a malformed config would surface inside the
            // isolate only at eval time, so the wire proves shape.
            if tenant.flagship_apps.len() > MAX_FLAGSHIP_APPS_PER_TENANT {
                return Err(DesiredError::Capacity("flagshipApps"));
            }
            let mut flagship_app_ids = HashSet::new();
            for app in &tenant.flagship_apps {
                if !valid_identifier(&app.app_id, MAX_IDENTIFIER_LEN) {
                    return Err(DesiredError::Identifier("flagshipApps.appId"));
                }
                if !flagship_app_ids.insert(&app.app_id) {
                    return Err(DesiredError::Duplicate("flagshipApps.appId"));
                }
                validate_flagship_config(&app.config)?;
            }

            // Service bindings may only target workers of the same tenant.
            for worker in &tenant.workers {
                // Flagship bindings resolve to an app owned by the same
                // tenant — cross-tenant or dangling app references fail
                // closed (a binding must never evaluate another
                // tenant's flag set).
                for binding in &worker.bindings {
                    if let BindingDesired::Flagship(f) = binding {
                        if !flagship_app_ids.contains(&f.app_id) {
                            return Err(DesiredError::FlagshipApp);
                        }
                    }
                }
                // Tail consumers: a same-tenant, DIFFERENT worker; unique
                // per producer. Workerd refuses a `tails` designator with
                // no service, so a dangling declaration must never ship.
                // Both lists share one target set: no self-reference, no
                // duplicate, and the same worker cannot be delivered on
                // two channels (tail() + tailStream() would both fire).
                if worker.tail_consumers.len() > MAX_TAIL_CONSUMERS_PER_WORKER
                    || worker.streaming_tail_consumers.len() > MAX_TAIL_CONSUMERS_PER_WORKER
                {
                    return Err(DesiredError::Capacity("tailConsumers"));
                }
                let mut tail_targets = HashSet::new();
                for tail in worker
                    .tail_consumers
                    .iter()
                    .chain(&worker.streaming_tail_consumers)
                {
                    if !valid_identifier(&tail.worker_id, MAX_IDENTIFIER_LEN) {
                        return Err(DesiredError::Identifier("tailConsumers.workerId"));
                    }
                    if tail.worker_id == worker.worker_id
                        || !tenant_worker_ids.contains(&tail.worker_id)
                    {
                        return Err(DesiredError::TailConsumer);
                    }
                    if !tail_targets.insert(&tail.worker_id) {
                        return Err(DesiredError::Duplicate("tailConsumers.workerId"));
                    }
                }
                if let Some(obs) = &worker.observability {
                    if obs.head_sampling_rate_ppm > 1_000_000 {
                        return Err(DesiredError::ObservabilityBounds);
                    }
                    // #478: capture bound is 1..=16384 (hard max);
                    // anything else (including 0) is a config error,
                    // never a silent clamp at this layer.
                    if matches!(obs.request_body_max_bytes, Some(0) | Some(16385..)) {
                        return Err(DesiredError::ObservabilityBounds);
                    }
                }
                for binding in &worker.bindings {
                    if let BindingDesired::Service(service) = binding {
                        if !valid_identifier(&service.worker_id, MAX_IDENTIFIER_LEN)
                            || !tenant_worker_ids.contains(&service.worker_id)
                        {
                            return Err(DesiredError::ServiceTarget);
                        }
                    }
                    if let BindingDesired::ContainerService(cs) = binding {
                        tenant.validate_container_service_target(worker, cs)?;
                    }
                    // P3c-1: DO bindings resolve to a class DECLARED by
                    // the target worker (self unless `serviceWorkerId`
                    // names a same-tenant worker — cross-tenant targets
                    // fail closed; an undeclared class never serves).
                    if let BindingDesired::DurableObject(d) = binding {
                        let target = d.service_worker_id.as_deref().unwrap_or(&worker.worker_id);
                        let declares = tenant.workers.iter().any(|w| {
                            w.worker_id == target
                                && w.durable_object_classes
                                    .iter()
                                    .any(|c| c.class_name == d.class_name)
                        });
                        if !declares {
                            return Err(DesiredError::DoClass);
                        }
                    }
                }
            }
            // W7: workflow `serviceWorkerId` (wrangler `script_name`) —
            // target must be a worker of THIS tenant's spec (the engine
            // service, storage, loopback and ops facade all render
            // under it; a dangling designator fails the config load).
            // (definingWorker, name) is unique across the tenant: two
            // declarations can never share one engine namespace — each
            // row mints an independent uniqueKey, so dedup would make
            // the storage identity depend on which declarer wins (an
            // unstable storage fork). Reject the second declaration.
            {
                let mut wf_targets: HashSet<(&str, &str)> = HashSet::new();
                for worker in &tenant.workers {
                    for wf in &worker.workflows {
                        let target = wf.service_worker_id.as_deref().unwrap_or(&worker.worker_id);
                        if !tenant_worker_ids.iter().any(|id| id.as_str() == target) {
                            return Err(DesiredError::WorkflowTarget);
                        }
                        if !wf_targets.insert((target, wf.name.as_str())) {
                            return Err(DesiredError::Duplicate("workflows.serviceWorkerId+name"));
                        }
                    }
                }
            }
            // T21/F4: reject cyclic service graphs (length ≥ 2). The
            // dispatch happens inside workerd's isolate — of cannot
            // inject a depth header or per-hop timeout there — so the
            // only honest bound is structural: a cyclic graph never
            // ships. Self-loops (length 1) are already rejected at
            // deploy-time admission (`assertServiceTarget`), so they
            // remain legal at this layer (back-compat boundary).
            {
                let mut edges: std::collections::BTreeMap<&str, Vec<&str>> =
                    std::collections::BTreeMap::new();
                for worker in &tenant.workers {
                    for binding in &worker.bindings {
                        if let BindingDesired::Service(service) = binding {
                            edges
                                .entry(worker.worker_id.as_str())
                                .or_default()
                                .push(service.worker_id.as_str());
                        }
                    }
                }
                // DFS three-color cycle walk; edges to non-tenant ids
                // already failed above, so every target resolves here.
                let mut color: std::collections::BTreeMap<&str, u8> =
                    std::collections::BTreeMap::new();
                fn visit<'a>(
                    node: &'a str,
                    edges: &std::collections::BTreeMap<&'a str, Vec<&'a str>>,
                    color: &mut std::collections::BTreeMap<&'a str, u8>,
                ) -> bool {
                    match color.get(node).copied().unwrap_or(0) {
                        1 => return true,  // gray — back edge = cycle
                        2 => return false, // black — already proven acyclic
                        _ => {}
                    }
                    color.insert(node, 1);
                    if let Some(targets) = edges.get(node) {
                        for &next in targets {
                            if next != node && visit(next, edges, color) {
                                return true;
                            }
                        }
                    }
                    color.insert(node, 2);
                    false
                }
                for worker in &tenant.workers {
                    if visit(worker.worker_id.as_str(), &edges, &mut color) {
                        return Err(DesiredError::ServiceCycle);
                    }
                }
            }
        }
        // RV-R53: deletion tombstones — bounded, typed, scoped. A
        // malformed entry invalidates the whole document (a silently
        // dropped tombstone could either lose deletion intent or —
        // worse — a widened scope destroy unrelated data).
        if self.deletions.len() > MAX_DELETIONS {
            return Err(DesiredError::Capacity("deletions"));
        }
        let mut seen_deletions = HashSet::new();
        for d in &self.deletions {
            if !valid_identifier(&d.tenant_id, MAX_IDENTIFIER_LEN) {
                return Err(DesiredError::Identifier("deletions.tenantId"));
            }
            if let Some(w) = &d.worker_id {
                if !valid_identifier(w, MAX_IDENTIFIER_LEN) {
                    return Err(DesiredError::Identifier("deletions.workerId"));
                }
            }
            if let Some(k) = &d.class_key {
                if !is_lower_hex(k, 64) {
                    return Err(DesiredError::Digest("deletions.classKey"));
                }
                if d.worker_id.is_none() {
                    return Err(DesiredError::DeletionScope);
                }
            }
            if d.revision == 0 || d.revision > MAX_SAFE_INTEGER {
                return Err(DesiredError::InvalidRevision);
            }
            if !seen_deletions.insert((&d.tenant_id, &d.worker_id, &d.class_key)) {
                return Err(DesiredError::Duplicate("deletions"));
            }
        }
        if self.container_deletions.len() > MAX_CONTAINER_DELETIONS {
            return Err(DesiredError::Capacity("containerDeletions"));
        }
        let mut seen_container_deletions = HashSet::new();
        for d in &self.container_deletions {
            if !valid_identifier(&d.tenant_id, MAX_IDENTIFIER_LEN) {
                return Err(DesiredError::Identifier("containerDeletions.tenantId"));
            }
            if !valid_identifier(&d.container_id, MAX_IDENTIFIER_LEN) {
                return Err(DesiredError::Identifier("containerDeletions.containerId"));
            }
            if let Some(v) = &d.volume_id {
                if !valid_identifier(v, MAX_IDENTIFIER_LEN) {
                    return Err(DesiredError::Identifier("containerDeletions.volumeId"));
                }
            }
            if d.revision == 0 || d.revision > MAX_SAFE_INTEGER {
                return Err(DesiredError::InvalidRevision);
            }
            if !seen_container_deletions.insert((&d.tenant_id, &d.container_id, &d.volume_id)) {
                return Err(DesiredError::Duplicate("containerDeletions"));
            }
        }
        // Dead-letter targets: reject one bound or consumed by another tenant,
        // and one that two tenants both dead-letter into.
        let mut dead_letter_tenant: HashMap<&str, &str> = HashMap::new();
        for (tenant, dlq) in dead_letters {
            if queue_tenant.get(dlq).is_some_and(|owner| *owner != tenant) {
                return Err(DesiredError::QueueDeadLetterScope);
            }
            if dead_letter_tenant
                .insert(dlq, tenant)
                .is_some_and(|owner| owner != tenant)
            {
                return Err(DesiredError::QueueDeadLetterScope);
            }
        }
        Ok(())
    }
}

impl TenantDesired {
    /// Network ids well-formed and unique within this tenant and across
    /// the whole snapshot; returns the declared set.
    fn validate_networks<'a>(
        &'a self,
        network_owners: &mut HashMap<&'a str, &'a str>,
    ) -> Result<HashSet<&'a String>, DesiredError> {
        if self.networks.len() > MAX_NETWORKS_PER_TENANT {
            return Err(DesiredError::Capacity("networks"));
        }
        let mut ids = HashSet::new();
        for network in &self.networks {
            if !valid_identifier(&network.network_id, MAX_IDENTIFIER_LEN) {
                return Err(DesiredError::Identifier("networks.networkId"));
            }
            if !ids.insert(&network.network_id) {
                return Err(DesiredError::Duplicate("networks.networkId"));
            }
            if network_owners
                .insert(network.network_id.as_str(), self.tenant_id.as_str())
                .is_some_and(|owner| owner != self.tenant_id.as_str())
            {
                return Err(DesiredError::Duplicate("networks.networkId"));
            }
        }
        Ok(ids)
    }

    fn validate_standalone_containers<'a>(
        &'a self,
        networks: &HashSet<&String>,
        container_ids: &mut HashSet<&'a String>,
        hostnames: &mut HashSet<&'a String>,
    ) -> Result<(), DesiredError> {
        if self.standalone_containers.len() > MAX_STANDALONE_CONTAINERS_PER_TENANT {
            return Err(DesiredError::Capacity("standaloneContainers"));
        }
        let mut names_per_network = HashSet::new();
        for c in &self.standalone_containers {
            if !valid_identifier(&c.container_id, MAX_IDENTIFIER_LEN) {
                return Err(DesiredError::Identifier("standaloneContainers.containerId"));
            }
            if !container_ids.insert(&c.container_id) {
                return Err(DesiredError::Duplicate("standaloneContainers.containerId"));
            }
            if !valid_dns_label(&c.name) {
                return Err(DesiredError::StandaloneContainer("name"));
            }
            if !valid_identifier(&c.network_id, MAX_IDENTIFIER_LEN) {
                return Err(DesiredError::Identifier("standaloneContainers.networkId"));
            }
            if !networks.contains(&c.network_id) {
                return Err(DesiredError::NetworkScope);
            }
            if !names_per_network.insert((&c.network_id, &c.name)) {
                return Err(DesiredError::Duplicate("standaloneContainers.name"));
            }
            if !valid_identifier(&c.deployment_id, MAX_IDENTIFIER_LEN) {
                return Err(DesiredError::Identifier(
                    "standaloneContainers.deploymentId",
                ));
            }
            if !valid_container_image_reference(&c.image) {
                return Err(DesiredError::StandaloneContainer("image"));
            }
            if let Some(credential_ref) = &c.image_credential_ref {
                if !valid_identifier(credential_ref, MAX_IDENTIFIER_LEN) {
                    return Err(DesiredError::Identifier(
                        "standaloneContainers.imageCredentialRef",
                    ));
                }
            }
            let argv_len =
                c.command.as_ref().map_or(0, Vec::len) + c.args.as_ref().map_or(0, Vec::len);
            if argv_len > MAX_STANDALONE_ARGV {
                return Err(DesiredError::Capacity("standaloneContainers.argv"));
            }
            if c.command.as_ref().is_some_and(Vec::is_empty) {
                return Err(DesiredError::StandaloneContainer("command"));
            }
            for arg in c.command.iter().chain(c.args.iter()).flatten() {
                if arg.len() > MAX_STANDALONE_ARG_BYTES || arg.contains('\0') {
                    return Err(DesiredError::StandaloneContainer("argv"));
                }
            }
            c.validate_env()?;
            // Ports.
            if c.ports.is_empty() || c.ports.len() > MAX_STANDALONE_PORTS {
                return Err(DesiredError::Capacity("standaloneContainers.ports"));
            }
            let mut port_names = HashSet::new();
            let mut port_numbers = HashSet::new();
            for port in &c.ports {
                if !valid_dns_label(&port.name) {
                    return Err(DesiredError::Identifier("standaloneContainers.ports.name"));
                }
                if !port_names.insert(&port.name) {
                    return Err(DesiredError::Duplicate("standaloneContainers.ports.name"));
                }
                if port.container_port == 0 {
                    return Err(DesiredError::StandaloneContainer("ports.containerPort"));
                }
                if !port_numbers.insert(port.container_port) {
                    return Err(DesiredError::Duplicate(
                        "standaloneContainers.ports.containerPort",
                    ));
                }
            }
            // Routes share the snapshot-wide hostname domain with workers.
            if c.routes.len() > MAX_STANDALONE_ROUTES {
                return Err(DesiredError::Capacity("standaloneContainers.routes"));
            }
            for route in &c.routes {
                if !valid_hostname(&route.hostname) {
                    return Err(DesiredError::Hostname(
                        "standaloneContainers.routes.hostname",
                    ));
                }
                if !hostnames.insert(&route.hostname) {
                    return Err(DesiredError::Duplicate("hostname"));
                }
                if !c
                    .ports
                    .iter()
                    .any(|p| p.name == route.port_name && p.protocol == ContainerPortProtocol::Http)
                {
                    return Err(DesiredError::StandaloneContainer("routes.portName"));
                }
            }
            // Public TCP: only the structural part is a payload error (an
            // unknown port, a collection bound); entry-level problems are
            // the runtime's skip-and-report (`entry_error`).
            if c.public_tcp.len() > MAX_STANDALONE_PUBLIC_TCP {
                return Err(DesiredError::Capacity("standaloneContainers.publicTcp"));
            }
            for exposure in &c.public_tcp {
                if !port_names.contains(&exposure.port_name) {
                    return Err(DesiredError::StandaloneContainer("publicTcp.portName"));
                }
            }
            if !c.instance.valid() {
                return Err(DesiredError::StandaloneContainer("instance"));
            }
            if !(1..=MAX_STANDALONE_REPLICAS).contains(&c.replicas) {
                return Err(DesiredError::StandaloneContainer("replicas"));
            }
            if let Some(hc) = &c.health_check {
                if !port_names.contains(&hc.port_name) {
                    return Err(DesiredError::StandaloneContainer("healthCheck.portName"));
                }
                if hc.kind == HealthCheckKind::Http
                    && !c.ports.iter().any(|p| {
                        p.name == hc.port_name && p.protocol == ContainerPortProtocol::Http
                    })
                {
                    return Err(DesiredError::StandaloneContainer("healthCheck.portName"));
                }
                match (hc.kind, &hc.path) {
                    (HealthCheckKind::Http, Some(path)) if valid_http_probe_path(path) => {}
                    (HealthCheckKind::Tcp, None) => {}
                    _ => return Err(DesiredError::StandaloneContainer("healthCheck.path")),
                }
                if !(1..=300).contains(&hc.interval_secs)
                    || !(1..=60).contains(&hc.timeout_secs)
                    || hc.timeout_secs > hc.interval_secs
                    || !(1..=10).contains(&hc.retries)
                    || hc.start_period_secs > 600
                {
                    return Err(DesiredError::StandaloneContainer("healthCheck.timing"));
                }
            }
            if c.volumes.len() > MAX_STANDALONE_VOLUMES {
                return Err(DesiredError::Capacity("standaloneContainers.volumes"));
            }
            if !c.volumes.is_empty() && c.replicas != 1 {
                return Err(DesiredError::StandaloneContainer("replicas"));
            }
            let mut volume_ids = HashSet::new();
            let mut mount_paths = HashSet::new();
            for v in &c.volumes {
                if !valid_identifier(&v.volume_id, MAX_IDENTIFIER_LEN) {
                    return Err(DesiredError::Identifier(
                        "standaloneContainers.volumes.volumeId",
                    ));
                }
                if !volume_ids.insert(&v.volume_id) {
                    return Err(DesiredError::Duplicate(
                        "standaloneContainers.volumes.volumeId",
                    ));
                }
                if !valid_container_mount_path(&v.mount_path) {
                    return Err(DesiredError::StandaloneContainer("volumes.mountPath"));
                }
                if !mount_paths.insert(&v.mount_path) {
                    return Err(DesiredError::Duplicate(
                        "standaloneContainers.volumes.mountPath",
                    ));
                }
            }
        }
        Ok(())
    }

    /// `containerService` target: worker on a network, container of the
    /// same tenant on the SAME network, port declared and http.
    fn validate_container_service_target(
        &self,
        worker: &WorkerDesired,
        binding: &ContainerServiceBinding,
    ) -> Result<(), DesiredError> {
        let Some(network_id) = &worker.network_id else {
            return Err(DesiredError::ContainerServiceTarget);
        };
        let container = self
            .standalone_containers
            .iter()
            .find(|c| c.container_id == binding.container_id)
            .filter(|c| &c.network_id == network_id)
            .ok_or(DesiredError::ContainerServiceTarget)?;
        let port_ok = match &binding.port_name {
            Some(name) => container
                .ports
                .iter()
                .any(|p| &p.name == name && p.protocol == ContainerPortProtocol::Http),
            None => container
                .ports
                .iter()
                .any(|p| p.protocol == ContainerPortProtocol::Http),
        };
        if !port_ok {
            return Err(DesiredError::ContainerServiceTarget);
        }
        Ok(())
    }
}

impl StandaloneContainerDesired {
    fn validate_env(&self) -> Result<(), DesiredError> {
        if self.env.len() > MAX_STANDALONE_ENV {
            return Err(DesiredError::Capacity("standaloneContainers.env"));
        }
        let mut names = HashSet::new();
        for e in &self.env {
            if !valid_env_name(&e.name) {
                return Err(DesiredError::StandaloneContainer("env.name"));
            }
            if !names.insert(&e.name) {
                return Err(DesiredError::Duplicate("standaloneContainers.env.name"));
            }
            match (&e.value, &e.secret_ref) {
                (Some(value), None) => {
                    if e.as_file {
                        return Err(DesiredError::StandaloneContainer("env.asFile"));
                    }
                    if value.len() > MAX_STANDALONE_ENV_VALUE_BYTES || value.contains('\0') {
                        return Err(DesiredError::StandaloneContainer("env.value"));
                    }
                }
                (None, Some(secret_ref)) => {
                    if !valid_identifier(secret_ref, MAX_REF_LEN) {
                        return Err(DesiredError::Identifier(
                            "standaloneContainers.env.secretRef",
                        ));
                    }
                }
                _ => return Err(DesiredError::StandaloneContainer("env")),
            }
        }
        Ok(())
    }

    /// The port a `containerService` binding / route resolves to:
    /// the named port, or the first http port when unnamed.
    pub fn resolve_port(&self, port_name: Option<&str>) -> Option<&ContainerPortDesired> {
        match port_name {
            Some(name) => self.ports.iter().find(|p| p.name == name),
            None => self
                .ports
                .iter()
                .find(|p| p.protocol == ContainerPortProtocol::Http),
        }
    }
}

/// Lowercase RFC 1123 DNS label: `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`.
pub fn valid_dns_label(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !value.starts_with('-')
        && !value.ends_with('-')
}

/// POSIX environment variable name `[A-Za-z_][A-Za-z0-9_]*`, <= 128.
pub(super) fn valid_env_name(value: &str) -> bool {
    let mut bytes = value.bytes();
    matches!(bytes.next(), Some(b) if b.is_ascii_alphabetic() || b == b'_')
        && value.len() <= MAX_IDENTIFIER_LEN
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// HTTP probe path: starts with `/`, printable ASCII, bounded.
pub(super) fn valid_http_probe_path(value: &str) -> bool {
    value.starts_with('/')
        && value.len() <= MAX_STANDALONE_PATH_BYTES
        && value.bytes().all(|b| (0x21..0x7f).contains(&b))
}

/// Container mount path: absolute, normalized (no empty, `.` or `..`
/// segments, no trailing slash), not `/`, and not under a kernel or
/// platform-owned tree.
pub fn valid_container_mount_path(value: &str) -> bool {
    if !value.starts_with('/') || value == "/" || value.len() > MAX_STANDALONE_PATH_BYTES {
        return false;
    }
    let rest = &value[1..];
    if rest
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return false;
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'.' | b'@' | b'+'))
    {
        return false;
    }
    const FORBIDDEN: [&str; 4] = ["/proc", "/sys", "/dev", "/run/secrets"];
    !FORBIDDEN
        .iter()
        .any(|root| value == *root || value.starts_with(&format!("{root}/")))
}
