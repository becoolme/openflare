//! Version, worker, binding and quota validation.

use super::*;

impl VersionDesired {
    pub(super) fn validate(&self) -> Result<(), DesiredError> {
        if !valid_identifier(&self.version_id, MAX_IDENTIFIER_LEN) {
            return Err(DesiredError::Identifier("activeVersion.versionId"));
        }
        if !is_lower_hex(&self.artifact_digest, 64) {
            return Err(DesiredError::Digest("activeVersion.artifactDigest"));
        }
        if !valid_compat_date(&self.compatibility_date) {
            return Err(DesiredError::CompatibilityDate);
        }
        if self.compatibility_flags.len() > MAX_COMPAT_FLAGS {
            return Err(DesiredError::Capacity("compatibilityFlags"));
        }
        if self
            .compatibility_flags
            .iter()
            .any(|flag| !valid_compat_flag(flag))
        {
            return Err(DesiredError::CompatibilityFlag);
        }
        // Version-metadata surface — free-form strings bounded like
        // other references (tag is a user label; createdAt is ISO).
        if self.tag.len() > MAX_IDENTIFIER_LEN {
            return Err(DesiredError::Identifier("activeVersion.tag"));
        }
        if self.created_at.len() > MAX_IDENTIFIER_LEN {
            return Err(DesiredError::Identifier("activeVersion.createdAt"));
        }
        Ok(())
    }
}

impl WorkerDesired {
    pub(super) fn validate_bindings(&self) -> Result<(), DesiredError> {
        if self.bindings.len() > MAX_BINDINGS_PER_WORKER {
            return Err(DesiredError::Capacity("bindings"));
        }
        if self
            .bindings
            .iter()
            .filter(|b| matches!(b, BindingDesired::Ratelimit(_)))
            .count()
            > MAX_RATELIMIT_BINDINGS_PER_WORKER
        {
            return Err(DesiredError::Capacity("ratelimitBindings"));
        }
        let mut names = HashSet::new();
        for binding in &self.bindings {
            if !names.insert(binding.name()) {
                return Err(DesiredError::Duplicate("bindingName"));
            }
            if !valid_binding_name(binding.name()) {
                return Err(DesiredError::BindingName);
            }
            match binding {
                BindingDesired::Var(var) => {
                    if !valid_identifier(&var.var_ref, MAX_REF_LEN) {
                        return Err(DesiredError::Identifier("bindings.varRef"));
                    }
                }
                BindingDesired::Json(json) => {
                    if json.value.len() > MAX_JSON_BINDING_BYTES {
                        return Err(DesiredError::JsonBinding("valueBytes"));
                    }
                    if serde_json::from_str::<serde_json::Value>(&json.value).is_err() {
                        return Err(DesiredError::JsonBinding("valueJson"));
                    }
                }
                BindingDesired::Secret(secret) => {
                    if !valid_identifier(&secret.secret_ref, MAX_REF_LEN) {
                        return Err(DesiredError::Identifier("bindings.secretRef"));
                    }
                }
                BindingDesired::SecretsStore(ss) => {
                    // `secret_name` becomes the `env:<name>` binding on
                    // the bundled worker and part of the derived ref —
                    // hold it to the identifier charset so both stay
                    // well-formed.
                    if !valid_identifier(&ss.store_id, MAX_IDENTIFIER_LEN) {
                        return Err(DesiredError::Identifier("bindings.storeId"));
                    }
                    if !valid_identifier(&ss.secret_name, MAX_IDENTIFIER_LEN) {
                        return Err(DesiredError::Identifier("bindings.secretName"));
                    }
                    if !valid_identifier(&ss.secret_ref, MAX_REF_LEN) {
                        return Err(DesiredError::Identifier("bindings.secretRef"));
                    }
                }
                BindingDesired::Kv(kv) => {
                    if !valid_identifier(&kv.namespace_id, MAX_IDENTIFIER_LEN) {
                        return Err(DesiredError::Identifier("bindings.namespaceId"));
                    }
                }
                BindingDesired::R2(r2) => {
                    if !valid_bucket_name(&r2.bucket) {
                        return Err(DesiredError::Identifier("bindings.bucket"));
                    }
                }
                BindingDesired::Pg(pg) => {
                    if !valid_identifier(&pg.database_id, MAX_IDENTIFIER_LEN) {
                        return Err(DesiredError::Identifier("bindings.databaseId"));
                    }
                    if !pg.credential_ref.is_empty()
                        && !valid_identifier(&pg.credential_ref, MAX_REF_LEN)
                    {
                        return Err(DesiredError::Identifier("bindings.credentialRef"));
                    }
                }
                BindingDesired::Hyperdrive(hd) => {
                    if !valid_identifier(&hd.binding_id, MAX_IDENTIFIER_LEN) {
                        return Err(DesiredError::Identifier("bindings.bindingId"));
                    }
                    // The synthetic host is a DNS name, not an
                    // identifier — validate its shape so a hostile or
                    // corrupt desired cannot smuggle a resolvable or
                    // oversized name into the egress policy.
                    let h = &hd.synthetic_host;
                    if !(h.len() <= 253
                        && h.ends_with(".hyperdrive.of.internal")
                        && h.chars().all(|c| {
                            c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '.'
                        }))
                    {
                        return Err(DesiredError::Identifier("bindings.syntheticHost"));
                    }
                    if !valid_identifier(&hd.credential_ref, MAX_REF_LEN) {
                        return Err(DesiredError::Identifier("bindings.credentialRef"));
                    }
                }
                BindingDesired::Service(s) => {
                    // Target checked against the tenant worker set in
                    // ComputeDesired::validate (needs tenant scope).
                    if let Some(ep) = &s.entrypoint {
                        if !valid_service_entrypoint(ep) {
                            return Err(DesiredError::Identifier("bindings.entrypoint"));
                        }
                    }
                    if let Some(props) = &s.props {
                        if !valid_service_props(props) {
                            return Err(DesiredError::ServiceProps);
                        }
                    }
                }
                BindingDesired::DurableObject(d) => {
                    // class_name is a JS identifier too (it exports a
                    // class); declaration resolution needs tenant scope
                    // (ComputeDesired::validate).
                    if !valid_binding_name(&d.class_name) {
                        return Err(DesiredError::Identifier("bindings.className"));
                    }
                    if let Some(svc) = &d.service_worker_id {
                        if !valid_identifier(svc, MAX_IDENTIFIER_LEN) {
                            return Err(DesiredError::Identifier("bindings.serviceWorkerId"));
                        }
                    }
                }
                BindingDesired::Assets(assets) => {
                    if !is_lower_hex(&assets.manifest_digest, 64) {
                        return Err(DesiredError::Digest("bindings.manifestDigest"));
                    }
                    if let Some(RunWorkerFirst::Rules(rules)) = &assets.run_worker_first {
                        if !valid_run_worker_first_rules(rules) {
                            return Err(DesiredError::Identifier("bindings.runWorkerFirst"));
                        }
                    }
                    if let Some(base) = &assets.base_path {
                        if !valid_base_path(base) {
                            return Err(DesiredError::Identifier("bindings.basePath"));
                        }
                    }
                }
                BindingDesired::D1(d1) => {
                    // databaseId is server-minted; the charset bound here
                    // mirrors of-sql::paths::is_valid_db_id (26 lowercase
                    // alnum). A malformed id fails the snapshot itself.
                    if d1.database_id.len() != 26
                        || !d1
                            .database_id
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                    {
                        return Err(DesiredError::Identifier("bindings.databaseId"));
                    }
                    if d1.epoch == 0 {
                        return Err(DesiredError::Identifier("bindings.epoch"));
                    }
                    if let Some(addr) = &d1.writer_addr {
                        if addr.is_empty()
                            || addr.len() > 256
                            || addr.ends_with('/')
                            || addr.chars().any(|c| c.is_whitespace() || c.is_control())
                            || !(addr.starts_with("http://") || addr.starts_with("https://"))
                        {
                            return Err(DesiredError::Identifier("bindings.writerAddr"));
                        }
                    }
                }
                BindingDesired::Ratelimit(r) => {
                    if r.namespace_id.is_empty()
                        || r.namespace_id.len() > 32
                        || !r.namespace_id.bytes().all(|b| b.is_ascii_digit())
                    {
                        return Err(DesiredError::Identifier("bindings.namespaceId"));
                    }
                    if r.limit < 1 || r.limit > MAX_RATELIMIT_LIMIT {
                        return Err(DesiredError::Identifier("bindings.limit"));
                    }
                    if r.period != 10 && r.period != 60 {
                        return Err(DesiredError::Identifier("bindings.period"));
                    }
                }
                BindingDesired::Queue(q) => {
                    // queueId is server-minted — same charset bound as
                    // databaseId (26 lowercase alnum, §7 path rules).
                    if q.queue_id.len() != 26
                        || !q
                            .queue_id
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                    {
                        return Err(DesiredError::Identifier("bindings.queueId"));
                    }
                    if !valid_identifier(&q.queue_name, MAX_IDENTIFIER_LEN) {
                        return Err(DesiredError::Identifier("bindings.queueName"));
                    }
                    if !q
                        .delivery_delay_seconds
                        .map_or(true, |v| v <= MAX_QUEUE_DELIVERY_DELAY_SECS)
                    {
                        return Err(DesiredError::Identifier("bindings.deliveryDelaySeconds"));
                    }
                }
                BindingDesired::K2(k) => {
                    // streamId is server-minted — CF `^[0-9a-f]{32}$`.
                    if k.stream_id.len() != 32
                        || !k
                            .stream_id
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                    {
                        return Err(DesiredError::Identifier("bindings.streamId"));
                    }
                }
                BindingDesired::SendEmail(se) => {
                    // `destination_address` is the dev-pin form; it and
                    // the allowlist are the same slot on CF — both set
                    // is ambiguous, fail closed.
                    if se.destination_address.is_some()
                        && !se.allowed_destination_addresses.is_empty()
                    {
                        return Err(DesiredError::Identifier("bindings.destinationAddress"));
                    }
                    for field in se
                        .destination_address
                        .iter()
                        .chain(se.allowed_destination_addresses.iter())
                        .chain(se.allowed_sender_addresses.iter())
                    {
                        if !valid_email(field) {
                            return Err(DesiredError::Identifier("bindings.address"));
                        }
                    }
                }
                BindingDesired::Vectorize(v) => {
                    // indexId is server-minted — same `^[0-9a-z]{26}$`
                    // alphabet as D1/queue ids.
                    if v.index_id.len() != 26
                        || !v
                            .index_id
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                    {
                        return Err(DesiredError::Identifier("bindings.indexId"));
                    }
                    // indexName is kebab-case (wrangler `index_name`).
                    if v.index_name.is_empty()
                        || v.index_name.len() > 64
                        || !v
                            .index_name
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                        || v.index_name.starts_with('-')
                        || v.index_name.ends_with('-')
                    {
                        return Err(DesiredError::Identifier("bindings.indexName"));
                    }
                    if v.dimensions == 0 || v.dimensions > 1536 {
                        return Err(DesiredError::Identifier("bindings.dimensions"));
                    }
                    if !matches!(v.metric.as_str(), "cosine" | "euclidean" | "dot-product") {
                        return Err(DesiredError::Identifier("bindings.metric"));
                    }
                }
                // WorkerLoader carries no resource reference — `name`
                // (validated as a binding name at the match head) is
                // the only field.
                BindingDesired::WorkerLoader(_) => {}
                // Images carries no resource reference — `name` is the
                // only field (the engine lives in the facade worker).
                BindingDesired::Images(_) => {}
                // Browser carries no resource reference — `name` is the
                // only field (sessions are tenant-scoped via props).
                BindingDesired::Browser(_) => {}
                // Ai carries no resource reference — `name` is the only
                // field beyond the access grant; upstream selection and
                // credentials are provider config, never signed state.
                BindingDesired::Ai(_) => {}
                BindingDesired::MtlsCertificate(m) => crate::mtls_binding::validate(m)?,
                BindingDesired::ContainerService(cs) => {
                    // Target/network checked in ComputeDesired::validate
                    // (needs tenant scope).
                    if !valid_identifier(&cs.container_id, MAX_IDENTIFIER_LEN) {
                        return Err(DesiredError::Identifier("bindings.containerId"));
                    }
                    if let Some(port) = &cs.port_name {
                        if !valid_dns_label(port) {
                            return Err(DesiredError::Identifier("bindings.portName"));
                        }
                    }
                }
                BindingDesired::AnalyticsEngine(ae) => {
                    // `dataset` is emitted as a workerd service name
                    // AND used as a spool/parquet path segment —
                    // `[A-Za-z0-9_]{1,256}` keeps both uses safe
                    // (no `=` for --external-addr, no `/` for paths).
                    if ae.dataset.is_empty()
                        || ae.dataset.len() > 256
                        || !ae
                            .dataset
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    {
                        return Err(DesiredError::Identifier("bindings.dataset"));
                    }
                }
                // UnsafeEval carries no resource reference — `name`
                // (validated as a binding name at the match head) is
                // the only field.
                BindingDesired::UnsafeEval(_) => {}
                BindingDesired::Flagship(f) => {
                    // `app_id` is server-minted; resolution against the
                    // tenant's flagshipApps happens in
                    // ComputeDesired::validate (needs tenant scope).
                    if !valid_identifier(&f.app_id, MAX_IDENTIFIER_LEN) {
                        return Err(DesiredError::Identifier("bindings.appId"));
                    }
                }
                // VersionMetadata carries no resource reference —
                // `name` is the only field; values are version-scoped
                // (`activeVersion.{versionId,tag,createdAt}`).
                BindingDesired::VersionMetadata(_) => {}
            }
        }
        Ok(())
    }

    pub(super) fn validate_routes<'a>(
        &'a self,
        hostnames: &mut HashSet<&'a String>,
    ) -> Result<(), DesiredError> {
        if self.routes.len() > MAX_ROUTES_PER_WORKER {
            return Err(DesiredError::Capacity("routes"));
        }
        for route in &self.routes {
            if !valid_hostname(&route.hostname) {
                return Err(DesiredError::Hostname("routes.hostname"));
            }
            if !hostnames.insert(&route.hostname) {
                return Err(DesiredError::Duplicate("hostname"));
            }
        }
        Ok(())
    }

    /// T37b queue consumers: id shape, DLQ self-reference, numeric bounds, uniqueness of queueId
    /// within a worker (global uniqueness is in ComputeDesired::validate).
    pub(super) fn validate_queue_consumers(&self) -> Result<(), DesiredError> {
        if self.queue_consumers.len() > MAX_QUEUE_CONSUMERS_PER_WORKER {
            return Err(DesiredError::Capacity("queueConsumers"));
        }
        let mut seen = HashSet::new();
        for c in &self.queue_consumers {
            if !valid_queue_id(&c.queue_id) {
                return Err(DesiredError::Identifier("queueConsumers.queueId"));
            }
            if !valid_identifier(&c.queue_name, MAX_IDENTIFIER_LEN) {
                return Err(DesiredError::Identifier("queueConsumers.queueName"));
            }
            if !seen.insert(&c.queue_id) {
                return Err(DesiredError::Duplicate("queueConsumers.queueId"));
            }
            if let Some(dlq) = &c.dead_letter_queue_id {
                if !valid_queue_id(dlq) {
                    return Err(DesiredError::Identifier("queueConsumers.deadLetterQueueId"));
                }
                if dlq == &c.queue_id {
                    return Err(DesiredError::Identifier("queueConsumers.deadLetterQueueId"));
                }
            }
            if !c.max_batch_size.map_or(true, |v| (1..=100).contains(&v))
                || !c.max_batch_timeout_secs.map_or(true, |v| v <= 60)
                || !c.max_retries.map_or(true, |v| v <= 100)
                || !c.retry_delay_secs.map_or(true, |v| v <= 86_400)
                || !c.max_concurrency.map_or(true, |v| (1..=1_000).contains(&v))
            {
                return Err(DesiredError::Identifier("queueConsumers.range"));
            }
        }
        Ok(())
    }

    /// P3c-1: DO class declaration -- class_name is a JS identifier and unique within a worker,
    /// `uniqueKey` is exactly 64 lowercase hex chars (a shape constraint of the server-side HMAC derivation,
    /// the derivation itself happens in the control plane / standalone pack) and unique within
    /// the worker too: two classes sharing one `uniqueKey` would share one storage directory
    /// (cross-class data exposure), bounded capacity.
    pub(super) fn validate_do_classes(&self) -> Result<(), DesiredError> {
        if self.durable_object_classes.len() > MAX_DO_CLASSES_PER_WORKER {
            return Err(DesiredError::Capacity("durableObjectClasses"));
        }
        let mut seen = HashSet::new();
        let mut seen_keys = HashSet::new();
        for class in &self.durable_object_classes {
            if !valid_binding_name(&class.class_name) {
                return Err(DesiredError::Identifier("durableObjectClasses.className"));
            }
            if !seen.insert(&class.class_name) {
                return Err(DesiredError::Duplicate("durableObjectClasses.className"));
            }
            if !is_lower_hex(&class.unique_key, 64) {
                return Err(DesiredError::Digest("durableObjectClasses.uniqueKey"));
            }
            if !seen_keys.insert(&class.unique_key) {
                return Err(DesiredError::Duplicate("durableObjectClasses.uniqueKey"));
            }
            if let Some(src) = &class.from_worker_id {
                if !valid_identifier(src, MAX_IDENTIFIER_LEN) {
                    return Err(DesiredError::Identifier(
                        "durableObjectClasses.fromWorkerId",
                    ));
                }
                if src == &self.worker_id {
                    return Err(DesiredError::Identifier(
                        "durableObjectClasses.fromWorkerId",
                    ));
                }
            }
        }
        self.validate_containers()?;
        self.validate_workflows()
    }

    /// M2.2: container declarations — bounded, unique by class, attached
    /// only to a SQLite DO class declared by the same worker, with immutable
    /// digest references only. Container privileges are intentionally absent
    /// from the protocol rather than validated here: they are never tenant input.
    fn validate_containers(&self) -> Result<(), DesiredError> {
        if self.containers.len() > MAX_CONTAINERS_PER_WORKER {
            return Err(DesiredError::Capacity("containers"));
        }
        let mut seen = HashSet::new();
        for container in &self.containers {
            if !valid_binding_name(&container.class_name) {
                return Err(DesiredError::Identifier("containers.className"));
            }
            if !seen.insert(&container.class_name) {
                return Err(DesiredError::Duplicate("containers.className"));
            }
            let class = self
                .durable_object_classes
                .iter()
                .find(|class| class.class_name == container.class_name)
                .ok_or(DesiredError::DoClass)?;
            if !class.enable_sql {
                return Err(DesiredError::Identifier("containers.className"));
            }
            match container.scheduling_policy {
                ContainerSchedulingPolicy::Default => {
                    let image = container
                        .image_name
                        .as_deref()
                        .ok_or(DesiredError::Identifier("containers.imageName"))?;
                    if !valid_container_image_reference(image) {
                        return Err(DesiredError::Identifier("containers.imageName"));
                    }
                    if let Some(credential_ref) = &container.image_credential_ref {
                        if !valid_identifier(credential_ref, 128) {
                            return Err(DesiredError::Identifier("containers.imageCredentialRef"));
                        }
                    }
                    if !container.named_images.is_empty() {
                        return Err(DesiredError::Identifier("containers.namedImages"));
                    }
                    if let Some(instance) = container.instance {
                        if !instance.valid() {
                            return Err(DesiredError::Identifier("containers.instance"));
                        }
                    }
                    if container.max_instances.is_some_and(|max| max > 1024) {
                        return Err(DesiredError::Identifier("containers.maxInstances"));
                    }
                }
                ContainerSchedulingPolicy::DurableObject => {
                    if container.image_name.is_some() {
                        return Err(DesiredError::Identifier("containers.imageName"));
                    }
                    if container.image_credential_ref.is_some() {
                        return Err(DesiredError::Identifier("containers.imageCredentialRef"));
                    }
                    if container.instance.is_some() {
                        return Err(DesiredError::Identifier("containers.instance"));
                    }
                    if container.max_instances.is_some() {
                        return Err(DesiredError::Identifier("containers.maxInstances"));
                    }
                    if container.named_images.len() > MAX_CONTAINER_NAMED_IMAGES {
                        return Err(DesiredError::Capacity("containers.namedImages"));
                    }
                    let mut names = HashSet::new();
                    for image in &container.named_images {
                        if image.name.is_empty()
                            || image.name.len() > 128
                            || image.name.bytes().any(|b| b < 0x20 || b == 0x7f)
                        {
                            return Err(DesiredError::Identifier("containers.namedImages.name"));
                        }
                        if !names.insert(&image.name) {
                            return Err(DesiredError::Duplicate("containers.namedImages.name"));
                        }
                        if !valid_container_image_reference(&image.image) {
                            return Err(DesiredError::Identifier("containers.namedImages.image"));
                        }
                        if let Some(credential_ref) = &image.credential_ref {
                            if !valid_identifier(credential_ref, 128) {
                                return Err(DesiredError::Identifier(
                                    "containers.namedImages.credentialRef",
                                ));
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// W1: workflows — name format/uniqueness, binding JS-identifier +
    /// no collision with `env.*` bindings, class JS-identifier,
    /// 64-hex unique_key, steps bounds. Cross-worker `script_name`
    /// never reaches this point (pack rejects it fail-closed).
    fn validate_workflows(&self) -> Result<(), DesiredError> {
        if self.workflows.len() > MAX_WORKFLOWS_PER_WORKER {
            return Err(DesiredError::Capacity("workflows"));
        }
        let mut names = HashSet::new();
        let mut bindings: HashSet<&str> = self.bindings.iter().map(|b| b.name()).collect();
        for wf in &self.workflows {
            if !valid_workflow_name(&wf.name) {
                return Err(DesiredError::Identifier("workflows.name"));
            }
            if !names.insert(&wf.name) {
                return Err(DesiredError::Duplicate("workflows.name"));
            }
            if !valid_binding_name(&wf.binding) {
                return Err(DesiredError::Identifier("workflows.binding"));
            }
            if !bindings.insert(&wf.binding) {
                return Err(DesiredError::Duplicate("workflows.binding"));
            }
            if !valid_binding_name(&wf.class_name) {
                return Err(DesiredError::Identifier("workflows.className"));
            }
            if !is_lower_hex(&wf.unique_key, 64) {
                return Err(DesiredError::Digest("workflows.uniqueKey"));
            }
            if let Some(svc) = &wf.service_worker_id {
                if !valid_identifier(svc, MAX_IDENTIFIER_LEN) {
                    return Err(DesiredError::Identifier("workflows.serviceWorkerId"));
                }
            }
            if let Some(steps) = wf.limits_steps {
                if !(1..=MAX_WORKFLOW_STEPS).contains(&steps) {
                    return Err(DesiredError::QuotaBounds("workflows.limitsSteps"));
                }
            }
            if let Some(ms) = wf.success_retention_ms {
                if ms > 30 * 24 * 60 * 60 * 1000 {
                    return Err(DesiredError::QuotaBounds("workflows.successRetentionMs"));
                }
            }
            if let Some(ms) = wf.error_retention_ms {
                if ms > 30 * 24 * 60 * 60 * 1000 {
                    return Err(DesiredError::QuotaBounds("workflows.errorRetentionMs"));
                }
            }
            if let Some(limit) = wf.concurrency_limit {
                if !(1..=4_500).contains(&limit) {
                    return Err(DesiredError::QuotaBounds("workflows.concurrencyLimit"));
                }
            }
            if let Some(mode) = &wf.admission_mode {
                if mode != "reject" && mode != "queue" {
                    return Err(DesiredError::Identifier("workflows.admissionMode"));
                }
            }
            if let Some(limit) = wf.queue_depth_limit {
                if !(1..=100_000).contains(&limit) {
                    return Err(DesiredError::QuotaBounds("workflows.queueDepthLimit"));
                }
            }
        }
        Ok(())
    }

    pub(super) fn validate_crons(&self) -> Result<(), DesiredError> {
        if self.crons.len() > MAX_CRONS_PER_WORKER {
            return Err(DesiredError::Capacity("crons"));
        }
        for cron in &self.crons {
            if !valid_identifier(&cron.schedule_id, MAX_IDENTIFIER_LEN) {
                return Err(DesiredError::Identifier("crons.scheduleId"));
            }
            if !valid_cron_expression(&cron.expression) {
                return Err(DesiredError::CronExpression);
            }
        }
        Ok(())
    }
}

impl BindingDesired {
    /// The JS binding name (`env.<name>`) regardless of variant.
    pub fn name(&self) -> &str {
        match self {
            Self::Var(b) => &b.name,
            Self::Json(b) => &b.name,
            Self::Secret(b) => &b.name,
            Self::Kv(b) => &b.name,
            Self::R2(b) => &b.name,
            Self::Pg(b) => &b.name,
            Self::Hyperdrive(b) => &b.name,
            Self::Ratelimit(b) => &b.name,
            Self::Service(b) => &b.name,
            Self::Assets(b) => &b.name,
            Self::D1(b) => &b.name,
            Self::Queue(b) => &b.name,
            Self::K2(b) => &b.name,
            Self::SendEmail(b) => &b.name,
            Self::DurableObject(b) => &b.name,
            Self::WorkerLoader(b) => &b.name,
            Self::Images(b) => &b.name,
            Self::Vectorize(b) => &b.name,
            Self::AnalyticsEngine(b) => &b.name,
            Self::UnsafeEval(b) => &b.name,
            Self::Flagship(b) => &b.name,
            Self::SecretsStore(b) => &b.name,
            Self::VersionMetadata(b) => &b.name,
            Self::Ai(b) => &b.name,
            Self::Browser(b) => &b.name,
            Self::ContainerService(b) => &b.name,
            Self::MtlsCertificate(b) => &b.name,
        }
    }

    /// True for the binding variants that resolve a tenant secret
    /// value: `secret` injects it directly and `secretsStore` exposes
    /// it through the per-worker `SecretsStoreSecret` stub. This is
    /// the single definition every preview gate (admission, preview
    /// projection, snapshot validation, config render) must share —
    /// tenant secrets are not version-scoped, so a preview instance
    /// must never carry either variant.
    pub fn delivers_tenant_secret(&self) -> bool {
        matches!(self, Self::Secret(_) | Self::SecretsStore(_))
    }

    /// The signed access grant for bindings that have one — verbatim
    /// from the snapshot, never widened. `var`/`secret`/`service` carry
    /// no data-plane grant and return `None`.
    pub fn permissions(&self) -> Option<&BindingPermissions> {
        match self {
            Self::Kv(b) => Some(&b.permissions),
            Self::R2(b) => Some(&b.permissions),
            Self::Pg(b) => Some(&b.permissions),
            Self::Hyperdrive(b) => Some(&b.permissions),
            Self::Assets(b) => Some(&b.permissions),
            Self::D1(b) => Some(&b.permissions),
            Self::Queue(b) => Some(&b.permissions),
            Self::K2(b) => Some(&b.permissions),
            Self::SendEmail(b) => Some(&b.permissions),
            Self::Vectorize(b) => Some(&b.permissions),
            Self::Ai(b) => Some(&b.permissions),
            Self::MtlsCertificate(b) => Some(&b.permissions),
            Self::Var(_)
            | Self::Json(_)
            | Self::Secret(_)
            | Self::Service(_)
            | Self::DurableObject(_)
            | Self::Ratelimit(_)
            | Self::WorkerLoader(_)
            | Self::Images(_)
            | Self::AnalyticsEngine(_)
            | Self::UnsafeEval(_)
            | Self::Flagship(_)
            | Self::SecretsStore(_)
            | Self::VersionMetadata(_)
            | Self::Browser(_)
            | Self::ContainerService(_) => None,
        }
    }
}

impl WorkerQuotas {
    pub(super) fn validate(&self) -> Result<(), DesiredError> {
        if !(MIN_CPU_MS..=MAX_CPU_MS).contains(&self.cpu_ms) {
            return Err(DesiredError::QuotaBounds("cpuMs"));
        }
        if !(MIN_MEMORY_MB..=MAX_MEMORY_MB).contains(&self.memory_mb) {
            return Err(DesiredError::QuotaBounds("memoryMb"));
        }
        if self.subrequests > MAX_SUBREQUESTS {
            return Err(DesiredError::QuotaBounds("subrequests"));
        }
        if self.outbound_connections > MAX_OUTBOUND_CONNECTIONS {
            return Err(DesiredError::QuotaBounds("outboundConnections"));
        }
        Ok(())
    }
}

/// Lowercase DNS label used for worker names; `--` is forbidden because it
/// is the `<worker>--<team>` hostname separator.
pub(super) fn valid_worker_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_WORKER_NAME_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !value.starts_with('-')
        && !value.ends_with('-')
        && !value.contains("--")
}
