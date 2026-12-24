//! Tenant registry and desired-state convergence (`SupervisorHost`).

use super::*;

// ---- registry & convergence ----

/// Shared tenant table read by the ingress: `tenantId -> runtime`.
/// P3c-2-r1: trusted snapshot of a tenant's desired DO storage —
/// `do_storage.tenant_dir` + `workerId → declared uniqueKeys`,
/// published per Apply. Admin endpoints resolve `class_dir` ONLY
/// through this view so request fields can never construct paths.
#[derive(Debug, Clone)]
pub struct DoStorageView {
    pub tenant_dir: PathBuf,
    /// `workerId → uniqueKey[]` as declared by desired.
    pub worker_classes: std::collections::BTreeMap<String, Vec<String>>,
}

impl DoStorageView {
    /// Trusted resolution: `(worker_id, unique_key)` must be declared
    /// in desired — else `None` (admin maps it to 404). The returned
    /// dir is always `tenant_dir/worker_id/unique_key` — the exact
    /// layout `prepare_do_storage` creates (assemble.rs).
    pub fn class_dir(&self, worker_id: &str, unique_key: &str) -> Option<PathBuf> {
        let keys = self.worker_classes.get(worker_id)?;
        if !keys.iter().any(|k| k == unique_key) {
            return None;
        }
        Some(self.tenant_dir.join(worker_id).join(unique_key))
    }
}

#[derive(Debug, Default)]
pub struct TenantRegistry {
    tenants: std::sync::RwLock<std::collections::HashMap<String, Arc<TenantRuntime>>>,
}

impl TenantRegistry {
    /// Shared empty registry.
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Lookup a tenant's runtime.
    pub fn get(&self, tenant_id: &str) -> Option<Arc<TenantRuntime>> {
        self.tenants
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(tenant_id)
            .cloned()
    }

    /// Tenant ids present (diagnostics).
    pub fn tenant_ids(&self) -> Vec<String> {
        self.tenants
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .cloned()
            .collect()
    }

    /// Return the tenant's runtime, creating a `Starting` one when
    /// absent — converger needs it before launch to publish the
    /// expected fingerprint (T15/R2).
    pub fn get_or_create(&self, tenant_id: &str) -> Arc<TenantRuntime> {
        if let Some(rt) = self.get(tenant_id) {
            return rt;
        }
        let mut map = self.tenants.write().unwrap_or_else(|e| e.into_inner());
        map.entry(tenant_id.to_string())
            .or_insert_with(|| TenantRuntime::new(tenant_id))
            .clone()
    }

    /// Register a runtime (tests + `SupervisorHost`).
    #[doc(hidden)]
    pub fn insert(&self, tenant_id: String, runtime: Arc<TenantRuntime>) {
        self.tenants
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(tenant_id, runtime);
    }

    fn remove(&self, tenant_id: &str) {
        self.tenants
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(tenant_id);
    }
}

/// Per-tenant assembly abstraction — turns a desired tenant fragment into
/// a launch spec (the concrete implementation is [`crate::assemble`]).
pub trait TenantAssembler: Send + Sync {
    /// Allocate the isolation uid of every desired tenant (see
    /// `of_securefs::UidRegistry`). Called once per converge BEFORE any
    /// tenant assembly — default no-op so non-isolating assemblers
    /// need no state.
    fn sync_desired_tenants(&self, _tenant_ids: &[String]) {}

    /// Whether this assembler runs tenants under per-tenant uid/gid
    /// isolation. The launch preflight fails closed when it does and a
    /// spec carries no identity. Default: no isolation policy.
    fn isolation_required(&self) -> bool {
        false
    }

    /// Render + materialize one generation for `tenant`.
    fn assemble(
        &self,
        tenant: &snapshot_protocol::compute_desired::TenantDesired,
        revision: u64,
        generation: u64,
    ) -> Result<TenantLaunchSpec, crate::assemble::AssembleError>;

    /// Fingerprint of generation-independent render params (vars/secrets
    /// fingerprints, system refs) — the converge dedup key includes it so
    /// a params-only change still re-assembles tenants.
    /// T17/F1: may fail when render inputs are unloadable — converge
    /// treats that as `render-inputs-unavailable` for every tenant.
    fn params_fingerprint(&self) -> Result<String, crate::assemble::AssembleError>;

    /// Render parameters affecting this tenant's generation.
    /// Assemblers without tenant-specific inputs may share one fingerprint.
    fn tenant_params_fingerprint(
        &self,
        _tenant_id: &str,
    ) -> Result<String, crate::assemble::AssembleError> {
        self.params_fingerprint()
    }

    /// Load the hot render inputs ONCE per converge. `Ok(None)` means
    /// this assembler has no per-tick inputs (test/stub assemblers) and
    /// converge keeps using the per-tenant methods below.
    fn load_render_inputs(
        &self,
    ) -> Result<Option<crate::render_inputs::RenderInputs>, crate::assemble::AssembleError> {
        Ok(None)
    }

    /// Fingerprint this tenant against the inputs already loaded for
    /// this converge. The default re-reads (no snapshot to use).
    fn tenant_params_fingerprint_with(
        &self,
        tenant_id: &str,
        _inputs: &crate::render_inputs::RenderInputs,
    ) -> Result<String, crate::assemble::AssembleError> {
        self.tenant_params_fingerprint(tenant_id)
    }

    /// Render + materialize one generation against the converge's
    /// loaded inputs. The default re-reads (no snapshot to use).
    fn assemble_with_inputs(
        &self,
        tenant: &snapshot_protocol::compute_desired::TenantDesired,
        revision: u64,
        generation: u64,
        _inputs: &crate::render_inputs::RenderInputs,
    ) -> Result<TenantLaunchSpec, crate::assemble::AssembleError> {
        self.assemble(tenant, revision, generation)
    }

    /// Render one generation that launches without the DO classes in
    /// `unavailable` (class unique keys): their bindings become
    /// stand-ins that reject every call as retryable. An assembler that
    /// cannot render stand-ins refuses, and the launch fails closed.
    fn assemble_degraded(
        &self,
        _tenant: &snapshot_protocol::compute_desired::TenantDesired,
        _revision: u64,
        _generation: u64,
        _unavailable: &std::collections::BTreeSet<String>,
    ) -> Result<TenantLaunchSpec, crate::assemble::AssembleError> {
        Err(crate::assemble::AssembleError::Io(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "this assembler cannot launch without a DO class",
        )))
    }

    /// RV-R53.5: bounded asset-store mark-and-sweep. `keep` maps
    /// tenant → manifest digests still referenced by desired state.
    /// Default no-op (None) for assemblers without an asset store.
    fn sweep_assets(
        &self,
        _keep: &std::collections::BTreeMap<String, std::collections::BTreeSet<String>>,
    ) -> Option<of_provider::assets::AssetGcReport> {
        None
    }
}

/// Owns the supervisor set and applies `compute.desired` convergence:
/// tenants in the snapshot get a spec assembled + applied; removed
/// tenants are drained and reaped.
pub struct SupervisorHost {
    pub(super) deps: SupervisorDeps,
    params: SupervisorParams,
    registry: Arc<TenantRegistry>,
    supervisors: std::collections::HashMap<String, SupervisorHandle>,
    applied: std::collections::HashMap<
        String,
        (snapshot_protocol::compute_desired::TenantDesired, String),
    >,
    /// Issue #415: `(tenant_id, worker_id, class_key_or_empty)` →
    /// the highest snapshot revision at which that scope was last
    /// observed in desired state (empty worker = the tenant itself;
    /// empty class = the worker itself). A tombstone confirmed at
    /// or before that revision predates the current incarnation
    /// (the workerId `team:name` is reused on re-creation, and the
    /// plane re-sends the tombstone until its cutoff) and must not
    /// purge. Updated from every snapshot seen by
    /// `process_deletions`.
    deletion_presence_rev: std::collections::BTreeMap<(String, String, String), u64>,
    /// Issue #400: worker ids whose log-hub state must be dropped
    /// when their tenant's actor is reaped — queued when converge
    /// sends Stop/Undeploy (the actor's drain keeps collecting
    /// late logs in the meantime; dropping at reap preserves that
    /// drain window). Bounded by tenants removed-but-not-yet-
    /// reaped; a tenant that reappears cancels its ids that are
    /// desired again (see `converge`).
    pub(super) log_cleanup_pending: std::collections::HashMap<String, Vec<String>>,
    /// Issue #411: route-republish wake handed to every runtime as
    /// converge creates it (see [`Self::set_route_wake`]).
    route_wake: Option<Arc<tokio::sync::Notify>>,
}

/// Outcome of one converge pass.
#[derive(Debug, Default)]
pub struct ConvergeOutcome {
    /// Tenants whose spec was (re)applied.
    pub applied: Vec<String>,
    /// Tenants skipped because their desired fragment did not change.
    pub unchanged: Vec<String>,
    /// Tenants whose assembly failed (old generation keeps serving).
    pub failed: Vec<String>,
    /// Tenants drained because they left the snapshot.
    pub removed: Vec<String>,
    /// RV-R53.4: object-store purge-ledger entries still pending after
    /// this converge's bounded drain — surfaced to status/metrics.
    pub purges_pending: usize,
}

impl SupervisorHost {
    /// New host over an empty registry.
    pub fn new(
        registry: Arc<TenantRegistry>,
        deps: SupervisorDeps,
        params: SupervisorParams,
    ) -> Self {
        Self {
            deps,
            params,
            registry,
            supervisors: std::collections::HashMap::new(),
            applied: std::collections::HashMap::new(),
            deletion_presence_rev: std::collections::BTreeMap::new(),
            log_cleanup_pending: std::collections::HashMap::new(),
            route_wake: None,
        }
    }

    /// Issue #411: register the converge loop's route-republish wake.
    /// Every runtime existing now gets it, and so does every runtime a
    /// later converge creates — attached BEFORE its first launch is
    /// enqueued, so a cold start that turns Ready inside the converge
    /// pass that created it cannot miss the wake (the loop would
    /// otherwise publish its routes only on the next reload tick).
    pub fn set_route_wake(&mut self, wake: Arc<tokio::sync::Notify>) {
        self.attach_route_wake(wake.clone());
        self.route_wake = Some(wake);
    }

    /// Registry lookup that also wires the route wake into a runtime
    /// this call creates.
    fn runtime_for(&self, tenant_id: &str) -> Arc<TenantRuntime> {
        let runtime = self.registry.get_or_create(tenant_id);
        if let Some(wake) = &self.route_wake {
            runtime.set_route_wake(wake.clone());
        }
        runtime
    }

    /// Issue #400: queue `worker_ids` for log-hub unregister when
    /// `tenant_id`'s actor is reaped. Duplicates are dropped so
    /// repeated converge ticks idempotently re-queue one entry.
    pub(super) fn queue_log_cleanup(&mut self, tenant_id: &str, worker_ids: &[String]) {
        if worker_ids.is_empty() {
            return;
        }
        let pending = self
            .log_cleanup_pending
            .entry(tenant_id.to_string())
            .or_default();
        for id in worker_ids {
            if !pending.contains(id) {
                pending.push(id.clone());
            }
        }
    }

    /// Drop `tenant_id`'s queued log-hub state now (actor reaped,
    /// or no actor ever owned it). No-op without a configured hub.
    pub(super) fn flush_log_cleanup(&mut self, tenant_id: &str) {
        if let Some(ids) = self.log_cleanup_pending.remove(tenant_id) {
            self.unregister_log_workers_now(&ids);
        }
    }

    /// Unregister `worker_ids` from the log hub immediately.
    fn unregister_log_workers_now(&self, worker_ids: &[String]) {
        if let Some(hub) = &self.deps.log_hub {
            hub.unregister_workers(worker_ids);
        }
    }

    /// A tenant that is desired again cancels its queued cleanup
    /// for the workers it still declares (assembly re-registered
    /// them); ids it no longer declares stay queued until the old
    /// actor reaps.
    pub(super) fn cancel_log_cleanup_for_present(&mut self, tenant_id: &str, present: &[String]) {
        let drained = match self.log_cleanup_pending.get_mut(tenant_id) {
            Some(pending) => {
                pending.retain(|id| !present.contains(id));
                pending.is_empty()
            }
            None => return,
        };
        if drained {
            self.log_cleanup_pending.remove(tenant_id);
        }
    }

    /// Issue #411: may this tenant's routes for the CURRENT expected
    /// spec go live? True only once the generation serving it is live:
    ///
    /// - `Ready` with a live generation whose serving digest equals the
    ///   digest the converger last enqueued. During a switch the state
    ///   stays `Ready` (the old generation keeps serving), so the
    ///   digest comparison is what holds new routes back; a latched
    ///   `SwitchFailed` never matches either.
    /// - `Hibernated`/`Waking` have no old generation to misroute to:
    ///   the wake path launches the newest desired, and withholding the
    ///   routes would make the tenant unreachable (nothing would ever
    ///   wake it).
    ///
    /// Every other state (starting, crashed, circuit open, draining)
    /// answers `false` — the previous route table stays published.
    pub fn routes_ready(&self, tenant_id: &str) -> bool {
        let Some(runtime) = self.registry.get(tenant_id) else {
            return false;
        };
        match runtime.state() {
            TenantState::Hibernated | TenantState::Waking => true,
            TenantState::Ready => {
                runtime.serving()
                    && matches!(
                        (runtime.serving_digest(), runtime.expected_digest()),
                        (Some(serving), Some(expected)) if serving == expected
                    )
            }
            _ => false,
        }
    }

    /// Issue #411: attach the converge loop's route-republish wake to
    /// every tenant runtime that exists now. Called after each converge
    /// so runtimes created by that converge are covered too.
    pub fn attach_route_wake(&self, wake: Arc<tokio::sync::Notify>) {
        for tenant_id in self.registry.tenant_ids() {
            if let Some(runtime) = self.registry.get(&tenant_id) {
                runtime.set_route_wake(wake.clone());
            }
        }
    }

    /// Apply a verified `compute.desired`: assemble changed tenants,
    /// drain removed ones. Per-tenant assembly failures are isolated —
    /// a bad tenant never blocks or kills another tenant's service.
    pub fn converge(
        &mut self,
        desired: &snapshot_protocol::compute_desired::ComputeDesired,
        assembler: &Arc<dyn TenantAssembler>,
    ) -> ConvergeOutcome {
        let mut outcome = ConvergeOutcome::default();
        let mut seen = std::collections::HashSet::new();
        // RV-R53: signed deletion intents. Absence from `tenants` is
        // NEVER deletion — only these tombstones authorize destroying
        // durable data. `tomb_tenants` covers whole-tenant purges;
        // worker/class tombstones are routed to live actors or the
        // host-level purge below.
        let tomb_tenants: std::collections::HashSet<&str> = desired
            .deletions
            .iter()
            .filter(|d| d.worker_id.is_none())
            .map(|d| d.tenant_id.as_str())
            .collect();
        // Wire the shared assembler so actor retry-reassembly uses the
        // SAME assembler as converge (T13/H2) — set once, never swapped.
        if self.deps.assembler.is_none() {
            self.deps.assembler = Some(assembler.clone());
        }
        // T17/F1: a failed inputs load must NEVER fall back to the
        // previous fingerprint — that would keep `serving == expected`
        // while secrets are broken (a second "received ≠ loaded" lie).
        // Instead every tenant's expected spec is bound to a sentinel
        // it can never match, with the typed reason surfaced.
        // Register every desired tenant's isolation uid before any
        // assembly, so new tenants are in the registry the provider
        // and container agent read before they are launched.
        assembler.sync_desired_tenants(
            &desired
                .tenants
                .iter()
                .map(|t| t.tenant_id.clone())
                .collect::<Vec<_>>(),
        );
        // T17/F1: load the hot render inputs ONCE for the whole tick.
        // Both the per-tenant fingerprint and any assembly below reuse
        // this snapshot, so a tick costs one file read instead of one
        // read per tenant (issue #396).
        let loaded_inputs = assembler.load_render_inputs();
        if loaded_inputs.is_err() {
            crate::metrics::registry().inc("of_host_render_inputs_unavailable", &[], 1.0);
        }
        for tenant in &desired.tenants {
            let fingerprint = match &loaded_inputs {
                Ok(Some(inputs)) => {
                    Some(assembler.tenant_params_fingerprint_with(&tenant.tenant_id, inputs))
                }
                Ok(None) => Some(assembler.tenant_params_fingerprint(&tenant.tenant_id)),
                Err(_) => None,
            };
            let params_fp = match &fingerprint {
                Some(Ok(fp)) => fp.clone(),
                _ => "render-inputs-unavailable".to_string(),
            };
            seen.insert(tenant.tenant_id.clone());
            // T15/R2: the expected fingerprint derives from the adopted
            // desired itself — computable WITHOUT a successful
            // assemble, so a failed build still leaves
            // `expected != serving` and readyz never lies.
            let runtime = self.runtime_for(&tenant.tenant_id);
            runtime.set_expected_digest(crate::assemble::spec_fingerprint(tenant, &params_fp));
            if fingerprint.as_ref().is_none_or(|fp| fp.is_err()) {
                // Fresh vars/secrets could not be loaded — no tenant
                // may assemble against unknown inputs. Old generations
                // keep serving; readyz reports the typed reason.
                runtime.set_assemble_error(Some("render-inputs-unavailable".to_string()));
                outcome.failed.push(tenant.tenant_id.clone());
                continue;
            }
            // T25/L9: a tenant with ZERO workers is an explicit empty
            // state — the provider still binds its listener (bindings
            // only), host launches nothing. Not an assemble error.
            if tenant.workers.is_empty() {
                // Issue #400: the previously applied workers' log
                // state is queued for unregister at reap (when the
                // drained actor exits — the handle stays in the map
                // until then, exactly like the removed-tenant path,
                // so a reappearing tenant can cancel the cleanup).
                // With no live actor there is no drain window to
                // preserve: unregister immediately.
                let previous_ids: Vec<String> = self
                    .applied
                    .get(&tenant.tenant_id)
                    .map(|(old, _)| old.workers.iter().map(|w| w.worker_id.clone()).collect())
                    .unwrap_or_default();
                // Already-applied zero-worker desired: a later tick
                // stays quiet. Anything else (previous workers in
                // `applied`, or no applied entry at all beside a
                // live handle) sends Stop/Undeploy exactly once.
                let already_zero = self
                    .applied
                    .get(&tenant.tenant_id)
                    .is_some_and(|(old, _)| old.workers.is_empty());
                let stopped = if let Some(handle) = self.supervisors.get(&tenant.tenant_id) {
                    if !already_zero {
                        // RV-R53: an empty worker list is "not serving",
                        // NOT "deleted" — only a signed tenant tombstone
                        // authorizes the destructive Undeploy lifecycle;
                        // otherwise Stop (drain, retain all DO data).
                        if tomb_tenants.contains(tenant.tenant_id.as_str()) {
                            let _ = handle.try_send(SupervisorCmd::Undeploy);
                        } else {
                            let _ = handle.try_send(SupervisorCmd::Stop);
                        }
                        self.queue_log_cleanup(&tenant.tenant_id, &previous_ids);
                        true
                    } else {
                        false
                    }
                } else {
                    if !previous_ids.is_empty() {
                        self.unregister_log_workers_now(&previous_ids);
                    }
                    false
                };
                runtime.set_assemble_error(None);
                // Only report the empty state when it actually changed:
                // re-reporting it every tick logged `converged` forever
                // and drowned out real convergence events (issue #396).
                let unchanged = !stopped
                    && self
                        .applied
                        .get(&tenant.tenant_id)
                        .is_some_and(|(old, fp)| old == tenant && *fp == params_fp);
                self.applied.insert(
                    tenant.tenant_id.clone(),
                    (tenant.clone(), params_fp.clone()),
                );
                if unchanged {
                    outcome.unchanged.push(tenant.tenant_id.clone());
                } else {
                    outcome.applied.push(tenant.tenant_id.clone());
                }
                continue;
            }
            if self
                .applied
                .get(&tenant.tenant_id)
                .is_some_and(|(old, fp)| old == tenant && *fp == params_fp)
                && self.supervisors.contains_key(&tenant.tenant_id)
            {
                outcome.unchanged.push(tenant.tenant_id.clone());
                continue;
            }
            let gen = self.next_gen(&tenant.tenant_id);
            let assembled = match &loaded_inputs {
                Ok(Some(inputs)) => {
                    assembler.assemble_with_inputs(tenant, desired.revision, gen, inputs)
                }
                _ => assembler.assemble(tenant, desired.revision, gen),
            };
            match assembled {
                Ok(spec) => {
                    let mut spec = spec;
                    // T13/H2: the actor re-assembles retries from this —
                    // a fresh generation dir per attempt.
                    spec.relaunch = Some(crate::spec::RelaunchCtx {
                        tenant: tenant.clone(),
                        revision: desired.revision,
                    });
                    let enqueued = match self.supervisors.get(&tenant.tenant_id) {
                        Some(handle) => {
                            match handle.try_send(SupervisorCmd::Apply(Box::new(spec))) {
                                Ok(()) => true,
                                Err(e) => {
                                    // T13/M4: never reached the actor — do
                                    // NOT mark applied; next converge retries.
                                    tracing::warn!(
                                        tenant = %tenant.tenant_id,
                                        %e,
                                        "Apply not delivered (channel full or actor dead); will retry next converge"
                                    );
                                    outcome.failed.push(tenant.tenant_id.clone());
                                    false
                                }
                            }
                        }
                        None => {
                            let runtime = self.runtime_for(&tenant.tenant_id);
                            let handle = spawn_supervisor(
                                runtime,
                                spec,
                                SupervisorDeps {
                                    launcher: self.deps.launcher.clone(),
                                    probe_factory: self.deps.probe_factory.clone(),
                                    sampler: self.deps.sampler.clone(),
                                    jitter: self.deps.jitter.clone(),
                                    assembler: self.deps.assembler.clone(),
                                    gen_counter: self.deps.gen_counter.clone(),
                                    placement: self.deps.placement.clone(),
                                    do_snap: self.deps.do_snap.clone(),
                                    wf_tomb_dir: self.deps.wf_tomb_dir.clone(),
                                    cache: self.deps.cache.clone(),
                                    ae: self.deps.ae.clone(),
                                    heartbeat: self.deps.heartbeat.clone(),
                                    do_storage_root: self.deps.do_storage_root.clone(),
                                    purge: self.deps.purge.clone(),
                                    prewarm_admission: self.deps.prewarm_admission.clone(),
                                    log_hub: self.deps.log_hub.clone(),
                                },
                                self.params.clone(),
                            );
                            self.supervisors.insert(tenant.tenant_id.clone(), handle);
                            true
                        }
                    };
                    if enqueued {
                        runtime.set_assemble_error(None);
                        // Issue #400: the tenant is serving again —
                        // assembly re-registered its workers in the
                        // log hub, so cancel any cleanup queued by
                        // an earlier Stop/Undeploy for the workers
                        // it still declares. Workers it dropped
                        // stay queued and flush when the old actor
                        // reaps (bounded by this tenant's lifetime).
                        let present: Vec<String> =
                            tenant.workers.iter().map(|w| w.worker_id.clone()).collect();
                        self.cancel_log_cleanup_for_present(&tenant.tenant_id, &present);
                        self.applied.insert(
                            tenant.tenant_id.clone(),
                            (tenant.clone(), params_fp.clone()),
                        );
                        outcome.applied.push(tenant.tenant_id.clone());
                    }
                }
                Err(error) => {
                    tracing::warn!(
                        tenant = %tenant.tenant_id,
                        %error,
                        "tenant assembly failed; previous generation keeps serving"
                    );
                    // T15: typed readyz reason — bundle fetches report
                    // `bundle-unavailable`, everything else stays
                    // `workers-not-ready` (whitelist-stable).
                    let reason = match &error {
                        crate::assemble::AssembleError::Artifact(_) => "bundle-unavailable",
                        crate::assemble::AssembleError::Isolation(_) => "isolation-uid-collision",
                        crate::assemble::AssembleError::Inputs(_) => "render-inputs-unavailable",
                        crate::assemble::AssembleError::Render(
                            of_config::ConfigError::UnresolvedReference("secretRef"),
                        )
                        | crate::assemble::AssembleError::Render(
                            of_config::ConfigError::UnresolvedReference("varRef"),
                        ) => "render-inputs-unavailable",
                        _ => "workers-not-ready",
                    };
                    runtime.set_assemble_error(Some(reason.to_string()));
                    // The typed reason is whitelist-stable for status
                    // consumers; the assemble error itself is the detail
                    // that tells the operator WHAT failed (unresolved
                    // ref, missing artifact bytes, quota shape) — same
                    // diagnostic slot the launch path uses, cleared on
                    // the next successful install.
                    runtime.set_last_error(Some(error.to_string()));
                    outcome.failed.push(tenant.tenant_id.clone());
                }
            }
        }
        let removed: Vec<String> = self
            .supervisors
            .keys()
            .filter(|t| !seen.contains(*t))
            .cloned()
            .collect();
        for tenant_id in removed {
            if let Some(handle) = self.supervisors.get(&tenant_id) {
                // RV-R53: desired-set removal is "not serving" — a
                // signed tenant tombstone upgrades it to Undeploy
                // (destruction); without one, `Stop` drains and keeps
                // every byte of local + object-store DO data.
                if tomb_tenants.contains(tenant_id.as_str()) {
                    let _ = handle.try_send(SupervisorCmd::Undeploy);
                } else {
                    crate::metrics::registry().inc("of_host_tenant_stop_retained_total", &[], 1.0);
                    tracing::info!(
                        tenant = %tenant_id,
                        "tenant absent from desired — stopping, DO data retained (no deletion tombstone)"
                    );
                    let _ = handle.try_send(SupervisorCmd::Stop);
                }
            }
            // Issue #400: queue the previously applied workers for
            // log-hub unregister at reap (the Stop/Undeploy drain
            // above keeps collecting late logs until the actor
            // exits). `applied` held the last desired workers.
            if let Some((old, _)) = self.applied.get(&tenant_id) {
                let ids: Vec<String> = old.workers.iter().map(|w| w.worker_id.clone()).collect();
                self.queue_log_cleanup(&tenant_id, &ids);
            }
            self.applied.remove(&tenant_id);
            outcome.removed.push(tenant_id);
        }
        // RV-R53.1/4: route worker/class tombstones to live actors and
        // host-level purge for absent tenants; drain the durable
        // object-store purge ledger (bounded per converge).
        self.process_deletions(desired, &seen);
        if let Some(purge) = &self.deps.purge {
            let d = purge.drain(
                crate::do_purge::DRAIN_MAX_ENTRIES,
                crate::do_purge::DRAIN_MAX_KEYS,
            );
            crate::metrics::registry().set("of_host_do_purge_pending", &[], d.pending as f64);
            outcome.purges_pending = d.pending;
        }
        // RV-R53.5: mark-and-sweep cell asset storage. Keep-set =
        // manifest digests referenced by this desired snapshot;
        // tenants absent from desired contribute no digests — their
        // unreferenced objects age out past the rollback-grace window.
        // Deleting assets is NOT tenant data destruction: manifests
        // remain re-uploadable from the control plane.
        {
            let mut keep: std::collections::BTreeMap<String, std::collections::BTreeSet<String>> =
                std::collections::BTreeMap::new();
            for tenant in &desired.tenants {
                let set = keep.entry(tenant.tenant_id.clone()).or_default();
                for w in &tenant.workers {
                    for b in &w.bindings {
                        if let snapshot_protocol::compute_desired::BindingDesired::Assets(a) = b {
                            set.insert(a.manifest_digest.clone());
                        }
                    }
                }
            }
            if let Some(rep) = assembler.sweep_assets(&keep) {
                crate::metrics::registry().set(
                    "of_host_assets_gc_deleted",
                    &[],
                    (rep.manifests_deleted + rep.objects_deleted) as f64,
                );
                if rep.manifests_deleted + rep.objects_deleted + rep.failures > 0 {
                    tracing::info!(
                        scanned = rep.scanned,
                        manifests_deleted = rep.manifests_deleted,
                        objects_deleted = rep.objects_deleted,
                        grace_kept = rep.grace_kept,
                        failures = rep.failures,
                        "asset store mark-and-sweep round"
                    );
                }
            }
        }
        self.reap_finished();
        outcome
    }

    /// RV-R53: apply signed deletion tombstones. Tenant-scope entries
    /// were already handled in `converge` (Undeploy/Stop); this routes
    /// worker/class entries to the live actor of their tenant, or to
    /// the host-level purge when no actor owns the tenant (tenant
    /// absent or actor already stopped).
    ///
    /// Issue #415: a tombstone is SUPERSEDED — and must purge
    /// nothing — when its scope is declared by the current snapshot
    /// (the workerId `team:name` was re-created) or was declared at
    /// any revision at or after the tombstone's own revision
    /// (`DeletionDesired.revision` was previously ignored here; the
    /// plane re-sends the tombstone until its cutoff, so a stale
    /// copy arriving after the worker later drops out must not
    /// purge either). A live actor still receives whole-worker
    /// tombstones for a declared worker so it can expand them to
    /// the previous incarnation's non-declared class dirs only;
    /// the host-level purge (no actor) fails closed and retains.
    pub(super) fn process_deletions(
        &mut self,
        desired: &snapshot_protocol::compute_desired::ComputeDesired,
        seen: &std::collections::HashSet<String>,
    ) {
        // Refresh last-observed-presence from THIS snapshot first.
        if desired.revision > 0 {
            for tenant in &desired.tenants {
                let bump = |map: &mut std::collections::BTreeMap<(String, String, String), u64>,
                            tenant_id: &str,
                            worker_id: &str,
                            class_key: &str,
                            revision: u64| {
                    let entry = map
                        .entry((
                            tenant_id.to_string(),
                            worker_id.to_string(),
                            class_key.to_string(),
                        ))
                        .or_insert(0);
                    *entry = (*entry).max(revision);
                };
                bump(
                    &mut self.deletion_presence_rev,
                    &tenant.tenant_id,
                    "",
                    "",
                    desired.revision,
                );
                for worker in &tenant.workers {
                    bump(
                        &mut self.deletion_presence_rev,
                        &tenant.tenant_id,
                        &worker.worker_id,
                        "",
                        desired.revision,
                    );
                }
                // Issue #452: class presence is keyed by the STORAGE
                // (defining) worker — a cross-worker workflow's ukey
                // is present under its defining worker, matching the
                // dir tombstones purge and the spec keep-set.
                for (wid, keys) in crate::assemble::tenant_worker_classes(tenant) {
                    for key in &keys {
                        bump(
                            &mut self.deletion_presence_rev,
                            &tenant.tenant_id,
                            &wid,
                            key,
                            desired.revision,
                        );
                    }
                }
            }
        }
        fn superseded(
            map: &std::collections::BTreeMap<(String, String, String), u64>,
            tenant_id: &str,
            worker_id: &str,
            class_key: &str,
            revision: u64,
        ) -> bool {
            map.get(&(
                tenant_id.to_string(),
                worker_id.to_string(),
                class_key.to_string(),
            ))
            .is_some_and(|present| revision <= *present)
        }
        // Current-snapshot keep set: `(tenant, worker)` declared,
        // and `(tenant, worker, class)` declared.
        let mut workers_present: std::collections::BTreeSet<(String, String)> =
            std::collections::BTreeSet::new();
        let mut classes_present: std::collections::BTreeSet<(String, String, String)> =
            std::collections::BTreeSet::new();
        for tenant in &desired.tenants {
            for worker in &tenant.workers {
                workers_present.insert((tenant.tenant_id.clone(), worker.worker_id.clone()));
            }
            // Issue #452: keep-set classes keyed by storage
            // (defining) worker, as in the presence bump above.
            for (wid, keys) in crate::assemble::tenant_worker_classes(tenant) {
                for key in keys {
                    classes_present.insert((tenant.tenant_id.clone(), wid.clone(), key));
                }
            }
        }
        // Issue #1373: a class key declared in the current snapshot
        // must not stay queued in the durable purge ledger from a
        // previous incarnation's tombstone. Cancel before this
        // converge's bounded drain runs.
        if let Some(purge) = &self.deps.purge {
            for (tenant_id, _worker_id, key) in &classes_present {
                if purge.cancel(key) {
                    tracing::info!(
                        tenant = %tenant_id,
                        class = %key,
                        "cancelled queued DO object purge — class declared again in desired"
                    );
                }
            }
        }
        let mut per_tenant: std::collections::BTreeMap<String, Vec<DoDeletion>> =
            std::collections::BTreeMap::new();
        for d in &desired.deletions {
            match &d.worker_id {
                None => {
                    // Tenant-scope tombstone — actionable only while the
                    // tenant is absent and no actor owns it (an active
                    // actor gets `Undeploy` in the removed-tenants path),
                    // and never when a re-created tenant superseded it.
                    if !seen.contains(&d.tenant_id)
                        && !self.supervisors.contains_key(&d.tenant_id)
                        && !superseded(
                            &self.deletion_presence_rev,
                            &d.tenant_id,
                            "",
                            "",
                            d.revision,
                        )
                    {
                        self.purge_absent_tenant(&d.tenant_id);
                    }
                }
                Some(wid) => {
                    let class_scope = d.class_key.as_deref().unwrap_or("");
                    let class_declared = d.class_key.as_ref().is_some_and(|key| {
                        classes_present.contains(&(d.tenant_id.clone(), wid.clone(), key.clone()))
                    });
                    let worker_declared =
                        workers_present.contains(&(d.tenant_id.clone(), wid.clone()));
                    if class_declared {
                        tracing::info!(
                            tenant = %d.tenant_id,
                            worker = %wid,
                            class = class_scope,
                            revision = d.revision,
                            "ignoring tombstone for a class declared in desired — superseded by re-creation"
                        );
                        continue;
                    }
                    let has_actor = self.supervisors.contains_key(&d.tenant_id);
                    if d.class_key.is_none() && worker_declared {
                        // Forward to the live actor for per-class
                        // expansion; with no actor, fail closed
                        // (retain) rather than purge_absent_worker
                        // wiping the re-created worker's classes.
                        if has_actor {
                            per_tenant
                                .entry(d.tenant_id.clone())
                                .or_default()
                                .push(DoDeletion {
                                    worker_id: wid.clone(),
                                    class_key: None,
                                    revision: d.revision,
                                });
                        } else {
                            tracing::info!(
                                tenant = %d.tenant_id,
                                worker = %wid,
                                revision = d.revision,
                                "retaining declared worker dir — stale whole-worker tombstone superseded"
                            );
                        }
                        continue;
                    }
                    if superseded(
                        &self.deletion_presence_rev,
                        &d.tenant_id,
                        wid,
                        class_scope,
                        d.revision,
                    ) {
                        tracing::info!(
                            tenant = %d.tenant_id,
                            worker = %wid,
                            class = class_scope,
                            revision = d.revision,
                            "ignoring superseded tombstone — scope declared again after it"
                        );
                        continue;
                    }
                    if has_actor {
                        per_tenant
                            .entry(d.tenant_id.clone())
                            .or_default()
                            .push(DoDeletion {
                                worker_id: wid.clone(),
                                class_key: d.class_key.clone(),
                                revision: d.revision,
                            });
                    } else {
                        match &d.class_key {
                            Some(key) => self.purge_absent_class(&d.tenant_id, wid, key),
                            None => self.purge_absent_worker(&d.tenant_id, wid),
                        }
                    }
                }
            }
        }
        for (tenant_id, list) in per_tenant {
            if let Some(handle) = self.supervisors.get(&tenant_id) {
                let _ = handle.try_send(SupervisorCmd::Deletions(list));
            }
        }
    }

    /// DO storage root for `tenant_id` (`<root>/<segment(tenant)>` —
    /// same derivation the assembler uses).
    fn do_tenant_dir(&self, tenant_id: &str) -> Option<PathBuf> {
        self.deps
            .do_storage_root
            .as_ref()
            .map(|r| r.join(of_securefs::segment_encode(tenant_id)))
    }

    /// Queue every 64-hex class dir under `worker_dir` for object-store
    /// cleanup. Returns the class keys found (tests inspect it).
    fn queue_class_dirs(&self, tenant_id: &str, worker_id: &str, worker_dir: &Path) -> usize {
        let Some(purge) = &self.deps.purge else {
            return 0;
        };
        let mut n = 0usize;
        if let Ok(entries) = std::fs::read_dir(worker_dir) {
            for e in entries.flatten() {
                if !e.file_type().is_ok_and(|t| t.is_dir()) {
                    continue;
                }
                let name = e.file_name();
                if let Some(k) = name.to_str() {
                    if k.len() == 64 && k.bytes().all(|b| b.is_ascii_hexdigit()) {
                        purge.queue(tenant_id, worker_id, k);
                        n += 1;
                    }
                }
            }
        }
        n
    }

    /// Host-level purge: whole tenant dir + every class prefix.
    /// Tombstone-authorized only — call sites verify `deletions` first.
    fn purge_absent_tenant(&mut self, tenant_id: &str) {
        let Some(dir) = self.do_tenant_dir(tenant_id) else {
            // #446: no DO storage root to purge, but the tenant's
            // workflow tombstones are independent local state.
            crate::wf_delete::remove_tenant_tombstones(&self.deps.wf_tomb_dir, tenant_id);
            return;
        };
        let mut worker_ids: Vec<String> = Vec::new();
        if let Ok(workers) = std::fs::read_dir(&dir) {
            for w in workers.flatten() {
                if !w.file_type().is_ok_and(|t| t.is_dir()) {
                    continue;
                }
                let name = w.file_name();
                if let Some(wid) = name.to_str() {
                    worker_ids.push(wid.to_string());
                    self.queue_class_dirs(tenant_id, wid, &w.path());
                }
            }
        }
        // Issue #400: no actor owns this tenant (call-site guard),
        // so its workers' log state drops with the tombstone purge
        // — best-effort by DO-dir names (workers without a DO dir
        // were queued at reap when their actor last exited).
        self.unregister_log_workers_now(&worker_ids);
        self.flush_log_cleanup(tenant_id);
        if dir.exists() {
            match std::fs::remove_dir_all(&dir) {
                Ok(()) => {
                    crate::metrics::registry().inc(
                        "of_host_do_dir_deletes_total",
                        &[("kind", "tenant")],
                        1.0,
                    );
                    crate::metrics::forget_tenant(tenant_id);
                    tracing::info!(tenant = %tenant_id, "do storage tenant dir removed (deletion tombstone)");
                }
                Err(e) => {
                    crate::metrics::registry().inc("of_host_do_sweep_failures_total", &[], 1.0);
                    tracing::warn!(tenant = %tenant_id, %e, "do storage tenant dir removal failed");
                }
            }
        }
        // #446: only once the DO tenant dir is actually gone (a
        // failed removal retries on the next converge and keeps its
        // tombstone evidence with the data).
        if !dir.exists() {
            crate::wf_delete::remove_tenant_tombstones(&self.deps.wf_tomb_dir, tenant_id);
        }
    }

    /// Host-level purge of one worker's DO dir (tombstone-authorized).
    fn purge_absent_worker(&mut self, tenant_id: &str, worker_id: &str) {
        // A tombstone is signed but its worker id is still untrusted input:
        // joining `.`/`..` or a multi-segment id into the tenant dir would
        // delete outside the worker it names.
        if !crate::wf_delete::is_single_component(worker_id) {
            tracing::warn!(
                tenant = %tenant_id,
                worker = worker_id,
                "refusing worker purge for a non-component worker id"
            );
            return;
        }
        // Issue #400: no actor owns this worker (call-site guard) —
        // its log state drops with the tombstone, even when no DO
        // storage root is configured to purge.
        self.unregister_log_workers_now(&[worker_id.to_string()]);
        let Some(tdir) = self.do_tenant_dir(tenant_id) else {
            return;
        };
        let wdir = tdir.join(worker_id);
        self.queue_class_dirs(tenant_id, worker_id, &wdir);
        // #446: class keys whose workflow tombstone dirs go with the
        // worker dir (collected before removal; the gone-check below
        // decides).
        let mut wf_keys: Vec<String> = Vec::new();
        if let Ok(entries) = std::fs::read_dir(&wdir) {
            for e in entries.flatten() {
                if !e.file_type().is_ok_and(|t| t.is_dir()) {
                    continue;
                }
                if let Some(k) = e.file_name().to_str() {
                    if k.len() == 64 && k.bytes().all(|b| b.is_ascii_hexdigit()) {
                        wf_keys.push(k.to_string());
                    }
                }
            }
        }
        if wdir.exists() {
            match std::fs::remove_dir_all(&wdir) {
                Ok(()) => {
                    crate::metrics::registry().inc(
                        "of_host_do_dir_deletes_total",
                        &[("kind", "worker")],
                        1.0,
                    );
                    crate::metrics::forget_worker(worker_id);
                    tracing::info!(
                        tenant = %tenant_id,
                        worker = worker_id,
                        "do storage worker dir removed (deletion tombstone)"
                    );
                }
                Err(e) => {
                    crate::metrics::registry().inc("of_host_do_sweep_failures_total", &[], 1.0);
                    tracing::warn!(tenant = %tenant_id, worker = worker_id, %e, "do storage worker dir removal failed");
                }
            }
        }
        if !wdir.exists() {
            for k in &wf_keys {
                crate::wf_delete::remove_class_tombstones(&self.deps.wf_tomb_dir, tenant_id, k);
            }
        }
    }

    /// Host-level purge of one class — object prefix via the ledger,
    /// then the local dir + every sibling marker/lease file naming
    /// that key (`.epoch`, `.lease-epoch`, `.final-snap-pending`,
    /// `.xfer-quarantine[.<generation>][.since]`, `-sib-*`).
    fn purge_absent_class(&mut self, tenant_id: &str, worker_id: &str, class_key: &str) {
        if !crate::wf_delete::is_single_component(worker_id) {
            tracing::warn!(
                tenant = %tenant_id,
                worker = worker_id,
                class = class_key,
                "refusing class purge for a non-component worker id"
            );
            return;
        }
        if let Some(purge) = &self.deps.purge {
            purge.queue(tenant_id, worker_id, class_key);
        }
        let Some(tdir) = self.do_tenant_dir(tenant_id) else {
            crate::wf_delete::remove_class_tombstones(&self.deps.wf_tomb_dir, tenant_id, class_key);
            return;
        };
        let wdir = tdir.join(worker_id);
        if let Ok(entries) = std::fs::read_dir(&wdir) {
            for e in entries.flatten() {
                let name = e.file_name();
                let Some(name) = name.to_str() else {
                    continue;
                };
                let base = name
                    .strip_suffix(crate::do_transfer::QUARANTINE_SINCE_SUFFIX)
                    .unwrap_or(name)
                    .strip_suffix(crate::do_transfer::QUARANTINE_SUFFIX)
                    .unwrap_or(name)
                    .strip_suffix(FINAL_PENDING_SUFFIX)
                    .unwrap_or(name);
                let owned = crate::do_transfer::quarantine_entry_class_key(name)
                    .is_some_and(|k| k == class_key)
                    || crate::do_placement::lease_entry_class_key(base) == class_key
                    || name.starts_with(&format!("{class_key}-sib-"));
                if !owned {
                    continue;
                }
                let path = e.path();
                let removed = if path.is_dir() {
                    std::fs::remove_dir_all(&path)
                } else {
                    std::fs::remove_file(&path)
                };
                match removed {
                    Ok(()) => {
                        crate::metrics::registry().inc(
                            "of_host_do_dir_deletes_total",
                            &[("kind", "class")],
                            1.0,
                        );
                        tracing::info!(
                            tenant = %tenant_id,
                            worker = worker_id,
                            entry = name,
                            "do storage class entry removed (deletion tombstone)"
                        );
                    }
                    Err(e) => {
                        crate::metrics::registry().inc("of_host_do_sweep_failures_total", &[], 1.0);
                        tracing::warn!(tenant = %tenant_id, worker = worker_id, %e, "do storage class entry removal failed");
                    }
                }
            }
        }
        // #446: once the local class dir is actually gone, its
        // workflow tombstone dir goes too.
        if !wdir.join(class_key).exists() {
            crate::wf_delete::remove_class_tombstones(&self.deps.wf_tomb_dir, tenant_id, class_key);
        }
    }

    /// Remove finished (Stopped) supervisors from the registry and join
    /// their tasks.
    pub fn reap_finished(&mut self) {
        let finished: Vec<String> = self
            .supervisors
            .iter()
            .filter(|(_, h)| h.is_finished())
            .map(|(t, _)| t.clone())
            .collect();
        for tenant_id in finished {
            if let Some(handle) = self.supervisors.remove(&tenant_id) {
                self.registry.remove(&tenant_id);
                // Issue #400: the actor exited (Stop/Undeploy drain
                // complete) — its workers' log state drops now.
                self.flush_log_cleanup(&tenant_id);
                tokio::spawn(handle.join());
            }
        }
    }

    /// Number of live tenant supervisors. Callers sizing an outer
    /// teardown timeout around [`Self::shutdown_all`] need this: each
    /// wedged tenant adds up to a 500 ms abort-and-join tail AFTER
    /// the shared `deadline` has passed, so the tail grows with the
    /// tenant count, not with any fixed margin.
    pub fn supervisor_count(&self) -> usize {
        self.supervisors.len()
    }

    /// Stop every tenant and join all actors; each tenant's own drain cap
    /// applies, bounded globally by `deadline` (excess tenants are
    /// force-killed by their drain deadlines — the bound is structural).
    pub async fn shutdown_all(&mut self, deadline: Duration) {
        for handle in self.supervisors.values() {
            let _ = handle.try_send(SupervisorCmd::Stop);
        }
        let end = Instant::now() + deadline;
        let handles: Vec<(String, SupervisorHandle)> = self.supervisors.drain().collect();
        for (tenant_id, mut handle) in handles {
            let remain = end.saturating_duration_since(Instant::now());
            if tokio::time::timeout(remain.max(Duration::from_millis(1)), &mut handle.task)
                .await
                .is_err()
            {
                // T34f2/R2: abort the wedged actor — dropping its task
                // drops the Actor's generations and their GroupChild
                // guards, which SIGKILL the process groups — children
                // die on OUR deadline instead of lingering to the
                // runtime teardown (or surviving it entirely).
                tracing::warn!(
                    tenant = %tenant_id,
                    "tenant supervisor did not stop within the shutdown deadline; aborting"
                );
                handle.task.abort();
                // Await the abort completing — the task's drop runs
                // GroupChild guards which SIGKILL the process groups;
                // returning before that drop could let the process
                // exit with children mid-flight.
                let _ = tokio::time::timeout(Duration::from_millis(500), &mut handle.task).await;
            }
            self.registry.remove(&tenant_id);
            self.flush_log_cleanup(&tenant_id);
        }
        self.applied.clear();
    }

    /// Next generation from the SHARED monotone counter — actor retry
    /// reassembly draws from the same space so `gen-<n>` dirs can never
    /// collide across converge and retry paths (T13/H2).
    fn next_gen(&mut self, _tenant_id: &str) -> u64 {
        self.deps.gen_counter.fetch_add(1, Ordering::Relaxed) + 1
    }

    /// Registry accessor.
    pub fn registry(&self) -> Arc<TenantRegistry> {
        self.registry.clone()
    }
}
