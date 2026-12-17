//! Assembly: `compute.desired` tenant fragment + version bundles +
//! runtime params → a materialized [`TenantLaunchSpec`].
//!
//! One generation = one `gen-<n>` directory under
//! `work_root/<seg(tenant)>/` holding the rendered config, embedded
//! modules, and (capnp mode) the per-generation socket dir — so a version
//! switch never mutates the serving generation's files.
//!
//! Two emit modes:
//!
//! - [`EmitMode::Capnp`]: render `config.capnp` via `of-config`, worker
//!   sockets are `unix:<gen>/sock/<workerId>.sock`, `--external-addr` and
//!   secret `env` come from `RenderedConfig`. This is the production
//!   shape (never launched in tests).
//! - [`EmitMode::StubJson`]: write `stub-config.json`
//!   (`{"sockets": {"sock-<id>": "tcp:127.0.0.1:0"}}`) for
//!   `of-stub-workerd`; endpoints are loopback TCP port 0 (the sandbox
//!   forbids unix `bind()`). Dev/test only.
//!
//! `config_digest` is a semantic fingerprint of
//! `{tenant, revision-independent params}` — per-generation paths (socket
//! dir) are excluded so identical desired state never restarts a serving
//! generation.

use crate::artifact::{sha256_hex, ArtifactError, BundleCache, BundleSource};
use crate::endpoint::WorkerEndpoint;
use crate::render_inputs::{
    inputs_material_for, tenant_render_inputs, RenderInputs, RenderInputsProvider,
};
use crate::spec::{ResourceLimits, TenantLaunchSpec};
use crate::supervisor::TenantAssembler;
use of_config::{render_tenant_config, EmbedKind, RuntimeParams, TenantRenderInput, VersionBundle};
use snapshot_protocol::compute_desired::TenantDesired;
use std::collections::BTreeMap;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;

/// What to emit into the generation directory.
#[derive(Clone, Debug)]
pub enum EmitMode {
    // NOTE: variant order matters for the cfg'd StubJson below.
    /// Production `config.capnp` with unix worker sockets.
    Capnp {
        /// Static render params; `socket_dir` is overridden per
        /// generation, `secrets` resolve through to `env`.
        params: RuntimeParams,
    },
    /// `of-stub-workerd` JSON manifest with loopback TCP sockets
    /// (dev/test only — never for production; compiled out unless the
    /// `dev-stub` feature is enabled).
    #[cfg(feature = "dev-stub")]
    StubJson,
}

/// Assembly failures — constant field names only.
#[derive(Debug, thiserror::Error)]
pub enum AssembleError {
    /// Bundle/object fetch or digest verification failed.
    #[error("artifact: {0}")]
    Artifact(#[from] ArtifactError),
    /// `config.capnp` rendering failed.
    #[error("render: {0}")]
    Render(#[from] of_config::ConfigError),
    /// Materialization I/O failed.
    #[error("io: {0}")]
    Io(#[source] io::Error),
    /// T17/F1: render inputs (vars/secrets) could not be loaded —
    /// typed `render-inputs-unavailable` on readyz/ACK.
    #[error("render inputs: {0}")]
    Inputs(#[from] crate::render_inputs::RenderInputsError),
    /// The tenant holds no isolation uid: the uid range is full, the
    /// uid registry is unusable, or the desired set was never synced —
    /// typed `isolation-uid-collision` on readyz/ACK.
    #[error("isolation: {0}")]
    Isolation(String),
    /// T31g/G1.4: launch-time flag consistency — the rendered config
    /// demands a workerd CLI flag the host config doesn't carry.
    /// Fail closed before the generation is written.
    #[error("launch args: {0}")]
    LaunchArgs(&'static str),
}

/// The [`TenantAssembler`] implementation used by `SupervisorHost`.
pub struct Assembler {
    workerd_binary: PathBuf,
    work_root: PathBuf,
    cache: Arc<BundleCache>,
    source: Arc<dyn BundleSource>,
    mode: EmitMode,
    base_env: BTreeMap<String, String>,
    limits: ResourceLimits,
    extra_args: Vec<String>,
    /// T13/L3: keyed pepper for secret fingerprinting.
    secret_pepper: [u8; 32],
    /// W3-r2: per-process pepper for wfops facade tokens
    /// (`HMAC-SHA256(pepper, "of-wfop:"+uniqueKey)`). In-process only
    /// — restart rotates every rendered token; the op channel never
    /// carries token material.
    wfop_pepper: [u8; 32],
    /// T13/M2: per-tenant uid/gid isolation (`None` = dev mode,
    /// children run with host ids — production must configure a
    /// range). `Err` = the configured registry could not be opened;
    /// every tenant then fails closed.
    uid_registry: Option<Result<of_securefs::UidRegistry, String>>,
    /// The uid of every desired tenant, allocated from the registry by
    /// [`Self::sync_desired_tenants`] once per converge. `None` = never
    /// synced and `Some(Err)` = the registry failed: with isolation
    /// configured either way every tenant fails closed.
    tenant_uids: std::sync::Mutex<Option<Result<of_securefs::UidAllocation, String>>>,
    /// T17/F1: hot render inputs (vars + secrets), loaded once per
    /// converge — never a startup snapshot.
    inputs: Arc<dyn RenderInputsProvider>,
    /// T21: assets materializer — absent means ASSETS bindings fail
    /// closed at assemble (undeclared capability is never guessed).
    asset_sync: Option<Arc<crate::asset_sync::AssetSync>>,
    /// P3c-1: DO storage root (`doStorageDir` — a of-data volume
    /// path). `None` ⇒ tenants declaring `durableObjectClasses` fail
    /// closed at assemble (undeclared capability, never guessed).
    do_storage_root: Option<PathBuf>,
    /// W6: control-listen address (`127.0.0.1:port`) — forwarded to
    /// `params.wf_delete_addr` so the per-worker loopback shim can
    /// reach `wf_delete::router` via the `of-wfdel` external service.
    /// `None` = no control listener → shim degrades to explicit 501.
    wf_delete_addr: Option<String>,
    /// Worker-log hub + control address: tail workers are rendered
    /// only when BOTH are set (fail closed otherwise).
    log_hub: Option<Arc<crate::logs::LogHub>>,
    /// Effective cell identity for log outcome metadata (`colo`).
    log_tail_cell_id: Option<String>,
    /// Instance-wide request body capture kill switch (#478).
    request_body_kill_switch: bool,
    /// C1: unix-socket root for the per-tenant Cache API service —
    /// `<root>/<seg(tenant)>.sock` drives BOTH the emitted
    /// `params.cache_addr` (`--external-addr`) and the supervisor's
    /// listener bind (`cache::tenant_socket_path`, single
    /// derivation). `None` ⇒ no `cacheApiOutbound` → `caches.*`
    /// throws `No Cache was configured` (explicit, fail closed).
    cache_root: Option<PathBuf>,
    /// AE: unix-socket root for per-tenant Analytics Engine ingest —
    /// `<root>/<seg(tenant)>.sock` drives `params.ae_addr` and the
    /// supervisor's listener bind (`ae::tenant_socket_path`, single
    /// derivation). `None` ⇒ `analyticsEngine` bindings fail the
    /// render closed (`aeAddr`).
    ae_root: Option<PathBuf>,
    /// H5-r1: provider listener directory — the binding-backend
    /// `--external-addr` is derived PER TENANT as
    /// `of_securefs::socket_path(dir, tenant)` (byte-identical to the
    /// socket the provider binds and scopes tenant identity by). A
    /// verbatim single socket would route every tenant through ONE
    /// tenant's listener — cross-tenant authorization. `None` keeps
    /// the verbatim `params.binding_backend_socket` (standalone
    /// single-tenant contract only).
    binding_backend_dir: Option<PathBuf>,
    /// M2.2: per-tenant container-agent socket directory. The agent binds
    /// `<dir>/<seg(tenant)>.sock`; rendering uses the same derivation, so
    /// workerd never learns the host Docker socket path.
    container_agent_dir: Option<PathBuf>,
    /// Standalone containers: runner socket root
    /// (`<dir>/<tenantId>/<containerId>/<portName>.sock`) that
    /// `containerService` bindings render to. Absent ⇒ such workers are
    /// excluded at render (fail closed).
    container_runtime_dir: Option<PathBuf>,
    /// Per-worker quotas capability (`render.quotas`): when false, a
    /// worker declaring an enforceable limit fails the assemble
    /// (`CONFIG_QUOTA_UNSUPPORTED`) — the old generation keeps serving,
    /// never a silently unlimited new one. Defaults ON (the pinned
    /// workerd carries the limits patch); see [`Self::with_quotas`].
    quotas: bool,
}

/// T13/M2: per-tenant uid/gid assignment from a configured range,
/// gid = uid. Uids come from the persistent registry at
/// `uid_registry` ([`of_securefs::UidRegistry`]): a tenant keeps the
/// uid it was first given, and two distinct tenants never hold the
/// same uid. The host is the registry's only writer; the provider and
/// the container agent read the same file.
#[derive(Clone, Debug)]
pub struct IsolationPolicy {
    /// First allocatable uid/gid.
    pub base: u32,
    /// Range size — the uid space is `[base, base + span)`.
    pub span: u32,
    /// Registry file (tenant -> uid), shared read-only with the
    /// provider and the container agent.
    pub uid_registry: std::path::PathBuf,
}

impl Assembler {
    /// New assembler.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        workerd_binary: PathBuf,
        work_root: PathBuf,
        cache: Arc<BundleCache>,
        source: Arc<dyn BundleSource>,
        mode: EmitMode,
        base_env: BTreeMap<String, String>,
        limits: ResourceLimits,
        extra_args: Vec<String>,
        inputs: Arc<dyn RenderInputsProvider>,
    ) -> Self {
        Self::new_with_assets(
            workerd_binary,
            work_root,
            cache,
            source,
            mode,
            base_env,
            limits,
            extra_args,
            inputs,
            None,
        )
    }

    /// T21: assembler with an assets materializer.
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_assets(
        workerd_binary: PathBuf,
        work_root: PathBuf,
        cache: Arc<BundleCache>,
        source: Arc<dyn BundleSource>,
        mode: EmitMode,
        base_env: BTreeMap<String, String>,
        limits: ResourceLimits,
        extra_args: Vec<String>,
        inputs: Arc<dyn RenderInputsProvider>,
        asset_sync: Option<Arc<crate::asset_sync::AssetSync>>,
    ) -> Self {
        Self {
            workerd_binary,
            work_root,
            cache,
            source,
            mode,
            base_env,
            limits,
            extra_args,
            inputs,
            asset_sync,
            uid_registry: None,
            tenant_uids: std::sync::Mutex::new(None),
            // T13/L3: per-process keyed pepper — secret values are
            // hashed `pepper || tenant || ref || value`, so a leaked
            // digest can never be used to dictionary-check secret
            // guesses (unsalted sha256 allowed exactly that).
            secret_pepper: random_pepper(),
            wfop_pepper: random_pepper(),
            do_storage_root: None,
            wf_delete_addr: None,
            log_hub: None,
            log_tail_cell_id: None,
            request_body_kill_switch: false,
            cache_root: None,
            ae_root: None,
            binding_backend_dir: None,
            container_agent_dir: None,
            container_runtime_dir: None,
            quotas: true,
        }
    }

    /// P3c-1: set the DO storage root (`doStorageDir` host config).
    /// Must be called before the first `assemble` — a DO tenant
    /// without a configured root fails closed at assemble.
    pub fn with_do_storage(mut self, root: PathBuf) -> Self {
        self.do_storage_root = Some(root);
        self
    }

    /// W6: address of this host's control listener — the `of-wfdel`
    /// external service targets it. Must be called before the first
    /// `assemble`; leaving it unset keeps the shim's explicit-501
    /// degraded path.
    /// C1: enable the tenant Cache API — every rendered tenant gets
    /// `cacheApiOutbound` on `<root>/<seg(tenant)>.sock` (the
    /// supervisor binds the same path via `cache::tenant_socket_path`).
    pub fn with_cache_root(mut self, root: PathBuf) -> Self {
        self.cache_root = Some(root);
        self
    }

    /// AE: enable Analytics Engine ingest — tenants declaring
    /// `analyticsEngine` bindings get per-dataset `external` services
    /// resolving to `<root>/<seg(tenant)>.sock` (the supervisor binds
    /// the same path via `ae::tenant_socket_path`). Unset ⇒ the
    /// render fails closed (`aeAddr`) for AE-carrying tenants.
    pub fn with_ae_root(mut self, root: PathBuf) -> Self {
        self.ae_root = Some(root);
        self
    }

    /// H5-r1: provider listener directory — per-tenant
    /// `binding-backend` derivation (`of_securefs::socket_path`,
    /// the same helper the provider binds with). See the field doc.
    pub fn with_binding_backend_dir(mut self, dir: PathBuf) -> Self {
        self.binding_backend_dir = Some(dir);
        self
    }

    /// M2.2: enable container rendering through per-tenant agent sockets.
    /// Absent leaves standalone/verbatim params behavior; a tenant declaring
    /// containers without a complete runtime triple fails closed at render.
    pub fn with_container_agent_dir(mut self, dir: PathBuf) -> Self {
        self.container_agent_dir = Some(dir);
        self
    }

    /// Standalone containers: the runner's per-port socket root, shared
    /// with ingress (`render.container_runtime_dir`).
    pub fn with_container_runtime_dir(mut self, dir: PathBuf) -> Self {
        self.container_runtime_dir = Some(dir);
        self
    }

    /// Enable worker log collection (needs `with_wf_delete_addr` — the
    /// sink shares the control listener).
    pub fn with_log_hub(
        mut self,
        hub: Arc<crate::logs::LogHub>,
        cell_id: impl Into<String>,
    ) -> Self {
        self.log_hub = Some(hub);
        self.log_tail_cell_id = Some(cell_id.into());
        self
    }

    /// Instance-wide request body capture kill switch (#478): true
    /// disables capture for every worker on this host, regardless of
    /// per-worker settings.
    pub fn with_request_body_capture_kill_switch(mut self, enabled: bool) -> Self {
        self.request_body_kill_switch = enabled;
        self
    }

    pub fn with_wf_delete_addr(mut self, addr: impl Into<String>) -> Self {
        self.wf_delete_addr = Some(addr.into());
        self
    }

    /// Per-worker quotas capability (`render.quotas`): only a host whose
    /// `workerdBinary` carries the OF limits patch may keep it on
    /// (default). See the field doc.
    pub fn with_quotas(mut self, enabled: bool) -> Self {
        self.quotas = enabled;
        self
    }

    /// T13/M2: enable per-tenant uid/gid isolation. Must be called
    /// before the first `assemble` — production startup requires it.
    pub fn with_isolation(mut self, policy: IsolationPolicy) -> Self {
        self.uid_registry = Some(
            of_securefs::UidRegistry::new(policy.uid_registry, policy.base, policy.span)
                .map_err(|e| e.to_string()),
        );
        self
    }

    /// Allocate (or look up) the uid of every tenant in the CURRENT
    /// desired set — called once per converge, before any assembly.
    /// New tenants are registered under the registry lock; registered
    /// tenants keep their uid whatever else is in the set, so a newly
    /// added tenant can never take an existing tenant's uid or make it
    /// unavailable. Tenants that leave the set keep their uid reserved.
    pub fn sync_desired_tenants(&self, tenant_ids: &[String]) {
        let Some(registry) = &self.uid_registry else {
            return;
        };
        let verdict = match registry {
            Err(e) => Err(format!("uid registry unusable: {e}")),
            Ok(registry) => registry
                .allocate(tenant_ids)
                .map_err(|e| format!("uid registry {}: {e}", registry.path().display())),
        };
        match &verdict {
            Ok(allocation) if !allocation.exhausted.is_empty() => {
                crate::metrics::registry().set(
                    "of_host_isolation_uid_refusals",
                    &[],
                    allocation.exhausted.len() as f64,
                );
                tracing::error!(
                    tenants = ?allocation.exhausted,
                    "isolation uid range full — refusing tenants that hold no uid"
                );
            }
            Ok(_) => {
                // Gauge, not an ever-growing counter: report the
                // CURRENT refusal count on every converge so an alert
                // reflects the desired set, not process uptime.
                crate::metrics::registry().set("of_host_isolation_uid_refusals", &[], 0.0);
            }
            Err(error) => {
                crate::metrics::registry().set(
                    "of_host_isolation_uid_refusals",
                    &[],
                    tenant_ids.len() as f64,
                );
                tracing::error!(%error, "isolation uid registry failed — refusing every tenant");
            }
        }
        if let Ok(mut slot) = self.tenant_uids.lock() {
            *slot = Some(verdict);
        }
    }

    /// Resolve the per-tenant uid for `tenant` from the allocation of
    /// the last [`Self::sync_desired_tenants`]; fails closed when the
    /// tenant holds no uid (range full, registry failed) or when the
    /// desired set was never synced under an isolation policy.
    fn isolation_for(
        &self,
        tenant: &str,
    ) -> Result<Option<crate::spec::TenantIsolation>, AssembleError> {
        if self.uid_registry.is_none() {
            return Ok(None);
        }
        let uids = self
            .tenant_uids
            .lock()
            .map_err(|_| AssembleError::Io(std::io::Error::other("isolation uid allocation")))?;
        let allocation = match &*uids {
            None => {
                return Err(AssembleError::Isolation(format!(
                    "isolation desired set never synced — refusing {tenant}"
                )));
            }
            Some(Err(error)) => {
                return Err(AssembleError::Isolation(format!(
                    "{error} — refusing {tenant}"
                )));
            }
            Some(Ok(allocation)) => allocation,
        };
        let Some(&uid) = allocation.uids.get(tenant) else {
            return Err(AssembleError::Isolation(format!(
                "isolation uid range full: {tenant} holds no uid"
            )));
        };
        Ok(Some(crate::spec::TenantIsolation { uid, gid: uid }))
    }

    /// Params fingerprint = static render params + FRESH render
    /// inputs (T17/F1). The inputs are loaded here — a provider
    /// failure makes the fingerprint uncomputable and converge fails
    /// closed (`render-inputs-unavailable`), never a stale digest.
    fn fingerprint(&self, tenant_id: Option<&str>) -> Result<String, AssembleError> {
        let inputs = self.inputs.load().inspect_err(|_| {
            crate::metrics::registry().inc("of_host_render_inputs_unavailable", &[], 1.0);
        })?;
        Ok(self.fingerprint_from(&inputs, tenant_id))
    }

    /// Fingerprint over an already loaded snapshot — the converge
    /// loads the union once per tick and reuses it for every tenant
    /// (and for the one tenant that actually assembles).
    fn fingerprint_from(&self, inputs: &RenderInputs, tenant_id: Option<&str>) -> String {
        match &self.mode {
            #[cfg(feature = "dev-stub")]
            EmitMode::StubJson => {
                // The stub has no config text — but its injected env
                // comes from the same inputs, so the fingerprint must
                // still turn over on any var/secret change.
                let mut material = b"stub-v1".to_vec();
                inputs_material_for(inputs, tenant_id, &self.secret_pepper, &mut material);
                sha256_hex(&material)
            }
            EmitMode::Capnp { params } => {
                let mut material = b"v1".to_vec();
                inputs_material_for(inputs, tenant_id, &self.secret_pepper, &mut material);
                let mut system: Vec<_> = params
                    .system_workers
                    .iter()
                    .map(|s| {
                        let mut mods: Vec<_> = s
                            .modules
                            .iter()
                            .map(|m| (m.name.clone(), m.digest.clone()))
                            .collect();
                        mods.sort();
                        (
                            s.service_name.clone(),
                            s.main_module.clone(),
                            s.needs_binding_backend,
                            // cpuMs/memoryMb/subRequests feed the
                            // rendered `limits` group — a budget-only
                            // manifest change must rekey the fingerprint
                            // or the stale generation is reused.
                            s.cpu_ms,
                            s.memory_mb,
                            s.sub_requests,
                            mods,
                        )
                    })
                    .collect();
                system.sort();
                if let Ok(encoded) = serde_json::to_vec(&(
                    &params.binding_backend_socket,
                    &params.egress.service,
                    &params.deny_outbound.service,
                    &params.egress_policy.to_policy_json().unwrap_or_default(),
                    &params.facades.kv.service,
                    &params.facades.r2.service,
                    &params.facades.assets.service,
                    &params.facades.pg.service,
                    &params.system_compat_date,
                    &params.system_compat_flags,
                    &system,
                    // C1: cache root presence flips `cacheApiOutbound`
                    // on every tenant — it must rekey the render
                    // fingerprint or a toggled config would reuse a
                    // stale generation digest.
                    &self.cache_root,
                    // AE: the AE socket root rewrites every
                    // AE-carrying tenant's `ae_addr` — same rekey
                    // rule as cache_root.
                    &self.ae_root,
                    // H5-r1: the binding-backend dir rewrites every
                    // tenant's `binding_backend_socket` — same rekey
                    // rule as cache_root.
                    &self.binding_backend_dir,
                )) {
                    material.extend_from_slice(&encoded);
                }
                // M2.2: container-agent root/image rewrites container tenants'
                // engine wiring — length-prefix each piece so concatenation
                // cannot alias distinct tuples.
                for piece in [
                    self.container_agent_dir
                        .as_ref()
                        .map(|p| p.to_string_lossy().into_owned())
                        .unwrap_or_default(),
                    params.container_egress_interceptor_image.clone(),
                    params.container_agent_socket.clone(),
                    params.container_session_id.clone(),
                    self.container_runtime_dir
                        .as_ref()
                        .map(|p| p.to_string_lossy().into_owned())
                        .unwrap_or_default(),
                ] {
                    material.extend_from_slice(&(piece.len() as u64).to_be_bytes());
                    material.extend_from_slice(piece.as_bytes());
                }
                sha256_hex(&material)
            }
        }
    }

    fn fetch_bundle(&self, digest: &str) -> Result<VersionBundle, AssembleError> {
        Ok(self
            .cache
            .get_or_fetch_bundle(digest, self.source.as_ref())?)
    }
}

impl TenantAssembler for Assembler {
    fn sync_desired_tenants(&self, tenant_ids: &[String]) {
        Assembler::sync_desired_tenants(self, tenant_ids)
    }

    fn isolation_required(&self) -> bool {
        self.uid_registry.is_some()
    }

    fn params_fingerprint(&self) -> Result<String, AssembleError> {
        self.fingerprint(None)
    }

    fn tenant_params_fingerprint(&self, tenant_id: &str) -> Result<String, AssembleError> {
        self.fingerprint(Some(tenant_id))
    }

    fn load_render_inputs(&self) -> Result<Option<RenderInputs>, AssembleError> {
        Ok(Some(self.inputs.load()?))
    }

    fn tenant_params_fingerprint_with(
        &self,
        tenant_id: &str,
        inputs: &RenderInputs,
    ) -> Result<String, AssembleError> {
        Ok(self.fingerprint_from(inputs, Some(tenant_id)))
    }

    fn sweep_assets(
        &self,
        keep: &std::collections::BTreeMap<String, std::collections::BTreeSet<String>>,
    ) -> Option<of_provider::assets::AssetGcReport> {
        Assembler::sweep_assets(self, keep)
    }

    fn assemble(
        &self,
        tenant: &TenantDesired,
        revision: u64,
        generation: u64,
    ) -> Result<TenantLaunchSpec, AssembleError> {
        let inputs = self.inputs.load().inspect_err(|_| {
            crate::metrics::registry().inc("of_host_render_inputs_unavailable", &[], 1.0);
        })?;
        self.assemble_with_loaded_inputs(tenant, revision, generation, &inputs)
    }

    fn assemble_with_inputs(
        &self,
        tenant: &TenantDesired,
        revision: u64,
        generation: u64,
        inputs: &RenderInputs,
    ) -> Result<TenantLaunchSpec, AssembleError> {
        self.assemble_with_loaded_inputs(tenant, revision, generation, inputs)
    }
}

impl Assembler {
    /// Assemble one generation from a render-input snapshot already
    /// loaded by the converge. Only this tenant's slice reaches the
    /// renderer, so assembling N tenants does not clone N copies of
    /// every other tenant's vars and secrets.
    fn assemble_with_loaded_inputs(
        &self,
        tenant: &TenantDesired,
        revision: u64,
        generation: u64,
        inputs: &RenderInputs,
    ) -> Result<TenantLaunchSpec, AssembleError> {
        if tenant.workers.is_empty() {
            return Err(AssembleError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "tenant has no workers",
            )));
        }
        let inputs = tenant_render_inputs(inputs, &tenant.tenant_id);
        let seg = of_securefs::segment_encode(&tenant.tenant_id);
        let gen_dir = self.work_root.join(&seg).join(format!("gen-{generation}"));
        of_securefs::ensure_secure_dir(&gen_dir).map_err(AssembleError::Io)?;

        let built = self.assemble_after_dir(tenant, revision, generation, &gen_dir, &inputs);
        match built {
            Ok(spec) => Ok(spec),
            Err(error) => {
                // T25/L17: a failed assemble's gen dir is never
                // referenced by anything — remove it immediately so a
                // retry loop cannot pile up gen-1..gen-N garbage.
                let _ = std::fs::remove_dir_all(&gen_dir);
                Err(error)
            }
        }
    }

    /// Assemble body once `gen_dir` exists — kept on the inherent
    /// impl (trait impls cannot carry extra methods).
    fn assemble_after_dir(
        &self,
        tenant: &TenantDesired,
        revision: u64,
        generation: u64,
        gen_dir: &std::path::Path,
        inputs: &RenderInputs,
    ) -> Result<TenantLaunchSpec, AssembleError> {
        // Per-worker quotas: a cell whose workerd has no `limits`
        // enforcement must never host a tenant that declared one. The
        // check runs before any generation bytes are written, so the
        // previous generation keeps serving (fail closed).
        of_config::ensure_quotas_enforceable(tenant, self.quotas)?;
        // T21: ASSETS bindings must be materialized BEFORE launch —
        // manifest + every object verified into the provider-shared
        // store. Any gap (missing bytes, digest mismatch, poisoned
        // store, no sync configured) fails the assemble: the old
        // generation keeps serving (render-inputs-unavailable pattern).
        for worker in &tenant.workers {
            for binding in &worker.bindings {
                if let snapshot_protocol::compute_desired::BindingDesired::Assets(a) = binding {
                    let sync = self.asset_sync.as_ref().ok_or_else(|| {
                        AssembleError::Artifact(ArtifactError::Unavailable(
                            "assets binding declared but no asset store configured".into(),
                        ))
                    })?;
                    let ok = sync.ensure(&tenant.tenant_id, &a.manifest_digest);
                    crate::metrics::registry().inc(
                        "of_host_asset_sync_total",
                        &[("outcome", if ok.is_ok() { "ok" } else { "failed" })],
                        1.0,
                    );
                    ok.map_err(AssembleError::Artifact)?;
                }
            }
        }

        let mut spec = match &self.mode {
            #[cfg(feature = "dev-stub")]
            EmitMode::StubJson => self.assemble_stub(tenant, generation, gen_dir, inputs)?,
            EmitMode::Capnp { params } => {
                self.assemble_capnp(tenant, revision, params, generation, gen_dir, inputs)?
            }
        };
        // Spec digest: semantic fingerprint of the tenant fragment +
        // params + FRESH inputs, generation-path independent. `inputs`
        // is this tenant's slice, so no further filtering is needed.
        spec.config_digest = spec_fingerprint(tenant, &self.fingerprint_from(inputs, None));
        Ok(spec)
    }

    fn sweep_assets(
        &self,
        keep: &std::collections::BTreeMap<String, std::collections::BTreeSet<String>>,
    ) -> Option<of_provider::assets::AssetGcReport> {
        self.asset_sync.as_ref().map(|s| s.sweep(keep))
    }
}

/// T13/L3: 32 bytes of per-process keyed material from the OS RNG —
/// in-memory only, never persisted or logged. This is key material for
/// secret fingerprints and wfops facade tokens, so there is no time/pid
/// fallback: when the OS entropy source cannot be read the host fails
/// closed before any tenant generation is assembled.
fn random_pepper() -> [u8; 32] {
    random_pepper_with(|buf| {
        std::fs::File::open("/dev/urandom").and_then(|mut f| std::io::Read::read_exact(&mut f, buf))
    })
}

fn random_pepper_with(fill: impl FnOnce(&mut [u8; 32]) -> io::Result<()>) -> [u8; 32] {
    let mut buf = [0u8; 32];
    fill(&mut buf).unwrap_or_else(|error| {
        panic!("failed to read OS randomness for tenant key material: {error}")
    });
    buf
}

/// T13/M2: hand the generation dir to the tenant uid (0700) when we
/// can — i.e. running as root on unix. Non-root hosts leave the dir
/// owned by the host; the launcher then fails closed on spawn.
#[cfg(unix)]
pub(crate) fn chown_gen_dir(
    dir: &std::path::Path,
    isolation: Option<crate::spec::TenantIsolation>,
) -> Result<(), AssembleError> {
    use std::os::unix::fs::PermissionsExt;
    if isolation.is_none() {
        return Ok(());
    }
    // SAFETY: geteuid(2) has no preconditions and cannot fail.
    if unsafe { libc::geteuid() } == 0 {
        chown_isolated(dir, isolation)?;
    }
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(AssembleError::Io)
}

#[cfg(not(unix))]
pub(crate) fn chown_gen_dir(
    _dir: &std::path::Path,
    _isolation: Option<crate::spec::TenantIsolation>,
) -> Result<(), AssembleError> {
    Ok(())
}

/// MIG-13-r2: the same ownership handoff as [`chown_gen_dir`] for a
/// single file — no mode change (the caller's `atomic_write` mode
/// contract, 0600 for the secret-bearing live config, stands). The
/// prewarm live config and swap-time rewrite must be readable by the
/// tenant-uid child under isolation.
#[cfg(unix)]
pub(crate) fn chown_isolated(
    path: &std::path::Path,
    isolation: Option<crate::spec::TenantIsolation>,
) -> Result<(), AssembleError> {
    let Some(iso) = isolation else {
        return Ok(());
    };
    // SAFETY: geteuid(2) has no preconditions and cannot fail.
    if unsafe { libc::geteuid() } == 0 {
        let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())
            .map_err(|_| AssembleError::Io(io_err("isolated path")))?;
        // SAFETY: path is a valid NUL-terminated CString; uid/gid are plain integers and the result is checked.
        if unsafe { libc::chown(c.as_ptr(), iso.uid, iso.gid) } != 0 {
            return Err(AssembleError::Io(std::io::Error::last_os_error()));
        }
    }
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn chown_isolated(
    _path: &std::path::Path,
    _isolation: Option<crate::spec::TenantIsolation>,
) -> Result<(), AssembleError> {
    Ok(())
}

#[cfg(unix)]
fn io_err(msg: &'static str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidInput, msg)
}

/// Semantic spec fingerprint `{tenant, params}` — the value stamped
/// into `TenantLaunchSpec::config_digest`. Public so the converger can
/// publish the EXPECTED fingerprint without a successful assemble
/// (T15/R2): a failed assemble must still leave `expected != serving`.
pub fn spec_fingerprint(tenant: &TenantDesired, params_fp: &str) -> String {
    let encoded = serde_json::to_vec(&(tenant, params_fp)).unwrap_or_default();
    sha256_hex(&encoded)
}

impl Assembler {
    /// Stub mode: `stub-config.json` + loopback TCP endpoints (port 0 —
    /// the stub reports the bound port via its control-fd listen event).
    #[cfg(feature = "dev-stub")]
    fn assemble_stub(
        &self,
        tenant: &TenantDesired,
        generation: u64,
        gen_dir: &std::path::Path,
        inputs: &RenderInputs,
    ) -> Result<TenantLaunchSpec, AssembleError> {
        // T15/B2: the stub path honors the same artifact contract as
        // capnp — every declared `artifactDigest` must be fetched and
        // verified before the generation may launch (a stub that skips
        // the fetch would let the e2e "prove" a delivery that never
        // could have produced code).
        for worker in &tenant.workers {
            self.fetch_bundle(&worker.active_version.artifact_digest)?;
        }
        let mut sockets = serde_json::Map::new();
        let mut endpoints = BTreeMap::new();
        let mut qconsumer_endpoints = BTreeMap::new();
        let mut cron_endpoints = BTreeMap::new();
        for worker in &tenant.workers {
            let socket = format!("sock-{}", worker.worker_id);
            let endpoint = WorkerEndpoint::Tcp("127.0.0.1:0".parse().expect("loopback"));
            sockets.insert(
                socket,
                serde_json::Value::String(endpoint.control_address()),
            );
            endpoints.insert(worker.worker_id.clone(), endpoint);
            // T37b: consumer dispatch endpoint — same contract surface as
            // capnp mode (`sock-qconsumer-<id>`); the stub binds it like
            // any other declared socket.
            if !worker.queue_consumers.is_empty() {
                let qsocket = format!("sock-qconsumer-{}", worker.worker_id);
                let qendpoint = WorkerEndpoint::Tcp("127.0.0.1:0".parse().expect("loopback"));
                sockets.insert(
                    qsocket,
                    serde_json::Value::String(qendpoint.control_address()),
                );
                qconsumer_endpoints.insert(worker.worker_id.clone(), qendpoint);
            }
            // CR1/MANUAL-RUN: cron dispatch endpoint — same contract
            // surface as capnp (`sock-cron-<id>`); unconditional so
            // triggerless workers can receive ad hoc manual runs.
            let csocket = format!("sock-cron-{}", worker.worker_id);
            let cendpoint = WorkerEndpoint::Tcp("127.0.0.1:0".parse().expect("loopback"));
            sockets.insert(
                csocket,
                serde_json::Value::String(cendpoint.control_address()),
            );
            cron_endpoints.insert(worker.worker_id.clone(), cendpoint);
        }
        // T17/F1: the stub honors the SAME render-inputs contract as
        // capnp — secret bindings resolve tenant-scoped into
        // `spec.env` (env-only, identical `OF_S_*` names), and vars
        // are injected as `OF_VAR_<binding>` so dev/smoke tests can
        // observe them (values never enter the stub config file).
        let env = of_config::resolve_tenant_env(tenant, &inputs.vars, &inputs.secrets)
            .map_err(AssembleError::Render)?;
        let mut spec_env = std::collections::BTreeMap::new();
        for worker in &tenant.workers {
            for binding in &worker.bindings {
                if let snapshot_protocol::compute_desired::BindingDesired::Var(var) = binding {
                    if let Some(value) = inputs
                        .vars
                        .get(&tenant.tenant_id)
                        .and_then(|m| m.get(&var.var_ref))
                    {
                        spec_env.insert(
                            format!("OF_VAR_{}", var.name),
                            of_config::SecretValue::new(value.clone()),
                        );
                    }
                }
            }
        }
        spec_env.extend(env);
        let config = serde_json::json!({
            "format": "of-stub-config/v1",
            "tenantId": tenant.tenant_id,
            "sockets": sockets,
        });
        let config_path = gen_dir.join("stub-config.json");
        of_securefs::atomic_write(
            &config_path,
            serde_json::to_string_pretty(&config)
                .unwrap_or_default()
                .as_bytes(),
            0o600,
        )
        .map_err(AssembleError::Io)?;
        let isolation = self.isolation_for(&tenant.tenant_id)?;
        chown_gen_dir(gen_dir, isolation)?;
        // T37b-r2: same argv derivation as the capnp path — consumer
        // generations need `--experimental` for the emitted qconsumer
        // flag (the stub launcher has no system_compat_flags channel).
        let mut extra_args = self.extra_args.clone();
        for a in of_config::tenant_experimental_extra_args(&[], tenant) {
            if !extra_args.iter().any(|e| e == &a) {
                extra_args.push(a);
            }
        }
        Ok(TenantLaunchSpec {
            tenant_id: tenant.tenant_id.clone(),
            binary: self.workerd_binary.clone(),
            config_path,
            config_digest: String::new(), // replaced by caller
            work_dir: gen_dir.to_path_buf(),
            external_addrs: Vec::new(),
            env: spec_env,
            base_env: self.base_env.clone(),
            images_endpoints: Default::default(),
            worker_endpoints: endpoints,
            qconsumer_endpoints,
            wfops_endpoints: BTreeMap::new(),
            cron_endpoints,
            wfop_tokens: BTreeMap::new(),
            limits: self.limits,
            heartbeat_endpoint: None,
            waituntil_endpoint: None,
            extra_args,
            relaunch: None,
            generation,
            isolation,
            // P3c-1: the stub carries the same serialized-switch flag —
            // supervisor semantics (old gen dead before the new opens
            // the class dirs) are mode-agnostic and get test coverage
            // here without a real workerd.
            do_storage: stub_do_storage(tenant)?,
        })
    }

    /// Capnp mode: render via `of-config`, materialize every embed,
    /// unix sockets per worker under the generation dir.
    fn assemble_capnp(
        &self,
        tenant: &TenantDesired,
        revision: u64,
        params: &RuntimeParams,
        generation: u64,
        gen_dir: &std::path::Path,
        inputs: &RenderInputs,
    ) -> Result<TenantLaunchSpec, AssembleError> {
        let socket_dir = gen_dir.join("sock");
        of_securefs::ensure_secure_dir(&socket_dir).map_err(AssembleError::Io)?;

        // Two workers in one tenant may share an artifact digest (same
        // code deployed twice). `match_bundles` fails closed on a digest
        // appearing twice in the bundle list — correctly, since a duplicate
        // there means a corrupted envelope — so fetch and pass each digest
        // once. Before this dedupe, deploying identical code to a second
        // worker wedged every render for the whole tenant: each assemble
        // re-failed on duplicateBundle and no change (hostnames, vars,
        // new workers) ever materialized.
        let mut bundles = Vec::with_capacity(tenant.workers.len());
        let mut seen_digests = std::collections::HashSet::new();
        for worker in &tenant.workers {
            if seen_digests.insert(worker.active_version.artifact_digest.as_str()) {
                bundles.push(self.fetch_bundle(&worker.active_version.artifact_digest)?);
            }
        }
        // Embed materialization resolves bundles through this digest
        // index — never positionally. With a shared digest the deduped
        // list is shorter than `tenant.workers`, and the old positional
        // `bundles[worker_idx]` indexed out of bounds (or worse, read
        // the wrong worker's modules before the dedupe existed).
        let bundle_by_digest: std::collections::HashMap<&str, &of_config::VersionBundle> =
            bundles.iter().map(|b| (b.digest(), b)).collect();

        // T17/F1: vars/secrets come from the provider's FRESH load —
        // the startup snapshot is never consulted at render time.
        let mut params = params.clone();
        params.vars = inputs.vars.clone();
        // Worker logs: register this tenant's workers (the hub only
        // accepts known workers) and its secret VALUES for redaction
        // before anything is stored. Re-run on every assemble so a
        // rotated secret is masked from the next generation on (the hub
        // keeps the previous values too).
        if let (Some(hub), Some(addr)) = (&self.log_hub, &self.wf_delete_addr) {
            let ids: Vec<String> = tenant.workers.iter().map(|w| w.worker_id.clone()).collect();
            let values: Vec<String> = inputs
                .secrets
                .get(&tenant.tenant_id)
                .map(|m| m.values().map(|v| v.expose().to_string()).collect())
                .unwrap_or_default();
            hub.register_tenant(&ids, &values);
            params.log_tail = of_config::LogTailParams {
                sink_addr: addr.clone(),
                pepper: hub.pepper().to_string(),
                cell_id: self.log_tail_cell_id.clone().unwrap_or_default(),
                request_body_kill_switch: self.request_body_kill_switch,
            };
        }
        params.secrets = inputs.secrets.clone();
        params.socket_dir = socket_dir
            .to_str()
            .ok_or_else(|| {
                AssembleError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "socket_dir utf8",
                ))
            })?
            .to_string();
        // P3c-1: per-tenant DO storage root — `<doRoot>/<seg(tenant)>`;
        // render joins `/<workerId>` per storage (defining) worker. Empty when
        // the tenant declares no DO classes (or, fail closed, when no
        // root is configured — render rejects it too).
        params.do_storage_dir = self
            .do_storage_root
            .as_ref()
            .map(|r| {
                r.join(of_securefs::segment_encode(&tenant.tenant_id))
                    .to_string_lossy()
                    .into_owned()
            })
            .unwrap_or_default();
        // W3-r2: process pepper drives HMAC'd facade tokens — rendered
        // into `WFOP_TABLE` env + `spec.wfop_tokens`, never persisted.
        params.wfop_pepper = hex::encode(self.wfop_pepper);
        params.wf_delete_addr = self.wf_delete_addr.clone().unwrap_or_default();
        // C1: per-tenant Cache API external-addr — the SAME path the
        // actor binds via `deps.cache` (`tenant_socket_addr`). Empty ⇒
        // `cacheApiOutbound` is omitted entirely (caches.* throws —
        // never silently succeeds).
        params.cache_addr = self
            .cache_root
            .as_ref()
            .map(|root| crate::cache::tenant_socket_addr(root, &tenant.tenant_id))
            .transpose()
            .map_err(AssembleError::Io)?
            .unwrap_or_default();
        // AE: per-tenant ingest socket — the SAME path the actor
        // binds via `deps.ae` (`ae::tenant_socket_addr`). Empty ⇒
        // `analyticsEngine` bindings fail the render closed.
        params.ae_addr = self
            .ae_root
            .as_ref()
            .map(|root| crate::ae::tenant_socket_addr(root, &tenant.tenant_id))
            .transpose()
            .map_err(AssembleError::Io)?
            .unwrap_or_default();
        // H5-r1: per-tenant `binding-backend` external-addr. The
        // provider binds `<dir>/<seg(tenant)>.sock` and treats the
        // socket NAME as the tenant authority (listener-bound
        // identity — nothing in the request identifies the tenant).
        // A verbatim params socket would connect every tenant to ONE
        // tenant's listener: silent cross-tenant authorization.
        // Derived with the same `of_securefs::socket_path` the
        // provider binds — byte-identical, or fail closed.
        if let Some(dir) = &self.binding_backend_dir {
            let path = of_securefs::socket_path(dir, &tenant.tenant_id);
            of_securefs::check_socket_path_len(&path).map_err(AssembleError::Io)?;
            params.binding_backend_socket = path
                .to_str()
                .ok_or_else(|| {
                    AssembleError::Io(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "binding_backend_socket utf8",
                    ))
                })?
                .to_string();
        }
        // M2.2: per-tenant container-agent socket and Docker session. The
        // agent binds the same `<dir>/<seg(tenant)>.sock`; a verbatim params
        // socket remains available only for standalone single-tenant renders.
        if let Some(dir) = &self.container_agent_dir {
            let path = of_securefs::socket_path(dir, &tenant.tenant_id);
            of_securefs::check_socket_path_len(&path).map_err(AssembleError::Io)?;
            params.container_agent_socket = path
                .to_str()
                .ok_or_else(|| {
                    AssembleError::Io(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "container_agent_socket utf8",
                    ))
                })?
                .to_string();
            params.container_session_id = of_config::session_id_for_tenant(&tenant.tenant_id);
        }
        if let Some(dir) = &self.container_runtime_dir {
            params.container_runtime_dir = dir
                .to_str()
                .ok_or_else(|| {
                    AssembleError::Io(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "container_runtime_dir utf8",
                    ))
                })?
                .to_string();
        }

        // PT1: the watchdog heartbeat socket lives in the SAME private
        // socket dir (F1 perms) — emitted iff the runaway watchdog is
        // configured, and reachable only by the host's own probe.
        let heartbeat_path = of_securefs::socket_path(&socket_dir, "of-heartbeat");
        params.heartbeat_socket = if self.limits.runaway.is_some() {
            heartbeat_path
                .to_str()
                .ok_or_else(|| {
                    AssembleError::Io(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "heartbeat_socket utf8",
                    ))
                })?
                .to_string()
        } else {
            String::new()
        };

        // MIG-12: the waitUntil probe socket is emitted for EVERY
        // capnp generation (platform plumbing, like the per-worker
        // sockets) — same private socket_dir, never on ingress.
        let waituntil_path =
            of_securefs::socket_path(&socket_dir, of_config::waituntil::PROBE_SOCKET_NAME);
        of_securefs::check_socket_path_len(&waituntil_path).map_err(AssembleError::Io)?;
        // MIG-13-r2/r4: the `of-switch` marker lives in the SAME
        // private dir as the probe under a file name never longer
        // than the probe's (const-asserted in capnp.rs) — the same
        // preflight bounds it (its failure mode is the very bind
        // ENAMETOOLONG this check exists for).
        of_securefs::check_socket_path_len(&socket_dir.join(of_config::capnp::SWITCH_MARKER_FILE))
            .map_err(AssembleError::Io)?;
        params.waituntil_socket = waituntil_path
            .to_str()
            .ok_or_else(|| {
                AssembleError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "waituntil_socket utf8",
                ))
            })?
            .to_string();

        let rendered = render_tenant_config(&TenantRenderInput {
            tenant,
            revision,
            bundles: &bundles,
            params: &params,
        })?;

        // T31g/G1.4: workerd refuses the `experimental` compat flag
        // unless `--experimental` lands in argv. When render params
        // carry the flag but the host config lacks the arg, EVERY
        // tenant launch would die at startup — fail closed here,
        // before the generation is materialized.
        if params
            .system_compat_flags
            .iter()
            .any(|f| f == "experimental")
            && !self.extra_args.iter().any(|a| a == "--experimental")
        {
            return Err(AssembleError::LaunchArgs(
                "systemCompatFlags contains \"experimental\" but \
                 render.extraArgs lacks \"--experimental\" — workerd \
                 would refuse to start",
            ));
        }

        // T37b-r2: argv is DERIVED, never operator-supplied for this —
        // queue consumers force `service_binding_extra_handlers` into the
        // emitted qconsumer worker (compat-date.capnp:296 `$experimental`)
        // and workerd refuses to start without `--experimental` on argv.
        // The literal `experimental` catch-all is NOT derived (the T31g
        // gate above keeps it a deliberate opt-in). The predicate is
        // shared with of-local's deploy preflight
        // (`of_config::launch_args`) so both paths agree.
        let mut extra_args = self.extra_args.clone();
        for a in of_config::runtime_experimental_extra_args(
            &params.system_compat_flags,
            tenant,
            &params.system_workers,
        ) {
            if !extra_args.iter().any(|e| e == &a) {
                extra_args.push(a);
            }
        }

        // Materialize every embed — content re-verified against the
        // render-declared digest on write.
        for embed in &rendered.embeds {
            let bytes = match &embed.kind {
                EmbedKind::BundleModule {
                    worker_id,
                    module_name,
                } => {
                    let worker_idx = tenant
                        .workers
                        .iter()
                        .position(|w| &w.worker_id == worker_id)
                        .ok_or(AssembleError::Artifact(ArtifactError::Missing))?;
                    let module = bundle_by_digest
                        .get(
                            tenant.workers[worker_idx]
                                .active_version
                                .artifact_digest
                                .as_str(),
                        )
                        .ok_or(AssembleError::Artifact(ArtifactError::Missing))?
                        .manifest()
                        .modules
                        .iter()
                        .find(|m| m.name() == module_name.as_str())
                        .ok_or(AssembleError::Artifact(ArtifactError::Missing))?;
                    module
                        .content_bytes()
                        .map_err(|_| AssembleError::Artifact(ArtifactError::BundleInvalid))?
                }
                EmbedKind::SystemModule {
                    service_name,
                    module_name,
                } => {
                    let mref = params
                        .system_workers
                        .iter()
                        .find(|s| &s.service_name == service_name)
                        .and_then(|s| s.modules.iter().find(|m| &m.name == module_name))
                        .ok_or(AssembleError::Artifact(ArtifactError::Missing))?;
                    self.cache
                        .get_or_fetch_raw(&mref.digest, self.source.as_ref())?
                }
                EmbedKind::VendoredModule { name } => of_config::workflows::vendored_bytes(name)
                    .ok_or(AssembleError::Artifact(ArtifactError::Missing))?
                    .to_vec(),
            };
            if sha256_hex(&bytes) != embed.digest {
                return Err(AssembleError::Artifact(ArtifactError::DigestMismatch));
            }
            // Embeds must stay inside the generation dir — reject
            // absolute paths and parent components before joining.
            let rel = std::path::Path::new(&embed.path);
            if rel.is_absolute()
                || rel
                    .components()
                    .any(|c| !matches!(c, std::path::Component::Normal(_)))
            {
                return Err(AssembleError::Artifact(ArtifactError::BundleInvalid));
            }
            let path = gen_dir.join(rel);
            if let Some(parent) = path.parent() {
                of_securefs::ensure_secure_dir(parent).map_err(AssembleError::Io)?;
            }
            // Generation dirs are ephemeral launch inputs — rebuilt
            // from the verified desired + content-addressed cache on
            // every assemble, never read back after a restart — so no
            // fsync (on macOS ~80 F_FULLFSYNCs cost >1 s per deploy).
            of_securefs::atomic_write_ephemeral(&path, &bytes, 0o600).map_err(AssembleError::Io)?;
        }

        let config_path = gen_dir.join("config.capnp");
        of_securefs::atomic_write_ephemeral(&config_path, rendered.text.as_bytes(), 0o600)
            .map_err(AssembleError::Io)?;

        // W3-r2: workers excluded by the render dry-run get NO endpoint
        // — their routes answer `worker_unavailable` while siblings
        // serve (one bad worker must not poison the shared workerd).
        if !rendered.skipped_workers.is_empty() {
            tracing::warn!(
                tenant = %tenant.tenant_id,
                skipped = ?rendered.skipped_workers,
                "workers excluded from render; routes will answer worker_unavailable"
            );
            // W4-r2 P1: per-worker typed reason — the flat id list
            // alone forced an operator to reproduce the render to
            // learn WHY a worker was dropped.
            for r in &rendered.skipped_reasons {
                tracing::warn!(
                    tenant = %tenant.tenant_id,
                    worker = %r.worker_id,
                    code = r.code,
                    detail = %r.detail,
                    "worker excluded from render (dry-run failure)"
                );
            }
        }
        let mut endpoints = BTreeMap::new();
        let mut qconsumer_endpoints = BTreeMap::new();
        let mut wfops_endpoints = BTreeMap::new();
        let mut images_endpoints = BTreeMap::new();
        let mut cron_endpoints = BTreeMap::new();
        for worker in &tenant.workers {
            if rendered.skipped_workers.contains(&worker.worker_id) {
                continue;
            }
            endpoints.insert(
                worker.worker_id.clone(),
                WorkerEndpoint::Unix(of_securefs::socket_path(&socket_dir, &worker.worker_id)),
            );
            if worker.bindings.iter().any(|b| {
                matches!(
                    b,
                    snapshot_protocol::compute_desired::BindingDesired::Images(_)
                )
            }) {
                images_endpoints.insert(
                    worker.worker_id.clone(),
                    WorkerEndpoint::Unix(of_securefs::socket_path(
                        &socket_dir,
                        &format!("{}-images", worker.worker_id),
                    )),
                );
            }
            // T37b: `sock-qconsumer-<id>` — capnp binds
            // `<id>-qconsumer.sock`; `-` survives segment_encode.
            if !worker.queue_consumers.is_empty() {
                qconsumer_endpoints.insert(
                    worker.worker_id.clone(),
                    WorkerEndpoint::Unix(of_securefs::socket_path(
                        &socket_dir,
                        &format!("{}-qconsumer", worker.worker_id),
                    )),
                );
            }
            // W3/W7: `sock-wfops-<id>` — capnp binds `<id>-wfops.sock`
            // on the DEFINING worker (ops belong to `script_name`'s
            // worker), so the endpoint is expected iff some workflow
            // in the tenant defines on THIS worker — not iff this
            // worker declares a workflow (issue #452: same
            // defining-worker attribution as DO storage).
            let defines_workflow = tenant.workers.iter().any(|w| {
                w.workflows
                    .iter()
                    .any(|wf| workflow_defining_id(w, wf) == worker.worker_id)
            });
            if defines_workflow {
                wfops_endpoints.insert(
                    worker.worker_id.clone(),
                    WorkerEndpoint::Unix(of_securefs::socket_path(
                        &socket_dir,
                        &format!("{}-wfops", worker.worker_id),
                    )),
                );
            }
            // CR1/MANUAL-RUN: `sock-cron-<id>` — capnp binds
            // `<id>-cron.sock` for every worker so ad hoc manual runs
            // never wait on a cron-declaring redeploy.
            cron_endpoints.insert(
                worker.worker_id.clone(),
                WorkerEndpoint::Unix(of_securefs::socket_path(
                    &socket_dir,
                    &format!("{}-cron", worker.worker_id),
                )),
            );
        }

        let isolation = self.isolation_for(&tenant.tenant_id)?;
        chown_gen_dir(gen_dir, isolation)?;
        // P3c-1: DO storage dirs are created BEFORE launch so the
        // emitted `disk` services open existing, tenant-uid-owned dirs
        // (workerd runs as the tenant uid and would otherwise create
        // them itself — we still pre-create for permissions + sweep).
        let do_storage = self.prepare_do_storage(tenant, isolation)?;
        Ok(TenantLaunchSpec {
            tenant_id: tenant.tenant_id.clone(),
            binary: self.workerd_binary.clone(),
            config_path,
            config_digest: String::new(), // replaced by caller
            work_dir: gen_dir.to_path_buf(),
            external_addrs: rendered.external_addrs,
            env: rendered.env,
            base_env: self.base_env.clone(),
            images_endpoints,
            worker_endpoints: endpoints,
            qconsumer_endpoints,
            wfops_endpoints,
            cron_endpoints,
            wfop_tokens: rendered.wfop_tokens,
            limits: self.limits,
            heartbeat_endpoint: self
                .limits
                .runaway
                .map(|_| WorkerEndpoint::Unix(heartbeat_path.clone())),
            waituntil_endpoint: Some(WorkerEndpoint::Unix(waituntil_path)),
            extra_args: extra_args.clone(),
            relaunch: None,
            generation,
            isolation,
            do_storage,
        })
    }

    /// P3c-1: ensure `<doRoot>/<seg(tenant)>` + `<tenantDir>/<workerId>`
    /// exist (0700, tenant uid under isolation) and fill
    /// `params.do_storage_dir`. The worker dirs are the STORAGE
    /// workers from [`tenant_worker_classes`] — a cross-worker
    /// workflow's dir belongs to its defining worker, which may
    /// declare nothing itself. Returns the spec fragment. `None`
    /// when no worker declares DO classes; a DO tenant without a
    /// configured `doStorageDir` fails closed here (before render).
    fn prepare_do_storage(
        &self,
        tenant: &TenantDesired,
        isolation: Option<crate::spec::TenantIsolation>,
    ) -> Result<Option<crate::spec::DoStorageSpec>, AssembleError> {
        let worker_classes = tenant_worker_classes(tenant);
        if worker_classes.is_empty() {
            return Ok(None);
        }
        // Issue #551: a storage-owner worker id becomes directory
        // segment(s) under the tenant dir below (and, downstream, in
        // the supervisor's placement/stat joins and the capnp disk
        // path). The render-time `workerId.doPath` check is one gate,
        // not the only one: a desired fragment produced by an older or
        // different signer must still fail closed HERE, before
        // `ensure_secure_dir`/`chown_gen_dir` can act on the tenant
        // dir's parent (a `..` worker would chown the shared storage
        // root to this tenant's uid).
        ensure_storage_worker_ids_are_path_components(&worker_classes)?;
        let transfer_sources = validated_transfer_sources(tenant)?;
        let root = self.do_storage_root.clone().ok_or_else(|| {
            AssembleError::Io(io::Error::new(
                io::ErrorKind::NotFound,
                "doStorageDir not configured but tenant declares durable objects or workflows",
            ))
        })?;
        let tenant_dir = root.join(of_securefs::segment_encode(&tenant.tenant_id));
        for worker_id in worker_classes.keys() {
            // Validated as one normal path component by
            // `ensure_storage_worker_ids_are_path_components` above
            // (render's `workerId.doPath` check is defense in depth
            // behind it, not a substitute): this join can never name
            // the tenant dir's parent or anywhere above it.
            let worker_dir = tenant_dir.join(worker_id);
            let created = !worker_dir.exists();
            of_securefs::ensure_secure_dir(&worker_dir).map_err(AssembleError::Io)?;
            chown_gen_dir(&worker_dir, isolation)?;
            if created {
                tracing::info!(
                    tenant = tenant.tenant_id,
                    worker = worker_id,
                    "do storage dir created"
                );
            }
        }
        Ok(Some(crate::spec::DoStorageSpec {
            tenant_dir,
            worker_classes,
            transfer_sources,
        }))
    }
}

/// Issue #551: every storage-owner worker id must be owned by the
/// host as ONE normal path component before any code joins it under a
/// tenant DO dir. `.`/`..` (parent/current dir), absolute ids,
/// multi-segment ids (`a/b`), and the empty id would otherwise make
/// the join escape the worker directory it names — for `..`, the
/// tenant dir itself, so the secure-dir/chown preparation would
/// retitle the shared storage root to the attacking tenant's uid.
/// Same predicate as the `wf_delete`/purge guards (defense in depth
/// for desired fragments produced by an older or different signer
/// that bypassed the snapshot and render identifier checks).
fn ensure_storage_worker_ids_are_path_components(
    worker_classes: &std::collections::BTreeMap<String, Vec<String>>,
) -> Result<(), AssembleError> {
    for worker_id in worker_classes.keys() {
        if !crate::wf_delete::is_single_component(worker_id) {
            return Err(AssembleError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "durable object storage worker id is not a single path component",
            )));
        }
    }
    Ok(())
}

fn ensure_transfer_source_worker_ids_are_path_components(
    tenant: &TenantDesired,
) -> Result<(), AssembleError> {
    for worker in &tenant.workers {
        for class in &worker.durable_object_classes {
            if let Some(src) = &class.from_worker_id {
                if !crate::wf_delete::is_single_component(src) {
                    return Err(AssembleError::Io(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "durable object transfer source worker id is not a single path component",
                    )));
                }
            }
        }
    }
    Ok(())
}

fn validated_transfer_sources(
    tenant: &TenantDesired,
) -> Result<BTreeMap<(String, String), String>, AssembleError> {
    ensure_transfer_source_worker_ids_are_path_components(tenant)?;
    let mut transfer_sources = BTreeMap::new();
    for worker in &tenant.workers {
        for class in &worker.durable_object_classes {
            if let Some(src) = &class.from_worker_id {
                transfer_sources.insert(
                    (worker.worker_id.clone(), class.unique_key.clone()),
                    src.clone(),
                );
            }
        }
    }
    Ok(transfer_sources)
}

/// W1-r4 + issue #452: EVERY DO namespace's storage owner — user
/// classes AND system-generated workflow Engine namespaces — as one
/// `storage worker -> class keys` map. This is the single typed
/// source the whole storage layer keys on: the localDisk class dir,
/// the placement `PlacementScope`, fencing, snapshots,
/// `DoStorageView` resolution, storage stats and the stale-sweep
/// keep-set all consume this map, so no consumer can drift into its
/// own subset.
///
/// Attribution follows the PHYSICAL dir capnp.rs renders:
/// - a user DO class stores under the worker that declares it in
///   `durable_object_classes` (a DO *binding*'s `service_worker_id`
///   names the already-declaring target, never a second owner);
/// - a workflow Engine stores under its DEFINING worker
///   (`service_worker_id`, else the declarer) — capnp emits the
///   engine's `durableObjectStorage` on `do-storage-<defining>` and
///   the `do-storage-<wid>` disk service iff the worker owns DO
///   classes or is the defining target of some workflow.
///
/// Exactly one owner per ukey: `wf_delete` resolution fails closed
/// on ambiguity and placement would lease a phantom second dir, so
/// the declarer of a cross-worker workflow never also claims the
/// key. A workflow whose defining id is not a worker of this
/// tenant renders no engine (capnp `wf_targets` never matches it;
/// desired validation rejects it), so it contributes no key here.
pub(crate) fn tenant_worker_classes(
    tenant: &snapshot_protocol::compute_desired::TenantDesired,
) -> std::collections::BTreeMap<String, Vec<String>> {
    use std::collections::BTreeSet;
    let worker_ids: BTreeSet<&str> = tenant
        .workers
        .iter()
        .map(|w| w.worker_id.as_str())
        .collect();
    let mut map: std::collections::BTreeMap<String, Vec<String>> = Default::default();
    for worker in &tenant.workers {
        for c in &worker.durable_object_classes {
            map.entry(worker.worker_id.clone())
                .or_default()
                .push(c.unique_key.clone());
        }
        for wf in &worker.workflows {
            let defining = workflow_defining_id(worker, wf);
            if worker_ids.contains(defining) {
                map.entry(defining.to_string())
                    .or_default()
                    .push(wf.unique_key.clone());
            }
        }
    }
    map
}

/// W7: the DEFINING (storage-owning) worker of a workflow
/// declaration — `service_worker_id` target, else the declarer.
/// Mirrors `wf_defining_id` in of-config's capnp renderer; keep the
/// two in lockstep (the renderer chooses the `localDisk` service,
/// this chooses the host-side dir/keep-set).
pub(crate) fn workflow_defining_id<'a>(
    worker: &'a snapshot_protocol::compute_desired::WorkerDesired,
    wf: &'a snapshot_protocol::compute_desired::WorkflowDesired,
) -> &'a str {
    wf.service_worker_id
        .as_deref()
        .unwrap_or(worker.worker_id.as_str())
}

/// T37b-r2: the `--experimental` argv fragment a generation needs, or
/// empty — the SAME predicate the assembler applies to
/// `spec.extra_args`. Queue consumers imply the emitted qconsumer
/// worker carries `service_binding_extra_handlers`
/// (`compatibility-date.capnp:295-296` `$experimental`), which workerd
/// refuses without `--experimental` on argv; configured experimental
/// SYSTEM flags are operator intent and likewise derive the argv. The
/// literal `experimental` catch-all is excluded — it stays a deliberate
/// opt-in gated by `AssembleError::LaunchArgs` / config validation.
///
/// Test launchers MUST derive argv through this helper (never write
/// `"--experimental"` by hand) so smoke coverage exercises the same
/// derivation as production.
/// P3c-1: stub-mode [`crate::spec::DoStorageSpec`] — no real disk
/// services exist, but the serialized-switch decision and the class
/// set are identical to capnp mode so the supervisor path gets real
/// coverage. `tenant_dir` points under the stub's work root (never
/// touched by workerd itself).
#[cfg(feature = "dev-stub")]
fn stub_do_storage(
    tenant: &TenantDesired,
) -> Result<Option<crate::spec::DoStorageSpec>, AssembleError> {
    let worker_classes = tenant_worker_classes(tenant);
    if worker_classes.is_empty() {
        return Ok(None);
    }
    // Same fail-closed guard as capnp `prepare_do_storage`: the stub
    // spec feeds the supervisor's placement/stat path joins, so a
    // non-component storage-owner id must never reach it either.
    ensure_storage_worker_ids_are_path_components(&worker_classes)?;
    ensure_transfer_source_worker_ids_are_path_components(tenant)?;
    Ok(Some(crate::spec::DoStorageSpec {
        tenant_dir: std::path::PathBuf::from("do"),
        worker_classes,
        transfer_sources: std::collections::BTreeMap::new(),
    }))
}

/// P3c-1: `localDisk` Durable Object storage is **EXPERIMENTAL**
/// (`workerd.capnp` ActorStorageConfig — `localDisk` is the documented
/// on-disk local-disk backend; miniflare launches workerd with
/// `--experimental` for exactly this reason). DO tenants therefore
/// derive `--experimental` the same way queue consumers do.
/// CR1/MANUAL-RUN: active workers derive `--experimental` the same way —
/// their unconditional `facade-cron-<id>` service emits the
/// `$experimental` `service_binding_extra_handlers` flag
/// (Fetcher.scheduled()).
/// AE: `analyticsEngine` bindings derive it too — workerd's
/// `experimental_feature("AnalyticsEngine")` check refuses the
/// binding without the argv flag.
///
/// The predicate itself lives in `of_config::launch_args` — one
/// implementation shared with `of-local`'s deploy preflight; launch
/// paths call [`of_config::tenant_experimental_extra_args`], which
/// derives the needs from the tenant so no caller can drift.
pub use of_config::{experimental_extra_args, ExperimentalNeeds};

#[cfg(test)]
mod tests {
    use super::{ensure_storage_worker_ids_are_path_components, random_pepper_with};
    use std::collections::BTreeMap;

    /// Issue #590: pepper bytes are key material. An entropy-read
    /// failure must stop assembly startup instead of deriving them
    /// from the clock and process id.
    #[test]
    fn pepper_generation_fails_closed_when_os_randomness_errors() {
        let panic = std::panic::catch_unwind(|| {
            random_pepper_with(|_| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "injected entropy outage",
                ))
            })
        })
        .expect_err("entropy failure must fail closed");
        let message = panic
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| panic.downcast_ref::<&'static str>().copied())
            .unwrap_or_default();
        assert!(
            message.contains("failed to read OS randomness for tenant key material"),
            "unexpected panic message: {message}"
        );
    }

    fn classes(worker_id: &str) -> BTreeMap<String, Vec<String>> {
        BTreeMap::from([(worker_id.to_string(), vec!["a".repeat(64)])])
    }

    /// Issue #551: `.`/`..`, empty, absolute and multi-segment
    /// storage-owner ids must fail closed before any path join can
    /// retitle the shared storage root (or escape the tenant dir).
    #[test]
    fn non_component_storage_worker_ids_are_refused() {
        for bad in [".", "..", "", "a/b", "/abs", "a/../b", "../escape"] {
            assert!(
                ensure_storage_worker_ids_are_path_components(&classes(bad)).is_err(),
                "worker id {bad:?} must be refused"
            );
        }
        for good in ["w1", "team:worker", "a..b", "..."] {
            assert!(
                ensure_storage_worker_ids_are_path_components(&classes(good)).is_ok(),
                "worker id {good:?} must be accepted"
            );
        }
        // One bad id poisons the whole set — validation precedes any
        // directory creation/chown for the good workers too.
        let mut mixed = classes("w1");
        mixed.insert("..".to_string(), vec!["b".repeat(64)]);
        assert!(ensure_storage_worker_ids_are_path_components(&mixed).is_err());
    }
}
