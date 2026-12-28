//! Production construction path for the cell controller — extracted
//! from `bin/cell-controller.rs` so the REAL wiring (config → typed
//! deps → `CellController`) is exercised by tests, not re-implemented
//! (T13/H1). The bin stays a thin shell over [`build_controller`].

use crate::ack::{AckSink, HttpAckSink};
use crate::controller::{CellController, CellControllerDeps};
use crate::fence::{self, FenceStore};
use crate::manifest::ManifestApplier;
use crate::pod::PodChannel;
use crate::retry::RetryPlan;
use crate::source::{DesiredSource, HttpDesiredSource};
use crate::token::SharedTokenProvider;
use crate::verify::CellVerifier;
use serde::Deserialize;
use snapshot_protocol::TrustedKey;
use std::collections::BTreeSet;
use std::sync::Arc;

/// Controller config (TOML at `/etc/openflare/cell-controller.toml`).
///
/// Unknown top-level keys are ignored so a plane-first rolling upgrade can
/// render fields this controller does not know yet. [`load_config`] reports
/// every ignored top-level key; nested tables keep their existing validation.
#[derive(Debug, Deserialize)]
pub struct ProdConfig {
    pub cell_id: String,
    pub control_plane_url: String,
    /// B7: render-inputs dir (FileRenderInputs contract). When set,
    /// the controller pulls /of/render-inputs each tick and writes
    /// `vars.json`/`secrets.json` (0600) for of-host. Absent → no
    /// pull (cells without secret/var bindings need nothing).
    #[serde(default)]
    pub render_inputs_dir: Option<std::path::PathBuf>,
    pub token_file: String,
    #[serde(default)]
    pub objstore: Option<ObjstoreToml>,
    #[serde(default = "default_listen")]
    pub health_listen: String,
    /// B12: internal metrics bind (`ip:port`); absent → no listener.
    #[serde(default)]
    pub metrics_listen: Option<String>,
    #[serde(default = "default_poll")]
    pub poll_interval_secs: u64,
    /// How long a freshly delivered revision may stay unconverged while
    /// every lagging pod is merely mid-switch (reachable, no failure
    /// reason) before the cell acks `PARTIAL`. Real failures are never
    /// held. `0` disables the grace.
    #[serde(default = "default_settle_grace")]
    pub settle_grace_secs: u64,
    /// Leader-election holder identity. Defaults to a unique
    /// per-process identity (see [`default_holder`]); a shared literal
    /// must never be used with `replicas > 1` (validated at load).
    #[serde(default = "default_holder")]
    pub cron_holder: String,
    /// Durable revision-fence file (L10) — required in production.
    pub fence_file: Option<String>,
    /// Explicit escape hatch for local/test HTTP control planes.
    #[serde(default)]
    pub allow_insecure_http: bool,
    /// T12/G5 + T13/H1: when true (default) the NetworkPolicy must be
    /// applied AND read-back confirmed before tenants are delivered —
    /// otherwise the cell ACKs PARTIAL `egress-policy-unavailable` and
    /// /healthz reports the condition. Set false only for local dev.
    #[serde(default = "default_true")]
    pub egress_required: bool,
    /// T13/H1: runtime-pod NetworkPolicy spec, validated at load via
    /// `render_network_policy` (invalid config → startup failure).
    #[serde(default)]
    pub netpolicy: Option<of_config::netpolicy::RuntimeNetPolicy>,
    pub trusted_keys: Vec<TrustedKey>,
    /// T14/B1: pod delivery dirs (`[[pods]]` in TOML). Empty list is
    /// legal only for a control-plane-only/drain cell — the channel is
    /// then `Unavailable` and every delivery fails loudly.
    #[serde(default)]
    pub pods: Vec<crate::file_channel::FilePodSpec>,
    /// Extra trusted counter endpoints (e.g. provider subrequests), separate
    /// from routable host pods. Every base must be loopback HTTP; ids and
    /// bases must be unique across both sets to prevent double billing.
    #[serde(default)]
    pub meter_sources: Vec<crate::meter::MeterSourceConfig>,
    /// T21/F1: declared replica count for THIS controller deployment.
    /// Cron leadership needs a distributed lease; the single-replica
    /// store (durable epoch, process-local hold) covers only one
    /// controller process, so
    /// `replicas > 1` WITHOUT a distributed lease store fails closed —
    /// cron is disabled and the misconfiguration is logged at startup
    /// (never silently elected).
    #[serde(default = "default_replicas")]
    pub replicas: u32,
    /// T21/F2: durable cron state directory (`cron-claims.json` and the
    /// single-replica lease epoch file inside). Defaults to the fence
    /// file's parent directory, then `.`.
    #[serde(default)]
    pub cron_state_dir: Option<std::path::PathBuf>,
    /// B9: distributed lease for multi-replica cron. `[cron_lease]
    /// type = "kubernetes"` selects `KubernetesLeaseStore`; absent →
    /// single-replica lease with a durable fencing epoch (`replicas > 1`
    /// fails closed).
    /// Any other `type` is a config error at load.
    #[serde(default)]
    pub cron_lease: Option<CronLeaseConfig>,
    /// T35: `[d1sql]` — local data-plane endpoint for control-plane
    /// D1 ops (execute / migrations). Absent → `d1` capability false
    /// and the ops channel is not polled (fail closed).
    #[serde(default)]
    pub d1sql: Option<crate::d1ops::D1SqlConfig>,
    /// T37b: `[queue_dispatch]` — consumer dispatch tuning. The
    /// dispatcher only runs when `[d1sql]` is configured (queues and
    /// D1 share the one of-sql data plane); absent section ⇒
    /// defaults, absent `[d1sql]` ⇒ no dispatcher (fail closed).
    #[serde(default)]
    pub queue_dispatch: Option<QueueDispatchToml>,
    /// RV-R70: `[storage_purge]` — KV/R2 backend wiring for
    /// STORAGE_PURGE cell ops. Absent ⇒ `storagePurge` capability
    /// false (the control plane never dispatches the kind here).
    #[serde(default)]
    pub storage_purge: Option<crate::storagepurge::StoragePurgeConfig>,
    /// `[cache_purge]` — Workers Cache purge fan-out wiring (token env
    /// + timeout; pod bases come from `[[pods]]`). Absent ⇒ `cachePurge`
    /// capability false and CACHE_PURGE ops are never dispatched here.
    #[serde(default)]
    pub cache_purge: Option<crate::cachepurge::CachePurgeConfig>,
    /// `[traffic_analytics]` — per-hostname traffic collector (token env,
    /// interval, timeout; pod bases come from `[[pods]]`). Absent ⇒ pods
    /// keep their bounded minute rings and the control plane's analytics
    /// views stay empty for this cell.
    #[serde(default)]
    pub traffic_analytics: Option<crate::traffic::TrafficConfig>,
    /// `[browser_run]` — tenant-ingress runner bridge for control-plane
    /// Browser Run quick actions. Absent ⇒ `browserRun` capability false.
    #[serde(default)]
    pub browser_run: Option<crate::browserops::BrowserRunConfig>,
    /// Workers AI capability (ACK bit `ai`). Default false: enable only
    /// when the cell's of-provider has a working `[ai]` upstream adapter.
    /// The facade chain ships in this runtime generation, but inference
    /// without that provider configuration fails closed, so the control
    /// plane must keep AI bindings off the cell until the operator makes
    /// the relay real.
    #[serde(default)]
    pub ai: bool,
    /// Per-worker quotas capability (ACK bit `quotas`): the cell's
    /// of-host renders the workerd `limits` block. Default `false`:
    /// the bit is OMITTED from the ACK while false, so a control plane
    /// whose strict schema does not know `quotas` yet keeps accepting
    /// acks. Enable it only after the control plane ships the key (the
    /// pinned workerd and of-host already support it; leave
    /// `[render] quotas` at its default on the hosts). With the bit
    /// absent, the control plane rejects deploys that declare a
    /// non-default quota (409, fail closed).
    #[serde(default)]
    pub quotas: bool,
    /// Containers capability (ACK bit `containers`). Default false: enable
    /// only after the control plane knows the key and the node agent/socket
    /// runtime triple is provisioned; otherwise deploys fail closed instead
    /// of rendering an inert container declaration.
    #[serde(default)]
    pub containers: bool,
    /// Whole-host metrics in the cell report. Absent → on, except under
    /// Kubernetes (`KUBERNETES_SERVICE_HOST` set) where it must be `true`.
    #[serde(default)]
    pub host_metrics: Option<bool>,
    /// Extra mounts to report disk usage for (besides `/`; max 8 total).
    #[serde(default)]
    pub host_metrics_mounts: Vec<std::path::PathBuf>,
    /// Container registry credential provenance capability. Default false:
    /// enable only after of-host has `containerRegistryCredentialsFile` +
    /// `containerAgentRegistryCredentialDir` and the co-located supervisor is
    /// launched with the same `--registry-credential-dir`.
    #[serde(default)]
    pub container_registry_credentials: bool,
    /// Standalone containers: `[standalone] dir = "..."` — the runner
    /// delivery dir. Present ⇒ the cell claims ACK bit
    /// `standaloneContainers` and writes `<dir>/assignment.json` after
    /// every verified snapshot. Absent ⇒ feature off (a snapshot that
    /// still carries standalone content ACKs `PARTIAL`).
    #[serde(default)]
    pub standalone: Option<crate::standalone::StandaloneConfig>,
    /// Periodic cell report (pod metrics + D1/queue stats + Workflow/DO
    /// instance listings). Absent → enabled with defaults when pods or
    /// `[d1sql]` are configured; `enabled = false` opts out.
    #[serde(default)]
    pub report: Option<ReportToml>,
    /// DO failover stage 3: `[pod_auto_failover]` — opt-in automatic
    /// exclusion/readmission of Pods from probe failures. Absent or
    /// `enabled = false` ⇒ no loop runs (default OFF).
    #[serde(default)]
    pub pod_auto_failover: Option<crate::pod_auto::PodAutoFailoverConfig>,
}

/// `[objstore]` — object-store access for the Analytics Engine query
/// executor. Same backend shapes as of-host's `[placement]` (one store
/// per cell, operators mount the same credentials into both processes);
/// absent ⇒ the AE_QUERY kind simply has no executor and ops stay
/// PENDING (fail closed).
#[derive(Debug, Clone, Deserialize)]
pub struct ObjstoreToml {
    /// `fs` | `s3` — anything else (or missing) disables the executor.
    pub backend: Option<String>,
    pub fs: Option<ObjstoreFsToml>,
    pub s3: Option<ObjstoreS3Toml>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ObjstoreFsToml {
    pub root: std::path::PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ObjstoreS3Toml {
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub access_key_file: std::path::PathBuf,
    pub secret_key_file: std::path::PathBuf,
    #[serde(default = "default_objstore_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub prefix: Option<String>,
    #[serde(default)]
    pub conditional_writes: bool,
}

fn default_objstore_timeout_ms() -> u64 {
    10_000
}

/// `[report]` — periodic runtime → control-plane collection cadence.
/// `deny_unknown_fields` keeps a typo from silently disabling it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportToml {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_report_interval")]
    pub interval_secs: u64,
    #[serde(default = "default_report_timeout")]
    pub timeout_secs: u64,
}

fn default_report_interval() -> u64 {
    30
}
fn default_report_timeout() -> u64 {
    10
}

impl Default for ReportToml {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_secs: default_report_interval(),
            timeout_secs: default_report_timeout(),
        }
    }
}

/// T37b: `[queue_dispatch]` — optional tuning over
/// [`crate::queue_dispatch::DispatchConfig`] defaults. Any present
/// field is range-checked by `DispatchConfig::validate`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct QueueDispatchToml {
    /// `_of_q_dispatch.holder` — defaults to `cron_holder`.
    #[serde(default)]
    pub holder_id: Option<String>,
    /// Dispatch lease TTL in ms (5s..300s).
    #[serde(default)]
    pub dispatch_ttl_ms: Option<i64>,
    /// Message lease TTL in ms -- must be > delivery_timeout_secs+15s.
    #[serde(default)]
    pub msg_lease_ms: Option<i64>,
    /// Batch delivery timeout in seconds (< msg_lease-15s).
    #[serde(default)]
    pub delivery_timeout_secs: Option<u64>,
    /// Global cap on in-flight batches, 1..=1024.
    #[serde(default)]
    pub global_inflight_max: Option<usize>,
    /// T37b-r: claim raw body byte budget (default 4MB, max 32MB).
    #[serde(default)]
    pub claim_max_bytes: Option<u64>,
}

/// B9: `[cron_lease]` — distributed cron leader election backend.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CronLeaseConfig {
    /// `"kubernetes"` (namespaced `coordination.k8s.io/v1 Lease`) or
    /// `"objstore"` (per-worker-schedule conditional writes in the shared
    /// `[objstore]` backend).
    #[serde(rename = "type")]
    pub kind: String,
    /// API base URL (default in-cluster). Must be https.
    #[serde(default = "default_k8s_api")]
    pub api_url: String,
    /// Lease namespace (required for kubernetes — no silent default).
    #[serde(default)]
    pub namespace: String,
    /// Lease object name.
    #[serde(default = "default_lease_name")]
    pub lease_name: String,
    /// ServiceAccount token path.
    #[serde(default = "default_sa_token")]
    pub token_path: String,
    /// CA bundle path (empty = platform roots — dev only).
    #[serde(default = "default_sa_ca")]
    pub ca_path: String,
    /// Lease duration + request timeout, seconds.
    #[serde(default = "default_lease_secs")]
    pub lease_seconds: u64,
    /// Request timeout for API calls, seconds.
    #[serde(default = "default_lease_timeout")]
    pub api_timeout_secs: u64,
}

fn default_k8s_api() -> String {
    "https://kubernetes.default.svc".into()
}
fn default_lease_name() -> String {
    "of-cron-leader".into()
}
fn default_sa_token() -> String {
    crate::lease_k8s::DEFAULT_TOKEN_PATH.into()
}
fn default_sa_ca() -> String {
    crate::lease_k8s::DEFAULT_CA_PATH.into()
}
fn default_lease_secs() -> u64 {
    40
}
fn default_lease_timeout() -> u64 {
    5
}

fn default_listen() -> String {
    "0.0.0.0:9090".into()
}
fn default_poll() -> u64 {
    10
}
fn default_settle_grace() -> u64 {
    60
}
/// Legacy shared holder identity: every replica that copied the old
/// default presented the same `holderIdentity`, so any replica could
/// renew (and act on) another replica's lease. Kept only so the
/// multi-replica validation below can reject it explicitly.
pub const SHARED_CRON_HOLDER: &str = "cell-controller";

fn default_holder() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    default_holder_from(
        std::env::var("POD_NAME").ok().as_deref(),
        std::env::var("HOSTNAME").ok().as_deref(),
        std::process::id(),
        nanos,
    )
}

/// Unique per-process holder identity: the pod name when the
/// deployment injects one (`POD_NAME` via the Downward API, else the
/// `HOSTNAME` env Kubernetes sets to the pod name), plus pid and
/// start-time nanos so two processes started on the same host (or
/// with a statically shared `HOSTNAME`) still differ. The old constant
/// default (`cell-controller`) is never produced.
fn default_holder_from(
    pod_name: Option<&str>,
    hostname: Option<&str>,
    pid: u32,
    nanos: u128,
) -> String {
    let base = [pod_name, hostname]
        .into_iter()
        .flatten()
        .map(str::trim)
        .find(|v| !v.is_empty())
        .unwrap_or(SHARED_CRON_HOLDER);
    format!("{base}-{pid}-{nanos:x}")
}

/// Multi-replica cron over the Kubernetes lease is only sound when
/// each replica presents its own holder identity. Reject the legacy
/// shared constant (explicitly configured, since the default is now
/// unique) instead of letting every replica renew as "leader"; the
/// lease store's renewTime ownership check is the second line of
/// defence for any other shared literal an operator may copy.
/// `[cron_lease] type = "objstore"` needs a usable shared `[objstore]`
/// backend. Shape is validated at load; credentials are read at startup by
/// `build_objstore_sections` (fail closed).
fn validate_objstore_lease(config: &ProdConfig) -> Result<(), String> {
    let Some(objstore) = &config.objstore else {
        return Err("cron_lease type \"objstore\" requires an [objstore] section".into());
    };
    match objstore.backend.as_deref() {
        Some("fs") if objstore.fs.is_some() => Ok(()),
        Some("s3") if objstore.s3.is_some() => {
            if !objstore.s3.as_ref().is_some_and(|s3| s3.conditional_writes) {
                return Err(
                    "cron_lease type \"objstore\" requires [objstore.s3] conditional_writes = true"
                        .into(),
                );
            }
            Ok(())
        }
        Some(other) => Err(format!(
            "unsupported objstore backend {other:?} for cron_lease"
        )),
        None => Err("cron_lease type \"objstore\" requires [objstore] backend".into()),
    }
}

fn validate_cron_holder(config: &ProdConfig) -> Result<(), String> {
    if config.replicas > 1
        && config.cron_lease.is_some()
        && config.cron_holder == SHARED_CRON_HOLDER
    {
        return Err(format!(
            "cron_holder {:?} is shared by every replica: with replicas > 1 and \
             [cron_lease] each replica needs a unique holder identity (omit \
             cron_holder for the per-process default, or set POD_NAME/HOSTNAME \
             per pod via the Downward API)",
            SHARED_CRON_HOLDER
        ));
    }
    Ok(())
}
fn default_true() -> bool {
    true
}
fn default_replicas() -> u32 {
    1
}

/// Deserialize a controller config and collect the top-level keys serde
/// ignored. Nested tables keep their existing validation, so forward
/// compatibility is limited to the top-level shape the control plane
/// grows first during a plane-first upgrade.
fn parse_config(text: &str) -> Result<(ProdConfig, Vec<String>), toml::de::Error> {
    let mut ignored = BTreeSet::new();
    let config = serde_ignored::deserialize(toml::Deserializer::parse(text)?, |path| {
        if let serde_ignored::Path::Map {
            parent: serde_ignored::Path::Root,
            key,
        } = path
        {
            ignored.insert(key);
        }
    })?;
    Ok((config, ignored.into_iter().collect()))
}

/// Parse + statically validate the config file. A malformed netpolicy
/// spec fails HERE (load time), not on the first reconcile tick.
pub fn load_config(path: &str) -> Result<ProdConfig, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
    // RV-R93: `[cron.lease]` is NOT the key - the table is `[cron_lease]`.
    // This one unknown top-level table must never be ignored: doing so would
    // silently degrade multi-replica cron to the single-replica lease.
    if text
        .parse::<toml::Table>()
        .is_ok_and(|t| t.contains_key("cron"))
    {
        return Err(format!(
            "parse {path}: unknown field `cron` (hint: the distributed lease table is `[cron_lease]`, not `[cron.lease]`)"
        ));
    }
    let (mut config, ignored_fields) =
        parse_config(&text).map_err(|e| format!("parse {path}: {e}"))?;
    if !ignored_fields.is_empty() {
        tracing::warn!(
            ignored_fields = %ignored_fields.join(", "),
            "ignoring unknown top-level cell-controller config fields"
        );
    }
    // T28/H2: `OF_CELL_ID` env (k8s shared `of-cell` ConfigMap —
    // the single manifest source) overrides the toml value so every
    // downstream use — desired URL, verifier, metrics `cell_id`
    // const label — sees ONE identity.
    if let Ok(v) = std::env::var("OF_CELL_ID") {
        if !v.is_empty() {
            config.cell_id = v;
        }
    }
    fence::validate_control_plane_url(&config.control_plane_url, config.allow_insecure_http)
        .map_err(|e| format!("invalid control_plane_url: {e}"))?;
    if let Some(spec) = &config.netpolicy {
        of_config::netpolicy::render_network_policy(spec)
            .map_err(|e| format!("invalid netpolicy spec: {e}"))?;
    }
    if let Some(lease) = &config.cron_lease {
        match lease.kind.as_str() {
            "kubernetes" => {
                if lease.namespace.trim().is_empty() {
                    return Err("cron_lease namespace is required for kubernetes".into());
                }
                if !lease.api_url.starts_with("https://") {
                    return Err("cron_lease api_url must be https".into());
                }
            }
            "objstore" => {
                validate_objstore_lease(&config)?;
            }
            _ => return Err(format!("unsupported cron_lease type {:?}", lease.kind)),
        }
    }
    validate_cron_holder(&config)?;
    if let Some(report) = &config.report {
        if !(5..=3600).contains(&report.interval_secs) {
            return Err("report.interval_secs must be 5..=3600".into());
        }
        if !(1..=60).contains(&report.timeout_secs) {
            return Err("report.timeout_secs must be 1..=60".into());
        }
    }
    Ok(config)
}

/// Open the process-wide reloadable cell-token provider. The initial file
/// must be present and valid; later rotation is picked up lazily by every
/// plane client that shares the returned provider.
pub fn token_provider(config: &ProdConfig) -> Result<SharedTokenProvider, String> {
    let provider: SharedTokenProvider = crate::token::FileTokenProvider::open(&config.token_file)?;
    Ok(provider)
}

/// HTTP source + ack sink pair for the configured control plane. Both share
/// the process-wide token provider, so a rotated token is used on the next
/// request without restarting the controller.
pub fn http_deps(
    config: &ProdConfig,
    token: SharedTokenProvider,
) -> Result<(Arc<dyn DesiredSource>, Arc<dyn AckSink>), String> {
    let base = config.control_plane_url.trim_end_matches('/');
    let desired_url = format!("{base}/api/internal/clusters/{}/of/desired", config.cell_id);
    let ack_url = format!("{desired_url}/ack");
    let retry = RetryPlan::default();
    let source = HttpDesiredSource::new(
        desired_url,
        token.clone(),
        std::time::Duration::from_secs(5),
        retry.clone(),
    )
    .map_err(|e| format!("desired source: {e}"))?;
    let ack = HttpAckSink::new(ack_url, token, std::time::Duration::from_secs(5), retry)
        .map_err(|e| format!("ack sink: {e}"))?;
    Ok((Arc::new(source), Arc::new(ack)))
}

/// T14/B1: pod channel construction — the SAME path the binary uses
/// (`[[pods]]` → `FileEnvelopePodChannel`; absent → `Unavailable`).
/// Spec validation errors abort startup (fail closed).
pub fn pod_channel(config: &ProdConfig) -> Result<Arc<dyn PodChannel>, String> {
    if config.pods.is_empty() {
        // Deliberate, logged — never a silent no-op channel.
        tracing::error!(
            "no [[pods]] configured — pod delivery unavailable;              cell will report PARTIAL for every publish"
        );
        return Ok(Arc::new(crate::pod::UnavailablePodChannel(
            "no [[pods]] configured",
        )));
    }
    let channel = crate::file_channel::FileEnvelopePodChannel::new(
        &config.pods,
        std::time::Duration::from_secs(3),
    )?;
    Ok(Arc::new(channel))
}

/// Restore the durable revision fence + verifier. Corrupt/absent-with-
/// error fails closed — the caller must not start the controller.
pub fn restore_fence(
    config: &ProdConfig,
) -> Result<(Option<Box<dyn FenceStore>>, CellVerifier), String> {
    let store = match config.fence_file.as_deref() {
        Some(path) => {
            let s = fence::FileFenceStore::new(path);
            match FenceStore::load_full(&s) {
                Ok(state) => Some((s, state)),
                Err(e) => {
                    return Err(format!(
                        "revision fence unreadable — refusing to start; \
                         see workers-runtime-cell-controller.md recovery steps: {e}"
                    ))
                }
            }
        }
        None => None,
    };
    let verifier = match &store {
        Some((_, Some(state))) => CellVerifier::restore_with_attestation(
            config.cell_id.clone(),
            config.trusted_keys.clone(),
            state.revision,
            &state.envelope_digest,
            state.attestation.clone(),
        )
        .ok_or("revision fence restore rejected — refusing to start".to_string())?,
        _ => CellVerifier::new(config.cell_id.clone(), config.trusted_keys.clone()),
    };
    Ok((
        store.map(|(s, _)| Box::new(s) as Box<dyn FenceStore>),
        verifier,
    ))
}

/// Assemble the typed dependency set + controller — the SAME path the
/// production binary uses. `source`/`channel`/`ack`/`manifests` are
/// the external edges (HTTP/pod/cluster writers); tests inject memory
/// implementations while the wiring (egress_required, netpolicy,
/// retry plans, fence) is exactly what production runs.
pub fn build_controller(
    config: &ProdConfig,
    source: Arc<dyn DesiredSource>,
    channel: Arc<dyn PodChannel>,
    ack: Arc<dyn AckSink>,
    manifests: Option<Arc<dyn ManifestApplier>>,
    capabilities: crate::ack::AckCapabilities,
) -> Result<CellController, String> {
    if let Some(public_tcp) = config
        .standalone
        .as_ref()
        .and_then(|s| s.public_tcp.as_ref())
    {
        public_tcp.validate()?;
    }
    let (fence, verifier) = restore_fence(config)?;
    // T14/S3: MVP escape hatch — running WITHOUT an egress NetworkPolicy
    // is a documented, opt-in configuration, never a silent default.
    // Log it structured at startup; the controller health view marks
    // `egress-policy-disabled` so /healthz consumers see the degraded
    // isolation posture permanently.
    if !config.egress_required {
        tracing::warn!(
            "egress_required=false — NO NetworkPolicy enforcement:              MVP/local config only; tenants have unrestricted egress"
        );
    }
    let controller = CellController::new(
        config.cell_id.clone(),
        verifier,
        CellControllerDeps {
            source,
            channel,
            ack,
            deliver_retry: RetryPlan::default(),
            ack_retry: RetryPlan::default(),
            manifests,
            egress_required: config.egress_required,
            netpolicy: config.netpolicy.clone(),
            fence,
            capabilities,
        },
    )
    .with_settle_grace(std::time::Duration::from_secs(config.settle_grace_secs));
    Ok(match &config.standalone {
        Some(standalone) => controller.with_standalone(Arc::new(
            crate::standalone::FileStandaloneSink::new(standalone.dir.clone()),
        )),
        None => controller,
    })
}

/// Whether this cell is configured with a Workflow backend that can apply
/// queued admission. The parser and vendored engine support are properties
/// of this controller/host generation; the backend itself exists only where
/// at least one of-host pod is configured. A control-plane-only cell has no
/// place to create or run an instance, so it must not claim the bit. Like
/// the other capability bits this describes static backend support, not a
/// live pod-health verdict.
pub fn workflow_backend_present(pods: &[crate::file_channel::FilePodSpec]) -> bool {
    !pods.is_empty()
}

/// T21: cron construction — durable claim log + delivery invoker.
///
/// Returns `(log, invoker, lease, lease_ttl, cron_capable)`:
/// - `[cron_lease] type="kubernetes"` → `KubernetesLeaseStore` —
///   `replicas > 1` is then legal and cron reports `true`; a bad
///   lease config fails startup (fail closed);
/// - `replicas > 1` WITHOUT a distributed lease → `Unavailable`-style
///   fail-closed invoker (`cron_capable == false`, logged — a
///   multi-replica cell must never elect cron leaders through the
///   single-replica store);
/// - `[[pods]]` configured → `HttpCronInvoker` over the same loopback
///   bases the file channel probes;
/// - no pods → the unavailable placeholder fails loudly per trigger.
pub fn cron_deps(
    config: &ProdConfig,
) -> Result<
    (
        Box<dyn crate::cron::TriggerLog>,
        Box<dyn crate::cron::CronInvoker>,
        std::sync::Arc<dyn crate::lease::LeaseStore>,
        chrono::Duration,
        bool,
    ),
    String,
> {
    // Defence in depth for configs built without load_config: a
    // shared holder with a distributed lease would make every replica
    // a leader (fail startup, never elect from a shared identity).
    validate_cron_holder(config)?;
    let dir = config
        .cron_state_dir
        .clone()
        .or_else(|| {
            config
                .fence_file
                .as_deref()
                .and_then(|f| std::path::Path::new(f).parent().map(|p| p.to_path_buf()))
        })
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    // B9: lease selection is decided before the replicas gate — a
    // configured kubernetes lease makes multi-replica legal. Without it
    // the single-replica store keeps only the hold in memory; the fencing
    // epoch is file-backed so a controller restart cannot restart it at 1.
    let (lease, lease_ttl, distributed): (
        std::sync::Arc<dyn crate::lease::LeaseStore>,
        chrono::Duration,
        bool,
    ) = match &config.cron_lease {
        Some(l) if l.kind == "kubernetes" => {
            let store =
                crate::lease_k8s::KubernetesLeaseStore::new(&crate::lease_k8s::K8sLeaseConfig {
                    api_url: l.api_url.clone(),
                    namespace: l.namespace.clone(),
                    lease_name: l.lease_name.clone(),
                    token_path: l.token_path.clone(),
                    ca_path: l.ca_path.clone(),
                    timeout: std::time::Duration::from_secs(l.api_timeout_secs.max(1)),
                    allow_insecure: false,
                })?;
            (
                std::sync::Arc::new(store),
                chrono::Duration::seconds(l.lease_seconds.max(5) as i64),
                true,
            )
        }
        Some(l) if l.kind == "objstore" => {
            validate_objstore_lease(config)?;
            let store = build_objstore_sections(config.objstore.as_ref())?
                .ok_or("cron_lease type \"objstore\" requires an [objstore] section")?;
            let store =
                crate::lease_objstore::ObjstoreLeaseStore::new(store, config.cell_id.clone());
            (
                std::sync::Arc::new(store),
                chrono::Duration::seconds(l.lease_seconds.max(5) as i64),
                true,
            )
        }
        Some(l) => return Err(format!("unsupported cron_lease type {:?}", l.kind)),
        None => {
            let store = crate::lease::FileEpochLeaseStore::open(&dir)
                .map_err(|e| format!("cron lease: {e}"))?;
            (
                std::sync::Arc::new(store),
                chrono::Duration::minutes(3),
                false,
            )
        }
    };
    let log: Box<dyn crate::cron::TriggerLog> =
        Box::new(crate::cron::FileTriggerLog::open(&dir).map_err(|e| format!("cron log: {e}"))?);
    if config.replicas > 1 && !distributed {
        // Fail closed: multi-replica cron without a distributed lease
        // would elect every replica a leader and double-fire.
        tracing::error!(
            replicas = config.replicas,
            "cron disabled: replicas>1 requires a distributed lease store (k8s Lease — B9); refusing to elect through the single-replica store"
        );
        return Ok((
            log,
            Box::new(UnavailableCronInvoker),
            lease,
            lease_ttl,
            false,
        ));
    }
    if config.pods.is_empty() {
        tracing::error!("no [[pods]] configured — cron delivery unavailable; triggers fail loudly");
        return Ok((
            log,
            Box::new(UnavailableCronInvoker),
            lease,
            lease_ttl,
            false,
        ));
    }
    let pairs: Vec<(String, String)> = config
        .pods
        .iter()
        .map(|p| (p.id.clone(), p.readyz.clone()))
        .collect();
    // CR1: must exceed of-host's cron DISPATCH_TIMEOUT (30s) — a
    // shorter client timeout misreports a still-running scheduled()
    // as a delivery failure (the claim is consumed either way; the
    // report must reflect the facade's real verdict).
    let invoker = crate::cron::HttpCronInvoker::new(&pairs, std::time::Duration::from_secs(35))?;
    Ok((log, Box::new(invoker), lease, lease_ttl, true))
}

/// Unverified-free fail-closed invoker for configurations that cannot
/// honestly deliver (multi-replica without distributed lease, no pods).
/// Delivery always errors → the slot is claimed but never claimed as
/// fired — visible in the tick outcome, never a fake success.
struct UnavailableCronInvoker;

#[async_trait::async_trait]
impl crate::cron::CronInvoker for UnavailableCronInvoker {
    async fn trigger(
        &self,
        _pod_id: &str,
        _trigger: &crate::cron::CronTrigger,
    ) -> Result<(), crate::cron::CronError> {
        Err(crate::cron::CronError::Delivery)
    }
}

/// T37b: dispatcher construction — `[d1sql]` supplies the shared
/// of-sql endpoint + auth secret; `[[pods]]` readyz bases carry the
/// dispatch HTTP surface (`/v1/queue/dispatch` on the same listener).
/// `None` ⇒ no `[d1sql]` — dispatcher disabled (fail closed).
pub fn queue_dispatch_deps(
    config: &ProdConfig,
) -> Result<Option<crate::queue_dispatch::QueueDispatcher>, String> {
    let Some(d1cfg) = &config.d1sql else {
        return Ok(None);
    };
    let toml_cfg = config.queue_dispatch.as_ref();
    let secret = of_securefs::load_service_secret(
        std::path::Path::new(&d1cfg.auth_secret_file),
        of_securefs::SecretPurpose::ServiceHmac,
    )
    .map_err(|e| format!("queue_dispatch: auth_secret_file unusable: {e}"))?
    .into_bytes();
    let sql = crate::queue_dispatch::QueueSqlClient::new(
        &d1cfg.endpoint,
        secret,
        std::time::Duration::from_secs(d1cfg.timeout_secs.max(1)),
    )?;
    let timeout = std::time::Duration::from_secs(
        toml_cfg
            .and_then(|c| c.delivery_timeout_secs)
            .unwrap_or(60)
            .max(1),
    );
    let pods: Vec<(String, String)> = config
        .pods
        .iter()
        .map(|p| (p.id.clone(), p.readyz.clone()))
        .collect();
    let invoker = crate::queue_dispatch::HttpQueueInvoker::new(&pods, timeout)?;
    let cfg = crate::queue_dispatch::DispatchConfig {
        holder_id: toml_cfg
            .and_then(|c| c.holder_id.clone())
            .unwrap_or_else(|| config.cron_holder.clone()),
        dispatch_ttl_ms: toml_cfg
            .and_then(|c| c.dispatch_ttl_ms)
            .unwrap_or(crate::queue_dispatch::DISPATCH_TTL_DEFAULT_MS),
        msg_lease_ms: toml_cfg
            .and_then(|c| c.msg_lease_ms)
            .unwrap_or(crate::queue_dispatch::MSG_LEASE_DEFAULT_MS),
        delivery_timeout: timeout,
        global_inflight_max: toml_cfg
            .and_then(|c| c.global_inflight_max)
            .unwrap_or(crate::queue_dispatch::GLOBAL_INFLIGHT_MAX),
        claim_max_bytes: toml_cfg
            .and_then(|c| c.claim_max_bytes)
            .unwrap_or(crate::queue_dispatch::CLAIM_BUDGET_DEFAULT_BYTES),
    };
    let dispatcher = crate::queue_dispatch::QueueDispatcher::new(
        std::sync::Arc::new(sql),
        std::sync::Arc::new(invoker),
        cfg,
    )?;
    Ok(Some(dispatcher))
}

/// Build the read-only object store for the AE query executor from
/// `[objstore]`. Returns Ok(None) when the section is absent — the kind
/// then has no executor (fail closed by omission, not by error).
pub fn build_objstore_sections(
    objstore: Option<&ObjstoreToml>,
) -> Result<Option<std::sync::Arc<dyn of_objstore::ObjectStore>>, String> {
    let Some(o) = objstore else {
        return Ok(None);
    };
    match o.backend.as_deref() {
        Some("fs") => {
            let fs = o.fs.as_ref().ok_or("objstore.fs missing")?;
            let store = of_objstore::FsStore::new(fs.root.clone())
                .map_err(|e| format!("objstore fs: {e}"))?;
            tracing::info!(root = %fs.root.display(), "objstore backend = fs");
            Ok(Some(std::sync::Arc::new(store)))
        }
        Some("s3") => {
            let s3 = o.s3.as_ref().ok_or("objstore.s3 missing")?;
            let access = of_securefs::load_service_secret(
                &s3.access_key_file,
                of_securefs::SecretPurpose::Credential,
            )
            .map_err(|e| format!("objstore s3 access key file: {e}"))?;
            let secret = of_securefs::load_service_secret(
                &s3.secret_key_file,
                of_securefs::SecretPurpose::Credential,
            )
            .map_err(|e| format!("objstore s3 secret key file: {e}"))?;
            let cfg = of_objstore::S3StoreConfig {
                endpoint: s3.endpoint.clone(),
                region: s3.region.clone(),
                bucket: s3.bucket.clone(),
                access_key: String::from_utf8_lossy(&access.into_bytes())
                    .trim()
                    .to_string(),
                secret_key: of_objstore::sigv4::SecretString::new(
                    String::from_utf8_lossy(&secret.into_bytes())
                        .trim()
                        .to_string(),
                ),
                timeout: std::time::Duration::from_millis(s3.timeout_ms),
                conditional_writes: s3.conditional_writes,
                retries: 2,
                prefix: s3.prefix.clone().unwrap_or_default(),
            };
            let store = of_objstore::S3Store::new(cfg).map_err(|e| format!("objstore s3: {e}"))?;
            tracing::info!(endpoint = %s3.endpoint, bucket = %s3.bucket, "objstore backend = s3");
            Ok(Some(std::sync::Arc::new(store)))
        }
        Some(other) => Err(format!("objstore backend '{other}' unsupported")),
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::{default_holder_from, workflow_backend_present, SHARED_CRON_HOLDER};

    #[test]
    fn workflows_queue_admission_requires_a_runtime_pod_backend() {
        assert!(!workflow_backend_present(&[]));
        let pods = [crate::file_channel::FilePodSpec {
            id: "pod-0".to_string(),
            dir: "/pod".to_string(),
            readyz: "http://127.0.0.1:9091".to_string(),
        }];
        assert!(workflow_backend_present(&pods));
    }

    #[test]
    fn default_holder_prefers_pod_name_then_hostname() {
        assert_eq!(
            default_holder_from(Some("pod-7"), Some("host-9"), 42, 0xabc),
            "pod-7-42-abc"
        );
        assert_eq!(
            default_holder_from(None, Some("host-9"), 42, 0xabc),
            "host-9-42-abc"
        );
        // Blank env values are skipped, not used as a shared identity.
        assert_eq!(
            default_holder_from(Some("  "), Some(""), 7, 0),
            format!("{SHARED_CRON_HOLDER}-7-0")
        );
    }

    #[test]
    fn default_holder_is_never_the_shared_constant_and_varies_per_process() {
        let a = default_holder_from(None, None, 1, 100);
        let b = default_holder_from(None, None, 1, 101);
        let c = default_holder_from(None, None, 2, 100);
        assert_ne!(a, SHARED_CRON_HOLDER);
        assert_ne!(a, b, "same host/pid, later start must differ");
        assert_ne!(a, c, "different pid must differ");
    }
}
