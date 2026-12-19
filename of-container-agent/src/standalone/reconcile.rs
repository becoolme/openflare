//! Incremental reconcile (design §4.2, §8.2).
//!
//! One `tick` converges Docker towards the last accepted assignment:
//!
//! - instances are keyed by `(tenantId, containerId)` and grouped by
//!   deployment; a changed `deploymentId` (or a changed image/secret/runtime
//!   hash) starts a full new set of replicas **before** the old set is
//!   stopped. The old set keeps serving the per-port sockets until every new
//!   replica is ready (health check passed, or `default_start_grace` elapsed
//!   when the container has none). Containers with volumes are the
//!   exception: two writers on one volume are worse than a short gap, so the
//!   old instance is stopped first.
//! - the firewall (bridge rules + anti-spoof set) is re-applied with a new
//!   instance's lease **before** that instance is started;
//! - the runner owns restarts (`RestartPolicy=no` in Docker): exponential
//!   backoff 1s, 2s, 4s … capped at 5 minutes, reset after an instance stayed
//!   up for the cap;
//! - a tenant absent from the assignment, or a container absent from its
//!   tenant, has its instances and sockets removed; its volumes are retained.
//!   Only a `containerDeletions` entry with a `volumeId` purges a volume.
//! - a container present with `stopped: true` retires every replica and
//!   starts none. Retirement failures keep the instance tracked and are
//!   retried: only confirmed removal may forget it, and only confirmed
//!   stop/removal state may become no-writer evidence. The container stays
//!   in desired state (volumes retained) until a later spec without
//!   `stopped` starts the same deployment.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read as _;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

use super::create::{self, InstancePlan, SECRETS_MOUNT};
use super::docker::DockerApi;
use super::exec::{self, ExecRequest, ExecResult};
use super::gateway::{
    ContainerEntry, GatewayMap, GatewayMapWriter, InstanceEntry, NetworkEntry, MAP_VERSION,
};
use super::health::{Probe, Prober};
use super::inputs::Inputs;
use super::ipam::Ipam;
use super::model::{
    public_tcp_plan, Assignment, Egress, HealthCheckDesired, RestartPolicy,
    StandaloneContainerDesired, MAX_ASSIGNMENT_BYTES,
};
use super::naming;
use super::proxy::{PortKey, ProxyRegistry};
use super::public_tcp::{
    exposure_status, read_ingress_status, PublicTcpMap, PublicTcpMapEntry, PublicTcpMapWriter,
    PUBLIC_TCP_VERSION,
};
use super::status::{
    ContainerStatus, HostRolloutStatus, InstanceStatus, PublicTcpExposureStatus, StatusFile,
    StatusWriter,
};
use super::tar::{self, TarFile};
use super::volume_backup::{self, Archived, BackupRequest, BackupResult};
use super::volume_restore::{self, RestoreRequest, RestoreResult, RestoreSuccess};
use super::{Mode, RunnerConfig, ASSIGNMENT_FILE, IPAM_FILE, STATUS_FILE};
use crate::firewall::standalone::{FirewallApi, FirewallNetwork};

pub const BACKOFF_CAP: Duration = Duration::from_secs(300);
/// Upper bound for a host-settings migration to become ready. The per-app
/// deadline is the smaller of this cap and the app's own start/health window.
pub const HOST_ROLLOUT_TIMEOUT_CAP: Duration = Duration::from_secs(300);
const HOST_SETTINGS_FILE: &str = "host-settings.json";
const HOST_ROLLOUT_FILE: &str = "host-rollout.json";
const HOST_MIGRATIONS_FILE: &str = "host-migrations.json";
const IMAGE_AUTHORITY_FILE: &str = "image-authority.json";
const IMAGE_AUTHORITY_VERSION: u8 = 1;
const IMAGE_PREPARATION_CONCURRENCY: usize = 2;

pub fn backoff(step: u32) -> Duration {
    Duration::from_secs(1u64 << step.min(9)).min(BACKOFF_CAP)
}

type Key = (String, String);
type ImageUse<'a> = (&'a str, Option<&'a str>);

/// Canonical key for an immutable image reference: the Docker-normalized
/// repository identity plus the exact digest. Docker resolves alias spellings
/// (`nginx@…`, `docker.io/library/nginx@…`) to the same local image, so
/// authority must be keyed the same way or an alias would bypass it.
fn image_authority_key(reference: &str) -> Option<String> {
    let (identity, digest) = of_config::normalized_image_identity(reference)?;
    Some(format!("{identity}@{digest}"))
}

/// Recorded credential authority for an image pull: credentialRefs are owned
/// by one tenant, so the authority is the tenant plus credentialRef pair.
fn image_authority_credential(tenant: &str, credential_ref: &str) -> String {
    format!("{tenant}/{credential_ref}")
}

/// A recorded credential authority is `tenant/credentialRef`. A bare
/// credentialRef written by an earlier runner generation still parses, but
/// it never equals a tenant-qualified authority, so the next start of that
/// image re-proves access with a fresh pull.
fn valid_recorded_authority(value: &str) -> bool {
    match value.split_once('/') {
        Some((tenant, credential_ref)) => {
            super::model::valid_identifier(tenant) && super::model::valid_identifier(credential_ref)
        }
        None => super::model::valid_identifier(value),
    }
}

/// Within one tenant, the same image must be declared under one credential
/// authority. This mirrors the supervisor's per-tenant rule; an ambiguous
/// declaration fails closed for that tenant's affected containers. Across
/// tenants there is no shared rule here: every tenant must independently prove
/// registry access before it may use a locally present copy (see
/// [`Runner::prepare_image`]), so one tenant's declaration can never stop or
/// retire another tenant's containers.
fn image_credential_conflicts(assignment: &Assignment) -> BTreeMap<Key, String> {
    let mut conflicts = BTreeMap::new();
    for tenant in &assignment.tenants {
        let mut uses: BTreeMap<String, Vec<ImageUse<'_>>> = BTreeMap::new();
        for spec in &tenant.standalone_containers {
            if spec.stopped {
                continue;
            }
            let key = image_authority_key(&spec.image).unwrap_or_else(|| spec.image.clone());
            uses.entry(key).or_default().push((
                spec.container_id.as_str(),
                spec.image_credential_ref.as_deref(),
            ));
        }
        for (reference, users) in uses {
            let authorities: BTreeSet<Option<&str>> =
                users.iter().map(|(_, credential)| *credential).collect();
            if authorities.len() > 1 {
                for (container, _) in users {
                    conflicts.insert(
                        (tenant.tenant_id.clone(), container.to_string()),
                        format!("conflicting registry credential authority for {reference}"),
                    );
                }
            }
        }
    }
    conflicts
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HostSettings {
    runtime: String,
    enforce_disk_quota: bool,
}

impl HostSettings {
    fn current(config: &RunnerConfig) -> Self {
        Self {
            runtime: config.runtime.clone(),
            enforce_disk_quota: config.enforce_disk_quota,
        }
    }

    fn hash(&self) -> String {
        host_settings_hash(&self.runtime, self.enforce_disk_quota)
    }
}

/// Runner-owned record of which credential authorities have proven registry
/// access to each locally present immutable image (`null` = an anonymous pull
/// succeeded). Docker cannot report which credential pulled a local image, so
/// the runner records every authority whose own registry pull succeeded. A
/// container may reuse a local copy only under an authority recorded here;
/// any other authority must pull with its own credentials first.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ImageAuthorityFile {
    version: u8,
    prepared: BTreeMap<String, BTreeSet<Option<String>>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HostRolloutFile {
    version: u8,
    target_host_hash: String,
    tenant_id: String,
    container_id: String,
    deployment_id: String,
    app_hash: String,
    error: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HostMigrationsFile {
    version: u8,
    migrations: Vec<HostMigrationRecord>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HostMigrationRecord {
    tenant_id: String,
    container_id: String,
    deployment_id: String,
    app_hash: String,
    target_host_hash: String,
    started_unix: u64,
    timeout_secs: u64,
    has_volumes: bool,
}

impl HostMigrationRecord {
    fn new(key: &Key, migration: &HostMigration) -> Self {
        Self {
            tenant_id: key.0.clone(),
            container_id: key.1.clone(),
            deployment_id: migration.deployment_id.clone(),
            app_hash: migration.app_hash.clone(),
            target_host_hash: migration.target_host_hash.clone(),
            started_unix: migration.started_unix,
            timeout_secs: migration.timeout.as_secs(),
            has_volumes: migration.has_volumes,
        }
    }

    fn key(&self) -> Key {
        (self.tenant_id.clone(), self.container_id.clone())
    }

    fn matches(
        &self,
        key: &Key,
        spec: &StandaloneContainerDesired,
        target: &TargetFingerprint,
    ) -> bool {
        self.tenant_id == key.0
            && self.container_id == key.1
            && self.deployment_id == spec.deployment_id
            && self.app_hash == target.app_hash
            && self.target_host_hash == target.host_hash
    }

    fn migration(&self, now: Instant) -> HostMigration {
        // The readiness window restarts at adoption: time the runner spent
        // down is not time the replacements had to become ready, and adopted
        // replicas must be re-confirmed before they count. Counting the
        // downtime would latch a host-rollout halt on the first pass.
        HostMigration {
            deployment_id: self.deployment_id.clone(),
            app_hash: self.app_hash.clone(),
            target_host_hash: self.target_host_hash.clone(),
            started_at: now,
            started_unix: self.started_unix,
            timeout: Duration::from_secs(self.timeout_secs),
            has_volumes: self.has_volumes,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct HostHalt {
    target_host_hash: String,
    key: Key,
    deployment_id: String,
    app_hash: String,
    error: String,
}

#[derive(Clone, Debug)]
struct TargetFingerprint {
    /// Existing combined replacement hash (create inputs plus host settings).
    hash: String,
    /// Create inputs with runtime/quota excluded.
    app_hash: String,
    /// Runtime/quota only.
    host_hash: String,
}

#[derive(Clone, Debug)]
struct HostMigration {
    deployment_id: String,
    app_hash: String,
    target_host_hash: String,
    started_at: Instant,
    started_unix: u64,
    timeout: Duration,
    has_volumes: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HostMigrationNeed {
    None,
    New,
    Existing,
}

fn host_settings_hash(runtime: &str, enforce_disk_quota: bool) -> String {
    naming::spec_hash(&json!({
        "runtime": runtime,
        "quota": enforce_disk_quota,
    }))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstanceState {
    Starting,
    Ready,
    Unhealthy,
    /// Exited, waiting for its backoff to elapse.
    Backoff,
    /// Exited and not restarted (`onFailure` with exit code 0).
    Exited,
}

impl InstanceState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Ready => "ready",
            Self::Unhealthy => "unhealthy",
            Self::Backoff => "backoff",
            Self::Exited => "exited",
        }
    }
}

#[derive(Clone, Debug)]
struct Instance {
    name: String,
    replica: u32,
    deployment_id: String,
    spec_hash: String,
    ip: Ipv4Addr,
    ports: BTreeMap<String, u16>,
    health: Option<HealthCheckDesired>,
    restart_policy: RestartPolicy,
    state: InstanceState,
    /// Readiness observed by this runner process. Adoption conservatively
    /// starts unconfirmed even though the container is serving, so a host
    /// migration cannot complete before a post-restart health observation.
    readiness_confirmed: bool,
    restarts: u32,
    backoff_step: u32,
    started_at: Instant,
    started_unix: Option<u64>,
    last_exit: Option<i64>,
    next_restart: Option<Instant>,
    next_probe: Instant,
    failures: u32,
    secret_volume: Option<String>,
    app_hash: Option<String>,
    host_hash: Option<String>,
}

/// Progress of a stopped desired state's instance retirement. Unlike ordinary
/// rollout retirement this tracking must survive a failed Docker call: the
/// instance may still be the container's writer, so forgetting it would fabricate
/// quiescence evidence.
#[derive(Clone, Debug)]
struct Retirement {
    /// Docker positively confirmed the instance stopped. Once true this stays
    /// sticky: a container cannot start itself again, while later stop/remove
    /// calls may still fail ambiguously.
    confirmed_stopped: bool,
    next_retry: Instant,
    backoff_step: u32,
    /// Last ambiguous retirement failure. Confirmed-stopped instances do not
    /// carry this as a container error because they no longer prove a writer.
    error: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum RetireOutcome {
    /// Docker removed the object (or reported it absent), so all runner-owned
    /// resources may be released.
    Gone,
    /// Stop succeeded but removal did not. The writer is verifiably stopped,
    /// yet the Docker object and its lease still belong to it.
    StoppedPendingRemoval,
    /// Neither the stopped state nor removal is proven.
    Unknown(String),
}

fn record_retirement(
    retirements: &mut BTreeMap<String, Retirement>,
    instance: &str,
    confirmed_stopped: bool,
    error: Option<String>,
    now: Instant,
) {
    let previous = retirements.get(instance);
    let step = previous.map(|r| r.backoff_step).unwrap_or(0);
    let confirmed_stopped = confirmed_stopped || previous.is_some_and(|r| r.confirmed_stopped);
    retirements.insert(
        instance.to_string(),
        Retirement {
            confirmed_stopped,
            next_retry: now + backoff(step),
            backoff_step: step.saturating_add(1),
            error: if confirmed_stopped { None } else { error },
        },
    );
}

type ImagePreparationKey = (String, Option<String>);

struct ImagePreparationJob {
    force: bool,
    handle: tokio::task::JoinHandle<Result<(), String>>,
}

struct ImagePreparationFailure {
    error: String,
    next_retry: Instant,
    backoff_step: u32,
}

enum ImagePreparationStatus {
    Ready,
    Pending { error: Option<String> },
}

#[derive(Default)]
struct ContainerState {
    generation: u64,
    instances: Vec<Instance>,
    /// Volume writers already removed from serving and supervision whose
    /// stop/removal is not finished. They are retried through `retirements`.
    retiring: Vec<Instance>,
    /// Retirement progress for instances retained because Docker did not
    /// confirm removal. Keyed by instance name.
    retirements: BTreeMap<String, Retirement>,
    error: Option<String>,
    create_failures: u32,
    next_create: Option<Instant>,
    /// A host-runtime/quota migration admitted by the rollout limiter. The
    /// entry remains while its replacement is created, supervised and retried;
    /// it is cleared only when the target replica set is ready or a user
    /// deploy/superseding host setting makes it obsolete.
    host_migration: Option<HostMigration>,
}

pub struct Runner<D, F, P> {
    config: RunnerConfig,
    docker: D,
    firewall: F,
    prober: P,
    ipam: Ipam,
    proxy: ProxyRegistry,
    status: StatusWriter,
    gateway: Option<GatewayMapWriter>,
    public_tcp: Option<PublicTcpMapWriter>,
    assignment: Option<Assignment>,
    assignment_error: Option<String>,
    inputs: Inputs,
    containers: BTreeMap<Key, ContainerState>,
    applied_firewall: Option<Vec<FirewallNetwork>>,
    purged_volumes: BTreeSet<(String, u64)>,
    adopted: bool,
    /// In-flight volume backups by op id. A `stopContainer` job holds its
    /// container: reconcile neither supervises nor rolls it.
    backups: BTreeMap<String, BackupJob>,
    /// In-flight staged volume restores by op id. Apply jobs hold their
    /// container even though desired state is already stopped, so a flipped
    /// assignment cannot start a writer while the swap is in flight.
    restores: BTreeMap<String, RestoreJob>,
    /// In-flight mediated exec jobs by op id.
    execs: BTreeMap<String, ExecJob>,
    /// Helper containers whose removal failed; retried by the sweep.
    backup_helper_cleanup: BTreeSet<String>,
    /// When the helper sweep may run next; `None` until a helper backup or
    /// a failed removal first arms it.
    backup_helper_sweep_at: Option<Instant>,
    /// Restore helper containers whose removal failed; retried by the sweep.
    restore_helper_cleanup: BTreeSet<String>,
    /// When the restore helper sweep may run next.
    restore_helper_sweep_at: Option<Instant>,
    /// When labelled pre-restore volumes may next be checked for expiry.
    restore_volume_sweep_at: Option<Instant>,
    free_space: volume_backup::FreeSpace,
    /// How old a file of an op without a live job must be before
    /// [`volume_backup::sweep_orphans`] removes it.
    orphan_ttl: Duration,
    /// Host settings recorded before the current runner invocation. They let
    /// pre-label instances be classified as host-only migrations after a
    /// runtime/quota flip.
    recorded_host_settings: Option<HostSettings>,
    /// In-flight migrations recovered before their desired entries are
    /// reconciled. Entries are consumed by the first matching rollout pass.
    recovered_host_migrations: BTreeMap<Key, HostMigrationRecord>,
    host_migrations_persisted: Vec<HostMigrationRecord>,
    host_files_loaded: bool,
    host_halt: Option<HostHalt>,
    /// Failed migration to service first when the operator reverses the host
    /// setting that caused the halt.
    host_rollout_priority: Option<Key>,
    /// Canonical image key -> credential authorities that proved registry
    /// access. Runner-owned state across restarts; see [`ImageAuthorityFile`].
    image_authority: BTreeMap<String, BTreeSet<Option<String>>>,
    image_authority_loaded: bool,
    /// An in-memory attribution is not on disk yet. A failed write keeps this
    /// set so the next preparation retries before any container starts.
    image_authority_dirty: bool,
    /// Set when the authority state cannot be read or is invalid. Image
    /// preparation then fails closed: no container starts from an
    /// unattributable local image.
    image_authority_error: Option<String>,
    image_preparation_jobs: BTreeMap<ImagePreparationKey, ImagePreparationJob>,
    image_preparation_failures: BTreeMap<ImagePreparationKey, ImagePreparationFailure>,
    image_preparation_permits: std::sync::Arc<tokio::sync::Semaphore>,
    prepared_images: BTreeSet<String>,
}

struct ExecJob {
    request: ExecRequest,
    deadline: Instant,
    started: Instant,
    handle:
        tokio::task::JoinHandle<Result<crate::standalone::docker::ExecOutput, (String, String)>>,
    handle_instance: Option<String>,
}

struct BackupJob {
    key: Key,
    request: BackupRequest,
    deadline: Instant,
    started: Instant,
    /// Instances this job stopped (and must start again).
    stopped: Vec<String>,
    /// While set, reconcile must not supervise or roll this container: a
    /// `stopContainer` backup holds what it stopped, and a helper backup of
    /// an instance-less volume must not race the business process writing
    /// to the volume mid-archive.
    hold: bool,
    /// Helper container this job archives through, removed when the job
    /// ends however it ends.
    helper: Option<String>,
    handle: tokio::task::JoinHandle<Result<Archived, (String, String)>>,
}

struct RestoreJob {
    key: Key,
    request: RestoreRequest,
    deadline: Instant,
    started: Instant,
    /// Helper container this job may create. It is deterministic, but keeping
    /// it here lets cleanup retry removal even when the job itself fails
    /// before or after helper use.
    helper: String,
    handle: tokio::task::JoinHandle<Result<RestoreSuccess, (String, String)>>,
}

fn read_bounded(reader: impl std::io::Read, cap: u64, what: &str) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    reader
        .take(cap.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| format!("{what} unreadable: {error}"))?;
    if bytes.len() as u64 > cap {
        return Err(format!("{what} exceeds the read size bound"));
    }
    Ok(bytes)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl<D: DockerApi + Clone + 'static, F: FirewallApi, P: Prober> Runner<D, F, P> {
    pub fn new(config: RunnerConfig, docker: D, firewall: F, prober: P) -> Result<Self, String> {
        config.validate()?;
        let ipam = Ipam::load(config.subnet_pool, &config.standalone_dir.join(IPAM_FILE))?;
        Ok(Self::with_ipam(config, docker, firewall, prober, ipam))
    }

    fn with_ipam(config: RunnerConfig, docker: D, firewall: F, prober: P, ipam: Ipam) -> Self {
        let proxy = ProxyRegistry::new(config.runtime_dir.clone(), config.socket_gid);
        let status = StatusWriter::new(&config.standalone_dir.join(STATUS_FILE));
        let gateway = config.gateway_map_dir.as_deref().map(GatewayMapWriter::new);
        let public_tcp = config
            .public_tcp_dir
            .as_deref()
            .map(PublicTcpMapWriter::new);
        Self {
            config,
            docker,
            firewall,
            prober,
            ipam,
            proxy,
            status,
            gateway,
            public_tcp,
            assignment: None,
            assignment_error: None,
            inputs: Inputs::default(),
            containers: BTreeMap::new(),
            applied_firewall: None,
            purged_volumes: BTreeSet::new(),
            adopted: false,
            backups: BTreeMap::new(),
            restores: BTreeMap::new(),
            execs: BTreeMap::new(),
            backup_helper_cleanup: BTreeSet::new(),
            backup_helper_sweep_at: None,
            restore_helper_cleanup: BTreeSet::new(),
            restore_helper_sweep_at: None,
            restore_volume_sweep_at: None,
            free_space: volume_backup::free_bytes,
            orphan_ttl: volume_backup::ORPHAN_TTL,
            recorded_host_settings: None,
            recovered_host_migrations: BTreeMap::new(),
            host_migrations_persisted: Vec::new(),
            host_files_loaded: false,
            host_halt: None,
            host_rollout_priority: None,
            image_authority: BTreeMap::new(),
            image_authority_loaded: false,
            image_authority_dirty: false,
            image_authority_error: None,
            image_preparation_jobs: BTreeMap::new(),
            image_preparation_failures: BTreeMap::new(),
            image_preparation_permits: std::sync::Arc::new(tokio::sync::Semaphore::new(
                IMAGE_PREPARATION_CONCURRENCY,
            )),
            prepared_images: BTreeSet::new(),
        }
    }

    #[cfg(test)]
    pub fn in_memory_ipam(config: RunnerConfig, docker: D, firewall: F, prober: P) -> Self {
        let pool = config.subnet_pool;
        Self::with_ipam(config, docker, firewall, prober, Ipam::in_memory(pool))
    }

    /// Reload the assignment file. A missing file keeps the current state; a
    /// malformed or older one is refused and the last accepted assignment
    /// keeps being converged (fail closed).
    fn load_assignment(&mut self) {
        let path = self.config.standalone_dir.join(ASSIGNMENT_FILE);
        let file = match std::fs::File::open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
            Err(error) => {
                self.assignment_error = Some(format!("assignment unreadable: {error}"));
                return;
            }
        };
        let bytes = match read_bounded(file, MAX_ASSIGNMENT_BYTES, "assignment") {
            Ok(bytes) => bytes,
            Err(error) => {
                self.assignment_error = Some(error);
                return;
            }
        };
        match Assignment::parse(&bytes) {
            Ok(next) => {
                if let Some(current) = &self.assignment {
                    if next.revision < current.revision {
                        self.assignment_error = Some(format!(
                            "assignment revision {} older than accepted {}",
                            next.revision, current.revision
                        ));
                        return;
                    }
                }
                self.assignment_error = None;
                self.assignment = Some(next);
            }
            Err(error) => {
                tracing::warn!(%error, "refusing assignment");
                self.assignment_error = Some(error);
            }
        }
    }

    fn load_inputs(&mut self) {
        match Inputs::load(&self.config.render_inputs_dir) {
            Ok(inputs) => self.inputs = inputs,
            Err(error) => tracing::warn!(%error, "render inputs unreadable; keeping last good"),
        }
    }

    /// Production tick: reread inputs from disk, then converge.
    pub async fn tick(&mut self, now: Instant) {
        self.load_assignment();
        self.load_inputs();
        self.converge(now).await;
    }

    #[cfg(test)]
    pub fn set_assignment(&mut self, assignment: Assignment, inputs: Inputs) {
        assignment.validate().expect("valid test assignment");
        self.assignment = Some(assignment);
        self.inputs = inputs;
    }

    pub async fn converge(&mut self, now: Instant) {
        let Some(assignment) = self.assignment.clone() else {
            self.write_status();
            return;
        };
        self.load_host_files();
        self.load_image_authority();
        let current_host = host_settings_hash(&self.config.runtime, self.config.enforce_disk_quota);
        if let Some(halt) = self
            .host_halt
            .as_ref()
            .filter(|halt| halt.target_host_hash != current_host)
            .cloned()
        {
            self.host_rollout_priority = Some(halt.key);
            self.clear_host_halt();
        }
        if !self.adopted {
            match self.adopt(now).await {
                Ok(()) => self.adopted = true,
                Err(error) => {
                    tracing::warn!(%error, "listing existing instances failed");
                    return;
                }
            }
        }

        let mut desired: BTreeMap<Key, &StandaloneContainerDesired> = BTreeMap::new();
        let mut egress: BTreeMap<String, Egress> = BTreeMap::new();
        for tenant in &assignment.tenants {
            for network in &tenant.networks {
                egress.insert(network.network_id.clone(), network.egress);
            }
            for spec in &tenant.standalone_containers {
                desired.insert((tenant.tenant_id.clone(), spec.container_id.clone()), spec);
            }
        }
        self.prune_image_preparations(&desired);
        self.reap_image_preparations(now).await;
        let conflicts = image_credential_conflicts(&assignment);
        for ((tenant, container), reason) in &conflicts {
            tracing::warn!(
                tenant = %tenant,
                container = %container,
                reason = %reason,
                "standalone image registry credential authority conflict"
            );
        }

        // 1. Containers no longer desired: sockets first, then instances.
        //    Volumes are retained.
        let gone: Vec<Key> = self
            .containers
            .keys()
            .filter(|key| !desired.contains_key(*key))
            .cloned()
            .collect();
        for key in gone {
            self.proxy
                .retain_container(&key.0, &key.1, &BTreeSet::new());
            if let Some(mut state) = self.containers.remove(&key) {
                for instance in std::mem::take(&mut state.instances)
                    .into_iter()
                    .chain(std::mem::take(&mut state.retiring))
                {
                    self.retire(&instance).await;
                }
            }
        }

        // 2. Networks for every desired container.
        let network_ids: BTreeSet<&str> = desired
            .values()
            .map(|spec| spec.network_id.as_str())
            .collect();
        for network_id in network_ids {
            if let Err(error) = self.ensure_network(network_id).await {
                tracing::warn!(%error, network = network_id, "network setup failed");
            }
        }

        // 3. Supervise existing instances (exits, restarts, health).
        //    Stopped containers are skipped: supervision must never
        //    restart an instance the stopped desired state is retiring.
        let keys: Vec<Key> = self.containers.keys().cloned().collect();
        for key in &keys {
            if self.held(key) {
                continue;
            }
            if desired.get(key).is_some_and(|spec| spec.stopped) {
                continue;
            }
            self.supervise(key, now).await;
        }

        // 4. Roll every desired container towards its target. After a halt,
        // reverse the failed migration before spending migration slots on
        // already migrated apps.
        let mut rolling: Vec<_> = desired.iter().collect();
        if let Some(priority) = &self.host_rollout_priority {
            rolling.sort_by_key(|(key, _)| *key != priority);
        }
        for (key, spec) in rolling {
            if self.held(key) {
                continue;
            }
            let net_egress = egress
                .get(&spec.network_id)
                .copied()
                .unwrap_or(Egress::None);
            self.roll(key, spec, net_egress, &egress, conflicts.get(key), now)
                .await;
        }

        // 5. Sockets → ready replicas.
        for (key, spec) in &desired {
            self.update_proxy(key, spec);
        }

        // 6. Volume tombstones.
        self.purge_volumes(&assignment, &desired).await;

        // 7. Unused networks, then the firewall for what is left.
        self.drop_unused_networks(&desired).await;
        if let Err(error) = self.sync_firewall(&egress).await {
            tracing::warn!(%error, "firewall sync failed");
        }
        self.sync_host_migrations_file();
        self.reconcile_host_halt();
        self.sync_host_settings_file();
        let exposures = self.write_public_tcp_map(&assignment);
        self.write_status_for(&assignment, &desired, exposures);
        self.write_gateway_map(&assignment, &desired);
    }

    fn host_settings_path(&self) -> std::path::PathBuf {
        self.config.standalone_dir.join(HOST_SETTINGS_FILE)
    }

    fn host_rollout_path(&self) -> std::path::PathBuf {
        self.config.standalone_dir.join(HOST_ROLLOUT_FILE)
    }

    fn host_migrations_path(&self) -> std::path::PathBuf {
        self.config.standalone_dir.join(HOST_MIGRATIONS_FILE)
    }

    fn image_authority_path(&self) -> std::path::PathBuf {
        self.config.standalone_dir.join(IMAGE_AUTHORITY_FILE)
    }

    /// Load the image authority record once per process. A missing file means
    /// a runner generation before this state existed: nothing is recorded, so
    /// every container proves registry access with a fresh pull before its
    /// first start (existing anonymous deployments keep working whenever the
    /// image is still publicly pullable). Keys are canonicalized on load. An
    /// unreadable or invalid file disables image preparation entirely (fail
    /// closed) rather than silently forgetting recorded authority.
    fn load_image_authority(&mut self) {
        if self.image_authority_loaded {
            return;
        }
        self.image_authority_loaded = true;
        let bytes = match std::fs::read(self.image_authority_path()) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
            Err(error) => {
                self.image_authority_error =
                    Some(format!("image authority state unreadable: {error}"));
                return;
            }
        };
        let file: ImageAuthorityFile = match serde_json::from_slice(&bytes) {
            Ok(file) => file,
            Err(error) => {
                self.image_authority_error =
                    Some(format!("image authority state unreadable: {error}"));
                return;
            }
        };
        if file.version != IMAGE_AUTHORITY_VERSION {
            self.image_authority_error = Some("unsupported image authority state version".into());
            return;
        }
        let mut prepared: BTreeMap<String, BTreeSet<Option<String>>> = BTreeMap::new();
        for (reference, credentials) in file.prepared {
            let key = image_authority_key(&reference);
            let invalid_credential = credentials.iter().any(|credential| {
                credential
                    .as_deref()
                    .is_some_and(|value| !valid_recorded_authority(value))
            });
            let Some(key) = key.filter(|_| !invalid_credential) else {
                self.image_authority_error =
                    Some("image authority state contains invalid entries".into());
                return;
            };
            prepared.entry(key).or_default().extend(credentials);
        }
        self.image_authority = prepared;
    }

    fn persist_image_authority(&mut self) -> Result<(), String> {
        if let Some(error) = &self.image_authority_error {
            return Err(error.clone());
        }
        let file = ImageAuthorityFile {
            version: IMAGE_AUTHORITY_VERSION,
            prepared: self.image_authority.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&file)
            .map_err(|_| "image authority state encoding failed".to_string())?;
        of_securefs::atomic_write(&self.image_authority_path(), &bytes, 0o600)
            .map_err(|_| "image authority state write failed".to_string())?;
        self.image_authority_dirty = false;
        Ok(())
    }

    /// Prepare `spec.image` under the requesting container's credential
    /// authority without occupying the reconcile loop. A locally present copy
    /// is reused only when this authority has already proven registry access
    /// to the image. Otherwise the runner forces a registry pull with exactly
    /// the requested authority (anonymous or the container's own credential),
    /// so local presence prepared by another tenant never substitutes for
    /// access. Only after that pull succeeds is the authority recorded.
    ///
    /// Credential refs are owned by one tenant, so a credentialed authority is
    /// recorded as `tenant/credentialRef`: the same credentialRef name in a
    /// different tenant is a different authority and must prove access itself.
    fn preparation_key(
        tenant: &str,
        spec: &StandaloneContainerDesired,
    ) -> Result<ImagePreparationKey, String> {
        let image_key = image_authority_key(&spec.image)
            .ok_or_else(|| "image must be a digest-pinned reference".to_string())?;
        let authority = spec
            .image_credential_ref
            .as_deref()
            .map(|credential_ref| image_authority_credential(tenant, credential_ref));
        Ok((image_key, authority))
    }

    fn image_ready(&self, key: &ImagePreparationKey) -> bool {
        self.prepared_images.contains(&key.0)
            && self
                .image_authority
                .get(&key.0)
                .is_some_and(|authorities| authorities.contains(&key.1))
    }

    fn prune_image_preparations(&mut self, desired: &BTreeMap<Key, &StandaloneContainerDesired>) {
        let mut wanted_keys = BTreeSet::new();
        let mut wanted_images = BTreeSet::new();
        for ((tenant, _), spec) in desired {
            if spec.stopped {
                continue;
            }
            if let Ok((image_key, authority)) = Self::preparation_key(tenant, spec) {
                wanted_images.insert(image_key.clone());
                wanted_keys.insert((image_key, authority));
            }
        }
        self.prepared_images
            .retain(|image| wanted_images.contains(image));
        self.image_preparation_failures
            .retain(|key, _| wanted_keys.contains(key));
        let doomed: Vec<ImagePreparationKey> = self
            .image_preparation_jobs
            .keys()
            .filter(|key| !wanted_keys.contains(*key))
            .cloned()
            .collect();
        for key in doomed {
            if let Some(job) = self.image_preparation_jobs.remove(&key) {
                job.handle.abort();
            }
        }
    }

    async fn reap_image_preparations(&mut self, now: Instant) {
        let finished: Vec<ImagePreparationKey> = self
            .image_preparation_jobs
            .iter()
            .filter_map(|(key, job)| job.handle.is_finished().then_some(key.clone()))
            .collect();
        for key in finished {
            let Some(job) = self.image_preparation_jobs.remove(&key) else {
                continue;
            };
            let outcome = job
                .handle
                .await
                .unwrap_or_else(|error| Err(format!("image pull task: {error}")));
            match outcome {
                Ok(()) => {
                    self.image_preparation_failures.remove(&key);
                    self.prepared_images.insert(key.0.clone());
                    if job.force {
                        self.image_authority
                            .entry(key.0.clone())
                            .or_default()
                            .insert(key.1.clone());
                        self.image_authority_dirty = true;
                        if let Err(error) = self.persist_image_authority() {
                            tracing::warn!(%error, image = %key.0, "image authority persistence failed");
                        }
                    }
                }
                Err(error) => {
                    let step = self
                        .image_preparation_failures
                        .get(&key)
                        .map(|failure| failure.backoff_step)
                        .unwrap_or(0);
                    let retry_in = backoff(step);
                    tracing::warn!(
                        %error,
                        image = %key.0,
                        retry_ms = retry_in.as_millis() as u64,
                        "image preparation failed; backing off"
                    );
                    self.image_preparation_failures.insert(
                        key,
                        ImagePreparationFailure {
                            error,
                            next_retry: now + retry_in,
                            backoff_step: step.saturating_add(1),
                        },
                    );
                }
            }
        }
    }

    async fn prepare_image(
        &mut self,
        tenant: &str,
        spec: &StandaloneContainerDesired,
        now: Instant,
    ) -> Result<ImagePreparationStatus, String> {
        self.reap_image_preparations(now).await;
        if let Some(error) = &self.image_authority_error {
            return Err(error.clone());
        }
        if self.image_authority_dirty {
            self.persist_image_authority()?;
        }
        let key = Self::preparation_key(tenant, spec)?;
        if self.image_ready(&key) {
            return Ok(ImagePreparationStatus::Ready);
        }
        // The failure entry outlives its retry window on purpose: the
        // reaper reads its backoff step when the retry fails, so the
        // delay keeps growing. Success removes it; a new failure
        // overwrites it.
        if let Some(failure) = self.image_preparation_failures.get(&key) {
            if now < failure.next_retry {
                return Ok(ImagePreparationStatus::Pending {
                    error: Some(failure.error.clone()),
                });
            }
        }
        if self.image_preparation_jobs.contains_key(&key) {
            return Ok(ImagePreparationStatus::Pending { error: None });
        }

        let reference = spec.image.clone();
        let auth = match spec.image_credential_ref.as_deref() {
            Some(credential_ref) => Some(self.inputs.registry_auth(
                tenant,
                credential_ref,
                &reference,
            )?),
            None => None,
        };
        let force = !self
            .image_authority
            .get(&key.0)
            .is_some_and(|authorities| authorities.contains(&key.1));
        let mut docker = self.docker.clone();
        let task_reference = reference.clone();
        let permits = self.image_preparation_permits.clone();
        let handle = tokio::spawn(async move {
            let _permit = permits
                .acquire_owned()
                .await
                .map_err(|error| format!("image preparation scheduler closed: {error}"))?;
            let result = if force {
                docker.pull_image(&task_reference, auth.as_deref()).await
            } else {
                docker.ensure_image(&task_reference, auth.as_deref()).await
            };
            result.map_err(|error| format!("image pull failed: {error}"))
        });
        self.image_preparation_jobs
            .insert(key.clone(), ImagePreparationJob { force, handle });

        // Give synchronous test doubles (and an instantly failing registry
        // path) a bounded chance to finish without ever sleeping in the
        // reconcile loop. Real registry I/O remains on the spawned task.
        for _ in 0..32 {
            let Some(job) = self.image_preparation_jobs.get(&key) else {
                break;
            };
            if job.handle.is_finished() {
                break;
            }
            tokio::task::yield_now().await;
        }
        self.reap_image_preparations(now).await;
        if self.image_authority_dirty {
            self.persist_image_authority()?;
        }
        if self.image_ready(&key) {
            return Ok(ImagePreparationStatus::Ready);
        }
        if let Some(failure) = self.image_preparation_failures.get(&key) {
            return Ok(ImagePreparationStatus::Pending {
                error: Some(failure.error.clone()),
            });
        }
        Ok(ImagePreparationStatus::Pending { error: None })
    }

    /// Load runner-owned host rollout state once per process. The assignment
    /// and containers are inputs owned by other actors; these files are the
    /// runner's own memory across the restart that applies a host flag.
    fn load_host_files(&mut self) {
        if self.host_files_loaded {
            return;
        }
        self.host_files_loaded = true;
        match std::fs::read(self.host_settings_path()) {
            Ok(bytes) => match serde_json::from_slice::<HostSettings>(&bytes) {
                Ok(settings) => self.recorded_host_settings = Some(settings),
                Err(error) => {
                    tracing::warn!(%error, "host settings state unreadable; legacy host migrations are unclassified")
                }
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                // First runner generation carrying this state file (or a fresh
                // install). The current settings are the only possible baseline
                // for instances created before host/app hash labels existed.
                let current = HostSettings::current(&self.config);
                if self.persist_host_settings(&current).is_ok() {
                    self.recorded_host_settings = Some(current);
                }
            }
            Err(error) => tracing::warn!(%error, "host settings state unreadable"),
        }

        match std::fs::read(self.host_rollout_path()) {
            Ok(bytes) => match serde_json::from_slice::<HostRolloutFile>(&bytes) {
                Ok(file) if file.version == 1 => {
                    self.host_halt = Some(HostHalt {
                        target_host_hash: file.target_host_hash,
                        key: (file.tenant_id, file.container_id),
                        deployment_id: file.deployment_id,
                        app_hash: file.app_hash,
                        error: file.error,
                    });
                }
                Ok(_) => tracing::warn!("unsupported host rollout state version ignored"),
                Err(error) => tracing::warn!(%error, "host rollout state unreadable"),
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => tracing::warn!(%error, "host rollout state unreadable"),
        }

        match std::fs::read(self.host_migrations_path()) {
            Ok(bytes) => match serde_json::from_slice::<HostMigrationsFile>(&bytes) {
                Ok(file) if file.version == 1 => {
                    self.recovered_host_migrations = file
                        .migrations
                        .iter()
                        .map(|migration| (migration.key(), migration.clone()))
                        .collect();
                    self.host_migrations_persisted = file.migrations;
                }
                Ok(_) => tracing::warn!("unsupported host migrations state version ignored"),
                Err(error) => tracing::warn!(%error, "host migrations state unreadable"),
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => tracing::warn!(%error, "host migrations state unreadable"),
        }
    }

    fn persist_host_settings(&self, settings: &HostSettings) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(settings).map_err(|error| {
            tracing::warn!(%error, "host settings state encode failed");
            format!("host settings state encode failed: {error}")
        })?;
        of_securefs::atomic_write(&self.host_settings_path(), &bytes, 0o600).map_err(|error| {
            tracing::warn!(%error, "host settings state write failed");
            format!("host settings state write failed: {error}")
        })
    }

    fn persist_host_halt(&self, halt: &HostHalt) -> Result<(), String> {
        let file = HostRolloutFile {
            version: 1,
            target_host_hash: halt.target_host_hash.clone(),
            tenant_id: halt.key.0.clone(),
            container_id: halt.key.1.clone(),
            deployment_id: halt.deployment_id.clone(),
            app_hash: halt.app_hash.clone(),
            error: halt.error.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&file).map_err(|error| {
            tracing::warn!(%error, "host rollout state encode failed");
            format!("host rollout state encode failed: {error}")
        })?;
        of_securefs::atomic_write(&self.host_rollout_path(), &bytes, 0o600).map_err(|error| {
            tracing::warn!(%error, "host rollout state write failed");
            format!("host rollout state write failed: {error}")
        })
    }

    fn sync_host_migrations_file(&mut self) {
        let migrations = self
            .containers
            .iter()
            .filter_map(|(key, state)| {
                state
                    .host_migration
                    .as_ref()
                    .map(|migration| HostMigrationRecord::new(key, migration))
            })
            .collect::<Vec<_>>();
        if migrations == self.host_migrations_persisted {
            return;
        }
        let persisted = if migrations.is_empty() {
            match std::fs::remove_file(self.host_migrations_path()) {
                Ok(()) => true,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
                Err(error) => {
                    tracing::warn!(%error, "host migrations state removal failed");
                    false
                }
            }
        } else {
            let file = HostMigrationsFile {
                version: 1,
                migrations: migrations.clone(),
            };
            match serde_json::to_vec_pretty(&file) {
                Ok(bytes) => {
                    match of_securefs::atomic_write(&self.host_migrations_path(), &bytes, 0o600) {
                        Ok(()) => true,
                        Err(error) => {
                            tracing::warn!(%error, "host migrations state write failed");
                            false
                        }
                    }
                }
                Err(error) => {
                    tracing::warn!(%error, "host migrations state encode failed");
                    false
                }
            }
        };
        if persisted {
            self.host_migrations_persisted = migrations;
        }
    }

    fn set_host_halt(&mut self, halt: HostHalt) {
        if self.host_halt.as_ref() == Some(&halt) {
            return;
        }
        if self.persist_host_halt(&halt).is_ok() {
            self.host_halt = Some(halt);
        }
    }

    fn clear_host_halt(&mut self) {
        match std::fs::remove_file(self.host_rollout_path()) {
            Ok(()) => self.host_halt = None,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => self.host_halt = None,
            Err(error) => tracing::warn!(%error, "host rollout state removal failed"),
        }
    }

    /// A halt is latched until an operator changes the host setting or the
    /// failed deployment is superseded/removed. In particular, a replacement
    /// that becomes ready after its deadline does not silently resume the
    /// rollout: the readiness deadline has already been violated.
    fn reconcile_host_halt(&mut self) {
        let Some(halt) = self.host_halt.clone() else {
            return;
        };
        let current = host_settings_hash(&self.config.runtime, self.config.enforce_disk_quota);
        let still_present =
            halt.target_host_hash == current && self.containers.contains_key(&halt.key);
        if !still_present {
            self.clear_host_halt();
        }
    }

    /// Keep the pre-label baseline at the settings that created unlabeled
    /// instances. Once every live instance carries split labels (or none are
    /// left), the file can advance to the active host settings.
    fn sync_host_settings_file(&mut self) {
        let current = HostSettings::current(&self.config);
        if self.recorded_host_settings.as_ref() == Some(&current) {
            return;
        }
        let legacy = self
            .containers
            .values()
            .flat_map(|state| state.instances.iter())
            .any(|instance| instance.host_hash.is_none());
        if !legacy && self.persist_host_settings(&current).is_ok() {
            self.recorded_host_settings = Some(current);
        }
    }

    /// A backup holding this container is running (see [`BackupJob::hold`]).
    fn held(&self, key: &Key) -> bool {
        self.backups.values().any(|job| job.hold && &job.key == key)
            || self
                .restores
                .values()
                .any(|job| job.request.phase == "apply" && &job.key == key)
    }

    fn assignment_stopped(&self, key: &Key) -> bool {
        self.assignment.as_ref().is_some_and(|assignment| {
            assignment.tenants.iter().any(|tenant| {
                tenant.tenant_id == key.0
                    && tenant
                        .standalone_containers
                        .iter()
                        .any(|spec| spec.container_id == key.1 && spec.stopped)
            })
        })
    }

    async fn adopt(&mut self, now: Instant) -> std::io::Result<()> {
        let listed = self.docker.list_instances().await?;
        for item in listed {
            let role = item.labels.get(naming::LABEL_ROLE).map(String::as_str);
            if role == Some(crate::policy::BACKUP_HELPER_ROLE)
                || role == Some(crate::policy::RESTORE_HELPER_ROLE)
            {
                if let Err(error) = self.docker.remove(&item.name).await {
                    tracing::warn!(%error, helper = %item.name, role, "removing leftover helper failed");
                    if role == Some(crate::policy::BACKUP_HELPER_ROLE) {
                        self.backup_helper_cleanup.insert(item.name.clone());
                        self.backup_helper_sweep_at = Some(now + Duration::from_secs(5));
                    } else {
                        self.restore_helper_cleanup.insert(item.name.clone());
                        self.restore_helper_sweep_at = Some(now + Duration::from_secs(5));
                    }
                }
                continue;
            }
            let label = |name: &str| item.labels.get(name).cloned();
            let (Some(tenant), Some(container), Some(deployment), Some(spec_hash)) = (
                label(naming::LABEL_TENANT),
                label(naming::LABEL_CONTAINER),
                label(naming::LABEL_DEPLOYMENT),
                label(naming::LABEL_SPEC),
            ) else {
                continue;
            };
            let replica = label(naming::LABEL_REPLICA).and_then(|r| r.parse().ok());
            let lease = self.ipam.lease(&item.name).map(|lease| lease.ip);
            let (Some(replica), Some(ip)) = (replica, lease) else {
                // No lease means the firewall never knew this address:
                // not adoptable.
                tracing::warn!(instance = %item.name, "removing unadoptable instance");
                let _ = self.docker.stop(&item.name, self.config.stop_grace).await;
                let _ = self.docker.remove(&item.name).await;
                continue;
            };
            let key = (tenant, container);
            let adoption_proves_stopped = !item.running && self.assignment_stopped(&key);
            let state = self.containers.entry(key).or_default();
            if adoption_proves_stopped {
                // The adoption list is current positive evidence, and no
                // runner start can have happened since it was taken. Seed the
                // proof here rather than inferring it from a possibly stale
                // backoff state later.
                state.retirements.insert(
                    item.name.clone(),
                    Retirement {
                        confirmed_stopped: true,
                        next_retry: now,
                        backoff_step: 0,
                        error: None,
                    },
                );
            }
            if let Some(generation) = naming::instance_generation(&item.name) {
                state.generation = state.generation.max(generation + 1);
            }
            let ports = label(naming::LABEL_PORTS)
                .map(|value| naming::decode_ports(&value))
                .unwrap_or_default();
            let app_hash = label(naming::LABEL_APP_SPEC);
            let host_hash = label(naming::LABEL_HOST_SPEC);
            let secret_volume = Some(naming::secret_volume_name(&item.name));
            state.instances.push(Instance {
                name: item.name.clone(),
                replica,
                deployment_id: deployment,
                spec_hash,
                ip,
                ports,
                health: None,
                restart_policy: RestartPolicy::Always,
                state: if item.running {
                    InstanceState::Ready
                } else {
                    InstanceState::Backoff
                },
                readiness_confirmed: false,
                restarts: 0,
                backoff_step: 0,
                started_at: now,
                started_unix: None,
                last_exit: None,
                next_restart: (!item.running).then_some(now),
                next_probe: now,
                failures: 0,
                secret_volume,
                app_hash,
                host_hash,
            });
        }
        Ok(())
    }

    async fn ensure_network(&mut self, network_id: &str) -> Result<(), String> {
        let subnet = self.ipam.ensure_network(network_id)?;
        self.docker
            .ensure_network(
                &naming::bridge_name(network_id),
                network_id,
                &subnet.cidr(),
                &subnet.gateway().to_string(),
            )
            .await
            .map_err(|error| error.to_string())
    }

    fn firewall_networks(&self, egress: &BTreeMap<String, Egress>) -> Vec<FirewallNetwork> {
        let leases = self.ipam.leases_by_network();
        self.ipam
            .state()
            .networks
            .iter()
            .map(|(network_id, subnet)| FirewallNetwork {
                bridge: naming::bridge_name(network_id),
                subnet: subnet.cidr(),
                gateway: subnet.gateway(),
                egress: egress.get(network_id).copied().unwrap_or(Egress::None),
                endpoints: leases
                    .get(network_id)
                    .map(|ips| {
                        ips.iter()
                            .map(|ip| (*ip, naming::mac_for_ip(*ip)))
                            .collect()
                    })
                    .unwrap_or_default(),
            })
            .collect()
    }

    async fn sync_firewall(&mut self, egress: &BTreeMap<String, Egress>) -> std::io::Result<()> {
        let networks = self.firewall_networks(egress);
        if self.applied_firewall.as_ref() == Some(&networks) {
            return Ok(());
        }
        self.firewall.apply(&networks).await?;
        self.applied_firewall = Some(networks);
        Ok(())
    }

    fn target_fingerprint(
        &self,
        tenant: &str,
        spec: &StandaloneContainerDesired,
    ) -> Result<TargetFingerprint, String> {
        self.target_fingerprint_with(
            tenant,
            spec,
            &self.config.runtime,
            self.config.enforce_disk_quota,
        )
    }

    fn target_fingerprint_with(
        &self,
        tenant: &str,
        spec: &StandaloneContainerDesired,
        runtime: &str,
        enforce_disk_quota: bool,
    ) -> Result<TargetFingerprint, String> {
        let (env, files) = create::resolve_env(tenant, spec, &self.inputs)?;
        let mut secrets = Sha256::new();
        for entry in &env {
            secrets.update(entry.as_bytes());
            secrets.update([0]);
        }
        for (name, value) in &files {
            secrets.update(name.as_bytes());
            secrets.update([1]);
            secrets.update(value.as_bytes());
            secrets.update([0]);
        }
        // Only fields that end up in the create body: replicas, routes,
        // health check and restart policy are applied by the runner in
        // place and never force a replacement. Public TCP exposures never
        // reach the create body either: they are rendered into the TCP
        // ingress map out of band, so exposing or unexposing a port must
        // not replace the instance.
        let mut body_spec = spec.clone();
        body_spec.replicas = 1;
        body_spec.routes.clear();
        body_spec.health_check = None;
        body_spec.restart_policy = RestartPolicy::Always;
        body_spec.public_tcp.clear();
        let resolved = hex::encode(secrets.finalize());
        let mut hashed = json!({
            "spec": body_spec,
            "resolved": resolved,
            "runtime": runtime,
            "quota": enforce_disk_quota,
            "dns": self.config.dns,
        });
        // Only present with the gateway on, so enabling it replaces
        // instances (new resolver) while existing hashes stay stable.
        if self.gateway.is_some() {
            hashed["gatewayDns"] = json!(true);
        }
        let mut app = hashed.clone();
        if let Some(object) = app.as_object_mut() {
            object.remove("runtime");
            object.remove("quota");
        }
        Ok(TargetFingerprint {
            hash: naming::spec_hash(&hashed),
            app_hash: naming::spec_hash(&app),
            host_hash: host_settings_hash(runtime, enforce_disk_quota),
        })
    }

    async fn supervise(&mut self, key: &Key, now: Instant) {
        let Some(mut state) = self.containers.remove(key) else {
            return;
        };
        let mut kept = Vec::with_capacity(state.instances.len());
        for mut instance in std::mem::take(&mut state.instances) {
            match self.supervise_one(&mut instance, now).await {
                Ok(true) => kept.push(instance),
                Ok(false) => {
                    // Container vanished behind our back: forget it so the
                    // replica is recreated.
                    self.release(&instance).await;
                }
                Err(error) => {
                    tracing::warn!(%error, instance = %instance.name, "supervise failed");
                    kept.push(instance);
                }
            }
        }
        state.instances = kept;
        self.containers.insert(key.clone(), state);
    }

    /// Returns `Ok(false)` when the Docker container no longer exists.
    async fn supervise_one(
        &mut self,
        instance: &mut Instance,
        now: Instant,
    ) -> std::io::Result<bool> {
        let Some(inspected) = self.docker.inspect(&instance.name).await? else {
            return Ok(false);
        };
        if !inspected.running {
            match instance.state {
                InstanceState::Backoff => {
                    if instance.next_restart.is_some_and(|at| now >= at) {
                        match self.docker.start(&instance.name).await {
                            Ok(()) => {
                                instance.restarts += 1;
                                instance.state = InstanceState::Starting;
                                instance.readiness_confirmed = false;
                                instance.started_at = now;
                                instance.started_unix = Some(unix_now());
                                instance.next_probe = now;
                                instance.failures = 0;
                                instance.next_restart = None;
                            }
                            Err(error) => {
                                let retry_in = backoff(instance.backoff_step);
                                tracing::warn!(
                                    %error,
                                    instance = %instance.name,
                                    retry_ms = retry_in.as_millis() as u64,
                                    "restart start failed; backing off"
                                );
                                instance.state = InstanceState::Backoff;
                                instance.next_restart = Some(now + retry_in);
                                instance.backoff_step = instance.backoff_step.saturating_add(1);
                            }
                        }
                    }
                }
                InstanceState::Exited => {}
                _ => {
                    instance.last_exit = Some(inspected.exit_code);
                    // A long healthy run resets the backoff ladder.
                    if now.saturating_duration_since(instance.started_at) >= BACKOFF_CAP {
                        instance.backoff_step = 0;
                    }
                    let restart = match instance.restart_policy {
                        RestartPolicy::Always => true,
                        RestartPolicy::OnFailure => inspected.exit_code != 0,
                    };
                    if restart {
                        instance.state = InstanceState::Backoff;
                        instance.next_restart = Some(now + backoff(instance.backoff_step));
                        instance.backoff_step = instance.backoff_step.saturating_add(1);
                    } else {
                        instance.state = InstanceState::Exited;
                    }
                }
            }
            return Ok(true);
        }

        // Running: readiness / liveness.
        match &instance.health {
            None => {
                if now.saturating_duration_since(instance.started_at)
                    >= self.config.default_start_grace
                {
                    if instance.state == InstanceState::Starting {
                        instance.state = InstanceState::Ready;
                    }
                    if instance.state == InstanceState::Ready {
                        instance.readiness_confirmed = true;
                    }
                }
            }
            Some(check) => {
                if now < instance.next_probe {
                    return Ok(true);
                }
                instance.next_probe =
                    now + Duration::from_secs(u64::from(check.interval_secs.max(1)));
                let Some(port) = instance.ports.get(&check.port_name).copied() else {
                    return Ok(true);
                };
                let ok = self
                    .prober
                    .probe(&Probe {
                        kind: check.kind,
                        ip: instance.ip,
                        port,
                        path: check.path.clone().unwrap_or_else(|| "/".into()),
                        timeout: Duration::from_secs(u64::from(check.timeout_secs.max(1))),
                    })
                    .await;
                if ok {
                    instance.failures = 0;
                    instance.state = InstanceState::Ready;
                    instance.readiness_confirmed = true;
                } else {
                    let in_start_period = instance.state == InstanceState::Starting
                        && now.saturating_duration_since(instance.started_at)
                            < Duration::from_secs(u64::from(check.start_period_secs));
                    if !in_start_period {
                        instance.failures += 1;
                        if instance.failures >= check.retries.max(1) {
                            instance.state = InstanceState::Unhealthy;
                        }
                    }
                }
            }
        }
        Ok(true)
    }

    /// True when replacing `instance` is needed only because the host-level
    /// runtime/quota fingerprint differs. Split labels are the normal proof;
    /// the recorded pre-label host settings are the migration path for
    /// instances created by an older runner.
    fn host_only_replacement(
        &self,
        tenant: &str,
        spec: &StandaloneContainerDesired,
        instance: &Instance,
        target: &TargetFingerprint,
    ) -> bool {
        if instance.deployment_id != spec.deployment_id {
            return false;
        }
        if let (Some(app), Some(host)) =
            (instance.app_hash.as_deref(), instance.host_hash.as_deref())
        {
            return app == target.app_hash && host != target.host_hash;
        }
        let Some(recorded) = &self.recorded_host_settings else {
            return false;
        };
        if recorded.hash() == target.host_hash {
            return false;
        }
        let Ok(previous) = self.target_fingerprint_with(
            tenant,
            spec,
            &recorded.runtime,
            recorded.enforce_disk_quota,
        ) else {
            return false;
        };
        instance.spec_hash == previous.hash
    }

    fn host_migration_need(
        &self,
        key: &Key,
        spec: &StandaloneContainerDesired,
        state: &ContainerState,
        target: &TargetFingerprint,
    ) -> HostMigrationNeed {
        if let Some(migration) = &state.host_migration {
            if migration.deployment_id == spec.deployment_id
                && migration.app_hash == target.app_hash
                && migration.target_host_hash == target.host_hash
            {
                return HostMigrationNeed::Existing;
            }
        }
        let mut host_only = 0usize;
        let mut other = false;
        for instance in state.instances.iter().filter(|instance| {
            !(instance.deployment_id == spec.deployment_id && instance.spec_hash == target.hash)
        }) {
            if self.host_only_replacement(&key.0, spec, instance, target) {
                host_only += 1;
            } else {
                other = true;
                break;
            }
        }
        if host_only > 0 && !other {
            HostMigrationNeed::New
        } else {
            HostMigrationNeed::None
        }
    }

    /// The app's own start grace plus one bounded health-check failure window.
    /// Probing itself is asynchronous, so one extra interval is included.
    fn host_migration_timeout(&self, spec: &StandaloneContainerDesired) -> Duration {
        let seconds = match &spec.health_check {
            None => self.config.default_start_grace.as_secs(),
            Some(check) => {
                u64::from(check.start_period_secs)
                    + u64::from(check.retries.max(1))
                        * (u64::from(check.interval_secs.max(1))
                            + u64::from(check.timeout_secs.max(1)))
                    + u64::from(check.interval_secs.max(1))
            }
        };
        Duration::from_secs(seconds.max(1)).min(HOST_ROLLOUT_TIMEOUT_CAP)
    }

    /// Volume migrations are serialized because their writer is stopped before
    /// the replacement exists. They also consume part of the same global wave
    /// width as stateless migrations. The current container is already removed
    /// from the map by `roll`, so counting the map never counts the migration
    /// being admitted.
    fn host_rollout_capacity_available(&self, has_volumes: bool) -> bool {
        let mut volume_in_flight = 0usize;
        let mut stateless_in_flight = 0usize;
        for state in self.containers.values() {
            let Some(migration) = &state.host_migration else {
                continue;
            };
            if migration.has_volumes {
                volume_in_flight += 1;
            } else {
                stateless_in_flight += 1;
            }
        }
        let total_in_flight = volume_in_flight + stateless_in_flight;
        if has_volumes {
            volume_in_flight == 0 && total_in_flight < self.config.host_rollout_concurrency
        } else {
            total_in_flight < self.config.host_rollout_concurrency
        }
    }

    fn update_host_migration(
        &mut self,
        key: &Key,
        spec: &StandaloneContainerDesired,
        state: &mut ContainerState,
        target: &TargetFingerprint,
        now: Instant,
    ) {
        let Some(migration) = state.host_migration.clone() else {
            return;
        };
        if migration.deployment_id != spec.deployment_id
            || migration.app_hash != target.app_hash
            || migration.target_host_hash != target.host_hash
        {
            state.host_migration = None;
            if self.host_rollout_priority.as_ref() == Some(key) {
                self.host_rollout_priority = None;
            }
            return;
        }
        let ready = state
            .instances
            .iter()
            .filter(|instance| {
                instance.deployment_id == spec.deployment_id
                    && instance.spec_hash == target.hash
                    && instance.state == InstanceState::Ready
                    && instance.readiness_confirmed
            })
            .count() as u32;
        if ready >= spec.replicas {
            state.host_migration = None;
            if self.host_rollout_priority.as_ref() == Some(key) {
                self.host_rollout_priority = None;
            }
            return;
        }
        if now.saturating_duration_since(migration.started_at) < migration.timeout {
            return;
        }
        let timeout_secs = migration.timeout.as_secs();
        let error = match state.error.clone() {
            Some(error) => {
                format!("{error}; host migration did not become ready within {timeout_secs}s")
            }
            None => {
                let states = state
                    .instances
                    .iter()
                    .filter(|instance| {
                        instance.deployment_id == migration.deployment_id
                            && instance.spec_hash == target.hash
                    })
                    .map(|instance| instance.state.as_str())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect::<Vec<_>>()
                    .join(",");
                if states.is_empty() {
                    format!("host migration did not become ready within {timeout_secs}s")
                } else {
                    format!(
                        "host migration did not become ready within {timeout_secs}s (replacement state: {states})"
                    )
                }
            }
        };
        self.set_host_halt(HostHalt {
            target_host_hash: migration.target_host_hash.clone(),
            key: key.clone(),
            deployment_id: migration.deployment_id.clone(),
            app_hash: migration.app_hash.clone(),
            error,
        });
    }

    async fn roll(
        &mut self,
        key: &Key,
        spec: &StandaloneContainerDesired,
        net_egress: Egress,
        egress: &BTreeMap<String, Egress>,
        conflict: Option<&String>,
        now: Instant,
    ) {
        let _ = net_egress;
        let mut state = self.containers.remove(key).unwrap_or_default();
        if spec.stopped {
            // Stopped desired state: converge to zero instances and
            // keep the spec (volumes retained) until it is started
            // again. Unlike disappearance this is not teardown — the
            // state entry stays so status keeps reporting the
            // container. No fingerprint, image pull or secret is
            // needed to stay stopped. A failed stop/remove is not proof
            // of quiescence: keep the instance tracked and retry it with
            // backoff until Docker confirms removal.
            self.proxy
                .retain_container(&key.0, &key.1, &BTreeSet::new());
            self.sweep_retiring_instances(key, &mut state, self.config.stop_grace, now)
                .await;
            let mut kept = Vec::new();
            for instance in std::mem::take(&mut state.instances) {
                let due = state
                    .retirements
                    .get(&instance.name)
                    .is_none_or(|retirement| now >= retirement.next_retry);
                if !due {
                    kept.push(instance);
                    continue;
                }
                match self.retire(&instance).await {
                    RetireOutcome::Gone => {
                        state.retirements.remove(&instance.name);
                    }
                    RetireOutcome::StoppedPendingRemoval => {
                        record_retirement(&mut state.retirements, &instance.name, true, None, now);
                        kept.push(instance);
                    }
                    RetireOutcome::Unknown(error) => {
                        record_retirement(
                            &mut state.retirements,
                            &instance.name,
                            false,
                            Some(error),
                            now,
                        );
                        kept.push(instance);
                    }
                }
            }
            state.instances = kept;
            state.host_migration = None;
            state.error = state
                .instances
                .iter()
                .chain(state.retiring.iter())
                .find_map(|instance| {
                    state
                        .retirements
                        .get(&instance.name)
                        .and_then(|retirement| retirement.error.clone())
                });
            self.containers.insert(key.clone(), state);
            return;
        }
        if let Some(error) = conflict {
            // This tenant declared the same image under different registry
            // authorities. Stop this tenant's affected containers and refuse to
            // start them until the declaration is unambiguous; conflicts are
            // computed per tenant, so no other tenant is affected.
            self.proxy
                .retain_container(&key.0, &key.1, &BTreeSet::new());
            for instance in std::mem::take(&mut state.instances)
                .into_iter()
                .chain(std::mem::take(&mut state.retiring))
            {
                self.retire(&instance).await;
            }
            state.host_migration = None;
            state.error = Some(error.clone());
            self.containers.insert(key.clone(), state);
            return;
        }
        let target = match self.target_fingerprint(&key.0, spec) {
            Ok(target) => target,
            Err(error) => {
                // Keep whatever runs; never start with a missing secret.
                state.error = Some(error);
                self.containers.insert(key.clone(), state);
                return;
            }
        };
        let is_active = |instance: &Instance| {
            instance.deployment_id == spec.deployment_id && instance.spec_hash == target.hash
        };
        // Active instances adopt the current spec's runtime settings. A start
        // after `stopped` cancels retirement for the exact active instance:
        // no replacement was created while it was stopped, so reusing it cannot
        // create a second writer.
        for instance in state.instances.iter_mut().filter(|i| is_active(i)) {
            state.retirements.remove(&instance.name);
            instance.health = spec.health_check.clone();
            instance.restart_policy = spec.restart_policy;
            instance.ports = spec
                .ports
                .iter()
                .map(|port| (port.name.clone(), port.container_port))
                .collect();
        }

        if state.host_migration.is_none() {
            if let Some(record) = self.recovered_host_migrations.remove(key) {
                if record.matches(key, spec, &target) {
                    state.host_migration = Some(record.migration(now));
                }
            }
        }

        let superseded_halt = self.host_halt.as_ref().is_some_and(|halt| {
            halt.key.0 == key.0
                && halt.key.1 == key.1
                && (halt.deployment_id != spec.deployment_id || halt.app_hash != target.app_hash)
        });
        if superseded_halt {
            self.clear_host_halt();
        }

        // A halted migration is runner-owned state and must survive a
        // restart. In-memory migration entries do not; reconstruct only the
        // exact halted deployment/app fingerprint so a user deploy still
        // supersedes and clears the halt through the normal path.
        if state.host_migration.is_none()
            && self.host_halt.as_ref().is_some_and(|halt| {
                halt.key.0 == key.0
                    && halt.key.1 == key.1
                    && halt.target_host_hash == target.host_hash
                    && halt.deployment_id == spec.deployment_id
                    && halt.app_hash == target.app_hash
            })
        {
            state.host_migration = Some(HostMigration {
                deployment_id: spec.deployment_id.clone(),
                app_hash: target.app_hash.clone(),
                target_host_hash: target.host_hash.clone(),
                started_at: now,
                started_unix: unix_now(),
                timeout: self.host_migration_timeout(spec),
                has_volumes: !spec.volumes.is_empty(),
            });
        }

        // Host-level runtime/quota changes are admitted by the rollout
        // limiter. Anything else (a new deployment, image, secret or create
        // shape change) keeps the normal unthrottled deploy behavior.
        let migration_need = self.host_migration_need(key, spec, &state, &target);
        let mut host_migrating = false;
        match migration_need {
            HostMigrationNeed::Existing => host_migrating = true,
            HostMigrationNeed::New => {
                let has_volumes = !spec.volumes.is_empty();
                let halted = self
                    .host_halt
                    .as_ref()
                    .is_some_and(|halt| halt.target_host_hash == target.host_hash);
                if halted || !self.host_rollout_capacity_available(has_volumes) {
                    self.containers.insert(key.clone(), state);
                    return;
                }
                state.host_migration = Some(HostMigration {
                    deployment_id: spec.deployment_id.clone(),
                    app_hash: target.app_hash.clone(),
                    target_host_hash: target.host_hash.clone(),
                    started_at: now,
                    started_unix: unix_now(),
                    timeout: self.host_migration_timeout(spec),
                    has_volumes,
                });
                host_migrating = true;
            }
            HostMigrationNeed::None => {
                // A user deploy or a reversed host setting supersedes an older
                // migration decision. The normal rollout logic below owns it.
                state.host_migration = None;
            }
        }
        let retire_grace = if host_migrating && !spec.volumes.is_empty() {
            self.config.volume_stop_grace
        } else {
            self.config.stop_grace
        };
        self.sweep_retiring_instances(key, &mut state, retire_grace, now)
            .await;

        // Scale down / duplicates: active replicas outside 0..replicas, or a
        // second active instance for the same replica.
        let mut seen = BTreeSet::new();
        let mut retire = Vec::new();
        state.instances.retain(|instance| {
            if is_active(instance)
                && (instance.replica >= spec.replicas || !seen.insert(instance.replica))
            {
                retire.push(instance.clone());
                false
            } else {
                true
            }
        });

        let has_old = state.instances.iter().any(|i| !is_active(i));
        // Volumes: stop-before-start.
        if !spec.volumes.is_empty() && has_old {
            let (old, active): (Vec<_>, Vec<_>) =
                state.instances.drain(..).partition(|i| !is_active(i));
            state.instances = active;
            retire.extend(old);
        }
        for instance in retire {
            if spec.volumes.is_empty() {
                self.retire_from_container(key, &instance, retire_grace)
                    .await;
            } else {
                self.retire_volume_instance(key, &mut state, instance, retire_grace, now)
                    .await;
            }
        }

        // Create missing replicas.
        let missing: Vec<u32> = (0..spec.replicas)
            .filter(|replica| {
                !state
                    .instances
                    .iter()
                    .any(|i| is_active(i) && i.replica == *replica)
            })
            .collect();
        let may_create = state.next_create.is_none_or(|at| now >= at);
        let writer_uncertain =
            !spec.volumes.is_empty() && Self::unconfirmed_retiring_writer(&state);
        if !missing.is_empty() && may_create {
            if writer_uncertain {
                state.error = Some(
                    Self::retiring_error(&state)
                        .unwrap_or_else(|| "waiting for previous volume writer retirement".into()),
                );
            } else {
                match self.prepare_image(&key.0, spec, now).await {
                    Ok(ImagePreparationStatus::Ready) => {
                        let mut failed = None;
                        for replica in missing {
                            match self
                                .start_instance(
                                    key,
                                    spec,
                                    &target,
                                    replica,
                                    state.generation,
                                    egress,
                                    now,
                                )
                                .await
                            {
                                Ok(instance) => {
                                    state.generation += 1;
                                    state.instances.push(instance);
                                }
                                Err(error) => {
                                    state.generation += 1;
                                    failed = Some(error);
                                    break;
                                }
                            }
                        }
                        match failed {
                            Some(error) => {
                                tracing::warn!(%error, container = %key.1, "instance start failed");
                                state.error = Some(error);
                                state.next_create = Some(now + backoff(state.create_failures));
                                state.create_failures = state.create_failures.saturating_add(1);
                            }
                            None => {
                                state.error = None;
                                state.create_failures = 0;
                                state.next_create = None;
                            }
                        }
                    }
                    Ok(ImagePreparationStatus::Pending { error }) => {
                        if error.is_some() {
                            state.error = error;
                        }
                    }
                    Err(error) => {
                        tracing::warn!(%error, container = %key.1, "instance start failed");
                        state.error = Some(error);
                        state.next_create = Some(now + backoff(state.create_failures));
                        state.create_failures = state.create_failures.saturating_add(1);
                    }
                }
            }
        } else if missing.is_empty() {
            state.error = Self::retiring_error(&state);
        }

        // Switch: once every desired replica of the target is ready, the
        // old set leaves the sockets and is stopped.
        let host_migrating = state.host_migration.is_some();
        let ready = state
            .instances
            .iter()
            .filter(|i| {
                is_active(i)
                    && i.state == InstanceState::Ready
                    && (!host_migrating || i.readiness_confirmed)
            })
            .count() as u32;
        if ready >= spec.replicas {
            let (old, active): (Vec<_>, Vec<_>) =
                state.instances.drain(..).partition(|i| !is_active(i));
            state.instances = active;
            // Settle the host migration first: while it is still recorded,
            // `update_proxy` keeps its replacements out of the serving set,
            // and with the old set drained that would leave no backends for
            // as long as the old replicas take to stop.
            self.update_host_migration(key, spec, &mut state, &target, now);
            if !old.is_empty() {
                self.containers.insert(key.clone(), state);
                self.update_proxy(key, spec);
                state = self.containers.remove(key).unwrap_or_default();
                for instance in old {
                    if spec.volumes.is_empty() {
                        self.retire_with_grace(&instance, retire_grace).await;
                    } else {
                        self.retire_volume_instance(key, &mut state, instance, retire_grace, now)
                            .await;
                    }
                }
            }
        }
        self.update_host_migration(key, spec, &mut state, &target, now);
        self.containers.insert(key.clone(), state);
    }

    /// Remove `instance` from the container's sockets, then stop it.
    async fn retire_from_container(
        &mut self,
        key: &Key,
        instance: &Instance,
        grace: Duration,
    ) -> RetireOutcome {
        for port in instance.ports.keys() {
            let port_key = PortKey {
                tenant_id: key.0.clone(),
                container_id: key.1.clone(),
                port_name: port.clone(),
            };
            let remaining: Vec<SocketAddrV4> = self
                .proxy
                .backends(&port_key)
                .into_iter()
                .filter(|addr| *addr.ip() != instance.ip)
                .collect();
            self.proxy.set_backends(&port_key, remaining);
        }
        self.retire_with_grace(instance, grace).await
    }

    fn track_retirement_outcome(
        state: &mut ContainerState,
        instance: Instance,
        outcome: RetireOutcome,
        now: Instant,
    ) {
        match outcome {
            RetireOutcome::Gone => {
                state.retirements.remove(&instance.name);
            }
            RetireOutcome::StoppedPendingRemoval => {
                record_retirement(&mut state.retirements, &instance.name, true, None, now);
                state.retiring.push(instance);
            }
            RetireOutcome::Unknown(error) => {
                record_retirement(
                    &mut state.retirements,
                    &instance.name,
                    false,
                    Some(error),
                    now,
                );
                state.retiring.push(instance);
            }
        }
    }

    async fn retire_volume_instance(
        &mut self,
        key: &Key,
        state: &mut ContainerState,
        instance: Instance,
        grace: Duration,
        now: Instant,
    ) {
        let due = state
            .retirements
            .get(&instance.name)
            .is_none_or(|retirement| now >= retirement.next_retry);
        if !due {
            state.retiring.push(instance);
            return;
        }
        let outcome = self.retire_from_container(key, &instance, grace).await;
        Self::track_retirement_outcome(state, instance, outcome, now);
    }

    async fn sweep_retiring_instances(
        &mut self,
        key: &Key,
        state: &mut ContainerState,
        grace: Duration,
        now: Instant,
    ) {
        for instance in std::mem::take(&mut state.retiring) {
            let due = state
                .retirements
                .get(&instance.name)
                .is_none_or(|retirement| now >= retirement.next_retry);
            if !due {
                state.retiring.push(instance);
                continue;
            }
            self.retire_volume_instance(key, state, instance, grace, now)
                .await;
        }
    }

    fn unconfirmed_retiring_writer(state: &ContainerState) -> bool {
        state.retiring.iter().any(|instance| {
            !state
                .retirements
                .get(&instance.name)
                .is_some_and(|retirement| retirement.confirmed_stopped)
        })
    }

    fn retiring_error(state: &ContainerState) -> Option<String> {
        state.retiring.iter().find_map(|instance| {
            state
                .retirements
                .get(&instance.name)
                .and_then(|retirement| retirement.error.clone())
        })
    }

    async fn retire(&mut self, instance: &Instance) -> RetireOutcome {
        self.retire_with_grace(instance, self.config.stop_grace)
            .await
    }

    async fn retire_with_grace(&mut self, instance: &Instance, grace: Duration) -> RetireOutcome {
        let stop_error = match self.docker.stop(&instance.name, grace).await {
            Ok(()) => None,
            Err(error) => {
                tracing::warn!(%error, instance = %instance.name, "stop failed");
                Some(error.to_string())
            }
        };
        if let Err(error) = self.docker.remove(&instance.name).await {
            tracing::warn!(%error, instance = %instance.name, "remove failed");
            let remove_error = error.to_string();
            return match stop_error {
                Some(stop_error) => RetireOutcome::Unknown(format!(
                    "instance {}: stop failed: {stop_error}; forced remove failed: {remove_error}",
                    instance.name
                )),
                None => RetireOutcome::StoppedPendingRemoval,
            };
        }
        self.release_resources(instance).await;
        RetireOutcome::Gone
    }

    async fn release(&mut self, instance: &Instance) {
        if let Err(error) = self.docker.remove(&instance.name).await {
            tracing::warn!(%error, instance = %instance.name, "remove failed");
            return;
        }
        self.release_resources(instance).await;
    }

    async fn release_resources(&mut self, instance: &Instance) {
        if let Some(volume) = &instance.secret_volume {
            if let Err(error) = self.docker.remove_volume(volume).await {
                tracing::warn!(%error, volume, "secret volume removal failed");
            }
        }
        if let Err(error) = self.ipam.release(&instance.name) {
            tracing::warn!(%error, instance = %instance.name, "lease release failed");
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn start_instance(
        &mut self,
        key: &Key,
        spec: &StandaloneContainerDesired,
        target: &TargetFingerprint,
        replica: u32,
        generation: u64,
        egress: &BTreeMap<String, Egress>,
        now: Instant,
    ) -> Result<Instance, String> {
        let name = naming::instance_name(&key.0, &key.1, &spec.deployment_id, replica, generation);
        let ip = self.ipam.allocate(&name, &spec.network_id)?;
        let dns = self.container_dns(&spec.network_id);
        let built = create::build(
            &InstancePlan {
                tenant_id: &key.0,
                spec,
                instance_name: &name,
                replica,
                ip,
                runtime: &self.config.runtime,
                multi_tenant: self.config.mode == Mode::MultiTenant,
                enforce_disk_quota: self.config.enforce_disk_quota,
                dns: &dns,
                spec_hash: &target.hash,
                app_hash: &target.app_hash,
                host_hash: &target.host_hash,
            },
            &self.inputs,
        );
        let built = match built {
            Ok(built) => built,
            Err(error) => {
                let _ = self.ipam.release(&name);
                return Err(error);
            }
        };
        let result = self.create_and_start(&name, spec, &built, egress).await;
        if let Err(error) = result {
            let _ = self.docker.remove(&name).await;
            if let Some(volume) = &built.secret_volume {
                let _ = self.docker.remove_volume(volume).await;
            }
            let _ = self.ipam.release(&name);
            return Err(error);
        }
        Ok(Instance {
            name,
            replica,
            deployment_id: spec.deployment_id.clone(),
            spec_hash: target.hash.clone(),
            ip,
            ports: spec
                .ports
                .iter()
                .map(|port| (port.name.clone(), port.container_port))
                .collect(),
            health: spec.health_check.clone(),
            restart_policy: spec.restart_policy,
            state: InstanceState::Starting,
            readiness_confirmed: false,
            restarts: 0,
            backoff_step: 0,
            started_at: now,
            started_unix: Some(unix_now()),
            last_exit: None,
            next_restart: None,
            next_probe: now,
            failures: 0,
            secret_volume: built.secret_volume.clone(),
            app_hash: Some(target.app_hash.clone()),
            host_hash: Some(target.host_hash.clone()),
        })
    }

    async fn create_and_start(
        &mut self,
        name: &str,
        spec: &StandaloneContainerDesired,
        built: &create::BuiltCreate,
        egress: &BTreeMap<String, Egress>,
    ) -> Result<(), String> {
        for (volume, labels) in &built.volumes {
            self.docker
                .ensure_volume(volume, labels)
                .await
                .map_err(|error| format!("volume {volume}: {error}"))?;
        }
        if let Some(volume) = &built.secret_volume {
            let mut labels = BTreeMap::new();
            labels.insert(
                naming::LABEL_RUNNER.to_string(),
                naming::RUNNER_VALUE.to_string(),
            );
            labels.insert(
                naming::LABEL_TENANT.to_string(),
                built.expectation.tenant.clone(),
            );
            labels.insert(naming::LABEL_ROLE.to_string(), "secrets".to_string());
            self.docker
                .ensure_volume(volume, &labels)
                .await
                .map_err(|error| format!("secret volume: {error}"))?;
        }
        // The anti-spoof set and bridge rules must know the new address
        // before the instance can send a packet.
        self.sync_firewall(egress)
            .await
            .map_err(|error| format!("firewall apply failed: {error}"))?;
        self.docker
            .create(name, &built.body)
            .await
            .map_err(|error| format!("create failed: {error}"))?;
        if !built.secret_files.is_empty() {
            let user = self
                .docker
                .image_user(&spec.image)
                .await
                .map_err(|error| format!("image inspect failed: {error}"))?;
            let (uid, gid, mode) = secret_owner(&user);
            let files: Vec<TarFile> = built
                .secret_files
                .iter()
                .map(|(file, value)| TarFile {
                    name: file,
                    contents: value.as_bytes(),
                    mode,
                    uid,
                    gid,
                })
                .collect();
            let archive = tar::build(&files)?;
            self.docker
                .put_archive(name, SECRETS_MOUNT, archive)
                .await
                .map_err(|error| format!("secret files: {error}"))?;
        }
        self.docker
            .start(name)
            .await
            .map_err(|error| format!("start failed: {error}"))
    }

    fn update_proxy(&mut self, key: &Key, spec: &StandaloneContainerDesired) {
        if spec.stopped {
            // Retained retirement failures may still be running; while the
            // desired state is stopped they never re-enter a serving socket.
            self.proxy
                .retain_container(&key.0, &key.1, &BTreeSet::new());
            return;
        }
        let Some(state) = self.containers.get(key) else {
            return;
        };
        let target_ready: Vec<&Instance> = state
            .instances
            .iter()
            .filter(|i| i.deployment_id == spec.deployment_id && i.state == InstanceState::Ready)
            .collect();
        // Before the switch the previous deployment keeps serving. A
        // host-settings migration reuses the same deployment id, so identify
        // its replacement by the split labels and keep it out of the serving
        // set until the migration as a whole is ready. Volume apps have no
        // old serving set during their deliberate stop-before-start window.
        let migration = state.host_migration.clone();
        let migration_target = |instance: &Instance| {
            migration.as_ref().is_some_and(|migration| {
                instance.deployment_id == migration.deployment_id
                    && instance.app_hash.as_deref() == Some(migration.app_hash.as_str())
                    && instance.host_hash.as_deref() == Some(migration.target_host_hash.as_str())
            })
        };
        let serving: Vec<&Instance> = if migration.is_some() {
            state
                .instances
                .iter()
                .filter(|i| i.state == InstanceState::Ready && !migration_target(i))
                .collect()
        } else if target_ready.is_empty() {
            state
                .instances
                .iter()
                .filter(|i| i.state == InstanceState::Ready)
                .collect()
        } else {
            target_ready
        };
        let mut keep = BTreeSet::new();
        for port in &spec.ports {
            keep.insert(port.name.clone());
            let port_key = PortKey {
                tenant_id: key.0.clone(),
                container_id: key.1.clone(),
                port_name: port.name.clone(),
            };
            if let Err(error) = self.proxy.ensure(&port_key) {
                tracing::warn!(%error, port = %port.name, "socket setup failed");
                continue;
            }
            let mut backends: Vec<SocketAddrV4> = serving
                .iter()
                .filter_map(|i| i.ports.get(&port.name).map(|p| SocketAddrV4::new(i.ip, *p)))
                .collect();
            backends.sort();
            self.proxy.set_backends(&port_key, backends);
        }
        self.proxy.retain_container(&key.0, &key.1, &keep);
    }

    async fn purge_volumes(
        &mut self,
        assignment: &Assignment,
        desired: &BTreeMap<Key, &StandaloneContainerDesired>,
    ) {
        let current_tombstones: BTreeSet<(String, u64)> = assignment
            .container_deletions
            .iter()
            .filter_map(|deletion| {
                deletion.volume_id.as_ref().map(|volume_id| {
                    (
                        naming::volume_name(&deletion.tenant_id, volume_id),
                        deletion.revision,
                    )
                })
            })
            .collect();
        self.purged_volumes
            .retain(|entry| current_tombstones.contains(entry));
        for deletion in &assignment.container_deletions {
            let Some(volume_id) = &deletion.volume_id else {
                continue;
            };
            let name = naming::volume_name(&deletion.tenant_id, volume_id);
            if self
                .purged_volumes
                .contains(&(name.clone(), deletion.revision))
            {
                continue;
            }
            let in_use = desired.iter().any(|((tenant, _), spec)| {
                tenant == &deletion.tenant_id
                    && spec.volumes.iter().any(|v| &v.volume_id == volume_id)
            });
            if in_use {
                tracing::warn!(volume = %name, "purge skipped: volume still mounted by a desired container");
                continue;
            }
            // A live backup reads the volume even while nothing mounts it
            // yet: a stopped container has no instance, and its archive
            // helper may still be waiting on the image pull. Purging now
            // would make the helper create re-create an empty volume and
            // report an empty archive as a successful backup.
            if self.backups.values().any(|job| {
                job.request.tenant == deletion.tenant_id && &job.request.volume_id == volume_id
            }) {
                tracing::warn!(volume = %name, "purge skipped: volume backup in flight");
                continue;
            }
            if self
                .restores
                .values()
                .any(|job| volume_restore::target_volume_name(&job.request) == name)
            {
                tracing::warn!(volume = %name, "purge skipped: volume restore is in flight");
                continue;
            }
            match self.docker.remove_volume(&name).await {
                Ok(()) => {
                    self.purged_volumes.insert((name, deletion.revision));
                }
                Err(error) => tracing::warn!(%error, volume = %name, "volume purge failed"),
            }
        }
    }

    async fn drop_unused_networks(&mut self, desired: &BTreeMap<Key, &StandaloneContainerDesired>) {
        let wanted: BTreeSet<&str> = desired.values().map(|s| s.network_id.as_str()).collect();
        let leased: BTreeSet<String> = self.ipam.leases_by_network().into_keys().collect();
        let unused: Vec<String> = self
            .ipam
            .state()
            .networks
            .keys()
            .filter(|id| !wanted.contains(id.as_str()) && !leased.contains(*id))
            .cloned()
            .collect();
        for network_id in unused {
            match self
                .docker
                .remove_network(&naming::bridge_name(&network_id))
                .await
            {
                Ok(()) => {
                    if let Err(error) = self.ipam.release_network(&network_id) {
                        tracing::warn!(%error, network = %network_id, "subnet release failed");
                    }
                }
                Err(error) => {
                    tracing::warn!(%error, network = %network_id, "network removal failed")
                }
            }
        }
    }

    fn host_rollout_status(&self) -> Option<HostRolloutStatus> {
        let in_flight = self
            .containers
            .values()
            .filter(|state| state.host_migration.is_some())
            .count() as u32;
        if in_flight == 0 && self.host_halt.is_none() {
            return None;
        }
        Some(HostRolloutStatus {
            state: if self.host_halt.is_some() {
                "halted"
            } else {
                "rolling"
            },
            runtime: self.config.runtime.clone(),
            enforce_disk_quota: self.config.enforce_disk_quota,
            in_flight,
            failing_tenant_id: self.host_halt.as_ref().map(|halt| halt.key.0.clone()),
            failing_container_id: self.host_halt.as_ref().map(|halt| halt.key.1.clone()),
            error: self.host_halt.as_ref().map(|halt| halt.error.clone()),
        })
    }

    fn write_status(&mut self) {
        let status = StatusFile {
            revision: 0,
            assignment_error: self.assignment_error.clone(),
            host_rollout: None,
            containers: vec![],
        };
        if let Err(error) = self.status.write(status) {
            tracing::warn!(%error, "status write failed");
        }
    }

    fn write_status_for(
        &mut self,
        assignment: &Assignment,
        desired: &BTreeMap<Key, &StandaloneContainerDesired>,
        mut exposures: BTreeMap<Key, Vec<PublicTcpExposureStatus>>,
    ) {
        let containers = desired
            .iter()
            .map(|(key, spec)| {
                let state = self.containers.get(key);
                let instances: Vec<InstanceStatus> = state
                    .map(|s| {
                        s.instances
                            .iter()
                            .chain(s.retiring.iter())
                            .map(|i| {
                                let state = match s.retirements.get(&i.name) {
                                    Some(retirement) if retirement.confirmed_stopped => "stopped",
                                    Some(_) => "retiring",
                                    None => i.state.as_str(),
                                };
                                InstanceStatus {
                                    id: i.name.clone(),
                                    deployment_id: i.deployment_id.clone(),
                                    state,
                                    restarts: i.restarts,
                                    started_at: i.started_unix,
                                    last_exit: i.last_exit,
                                }
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let ready = instances
                    .iter()
                    .filter(|i| i.deployment_id == spec.deployment_id && i.state == "ready")
                    .count() as u32;
                let verified_stopped = spec.stopped
                    && state.is_none_or(|s| {
                        s.instances.iter().chain(s.retiring.iter()).all(|i| {
                            s.retirements
                                .get(&i.name)
                                .is_some_and(|retirement| retirement.confirmed_stopped)
                        })
                    });
                ContainerStatus {
                    tenant_id: key.0.clone(),
                    container_id: key.1.clone(),
                    deployment_id: spec.deployment_id.clone(),
                    desired_replicas: spec.replicas,
                    ready_replicas: ready,
                    desired_stopped: spec.stopped,
                    verified_stopped,
                    stopped: verified_stopped,
                    error: state.and_then(|s| s.error.clone()),
                    instances,
                    public_tcp: exposures.remove(key).unwrap_or_default(),
                }
            })
            .collect();
        let status = StatusFile {
            revision: assignment.revision,
            assignment_error: self.assignment_error.clone(),
            host_rollout: self.host_rollout_status(),
            containers,
        };
        if let Err(error) = self.status.write(status) {
            tracing::warn!(%error, "status write failed");
        }
    }

    /// Resolvers for a container on `network_id`: the network's gateway
    /// address while the project gateway runs, else the configured ones.
    fn container_dns(&self, network_id: &str) -> Vec<Ipv4Addr> {
        match (&self.gateway, self.ipam.network_subnet(network_id)) {
            (Some(_), Some(subnet)) => vec![subnet.gateway()],
            _ => self.config.dns.clone(),
        }
    }

    /// The project gateway's view: every network this runner holds, with
    /// the instances on it. Readiness only steers DNS answers; every
    /// instance is a known caller.
    fn gateway_map(
        &self,
        assignment: &Assignment,
        desired: &BTreeMap<Key, &StandaloneContainerDesired>,
    ) -> GatewayMap {
        let mut owners: BTreeMap<&str, (&str, Egress)> = BTreeMap::new();
        for tenant in &assignment.tenants {
            for network in &tenant.networks {
                owners.insert(&network.network_id, (&tenant.tenant_id, network.egress));
            }
        }
        let networks = self
            .ipam
            .state()
            .networks
            .iter()
            .filter_map(|(network_id, subnet)| {
                let (tenant_id, egress) = owners.get(network_id.as_str())?;
                let containers = desired
                    .iter()
                    .filter(|(key, spec)| key.0 == *tenant_id && spec.network_id == *network_id)
                    .map(|(key, spec)| ContainerEntry {
                        name: spec.name.clone(),
                        instances: self
                            .containers
                            .get(key)
                            .map(|state| {
                                state
                                    .instances
                                    .iter()
                                    .filter(|i| subnet.contains(i.ip) && i.ip != subnet.gateway())
                                    .map(|i| InstanceEntry {
                                        ip: i.ip,
                                        ready: i.state == InstanceState::Ready,
                                    })
                                    .collect()
                            })
                            .unwrap_or_default(),
                    })
                    .collect();
                Some(NetworkEntry {
                    tenant_id: tenant_id.to_string(),
                    network_id: network_id.clone(),
                    subnet: subnet.0,
                    gateway: subnet.gateway(),
                    egress: *egress,
                    containers,
                })
            })
            .collect();
        GatewayMap {
            version: MAP_VERSION,
            networks,
        }
    }

    /// Writes `public-tcp.json` (when public TCP is enabled on this cell)
    /// and returns each container's exposure states for the status file.
    fn write_public_tcp_map(
        &mut self,
        assignment: &Assignment,
    ) -> BTreeMap<Key, Vec<PublicTcpExposureStatus>> {
        let (accepted, rejected) = public_tcp_plan(assignment);
        if let Some(writer) = self.public_tcp.as_mut() {
            let entries = accepted
                .iter()
                .map(|e| PublicTcpMapEntry {
                    host_port: e.host_port,
                    tenant_id: e.tenant_id.clone(),
                    container_id: e.container_id.clone(),
                    port_name: e.port_name.clone(),
                    socket: self.proxy.socket_path(&PortKey {
                        tenant_id: e.tenant_id.clone(),
                        container_id: e.container_id.clone(),
                        port_name: e.port_name.clone(),
                    }),
                    allow_cidrs: e.allow_cidrs.clone(),
                })
                .collect();
            let map = PublicTcpMap {
                version: PUBLIC_TCP_VERSION,
                entries,
            };
            if let Err(error) = writer.write(map) {
                tracing::warn!(%error, "public tcp map write failed");
            }
        }
        let ingress = read_ingress_status(self.config.public_tcp_status_file.as_deref());
        exposure_status(self.public_tcp.is_some(), &accepted, &rejected, &ingress)
    }

    fn write_gateway_map(
        &mut self,
        assignment: &Assignment,
        desired: &BTreeMap<Key, &StandaloneContainerDesired>,
    ) {
        if self.gateway.is_none() {
            return;
        }
        let map = self.gateway_map(assignment, desired);
        if let Some(writer) = self.gateway.as_mut() {
            if let Err(error) = writer.write(map) {
                tracing::warn!(%error, "gateway map write failed");
            }
        }
    }

    #[cfg(test)]
    fn instance_states(&self, container: &str) -> Vec<(String, InstanceState)> {
        self.containers
            .iter()
            .filter(|((_, c), _)| c == container)
            .flat_map(|(_, s)| {
                s.instances
                    .iter()
                    .map(|i| (i.deployment_id.clone(), i.state))
            })
            .collect()
    }
}

impl<D: DockerApi + Clone + 'static, F: FirewallApi, P: Prober> Runner<D, F, P> {
    /// Drive volume backups (see [`volume_backup`]): finish completed or
    /// expired jobs (releasing their holds), sweep orphans, then start
    /// pending requests.
    pub async fn tick_backups(&mut self, now: Instant) {
        let dir = volume_backup::dir(&self.config.standalone_dir);
        let ids: Vec<String> = self.backups.keys().cloned().collect();
        for id in ids {
            let (finished, expired) = {
                let job = &self.backups[&id];
                (job.handle.is_finished(), now >= job.deadline)
            };
            if !finished && !expired {
                continue;
            }
            let Some(job) = self.backups.remove(&id) else {
                continue;
            };
            // A job past its deadline is abandoned even when its archive
            // task already finished: the controller stopped waiting at the
            // runner deadline, so a DONE result would only strand a full
            // spool file that nothing uploads.
            let outcome = if expired {
                let handle = job.handle;
                handle.abort();
                let _ = handle.await;
                volume_backup::remove_file_quietly(
                    &dir.join(format!("{id}{}", volume_backup::PARTIAL_SUFFIX)),
                );
                volume_backup::remove_file_quietly(
                    &dir.join(format!("{id}{}", volume_backup::SPOOL_SUFFIX)),
                );
                Err((
                    volume_backup::E_TIMEOUT.into(),
                    "backup exceeded its deadline".into(),
                ))
            } else {
                job.handle.await.unwrap_or_else(|error| {
                    Err((volume_backup::E_IO.into(), format!("backup task: {error}")))
                })
            };
            self.finish_backup(
                &dir,
                &job.key,
                &job.request,
                &job.stopped,
                job.helper.clone(),
                job.started,
                outcome,
                now,
            )
            .await;
        }
        self.sweep_backup_helpers(now).await;
        // Files of an op no job owns any more (an expired op whose archive
        // finished late, a runner that crashed mid-archive) are never read
        // again; bound the spool instead of filling the filesystem.
        let live: BTreeSet<String> = self.backups.keys().cloned().collect();
        let removed = volume_backup::sweep_orphans(&dir, SystemTime::now(), self.orphan_ttl, &live);
        if removed > 0 {
            tracing::info!(removed, "removed orphaned volume backup files");
        }
        for id in volume_backup::pending_requests(&dir) {
            if self.backups.len() >= volume_backup::MAX_JOBS {
                break;
            }
            if self.backups.contains_key(&id) {
                continue;
            }
            self.start_backup(&dir, &id, now).await;
        }
    }

    fn backup_failed(dir: &std::path::Path, op_id: &str, code: &str, message: String) {
        tracing::warn!(op_id, code, %message, "volume backup failed");
        // Without the request the controller has abandoned the op (expiry
        // cleanup); its result would never be read.
        if !dir
            .join(format!("{op_id}{}", volume_backup::REQUEST_SUFFIX))
            .exists()
        {
            tracing::debug!(op_id, "volume backup abandoned by the controller");
            return;
        }
        let result = BackupResult::failed(op_id, code, message);
        if let Err(error) = volume_backup::write_result(dir, &result) {
            tracing::warn!(%error, op_id, "writing volume backup result failed");
        }
    }

    async fn start_backup(&mut self, dir: &std::path::Path, id: &str, now: Instant) {
        let path = dir.join(format!("{id}{}", volume_backup::REQUEST_SUFFIX));
        let request: BackupRequest = match std::fs::read(&path)
            .map_err(|error| error.to_string())
            .and_then(|bytes| serde_json::from_slice(&bytes).map_err(|error| error.to_string()))
        {
            Ok(request) => request,
            Err(error) => {
                return Self::backup_failed(
                    dir,
                    id,
                    volume_backup::E_INVALID,
                    format!("unreadable request: {error}"),
                )
            }
        };
        if request.op_id != id {
            return Self::backup_failed(
                dir,
                id,
                volume_backup::E_INVALID,
                "request opId does not match its file".into(),
            );
        }
        if let Err(error) = request.validate() {
            return Self::backup_failed(dir, id, volume_backup::E_INVALID, error);
        }
        if request.deadline_unix_ms <= volume_backup::unix_ms() {
            return Self::backup_failed(
                dir,
                id,
                volume_backup::E_TIMEOUT,
                "request deadline passed".into(),
            );
        }
        let spec = match volume_backup::check_assignment(self.assignment.as_ref(), &request) {
            Ok(spec) => spec.clone(),
            Err((code, message)) => return Self::backup_failed(dir, id, code, message),
        };
        let deployment_id = spec.deployment_id.clone();
        let key: Key = (request.tenant.clone(), request.container_id.clone());
        if self.backups.values().any(|job| job.key == key) {
            // One backup per container at a time; this one waits.
            return;
        }
        if self
            .restores
            .values()
            .any(|job| job.key == key && job.request.phase == "apply")
        {
            // A backup may look consistency-safe while its container is
            // stopped, but an apply can be copying rollback/stage bytes below
            // it. Never read a volume while its restore swap is in flight.
            return;
        }
        let volume = naming::volume_name(&request.tenant, &request.volume_id);
        match self.docker.volume_labels(&volume).await {
            Ok(labels) => {
                if let Err((code, message)) = volume_backup::check_labels(labels.as_ref(), &request)
                {
                    return Self::backup_failed(dir, id, code, message);
                }
            }
            Err(error) => {
                return Self::backup_failed(
                    dir,
                    id,
                    volume_backup::E_ARCHIVE,
                    format!("volume inspect: {error}"),
                )
            }
        }
        match (self.free_space)(dir) {
            Ok(free) if free >= volume_backup::MIN_FREE_BYTES => {}
            Ok(free) => {
                return Self::backup_failed(
                    dir,
                    id,
                    volume_backup::E_VOLUME_BACKUP_NO_SPACE,
                    format!(
                        "spool filesystem has {free} bytes free, need at least {}",
                        volume_backup::MIN_FREE_BYTES
                    ),
                )
            }
            Err(error) => {
                return Self::backup_failed(
                    dir,
                    id,
                    volume_backup::E_IO,
                    format!("free space check: {error}"),
                )
            }
        }
        let names: Vec<(String, bool)> = self
            .containers
            .get(&key)
            .map(|state| {
                state
                    .instances
                    .iter()
                    .map(|i| (i.name.clone(), i.deployment_id == deployment_id))
                    .collect()
            })
            .unwrap_or_default();
        let existing_source = names
            .iter()
            .find(|(_, active)| *active)
            .or_else(|| names.first())
            .map(|(name, _)| name.clone());
        let mut hold = request.stop_container;
        let mut helper_archive = None;
        let source = match existing_source {
            Some(source) => source,
            None if spec.stopped => {
                hold = true;
                let helper_name = naming::volume_backup_helper_name(
                    &request.tenant,
                    &request.container_id,
                    &request.volume_id,
                    &request.op_id,
                );
                let registry_auth = match spec.image_credential_ref.as_deref() {
                    Some(credential) => {
                        match self
                            .inputs
                            .registry_auth(&request.tenant, credential, &spec.image)
                        {
                            Ok(auth) => Some(auth),
                            Err(error) => {
                                return Self::backup_failed(
                                    dir,
                                    id,
                                    volume_backup::E_ARCHIVE,
                                    format!("registry credential: {error}"),
                                )
                            }
                        }
                    }
                    None => None,
                };
                let create_body =
                    match volume_backup::helper_create_body(&volume_backup::BackupHelperPlan {
                        op_id: &request.op_id,
                        tenant: &request.tenant,
                        container_id: &request.container_id,
                        volume_id: &request.volume_id,
                        mount_path: &request.mount_path,
                        volume_name: &volume,
                        network_id: &spec.network_id,
                        image: &spec.image,
                        runtime: &self.config.runtime,
                        multi_tenant: self.config.mode == Mode::MultiTenant,
                    }) {
                        Ok(body) => body,
                        Err(error) => {
                            return Self::backup_failed(dir, id, volume_backup::E_ARCHIVE, error)
                        }
                    };
                helper_archive = Some(volume_backup::HelperArchive {
                    helper_name: helper_name.clone(),
                    image: spec.image.clone(),
                    registry_auth,
                    create_body,
                    mount_path: request.mount_path.clone(),
                });
                self.backup_helper_sweep_at = Some(now + Duration::from_secs(5));
                helper_name
            }
            None => {
                return Self::backup_failed(
                    dir,
                    id,
                    volume_backup::E_NOT_FOUND,
                    "container has no instance on this cell".into(),
                )
            }
        };
        let started = now;
        let mut stopped = Vec::new();
        if request.stop_container {
            for (name, _) in &names {
                let running = match self.docker.inspect(name).await {
                    Ok(inspected) => inspected.is_some_and(|i| i.running),
                    Err(error) => {
                        let message = format!("inspect before stop: {error}");
                        self.restore_instances(&key, &stopped, now).await;
                        return Self::backup_failed(dir, id, volume_backup::E_STOP, message);
                    }
                };
                if !running {
                    continue;
                }
                // Mark first: a failed stop may still have stopped it.
                stopped.push(name.clone());
                if let Err(error) = self.docker.stop(name, self.config.stop_grace).await {
                    let message = format!("stop: {error}");
                    self.restore_instances(&key, &stopped, now).await;
                    return Self::backup_failed(dir, id, volume_backup::E_STOP, message);
                }
            }
        }
        let recipients = match volume_backup::parse_recipients(&request.recipients) {
            Ok(recipients) => recipients,
            Err(error) => {
                self.restore_instances(&key, &stopped, now).await;
                return Self::backup_failed(dir, id, volume_backup::E_INVALID, error);
            }
        };
        tracing::info!(
            op_id = id,
            tenant = %request.tenant,
            container = %request.container_id,
            volume = %request.volume_id,
            stopped = stopped.len(),
            "volume backup started"
        );
        let helper_name = helper_archive
            .as_ref()
            .map(|helper| helper.helper_name.clone());
        let handle = match helper_archive {
            Some(helper) => tokio::spawn(volume_backup::archive_with_helper(
                self.docker.clone(),
                helper,
                recipients,
                dir.to_path_buf(),
                id.to_string(),
                self.free_space,
            )),
            None => tokio::spawn(volume_backup::archive(
                self.docker.clone(),
                source,
                request.mount_path.clone(),
                recipients,
                dir.to_path_buf(),
                id.to_string(),
                self.free_space,
            )),
        };
        self.backups.insert(
            id.to_string(),
            BackupJob {
                key,
                deadline: volume_backup::hold_until(now, &request),
                request,
                started,
                stopped,
                hold,
                helper: helper_name,
                handle,
            },
        );
    }

    async fn sweep_backup_helpers(&mut self, now: Instant) {
        if self
            .backup_helper_sweep_at
            .is_none_or(|sweep_at| now < sweep_at)
        {
            return;
        }
        // The sweep is armed by a helper backup start or a failed removal.
        // Scanning is rare while everything is clean; failing removals are
        // retried faster but never once per reconcile tick, so a Docker
        // outage does not turn into per-tick list/remove noise.
        self.backup_helper_sweep_at = Some(
            now + if self.backup_helper_cleanup.is_empty() {
                Duration::from_secs(60)
            } else {
                Duration::from_secs(5)
            },
        );
        let mut active: BTreeSet<String> = self
            .backups
            .values()
            .filter_map(|job| job.helper.clone())
            .collect();
        active.extend(self.backup_helper_cleanup.iter().cloned());
        match self.docker.list_instances().await {
            Ok(listed) => {
                for item in listed {
                    if item.labels.get(naming::LABEL_ROLE).map(String::as_str)
                        != Some(crate::policy::BACKUP_HELPER_ROLE)
                        || active.contains(&item.name)
                    {
                        continue;
                    }
                    if let Err(error) = self.docker.remove(&item.name).await {
                        tracing::warn!(%error, helper = %item.name, "removing stale backup helper failed");
                        self.backup_helper_cleanup.insert(item.name.clone());
                    }
                }
            }
            Err(error) => {
                tracing::warn!(%error, "listing backup helpers failed");
                return;
            }
        }
        let retry = std::mem::take(&mut self.backup_helper_cleanup);
        for helper in retry {
            if self
                .backups
                .values()
                .any(|job| job.helper.as_ref() == Some(&helper))
            {
                continue;
            }
            if let Err(error) = self.docker.remove(&helper).await {
                tracing::warn!(%error, helper = %helper, "retrying backup helper removal failed");
                self.backup_helper_cleanup.insert(helper);
            }
        }
    }

    /// Start again exactly the instances a backup stopped.
    async fn restore_instances(&mut self, key: &Key, stopped: &[String], now: Instant) {
        for name in stopped {
            let result = self.docker.start(name).await;
            let Some(instance) = self
                .containers
                .get_mut(key)
                .and_then(|state| state.instances.iter_mut().find(|i| &i.name == name))
            else {
                continue;
            };
            match result {
                Ok(()) => {
                    instance.state = InstanceState::Starting;
                    instance.readiness_confirmed = false;
                    instance.started_at = now;
                    instance.started_unix = Some(unix_now());
                    instance.next_probe = now;
                    instance.failures = 0;
                    instance.next_restart = None;
                }
                Err(error) => {
                    // Supervise retries through the normal backoff.
                    tracing::warn!(%error, instance = %name, "restart after backup failed");
                    instance.state = InstanceState::Backoff;
                    instance.next_restart = Some(now);
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn finish_backup(
        &mut self,
        dir: &std::path::Path,
        key: &Key,
        request: &BackupRequest,
        stopped: &[String],
        helper: Option<String>,
        started: Instant,
        outcome: Result<Archived, (String, String)>,
        now: Instant,
    ) {
        if let Some(helper) = helper {
            if let Err(error) = self.docker.remove(&helper).await {
                tracing::warn!(%error, helper = %helper, "removing backup helper failed");
                self.backup_helper_cleanup.insert(helper);
                self.backup_helper_sweep_at = Some(now + Duration::from_secs(5));
            }
        }
        self.restore_instances(key, stopped, now).await;
        let duration_ms = now.saturating_duration_since(started).as_millis() as u64;
        // The controller removes the request when it stops waiting for the
        // op (terminal ack or expiry). A result written after that is never
        // read, so drop the archive instead of leaving it in the spool.
        if !dir
            .join(format!(
                "{}{}",
                request.op_id,
                volume_backup::REQUEST_SUFFIX
            ))
            .exists()
        {
            match &outcome {
                Ok(archived) => volume_backup::remove_file_quietly(&dir.join(&archived.spool_file)),
                Err(_) => volume_backup::remove_file_quietly(&dir.join(format!(
                    "{}{}",
                    request.op_id,
                    volume_backup::PARTIAL_SUFFIX
                ))),
            }
            tracing::debug!(op_id = %request.op_id, "volume backup abandoned by the controller");
            return;
        }
        let result = match outcome {
            Ok(archived) => BackupResult {
                op_id: request.op_id.clone(),
                status: "DONE".into(),
                spool_file: Some(archived.spool_file),
                bytes: Some(archived.bytes),
                sha256: Some(archived.sha256),
                stopped_container: request.stop_container,
                duration_ms,
                code: None,
                message: None,
            },
            Err((code, message)) => {
                tracing::warn!(op_id = %request.op_id, %code, %message, "volume backup failed");
                BackupResult {
                    stopped_container: request.stop_container,
                    duration_ms,
                    ..BackupResult::failed(&request.op_id, &code, message)
                }
            }
        };
        tracing::info!(op_id = %request.op_id, status = %result.status, "volume backup finished");
        if let Err(error) = volume_backup::write_result(dir, &result) {
            tracing::warn!(%error, op_id = %request.op_id, "writing volume backup result failed");
        }
    }

    /// Drive staged volume restores (see [`volume_restore`]): finish jobs,
    /// sweep orphaned helper containers/files, then start pending requests.
    ///
    /// Apply jobs are never aborted after they start: aborting the Rust task
    /// would not abort the copy already running inside the networkless helper,
    /// while it would skip the rollback path that makes the swap atomic.
    /// Their copy commands carry a bounded helper timeout, so the task
    /// converges to a real success/failure outcome instead.
    pub async fn tick_restores(&mut self, now: Instant) {
        let dir = volume_restore::dir(&self.config.standalone_dir);
        let ids: Vec<String> = self.restores.keys().cloned().collect();
        for id in ids {
            let (finished, prepare_expired) = {
                let job = &self.restores[&id];
                (
                    job.handle.is_finished(),
                    job.request.phase == "prepare" && now >= job.deadline,
                )
            };
            if !finished && !prepare_expired {
                continue;
            }
            let Some(job) = self.restores.remove(&id) else {
                continue;
            };
            let outcome = if prepare_expired {
                // Prepare has not been given target-write authority. Cancelling
                // its Rust-side extraction task is safe; the stage cleanup in
                // finish_restore removes anything it may have created.
                let handle = job.handle;
                handle.abort();
                let _ = handle.await;
                Err((
                    volume_restore::E_TIMEOUT.into(),
                    "restore prepare exceeded its deadline".into(),
                ))
            } else {
                job.handle.await.unwrap_or_else(|error| {
                    Err((
                        volume_restore::E_IO.into(),
                        format!("restore task: {error}"),
                    ))
                })
            };
            self.finish_restore(
                &dir,
                &job.request,
                job.helper.clone(),
                job.started,
                outcome,
                now,
            )
            .await;
        }
        self.sweep_restore_helpers(now).await;
        self.sweep_pre_restore_volumes(now).await;
        let live: BTreeSet<String> = self.restores.keys().cloned().collect();
        let removed =
            volume_restore::sweep_orphans(&dir, SystemTime::now(), self.orphan_ttl, &live);
        if removed > 0 {
            tracing::info!(removed, "removed orphaned volume restore files");
        }
        for id in volume_restore::pending_requests(&dir) {
            if self.restores.len() >= volume_restore::MAX_JOBS {
                break;
            }
            if self.restores.contains_key(&id) {
                continue;
            }
            self.start_restore(&dir, &id, now).await;
        }
    }

    fn restore_failed(
        dir: &std::path::Path,
        op_id: &str,
        code: &str,
        message: String,
        request: Option<&RestoreRequest>,
    ) {
        tracing::warn!(op_id, code, %message, "volume restore failed");
        // Without the request the controller has abandoned the op (expiry
        // cleanup); its result would never be read.
        if !dir
            .join(format!("{op_id}{}", volume_restore::REQUEST_SUFFIX))
            .exists()
        {
            tracing::debug!(op_id, "volume restore abandoned by the controller");
            return;
        }
        // A syntactically valid request still carries the exact identity the
        // controller matches before accepting the failure. Only malformed or
        // op-mismatched input falls back to unknown markers.
        let result = match request {
            Some(request) => RestoreResult::failed(request, code, message),
            None => RestoreResult::failed_parts(op_id, "unknown", "unknown", code, message),
        };
        if let Err(error) = volume_restore::write_result(dir, &result) {
            tracing::warn!(%error, op_id, "writing volume restore result failed");
        }
    }

    /// Remove stage artifacts owned by a failed, expired or abandoned prepare.
    /// Ownership is revalidated from the Docker labels before the volume is
    /// removed; a lookalike volume is left untouched.
    async fn discard_prepare_stage(&mut self, dir: &std::path::Path, request: &RestoreRequest) {
        let stage = volume_restore::stage_id(request);
        let owned = match self.docker.volume_info(&stage).await {
            Ok(Some(info)) => {
                volume_restore::exact_labels(&info.labels, &volume_restore::stage_labels(request))
            }
            Ok(None) => true,
            Err(error) => {
                tracing::warn!(%error, volume = %stage, "inspect failed restore stage failed");
                false
            }
        };
        if owned {
            if let Err(error) = self.docker.remove_volume(&stage).await {
                tracing::warn!(%error, volume = %stage, "removing failed restore stage failed");
            }
            volume_restore::remove_file_quietly(&volume_restore::metadata_path(dir, &stage));
        }
        for suffix in [
            volume_restore::SPOOL_SUFFIX,
            volume_restore::TAR_SUFFIX,
            volume_restore::TAR_PARTIAL_SUFFIX,
        ] {
            volume_restore::remove_file_quietly(&dir.join(format!("{}{suffix}", request.op_id)));
        }
    }

    async fn finish_restore(
        &mut self,
        dir: &std::path::Path,
        request: &RestoreRequest,
        helper: String,
        started: Instant,
        outcome: Result<RestoreSuccess, (String, String)>,
        now: Instant,
    ) {
        if let Err(error) = self.docker.remove(&helper).await {
            tracing::warn!(%error, helper = %helper, "removing restore helper failed");
            self.restore_helper_cleanup.insert(helper);
            self.restore_helper_sweep_at = Some(now + Duration::from_secs(5));
        }
        let duration_ms = now.saturating_duration_since(started).as_millis() as u64;
        if !dir
            .join(format!(
                "{}{}",
                request.op_id,
                volume_restore::REQUEST_SUFFIX
            ))
            .exists()
        {
            if request.phase == "prepare" {
                self.discard_prepare_stage(dir, request).await;
            }
            // A journal in `swap` status is the only pointer to the
            // pre-restore volume holding the original bytes after a mid-swap
            // failure; abandoning the op must not delete that evidence. A
            // `snapshot` journal proves the target was never written, so it
            // is removed as before.
            let swap_started = match volume_restore::read_apply_state(dir, &request.op_id) {
                Ok(Some(state)) => state.status == "swap",
                // An unreadable journal cannot be proven to predate the swap;
                // retain it rather than deleting the recovery pointer.
                Ok(None) => false,
                Err(_) => true,
            };
            if swap_started {
                tracing::warn!(
                    op_id = %request.op_id,
                    "volume restore abandoned mid-swap; apply journal retained for recovery"
                );
            } else {
                volume_restore::remove_file_quietly(&dir.join(format!(
                    "{}{}",
                    request.op_id,
                    volume_restore::APPLY_STATE_SUFFIX
                )));
            }
            tracing::debug!(op_id = %request.op_id, "volume restore abandoned by the controller");
            return;
        }
        if request.phase == "prepare" && outcome.is_err() {
            self.discard_prepare_stage(dir, request).await;
        }
        let result = match outcome {
            Ok(success) => {
                let mut result = RestoreResult::done(request, &success);
                result.duration_ms = duration_ms;
                result
            }
            Err((code, message)) => {
                tracing::warn!(op_id = %request.op_id, %code, %message, "volume restore failed");
                RestoreResult {
                    duration_ms,
                    ..RestoreResult::failed(request, &code, message)
                }
            }
        };
        tracing::info!(op_id = %request.op_id, phase = %request.phase, status = %result.status, "volume restore finished");
        if let Err(error) = volume_restore::write_result(dir, &result) {
            tracing::warn!(%error, op_id = %request.op_id, "writing volume restore result failed");
        }
    }

    /// Delete pre-restore snapshots only after their operator-selected grace
    /// expires, and only when their runner ownership labels are complete. An
    /// attached volume is left alone even when expired: the expiry is cleanup
    /// permission, not proof that whatever mounted the copy is disposable.
    async fn sweep_pre_restore_volumes(&mut self, now: Instant) {
        if self
            .restore_volume_sweep_at
            .is_some_and(|sweep_at| now < sweep_at)
        {
            return;
        }
        self.restore_volume_sweep_at = Some(now + Duration::from_secs(60));
        let names = match self.docker.list_volumes().await {
            Ok(names) => names,
            Err(error) => {
                tracing::warn!(%error, "listing pre-restore volumes failed");
                return;
            }
        };
        let now_ms = volume_restore::unix_ms();
        for name in names {
            if !name.starts_with("ofprerestore-") {
                continue;
            }
            let info = match self.docker.volume_info(&name).await {
                Ok(Some(info)) => info,
                Ok(None) => continue,
                Err(error) => {
                    tracing::warn!(%error, volume = %name, "inspect pre-restore volume failed");
                    continue;
                }
            };
            if !volume_restore::owned_pre_restore_labels(&info.labels) {
                continue;
            }
            let expired = info
                .labels
                .get(volume_restore::LABEL_PRERESTORE_EXPIRES)
                .and_then(|value| volume_restore::pre_restore_expiry_ms(value))
                .is_some_and(|expires| expires <= now_ms);
            if !expired {
                continue;
            }
            match self.docker.volume_containers(&name).await {
                Ok(users) if users.is_empty() => {}
                Ok(users) => {
                    tracing::warn!(volume = %name, users = users.len(), "expired pre-restore volume is still attached");
                    continue;
                }
                Err(error) => {
                    tracing::warn!(%error, volume = %name, "checking pre-restore volume attachments failed");
                    continue;
                }
            }
            if let Err(error) = self.docker.remove_volume(&name).await {
                tracing::warn!(%error, volume = %name, "removing expired pre-restore volume failed");
            } else {
                tracing::info!(volume = %name, "removed expired pre-restore volume");
            }
        }
    }

    async fn sweep_restore_helpers(&mut self, now: Instant) {
        if self
            .restore_helper_sweep_at
            .is_none_or(|sweep_at| now < sweep_at)
        {
            return;
        }
        self.restore_helper_sweep_at = Some(
            now + if self.restore_helper_cleanup.is_empty() {
                Duration::from_secs(60)
            } else {
                Duration::from_secs(5)
            },
        );
        let mut active: BTreeSet<String> = self
            .restores
            .values()
            .map(|job| job.helper.clone())
            .collect();
        active.extend(self.restore_helper_cleanup.iter().cloned());
        match self.docker.list_instances().await {
            Ok(listed) => {
                for item in listed {
                    if item.labels.get(naming::LABEL_ROLE).map(String::as_str)
                        != Some(crate::policy::RESTORE_HELPER_ROLE)
                        || active.contains(&item.name)
                    {
                        continue;
                    }
                    if let Err(error) = self.docker.remove(&item.name).await {
                        tracing::warn!(%error, helper = %item.name, "removing stale restore helper failed");
                        self.restore_helper_cleanup.insert(item.name.clone());
                    }
                }
            }
            Err(error) => {
                tracing::warn!(%error, "listing restore helpers failed");
                return;
            }
        }
        let retry = std::mem::take(&mut self.restore_helper_cleanup);
        for helper in retry {
            if self.restores.values().any(|job| job.helper == helper) {
                continue;
            }
            if let Err(error) = self.docker.remove(&helper).await {
                tracing::warn!(%error, helper = %helper, "retrying restore helper removal failed");
                self.restore_helper_cleanup.insert(helper);
            }
        }
    }

    async fn start_restore(&mut self, dir: &std::path::Path, id: &str, now: Instant) {
        let path = dir.join(format!("{id}{}", volume_restore::REQUEST_SUFFIX));
        let request: RestoreRequest = match std::fs::read(&path)
            .map_err(|error| error.to_string())
            .and_then(|bytes| serde_json::from_slice(&bytes).map_err(|error| error.to_string()))
        {
            Ok(request) => request,
            Err(error) => {
                return Self::restore_failed(
                    dir,
                    id,
                    volume_restore::E_INVALID,
                    format!("unreadable request: {error}"),
                    None,
                );
            }
        };
        if request.op_id != id {
            return Self::restore_failed(
                dir,
                id,
                volume_restore::E_INVALID,
                "request opId does not match its file".into(),
                None,
            );
        }
        if let Err(error) = request.validate() {
            return Self::restore_failed(dir, id, volume_restore::E_INVALID, error, Some(&request));
        }
        if request.deadline_unix_ms <= volume_restore::unix_ms() {
            return Self::restore_failed(
                dir,
                id,
                volume_restore::E_TIMEOUT,
                "request deadline passed".into(),
                Some(&request),
            );
        }
        let is_apply = request.phase == "apply";
        // An idempotent replay of a completed apply must not be refused for a
        // since-restarted container: applied metadata is checked before the
        // stopped gate inside apply, so the gate is relaxed for that replay
        // only. Assignment and volume ownership are still enforced here.
        let applied_replay = is_apply && volume_restore::applied_replay(dir, &request);
        let spec = match volume_restore::check_assignment(
            self.assignment.as_ref(),
            &request,
            is_apply && !applied_replay,
        ) {
            Ok(spec) => spec.clone(),
            Err((code, message)) => {
                return Self::restore_failed(dir, id, code, message, Some(&request));
            }
        };
        let key: Key = (request.tenant.clone(), request.container_id.clone());
        if self.restores.values().any(|job| job.key == key) {
            // One restore operation per container at a time; this one waits.
            return;
        }
        if is_apply && self.backups.values().any(|job| job.key == key) {
            // A backup and a restore swap must never read/write the same
            // volume concurrently. The apply request remains pending.
            return;
        }
        if request.phase == "prepare" && self.config.restore_identity_dir.is_none() {
            return Self::restore_failed(
                dir,
                id,
                volume_restore::E_INVALID,
                "runner has no restore identity directory".into(),
                Some(&request),
            );
        }
        match (self.free_space)(dir) {
            Ok(free) if free >= volume_restore::MIN_FREE_BYTES => {}
            Ok(free) => {
                return Self::restore_failed(
                    dir,
                    id,
                    volume_restore::E_NO_SPACE,
                    format!(
                        "restore filesystem has {free} bytes free, need at least {}",
                        volume_restore::MIN_FREE_BYTES
                    ),
                    Some(&request),
                );
            }
            Err(error) => {
                return Self::restore_failed(
                    dir,
                    id,
                    volume_restore::E_IO,
                    format!("free space check: {error}"),
                    Some(&request),
                );
            }
        }

        tracing::info!(
            op_id = id,
            tenant = %request.tenant,
            container = %request.container_id,
            volume = %request.volume_id,
            phase = %request.phase,
            "volume restore started"
        );
        let mut docker = self.docker.clone();
        let task_dir = dir.to_path_buf();
        let task_request = request.clone();
        let task_spec = spec.clone();
        let free_space = self.free_space;
        let helper_config = volume_restore::HelperConfig {
            runtime: self.config.runtime.clone(),
            multi_tenant: self.config.mode == Mode::MultiTenant,
        };
        let handle = if request.phase == "prepare" {
            let identity_dir = self
                .config
                .restore_identity_dir
                .clone()
                .expect("prepare identity dir checked");
            tokio::spawn(async move {
                volume_restore::prepare(
                    &mut docker,
                    &task_request,
                    &task_spec,
                    &task_dir,
                    &identity_dir,
                    &helper_config,
                    free_space,
                )
                .await
            })
        } else {
            tokio::spawn(async move {
                volume_restore::apply(
                    &mut docker,
                    &task_request,
                    &task_spec,
                    &task_dir,
                    &helper_config,
                    free_space,
                )
                .await
            })
        };
        self.restore_helper_sweep_at = Some(now + Duration::from_secs(5));
        self.restores.insert(
            id.to_string(),
            RestoreJob {
                key,
                deadline: volume_restore::hold_until(now, &request),
                started: now,
                helper: volume_restore::helper_name(&request.op_id),
                request,
                handle,
            },
        );
    }

    /// Drive mediated read-only exec requests. Jobs are independent and
    /// bounded; unlike volume backups they never stop or hold a container.
    pub async fn tick_execs(&mut self, now: Instant) {
        let dir = exec::dir(&self.config.standalone_dir);
        let ids: Vec<String> = self.execs.keys().cloned().collect();
        for id in ids {
            let (finished, expired) = {
                let job = &self.execs[&id];
                (job.handle.is_finished(), now >= job.deadline)
            };
            if !finished && !expired {
                continue;
            }
            let Some(job) = self.execs.remove(&id) else {
                continue;
            };
            let outcome = if finished {
                job.handle
                    .await
                    .unwrap_or_else(|error| Err((exec::E_IO.into(), format!("exec task: {error}"))))
            } else {
                let handle = job.handle;
                handle.abort();
                let _ = handle.await;
                Err((exec::E_TIMEOUT.into(), "exec exceeded its deadline".into()))
            };
            let duration_ms = now.saturating_duration_since(job.started).as_millis() as u64;
            let result = match outcome {
                Ok(output) => {
                    let instance = job
                        .handle_instance
                        .clone()
                        .unwrap_or_else(|| "unknown".into());
                    exec::done_result(&job.request.op_id, &instance, output, duration_ms)
                }
                Err((code, message)) => ExecResult {
                    duration_ms,
                    ..ExecResult::failed(&job.request.op_id, &code, message)
                },
            };
            if let Err(error) = exec::write_result(&dir, &result) {
                tracing::warn!(%error, op_id = %job.request.op_id, "writing exec result failed");
            }
        }
        for id in exec::pending_requests(&dir) {
            if self.execs.len() >= exec::MAX_JOBS {
                break;
            }
            if self.execs.contains_key(&id) {
                continue;
            }
            self.start_exec(&dir, &id, now).await;
        }
    }

    fn exec_failed(dir: &std::path::Path, op_id: &str, code: &str, message: String) {
        tracing::warn!(op_id, code, %message, "container exec failed");
        let result = ExecResult::failed(op_id, code, message);
        if let Err(error) = exec::write_result(dir, &result) {
            tracing::warn!(%error, op_id, "writing exec result failed");
        }
    }

    async fn start_exec(&mut self, dir: &std::path::Path, id: &str, now: Instant) {
        let path = dir.join(format!("{id}{}", exec::REQUEST_SUFFIX));
        let request: ExecRequest = match std::fs::read(&path)
            .map_err(|error| error.to_string())
            .and_then(|bytes| serde_json::from_slice(&bytes).map_err(|error| error.to_string()))
        {
            Ok(request) => request,
            Err(error) => {
                return Self::exec_failed(
                    dir,
                    id,
                    exec::E_INVALID,
                    format!("unreadable request: {error}"),
                );
            }
        };
        if request.op_id != id {
            return Self::exec_failed(
                dir,
                id,
                exec::E_INVALID,
                "request opId does not match its file".into(),
            );
        }
        if let Err(error) = request.validate() {
            return Self::exec_failed(dir, id, exec::E_INVALID, error);
        }
        let now_unix_ms = exec::unix_ms();
        if request.deadline_unix_ms <= now_unix_ms {
            return Self::exec_failed(dir, id, exec::E_TIMEOUT, "request deadline passed".into());
        }
        if let Err((code, message)) = exec::check_assignment(self.assignment.as_ref(), &request) {
            return Self::exec_failed(dir, id, &code, message);
        }
        let key: Key = (request.tenant.clone(), request.container_id.clone());
        let mut candidates: Vec<Instance> = self
            .containers
            .get(&key)
            .map(|state| state.instances.clone())
            .unwrap_or_default();
        candidates.sort_by_key(|instance| (instance.replica, instance.name.clone()));
        let mut target: Option<String> = None;
        for instance in candidates {
            if let Some(replica) = request.replica {
                if instance.replica != replica {
                    continue;
                }
            }
            if matches!(
                instance.state,
                InstanceState::Backoff | InstanceState::Exited
            ) {
                continue;
            }
            match self.docker.inspect(&instance.name).await {
                Ok(Some(inspected)) if inspected.running => {
                    target = Some(instance.name.clone());
                    break;
                }
                Ok(_) => {}
                Err(error) => {
                    return Self::exec_failed(
                        dir,
                        id,
                        exec::E_EXEC,
                        format!("inspect target instance: {error}"),
                    );
                }
            }
        }
        let Some(instance) = target else {
            return Self::exec_failed(
                dir,
                id,
                exec::E_NOT_FOUND,
                "container has no running instance on this cell".into(),
            );
        };
        let budget_ms = request
            .timeout_ms
            .min(request.deadline_unix_ms.saturating_sub(now_unix_ms))
            .max(1);
        tracing::info!(
            op_id = id,
            tenant = %request.tenant,
            container = %request.container_id,
            instance = %instance,
            command = %request.command.kind,
            "container exec started"
        );
        let handle = tokio::spawn(exec::run(
            self.docker.clone(),
            instance.clone(),
            request.command.clone(),
            Duration::from_millis(budget_ms),
        ));
        self.execs.insert(
            id.to_string(),
            ExecJob {
                request,
                deadline: now + Duration::from_millis(budget_ms + 1_000),
                started: now,
                handle,
                handle_instance: Some(instance),
            },
        );
    }
}

/// Owner and mode of secret files from the image's `User`: numeric
/// `uid[:gid]` gets `0400` owned by that user; a named user cannot be
/// resolved without reading the image's passwd, so the file is `0444`
/// root-owned (still only inside the tenant's own sandbox).
pub fn secret_owner(user: &str) -> (u32, u32, u32) {
    let user = user.trim();
    if user.is_empty() {
        return (0, 0, 0o400);
    }
    let (uid, gid) = user.split_once(':').unwrap_or((user, ""));
    match uid.parse::<u32>() {
        Ok(uid) => {
            let gid = gid.parse::<u32>().unwrap_or(uid);
            (uid, gid, 0o400)
        }
        Err(_) => (0, 0, 0o444),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::standalone::docker::mock::{MockDocker, StopProbe};
    use crate::standalone::model::tests::{assignment, container, digest_image};
    use crate::standalone::model::{
        ContainerDeletion, EnvDesired, HealthCheckKind, NetworkDesired, TenantAssignment,
        VolumeMountDesired,
    };
    use std::sync::{Arc, Mutex};

    /// Healthy IPs; the firewall logs into the docker call log so ordering
    /// between "firewall" and "start" is observable.
    #[derive(Clone, Default)]
    struct MockProber(Arc<Mutex<BTreeSet<Ipv4Addr>>>);

    #[async_trait::async_trait]
    impl Prober for MockProber {
        async fn probe(&self, probe: &Probe) -> bool {
            self.0.lock().unwrap().contains(&probe.ip)
        }
    }

    struct MockFirewall(MockDocker);

    #[async_trait::async_trait]
    impl FirewallApi for MockFirewall {
        async fn apply(&mut self, networks: &[FirewallNetwork]) -> std::io::Result<()> {
            crate::firewall::standalone::validate(networks)?;
            let endpoints: usize = networks.iter().map(|n| n.endpoints.len()).sum();
            self.0
                .state()
                .calls
                .push(format!("firewall {} {endpoints}", networks.len()));
            Ok(())
        }
    }

    struct Harness {
        runner: Runner<MockDocker, MockFirewall, MockProber>,
        docker: MockDocker,
        healthy: MockProber,
        _root: of_securefs::ShortRoot,
        now: Instant,
    }

    impl Harness {
        fn new() -> Self {
            Self::with_config(|_| {})
        }

        fn with_config(edit: impl FnOnce(&mut RunnerConfig)) -> Self {
            let root = of_securefs::ShortRoot::new("ofr").unwrap();
            let mut config = crate::standalone::tests::config(Mode::MultiTenant, "runsc");
            config.standalone_dir = root.join("s");
            config.runtime_dir = root.join("r");
            std::fs::create_dir_all(&config.standalone_dir).unwrap();
            edit(&mut config);
            let docker = MockDocker::default();
            let healthy = MockProber::default();
            let runner = Runner::in_memory_ipam(
                config,
                docker.clone(),
                MockFirewall(docker.clone()),
                healthy.clone(),
            );
            Self {
                runner,
                docker,
                healthy,
                _root: root,
                now: Instant::now(),
            }
        }

        /// Restart the runner over the same Docker/mock IPAM state, optionally
        /// changing host-level settings exactly as a process restart would.
        fn restart(&mut self, edit: impl FnOnce(&mut RunnerConfig)) {
            let ipam = self.runner.ipam.state().clone();
            let mut config = self.runner.config.clone();
            edit(&mut config);
            let pool = config.subnet_pool;
            let old = std::mem::replace(
                &mut self.runner,
                Runner::with_ipam(
                    config,
                    self.docker.clone(),
                    MockFirewall(self.docker.clone()),
                    self.healthy.clone(),
                    Ipam::in_memory(pool),
                ),
            );
            drop(old);
            for network in ipam.networks.keys() {
                self.runner.ipam.ensure_network(network).unwrap();
            }
            for (name, lease) in &ipam.instances {
                self.runner.ipam.allocate(name, &lease.network_id).unwrap();
            }
        }

        async fn tick(&mut self, advance: Duration) -> Vec<String> {
            self.now += advance;
            self.runner.converge(self.now).await;
            self.docker.take_calls()
        }

        fn ips(&self) -> Vec<Ipv4Addr> {
            self.runner
                .containers
                .values()
                .flat_map(|s| s.instances.iter().map(|i| i.ip))
                .collect()
        }

        fn mark_all_healthy(&self) {
            let ips = self.ips();
            self.healthy.0.lock().unwrap().extend(ips);
        }

        fn backends(&self, container: &str) -> Vec<SocketAddrV4> {
            self.runner.proxy.backends(&PortKey {
                tenant_id: "t1".into(),
                container_id: container.into(),
                port_name: "http".into(),
            })
        }
    }

    fn count_calls(calls: &[String], prefix: &str) -> usize {
        calls.iter().filter(|call| call.starts_with(prefix)).count()
    }

    fn use_runc(config: &mut RunnerConfig) {
        config.runtime = "runc".into();
        config.mode = Mode::SingleOwner;
    }

    fn use_runsc(config: &mut RunnerConfig) {
        config.runtime = "runsc".into();
        config.mode = Mode::MultiTenant;
    }

    fn named(mut spec: StandaloneContainerDesired, index: usize) -> StandaloneContainerDesired {
        spec.name = format!("api{index}");
        spec
    }

    fn stateless(index: usize) -> StandaloneContainerDesired {
        named(container(&format!("c{index}"), "d1"), index)
    }

    fn with_volume(mut spec: StandaloneContainerDesired) -> StandaloneContainerDesired {
        spec.volumes.push(VolumeMountDesired {
            volume_id: format!("vol_{}", spec.container_id),
            mount_path: "/data".into(),
            read_only: false,
        });
        spec
    }

    fn live_containers(h: &Harness, container_id: &str) -> Vec<String> {
        h.docker
            .state()
            .containers
            .iter()
            .filter(|(_, container)| {
                container.body["Labels"][naming::LABEL_CONTAINER].as_str() == Some(container_id)
            })
            .map(|(name, _)| name.clone())
            .collect()
    }

    fn running_containers(h: &Harness, container_id: &str) -> usize {
        h.docker
            .state()
            .containers
            .values()
            .filter(|container| {
                container.running
                    && container.body["Labels"][naming::LABEL_CONTAINER].as_str()
                        == Some(container_id)
            })
            .count()
    }

    fn runtime_of(h: &Harness, name: &str) -> String {
        h.docker.state().containers[name].body["HostConfig"]["Runtime"]
            .as_str()
            .unwrap_or("")
            .to_string()
    }

    fn status_json(h: &Harness) -> serde_json::Value {
        let path = h.runner.config.standalone_dir.join(STATUS_FILE);
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
    }

    fn with_fast_health(mut spec: StandaloneContainerDesired) -> StandaloneContainerDesired {
        spec.health_check = Some(HealthCheckDesired {
            kind: HealthCheckKind::Tcp,
            port_name: "http".into(),
            path: None,
            interval_secs: 1,
            timeout_secs: 1,
            retries: 1,
            start_period_secs: 0,
        });
        spec
    }

    fn with_health(mut spec: StandaloneContainerDesired) -> StandaloneContainerDesired {
        spec.health_check = Some(HealthCheckDesired {
            kind: HealthCheckKind::Tcp,
            port_name: "http".into(),
            path: None,
            interval_secs: 1,
            timeout_secs: 1,
            retries: 3,
            start_period_secs: 10,
        });
        spec
    }

    fn index_of(calls: &[String], prefix: &str) -> usize {
        calls
            .iter()
            .position(|c| c.starts_with(prefix))
            .unwrap_or_else(|| panic!("no call {prefix} in {calls:?}"))
    }

    fn multi_tenant_assignment(
        revision: u64,
        tenants: Vec<(&str, &str, StandaloneContainerDesired)>,
    ) -> Assignment {
        Assignment {
            revision,
            envelope_digest: "b".repeat(64),
            tenants: tenants
                .into_iter()
                .map(|(tenant_id, network_id, spec)| TenantAssignment {
                    tenant_id: tenant_id.into(),
                    networks: vec![NetworkDesired {
                        network_id: network_id.into(),
                        egress: Egress::Internet,
                    }],
                    standalone_containers: vec![spec],
                })
                .collect(),
            container_deletions: vec![],
        }
    }

    fn container_status(h: &Harness, container_id: &str) -> serde_json::Value {
        status_json(h)["containers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["containerId"] == container_id)
            .unwrap_or_else(|| panic!("no status for {container_id}"))
            .clone()
    }

    fn registry_inputs() -> Inputs {
        Inputs::default()
            .with_registry_credential("t1", "reg1", "ghcr.io", "acme/")
            .with_registry_credential("t2", "reg1", "ghcr.io", "acme/")
    }

    #[tokio::test]
    async fn firewall_applied_before_first_start() {
        let mut h = Harness::new();
        h.runner
            .set_assignment(assignment(vec![container("c1", "d1")]), Inputs::default());
        let calls = h.tick(Duration::ZERO).await;
        let network = index_of(&calls, "network-create");
        let firewall = index_of(&calls, "firewall 1 1");
        let create = index_of(&calls, "create ofc-");
        let start = index_of(&calls, "start ofc-");
        assert!(
            network < firewall && firewall < create && create < start,
            "{calls:?}"
        );
        // No health check: ready after the default grace, then served.
        assert!(h.backends("c1").is_empty());
        h.tick(Duration::from_secs(5)).await;
        assert_eq!(h.backends("c1").len(), 1);
        let socket = h.runner.proxy.socket_path(&PortKey {
            tenant_id: "t1".into(),
            container_id: "c1".into(),
            port_name: "http".into(),
        });
        assert!(socket.exists());
    }

    fn container_error(h: &Harness, container_id: &str) -> String {
        container_status(h, container_id)["error"]
            .as_str()
            .unwrap_or_default()
            .to_string()
    }

    fn image_key(reference: &str) -> String {
        image_authority_key(reference).unwrap()
    }

    fn recorded_authority(h: &Harness) -> ImageAuthorityFile {
        serde_json::from_slice(
            &std::fs::read(h.runner.config.standalone_dir.join(IMAGE_AUTHORITY_FILE)).unwrap(),
        )
        .unwrap()
    }

    fn second_tenant_container(credential: Option<&str>) -> StandaloneContainerDesired {
        let mut spec = container("c2", "d1");
        spec.name = "api2".into();
        spec.network_id = "env_2".into();
        spec.image_credential_ref = credential.map(str::to_string);
        spec
    }

    #[tokio::test]
    async fn same_tenant_mixed_image_credential_authority_fails_closed() {
        let mut h = Harness::new();
        let mut credentialed = container("c1", "d1");
        credentialed.image_credential_ref = Some("reg1".into());
        let mut anonymous = container("c2", "d1");
        anonymous.name = "api2".into();
        h.runner
            .set_assignment(assignment(vec![credentialed, anonymous]), registry_inputs());

        let calls = h.tick(Duration::ZERO).await;
        assert_eq!(count_calls(&calls, "create "), 0, "{calls:?}");
        for container_id in ["c1", "c2"] {
            let error = container_error(&h, container_id);
            assert!(
                error.contains("conflicting registry credential authority"),
                "{container_id}: {error}"
            );
        }
    }

    #[tokio::test]
    async fn another_tenants_declaration_never_stops_a_running_container() {
        let mut h = Harness::new();
        h.docker
            .state()
            .private_images
            .insert(image_key(&digest_image()));
        let mut credentialed = container("c1", "d1");
        credentialed.image_credential_ref = Some("reg1".into());
        h.runner.set_assignment(
            multi_tenant_assignment(1, vec![("t1", "env_1", credentialed.clone())]),
            registry_inputs(),
        );
        let calls = h.tick(Duration::ZERO).await;
        assert_eq!(count_calls(&calls, "create "), 1, "{calls:?}");

        // A second tenant declares the same image without a credential.
        h.runner.set_assignment(
            multi_tenant_assignment(
                2,
                vec![
                    ("t1", "env_1", credentialed),
                    ("t2", "env_2", second_tenant_container(None)),
                ],
            ),
            registry_inputs(),
        );
        let calls = h.tick(Duration::from_secs(1)).await;
        assert_eq!(count_calls(&calls, "stop "), 0, "{calls:?}");
        assert_eq!(count_calls(&calls, "remove "), 0, "{calls:?}");
        assert_eq!(count_calls(&calls, "create "), 0, "{calls:?}");
        assert_eq!(container_error(&h, "c1"), "");
        assert!(
            container_error(&h, "c2").contains("image pull failed"),
            "{}",
            container_error(&h, "c2")
        );
    }

    #[tokio::test]
    async fn anonymous_tenant_cannot_reuse_a_credentialed_local_image() {
        let mut h = Harness::new();
        let image = digest_image();
        h.docker.state().private_images.insert(image_key(&image));
        let mut credentialed = container("c1", "d1");
        credentialed.image_credential_ref = Some("reg1".into());
        h.runner.set_assignment(
            multi_tenant_assignment(1, vec![("t1", "env_1", credentialed)]),
            registry_inputs(),
        );
        let calls = h.tick(Duration::ZERO).await;
        assert_eq!(count_calls(&calls, "create "), 1, "{calls:?}");
        assert!(
            calls
                .iter()
                .any(|call| call == &format!("force-pull {image} auth=true")),
            "{calls:?}"
        );
        assert_eq!(
            recorded_authority(&h).prepared.get(&image_key(&image)),
            Some(&BTreeSet::from([Some("t1/reg1".to_string())]))
        );

        // A restart must not forget which authority proved access.
        h.restart(|_| {});
        h.runner.set_assignment(
            multi_tenant_assignment(2, vec![("t2", "env_2", second_tenant_container(None))]),
            Inputs::default(),
        );
        let calls = h.tick(Duration::ZERO).await;
        assert!(
            calls
                .iter()
                .any(|call| call == &format!("force-pull {image} auth=false")),
            "{calls:?}"
        );
        assert_eq!(count_calls(&calls, "create "), 0, "{calls:?}");
        assert!(
            container_error(&h, "c2").contains("image pull failed"),
            "{}",
            container_error(&h, "c2")
        );
    }

    #[tokio::test]
    async fn image_authority_is_keyed_by_normalized_identity() {
        let mut h = Harness::new();
        let digest = "a".repeat(64);
        let canonical = format!("docker.io/acme/api@sha256:{digest}");
        let shorthand = format!("acme/api@sha256:{digest}");
        let legacy_host = format!("index.docker.io/acme/api@sha256:{digest}");
        h.docker
            .state()
            .private_images
            .insert(image_key(&canonical));
        let inputs =
            || Inputs::default().with_registry_credential("t1", "reg1", "docker.io", "acme/");
        let mut credentialed = container("c1", "d1");
        credentialed.image = canonical.clone();
        credentialed.image_credential_ref = Some("reg1".into());
        h.runner.set_assignment(
            multi_tenant_assignment(1, vec![("t1", "env_1", credentialed.clone())]),
            inputs(),
        );
        let calls = h.tick(Duration::ZERO).await;
        assert_eq!(count_calls(&calls, "create "), 1, "{calls:?}");

        // An alias spelling without the credential is not a recorded authority.
        let mut alias = second_tenant_container(None);
        alias.image = shorthand.clone();
        h.runner.set_assignment(
            multi_tenant_assignment(
                2,
                vec![
                    ("t1", "env_1", credentialed.clone()),
                    ("t2", "env_2", alias),
                ],
            ),
            inputs(),
        );
        let calls = h.tick(Duration::from_secs(1)).await;
        assert!(
            calls
                .iter()
                .any(|call| call == &format!("force-pull {shorthand} auth=false")),
            "{calls:?}"
        );
        assert_eq!(count_calls(&calls, "create "), 0, "{calls:?}");

        // The same authority under another spelling reuses the recorded proof.
        let mut alias = container("c3", "d1");
        alias.name = "api3".into();
        alias.image = legacy_host.clone();
        alias.image_credential_ref = Some("reg1".into());
        let mut next = multi_tenant_assignment(3, vec![("t1", "env_1", credentialed)]);
        next.tenants[0].standalone_containers.push(alias);
        h.runner.set_assignment(next, inputs());
        let calls = h.tick(Duration::from_secs(60)).await;
        assert_eq!(count_calls(&calls, "force-pull "), 0, "{calls:?}");
        assert_eq!(count_calls(&calls, "create "), 1, "{calls:?}");
    }

    #[tokio::test]
    async fn unrecorded_local_image_is_reverified_by_a_fresh_pull() {
        // Upgrade path: a public image already present locally from an older
        // runner keeps working, after a pull proves anonymous access.
        let mut h = Harness::new();
        let image = digest_image();
        h.docker.state().images.insert(image_key(&image));
        h.runner
            .set_assignment(assignment(vec![container("c1", "d1")]), Inputs::default());

        let calls = h.tick(Duration::ZERO).await;
        assert!(
            calls
                .iter()
                .any(|call| call == &format!("force-pull {image} auth=false")),
            "{calls:?}"
        );
        assert_eq!(count_calls(&calls, "create "), 1, "{calls:?}");
        assert_eq!(
            recorded_authority(&h).prepared.get(&image_key(&image)),
            Some(&BTreeSet::from([None]))
        );
    }

    #[tokio::test]
    async fn unrecorded_private_local_image_fails_closed_for_anonymous_use() {
        let mut h = Harness::new();
        let image = digest_image();
        h.docker.state().images.insert(image_key(&image));
        h.docker.state().private_images.insert(image_key(&image));
        h.runner
            .set_assignment(assignment(vec![container("c1", "d1")]), Inputs::default());

        let calls = h.tick(Duration::ZERO).await;
        assert_eq!(count_calls(&calls, "create "), 0, "{calls:?}");
        assert!(
            container_error(&h, "c1").contains("image pull failed"),
            "{}",
            container_error(&h, "c1")
        );
    }

    #[tokio::test]
    async fn repeated_image_preparation_failures_back_off_exponentially() {
        let mut h = Harness::new();
        let image = digest_image();
        h.docker.state().private_images.insert(image_key(&image));
        h.runner
            .set_assignment(assignment(vec![container("c1", "d1")]), Inputs::default());
        let step = |h: &Harness| {
            h.runner
                .image_preparation_failures
                .values()
                .map(|failure| failure.backoff_step)
                .max()
        };
        let pulls = |calls: &[String]| calls.iter().filter(|c| c.contains("pull ")).count();

        assert_eq!(pulls(&h.tick(Duration::ZERO).await), 1);
        assert_eq!(step(&h), Some(1));
        // backoff(0) = 1s: the first retry fails and doubles the delay.
        assert_eq!(pulls(&h.tick(Duration::from_secs(1)).await), 1);
        assert_eq!(step(&h), Some(2));
        // backoff(1) = 2s: one second later is still inside the window.
        assert_eq!(pulls(&h.tick(Duration::from_secs(1)).await), 0);
        assert_eq!(pulls(&h.tick(Duration::from_secs(1)).await), 1);
        assert_eq!(step(&h), Some(3));
    }

    #[tokio::test]
    async fn unreadable_image_authority_state_blocks_preparation() {
        let mut h = Harness::new();
        std::fs::write(
            h.runner.config.standalone_dir.join(IMAGE_AUTHORITY_FILE),
            b"not json",
        )
        .unwrap();
        h.runner
            .set_assignment(assignment(vec![container("c1", "d1")]), Inputs::default());

        let calls = h.tick(Duration::ZERO).await;
        assert_eq!(count_calls(&calls, "create "), 0, "{calls:?}");
        assert!(
            container_error(&h, "c1").contains("image authority state unreadable"),
            "{}",
            container_error(&h, "c1")
        );
    }

    #[tokio::test]
    async fn same_credential_ref_name_in_two_tenants_is_two_authorities() {
        let mut h = Harness::new();
        let mut first = container("c1", "d1");
        first.image_credential_ref = Some("reg1".into());
        h.runner.set_assignment(
            multi_tenant_assignment(
                1,
                vec![
                    ("t1", "env_1", first),
                    ("t2", "env_2", second_tenant_container(Some("reg1"))),
                ],
            ),
            registry_inputs(),
        );

        let calls = h.tick(Duration::ZERO).await;
        assert_eq!(count_calls(&calls, "create "), 2, "{calls:?}");
        // Each tenant proved access with its own credential; neither proof
        // stands in for the other tenant's same-named credentialRef.
        assert_eq!(
            recorded_authority(&h)
                .prepared
                .get(&image_key(&digest_image())),
            Some(&BTreeSet::from([
                Some("t1/reg1".to_string()),
                Some("t2/reg1".to_string()),
            ]))
        );
    }

    #[tokio::test]
    async fn gateway_map_follows_instances_and_sets_dns() {
        let gateway_dir = tempfile::tempdir().unwrap();
        let dir = gateway_dir.path().to_path_buf();
        let mut h = Harness::with_config(|config| {
            config.dns = vec![Ipv4Addr::new(1, 1, 1, 1)];
            config.gateway_map_dir = Some(dir);
        });
        let mut redis = container("c2", "d1");
        redis.name = "redis".into();
        h.runner.set_assignment(
            assignment(vec![container("c1", "d1"), redis]),
            Inputs::default(),
        );
        h.tick(Duration::ZERO).await;

        let read = || {
            let bytes = std::fs::read(gateway_dir.path().join("map.json")).unwrap();
            GatewayMap::parse(&bytes).unwrap()
        };
        let map = read();
        assert_eq!(map.networks.len(), 1);
        let net = &map.networks[0];
        assert_eq!(
            (net.tenant_id.as_str(), net.network_id.as_str()),
            ("t1", "env_1")
        );
        assert_eq!(net.egress, Egress::Internet);
        let names: Vec<_> = net.containers.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["api", "redis"]);
        assert!(net
            .containers
            .iter()
            .all(|c| c.instances.len() == 1 && !c.instances[0].ready));

        // Containers resolve through their network's gateway, not --dns.
        let bodies: Vec<_> = h
            .docker
            .state()
            .containers
            .values()
            .map(|c| c.body.clone())
            .collect();
        for body in bodies {
            assert_eq!(body["HostConfig"]["Dns"], json!([net.gateway.to_string()]));
        }

        h.tick(Duration::from_secs(5)).await;
        assert!(read().networks[0]
            .containers
            .iter()
            .all(|c| c.instances[0].ready));

        // Removing every container drops the network from the map.
        h.runner
            .set_assignment(assignment(vec![]), Inputs::default());
        h.tick(Duration::ZERO).await;
        assert!(read().networks.is_empty());
    }

    #[tokio::test]
    async fn public_tcp_map_and_status() {
        use crate::standalone::model::{PortDesired, PortProtocol, PublicTcpDesired};
        use crate::standalone::public_tcp::PUBLIC_TCP_MAP_FILE;
        use of_container_gateway::public_tcp::{PublicTcpStatus, PublicTcpStatusEntry};
        let map_dir = tempfile::tempdir().unwrap();
        let status_file = map_dir.path().join("ingress-status.json");
        let (dir, file) = (map_dir.path().to_path_buf(), status_file.clone());
        let mut h = Harness::with_config(|config| {
            config.public_tcp_dir = Some(dir);
            config.public_tcp_status_file = Some(file);
        });
        let mut pg = container("c1", "d1");
        pg.ports.push(PortDesired {
            name: "pg".into(),
            container_port: 5432,
            protocol: PortProtocol::Tcp,
        });
        pg.public_tcp = vec![
            PublicTcpDesired {
                port_name: "pg".into(),
                host_port: 20000,
                allow_cidrs: vec!["0.0.0.0/0".into()],
            },
            PublicTcpDesired {
                port_name: "http".into(),
                host_port: 20001,
                allow_cidrs: vec!["0.0.0.0/0".into()],
            },
        ];
        h.runner
            .set_assignment(assignment(vec![pg]), Inputs::default());
        h.tick(Duration::ZERO).await;

        let bytes = std::fs::read(map_dir.path().join(PUBLIC_TCP_MAP_FILE)).unwrap();
        let map = PublicTcpMap::parse(&bytes).unwrap();
        assert_eq!(map.entries.len(), 1);
        let entry = &map.entries[0];
        assert_eq!((entry.host_port, entry.port_name.as_str()), (20000, "pg"));
        assert!(
            entry.socket.exists(),
            "per-port socket exists for tcp ports"
        );

        let status = |h: &Harness| -> serde_json::Value {
            let path = h.runner.config.standalone_dir.join(STATUS_FILE);
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
        };
        let exposures = status(&h)["containers"][0]["publicTcp"].clone();
        assert_eq!(exposures[0]["portName"], "http");
        assert_eq!(exposures[0]["state"], "skipped");
        assert_eq!(exposures[1]["state"], "pending");

        let ingress = PublicTcpStatus {
            version: PUBLIC_TCP_VERSION,
            entries: vec![PublicTcpStatusEntry {
                host_port: 20000,
                state: "listening".into(),
                error: None,
            }],
        };
        std::fs::write(&status_file, serde_json::to_vec(&ingress).unwrap()).unwrap();
        h.tick(Duration::from_secs(1)).await;
        assert_eq!(
            status(&h)["containers"][0]["publicTcp"][1]["state"],
            "listening"
        );

        h.runner
            .set_assignment(assignment(vec![]), Inputs::default());
        h.tick(Duration::ZERO).await;
        let bytes = std::fs::read(map_dir.path().join(PUBLIC_TCP_MAP_FILE)).unwrap();
        assert!(PublicTcpMap::parse(&bytes).unwrap().entries.is_empty());
    }

    #[tokio::test]
    async fn exposing_public_tcp_never_replaces_the_instance() {
        use crate::standalone::model::{PortDesired, PortProtocol, PublicTcpDesired};
        use crate::standalone::public_tcp::PUBLIC_TCP_MAP_FILE;
        let map_dir = tempfile::tempdir().unwrap();
        let (dir, file) = {
            let status_file = map_dir.path().join("ingress-status.json");
            (map_dir.path().to_path_buf(), status_file)
        };
        let mut h = Harness::with_config(|config| {
            config.public_tcp_dir = Some(dir);
            config.public_tcp_status_file = Some(file);
        });
        // A database-style container with a volume, still in its first boot:
        // the instance never went ready before the exposure arrives.
        let mut pg = with_volume(container("c1", "d1"));
        pg.ports.push(PortDesired {
            name: "pg".into(),
            container_port: 5432,
            protocol: PortProtocol::Tcp,
        });
        h.runner
            .set_assignment(assignment(vec![pg.clone()]), Inputs::default());
        h.tick(Duration::ZERO).await;
        let before = live_containers(&h, "c1");
        assert_eq!(before.len(), 1, "first boot instance is up");
        assert!(
            h.docker.state().stops.is_empty(),
            "nothing stopped during creation"
        );

        // Exposing a port mid-boot only rewrites the ingress map.
        pg.public_tcp = vec![PublicTcpDesired {
            port_name: "pg".into(),
            host_port: 20000,
            allow_cidrs: vec!["0.0.0.0/0".into()],
        }];
        h.runner
            .set_assignment(assignment(vec![pg.clone()]), Inputs::default());
        let calls = h.tick(Duration::ZERO).await;
        assert_eq!(
            live_containers(&h, "c1"),
            before,
            "the first-boot instance is not recreated"
        );
        assert!(
            h.docker.state().stops.is_empty(),
            "no stop call when a port is exposed: {:?}",
            h.docker.state().stops
        );
        assert_eq!(count_calls(&calls, "create ofc-"), 0, "{calls:?}");
        let bytes = std::fs::read(map_dir.path().join(PUBLIC_TCP_MAP_FILE)).unwrap();
        assert_eq!(
            PublicTcpMap::parse(&bytes).unwrap().entries.len(),
            1,
            "the ingress map gained the exposure in place"
        );

        // Changing the allow list and unexposing again stay in place too.
        pg.public_tcp[0].allow_cidrs = vec!["10.0.0.0/8".into()];
        h.runner
            .set_assignment(assignment(vec![pg.clone()]), Inputs::default());
        h.tick(Duration::ZERO).await;
        pg.public_tcp.clear();
        h.runner
            .set_assignment(assignment(vec![pg]), Inputs::default());
        h.tick(Duration::ZERO).await;
        assert_eq!(live_containers(&h, "c1"), before);
        assert!(
            h.docker.state().stops.is_empty(),
            "no stop call across allow-list change and unexpose"
        );
        let bytes = std::fs::read(map_dir.path().join(PUBLIC_TCP_MAP_FILE)).unwrap();
        assert!(PublicTcpMap::parse(&bytes).unwrap().entries.is_empty());
    }

    #[tokio::test]
    async fn stopped_container_retires_instances_and_start_restores_same_deployment() {
        let mut h = Harness::new();
        let mut spec = with_volume(container("c1", "d1"));
        h.runner
            .set_assignment(assignment(vec![spec.clone()]), Inputs::default());
        h.tick(Duration::ZERO).await;
        assert_eq!(live_containers(&h, "c1").len(), 1);
        let volumes_before: Vec<String> = h.docker.state().volumes.keys().cloned().collect();
        assert!(
            !volumes_before.is_empty(),
            "volume container created its volume"
        );

        spec.stopped = true;
        h.runner
            .set_assignment(assignment(vec![spec.clone()]), Inputs::default());
        h.tick(Duration::ZERO).await;
        assert!(
            live_containers(&h, "c1").is_empty(),
            "stopped replicas are retired"
        );
        assert!(h.backends("c1").is_empty(), "no backend while stopped");
        let volumes_after: Vec<String> = h.docker.state().volumes.keys().cloned().collect();
        assert_eq!(volumes_after, volumes_before, "volumes are retained");
        let status = status_json(&h);
        let entry = &status["containers"][0];
        assert_eq!(entry["containerId"], "c1");
        assert_eq!(entry["deploymentId"], "d1");
        assert_eq!(entry["stopped"], true);
        assert_eq!(entry["readyReplicas"], 0);
        assert_eq!(entry["desiredReplicas"], 1);
        assert!(entry["instances"].as_array().unwrap().is_empty());

        // Staying stopped never starts a replacement.
        let calls = h.tick(Duration::from_secs(30)).await;
        assert_eq!(count_calls(&calls, "create ofc-"), 0, "{calls:?}");
        assert!(live_containers(&h, "c1").is_empty());

        // Starting again restores the same deployment.
        spec.stopped = false;
        h.runner
            .set_assignment(assignment(vec![spec]), Inputs::default());
        h.tick(Duration::ZERO).await;
        assert_eq!(live_containers(&h, "c1").len(), 1);
        let status = status_json(&h);
        assert!(status["containers"][0].get("stopped").is_none());
    }

    #[tokio::test]
    async fn stopped_container_force_remove_after_stop_failure_confirms_gone() {
        let mut h = Harness::new();
        let mut spec = with_volume(container("c1", "d1"));
        h.runner
            .set_assignment(assignment(vec![spec.clone()]), Inputs::default());
        h.tick(Duration::ZERO).await;
        assert_eq!(live_containers(&h, "c1").len(), 1);

        h.docker.state().fail_stop = true;
        spec.stopped = true;
        h.runner
            .set_assignment(assignment(vec![spec.clone()]), Inputs::default());
        h.tick(Duration::ZERO).await;

        assert!(
            live_containers(&h, "c1").is_empty(),
            "forced remove succeeded even though stop failed"
        );
        let entry = &status_json(&h)["containers"][0];
        assert_eq!(entry["desiredStopped"], true);
        assert_eq!(entry["verifiedStopped"], true);
        assert_eq!(entry["stopped"], true);
        assert_eq!(entry["readyReplicas"], 0);
        assert!(entry.get("error").is_none(), "{entry}");
        assert!(entry["instances"].as_array().unwrap().is_empty());
    }

    #[tokio::test]
    async fn stopped_container_pending_remove_is_verified_stopped() {
        let mut h = Harness::new();
        let mut spec = with_volume(container("c1", "d1"));
        h.runner
            .set_assignment(assignment(vec![spec.clone()]), Inputs::default());
        h.tick(Duration::ZERO).await;
        assert_eq!(live_containers(&h, "c1").len(), 1);

        h.docker.state().fail_remove = true;
        spec.stopped = true;
        h.runner
            .set_assignment(assignment(vec![spec.clone()]), Inputs::default());
        h.tick(Duration::ZERO).await;

        assert_eq!(live_containers(&h, "c1").len(), 1);
        assert_eq!(running_containers(&h, "c1"), 0);
        let entry = &status_json(&h)["containers"][0];
        assert_eq!(entry["desiredStopped"], true);
        assert_eq!(entry["verifiedStopped"], true);
        assert_eq!(entry["stopped"], true);
        assert_eq!(entry["readyReplicas"], 0);
        assert!(entry.get("error").is_none(), "{entry}");
        assert_eq!(entry["instances"][0]["state"], "stopped");

        h.docker.state().fail_remove = false;
        h.tick(Duration::from_secs(30)).await;
        assert!(
            live_containers(&h, "c1").is_empty(),
            "the pending removal is retried and finishes"
        );
        let entry = &status_json(&h)["containers"][0];
        assert_eq!(entry["verifiedStopped"], true);
        assert!(entry["instances"].as_array().unwrap().is_empty());
    }

    #[tokio::test]
    async fn stopped_container_keeps_retrying_when_stop_and_remove_fail() {
        let mut h = Harness::new();
        let mut spec = with_volume(container("c1", "d1"));
        h.runner
            .set_assignment(assignment(vec![spec.clone()]), Inputs::default());
        h.tick(Duration::ZERO).await;
        assert_eq!(live_containers(&h, "c1").len(), 1);

        h.docker.state().fail_stop = true;
        h.docker.state().fail_remove = true;
        spec.stopped = true;
        h.runner
            .set_assignment(assignment(vec![spec.clone()]), Inputs::default());
        h.tick(Duration::ZERO).await;
        assert_eq!(live_containers(&h, "c1").len(), 1);
        assert_eq!(running_containers(&h, "c1"), 1);

        let entry = &status_json(&h)["containers"][0];
        assert_eq!(entry["desiredStopped"], true);
        assert!(entry.get("verifiedStopped").is_none(), "{entry}");
        assert!(entry.get("stopped").is_none(), "{entry}");
        assert_eq!(entry["readyReplicas"], 0);
        assert_eq!(entry["instances"].as_array().unwrap().len(), 1);
        assert_eq!(entry["instances"][0]["state"], "retiring");
        let error = entry["error"].as_str().unwrap_or_default();
        assert!(error.contains("stop failed"), "{error}");
        assert!(error.contains("remove failed"), "{error}");

        // A same-time reconcile respects the retry backoff; the next tick
        // after it retries the same still-running instance instead of
        // forgetting it.
        let calls = h.tick(Duration::ZERO).await;
        assert_eq!(count_calls(&calls, "stop ofc-"), 0, "{calls:?}");
        let calls = h.tick(Duration::from_secs(30)).await;
        assert_eq!(count_calls(&calls, "stop ofc-"), 1, "{calls:?}");
        assert_eq!(count_calls(&calls, "remove ofc-"), 1, "{calls:?}");
        assert_eq!(running_containers(&h, "c1"), 1);
        assert_eq!(
            status_json(&h)["containers"][0]["instances"]
                .as_array()
                .unwrap()
                .len(),
            1
        );

        // When Docker recovers the same runner converges without a restart.
        h.docker.state().fail_stop = false;
        h.docker.state().fail_remove = false;
        h.tick(Duration::from_secs(30)).await;
        assert!(live_containers(&h, "c1").is_empty());
        let entry = &status_json(&h)["containers"][0];
        assert_eq!(entry["desiredStopped"], true);
        assert_eq!(entry["verifiedStopped"], true);
        assert_eq!(entry["stopped"], true);
        assert!(entry.get("error").is_none(), "{entry}");
        assert!(entry["instances"].as_array().unwrap().is_empty());
    }

    #[tokio::test]
    async fn stopped_container_does_not_treat_stale_backoff_as_stop_proof() {
        let mut h = Harness::new();
        let mut spec = with_volume(container("c1", "d1"));
        h.runner
            .set_assignment(assignment(vec![spec.clone()]), Inputs::default());
        h.tick(Duration::ZERO).await;
        let name = live_containers(&h, "c1")[0].clone();

        // The process exits and supervision puts the instance into backoff.
        h.docker.state().containers.get_mut(&name).unwrap().running = false;
        h.tick(Duration::ZERO).await;
        // Docker then applies the restart but reports an ambiguous error. The
        // in-memory state remains Backoff even though the writer is running.
        h.docker.state().start_errors_after_start = true;
        h.tick(Duration::from_secs(1)).await;
        assert_eq!(running_containers(&h, "c1"), 1);
        let key = ("t1".to_string(), "c1".to_string());
        assert_eq!(
            h.runner.containers[&key].instances[0].state,
            InstanceState::Backoff
        );

        h.docker.state().fail_stop = true;
        h.docker.state().fail_remove = true;
        spec.stopped = true;
        h.runner
            .set_assignment(assignment(vec![spec]), Inputs::default());
        h.tick(Duration::ZERO).await;

        let entry = &status_json(&h)["containers"][0];
        assert!(entry.get("verifiedStopped").is_none(), "{entry}");
        assert!(entry.get("stopped").is_none(), "{entry}");
        assert_eq!(entry["instances"].as_array().unwrap().len(), 1);
        assert_eq!(entry["instances"][0]["state"], "retiring");
        assert!(entry["error"]
            .as_str()
            .unwrap_or_default()
            .contains("stop failed"));
    }

    #[tokio::test]
    async fn start_after_pending_removal_reuses_the_same_instance() {
        let mut h = Harness::new();
        let mut spec = with_volume(container("c1", "d1"));
        h.runner
            .set_assignment(assignment(vec![spec.clone()]), Inputs::default());
        h.tick(Duration::ZERO).await;
        let original = live_containers(&h, "c1");
        assert_eq!(original.len(), 1);

        h.docker.state().fail_remove = true;
        spec.stopped = true;
        h.runner
            .set_assignment(assignment(vec![spec.clone()]), Inputs::default());
        h.tick(Duration::ZERO).await;
        assert_eq!(running_containers(&h, "c1"), 0);

        spec.stopped = false;
        h.runner
            .set_assignment(assignment(vec![spec]), Inputs::default());
        h.tick(Duration::ZERO).await;
        let calls = h.tick(Duration::from_secs(1)).await;
        assert_eq!(count_calls(&calls, "start ofc-"), 1, "{calls:?}");
        assert_eq!(count_calls(&calls, "create ofc-"), 0, "{calls:?}");
        assert_eq!(live_containers(&h, "c1"), original);
        assert_eq!(running_containers(&h, "c1"), 1);
        let key = ("t1".to_string(), "c1".to_string());
        assert!(h.runner.containers[&key].retirements.is_empty());
        let entry = &status_json(&h)["containers"][0];
        assert!(entry.get("desiredStopped").is_none(), "{entry}");
        assert!(entry.get("verifiedStopped").is_none(), "{entry}");
    }

    #[tokio::test]
    async fn stopped_container_restart_readopts_leftover_instance() {
        let mut h = Harness::new();
        let mut spec = with_volume(container("c1", "d1"));
        h.runner
            .set_assignment(assignment(vec![spec.clone()]), Inputs::default());
        h.tick(Duration::ZERO).await;
        let original = live_containers(&h, "c1");
        assert_eq!(original.len(), 1);

        h.docker.state().fail_stop = true;
        h.docker.state().fail_remove = true;
        spec.stopped = true;
        h.runner
            .set_assignment(assignment(vec![spec.clone()]), Inputs::default());
        h.tick(Duration::ZERO).await;
        assert_eq!(running_containers(&h, "c1"), 1);

        h.restart(|_| {});
        h.runner
            .set_assignment(assignment(vec![spec.clone()]), Inputs::default());
        h.tick(Duration::ZERO).await;
        assert_eq!(live_containers(&h, "c1"), original);
        let key = ("t1".to_string(), "c1".to_string());
        assert_eq!(h.runner.containers[&key].instances.len(), 1);
        h.tick(Duration::from_secs(30)).await;
        assert_eq!(
            h.runner.containers[&key].instances.len(),
            1,
            "retries do not duplicate the adopted leftover"
        );

        h.docker.state().fail_stop = false;
        h.docker.state().fail_remove = false;
        h.tick(Duration::from_secs(30)).await;
        assert!(live_containers(&h, "c1").is_empty());
        let entry = &status_json(&h)["containers"][0];
        assert_eq!(entry["verifiedStopped"], true);
        assert!(entry["instances"].as_array().unwrap().is_empty());
    }

    #[tokio::test]
    async fn stopped_container_restart_readopts_stopped_leftover_without_losing_proof() {
        let mut h = Harness::new();
        let mut spec = with_volume(container("c1", "d1"));
        h.runner
            .set_assignment(assignment(vec![spec.clone()]), Inputs::default());
        h.tick(Duration::ZERO).await;
        assert_eq!(live_containers(&h, "c1").len(), 1);

        h.docker.state().fail_remove = true;
        spec.stopped = true;
        h.runner
            .set_assignment(assignment(vec![spec.clone()]), Inputs::default());
        h.tick(Duration::ZERO).await;
        assert_eq!(running_containers(&h, "c1"), 0);
        assert_eq!(status_json(&h)["containers"][0]["verifiedStopped"], true);

        h.restart(|_| {});
        h.docker.state().fail_stop = true;
        h.runner
            .set_assignment(assignment(vec![spec.clone()]), Inputs::default());
        h.tick(Duration::ZERO).await;
        let key = ("t1".to_string(), "c1".to_string());
        assert_eq!(
            h.runner.containers[&key].instances.len(),
            1,
            "the stopped leftover is adopted"
        );
        let entry = &status_json(&h)["containers"][0];
        assert_eq!(entry["verifiedStopped"], true, "{entry}");
        assert_eq!(entry["instances"][0]["state"], "stopped");
        assert!(entry.get("error").is_none(), "{entry}");

        h.docker.state().fail_stop = false;
        h.docker.state().fail_remove = false;
        h.tick(Duration::from_secs(30)).await;
        assert!(live_containers(&h, "c1").is_empty());
    }

    #[tokio::test]
    async fn stopped_container_renders_no_public_tcp_listeners() {
        use crate::standalone::model::{PortDesired, PortProtocol, PublicTcpDesired};
        use crate::standalone::public_tcp::PUBLIC_TCP_MAP_FILE;
        let map_dir = tempfile::tempdir().unwrap();
        let (dir, file) = {
            let status_file = map_dir.path().join("ingress-status.json");
            (map_dir.path().to_path_buf(), status_file)
        };
        let mut h = Harness::with_config(|config| {
            config.public_tcp_dir = Some(dir);
            config.public_tcp_status_file = Some(file);
        });
        let mut pg = container("c1", "d1");
        pg.ports.push(PortDesired {
            name: "pg".into(),
            container_port: 5432,
            protocol: PortProtocol::Tcp,
        });
        pg.public_tcp = vec![PublicTcpDesired {
            port_name: "pg".into(),
            host_port: 20000,
            allow_cidrs: vec!["0.0.0.0/0".into()],
        }];
        pg.stopped = true;
        h.runner
            .set_assignment(assignment(vec![pg]), Inputs::default());
        h.tick(Duration::ZERO).await;

        let bytes = std::fs::read(map_dir.path().join(PUBLIC_TCP_MAP_FILE)).unwrap();
        assert!(
            PublicTcpMap::parse(&bytes).unwrap().entries.is_empty(),
            "stopped containers render no public TCP listeners"
        );
        let status = status_json(&h);
        assert!(status["containers"][0].get("publicTcp").is_none());
        assert!(live_containers(&h, "c1").is_empty());
    }

    #[tokio::test]
    async fn gateway_off_keeps_configured_dns() {
        let mut h = Harness::with_config(|config| config.dns = vec![Ipv4Addr::new(1, 1, 1, 1)]);
        h.runner
            .set_assignment(assignment(vec![container("c1", "d1")]), Inputs::default());
        h.tick(Duration::ZERO).await;
        let body = h
            .docker
            .state()
            .containers
            .values()
            .next()
            .unwrap()
            .body
            .clone();
        assert_eq!(body["HostConfig"]["Dns"], json!(["1.1.1.1"]));
    }

    #[tokio::test]
    async fn new_deployment_starts_before_old_stops() {
        let mut h = Harness::new();
        h.runner.set_assignment(
            assignment(vec![with_health(container("c1", "d1"))]),
            Inputs::default(),
        );
        h.tick(Duration::ZERO).await;
        h.mark_all_healthy();
        h.tick(Duration::from_secs(1)).await;
        let old_backends = h.backends("c1");
        assert_eq!(old_backends.len(), 1);

        h.runner.set_assignment(
            assignment(vec![with_health(container("c1", "d2"))]),
            Inputs::default(),
        );
        let calls = h.tick(Duration::from_secs(1)).await;
        assert!(
            calls.iter().any(|c| c.starts_with("start ofc-")),
            "{calls:?}"
        );
        assert!(
            !calls.iter().any(|c| c.starts_with("stop ")),
            "old must keep running: {calls:?}"
        );
        // Still served by the old instance while the new one is unhealthy.
        assert_eq!(h.backends("c1"), old_backends);
        let calls = h.tick(Duration::from_secs(2)).await;
        assert!(!calls.iter().any(|c| c.starts_with("stop ")), "{calls:?}");

        h.mark_all_healthy();
        let calls = h.tick(Duration::from_secs(1)).await;
        index_of(&calls, "stop ofc-");
        index_of(&calls, "remove ofc-");
        let states = h.runner.instance_states("c1");
        assert_eq!(states, vec![("d2".to_string(), InstanceState::Ready)]);
        let new_backends = h.backends("c1");
        assert_eq!(new_backends.len(), 1);
        assert_ne!(new_backends, old_backends);
        // Old lease released → firewall re-applied with one endpoint.
        assert_eq!(h.runner.ipam.state().instances.len(), 1);
    }

    #[tokio::test]
    async fn volume_containers_stop_before_start() {
        let mut h = Harness::new();
        let mut spec = container("c1", "d1");
        spec.volumes.push(VolumeMountDesired {
            volume_id: "vol_1".into(),
            mount_path: "/data".into(),
            read_only: false,
        });
        h.runner
            .set_assignment(assignment(vec![spec.clone()]), Inputs::default());
        let calls = h.tick(Duration::ZERO).await;
        index_of(&calls, "volume-create ofv-t1-vol_1-");
        spec.deployment_id = "d2".into();
        h.runner
            .set_assignment(assignment(vec![spec]), Inputs::default());
        let calls = h.tick(Duration::from_secs(1)).await;
        let stop = index_of(&calls, "stop ofc-");
        let start = index_of(&calls, "start ofc-");
        assert!(stop < start, "{calls:?}");
        assert!(!calls.iter().any(|c| c.starts_with("volume-remove")));
    }

    #[tokio::test]
    async fn host_runtime_change_rolls_stateless_apps_in_waves() {
        let mut h = Harness::with_config(|config| config.host_rollout_concurrency = 2);
        let specs: Vec<_> = (1..=5).map(stateless).collect();
        h.runner
            .set_assignment(assignment(specs.clone()), Inputs::default());
        h.tick(Duration::ZERO).await;
        h.tick(Duration::from_secs(5)).await;
        let old_hashes: BTreeMap<String, String> = h
            .runner
            .containers
            .iter()
            .map(|((_, container), state)| {
                assert_eq!(state.instances.len(), 1);
                (container.clone(), state.instances[0].spec_hash.clone())
            })
            .collect();

        // The operational shape is a runner restart with a different trust
        // tier/runtime. Adoption must recover the split hash labels.
        h.restart(use_runc);
        h.runner
            .set_assignment(assignment(specs.clone()), Inputs::default());
        let calls = h.tick(Duration::from_secs(1)).await;
        assert_eq!(count_calls(&calls, "create ofc-"), 2, "{calls:?}");
        assert_eq!(count_calls(&calls, "stop ofc-"), 0, "{calls:?}");
        assert_eq!(
            h.runner
                .containers
                .values()
                .filter(|state| state.host_migration.is_some())
                .count(),
            2
        );
        for index in 3..=5 {
            let state = &h.runner.containers[&("t1".into(), format!("c{index}"))];
            assert_eq!(state.instances.len(), 1);
            assert_eq!(
                state.instances[0].spec_hash,
                old_hashes[&format!("c{index}")]
            );
        }

        // First wave ready => their old instances retire and the next wave is
        // admitted in the same reconcile pass.
        let calls = h.tick(Duration::from_secs(5)).await;
        assert_eq!(count_calls(&calls, "stop ofc-"), 2, "{calls:?}");
        assert_eq!(count_calls(&calls, "create ofc-"), 2, "{calls:?}");
        let migrating: Vec<_> = h
            .runner
            .containers
            .iter()
            .filter(|(_, state)| state.host_migration.is_some())
            .map(|((_, container), _)| container.clone())
            .collect();
        assert_eq!(migrating, vec!["c3".to_string(), "c4".to_string()]);
        let c5 = &h.runner.containers[&("t1".into(), "c5".into())];
        assert_eq!(c5.instances.len(), 1);
        assert_eq!(c5.instances[0].spec_hash, old_hashes["c5"]);

        let calls = h.tick(Duration::from_secs(5)).await;
        assert_eq!(count_calls(&calls, "stop ofc-"), 2, "{calls:?}");
        assert_eq!(count_calls(&calls, "create ofc-"), 1, "{calls:?}");
        assert!(h.runner.containers[&("t1".into(), "c5".into())]
            .host_migration
            .is_some());

        let calls = h.tick(Duration::from_secs(5)).await;
        assert_eq!(count_calls(&calls, "stop ofc-"), 1, "{calls:?}");
        assert!(h
            .runner
            .containers
            .values()
            .all(|state| state.host_migration.is_none()));
        for index in 1..=5 {
            let names = live_containers(&h, &format!("c{index}"));
            assert_eq!(names.len(), 1);
            assert_eq!(runtime_of(&h, &names[0]), "runc");
        }
        assert!(status_json(&h).get("hostRollout").is_none());
    }

    #[tokio::test]
    async fn pre_label_instances_use_recorded_host_settings_for_throttling() {
        let mut h = Harness::with_config(|config| config.host_rollout_concurrency = 1);
        let specs: Vec<_> = (1..=2).map(stateless).collect();
        h.runner
            .set_assignment(assignment(specs.clone()), Inputs::default());
        h.tick(Duration::ZERO).await;
        h.tick(Duration::from_secs(5)).await;

        // Simulate containers created before the split hash labels existed.
        // The recorded host-settings file is the migration evidence left by
        // the previous runner generation.
        for container in h.docker.state().containers.values_mut() {
            let labels = container.body["Labels"].as_object_mut().unwrap();
            labels.remove(naming::LABEL_APP_SPEC);
            labels.remove(naming::LABEL_HOST_SPEC);
        }
        h.restart(use_runc);
        h.runner
            .set_assignment(assignment(specs), Inputs::default());
        let calls = h.tick(Duration::from_secs(1)).await;
        assert_eq!(count_calls(&calls, "create ofc-"), 1, "{calls:?}");
        assert_eq!(
            h.runner
                .containers
                .values()
                .filter(|state| state.host_migration.is_some())
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn disk_quota_change_is_a_throttled_host_migration() {
        let mut h = Harness::with_config(|config| config.enforce_disk_quota = false);
        h.runner.set_assignment(
            assignment(vec![with_fast_health(stateless(1))]),
            Inputs::default(),
        );
        h.tick(Duration::ZERO).await;
        h.mark_all_healthy();
        h.tick(Duration::from_secs(1)).await;
        let old = live_containers(&h, "c1")[0].clone();

        h.restart(|config| config.enforce_disk_quota = true);
        h.runner.set_assignment(
            assignment(vec![with_fast_health(stateless(1))]),
            Inputs::default(),
        );
        let calls = h.tick(Duration::from_secs(1)).await;
        assert_eq!(count_calls(&calls, "create ofc-"), 1, "{calls:?}");
        assert_eq!(count_calls(&calls, "stop ofc-"), 0, "{calls:?}");
        assert!(h.docker.state().containers[&old].running);
        assert_eq!(status_json(&h)["hostRollout"]["state"], "rolling");
    }

    #[tokio::test]
    async fn user_image_deploy_is_not_throttled_by_host_rollout() {
        let mut h = Harness::with_config(|config| config.host_rollout_concurrency = 1);
        let specs: Vec<_> = (1..=2).map(stateless).collect();
        h.runner
            .set_assignment(assignment(specs.clone()), Inputs::default());
        h.tick(Duration::ZERO).await;
        h.tick(Duration::from_secs(5)).await;

        h.restart(use_runc);
        h.runner
            .set_assignment(assignment(specs.clone()), Inputs::default());
        let calls = h.tick(Duration::from_secs(1)).await;
        assert_eq!(count_calls(&calls, "create ofc-"), 1, "{calls:?}");
        assert!(h.runner.containers[&("t1".into(), "c1".into())]
            .host_migration
            .is_some());
        assert!(h.runner.containers[&("t1".into(), "c2".into())]
            .host_migration
            .is_none());

        // An image change is a user deploy even when the host migration wave
        // is full: it must neither wait for nor consume a host rollout slot.
        let mut user_specs = specs.clone();
        user_specs[1].image = format!("ghcr.io/acme/api@sha256:{}", "b".repeat(64));
        h.runner
            .set_assignment(assignment(user_specs), Inputs::default());
        let calls = h.tick(Duration::from_secs(1)).await;
        assert_eq!(count_calls(&calls, "create ofc-"), 1, "{calls:?}");
        let c2 = live_containers(&h, "c2")
            .into_iter()
            .map(|name| {
                let state = h.docker.state();
                (name.clone(), state.containers[&name].body.clone())
            })
            .collect::<Vec<_>>();
        assert_eq!(c2.len(), 2, "old c2 plus replacement: {c2:?}");
        assert!(c2.iter().any(|(_, body)| body["Image"].as_str()
            == Some(&format!("ghcr.io/acme/api@sha256:{}", "b".repeat(64)))));
        assert!(h.runner.containers[&("t1".into(), "c2".into())]
            .host_migration
            .is_none());
    }

    #[tokio::test]
    async fn unready_stateless_host_replacement_leaves_old_set_serving() {
        let mut h = Harness::new();
        let specs = vec![with_fast_health(stateless(1))];
        h.runner
            .set_assignment(assignment(specs.clone()), Inputs::default());
        h.tick(Duration::ZERO).await;
        h.mark_all_healthy();
        h.tick(Duration::from_secs(1)).await;
        let old = live_containers(&h, "c1")[0].clone();
        let old_backends = h.backends("c1");
        assert_eq!(old_backends.len(), 1);

        h.restart(use_runc);
        h.runner
            .set_assignment(assignment(specs), Inputs::default());
        h.tick(Duration::from_secs(1)).await;
        assert!(h.docker.state().containers[&old].running);
        assert_eq!(live_containers(&h, "c1").len(), 2);
        assert_eq!(h.backends("c1"), old_backends);

        // Even after the bounded migration window halts the host rollout,
        // the unready replacement has not displaced the old stateless backend.
        for _ in 0..3 {
            h.tick(Duration::from_secs(1)).await;
        }
        assert_eq!(h.backends("c1"), old_backends);
        assert!(h.docker.state().containers[&old].running);
        assert_eq!(status_json(&h)["hostRollout"]["state"], "halted");
    }

    #[tokio::test]
    async fn volume_host_migration_failure_halts_rollout_and_preserves_data_volumes() {
        let mut h =
            Harness::with_config(|config| config.volume_stop_grace = Duration::from_secs(75));
        let mut inputs = Inputs::default();
        let specs: Vec<_> = (1..=2)
            .map(|index| {
                let mut spec = with_fast_health(with_volume(stateless(index)));
                spec.env.push(EnvDesired {
                    name: "DB".into(),
                    value: None,
                    secret_ref: Some(format!("ctrsec:c{index}:DB")),
                    as_file: true,
                });
                inputs = inputs.clone().with_secret(
                    "t1",
                    &format!("ctrsec:c{index}:DB"),
                    &format!("secret-{index}"),
                );
                spec
            })
            .collect();
        h.runner
            .set_assignment(assignment(specs.clone()), inputs.clone());
        let mut all_calls = h.tick(Duration::ZERO).await;
        h.mark_all_healthy();
        all_calls.extend(h.tick(Duration::from_secs(1)).await);
        let old_c1 = live_containers(&h, "c1")[0].clone();
        let old_c2 = live_containers(&h, "c2")[0].clone();
        let old_c1_ip = h.runner.containers[&("t1".into(), "c1".into())].instances[0].ip;

        h.restart(use_runc);
        h.runner
            .set_assignment(assignment(specs.clone()), inputs.clone());
        all_calls.extend(h.tick(Duration::from_secs(1)).await);
        // The first volume migration stopped its old writer with the long
        // grace; the second volume app is untouched because migrations are serial.
        {
            let state = h.docker.state();
            assert_eq!(state.stops.len(), 1);
            assert_eq!(state.stops[0].0, old_c1);
            assert_eq!(state.stops[0].1, Duration::from_secs(75));
            assert!(state.containers[&old_c2].running);
        }
        assert!(live_containers(&h, "c1").iter().all(|name| *name != old_c1));
        // The replacement may reuse the just-released lease. Remove that old
        // lease from the healthy set so the replacement itself never passes.
        h.healthy.0.lock().unwrap().remove(&old_c1_ip);

        // Never probe the replacement healthy. At the bounded start+health
        // deadline the rollout halts without touching the next volume app.
        for _ in 0..3 {
            all_calls.extend(h.tick(Duration::from_secs(1)).await);
        }
        {
            let state = h.docker.state();
            assert_eq!(state.stops.len(), 1, "stops: {:?}", state.stops);
            assert!(state.containers[&old_c2].running);
        }
        let rollout = status_json(&h)["hostRollout"].clone();
        assert_eq!(rollout["state"], "halted");
        assert_eq!(rollout["failingContainerId"], "c1");
        assert_eq!(rollout["inFlight"], 1);
        assert!(rollout["error"]
            .as_str()
            .unwrap_or("")
            .contains("host migration did not become ready"));
        assert!(h.runner.containers[&("t1".into(), "c2".into())]
            .host_migration
            .is_none());

        // A runner restart without an operator revert must not silently
        // resume the rollout: the persisted halt reconstructs the failed
        // migration entry and keeps every not-yet-migrated app untouched.
        h.restart(|_| {});
        h.runner.set_assignment(assignment(specs), inputs);
        all_calls.extend(h.tick(Duration::from_secs(1)).await);
        assert_eq!(status_json(&h)["hostRollout"]["state"], "halted");
        assert_eq!(status_json(&h)["hostRollout"]["inFlight"], 1);
        assert!(h.docker.state().containers[&old_c2].running);
        assert_eq!(h.docker.state().stops.len(), 1);

        // Data volumes are neither removed nor recreated. Secret volumes are
        // per-instance and may churn; that is the only volume removal allowed.
        assert_eq!(
            all_calls
                .iter()
                .filter(|call| call.starts_with("volume-remove ofv-"))
                .count(),
            0,
            "{all_calls:?}"
        );
        assert_eq!(
            all_calls
                .iter()
                .filter(|call| call.starts_with("volume-create ofv-"))
                .count(),
            2,
            "{all_calls:?}"
        );
        assert!(all_calls
            .iter()
            .any(|call| call.starts_with("volume-remove ofs-")));
    }

    #[tokio::test]
    async fn stateless_migration_restart_waits_for_post_restart_readiness() {
        let mut h = Harness::new();
        h.runner.set_assignment(
            assignment(vec![with_fast_health(stateless(1))]),
            Inputs::default(),
        );
        h.tick(Duration::ZERO).await;
        h.mark_all_healthy();
        h.tick(Duration::from_secs(1)).await;
        let old = live_containers(&h, "c1")[0].clone();
        let old_backends = h.backends("c1");

        h.restart(use_runc);
        h.runner.set_assignment(
            assignment(vec![with_fast_health(stateless(1))]),
            Inputs::default(),
        );
        h.tick(Duration::from_secs(1)).await;
        h.mark_all_healthy();
        assert_eq!(live_containers(&h, "c1").len(), 2);

        // Adoption conservatively treats a running replacement as serving but
        // not migration-ready. The old backend remains alone until the first
        // post-restart probe confirms the replacement.
        h.restart(|_| {});
        h.runner.set_assignment(
            assignment(vec![with_fast_health(stateless(1))]),
            Inputs::default(),
        );
        h.tick(Duration::from_secs(1)).await;
        assert!(h.docker.state().containers[&old].running);
        assert_eq!(h.backends("c1"), old_backends);
        assert!(h.runner.containers[&("t1".into(), "c1".into())]
            .host_migration
            .is_some());

        h.tick(Duration::from_secs(1)).await;
        assert!(!h.docker.state().containers.contains_key(&old));
        let live = live_containers(&h, "c1");
        assert_eq!(live.len(), 1);
        assert_eq!(runtime_of(&h, &live[0]), "runc");
        assert_ne!(h.backends("c1"), old_backends);
    }

    #[tokio::test]
    async fn stateless_host_migration_switch_keeps_backends_while_old_set_stops() {
        let mut h = Harness::new();
        let specs = vec![with_fast_health(stateless(1))];
        h.runner
            .set_assignment(assignment(specs.clone()), Inputs::default());
        h.tick(Duration::ZERO).await;
        h.mark_all_healthy();
        h.tick(Duration::from_secs(1)).await;
        let old = live_containers(&h, "c1")[0].clone();

        h.restart(use_runc);
        h.runner
            .set_assignment(assignment(specs), Inputs::default());
        h.tick(Duration::from_secs(1)).await;
        h.mark_all_healthy();
        let probe = h
            .runner
            .proxy
            .backend_count_probe(&PortKey {
                tenant_id: "t1".into(),
                container_id: "c1".into(),
                port_name: "http".into(),
            })
            .expect("c1 socket");
        h.docker.state().stop_probe = StopProbe(Some(Box::new(probe)));
        for _ in 0..2 {
            h.tick(Duration::from_secs(1)).await;
        }

        assert!(!h.docker.state().containers.contains_key(&old));
        let observed: Vec<usize> = h
            .docker
            .state()
            .backends_at_stop
            .iter()
            .filter(|(name, _)| *name == old)
            .map(|(_, count)| *count)
            .collect();
        assert!(!observed.is_empty(), "old replica was never stopped");
        // The ready replacement serves while the old replica drains.
        assert!(observed.iter().all(|count| *count > 0), "{observed:?}");
        assert_eq!(h.backends("c1").len(), 1);
    }

    #[tokio::test]
    async fn recovered_migration_window_excludes_runner_downtime() {
        let mut h = Harness::new();
        let specs = vec![with_fast_health(stateless(1))];
        h.runner
            .set_assignment(assignment(specs.clone()), Inputs::default());
        h.tick(Duration::ZERO).await;
        h.mark_all_healthy();
        h.tick(Duration::from_secs(1)).await;
        let old = live_containers(&h, "c1")[0].clone();

        h.restart(use_runc);
        h.runner
            .set_assignment(assignment(specs.clone()), Inputs::default());
        h.tick(Duration::from_secs(1)).await;
        assert_eq!(status_json(&h)["hostRollout"]["state"], "rolling");

        // The runner then stays down for an hour, far past the migration
        // timeout, before it comes back and adopts the in-flight migration.
        let path = h.runner.host_migrations_path();
        let mut file: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        for migration in file["migrations"].as_array_mut().unwrap() {
            let started = migration["startedUnix"].as_u64().unwrap();
            migration["startedUnix"] = (started - 3600).into();
        }
        std::fs::write(&path, serde_json::to_vec(&file).unwrap()).unwrap();
        h.restart(|_| {});
        h.runner
            .set_assignment(assignment(specs), Inputs::default());
        h.tick(Duration::from_secs(1)).await;

        // The adopted replacement gets a full readiness window instead of a
        // latched halt for time that passed while nothing could probe it.
        assert_eq!(status_json(&h)["hostRollout"]["state"], "rolling");
        assert!(h.docker.state().containers[&old].running);
    }

    #[tokio::test]
    async fn in_flight_volume_migration_survives_runner_restart() {
        let mut h = Harness::new();
        let specs: Vec<_> = (1..=2)
            .map(|index| with_fast_health(with_volume(stateless(index))))
            .collect();
        h.runner
            .set_assignment(assignment(specs.clone()), Inputs::default());
        h.tick(Duration::ZERO).await;
        h.mark_all_healthy();
        h.tick(Duration::from_secs(1)).await;
        let old_c2 = live_containers(&h, "c2")[0].clone();

        h.restart(use_runc);
        h.runner
            .set_assignment(assignment(specs.clone()), Inputs::default());
        h.tick(Duration::from_secs(1)).await;
        assert!(h.runner.containers[&("t1".into(), "c1".into())]
            .host_migration
            .is_some());
        let stops_before_restart = h.docker.state().stops.len();
        assert_eq!(stops_before_restart, 1);

        // Restarting the runner must not lose the serialized volume migration
        // slot. c1's replacement still needs a post-restart health observation,
        // and c2 must remain untouched until that migration completes.
        h.restart(|_| {});
        h.runner
            .set_assignment(assignment(specs), Inputs::default());
        h.tick(Duration::from_secs(1)).await;
        assert!(h.runner.containers[&("t1".into(), "c1".into())]
            .host_migration
            .is_some());
        assert_eq!(h.docker.state().stops.len(), stops_before_restart);
        assert!(h.docker.state().containers[&old_c2].running);
        assert_eq!(status_json(&h)["hostRollout"]["state"], "rolling");
        assert_eq!(status_json(&h)["hostRollout"]["inFlight"], 1);
    }

    #[tokio::test]
    async fn reverting_host_setting_after_halt_restores_failed_volume_app() {
        let mut h = Harness::with_config(|config| {
            config.volume_stop_grace = Duration::from_secs(75);
        });
        let specs: Vec<_> = (1..=2)
            .map(|index| with_fast_health(with_volume(stateless(index))))
            .collect();
        h.runner
            .set_assignment(assignment(specs.clone()), Inputs::default());
        let mut all_calls = h.tick(Duration::ZERO).await;
        h.mark_all_healthy();
        all_calls.extend(h.tick(Duration::from_secs(1)).await);
        let old_c2_ip = h.runner.containers[&("t1".into(), "c2".into())].instances[0].ip;

        // Migrate c1 successfully, then admit c2. c2's replacement must not
        // inherit the old lease's healthy probe result if the lease is reused.
        h.restart(use_runc);
        h.runner
            .set_assignment(assignment(specs.clone()), Inputs::default());
        all_calls.extend(h.tick(Duration::from_secs(1)).await);
        h.mark_all_healthy();
        h.healthy.0.lock().unwrap().remove(&old_c2_ip);
        let calls = h.tick(Duration::from_secs(1)).await;
        all_calls.extend(calls.iter().cloned());
        assert_eq!(count_calls(&calls, "stop ofc-"), 1, "{calls:?}");
        assert_eq!(count_calls(&calls, "create ofc-"), 1, "{calls:?}");
        assert_eq!(runtime_of(&h, &live_containers(&h, "c1")[0]), "runc");
        for _ in 0..3 {
            all_calls.extend(h.tick(Duration::from_secs(1)).await);
        }
        assert_eq!(status_json(&h)["hostRollout"]["state"], "halted");
        assert_eq!(status_json(&h)["hostRollout"]["failingContainerId"], "c2");
        let migrated_c1 = live_containers(&h, "c1")[0].clone();
        assert_eq!(runtime_of(&h, &migrated_c1), "runc");
        assert_eq!(live_containers(&h, "c2").len(), 1);

        // Restore the original host setting in the same way an operator does:
        // restart the runner with the previous runtime. The failed app is
        // rolled back first; the already migrated app waits for the volume
        // migration slot instead of being stopped at the same time.
        h.restart(use_runsc);
        h.runner
            .set_assignment(assignment(specs.clone()), Inputs::default());
        let calls = h.tick(Duration::from_secs(1)).await;
        all_calls.extend(calls.iter().cloned());
        assert_eq!(count_calls(&calls, "stop ofc-"), 1, "{calls:?}");
        assert_eq!(count_calls(&calls, "create ofc-"), 1, "{calls:?}");
        assert!(h.docker.state().containers[&migrated_c1].running);
        assert_eq!(runtime_of(&h, &live_containers(&h, "c2")[0]), "runsc");

        h.mark_all_healthy();
        let calls = h.tick(Duration::from_secs(1)).await;
        all_calls.extend(calls.iter().cloned());
        assert_eq!(count_calls(&calls, "stop ofc-"), 1, "{calls:?}");
        assert_eq!(count_calls(&calls, "create ofc-"), 1, "{calls:?}");
        assert_eq!(runtime_of(&h, &live_containers(&h, "c1")[0]), "runsc");

        h.mark_all_healthy();
        all_calls.extend(h.tick(Duration::from_secs(1)).await);
        assert!(status_json(&h).get("hostRollout").is_none());
        for id in ["c1", "c2"] {
            let names = live_containers(&h, id);
            assert_eq!(names.len(), 1);
            assert_eq!(runtime_of(&h, &names[0]), "runsc");
            let state = &h.runner.containers[&("t1".into(), id.into())];
            assert_eq!(state.instances.len(), 1);
            assert_eq!(state.instances[0].state, InstanceState::Ready);
        }
        assert_eq!(
            all_calls
                .iter()
                .filter(|call| call.starts_with("volume-remove ofv-"))
                .count(),
            0,
            "{all_calls:?}"
        );
        assert_eq!(
            all_calls
                .iter()
                .filter(|call| call.starts_with("volume-create ofv-"))
                .count(),
            2,
            "{all_calls:?}"
        );
    }

    #[tokio::test]
    async fn absent_tenant_stops_containers_and_keeps_volumes() {
        let mut h = Harness::new();
        let mut spec = container("c1", "d1");
        spec.volumes.push(VolumeMountDesired {
            volume_id: "vol_1".into(),
            mount_path: "/data".into(),
            read_only: false,
        });
        h.runner
            .set_assignment(assignment(vec![spec]), Inputs::default());
        h.tick(Duration::ZERO).await;
        let mut empty = assignment(vec![]);
        empty.tenants.clear();
        h.runner.set_assignment(empty, Inputs::default());
        let calls = h.tick(Duration::from_secs(1)).await;
        index_of(&calls, "stop ofc-");
        index_of(&calls, "remove ofc-");
        index_of(&calls, "network-remove ofn-");
        assert!(
            !calls.iter().any(|c| c.starts_with("volume-remove")),
            "{calls:?}"
        );
        assert_eq!(h.docker.state().volumes.len(), 1);
        assert!(h.runner.ipam.state().networks.is_empty());
    }

    #[tokio::test]
    async fn volume_tombstone_purges_once() {
        let mut h = Harness::new();
        let mut spec = container("c1", "d1");
        spec.volumes.push(VolumeMountDesired {
            volume_id: "vol_1".into(),
            mount_path: "/data".into(),
            read_only: false,
        });
        h.runner
            .set_assignment(assignment(vec![spec]), Inputs::default());
        h.tick(Duration::ZERO).await;
        let mut next = assignment(vec![]);
        next.container_deletions = vec![
            ContainerDeletion {
                tenant_id: "t1".into(),
                container_id: "c1".into(),
                volume_id: None,
                revision: 2,
            },
            ContainerDeletion {
                tenant_id: "t1".into(),
                container_id: "c1".into(),
                volume_id: Some("vol_1".into()),
                revision: 2,
            },
        ];
        h.runner.set_assignment(next, Inputs::default());
        let calls = h.tick(Duration::from_secs(1)).await;
        let stop = index_of(&calls, "stop ofc-");
        let purge = index_of(&calls, "volume-remove ofv-t1-vol_1-");
        assert!(stop < purge, "{calls:?}");
        assert!(h.docker.state().volumes.is_empty());
        let calls = h.tick(Duration::from_secs(1)).await;
        assert!(
            !calls.iter().any(|c| c.starts_with("volume-remove")),
            "{calls:?}"
        );
    }

    #[tokio::test]
    async fn restart_backoff_doubles_and_caps() {
        let mut h = Harness::new();
        h.runner
            .set_assignment(assignment(vec![container("c1", "d1")]), Inputs::default());
        h.tick(Duration::ZERO).await;
        let name = h.runner.containers.values().next().unwrap().instances[0]
            .name
            .clone();
        let mut expected = Vec::new();
        for step in 0..12u32 {
            h.docker.exit(&name, 1);
            let calls = h.tick(Duration::from_secs(1)).await;
            assert!(!calls.iter().any(|c| c.starts_with("start")), "{calls:?}");
            let delay = backoff(step);
            expected.push(delay);
            if delay > Duration::from_millis(500) {
                let calls = h.tick(delay - Duration::from_millis(500)).await;
                assert!(
                    !calls.iter().any(|c| c.starts_with("start")),
                    "step {step}: {calls:?}"
                );
            }
            let calls = h.tick(Duration::from_millis(500)).await;
            assert_eq!(calls, vec![format!("start {name}")], "step {step}");
        }
        assert_eq!(expected[0], Duration::from_secs(1));
        assert_eq!(expected[3], Duration::from_secs(8));
        assert_eq!(*expected.last().unwrap(), BACKOFF_CAP);
        let instance = &h.runner.containers.values().next().unwrap().instances[0];
        assert_eq!(instance.restarts, 12);
        assert_eq!(instance.last_exit, Some(1));
    }

    #[tokio::test]
    async fn on_failure_does_not_restart_clean_exit() {
        let mut h = Harness::new();
        let mut spec = container("c1", "d1");
        spec.restart_policy = RestartPolicy::OnFailure;
        h.runner
            .set_assignment(assignment(vec![spec]), Inputs::default());
        h.tick(Duration::ZERO).await;
        let name = h.runner.containers.values().next().unwrap().instances[0]
            .name
            .clone();
        h.docker.exit(&name, 0);
        h.tick(Duration::from_secs(1)).await;
        let calls = h.tick(Duration::from_secs(600)).await;
        assert!(!calls.iter().any(|c| c.starts_with("start")), "{calls:?}");
        assert_eq!(
            h.runner.instance_states("c1"),
            vec![("d1".to_string(), InstanceState::Exited)]
        );
    }

    #[tokio::test]
    async fn missing_secret_blocks_start_but_keeps_old() {
        let mut h = Harness::new();
        h.runner
            .set_assignment(assignment(vec![container("c1", "d1")]), Inputs::default());
        h.tick(Duration::ZERO).await;
        let mut spec = container("c1", "d2");
        spec.env.push(EnvDesired {
            name: "TOKEN".into(),
            value: None,
            secret_ref: Some("ctrsec:c1:TOKEN".into()),
            as_file: false,
        });
        h.runner
            .set_assignment(assignment(vec![spec]), Inputs::default());
        let calls = h.tick(Duration::from_secs(6)).await;
        assert!(
            !calls
                .iter()
                .any(|c| c.starts_with("create") || c.starts_with("stop")),
            "{calls:?}"
        );
        assert!(h.runner.containers.values().next().unwrap().error.is_some());
        assert_eq!(h.backends("c1").len(), 1);
    }

    #[tokio::test]
    async fn registry_credentials_are_scoped_to_their_owning_tenant() {
        let mut h = Harness::new();
        let mut owner_spec = container("c1", "d1");
        owner_spec.image_credential_ref = Some("reg1".into());
        let mut attacker_spec = container("c2", "d1");
        attacker_spec.name = "api2".into();
        attacker_spec.network_id = "env_2".into();
        attacker_spec.image = format!("ghcr.io/acme/victim-api@sha256:{}", "b".repeat(64));
        attacker_spec.image_credential_ref = Some("reg1".into());

        let mut desired = assignment(vec![owner_spec]);
        let mut attacker_tenant = assignment(vec![attacker_spec])
            .tenants
            .pop()
            .expect("attacker tenant");
        attacker_tenant.tenant_id = "t2".into();
        attacker_tenant.networks[0].network_id = "env_2".into();
        desired.tenants.push(attacker_tenant);

        h.runner.set_assignment(
            desired,
            Inputs::default().with_registry_credential("t1", "reg1", "ghcr.io", "acme/"),
        );
        let calls = h.tick(Duration::ZERO).await;
        let pulls: Vec<&String> = calls
            .iter()
            .filter(|call| call.starts_with("pull ") || call.starts_with("force-pull "))
            .collect();
        assert_eq!(pulls.len(), 1, "{calls:?}");
        assert!(pulls[0].contains("ghcr.io/acme/api@"), "{calls:?}");
        assert!(pulls[0].ends_with("auth=true"), "{calls:?}");
        assert!(
            !calls.iter().any(|call| call.contains("victim-api")),
            "{calls:?}"
        );
        assert_eq!(count_calls(&calls, "create ofc-"), 1, "{calls:?}");
        assert_eq!(count_calls(&calls, "start ofc-"), 1, "{calls:?}");
        let attacker_state = h
            .runner
            .containers
            .get(&("t2".to_string(), "c2".to_string()))
            .expect("attacker container state");
        assert!(attacker_state.instances.is_empty());
        let error = attacker_state.error.as_deref().unwrap_or("");
        assert!(error.contains("reg1 unavailable"), "{error}");
        assert!(!error.contains("password"), "{error}");
    }

    #[tokio::test]
    async fn file_secrets_are_archived_before_start() {
        let mut h = Harness::new();
        h.docker.state().image_user = "1000:2000".into();
        let mut spec = container("c1", "d1");
        spec.env.push(EnvDesired {
            name: "DB".into(),
            value: None,
            secret_ref: Some("ctrsec:c1:DB".into()),
            as_file: true,
        });
        h.runner.set_assignment(
            assignment(vec![spec]),
            Inputs::default().with_secret("t1", "ctrsec:c1:DB", "s3cret"),
        );
        let calls = h.tick(Duration::ZERO).await;
        let create = index_of(&calls, "create ofc-");
        let archive = index_of(&calls, "archive ofc-");
        let start = index_of(&calls, "start ofc-");
        assert!(create < archive && archive < start, "{calls:?}");
        assert!(calls[archive].ends_with(" /run/secrets"));
        index_of(&calls, "volume-create ofs-");
        // Secret file value never in the create body.
        let state = h.docker.state();
        let body = &state.containers.values().next().unwrap().body;
        assert!(!body.to_string().contains("s3cret"));
    }

    #[tokio::test]
    async fn scale_up_and_down() {
        let mut h = Harness::new();
        let mut spec = container("c1", "d1");
        spec.replicas = 3;
        h.runner
            .set_assignment(assignment(vec![spec.clone()]), Inputs::default());
        let calls = h.tick(Duration::ZERO).await;
        assert_eq!(calls.iter().filter(|c| c.starts_with("start")).count(), 3);
        h.tick(Duration::from_secs(5)).await;
        assert_eq!(h.backends("c1").len(), 3);
        spec.replicas = 1;
        h.runner
            .set_assignment(assignment(vec![spec]), Inputs::default());
        let calls = h.tick(Duration::from_secs(1)).await;
        assert_eq!(
            calls.iter().filter(|c| c.starts_with("stop")).count(),
            2,
            "{calls:?}"
        );
        assert_eq!(h.backends("c1").len(), 1);
    }

    #[tokio::test]
    async fn restart_adopts_running_instances() {
        let mut h = Harness::new();
        h.runner
            .set_assignment(assignment(vec![container("c1", "d1")]), Inputs::default());
        h.tick(Duration::ZERO).await;
        let ipam = h.runner.ipam.state().clone();
        // Second runner over the same Docker state and IPAM table.
        let config = h.runner.config.clone();
        drop(std::mem::replace(
            &mut h.runner,
            Runner::with_ipam(
                config,
                h.docker.clone(),
                MockFirewall(h.docker.clone()),
                h.healthy.clone(),
                Ipam::in_memory(crate::standalone::ipam::Pool::default()),
            ),
        ));
        for (network, subnet) in &ipam.networks {
            let got = h.runner.ipam.ensure_network(network).unwrap();
            assert_eq!(got, *subnet);
        }
        for (name, lease) in &ipam.instances {
            h.runner.ipam.allocate(name, &lease.network_id).unwrap();
        }
        h.runner
            .set_assignment(assignment(vec![container("c1", "d1")]), Inputs::default());
        let calls = h.tick(Duration::from_secs(1)).await;
        assert!(
            !calls
                .iter()
                .any(|c| c.starts_with("create") || c.starts_with("stop")),
            "{calls:?}"
        );
        assert_eq!(h.backends("c1").len(), 1);
    }

    #[test]
    fn multi_tenant_runner_refuses_runc() {
        let config = crate::standalone::tests::config(Mode::MultiTenant, "runc");
        let docker = MockDocker::default();
        assert!(Runner::new(
            config,
            docker.clone(),
            MockFirewall(docker),
            MockProber::default()
        )
        .is_err());
    }

    #[test]
    fn secret_owner_from_image_user() {
        assert_eq!(secret_owner(""), (0, 0, 0o400));
        assert_eq!(secret_owner("1000"), (1000, 1000, 0o400));
        assert_eq!(secret_owner("1000:50"), (1000, 50, 0o400));
        assert_eq!(secret_owner("app"), (0, 0, 0o444));
    }

    // ---- mediated exec ---------------------------------------------------

    fn exec_request(op: &str) -> exec::ExecRequest {
        exec::ExecRequest {
            op_id: op.into(),
            exec_id: format!("cex_{op}"),
            tenant: "t1".into(),
            container_id: "c1".into(),
            replica: None,
            command: exec::ExecCommand {
                kind: exec::T_READ_FILE.into(),
                path: Some("/etc/os-release".into()),
                database: None,
                user: None,
            },
            timeout_ms: 5_000,
            deadline_unix_ms: exec::unix_ms() + 30_000,
        }
    }

    fn drop_exec_request(h: &Harness, request: &exec::ExecRequest) -> std::path::PathBuf {
        let dir = exec::dir(&h.runner.config.standalone_dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(format!("{}{}", request.op_id, exec::REQUEST_SUFFIX)),
            serde_json::to_vec(request).unwrap(),
        )
        .unwrap();
        dir
    }

    async fn settle_exec(h: &mut Harness, dir: &std::path::Path, op: &str) -> exec::ExecResult {
        let path = dir.join(format!("{op}{}", exec::RESULT_SUFFIX));
        for _ in 0..200 {
            h.runner.tick_execs(h.now).await;
            if path.exists() {
                return serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("exec {op} never finished");
    }

    fn exec_output(exit_code: i64, stdout: &[u8]) -> crate::standalone::docker::ExecOutput {
        crate::standalone::docker::ExecOutput {
            exit_code,
            stdout: stdout.to_vec(),
            stderr: Vec::new(),
            stdout_bytes: stdout.len() as u64,
            stderr_bytes: 0,
            stdout_truncated: false,
            stderr_truncated: false,
        }
    }

    fn script_exec(h: &Harness, argv: &[&str], output: crate::standalone::docker::ExecOutput) {
        h.docker.state().exec_results.insert(
            argv.iter().map(|part| (*part).to_string()).collect(),
            output,
        );
    }

    #[tokio::test]
    async fn exec_runs_fixed_argv_in_owned_running_instance() {
        let mut h = Harness::new();
        h.runner
            .set_assignment(assignment(vec![container("c1", "d1")]), Inputs::default());
        h.tick(Duration::ZERO).await;
        let instance = h.runner.containers[&("t1".to_string(), "c1".to_string())].instances[0]
            .name
            .clone();
        script_exec(
            &h,
            &["realpath", "/etc/os-release"],
            exec_output(0, b"/etc/os-release\n"),
        );
        script_exec(
            &h,
            &["cat", "--", "/etc/os-release"],
            exec_output(0, b"NAME=postgis\n"),
        );
        let req = exec_request("op_exec_1");
        let dir = drop_exec_request(&h, &req);
        h.docker.take_calls();
        let result = settle_exec(&mut h, &dir, "op_exec_1").await;
        assert_eq!(result.status, "DONE");
        assert_eq!(result.instance.as_deref(), Some(instance.as_str()));
        assert_eq!(result.exit_code, Some(0));
        let stdout = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            result.stdout_base64.unwrap(),
        )
        .unwrap();
        assert_eq!(stdout, b"NAME=postgis\n");
        let execs = &h.docker.state().execs;
        assert_eq!(
            execs[0].1,
            vec!["realpath".to_string(), "/etc/os-release".to_string()]
        );
        assert_eq!(
            execs[1].1,
            vec![
                "cat".to_string(),
                "--".to_string(),
                "/etc/os-release".to_string()
            ]
        );
    }

    #[tokio::test]
    async fn exec_rejects_secret_paths_and_foreign_containers_before_docker() {
        let mut h = Harness::new();
        h.runner
            .set_assignment(assignment(vec![container("c1", "d1")]), Inputs::default());
        h.tick(Duration::ZERO).await;
        h.docker.take_calls();

        let mut secret = exec_request("op_exec_secret");
        secret.command.path = Some("/run/secrets/db-password".into());
        let dir = drop_exec_request(&h, &secret);
        let result = settle_exec(&mut h, &dir, "op_exec_secret").await;
        assert_eq!(result.status, "FAILED");
        assert_eq!(result.code.as_deref(), Some(exec::E_INVALID));

        let mut foreign = exec_request("op_exec_foreign");
        foreign.container_id = "other".into();
        drop_exec_request(&h, &foreign);
        let result = settle_exec(&mut h, &dir, "op_exec_foreign").await;
        assert_eq!(result.status, "FAILED");
        assert_eq!(result.code.as_deref(), Some(exec::E_NOT_FOUND));
        assert!(h.docker.state().execs.is_empty());
    }

    #[tokio::test]
    async fn exec_refuses_symlinks_resolving_into_forbidden_mounts() {
        let mut h = Harness::new();
        h.runner
            .set_assignment(assignment(vec![container("c1", "d1")]), Inputs::default());
        h.tick(Duration::ZERO).await;
        h.docker.take_calls();

        for (op, kind, input, resolved) in [
            (
                "op_exec_secret_link",
                exec::T_LIST_DIRECTORY,
                "/app/secrets",
                "/run/secrets",
            ),
            (
                "op_exec_proc_link",
                exec::T_READ_FILE,
                "/app/proc-environ",
                "/proc/1/environ",
            ),
            (
                "op_exec_sys_link",
                exec::T_LIST_DIRECTORY,
                "/app/sys",
                "/sys/kernel",
            ),
            (
                "op_exec_dev_link",
                exec::T_READ_FILE,
                "/app/null",
                "/dev/null",
            ),
        ] {
            script_exec(
                &h,
                &["realpath", input],
                exec_output(0, format!("{resolved}\n").as_bytes()),
            );
            let mut request = exec_request(op);
            request.command.kind = kind.into();
            request.command.path = Some(input.into());
            let dir = drop_exec_request(&h, &request);
            let result = settle_exec(&mut h, &dir, op).await;
            assert_eq!(result.status, "FAILED", "{op}");
            assert_eq!(result.code.as_deref(), Some(exec::E_FORBIDDEN), "{op}");
        }

        let execs = &h.docker.state().execs;
        assert_eq!(execs.len(), 4, "{execs:?}");
        assert!(
            execs
                .iter()
                .all(|(_, argv)| argv.first().map(String::as_str) == Some("realpath")),
            "a forbidden canonical path reached the read/list command: {execs:?}"
        );
    }

    #[tokio::test]
    async fn exec_follows_legitimate_symlinks_to_canonical_allowed_paths() {
        let mut h = Harness::new();
        h.runner
            .set_assignment(assignment(vec![container("c1", "d1")]), Inputs::default());
        h.tick(Duration::ZERO).await;
        h.docker.take_calls();

        script_exec(
            &h,
            &["realpath", "/app/data-link/file.txt"],
            exec_output(0, b"/data/file.txt\n"),
        );
        script_exec(
            &h,
            &["cat", "--", "/data/file.txt"],
            exec_output(0, b"inside the volume\n"),
        );
        let mut request = exec_request("op_exec_allowed_link");
        request.command.path = Some("/app/data-link/file.txt".into());
        let dir = drop_exec_request(&h, &request);
        let result = settle_exec(&mut h, &dir, "op_exec_allowed_link").await;
        assert_eq!(result.status, "DONE");
        assert_eq!(result.exit_code, Some(0));
        let stdout = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            result.stdout_base64.unwrap(),
        )
        .unwrap();
        assert_eq!(stdout, b"inside the volume\n");

        script_exec(
            &h,
            &["realpath", "/app/data-link"],
            exec_output(0, b"/data\n"),
        );
        script_exec(
            &h,
            &["ls", "-la", "--", "/data"],
            exec_output(0, b"total 0\n"),
        );
        let mut list_request = exec_request("op_exec_allowed_list");
        list_request.command.kind = exec::T_LIST_DIRECTORY.into();
        list_request.command.path = Some("/app/data-link".into());
        let dir = drop_exec_request(&h, &list_request);
        let list_result = settle_exec(&mut h, &dir, "op_exec_allowed_list").await;
        assert_eq!(list_result.status, "DONE", "{list_result:?}");
        assert_eq!(list_result.exit_code, Some(0), "{list_result:?}");

        let execs = &h.docker.state().execs;
        assert_eq!(
            execs[1].1,
            vec![
                "cat".to_string(),
                "--".to_string(),
                "/data/file.txt".to_string()
            ],
            "the final read must use the canonical path, not the lexical symlink: {execs:?}"
        );
        assert_eq!(
            execs[3].1,
            vec![
                "ls".to_string(),
                "-la".to_string(),
                "--".to_string(),
                "/data".to_string()
            ],
            "the final listing must use the canonical path, not the lexical symlink: {execs:?}"
        );
    }

    #[tokio::test]
    async fn postgres_dump_does_not_use_path_resolution() {
        let mut h = Harness::new();
        h.runner
            .set_assignment(assignment(vec![container("c1", "d1")]), Inputs::default());
        h.tick(Duration::ZERO).await;
        h.docker.take_calls();

        let argv = [
            "pg_dump",
            "--no-password",
            "--format=plain",
            "--username=postgres",
            "--dbname=app",
        ];
        script_exec(&h, &argv, exec_output(0, b"CREATE TABLE t;\n"));
        let mut request = exec_request("op_exec_pg_dump");
        request.command = exec::ExecCommand {
            kind: exec::T_POSTGRES_DUMP.into(),
            path: None,
            database: Some("app".into()),
            user: Some("postgres".into()),
        };
        let dir = drop_exec_request(&h, &request);
        let result = settle_exec(&mut h, &dir, "op_exec_pg_dump").await;
        assert_eq!(result.status, "DONE", "{result:?}");
        assert_eq!(result.exit_code, Some(0), "{result:?}");

        let execs = &h.docker.state().execs;
        assert_eq!(execs.len(), 1, "{execs:?}");
        assert_eq!(
            execs[0].1,
            argv.iter()
                .map(|part| (*part).to_string())
                .collect::<Vec<_>>(),
            "postgresDump must keep its fixed argv and never invoke realpath"
        );
    }

    #[tokio::test]
    async fn exec_reports_no_running_instance() {
        let mut h = Harness::new();
        h.runner
            .set_assignment(assignment(vec![container("c1", "d1")]), Inputs::default());
        h.tick(Duration::ZERO).await;
        let instance = h.runner.containers[&("t1".to_string(), "c1".to_string())].instances[0]
            .name
            .clone();
        h.docker.exit(&instance, 1);
        let req = exec_request("op_exec_down");
        let dir = drop_exec_request(&h, &req);
        let result = settle_exec(&mut h, &dir, "op_exec_down").await;
        assert_eq!(result.status, "FAILED");
        assert_eq!(result.code.as_deref(), Some(exec::E_NOT_FOUND));
        assert!(h.docker.state().execs.is_empty());
    }

    // ---- volume backups -------------------------------------------------

    fn plenty(_: &std::path::Path) -> std::io::Result<u64> {
        Ok(u64::MAX)
    }

    fn scarce(_: &std::path::Path) -> std::io::Result<u64> {
        Ok(10 * 1024 * 1024)
    }

    /// A running `c1` mounting `vol_1` at `/data`, with a 100 KiB tar body
    /// served for its instance. Returns (harness, instance name, payload,
    /// identity).
    async fn backup_harness() -> (Harness, String, Vec<u8>, age::x25519::Identity) {
        let mut h = Harness::new();
        h.runner.free_space = plenty;
        let mut spec = container("c1", "d1");
        spec.volumes.push(VolumeMountDesired {
            volume_id: "vol_1".into(),
            mount_path: "/data".into(),
            read_only: false,
        });
        h.runner
            .set_assignment(assignment(vec![spec]), Inputs::default());
        h.tick(Duration::ZERO).await;
        h.tick(Duration::from_secs(5)).await;
        let instance = h.runner.containers[&("t1".to_string(), "c1".to_string())].instances[0]
            .name
            .clone();
        assert!(h.docker.state().containers[&instance].running);
        let payload: Vec<u8> = (0..25_000u32).flat_map(|i| i.to_be_bytes()).collect();
        h.docker
            .state()
            .archive_out
            .insert((instance.clone(), "/data".into()), payload.clone());
        (h, instance, payload, age::x25519::Identity::generate())
    }

    fn request(op: &str, stop: bool, id: &age::x25519::Identity) -> BackupRequest {
        BackupRequest {
            op_id: op.into(),
            backup_id: format!("bk_{op}"),
            tenant: "t1".into(),
            container_id: "c1".into(),
            volume_id: "vol_1".into(),
            mount_path: "/data".into(),
            stop_container: stop,
            recipients: vec![id.to_public().to_string()],
            compression: "zstd".into(),
            deadline_unix_ms: volume_backup::unix_ms() + 60_000,
        }
    }

    fn drop_request(h: &Harness, request: &BackupRequest) -> std::path::PathBuf {
        let dir = volume_backup::dir(&h.runner.config.standalone_dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(format!(
                "{}{}",
                request.op_id,
                volume_backup::REQUEST_SUFFIX
            )),
            serde_json::to_vec(request).unwrap(),
        )
        .unwrap();
        dir
    }

    /// Drive `tick_backups` (real time, so the archive task progresses)
    /// until the op's result exists.
    async fn settle(h: &mut Harness, dir: &std::path::Path, op: &str) -> BackupResult {
        let path = dir.join(format!("{op}{}", volume_backup::RESULT_SUFFIX));
        for _ in 0..500 {
            h.runner.tick_backups(h.now).await;
            if path.exists() {
                return serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("backup {op} never finished");
    }

    #[tokio::test]
    async fn stop_backup_holds_container_and_restores_it() {
        let (mut h, instance, payload, id) = backup_harness().await;
        h.docker.state().archive_hang = true;
        let req = request("op_1", true, &id);
        let dir = drop_request(&h, &req);
        h.docker.take_calls();
        h.runner.tick_backups(h.now).await;
        let calls = h.docker.take_calls();
        assert!(calls.contains(&format!("stop {instance}")), "{calls:?}");
        assert!(!h.docker.state().containers[&instance].running);

        // Held: neither supervise nor roll restarts the stopped instance,
        // however long the hold lasts.
        for _ in 0..3 {
            let calls = h.tick(Duration::from_secs(30)).await;
            assert!(
                !calls
                    .iter()
                    .any(|c| c.starts_with("start ") || c.starts_with("remove ")),
                "{calls:?}"
            );
        }
        // Wait for the producer to reach the hang, then let it finish.
        for _ in 0..100 {
            if h.docker
                .state()
                .calls
                .iter()
                .any(|c| c.starts_with("archive-get"))
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        h.runner.backups.get_mut("op_1").unwrap().handle.abort();
        // An aborted task counts as finished: restore + failed result.
        let result = settle(&mut h, &dir, "op_1").await;
        assert_eq!(result.status, "FAILED");
        assert!(result.stopped_container);
        assert!(h.docker.state().containers[&instance].running);
        assert!(h.runner.backups.is_empty());

        // The same container now backs up successfully end to end.
        h.docker.state().archive_hang = false;
        let req = request("op_2", true, &id);
        drop_request(&h, &req);
        h.docker.take_calls();
        let result = settle(&mut h, &dir, "op_2").await;
        let calls = h.docker.take_calls();
        let stop = index_of(&calls, &format!("stop {instance}"));
        let archive = index_of(&calls, &format!("archive-get {instance} /data"));
        let start = index_of(&calls, &format!("start {instance}"));
        assert!(stop < archive && archive < start, "{calls:?}");
        assert_eq!(result.status, "DONE", "{result:?}");
        assert!(result.stopped_container);
        let spool = dir.join(result.spool_file.as_deref().unwrap());
        let on_disk = std::fs::read(&spool).unwrap();
        assert_eq!(result.bytes, Some(on_disk.len() as u64));
        assert_eq!(
            result.sha256.as_deref(),
            Some(hex::encode(sha2::Sha256::digest(&on_disk)).as_str())
        );
        assert_eq!(volume_backup::tests::decrypt(&spool, &id), payload);
        assert!(!dir.join("op_2.tar.zst.age.part").exists());
        assert!(h.docker.state().containers[&instance].running);
        // Supervision resumes normally after the hold.
        let calls = h.tick(Duration::from_secs(5)).await;
        assert!(!calls.iter().any(|c| c.starts_with("stop ")), "{calls:?}");
    }

    #[tokio::test]
    async fn stopped_container_volume_archive() {
        let (mut h, _, _, id) = backup_harness().await;
        let file_contents = b"known volume contents: migration source";
        let volume_archive = tar::build(&[TarFile {
            name: "known.txt",
            contents: file_contents,
            mode: 0o600,
            uid: 1000,
            gid: 1000,
        }])
        .unwrap();
        let volume_name = naming::volume_name("t1", "vol_1");
        h.docker
            .state()
            .volume_data
            .insert(volume_name, volume_archive.clone());
        let mut spec = container("c1", "d1");
        spec.volumes.push(VolumeMountDesired {
            volume_id: "vol_1".into(),
            mount_path: "/data".into(),
            read_only: false,
        });
        spec.stopped = true;
        h.runner
            .set_assignment(assignment(vec![spec]), Inputs::default());
        h.tick(Duration::ZERO).await;
        let business_instances = |h: &Harness| {
            h.docker
                .state()
                .containers
                .values()
                .filter(|container| {
                    container.body["Labels"][naming::LABEL_CONTAINER].as_str() == Some("c1")
                        && container.body["Labels"][naming::LABEL_DEPLOYMENT]
                            .as_str()
                            .is_some()
                })
                .count()
        };
        assert_eq!(
            business_instances(&h),
            0,
            "stopped container still has an instance"
        );

        h.docker.take_calls();
        let dir = drop_request(&h, &request("op_1", false, &id));
        let result = settle(&mut h, &dir, "op_1").await;
        assert_eq!(
            result.status,
            "DONE",
            "{}",
            serde_json::to_string(&result).unwrap()
        );
        assert!(!result.stopped_container);
        let spool = dir.join(result.spool_file.as_deref().unwrap());
        let on_disk = std::fs::read(&spool).unwrap();
        assert_eq!(result.bytes, Some(on_disk.len() as u64));
        assert_eq!(
            result.sha256.as_deref(),
            Some(hex::encode(sha2::Sha256::digest(&on_disk)).as_str())
        );
        let decrypted = volume_backup::tests::decrypt(&spool, &id);
        assert_eq!(decrypted, volume_archive);
        let archived_file = &decrypted[512..512 + file_contents.len()];
        assert_eq!(archived_file, file_contents);
        assert_eq!(
            hex::encode(sha2::Sha256::digest(archived_file)),
            hex::encode(sha2::Sha256::digest(file_contents))
        );

        let helper = naming::volume_backup_helper_name("t1", "c1", "vol_1", "op_1");
        let state = h.docker.state();
        assert_eq!(
            state.archive_business_instances,
            vec![(helper.clone(), 0)],
            "archive saw a business instance"
        );
        let body = state
            .create_bodies
            .get(&helper)
            .expect("backup helper was not created");
        assert_eq!(
            body["Entrypoint"],
            serde_json::json!([crate::policy::BACKUP_HELPER_ENTRYPOINT])
        );
        assert_eq!(body["HostConfig"]["NetworkMode"], "none");
        assert_eq!(body["HostConfig"]["CapAdd"], serde_json::json!([]));
        assert_eq!(body["HostConfig"]["Mounts"][0]["ReadOnly"], true);
        assert_eq!(
            body["HostConfig"]["Mounts"][0]["VolumeOptions"]["NoCopy"],
            true
        );
        assert!(
            !state.containers.contains_key(&helper),
            "helper was not removed"
        );
        assert!(state.containers.values().all(|container| !container.running
            || container.body["Labels"][naming::LABEL_CONTAINER].as_str() != Some("c1")));
        drop(state);
        let calls = h.docker.take_calls();
        assert!(
            !calls.iter().any(|call| call.starts_with("start ")),
            "backup started a container: {calls:?}"
        );
        assert_eq!(business_instances(&h), 0);
    }

    fn helper_body(tenant: &str, container: &str, volume: &str, op: &str) -> serde_json::Value {
        serde_json::json!({
            "Image": digest_image(),
            "Labels": {
                naming::LABEL_RUNNER: naming::RUNNER_VALUE,
                naming::LABEL_TENANT: tenant,
                naming::LABEL_CONTAINER: container,
                naming::LABEL_ROLE: crate::policy::BACKUP_HELPER_ROLE,
                "openflare.volume": volume,
                naming::LABEL_BACKUP_OP: op,
            },
            "HostConfig": { "NetworkMode": "none", "Mounts": [] },
        })
    }

    /// A runner restart must adopt-and-remove a helper a crashed predecessor
    /// left behind, without touching business instances.
    #[tokio::test]
    async fn restart_removes_leftover_backup_helper() {
        let mut h = Harness::new();
        h.runner
            .set_assignment(assignment(vec![container("c1", "d1")]), Inputs::default());
        h.tick(Duration::ZERO).await;
        let business: BTreeSet<String> = h.docker.state().containers.keys().cloned().collect();
        assert_eq!(business.len(), 1, "setup did not create one instance");
        let helper = naming::volume_backup_helper_name("t1", "c1", "vol_1", "op_gone");
        h.docker.state().containers.insert(
            helper.clone(),
            crate::standalone::docker::mock::MockContainer {
                body: helper_body("t1", "c1", "vol_1", "op_gone"),
                id: "b".repeat(64),
                running: false,
                exit_code: 0,
                archives: vec![],
            },
        );
        // Restart: a new runner over the same Docker state.
        let config = h.runner.config.clone();
        drop(std::mem::replace(
            &mut h.runner,
            Runner::with_ipam(
                config,
                h.docker.clone(),
                MockFirewall(h.docker.clone()),
                h.healthy.clone(),
                Ipam::in_memory(crate::standalone::ipam::Pool::default()),
            ),
        ));
        h.runner
            .set_assignment(assignment(vec![container("c1", "d1")]), Inputs::default());
        h.tick(Duration::ZERO).await;
        assert!(
            !h.docker.state().containers.contains_key(&helper),
            "leftover helper survived adoption"
        );
        assert_eq!(
            h.docker
                .state()
                .containers
                .keys()
                .cloned()
                .collect::<BTreeSet<_>>(),
            business,
            "business instance was recreated or removed"
        );
    }

    /// A helper whose removal fails at backup end stays out of the result:
    /// the backup is DONE, the helper is retried off the sweep throttle and
    /// removed once Docker recovers.
    #[tokio::test]
    async fn backup_helper_removal_failure_is_retried() {
        let (mut h, _, _, id) = backup_harness().await;
        let mut spec = container("c1", "d1");
        spec.volumes.push(VolumeMountDesired {
            volume_id: "vol_1".into(),
            mount_path: "/data".into(),
            read_only: false,
        });
        spec.stopped = true;
        h.runner
            .set_assignment(assignment(vec![spec]), Inputs::default());
        h.tick(Duration::ZERO).await;
        h.docker.state().archive_hang = true;
        let dir = drop_request(&h, &request("op_1", false, &id));
        h.runner.tick_backups(h.now).await;
        for _ in 0..100 {
            if h.docker
                .state()
                .calls
                .iter()
                .any(|call| call.starts_with("archive-get"))
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        // The helper exists now; fail only its end-of-backup removal, then
        // finish the job by aborting the hung archive task.
        h.docker.state().fail_remove = true;
        h.runner.backups.get_mut("op_1").unwrap().handle.abort();
        let result = settle(&mut h, &dir, "op_1").await;
        assert_eq!(
            result.status,
            "FAILED",
            "{}",
            serde_json::to_string(&result).unwrap()
        );
        let helper = naming::volume_backup_helper_name("t1", "c1", "vol_1", "op_1");
        assert!(h.docker.state().containers.contains_key(&helper));
        assert!(h.runner.backup_helper_cleanup.contains(&helper));

        // Throttled: ten seconds of ticks while Docker keeps failing produce
        // few removal attempts, not one per tick.
        h.docker.take_calls();
        for _ in 0..10 {
            h.now += Duration::from_secs(1);
            h.runner.tick_backups(h.now).await;
        }
        let attempts = h
            .docker
            .take_calls()
            .iter()
            .filter(|call| call.as_str() == format!("remove {helper}"))
            .count();
        assert!(attempts <= 3, "removal retried once per tick: {attempts}");

        h.docker.state().fail_remove = false;
        h.now += Duration::from_secs(6);
        h.runner.tick_backups(h.now).await;
        assert!(
            !h.docker.state().containers.contains_key(&helper),
            "helper was not retried away"
        );
        assert!(!h.runner.backup_helper_cleanup.contains(&helper));
    }

    /// The sweep removes stray helpers but never one an in-flight backup is
    /// archiving through.
    #[tokio::test]
    async fn sweep_keeps_active_backup_helper() {
        let (mut h, _, _, id) = backup_harness().await;
        let mut spec = container("c1", "d1");
        spec.volumes.push(VolumeMountDesired {
            volume_id: "vol_1".into(),
            mount_path: "/data".into(),
            read_only: false,
        });
        spec.stopped = true;
        h.runner
            .set_assignment(assignment(vec![spec]), Inputs::default());
        h.tick(Duration::ZERO).await;
        h.docker.state().archive_hang = true;
        let dir = drop_request(&h, &request("op_1", false, &id));
        h.runner.tick_backups(h.now).await;
        let helper = naming::volume_backup_helper_name("t1", "c1", "vol_1", "op_1");
        for _ in 0..100 {
            if h.docker
                .state()
                .calls
                .iter()
                .any(|call| call.starts_with("archive-get"))
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert!(h.docker.state().containers.contains_key(&helper));
        let stray = naming::volume_backup_helper_name("t1", "c1", "vol_1", "op_stray");
        h.docker.state().containers.insert(
            stray.clone(),
            crate::standalone::docker::mock::MockContainer {
                body: helper_body("t1", "c1", "vol_1", "op_stray"),
                id: "c".repeat(64),
                running: false,
                exit_code: 0,
                archives: vec![],
            },
        );

        // Past the scan deadline (but inside the request deadline) the
        // stray is removed while the active helper survives.
        h.now += Duration::from_secs(30);
        h.runner.tick_backups(h.now).await;
        assert!(
            h.docker.state().containers.contains_key(&helper),
            "the sweep removed the active helper"
        );
        assert!(
            !h.docker.state().containers.contains_key(&stray),
            "the sweep left the stray helper"
        );

        h.runner.backups.get_mut("op_1").unwrap().handle.abort();
        let result = settle(&mut h, &dir, "op_1").await;
        assert_eq!(result.status, "FAILED", "{result:?}");
        assert!(!h.docker.state().containers.contains_key(&helper));
    }

    /// A volume tombstone must not purge a volume whose backup is in
    /// flight: the stopped container has no instance protecting it and the
    /// helper may not exist yet.
    #[tokio::test]
    async fn backup_blocks_volume_purge() {
        let (mut h, _, _, id) = backup_harness().await;
        let mut spec = container("c1", "d1");
        spec.volumes.push(VolumeMountDesired {
            volume_id: "vol_1".into(),
            mount_path: "/data".into(),
            read_only: false,
        });
        spec.stopped = true;
        h.runner
            .set_assignment(assignment(vec![spec]), Inputs::default());
        h.tick(Duration::ZERO).await;
        h.docker.state().archive_hang = true;
        let dir = drop_request(&h, &request("op_1", false, &id));
        h.runner.tick_backups(h.now).await;
        for _ in 0..100 {
            if h.docker
                .state()
                .calls
                .iter()
                .any(|call| call.starts_with("archive-get"))
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }

        // The deletion lands mid-backup: the purge skips the volume.
        let mut next = assignment(vec![]);
        next.container_deletions = vec![
            ContainerDeletion {
                tenant_id: "t1".into(),
                container_id: "c1".into(),
                volume_id: None,
                revision: 2,
            },
            ContainerDeletion {
                tenant_id: "t1".into(),
                container_id: "c1".into(),
                volume_id: Some("vol_1".into()),
                revision: 2,
            },
        ];
        h.runner.set_assignment(next, Inputs::default());
        let calls = h.tick(Duration::from_secs(1)).await;
        assert!(
            !calls.iter().any(|c| c.starts_with("volume-remove")),
            "purged mid-backup: {calls:?}"
        );
        assert!(!h.docker.state().volumes.is_empty());

        // Once the backup ends the tombstone purge proceeds.
        h.runner.backups.get_mut("op_1").unwrap().handle.abort();
        let result = settle(&mut h, &dir, "op_1").await;
        assert_eq!(result.status, "FAILED", "{result:?}");
        let calls = h.tick(Duration::from_secs(1)).await;
        assert!(
            calls.iter().any(|c| c.starts_with("volume-remove")),
            "purge never resumed: {calls:?}"
        );
        assert!(h.docker.state().volumes.is_empty());
    }

    #[tokio::test]
    async fn online_backup_never_stops_the_container() {
        let (mut h, instance, payload, id) = backup_harness().await;
        let dir = drop_request(&h, &request("op_1", false, &id));
        h.docker.take_calls();
        let result = settle(&mut h, &dir, "op_1").await;
        let calls = h.docker.take_calls();
        assert!(
            !calls
                .iter()
                .any(|c| c.starts_with("stop ") || c.starts_with("start ")),
            "{calls:?}"
        );
        assert_eq!(result.status, "DONE");
        assert!(!result.stopped_container);
        let spool = dir.join(result.spool_file.unwrap());
        assert_eq!(volume_backup::tests::decrypt(&spool, &id), payload);
        assert!(h.docker.state().containers[&instance].running);
    }

    #[tokio::test]
    async fn failed_archive_restarts_and_leaves_no_partial() {
        let (mut h, instance, _, id) = backup_harness().await;
        h.docker.state().fail_archive = true;
        let dir = drop_request(&h, &request("op_1", true, &id));
        let result = settle(&mut h, &dir, "op_1").await;
        assert_eq!(result.status, "FAILED");
        assert_eq!(result.code.as_deref(), Some(volume_backup::E_ARCHIVE));
        assert!(result.stopped_container);
        assert!(h.docker.state().containers[&instance].running);
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains(".tar.zst.age"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    #[tokio::test]
    async fn expired_backup_is_aborted_and_restored() {
        let (mut h, instance, _, id) = backup_harness().await;
        h.docker.state().archive_hang = true;
        let dir = drop_request(&h, &request("op_1", true, &id));
        h.runner.tick_backups(h.now).await;
        assert!(!h.docker.state().containers[&instance].running);
        // Past the request deadline (60 s).
        h.now += Duration::from_secs(61);
        let result = settle(&mut h, &dir, "op_1").await;
        assert_eq!(result.code.as_deref(), Some(volume_backup::E_TIMEOUT));
        assert!(h.docker.state().containers[&instance].running);
        assert!(h.runner.backups.is_empty());
    }

    /// Set a file's modification time `age` in the past.
    fn age(path: &std::path::Path, age: Duration) {
        let file = std::fs::OpenOptions::new().write(true).open(path).unwrap();
        file.set_times(std::fs::FileTimes::new().set_modified(SystemTime::now() - age))
            .unwrap();
    }

    #[tokio::test]
    async fn archive_finished_past_the_deadline_times_out_and_removes_the_spool() {
        let (mut h, instance, _, id) = backup_harness().await;
        let dir = drop_request(&h, &request("op_1", true, &id));
        h.runner.tick_backups(h.now).await;
        // Let the archive finish (and rename its spool file) before the next
        // tick, then run that tick after the hold deadline.
        let spool = dir.join("op_1.tar.zst.age");
        for _ in 0..200 {
            if h.runner
                .backups
                .get("op_1")
                .is_some_and(|job| job.handle.is_finished())
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(spool.exists(), "archive did not finish before the check");
        h.now += Duration::from_secs(61);
        h.runner.tick_backups(h.now).await;

        let result: BackupResult =
            serde_json::from_slice(&std::fs::read(dir.join("op_1.result.json")).unwrap()).unwrap();
        assert_eq!(result.status, "FAILED");
        assert_eq!(result.code.as_deref(), Some(volume_backup::E_TIMEOUT));
        assert!(!spool.exists(), "late archive left its spool behind");
        assert!(!dir.join("op_1.tar.zst.age.part").exists());
        assert!(h.runner.backups.is_empty());
        assert!(h.docker.state().containers[&instance].running);
    }

    #[tokio::test]
    async fn controller_expired_op_files_are_swept() {
        let (mut h, _, _, _) = backup_harness().await;
        let dir = volume_backup::dir(&h.runner.config.standalone_dir);
        std::fs::create_dir_all(&dir).unwrap();
        let spool = dir.join("op_gone.tar.zst.age");
        let result = dir.join("op_gone.result.json");
        std::fs::write(&spool, b"archive").unwrap();
        std::fs::write(&result, b"{}").unwrap();
        // The controller expired the op and removed its request; the runner
        // had already written a result nothing will read.
        let stale = volume_backup::ORPHAN_TTL + Duration::from_secs(60);
        age(&spool, stale);
        age(&result, stale);

        h.runner.tick_backups(h.now).await;
        assert!(!spool.exists(), "stale spool kept");
        assert!(!result.exists(), "stale result kept");
    }

    #[tokio::test]
    async fn sweep_removes_stale_orphans_but_keeps_live_jobs() {
        let (mut h, _, _, id) = backup_harness().await;
        let dir = volume_backup::dir(&h.runner.config.standalone_dir);
        h.docker.state().archive_hang = true;
        drop_request(&h, &request("op_live", true, &id));
        h.runner.tick_backups(h.now).await;
        let live_partial = dir.join("op_live.tar.zst.age.part");
        for _ in 0..200 {
            if live_partial.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(live_partial.exists(), "live archive wrote no partial");

        let stale = volume_backup::ORPHAN_TTL + Duration::from_secs(60);
        age(&dir.join("op_live.request.json"), stale);
        age(&live_partial, stale);
        let orphans = [
            "op_old.request.json",
            "op_old.result.json",
            "op_old.tar.zst.age",
            "op_old.tar.zst.age.part",
        ];
        for name in orphans {
            let path = dir.join(name);
            std::fs::write(&path, b"orphan").unwrap();
            age(&path, stale);
        }
        // Fresh files belong to the controller until the TTL passes.
        let fresh = dir.join("op_new.result.json");
        std::fs::write(&fresh, b"{}").unwrap();

        h.runner.tick_backups(h.now).await;
        for name in orphans {
            assert!(!dir.join(name).exists(), "stale {name} kept");
        }
        assert!(dir.join("op_live.request.json").exists());
        assert!(live_partial.exists(), "in-flight partial removed");
        assert!(fresh.exists(), "fresh file removed");

        // Release the hanging archive.
        h.runner.backups.get_mut("op_live").unwrap().handle.abort();
        for _ in 0..200 {
            h.runner.tick_backups(h.now).await;
            if h.runner.backups.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(h.runner.backups.is_empty());
    }

    #[tokio::test]
    async fn refused_backups_never_touch_the_container() {
        let (mut h, _, _, id) = backup_harness().await;
        let check = |h: &Harness| {
            let calls = h.docker.take_calls();
            assert!(
                !calls
                    .iter()
                    .any(|c| c.starts_with("stop ") || c.starts_with("archive-get")),
                "{calls:?}"
            );
        };
        h.docker.take_calls();

        // Volume not mounted by the container.
        let mut req = request("op_a", true, &id);
        req.volume_id = "vol_other".into();
        let dir = drop_request(&h, &req);
        let r = settle(&mut h, &dir, "op_a").await;
        assert_eq!(r.code.as_deref(), Some(volume_backup::E_FORBIDDEN));
        check(&h);

        // Mount path mismatch.
        let mut req = request("op_b", true, &id);
        req.mount_path = "/etc".into();
        drop_request(&h, &req);
        let r = settle(&mut h, &dir, "op_b").await;
        assert_eq!(r.code.as_deref(), Some(volume_backup::E_FORBIDDEN));
        check(&h);

        // Another tenant's container.
        let mut req = request("op_c", true, &id);
        req.tenant = "t2".into();
        drop_request(&h, &req);
        let r = settle(&mut h, &dir, "op_c").await;
        assert_eq!(r.code.as_deref(), Some(volume_backup::E_NOT_FOUND));
        check(&h);

        // Volume labels not ours.
        let volume = naming::volume_name("t1", "vol_1");
        h.docker
            .state()
            .volumes
            .get_mut(&volume)
            .unwrap()
            .insert(naming::LABEL_TENANT.into(), "t2".into());
        drop_request(&h, &request("op_d", true, &id));
        let r = settle(&mut h, &dir, "op_d").await;
        assert_eq!(r.code.as_deref(), Some(volume_backup::E_FORBIDDEN));
        check(&h);
        h.docker
            .state()
            .volumes
            .get_mut(&volume)
            .unwrap()
            .insert(naming::LABEL_TENANT.into(), "t1".into());

        // Not enough spool space: refused before stopping anything.
        h.runner.free_space = scarce;
        drop_request(&h, &request("op_e", true, &id));
        let r = settle(&mut h, &dir, "op_e").await;
        assert_eq!(
            r.code.as_deref(),
            Some(volume_backup::E_VOLUME_BACKUP_NO_SPACE)
        );
        check(&h);
        h.runner.free_space = plenty;

        // Request file name and opId disagree.
        let mut req = request("op_f", true, &id);
        req.op_id = "op_g".into();
        std::fs::write(
            dir.join("op_f.request.json"),
            serde_json::to_vec(&req).unwrap(),
        )
        .unwrap();
        let r = settle(&mut h, &dir, "op_f").await;
        assert_eq!(r.code.as_deref(), Some(volume_backup::E_INVALID));
        check(&h);
    }

    // ---- volume restores -------------------------------------------------

    fn restore_harness() -> Harness {
        Harness::with_config(|config| {
            let identities = config.standalone_dir.join("ids");
            config.restore_identity_dir = Some(identities);
        })
    }

    fn restore_spec() -> StandaloneContainerDesired {
        let mut spec = container("c1", "d1");
        spec.volumes.push(VolumeMountDesired {
            volume_id: "vol_1".into(),
            mount_path: "/data".into(),
            read_only: false,
        });
        spec.stopped = true;
        spec
    }

    fn install_restore_identity(h: &Harness, identity: &age::x25519::Identity) {
        use age::secrecy::ExposeSecret;
        let dir = h
            .runner
            .config
            .restore_identity_dir
            .as_ref()
            .expect("restore identity dir");
        std::fs::create_dir_all(dir).unwrap();
        let path = dir.join(identity.to_public().to_string());
        std::fs::write(&path, format!("{}\n", identity.to_string().expose_secret())).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    /// Nested restore payload tar (`data/…`, as Docker's archive endpoint
    /// shapes a mounted `/data` archive). The sanitizer must strip `data/`.
    fn restore_payload_tar() -> Vec<u8> {
        let mut builder = ::tar::Builder::new(Vec::new());
        let mut root_header = ::tar::Header::new_gnu();
        root_header.set_entry_type(::tar::EntryType::Directory);
        root_header.set_size(0);
        root_header.set_uid(1234);
        root_header.set_gid(4321);
        root_header.set_mode(0o750);
        root_header.set_cksum();
        builder
            .append_data(&mut root_header, "data", std::io::empty())
            .unwrap();
        for (path, contents) in [
            ("data/hello.txt", b"hello restore".as_slice()),
            ("data/nested/value.bin", b"nested bytes".as_slice()),
        ] {
            let mut header = ::tar::Header::new_gnu();
            header.set_size(contents.len() as u64);
            header.set_mode(0o640);
            header.set_cksum();
            builder.append_data(&mut header, path, contents).unwrap();
        }
        builder.into_inner().unwrap()
    }

    async fn write_restore_archive(
        dir: &std::path::Path,
        op: &str,
        plaintext: Vec<u8>,
        recipient: crate::standalone::volume_backup::X25519Recipient,
    ) -> (u64, String) {
        let path = dir.join(format!("{op}{}", volume_restore::SPOOL_SUFFIX));
        let (tx, rx) = tokio::sync::mpsc::channel(2);
        let task = tokio::task::spawn_blocking(move || {
            volume_backup::encode_to_file(rx, vec![recipient], &path, plenty)
        });
        tx.send(plaintext).await.unwrap();
        drop(tx);
        task.await.unwrap().unwrap()
    }

    fn restore_request(
        op: &str,
        phase: &str,
        recipient: &age::x25519::Identity,
        bytes: u64,
        sha256: &str,
        stage_id: Option<String>,
    ) -> RestoreRequest {
        RestoreRequest {
            op_id: op.into(),
            phase: phase.into(),
            restore_id: "vres_test01".into(),
            backup_id: "vbk_test01".into(),
            tenant: "t1".into(),
            container_id: "c1".into(),
            volume_id: "vol_1".into(),
            bytes,
            sha256: sha256.into(),
            payload_kind: "volume-tar".into(),
            validation: "volume-shape".into(),
            recipient_public_key: recipient.to_public().to_string(),
            apply_mode: "swap-existing".into(),
            pre_restore_grace_days: 7,
            spool_file: (phase == "prepare").then(|| format!("{op}.tar.zst.age")),
            stage_id,
            deadline_unix_ms: volume_restore::unix_ms() + 60_000,
        }
    }

    fn drop_restore_request(h: &Harness, request: &RestoreRequest) -> std::path::PathBuf {
        let dir = volume_restore::dir(&h.runner.config.standalone_dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(format!(
                "{}{}",
                request.op_id,
                volume_restore::REQUEST_SUFFIX
            )),
            serde_json::to_vec(request).unwrap(),
        )
        .unwrap();
        dir
    }

    async fn settle_restore(h: &mut Harness, dir: &std::path::Path, op: &str) -> RestoreResult {
        let path = dir.join(format!("{op}{}", volume_restore::RESULT_SUFFIX));
        for _ in 0..500 {
            h.runner.tick_restores(h.now).await;
            if path.exists() {
                return serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("restore {op} never finished");
    }

    struct PreparedRestore {
        harness: Harness,
        dir: std::path::PathBuf,
        identity: age::x25519::Identity,
        spec: StandaloneContainerDesired,
        stage: String,
        stage_tar: Vec<u8>,
        result: RestoreResult,
    }

    async fn prepare_restore(op: &str) -> PreparedRestore {
        let mut h = restore_harness();
        h.runner.free_space = plenty;
        let spec = restore_spec();
        h.runner
            .set_assignment(assignment(vec![spec.clone()]), Inputs::default());
        let identity = age::x25519::Identity::generate();
        install_restore_identity(&h, &identity);
        let dir = volume_restore::dir(&h.runner.config.standalone_dir);
        std::fs::create_dir_all(&dir).unwrap();
        let payload = restore_payload_tar();
        let (bytes, sha256) = write_restore_archive(&dir, op, payload, identity.to_public()).await;
        let request = restore_request(op, "prepare", &identity, bytes, &sha256, None);
        drop_restore_request(&h, &request);
        let result = settle_restore(&mut h, &dir, op).await;
        assert_eq!(
            result.status,
            "DONE",
            "{}",
            serde_json::to_string(&result).unwrap()
        );
        let stage = result.stage_id.clone().expect("prepare stageId");
        let stage_tar = h
            .docker
            .state()
            .volume_data
            .get(&stage)
            .cloned()
            .expect("stage volume bytes");
        PreparedRestore {
            harness: h,
            dir,
            identity,
            spec,
            stage,
            stage_tar,
            result,
        }
    }

    fn seed_target(
        h: &Harness,
        spec: &StandaloneContainerDesired,
        request: &RestoreRequest,
        bytes: &[u8],
    ) -> String {
        let target = volume_restore::target_volume_name(request);
        h.docker.state().volumes.insert(
            target.clone(),
            volume_restore::target_volume_labels(spec, request),
        );
        h.docker
            .state()
            .volume_data
            .insert(target.clone(), bytes.to_vec());
        target
    }

    fn tar_contents(tar_bytes: &[u8], wanted: &str) -> Option<Vec<u8>> {
        let mut archive = ::tar::Archive::new(tar_bytes);
        for entry in archive.entries().unwrap() {
            let mut entry = entry.unwrap();
            if entry.path().unwrap() == std::path::Path::new(wanted) {
                let mut data = Vec::new();
                std::io::Read::read_to_end(&mut entry, &mut data).unwrap();
                return Some(data);
            }
        }
        None
    }

    #[tokio::test]
    async fn prepare_extracts_validated_archive_without_touching_target() {
        let prepared = prepare_restore("op_prepare_ok").await;
        let h = prepared.harness;
        let target = naming::volume_name("t1", "vol_1");
        assert!(prepared.result.bytes.unwrap() > 0);
        assert_eq!(prepared.result.file_count, Some(2));
        assert_eq!(
            tar_contents(&prepared.stage_tar, "hello.txt"),
            Some(b"hello restore".to_vec())
        );
        assert_eq!(tar_contents(&prepared.stage_tar, "data/hello.txt"), None);
        assert!(
            !h.docker.state().volume_data.contains_key(&target),
            "prepare wrote the target volume"
        );
        let docker_state = h.docker.state();
        let labels = docker_state
            .volumes
            .get(&prepared.stage)
            .expect("stage labels");
        assert_eq!(
            labels
                .get(volume_restore::LABEL_RESTORE_ID)
                .map(String::as_str),
            Some("vres_test01")
        );
        let helper = volume_restore::helper_name("op_prepare_ok");
        let body = docker_state
            .create_bodies
            .get(&helper)
            .expect("restore helper create body");
        assert_eq!(body["HostConfig"]["NetworkMode"], "none");
        assert_eq!(body["HostConfig"]["Runtime"], "runsc");
        assert_eq!(body["HostConfig"]["ReadonlyRootfs"], true);
        assert_eq!(
            body["HostConfig"]["CapAdd"],
            serde_json::json!(["CHOWN", "DAC_OVERRIDE", "FOWNER"])
        );
        assert_eq!(body["HostConfig"]["Mounts"][0]["Source"], prepared.stage);
        assert!(
            !docker_state.containers.contains_key(&helper),
            "prepare helper was not removed"
        );
    }

    #[tokio::test]
    async fn prepare_rejects_digest_mismatch_before_staging() {
        let mut h = restore_harness();
        h.runner.free_space = plenty;
        let spec = restore_spec();
        h.runner
            .set_assignment(assignment(vec![spec]), Inputs::default());
        let identity = age::x25519::Identity::generate();
        install_restore_identity(&h, &identity);
        let dir = volume_restore::dir(&h.runner.config.standalone_dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (_, sha256) = write_restore_archive(
            &dir,
            "op_bad_digest",
            restore_payload_tar(),
            identity.to_public(),
        )
        .await;
        // The signed metadata no longer matches the verified object: the
        // runner must recheck and refuse before creating a stage.
        let request = restore_request("op_bad_digest", "prepare", &identity, 1, &sha256, None);
        drop_restore_request(&h, &request);
        let result = settle_restore(&mut h, &dir, "op_bad_digest").await;
        assert_eq!(result.status, "FAILED");
        assert_eq!(result.code.as_deref(), Some(volume_restore::E_INTEGRITY));
        assert!(
            h.docker
                .state()
                .volumes
                .keys()
                .all(|name| !name.starts_with("ofrestore-")),
            "digest failure left a staging volume"
        );
        assert!(
            !h.docker
                .state()
                .volume_data
                .contains_key(&naming::volume_name("t1", "vol_1")),
            "digest failure wrote the target volume"
        );
    }

    fn apply_request(prepared: &PreparedRestore, op: &str, sha256: &str) -> RestoreRequest {
        restore_request(
            op,
            "apply",
            &prepared.identity,
            1,
            sha256,
            Some(prepared.stage.clone()),
        )
    }

    async fn prepare_then_apply(
        apply_op: &str,
    ) -> (PreparedRestore, RestoreResult, String, String, Vec<u8>) {
        let mut prepared = prepare_restore("op_prepare_for_apply").await;
        let prepare_request_path = prepared.dir.join("op_prepare_for_apply.request.json");
        let prepare_request: RestoreRequest =
            serde_json::from_slice(&std::fs::read(&prepare_request_path).unwrap()).unwrap();
        let original = b"original target bytes".to_vec();
        let target = seed_target(
            &prepared.harness,
            &prepared.spec,
            &prepare_request,
            &original,
        );
        let mut request = apply_request(&prepared, apply_op, &prepare_request.sha256);
        request.bytes = prepare_request.bytes;
        drop_restore_request(&prepared.harness, &request);
        let result = settle_restore(&mut prepared.harness, &prepared.dir, apply_op).await;
        let pre = result
            .pre_restore_volume
            .clone()
            .unwrap_or_else(|| volume_restore::pre_restore_volume_name(&request));
        (prepared, result, target, pre, original)
    }

    #[tokio::test]
    async fn apply_swaps_stage_after_snapshot_and_removes_stage() {
        let (prepared, result, target, pre, original) = prepare_then_apply("op_apply_ok").await;
        assert_eq!(
            result.status,
            "DONE",
            "{}",
            serde_json::to_string(&result).unwrap()
        );
        assert_eq!(result.stage_id.as_deref(), Some(prepared.stage.as_str()));
        let state = prepared.harness.docker.state();
        assert_eq!(
            state.volume_data.get(&target),
            Some(&prepared.stage_tar),
            "target did not receive the staged bytes"
        );
        assert_eq!(
            state.volume_data.get(&pre),
            Some(&original),
            "pre-restore volume did not retain the original bytes"
        );
        assert!(
            !state.volumes.contains_key(&prepared.stage),
            "stage survived apply"
        );
        assert!(
            state.volumes.contains_key(&pre),
            "pre-restore volume missing"
        );
        let helper = volume_restore::helper_name("op_apply_ok");
        let body = state
            .create_bodies
            .get(&helper)
            .expect("apply helper create body");
        assert_eq!(body["HostConfig"]["NetworkMode"], "none");
        assert_eq!(body["HostConfig"]["Mounts"].as_array().unwrap().len(), 3);
        assert!(body["HostConfig"]["Mounts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|mount| mount["Target"] == "/src" && mount["ReadOnly"] == true));
        assert!(
            !state.containers.contains_key(&helper),
            "apply helper survived"
        );
        let execs: Vec<String> = state
            .execs
            .iter()
            .filter(|(name, _)| *name == helper)
            .map(|(_, argv)| argv.join(" "))
            .collect();
        assert!(
            execs
                .iter()
                .any(|argv| argv == "timeout 25 chown 1234:4321 /dst"),
            "volume root ownership was not restored: {execs:?}"
        );
        assert!(
            execs.iter().any(|argv| argv == "timeout 25 chmod 750 /dst"),
            "volume root mode was not restored: {execs:?}"
        );
    }

    #[tokio::test]
    async fn failed_swap_rolls_target_back_to_original_bytes() {
        let mut prepared = prepare_restore("op_prepare_rollback").await;
        let prepare_request: RestoreRequest = serde_json::from_slice(
            &std::fs::read(prepared.dir.join("op_prepare_rollback.request.json")).unwrap(),
        )
        .unwrap();
        let original = b"original bytes that must survive".to_vec();
        let target = seed_target(
            &prepared.harness,
            &prepared.spec,
            &prepare_request,
            &original,
        );
        prepared
            .harness
            .docker
            .state()
            .exec_exit_failures
            .push(("cp -a /src/. /dst/".into(), 1));
        let mut request = apply_request(&prepared, "op_apply_rollback", &prepare_request.sha256);
        request.bytes = prepare_request.bytes;
        drop_restore_request(&prepared.harness, &request);
        let result =
            settle_restore(&mut prepared.harness, &prepared.dir, "op_apply_rollback").await;
        assert_eq!(result.status, "FAILED");
        assert_eq!(result.code.as_deref(), Some(volume_restore::E_APPLY));
        assert!(
            result
                .message
                .as_deref()
                .unwrap_or_default()
                .contains("rolled back"),
            "{}",
            result.message.as_deref().unwrap_or_default()
        );
        assert_eq!(
            prepared.harness.docker.state().volume_data.get(&target),
            Some(&original),
            "rollback did not restore the original target bytes"
        );
        let pre = volume_restore::pre_restore_volume_name(&request);
        assert!(
            prepared.harness.docker.state().volumes.contains_key(&pre),
            "rollback evidence was removed"
        );
    }

    #[tokio::test]
    async fn running_writer_refuses_apply_before_target_writes() {
        let mut prepared = prepare_restore("op_prepare_writer").await;
        let prepare_request: RestoreRequest = serde_json::from_slice(
            &std::fs::read(prepared.dir.join("op_prepare_writer.request.json")).unwrap(),
        )
        .unwrap();
        let original = b"writer-owned bytes".to_vec();
        let target = seed_target(
            &prepared.harness,
            &prepared.spec,
            &prepare_request,
            &original,
        );
        let writer_body = serde_json::json!({
            "Image": digest_image(),
            "Labels": {
                naming::LABEL_RUNNER: naming::RUNNER_VALUE,
                naming::LABEL_TENANT: "t1",
                naming::LABEL_CONTAINER: "foreign",
            },
            "HostConfig": {
                "Mounts": [{
                    "Type": "volume",
                    "Source": target,
                    "Target": "/data",
                    "ReadOnly": false,
                }]
            }
        });
        prepared
            .harness
            .docker
            .create("foreign-writer", &writer_body)
            .await
            .unwrap();
        prepared
            .harness
            .docker
            .start("foreign-writer")
            .await
            .unwrap();
        let mut request = apply_request(&prepared, "op_apply_writer", &prepare_request.sha256);
        request.bytes = prepare_request.bytes;
        drop_restore_request(&prepared.harness, &request);
        let result = settle_restore(&mut prepared.harness, &prepared.dir, "op_apply_writer").await;
        assert_eq!(result.status, "FAILED");
        assert_eq!(result.code.as_deref(), Some(volume_restore::E_CONFLICT));
        assert_eq!(
            prepared.harness.docker.state().volume_data.get(&target),
            Some(&original),
            "writer conflict still modified the target"
        );
        let pre = volume_restore::pre_restore_volume_name(&request);
        assert!(
            !prepared.harness.docker.state().volumes.contains_key(&pre),
            "refused apply left a pre-restore volume"
        );
    }

    #[tokio::test]
    async fn verification_failure_preserves_target_and_creates_no_stage() {
        let mut h = restore_harness();
        h.runner.free_space = plenty;
        let spec = restore_spec();
        h.runner
            .set_assignment(assignment(vec![spec.clone()]), Inputs::default());
        let identity = age::x25519::Identity::generate();
        install_restore_identity(&h, &identity);
        let dir = volume_restore::dir(&h.runner.config.standalone_dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Digest/bytes are honest for this encrypted object, so failure must
        // come from payload verification after decryption — never from a
        // convenient metadata mismatch before the validator runs.
        let (bytes, sha256) = write_restore_archive(
            &dir,
            "op_bad_payload",
            b"this is not a tar archive".to_vec(),
            identity.to_public(),
        )
        .await;
        let request = restore_request("op_bad_payload", "prepare", &identity, bytes, &sha256, None);
        let original = b"original bytes survive verification failure".to_vec();
        let target = seed_target(&h, &spec, &request, &original);
        drop_restore_request(&h, &request);
        let result = settle_restore(&mut h, &dir, "op_bad_payload").await;
        assert_eq!(result.status, "FAILED");
        assert_eq!(result.code.as_deref(), Some(volume_restore::E_INTEGRITY));
        assert_eq!(
            h.docker.state().volume_data.get(&target),
            Some(&original),
            "verification failure modified the target"
        );
        assert!(
            h.docker
                .state()
                .volumes
                .keys()
                .all(|name| !name.starts_with("ofrestore-")),
            "verification failure left a stage"
        );
    }

    #[tokio::test]
    async fn successful_prepare_leaves_the_encrypted_source_spool() {
        let prepared = prepare_restore("op_prepare_source").await;
        let spool = prepared
            .dir
            .join(format!("op_prepare_source{}", volume_restore::SPOOL_SUFFIX));
        assert!(
            spool.exists(),
            "runner consumed the controller's encrypted source object"
        );
        let (bytes, sha256) = volume_restore::sha256_file(&spool).unwrap();
        // `bytes` in the DONE result is plaintext evidence, so the encrypted
        // object is proven instead by the request metadata still on disk.
        let request: RestoreRequest = serde_json::from_slice(
            &std::fs::read(prepared.dir.join("op_prepare_source.request.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(bytes, request.bytes);
        assert_eq!(sha256, request.sha256);
    }

    /// Controller cancellation removes the request while prepare is in
    /// flight. No result is written and every runner-owned stage artifact is
    /// discarded; the target remains untouched.
    #[tokio::test]
    async fn cancelled_prepare_writes_no_result_and_discards_stage() {
        let mut h = restore_harness();
        h.runner.free_space = plenty;
        let spec = restore_spec();
        h.runner
            .set_assignment(assignment(vec![spec.clone()]), Inputs::default());
        let identity = age::x25519::Identity::generate();
        install_restore_identity(&h, &identity);
        let dir = volume_restore::dir(&h.runner.config.standalone_dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (bytes, sha256) = write_restore_archive(
            &dir,
            "op_prepare_cancel",
            restore_payload_tar(),
            identity.to_public(),
        )
        .await;
        let request = restore_request(
            "op_prepare_cancel",
            "prepare",
            &identity,
            bytes,
            &sha256,
            None,
        );
        let original = b"cancelled target".to_vec();
        let target = seed_target(&h, &spec, &request, &original);
        let request_path =
            drop_restore_request(&h, &request).join("op_prepare_cancel.request.json");
        h.runner.tick_restores(h.now).await;
        assert!(h.runner.restores.contains_key("op_prepare_cancel"));
        let stage = volume_restore::stage_id(&request);
        let metadata = volume_restore::metadata_path(&dir, &stage);
        for _ in 0..200 {
            if metadata.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert!(metadata.exists(), "prepare did not reach its stage");
        std::fs::remove_file(&request_path).unwrap();
        h.runner.tick_restores(h.now).await;

        assert!(
            !dir.join("op_prepare_cancel.result.json").exists(),
            "cancelled prepare wrote a result"
        );
        assert!(!metadata.exists(), "cancelled prepare left stage metadata");
        assert!(
            !h.docker.state().volumes.contains_key(&stage),
            "cancelled prepare left the stage volume"
        );
        assert!(
            !dir.join(format!("op_prepare_cancel{}", volume_restore::SPOOL_SUFFIX))
                .exists(),
            "cancelled prepare left the local encrypted copy"
        );
        assert!(
            !h.docker
                .state()
                .containers
                .contains_key(&volume_restore::helper_name("op_prepare_cancel")),
            "cancelled prepare left its helper"
        );
        assert_eq!(h.docker.state().volume_data.get(&target), Some(&original));
    }

    #[tokio::test]
    async fn expired_prepare_is_aborted_and_stage_is_discarded() {
        let mut h = restore_harness();
        h.runner.free_space = plenty;
        let spec = restore_spec();
        h.runner
            .set_assignment(assignment(vec![spec]), Inputs::default());
        let identity = age::x25519::Identity::generate();
        install_restore_identity(&h, &identity);
        let dir = volume_restore::dir(&h.runner.config.standalone_dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (bytes, sha256) = write_restore_archive(
            &dir,
            "op_prepare_expired",
            restore_payload_tar(),
            identity.to_public(),
        )
        .await;
        let request = restore_request(
            "op_prepare_expired",
            "prepare",
            &identity,
            bytes,
            &sha256,
            None,
        );
        drop_restore_request(&h, &request);
        h.runner.tick_restores(h.now).await;
        assert!(h.runner.restores.contains_key("op_prepare_expired"));
        // Simulate the reconcile loop waking only after the controller's
        // runner deadline. Even a just-finished prepare is terminal timeout:
        // the controller has already stopped waiting for it.
        h.runner
            .restores
            .get_mut("op_prepare_expired")
            .unwrap()
            .deadline = h.now;
        let result = settle_restore(&mut h, &dir, "op_prepare_expired").await;
        assert_eq!(result.status, "FAILED");
        assert_eq!(result.code.as_deref(), Some(volume_restore::E_TIMEOUT));
        let stage = volume_restore::stage_id(&request);
        assert!(!h.docker.state().volumes.contains_key(&stage));
        assert!(!volume_restore::metadata_path(&dir, &stage).exists());
    }

    #[tokio::test]
    async fn missing_or_mismatched_identity_refuses_before_staging() {
        for op in ["op_identity_missing", "op_identity_mismatch"] {
            let mut h = restore_harness();
            h.runner.free_space = plenty;
            let spec = restore_spec();
            h.runner
                .set_assignment(assignment(vec![spec.clone()]), Inputs::default());
            let identity = age::x25519::Identity::generate();
            if op == "op_identity_mismatch" {
                // A file exists at the recipient name but contains another
                // identity. It must never be used as a close-enough secret.
                use age::secrecy::ExposeSecret;
                let wrong = age::x25519::Identity::generate();
                let dir = h.runner.config.restore_identity_dir.clone().unwrap();
                std::fs::create_dir_all(&dir).unwrap();
                let path = dir.join(identity.to_public().to_string());
                std::fs::write(&path, format!("{}\n", wrong.to_string().expose_secret())).unwrap();
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
            let dir = volume_restore::dir(&h.runner.config.standalone_dir);
            std::fs::create_dir_all(&dir).unwrap();
            let (bytes, sha256) =
                write_restore_archive(&dir, op, restore_payload_tar(), identity.to_public()).await;
            let request = restore_request(op, "prepare", &identity, bytes, &sha256, None);
            let original = b"identity failure target".to_vec();
            let target = seed_target(&h, &spec, &request, &original);
            drop_restore_request(&h, &request);
            let result = settle_restore(&mut h, &dir, op).await;
            assert_eq!(result.status, "FAILED", "{op}: {result:?}");
            assert_eq!(result.code.as_deref(), Some(volume_restore::E_INVALID));
            assert!(
                h.docker
                    .state()
                    .volumes
                    .keys()
                    .all(|name| !name.starts_with("ofrestore-")),
                "{op} left a stage"
            );
            assert_eq!(h.docker.state().volume_data.get(&target), Some(&original));
        }
    }

    #[tokio::test]
    async fn apply_requires_stopped_desired_state_before_touching_target() {
        let mut prepared = prepare_restore("op_prepare_running_desired").await;
        let prepare_request: RestoreRequest = serde_json::from_slice(
            &std::fs::read(prepared.dir.join("op_prepare_running_desired.request.json")).unwrap(),
        )
        .unwrap();
        let original = b"running desired target".to_vec();
        let target = seed_target(
            &prepared.harness,
            &prepared.spec,
            &prepare_request,
            &original,
        );
        let mut running_spec = prepared.spec.clone();
        running_spec.stopped = false;
        prepared
            .harness
            .runner
            .set_assignment(assignment(vec![running_spec]), Inputs::default());
        let mut request = apply_request(
            &prepared,
            "op_apply_running_desired",
            &prepare_request.sha256,
        );
        request.bytes = prepare_request.bytes;
        drop_restore_request(&prepared.harness, &request);
        let result = settle_restore(
            &mut prepared.harness,
            &prepared.dir,
            "op_apply_running_desired",
        )
        .await;
        assert_eq!(result.status, "FAILED");
        assert_eq!(result.code.as_deref(), Some(volume_restore::E_CONFLICT));
        assert_eq!(result.phase, "apply");
        assert_eq!(result.restore_id, request.restore_id);
        assert_eq!(
            prepared.harness.docker.state().volume_data.get(&target),
            Some(&original)
        );
    }

    fn pending_apply_job(request: RestoreRequest, now: Instant) -> RestoreJob {
        RestoreJob {
            key: (request.tenant.clone(), request.container_id.clone()),
            helper: volume_restore::helper_name(&request.op_id),
            deadline: now + Duration::from_secs(60),
            started: now,
            request,
            handle: tokio::spawn(async {
                std::future::pending::<Result<RestoreSuccess, (String, String)>>().await
            }),
        }
    }

    #[tokio::test]
    async fn backup_waits_while_apply_restore_is_in_flight() {
        let (mut h, _, _, backup_identity) = backup_harness().await;
        let restore_identity = age::x25519::Identity::generate();
        let apply = restore_request(
            "op_apply_inflight",
            "apply",
            &restore_identity,
            1,
            &"0".repeat(64),
            Some("ofrestore-stage".into()),
        );
        h.runner
            .restores
            .insert("op_apply_inflight".into(), pending_apply_job(apply, h.now));
        let backup = request("op_backup_wait", true, &backup_identity);
        let dir = drop_request(&h, &backup);
        h.runner.tick_backups(h.now).await;
        assert!(
            h.runner.backups.is_empty(),
            "backup started during restore apply"
        );
        assert!(
            !dir.join("op_backup_wait.result.json").exists(),
            "blocked backup wrote a terminal result instead of waiting"
        );
        h.runner
            .restores
            .remove("op_apply_inflight")
            .unwrap()
            .handle
            .abort();
    }

    #[tokio::test]
    async fn apply_restore_waits_while_backup_is_in_flight() {
        let mut h = restore_harness();
        h.runner.free_space = plenty;
        let spec = restore_spec();
        h.runner
            .set_assignment(assignment(vec![spec]), Inputs::default());
        let backup_request = request(
            "op_backup_inflight",
            false,
            &age::x25519::Identity::generate(),
        );
        h.runner.backups.insert(
            "op_backup_inflight".into(),
            BackupJob {
                key: ("t1".into(), "c1".into()),
                request: backup_request,
                deadline: h.now + Duration::from_secs(60),
                started: h.now,
                stopped: Vec::new(),
                hold: false,
                helper: None,
                handle: tokio::spawn(async {
                    std::future::pending::<Result<Archived, (String, String)>>().await
                }),
            },
        );
        let identity = age::x25519::Identity::generate();
        let apply = restore_request(
            "op_apply_wait",
            "apply",
            &identity,
            1,
            &"0".repeat(64),
            Some("ofrestore-stage".into()),
        );
        let dir = drop_restore_request(&h, &apply);
        h.runner.tick_restores(h.now).await;
        assert!(
            h.runner.restores.is_empty(),
            "apply started during volume backup"
        );
        assert!(
            !dir.join("op_apply_wait.result.json").exists(),
            "blocked apply wrote a terminal result instead of waiting"
        );
        h.runner
            .backups
            .remove("op_backup_inflight")
            .unwrap()
            .handle
            .abort();
    }

    /// A volume tombstone must not purge the target while an apply is
    /// copying into it; the in-flight restore is the writer-exclusion proof.
    #[tokio::test]
    async fn restore_blocks_volume_purge() {
        let mut h = restore_harness();
        let spec = restore_spec();
        h.runner
            .set_assignment(assignment(vec![spec.clone()]), Inputs::default());
        let identity = age::x25519::Identity::generate();
        let apply = restore_request(
            "op_apply_purge",
            "apply",
            &identity,
            1,
            &"0".repeat(64),
            Some("ofrestore-stage".into()),
        );
        let target = volume_restore::target_volume_name(&apply);
        h.docker.state().volumes.insert(
            target.clone(),
            volume_restore::target_volume_labels(&spec, &apply),
        );
        h.docker
            .state()
            .volume_data
            .insert(target.clone(), b"target".to_vec());
        h.runner
            .restores
            .insert("op_apply_purge".into(), pending_apply_job(apply, h.now));

        let mut next = assignment(vec![]);
        next.container_deletions = vec![ContainerDeletion {
            tenant_id: "t1".into(),
            container_id: "c1".into(),
            volume_id: Some("vol_1".into()),
            revision: 2,
        }];
        h.runner.set_assignment(next, Inputs::default());
        let calls = h.tick(Duration::from_secs(1)).await;
        assert!(
            !calls.iter().any(|c| c.starts_with("volume-remove")),
            "purged mid-restore: {calls:?}"
        );
        assert!(h.docker.state().volumes.contains_key(&target));

        h.runner
            .restores
            .remove("op_apply_purge")
            .unwrap()
            .handle
            .abort();
        let calls = h.tick(Duration::from_secs(1)).await;
        assert!(
            calls.iter().any(|c| c.starts_with("volume-remove")),
            "purge never resumed: {calls:?}"
        );
    }

    #[tokio::test]
    async fn require_empty_refuses_a_nonempty_target_before_copying() {
        let mut prepared = prepare_restore("op_prepare_require_empty").await;
        let prepare_request: RestoreRequest = serde_json::from_slice(
            &std::fs::read(prepared.dir.join("op_prepare_require_empty.request.json")).unwrap(),
        )
        .unwrap();
        let original = b"operator data that must not be swapped".to_vec();
        let target = seed_target(
            &prepared.harness,
            &prepared.spec,
            &prepare_request,
            &original,
        );
        let mut request =
            apply_request(&prepared, "op_apply_require_empty", &prepare_request.sha256);
        request.bytes = prepare_request.bytes;
        request.apply_mode = "require-empty".into();
        drop_restore_request(&prepared.harness, &request);
        let result = settle_restore(
            &mut prepared.harness,
            &prepared.dir,
            "op_apply_require_empty",
        )
        .await;
        assert_eq!(result.status, "FAILED");
        assert_eq!(result.code.as_deref(), Some(volume_restore::E_CONFLICT));
        assert_eq!(
            prepared.harness.docker.state().volume_data.get(&target),
            Some(&original),
            "require-empty overwrote a nonempty target"
        );
        let pre = volume_restore::pre_restore_volume_name(&request);
        assert!(
            !prepared.harness.docker.state().volumes.contains_key(&pre),
            "refused require-empty apply kept a partial pre-restore copy"
        );
    }

    #[tokio::test]
    async fn require_empty_applies_to_an_absent_target() {
        let mut prepared = prepare_restore("op_prepare_empty_target").await;
        let prepare_request: RestoreRequest = serde_json::from_slice(
            &std::fs::read(prepared.dir.join("op_prepare_empty_target.request.json")).unwrap(),
        )
        .unwrap();
        let target = volume_restore::target_volume_name(&prepare_request);
        assert!(
            !prepared
                .harness
                .docker
                .state()
                .volumes
                .contains_key(&target),
            "test setup unexpectedly created the target"
        );
        let mut request =
            apply_request(&prepared, "op_apply_empty_target", &prepare_request.sha256);
        request.bytes = prepare_request.bytes;
        request.apply_mode = "require-empty".into();
        drop_restore_request(&prepared.harness, &request);
        let result = settle_restore(
            &mut prepared.harness,
            &prepared.dir,
            "op_apply_empty_target",
        )
        .await;
        assert_eq!(
            result.status,
            "DONE",
            "{}",
            serde_json::to_string(&result).unwrap()
        );
        assert_eq!(
            prepared.harness.docker.state().volume_data.get(&target),
            Some(&prepared.stage_tar)
        );
    }

    /// Crash recovery: once the snapshot journal exists, the pre-restore
    /// volume is complete and must not be overwritten by the partial target
    /// left behind. Resume uses it only as rollback evidence and re-copies
    /// the validated stage.
    #[tokio::test]
    async fn apply_resume_after_snapshot_does_not_overwrite_prerestore_copy() {
        let mut prepared = prepare_restore("op_prepare_resume").await;
        let prepare_request: RestoreRequest = serde_json::from_slice(
            &std::fs::read(prepared.dir.join("op_prepare_resume.request.json")).unwrap(),
        )
        .unwrap();
        let mut request = apply_request(&prepared, "op_apply_resume", &prepare_request.sha256);
        request.bytes = prepare_request.bytes;
        let target = volume_restore::target_volume_name(&request);
        let pre = volume_restore::pre_restore_volume_name(&request);
        let original = b"complete pre-restore snapshot".to_vec();
        let partial = b"partial target after crash".to_vec();
        seed_target(&prepared.harness, &prepared.spec, &request, &partial);
        prepared.harness.docker.state().volumes.insert(
            pre.clone(),
            volume_restore::pre_restore_labels(&request, volume_restore::unix_ms() + 86_400_000),
        );
        prepared
            .harness
            .docker
            .state()
            .volume_data
            .insert(pre.clone(), original.clone());
        let state = volume_restore::ApplyState {
            op_id: request.op_id.clone(),
            restore_id: request.restore_id.clone(),
            stage_id: prepared.stage.clone(),
            target_volume: target.clone(),
            pre_restore_volume: pre.clone(),
            status: "snapshot".into(),
            target_root: None,
        };
        std::fs::write(
            prepared.dir.join(format!(
                "op_apply_resume{}",
                volume_restore::APPLY_STATE_SUFFIX
            )),
            serde_json::to_vec(&state).unwrap(),
        )
        .unwrap();

        drop_restore_request(&prepared.harness, &request);
        let result = settle_restore(&mut prepared.harness, &prepared.dir, "op_apply_resume").await;
        assert_eq!(
            result.status,
            "DONE",
            "{}",
            serde_json::to_string(&result).unwrap()
        );
        assert_eq!(
            prepared.harness.docker.state().volume_data.get(&pre),
            Some(&original),
            "resume overwrote complete rollback evidence with the partial target"
        );
        assert_eq!(
            prepared.harness.docker.state().volume_data.get(&target),
            Some(&prepared.stage_tar),
            "resume did not finish the staged swap"
        );
    }

    #[tokio::test]
    async fn repeated_apply_after_success_is_idempotent() {
        let mut prepared = prepare_restore("op_prepare_idempotent").await;
        let prepare_request: RestoreRequest = serde_json::from_slice(
            &std::fs::read(prepared.dir.join("op_prepare_idempotent.request.json")).unwrap(),
        )
        .unwrap();
        let original = b"idempotent original".to_vec();
        let target = seed_target(
            &prepared.harness,
            &prepared.spec,
            &prepare_request,
            &original,
        );
        let mut request = apply_request(&prepared, "op_apply_idempotent", &prepare_request.sha256);
        request.bytes = prepare_request.bytes;
        drop_restore_request(&prepared.harness, &request);
        let first =
            settle_restore(&mut prepared.harness, &prepared.dir, "op_apply_idempotent").await;
        assert_eq!(first.status, "DONE");
        let result_path = prepared.dir.join(format!(
            "op_apply_idempotent{}",
            volume_restore::RESULT_SUFFIX
        ));
        std::fs::remove_file(&result_path).unwrap();
        let second =
            settle_restore(&mut prepared.harness, &prepared.dir, "op_apply_idempotent").await;
        assert_eq!(
            second.status,
            "DONE",
            "{}",
            serde_json::to_string(&second).unwrap()
        );
        assert_eq!(second.pre_restore_volume, first.pre_restore_volume);
        assert_eq!(
            prepared.harness.docker.state().volume_data.get(&target),
            Some(&prepared.stage_tar),
            "idempotent apply changed the completed target"
        );
    }

    /// The swap applies the archive's root ownership/mode to the target
    /// before some failures can surface (here the chmod fails after the chown
    /// succeeded). Rollback must restore the original root metadata captured
    /// before the snapshot, not just the contents.
    #[tokio::test]
    async fn failed_root_metadata_apply_rolls_back_target_root_metadata() {
        let mut prepared = prepare_restore("op_prepare_root_rollback").await;
        let prepare_request: RestoreRequest = serde_json::from_slice(
            &std::fs::read(prepared.dir.join("op_prepare_root_rollback.request.json")).unwrap(),
        )
        .unwrap();
        let original = b"original bytes behind root rollback".to_vec();
        let target = seed_target(
            &prepared.harness,
            &prepared.spec,
            &prepare_request,
            &original,
        );
        prepared
            .harness
            .docker
            .state()
            .volume_roots
            .insert(target.clone(), (555, 666, 0o700));
        prepared
            .harness
            .docker
            .state()
            .exec_exit_failures
            .push(("chmod 750 /dst".into(), 1));
        let mut request =
            apply_request(&prepared, "op_apply_root_rollback", &prepare_request.sha256);
        request.bytes = prepare_request.bytes;
        drop_restore_request(&prepared.harness, &request);
        let result = settle_restore(
            &mut prepared.harness,
            &prepared.dir,
            "op_apply_root_rollback",
        )
        .await;
        assert_eq!(result.status, "FAILED", "{result:?}");
        assert_eq!(result.code.as_deref(), Some(volume_restore::E_APPLY));
        let state = prepared.harness.docker.state();
        assert_eq!(
            state.volume_data.get(&target),
            Some(&original),
            "rollback did not restore the original target bytes"
        );
        assert_eq!(
            state.volume_roots.get(&target),
            Some(&(555, 666, 0o700)),
            "rollback left the archive root metadata on the target"
        );
        let execs: Vec<String> = state
            .execs
            .iter()
            .filter(|(name, _)| name == &volume_restore::helper_name("op_apply_root_rollback"))
            .map(|(_, argv)| argv.join(" "))
            .collect();
        assert!(
            execs
                .iter()
                .any(|argv| argv == "timeout 25 stat -c %u %g %a /dst"),
            "target root was not captured before the snapshot: {execs:?}"
        );
        assert!(
            execs
                .iter()
                .any(|argv| argv == "timeout 25 chown 555:666 /dst"),
            "rollback did not restore root ownership: {execs:?}"
        );
        assert!(
            execs.iter().any(|argv| argv == "timeout 25 chmod 700 /dst"),
            "rollback did not restore root mode: {execs:?}"
        );
    }

    /// After a failed swap rolls the target back to the original bytes, the
    /// journal returns to `snapshot` status and a retry under a new op id may
    /// proceed against the restored target.
    #[tokio::test]
    async fn new_op_may_retry_after_rolled_back_swap() {
        let mut prepared = prepare_restore("op_prepare_retry_after_rollback").await;
        let prepare_request: RestoreRequest = serde_json::from_slice(
            &std::fs::read(
                prepared
                    .dir
                    .join("op_prepare_retry_after_rollback.request.json"),
            )
            .unwrap(),
        )
        .unwrap();
        let original = b"bytes restored by rollback".to_vec();
        let target = seed_target(
            &prepared.harness,
            &prepared.spec,
            &prepare_request,
            &original,
        );
        prepared
            .harness
            .docker
            .state()
            .exec_exit_failures
            .push(("cp -a /src/. /dst/".into(), 1));
        let mut first = apply_request(&prepared, "op_apply_first_attempt", &prepare_request.sha256);
        first.bytes = prepare_request.bytes;
        drop_restore_request(&prepared.harness, &first);
        let failed = settle_restore(
            &mut prepared.harness,
            &prepared.dir,
            "op_apply_first_attempt",
        )
        .await;
        assert_eq!(failed.status, "FAILED", "{failed:?}");
        assert_eq!(
            prepared.harness.docker.state().volume_data.get(&target),
            Some(&original)
        );
        let journal: volume_restore::ApplyState = serde_json::from_slice(
            &std::fs::read(prepared.dir.join(format!(
                "op_apply_first_attempt{}",
                volume_restore::APPLY_STATE_SUFFIX
            )))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            journal.status, "snapshot",
            "rolled-back journal must not stay in swap status"
        );

        prepared.harness.docker.state().exec_exit_failures.clear();
        let mut retry = apply_request(
            &prepared,
            "op_apply_second_attempt",
            &prepare_request.sha256,
        );
        retry.bytes = prepare_request.bytes;
        let retry_pre = volume_restore::pre_restore_volume_name(&retry);
        drop_restore_request(&prepared.harness, &retry);
        let applied = settle_restore(
            &mut prepared.harness,
            &prepared.dir,
            "op_apply_second_attempt",
        )
        .await;
        assert_eq!(applied.status, "DONE", "{applied:?}");
        assert_eq!(
            applied.pre_restore_volume.as_deref(),
            Some(retry_pre.as_str())
        );
        let state = prepared.harness.docker.state();
        assert_eq!(state.volume_data.get(&target), Some(&prepared.stage_tar));
        assert_eq!(
            state.volume_data.get(&retry_pre),
            Some(&original),
            "retry snapshotted something other than the rolled-back target"
        );
    }

    /// Apply must refuse before the snapshot when free space cannot cover the
    /// target snapshot plus the staged copy, leaving the target untouched and
    /// creating no pre-restore volume.
    #[tokio::test]
    async fn apply_refuses_without_space_for_snapshot_and_stage_before_writing() {
        fn limited(_: &std::path::Path) -> std::io::Result<u64> {
            Ok(2 * 1024 * 1024 * 1024)
        }
        let mut prepared = prepare_restore("op_prepare_space").await;
        let prepare_request: RestoreRequest = serde_json::from_slice(
            &std::fs::read(prepared.dir.join("op_prepare_space.request.json")).unwrap(),
        )
        .unwrap();
        let original = b"target that must not be cleared".to_vec();
        let target = seed_target(
            &prepared.harness,
            &prepared.spec,
            &prepare_request,
            &original,
        );
        prepared.harness.runner.free_space = limited;
        {
            let mut state = prepared.harness.docker.state();
            state
                .volume_sizes
                .insert(target.clone(), 3 * 1024 * 1024 * 1024);
            state
                .volume_sizes
                .insert(prepared.stage.clone(), 1024 * 1024 * 1024);
        }
        let mut request = apply_request(&prepared, "op_apply_space", &prepare_request.sha256);
        request.bytes = prepare_request.bytes;
        let pre = volume_restore::pre_restore_volume_name(&request);
        drop_restore_request(&prepared.harness, &request);
        let result = settle_restore(&mut prepared.harness, &prepared.dir, "op_apply_space").await;
        assert_eq!(result.status, "FAILED", "{result:?}");
        assert_eq!(result.code.as_deref(), Some(volume_restore::E_NO_SPACE));
        assert!(
            result
                .message
                .as_deref()
                .unwrap_or_default()
                .contains("before snapshot"),
            "{}",
            result.message.as_deref().unwrap_or_default()
        );
        let state = prepared.harness.docker.state();
        assert_eq!(
            state.volume_data.get(&target),
            Some(&original),
            "space refusal modified the target"
        );
        assert!(
            !state.volumes.contains_key(&pre),
            "space refusal created a pre-restore volume"
        );
    }

    /// A new apply op must not snapshot a target a crashed prior op left
    /// half-written mid-swap; it refuses and names the older pre-restore
    /// volume that still holds the original bytes.
    #[tokio::test]
    async fn new_apply_op_is_refused_while_prior_op_is_mid_swap() {
        let mut prepared = prepare_restore("op_prepare_mid_swap").await;
        let prepare_request: RestoreRequest = serde_json::from_slice(
            &std::fs::read(prepared.dir.join("op_prepare_mid_swap.request.json")).unwrap(),
        )
        .unwrap();
        let mut crashed = apply_request(&prepared, "op_apply_crashed", &prepare_request.sha256);
        crashed.bytes = prepare_request.bytes;
        let old_pre = volume_restore::pre_restore_volume_name(&crashed);
        let original = b"original bytes in the older snapshot".to_vec();
        let partial = b"half-written target".to_vec();
        let target = seed_target(&prepared.harness, &prepared.spec, &crashed, &partial);
        prepared.harness.docker.state().volumes.insert(
            old_pre.clone(),
            volume_restore::pre_restore_labels(&crashed, volume_restore::unix_ms() + 86_400_000),
        );
        prepared
            .harness
            .docker
            .state()
            .volume_data
            .insert(old_pre.clone(), original.clone());
        let state = volume_restore::ApplyState {
            op_id: crashed.op_id.clone(),
            restore_id: crashed.restore_id.clone(),
            stage_id: prepared.stage.clone(),
            target_volume: target.clone(),
            pre_restore_volume: old_pre.clone(),
            status: "swap".into(),
            target_root: None,
        };
        std::fs::write(
            prepared.dir.join(format!(
                "op_apply_crashed{}",
                volume_restore::APPLY_STATE_SUFFIX
            )),
            serde_json::to_vec(&state).unwrap(),
        )
        .unwrap();

        let mut request = apply_request(&prepared, "op_apply_new_op", &prepare_request.sha256);
        request.bytes = prepare_request.bytes;
        let new_pre = volume_restore::pre_restore_volume_name(&request);
        drop_restore_request(&prepared.harness, &request);
        let result = settle_restore(&mut prepared.harness, &prepared.dir, "op_apply_new_op").await;
        assert_eq!(result.status, "FAILED", "{result:?}");
        assert_eq!(result.code.as_deref(), Some(volume_restore::E_CONFLICT));
        assert!(
            result
                .message
                .as_deref()
                .unwrap_or_default()
                .contains(&old_pre),
            "refusal must surface the older pre-restore volume: {}",
            result.message.as_deref().unwrap_or_default()
        );
        let docker_state = prepared.harness.docker.state();
        assert_eq!(
            docker_state.volume_data.get(&target),
            Some(&partial),
            "refused new op modified the half-written target"
        );
        assert_eq!(
            docker_state.volume_data.get(&old_pre),
            Some(&original),
            "older pre-restore snapshot was overwritten"
        );
        assert!(
            !docker_state.volumes.contains_key(&new_pre),
            "refused new op created its own pre-restore volume"
        );
    }

    /// A replacement prepare op for the same restore and archive digest
    /// reuses the validated stage instead of conflicting forever on the first
    /// op's pinned op id (its spool is not even re-read).
    #[tokio::test]
    async fn prepare_retry_with_new_op_reuses_validated_stage() {
        let mut prepared = prepare_restore("op_prepare_first").await;
        let prepare_request: RestoreRequest = serde_json::from_slice(
            &std::fs::read(prepared.dir.join("op_prepare_first.request.json")).unwrap(),
        )
        .unwrap();
        std::fs::write(
            prepared.dir.join("op_prepare_retry_new.tar.zst.age"),
            b"not the archive",
        )
        .unwrap();
        let request = restore_request(
            "op_prepare_retry_new",
            "prepare",
            &prepared.identity,
            prepare_request.bytes,
            &prepare_request.sha256,
            None,
        );
        drop_restore_request(&prepared.harness, &request);
        let result =
            settle_restore(&mut prepared.harness, &prepared.dir, "op_prepare_retry_new").await;
        assert_eq!(result.status, "DONE", "{result:?}");
        assert_eq!(result.stage_id.as_deref(), Some(prepared.stage.as_str()));
        assert_eq!(result.bytes, prepared.result.bytes);
        assert_eq!(result.file_count, prepared.result.file_count);
        assert_eq!(
            prepared
                .harness
                .docker
                .state()
                .volume_data
                .get(&prepared.stage),
            Some(&prepared.stage_tar),
            "stage contents changed on a new-op prepare retry"
        );
    }

    /// Once apply succeeded and the container was restarted, replaying the
    /// same apply op returns the original result instead of conflicting on
    /// the now-running desired state.
    #[tokio::test]
    async fn repeated_apply_after_container_restart_returns_original_result() {
        let (mut prepared, first, target, _, _) = prepare_then_apply("op_apply_replay").await;
        assert_eq!(first.status, "DONE", "{first:?}");
        let result_path = prepared
            .dir
            .join(format!("op_apply_replay{}", volume_restore::RESULT_SUFFIX));
        std::fs::remove_file(&result_path).unwrap();
        let mut running_spec = prepared.spec.clone();
        running_spec.stopped = false;
        prepared
            .harness
            .runner
            .set_assignment(assignment(vec![running_spec]), Inputs::default());
        let second = settle_restore(&mut prepared.harness, &prepared.dir, "op_apply_replay").await;
        assert_eq!(second.status, "DONE", "{second:?}");
        assert_eq!(second.pre_restore_volume, first.pre_restore_volume);
        assert_eq!(
            prepared.harness.docker.state().volume_data.get(&target),
            Some(&prepared.stage_tar),
            "replay after restart changed the completed target"
        );
    }

    /// Abandoning an apply that failed mid-swap keeps its journal (the only
    /// pointer to the pre-restore volume with the original bytes); abandoning
    /// one that never started the swap drops it.
    #[tokio::test]
    async fn abandoned_apply_keeps_swap_journal_but_drops_snapshot_journal() {
        for (status, retained) in [("swap", true), ("snapshot", false)] {
            let mut h = restore_harness();
            let spec = restore_spec();
            h.runner
                .set_assignment(assignment(vec![spec]), Inputs::default());
            let identity = age::x25519::Identity::generate();
            let request = restore_request(
                "op_apply_abandon",
                "apply",
                &identity,
                1,
                &"0".repeat(64),
                Some("ofrestore-stage".into()),
            );
            let dir = drop_restore_request(&h, &request);
            let state = volume_restore::ApplyState {
                op_id: request.op_id.clone(),
                restore_id: request.restore_id.clone(),
                stage_id: "ofrestore-stage".into(),
                target_volume: volume_restore::target_volume_name(&request),
                pre_restore_volume: volume_restore::pre_restore_volume_name(&request),
                status: status.into(),
                target_root: None,
            };
            let journal = dir.join(format!(
                "op_apply_abandon{}",
                volume_restore::APPLY_STATE_SUFFIX
            ));
            std::fs::write(&journal, serde_json::to_vec(&state).unwrap()).unwrap();
            std::fs::remove_file(dir.join("op_apply_abandon.request.json")).unwrap();
            h.runner
                .finish_restore(
                    &dir,
                    &request,
                    volume_restore::helper_name(&request.op_id),
                    h.now,
                    Err((volume_restore::E_APPLY.into(), "swap failed".into())),
                    h.now,
                )
                .await;
            assert_eq!(
                journal.exists(),
                retained,
                "{status} journal retention after abandon"
            );
            assert!(
                !dir.join("op_apply_abandon.result.json").exists(),
                "abandoned apply wrote a result"
            );
        }

        // A corrupt journal cannot be proven to predate the swap, so abandon
        // retains it too.
        let mut h = restore_harness();
        let identity = age::x25519::Identity::generate();
        let request = restore_request(
            "op_apply_abandon",
            "apply",
            &identity,
            1,
            &"0".repeat(64),
            Some("ofrestore-stage".into()),
        );
        let dir = drop_restore_request(&h, &request);
        let journal = dir.join(format!(
            "op_apply_abandon{}",
            volume_restore::APPLY_STATE_SUFFIX
        ));
        std::fs::write(&journal, b"not json").unwrap();
        std::fs::remove_file(dir.join("op_apply_abandon.request.json")).unwrap();
        h.runner
            .finish_restore(
                &dir,
                &request,
                volume_restore::helper_name(&request.op_id),
                h.now,
                Err((volume_restore::E_APPLY.into(), "swap failed".into())),
                h.now,
            )
            .await;
        assert!(journal.exists(), "corrupt abandon journal was deleted");
    }

    #[tokio::test]
    async fn unknown_target_volume_ownership_conflicts_without_writes() {
        let mut prepared = prepare_restore("op_prepare_unknown_target").await;
        let prepare_request: RestoreRequest = serde_json::from_slice(
            &std::fs::read(prepared.dir.join("op_prepare_unknown_target.request.json")).unwrap(),
        )
        .unwrap();
        let original = b"foreign volume bytes".to_vec();
        let target = volume_restore::target_volume_name(&prepare_request);
        prepared
            .harness
            .docker
            .state()
            .volumes
            .insert(target.clone(), std::collections::BTreeMap::new());
        prepared
            .harness
            .docker
            .state()
            .volume_data
            .insert(target.clone(), original.clone());
        let mut request = apply_request(
            &prepared,
            "op_apply_unknown_target",
            &prepare_request.sha256,
        );
        request.bytes = prepare_request.bytes;
        drop_restore_request(&prepared.harness, &request);
        let result = settle_restore(
            &mut prepared.harness,
            &prepared.dir,
            "op_apply_unknown_target",
        )
        .await;
        assert_eq!(result.status, "FAILED");
        assert_eq!(result.code.as_deref(), Some(volume_restore::E_CONFLICT));
        assert_eq!(
            prepared.harness.docker.state().volume_data.get(&target),
            Some(&original),
            "unknown ownership target was modified"
        );
    }

    #[tokio::test]
    async fn incomplete_stage_from_interrupted_prepare_is_replaced_on_retry() {
        let mut prepared = prepare_restore("op_prepare_crash").await;
        let metadata = volume_restore::metadata_path(&prepared.dir, &prepared.stage);
        std::fs::remove_file(&metadata).unwrap();
        // The retry may be a replacement prepare op after the first op
        // expired. Its op label differs, but absent metadata proves the old
        // stage never became validated apply input.
        let (bytes, sha256) = write_restore_archive(
            &prepared.dir,
            "op_prepare_retry",
            restore_payload_tar(),
            prepared.identity.to_public(),
        )
        .await;
        let request = restore_request(
            "op_prepare_retry",
            "prepare",
            &prepared.identity,
            bytes,
            &sha256,
            None,
        );
        drop_restore_request(&prepared.harness, &request);
        let result = settle_restore(&mut prepared.harness, &prepared.dir, "op_prepare_retry").await;
        assert_eq!(
            result.status,
            "DONE",
            "{}",
            serde_json::to_string(&result).unwrap()
        );
        assert_eq!(result.stage_id.as_deref(), Some(prepared.stage.as_str()));
        let labels = prepared
            .harness
            .docker
            .state()
            .volumes
            .get(&prepared.stage)
            .unwrap()
            .clone();
        assert_eq!(
            labels.get(volume_restore::LABEL_RESTORE_OP),
            Some(&"op_prepare_retry".to_string())
        );
    }

    #[tokio::test]
    async fn expired_owned_pre_restore_volume_is_swept_but_future_or_foreign_is_kept() {
        let mut h = restore_harness();
        let identity = age::x25519::Identity::generate();
        let request = restore_request(
            "op_apply_pre_expire",
            "apply",
            &identity,
            1,
            &"0".repeat(64),
            Some("ofrestore-stage".into()),
        );
        let expired_name = volume_restore::pre_restore_volume_name(&request);
        let mut expired_labels =
            volume_restore::pre_restore_labels(&request, volume_restore::unix_ms() - 1_000);
        h.docker
            .state()
            .volumes
            .insert(expired_name.clone(), expired_labels.clone());
        h.docker
            .state()
            .volume_data
            .insert(expired_name.clone(), b"old snapshot".to_vec());

        let future_labels =
            volume_restore::pre_restore_labels(&request, volume_restore::unix_ms() + 86_400_000);
        let future_name = format!("{expired_name}-future");
        h.docker
            .state()
            .volumes
            .insert(future_name.clone(), future_labels);

        expired_labels.remove(volume_restore::LABEL_PRERESTORE_OP);
        let foreign_name = format!("{expired_name}-foreign");
        h.docker
            .state()
            .volumes
            .insert(foreign_name.clone(), expired_labels);

        h.runner.tick_restores(h.now).await;
        let state = h.docker.state();
        assert!(
            !state.volumes.contains_key(&expired_name),
            "expired owned pre-restore volume survived"
        );
        assert!(
            state.volumes.contains_key(&future_name),
            "unexpired pre-restore volume was swept"
        );
        assert!(
            state.volumes.contains_key(&foreign_name),
            "ownership-mismatched volume was swept"
        );
    }

    #[tokio::test]
    async fn shared_network_is_ensured_once_per_tick() {
        let mut h = Harness::new();
        let specs = (1..=4).map(stateless).collect();
        h.runner
            .set_assignment(assignment(specs), Inputs::default());
        h.tick(Duration::ZERO).await;
        assert_eq!(h.docker.state().network_ensures, 1);
    }

    #[test]
    fn host_settings_and_halt_state_advance_only_after_persistence() {
        let mut h = Harness::new();
        let settings_path = h.runner.host_settings_path();
        std::fs::create_dir(&settings_path).unwrap();
        h.runner.sync_host_settings_file();
        assert!(h.runner.recorded_host_settings.is_none());
        std::fs::remove_dir(&settings_path).unwrap();
        h.runner.sync_host_settings_file();
        assert!(h.runner.recorded_host_settings.is_some());
        assert!(settings_path.is_file());

        let halt = HostHalt {
            target_host_hash: "host".into(),
            key: ("t1".into(), "c1".into()),
            deployment_id: "d1".into(),
            app_hash: "app".into(),
            error: "migration failed".into(),
        };
        let halt_path = h.runner.host_rollout_path();
        std::fs::create_dir(&halt_path).unwrap();
        h.runner.set_host_halt(halt.clone());
        assert!(h.runner.host_halt.is_none());
        std::fs::remove_dir(&halt_path).unwrap();
        h.runner.set_host_halt(halt);
        assert!(h.runner.host_halt.is_some());
        assert!(halt_path.is_file());

        std::fs::remove_file(&halt_path).unwrap();
        std::fs::create_dir(&halt_path).unwrap();
        h.runner.clear_host_halt();
        assert!(h.runner.host_halt.is_some());
        std::fs::remove_dir(&halt_path).unwrap();
        h.runner.clear_host_halt();
        assert!(h.runner.host_halt.is_none());
    }

    #[tokio::test]
    async fn purged_volume_entries_are_pruned_with_the_tombstone() {
        let mut h = Harness::new();
        let mut with_tombstone = assignment(vec![]);
        with_tombstone.container_deletions.push(ContainerDeletion {
            tenant_id: "t1".into(),
            container_id: "gone".into(),
            volume_id: Some("vol_gone".into()),
            revision: 7,
        });
        h.runner.set_assignment(with_tombstone, Inputs::default());
        h.tick(Duration::ZERO).await;
        assert_eq!(h.runner.purged_volumes.len(), 1);

        h.runner
            .set_assignment(assignment(vec![]), Inputs::default());
        h.tick(Duration::ZERO).await;
        assert!(h.runner.purged_volumes.is_empty());
    }

    #[tokio::test]
    async fn failed_restart_start_uses_backoff() {
        let mut h = Harness::new();
        h.runner
            .set_assignment(assignment(vec![stateless(1)]), Inputs::default());
        let initial_calls = h.tick(Duration::ZERO).await;
        let name = live_containers(&h, "c1")[0].clone();
        let initial_starts = count_calls(&initial_calls, "start ");
        assert_eq!(initial_starts, 1);

        {
            let mut state = h.docker.state();
            let container = state.containers.get_mut(&name).unwrap();
            container.running = false;
            container.exit_code = 1;
            state.fail_start = true;
        }
        h.tick(Duration::ZERO).await;
        let due_failure_calls = h.tick(Duration::from_secs(1)).await;
        assert_eq!(count_calls(&due_failure_calls, "start "), 1);

        let immediate_calls = h.tick(Duration::ZERO).await;
        assert_eq!(count_calls(&immediate_calls, "start "), 0);
        let instance = &h.runner.containers[&("t1".into(), "c1".into())].instances[0];
        assert_eq!(instance.state, InstanceState::Backoff);
        assert!(instance.next_restart.is_some());
    }

    #[tokio::test]
    async fn volume_replacement_waits_for_uncertain_retirement() {
        let mut h = Harness::new();
        let original = with_volume(stateless(1));
        h.runner
            .set_assignment(assignment(vec![original]), Inputs::default());
        h.tick(Duration::ZERO).await;
        let old = live_containers(&h, "c1")[0].clone();

        {
            let mut state = h.docker.state();
            state.fail_stop = true;
            state.fail_remove = true;
        }
        let mut replacement = with_volume(stateless(1));
        replacement.deployment_id = "d2".into();
        h.runner
            .set_assignment(assignment(vec![replacement]), Inputs::default());
        h.tick(Duration::ZERO).await;
        assert_eq!(live_containers(&h, "c1"), vec![old.clone()]);
        assert_eq!(running_containers(&h, "c1"), 1);
        assert!(h.docker.state().containers[&old].running);
        let state = &h.runner.containers[&("t1".into(), "c1".into())];
        assert_eq!(state.retiring.len(), 1);
        assert!(state.error.is_some());
        let stops_after_first_failure = h.docker.state().stops.len();

        h.tick(Duration::ZERO).await;
        assert_eq!(h.docker.state().stops.len(), stops_after_first_failure);
        h.tick(Duration::from_secs(1)).await;
        assert_eq!(h.docker.state().stops.len(), stops_after_first_failure + 1);
        assert_eq!(live_containers(&h, "c1"), vec![old.clone()]);

        {
            let mut state = h.docker.state();
            state.fail_stop = false;
            state.fail_remove = false;
        }
        h.tick(Duration::from_secs(2)).await;
        let live = live_containers(&h, "c1");
        assert_eq!(live.len(), 1);
        assert_ne!(live[0], old);
        assert_eq!(running_containers(&h, "c1"), 1);
        let state = &h.runner.containers[&("t1".into(), "c1".into())];
        assert!(state.retiring.is_empty());
        assert!(state.retirements.is_empty());
    }

    #[tokio::test]
    async fn confirmed_stopped_volume_retirement_allows_replacement() {
        let mut h = Harness::new();
        let original = with_volume(stateless(1));
        h.runner
            .set_assignment(assignment(vec![original]), Inputs::default());
        h.tick(Duration::ZERO).await;
        let old = live_containers(&h, "c1")[0].clone();

        h.docker.state().fail_remove = true;
        let mut replacement = with_volume(stateless(1));
        replacement.deployment_id = "d2".into();
        h.runner
            .set_assignment(assignment(vec![replacement]), Inputs::default());
        h.tick(Duration::ZERO).await;
        assert_eq!(live_containers(&h, "c1").len(), 2);
        assert_eq!(running_containers(&h, "c1"), 1);
        assert!(!h.docker.state().containers[&old].running);
        let state = &h.runner.containers[&("t1".into(), "c1".into())];
        assert_eq!(state.retiring.len(), 1);
        assert!(state.retirements[&old].confirmed_stopped);

        h.docker.state().fail_remove = false;
        h.tick(Duration::from_secs(1)).await;
        let live = live_containers(&h, "c1");
        assert_eq!(live.len(), 1);
        assert_ne!(live[0], old);
    }

    #[tokio::test]
    async fn slow_image_pull_does_not_block_the_reconcile_tick() {
        let mut h = Harness::new();
        h.docker.state().pull_delay = Duration::from_millis(250);
        h.runner
            .set_assignment(assignment(vec![stateless(1)]), Inputs::default());
        h.tick(Duration::ZERO).await;
        assert!(live_containers(&h, "c1").is_empty());
        assert!(!h.runner.image_preparation_jobs.is_empty());

        tokio::time::sleep(Duration::from_millis(300)).await;
        h.tick(Duration::ZERO).await;
        assert_eq!(live_containers(&h, "c1").len(), 1);
    }

    #[tokio::test]
    async fn concurrent_image_preparation_is_bounded() {
        let mut h = Harness::new();
        h.docker.state().pull_delay = Duration::from_millis(200);
        let specs: Vec<_> = (1..=5)
            .map(|index| {
                let mut spec = stateless(index);
                spec.image = format!("ghcr.io/acme/api@sha256:{index:064x}");
                spec
            })
            .collect();
        h.runner
            .set_assignment(assignment(specs), Inputs::default());
        h.tick(Duration::ZERO).await;
        assert_eq!(h.runner.image_preparation_jobs.len(), 5);
        assert!(live_containers(&h, "c1").is_empty());
        assert_eq!(h.docker.state().active_pulls, IMAGE_PREPARATION_CONCURRENCY);
        assert_eq!(
            h.docker.state().max_active_pulls,
            IMAGE_PREPARATION_CONCURRENCY
        );
    }

    #[test]
    fn read_bounded_stops_at_the_cap_plus_one() {
        let mut reader = std::io::Cursor::new(vec![b' '; 100]);
        let error = read_bounded(&mut reader, 16, "assignment").unwrap_err();
        assert!(error.contains("read size bound"), "{error}");
        assert_eq!(reader.position(), 17);
    }

    #[test]
    fn oversized_assignment_is_rejected_by_the_bounded_read() {
        let mut h = Harness::new();
        let path = h.runner.config.standalone_dir.join(ASSIGNMENT_FILE);
        std::fs::write(
            &path,
            vec![b' '; usize::try_from(MAX_ASSIGNMENT_BYTES).unwrap() + 1],
        )
        .unwrap();
        h.runner.load_assignment();
        assert!(h.runner.assignment.is_none());
        assert!(h
            .runner
            .assignment_error
            .as_deref()
            .is_some_and(|error| error.contains("read size bound")));
    }
}
