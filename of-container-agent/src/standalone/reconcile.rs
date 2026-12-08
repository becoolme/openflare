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

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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
    StandaloneContainerDesired,
};
use super::naming;
use super::proxy::{PortKey, ProxyRegistry};
use super::public_tcp::{
    exposure_status, read_ingress_status, PublicTcpMap, PublicTcpMapEntry, PublicTcpMapWriter,
    PUBLIC_TCP_VERSION,
};
use super::status::{
    ContainerStatus, InstanceStatus, PublicTcpExposureStatus, StatusFile, StatusWriter,
};
use super::tar::{self, TarFile};
use super::volume_backup::{self, Archived, BackupRequest, BackupResult};
use super::{Mode, RunnerConfig, ASSIGNMENT_FILE, IPAM_FILE, STATUS_FILE};
use crate::firewall::standalone::{FirewallApi, FirewallNetwork};

pub const BACKOFF_CAP: Duration = Duration::from_secs(300);

pub fn backoff(step: u32) -> Duration {
    Duration::from_secs(1u64 << step.min(9)).min(BACKOFF_CAP)
}

type Key = (String, String);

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
    restarts: u32,
    backoff_step: u32,
    started_at: Instant,
    started_unix: Option<u64>,
    last_exit: Option<i64>,
    next_restart: Option<Instant>,
    next_probe: Instant,
    failures: u32,
    secret_volume: Option<String>,
}

#[derive(Default)]
struct ContainerState {
    generation: u64,
    instances: Vec<Instance>,
    error: Option<String>,
    create_failures: u32,
    next_create: Option<Instant>,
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
    /// In-flight mediated exec jobs by op id.
    execs: BTreeMap<String, ExecJob>,
    free_space: volume_backup::FreeSpace,
    /// How old a file of an op without a live job must be before
    /// [`volume_backup::sweep_orphans`] removes it.
    orphan_ttl: Duration,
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
    handle: tokio::task::JoinHandle<Result<Archived, (String, String)>>,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl<D: DockerApi, F: FirewallApi, P: Prober> Runner<D, F, P> {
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
            execs: BTreeMap::new(),
            free_space: volume_backup::free_bytes,
            orphan_ttl: volume_backup::ORPHAN_TTL,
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
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
            Err(error) => {
                self.assignment_error = Some(format!("assignment unreadable: {error}"));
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
                for instance in std::mem::take(&mut state.instances) {
                    self.retire(&instance).await;
                }
            }
        }

        // 2. Networks for every desired container.
        for spec in desired.values() {
            if let Err(error) = self.ensure_network(&spec.network_id).await {
                tracing::warn!(%error, network = %spec.network_id, "network setup failed");
            }
        }

        // 3. Supervise existing instances (exits, restarts, health).
        let keys: Vec<Key> = self.containers.keys().cloned().collect();
        for key in &keys {
            if self.held(key) {
                continue;
            }
            self.supervise(key, now).await;
        }

        // 4. Roll every desired container towards its target.
        for (key, spec) in &desired {
            if self.held(key) {
                continue;
            }
            let net_egress = egress
                .get(&spec.network_id)
                .copied()
                .unwrap_or(Egress::None);
            self.roll(key, spec, net_egress, &egress, now).await;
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
        let exposures = self.write_public_tcp_map(&assignment);
        self.write_status_for(&assignment, &desired, exposures);
        self.write_gateway_map(&assignment, &desired);
    }

    /// A `stopContainer` backup is running for this container.
    fn held(&self, key: &Key) -> bool {
        self.backups
            .values()
            .any(|job| job.request.stop_container && &job.key == key)
    }

    async fn adopt(&mut self, now: Instant) -> std::io::Result<()> {
        let listed = self.docker.list_instances().await?;
        for item in listed {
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
            let state = self.containers.entry((tenant, container)).or_default();
            if let Some(generation) = naming::instance_generation(&item.name) {
                state.generation = state.generation.max(generation + 1);
            }
            let ports = label(naming::LABEL_PORTS)
                .map(|value| naming::decode_ports(&value))
                .unwrap_or_default();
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
                restarts: 0,
                backoff_step: 0,
                started_at: now,
                started_unix: None,
                last_exit: None,
                next_restart: (!item.running).then_some(now),
                next_probe: now,
                failures: 0,
                secret_volume,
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

    fn target_hash(
        &self,
        tenant: &str,
        spec: &StandaloneContainerDesired,
    ) -> Result<String, String> {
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
        // place and never force a replacement.
        let mut body_spec = spec.clone();
        body_spec.replicas = 1;
        body_spec.routes.clear();
        body_spec.health_check = None;
        body_spec.restart_policy = RestartPolicy::Always;
        let mut hashed = json!({
            "spec": body_spec,
            "resolved": hex::encode(secrets.finalize()),
            "runtime": self.config.runtime,
            "quota": self.config.enforce_disk_quota,
            "dns": self.config.dns,
        });
        // Only present with the gateway on, so enabling it replaces
        // instances (new resolver) while existing hashes stay stable.
        if self.gateway.is_some() {
            hashed["gatewayDns"] = json!(true);
        }
        Ok(naming::spec_hash(&hashed))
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
                        self.docker.start(&instance.name).await?;
                        instance.restarts += 1;
                        instance.state = InstanceState::Starting;
                        instance.started_at = now;
                        instance.started_unix = Some(unix_now());
                        instance.next_probe = now;
                        instance.failures = 0;
                        instance.next_restart = None;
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
                if instance.state == InstanceState::Starting
                    && now.saturating_duration_since(instance.started_at)
                        >= self.config.default_start_grace
                {
                    instance.state = InstanceState::Ready;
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

    async fn roll(
        &mut self,
        key: &Key,
        spec: &StandaloneContainerDesired,
        net_egress: Egress,
        egress: &BTreeMap<String, Egress>,
        now: Instant,
    ) {
        let _ = net_egress;
        let mut state = self.containers.remove(key).unwrap_or_default();
        let target = match self.target_hash(&key.0, spec) {
            Ok(target) => target,
            Err(error) => {
                // Keep whatever runs; never start with a missing secret.
                state.error = Some(error);
                self.containers.insert(key.clone(), state);
                return;
            }
        };
        let is_active = |instance: &Instance| {
            instance.deployment_id == spec.deployment_id && instance.spec_hash == target
        };
        // Active instances adopt the current spec's runtime settings.
        for instance in state.instances.iter_mut().filter(|i| is_active(i)) {
            instance.health = spec.health_check.clone();
            instance.restart_policy = spec.restart_policy;
            instance.ports = spec
                .ports
                .iter()
                .map(|port| (port.name.clone(), port.container_port))
                .collect();
        }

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
        for instance in &retire {
            self.retire_from_container(key, &mut state, instance).await;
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
        if !missing.is_empty() && may_create {
            let mut failed = None;
            for replica in missing {
                match self
                    .start_instance(key, spec, &target, replica, state.generation, egress, now)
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
        } else if missing.is_empty() {
            state.error = None;
        }

        // Switch: once every desired replica of the target is ready, the
        // old set leaves the sockets and is stopped.
        let ready = state
            .instances
            .iter()
            .filter(|i| is_active(i) && i.state == InstanceState::Ready)
            .count() as u32;
        if ready >= spec.replicas {
            let (old, active): (Vec<_>, Vec<_>) =
                state.instances.drain(..).partition(|i| !is_active(i));
            state.instances = active;
            if !old.is_empty() {
                self.containers.insert(key.clone(), state);
                self.update_proxy(key, spec);
                state = self.containers.remove(key).unwrap_or_default();
                for instance in &old {
                    self.retire(instance).await;
                }
            }
        }
        self.containers.insert(key.clone(), state);
    }

    /// Remove `instance` from the container's sockets, then stop it.
    async fn retire_from_container(
        &mut self,
        key: &Key,
        state: &mut ContainerState,
        instance: &Instance,
    ) {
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
        let _ = state;
        self.retire(instance).await;
    }

    async fn retire(&mut self, instance: &Instance) {
        if let Err(error) = self
            .docker
            .stop(&instance.name, self.config.stop_grace)
            .await
        {
            tracing::warn!(%error, instance = %instance.name, "stop failed");
        }
        self.release(instance).await;
    }

    async fn release(&mut self, instance: &Instance) {
        if let Err(error) = self.docker.remove(&instance.name).await {
            tracing::warn!(%error, instance = %instance.name, "remove failed");
            return;
        }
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
        target: &str,
        replica: u32,
        generation: u64,
        egress: &BTreeMap<String, Egress>,
        now: Instant,
    ) -> Result<Instance, String> {
        let name = naming::instance_name(&key.0, &key.1, &spec.deployment_id, replica, generation);
        let auth = match &spec.image_credential_ref {
            Some(reference) => Some(self.inputs.registry_auth(reference, &spec.image)?),
            None => None,
        };
        self.docker
            .ensure_image(&spec.image, auth.as_deref())
            .await
            .map_err(|error| format!("image pull failed: {error}"))?;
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
                spec_hash: target,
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
            spec_hash: target.to_string(),
            ip,
            ports: spec
                .ports
                .iter()
                .map(|port| (port.name.clone(), port.container_port))
                .collect(),
            health: spec.health_check.clone(),
            restart_policy: spec.restart_policy,
            state: InstanceState::Starting,
            restarts: 0,
            backoff_step: 0,
            started_at: now,
            started_unix: Some(unix_now()),
            last_exit: None,
            next_restart: None,
            next_probe: now,
            failures: 0,
            secret_volume: built.secret_volume.clone(),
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
        let Some(state) = self.containers.get(key) else {
            return;
        };
        let target_ready: Vec<&Instance> = state
            .instances
            .iter()
            .filter(|i| i.deployment_id == spec.deployment_id && i.state == InstanceState::Ready)
            .collect();
        // Before the switch the previous deployment keeps serving.
        let serving: Vec<&Instance> = if target_ready.is_empty() {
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

    fn write_status(&mut self) {
        let status = StatusFile {
            revision: 0,
            assignment_error: self.assignment_error.clone(),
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
                            .map(|i| InstanceStatus {
                                id: i.name.clone(),
                                deployment_id: i.deployment_id.clone(),
                                state: i.state.as_str(),
                                restarts: i.restarts,
                                started_at: i.started_unix,
                                last_exit: i.last_exit,
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let ready = instances
                    .iter()
                    .filter(|i| i.deployment_id == spec.deployment_id && i.state == "ready")
                    .count() as u32;
                ContainerStatus {
                    tenant_id: key.0.clone(),
                    container_id: key.1.clone(),
                    deployment_id: spec.deployment_id.clone(),
                    desired_replicas: spec.replicas,
                    ready_replicas: ready,
                    error: state.and_then(|s| s.error.clone()),
                    instances,
                    public_tcp: exposures.remove(key).unwrap_or_default(),
                }
            })
            .collect();
        let status = StatusFile {
            revision: assignment.revision,
            assignment_error: self.assignment_error.clone(),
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
                job.started,
                outcome,
                now,
            )
            .await;
        }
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
        let deployment_id =
            match volume_backup::check_assignment(self.assignment.as_ref(), &request) {
                Ok(spec) => spec.deployment_id.clone(),
                Err((code, message)) => return Self::backup_failed(dir, id, code, message),
            };
        let key: Key = (request.tenant.clone(), request.container_id.clone());
        if self.backups.values().any(|job| job.key == key) {
            // One backup per container at a time; this one waits.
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
        let Some(source) = names
            .iter()
            .find(|(_, active)| *active)
            .or_else(|| names.first())
            .map(|(name, _)| name.clone())
        else {
            return Self::backup_failed(
                dir,
                id,
                volume_backup::E_NOT_FOUND,
                "container has no instance on this cell".into(),
            );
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
        let handle = tokio::spawn(volume_backup::archive(
            self.docker.clone(),
            source,
            request.mount_path.clone(),
            recipients,
            dir.to_path_buf(),
            id.to_string(),
            self.free_space,
        ));
        self.backups.insert(
            id.to_string(),
            BackupJob {
                key,
                deadline: volume_backup::hold_until(now, &request),
                request,
                started,
                stopped,
                handle,
            },
        );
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
        started: Instant,
        outcome: Result<Archived, (String, String)>,
        now: Instant,
    ) {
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
                )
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
        let argv = match request.command.argv() {
            Ok(argv) => argv,
            Err(error) => return Self::exec_failed(dir, id, exec::E_INVALID, error),
        };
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
                    )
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
            argv,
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
    use crate::standalone::docker::mock::MockDocker;
    use crate::standalone::model::tests::{assignment, container};
    use crate::standalone::model::{
        ContainerDeletion, EnvDesired, HealthCheckKind, VolumeMountDesired,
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

    #[tokio::test]
    async fn exec_runs_fixed_argv_in_owned_running_instance() {
        let mut h = Harness::new();
        h.runner
            .set_assignment(assignment(vec![container("c1", "d1")]), Inputs::default());
        h.tick(Duration::ZERO).await;
        let instance = h.runner.containers[&("t1".to_string(), "c1".to_string())].instances[0]
            .name
            .clone();
        h.docker.state().exec_result = Some(crate::standalone::docker::ExecOutput {
            exit_code: 0,
            stdout: b"NAME=postgis\n".to_vec(),
            stderr: Vec::new(),
            stdout_bytes: 13,
            stderr_bytes: 0,
            stdout_truncated: false,
            stderr_truncated: false,
        });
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
        assert_eq!(
            h.docker.state().execs[0].1,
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
}
