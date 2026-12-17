//! Dynamic per-tenant container-agent provisioning.
//!
//! One node-local supervisor owns every tenant-facing Docker API socket. A
//! tenant descriptor is the control plane's narrow provisioning contract: it
//! names the tenant and the exact image digests the signed desired state
//! authorizes that tenant to run. Paths and the workerd session are derived
//! here with the same helpers used by of-host; descriptors never carry paths,
//! sessions, secrets, or Docker privileges.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex, Weak};
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::URL_SAFE as B64URL, Engine as _};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::sync::{watch, Mutex as TokioMutex, Semaphore};
use tokio::task::JoinHandle;

use crate::{
    serve, AgentConfig, ContainerInstanceQuota, ControlAuthConfig, ImageResourceCeiling,
    PolicyConfig, ReaperConfig, ReaperControlConfig,
};

pub const TENANT_DESCRIPTOR_SCHEMA: &str = "of-container-tenant/v5";
pub const MAX_TENANT_DESCRIPTOR_BYTES: usize = 64 * 1024;
pub const MAX_TENANT_IMAGE_DIGESTS: usize = 1024;
const TENANT_RESTART_BACKOFF_BASE: Duration = Duration::from_secs(1);
const TENANT_RESTART_BACKOFF_CAP: Duration = Duration::from_secs(60);

fn tenant_restart_delay(failures: u32) -> Duration {
    if failures <= 1 {
        return Duration::ZERO;
    }
    let shift = failures.saturating_sub(2).min(6);
    TENANT_RESTART_BACKOFF_BASE
        .saturating_mul(1u32 << shift)
        .min(TENANT_RESTART_BACKOFF_CAP)
}

#[derive(Clone, Debug)]
pub struct SupervisorConfig {
    pub tenant_config_dir: PathBuf,
    pub socket_dir: PathBuf,
    pub control_socket_dir: PathBuf,
    pub secret_dir: PathBuf,
    /// Optional node-local registry credential directory. Files are owned by
    /// the supervisor runtime user, `0600`, and keyed by credentialRef. They
    /// are host-only input to image preparation, never tenant-visible config.
    pub registry_credential_dir: Option<PathBuf>,
    pub upstream_path: PathBuf,
    /// Optional per-tenant uid isolation shared with of-host; gid equals
    /// uid. The workerd-facing socket is chowned to exactly that tenant
    /// identity and the socket root is 0711.
    pub isolation: Option<IsolationConfig>,
    pub scan_interval: Duration,
    pub max_tenants: usize,
    pub max_connections_per_tenant: usize,
    pub upstream_connect_timeout: Duration,
    pub shutdown_timeout: Duration,
    pub policy_runtime: String,
    /// Explicit local-development acknowledgement for Docker's default `runc`.
    /// Production supervisors must use `runsc`; every other runtime fails closed.
    pub allow_runc_dev: bool,
    pub platform_image_digests: BTreeSet<String>,
    pub policy_nano_cpus: u64,
    pub policy_memory_bytes: u64,
    pub reaper_inactivity_timeout: Duration,
    pub reaper_sweep_interval: Duration,
    pub reaper_stop_grace_seconds: u64,
    pub lease_watch: Option<crate::LeaseWatchConfig>,
    /// Whether reconcile pre-creates and validates the scoped bridge network.
    /// Production must enable this; unit reconciliation tests disable it because
    /// they intentionally use a nonexistent upstream Docker socket.
    pub provision_tenant_networks: bool,
    /// Whether reconcile enforces host DOCKER-USER isolation rules for those
    /// tenant bridges. Production must enable this together with network
    /// provisioning; unit tests disable it because they do not run in the host
    /// network namespace or carry NET_ADMIN.
    pub enforce_tenant_network_isolation: bool,
    /// Whether tenant images must be present locally before the workerd-facing
    /// socket is bound. Production must keep this enabled; unit tests disable
    /// it when their upstream socket intentionally does not implement images.
    pub prepare_images: bool,
    /// Total bound for one image pull attempt, including registry streaming.
    pub image_pull_timeout: Duration,
    /// Node-local bound on concurrent tenant image pulls.
    pub max_concurrent_image_pulls: usize,
}

/// Per-tenant uid isolation: the range and the tenant -> uid registry
/// of-host allocates into (`of_securefs::UidRegistry`). The supervisor
/// only reads the registry; a tenant the host has not registered yet is
/// not provisioned.
#[derive(Clone, Debug)]
pub struct IsolationConfig {
    pub base: u32,
    pub span: u32,
    pub uid_registry: PathBuf,
}

impl SupervisorConfig {
    pub fn validate(&self) -> Result<(), String> {
        for (name, path) in [
            ("tenant config dir", &self.tenant_config_dir),
            ("socket dir", &self.socket_dir),
            ("control socket dir", &self.control_socket_dir),
            ("secret dir", &self.secret_dir),
            ("upstream", &self.upstream_path),
        ] {
            if !path.is_absolute() {
                return Err(format!("{name} must be absolute"));
            }
        }
        if self
            .registry_credential_dir
            .as_ref()
            .is_some_and(|path| !path.is_absolute())
        {
            return Err("registry credential dir must be absolute".to_string());
        }
        if self.scan_interval < Duration::from_millis(100)
            || self.scan_interval > Duration::from_secs(30)
        {
            return Err("scan interval must be in 100ms..=30s".to_string());
        }
        if self.max_tenants == 0 || self.max_tenants > 4096 {
            return Err("max tenants must be in 1..=4096".to_string());
        }
        if self.max_connections_per_tenant == 0 {
            return Err("max connections per tenant must be greater than zero".to_string());
        }
        if let Some(isolation) = &self.isolation {
            if isolation.span == 0 {
                return Err("isolation uid span must be greater than zero".to_string());
            }
            if isolation.base.checked_add(isolation.span).is_none() {
                return Err("isolation uid range overflows".to_string());
            }
            if !isolation.uid_registry.is_absolute() {
                return Err("isolation uid registry must be an absolute path".to_string());
            }
        }
        if self.policy_runtime.trim().is_empty() {
            return Err("policy runtime must not be empty".to_string());
        }
        if self.policy_runtime != "runsc" && !(self.policy_runtime == "runc" && self.allow_runc_dev)
        {
            return Err(
                "policy runtime must be runsc; runc requires explicit dev acknowledgement"
                    .to_string(),
            );
        }
        if self.policy_nano_cpus == 0 || self.policy_memory_bytes == 0 {
            return Err("resource clamps must be greater than zero".to_string());
        }
        for digest in &self.platform_image_digests {
            if !valid_sha256_digest(digest) {
                return Err("platform image digests must be sha256:<64 lowercase hex>".to_string());
            }
        }
        if self.prepare_images
            && (self.image_pull_timeout < Duration::from_secs(1)
                || self.image_pull_timeout > Duration::from_secs(60 * 60))
        {
            return Err("image pull timeout must be in 1s..=1h".to_string());
        }
        if self.max_concurrent_image_pulls == 0 || self.max_concurrent_image_pulls > 32 {
            return Err("max concurrent image pulls must be in 1..=32".to_string());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TenantProvision {
    pub tenant_id: String,
    pub image_digests: BTreeSet<String>,
    pub image_references: BTreeMap<String, String>,
    pub image_credentials: BTreeMap<String, String>,
    pub image_resource_ceilings: BTreeMap<String, ImageResourceCeiling>,
    pub container_instance_quotas: BTreeMap<String, ContainerInstanceQuota>,
    pub reaper: bool,
}

impl TenantProvision {
    fn validate(&self) -> Result<(), String> {
        if !valid_tenant_id(&self.tenant_id) {
            return Err("tenantId contains forbidden characters".to_string());
        }
        if self.image_digests.is_empty() {
            return Err("imageDigests must not be empty".to_string());
        }
        if self.image_digests.len() > MAX_TENANT_IMAGE_DIGESTS {
            return Err("too many imageDigests".to_string());
        }
        if !self.image_digests.iter().all(|d| valid_sha256_digest(d)) {
            return Err("imageDigests must be sha256:<64 lowercase hex>".to_string());
        }
        if self.image_references.len() != self.image_digests.len() {
            return Err("imageReferences must exactly cover imageDigests".to_string());
        }
        for (digest, reference) in &self.image_references {
            if !self.image_digests.contains(digest)
                || !of_config::valid_digest_image_reference(reference)
                || reference.rsplit_once('@').map(|(_, suffix)| suffix) != Some(digest.as_str())
            {
                return Err(
                    "imageReferences must map authorized digests to exact immutable references"
                        .to_string(),
                );
            }
        }
        if self.image_credentials.len() > self.image_digests.len() {
            return Err("too many imageCredentials entries".to_string());
        }
        for (digest, credential_ref) in &self.image_credentials {
            if !self.image_digests.contains(digest) {
                return Err("imageCredentials keys must be authorized imageDigests".to_string());
            }
            if !valid_credential_ref(credential_ref) {
                return Err("imageCredentials values must be bounded credential refs".to_string());
            }
        }
        if self.image_resource_ceilings.len() > self.image_digests.len() {
            return Err("too many imageResources entries".to_string());
        }
        for digest in self.image_resource_ceilings.keys() {
            if !self.image_digests.contains(digest) {
                return Err("imageResources keys must be authorized imageDigests".to_string());
            }
        }
        if self.container_instance_quotas.len() > 1024 {
            return Err("too many containerQuotas entries".to_string());
        }
        for (unique_key, quota) in &self.container_instance_quotas {
            if unique_key.len() != 64
                || !unique_key
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
            {
                return Err("containerQuotas keys must be 64 lowercase hex uniqueKeys".to_string());
            }
            if quota.max_instances > 1024 {
                return Err("containerQuotas maxInstances outside platform bounds".to_string());
            }
            if !self.image_digests.contains(&quota.image_digest) {
                return Err("containerQuotas imageDigest must be authorized".to_string());
            }
        }
        Ok(())
    }

    fn fingerprint(&self) -> String {
        // Canonical enough for reconciliation: ids are exact and digests are
        // BTreeSet-ordered lowercase hex. This is not a wire signature.
        let mut material = self.tenant_id.clone();
        material.push(if self.reaper { '\u{1}' } else { '\u{0}' });
        for digest in &self.image_digests {
            material.push('\u{1}');
            material.push_str(digest);
        }
        for (digest, reference) in &self.image_references {
            material.push('\u{5}');
            material.push_str(digest);
            material.push('\u{3}');
            material.push_str(reference);
        }
        for (digest, credential_ref) in &self.image_credentials {
            material.push('\u{6}');
            material.push_str(digest);
            material.push('\u{3}');
            material.push_str(credential_ref);
        }
        for (digest, ceiling) in &self.image_resource_ceilings {
            material.push('\u{2}');
            material.push_str(digest);
            material.push('\u{3}');
            material.push_str(&ceiling.nano_cpus.to_string());
            material.push('\u{3}');
            material.push_str(&ceiling.memory_bytes.to_string());
        }
        for (unique_key, quota) in &self.container_instance_quotas {
            material.push('\u{4}');
            material.push_str(unique_key);
            material.push('\u{3}');
            material.push_str(&quota.max_instances.to_string());
            material.push('\u{3}');
            material.push_str(&quota.image_digest);
        }
        material
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TenantDescriptorWire {
    schema: String,
    tenant_id: String,
    image_digests: BTreeSet<String>,
    image_references: BTreeMap<String, String>,
    #[serde(default)]
    image_credentials: BTreeMap<String, String>,
    image_resources: BTreeMap<String, ImageResourceWire>,
    container_quotas: BTreeMap<String, ContainerQuotaWire>,
    reaper: bool,
}

const REGISTRY_CREDENTIAL_SCHEMA: &str = "of-container-registry-credential/v1";
const MAX_REGISTRY_CREDENTIAL_BYTES: u64 = 4096;

/// Host-only registry credential file. This type intentionally has no Debug
/// implementation: password material must never be formatted into logs.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RegistryCredentialWire {
    schema: String,
    registry: String,
    username: String,
    password: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ImageResourceWire {
    vcpu_micros: u64,
    memory_mib: u64,
    disk_mb: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ContainerQuotaWire {
    max_instances: u32,
    image_digest: String,
}

impl ImageResourceWire {
    fn ceiling(&self) -> Result<ImageResourceCeiling, String> {
        if !(62_500..=4_000_000).contains(&self.vcpu_micros)
            || !(256..=12_288).contains(&self.memory_mib)
            || !(2_000..=20_000).contains(&self.disk_mb)
        {
            return Err("imageResources values outside the platform instance bounds".to_string());
        }
        Ok(ImageResourceCeiling {
            nano_cpus: self
                .vcpu_micros
                .checked_mul(1_000)
                .ok_or_else(|| "imageResources vcpu overflow".to_string())?,
            memory_bytes: self
                .memory_mib
                .checked_mul(1024 * 1024)
                .ok_or_else(|| "imageResources memory overflow".to_string())?,
        })
    }
}

/// References are node-local shared image-store inputs. The same immutable
/// reference must have the same credential authority in every tenant that uses
/// it; otherwise a singleflight wait or an already-present local image could
/// blur credentialed and anonymous preparation semantics. Conflicts fail closed
/// for every affected tenant rather than picking a winner.
fn image_credential_conflicts(
    desired: &BTreeMap<String, TenantProvision>,
) -> BTreeMap<String, String> {
    let mut uses: BTreeMap<&str, Vec<(&str, Option<&str>)>> = BTreeMap::new();
    for (tenant, provision) in desired {
        for (digest, reference) in &provision.image_references {
            let credential = provision.image_credentials.get(digest).map(String::as_str);
            uses.entry(reference.as_str())
                .or_default()
                .push((tenant.as_str(), credential));
        }
    }

    let mut conflicts = BTreeMap::new();
    for (reference, users) in uses {
        let authorities: BTreeSet<Option<&str>> =
            users.iter().map(|(_, credential)| *credential).collect();
        if authorities.len() > 1 {
            for (tenant, _) in users {
                conflicts.insert(
                    tenant.to_string(),
                    format!("conflicting registry credential authority for {reference}"),
                );
            }
        }
    }
    conflicts
}

#[derive(Debug)]
pub struct ScanReport {
    pub desired: BTreeMap<String, TenantProvision>,
    pub invalid: Vec<String>,
}

pub fn parse_tenant_descriptor(bytes: &[u8], file_name: &str) -> Result<TenantProvision, String> {
    if bytes.len() > MAX_TENANT_DESCRIPTOR_BYTES {
        return Err("descriptor exceeds 64KiB".to_string());
    }
    let wire: TenantDescriptorWire = serde_json::from_slice(bytes)
        .map_err(|error| format!("invalid descriptor json: {error}"))?;
    if wire.schema != TENANT_DESCRIPTOR_SCHEMA {
        return Err("descriptor schema mismatch".to_string());
    }
    let expected_name = format!("{}.json", of_securefs::segment_encode(&wire.tenant_id));
    if file_name != expected_name {
        return Err("descriptor file name does not match tenantId".to_string());
    }
    let mut image_resource_ceilings = BTreeMap::new();
    for (digest, resource) in wire.image_resources {
        image_resource_ceilings.insert(digest, resource.ceiling()?);
    }
    let container_instance_quotas = wire
        .container_quotas
        .into_iter()
        .map(|(key, quota)| {
            (
                key,
                ContainerInstanceQuota {
                    max_instances: quota.max_instances,
                    image_digest: quota.image_digest,
                },
            )
        })
        .collect();
    let provision = TenantProvision {
        tenant_id: wire.tenant_id,
        image_digests: wire.image_digests,
        image_references: wire.image_references,
        image_credentials: wire.image_credentials,
        image_resource_ceilings,
        container_instance_quotas,
        reaper: wire.reaper,
    };
    provision.validate()?;
    Ok(provision)
}

/// Scan the descriptor directory synchronously. The directory is small,
/// root-owned, and polled; avoiding fsnotify keeps identity decisions ordered
/// by explicit scans and makes partial-write behavior deterministic.
pub fn scan_tenant_descriptors(dir: &Path, max_tenants: usize) -> io::Result<ScanReport> {
    let mut desired = BTreeMap::new();
    let mut invalid = Vec::new();
    let entries = std::fs::read_dir(dir)?;
    let mut count = 0usize;
    for entry in entries {
        let entry = entry?;
        count += 1;
        if count > max_tenants.saturating_mul(4).max(64) {
            invalid.push("descriptor directory entry capacity exceeded".to_string());
            break;
        }
        let file_name = entry.file_name().to_string_lossy().into_owned();
        if !file_name.ends_with(".json") {
            continue;
        }
        let path = entry.path();
        let meta = match std::fs::metadata(&path) {
            Ok(meta) => meta,
            Err(error) => {
                invalid.push(format!("{file_name}: metadata: {error}"));
                continue;
            }
        };
        // SAFETY: geteuid(2) has no preconditions and cannot fail.
        let euid = unsafe { libc::geteuid() };
        if !meta.is_file() || meta.uid() != euid || meta.mode() & 0o777 != 0o600 {
            invalid.push(format!(
                "{file_name}: descriptor must be owner-only regular file"
            ));
            continue;
        }
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) => {
                invalid.push(format!("{file_name}: read: {error}"));
                continue;
            }
        };
        match parse_tenant_descriptor(&bytes, &file_name) {
            Ok(provision) => {
                if desired
                    .insert(provision.tenant_id.clone(), provision)
                    .is_some()
                {
                    invalid.push(format!("{file_name}: duplicate tenant descriptor"));
                }
            }
            Err(error) => invalid.push(format!("{file_name}: {error}")),
        }
    }
    if desired.len() > max_tenants {
        invalid.push("tenant capacity exceeded".to_string());
        desired.clear();
    }
    Ok(ScanReport { desired, invalid })
}

struct TenantRuntime {
    fingerprint: String,
    shutdown: watch::Sender<bool>,
    task: JoinHandle<crate::Result<()>>,
    started_at: Instant,
    observed_alive: bool,
}

#[derive(Clone, Debug)]
struct TenantRestartBackoff {
    failures: u32,
    next_start: Option<Instant>,
}

enum TenantTaskOutcome {
    Completed(crate::Result<()>),
    JoinFailed(String),
    ShutdownTimedOut,
}

/// Node-local singleflight state for image pulls. Waiting tasks hold a strong
/// lock reference; entries become weakly dead once no task can still wait on
/// them and are swept during reconcile. This avoids duplicate network/disk
/// pulls without turning the lock table into an unbounded strong-reference
/// cache of every digest ever seen.
#[derive(Clone, Default)]
struct ImagePullCoordinator {
    locks: Arc<StdMutex<BTreeMap<String, Weak<TokioMutex<()>>>>>,
}

impl ImagePullCoordinator {
    fn lock_for(&self, reference: &str) -> Arc<TokioMutex<()>> {
        let mut locks = self
            .locks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(existing) = locks.get(reference).and_then(Weak::upgrade) {
            return existing;
        }
        let lock = Arc::new(TokioMutex::new(()));
        locks.insert(reference.to_string(), Arc::downgrade(&lock));
        lock
    }

    fn sweep(&self) {
        let mut locks = self
            .locks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        locks.retain(|_, lock| lock.strong_count() > 0);
    }
}

pub struct Supervisor {
    config: SupervisorConfig,
    /// Last successfully read isolation registry (tenant -> uid). Entries
    /// never change once written, so on a failed read the previous map is
    /// still exact for every tenant it holds.
    tenant_uids: BTreeMap<String, u32>,
    tenants: BTreeMap<String, TenantRuntime>,
    restart_backoff: BTreeMap<String, TenantRestartBackoff>,
    image_pull_permits: Arc<Semaphore>,
    image_pull_coordinator: ImagePullCoordinator,
}

impl Supervisor {
    pub fn new(config: SupervisorConfig) -> Result<Self, String> {
        config.validate()?;
        let image_pull_permits = Arc::new(Semaphore::new(config.max_concurrent_image_pulls));
        Ok(Self {
            config,
            tenant_uids: BTreeMap::new(),
            tenants: BTreeMap::new(),
            restart_backoff: BTreeMap::new(),
            image_pull_permits,
            image_pull_coordinator: ImagePullCoordinator::default(),
        })
    }

    fn control_secret(
        &self,
        provision: &TenantProvision,
    ) -> Result<Option<(of_securefs::ServiceSecret, String)>, String> {
        if !provision.reaper {
            return Ok(None);
        }
        let secret_path = self
            .config
            .secret_dir
            .join(of_securefs::segment_encode(&provision.tenant_id));
        let secret =
            of_securefs::load_service_secret(&secret_path, of_securefs::SecretPurpose::ServiceHmac)
                .map_err(|error| format!("control secret {}: {error}", secret_path.display()))?;
        let fingerprint = hex::encode(Sha256::digest(secret.as_bytes()));
        Ok(Some((secret, fingerprint)))
    }

    fn runtime_fingerprint(
        provision: &TenantProvision,
        secret_fingerprint: Option<&str>,
        registry_credential_fingerprint: &str,
    ) -> String {
        let mut out = provision.fingerprint();
        out.push('\u{2}');
        out.push_str(secret_fingerprint.unwrap_or("-"));
        out.push('\u{7}');
        out.push_str(registry_credential_fingerprint);
        out
    }

    /// Load only the credential refs explicitly authorized by this tenant's
    /// descriptor. The returned map is digest → Docker `X-Registry-Auth`
    /// header value. The fingerprint is over refs plus content hashes, never
    /// raw credential material, so rotation can rekey the tenant task without
    /// exposing secrets in memory diagnostics.
    fn registry_credentials(
        &self,
        provision: &TenantProvision,
    ) -> Result<(BTreeMap<String, String>, String), String> {
        if provision.image_credentials.is_empty() {
            return Ok((BTreeMap::new(), "-".to_string()));
        }
        let dir = self
            .config
            .registry_credential_dir
            .as_ref()
            .ok_or_else(|| {
                "imageCredentials require a registry credential directory".to_string()
            })?;
        of_securefs::validate_secure_dir(dir).map_err(|_| {
            "registry credential directory is not a secure owner-only directory".to_string()
        })?;
        let mut headers = BTreeMap::new();
        let mut fingerprint_material = String::new();
        for (digest, credential_ref) in &provision.image_credentials {
            let reference = provision
                .image_references
                .get(digest)
                .ok_or_else(|| "imageCredentials key missing image reference".to_string())?;
            let expected_registry = of_config::normalized_image_registry(reference)
                .ok_or_else(|| "credential-scoped image reference is invalid".to_string())?;
            let path = dir.join(of_securefs::segment_encode(credential_ref));
            let meta = std::fs::metadata(&path)
                .map_err(|_| "registry credential file is unreadable".to_string())?;
            if !meta.is_file() {
                return Err("registry credential path is not a regular file".to_string());
            }
            // SAFETY: geteuid(2) has no preconditions and cannot fail.
            if meta.uid() != unsafe { libc::geteuid() }
                || meta.permissions().mode() & 0o777 != 0o600
            {
                return Err("registry credential file must be owner-only 0600".to_string());
            }
            if meta.len() == 0 || meta.len() > MAX_REGISTRY_CREDENTIAL_BYTES {
                return Err("registry credential file outside bounded size".to_string());
            }
            let bytes = std::fs::read(&path)
                .map_err(|_| "registry credential file is unreadable".to_string())?;
            let wire: RegistryCredentialWire = serde_json::from_slice(&bytes)
                .map_err(|_| "registry credential file is not valid typed JSON".to_string())?;
            if wire.schema != REGISTRY_CREDENTIAL_SCHEMA {
                return Err("registry credential schema mismatch".to_string());
            }
            if wire.registry != expected_registry {
                return Err(
                    "registry credential registry does not match the authorized image".to_string(),
                );
            }
            for (value, max) in [(&wire.username, 256), (&wire.password, 1024)] {
                if value.is_empty() || value.len() > max || value.chars().any(char::is_control) {
                    return Err("registry credential username/password outside bounds".to_string());
                }
            }
            fingerprint_material.push_str(digest);
            fingerprint_material.push('\u{1}');
            fingerprint_material.push_str(credential_ref);
            fingerprint_material.push('\u{1}');
            fingerprint_material.push_str(&hex::encode(Sha256::digest(&bytes)));
            fingerprint_material.push('\u{2}');
            let auth_json = serde_json::json!({
                "username": wire.username,
                "password": wire.password,
                "serveraddress": expected_registry,
            });
            let auth_json = serde_json::to_vec(&auth_json)
                .map_err(|_| "registry credential auth encoding failed".to_string())?;
            headers.insert(digest.clone(), B64URL.encode(auth_json));
        }
        Ok((
            headers,
            hex::encode(Sha256::digest(fingerprint_material.as_bytes())),
        ))
    }

    fn agent_config(
        &self,
        provision: &TenantProvision,
        secret: Option<of_securefs::ServiceSecret>,
    ) -> Result<AgentConfig, String> {
        let listen_path = of_securefs::socket_path(&self.config.socket_dir, &provision.tenant_id);
        of_securefs::check_socket_path_len(&listen_path).map_err(|error| error.to_string())?;
        let control_listen_path =
            of_securefs::socket_path(&self.config.control_socket_dir, &provision.tenant_id);
        of_securefs::check_socket_path_len(&control_listen_path)
            .map_err(|error| error.to_string())?;

        let mut allowed = provision.image_digests.clone();
        allowed.extend(self.config.platform_image_digests.iter().cloned());
        let session_id = of_config::session_id_for_tenant(&provision.tenant_id);
        let base_policy = PolicyConfig::new(
            self.config.policy_runtime.clone(),
            allowed,
            self.config.policy_nano_cpus,
            self.config.policy_memory_bytes,
        )
        .with_platform_sidecar_digests(self.config.platform_image_digests.clone())
        .with_image_resource_ceilings(provision.image_resource_ceilings.clone())
        .with_container_instance_quotas(
            provision.container_instance_quotas.clone(),
            session_id.clone(),
        );
        let policy = if self.config.provision_tenant_networks {
            base_policy.with_tenant_network(session_id.clone())
        } else {
            base_policy
        };
        policy.validate().map_err(|error| error.reason)?;

        let mut config = AgentConfig::new(listen_path, self.config.upstream_path.clone());
        config.max_connections = self.config.max_connections_per_tenant;
        config.upstream_connect_timeout = self.config.upstream_connect_timeout;
        config.shutdown_timeout = self.config.shutdown_timeout;
        if self.config.isolation.is_some() {
            let uid = self
                .tenant_uids
                .get(&provision.tenant_id)
                .copied()
                .ok_or_else(|| "tenant holds no isolation uid".to_string())?;
            config.socket_owner = Some((uid, uid));
        }
        config.policy = Some(policy);
        if provision.reaper || self.config.lease_watch.is_some() {
            let control = if provision.reaper {
                Some(ReaperControlConfig {
                    listen_path: control_listen_path,
                    inactivity_timeout: self.config.reaper_inactivity_timeout,
                    max_body_bytes: 4096,
                    auth: ControlAuthConfig {
                        tenant_id: provision.tenant_id.clone(),
                        secret: secret
                            .ok_or_else(|| "reaper requires a control secret".to_string())?,
                    },
                })
            } else {
                None
            };
            config.reaper = Some(ReaperConfig {
                control,
                session_id,
                sweep_interval: self.config.reaper_sweep_interval,
                stop_grace_seconds: self.config.reaper_stop_grace_seconds,
                lease_watch: self.config.lease_watch.clone(),
            });
        }
        config.validate().map_err(|error| error.to_string())?;
        Ok(config)
    }

    /// Start the tenant agent task. Returns `false` when the tenant config
    /// is rejected before any task is spawned, so the caller can stop the
    /// session's containers: with no agent (and therefore no reaper) owning
    /// the session, they would otherwise keep running unattended.
    fn start_tenant(
        &mut self,
        provision: &TenantProvision,
        secret: Option<(of_securefs::ServiceSecret, String)>,
        registry_credentials: (BTreeMap<String, String>, String),
    ) -> bool {
        let secret_fingerprint = secret.as_ref().map(|(_, fingerprint)| fingerprint.clone());
        let registry_credential_fingerprint = registry_credentials.1.clone();
        let registry_auth_headers = registry_credentials.0;
        let config = match self.agent_config(provision, secret.map(|(secret, _)| secret)) {
            Ok(config) => config,
            Err(error) => {
                tracing::warn!(tenant = %provision.tenant_id, error = %error, "container tenant provisioning rejected");
                return false;
            }
        };
        let (shutdown, mut rx) = watch::channel(false);
        let prepare_images = self.config.prepare_images;
        let image_pulls: BTreeMap<String, Option<String>> = provision
            .image_references
            .iter()
            .map(|(digest, reference)| {
                (
                    reference.clone(),
                    registry_auth_headers.get(digest).cloned(),
                )
            })
            .collect();
        let upstream_path = self.config.upstream_path.clone();
        let connect_timeout = self.config.upstream_connect_timeout;
        let pull_timeout = self.config.image_pull_timeout;
        let pull_permits = self.image_pull_permits.clone();
        let pull_coordinator = self.image_pull_coordinator.clone();
        let tenant_id = provision.tenant_id.clone();
        let task = tokio::spawn(async move {
            if prepare_images {
                for (reference, registry_auth) in image_pulls {
                    let pull_lock = pull_coordinator.lock_for(&reference);
                    let _pull_guard = pull_lock.lock().await;
                    let _permit =
                        pull_permits.clone().acquire_owned().await.map_err(|_| {
                            io::Error::other("container image pull semaphore closed")
                        })?;
                    let mut docker =
                        crate::DockerControl::new(upstream_path.clone(), connect_timeout);
                    docker
                        .ensure_image(&reference, pull_timeout, registry_auth.as_deref())
                        .await?;
                }
                tracing::info!(tenant = %tenant_id, "container tenant images prepared");
            }
            serve(config, async move {
                let _ = rx.changed().await;
            })
            .await
        });
        tracing::info!(tenant = %provision.tenant_id, "container tenant agent started");
        self.tenants.insert(
            provision.tenant_id.clone(),
            TenantRuntime {
                fingerprint: Self::runtime_fingerprint(
                    provision,
                    secret_fingerprint.as_deref(),
                    &registry_credential_fingerprint,
                ),
                shutdown,
                task,
                started_at: Instant::now(),
                observed_alive: false,
            },
        );
        true
    }

    fn log_tenant_outcome(tenant: &str, outcome: &TenantTaskOutcome, clean_is_error: bool) {
        match outcome {
            TenantTaskOutcome::Completed(Ok(())) if clean_is_error => {
                tracing::warn!(tenant = %tenant, "container tenant agent exited cleanly")
            }
            TenantTaskOutcome::Completed(Ok(())) => {}
            TenantTaskOutcome::Completed(Err(error)) => {
                tracing::warn!(tenant = %tenant, error = %error, "container tenant agent exited with an error")
            }
            TenantTaskOutcome::JoinFailed(error) => {
                tracing::warn!(tenant = %tenant, error = %error, "container tenant agent task failed")
            }
            TenantTaskOutcome::ShutdownTimedOut => {
                tracing::warn!(tenant = %tenant, "container tenant agent needed abort after exiting")
            }
        }
    }

    async fn stop_tenant(runtime: TenantRuntime, shutdown_timeout: Duration) -> TenantTaskOutcome {
        let _ = runtime.shutdown.send(true);
        let mut task = runtime.task;
        let bound = shutdown_timeout.saturating_add(Duration::from_secs(2));
        match tokio::time::timeout(bound, &mut task).await {
            Ok(Ok(result)) => TenantTaskOutcome::Completed(result),
            Ok(Err(error)) => TenantTaskOutcome::JoinFailed(error.to_string()),
            Err(_) => {
                tracing::warn!(
                    "container tenant agent did not stop within shutdown bound; aborting"
                );
                task.abort();
                let _ = task.await;
                TenantTaskOutcome::ShutdownTimedOut
            }
        }
    }

    /// Provision the scoped bridge and prove its host forward-path isolation
    /// before exposing a tenant Docker socket. Network creation without the
    /// firewall rule must not start the tenant: bridge membership alone is not
    /// a cross-tenant boundary on Docker-compatible development topologies.
    async fn prepare_tenant_network(&self, tenant_id: &str) -> io::Result<()> {
        let session_id = of_config::session_id_for_tenant(tenant_id);
        let mut docker = crate::DockerControl::new(
            self.config.upstream_path.clone(),
            self.config.upstream_connect_timeout,
        );
        let network_id = docker
            .ensure_tenant_network(&session_id, &session_id)
            .await?;
        if self.config.enforce_tenant_network_isolation {
            let interface = crate::network_interface_name(&network_id)?;
            crate::HostFirewall::new()
                .ensure_interface(&interface)
                .await?;
        }
        Ok(())
    }

    async fn stop_all_tenants(&mut self) {
        let tenants: Vec<String> = self.tenants.keys().cloned().collect();
        for tenant in tenants {
            if let Some(runtime) = self.tenants.remove(&tenant) {
                tracing::warn!(tenant = %tenant, "stopping container tenant agent because network isolation is unverified");
                Self::stop_tenant(runtime, self.config.shutdown_timeout).await;
            }
        }
    }

    /// Best-effort stop of every running container in the exact sessions.
    /// Stopping a tenant agent prevents workerd from starting replacement
    /// containers, but the already-running containers keep executing until
    /// something stops them: a tenant agent that is removed (or that fails
    /// to start) leaves no reaper behind, so the supervisor must stop its
    /// session containers itself. The firewall-failure path uses the same
    /// stop to close the already-running east-west data path while network
    /// isolation is unverified. Operations are scoped by Docker labels
    /// re-checked client-side in `list_session_containers`.
    async fn stop_session_containers(&self, sessions: &BTreeSet<String>, reason: &str) {
        let mut docker = crate::DockerControl::new(
            self.config.upstream_path.clone(),
            self.config.upstream_connect_timeout,
        );
        for session in sessions {
            let containers = match docker.list_session_containers(session).await {
                Ok(containers) => containers,
                Err(error) => {
                    tracing::warn!(session = %session, reason = %reason, error = %error, "session container list failed during quarantine");
                    continue;
                }
            };
            for container in containers {
                if !container.state.eq_ignore_ascii_case("running") {
                    continue;
                }
                let target = if container.id.is_empty() {
                    container.primary_name()
                } else {
                    Some(container.id.clone())
                };
                let Some(target) = target else {
                    continue;
                };
                if let Err(error) = docker
                    .stop_container(&target, self.config.reaper_stop_grace_seconds)
                    .await
                {
                    tracing::warn!(session = %session, reason = %reason, error = %error, "session container stop failed during quarantine");
                } else {
                    tracing::warn!(session = %session, reason = %reason, "session container stopped during quarantine");
                }
            }
        }
    }

    /// Stop the running containers of one tenant's derived session. Used
    /// when no tenant agent will own the session afterwards: the tenant was
    /// removed from the desired set, or its agent failed to start.
    async fn stop_tenant_session_containers(&self, tenant_id: &str, reason: &str) {
        let sessions = BTreeSet::from([of_config::session_id_for_tenant(tenant_id)]);
        self.stop_session_containers(&sessions, reason).await;
    }

    /// One reconciliation step. Exposed for tests; invalid descriptors remove
    /// the affected runtime only when the file can be bound to that tenant by
    /// name. Capacity failure clears the whole desired set and therefore stops
    /// every tenant rather than guessing a subset.
    pub async fn reconcile_once(&mut self) -> io::Result<()> {
        let now = Instant::now();
        self.image_pull_coordinator.sweep();
        of_securefs::ensure_secure_dir(&self.config.tenant_config_dir)?;
        of_securefs::ensure_socket_dir(&self.config.socket_dir, self.config.isolation.is_some())?;
        of_securefs::ensure_secure_dir(&self.config.control_socket_dir)?;
        of_securefs::validate_secure_dir(&self.config.secret_dir)?;
        let report =
            scan_tenant_descriptors(&self.config.tenant_config_dir, self.config.max_tenants)?;
        for invalid in &report.invalid {
            tracing::warn!(reason = %invalid, "invalid container tenant descriptor");
        }

        let mut desired = report.desired;
        if let Some(isolation) = &self.config.isolation {
            match of_securefs::UidRegistry::new(
                isolation.uid_registry.clone(),
                isolation.base,
                isolation.span,
            )
            .and_then(|registry| registry.load())
            {
                Ok(uids) => self.tenant_uids = uids,
                Err(error) => {
                    tracing::warn!(error = %error, "isolation uid registry unreadable; keeping last read");
                }
            }
            desired.retain(|tenant, _| {
                let registered = self.tenant_uids.contains_key(tenant);
                if !registered {
                    tracing::warn!(tenant = %tenant, "container tenant holds no isolation uid yet; not provisioning");
                }
                registered
            });
        }
        for (tenant, reason) in image_credential_conflicts(&desired) {
            tracing::warn!(tenant = %tenant, reason = %reason, "container tenant registry credential authority conflict");
            desired.remove(&tenant);
        }

        let mut secrets: BTreeMap<String, Option<(of_securefs::ServiceSecret, String)>> =
            BTreeMap::new();
        let mut invalid_secret_tenants = Vec::new();
        for (tenant, provision) in &desired {
            match self.control_secret(provision) {
                Ok(secret) => {
                    secrets.insert(tenant.clone(), secret);
                }
                Err(error) => {
                    tracing::warn!(tenant = %tenant, error = %error, "container tenant control secret invalid");
                    invalid_secret_tenants.push(tenant.clone());
                }
            }
        }
        for tenant in invalid_secret_tenants {
            desired.remove(&tenant);
            secrets.remove(&tenant);
        }

        let mut registry_credentials: BTreeMap<String, (BTreeMap<String, String>, String)> =
            BTreeMap::new();
        let mut invalid_credential_tenants = Vec::new();
        for (tenant, provision) in &desired {
            match self.registry_credentials(provision) {
                Ok(credentials) => {
                    registry_credentials.insert(tenant.clone(), credentials);
                }
                Err(error) => {
                    tracing::warn!(tenant = %tenant, error = %error, "container tenant registry credential invalid");
                    invalid_credential_tenants.push(tenant.clone());
                }
            }
        }
        for tenant in invalid_credential_tenants {
            desired.remove(&tenant);
            secrets.remove(&tenant);
            registry_credentials.remove(&tenant);
        }

        let stale: Vec<String> = self
            .tenants
            .keys()
            .filter(|tenant| {
                desired.get(*tenant).is_none_or(|provision| {
                    let secret_fingerprint = secrets.get(*tenant).and_then(|secret| {
                        secret.as_ref().map(|(_, fingerprint)| fingerprint.as_str())
                    });
                    let registry_credential_fingerprint = registry_credentials
                        .get(*tenant)
                        .map(|(_, fingerprint)| fingerprint.as_str())
                        .unwrap_or("-");
                    Self::runtime_fingerprint(
                        provision,
                        secret_fingerprint,
                        registry_credential_fingerprint,
                    ) != self.tenants[*tenant].fingerprint
                })
            })
            .cloned()
            .collect();
        for tenant in stale {
            if let Some(runtime) = self.tenants.remove(&tenant) {
                tracing::info!(tenant = %tenant, "container tenant agent stopping");
                self.restart_backoff.remove(&tenant);
                let outcome = Self::stop_tenant(runtime, self.config.shutdown_timeout).await;
                Self::log_tenant_outcome(&tenant, &outcome, false);
                if !desired.contains_key(&tenant) {
                    // The tenant left the desired set, so no agent (and no
                    // reaper) will own its session again: stop its running
                    // containers instead of leaving a revoked tenant's
                    // workload executing unattended. A tenant that is still
                    // desired was only rekeyed; it is restarted below and
                    // the new agent's reaper takes over the session (its
                    // startup quarantine in activity-control mode, its lease
                    // checks in lease-only mode). If that restart fails, the
                    // start-failure paths below stop the session containers.
                    self.stop_tenant_session_containers(&tenant, "tenant removed")
                        .await;
                }
            }
        }

        if self.config.provision_tenant_networks {
            let desired_sessions: BTreeSet<String> = desired
                .keys()
                .map(|tenant| of_config::session_id_for_tenant(tenant))
                .collect();
            let mut docker = crate::DockerControl::new(
                self.config.upstream_path.clone(),
                self.config.upstream_connect_timeout,
            );
            match docker.list_tenant_networks().await {
                Ok(networks) => {
                    let mut firewall_interfaces = BTreeSet::new();
                    for network in &networks {
                        if !network.exact_owned_shape() {
                            continue;
                        }
                        match crate::network_interface_name(&network.id) {
                            Ok(interface) => {
                                firewall_interfaces.insert(interface);
                            }
                            Err(error) => {
                                tracing::warn!(network = %network.name, error = %error, "container tenant network bridge interface derivation failed");
                            }
                        }
                    }
                    if self.config.enforce_tenant_network_isolation {
                        if let Err(error) = crate::HostFirewall::new()
                            .reconcile_interfaces(&firewall_interfaces)
                            .await
                        {
                            tracing::warn!(error = %error, "container tenant network firewall reconciliation failed");
                            let sessions: BTreeSet<String> = networks
                                .iter()
                                .filter(|network| network.exact_owned_shape())
                                .map(|network| network.name.clone())
                                .collect();
                            self.stop_all_tenants().await;
                            self.stop_session_containers(
                                &sessions,
                                "network isolation is unverified",
                            )
                            .await;
                        }
                    }
                    for network in networks {
                        if !network.exact_owned_shape() || desired_sessions.contains(&network.name)
                        {
                            continue;
                        }
                        if let Err(error) = docker.remove_network(&network.id).await {
                            tracing::warn!(network = %network.name, error = %error, "stale container tenant network delete failed");
                        } else {
                            tracing::info!(network = %network.name, "stale container tenant network deleted");
                        }
                    }
                }
                Err(error) => {
                    tracing::warn!(error = %error, "container tenant network cleanup scan failed");
                }
            }
        }

        for provision in desired.values() {
            if self.tenants.contains_key(&provision.tenant_id) {
                continue;
            }
            if let Some(backoff) = self.restart_backoff.get_mut(&provision.tenant_id) {
                if let Some(next_start) = backoff.next_start {
                    if now < next_start {
                        continue;
                    }
                    backoff.next_start = None;
                }
            }
            if self.config.provision_tenant_networks {
                if let Err(error) = self.prepare_tenant_network(&provision.tenant_id).await {
                    tracing::warn!(tenant = %provision.tenant_id, error = %error, "container tenant network provisioning failed");
                    // No agent will own this session, so its running
                    // containers must not be left without a reaper.
                    self.stop_tenant_session_containers(
                        &provision.tenant_id,
                        "tenant agent failed to start",
                    )
                    .await;
                    continue;
                }
            }
            if !self.start_tenant(
                provision,
                secrets.get(&provision.tenant_id).cloned().flatten(),
                registry_credentials
                    .get(&provision.tenant_id)
                    .cloned()
                    .unwrap_or_else(|| (BTreeMap::new(), "-".to_string())),
            ) {
                self.stop_tenant_session_containers(
                    &provision.tenant_id,
                    "tenant agent failed to start",
                )
                .await;
            }
        }

        // A crashed tenant task must not silently disappear. Restart it after
        // one scan interval using its last provision fingerprint; repeated
        // failures remain visible in logs and bounded by the scan cadence.
        let scan_interval = self.config.scan_interval;
        let crashed: Vec<String> = self
            .tenants
            .iter_mut()
            .filter_map(|(tenant, runtime)| {
                if runtime.task.is_finished() {
                    Some(tenant.clone())
                } else {
                    if now.saturating_duration_since(runtime.started_at) >= scan_interval {
                        runtime.observed_alive = true;
                    }
                    None
                }
            })
            .collect();
        for tenant in crashed {
            if let Some(runtime) = self.tenants.remove(&tenant) {
                let observed_alive = runtime.observed_alive;
                let outcome = Self::stop_tenant(runtime, self.config.shutdown_timeout).await;
                Self::log_tenant_outcome(&tenant, &outcome, true);
                if let Some(provision) = desired.get(&tenant) {
                    // The stale scan above has already proven that this runtime
                    // still matches the current descriptor/secret fingerprint.
                    // Comparing only the provision fingerprint here would never
                    // match the stored runtime fingerprint, which also carries
                    // the control-secret fingerprint suffix.
                    let previous = self
                        .restart_backoff
                        .get(&tenant)
                        .map(|backoff| backoff.failures)
                        .unwrap_or(0);
                    let failures = if observed_alive {
                        1
                    } else {
                        previous.saturating_add(1)
                    };
                    let delay = tenant_restart_delay(failures);
                    self.restart_backoff.insert(
                        tenant.clone(),
                        TenantRestartBackoff {
                            failures,
                            next_start: (delay > Duration::ZERO).then_some(now + delay),
                        },
                    );
                    if delay > Duration::ZERO {
                        tracing::warn!(
                            tenant = %tenant,
                            failures,
                            backoff_ms = delay.as_millis() as u64,
                            "container tenant agent restart backing off"
                        );
                        continue;
                    }
                    tracing::warn!(tenant = %tenant, "container tenant agent restarting");
                    if self.config.provision_tenant_networks {
                        if let Err(error) = self.prepare_tenant_network(&provision.tenant_id).await
                        {
                            tracing::warn!(tenant = %tenant, error = %error, "container tenant network reprovisioning failed");
                            self.stop_tenant_session_containers(
                                &tenant,
                                "tenant agent failed to restart",
                            )
                            .await;
                            continue;
                        }
                    }
                    if !self.start_tenant(
                        provision,
                        secrets.get(&provision.tenant_id).cloned().flatten(),
                        registry_credentials
                            .get(&provision.tenant_id)
                            .cloned()
                            .unwrap_or_else(|| (BTreeMap::new(), "-".to_string())),
                    ) {
                        self.stop_tenant_session_containers(
                            &tenant,
                            "tenant agent failed to restart",
                        )
                        .await;
                    }
                } else {
                    self.restart_backoff.remove(&tenant);
                }
            }
        }
        self.restart_backoff
            .retain(|tenant, _| desired.contains_key(tenant) || self.tenants.contains_key(tenant));
        Ok(())
    }

    pub async fn shutdown(mut self) {
        let shutdown_timeout = self.config.shutdown_timeout;
        let tenants = std::mem::take(&mut self.tenants);
        for (_, runtime) in tenants {
            Self::stop_tenant(runtime, shutdown_timeout).await;
        }
    }
}

pub async fn run_supervisor<F>(config: SupervisorConfig, shutdown: F) -> crate::Result<()>
where
    F: std::future::Future<Output = ()> + Send,
{
    let mut supervisor =
        Supervisor::new(config.clone()).map_err(crate::AgentError::InvalidConfig)?;
    tokio::pin!(shutdown);
    loop {
        if let Err(error) = supervisor.reconcile_once().await {
            tracing::error!(error = %error, "container agent supervisor reconcile failed");
        }
        tokio::select! {
            _ = &mut shutdown => break,
            _ = tokio::time::sleep(config.scan_interval) => {}
        }
    }
    supervisor.shutdown().await;
    Ok(())
}

fn valid_sha256_digest(value: &str) -> bool {
    value.len() == 71
        && value.starts_with("sha256:")
        && value[7..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_credential_ref(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-' | b':'))
}

fn valid_tenant_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-' | b':'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn descriptor(tenant: &str, digests: &[&str], reaper: bool) -> Vec<u8> {
        let references: serde_json::Map<String, serde_json::Value> = digests
            .iter()
            .map(|digest| {
                (
                    digest.to_string(),
                    serde_json::json!(format!("registry.example/app@{digest}")),
                )
            })
            .collect();
        serde_json::to_vec(&serde_json::json!({
            "schema": TENANT_DESCRIPTOR_SCHEMA,
            "tenantId": tenant,
            "imageDigests": digests,
            "imageReferences": references,
            "imageResources": {},
            "containerQuotas": {},
            "reaper": reaper,
        }))
        .unwrap()
    }

    #[test]
    fn descriptor_parses_bounded_image_resource_ceilings() {
        let digest = format!("sha256:{}", "a".repeat(64));
        let body = serde_json::to_vec(&serde_json::json!({
            "schema": TENANT_DESCRIPTOR_SCHEMA,
            "tenantId": "tenant:alpha",
            "imageDigests": [digest.clone()],
            "imageReferences": {
                digest.clone(): format!("registry.example/app@{digest}")
            },
            "containerQuotas": {},
            "imageResources": {
                digest.clone(): {"vcpuMicros": 62500, "memoryMib": 256, "diskMb": 2000}
            },
            "reaper": true,
        }))
        .unwrap();
        let parsed = parse_tenant_descriptor(&body, "tenant%3Aalpha.json").unwrap();
        let ceiling = parsed.image_resource_ceilings[&digest];
        assert_eq!(ceiling.nano_cpus, 62_500_000);
        assert_eq!(ceiling.memory_bytes, 256 * 1024 * 1024);

        let bad = serde_json::to_vec(&serde_json::json!({
            "schema": TENANT_DESCRIPTOR_SCHEMA,
            "tenantId": "tenant:alpha",
            "imageDigests": [digest.clone()],
            "imageReferences": {
                digest.clone(): format!("registry.example/app@{digest}")
            },
            "containerQuotas": {},
            "imageResources": {
                digest.clone(): {"vcpuMicros": 1, "memoryMib": 256, "diskMb": 2000}
            },
            "reaper": true,
        }))
        .unwrap();
        assert!(parse_tenant_descriptor(&bad, "tenant%3Aalpha.json")
            .unwrap_err()
            .contains("outside the platform instance bounds"));
    }

    #[test]
    fn descriptor_requires_name_identity_and_digest_shape() {
        let digest = format!("sha256:{}", "a".repeat(64));
        let parsed = parse_tenant_descriptor(
            &descriptor("tenant:alpha", &[&digest], true),
            "tenant%3Aalpha.json",
        )
        .unwrap();
        assert_eq!(parsed.tenant_id, "tenant:alpha");
        assert!(parsed.reaper);

        for (body, name) in [
            (descriptor("tenant:alpha", &[&digest], true), "other.json"),
            (
                descriptor("tenant:alpha", &["sha256:ABC"], true),
                "tenant%3Aalpha.json",
            ),
            (
                descriptor("tenant alpha", &[&digest], true),
                "tenant%20alpha.json",
            ),
        ] {
            assert!(parse_tenant_descriptor(&body, name).is_err());
        }
    }

    #[test]
    fn descriptor_validates_image_credential_references() {
        let digest = format!("sha256:{}", "a".repeat(64));
        let reference = format!("registry.example/app@{digest}");
        let body = serde_json::to_vec(&serde_json::json!({
            "schema": TENANT_DESCRIPTOR_SCHEMA,
            "tenantId": "tenant:alpha",
            "imageDigests": [digest.clone()],
            "imageReferences": {digest.clone(): reference},
            "imageCredentials": {digest.clone(): "platform-registry"},
            "imageResources": {},
            "containerQuotas": {},
            "reaper": false,
        }))
        .unwrap();
        let parsed = parse_tenant_descriptor(&body, "tenant%3Aalpha.json").unwrap();
        assert_eq!(
            parsed.image_credentials.get(&digest).map(String::as_str),
            Some("platform-registry")
        );

        for credentials in [
            serde_json::json!({"sha256:unknown": "platform-registry"}),
            serde_json::json!({digest.clone(): "bad/ref"}),
        ] {
            let bad = serde_json::to_vec(&serde_json::json!({
                "schema": TENANT_DESCRIPTOR_SCHEMA,
                "tenantId": "tenant:alpha",
                "imageDigests": [digest.clone()],
                "imageReferences": {digest.clone(): format!("registry.example/app@{digest}")},
                "imageCredentials": credentials,
                "imageResources": {},
                "containerQuotas": {},
                "reaper": false,
            }))
            .unwrap();
            assert!(parse_tenant_descriptor(&bad, "tenant%3Aalpha.json").is_err());
        }
    }

    fn write_test_credential(root: &Path, registry: &str, password: &str) {
        let dir = root.join("registry-credentials");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let body = serde_json::json!({
            "schema": "of-container-registry-credential/v1",
            "registry": registry,
            "username": "builder",
            "password": password,
        });
        let path = dir.join("platform-registry");
        std::fs::write(&path, serde_json::to_vec(&body).unwrap()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn credential_provision(digest: &str) -> TenantProvision {
        TenantProvision {
            tenant_id: "tenant:alpha".to_string(),
            image_digests: BTreeSet::from([digest.to_string()]),
            image_references: BTreeMap::from([(
                digest.to_string(),
                format!("registry.example/app@{digest}"),
            )]),
            image_credentials: BTreeMap::from([(
                digest.to_string(),
                "platform-registry".to_string(),
            )]),
            image_resource_ceilings: BTreeMap::new(),
            container_instance_quotas: BTreeMap::new(),
            reaper: false,
        }
    }

    #[test]
    fn registry_credentials_are_scoped_to_the_authorized_registry() {
        let root = of_securefs::ShortRoot::new("of-agent-regcred").unwrap();
        write_test_credential(root.path(), "registry.example", "ÿ");
        let config = test_config(root.path());
        let supervisor = Supervisor::new(config).unwrap();
        let digest = format!("sha256:{}", "a".repeat(64));
        let provision = credential_provision(&digest);
        let (headers, fingerprint) = supervisor.registry_credentials(&provision).unwrap();
        let encoded = headers.get(&digest).expect("credential header");
        assert!(!encoded.contains('+') && !encoded.contains('/'));
        let decoded: serde_json::Value =
            serde_json::from_slice(&B64URL.decode(encoded).unwrap()).unwrap();
        assert_eq!(decoded["username"], "builder");
        assert_eq!(decoded["password"], "ÿ");
        assert_eq!(decoded["serveraddress"], "registry.example");
        assert_ne!(fingerprint, "-");

        write_test_credential(root.path(), "registry.example", "token-two");
        let (_, rotated) = supervisor.registry_credentials(&provision).unwrap();
        assert_ne!(fingerprint, rotated);

        write_test_credential(root.path(), "other.registry.example", "token-two");
        let error = supervisor.registry_credentials(&provision).unwrap_err();
        assert!(error.contains("does not match"));
        assert!(!error.contains("token-two"));
    }

    #[test]
    fn registry_credentials_fail_closed_on_file_mode_and_missing_directory() {
        let root = of_securefs::ShortRoot::new("of-agent-regcred-mode").unwrap();
        write_test_credential(root.path(), "registry.example", "token-one");
        let path = root.path().join("registry-credentials/platform-registry");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let config = test_config(root.path());
        let supervisor = Supervisor::new(config).unwrap();
        let digest = format!("sha256:{}", "a".repeat(64));
        let provision = credential_provision(&digest);
        assert!(supervisor.registry_credentials(&provision).is_err());

        let mut without_dir = test_config(root.path());
        without_dir.registry_credential_dir = None;
        let supervisor = Supervisor::new(without_dir).unwrap();
        assert!(supervisor.registry_credentials(&provision).is_err());
        let mut public_provision = provision.clone();
        public_provision.image_credentials.clear();
        let (headers, fingerprint) = supervisor.registry_credentials(&public_provision).unwrap();
        assert!(headers.is_empty());
        assert_eq!(fingerprint, "-");
    }

    #[test]
    fn shared_image_reference_requires_consistent_credential_authority() {
        let digest = format!("sha256:{}", "a".repeat(64));
        let reference = format!("registry.example/app@{digest}");
        let base = |tenant: &str, credential: Option<&str>| TenantProvision {
            tenant_id: tenant.to_string(),
            image_digests: BTreeSet::from([digest.clone()]),
            image_references: BTreeMap::from([(digest.clone(), reference.clone())]),
            image_credentials: credential
                .map(|value| BTreeMap::from([(digest.clone(), value.to_string())]))
                .unwrap_or_default(),
            image_resource_ceilings: BTreeMap::new(),
            container_instance_quotas: BTreeMap::new(),
            reaper: false,
        };
        let desired = BTreeMap::from([
            (
                "tenant:a".to_string(),
                base("tenant:a", Some("platform-registry")),
            ),
            ("tenant:b".to_string(), base("tenant:b", None)),
        ]);
        let conflicts = image_credential_conflicts(&desired);
        assert!(conflicts.contains_key("tenant:a"));
        assert!(conflicts.contains_key("tenant:b"));

        let consistent = BTreeMap::from([
            (
                "tenant:a".to_string(),
                base("tenant:a", Some("platform-registry")),
            ),
            (
                "tenant:b".to_string(),
                base("tenant:b", Some("platform-registry")),
            ),
        ]);
        assert!(image_credential_conflicts(&consistent).is_empty());
    }

    fn test_config(root: &Path) -> SupervisorConfig {
        SupervisorConfig {
            tenant_config_dir: root.join("tenants"),
            socket_dir: root.join("sock"),
            control_socket_dir: root.join("control"),
            secret_dir: root.join("secret"),
            registry_credential_dir: Some(root.join("registry-credentials")),
            upstream_path: root.join("docker.sock"),
            isolation: None,
            scan_interval: Duration::from_millis(100),
            max_tenants: 8,
            max_connections_per_tenant: 8,
            upstream_connect_timeout: Duration::from_millis(100),
            shutdown_timeout: Duration::from_millis(100),
            policy_runtime: "runsc".to_string(),
            allow_runc_dev: false,
            platform_image_digests: BTreeSet::new(),
            policy_nano_cpus: 100_000_000,
            policy_memory_bytes: 32 * 1024 * 1024,
            reaper_inactivity_timeout: Duration::from_secs(60),
            reaper_sweep_interval: Duration::from_millis(100),
            reaper_stop_grace_seconds: 1,
            lease_watch: None,
            provision_tenant_networks: false,
            enforce_tenant_network_isolation: false,
            prepare_images: false,
            image_pull_timeout: Duration::from_secs(5),
            max_concurrent_image_pulls: 2,
        }
    }

    async fn wait_path_exists(path: &Path, expected: bool) {
        for _ in 0..100 {
            if path.exists() == expected {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("path {} did not become {expected}", path.display());
    }

    #[tokio::test]
    async fn reconcile_starts_rekeys_and_deprovisions_tenant() {
        let root = of_securefs::ShortRoot::new("of-agent-sup").unwrap();
        let config = test_config(root.path());
        of_securefs::ensure_secure_dir(&config.tenant_config_dir).unwrap();
        of_securefs::ensure_secure_dir(&config.secret_dir).unwrap();
        let digest1 = format!("sha256:{}", "a".repeat(64));
        let digest2 = format!("sha256:{}", "c".repeat(64));
        let tenant_file = config.tenant_config_dir.join("tenant%3Aalpha.json");
        of_securefs::atomic_write(
            &tenant_file,
            &descriptor("tenant:alpha", &[&digest1], false),
            0o600,
        )
        .unwrap();

        let mut supervisor = Supervisor::new(config.clone()).unwrap();
        supervisor.reconcile_once().await.unwrap();
        let socket = of_securefs::socket_path(&config.socket_dir, "tenant:alpha");
        wait_path_exists(&socket, true).await;
        assert_eq!(supervisor.tenants.len(), 1);
        let first = supervisor.tenants["tenant:alpha"].fingerprint.clone();

        of_securefs::atomic_write(
            &tenant_file,
            &descriptor("tenant:alpha", &[&digest2], false),
            0o600,
        )
        .unwrap();
        supervisor.reconcile_once().await.unwrap();
        wait_path_exists(&socket, true).await;
        let second = supervisor.tenants["tenant:alpha"].fingerprint.clone();
        assert_ne!(first, second, "digest changes must rekey the agent");

        std::fs::remove_file(&tenant_file).unwrap();
        supervisor.reconcile_once().await.unwrap();
        assert!(supervisor.tenants.is_empty());
        assert!(
            !socket.exists(),
            "deprovisioning must remove the tenant socket"
        );
    }

    struct FakeDockerState {
        requests: Vec<String>,
        containers_json: String,
        network_created: bool,
        fail_network: bool,
    }

    /// Container list served by the fake upstream Docker socket: a running
    /// app/proxy pair and an exited container in the tenant session, plus a
    /// running container in a foreign session that client-side label
    /// re-checking must filter out of every stop.
    fn fake_containers_json(session: &str) -> String {
        serde_json::json!([
            {"Id": "id-app", "Names": ["/app"], "State": "running",
             "Labels": {"dev.workerd.session": session}},
            {"Id": "id-app-proxy", "Names": ["/app-proxy"], "State": "running",
             "Labels": {"dev.workerd.session": session}},
            {"Id": "id-old", "Names": ["/old"], "State": "exited",
             "Labels": {"dev.workerd.session": session}},
            {"Id": "id-foreign", "Names": ["/foreign"], "State": "running",
             "Labels": {"dev.workerd.session": "of-other-session"}},
        ])
        .to_string()
    }

    /// Minimal fake upstream Docker socket for supervisor control calls:
    /// records every request line, serves the configured container list,
    /// accepts stops, and answers tenant-network list/inspect/create.
    fn spawn_fake_docker(socket: PathBuf, state: Arc<StdMutex<FakeDockerState>>) -> JoinHandle<()> {
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            fn fixed_response(status: &str, body: &str) -> Vec<u8> {
                format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .into_bytes()
            }

            let listener = tokio::net::UnixListener::bind(socket).unwrap();
            loop {
                let (mut stream, _) = match listener.accept().await {
                    Ok(pair) => pair,
                    Err(_) => return,
                };
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                let mut complete = true;
                while !head.ends_with(b"\r\n\r\n") {
                    if stream.read_exact(&mut byte).await.is_err() || head.len() > 16 * 1024 {
                        complete = false;
                        break;
                    }
                    head.push(byte[0]);
                }
                if !complete {
                    return;
                }
                let request = String::from_utf8_lossy(&head).into_owned();
                // Drain the request body before replying. Closing a Unix
                // stream socket with unread data makes Linux report
                // ECONNRESET to the peer's next read, so the client would
                // lose the response to a bodied request (`POST
                // /networks/create`).
                let content_length = request
                    .lines()
                    .filter_map(|line| line.split_once(':'))
                    .find(|(name, _)| name.trim().eq_ignore_ascii_case("content-length"))
                    .and_then(|(_, value)| value.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                let mut body = vec![0u8; content_length];
                if stream.read_exact(&mut body).await.is_err() {
                    return;
                }
                let request_line = request.lines().next().unwrap_or_default().to_string();
                let response = {
                    let mut state = state.lock().unwrap();
                    state.requests.push(request_line.clone());
                    if request_line.starts_with("GET /containers/json") {
                        fixed_response("200 OK", &state.containers_json.clone())
                    } else if request_line.starts_with("POST /containers/")
                        && request_line.contains("/stop")
                    {
                        fixed_response("204 No Content", "")
                    } else if request_line.starts_with("GET /networks?") {
                        fixed_response("200 OK", "[]")
                    } else if request_line.starts_with("POST /networks/create") {
                        if state.fail_network {
                            fixed_response("500 Internal Server Error", "{}")
                        } else {
                            state.network_created = true;
                            fixed_response("201 Created", "{\"Id\":\"net-1\"}")
                        }
                    } else if request_line.starts_with("GET /networks/") {
                        if state.fail_network {
                            fixed_response("500 Internal Server Error", "{}")
                        } else if !state.network_created {
                            fixed_response("404 Not Found", "{}")
                        } else {
                            let name = request_line
                                .split_whitespace()
                                .nth(1)
                                .unwrap_or_default()
                                .strip_prefix("/networks/")
                                .unwrap_or_default()
                                .to_string();
                            let body = serde_json::json!({
                                "Id": "net-1",
                                "Name": name,
                                "Driver": "bridge",
                                "Labels": {
                                    "dev.workerd.session": name,
                                    "of.container-agent.network": "tenant",
                                },
                            })
                            .to_string();
                            fixed_response("200 OK", &body)
                        }
                    } else {
                        fixed_response("404 Not Found", "{}")
                    }
                };
                if stream.write_all(&response).await.is_err() {
                    return;
                }
                let _ = stream.shutdown().await;
            }
        })
    }

    fn stop_requests(state: &Arc<StdMutex<FakeDockerState>>) -> Vec<String> {
        state
            .lock()
            .unwrap()
            .requests
            .iter()
            .filter(|request| request.contains("/stop"))
            .cloned()
            .collect()
    }

    #[tokio::test]
    async fn descriptor_removal_stops_running_session_containers() {
        let root = of_securefs::ShortRoot::new("of-agent-removal").unwrap();
        let config = test_config(root.path());
        of_securefs::ensure_secure_dir(&config.tenant_config_dir).unwrap();
        of_securefs::ensure_secure_dir(&config.secret_dir).unwrap();
        let session = of_config::session_id_for_tenant("tenant:alpha");
        let state = Arc::new(StdMutex::new(FakeDockerState {
            requests: Vec::new(),
            containers_json: fake_containers_json(&session),
            network_created: false,
            fail_network: false,
        }));
        let fake_docker = spawn_fake_docker(config.upstream_path.clone(), state.clone());
        wait_path_exists(&config.upstream_path, true).await;

        let digest = format!("sha256:{}", "a".repeat(64));
        let tenant_file = config.tenant_config_dir.join("tenant%3Aalpha.json");
        of_securefs::atomic_write(
            &tenant_file,
            &descriptor("tenant:alpha", &[&digest], false),
            0o600,
        )
        .unwrap();

        let mut supervisor = Supervisor::new(config.clone()).unwrap();
        supervisor.reconcile_once().await.unwrap();
        let socket = of_securefs::socket_path(&config.socket_dir, "tenant:alpha");
        wait_path_exists(&socket, true).await;
        assert_eq!(supervisor.tenants.len(), 1);
        assert!(
            state.lock().unwrap().requests.is_empty(),
            "starting a tenant without networks or image preparation must not call Docker control"
        );

        std::fs::remove_file(&tenant_file).unwrap();
        supervisor.reconcile_once().await.unwrap();
        assert!(supervisor.tenants.is_empty());
        assert!(!socket.exists(), "removal must remove the tenant socket");
        fake_docker.abort();

        let requests = state.lock().unwrap().requests.clone();
        assert!(
            requests
                .iter()
                .any(|request| request.starts_with("GET /containers/json")),
            "removal must list the removed tenant's session containers: {requests:?}"
        );
        let stops = stop_requests(&state);
        assert_eq!(
            stops,
            vec![
                "POST /containers/id-app/stop?t=1 HTTP/1.1".to_string(),
                "POST /containers/id-app-proxy/stop?t=1 HTTP/1.1".to_string(),
            ],
            "removal must stop exactly the running session containers"
        );
        supervisor.shutdown().await;
    }

    #[tokio::test]
    async fn failed_tenant_start_stops_running_session_containers() {
        let root = of_securefs::ShortRoot::new("of-agent-startfail").unwrap();
        let mut config = test_config(root.path());
        config.provision_tenant_networks = true;
        of_securefs::ensure_secure_dir(&config.tenant_config_dir).unwrap();
        of_securefs::ensure_secure_dir(&config.secret_dir).unwrap();
        let session = of_config::session_id_for_tenant("tenant:alpha");
        let state = Arc::new(StdMutex::new(FakeDockerState {
            requests: Vec::new(),
            containers_json: fake_containers_json(&session),
            network_created: false,
            fail_network: false,
        }));
        let fake_docker = spawn_fake_docker(config.upstream_path.clone(), state.clone());
        wait_path_exists(&config.upstream_path, true).await;

        let digest1 = format!("sha256:{}", "a".repeat(64));
        let digest2 = format!("sha256:{}", "c".repeat(64));
        let tenant_file = config.tenant_config_dir.join("tenant%3Aalpha.json");
        of_securefs::atomic_write(
            &tenant_file,
            &descriptor("tenant:alpha", &[&digest1], false),
            0o600,
        )
        .unwrap();

        let mut supervisor = Supervisor::new(config.clone()).unwrap();
        supervisor.reconcile_once().await.unwrap();
        assert_eq!(
            supervisor.tenants.len(),
            1,
            "network provisioning must succeed on the first reconcile: {:?}",
            state.lock().unwrap().requests
        );
        let socket = of_securefs::socket_path(&config.socket_dir, "tenant:alpha");
        wait_path_exists(&socket, true).await;
        assert!(
            stop_requests(&state).is_empty(),
            "a successful start must not stop session containers"
        );

        // Rekey the tenant while network provisioning fails: the old agent
        // stops, the restart never starts, and no reaper owns the session.
        state.lock().unwrap().fail_network = true;
        of_securefs::atomic_write(
            &tenant_file,
            &descriptor("tenant:alpha", &[&digest2], false),
            0o600,
        )
        .unwrap();
        supervisor.reconcile_once().await.unwrap();
        assert!(
            supervisor.tenants.is_empty(),
            "a failed restart must not register the tenant"
        );
        fake_docker.abort();

        let stops = stop_requests(&state);
        assert_eq!(
            stops,
            vec![
                "POST /containers/id-app/stop?t=1 HTTP/1.1".to_string(),
                "POST /containers/id-app-proxy/stop?t=1 HTTP/1.1".to_string(),
            ],
            "a failed restart must stop the running session containers"
        );
        supervisor.shutdown().await;
    }

    #[test]
    fn runc_requires_explicit_dev_acknowledgement() {
        let root = of_securefs::ShortRoot::new("of-agent-runtime").unwrap();
        let mut config = test_config(root.path());
        config.policy_runtime = "runc".to_string();
        assert!(config.validate().is_err());
        config.allow_runc_dev = true;
        config.validate().unwrap();
        config.policy_runtime = "runc-debug".to_string();
        assert!(config.validate().is_err());
    }

    #[test]
    fn lease_watch_enables_reaper_without_control_secret() {
        let root = of_securefs::ShortRoot::new("of-agent-lease-cfg").unwrap();
        let mut config = test_config(root.path());
        config.lease_watch = Some(crate::LeaseWatchConfig {
            store: crate::LeaseStoreConfig::Fs {
                root: root.path().join("leases"),
            },
            holder_id: "cell-a".to_string(),
            holder_id_file: None,
            clock_skew_margin_ms: 5_000,
        });
        let supervisor = Supervisor::new(config).unwrap();
        let digest = format!("sha256:{}", "d".repeat(64));
        let provision = TenantProvision {
            tenant_id: "tenant:alpha".to_string(),
            image_digests: BTreeSet::from([digest.clone()]),
            image_references: BTreeMap::from([(
                digest.clone(),
                format!("registry.example/app@{digest}"),
            )]),
            image_credentials: BTreeMap::new(),
            image_resource_ceilings: BTreeMap::new(),
            container_instance_quotas: BTreeMap::new(),
            reaper: false,
        };

        let agent = supervisor.agent_config(&provision, None).unwrap();
        let reaper = agent.reaper.expect("lease watch must enable reaper");
        assert!(reaper.control.is_none());
        assert!(reaper.lease_watch.is_some());
    }

    #[test]
    fn isolation_socket_owner_comes_from_the_uid_registry() {
        let root = of_securefs::ShortRoot::new("of-agent-uids").unwrap();
        let mut config = test_config(root.path());
        let isolation = IsolationConfig {
            base: 60_000,
            span: 2_000,
            uid_registry: root.path().join("uids").join("registry"),
        };
        config.isolation = Some(isolation.clone());
        let mut bad = config.clone();
        bad.isolation = Some(IsolationConfig {
            uid_registry: PathBuf::from("relative/registry"),
            ..isolation.clone()
        });
        assert!(bad.validate().is_err());

        let host = of_securefs::UidRegistry::new(
            isolation.uid_registry.clone(),
            isolation.base,
            isolation.span,
        )
        .unwrap();
        let allocation = host.allocate(&["tenant:alpha".to_string()]).unwrap();
        let mut supervisor = Supervisor::new(config).unwrap();
        supervisor.tenant_uids = host.load().unwrap();
        let digest = format!("sha256:{}", "d".repeat(64));
        let provision = |tenant: &str| TenantProvision {
            tenant_id: tenant.to_string(),
            image_digests: BTreeSet::from([digest.clone()]),
            image_references: BTreeMap::from([(
                digest.clone(),
                format!("registry.example/app@{digest}"),
            )]),
            image_credentials: BTreeMap::new(),
            image_resource_ceilings: BTreeMap::new(),
            container_instance_quotas: BTreeMap::new(),
            reaper: false,
        };

        let uid = allocation.uids["tenant:alpha"];
        let agent = supervisor
            .agent_config(&provision("tenant:alpha"), None)
            .unwrap();
        assert_eq!(agent.socket_owner, Some((uid, uid)));
        // A tenant the host has not registered gets no socket owner.
        assert!(supervisor
            .agent_config(&provision("tenant:beta"), None)
            .is_err());
    }

    #[test]
    fn image_pull_singleflight_reuses_live_locks_and_sweeps_dead_entries() {
        let coordinator = ImagePullCoordinator::default();
        let first = coordinator.lock_for("registry.example/app@sha256:a");
        let second = coordinator.lock_for("registry.example/app@sha256:a");
        assert!(Arc::ptr_eq(&first, &second));
        coordinator.sweep();
        assert!(Arc::ptr_eq(
            &first,
            &coordinator.lock_for("registry.example/app@sha256:a")
        ));
        drop(first);
        drop(second);
        coordinator.sweep();
        assert!(
            coordinator.locks.lock().unwrap().is_empty(),
            "dead weak pull-lock entries must be swept"
        );
    }

    #[tokio::test]
    async fn image_preparation_gates_socket_exposure_until_exact_digest_is_local() {
        let root = of_securefs::ShortRoot::new("of-agent-prep").unwrap();
        let mut config = test_config(root.path());
        config.prepare_images = true;
        config.image_pull_timeout = Duration::from_secs(2);
        let docker_socket = root.path().join("docker.sock");
        config.upstream_path = docker_socket.clone();
        of_securefs::ensure_secure_dir(&config.tenant_config_dir).unwrap();
        of_securefs::ensure_secure_dir(&config.secret_dir).unwrap();

        let digest = format!("sha256:{}", "e".repeat(64));
        let reference = format!("registry.example/app@{digest}");
        let tenant_file = config.tenant_config_dir.join("tenant%3Aalpha.json");
        of_securefs::atomic_write(
            &tenant_file,
            &descriptor("tenant:alpha", &[&digest], false),
            0o600,
        )
        .unwrap();

        let listener = tokio::net::UnixListener::bind(&docker_socket).unwrap();
        let (post_seen_tx, mut post_seen_rx) = tokio::sync::mpsc::channel(1);
        let (release_pull_tx, release_pull_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let mut release_pull_rx = release_pull_rx;
            for index in 0..3 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    tokio::io::AsyncReadExt::read_exact(&mut stream, &mut byte)
                        .await
                        .unwrap();
                    head.push(byte[0]);
                }
                let response = match index {
                    0 => b"HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_vec(),
                    1 => {
                        let _ = post_seen_tx.send(()).await;
                        let _ = (&mut release_pull_rx).await;
                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n".to_vec()
                    }
                    _ => {
                        let body = serde_json::json!({"RepoDigests": [reference]}).to_string();
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .into_bytes()
                    }
                };
                tokio::io::AsyncWriteExt::write_all(&mut stream, &response)
                    .await
                    .unwrap();
                tokio::io::AsyncWriteExt::shutdown(&mut stream)
                    .await
                    .unwrap();
            }
        });

        let mut supervisor = Supervisor::new(config.clone()).unwrap();
        supervisor.reconcile_once().await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), post_seen_rx.recv())
            .await
            .expect("image pull request was not started")
            .unwrap();
        let socket = of_securefs::socket_path(&config.socket_dir, "tenant:alpha");
        assert!(
            !socket.exists(),
            "tenant socket must not exist before image preparation completes"
        );
        let _ = release_pull_tx.send(());
        wait_path_exists(&socket, true).await;
        server.await.unwrap();
        supervisor.shutdown().await;
    }

    #[tokio::test]
    async fn crashed_tenant_agent_restarts_while_descriptor_is_current() {
        let root = of_securefs::ShortRoot::new("of-agent-restart").unwrap();
        let config = test_config(root.path());
        of_securefs::ensure_secure_dir(&config.tenant_config_dir).unwrap();
        of_securefs::ensure_secure_dir(&config.secret_dir).unwrap();
        let digest = format!("sha256:{}", "f".repeat(64));
        let tenant_file = config.tenant_config_dir.join("tenant%3Aalpha.json");
        of_securefs::atomic_write(
            &tenant_file,
            &descriptor("tenant:alpha", &[&digest], true),
            0o600,
        )
        .unwrap();
        of_securefs::atomic_write(
            &config.secret_dir.join("tenant%3Aalpha"),
            b"0123456789abcdef0123456789abcdef",
            0o600,
        )
        .unwrap();

        let mut supervisor = Supervisor::new(config.clone()).unwrap();
        supervisor.reconcile_once().await.unwrap();
        assert_eq!(supervisor.tenants.len(), 1);
        supervisor.tenants["tenant:alpha"].task.abort();
        for _ in 0..100 {
            if supervisor.tenants["tenant:alpha"].task.is_finished() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(supervisor.tenants["tenant:alpha"].task.is_finished());

        supervisor.reconcile_once().await.unwrap();
        assert_eq!(
            supervisor.tenants.len(),
            1,
            "current crashed tenant agent must be restarted"
        );
        let socket = of_securefs::socket_path(&config.socket_dir, "tenant:alpha");
        wait_path_exists(&socket, true).await;
        supervisor.shutdown().await;
    }

    #[test]
    fn tenant_restart_delay_is_zero_then_exponential_and_capped() {
        assert_eq!(tenant_restart_delay(1), Duration::ZERO);
        assert_eq!(tenant_restart_delay(2), Duration::from_secs(1));
        assert_eq!(tenant_restart_delay(3), Duration::from_secs(2));
        assert_eq!(tenant_restart_delay(7), Duration::from_secs(32));
        assert_eq!(tenant_restart_delay(8), Duration::from_secs(60));
        assert_eq!(tenant_restart_delay(u32::MAX), Duration::from_secs(60));
    }

    #[tokio::test]
    async fn repeated_immediate_tenant_crash_backs_off_restart() {
        let root = of_securefs::ShortRoot::new("of-agent-crash-backoff").unwrap();
        let mut config = test_config(root.path());
        config.scan_interval = Duration::from_secs(30);
        of_securefs::ensure_secure_dir(&config.tenant_config_dir).unwrap();
        of_securefs::ensure_secure_dir(&config.secret_dir).unwrap();
        let digest = format!("sha256:{}", "e".repeat(64));
        let tenant_file = config.tenant_config_dir.join("tenant%3Aalpha.json");
        of_securefs::atomic_write(
            &tenant_file,
            &descriptor("tenant:alpha", &[&digest], true),
            0o600,
        )
        .unwrap();
        of_securefs::atomic_write(
            &config.secret_dir.join("tenant%3Aalpha"),
            b"0123456789abcdef0123456789abcdef",
            0o600,
        )
        .unwrap();

        let mut supervisor = Supervisor::new(config).unwrap();
        supervisor.reconcile_once().await.unwrap();
        supervisor.tenants["tenant:alpha"].task.abort();
        for _ in 0..100 {
            if supervisor.tenants["tenant:alpha"].task.is_finished() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        supervisor.reconcile_once().await.unwrap();
        assert_eq!(supervisor.tenants.len(), 1);

        supervisor.tenants["tenant:alpha"].task.abort();
        for _ in 0..100 {
            if supervisor.tenants["tenant:alpha"].task.is_finished() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        supervisor.reconcile_once().await.unwrap();
        assert!(
            supervisor.tenants.is_empty(),
            "an immediate repeated crash must not respawn in the same scan"
        );
        let backoff = &supervisor.restart_backoff["tenant:alpha"];
        assert_eq!(backoff.failures, 2);
        assert!(backoff.next_start.is_some());

        supervisor.reconcile_once().await.unwrap();
        assert!(supervisor.tenants.is_empty());
        supervisor.shutdown().await;
    }

    #[tokio::test]
    async fn registry_credential_rotation_rekeys_tenant_agent() {
        let root = of_securefs::ShortRoot::new("of-agent-regcred-rekey").unwrap();
        let config = test_config(root.path());
        of_securefs::ensure_secure_dir(&config.tenant_config_dir).unwrap();
        of_securefs::ensure_secure_dir(&config.secret_dir).unwrap();
        write_test_credential(root.path(), "registry.example", "token-one");
        let digest = format!("sha256:{}", "c".repeat(64));
        let body = serde_json::to_vec(&serde_json::json!({
            "schema": TENANT_DESCRIPTOR_SCHEMA,
            "tenantId": "tenant:alpha",
            "imageDigests": [digest.clone()],
            "imageReferences": {digest.clone(): format!("registry.example/app@{digest}")},
            "imageCredentials": {digest.clone(): "platform-registry"},
            "imageResources": {},
            "containerQuotas": {},
            "reaper": false,
        }))
        .unwrap();
        let tenant_file = config.tenant_config_dir.join("tenant%3Aalpha.json");
        of_securefs::atomic_write(&tenant_file, &body, 0o600).unwrap();

        let mut supervisor = Supervisor::new(config.clone()).unwrap();
        supervisor.reconcile_once().await.unwrap();
        assert_eq!(supervisor.tenants.len(), 1);
        let first = supervisor.tenants["tenant:alpha"].fingerprint.clone();

        write_test_credential(root.path(), "registry.example", "token-two");
        supervisor.reconcile_once().await.unwrap();
        let second = supervisor.tenants["tenant:alpha"].fingerprint.clone();
        assert_ne!(
            first, second,
            "credential rotation must rekey the tenant agent"
        );
        supervisor.shutdown().await;
    }

    #[tokio::test]
    async fn control_secret_rotation_rekeys_and_missing_secret_fails_closed() {
        let root = of_securefs::ShortRoot::new("of-agent-rot").unwrap();
        let config = test_config(root.path());
        of_securefs::ensure_secure_dir(&config.tenant_config_dir).unwrap();
        of_securefs::ensure_secure_dir(&config.secret_dir).unwrap();
        let digest = format!("sha256:{}", "b".repeat(64));
        let tenant_file = config.tenant_config_dir.join("tenant%3Aalpha.json");
        of_securefs::atomic_write(
            &tenant_file,
            &descriptor("tenant:alpha", &[&digest], true),
            0o600,
        )
        .unwrap();
        let secret_file = config.secret_dir.join("tenant%3Aalpha");
        of_securefs::atomic_write(&secret_file, b"0123456789abcdef0123456789abcdef", 0o600)
            .unwrap();

        let mut supervisor = Supervisor::new(config.clone()).unwrap();
        supervisor.reconcile_once().await.unwrap();
        assert_eq!(supervisor.tenants.len(), 1);
        let first = supervisor.tenants["tenant:alpha"].fingerprint.clone();
        wait_path_exists(
            &of_securefs::socket_path(&config.control_socket_dir, "tenant:alpha"),
            true,
        )
        .await;

        of_securefs::atomic_write(&secret_file, b"fedcba9876543210fedcba9876543210", 0o600)
            .unwrap();
        supervisor.reconcile_once().await.unwrap();
        let second = supervisor.tenants["tenant:alpha"].fingerprint.clone();
        assert_ne!(first, second, "secret rotation must rekey the agent");

        std::fs::remove_file(&secret_file).unwrap();
        supervisor.reconcile_once().await.unwrap();
        assert!(
            supervisor.tenants.is_empty(),
            "missing control secret must stop the tenant fail-closed"
        );
    }

    #[test]
    fn scan_rejects_loose_or_mismatched_files() {
        let root = of_securefs::ShortRoot::new("of-agent-scan").unwrap();
        let dir = root.path().join("tenants");
        of_securefs::ensure_secure_dir(&dir).unwrap();
        let digest = format!("sha256:{}", "b".repeat(64));
        let path = dir.join("tenant%3Aalpha.json");
        of_securefs::atomic_write(&path, &descriptor("tenant:alpha", &[&digest], true), 0o600)
            .unwrap();
        let report = scan_tenant_descriptors(&dir, 8).unwrap();
        assert_eq!(report.desired.len(), 1);
        assert!(report.invalid.is_empty());

        std::fs::write(dir.join("bad.json"), b"{}").unwrap();
        let report = scan_tenant_descriptors(&dir, 8).unwrap();
        assert_eq!(report.desired.len(), 1);
        assert_eq!(report.invalid.len(), 1);
    }
}
