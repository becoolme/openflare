//! Signed-state driven container-agent tenant provisioning.
//!
//! of-host is the writer side of the `of-container-tenant/v1` contract. It
//! derives the exact immutable image digest set from the verified desired
//! state and provisions the per-tenant control secret used by the authenticated
//! activity channel. Both directories are dedicated to this contract and must
//! be owned by the same runtime user as the agent supervisor.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::json;

use crate::container_registry::{
    prune_runtime_credentials, write_runtime_credentials, ContainerRegistryCredentials,
};
use snapshot_protocol::compute_desired::{
    ComputeDesired, ContainerInstanceDesired, ContainerSchedulingPolicy, TenantDesired,
};

pub const CONTAINER_TENANT_DESCRIPTOR_SCHEMA: &str = "of-container-tenant/v5";

/// Maximum bytes read from an existing descriptor when a rejected tenant's
/// stale descriptor is retained across a reconcile.
const MAX_RETAINED_DESCRIPTOR_BYTES: u64 = 1024 * 1024;
/// Maximum credential references retained from one stale descriptor.
const MAX_RETAINED_CREDENTIAL_REFS: usize = 64;
/// Maximum rejected tenants named in one warning log line.
pub const MAX_REPORTED_REJECTED_TENANTS: usize = 32;

/// Outcome of one reconcile pass.
///
/// Non-tenant errors (directory or secret I/O, host registry-credential
/// configuration) still surface as `Err` and keep the previous generation.
/// Per-tenant signed-state errors are collected here instead: that tenant's
/// descriptor is left stale while every accepted tenant is provisioned, so a
/// single tenant cannot block snapshot adoption for the rest of the pod.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ContainerProvisionReport {
    /// Tenants whose descriptor and secret were written this pass.
    pub provisioned: Vec<String>,
    /// Tenant -> bounded reason it was refused. A refused tenant keeps its
    /// previous descriptor (when one exists) instead of being deprovisioned.
    pub rejected: BTreeMap<String, String>,
}

#[derive(Clone, Debug)]
pub struct ContainerProvisioner {
    pub descriptor_dir: PathBuf,
    pub secret_dir: PathBuf,
    platform_image: Option<(String, String)>,
    registry_credentials_file: Option<PathBuf>,
    registry_credential_dir: Option<PathBuf>,
    lease_holder: Option<String>,
    deprovision_grace: Duration,
    retire_since: Arc<Mutex<BTreeMap<String, Instant>>>,
}

impl ContainerProvisioner {
    pub fn new(descriptor_dir: PathBuf, secret_dir: PathBuf) -> Self {
        Self {
            descriptor_dir,
            secret_dir,
            platform_image: None,
            registry_credentials_file: None,
            registry_credential_dir: None,
            lease_holder: None,
            deprovision_grace: Duration::from_secs(90),
            retire_since: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    /// Add the platform-owned egress interceptor image to every tenant's
    /// create-policy allowlist. The image must already be digest pinned.
    pub fn with_platform_image(mut self, image: &str) -> Result<Self, String> {
        if !of_config::valid_digest_image_reference(image) {
            return Err("container egress interceptor image must be digest pinned".into());
        }
        self.platform_image = image
            .rsplit_once('@')
            .map(|(_, digest)| (digest.to_string(), image.to_string()));
        Ok(self)
    }

    /// Enable host-only registry credential distribution. The source artifact
    /// is re-read on every reconcile so rotation does not depend on a signed
    /// snapshot revision; the runtime dir is the supervisor's dedicated
    /// `--registry-credential-dir`.
    pub fn with_registry_credential_distribution(
        mut self,
        source_file: PathBuf,
        runtime_dir: PathBuf,
    ) -> Self {
        self.registry_credentials_file = Some(source_file);
        self.registry_credential_dir = Some(runtime_dir);
        self
    }

    /// Publish the current object-store placement holder for the co-located
    /// agent supervisor. The holder is process-generation unique, so it must
    /// be rewritten on every host start rather than copied into static config.
    pub fn with_lease_holder(mut self, holder: &str) -> Result<Self, String> {
        if holder.is_empty()
            || holder.len() > 255
            || holder.bytes().any(|byte| {
                !(byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-' | b':'))
            })
        {
            return Err("placement holder identity contains forbidden characters".into());
        }
        self.lease_holder = Some(holder.to_string());
        Ok(self)
    }

    /// Override the deprovision grace. Production passes the host's workerd
    /// drain budget so workerd shutdown cleanup can still reach the agent;
    /// tests use zero for immediate cleanup.
    pub fn with_deprovision_grace(mut self, grace: Duration) -> Self {
        self.deprovision_grace = grace;
        self
    }

    /// Reconcile descriptors and secrets to the verified complete desired set.
    ///
    /// Signed-state failures are isolated per tenant: a tenant whose image
    /// references, resource bounds, or registry credential provenance cannot
    /// be validated is reported in [`ContainerProvisionReport::rejected`],
    /// keeps its previously written descriptor when one exists, and does not
    /// prevent the remaining tenants from adopting the new snapshot.
    /// Host-local failures (dedicated directory I/O, missing runtime
    /// credential configuration, or malformed existing secrets) still fail the
    /// whole reconcile.
    pub fn reconcile(&self, desired: &ComputeDesired) -> io::Result<ContainerProvisionReport> {
        of_securefs::ensure_secure_dir(&self.descriptor_dir)?;
        of_securefs::ensure_secure_dir(&self.secret_dir)?;

        let mut accepted: BTreeMap<String, ContainerTenantImageAuthority> = BTreeMap::new();
        let mut rejected: BTreeMap<String, String> = BTreeMap::new();
        for tenant in &desired.tenants {
            match tenant_image_authority(tenant) {
                Ok(Some(authority)) => {
                    accepted.insert(tenant.tenant_id.clone(), authority);
                }
                Ok(None) => {}
                Err(error) => {
                    rejected.insert(tenant.tenant_id.clone(), error);
                }
            }
        }

        // Registry credentials are host configuration, but a missing or
        // out-of-scope credential is a per-tenant signed-state failure: refuse
        // only the tenants that asked for one.
        let registry_credentials = if accepted
            .values()
            .any(|authority| !authority.image_credentials.is_empty())
        {
            match &self.registry_credentials_file {
                None => {
                    reject_credentialed_tenants(
                        &mut accepted,
                        &mut rejected,
                        "signed container credentials require a credential artifact",
                    );
                    None
                }
                Some(source) => match ContainerRegistryCredentials::load(source) {
                    Ok(credentials) => Some(credentials),
                    Err(error) => {
                        reject_credentialed_tenants(&mut accepted, &mut rejected, &error);
                        None
                    }
                },
            }
        } else {
            None
        };
        if let Some(credentials) = &registry_credentials {
            let mut failures = Vec::new();
            for (tenant, authority) in &accepted {
                for (digest, credential_ref) in &authority.image_credentials {
                    let Some(reference) = authority.references.get(digest) else {
                        failures.push((
                            tenant.clone(),
                            "signed container credential missing image reference".to_string(),
                        ));
                        break;
                    };
                    if let Err(error) =
                        credentials.authorize_reference(tenant, credential_ref, reference)
                    {
                        failures.push((tenant.clone(), error));
                        break;
                    }
                }
            }
            for (tenant, error) in failures {
                accepted.remove(&tenant);
                rejected.insert(tenant, error);
            }
        }

        let required_credential_refs = accepted_credential_refs(&accepted);
        if !required_credential_refs.is_empty() {
            let credentials = registry_credentials.as_ref().ok_or_else(|| {
                io::Error::other("signed container credentials require a credential artifact")
            })?;
            let runtime_dir = self.registry_credential_dir.as_ref().ok_or_else(|| {
                io::Error::other("signed container credentials require a runtime credential dir")
            })?;
            write_runtime_credentials(runtime_dir, credentials, &required_credential_refs)?;
        }

        let lease_holder_path = self.descriptor_dir.join("lease-holder");
        if let Some(holder) = &self.lease_holder {
            // Unchanged ticks must not pay the fsync pair per file.
            of_securefs::atomic_write_if_changed(&lease_holder_path, holder.as_bytes(), 0o600)?;
        } else if lease_holder_path.exists() {
            std::fs::remove_file(&lease_holder_path)?;
        }

        // Resolve each accepted tenant's descriptor data independently so one
        // malformed or conflicting declaration is refused on its own.
        let mut prepared: BTreeMap<String, PreparedTenantDescriptor> = BTreeMap::new();
        for tenant in &desired.tenants {
            let Some(authority) = accepted.get(&tenant.tenant_id) else {
                continue;
            };
            let descriptor = (|| -> Result<PreparedTenantDescriptor, String> {
                let mut image_references = authority.references.clone();
                if let Some((platform_digest, platform_reference)) = &self.platform_image {
                    if let Some(existing) = image_references.get(platform_digest) {
                        if existing != platform_reference {
                            return Err(
                                "platform sidecar image repository conflicts with tenant image digest"
                                    .into(),
                            );
                        }
                    } else {
                        image_references
                            .insert(platform_digest.clone(), platform_reference.clone());
                    }
                }
                Ok(PreparedTenantDescriptor {
                    image_references,
                    image_credentials: authority.image_credentials.clone(),
                    image_resources: tenant_container_resources(tenant)?,
                    container_quotas: tenant_container_quotas(tenant)?,
                })
            })();
            match descriptor {
                Ok(descriptor) => {
                    prepared.insert(tenant.tenant_id.clone(), descriptor);
                }
                Err(error) => {
                    rejected.insert(tenant.tenant_id.clone(), error);
                }
            }
        }

        let mut wanted_descriptor_names = BTreeSet::new();
        let mut wanted_secret_names = BTreeSet::new();
        for (tenant, descriptor) in &prepared {
            let encoded = of_securefs::segment_encode(tenant);
            wanted_descriptor_names.insert(format!("{encoded}.json"));
            wanted_secret_names.insert(encoded.clone());
            self.ensure_secret(&encoded)?;
            let digests: BTreeSet<String> = descriptor.image_references.keys().cloned().collect();
            let body = json!({
                "schema": CONTAINER_TENANT_DESCRIPTOR_SCHEMA,
                "tenantId": tenant,
                "imageDigests": digests,
                "imageReferences": &descriptor.image_references,
                "imageCredentials": &descriptor.image_credentials,
                "imageResources": &descriptor.image_resources,
                "containerQuotas": &descriptor.container_quotas,
                // workerd opens an automatic long-lived monitor wait after
                // every start/adoption. The agent uses that exact connection
                // as lifecycle ownership evidence, so the backstop can be
                // enabled without inferring activity from Docker control
                // traffic or unsigned time-only claims.
                "reaper": true,
            });
            let bytes = serde_json::to_vec(&body)
                .map_err(|error| io::Error::other(format!("descriptor encode: {error}")))?;
            // Skip the durable rewrite when the descriptor on disk is
            // already byte-identical — reconcile runs on every poll
            // tick, snapshot revision unchanged or not.
            of_securefs::atomic_write_if_changed(
                &self.descriptor_dir.join(format!("{encoded}.json")),
                &bytes,
                0o600,
            )?;
        }

        // A refused tenant keeps serving its previously provisioned
        // containers. Retain its descriptor, secret, and credential files
        // until its signed declaration becomes valid again, rather than
        // treating the refusal as a removal and deprovisioning it.
        let mut retained_credential_refs = BTreeSet::new();
        for tenant in rejected.keys() {
            let encoded = of_securefs::segment_encode(tenant);
            let descriptor_path = self.descriptor_dir.join(format!("{encoded}.json"));
            if !descriptor_path.is_file() {
                continue;
            }
            wanted_descriptor_names.insert(format!("{encoded}.json"));
            wanted_secret_names.insert(encoded.clone());
            self.ensure_secret(&encoded)?;
            retained_credential_refs.extend(retained_descriptor_credential_refs(&descriptor_path));
        }

        let now = Instant::now();
        let mut retire_since = self
            .retire_since
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        for encoded in wanted_secret_names.iter() {
            retire_since.remove(encoded);
        }
        let mut stale_present = BTreeSet::new();
        for entry in std::fs::read_dir(&self.descriptor_dir)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.ends_with(".json") || wanted_descriptor_names.contains(&name) {
                continue;
            }
            let encoded = name.trim_end_matches(".json");
            // Foreign files in this dedicated directory are misconfiguration;
            // remove them without giving them a tenant lifecycle grace.
            if of_securefs::segment_decode(encoded).is_none() {
                std::fs::remove_file(entry.path())?;
                continue;
            }
            if self.retirement_expired(&mut retire_since, encoded, now) {
                std::fs::remove_file(entry.path())?;
            } else {
                stale_present.insert(encoded.to_string());
            }
        }
        for entry in std::fs::read_dir(&self.secret_dir)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if wanted_secret_names.contains(&name) {
                continue;
            }
            // Only remove names that decode as tenant segments. Foreign files
            // are left untouched and surface as operational misconfiguration.
            if of_securefs::segment_decode(&name).is_none() {
                continue;
            }
            if self.retirement_expired(&mut retire_since, &name, now) {
                std::fs::remove_file(entry.path())?;
            } else {
                stale_present.insert(name);
            }
        }
        retire_since.retain(|encoded, _| stale_present.contains(encoded));
        let mut retain_credential_refs = required_credential_refs;
        retain_credential_refs.extend(retained_credential_refs);
        if self.registry_credential_dir.is_some() || !retain_credential_refs.is_empty() {
            let runtime_dir = self.registry_credential_dir.as_ref().ok_or_else(|| {
                io::Error::other("registry credential pruning requires a runtime credential dir")
            })?;
            // A configured distribution surface is created even when this
            // snapshot has no valid credential use, so pruning can still
            // remove revoked files and the supervisor sees its dedicated dir.
            of_securefs::ensure_secure_dir(runtime_dir)?;
            prune_runtime_credentials(runtime_dir, &retain_credential_refs)?;
        }
        Ok(ContainerProvisionReport {
            provisioned: prepared.keys().cloned().collect(),
            rejected,
        })
    }

    fn retirement_expired(
        &self,
        retire_since: &mut BTreeMap<String, Instant>,
        encoded_tenant: &str,
        now: Instant,
    ) -> bool {
        if self.deprovision_grace.is_zero() {
            return true;
        }
        match retire_since.get(encoded_tenant) {
            Some(since) if now.duration_since(*since) >= self.deprovision_grace => true,
            Some(_) => false,
            None => {
                retire_since.insert(encoded_tenant.to_string(), now);
                false
            }
        }
    }

    fn ensure_secret(&self, encoded_tenant: &str) -> io::Result<()> {
        let path = self.secret_dir.join(encoded_tenant);
        if path.exists() {
            of_securefs::load_service_secret(&path, of_securefs::SecretPurpose::ServiceHmac)?;
            return Ok(());
        }
        let mut random = [0u8; 32];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut file| file.read_exact(&mut random))
            .map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!("container control secret entropy unavailable: {error}"),
                )
            })?;
        of_securefs::atomic_write(&path, hex::encode(random).as_bytes(), 0o600)
    }
}

/// Descriptor input resolved for one accepted tenant.
#[derive(Clone, Debug)]
struct PreparedTenantDescriptor {
    image_references: BTreeMap<String, String>,
    image_credentials: BTreeMap<String, String>,
    image_resources: BTreeMap<String, serde_json::Value>,
    container_quotas: BTreeMap<String, serde_json::Value>,
}

fn reject_credentialed_tenants(
    accepted: &mut BTreeMap<String, ContainerTenantImageAuthority>,
    rejected: &mut BTreeMap<String, String>,
    reason: &str,
) {
    let tenants: Vec<String> = accepted
        .iter()
        .filter(|(_, authority)| !authority.image_credentials.is_empty())
        .map(|(tenant, _)| tenant.clone())
        .collect();
    for tenant in tenants {
        accepted.remove(&tenant);
        rejected.insert(tenant, reason.to_string());
    }
}

fn accepted_credential_refs(
    accepted: &BTreeMap<String, ContainerTenantImageAuthority>,
) -> BTreeSet<String> {
    accepted
        .values()
        .flat_map(|authority| authority.image_credentials.values().cloned())
        .collect()
}

/// Credential references used by a rejected tenant's previously written
/// descriptor. They are retained so a stale descriptor cannot lose the runtime
/// credential files it may still load while it keeps serving.
fn retained_descriptor_credential_refs(path: &Path) -> BTreeSet<String> {
    let Ok(metadata) = std::fs::metadata(path) else {
        return BTreeSet::new();
    };
    if !metadata.is_file() || metadata.len() > MAX_RETAINED_DESCRIPTOR_BYTES {
        return BTreeSet::new();
    }
    let Ok(bytes) = std::fs::read(path) else {
        return BTreeSet::new();
    };
    let Ok(body) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return BTreeSet::new();
    };
    body.get("imageCredentials")
        .and_then(|value| value.as_object())
        .map(|credentials| {
            credentials
                .values()
                .filter_map(|value| value.as_str())
                .take(MAX_RETAINED_CREDENTIAL_REFS)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

pub fn desired_has_containers(desired: &ComputeDesired) -> bool {
    desired
        .tenants
        .iter()
        .flat_map(|tenant| &tenant.workers)
        .any(|worker| !worker.containers.is_empty())
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ContainerTenantImageAuthority {
    pub references: BTreeMap<String, String>,
    pub image_credentials: BTreeMap<String, String>,
}

/// Tenant -> digest-keyed exact immutable image references plus the signed
/// credential provenance for those references. The same digest may repeat only
/// through the exact same reference and the exact same credential authority;
/// mixing anonymous and credentialed uses (or two credential refs) is ambiguous
/// registry authority and fails closed.
pub fn container_tenant_image_authorities(
    desired: &ComputeDesired,
) -> Result<BTreeMap<String, ContainerTenantImageAuthority>, String> {
    let mut out: BTreeMap<String, ContainerTenantImageAuthority> = BTreeMap::new();
    for tenant in &desired.tenants {
        if let Some(authority) = tenant_image_authority(tenant)? {
            out.insert(tenant.tenant_id.clone(), authority);
        }
    }
    Ok(out)
}

/// Extract one tenant's signed image references and credential provenance.
/// Every ambiguity stays local to this tenant so reconcile can refuse it
/// without refusing unrelated tenants.
fn tenant_image_authority(
    tenant: &TenantDesired,
) -> Result<Option<ContainerTenantImageAuthority>, String> {
    let mut authority = ContainerTenantImageAuthority::default();
    let mut credential_uses: BTreeMap<String, Option<String>> = BTreeMap::new();
    for worker in &tenant.workers {
        for container in &worker.containers {
            let mut images: Vec<(&str, Option<&str>)> = Vec::new();
            match container.scheduling_policy {
                ContainerSchedulingPolicy::Default => {
                    if let Some(image) = &container.image_name {
                        images.push((image.as_str(), container.image_credential_ref.as_deref()));
                    }
                }
                ContainerSchedulingPolicy::DurableObject => {
                    images.extend(
                        container
                            .named_images
                            .iter()
                            .map(|image| (image.image.as_str(), image.credential_ref.as_deref())),
                    );
                }
            }
            for (image, credential_ref) in images {
                if !of_config::valid_digest_image_reference(image) {
                    return Err("signed container image reference failed digest validation".into());
                }
                let digest = image
                    .rsplit_once('@')
                    .map(|(_, digest)| digest.to_string())
                    .ok_or_else(|| "signed container image reference missing digest".to_string())?;
                if let Some(existing) = authority.references.get(&digest) {
                    if existing != image {
                        return Err(
                            "conflicting image repositories for one container image digest".into(),
                        );
                    }
                } else {
                    authority
                        .references
                        .insert(digest.clone(), image.to_string());
                }
                let credential = credential_ref.map(str::to_string);
                if let Some(existing) = credential_uses.get(&digest) {
                    if existing != &credential {
                        return Err(
                            "conflicting registry credential authority for one container image digest"
                                .into(),
                        );
                    }
                } else {
                    credential_uses.insert(digest.clone(), credential.clone());
                }
                if let Some(credential_ref) = credential {
                    authority.image_credentials.insert(digest, credential_ref);
                }
            }
        }
    }
    if authority.references.is_empty() {
        Ok(None)
    } else {
        Ok(Some(authority))
    }
}

/// Tenant -> digest-keyed exact immutable image references authorized by
/// signed worker declarations. The full reference is already validated by
/// snapshot decode; extraction still validates fail-closed because it becomes
/// both an enforcement and future image-preparation input.
pub fn container_tenant_image_references(
    desired: &ComputeDesired,
) -> Result<BTreeMap<String, BTreeMap<String, String>>, String> {
    Ok(container_tenant_image_authorities(desired)?
        .into_iter()
        .map(|(tenant, authority)| (tenant, authority.references))
        .collect())
}

/// Tenant -> exact sha256 digest set authorized by signed worker declarations.
pub fn container_tenant_digests(
    desired: &ComputeDesired,
) -> Result<BTreeMap<String, BTreeSet<String>>, String> {
    Ok(container_tenant_image_references(desired)?
        .into_iter()
        .map(|(tenant, references)| (tenant, references.keys().cloned().collect()))
        .collect())
}

pub const CONTAINER_INSTANCE_LITE: ContainerInstanceDesired = ContainerInstanceDesired {
    vcpu_micros: 62_500,
    memory_mib: 256,
    disk_mb: 2_000,
};

fn merge_instance_max(
    into: &mut BTreeMap<String, serde_json::Value>,
    digest: String,
    instance: ContainerInstanceDesired,
) {
    let entry = into.entry(digest).or_insert_with(|| {
        json!({
            "vcpuMicros": 0,
            "memoryMib": 0,
            "diskMb": 0,
        })
    });
    let object = entry.as_object_mut().expect("resource object");
    object.insert(
        "vcpuMicros".into(),
        json!(object
            .get("vcpuMicros")
            .and_then(|v| v.as_u64())
            .unwrap_or(0)
            .max(instance.vcpu_micros as u64)),
    );
    object.insert(
        "memoryMib".into(),
        json!(object
            .get("memoryMib")
            .and_then(|v| v.as_u64())
            .unwrap_or(0)
            .max(instance.memory_mib as u64)),
    );
    object.insert(
        "diskMb".into(),
        json!(object
            .get("diskMb")
            .and_then(|v| v.as_u64())
            .unwrap_or(0)
            .max(instance.disk_mb as u64)),
    );
}

/// Tenant -> digest-keyed static instance ceilings. Only the default
/// scheduling policy has version-scoped static sizing. `durable_object`
/// runtime-selected `start({instance})` does not reach the local Docker wire
/// yet, so those images intentionally receive no per-image entry here and
/// remain bounded by the supervisor-wide clamp.
pub fn container_tenant_resources(
    desired: &ComputeDesired,
) -> Result<BTreeMap<String, BTreeMap<String, serde_json::Value>>, String> {
    let mut out: BTreeMap<String, BTreeMap<String, serde_json::Value>> = BTreeMap::new();
    for tenant in &desired.tenants {
        let resources = tenant_container_resources(tenant)?;
        if !resources.is_empty() {
            out.insert(tenant.tenant_id.clone(), resources);
        }
    }
    Ok(out)
}

fn tenant_container_resources(
    tenant: &TenantDesired,
) -> Result<BTreeMap<String, serde_json::Value>, String> {
    let mut out: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    for worker in &tenant.workers {
        for container in &worker.containers {
            if container.scheduling_policy != ContainerSchedulingPolicy::Default {
                continue;
            }
            let image = container
                .image_name
                .as_deref()
                .ok_or_else(|| "default container missing imageName".to_string())?;
            if !of_config::valid_digest_image_reference(image) {
                return Err("signed container image reference failed digest validation".into());
            }
            let digest = image
                .rsplit_once('@')
                .map(|(_, digest)| digest.to_string())
                .ok_or_else(|| "signed container image reference missing digest".to_string())?;
            let instance = container.instance.unwrap_or(CONTAINER_INSTANCE_LITE);
            if !instance.valid() {
                return Err("signed container instance outside platform bounds".into());
            }
            merge_instance_max(&mut out, digest, instance);
        }
    }
    Ok(out)
}

/// Tenant -> server-minted DO uniqueKey -> default-policy application quota.
/// `uniqueKey` is the enforcement identity because className is user controlled
/// and not stable across workers. The image digest is carried so the agent can
/// distinguish quota-governed default images from durable-object named images
/// before trusting any Docker name shape.
pub fn container_tenant_quotas(
    desired: &ComputeDesired,
) -> Result<BTreeMap<String, BTreeMap<String, serde_json::Value>>, String> {
    let mut out: BTreeMap<String, BTreeMap<String, serde_json::Value>> = BTreeMap::new();
    for tenant in &desired.tenants {
        let quotas = tenant_container_quotas(tenant)?;
        if !quotas.is_empty() {
            out.insert(tenant.tenant_id.clone(), quotas);
        }
    }
    Ok(out)
}

fn tenant_container_quotas(
    tenant: &TenantDesired,
) -> Result<BTreeMap<String, serde_json::Value>, String> {
    let mut out: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    for worker in &tenant.workers {
        for container in &worker.containers {
            if container.scheduling_policy != ContainerSchedulingPolicy::Default {
                continue;
            }
            let class = worker
                .durable_object_classes
                .iter()
                .find(|class| class.class_name == container.class_name)
                .ok_or_else(|| "default container missing same-worker DO class".to_string())?;
            let image = container
                .image_name
                .as_deref()
                .ok_or_else(|| "default container missing imageName".to_string())?;
            if !of_config::valid_digest_image_reference(image) {
                return Err("signed container image reference failed digest validation".into());
            }
            let digest = image
                .rsplit_once('@')
                .map(|(_, digest)| digest.to_string())
                .ok_or_else(|| "signed container image reference missing digest".to_string())?;
            let max_instances = container.max_instances.unwrap_or(20);
            if max_instances > 1024 {
                return Err("signed container maxInstances outside platform bounds".into());
            }
            let entry = json!({
                "maxInstances": max_instances,
                "imageDigest": digest,
            });
            if let Some(existing) = out.get(&class.unique_key) {
                if existing != &entry {
                    return Err("conflicting quota projection for DO uniqueKey".into());
                }
            } else {
                out.insert(class.unique_key.clone(), entry);
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use snapshot_protocol::compute_desired::{
        ContainerDesired, ContainerInstanceDesired, ContainerNamedImageDesired, DoClassDesired,
        TenantDesired, VersionDesired, WorkerDesired, WorkerQuotas,
    };

    fn digest(ch: char) -> String {
        format!("sha256:{}", ch.to_string().repeat(64))
    }

    fn worker(containers: Vec<ContainerDesired>) -> WorkerDesired {
        WorkerDesired {
            network_id: None,
            tcp_routes: Vec::new(),
            cache: None,
            containers,
            worker_id: "w".into(),
            name: "w".into(),
            active_version: VersionDesired {
                version_id: "v".into(),
                artifact_digest: "0".repeat(64),
                compatibility_date: "2024-01-01".into(),
                compatibility_flags: vec![],
                tag: String::new(),
                created_at: String::new(),
            },
            bindings: vec![],
            routes: vec![],
            crons: vec![],
            queue_consumers: vec![],
            durable_object_classes: vec![
                DoClassDesired {
                    class_name: "A".into(),
                    unique_key: "a".repeat(64),
                    enable_sql: true,
                    from_worker_id: None,
                },
                DoClassDesired {
                    class_name: "B".into(),
                    unique_key: "b".repeat(64),
                    enable_sql: true,
                    from_worker_id: None,
                },
            ],
            workflows: vec![],
            tail_consumers: vec![],
            streaming_tail_consumers: vec![],
            observability: None,
            quotas: WorkerQuotas::platform_default(),
            preview: None,
            traffic_split: Vec::new(),
            placement_generation: 0,
        }
    }

    fn tenant(tenant_id: &str, containers: Vec<ContainerDesired>) -> TenantDesired {
        TenantDesired {
            networks: Vec::new(),
            edge_security: None,
            standalone_containers: Vec::new(),
            tenant_id: tenant_id.into(),
            workers: vec![worker(containers)],
            flagship_apps: vec![],
        }
    }

    fn desired_for_tenants(tenants: Vec<TenantDesired>) -> ComputeDesired {
        ComputeDesired {
            container_deletions: Vec::new(),
            schema_version: 1,
            cell_id: "cell".into(),
            revision: 1,
            tenants,
            deletions: vec![],
        }
    }

    fn desired(containers: Vec<ContainerDesired>) -> ComputeDesired {
        desired_for_tenants(vec![tenant("tenant:alpha", containers)])
    }

    #[test]
    fn digest_extraction_unions_default_and_named_images() {
        let desired = desired(vec![
            ContainerDesired {
                class_name: "A".into(),
                scheduling_policy: ContainerSchedulingPolicy::Default,
                instance: None,
                max_instances: None,
                image_name: Some(format!("registry.example/app@{}", digest('a'))),
                image_credential_ref: None,
                named_images: vec![],
            },
            ContainerDesired {
                class_name: "B".into(),
                scheduling_policy: ContainerSchedulingPolicy::DurableObject,
                instance: None,
                max_instances: None,
                image_name: None,
                image_credential_ref: None,
                named_images: vec![ContainerNamedImageDesired {
                    name: "img".into(),
                    image: format!("registry.example/app@{}", digest('b')),
                    credential_ref: None,
                }],
            },
        ]);
        let tenants = container_tenant_digests(&desired).unwrap();
        let digests = &tenants["tenant:alpha"];
        assert!(digests.contains(&digest('a')));
        assert!(digests.contains(&digest('b')));
    }

    #[test]
    fn image_reference_projection_rejects_ambiguous_digest_repositories() {
        let desired = desired(vec![
            ContainerDesired {
                class_name: "A".into(),
                scheduling_policy: ContainerSchedulingPolicy::Default,
                instance: None,
                max_instances: None,
                image_name: Some(format!("registry-one.example/app@{}", digest('a'))),
                image_credential_ref: None,
                named_images: vec![],
            },
            ContainerDesired {
                class_name: "B".into(),
                scheduling_policy: ContainerSchedulingPolicy::DurableObject,
                instance: None,
                max_instances: None,
                image_name: None,
                image_credential_ref: None,
                named_images: vec![ContainerNamedImageDesired {
                    name: "img".into(),
                    image: format!("registry-two.example/app@{}", digest('a')),
                    credential_ref: None,
                }],
            },
        ]);
        assert!(container_tenant_image_references(&desired)
            .unwrap_err()
            .contains("conflicting image repositories"));
    }

    #[test]
    fn reconcile_generates_descriptor_secret_and_deprovisions() {
        let root = of_securefs::ShortRoot::new("of-cprov").unwrap();
        let provisioner = ContainerProvisioner::new(root.path().join("d"), root.path().join("s"))
            .with_platform_image(&format!("registry.example/sidecar@{}", digest('f')))
            .unwrap()
            .with_lease_holder("cell:pod:1:abc")
            .unwrap()
            .with_deprovision_grace(Duration::ZERO);
        let with_container = desired(vec![ContainerDesired {
            class_name: "A".into(),
            scheduling_policy: ContainerSchedulingPolicy::Default,
            instance: Some(ContainerInstanceDesired {
                vcpu_micros: 500_000,
                memory_mib: 4_096,
                disk_mb: 8_000,
            }),
            max_instances: Some(7),
            image_name: Some(format!("registry.example/app@{}", digest('a'))),
            image_credential_ref: None,
            named_images: vec![],
        }]);
        let report = provisioner.reconcile(&with_container).unwrap();
        assert_eq!(report.provisioned, vec!["tenant:alpha".to_string()]);
        assert!(report.rejected.is_empty());
        let encoded = of_securefs::segment_encode("tenant:alpha");
        let descriptor_path = provisioner.descriptor_dir.join(format!("{encoded}.json"));
        let secret_path = provisioner.secret_dir.join(&encoded);
        assert!(descriptor_path.exists());
        assert!(secret_path.exists());
        assert_eq!(
            std::fs::read(provisioner.descriptor_dir.join("lease-holder")).unwrap(),
            b"cell:pod:1:abc"
        );
        let descriptor: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&descriptor_path).unwrap()).unwrap();
        assert_eq!(descriptor["reaper"], true);
        let digests: Vec<&str> = descriptor["imageDigests"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_str().unwrap())
            .collect();
        assert!(digests.contains(&digest('a').as_str()));
        assert!(digests.contains(&digest('f').as_str()));
        assert_eq!(
            descriptor["imageReferences"][digest('a')],
            serde_json::json!(format!("registry.example/app@{}", digest('a')))
        );
        assert_eq!(
            descriptor["imageReferences"][digest('f')],
            serde_json::json!(format!("registry.example/sidecar@{}", digest('f')))
        );
        assert_eq!(
            descriptor["imageResources"][digest('a')],
            serde_json::json!({"vcpuMicros": 500000, "memoryMib": 4096, "diskMb": 8000})
        );
        assert!(descriptor["imageResources"].get(digest('f')).is_none());
        assert_eq!(
            descriptor["containerQuotas"]["a".repeat(64)],
            serde_json::json!({"maxInstances": 7, "imageDigest": digest('a')})
        );
        let secret = std::fs::read(&secret_path).unwrap();
        assert_eq!(secret.len(), 64);
        assert!(secret.iter().all(|b| b.is_ascii_hexdigit()));

        let empty = desired(vec![]);
        let report = provisioner.reconcile(&empty).unwrap();
        assert!(report.provisioned.is_empty());
        assert!(report.rejected.is_empty());
        assert!(!descriptor_path.exists());
        assert!(!secret_path.exists());
    }

    /// Reconcile runs on every poll tick: an unchanged desired state
    /// must not rewrite (and fsync) the descriptor or lease-holder,
    /// while drifted on-disk content is repaired on the next pass.
    #[test]
    fn reconcile_skips_unchanged_descriptor_and_lease_writes() {
        use std::os::unix::fs::MetadataExt;
        let root = of_securefs::ShortRoot::new("of-cprov-skip").unwrap();
        let provisioner = ContainerProvisioner::new(root.path().join("d"), root.path().join("s"))
            .with_lease_holder("cell:pod:1:abc")
            .unwrap()
            .with_deprovision_grace(Duration::ZERO);
        let input = desired(vec![anonymous_container(format!(
            "registry.example/app@{}",
            digest('a')
        ))]);
        provisioner.reconcile(&input).unwrap();
        let encoded = of_securefs::segment_encode("tenant:alpha");
        let descriptor_path = provisioner.descriptor_dir.join(format!("{encoded}.json"));
        let lease_path = provisioner.descriptor_dir.join("lease-holder");
        let descriptor_ino = std::fs::metadata(&descriptor_path).unwrap().ino();
        let lease_ino = std::fs::metadata(&lease_path).unwrap().ino();
        let descriptor_bytes = std::fs::read(&descriptor_path).unwrap();

        provisioner.reconcile(&input).unwrap();
        assert_eq!(
            std::fs::metadata(&descriptor_path).unwrap().ino(),
            descriptor_ino,
            "unchanged descriptor must not be rewritten"
        );
        assert_eq!(
            std::fs::metadata(&lease_path).unwrap().ino(),
            lease_ino,
            "unchanged lease-holder must not be rewritten"
        );

        // Drifted content is detected and repaired.
        std::fs::write(&descriptor_path, b"tampered").unwrap();
        provisioner.reconcile(&input).unwrap();
        assert_eq!(std::fs::read(&descriptor_path).unwrap(), descriptor_bytes);
        assert_ne!(
            std::fs::metadata(&descriptor_path).unwrap().ino(),
            descriptor_ino,
            "repaired descriptor must be a fresh atomic write"
        );
    }

    fn write_registry_artifact(path: &std::path::Path, repository_prefix: &str) {
        write_registry_artifact_for_tenant(path, repository_prefix, "tenant:alpha");
    }

    fn write_registry_artifact_for_tenant(
        path: &std::path::Path,
        repository_prefix: &str,
        tenant: &str,
    ) {
        let body = json!({
            "credentials": {
                "platform-runtime-images": {
                    "schema": crate::container_registry::CONTAINER_REGISTRY_CREDENTIAL_SCHEMA,
                    "tenantId": tenant,
                    "registry": "ghcr.io",
                    "username": "builder",
                    "password": "registry-secret",
                    "repositoryPrefix": repository_prefix,
                    "credentialRevision": 7,
                }
            }
        });
        of_securefs::atomic_write(path, serde_json::to_vec(&body).unwrap().as_slice(), 0o600)
            .unwrap();
    }

    fn credentialed_container(reference: String) -> ContainerDesired {
        let mut container = anonymous_container(reference);
        container.image_credential_ref = Some("platform-runtime-images".into());
        container
    }

    fn anonymous_container(reference: String) -> ContainerDesired {
        ContainerDesired {
            class_name: "A".into(),
            scheduling_policy: ContainerSchedulingPolicy::Default,
            instance: None,
            max_instances: None,
            image_name: Some(reference),
            image_credential_ref: None,
            named_images: vec![],
        }
    }

    #[test]
    fn reconcile_distributes_scoped_registry_credentials() {
        let root = of_securefs::ShortRoot::new("of-cprov-reg").unwrap();
        let artifact = root.path().join("container-registry-credentials.json");
        write_registry_artifact(&artifact, "example/of-containers/");
        let runtime_dir = root.path().join("registry-runtime");
        let provisioner = ContainerProvisioner::new(root.path().join("d"), root.path().join("s"))
            .with_registry_credential_distribution(artifact, runtime_dir.clone())
            .with_deprovision_grace(Duration::ZERO);
        let reference = format!("ghcr.io/example/of-containers/worker/app@{}", digest('a'));
        let with_container = desired(vec![credentialed_container(reference.clone())]);
        provisioner.reconcile(&with_container).unwrap();

        let encoded = of_securefs::segment_encode("tenant:alpha");
        let descriptor: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(provisioner.descriptor_dir.join(format!("{encoded}.json")))
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            descriptor["imageCredentials"][digest('a')],
            json!("platform-runtime-images")
        );
        assert_eq!(descriptor["imageReferences"][digest('a')], json!(reference));
        let runtime_file = runtime_dir.join(of_securefs::segment_encode("platform-runtime-images"));
        let runtime_body = std::fs::read_to_string(&runtime_file).unwrap();
        assert!(runtime_body.contains("registry-secret"));
        assert!(!runtime_body.contains("repositoryPrefix"));
        assert!(!runtime_body.contains("credentialRevision"));

        // Once signed usage disappears, descriptor and runtime credential both
        // leave the dedicated distribution surfaces.
        provisioner.reconcile(&desired(vec![])).unwrap();
        assert!(!runtime_file.exists());
    }

    #[test]
    fn credentialed_provisioning_fails_closed_on_missing_scope_or_wrong_owner() {
        let root = of_securefs::ShortRoot::new("of-cprov-regbad").unwrap();
        let artifact = root.path().join("container-registry-credentials.json");
        let reference = format!("ghcr.io/example/of-containers/worker/app@{}", digest('a'));
        let input = desired(vec![credentialed_container(reference)]);
        let missing = ContainerProvisioner::new(root.path().join("d1"), root.path().join("s1"))
            .with_registry_credential_distribution(artifact.clone(), root.path().join("r1"))
            .with_deprovision_grace(Duration::ZERO);
        let report = missing.reconcile(&input).unwrap();
        assert!(report.provisioned.is_empty());
        assert!(report.rejected.contains_key("tenant:alpha"));
        assert!(root.path().join("d1").read_dir().unwrap().next().is_none());

        write_registry_artifact(&artifact, "other-prefix/");
        let out_of_scope =
            ContainerProvisioner::new(root.path().join("d2"), root.path().join("s2"))
                .with_registry_credential_distribution(artifact.clone(), root.path().join("r2"))
                .with_deprovision_grace(Duration::ZERO);
        let report = out_of_scope.reconcile(&input).unwrap();
        assert!(report.provisioned.is_empty());
        assert!(report.rejected.contains_key("tenant:alpha"));
        assert!(root.path().join("d2").read_dir().unwrap().next().is_none());

        write_registry_artifact_for_tenant(&artifact, "example/of-containers/", "tenant:beta");
        let wrong_owner = ContainerProvisioner::new(root.path().join("d3"), root.path().join("s3"))
            .with_registry_credential_distribution(artifact, root.path().join("r3"))
            .with_deprovision_grace(Duration::ZERO);
        let report = wrong_owner.reconcile(&input).unwrap();
        assert!(report.provisioned.is_empty());
        assert!(report.rejected.contains_key("tenant:alpha"));
        assert!(root.path().join("d3").read_dir().unwrap().next().is_none());
    }

    #[test]
    fn unresolvable_credential_rejects_only_the_offending_tenant() {
        let root = of_securefs::ShortRoot::new("of-cprov-tenant-isolation").unwrap();
        let artifact = root.path().join("container-registry-credentials.json");
        write_registry_artifact_for_tenant(&artifact, "example/of-containers/", "tenant:beta");
        let runtime_dir = root.path().join("registry-runtime");
        let provisioner = ContainerProvisioner::new(root.path().join("d"), root.path().join("s"))
            .with_registry_credential_distribution(artifact, runtime_dir.clone())
            .with_deprovision_grace(Duration::ZERO);

        let alpha_initial = format!("registry.example/alpha/app@{}", digest('a'));
        let beta_initial = format!("ghcr.io/example/of-containers/beta/app@{}", digest('b'));
        let initial = desired_for_tenants(vec![
            tenant("tenant:alpha", vec![anonymous_container(alpha_initial)]),
            tenant(
                "tenant:beta",
                vec![credentialed_container(beta_initial.clone())],
            ),
        ]);
        let report = provisioner.reconcile(&initial).unwrap();
        assert!(report.rejected.is_empty());
        assert_eq!(
            report.provisioned,
            vec!["tenant:alpha".to_string(), "tenant:beta".to_string()]
        );

        let alpha_descriptor_path = provisioner.descriptor_dir.join(format!(
            "{}.json",
            of_securefs::segment_encode("tenant:alpha")
        ));
        let beta_descriptor_path = provisioner.descriptor_dir.join(format!(
            "{}.json",
            of_securefs::segment_encode("tenant:beta")
        ));
        let beta_descriptor_before = std::fs::read(&beta_descriptor_path).unwrap();
        let runtime_file = runtime_dir.join(of_securefs::segment_encode("platform-runtime-images"));
        assert!(runtime_file.exists());

        // Beta's next declaration is outside the artifact's repository
        // prefix. It is refused on its own; alpha still adopts its new digest
        // and beta's previously provisioned descriptor keeps serving.
        let alpha_next = format!("registry.example/alpha/app@{}", digest('c'));
        let beta_out_of_scope = format!("ghcr.io/example/other/beta/app@{}", digest('d'));
        let next = desired_for_tenants(vec![
            tenant(
                "tenant:alpha",
                vec![anonymous_container(alpha_next.clone())],
            ),
            tenant(
                "tenant:beta",
                vec![credentialed_container(beta_out_of_scope)],
            ),
        ]);
        let report = provisioner.reconcile(&next).unwrap();
        assert_eq!(report.provisioned, vec!["tenant:alpha".to_string()]);
        assert!(report.rejected["tenant:beta"].contains("scope mismatch"));
        let alpha_descriptor: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&alpha_descriptor_path).unwrap()).unwrap();
        assert_eq!(
            alpha_descriptor["imageReferences"][digest('c')],
            json!(alpha_next)
        );
        assert_eq!(
            std::fs::read(&beta_descriptor_path).unwrap(),
            beta_descriptor_before,
            "rejected tenant keeps its previous descriptor"
        );
        assert!(
            runtime_file.exists(),
            "stale descriptor credential stays available"
        );

        // A credential reference that is absent from the artifact is the
        // other provenance failure from the signed protocol shape.
        let mut beta_missing = credentialed_container(format!(
            "ghcr.io/example/of-containers/beta/app@{}",
            digest('e')
        ));
        beta_missing.image_credential_ref = Some("missing-credential".into());
        let next = desired_for_tenants(vec![
            tenant("tenant:alpha", vec![anonymous_container(alpha_next)]),
            tenant("tenant:beta", vec![beta_missing]),
        ]);
        let report = provisioner.reconcile(&next).unwrap();
        assert_eq!(report.provisioned, vec!["tenant:alpha".to_string()]);
        assert!(report.rejected["tenant:beta"].contains("missing from artifact"));
        assert_eq!(
            std::fs::read(&beta_descriptor_path).unwrap(),
            beta_descriptor_before
        );
        assert!(runtime_file.exists());
    }

    #[test]
    fn missing_credential_artifact_rejects_only_credentialed_tenants() {
        let root = of_securefs::ShortRoot::new("of-cprov-tenants-noartifact").unwrap();
        let provisioner = ContainerProvisioner::new(root.path().join("d"), root.path().join("s"))
            .with_deprovision_grace(Duration::ZERO);
        let input = desired_for_tenants(vec![
            tenant(
                "tenant:alpha",
                vec![anonymous_container(format!(
                    "registry.example/alpha/app@{}",
                    digest('a')
                ))],
            ),
            tenant(
                "tenant:beta",
                vec![credentialed_container(format!(
                    "ghcr.io/example/of-containers/beta/app@{}",
                    digest('b')
                ))],
            ),
        ]);
        let report = provisioner.reconcile(&input).unwrap();
        assert_eq!(report.provisioned, vec!["tenant:alpha".to_string()]);
        assert!(report.rejected["tenant:beta"].contains("credential artifact"));
        assert!(provisioner
            .descriptor_dir
            .join(format!(
                "{}.json",
                of_securefs::segment_encode("tenant:alpha")
            ))
            .exists());
        assert!(!provisioner
            .descriptor_dir
            .join(format!(
                "{}.json",
                of_securefs::segment_encode("tenant:beta")
            ))
            .exists());
    }

    #[test]
    fn digest_extraction_rejects_mixed_credential_authority() {
        let reference = format!("ghcr.io/example/of-containers/worker/app@{}", digest('a'));
        let mut anonymous = credentialed_container(reference.clone());
        anonymous.image_credential_ref = None;
        let input = desired(vec![credentialed_container(reference), anonymous]);
        assert!(container_tenant_image_authorities(&input)
            .unwrap_err()
            .contains("conflicting registry credential authority"));
    }

    #[test]
    fn deprovision_waits_for_the_workerd_shutdown_grace() {
        let root = of_securefs::ShortRoot::new("of-cprov-grace").unwrap();
        let provisioner = ContainerProvisioner::new(root.path().join("d"), root.path().join("s"))
            .with_deprovision_grace(Duration::from_millis(5));
        let with_container = desired(vec![ContainerDesired {
            class_name: "A".into(),
            scheduling_policy: ContainerSchedulingPolicy::Default,
            instance: None,
            max_instances: None,
            image_name: Some(format!("registry.example/app@{}", digest('a'))),
            image_credential_ref: None,
            named_images: vec![],
        }]);
        provisioner.reconcile(&with_container).unwrap();
        let encoded = of_securefs::segment_encode("tenant:alpha");
        let descriptor_path = provisioner.descriptor_dir.join(format!("{encoded}.json"));
        let secret_path = provisioner.secret_dir.join(&encoded);

        let empty = desired(vec![]);
        provisioner.reconcile(&empty).unwrap();
        assert!(
            descriptor_path.exists(),
            "first stale scan only marks retirement"
        );
        assert!(secret_path.exists());
        std::thread::sleep(Duration::from_millis(10));
        provisioner.reconcile(&empty).unwrap();
        assert!(!descriptor_path.exists());
        assert!(!secret_path.exists());
    }
}
