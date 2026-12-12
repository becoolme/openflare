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
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::json;

use crate::container_registry::{
    prune_runtime_credentials, write_runtime_credentials, ContainerRegistryCredentials,
};
use snapshot_protocol::compute_desired::{
    ComputeDesired, ContainerInstanceDesired, ContainerSchedulingPolicy,
};

pub const CONTAINER_TENANT_DESCRIPTOR_SCHEMA: &str = "of-container-tenant/v5";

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
    /// Missing secrets are generated; malformed existing secrets fail closed
    /// rather than being overwritten. Removing the last container declaration
    /// deprovisions that tenant's descriptor and secret from these dedicated
    /// directories.
    pub fn reconcile(&self, desired: &ComputeDesired) -> io::Result<Vec<String>> {
        of_securefs::ensure_secure_dir(&self.descriptor_dir)?;
        of_securefs::ensure_secure_dir(&self.secret_dir)?;
        let tenant_authorities =
            container_tenant_image_authorities(desired).map_err(io::Error::other)?;
        let tenant_references: BTreeMap<String, BTreeMap<String, String>> = tenant_authorities
            .iter()
            .map(|(tenant, authority)| (tenant.clone(), authority.references.clone()))
            .collect();
        let required_credential_refs: BTreeSet<String> = tenant_authorities
            .values()
            .flat_map(|authority| authority.image_credentials.values().cloned())
            .collect();
        let registry_credentials = if required_credential_refs.is_empty() {
            None
        } else {
            let source = self.registry_credentials_file.as_ref().ok_or_else(|| {
                io::Error::other("signed container credentials require a credential artifact")
            })?;
            Some(ContainerRegistryCredentials::load(source).map_err(io::Error::other)?)
        };
        if let Some(credentials) = &registry_credentials {
            for (tenant, authority) in &tenant_authorities {
                for (digest, credential_ref) in &authority.image_credentials {
                    let reference = authority.references.get(digest).ok_or_else(|| {
                        io::Error::other("signed container credential missing image reference")
                    })?;
                    credentials
                        .authorize_reference(tenant, credential_ref, reference)
                        .map_err(io::Error::other)?;
                }
            }
            let runtime_dir = self.registry_credential_dir.as_ref().ok_or_else(|| {
                io::Error::other("signed container credentials require a runtime credential dir")
            })?;
            write_runtime_credentials(runtime_dir, credentials, &required_credential_refs)?;
        }
        let tenant_resources = container_tenant_resources(desired).map_err(io::Error::other)?;
        let tenant_quotas = container_tenant_quotas(desired).map_err(io::Error::other)?;

        let lease_holder_path = self.descriptor_dir.join("lease-holder");
        if let Some(holder) = &self.lease_holder {
            of_securefs::atomic_write(&lease_holder_path, holder.as_bytes(), 0o600)?;
        } else if lease_holder_path.exists() {
            std::fs::remove_file(&lease_holder_path)?;
        }

        let mut wanted_descriptor_names = BTreeSet::new();
        let mut wanted_secret_names = BTreeSet::new();
        for (tenant, references) in &tenant_references {
            let image_credentials = tenant_authorities
                .get(tenant)
                .map(|authority| authority.image_credentials.clone())
                .unwrap_or_default();
            let mut image_references = references.clone();
            let mut digests: BTreeSet<String> = references.keys().cloned().collect();
            if let Some((platform_digest, platform_reference)) = &self.platform_image {
                digests.insert(platform_digest.clone());
                if let Some(existing) = image_references.get(platform_digest) {
                    if existing != platform_reference {
                        return Err(io::Error::other(
                            "platform sidecar image repository conflicts with tenant image digest",
                        ));
                    }
                } else {
                    image_references.insert(platform_digest.clone(), platform_reference.clone());
                }
            }
            let encoded = of_securefs::segment_encode(tenant);
            wanted_descriptor_names.insert(format!("{encoded}.json"));
            wanted_secret_names.insert(encoded.clone());
            self.ensure_secret(&encoded)?;
            let resources = tenant_resources.get(tenant).cloned().unwrap_or_default();
            let quotas = tenant_quotas.get(tenant).cloned().unwrap_or_default();
            let body = json!({
                "schema": CONTAINER_TENANT_DESCRIPTOR_SCHEMA,
                "tenantId": tenant,
                "imageDigests": digests,
                "imageReferences": image_references,
                "imageCredentials": image_credentials,
                "imageResources": resources,
                "containerQuotas": quotas,
                // workerd opens an automatic long-lived monitor wait after
                // every start/adoption. The agent uses that exact connection
                // as lifecycle ownership evidence, so the backstop can be
                // enabled without inferring activity from Docker control
                // traffic or unsigned time-only claims.
                "reaper": true,
            });
            let bytes = serde_json::to_vec(&body)
                .map_err(|error| io::Error::other(format!("descriptor encode: {error}")))?;
            of_securefs::atomic_write(
                &self.descriptor_dir.join(format!("{encoded}.json")),
                &bytes,
                0o600,
            )?;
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
        if self.registry_credential_dir.is_some() || !required_credential_refs.is_empty() {
            let runtime_dir = self.registry_credential_dir.as_ref().ok_or_else(|| {
                io::Error::other("registry credential pruning requires a runtime credential dir")
            })?;
            prune_runtime_credentials(runtime_dir, &required_credential_refs)?;
        }
        Ok(tenant_references.keys().cloned().collect())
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
    let mut credential_uses: BTreeMap<(String, String), Option<String>> = BTreeMap::new();
    for tenant in &desired.tenants {
        for worker in &tenant.workers {
            for container in &worker.containers {
                let mut images: Vec<(&str, Option<&str>)> = Vec::new();
                match container.scheduling_policy {
                    ContainerSchedulingPolicy::Default => {
                        if let Some(image) = &container.image_name {
                            images
                                .push((image.as_str(), container.image_credential_ref.as_deref()));
                        }
                    }
                    ContainerSchedulingPolicy::DurableObject => {
                        images.extend(
                            container.named_images.iter().map(|image| {
                                (image.image.as_str(), image.credential_ref.as_deref())
                            }),
                        );
                    }
                }
                for (image, credential_ref) in images {
                    if !of_config::valid_digest_image_reference(image) {
                        return Err(
                            "signed container image reference failed digest validation".into()
                        );
                    }
                    let digest = image
                        .rsplit_once('@')
                        .map(|(_, digest)| digest.to_string())
                        .ok_or_else(|| {
                            "signed container image reference missing digest".to_string()
                        })?;
                    let authority = out.entry(tenant.tenant_id.clone()).or_default();
                    if let Some(existing) = authority.references.get(&digest) {
                        if existing != image {
                            return Err(
                                "conflicting image repositories for one container image digest"
                                    .into(),
                            );
                        }
                    } else {
                        authority
                            .references
                            .insert(digest.clone(), image.to_string());
                    }
                    let use_key = (tenant.tenant_id.clone(), digest.clone());
                    let credential = credential_ref.map(str::to_string);
                    if let Some(existing) = credential_uses.get(&use_key) {
                        if existing != &credential {
                            return Err(
                                "conflicting registry credential authority for one container image digest"
                                    .into(),
                            );
                        }
                    } else {
                        credential_uses.insert(use_key, credential.clone());
                    }
                    if let Some(credential_ref) = credential {
                        authority.image_credentials.insert(digest, credential_ref);
                    }
                }
            }
        }
    }
    Ok(out)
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
                merge_instance_max(
                    out.entry(tenant.tenant_id.clone()).or_default(),
                    digest,
                    instance,
                );
            }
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
                let quotas = out.entry(tenant.tenant_id.clone()).or_default();
                if let Some(existing) = quotas.get(&class.unique_key) {
                    if existing != &entry {
                        return Err("conflicting quota projection for DO uniqueKey".into());
                    }
                } else {
                    quotas.insert(class.unique_key.clone(), entry);
                }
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
        }
    }

    fn desired(containers: Vec<ContainerDesired>) -> ComputeDesired {
        ComputeDesired {
            container_deletions: Vec::new(),
            schema_version: 1,
            cell_id: "cell".into(),
            revision: 1,
            tenants: vec![TenantDesired {
                networks: Vec::new(),
                standalone_containers: Vec::new(),
                tenant_id: "tenant:alpha".into(),
                workers: vec![worker(containers)],
                flagship_apps: vec![],
            }],
            deletions: vec![],
        }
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
        assert_eq!(
            provisioner.reconcile(&with_container).unwrap(),
            vec!["tenant:alpha".to_string()]
        );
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
        assert!(provisioner.reconcile(&empty).unwrap().is_empty());
        assert!(!descriptor_path.exists());
        assert!(!secret_path.exists());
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
        ContainerDesired {
            class_name: "A".into(),
            scheduling_policy: ContainerSchedulingPolicy::Default,
            instance: None,
            max_instances: None,
            image_name: Some(reference),
            image_credential_ref: Some("platform-runtime-images".into()),
            named_images: vec![],
        }
    }

    #[test]
    fn reconcile_distributes_scoped_registry_credentials() {
        let root = of_securefs::ShortRoot::new("of-cprov-reg").unwrap();
        let artifact = root.path().join("container-registry-credentials.json");
        write_registry_artifact(&artifact, "vibeploy/of-containers/");
        let runtime_dir = root.path().join("registry-runtime");
        let provisioner = ContainerProvisioner::new(root.path().join("d"), root.path().join("s"))
            .with_registry_credential_distribution(artifact, runtime_dir.clone())
            .with_deprovision_grace(Duration::ZERO);
        let reference = format!("ghcr.io/vibeploy/of-containers/worker/app@{}", digest('a'));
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
        let reference = format!("ghcr.io/vibeploy/of-containers/worker/app@{}", digest('a'));
        let input = desired(vec![credentialed_container(reference)]);
        let missing = ContainerProvisioner::new(root.path().join("d1"), root.path().join("s1"))
            .with_registry_credential_distribution(artifact.clone(), root.path().join("r1"))
            .with_deprovision_grace(Duration::ZERO);
        assert!(missing.reconcile(&input).is_err());
        assert!(root.path().join("d1").read_dir().unwrap().next().is_none());

        write_registry_artifact(&artifact, "other-prefix/");
        let out_of_scope =
            ContainerProvisioner::new(root.path().join("d2"), root.path().join("s2"))
                .with_registry_credential_distribution(artifact.clone(), root.path().join("r2"))
                .with_deprovision_grace(Duration::ZERO);
        assert!(out_of_scope.reconcile(&input).is_err());
        assert!(root.path().join("d2").read_dir().unwrap().next().is_none());

        write_registry_artifact_for_tenant(&artifact, "vibeploy/of-containers/", "tenant:beta");
        let wrong_owner = ContainerProvisioner::new(root.path().join("d3"), root.path().join("s3"))
            .with_registry_credential_distribution(artifact, root.path().join("r3"))
            .with_deprovision_grace(Duration::ZERO);
        assert!(wrong_owner.reconcile(&input).is_err());
        assert!(root.path().join("d3").read_dir().unwrap().next().is_none());
    }

    #[test]
    fn digest_extraction_rejects_mixed_credential_authority() {
        let reference = format!("ghcr.io/vibeploy/of-containers/worker/app@{}", digest('a'));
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
