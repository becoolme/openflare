//! Docker container-create policy enforcement.
//!
//! The policy operates on Docker's JSON object semantics rather than Rust
//! structs because Docker's Go JSON decoder accepts case-insensitive field
//! names and unknown fields. Unknown fields are preserved; known dangerous
//! fields are rejected or rewritten below.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};

pub(crate) mod migration;
mod paths;
mod standalone;
pub(crate) use paths::{mount_paths_overlap, normalize_mount_path};
pub(crate) use standalone::{
    assert_backup_helper_create, assert_exec_helper_installer_create, assert_restore_helper_create,
    assert_standalone_create, BackupHelperCreateExpectation, ExecHelperInstallerCreateExpectation,
    RestoreHelperCreateExpectation, StandaloneCreateExpectation, BACKUP_HELPER_ENTRYPOINT,
    BACKUP_HELPER_ROLE, EXEC_HELPER_ROLE, RESTORE_HELPER_CAP_ADD, RESTORE_HELPER_CMD,
    RESTORE_HELPER_LABEL_OP, RESTORE_HELPER_ROLE, STANDALONE_CAP_ADD,
};

/// The current platform egress interceptor manipulates rtnetlink/netfilter in
/// its network namespace. gVisor does not implement those host-netlink
/// operations, so the trusted sidecar must stay on the host runtime. Tenant
/// application containers still use `PolicyConfig::runtime` (normally runsc);
/// this exception applies only to an exact platform image digest in the exact
/// workerd sidecar shape below.
const PLATFORM_SIDECAR_RUNTIME: &str = "runc";
/// Capabilities re-added to tenant containers after `CapDrop: ["ALL"]`.
const TENANT_BASELINE_CAPABILITIES: [&str; 8] = [
    "CHOWN",
    "DAC_OVERRIDE",
    "FOWNER",
    "FSETID",
    "KILL",
    "NET_BIND_SERVICE",
    "SETGID",
    "SETUID",
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ImageResourceCeiling {
    pub nano_cpus: u64,
    pub memory_bytes: u64,
}

/// Signed per-application concurrency quota. `unique_key` is implicit in the
/// enclosing map key; the image digest links the quota to the default-policy
/// image so malformed Docker names cannot bypass admission for a governed image.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContainerInstanceQuota {
    pub max_instances: u32,
    pub image_digest: String,
}

/// Process-local quota serializers keyed by workerd application. Entries are
/// weak so a long-lived agent does not retain every key it has ever admitted;
/// dead entries are swept whenever a quota lock is requested.
#[derive(Clone, Debug, Default)]
pub struct ContainerQuotaLocks {
    locks: std::sync::Arc<
        std::sync::Mutex<
            std::collections::HashMap<String, std::sync::Weak<tokio::sync::Mutex<()>>>,
        >,
    >,
}

impl ContainerQuotaLocks {
    pub fn lock_for(&self, key: &str) -> std::sync::Arc<tokio::sync::Mutex<()>> {
        let mut locks = self.locks.lock().unwrap_or_else(|error| error.into_inner());
        locks.retain(|_, lock| lock.strong_count() > 0);
        if let Some(existing) = locks.get(key).and_then(std::sync::Weak::upgrade) {
            return existing;
        }
        let lock = std::sync::Arc::new(tokio::sync::Mutex::new(()));
        locks.insert(key.to_string(), std::sync::Arc::downgrade(&lock));
        lock
    }
}

#[derive(Clone, Debug)]
pub struct PolicyConfig {
    /// Runtime forced into tenant application containers, normally `runsc`.
    /// The trusted platform interceptor sidecar is the sole narrow exception.
    pub runtime: String,
    /// Exact allowed `sha256:<64 lowercase hex>` image digests.
    pub allowed_image_digests: BTreeSet<String>,
    /// CPU limit in Docker NanoCpus units (1 CPU = 1_000_000_000).
    pub nano_cpus: u64,
    /// Memory limit in bytes.
    pub memory_bytes: u64,
    /// Per-image ceilings derived from signed worker declarations. Missing
    /// entries (notably the platform sidecar) use the supervisor-wide clamp.
    pub image_resource_ceilings: BTreeMap<String, ImageResourceCeiling>,
    /// Maximum create JSON body accepted for inspection.
    pub max_create_body_bytes: usize,
    /// Exact digests of platform-owned egress-interceptor images. NET_ADMIN is
    /// never authorized by request shape alone: the create must also use one of
    /// these digests. Tenant image authority and platform sidecar authority
    /// therefore remain distinct even though both are admitted at the Docker
    /// create boundary.
    pub platform_sidecar_image_digests: BTreeSet<String>,
    /// Default-policy application concurrency quotas keyed by server-minted
    /// DO uniqueKey. Empty means no signed quota enforcement is provisioned.
    pub container_instance_quotas: BTreeMap<String, ContainerInstanceQuota>,
    /// Process-local admission serializers for `container_instance_quotas`.
    pub container_quota_locks: ContainerQuotaLocks,
    /// Workerd session used to recognize `workerd-<session>-<uniqueKey>-<actorId>`.
    pub container_quota_session_id: Option<String>,
    /// Agent-owned bridge network into which the platform sidecar is rewritten.
    /// workerd still asks for the default bridge; this value must be derived
    /// from the workerd session by the supervisor and is never tenant input.
    pub tenant_network: Option<String>,
}

impl PolicyConfig {
    pub fn new(
        runtime: String,
        allowed_image_digests: BTreeSet<String>,
        nano_cpus: u64,
        memory_bytes: u64,
    ) -> Self {
        Self {
            runtime,
            allowed_image_digests,
            nano_cpus,
            memory_bytes,
            max_create_body_bytes: 1024 * 1024,
            image_resource_ceilings: BTreeMap::new(),
            container_instance_quotas: BTreeMap::new(),
            container_quota_locks: ContainerQuotaLocks::default(),
            container_quota_session_id: None,
            platform_sidecar_image_digests: BTreeSet::new(),
            tenant_network: None,
        }
    }

    /// Bind the sidecar network rewrite to a supervisor-derived network name.
    pub fn with_tenant_network(mut self, network: String) -> Self {
        self.tenant_network = Some(network);
        self
    }

    /// Bind NET_ADMIN authorization to the platform-owned sidecar image set.
    /// The digests must also be present in the create allowlist (normally by
    /// the supervisor unioning tenant and platform digests).
    pub fn with_platform_sidecar_digests(mut self, digests: BTreeSet<String>) -> Self {
        self.platform_sidecar_image_digests = digests;
        self
    }

    pub fn with_image_resource_ceilings(
        mut self,
        ceilings: BTreeMap<String, ImageResourceCeiling>,
    ) -> Self {
        self.image_resource_ceilings = ceilings;
        self
    }

    pub fn with_container_instance_quotas(
        mut self,
        quotas: BTreeMap<String, ContainerInstanceQuota>,
        session_id: String,
    ) -> Self {
        self.container_instance_quotas = quotas;
        self.container_quota_session_id = Some(session_id);
        self
    }

    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.runtime.trim().is_empty() {
            return Err(PolicyError::invalid_config("runtime must not be empty"));
        }
        if self.allowed_image_digests.is_empty() {
            return Err(PolicyError::invalid_config(
                "at least one image digest is required",
            ));
        }
        for digest in &self.allowed_image_digests {
            if !valid_sha256_digest(digest) {
                return Err(PolicyError::invalid_config(
                    "allowed digests must be sha256:<64 lowercase hex>",
                ));
            }
        }
        if self.nano_cpus == 0 || self.memory_bytes == 0 {
            return Err(PolicyError::invalid_config(
                "resource clamps must be greater than zero",
            ));
        }
        if self.image_resource_ceilings.len() > 1024 {
            return Err(PolicyError::invalid_config(
                "too many image resource ceilings",
            ));
        }
        for (digest, ceiling) in &self.image_resource_ceilings {
            if !valid_sha256_digest(digest) {
                return Err(PolicyError::invalid_config(
                    "image resource ceiling keys must be sha256:<64 lowercase hex>",
                ));
            }
            if ceiling.nano_cpus == 0 || ceiling.memory_bytes == 0 {
                return Err(PolicyError::invalid_config(
                    "image resource ceilings must be greater than zero",
                ));
            }
            if !self.allowed_image_digests.contains(digest) {
                return Err(PolicyError::invalid_config(
                    "image resource ceiling keys must be in the create allowlist",
                ));
            }
        }
        if self.container_instance_quotas.len() > 1024 {
            return Err(PolicyError::invalid_config(
                "too many container instance quotas",
            ));
        }
        if !self.container_instance_quotas.is_empty()
            && self
                .container_quota_session_id
                .as_deref()
                .is_none_or(|session| session.is_empty() || session.len() > 128)
        {
            return Err(PolicyError::invalid_config(
                "container quotas require a bounded workerd session id",
            ));
        }
        for (unique_key, quota) in &self.container_instance_quotas {
            if unique_key.len() != 64
                || !unique_key
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
            {
                return Err(PolicyError::invalid_config(
                    "container quota keys must be 64 lowercase hex uniqueKeys",
                ));
            }
            if quota.max_instances > 1024 || !valid_sha256_digest(&quota.image_digest) {
                return Err(PolicyError::invalid_config(
                    "container quota values outside platform bounds",
                ));
            }
            if !self.allowed_image_digests.contains(&quota.image_digest) {
                return Err(PolicyError::invalid_config(
                    "container quota image digests must be in the create allowlist",
                ));
            }
        }
        for digest in &self.platform_sidecar_image_digests {
            if !valid_sha256_digest(digest) {
                return Err(PolicyError::invalid_config(
                    "platform sidecar digests must be sha256:<64 lowercase hex>",
                ));
            }
            if !self.allowed_image_digests.contains(digest) {
                return Err(PolicyError::invalid_config(
                    "platform sidecar digests must be in the create allowlist",
                ));
            }
        }
        if self.max_create_body_bytes == 0 {
            return Err(PolicyError::invalid_config(
                "max create body bytes must be greater than zero",
            ));
        }
        if let Some(network) = &self.tenant_network {
            if !valid_session_network_name(network) {
                return Err(PolicyError::invalid_config(
                    "tenant network must be a supervisor-derived workerd session name",
                ));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PolicyError {
    pub reason: String,
    pub invalid_config: bool,
}

impl PolicyError {
    fn rejected(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            invalid_config: false,
        }
    }

    fn invalid_config(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            invalid_config: true,
        }
    }
}

/// Extract the sha256 digest from a create body's image reference. The body is
/// already bounded by the caller; malformed input simply yields no identity.
///
/// Docker's Go JSON decoder matches object keys case-insensitively, so this
/// lookup must too: a body that spells the field `image` or `IMAGE` is still a
/// create of that image, and reading only the exact `Image` key would let such
/// a body skip the per-application quota that governs the digest.
pub fn create_body_image_digest(body: &[u8]) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    let image = get_ci(value.as_object()?, "Image")?.as_str()?;
    let digest = image.rsplit_once('@')?.1;
    valid_sha256_digest(digest).then(|| digest.to_string())
}

/// Return the quota key encoded by an exact workerd app container name.
/// Sidecars (`-proxy`) are platform infrastructure and never count as app
/// instances. The actor id must be exactly 64 lowercase hex chars.
pub fn quota_key_for_container_name<'a>(
    name: &str,
    session_id: &str,
    quotas: &'a BTreeMap<String, ContainerInstanceQuota>,
) -> Option<&'a str> {
    if name.ends_with("-proxy") {
        return None;
    }
    let prefix = format!("workerd-{session_id}-");
    let rest = name.strip_prefix(&prefix)?;
    if rest.len() != 64 + 1 + 64 {
        return None;
    }
    let (key, actor) = rest.split_at(64);
    let actor = actor.strip_prefix('-')?;
    if actor.len() != 64
        || !actor
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return None;
    }
    quotas.get_key_value(key).map(|(key, _)| key.as_str())
}

/// Conservative CF-style "concurrent instance" states. `created` counts even
/// before start because Docker create is the admission boundary; `exited`,
/// `dead`, and `removing` do not count as running capacity.
pub fn container_state_counts_toward_quota(state: &str) -> bool {
    matches!(state, "created" | "running" | "restarting" | "paused")
}

/// Enforce the M1.3 create policy. `name` is the Docker `name` query parameter,
/// already exactly as received on the wire; it is metadata, not identity.
pub fn enforce_create_policy(
    body: &[u8],
    name: Option<&str>,
    config: &PolicyConfig,
) -> Result<Vec<u8>, PolicyError> {
    let mut value: Value = serde_json::from_slice(body)
        .map_err(|_| PolicyError::rejected("container create body must be valid JSON"))?;
    let object = value
        .as_object_mut()
        .ok_or_else(|| PolicyError::rejected("container create body must be a JSON object"))?;
    reject_case_insensitive_duplicates(object)?;
    reject_networking_config(object)?;

    let image_digest = enforce_image_digest(object, config)?;
    let host_config = ensure_host_config(object)?;
    reject_case_insensitive_duplicates(host_config)?;
    let sidecar_shape = is_workerd_sidecar_shape(host_config, name);
    enforce_dangerous_host_config(host_config, name, config, &image_digest)?;
    enforce_resources(host_config, config, &image_digest)?;
    let platform_sidecar_image = config
        .platform_sidecar_image_digests
        .contains(&image_digest);
    if sidecar_shape && platform_sidecar_image {
        remove_ci(host_config, "PublishAllPorts");
        let mut binding = Map::new();
        binding.insert("HostIp".to_string(), Value::String("127.0.0.1".to_string()));
        binding.insert("HostPort".to_string(), Value::String(String::new()));
        let mut bindings = Map::new();
        bindings.insert(
            "39001/tcp".to_string(),
            Value::Array(vec![Value::Object(binding)]),
        );
        set_ci(host_config, "PortBindings", Value::Object(bindings));
        if let Some(network) = &config.tenant_network {
            set_ci(host_config, "NetworkMode", Value::String(network.clone()));
        }
    } else {
        // Defense in depth: enforce_dangerous_host_config already rejects
        // PublishAllPorts=true outside the exact sidecar shape. Strip any
        // remaining value (false or non-boolean) so it is never forwarded.
        remove_ci(host_config, "PublishAllPorts");
        if platform_sidecar_image {
            confine_platform_helper_network(host_config, config);
        } else {
            confine_tenant_network(host_config);
        }
    }
    let runtime = if sidecar_shape && platform_sidecar_image {
        PLATFORM_SIDECAR_RUNTIME
    } else {
        config.runtime.as_str()
    };
    set_ci(host_config, "Runtime", Value::String(runtime.to_string()));

    serde_json::to_vec(&value)
        .map_err(|_| PolicyError::invalid_config("failed to serialize rewritten create body"))
}

/// Tenant images never get a Docker-managed network of their own. The only
/// network a tenant container may use is its paired sidecar's namespace
/// (`container:<name>-proxy`, validated in `enforce_dangerous_host_config`),
/// where egress policy applies. A request for the default bridge, explicit
/// or implied by omitting `NetworkMode`, is rewritten to `none` so the
/// container never sits directly on the Docker default bridge.
fn confine_tenant_network(host_config: &mut Map<String, Value>) {
    let joins_sidecar = get_ci(host_config, "NetworkMode")
        .and_then(Value::as_str)
        .is_some_and(|mode| mode.starts_with("container:"));
    if !joins_sidecar {
        set_ci(
            host_config,
            "NetworkMode",
            Value::String("none".to_string()),
        );
    }
}

/// Unnamed platform helpers (workerd's snapshot copy/tar helpers) run the
/// platform image with workerd-chosen commands. When the supervisor has
/// provisioned an agent-owned network for this session they are moved onto
/// it, exactly like the sidecar, instead of the Docker default bridge.
fn confine_platform_helper_network(host_config: &mut Map<String, Value>, config: &PolicyConfig) {
    let Some(network) = &config.tenant_network else {
        return;
    };
    let on_default_bridge = match get_ci(host_config, "NetworkMode") {
        None => true,
        Some(mode) => mode.as_str() == Some("bridge"),
    };
    if on_default_bridge {
        set_ci(host_config, "NetworkMode", Value::String(network.clone()));
    }
}

fn enforce_image_digest(
    object: &mut Map<String, Value>,
    config: &PolicyConfig,
) -> Result<String, PolicyError> {
    let image = get_ci(object, "Image")
        .and_then(Value::as_str)
        .ok_or_else(|| PolicyError::rejected("container create Image must be a string"))?;
    let digest = image
        .rsplit_once('@')
        .map(|(_, digest)| digest)
        .ok_or_else(|| {
            PolicyError::rejected("container image must use an immutable digest reference")
        })?;
    if !valid_sha256_digest(digest) {
        return Err(PolicyError::rejected(
            "container image digest must be sha256:<64 lowercase hex>",
        ));
    }
    if !config.allowed_image_digests.contains(digest) {
        return Err(PolicyError::rejected(
            "container image digest is not in the agent allowlist",
        ));
    }
    Ok(digest.to_string())
}

fn ensure_host_config(
    object: &mut Map<String, Value>,
) -> Result<&mut Map<String, Value>, PolicyError> {
    if get_ci(object, "HostConfig").is_none() {
        object.insert("HostConfig".to_string(), Value::Object(Map::new()));
    }
    let host_config = get_ci_mut(object, "HostConfig")
        .ok_or_else(|| PolicyError::rejected("HostConfig must be a JSON object"))?;
    host_config
        .as_object_mut()
        .ok_or_else(|| PolicyError::rejected("HostConfig must be a JSON object"))
}

fn enforce_dangerous_host_config(
    host_config: &mut Map<String, Value>,
    name: Option<&str>,
    config: &PolicyConfig,
    image_digest: &str,
) -> Result<(), PolicyError> {
    if bool_field(host_config, "Privileged") {
        return Err(PolicyError::rejected("privileged containers are forbidden"));
    }
    remove_ci(host_config, "Privileged");

    for field in [
        "PidMode",
        "UsernsMode",
        "IpcMode",
        "UTSMode",
        "CgroupnsMode",
    ] {
        if let Some(value) = get_ci(host_config, field) {
            if !value.is_null() && value.as_str() != Some("") {
                return Err(PolicyError::rejected(format!(
                    "host or shared namespace field {field} is forbidden"
                )));
            }
        }
        remove_ci(host_config, field);
    }

    if let Some(network_mode) = get_ci(host_config, "NetworkMode") {
        let network_mode = network_mode
            .as_str()
            .ok_or_else(|| PolicyError::rejected("NetworkMode must be a string"))?;
        if network_mode.eq_ignore_ascii_case("host") {
            return Err(PolicyError::rejected("host network mode is forbidden"));
        }
        if let Some(target) = network_mode.strip_prefix("container:") {
            let expected = name.map(|name| format!("{name}-proxy")).ok_or_else(|| {
                PolicyError::rejected(
                    "unnamed containers cannot join a container network namespace",
                )
            })?;
            if target != expected {
                return Err(PolicyError::rejected(
                    "containers may only join their paired workerd sidecar network namespace",
                ));
            }
        } else if network_mode != "bridge" {
            return Err(PolicyError::rejected(
                "NetworkMode must be bridge or the paired workerd sidecar namespace",
            ));
        }
    }
    if let Some(port_bindings) = get_ci(host_config, "PortBindings") {
        let empty = port_bindings
            .as_object()
            .is_some_and(|bindings| bindings.is_empty())
            || port_bindings.is_null();
        if !empty {
            return Err(PolicyError::rejected(
                "tenant-controlled host port bindings are forbidden",
            ));
        }
    }

    let sidecar_shape = is_workerd_sidecar_shape(host_config, name);
    let platform_sidecar_image = config.platform_sidecar_image_digests.contains(image_digest);
    // The platform interceptor image is infrastructure, not tenant runtime
    // input. Named application containers must never adopt it merely because
    // the supervisor's create allowlist includes it for workerd's sidecar.
    // Unnamed snapshot/copy helpers are exempt: workerd intentionally uses the
    // same image for those short-lived control operations, without NET_ADMIN.
    if platform_sidecar_image && name.is_some() && !sidecar_shape {
        return Err(PolicyError::rejected(
            "platform sidecar images may not be used as named application containers",
        ));
    }
    enforce_string_list_field(host_config, "CapAdd", |values| {
        if values.is_empty() {
            return Ok(());
        }
        if values.len() == 1
            && values[0].eq_ignore_ascii_case("NET_ADMIN")
            && sidecar_shape
            && platform_sidecar_image
        {
            return Ok(());
        }
        Err(PolicyError::rejected(
            "tenant-controlled CapAdd is forbidden",
        ))
    })?;
    // PublishAllPorts would publish every exposed port on random host
    // ports, bypassing the PortBindings prohibition above. Only the exact
    // platform sidecar may request it, and even there it is stripped and
    // replaced with the loopback-only 39001/tcp binding in
    // enforce_create_policy. Checked after CapAdd so a NET_ADMIN spoof
    // still reports the capability violation.
    if bool_field(host_config, "PublishAllPorts") && !(sidecar_shape && platform_sidecar_image) {
        return Err(PolicyError::rejected(
            "tenant-controlled PublishAllPorts is forbidden",
        ));
    }
    // Drop all default Linux capabilities; Docker evaluates CapDrop before
    // CapAdd so the platform sidecar still retains its single NET_ADMIN cap.
    set_ci(host_config, "CapDrop", serde_json::json!(["ALL"]));
    // Everything else gets back a minimal baseline. Common images (nginx,
    // postgres, anything that drops to an unprivileged user or chowns its
    // cache dirs at start) exit immediately without CHOWN/SETUID/SETGID. The
    // baseline is Docker's default set minus NET_RAW, MKNOD, AUDIT_WRITE,
    // SETFCAP, SETPCAP and SYS_CHROOT.
    let has_cap_add = get_ci(host_config, "CapAdd")
        .and_then(Value::as_array)
        .is_some_and(|values| !values.is_empty());
    if !has_cap_add {
        set_ci(
            host_config,
            "CapAdd",
            serde_json::json!(TENANT_BASELINE_CAPABILITIES),
        );
    }

    enforce_string_list_field(host_config, "SecurityOpt", |values| {
        if values.is_empty() {
            Ok(())
        } else {
            Err(PolicyError::rejected(
                "tenant-controlled SecurityOpt is forbidden",
            ))
        }
    })?;
    set_ci(
        host_config,
        "SecurityOpt",
        serde_json::json!(["no-new-privileges"]),
    );

    // Mount-masking, cgroup placement and storage-driver options change how
    // the runtime isolates the container from the host; none are tenant
    // controls and workerd never sets them.
    for field in [
        "MaskedPaths",
        "ReadonlyPaths",
        "CgroupParent",
        "DeviceCgroupRules",
        "StorageOpt",
    ] {
        if let Some(value) = get_ci(host_config, field) {
            if !json_value_is_empty(value) {
                return Err(PolicyError::rejected(format!(
                    "tenant-controlled {field} is forbidden"
                )));
            }
            remove_ci(host_config, field);
        }
    }

    for field in ["Devices", "DeviceRequests", "VolumesFrom", "GroupAdd"] {
        if let Some(value) = get_ci(host_config, field) {
            let empty = value.as_array().is_some_and(Vec::is_empty) || value.is_null();
            if !empty {
                return Err(PolicyError::rejected(format!(
                    "tenant-controlled {field} is forbidden"
                )));
            }
        }
    }
    if let Some(value) = get_ci(host_config, "Sysctls") {
        let empty = value.as_object().is_some_and(Map::is_empty) || value.is_null();
        if !empty {
            return Err(PolicyError::rejected(
                "tenant-controlled Sysctls is forbidden",
            ));
        }
    }
    if bool_field(host_config, "OomKillDisable") {
        return Err(PolicyError::rejected("OomKillDisable is forbidden"));
    }
    if let Some(value) = get_ci(host_config, "ShmSize") {
        if !value.is_null() {
            let size = value
                .as_i64()
                .ok_or_else(|| PolicyError::rejected("ShmSize must be an integer"))?;
            if size < 0 || size as u64 > 64 * 1024 * 1024 {
                return Err(PolicyError::rejected("ShmSize exceeds the agent limit"));
            }
        }
    }

    reject_host_path_binds(host_config)?;
    reject_tenant_volume_mounts(host_config)?;
    Ok(())
}

fn is_workerd_sidecar_shape(host_config: &Map<String, Value>, name: Option<&str>) -> bool {
    let named_proxy = name.is_some_and(|name| name.ends_with("-proxy"));
    let bridge = get_ci(host_config, "NetworkMode").and_then(Value::as_str) == Some("bridge");
    let publish_all = bool_field(host_config, "PublishAllPorts");
    named_proxy && bridge && publish_all
}

fn enforce_string_list_field(
    host_config: &mut Map<String, Value>,
    field: &str,
    validate: impl FnOnce(&[String]) -> Result<(), PolicyError>,
) -> Result<(), PolicyError> {
    let mut values = Vec::new();
    if let Some(value) = get_ci(host_config, field) {
        if value.is_null() {
            remove_ci(host_config, field);
            return Ok(());
        }
        let array = value
            .as_array()
            .ok_or_else(|| PolicyError::rejected(format!("{field} must be an array")))?;
        for item in array {
            values.push(
                item.as_str()
                    .ok_or_else(|| {
                        PolicyError::rejected(format!("{field} entries must be strings"))
                    })?
                    .to_string(),
            );
        }
    }
    validate(&values)
}

fn enforce_resources(
    host_config: &mut Map<String, Value>,
    config: &PolicyConfig,
    image_digest: &str,
) -> Result<(), PolicyError> {
    let ceiling = config
        .image_resource_ceilings
        .get(image_digest)
        .copied()
        .unwrap_or(ImageResourceCeiling {
            nano_cpus: config.nano_cpus,
            memory_bytes: config.memory_bytes,
        });
    enforce_numeric_clamp(host_config, "NanoCpus", ceiling.nano_cpus)?;
    enforce_numeric_clamp(host_config, "Memory", ceiling.memory_bytes)?;
    let effective_memory = get_ci(host_config, "Memory")
        .and_then(Value::as_u64)
        .unwrap_or(ceiling.memory_bytes);
    if let Some(swap) = get_ci(host_config, "MemorySwap") {
        if !swap.is_null() {
            let swap_val = swap
                .as_i64()
                .ok_or_else(|| PolicyError::rejected("MemorySwap must be an integer"))?;
            if swap_val != 0 && swap_val as u64 != effective_memory {
                return Err(PolicyError::rejected(
                    "tenant-controlled MemorySwap is forbidden",
                ));
            }
        }
    }
    set_ci(host_config, "MemorySwap", Value::from(effective_memory));
    enforce_numeric_clamp(host_config, "PidsLimit", 1024)?;
    set_ci(
        host_config,
        "LogConfig",
        serde_json::json!({
            "Type": "json-file",
            "Config": {
                "max-size": "10m",
                "max-file": "3"
            }
        }),
    );
    set_ci(
        host_config,
        "Ulimits",
        serde_json::json!([
            { "Name": "nofile", "Soft": 65536, "Hard": 65536 }
        ]),
    );
    // Relative or host-pinning CPU controls are deliberately not tenant
    // controls. NanoCpus is the single hard CPU clamp at this layer.
    for field in [
        "CpuShares",
        "CpuQuota",
        "CpuPeriod",
        "CpusetCpus",
        "CpusetMems",
    ] {
        remove_ci(host_config, field);
    }
    Ok(())
}

fn enforce_numeric_clamp(
    host_config: &mut Map<String, Value>,
    field: &str,
    limit: u64,
) -> Result<(), PolicyError> {
    let existing = get_ci(host_config, field).cloned();
    match existing {
        None | Some(Value::Null) => set_ci(host_config, field, Value::from(limit)),
        Some(value) => {
            let number = value
                .as_i64()
                .ok_or_else(|| PolicyError::rejected(format!("{field} must be an integer")))?;
            if number < 0 {
                return Err(PolicyError::rejected(format!(
                    "{field} must not be negative"
                )));
            }
            if number == 0 {
                // Cap'n Proto JSON emits primitive zero values even when they were
                // not tenant intent. Treat zero as unset and install the strict clamp.
                set_ci(host_config, field, Value::from(limit));
            } else if number as u64 > limit {
                return Err(PolicyError::rejected(format!(
                    "{field} exceeds the agent resource clamp"
                )));
            }
        }
    }
    Ok(())
}

fn reject_tenant_volume_mounts(host_config: &Map<String, Value>) -> Result<(), PolicyError> {
    if let Some(binds) = get_ci(host_config, "Binds").and_then(Value::as_array) {
        if !binds.is_empty() {
            return Err(PolicyError::rejected(
                "tenant-controlled volume binds are forbidden",
            ));
        }
    }
    if let Some(mounts) = get_ci(host_config, "Mounts").and_then(Value::as_array) {
        if !mounts.is_empty() {
            return Err(PolicyError::rejected(
                "tenant-controlled volume mounts are forbidden",
            ));
        }
    }
    Ok(())
}

fn reject_host_path_binds(host_config: &Map<String, Value>) -> Result<(), PolicyError> {
    if let Some(binds) = get_ci(host_config, "Binds").and_then(Value::as_array) {
        for bind in binds {
            let spec = bind
                .as_str()
                .ok_or_else(|| PolicyError::rejected("Binds entries must be strings"))?;
            let source = spec.split(':').next().unwrap_or("");
            if source.starts_with('/') || source.starts_with('~') || source.starts_with('.') {
                return Err(PolicyError::rejected("host path bind mounts are forbidden"));
            }
        }
    }
    if let Some(mounts) = get_ci(host_config, "Mounts").and_then(Value::as_array) {
        for mount in mounts {
            let object = mount
                .as_object()
                .ok_or_else(|| PolicyError::rejected("Mounts entries must be objects"))?;
            if get_ci(object, "Type").and_then(Value::as_str) == Some("bind") {
                return Err(PolicyError::rejected("host path bind mounts are forbidden"));
            }
        }
    }
    Ok(())
}

/// Container networking is decided by `HostConfig.NetworkMode` (and the
/// sidecar rewrite); per-endpoint configuration at create time would attach
/// the container to additional networks, aliases or static addresses. Only an
/// absent, null or empty `NetworkingConfig` (optionally with an empty
/// `EndpointsConfig`) is accepted.
fn reject_networking_config(object: &mut Map<String, Value>) -> Result<(), PolicyError> {
    let Some(value) = get_ci(object, "NetworkingConfig") else {
        return Ok(());
    };
    let acceptable = match value {
        Value::Null => true,
        Value::Object(networking) => {
            reject_case_insensitive_duplicates(networking)?;
            networking.iter().all(|(key, value)| {
                key.eq_ignore_ascii_case("EndpointsConfig") && json_value_is_empty(value)
            })
        }
        _ => false,
    };
    if !acceptable {
        return Err(PolicyError::rejected(
            "tenant-controlled NetworkingConfig is forbidden",
        ));
    }
    remove_ci(object, "NetworkingConfig");
    Ok(())
}

/// Null, empty string, empty array or empty object.
fn json_value_is_empty(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::String(text) => text.is_empty(),
        Value::Array(items) => items.is_empty(),
        Value::Object(map) => map.is_empty(),
        _ => false,
    }
}

fn reject_case_insensitive_duplicates(object: &Map<String, Value>) -> Result<(), PolicyError> {
    let mut keys = object.keys().collect::<Vec<_>>();
    keys.sort_by_key(|key| key.to_ascii_lowercase());
    for pair in keys.windows(2) {
        if pair[0].eq_ignore_ascii_case(pair[1]) {
            return Err(PolicyError::rejected(
                "duplicate JSON object keys with different case are forbidden",
            ));
        }
    }
    Ok(())
}

pub(crate) fn valid_session_network_name(value: &str) -> bool {
    value.strip_prefix("of-").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    })
}

fn valid_sha256_digest(digest: &str) -> bool {
    let Some(hex) = digest.strip_prefix("sha256:") else {
        return false;
    };
    hex.len() == 64
        && hex
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn bool_field(object: &Map<String, Value>, field: &str) -> bool {
    get_ci(object, field)
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

fn get_ci<'a>(object: &'a Map<String, Value>, field: &str) -> Option<&'a Value> {
    object
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(field))
        .map(|(_, value)| value)
}

fn get_ci_mut<'a>(object: &'a mut Map<String, Value>, field: &str) -> Option<&'a mut Value> {
    object
        .iter_mut()
        .find(|(key, _)| key.eq_ignore_ascii_case(field))
        .map(|(_, value)| value)
}

fn set_ci(object: &mut Map<String, Value>, field: &str, value: Value) {
    if let Some((key, _)) = object
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(field))
        .map(|(key, _)| (key.clone(), ()))
    {
        object.insert(key, value);
    } else {
        object.insert(field.to_string(), value);
    }
}

fn remove_ci(object: &mut Map<String, Value>, field: &str) {
    let keys = object
        .keys()
        .filter(|key| key.eq_ignore_ascii_case(field))
        .cloned()
        .collect::<Vec<_>>();
    for key in keys {
        object.remove(&key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(byte: char) -> String {
        format!("sha256:{}", byte.to_string().repeat(64))
    }

    fn policy() -> PolicyConfig {
        let mut allowed = BTreeSet::new();
        allowed.insert(digest('a'));
        allowed.insert(digest('f'));
        let mut sidecar = BTreeSet::new();
        sidecar.insert(digest('f'));
        PolicyConfig::new(
            "runsc".to_string(),
            allowed,
            1_000_000_000,
            256 * 1024 * 1024,
        )
        .with_platform_sidecar_digests(sidecar)
    }

    fn create(image_digest: &str, host_config: &str) -> Vec<u8> {
        format!(
            "{{\"Image\":\"registry.example/image@{image_digest}\",\"HostConfig\":{host_config}}}"
        )
        .into_bytes()
    }

    #[test]
    fn create_body_image_digest_reads_image_field_case_insensitively() {
        let digest = digest('a');
        // Docker's Go JSON decoder accepts any case for a field name, so the
        // quota identity must resolve the same reference for every spelling.
        for field in ["Image", "image", "IMAGE", "iMaGe"] {
            let body =
                format!("{{\"{field}\":\"registry.example/image@{digest}\",\"HostConfig\":{{}}}}");
            assert_eq!(
                create_body_image_digest(body.as_bytes()).as_deref(),
                Some(digest.as_str()),
                "field {field} must yield the image digest"
            );
        }

        // Unknown, missing or non-digest references still yield no identity.
        assert_eq!(
            create_body_image_digest(
                format!("{{\"Image\":\"registry.example/image@{digest}\"}}").as_bytes()
            ),
            Some(digest.clone())
        );
        assert_eq!(
            create_body_image_digest(b"{\"Image\":\"registry.example/image:latest\"}"),
            None
        );
        assert_eq!(
            create_body_image_digest(b"{\"image\":\"registry.example/image:latest\"}"),
            None
        );
        assert_eq!(create_body_image_digest(b"{\"HostConfig\":{}}"), None);
        assert_eq!(create_body_image_digest(b"not json"), None);
    }

    #[test]
    fn per_image_resource_ceiling_tightens_create_resources() {
        let mut ceilings = BTreeMap::new();
        ceilings.insert(
            digest('a'),
            ImageResourceCeiling {
                nano_cpus: 62_500_000,
                memory_bytes: 256 * 1024 * 1024,
            },
        );
        let policy = policy().with_image_resource_ceilings(ceilings);
        let rewritten = enforce_create_policy(&create(&digest('a'), "{}"), None, &policy).unwrap();
        let json: Value = serde_json::from_slice(&rewritten).unwrap();
        assert_eq!(json["HostConfig"]["NanoCpus"], 62_500_000);
        assert_eq!(json["HostConfig"]["Memory"], 256 * 1024 * 1024);

        let escalated = create(&digest('a'), "{}");
        let mut value: Value = serde_json::from_slice(&escalated).unwrap();
        value["HostConfig"]
            .as_object_mut()
            .unwrap()
            .insert("NanoCpus".into(), Value::from(1_000_000_000u64));
        let error =
            enforce_create_policy(&serde_json::to_vec(&value).unwrap(), None, &policy).unwrap_err();
        assert!(error.reason.contains("exceeds"));
    }

    #[test]
    fn net_admin_requires_platform_sidecar_digest_and_shape() {
        let host_config =
            "{\"NetworkMode\":\"bridge\",\"PublishAllPorts\":true,\"CapAdd\":[\"NET_ADMIN\"]}";
        let accepted = create(&digest('f'), host_config);
        let rewritten = enforce_create_policy(&accepted, Some("app-proxy"), &policy()).unwrap();
        let json: Value = serde_json::from_slice(&rewritten).unwrap();
        assert_eq!(json["HostConfig"]["Runtime"], "runc");
        assert!(json["HostConfig"].get("PublishAllPorts").is_none());
        assert_eq!(
            json["HostConfig"]["PortBindings"]["39001/tcp"][0]["HostIp"],
            "127.0.0.1"
        );
        assert_eq!(
            json["HostConfig"]["PortBindings"]["39001/tcp"][0]["HostPort"],
            ""
        );

        let network = format!("of-{}", "1".repeat(64));
        let networked = enforce_create_policy(
            &accepted,
            Some("app-proxy"),
            &policy().with_tenant_network(network.clone()),
        )
        .unwrap();
        let json: Value = serde_json::from_slice(&networked).unwrap();
        assert_eq!(json["HostConfig"]["NetworkMode"], network);

        // A tenant image may mimic the outer sidecar shape, but without the
        // platform image digest it never receives NET_ADMIN.
        let tenant_spoof = create(&digest('a'), host_config);
        let error = enforce_create_policy(&tenant_spoof, Some("app-proxy"), &policy()).unwrap_err();
        assert!(error.reason.contains("tenant-controlled CapAdd"));
    }

    #[test]
    fn only_exact_platform_sidecar_uses_host_runtime() {
        let app = create(&digest('a'), "{}");
        let rewritten = enforce_create_policy(&app, Some("app"), &policy()).unwrap();
        let json: Value = serde_json::from_slice(&rewritten).unwrap();
        assert_eq!(json["HostConfig"]["Runtime"], "runsc");

        // A tenant image can mimic the outer sidecar shape, but without the
        // exact platform digest it must not receive the host-runtime
        // exception; its PublishAllPorts=true is rejected outright rather
        // than forwarded or rewritten into a sidecar binding.
        let spoof = create(
            &digest('a'),
            "{\"NetworkMode\":\"bridge\",\"PublishAllPorts\":true}",
        );
        let error = enforce_create_policy(&spoof, Some("app-proxy"), &policy()).unwrap_err();
        assert!(error.reason.contains("PublishAllPorts"));
    }

    #[test]
    fn publish_all_ports_is_rejected_for_tenant_containers() {
        // The reported path: a tenant application container combining
        // top-level ExposedPorts with HostConfig.PublishAllPorts=true would
        // publish every exposed port on random host ports, bypassing the
        // host port-binding prohibition enforced for PortBindings.
        let attack = format!(
            "{{\"Image\":\"registry.example/image@{}\",\"ExposedPorts\":{{\"80/tcp\":{{}}}},\"HostConfig\":{{\"NetworkMode\":\"bridge\",\"PublishAllPorts\":true}}}}",
            digest('a')
        )
        .into_bytes();
        let error = enforce_create_policy(&attack, Some("app"), &policy()).unwrap_err();
        assert!(error.reason.contains("PublishAllPorts"));

        // Case-insensitive field names and unnamed creates are not bypasses:
        // Docker's JSON decoder accepts them.
        for (host_config, name) in [
            (r#"{"publishallports":true}"#, Some("app")),
            (r#"{"PublishAllPorts":true}"#, None),
        ] {
            let body = create(&digest('a'), host_config);
            let error = enforce_create_policy(&body, name, &policy()).unwrap_err();
            assert!(
                error.reason.contains("PublishAllPorts"),
                "expected PublishAllPorts rejection for {host_config}"
            );
        }

        // The platform image outside the exact sidecar shape (an unnamed
        // helper) may not publish ports either.
        let helper = create(
            &digest('f'),
            r#"{"NetworkMode":"bridge","PublishAllPorts":true}"#,
        );
        let error = enforce_create_policy(&helper, None, &policy()).unwrap_err();
        assert!(error.reason.contains("PublishAllPorts"));

        // PublishAllPorts=false is inert, but is stripped so it is never
        // forwarded; ExposedPorts alone does not publish to the host.
        let inert = format!(
            "{{\"Image\":\"registry.example/image@{}\",\"ExposedPorts\":{{\"80/tcp\":{{}}}},\"HostConfig\":{{\"NetworkMode\":\"bridge\",\"PublishAllPorts\":false}}}}",
            digest('a')
        )
        .into_bytes();
        let rewritten = enforce_create_policy(&inert, Some("app"), &policy()).unwrap();
        let json: Value = serde_json::from_slice(&rewritten).unwrap();
        assert!(json["HostConfig"]
            .as_object()
            .unwrap()
            .keys()
            .all(|key| !key.eq_ignore_ascii_case("PublishAllPorts")));
        assert!(json["ExposedPorts"].get("80/tcp").is_some());

        // A non-boolean PublishAllPorts value is likewise stripped by the
        // rewrite instead of reaching Docker.
        let inert_typed = create(&digest('a'), r#"{"PublishAllPorts":"true"}"#);
        let rewritten = enforce_create_policy(&inert_typed, Some("app"), &policy()).unwrap();
        let json: Value = serde_json::from_slice(&rewritten).unwrap();
        assert!(json["HostConfig"]
            .as_object()
            .unwrap()
            .keys()
            .all(|key| !key.eq_ignore_ascii_case("PublishAllPorts")));
    }

    #[test]
    fn platform_image_cannot_be_adopted_as_named_application() {
        let app = create(
            &digest('f'),
            "{\"NetworkMode\":\"container:app-proxy\",\"CapAdd\":[]}",
        );
        let error = enforce_create_policy(&app, Some("app"), &policy()).unwrap_err();
        assert!(error.reason.contains("platform sidecar images"));
    }

    #[test]
    fn unnamed_platform_control_helpers_remain_compatible() {
        // workerd uses the interceptor image for unnamed snapshot copy/tar
        // helpers. They receive no NET_ADMIN and are not application containers.
        let helper = create(&digest('f'), "{\"NetworkMode\":\"bridge\"}");
        enforce_create_policy(&helper, None, &policy()).unwrap();
    }

    fn rewritten_network_mode(body: &[u8], name: Option<&str>, policy: &PolicyConfig) -> Value {
        let rewritten = enforce_create_policy(body, name, policy).unwrap();
        let json: Value = serde_json::from_slice(&rewritten).unwrap();
        let host_config = json["HostConfig"].as_object().unwrap();
        get_ci(host_config, "NetworkMode")
            .cloned()
            .unwrap_or(Value::Null)
    }

    #[test]
    fn tenant_containers_never_use_the_default_bridge() {
        for (host_config, name) in [
            (r#"{"NetworkMode":"bridge"}"#, Some("app")),
            (r#"{"NetworkMode":"bridge"}"#, None),
            (r#"{"networkmode":"bridge"}"#, Some("app")),
            ("{}", Some("app")),
            ("{}", None),
        ] {
            let body = create(&digest('a'), host_config);
            assert_eq!(
                rewritten_network_mode(&body, name, &policy()),
                Value::String("none".to_string()),
                "expected tenant network confinement for {host_config} {name:?}"
            );
        }
    }

    #[test]
    fn tenant_containers_keep_their_paired_sidecar_namespace() {
        let app = create(&digest('a'), r#"{"NetworkMode":"container:app-proxy"}"#);
        assert_eq!(
            rewritten_network_mode(&app, Some("app"), &policy()),
            Value::String("container:app-proxy".to_string())
        );
    }

    #[test]
    fn platform_helpers_move_to_the_session_network_when_provisioned() {
        let network = format!("of-{}", "a".repeat(64));
        let provisioned = policy().with_tenant_network(network.clone());
        for host_config in [r#"{"NetworkMode":"bridge"}"#, "{}"] {
            let helper = create(&digest('f'), host_config);
            assert_eq!(
                rewritten_network_mode(&helper, None, &provisioned),
                Value::String(network.clone())
            );
        }
        let helper = create(&digest('f'), r#"{"NetworkMode":"bridge"}"#);
        assert_eq!(
            rewritten_network_mode(&helper, None, &policy()),
            Value::String("bridge".to_string())
        );
    }

    #[test]
    fn sidecar_digest_must_be_inside_create_allowlist() {
        let mut allowed = BTreeSet::new();
        allowed.insert(digest('a'));
        let mut sidecar = BTreeSet::new();
        sidecar.insert(digest('f'));
        let policy = PolicyConfig::new(
            "runsc".to_string(),
            allowed,
            1_000_000_000,
            256 * 1024 * 1024,
        )
        .with_platform_sidecar_digests(sidecar);
        assert!(policy.validate().is_err());
    }

    #[test]
    fn tenant_network_must_be_session_derived() {
        assert!(policy()
            .with_tenant_network("bridge".to_string())
            .validate()
            .is_err());
        assert!(policy()
            .with_tenant_network(format!("of-{}", "a".repeat(64)))
            .validate()
            .is_ok());
    }

    #[test]
    fn non_empty_host_port_bindings_are_still_rejected_before_rewrite() {
        let sidecar = create(
            &digest('f'),
            r#"{"NetworkMode":"bridge","PublishAllPorts":true,"CapAdd":["NET_ADMIN"],"PortBindings":{"39001/tcp":[{"HostIp":"0.0.0.0","HostPort":"39001"}]}}"#,
        );
        let error = enforce_create_policy(&sidecar, Some("app-proxy"), &policy()).unwrap_err();
        assert!(error.reason.contains("host port bindings"));
    }

    #[test]
    fn platform_sidecar_keeps_only_its_net_admin_capability() {
        let sidecar = create(
            &digest('f'),
            r#"{"NetworkMode":"bridge","PublishAllPorts":true,"CapAdd":["NET_ADMIN"]}"#,
        );
        let rewritten = enforce_create_policy(&sidecar, Some("app-proxy"), &policy()).unwrap();
        let json: Value = serde_json::from_slice(&rewritten).unwrap();
        assert_eq!(json["HostConfig"]["CapDrop"], serde_json::json!(["ALL"]));
        assert_eq!(
            json["HostConfig"]["CapAdd"],
            serde_json::json!(["NET_ADMIN"])
        );
    }

    #[test]
    fn enforces_host_isolation_hardening_and_rejects_dangerous_host_config_fields() {
        let app = create(&digest('a'), "{}");
        let rewritten = enforce_create_policy(&app, Some("app"), &policy()).unwrap();
        let json: Value = serde_json::from_slice(&rewritten).unwrap();
        assert_eq!(json["HostConfig"]["CapDrop"], serde_json::json!(["ALL"]));
        assert_eq!(
            json["HostConfig"]["CapAdd"],
            serde_json::json!(TENANT_BASELINE_CAPABILITIES)
        );
        assert_eq!(
            json["HostConfig"]["SecurityOpt"],
            serde_json::json!(["no-new-privileges"])
        );
        assert_eq!(json["HostConfig"]["PidsLimit"], 1024);
        assert_eq!(
            json["HostConfig"]["MemorySwap"],
            json["HostConfig"]["Memory"]
        );
        assert_eq!(json["HostConfig"]["LogConfig"]["Type"], "json-file");

        // Named volume mounts (e.g. plane-db or another tenant's ofv-*) must be rejected.
        let named_bind = create(&digest('a'), r#"{"Binds":["plane-db:/data"]}"#);
        assert!(enforce_create_policy(&named_bind, Some("app"), &policy()).is_err());

        let named_mount = create(
            &digest('a'),
            r#"{"Mounts":[{"Type":"volume","Source":"plane-db","Target":"/data"}]}"#,
        );
        assert!(enforce_create_policy(&named_mount, Some("app"), &policy()).is_err());

        for forbidden in [
            r#"{"VolumesFrom":["other"]}"#,
            r#"{"Sysctls":{"net.ipv4.ip_forward":"1"}}"#,
            r#"{"GroupAdd":["0"]}"#,
            r#"{"OomKillDisable":true}"#,
            r#"{"MemorySwap":-1}"#,
        ] {
            let body = create(&digest('a'), forbidden);
            assert!(
                enforce_create_policy(&body, Some("app"), &policy()).is_err(),
                "expected {forbidden} to be rejected"
            );
        }
    }

    #[test]
    fn networking_config_must_be_empty() {
        let digest = digest('a');
        for accepted in [
            "null",
            "{}",
            r#"{"EndpointsConfig":{}}"#,
            r#"{"endpointsconfig":null}"#,
        ] {
            let body = format!(
                "{{\"Image\":\"registry.example/image@{digest}\",\"HostConfig\":{{}},\"NetworkingConfig\":{accepted}}}"
            );
            let rewritten = enforce_create_policy(body.as_bytes(), Some("app"), &policy())
                .unwrap_or_else(|error| panic!("{accepted} rejected: {}", error.reason));
            let json: Value = serde_json::from_slice(&rewritten).unwrap();
            assert!(json.get("NetworkingConfig").is_none());
        }
        for (field, rejected) in [
            ("NetworkingConfig", r#"{"EndpointsConfig":{"of-other":{}}}"#),
            (
                "networkingConfig",
                r#"{"EndpointsConfig":{"host":{"Aliases":["x"]}}}"#,
            ),
            ("NETWORKINGCONFIG", r#"{"Other":1}"#),
            ("NetworkingConfig", r#"[]"#),
            (
                "NetworkingConfig",
                r#"{"EndpointsConfig":{},"endpointsconfig":{"bridge":{}}}"#,
            ),
        ] {
            let body = format!(
                "{{\"Image\":\"registry.example/image@{digest}\",\"HostConfig\":{{}},\"{field}\":{rejected}}}"
            );
            assert!(
                enforce_create_policy(body.as_bytes(), Some("app"), &policy()).is_err(),
                "{field}: {rejected} must be rejected"
            );
        }
        // Two top-level spellings are rejected as duplicates before the
        // empty-check can be satisfied by only one of them.
        let body = format!(
            "{{\"Image\":\"registry.example/image@{digest}\",\"HostConfig\":{{}},\"NetworkingConfig\":{{}},\"networkingconfig\":{{\"EndpointsConfig\":{{\"x\":{{}}}}}}}}"
        );
        assert!(enforce_create_policy(body.as_bytes(), Some("app"), &policy()).is_err());
    }

    #[test]
    fn isolation_override_host_config_fields_are_rejected() {
        for (field, value) in [
            ("MaskedPaths", r#"[]"#),
            ("ReadonlyPaths", r#"null"#),
            ("CgroupParent", r#""""#),
            ("DeviceCgroupRules", r#"[]"#),
            ("StorageOpt", r#"{}"#),
        ] {
            let body = create(&digest('a'), &format!("{{\"{field}\":{value}}}"));
            let rewritten = enforce_create_policy(&body, Some("app"), &policy())
                .unwrap_or_else(|error| panic!("empty {field} rejected: {}", error.reason));
            let json: Value = serde_json::from_slice(&rewritten).unwrap();
            assert!(json["HostConfig"].get(field).is_none());
        }
        for (field, value) in [
            ("MaskedPaths", r#"["/proc/kcore"]"#),
            ("maskedpaths", r#"["/proc/kcore"]"#),
            ("ReadonlyPaths", r#"["/proc/sys"]"#),
            ("CgroupParent", r#""/""#),
            ("cgroupparent", r#""system.slice""#),
            ("DeviceCgroupRules", r#"["c 1:3 rwm"]"#),
            ("StorageOpt", r#"{"size":"1T"}"#),
            ("storageopt", r#"{"size":"1T"}"#),
            ("MaskedPaths", r#""x""#),
        ] {
            let body = create(&digest('a'), &format!("{{\"{field}\":{value}}}"));
            let error = enforce_create_policy(&body, Some("app"), &policy()).unwrap_err();
            assert!(
                error.reason.contains("is forbidden"),
                "{field}: {value} -> {}",
                error.reason
            );
        }
    }
}

#[cfg(test)]
mod quota_identity_tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn container_quota_locks_reuse_live_locks_and_prune_dead_entries() {
        let locks = ContainerQuotaLocks::default();
        let first = locks.lock_for("key-a");
        let second = locks.lock_for("key-a");
        assert!(std::sync::Arc::ptr_eq(&first, &second));
        let first_guard = first.try_lock_owned().unwrap();
        drop(second);

        // Requesting another key sweeps the table. The production admission
        // path uses an owned guard, so that guard alone must keep key-a live.
        let other = locks.lock_for("key-b");
        assert!(locks.locks.lock().unwrap().contains_key("key-a"));
        let other_guard = other.try_lock_owned().unwrap();
        drop(first_guard);
        drop(other_guard);

        let sweep = locks.lock_for("key-c");
        let entries = locks.locks.lock().unwrap();
        assert!(!entries.contains_key("key-a"));
        assert!(!entries.contains_key("key-b"));
        assert!(entries.contains_key("key-c"));
        drop(entries);
        drop(sweep);
    }

    #[test]
    fn workerd_container_name_maps_exact_unique_key_and_actor_shape() {
        let key = "a".repeat(64);
        let actor = "b".repeat(64);
        let quotas = BTreeMap::from([(
            key.clone(),
            ContainerInstanceQuota {
                max_instances: 1,
                image_digest: format!("sha256:{}", "c".repeat(64)),
            },
        )]);
        let name = format!("workerd-of-session-{key}-{actor}");
        assert_eq!(
            quota_key_for_container_name(&name, "of-session", &quotas),
            Some(key.as_str())
        );
        assert_eq!(
            quota_key_for_container_name(&format!("{name}-proxy"), "of-session", &quotas),
            None
        );
        assert_eq!(quota_key_for_container_name(&name, "other", &quotas), None);
        assert_eq!(
            quota_key_for_container_name(
                &format!("workerd-of-session-{key}-nothex"),
                "of-session",
                &quotas
            ),
            None
        );
    }

    #[test]
    fn only_admission_states_count_toward_quota() {
        assert!(container_state_counts_toward_quota("created"));
        assert!(container_state_counts_toward_quota("running"));
        assert!(container_state_counts_toward_quota("restarting"));
        assert!(container_state_counts_toward_quota("paused"));
        assert!(!container_state_counts_toward_quota("exited"));
        assert!(!container_state_counts_toward_quota("dead"));
        assert!(!container_state_counts_toward_quota("removing"));
    }
}
