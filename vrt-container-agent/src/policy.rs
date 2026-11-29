//! Docker container-create policy enforcement.
//!
//! The policy operates on Docker's JSON object semantics rather than Rust
//! structs because Docker's Go JSON decoder accepts case-insensitive field
//! names and unknown fields. Unknown fields are preserved; known dangerous
//! fields are rejected or rewritten below.

use std::collections::BTreeSet;

use serde_json::{Map, Value};

#[derive(Clone, Debug)]
pub struct PolicyConfig {
    /// Runtime forced into every created container, normally `runsc`.
    pub runtime: String,
    /// Exact allowed `sha256:<64 lowercase hex>` image digests.
    pub allowed_image_digests: BTreeSet<String>,
    /// CPU limit in Docker NanoCpus units (1 CPU = 1_000_000_000).
    pub nano_cpus: u64,
    /// Memory limit in bytes.
    pub memory_bytes: u64,
    /// Maximum create JSON body accepted for inspection.
    pub max_create_body_bytes: usize,
    /// Transitional M1 compatibility: permit NET_ADMIN only on a shape that
    /// matches workerd's proxy-everything sidecar. M2 authenticated identity
    /// must replace this shape heuristic.
    pub allow_sidecar_net_admin: bool,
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
            allow_sidecar_net_admin: true,
        }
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
        if self.max_create_body_bytes == 0 {
            return Err(PolicyError::invalid_config(
                "max create body bytes must be greater than zero",
            ));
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

    enforce_image_digest(object, config)?;
    let host_config = ensure_host_config(object)?;
    reject_case_insensitive_duplicates(host_config)?;
    enforce_dangerous_host_config(host_config, name, config)?;
    enforce_resources(host_config, config)?;
    set_ci(
        host_config,
        "Runtime",
        Value::String(config.runtime.clone()),
    );

    serde_json::to_vec(&value)
        .map_err(|_| PolicyError::invalid_config("failed to serialize rewritten create body"))
}

fn enforce_image_digest(
    object: &mut Map<String, Value>,
    config: &PolicyConfig,
) -> Result<(), PolicyError> {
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
    Ok(())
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
    enforce_string_list_field(host_config, "CapAdd", |values| {
        if values.is_empty() {
            return Ok(());
        }
        if config.allow_sidecar_net_admin
            && values.len() == 1
            && values[0].eq_ignore_ascii_case("NET_ADMIN")
            && sidecar_shape
        {
            return Ok(());
        }
        Err(PolicyError::rejected(
            "tenant-controlled CapAdd is forbidden",
        ))
    })?;
    enforce_string_list_field(host_config, "SecurityOpt", |values| {
        if values.is_empty() {
            Ok(())
        } else {
            Err(PolicyError::rejected(
                "tenant-controlled SecurityOpt is forbidden",
            ))
        }
    })?;

    for field in ["Devices", "DeviceRequests"] {
        if let Some(value) = get_ci(host_config, field) {
            let empty = value.as_array().is_some_and(Vec::is_empty) || value.is_null();
            if !empty {
                return Err(PolicyError::rejected(format!(
                    "tenant-controlled {field} is forbidden"
                )));
            }
        }
    }

    reject_host_path_binds(host_config)?;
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
) -> Result<(), PolicyError> {
    enforce_numeric_clamp(host_config, "NanoCpus", config.nano_cpus)?;
    enforce_numeric_clamp(host_config, "Memory", config.memory_bytes)?;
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
