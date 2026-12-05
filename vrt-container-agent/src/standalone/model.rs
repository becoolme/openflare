//! Runner-side model of `<standalone.dir>/assignment.json`.
//!
//! The wire shape mirrors the P1 standalone contract (`snapshot-protocol`
//! `StandaloneContainerDesired` & friends). Every struct is
//! `deny_unknown_fields`: a field the runner does not understand could be a
//! privilege request smuggled past an older plane (S1), so it is rejected,
//! never ignored. On top of serde shape, [`Assignment::validate`] re-checks
//! every bound the plane is supposed to have enforced — the runner is the last
//! line before the Docker API and must not trust the delivery channel alone.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

/// Hard cap on the assignment file read from disk.
pub const MAX_ASSIGNMENT_BYTES: u64 = 8 * 1024 * 1024;
pub const MAX_PORTS: usize = 16;
pub const MAX_REPLICAS: u32 = 8;
pub const MAX_ENV: usize = 256;
pub const MAX_VOLUMES: usize = 16;
pub const MAX_ARGS: usize = 256;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Assignment {
    pub revision: u64,
    pub envelope_digest: String,
    #[serde(default)]
    pub tenants: Vec<TenantAssignment>,
    #[serde(default)]
    pub container_deletions: Vec<ContainerDeletion>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TenantAssignment {
    pub tenant_id: String,
    #[serde(default)]
    pub networks: Vec<NetworkDesired>,
    #[serde(default)]
    pub standalone_containers: Vec<StandaloneContainerDesired>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum Egress {
    Internet,
    None,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NetworkDesired {
    pub network_id: String,
    pub egress: Egress,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StandaloneContainerDesired {
    pub container_id: String,
    pub name: String,
    pub network_id: String,
    pub deployment_id: String,
    pub image: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_credential_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env: Vec<EnvDesired>,
    pub ports: Vec<PortDesired>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<RouteDesired>,
    pub instance: InstanceDesired,
    pub replicas: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_check: Option<HealthCheckDesired>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub volumes: Vec<VolumeMountDesired>,
    pub restart_policy: RestartPolicy,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub readonly_rootfs: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EnvDesired {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_ref: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub as_file: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum PortProtocol {
    Http,
    Tcp,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PortDesired {
    pub name: String,
    pub container_port: u16,
    pub protocol: PortProtocol,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RouteDesired {
    pub hostname: String,
    pub port_name: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InstanceDesired {
    pub vcpu_micros: u32,
    pub memory_mib: u32,
    pub disk_mb: u32,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum HealthCheckKind {
    Http,
    Tcp,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HealthCheckDesired {
    pub kind: HealthCheckKind,
    pub port_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub interval_secs: u32,
    pub timeout_secs: u32,
    pub retries: u32,
    pub start_period_secs: u32,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VolumeMountDesired {
    pub volume_id: String,
    pub mount_path: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub read_only: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum RestartPolicy {
    Always,
    OnFailure,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ContainerDeletion {
    pub tenant_id: String,
    pub container_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume_id: Option<String>,
    pub revision: u64,
}

/// Identifier charset shared with the protocol: `[A-Za-z0-9_.:-]`, 1..=128.
pub fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
}

/// DNS label `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`.
pub fn valid_dns_label(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        && bytes[0] != b'-'
        && bytes[bytes.len() - 1] != b'-'
}

/// POSIX-ish env var name. Secrets-as-file reuse it as a file name, so it
/// must never contain `/` or `.` segments.
pub fn valid_env_name(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

fn valid_text(value: &str, max: usize) -> bool {
    value.len() <= max && !value.contains('\0')
}

/// Absolute, normalized, not `/`, not under kernel/secret mounts.
pub fn valid_mount_path(path: &str) -> bool {
    if !path.starts_with('/') || path == "/" || path.len() > 256 || path.ends_with('/') {
        return false;
    }
    if path
        .bytes()
        .any(|b| b.is_ascii_control() || b == b':' || b == b',' || b == b'\\')
    {
        return false;
    }
    for segment in path[1..].split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return false;
        }
    }
    for forbidden in ["/proc", "/sys", "/dev", "/run/secrets"] {
        if path == forbidden || path.starts_with(&format!("{forbidden}/")) {
            return false;
        }
    }
    true
}

impl InstanceDesired {
    pub fn valid(&self) -> bool {
        (62_500..=4_000_000).contains(&self.vcpu_micros)
            && (256..=12_288).contains(&self.memory_mib)
            && (2_000..=20_000).contains(&self.disk_mb)
    }
}

impl Assignment {
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() as u64 > MAX_ASSIGNMENT_BYTES {
            return Err("assignment exceeds size bound".into());
        }
        let assignment: Assignment = serde_json::from_slice(bytes)
            .map_err(|error| format!("assignment is not valid typed JSON: {error}"))?;
        assignment.validate()?;
        Ok(assignment)
    }

    /// Validate every contract bound. Any violation rejects the WHOLE file:
    /// the runner then keeps converging the previously accepted assignment
    /// (fail closed, same rule as cell-controller's desired handling).
    pub fn validate(&self) -> Result<(), String> {
        if self.envelope_digest.len() != 64
            || !self
                .envelope_digest
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err("envelopeDigest must be 64 lowercase hex".into());
        }
        let mut tenants = BTreeSet::new();
        // networkId → tenant: a network id appearing under two tenants would
        // map both onto the same `ofn-<hash>` bridge. Refuse rather than mix.
        let mut network_owner: BTreeMap<&str, &str> = BTreeMap::new();
        for tenant in &self.tenants {
            if !valid_identifier(&tenant.tenant_id) {
                return Err("tenantId invalid".into());
            }
            if !tenants.insert(tenant.tenant_id.as_str()) {
                return Err(format!("duplicate tenant {}", tenant.tenant_id));
            }
            let mut networks = BTreeSet::new();
            for network in &tenant.networks {
                if !valid_identifier(&network.network_id) {
                    return Err("networkId invalid".into());
                }
                if !networks.insert(network.network_id.as_str()) {
                    return Err(format!("duplicate network {}", network.network_id));
                }
                if let Some(owner) = network_owner.insert(&network.network_id, &tenant.tenant_id) {
                    return Err(format!(
                        "network {} claimed by tenants {owner} and {}",
                        network.network_id, tenant.tenant_id
                    ));
                }
            }
            let mut ids = BTreeSet::new();
            let mut names = BTreeSet::new();
            for container in &tenant.standalone_containers {
                container
                    .validate(&networks)
                    .map_err(|error| format!("container {}: {error}", container.container_id))?;
                if !ids.insert(container.container_id.as_str()) {
                    return Err(format!("duplicate containerId {}", container.container_id));
                }
                if !names.insert((container.network_id.as_str(), container.name.as_str())) {
                    return Err(format!(
                        "duplicate container name {} in network {}",
                        container.name, container.network_id
                    ));
                }
            }
        }
        for deletion in &self.container_deletions {
            if !valid_identifier(&deletion.tenant_id) || !valid_identifier(&deletion.container_id) {
                return Err("containerDeletions identifier invalid".into());
            }
            if deletion
                .volume_id
                .as_deref()
                .is_some_and(|volume| !valid_identifier(volume))
            {
                return Err("containerDeletions volumeId invalid".into());
            }
        }
        Ok(())
    }
}

impl StandaloneContainerDesired {
    pub fn validate(&self, networks: &BTreeSet<&str>) -> Result<(), String> {
        if !valid_identifier(&self.container_id) {
            return Err("containerId invalid".into());
        }
        if !valid_dns_label(&self.name) {
            return Err("name must be a DNS label".into());
        }
        if !networks.contains(self.network_id.as_str()) {
            return Err("networkId not declared in tenant networks".into());
        }
        if !valid_identifier(&self.deployment_id) {
            return Err("deploymentId invalid".into());
        }
        if !vrt_config::valid_digest_image_reference(&self.image) {
            return Err("image must be a digest-pinned reference".into());
        }
        if let Some(credential) = &self.image_credential_ref {
            if !valid_identifier(credential) {
                return Err("imageCredentialRef invalid".into());
            }
        }
        for list in [&self.command, &self.args].into_iter().flatten() {
            if list.len() > MAX_ARGS || list.iter().any(|arg| !valid_text(arg, 4096)) {
                return Err("command/args outside bounds".into());
            }
        }
        if self.env.len() > MAX_ENV {
            return Err("too many env entries".into());
        }
        let mut env_names = BTreeSet::new();
        for env in &self.env {
            if !valid_env_name(&env.name) {
                return Err(format!("env name {} invalid", env.name));
            }
            if !env_names.insert(env.name.as_str()) {
                return Err(format!("duplicate env {}", env.name));
            }
            match (&env.value, &env.secret_ref) {
                (Some(value), None) => {
                    if env.as_file {
                        return Err("asFile requires secretRef".into());
                    }
                    if !valid_text(value, 32 * 1024) {
                        return Err("env value outside bounds".into());
                    }
                }
                (None, Some(secret_ref)) => {
                    // Plane namespaces container secrets as
                    // `ctrsec:<containerId>:<NAME>`; a ref outside this
                    // container's namespace could read a worker secret.
                    let expected_prefix = format!("ctrsec:{}:", self.container_id);
                    if !secret_ref.starts_with(&expected_prefix) || secret_ref.len() > 512 {
                        return Err("secretRef outside this container's namespace".into());
                    }
                }
                _ => return Err("env needs exactly one of value|secretRef".into()),
            }
        }
        if self.ports.is_empty() || self.ports.len() > MAX_PORTS {
            return Err("ports must have 1..=16 entries".into());
        }
        let mut port_names = BTreeSet::new();
        let mut port_numbers = BTreeSet::new();
        for port in &self.ports {
            if !valid_dns_label(&port.name) {
                return Err("port name must be a DNS label".into());
            }
            if port.container_port == 0 {
                return Err("containerPort must be non-zero".into());
            }
            if !port_names.insert(port.name.as_str()) {
                return Err(format!("duplicate port name {}", port.name));
            }
            if !port_numbers.insert(port.container_port) {
                return Err("duplicate containerPort".into());
            }
        }
        for route in &self.routes {
            if !port_names.contains(route.port_name.as_str()) {
                return Err("route portName unknown".into());
            }
            if route.hostname.is_empty() || route.hostname.len() > 253 {
                return Err("route hostname invalid".into());
            }
        }
        if !self.instance.valid() {
            return Err("instance outside platform bounds".into());
        }
        if self.replicas == 0 || self.replicas > MAX_REPLICAS {
            return Err("replicas must be 1..=8".into());
        }
        if !self.volumes.is_empty() && self.replicas != 1 {
            return Err("containers with volumes must have exactly one replica".into());
        }
        if let Some(check) = &self.health_check {
            if !port_names.contains(check.port_name.as_str()) {
                return Err("healthCheck portName unknown".into());
            }
            match (check.kind, &check.path) {
                (HealthCheckKind::Http, Some(path)) => {
                    if !path.starts_with('/')
                        || path.len() > 1024
                        || path.bytes().any(|b| b <= 0x20 || b == 0x7f)
                    {
                        return Err("healthCheck path must start with / and be printable".into());
                    }
                }
                (HealthCheckKind::Http, None) => {}
                (HealthCheckKind::Tcp, Some(_)) => {
                    return Err("healthCheck path only valid for http".into());
                }
                (HealthCheckKind::Tcp, None) => {}
            }
            if !(1..=3600).contains(&check.interval_secs)
                || !(1..=600).contains(&check.timeout_secs)
                || !(1..=100).contains(&check.retries)
                || check.start_period_secs > 3600
            {
                return Err("healthCheck timings outside bounds".into());
            }
        }
        if self.volumes.len() > MAX_VOLUMES {
            return Err("too many volumes".into());
        }
        let mut volume_ids = BTreeSet::new();
        let mut mount_paths = BTreeSet::new();
        for volume in &self.volumes {
            if !valid_identifier(&volume.volume_id) {
                return Err("volumeId invalid".into());
            }
            if !valid_mount_path(&volume.mount_path) {
                return Err(format!("mountPath {} not allowed", volume.mount_path));
            }
            if !volume_ids.insert(volume.volume_id.as_str())
                || !mount_paths.insert(volume.mount_path.as_str())
            {
                return Err("duplicate volume or mountPath".into());
            }
        }
        if self.readonly_rootfs && mount_paths.contains("/tmp") {
            return Err("/tmp is reserved for the read-only rootfs tmpfs".into());
        }
        Ok(())
    }

    pub fn port(&self, name: &str) -> Option<&PortDesired> {
        self.ports.iter().find(|port| port.name == name)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn digest_image() -> String {
        format!("ghcr.io/acme/api@sha256:{}", "a".repeat(64))
    }

    pub fn container(id: &str, deployment: &str) -> StandaloneContainerDesired {
        StandaloneContainerDesired {
            container_id: id.into(),
            name: "api".into(),
            network_id: "env_1".into(),
            deployment_id: deployment.into(),
            image: digest_image(),
            image_credential_ref: None,
            command: None,
            args: None,
            env: vec![],
            ports: vec![PortDesired {
                name: "http".into(),
                container_port: 8080,
                protocol: PortProtocol::Http,
            }],
            routes: vec![],
            instance: InstanceDesired {
                vcpu_micros: 1_000_000,
                memory_mib: 512,
                disk_mb: 4000,
            },
            replicas: 1,
            health_check: None,
            volumes: vec![],
            restart_policy: RestartPolicy::Always,
            readonly_rootfs: false,
        }
    }

    pub fn assignment(containers: Vec<StandaloneContainerDesired>) -> Assignment {
        Assignment {
            revision: 1,
            envelope_digest: "b".repeat(64),
            tenants: vec![TenantAssignment {
                tenant_id: "t1".into(),
                networks: vec![NetworkDesired {
                    network_id: "env_1".into(),
                    egress: Egress::Internet,
                }],
                standalone_containers: containers,
            }],
            container_deletions: vec![],
        }
    }

    #[test]
    fn parses_contract_example() {
        let json = format!(
            r#"{{"revision":42,"envelopeDigest":"{}","tenants":[{{"tenantId":"t1",
            "networks":[{{"networkId":"env_ab12","egress":"internet"}}],
            "standaloneContainers":[{{"containerId":"ctr_x1","name":"api","networkId":"env_ab12",
            "deploymentId":"dep_9","image":"{}",
            "env":[{{"name":"K","value":"v"}},{{"name":"DB_URL","secretRef":"ctrsec:ctr_x1:DB_URL","asFile":true}}],
            "ports":[{{"name":"http","containerPort":8080,"protocol":"http"}}],
            "routes":[{{"hostname":"api.example.com","portName":"http"}}],
            "instance":{{"vcpuMicros":1000000,"memoryMib":1024,"diskMb":4000}},
            "replicas":1,
            "healthCheck":{{"kind":"http","portName":"http","path":"/healthz","intervalSecs":10,"timeoutSecs":5,"retries":3,"startPeriodSecs":10}},
            "volumes":[{{"volumeId":"vol_1","mountPath":"/data"}}],
            "restartPolicy":"always","readonlyRootfs":true}}]}}],
            "containerDeletions":[{{"tenantId":"t1","containerId":"ctr_old","revision":41}}]}}"#,
            "c".repeat(64),
            digest_image()
        );
        let assignment = Assignment::parse(json.as_bytes()).unwrap();
        assert_eq!(assignment.tenants[0].standalone_containers[0].env.len(), 2);
        assert_eq!(assignment.container_deletions.len(), 1);
    }

    #[test]
    fn rejects_privilege_fields_instead_of_ignoring_them() {
        let mut value = serde_json::to_value(assignment(vec![container("c1", "d1")])).unwrap();
        for (field, payload) in [
            ("privileged", serde_json::json!(true)),
            ("capAdd", serde_json::json!(["SYS_ADMIN"])),
            ("hostPorts", serde_json::json!([80])),
            ("pidMode", serde_json::json!("host")),
            ("runtime", serde_json::json!("runc")),
            ("binds", serde_json::json!(["/:/host"])),
        ] {
            let mut copy = value.clone();
            copy["tenants"][0]["standaloneContainers"][0][field] = payload;
            let bytes = serde_json::to_vec(&copy).unwrap();
            assert!(
                Assignment::parse(&bytes).is_err(),
                "{field} must be rejected"
            );
        }
        value["tenants"][0]["standaloneContainers"][0]["volumes"] =
            serde_json::json!([{"volumeId":"v","mountPath":"/data","hostPath":"/etc"}]);
        assert!(Assignment::parse(&serde_json::to_vec(&value).unwrap()).is_err());
    }

    type Mutation = Box<dyn Fn(&mut StandaloneContainerDesired)>;

    #[test]
    fn rejects_contract_bound_violations() {
        let cases: Vec<(&str, Mutation)> = vec![
            ("tag image", Box::new(|c| c.image = "nginx:latest".into())),
            ("replicas", Box::new(|c| c.replicas = 9)),
            (
                "volume replicas",
                Box::new(|c| {
                    c.replicas = 2;
                    c.volumes.push(VolumeMountDesired {
                        volume_id: "v".into(),
                        mount_path: "/data".into(),
                        read_only: false,
                    });
                }),
            ),
            (
                "proc mount",
                Box::new(|c| {
                    c.volumes.push(VolumeMountDesired {
                        volume_id: "v".into(),
                        mount_path: "/proc/x".into(),
                        read_only: false,
                    })
                }),
            ),
            (
                "secret mount",
                Box::new(|c| {
                    c.volumes.push(VolumeMountDesired {
                        volume_id: "v".into(),
                        mount_path: "/run/secrets".into(),
                        read_only: false,
                    })
                }),
            ),
            (
                "foreign secret",
                Box::new(|c| {
                    c.env.push(EnvDesired {
                        name: "X".into(),
                        value: None,
                        secret_ref: Some("vrtsec:w:s".into()),
                        as_file: false,
                    })
                }),
            ),
            (
                "asFile value",
                Box::new(|c| {
                    c.env.push(EnvDesired {
                        name: "X".into(),
                        value: Some("v".into()),
                        secret_ref: None,
                        as_file: true,
                    })
                }),
            ),
            ("no ports", Box::new(|c| c.ports.clear())),
            ("instance", Box::new(|c| c.instance.memory_mib = 64 * 1024)),
        ];
        for (label, mutate) in cases {
            let mut c = container("c1", "d1");
            mutate(&mut c);
            assert!(assignment(vec![c]).validate().is_err(), "{label}");
        }
    }

    #[test]
    fn rejects_network_shared_across_tenants() {
        let mut a = assignment(vec![]);
        let mut other = a.tenants[0].clone();
        other.tenant_id = "t2".into();
        a.tenants.push(other);
        assert!(a.validate().is_err());
    }

    #[test]
    fn mount_path_rules() {
        assert!(valid_mount_path("/data"));
        assert!(valid_mount_path("/var/lib/postgresql/data"));
        for bad in [
            "/",
            "data",
            "/data/",
            "/a/../b",
            "/dev",
            "/sys/fs",
            "/a:b",
            "/run/secrets/x",
        ] {
            assert!(!valid_mount_path(bad), "{bad}");
        }
    }
}
