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

pub use snapshot_protocol::compute_desired::{
    ContainerDeletionDesired as ContainerDeletion, ContainerEnvDesired as EnvDesired,
    ContainerHealthCheckDesired as HealthCheckDesired, ContainerInstanceDesired as InstanceDesired,
    ContainerPortDesired as PortDesired, ContainerPortProtocol as PortProtocol,
    ContainerPublicTcpDesired as PublicTcpDesired, ContainerRestartPolicy as RestartPolicy,
    ContainerRouteDesired as RouteDesired, ContainerVolumeDesired as VolumeMountDesired,
    EgressMode as Egress, HealthCheckKind, NetworkDesired, StandaloneContainerDesired,
};

/// `<standalone.dir>/assignment.json` — byte-for-byte the serde shape of
/// `cell_controller::standalone::StandaloneAssignment` (mirrored here so the
/// runner does not link the controller). A tenant absent from `tenants`
/// means "stop its containers, keep its volumes"; an empty `tenants` list
/// means stop everything. Only a `containerDeletions` entry with `volumeId`
/// purges a volume.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StandaloneAssignment {
    pub revision: u64,
    pub envelope_digest: String,
    pub tenants: Vec<StandaloneTenant>,
    pub container_deletions: Vec<ContainerDeletion>,
}

/// One tenant's standalone slice (mirror of
/// `cell_controller::standalone::StandaloneTenant`).
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StandaloneTenant {
    pub tenant_id: String,
    pub networks: Vec<NetworkDesired>,
    pub standalone_containers: Vec<StandaloneContainerDesired>,
}

pub type Assignment = StandaloneAssignment;
pub type TenantAssignment = StandaloneTenant;

/// Identifier charset shared with the protocol: `[A-Za-z0-9_.:-]`, 1..=128.
/// `.` and `..` pass the charset rule but are path components, not
/// identifiers; joined into a socket or volume path they escape the
/// directory they name.
pub fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value != "."
        && value != ".."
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
    if path == "/run" {
        return false;
    }
    for forbidden in [
        "/proc",
        "/sys",
        "/dev",
        "/run/secrets",
        super::exec_helper::MOUNT_TARGET,
    ] {
        if path == forbidden || path.starts_with(&format!("{forbidden}/")) {
            return false;
        }
    }
    true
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
                validate_container(container, &networks)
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

/// Runner-side re-check of one container (fail closed even if the plane
/// or controller let something through).
pub fn validate_container(
    c: &StandaloneContainerDesired,
    networks: &BTreeSet<&str>,
) -> Result<(), String> {
    if !valid_identifier(&c.container_id) {
        return Err("containerId invalid".into());
    }
    if !valid_dns_label(&c.name) {
        return Err("name must be a DNS label".into());
    }
    if !networks.contains(c.network_id.as_str()) {
        return Err("networkId not declared in tenant networks".into());
    }
    if !valid_identifier(&c.deployment_id) {
        return Err("deploymentId invalid".into());
    }
    if !of_config::valid_digest_image_reference(&c.image) {
        return Err("image must be a digest-pinned reference".into());
    }
    if let Some(credential) = &c.image_credential_ref {
        if !valid_identifier(credential) {
            return Err("imageCredentialRef invalid".into());
        }
    }
    for list in [&c.command, &c.args].into_iter().flatten() {
        if list.len() > MAX_ARGS || list.iter().any(|arg| !valid_text(arg, 4096)) {
            return Err("command/args outside bounds".into());
        }
    }
    if c.env.len() > MAX_ENV {
        return Err("too many env entries".into());
    }
    let mut env_names = BTreeSet::new();
    for env in &c.env {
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
                let expected_prefix = format!("ctrsec:{}:", c.container_id);
                if !secret_ref.starts_with(&expected_prefix) || secret_ref.len() > 512 {
                    return Err("secretRef outside this container's namespace".into());
                }
            }
            _ => return Err("env needs exactly one of value|secretRef".into()),
        }
    }
    if c.ports.is_empty() || c.ports.len() > MAX_PORTS {
        return Err("ports must have 1..=16 entries".into());
    }
    let mut port_names = BTreeSet::new();
    let mut port_numbers = BTreeSet::new();
    for port in &c.ports {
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
    for route in &c.routes {
        if !c
            .ports
            .iter()
            .any(|p| p.name == route.port_name && p.protocol == PortProtocol::Http)
        {
            return Err("route portName must name an http port".into());
        }
        if route.hostname.is_empty() || route.hostname.len() > 253 {
            return Err("route hostname invalid".into());
        }
    }
    // Public TCP: structural part only. Entry-level problems are skipped
    // and reported by `public_tcp_plan`, never a whole-assignment reject.
    if c.public_tcp.len() > MAX_PORTS {
        return Err("too many publicTcp entries".into());
    }
    if c.public_tcp
        .iter()
        .any(|e| !port_names.contains(e.port_name.as_str()))
    {
        return Err("publicTcp portName unknown".into());
    }
    if !c.instance.valid() {
        return Err("instance outside platform bounds".into());
    }
    if c.replicas == 0 || c.replicas > MAX_REPLICAS {
        return Err("replicas must be 1..=8".into());
    }
    if !c.volumes.is_empty() && c.replicas != 1 {
        return Err("containers with volumes must have exactly one replica".into());
    }
    if let Some(check) = &c.health_check {
        if !port_names.contains(check.port_name.as_str()) {
            return Err("healthCheck portName unknown".into());
        }
        if check.kind == HealthCheckKind::Http
            && c.ports
                .iter()
                .any(|p| p.name == check.port_name && p.protocol != PortProtocol::Http)
        {
            return Err("http healthCheck must probe an http port".into());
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
        // Same bounds as snapshot-protocol's validator.
        if !(1..=300).contains(&check.interval_secs)
            || !(1..=60).contains(&check.timeout_secs)
            || check.timeout_secs > check.interval_secs
            || !(1..=10).contains(&check.retries)
            || check.start_period_secs > 600
        {
            return Err("healthCheck timings outside bounds".into());
        }
    }
    if c.volumes.len() > MAX_VOLUMES {
        return Err("too many volumes".into());
    }
    let mut volume_ids = BTreeSet::new();
    let mut mount_paths = BTreeSet::new();
    for volume in &c.volumes {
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
    if c.readonly_rootfs && mount_paths.contains("/tmp") {
        return Err("/tmp is reserved for the read-only rootfs tmpfs".into());
    }
    Ok(())
}

/// One accepted public TCP exposure (`public-tcp.json` entry).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicTcpEntry {
    pub host_port: u16,
    pub tenant_id: String,
    pub container_id: String,
    pub port_name: String,
    pub allow_cidrs: Vec<String>,
}

/// One skipped exposure and why (reported in container status).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicTcpRejection {
    pub tenant_id: String,
    pub container_id: String,
    pub port_name: String,
    pub host_port: u16,
    pub reason: String,
}

/// Split every `publicTcp` entry of a validated assignment into accepted
/// and skipped ones. Entry errors (see `PublicTcpDesired::entry_error`),
/// a second exposure of the same port and a host port already claimed
/// earlier in the assignment are skipped individually: one bad exposure
/// never blocks the rest of the cell. Iteration order is the assignment
/// order, so the first claimant of a host port keeps it deterministically.
pub fn public_tcp_plan(assignment: &Assignment) -> (Vec<PublicTcpEntry>, Vec<PublicTcpRejection>) {
    let mut accepted = Vec::new();
    let mut rejected = Vec::new();
    let mut host_ports = BTreeSet::new();
    for tenant in &assignment.tenants {
        for c in &tenant.standalone_containers {
            // A stopped container keeps its exposures configured but
            // renders no active listeners while it is stopped.
            if c.stopped {
                continue;
            }
            let mut exposed = BTreeSet::new();
            for e in &c.public_tcp {
                let reason = if let Some(reason) = e.entry_error(&c.ports) {
                    Some(reason)
                } else if !exposed.insert(e.port_name.as_str()) {
                    Some("port exposed twice")
                } else if !host_ports.insert(e.host_port) {
                    Some("hostPort already claimed in this assignment")
                } else {
                    None
                };
                match reason {
                    Some(reason) => rejected.push(PublicTcpRejection {
                        tenant_id: tenant.tenant_id.clone(),
                        container_id: c.container_id.clone(),
                        port_name: e.port_name.clone(),
                        host_port: e.host_port,
                        reason: reason.into(),
                    }),
                    None => accepted.push(PublicTcpEntry {
                        host_port: e.host_port,
                        tenant_id: tenant.tenant_id.clone(),
                        container_id: c.container_id.clone(),
                        port_name: e.port_name.clone(),
                        allow_cidrs: e.allow_cidrs.clone(),
                    }),
                }
            }
        }
    }
    (accepted, rejected)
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
            public_tcp: vec![],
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
            stopped: false,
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
    fn dot_path_components_are_not_identifiers() {
        for bad in [".", ".."] {
            assert!(!valid_identifier(bad), "{bad}");

            let mut tenant = assignment(vec![container("c1", "d1")]);
            tenant.tenants[0].tenant_id = bad.into();
            assert!(
                tenant.validate().is_err(),
                "tenantId {bad} must reject the assignment"
            );

            let mut container_assignment = assignment(vec![container("c1", "d1")]);
            container_assignment.tenants[0].standalone_containers[0].container_id = bad.into();
            assert!(
                container_assignment.validate().is_err(),
                "containerId {bad} must reject the assignment"
            );
        }
        assert!(valid_identifier("team.v1"));
        assert!(valid_identifier("ctr:v1"));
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
                        secret_ref: Some("ofsec:w:s".into()),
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

    fn tcp_container(id: &str, host_port: u16, cidrs: &[&str]) -> StandaloneContainerDesired {
        let mut c = container(id, "d1");
        c.name = id.replace('_', "-");
        c.ports = vec![PortDesired {
            name: "pg".into(),
            container_port: 5432,
            protocol: PortProtocol::Tcp,
        }];
        c.public_tcp = vec![PublicTcpDesired {
            port_name: "pg".into(),
            host_port,
            allow_cidrs: cidrs.iter().map(|s| s.to_string()).collect(),
        }];
        c
    }

    #[test]
    fn tcp_ports_cannot_be_routed_or_http_probed() {
        let mut routed = tcp_container("c1", 20000, &["0.0.0.0/0"]);
        routed.routes.push(RouteDesired {
            hostname: "db.example.com".into(),
            port_name: "pg".into(),
        });
        assert!(assignment(vec![routed]).validate().is_err());
        let mut probed = tcp_container("c1", 20000, &["0.0.0.0/0"]);
        probed.health_check = Some(HealthCheckDesired {
            kind: HealthCheckKind::Http,
            port_name: "pg".into(),
            path: Some("/".into()),
            interval_secs: 10,
            timeout_secs: 5,
            retries: 3,
            start_period_secs: 0,
        });
        assert!(assignment(vec![probed]).validate().is_err());
        let mut unknown = tcp_container("c1", 20000, &["0.0.0.0/0"]);
        unknown.public_tcp[0].port_name = "nope".into();
        assert!(assignment(vec![unknown]).validate().is_err());
    }

    #[test]
    fn public_tcp_entries_are_skipped_individually() {
        let good = tcp_container("c_a", 20000, &["198.51.100.7/32", "2001:db8::/32"]);
        let dup_host = tcp_container("c_b", 20000, &["0.0.0.0/0"]);
        let bad_cidr = tcp_container("c_c", 20001, &["198.51.100.7/24"]);
        let low_port = tcp_container("c_d", 80, &["0.0.0.0/0"]);
        let empty = tcp_container("c_e", 20002, &[]);
        let mut http = container("c_f", "d1");
        http.name = "c-f".into();
        http.public_tcp = vec![PublicTcpDesired {
            port_name: "http".into(),
            host_port: 20003,
            allow_cidrs: vec!["0.0.0.0/0".into()],
        }];
        let a = assignment(vec![good, dup_host, bad_cidr, low_port, empty, http]);
        a.validate().unwrap();
        let (accepted, rejected) = public_tcp_plan(&a);
        assert_eq!(accepted.len(), 1);
        assert_eq!(accepted[0].container_id, "c_a");
        assert_eq!(accepted[0].host_port, 20000);
        let mut reasons: Vec<(&str, &str)> = rejected
            .iter()
            .map(|r| (r.container_id.as_str(), r.reason.as_str()))
            .collect();
        reasons.sort();
        assert_eq!(
            reasons,
            [
                ("c_b", "hostPort already claimed in this assignment"),
                ("c_c", "allowCidrs entry is not a CIDR"),
                ("c_d", "hostPort below 1024"),
                ("c_e", "allowCidrs must have 1..=32 entries"),
                ("c_f", "port is not tcp"),
            ]
        );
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
    fn controller_shape_round_trips_and_zero_tenants_is_valid() {
        // Exact key set the controller's `StandaloneAssignment` serializes.
        let json = format!(
            r#"{{"revision":7,"envelopeDigest":"{}","tenants":[],"containerDeletions":[]}}"#,
            "d".repeat(64)
        );
        let parsed = Assignment::parse(json.as_bytes()).unwrap();
        assert!(parsed.tenants.is_empty());
        let value = serde_json::to_value(assignment(vec![container("c1", "d1")])).unwrap();
        let mut keys: Vec<&String> = value.as_object().unwrap().keys().collect();
        keys.sort();
        assert_eq!(
            keys,
            [
                "containerDeletions",
                "envelopeDigest",
                "revision",
                "tenants"
            ]
        );
        assert!(Assignment::parse(br#"{"revision":1}"#).is_err());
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
            "/run",
            "/run/secrets/x",
            "/run/openflare-exec",
            "/run/openflare-exec/injected",
        ] {
            assert!(!valid_mount_path(bad), "{bad}");
        }
    }
}
