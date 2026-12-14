//! Standalone containers — cell-controller → runner delivery.
//!
//! After a `compute.desired` envelope verifies, the controller projects
//! the tenant-scoped standalone content (`networks`,
//! `standaloneContainers`) plus the top-level `containerDeletions`
//! tombstones into ONE document and hands it to the co-located
//! `of-container-runner` as `<dir>/assignment.json` (tmp+fsync+rename,
//! 0600). The runner never sees the signed envelope: the controller is the
//! verification boundary, and the projection only narrows already-signed
//! authority.
//!
//! Runner contract: a tenant ABSENT from the file means "stop its
//! containers, retain volumes"; volumes are purged only by an explicit
//! `containerDeletions` entry carrying `volumeId`.

use serde::{Deserialize, Serialize};
use snapshot_protocol::compute_desired::{
    ComputeDesired, ContainerDeletionDesired, NetworkDesired, StandaloneContainerDesired,
};
use std::path::PathBuf;

/// `[standalone]` section of the cell-controller TOML.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StandaloneConfig {
    /// Runner delivery dir (`assignment.json` is written here).
    pub dir: PathBuf,
    /// `[standalone.public_tcp]`: set only where `of-tcp-ingress` runs.
    #[serde(default)]
    pub public_tcp: Option<PublicTcpConfig>,
    /// Opt-in: execute `CONTAINER_VOLUME_BACKUP` ops through the runner
    /// (`<dir>/volume-backups/`). Only set where the runner generation
    /// ships volume backups; claims the `containerVolumeBackup` capability.
    #[serde(default)]
    pub volume_backup: bool,
    /// Opt-in: execute staged `CONTAINER_VOLUME_RESTORE` prepare/apply ops
    /// through the runner (`<dir>/volume-restores/`). Only set where the
    /// runner generation ships restores; the capability is advertised after
    /// the runner marker appears.
    #[serde(default)]
    pub volume_restore: bool,
    /// Opt-in: execute mediated read-only `CONTAINER_EXEC` ops through the
    /// runner (`<dir>/container-exec/`). Only set where the runner generation
    /// ships mediated exec; claims the `containerExec` capability.
    #[serde(default)]
    pub exec: bool,
}

/// Largest host port pool a cell may declare (one listener per port).
pub const MAX_PUBLIC_TCP_POOL: u32 = 8192;

/// `[standalone.public_tcp]`: what clients connect to and which host ports
/// the control plane may hand out.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PublicTcpConfig {
    /// Public IP or DNS-only host name.
    pub address: String,
    pub port_min: u16,
    pub port_max: u16,
}

impl PublicTcpConfig {
    pub fn validate(&self) -> Result<(), String> {
        let address = self.address.trim();
        let host_ok = address.parse::<std::net::IpAddr>().is_ok()
            || (!address.is_empty()
                && address.len() <= 253
                && address.split('.').all(|l| {
                    !l.is_empty()
                        && l.len() <= 63
                        && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                }));
        if !host_ok || address != self.address {
            return Err("[standalone.public_tcp] address must be an IP or host name".into());
        }
        if self.port_min < 1024 || self.port_min > self.port_max {
            return Err("[standalone.public_tcp] needs 1024 <= port_min <= port_max".into());
        }
        if u32::from(self.port_max - self.port_min) + 1 > MAX_PUBLIC_TCP_POOL {
            return Err(format!(
                "[standalone.public_tcp] pool larger than {MAX_PUBLIC_TCP_POOL} ports"
            ));
        }
        Ok(())
    }
}

/// File name inside [`StandaloneConfig::dir`].
pub const ASSIGNMENT_FILE: &str = "assignment.json";

/// The runner's input document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StandaloneAssignment {
    /// Verified snapshot revision this projection came from.
    pub revision: u64,
    /// `sha256` hex of the raw signed envelope bytes (same value the pods'
    /// `PodAssignment.envelopeDigest` carries).
    pub envelope_digest: String,
    /// Tenants with at least one network or container, in snapshot order.
    pub tenants: Vec<StandaloneTenant>,
    /// Container-scoped tombstones (`ComputeDesired.containerDeletions`).
    pub container_deletions: Vec<ContainerDeletionDesired>,
}

/// One tenant's standalone slice.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StandaloneTenant {
    pub tenant_id: String,
    pub networks: Vec<NetworkDesired>,
    pub standalone_containers: Vec<StandaloneContainerDesired>,
}

/// Project a verified snapshot to the runner document.
pub fn project(
    desired: &ComputeDesired,
    envelope_digest: impl Into<String>,
) -> StandaloneAssignment {
    StandaloneAssignment {
        revision: desired.revision,
        envelope_digest: envelope_digest.into(),
        tenants: desired
            .tenants
            .iter()
            .filter(|t| !t.networks.is_empty() || !t.standalone_containers.is_empty())
            .map(|t| StandaloneTenant {
                tenant_id: t.tenant_id.clone(),
                networks: t.networks.clone(),
                standalone_containers: t.standalone_containers.clone(),
            })
            .collect(),
        container_deletions: desired.container_deletions.clone(),
    }
}

/// Whether a snapshot carries anything only a standalone runner can
/// execute. `networkId` on workers / `containerService` bindings are not
/// listed separately: validation already ties both to a declared network.
pub fn has_standalone_content(desired: &ComputeDesired) -> bool {
    !desired.container_deletions.is_empty()
        || desired
            .tenants
            .iter()
            .any(|t| !t.networks.is_empty() || !t.standalone_containers.is_empty())
}

/// Delivery failure (typed; the controller maps it to a PARTIAL reason).
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum StandaloneError {
    #[error("standalone assignment write failed")]
    Write,
}

/// Delivery boundary — file in production, memory in tests.
pub trait StandaloneSink: Send + Sync {
    fn deliver(&self, assignment: &StandaloneAssignment) -> Result<(), StandaloneError>;
}

/// Production sink: `<dir>/assignment.json`, atomic, 0600.
#[derive(Clone, Debug)]
pub struct FileStandaloneSink {
    dir: PathBuf,
}

impl FileStandaloneSink {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    pub fn path(&self) -> PathBuf {
        self.dir.join(ASSIGNMENT_FILE)
    }
}

impl StandaloneSink for FileStandaloneSink {
    fn deliver(&self, assignment: &StandaloneAssignment) -> Result<(), StandaloneError> {
        let bytes = serde_json::to_vec(assignment).map_err(|_| StandaloneError::Write)?;
        of_securefs::atomic_write(&self.path(), &bytes, 0o600).map_err(|e| {
            tracing::warn!(error = %e, dir = %self.dir.display(), "standalone assignment write failed");
            StandaloneError::Write
        })
    }
}

/// In-memory sink (tests): records every delivery; can be told to fail.
#[derive(Debug, Default)]
pub struct MemoryStandaloneSink {
    delivered: std::sync::Mutex<Vec<StandaloneAssignment>>,
    fail_next: std::sync::Mutex<usize>,
}

impl MemoryStandaloneSink {
    /// Every assignment delivered so far, oldest first.
    pub fn delivered(&self) -> Vec<StandaloneAssignment> {
        self.delivered
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Fail the next `n` deliveries.
    pub fn fail_next(&self, n: usize) {
        *self.fail_next.lock().unwrap_or_else(|e| e.into_inner()) = n;
    }
}

impl StandaloneSink for MemoryStandaloneSink {
    fn deliver(&self, assignment: &StandaloneAssignment) -> Result<(), StandaloneError> {
        {
            let mut fail = self.fail_next.lock().unwrap_or_else(|e| e.into_inner());
            if *fail > 0 {
                *fail -= 1;
                return Err(StandaloneError::Write);
            }
        }
        self.delivered
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(assignment.clone());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn desired() -> ComputeDesired {
        serde_json::from_value(json!({
            "schemaVersion": 1,
            "cellId": "cell-1",
            "revision": 7,
            "tenants": [
                {"tenantId": "t-workers-only", "workers": []},
                {
                    "tenantId": "t1",
                    "workers": [],
                    "networks": [{"networkId": "env_a", "egress": "internet"}],
                    "standaloneContainers": [{
                        "containerId": "ctr_1",
                        "name": "api",
                        "networkId": "env_a",
                        "deploymentId": "dep_1",
                        "image": format!("ghcr.io/a/b@sha256:{}", "a".repeat(64)),
                        "env": [],
                        "ports": [{"name": "http", "containerPort": 8080, "protocol": "http"}],
                        "routes": [],
                        "instance": {"vcpuMicros": 1000000, "memoryMib": 1024, "diskMb": 4000},
                        "replicas": 1,
                        "volumes": [],
                        "restartPolicy": "always"
                    }]
                }
            ],
            "containerDeletions": [
                {"tenantId": "t2", "containerId": "ctr_9", "volumeId": "vol_1", "revision": 6}
            ]
        }))
        .unwrap()
    }

    #[test]
    fn projection_keeps_only_standalone_tenants_and_tombstones() {
        let d = desired();
        assert!(has_standalone_content(&d));
        let a = project(&d, "e".repeat(64));
        assert_eq!(a.revision, 7);
        assert_eq!(a.tenants.len(), 1);
        assert_eq!(a.tenants[0].tenant_id, "t1");
        assert_eq!(a.tenants[0].standalone_containers[0].container_id, "ctr_1");
        assert_eq!(a.container_deletions.len(), 1);
        let wire = serde_json::to_value(&a).unwrap();
        assert_eq!(wire["envelopeDigest"], json!("e".repeat(64)));
        assert_eq!(wire["containerDeletions"][0]["volumeId"], json!("vol_1"));
        assert_eq!(
            wire["tenants"][0]["standaloneContainers"][0]["name"],
            json!("api")
        );
        // Round-trips under deny_unknown_fields (the runner parses it).
        let back: StandaloneAssignment = serde_json::from_value(wire).unwrap();
        assert_eq!(back, a);
    }

    #[test]
    fn worker_only_snapshot_has_no_standalone_content() {
        let mut d = desired();
        d.tenants.retain(|t| t.tenant_id == "t-workers-only");
        d.container_deletions.clear();
        assert!(!has_standalone_content(&d));
        let a = project(&d, "e".repeat(64));
        assert!(a.tenants.is_empty());
        // Still a full document: the runner reads "no tenants" as stop-all.
        let wire = serde_json::to_value(&a).unwrap();
        assert_eq!(wire["tenants"], json!([]));
        assert_eq!(wire["containerDeletions"], json!([]));
    }

    #[test]
    fn file_sink_writes_0600_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let sink = FileStandaloneSink::new(dir.path().to_path_buf());
        let a = project(&desired(), "e".repeat(64));
        sink.deliver(&a).unwrap();
        let raw = std::fs::read(sink.path()).unwrap();
        let back: StandaloneAssignment = serde_json::from_slice(&raw).unwrap();
        assert_eq!(back, a);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(sink.path()).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // Overwrite with a newer projection.
        let mut d = desired();
        d.revision = 8;
        sink.deliver(&project(&d, "f".repeat(64))).unwrap();
        let back: StandaloneAssignment =
            serde_json::from_slice(&std::fs::read(sink.path()).unwrap()).unwrap();
        assert_eq!(back.revision, 8);
    }

    #[test]
    fn missing_dir_is_a_typed_error() {
        let dir = tempfile::tempdir().unwrap();
        let sink = FileStandaloneSink::new(dir.path().join("absent"));
        assert_eq!(
            sink.deliver(&project(&desired(), "e".repeat(64))),
            Err(StandaloneError::Write)
        );
    }

    #[test]
    fn config_section_is_strict() {
        let ok: StandaloneConfig = toml::from_str("dir = \"/run/openflare/standalone\"").unwrap();
        assert_eq!(ok.dir, PathBuf::from("/run/openflare/standalone"));
        assert!(toml::from_str::<StandaloneConfig>("dir = \"/x\"\nextra = 1").is_err());
    }

    #[test]
    fn public_tcp_config_parses_and_validates() {
        let config: StandaloneConfig = toml::from_str(
            "dir = \"/var/lib/s\"\n[public_tcp]\naddress = \"203.0.113.10\"\nport_min = 20000\nport_max = 20999\n",
        )
        .unwrap();
        let public_tcp = config.public_tcp.unwrap();
        assert!(public_tcp.validate().is_ok());
        let bad = |address: &str, min: u16, max: u16| {
            PublicTcpConfig {
                address: address.into(),
                port_min: min,
                port_max: max,
            }
            .validate()
            .is_err()
        };
        assert!(!bad("db.example.com", 20000, 20000));
        assert!(bad("", 20000, 20999));
        assert!(bad("a b", 20000, 20999));
        assert!(bad("203.0.113.10", 80, 20999));
        assert!(bad("203.0.113.10", 21000, 20999));
        assert!(bad("203.0.113.10", 20000, 40000));
        let plain: StandaloneConfig = toml::from_str("dir = \"/var/lib/s\"\n").unwrap();
        assert!(plain.public_tcp.is_none());
    }
}
