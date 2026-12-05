//! Standalone containers — cell-controller → runner delivery.
//!
//! After a `compute.desired` envelope verifies, the controller projects
//! the tenant-scoped standalone content (`networks`,
//! `standaloneContainers`) plus the top-level `containerDeletions`
//! tombstones into ONE document and hands it to the co-located
//! `vrt-container-runner` as `<dir>/assignment.json` (tmp+fsync+rename,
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
        vrt_securefs::atomic_write(&self.path(), &bytes, 0o600).map_err(|e| {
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
}
