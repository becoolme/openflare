//! `<standalone.dir>/status.json` (contract "Cell-side file contract").
//! Written atomically (0600) and only when its content changes.

use std::path::{Path, PathBuf};

use serde::Serialize;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusFile {
    /// Revision of the assignment being converged (0 before the first
    /// accepted assignment).
    pub revision: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assignment_error: Option<String>,
    /// Present while host-level runtime/quota migrations are rolling or
    /// halted. Absent during ordinary user deploys and idle operation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_rollout: Option<HostRolloutStatus>,
    pub containers: Vec<ContainerStatus>,
}

/// Operator-facing host rollout state. `halted` means no further host-setting
/// migrations are started; already admitted migrations may still be retried.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostRolloutStatus {
    pub state: &'static str,
    pub runtime: String,
    pub enforce_disk_quota: bool,
    pub in_flight: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failing_tenant_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failing_container_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ContainerStatus {
    pub tenant_id: String,
    pub container_id: String,
    pub deployment_id: String,
    pub desired_replicas: u32,
    pub ready_replicas: u32,
    /// True when the desired spec carries `stopped: true`. This is intent
    /// only and is not evidence that the writer stopped.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub desired_stopped: bool,
    /// True only when every tracked instance is confirmed stopped or gone.
    /// This is the runner's no-writer evidence for a stopped desired state.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub verified_stopped: bool,
    /// Legacy alias of `verifiedStopped`. Early consumers read this field as
    /// runner-confirmed stopped evidence, so it must never mean merely
    /// desired-stopped.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stopped: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub instances: Vec<InstanceStatus>,
    /// One entry per `publicTcp` exposure of this container.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub public_tcp: Vec<PublicTcpExposureStatus>,
}

/// State of one public TCP exposure: `listening`, `pending` (ingress has
/// not reported yet), `bind_failed`, `skipped` (entry rejected by the
/// runner) or `unavailable` (public TCP not enabled on this cell).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicTcpExposureStatus {
    pub port_name: String,
    pub host_port: u16,
    pub state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstanceStatus {
    pub id: String,
    pub deployment_id: String,
    pub state: &'static str,
    pub restarts: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_exit: Option<i64>,
}

pub struct StatusWriter {
    path: PathBuf,
    last: Option<StatusFile>,
}

impl StatusWriter {
    pub fn new(path: &Path) -> Self {
        Self {
            path: path.to_path_buf(),
            last: None,
        }
    }

    pub fn write(&mut self, status: StatusFile) -> Result<bool, String> {
        if self.last.as_ref() == Some(&status) {
            return Ok(false);
        }
        let bytes = serde_json::to_vec_pretty(&status).map_err(|error| error.to_string())?;
        of_securefs::atomic_write(&self.path, &bytes, 0o600)
            .map_err(|error| format!("status.json write failed: {error}"))?;
        self.last = Some(status);
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn writes_only_on_change() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("status.json");
        let mut writer = StatusWriter::new(&path);
        let status = StatusFile {
            revision: 3,
            assignment_error: None,
            host_rollout: None,
            containers: vec![ContainerStatus {
                tenant_id: "t1".into(),
                container_id: "c1".into(),
                deployment_id: "d1".into(),
                desired_replicas: 1,
                ready_replicas: 0,
                desired_stopped: false,
                verified_stopped: false,
                stopped: false,
                error: None,
                instances: vec![],
                public_tcp: vec![],
            }],
        };
        assert!(writer.write(status.clone()).unwrap());
        assert!(!writer.write(status).unwrap());
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let json: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(json["containers"][0]["desiredReplicas"], 1);
    }
}
