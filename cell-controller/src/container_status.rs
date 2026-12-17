//! Standalone containers — runner status upload (design §4.7).
//!
//! `of-container-runner` writes `<standalone.dir>/status.json` whenever its
//! view of the converged containers changes. This shipper reads that file and
//! pushes it to the control plane
//! (`POST /api/internal/clusters/{cell}/of/containers/status`) over the same
//! scoped cell token as every other cell->control-plane channel.
//!
//! Contract:
//! - **Decoupled from ACK**: status is observational. The desired/ack
//!   channel never waits on it and this module never touches it.
//! - **Full snapshot**: every push carries the runner's whole view of the
//!   cell, so the control plane replaces (not merges) per-cell state. A
//!   container missing from a push has no instances on this cell.
//! - **Throttled**: one read per tick. A push happens when the content
//!   changed since the last accepted push, or as a heartbeat every
//!   [`HEARTBEAT`] so the plane can tell a silent cell from a quiet one.
//! - **Bounded + fail soft**: a file over [`MAX_STATUS_BYTES`] or that does
//!   not parse is skipped (logged, never pushed); a failed push backs off
//!   exponentially (cap [`BACKOFF_MAX`]) and is retried with the latest file.
//! - **Conservative stop evidence**: legacy `stopped` is relayed only when
//!   the runner also proves the current contract by emitting
//!   `verifiedStopped`; desired-stopped alone is never no-writer evidence.

use crate::token::{IntoTokenProvider, SharedTokenProvider};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// File name inside `[standalone].dir` (written by the runner).
pub const STATUS_FILE: &str = "status.json";
/// Hard cap on `status.json` and on the push body.
pub const MAX_STATUS_BYTES: usize = 4 * 1024 * 1024;
/// Re-push unchanged status at least this often.
pub const HEARTBEAT: Duration = Duration::from_secs(60);
/// Backoff bounds after a failed push.
pub const BACKOFF_BASE: Duration = Duration::from_secs(5);
pub const BACKOFF_MAX: Duration = Duration::from_secs(120);

/// `status.json` as the runner writes it (camelCase). Unknown fields are
/// ignored so a newer runner never wedges an older controller.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunnerStatus {
    #[serde(default)]
    pub revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assignment_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_rollout: Option<HostRolloutStatus>,
    #[serde(default)]
    pub containers: Vec<ContainerStatus>,
}

/// Host-level runtime/quota rollout state mirrored from the runner.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostRolloutStatus {
    pub state: String,
    pub runtime: String,
    pub enforce_disk_quota: bool,
    pub in_flight: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failing_tenant_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failing_container_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContainerStatus {
    pub tenant_id: String,
    pub container_id: String,
    pub deployment_id: String,
    pub desired_replicas: u32,
    pub ready_replicas: u32,
    /// Desired stop intent. This alone is not no-writer evidence.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub desired_stopped: bool,
    /// Runner-confirmed evidence that every tracked writer is stopped or gone.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub verified_stopped: bool,
    /// Legacy runner-confirmed stopped flag. It is forwarded only when the
    /// explicit verified field proves a current runner wrote it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stopped: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default)]
    pub instances: Vec<InstanceStatus>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub public_tcp: Vec<PublicTcpExposureStatus>,
}

/// One `publicTcp` exposure as the runner reports it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicTcpExposureStatus {
    pub port_name: String,
    pub host_port: u16,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstanceStatus {
    pub id: String,
    pub deployment_id: String,
    pub state: String,
    #[serde(default)]
    pub restarts: u32,
    /// Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_exit: Option<i64>,
}

/// Push body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusPush<'a> {
    /// When the controller read the file (unix ms). The plane drops a push
    /// older than the one it already stored.
    pub observed_at_ms: i64,
    #[serde(flatten)]
    pub status: &'a RunnerStatus,
}

/// Where status comes from (the runner's file in prod).
pub trait StatusSource: Send {
    /// `Ok(None)` = the runner has not written a status yet.
    fn read(&mut self) -> Result<Option<RunnerStatus>, String>;
}

/// Where status goes (the control plane in prod).
#[async_trait]
pub trait StatusSink: Send + Sync {
    async fn push(&self, push: &StatusPush<'_>) -> Result<(), String>;
}

/// Reads `<dir>/status.json`.
pub struct FileStatusSource {
    path: PathBuf,
}

impl FileStatusSource {
    pub fn new(dir: PathBuf) -> Self {
        Self {
            path: dir.join(STATUS_FILE),
        }
    }
}

impl StatusSource for FileStatusSource {
    fn read(&mut self) -> Result<Option<RunnerStatus>, String> {
        use std::io::Read;
        let file = match std::fs::File::open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("status open: {e}")),
        };
        let mut bytes = Vec::new();
        file.take(MAX_STATUS_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("status read: {e}"))?;
        if bytes.len() > MAX_STATUS_BYTES {
            return Err("status.json too large".into());
        }
        let mut status: RunnerStatus =
            serde_json::from_slice(&bytes).map_err(|e| format!("status json: {e}"))?;
        for container in &mut status.containers {
            // A pre-verification runner used legacy `stopped` for desired
            // state. Do not upgrade that ambiguous bit into no-writer evidence;
            // only a runner that also emits verifiedStopped is trustworthy.
            if !container.verified_stopped {
                container.stopped = false;
            }
        }
        Ok(Some(status))
    }
}

/// Control-plane push.
pub struct HttpStatusSink {
    http: reqwest::Client,
    url: String,
    token: SharedTokenProvider,
}

impl HttpStatusSink {
    pub fn new(
        base_url: &str,
        cell_id: &str,
        token: impl IntoTokenProvider,
        timeout: Duration,
    ) -> Result<Self, String> {
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .connect_timeout(timeout.min(Duration::from_secs(5)))
            .build()
            .map_err(|e| format!("container status http: {e}"))?;
        Ok(Self {
            http,
            url: format!(
                "{}/api/internal/clusters/{}/of/containers/status",
                base_url.trim_end_matches('/'),
                cell_id
            ),
            token: token.into_token_provider(),
        })
    }
}

#[async_trait]
impl StatusSink for HttpStatusSink {
    async fn push(&self, push: &StatusPush<'_>) -> Result<(), String> {
        let body = serde_json::to_vec(push).map_err(|e| format!("status encode: {e}"))?;
        if body.len() > MAX_STATUS_BYTES {
            return Err("status push body too large".into());
        }
        let resp = self
            .http
            .post(&self.url)
            .bearer_auth(self.token.token())
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .map_err(|e| format!("status push: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("status push status {}", resp.status()));
        }
        Ok(())
    }
}

/// Outcome of one tick (counts only).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct TickReport {
    pub pushed: bool,
    pub read_failed: bool,
    pub push_failed: bool,
    pub skipped_backoff: bool,
}

/// Read+push state machine (one per cell).
pub struct StatusShipper<S: StatusSource, K: StatusSink> {
    source: S,
    sink: K,
    last_pushed: Option<RunnerStatus>,
    last_push_at: Option<Instant>,
    failures: u32,
    not_before: Option<Instant>,
}

fn backoff(failures: u32) -> Duration {
    let shift = failures.saturating_sub(1).min(6);
    BACKOFF_BASE.saturating_mul(1u32 << shift).min(BACKOFF_MAX)
}

impl<S: StatusSource, K: StatusSink> StatusShipper<S, K> {
    pub fn new(source: S, sink: K) -> Self {
        Self {
            source,
            sink,
            last_pushed: None,
            last_push_at: None,
            failures: 0,
            not_before: None,
        }
    }

    /// One tick. `now` / `now_ms` are injected for tests.
    pub async fn tick(&mut self, now: Instant, now_ms: i64) -> TickReport {
        let mut rep = TickReport::default();
        if self.not_before.is_some_and(|t| now < t) {
            rep.skipped_backoff = true;
            return rep;
        }
        let status = match self.source.read() {
            Ok(Some(s)) => s,
            Ok(None) => return rep,
            Err(e) => {
                tracing::warn!(error = %e, "standalone status unreadable");
                rep.read_failed = true;
                return rep;
            }
        };
        let changed = self.last_pushed.as_ref() != Some(&status);
        let due = self
            .last_push_at
            .is_none_or(|t| now.saturating_duration_since(t) >= HEARTBEAT);
        if !changed && !due {
            return rep;
        }
        let push = StatusPush {
            observed_at_ms: now_ms,
            status: &status,
        };
        match self.sink.push(&push).await {
            Ok(()) => {
                self.failures = 0;
                self.not_before = None;
                self.last_push_at = Some(now);
                self.last_pushed = Some(status);
                rep.pushed = true;
            }
            Err(e) => {
                self.failures = self.failures.saturating_add(1);
                self.not_before = Some(now + backoff(self.failures));
                tracing::warn!(error = %e, failures = self.failures, "standalone status push failed");
                rep.push_failed = true;
            }
        }
        rep
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct Mem {
        pushes: Arc<Mutex<Vec<serde_json::Value>>>,
        fail: Arc<Mutex<u32>>,
    }

    #[async_trait]
    impl StatusSink for Mem {
        async fn push(&self, push: &StatusPush<'_>) -> Result<(), String> {
            let mut fail = self.fail.lock().unwrap();
            if *fail > 0 {
                *fail -= 1;
                return Err("down".into());
            }
            self.pushes
                .lock()
                .unwrap()
                .push(serde_json::to_value(push).unwrap());
            Ok(())
        }
    }

    struct Fixed(Arc<Mutex<Result<Option<RunnerStatus>, String>>>);
    impl StatusSource for Fixed {
        fn read(&mut self) -> Result<Option<RunnerStatus>, String> {
            self.0.lock().unwrap().clone()
        }
    }

    fn status(ready: u32) -> RunnerStatus {
        RunnerStatus {
            revision: 7,
            assignment_error: None,
            host_rollout: None,
            containers: vec![ContainerStatus {
                tenant_id: "t1".into(),
                container_id: "t1:web".into(),
                deployment_id: "dep-1".into(),
                desired_replicas: 2,
                ready_replicas: ready,
                desired_stopped: false,
                verified_stopped: false,
                stopped: false,
                error: None,
                instances: vec![InstanceStatus {
                    id: "ofc-abc-0".into(),
                    deployment_id: "dep-1".into(),
                    state: "ready".into(),
                    restarts: 1,
                    started_at: Some(1_700_000_000),
                    last_exit: None,
                }],
                public_tcp: vec![],
            }],
        }
    }

    #[test]
    fn relays_public_tcp_exposures() {
        let raw = br#"{"revision":3,"containers":[{"tenantId":"t1","containerId":"c1",
            "deploymentId":"d1","desiredReplicas":1,"readyReplicas":1,"instances":[],
            "publicTcp":[{"portName":"pg","hostPort":20000,"state":"bind_failed",
            "error":"in use"}]}]}"#;
        let parsed: RunnerStatus = serde_json::from_slice(raw).unwrap();
        let push = StatusPush {
            observed_at_ms: 1,
            status: &parsed,
        };
        let out = serde_json::to_value(&push).unwrap();
        assert_eq!(out["containers"][0]["publicTcp"][0]["state"], "bind_failed");
        assert_eq!(out["containers"][0]["publicTcp"][0]["hostPort"], 20000);
        let quiet = serde_json::to_value(status(1)).unwrap();
        assert!(quiet["containers"][0].get("publicTcp").is_none());
    }

    #[test]
    fn relays_host_rollout_state() {
        let raw = br#"{"revision":3,"hostRollout":{"state":"halted","runtime":"runsc",
            "enforceDiskQuota":false,"inFlight":1,"failingTenantId":"t1",
            "failingContainerId":"db","error":"did not become ready"},"containers":[]}"#;
        let parsed: RunnerStatus = serde_json::from_slice(raw).unwrap();
        let push = StatusPush {
            observed_at_ms: 1,
            status: &parsed,
        };
        let out = serde_json::to_value(&push).unwrap();
        assert_eq!(out["hostRollout"]["state"], "halted");
        assert_eq!(out["hostRollout"]["failingContainerId"], "db");
        assert_eq!(out["hostRollout"]["inFlight"], 1);
    }

    #[tokio::test]
    async fn pushes_on_change_and_heartbeat_only() {
        let cell = Arc::new(Mutex::new(Ok(Some(status(1)))));
        let sink = Mem::default();
        let mut s = StatusShipper::new(Fixed(cell.clone()), sink.clone());
        let t0 = Instant::now();
        assert!(s.tick(t0, 1000).await.pushed);
        // Unchanged within the heartbeat: no push.
        assert!(!s.tick(t0 + Duration::from_secs(5), 6000).await.pushed);
        // Changed: push.
        *cell.lock().unwrap() = Ok(Some(status(2)));
        assert!(s.tick(t0 + Duration::from_secs(10), 11000).await.pushed);
        // Unchanged past the heartbeat: push again.
        assert!(s.tick(t0 + Duration::from_secs(71), 72000).await.pushed);
        let pushes = sink.pushes.lock().unwrap();
        assert_eq!(pushes.len(), 3);
        assert_eq!(pushes[0]["observedAtMs"], 1000);
        assert_eq!(pushes[0]["revision"], 7);
        assert_eq!(pushes[1]["containers"][0]["readyReplicas"], 2);
        assert_eq!(
            pushes[0]["containers"][0]["instances"][0]["startedAt"],
            1_700_000_000u64
        );
    }

    #[tokio::test]
    async fn missing_file_pushes_nothing_and_failures_back_off() {
        let cell = Arc::new(Mutex::new(Ok(None)));
        let sink = Mem::default();
        let mut s = StatusShipper::new(Fixed(cell.clone()), sink.clone());
        let t0 = Instant::now();
        assert_eq!(s.tick(t0, 0).await, TickReport::default());

        *cell.lock().unwrap() = Ok(Some(status(1)));
        *sink.fail.lock().unwrap() = 1;
        assert!(s.tick(t0, 0).await.push_failed);
        // Inside the backoff window: not even read.
        assert!(s.tick(t0 + Duration::from_secs(1), 0).await.skipped_backoff);
        // After it: retried and delivered.
        assert!(s.tick(t0 + BACKOFF_BASE, 0).await.pushed);
        assert_eq!(sink.pushes.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn unreadable_status_is_skipped() {
        let cell = Arc::new(Mutex::new(Err("status json: eof".to_string())));
        let sink = Mem::default();
        let mut s = StatusShipper::new(Fixed(cell), sink.clone());
        assert!(s.tick(Instant::now(), 0).await.read_failed);
        assert!(sink.pushes.lock().unwrap().is_empty());
    }

    #[test]
    fn file_source_forwards_verified_stop_and_drops_ambiguous_legacy_stop() {
        let dir = tempfile::tempdir().unwrap();
        let mut src = FileStatusSource::new(dir.path().to_path_buf());
        std::fs::write(
            dir.path().join(STATUS_FILE),
            r#"{"revision":3,"containers":[{"tenantId":"t","containerId":"t:a",
               "deploymentId":"d","desiredReplicas":1,"readyReplicas":0,
               "desiredStopped":true,"verifiedStopped":true,"stopped":true,
               "instances":[]}]}"#,
        )
        .unwrap();
        let got = src.read().unwrap().unwrap();
        assert!(got.containers[0].desired_stopped);
        assert!(got.containers[0].verified_stopped);
        assert!(got.containers[0].stopped);
        let out = serde_json::to_value(&got).unwrap();
        assert_eq!(out["containers"][0]["verifiedStopped"], true);
        assert_eq!(out["containers"][0]["stopped"], true);

        std::fs::write(
            dir.path().join(STATUS_FILE),
            r#"{"revision":4,"containers":[{"tenantId":"t","containerId":"t:a",
               "deploymentId":"d","desiredReplicas":1,"readyReplicas":0,
               "stopped":true,"instances":[]}]}"#,
        )
        .unwrap();
        let got = src.read().unwrap().unwrap();
        assert!(!got.containers[0].verified_stopped);
        assert!(!got.containers[0].stopped);
        let out = serde_json::to_value(&got).unwrap();
        assert!(out["containers"][0].get("stopped").is_none());
    }

    #[test]
    fn file_source_reads_runner_output_and_ignores_unknown_fields() {
        let dir = tempfile::tempdir().unwrap();
        let mut src = FileStatusSource::new(dir.path().to_path_buf());
        assert_eq!(src.read().unwrap(), None);
        std::fs::write(
            dir.path().join(STATUS_FILE),
            r#"{"revision":3,"containers":[{"tenantId":"t","containerId":"t:a",
               "deploymentId":"d","desiredReplicas":1,"readyReplicas":0,
               "error":"pull failed","future":true,
               "instances":[{"id":"i","deploymentId":"d","state":"backoff","restarts":4,"lastExit":137}]}]}"#,
        )
        .unwrap();
        let got = src.read().unwrap().unwrap();
        assert_eq!(got.revision, 3);
        assert_eq!(got.containers[0].error.as_deref(), Some("pull failed"));
        assert_eq!(got.containers[0].instances[0].last_exit, Some(137));

        std::fs::write(
            dir.path().join(STATUS_FILE),
            vec![b' '; MAX_STATUS_BYTES + 1],
        )
        .unwrap();
        assert!(src.read().unwrap_err().contains("too large"));
    }
}
