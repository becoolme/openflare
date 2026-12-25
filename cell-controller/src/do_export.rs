//! Durable Object SQLite export cell-op.
//!
//! `DO_EXPORT` is a read-only cold-storage operation. The control plane
//! cannot reach a pod's loopback host control listener, so this executor
//! verifies the worker/class against the installed signed desired document,
//! relays the validated stem to any non-excluded pod in the cell, spools the
//! returned ZIP while verifying its digest, uploads the artifact through the
//! existing transfer-artifact channel, and only then acks the op. The live
//! placement lease and the object process are never touched.

use crate::control_auth::ControlAuth;
use crate::execset::{truncate_utf16, CellOp, CellOpAck};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use snapshot_protocol::compute_desired::MAX_IDENTIFIER_LEN;
use std::collections::BTreeMap;
use std::time::Duration;

pub const DO_EXPORT_KIND: &str = "DO_EXPORT";
const MAX_HOST_ERROR_CHARS: usize = 300;
const MAX_HOST_ERROR_BYTES: usize = 64 * 1024;
const MAX_EXPORT_ARTIFACT_BYTES: u64 = 1024 * 1024 * 1024;
/// Host reconstruction and artifact upload can take minutes. Keep two
/// concurrent exports per cell so one object cannot monopolize the serial
/// cell-ops loop, while still bounding host/object-store and transfer work.
const DO_EXPORT_CONCURRENCY: usize = 2;

pub fn is_do_export_kind(kind: &str) -> bool {
    kind == DO_EXPORT_KIND
}

fn valid_identifier(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_IDENTIFIER_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b':' | b'.'))
}

fn valid_unique_key(key: &str) -> bool {
    key.len() == 64
        && key
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_digest_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_artifact_op_id(id: &str) -> bool {
    // The transfer-artifact endpoint is keyed by the plane's UUID op id.
    // Keep this as a shape check, not a UUID version/variant check, because
    // the wire contract only promises lowercase UUID text.
    if id.len() != 36 {
        return false;
    }
    id.bytes().enumerate().all(|(idx, b)| {
        if matches!(idx, 8 | 13 | 18 | 23) {
            b == b'-'
        } else {
            b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
        }
    })
}

fn done(op: &CellOp, result: serde_json::Value) -> CellOpAck {
    CellOpAck::without_bookmark(op.seq, "DONE", Some(result), None)
}

fn fail(op: &CellOp, error: &str) -> CellOpAck {
    CellOpAck::without_bookmark(
        op.seq,
        "FAILED",
        None,
        Some(truncate_utf16(error, crate::wfops::MAX_ERROR_CHARS).0),
    )
}

fn expired(op: &CellOp) -> CellOpAck {
    CellOpAck::without_bookmark(
        op.seq,
        "EXPIRED",
        None,
        Some("dispatch deadline passed".into()),
    )
}

/// Payload for `DO_EXPORT`. `point` is phase-1 extensibility: only
/// `"latest"` is supported. Unknown payload fields are rejected so a newer
/// plane cannot silently get a latest export when it asked for a point in
/// time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DoExportPayload {
    pub worker_id: String,
    pub class_key: String,
    pub stem: String,
    #[serde(default)]
    pub point: Option<String>,
}

impl DoExportPayload {
    pub fn validate(&self) -> Result<(), &'static str> {
        if !valid_identifier(&self.worker_id) {
            return Err("invalid workerId");
        }
        if !valid_unique_key(&self.class_key) {
            return Err("invalid classKey");
        }
        if !(self.stem.len() == 64
            && self
                .stem
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
        {
            return Err("invalid stem");
        }
        if snapshot_protocol::durable_object_id::validate_durable_object_id(
            &self.class_key,
            &self.stem,
        )
        .is_err()
        {
            return Err("stem is not valid for classKey");
        }
        if self.point.as_deref().is_some_and(|p| p != "latest") {
            return Err("unsupported export point");
        }
        Ok(())
    }
}

#[derive(Debug)]
pub enum DoExportExecution {
    Terminal(CellOpAck),
    /// The host provably never received the request, or no usable pod is
    /// currently routable. Because export is read-only this distinction is
    /// about avoiding needless duplicate work, not about write safety.
    Defer,
}

struct HostArtifact {
    spool: TempSpool,
    sha256: String,
    bytes: u64,
    incomplete: bool,
    stop: String,
    snapshot_epoch: u64,
    snapshot_seq: u64,
    replayed_through_lsn: Option<u64>,
}

/// Spool dirs are keyed by controller pid; remove the ones whose process is
/// gone so a crashed controller's half-written artifacts do not pile up.
fn sweep_dead_spool_dirs(tmp: &std::path::Path) {
    let Ok(entries) = std::fs::read_dir(tmp) else {
        return;
    };
    let me = std::process::id();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = name
            .to_str()
            .and_then(|n| n.strip_prefix("of-doexport-"))
            .and_then(|p| p.parse::<u32>().ok())
        else {
            continue;
        };
        if pid == me || !entry.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        // SAFETY: kill with signal 0 only probes for existence.
        let alive = unsafe { libc::kill(pid as libc::pid_t, 0) } == 0
            || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM);
        if !alive {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

/// Temp spool guard -- the artifact copy is deleted when the guard drops,
/// whatever path execution takes.
struct TempSpool(std::path::PathBuf);
impl TempSpool {
    fn create(op_id: &str) -> Result<Self, String> {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let dir = std::env::temp_dir().join(format!("of-doexport-{}", std::process::id()));
        static SWEPT: std::sync::Once = std::sync::Once::new();
        SWEPT.call_once(|| sweep_dead_spool_dirs(&std::env::temp_dir()));
        of_securefs::ensure_secure_dir(&dir).map_err(|e| format!("export spool dir setup: {e}"))?;
        let safe_op: String = op_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
            .take(64)
            .collect();
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        Ok(Self(
            dir.join(format!("of-doexport-{safe_op}-{nanos}-{seq}.zip")),
        ))
    }
    fn path(&self) -> &std::path::Path {
        &self.0
    }
}
impl Drop for TempSpool {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

struct DoExportInflight {
    seq: i64,
    expires_at: i64,
    handle: tokio::task::JoinHandle<DoExportExecution>,
}

struct PreparedDoExport {
    pod_base: String,
    request: serde_json::Value,
    timeout: Duration,
}

/// The executor is cheap to clone: every field is shared client/configuration
/// state, and `inflight` is a handle registry rather than task state.
#[derive(Clone)]
pub struct DoExportExecutor {
    pods: BTreeMap<String, String>,
    http: reqwest::Client,
    timeout: Duration,
    transfer_plane: std::sync::Arc<crate::d1ops::D1TransferPlane>,
    exclusions: Option<std::sync::Arc<crate::pod_exclusion::PodExclusions>>,
    inflight: std::sync::Arc<std::sync::Mutex<BTreeMap<String, DoExportInflight>>>,
}

/// Build the production relay from the file-channel pod specification.
/// Invalid pod URLs or a missing transfer-artifact channel disable the
/// capability; they never produce an executor that would strand ops.
pub fn production_executor(
    pods: &[crate::file_channel::FilePodSpec],
    timeout: Duration,
    transfer_plane: Option<std::sync::Arc<crate::d1ops::D1TransferPlane>>,
    exclusions: std::sync::Arc<crate::pod_exclusion::PodExclusions>,
) -> Option<DoExportExecutor> {
    if pods.is_empty() {
        return None;
    }
    let entries: Vec<(String, String)> = pods
        .iter()
        .map(|pod| (pod.id.clone(), pod.readyz.clone()))
        .collect();
    match DoExportExecutor::new(&entries, timeout, transfer_plane?) {
        Ok(executor) => Some(executor.with_exclusions(exclusions)),
        Err(error) => {
            tracing::error!(%error, "do export executor init failed -- kind disabled");
            None
        }
    }
}

impl DoExportExecutor {
    pub fn new(
        pods: &[(String, String)],
        timeout: Duration,
        transfer_plane: std::sync::Arc<crate::d1ops::D1TransferPlane>,
    ) -> Result<Self, String> {
        let mut map = BTreeMap::new();
        for (id, base) in pods {
            let url = reqwest::Url::parse(base).map_err(|e| format!("pod {id} base: {e}"))?;
            if url.scheme() != "http" {
                return Err(format!("pod {id} base must be http (loopback)"));
            }
            let host = url
                .host_str()
                .ok_or_else(|| format!("pod {id} base: no host"))?;
            let loopback = host == "localhost"
                || host
                    .parse::<std::net::IpAddr>()
                    .map(|ip| ip.is_loopback())
                    .unwrap_or(false);
            if !loopback {
                return Err(format!("pod {id} base {host} is not loopback"));
            }
            map.insert(id.clone(), base.trim_end_matches('/').to_string());
        }
        let http = reqwest::Client::builder()
            .connect_timeout(timeout.min(Duration::from_secs(2)))
            .build()
            .map_err(|e| format!("do export http client: {e}"))?;
        Ok(Self {
            pods: map,
            http,
            timeout,
            transfer_plane,
            exclusions: None,
            inflight: std::sync::Arc::new(std::sync::Mutex::new(BTreeMap::new())),
        })
    }

    pub fn with_exclusions(
        mut self,
        exclusions: std::sync::Arc<crate::pod_exclusion::PodExclusions>,
    ) -> Self {
        self.exclusions = Some(exclusions);
        self
    }

    fn pod_for(&self, tenant_id: &str, worker_id: &str) -> Option<String> {
        let excluded = self
            .exclusions
            .as_ref()
            .map(|e| e.excluded())
            .unwrap_or_default();
        let ids: Vec<String> = self
            .pods
            .keys()
            .filter(|p| !excluded.contains(*p))
            .cloned()
            .collect();
        crate::assign::rendezvous_pick(tenant_id, worker_id, &ids).map(str::to_string)
    }

    fn parse_u64_header(headers: &reqwest::header::HeaderMap, name: &str) -> Result<u64, String> {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
            .ok_or_else(|| format!("host missing numeric header {name}"))
    }

    /// POST the host operation and stream a successful artifact into the
    /// spool, hashing/counting as it arrives. The host's digest and byte
    /// headers must match the observed body exactly; otherwise the artifact
    /// is discarded and the op fails rather than acking bytes the plane did
    /// not receive.
    async fn post_export(
        &self,
        base: &str,
        req: serde_json::Value,
        op_id: &str,
        timeout: Duration,
    ) -> Result<HostArtifact, (String, bool)> {
        let url = format!("{base}/v1/do/export");
        let builder = self.http.post(url).control_auth(base);
        let fetch = async move {
            let resp = builder
                .json(&req)
                .send()
                .await
                .map_err(|e| (format!("transport: {e}"), e.is_connect()))?;
            let status = resp.status();
            if !status.is_success() {
                use futures::StreamExt;
                let mut stream = resp.bytes_stream();
                let mut body = Vec::new();
                let mut oversized = false;
                while let Some(chunk) = stream.next().await {
                    let chunk = chunk.map_err(|e| (format!("read host error body: {e}"), false))?;
                    if body.len() + chunk.len() > MAX_HOST_ERROR_BYTES {
                        oversized = true;
                        break;
                    }
                    body.extend_from_slice(&chunk);
                }
                let error = if oversized {
                    "host error response too large".to_string()
                } else {
                    serde_json::from_slice::<serde_json::Value>(&body)
                        .ok()
                        .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(str::to_string))
                        .unwrap_or_else(|| format!("host status {}", status.as_u16()))
                };
                return Err((truncate_utf16(&error, MAX_HOST_ERROR_CHARS).0, false));
            }
            let headers = resp.headers().clone();
            let header_sha = headers
                .get(snapshot_protocol::do_export::EXPORT_SHA256_HEADER)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| ("host missing artifact sha256 header".to_string(), false))?
                .to_string();
            if !valid_digest_hex(&header_sha) {
                return Err(("host returned invalid artifact sha256".to_string(), false));
            }
            let header_bytes =
                Self::parse_u64_header(&headers, snapshot_protocol::do_export::EXPORT_BYTES_HEADER)
                    .map_err(|e| (e, false))?;
            if header_bytes > MAX_EXPORT_ARTIFACT_BYTES {
                return Err(("host artifact exceeds the byte cap".to_string(), false));
            }
            let incomplete = match headers
                .get(snapshot_protocol::do_export::EXPORT_INCOMPLETE_HEADER)
                .and_then(|v| v.to_str().ok())
            {
                Some("true") => true,
                Some("false") => false,
                Some(_) => {
                    return Err(("host returned invalid incomplete header".to_string(), false))
                }
                None => return Err(("host missing incomplete header".to_string(), false)),
            };
            let stop = headers
                .get(snapshot_protocol::do_export::EXPORT_STOP_HEADER)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("none");
            if !matches!(
                stop,
                "none"
                    | "chain_truncated"
                    | "chain_corrupt"
                    | "replay_cap"
                    | "anchor_missing"
                    | "chain_starts_above_image"
                    | "chain_short_of_image_end"
            ) {
                return Err(("host returned invalid stop header".to_string(), false));
            }
            let stop = stop.to_string();
            if incomplete != (stop != "none") {
                return Err((
                    "host incomplete/stop provenance mismatch".to_string(),
                    false,
                ));
            }
            let snapshot_epoch = Self::parse_u64_header(
                &headers,
                snapshot_protocol::do_export::EXPORT_SNAPSHOT_EPOCH_HEADER,
            )
            .map_err(|e| (e, false))?;
            let snapshot_seq = Self::parse_u64_header(
                &headers,
                snapshot_protocol::do_export::EXPORT_SNAPSHOT_SEQ_HEADER,
            )
            .map_err(|e| (e, false))?;
            let replayed_through_lsn =
                match headers.get(snapshot_protocol::do_export::EXPORT_REPLAYED_LSN_HEADER) {
                    None => None,
                    Some(value) => Some(
                        value
                            .to_str()
                            .ok()
                            .and_then(|v| v.parse::<u64>().ok())
                            .ok_or_else(|| {
                                (
                                    "host returned invalid replayed lsn header".to_string(),
                                    false,
                                )
                            })?,
                    ),
                };
            let spool = TempSpool::create(op_id).map_err(|e| (e, false))?;
            let (sha256, bytes) = crate::d1ops::stream_response_to_file(
                resp,
                spool.path(),
                MAX_EXPORT_ARTIFACT_BYTES,
            )
            .await
            .map_err(|e| (format!("export artifact spool: {e}"), false))?;
            if sha256 != header_sha || bytes != header_bytes {
                return Err(("host artifact digest/byte mismatch".to_string(), false));
            }
            Ok(HostArtifact {
                spool,
                sha256,
                bytes,
                incomplete,
                stop,
                snapshot_epoch,
                snapshot_seq,
                replayed_through_lsn,
            })
        };
        match tokio::time::timeout(timeout, fetch).await {
            Ok(out) => out,
            Err(_) => Err(("request timeout".to_string(), false)),
        }
    }

    /// Validate one op against the controller's installed signed snapshot
    /// read under one lock. Validation is synchronous; only the minutes-long
    /// host fetch and plane upload move into a background task.
    fn prepare(
        &self,
        op: &CellOp,
        desired: Option<&snapshot_protocol::compute_desired::ComputeDesired>,
        desired_expires_at: Option<DateTime<Utc>>,
    ) -> Result<PreparedDoExport, DoExportExecution> {
        if op.kind != DO_EXPORT_KIND {
            return Err(DoExportExecution::Terminal(fail(op, "unknown op kind")));
        }
        if !valid_artifact_op_id(&op.id) {
            return Err(DoExportExecution::Terminal(fail(
                op,
                "invalid op id for artifact upload",
            )));
        }
        let Some(deadline) = op.expires_at else {
            return Err(DoExportExecution::Terminal(fail(op, "missing expiresAt")));
        };
        let now_epoch = Utc::now().timestamp();
        if now_epoch >= deadline {
            return Err(DoExportExecution::Terminal(expired(op)));
        }
        let payload = match serde_json::from_value::<DoExportPayload>(op.payload.clone()) {
            Ok(payload) => payload,
            Err(_) => return Err(DoExportExecution::Terminal(fail(op, "malformed payload"))),
        };
        if let Err(e) = payload.validate() {
            return Err(DoExportExecution::Terminal(fail(op, e)));
        }
        if payload.worker_id != op.worker_id {
            return Err(DoExportExecution::Terminal(fail(op, "workerId mismatch")));
        }
        if op.resource_key != payload.class_key {
            return Err(DoExportExecution::Terminal(fail(
                op,
                "resourceKey mismatch",
            )));
        }
        let Some(desired) = desired else {
            return Err(DoExportExecution::Terminal(fail(
                op,
                "no desired installed",
            )));
        };
        let now = Utc::now();
        if desired_expires_at.is_none_or(|expires| now >= expires) {
            return Err(DoExportExecution::Terminal(fail(op, "desired.expired")));
        }
        let Some((tenant_id, worker)) = desired
            .tenants
            .iter()
            .flat_map(|t| t.workers.iter().map(move |w| (t.tenant_id.as_str(), w)))
            .find(|(_, w)| w.worker_id == op.worker_id)
        else {
            return Err(DoExportExecution::Terminal(fail(op, "worker.undeployed")));
        };
        let Some(class) = worker
            .durable_object_classes
            .iter()
            .find(|class| class.unique_key == payload.class_key)
        else {
            return Err(DoExportExecution::Terminal(fail(op, "class.undeclared")));
        };
        if !class.enable_sql {
            return Err(DoExportExecution::Terminal(fail(
                op,
                "export unsupported for KV-only class",
            )));
        }
        let Some(pod_id) = self.pod_for(tenant_id, &op.worker_id) else {
            return Err(DoExportExecution::Defer);
        };
        let Some(base) = self.pods.get(&pod_id).cloned() else {
            return Err(DoExportExecution::Defer);
        };

        let remaining = (deadline - now_epoch).max(1) as u64;
        Ok(PreparedDoExport {
            pod_base: base,
            request: serde_json::json!({
                "tenantId": tenant_id,
                "workerId": op.worker_id,
                "uniqueKey": payload.class_key,
                "stem": payload.stem,
            }),
            timeout: self.timeout.min(Duration::from_secs(remaining)),
        })
    }

    /// Execute the prepared host reconstruction and upload. This is the only
    /// minutes-long portion and therefore runs in the tracker task, never in
    /// the serial cell-ops loop.
    async fn run_export(&self, op: &CellOp, prepared: PreparedDoExport) -> DoExportExecution {
        let artifact = match self
            .post_export(
                &prepared.pod_base,
                prepared.request,
                &op.id,
                prepared.timeout,
            )
            .await
        {
            Ok(artifact) => artifact,
            Err((e, unconsumed)) => {
                if unconsumed {
                    return DoExportExecution::Defer;
                }
                return DoExportExecution::Terminal(fail(op, &e));
            }
        };
        if let Err(e) = self
            .transfer_plane
            .upload_export(
                &op.id,
                artifact.spool.path(),
                &artifact.sha256,
                artifact.bytes,
            )
            .await
        {
            return DoExportExecution::Terminal(fail(op, &e));
        }
        let mut result = serde_json::json!({
            "bytes": artifact.bytes,
            "sha256": artifact.sha256,
            "incomplete": artifact.incomplete,
            "stop": artifact.stop,
            "snapshot": {
                "epoch": artifact.snapshot_epoch,
                "seq": artifact.snapshot_seq,
            },
        });
        if let Some(lsn) = artifact.replayed_through_lsn {
            result["replayedThroughLsn"] = serde_json::json!(lsn);
        }
        result["artifactRef"] = serde_json::json!({
            "kind": crate::d1ops::D1_TRANSFER_ARTIFACT_KIND,
            "opId": op.id.clone(),
        });
        DoExportExecution::Terminal(done(op, result))
    }

    /// Dispatch or reap one op. The first call validates and spawns, then
    /// returns `Defer`; later redeliveries remain deferred until the task is
    /// finished, at which point its already-computed outcome is returned.
    /// Thus a 20 minute export cannot freeze every unrelated cell op behind
    /// it. A controller restart loses the in-memory task exactly like the
    /// D1 long-op tracker: the read-only reconstruction is simply driven
    /// again on redelivery.
    pub async fn execute(
        &self,
        op: &CellOp,
        desired: Option<&snapshot_protocol::compute_desired::ComputeDesired>,
        desired_expires_at: Option<DateTime<Utc>>,
    ) -> DoExportExecution {
        if op.kind != DO_EXPORT_KIND {
            return DoExportExecution::Terminal(fail(op, "unknown op kind"));
        }
        let reap = {
            let mut inflight = self.inflight.lock().unwrap();
            let now_epoch = Utc::now().timestamp();
            let expired: Vec<String> = inflight
                .iter()
                .filter(|(_, entry)| now_epoch >= entry.expires_at)
                .map(|(id, _)| id.clone())
                .collect();
            for id in expired {
                if let Some(entry) = inflight.remove(&id) {
                    // Dropping a JoinHandle would detach the task. Expired
                    // exports are explicitly aborted so their registry entry
                    // is bounded and no read-only work outlives its op.
                    entry.handle.abort();
                }
            }
            if inflight
                .get(&op.id)
                .is_some_and(|entry| entry.handle.is_finished())
            {
                inflight.remove(&op.id)
            } else {
                None
            }
        };
        if let Some(entry) = reap {
            return match entry.handle.await {
                Ok(outcome) => outcome,
                Err(_) => DoExportExecution::Terminal(CellOpAck::without_bookmark(
                    entry.seq,
                    "FAILED",
                    None,
                    Some("do export task failed".into()),
                )),
            };
        }
        if self.inflight.lock().unwrap().contains_key(&op.id) {
            return DoExportExecution::Defer;
        }

        let prepared = match self.prepare(op, desired, desired_expires_at) {
            Ok(prepared) => prepared,
            Err(execution) => return execution,
        };
        let mut inflight = self.inflight.lock().unwrap();
        // Count only running tasks: a finished entry whose op is never
        // redelivered (cancelled plane-side) holds no host work and must not
        // block new exports until its expiry.
        let running = inflight
            .values()
            .filter(|e| !e.handle.is_finished())
            .count();
        if running >= DO_EXPORT_CONCURRENCY {
            return DoExportExecution::Defer;
        }
        let exec = self.clone();
        let task_op = op.clone();
        let handle = tokio::spawn(async move { exec.run_export(&task_op, prepared).await });
        inflight.insert(
            op.id.clone(),
            DoExportInflight {
                seq: op.seq,
                expires_at: op.expires_at.unwrap_or(i64::MAX),
                handle,
            },
        );
        DoExportExecution::Defer
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Bytes;
    use axum::extract::{Path, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::{IntoResponse, Response};
    use axum::routing::{post, put};
    use axum::{Json, Router};
    use serde_json::json;
    use std::sync::{Arc, Mutex};

    const KEY: &str = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    const ARTIFACT: &[u8] = b"stored zip bytes";

    #[derive(Clone)]
    struct MockServices {
        host_calls: Arc<Mutex<Vec<serde_json::Value>>>,
        uploads: Arc<Mutex<Vec<(String, String, u64, Bytes)>>>,
        artifact_sha_override: Arc<Option<String>>,
        host_status: Arc<StatusCode>,
    }

    impl MockServices {
        fn new() -> Self {
            Self {
                host_calls: Arc::new(Mutex::new(Vec::new())),
                uploads: Arc::new(Mutex::new(Vec::new())),
                artifact_sha_override: Arc::new(None),
                host_status: Arc::new(StatusCode::OK),
            }
        }
    }

    fn sha256(bytes: &[u8]) -> String {
        use sha2::Digest;
        hex::encode(sha2::Sha256::digest(bytes))
    }

    async fn host_handler(
        State(mock): State<MockServices>,
        Json(body): Json<serde_json::Value>,
    ) -> Response {
        mock.host_calls.lock().unwrap().push(body);
        if *mock.host_status != StatusCode::OK {
            return (*mock.host_status, Json(json!({"error":"object not found"}))).into_response();
        }
        let sha = mock
            .artifact_sha_override
            .as_ref()
            .clone()
            .unwrap_or_else(|| sha256(ARTIFACT));
        Response::builder()
            .status(StatusCode::OK)
            .header(snapshot_protocol::do_export::EXPORT_SHA256_HEADER, sha)
            .header(
                snapshot_protocol::do_export::EXPORT_BYTES_HEADER,
                ARTIFACT.len().to_string(),
            )
            .header(
                snapshot_protocol::do_export::EXPORT_INCOMPLETE_HEADER,
                "true",
            )
            .header(
                snapshot_protocol::do_export::EXPORT_STOP_HEADER,
                "chain_corrupt",
            )
            .header(
                snapshot_protocol::do_export::EXPORT_SNAPSHOT_EPOCH_HEADER,
                "7",
            )
            .header(
                snapshot_protocol::do_export::EXPORT_SNAPSHOT_SEQ_HEADER,
                "42",
            )
            .header(
                snapshot_protocol::do_export::EXPORT_REPLAYED_LSN_HEADER,
                "11",
            )
            .body(axum::body::Body::from(ARTIFACT))
            .unwrap()
    }

    async fn upload_handler(
        State(mock): State<MockServices>,
        Path(op_id): Path<String>,
        headers: HeaderMap,
        body: Bytes,
    ) -> StatusCode {
        let sha = headers
            .get(crate::d1ops::TRANSFER_SHA256_HEADER)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let bytes = headers
            .get(crate::d1ops::TRANSFER_BYTES_HEADER)
            .unwrap()
            .to_str()
            .unwrap()
            .parse::<u64>()
            .unwrap();
        mock.uploads.lock().unwrap().push((op_id, sha, bytes, body));
        StatusCode::OK
    }

    async fn spawn_services(mock: MockServices) -> String {
        let app = Router::new()
            .route("/v1/do/export", post(host_handler))
            .route(
                "/api/internal/clusters/cell-1/of/d1-transfer-artifacts/{op_id}",
                put(upload_handler),
            )
            .with_state(mock);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}")
    }

    fn desired() -> snapshot_protocol::compute_desired::ComputeDesired {
        serde_json::from_value(json!({
            "schemaVersion": 1,
            "cellId": "cell-1",
            "revision": 3,
            "tenants": [{
                "tenantId": "team",
                "workers": [{
                    "workerId": "team:worker",
                    "name": "worker",
                    "activeVersion": {
                        "versionId": "v-1",
                        "artifactDigest": "b".repeat(64),
                        "compatibilityDate": "2024-01-01",
                        "compatibilityFlags": []
                    },
                    "bindings": [],
                    "crons": [],
                    "durableObjectClasses": [{
                        "className": "Counter",
                        "uniqueKey": KEY,
                        "enableSql": true
                    }],
                    "quotas": {"cpuMs": 10, "memoryMb": 32, "outboundConnections": 4, "subrequests": 10},
                    "routes": []
                }]
            }]
        }))
        .unwrap()
    }

    fn stem() -> String {
        snapshot_protocol::durable_object_id::durable_object_id_from_name(KEY, "lobby")
    }

    fn op(stem: &str) -> CellOp {
        CellOp {
            id: "00000000-0000-4000-8000-000000000001".to_string(),
            seq: 7,
            kind: DO_EXPORT_KIND.to_string(),
            worker_id: "team:worker".to_string(),
            resource_key: KEY.to_string(),
            payload: json!({
                "workerId": "team:worker",
                "classKey": KEY,
                "stem": stem,
                "point": "latest"
            }),
            tenant_id: None,
            expires_at: Some(Utc::now().timestamp() + 120),
        }
    }

    fn executor(base: &str) -> DoExportExecutor {
        let plane =
            crate::d1ops::D1TransferPlane::new(base, "cell-1", "token", Duration::from_secs(5))
                .unwrap();
        DoExportExecutor::new(
            &[("pod-0".into(), base.to_string())],
            Duration::from_secs(5),
            Arc::new(plane),
        )
        .unwrap()
    }

    async fn terminal(
        exec: &DoExportExecutor,
        op: &CellOp,
        desired: snapshot_protocol::compute_desired::ComputeDesired,
    ) -> CellOpAck {
        let expires = Utc::now() + chrono::Duration::minutes(5);
        for _ in 0..1_000 {
            match exec.execute(op, Some(&desired), Some(expires)).await {
                DoExportExecution::Terminal(ack) => return ack,
                DoExportExecution::Defer => tokio::time::sleep(Duration::from_millis(1)).await,
            }
        }
        panic!("export task did not reach a terminal outcome")
    }

    #[tokio::test]
    async fn export_op_streams_verifies_uploads_and_acknowledges_incomplete_metadata() {
        let mock = MockServices::new();
        let base = spawn_services(mock.clone()).await;
        let exec = executor(&base);
        let stem = stem();
        let op = op(&stem);
        let ack = terminal(&exec, &op, desired()).await;
        assert_eq!(ack.status, "DONE");
        let result = ack.result.unwrap();
        assert_eq!(result["bytes"], ARTIFACT.len() as u64);
        assert_eq!(result["sha256"], sha256(ARTIFACT));
        assert_eq!(result["incomplete"], true);
        assert_eq!(result["stop"], "chain_corrupt");
        assert_eq!(result["snapshot"]["epoch"], 7);
        assert_eq!(result["snapshot"]["seq"], 42);
        assert_eq!(result["replayedThroughLsn"], 11);
        assert_eq!(
            result["artifactRef"]["opId"],
            "00000000-0000-4000-8000-000000000001"
        );
        assert_eq!(
            result["artifactRef"]["kind"],
            crate::d1ops::D1_TRANSFER_ARTIFACT_KIND
        );

        let host_calls = mock.host_calls.lock().unwrap();
        assert_eq!(host_calls.len(), 1);
        assert_eq!(
            host_calls[0],
            json!({"tenantId":"team","workerId":"team:worker","uniqueKey":KEY,"stem":stem})
        );
        drop(host_calls);
        let uploads = mock.uploads.lock().unwrap();
        assert_eq!(uploads.len(), 1);
        assert_eq!(uploads[0].0, "00000000-0000-4000-8000-000000000001");
        assert_eq!(uploads[0].1, sha256(ARTIFACT));
        assert_eq!(uploads[0].2, ARTIFACT.len() as u64);
        assert_eq!(&uploads[0].3[..], ARTIFACT);
    }

    #[tokio::test]
    async fn export_dispatch_is_deferred_while_the_background_task_runs() {
        let mock = MockServices::new();
        let base = spawn_services(mock.clone()).await;
        let exec = executor(&base);
        let stem = stem();
        let op = op(&stem);
        let desired = desired();
        let first = exec
            .execute(
                &op,
                Some(&desired),
                Some(Utc::now() + chrono::Duration::minutes(5)),
            )
            .await;
        assert!(
            matches!(first, DoExportExecution::Defer),
            "dispatch must not wait for host reconstruction and upload"
        );
        let ack = terminal(&exec, &op, desired).await;
        assert_eq!(ack.status, "DONE");
    }

    #[tokio::test]
    async fn digest_mismatch_discards_the_artifact_and_never_uploads() {
        let mut mock = MockServices::new();
        mock.artifact_sha_override = Arc::new(Some("0".repeat(64)));
        let base = spawn_services(mock.clone()).await;
        let exec = executor(&base);
        let stem = stem();
        let op = op(&stem);
        let ack = terminal(&exec, &op, desired()).await;
        assert_eq!(ack.status, "FAILED");
        assert_eq!(
            ack.error.as_deref(),
            Some("host artifact digest/byte mismatch")
        );
        assert!(mock.uploads.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn kv_only_class_fails_before_the_host() {
        let mock = MockServices::new();
        let base = spawn_services(mock.clone()).await;
        let exec = executor(&base);
        let stem = stem();
        let mut desired = desired();
        desired.tenants[0].workers[0].durable_object_classes[0].enable_sql = false;
        let op = op(&stem);
        let ack = terminal(&exec, &op, desired).await;
        assert_eq!(ack.status, "FAILED");
        assert_eq!(
            ack.error.as_deref(),
            Some("export unsupported for KV-only class")
        );
        assert!(mock.host_calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn malformed_or_foreign_stem_fails_before_the_host() {
        let mock = MockServices::new();
        let base = spawn_services(mock.clone()).await;
        let exec = executor(&base);
        let foreign = snapshot_protocol::durable_object_id::durable_object_id_from_name(
            &"f".repeat(64),
            "lobby",
        );
        let op = op(&foreign);
        let ack = terminal(&exec, &op, desired()).await;
        assert_eq!(ack.status, "FAILED");
        assert_eq!(ack.error.as_deref(), Some("stem is not valid for classKey"));
        assert!(mock.host_calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn unknown_payload_fields_are_rejected() {
        let mock = MockServices::new();
        let base = spawn_services(mock.clone()).await;
        let exec = executor(&base);
        let stem = stem();
        let mut op = op(&stem);
        op.payload["unexpected"] = json!(true);
        let ack = terminal(&exec, &op, desired()).await;
        assert_eq!(ack.status, "FAILED");
        assert_eq!(ack.error.as_deref(), Some("malformed payload"));
        assert!(mock.host_calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn host_object_not_found_is_terminal() {
        let mut mock = MockServices::new();
        mock.host_status = Arc::new(StatusCode::NOT_FOUND);
        let base = spawn_services(mock.clone()).await;
        let exec = executor(&base);
        let stem = stem();
        let op = op(&stem);
        let ack = terminal(&exec, &op, desired()).await;
        assert_eq!(ack.status, "FAILED");
        assert_eq!(ack.error.as_deref(), Some("object not found"));
        assert!(mock.uploads.lock().unwrap().is_empty());
    }
}
