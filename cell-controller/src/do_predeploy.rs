//! Pre-deploy Durable Object snapshot cell-ops.
//!
//! The control plane cannot reach a pod's loopback control listener, so these
//! two kinds relay the host operations mounted there:
//!
//! - `DO_PRE_DEPLOY_SNAPSHOT_LIST` -> `POST /v1/do/pre-deploy-snapshots`
//! - `DO_PRE_DEPLOY_RESTORE` -> `POST /v1/do/pre-deploy-restore`
//!
//! The op channel is the control-plane-authenticated pull/ack channel shared
//! with workflow, cron and pod-exclusion ops. As with those executors, the
//! payload never supplies tenant or pod routing authority: the worker id and
//! class key are checked against the cell's installed signed `compute.desired`,
//! the tenant id comes from that signed document, and the pod is the same
//! exclusion-aware rendezvous assignment used for delivery. The host then
//! applies its own placement-lease fence for a confirmed restore.
//!
//! Confirmation stays explicit. An unconfirmed restore is a successful relay
//! (`DONE`) whose result carries `confirmationRequired` and the write-loss
//! estimate; it is not a failed operation. Confirmed transport failures are
//! terminal rather than retried: the request may already have reached the
//! host, and blindly restoring the same snapshot again could discard writes
//! made after the first restore.

use crate::control_auth::ControlAuth;
use crate::execset::{truncate_utf16, CellOp, CellOpAck};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use snapshot_protocol::compute_desired::MAX_IDENTIFIER_LEN;
use std::collections::BTreeMap;
use std::time::Duration;

pub const DO_PRE_DEPLOY_SNAPSHOT_LIST_KIND: &str = "DO_PRE_DEPLOY_SNAPSHOT_LIST";
pub const DO_PRE_DEPLOY_RESTORE_KIND: &str = "DO_PRE_DEPLOY_RESTORE";

pub fn is_do_pre_deploy_kind(kind: &str) -> bool {
    matches!(
        kind,
        DO_PRE_DEPLOY_SNAPSHOT_LIST_KIND | DO_PRE_DEPLOY_RESTORE_KIND
    )
}

/// JSON numbers cross a TypeScript control-plane boundary. Reject values it
/// cannot represent exactly instead of letting two sides disagree on them.
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
const MAX_HOST_BODY_BYTES: usize = 64 * 1024;
const MAX_HOST_ERROR_CHARS: usize = 300;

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

fn bounded_error(error: &str) -> String {
    truncate_utf16(error, MAX_HOST_ERROR_CHARS).0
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

/// Payload for `DO_PRE_DEPLOY_SNAPSHOT_LIST`. `resourceKey` on the enclosing
/// cell-op row must carry the same unique key so operations for one class keep
/// their ordering group.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DoPreDeployListPayload {
    pub unique_key: String,
}

impl DoPreDeployListPayload {
    pub fn validate(&self) -> Result<(), &'static str> {
        valid_unique_key(&self.unique_key)
            .then_some(())
            .ok_or("invalid uniqueKey")
    }
}

/// Payload for `DO_PRE_DEPLOY_RESTORE`. `confirm` defaults to false: the first
/// round trip only estimates write loss and changes nothing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DoPreDeployRestorePayload {
    pub unique_key: String,
    pub epoch: u64,
    pub seq: u64,
    #[serde(default)]
    pub confirm: bool,
}

impl DoPreDeployRestorePayload {
    pub fn validate(&self) -> Result<(), &'static str> {
        if !valid_unique_key(&self.unique_key) {
            return Err("invalid uniqueKey");
        }
        if self.epoch > MAX_SAFE_INTEGER || self.seq > MAX_SAFE_INTEGER {
            return Err("epoch/seq outside the JSON safe-integer range");
        }
        Ok(())
    }
}

/// One snapshot in the relayed list result. The shape is intentionally typed
/// rather than proxied verbatim: host additions do not silently become part of
/// the control-plane contract.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreDeploySnapshot {
    pub epoch: u64,
    pub seq: u64,
    pub manifest: String,
    pub files: u32,
    pub bytes: u64,
    pub snapshot_at_ms: u64,
    pub pinned_at_ms: u64,
    pub expires_at_ms: u64,
    pub replaced_version: String,
    pub version: String,
    pub writes_lost_ms: u64,
    /// Host clock at which `writes_lost_ms` was measured — the control
    /// plane needs the reference to extrapolate write loss at display time
    /// without assuming the host's and the plane's clocks agree.
    pub writes_lost_ms_at_ms: u64,
}

impl PreDeploySnapshot {
    fn valid_for_class(&self, unique_key: &str) -> bool {
        let numbers = [
            self.epoch,
            self.seq,
            self.bytes,
            self.snapshot_at_ms,
            self.pinned_at_ms,
            self.expires_at_ms,
            self.writes_lost_ms,
            self.writes_lost_ms_at_ms,
        ];
        numbers.iter().all(|v| *v <= MAX_SAFE_INTEGER)
            && self.manifest == format!("do/{unique_key}/{}/snap-{}.json", self.epoch, self.seq)
            && valid_identifier(&self.replaced_version)
            && valid_identifier(&self.version)
    }
}

/// Relayed list result (`DONE.result`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreDeploySnapshotListResult {
    pub snapshots: Vec<PreDeploySnapshot>,
}

/// Relayed unconfirmed-restore result (`DONE.result`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreDeployRestoreConfirmation {
    pub confirmation_required: bool,
    pub writes_lost_ms: u64,
    pub snapshot_at_ms: u64,
    pub replaced_version: String,
    pub version: String,
}

impl PreDeployRestoreConfirmation {
    fn valid(&self) -> bool {
        self.confirmation_required
            && self.writes_lost_ms <= MAX_SAFE_INTEGER
            && self.snapshot_at_ms <= MAX_SAFE_INTEGER
            && valid_identifier(&self.replaced_version)
            && valid_identifier(&self.version)
    }
}

/// Relayed confirmed-restore result (`DONE.result`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreDeployRestoreResult {
    pub epoch: u64,
    pub seq: u64,
    pub manifest: String,
    pub writes_lost_ms: u64,
    pub replaced_version: String,
    pub version: String,
    pub fenced_epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resumed_epoch: Option<u64>,
    pub backup_kept: bool,
}

impl PreDeployRestoreResult {
    fn valid_for_class(&self, unique_key: &str) -> bool {
        let numbers = [self.epoch, self.seq, self.writes_lost_ms, self.fenced_epoch];
        numbers.iter().all(|v| *v <= MAX_SAFE_INTEGER)
            && self.resumed_epoch.is_none_or(|v| v <= MAX_SAFE_INTEGER)
            && self.manifest == format!("do/{unique_key}/{}/snap-{}.json", self.epoch, self.seq)
            && valid_identifier(&self.replaced_version)
            && valid_identifier(&self.version)
    }
}

/// Executor result. `Defer` is used only for typed host answers that happen
/// before the host consumes or changes anything (generation-convergence lag,
/// foreign placement holder, or another operation's reservation).
#[derive(Debug, PartialEq)]
pub enum DoPreDeployExecution {
    Terminal(CellOpAck),
    Defer,
}

enum Operation {
    List(DoPreDeployListPayload),
    Restore(DoPreDeployRestorePayload),
}

impl Operation {
    fn unique_key(&self) -> &str {
        match self {
            Self::List(p) => &p.unique_key,
            Self::Restore(p) => &p.unique_key,
        }
    }
}

/// Relay executor over the same loopback pod map as workflow and cron ops.
pub struct DoPreDeployExecutor {
    pods: BTreeMap<String, String>,
    http: reqwest::Client,
    timeout: Duration,
    restore_timeout: Duration,
    exclusions: Option<std::sync::Arc<crate::pod_exclusion::PodExclusions>>,
}

impl DoPreDeployExecutor {
    /// `timeout` bounds list/confirmation round trips; `restore_timeout`
    /// bounds a confirmed restore. The host drive is itself bounded by the
    /// placement stage timeout (derived from the placement lease), so the
    /// restore timeout must exceed it or the relay can only report an
    /// ambiguous terminal failure for a restore the host is still driving.
    pub fn new(
        pods: &[(String, String)],
        timeout: Duration,
        restore_timeout: Duration,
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
            .map_err(|e| format!("do pre-deploy http client: {e}"))?;
        Ok(Self {
            pods: map,
            http,
            timeout,
            restore_timeout,
            exclusions: None,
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

    /// The error bool marks answers where the host provably never received
    /// the request: a connect-phase failure means no bytes left the cell, so
    /// even a confirmed restore consumed nothing and may be retried honestly.
    async fn post(
        &self,
        base: &str,
        path: &str,
        req: serde_json::Value,
        timeout: Duration,
    ) -> Result<(u16, serde_json::Value), (String, bool)> {
        let builder = self.http.post(format!("{base}{path}")).control_auth(base);
        let fetch = async move {
            let mut resp = builder.json(&req).send().await.map_err(|e| {
                let unconsumed = e.is_connect();
                (format!("transport: {e}"), unconsumed)
            })?;
            let status = resp.status().as_u16();
            let mut body = Vec::with_capacity(1024);
            loop {
                match resp.chunk().await {
                    Ok(Some(chunk)) => {
                        if body.len() + chunk.len() > MAX_HOST_BODY_BYTES {
                            return Err(("host response too large".to_string(), false));
                        }
                        body.extend_from_slice(&chunk);
                    }
                    Ok(None) => break,
                    Err(e) => return Err((format!("read body: {e}"), false)),
                }
            }
            let value = serde_json::from_slice::<serde_json::Value>(&body)
                .map_err(|_| ("host non-JSON response".to_string(), false))?;
            Ok((status, value))
        };
        match tokio::time::timeout(timeout, fetch).await {
            Ok(out) => out,
            Err(_) => Err(("request timeout".to_string(), false)),
        }
    }

    fn parse_operation(op: &CellOp) -> Result<Operation, CellOpAck> {
        match op.kind.as_str() {
            DO_PRE_DEPLOY_SNAPSHOT_LIST_KIND => {
                let payload = serde_json::from_value::<DoPreDeployListPayload>(op.payload.clone())
                    .map_err(|_| fail(op, "malformed payload"))?;
                payload.validate().map_err(|e| fail(op, e))?;
                Ok(Operation::List(payload))
            }
            DO_PRE_DEPLOY_RESTORE_KIND => {
                let payload =
                    serde_json::from_value::<DoPreDeployRestorePayload>(op.payload.clone())
                        .map_err(|_| fail(op, "malformed payload"))?;
                payload.validate().map_err(|e| fail(op, e))?;
                Ok(Operation::Restore(payload))
            }
            _ => Err(fail(op, "unknown op kind")),
        }
    }

    /// Execute one op. `desired` and `desired_expires_at` must be the
    /// controller's installed signed snapshot read under one lock.
    pub async fn execute(
        &self,
        op: &CellOp,
        desired: Option<&snapshot_protocol::compute_desired::ComputeDesired>,
        desired_expires_at: Option<DateTime<Utc>>,
    ) -> DoPreDeployExecution {
        if !valid_identifier(&op.worker_id) {
            return DoPreDeployExecution::Terminal(fail(op, "invalid workerId"));
        }
        let Some(deadline) = op.expires_at else {
            return DoPreDeployExecution::Terminal(fail(op, "missing expiresAt"));
        };
        let now_epoch = Utc::now().timestamp();
        if now_epoch >= deadline {
            return DoPreDeployExecution::Terminal(expired(op));
        }
        let operation = match Self::parse_operation(op) {
            Ok(parsed) => parsed,
            Err(ack) => return DoPreDeployExecution::Terminal(ack),
        };
        if op.resource_key != operation.unique_key() {
            return DoPreDeployExecution::Terminal(fail(op, "resourceKey mismatch"));
        }
        let Some(desired) = desired else {
            return DoPreDeployExecution::Terminal(fail(op, "no desired installed"));
        };
        let now = Utc::now();
        if desired_expires_at.is_none_or(|expires| now >= expires) {
            return DoPreDeployExecution::Terminal(fail(op, "desired.expired"));
        }
        let Some((tenant_id, worker)) = desired
            .tenants
            .iter()
            .flat_map(|t| t.workers.iter().map(move |w| (t.tenant_id.as_str(), w)))
            .find(|(_, w)| w.worker_id == op.worker_id)
        else {
            return DoPreDeployExecution::Terminal(fail(op, "worker.undeployed"));
        };
        if !worker
            .durable_object_classes
            .iter()
            .any(|class| class.unique_key == operation.unique_key())
        {
            return DoPreDeployExecution::Terminal(fail(op, "class.undeclared"));
        }
        let Some(pod_id) = self.pod_for(tenant_id, &op.worker_id) else {
            return DoPreDeployExecution::Terminal(fail(op, "no pod available"));
        };
        let Some(base) = self.pods.get(&pod_id).cloned() else {
            return DoPreDeployExecution::Terminal(fail(op, "no pod available"));
        };

        let (path, request, op_timeout) = match &operation {
            Operation::List(payload) => (
                "/v1/do/pre-deploy-snapshots",
                serde_json::json!({
                    "tenantId": tenant_id,
                    "workerId": op.worker_id,
                    "uniqueKey": payload.unique_key,
                }),
                self.timeout,
            ),
            Operation::Restore(payload) => (
                "/v1/do/pre-deploy-restore",
                serde_json::json!({
                    "tenantId": tenant_id,
                    "workerId": op.worker_id,
                    "uniqueKey": payload.unique_key,
                    "epoch": payload.epoch,
                    "seq": payload.seq,
                    "confirm": payload.confirm,
                }),
                if payload.confirm {
                    self.restore_timeout
                } else {
                    self.timeout
                },
            ),
        };
        let (status, body) = match self.post(&base, path, request, op_timeout).await {
            Ok(pair) => pair,
            Err((e, unconsumed)) => {
                // A connect-phase failure proves the host never received the
                // request — nothing was consumed even for a confirmed
                // restore, so the op may honestly stay PENDING while the pod
                // finishes a restart. Anything later (connected, timed out,
                // body cut short) is ambiguous for the confirmed restore:
                // the host may already be driving the fenced restore. Do not
                // retry it implicitly; the terminal failure preserves the
                // journaled at-most-once boundary even when the host outcome
                // is unknowable from here.
                if unconsumed {
                    return DoPreDeployExecution::Defer;
                }
                return DoPreDeployExecution::Terminal(fail(op, &e));
            }
        };

        if provably_unconsumed(status, &body) {
            return DoPreDeployExecution::Defer;
        }
        match operation {
            Operation::List(payload) => {
                if status != 200 {
                    return DoPreDeployExecution::Terminal(fail(op, &host_error(status, &body)));
                }
                match parse_list_result(body, &payload.unique_key) {
                    Ok(result) => DoPreDeployExecution::Terminal(done(
                        op,
                        serde_json::to_value(result).unwrap_or_else(|_| serde_json::json!({})),
                    )),
                    Err(e) => DoPreDeployExecution::Terminal(fail(op, e)),
                }
            }
            Operation::Restore(payload) => {
                if status == 400
                    && body.get("confirmationRequired").and_then(|v| v.as_bool()) == Some(true)
                {
                    return match parse_confirmation(body) {
                        Ok(result) => DoPreDeployExecution::Terminal(done(
                            op,
                            serde_json::to_value(result).unwrap_or_else(|_| serde_json::json!({})),
                        )),
                        Err(e) => DoPreDeployExecution::Terminal(fail(op, e)),
                    };
                }
                if status != 200 {
                    return DoPreDeployExecution::Terminal(fail(op, &host_error(status, &body)));
                }
                match parse_restore_result(body, &payload.unique_key) {
                    // The outcome must name exactly the snapshot the op
                    // asked for — a mismatched echo means the answer does
                    // not belong to this request and must not be relayed
                    // as its result.
                    Ok(result) if result.epoch == payload.epoch && result.seq == payload.seq => {
                        DoPreDeployExecution::Terminal(done(
                            op,
                            serde_json::to_value(result).unwrap_or_else(|_| serde_json::json!({})),
                        ))
                    }
                    Ok(_) => DoPreDeployExecution::Terminal(fail(op, "restore outcome mismatch")),
                    Err(e) => DoPreDeployExecution::Terminal(fail(op, e)),
                }
            }
        }
    }
}

fn error_string(body: &serde_json::Value) -> Option<&str> {
    body.get("error").and_then(|v| v.as_str())
}

fn host_error(status: u16, body: &serde_json::Value) -> String {
    error_string(body)
        .map(bounded_error)
        .unwrap_or_else(|| format!("host status {status}"))
}

/// Typed negative answers made before any fence/freeze/restore work. They
/// prove nothing was consumed, so the op may honestly stay PENDING while the
/// newly assigned pod converges or the placement reservation clears.
fn provably_unconsumed(status: u16, body: &serde_json::Value) -> bool {
    matches!(
        (status, error_string(body)),
        (
            404,
            Some("unknown tenant" | "tenant declares no DO storage" | "class not in desired")
        ) | (
            409,
            Some("class is held by another host; fence or stop it first")
        ) | (409, Some("class is reserved for another operation"))
    )
}

fn parse_list_result(
    body: serde_json::Value,
    unique_key: &str,
) -> Result<PreDeploySnapshotListResult, &'static str> {
    #[derive(Deserialize)]
    struct HostList {
        ok: bool,
        snapshots: Vec<PreDeploySnapshot>,
    }
    let parsed: HostList =
        serde_json::from_value(body).map_err(|_| "invalid host list response")?;
    if !parsed.ok
        || parsed.snapshots.len() > 32
        || !parsed
            .snapshots
            .iter()
            .all(|snapshot| snapshot.valid_for_class(unique_key))
    {
        return Err("invalid host list response");
    }
    Ok(PreDeploySnapshotListResult {
        snapshots: parsed.snapshots,
    })
}

fn parse_confirmation(
    body: serde_json::Value,
) -> Result<PreDeployRestoreConfirmation, &'static str> {
    let parsed: PreDeployRestoreConfirmation =
        serde_json::from_value(body).map_err(|_| "invalid host confirmation response")?;
    if !parsed.valid() {
        return Err("invalid host confirmation response");
    }
    Ok(parsed)
}

fn parse_restore_result(
    body: serde_json::Value,
    unique_key: &str,
) -> Result<PreDeployRestoreResult, &'static str> {
    #[derive(Deserialize)]
    struct HostRestore {
        ok: bool,
        #[serde(flatten)]
        result: PreDeployRestoreResult,
    }
    let parsed: HostRestore =
        serde_json::from_value(body).map_err(|_| "invalid host restore response")?;
    if !parsed.ok || !parsed.result.valid_for_class(unique_key) {
        return Err("invalid host restore response");
    }
    Ok(parsed.result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::State;
    use axum::http::StatusCode;
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use serde_json::json;
    use std::sync::{Arc, Mutex};

    const KEY: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    #[derive(Clone)]
    struct FakeHost {
        calls: Arc<Mutex<Vec<(String, serde_json::Value)>>>,
        list_response: Arc<(StatusCode, serde_json::Value)>,
        restore_response: Arc<(StatusCode, serde_json::Value)>,
    }

    impl FakeHost {
        fn new(
            list_response: (StatusCode, serde_json::Value),
            restore_response: (StatusCode, serde_json::Value),
        ) -> Self {
            Self {
                calls: Arc::new(Mutex::new(Vec::new())),
                list_response: Arc::new(list_response),
                restore_response: Arc::new(restore_response),
            }
        }

        fn empty_list() -> Self {
            Self::new(
                (StatusCode::OK, json!({"ok": true, "snapshots": []})),
                (StatusCode::SERVICE_UNAVAILABLE, json!({"error": "unused"})),
            )
        }

        fn calls(&self) -> Vec<(String, serde_json::Value)> {
            self.calls.lock().unwrap().clone()
        }
    }

    async fn list_handler(
        State(host): State<FakeHost>,
        Json(body): Json<serde_json::Value>,
    ) -> (StatusCode, Json<serde_json::Value>) {
        host.calls.lock().unwrap().push(("list".to_string(), body));
        let (status, response) = &*host.list_response;
        (*status, Json(response.clone()))
    }

    async fn restore_handler(
        State(host): State<FakeHost>,
        Json(body): Json<serde_json::Value>,
    ) -> (StatusCode, Json<serde_json::Value>) {
        host.calls
            .lock()
            .unwrap()
            .push(("restore".to_string(), body));
        let (status, response) = &*host.restore_response;
        (*status, Json(response.clone()))
    }

    async fn spawn_host(host: FakeHost) -> String {
        let app = axum::Router::new()
            .route("/v1/do/pre-deploy-snapshots", post(list_handler))
            .route("/v1/do/pre-deploy-restore", post(restore_handler))
            .with_state(host);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}")
    }

    fn desired(from_worker_id: Option<&str>) -> snapshot_protocol::compute_desired::ComputeDesired {
        let mut class = json!({
            "className": "Counter",
            "uniqueKey": KEY,
            "enableSql": true
        });
        if let Some(from) = from_worker_id {
            class["fromWorkerId"] = json!(from);
        }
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
                    "durableObjectClasses": [class],
                    "quotas": {"cpuMs": 10, "memoryMb": 32, "outboundConnections": 4, "subrequests": 10},
                    "routes": []
                }]
            }]
        }))
        .unwrap()
    }

    fn op(kind: &str, payload: serde_json::Value) -> CellOp {
        CellOp {
            id: format!("op-{kind}"),
            seq: 7,
            kind: kind.to_string(),
            worker_id: "team:worker".to_string(),
            resource_key: KEY.to_string(),
            payload,
            tenant_id: None,
            expires_at: Some(Utc::now().timestamp() + 120),
        }
    }

    fn terminal(execution: DoPreDeployExecution) -> CellOpAck {
        match execution {
            DoPreDeployExecution::Terminal(ack) => ack,
            DoPreDeployExecution::Defer => panic!("expected terminal execution"),
        }
    }

    fn snapshot() -> serde_json::Value {
        json!({
            "epoch": 2,
            "seq": 1234567890_u64,
            "manifest": format!("do/{KEY}/2/snap-1234567890.json"),
            "files": 3,
            "bytes": 4096,
            "snapshotAtMs": 1234567000_u64,
            "pinnedAtMs": 1234567100_u64,
            "expiresAtMs": 123456789000_u64,
            "replacedVersion": "v-old",
            "version": "v-new",
            "writesLostMs": 890,
            "writesLostMsAtMs": 1234567890_u64,
            "hostOnly": "dropped"
        })
    }

    #[tokio::test]
    async fn list_relays_identity_and_returns_a_typed_snapshot_list() {
        let host = FakeHost::new(
            (
                StatusCode::OK,
                json!({"ok": true, "snapshots": [snapshot()], "hostOnly": "dropped"}),
            ),
            (StatusCode::SERVICE_UNAVAILABLE, json!({"error": "unused"})),
        );
        let base = spawn_host(host.clone()).await;
        let exec = DoPreDeployExecutor::new(
            &[("pod-0".into(), base)],
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .unwrap();
        let desired = desired(None);
        let ack = terminal(
            exec.execute(
                &op(DO_PRE_DEPLOY_SNAPSHOT_LIST_KIND, json!({"uniqueKey": KEY})),
                Some(&desired),
                Some(Utc::now() + chrono::Duration::minutes(5)),
            )
            .await,
        );
        assert_eq!(ack.status, "DONE");
        let result = ack.result.unwrap();
        assert_eq!(result["snapshots"].as_array().unwrap().len(), 1);
        assert_eq!(result["snapshots"][0]["writesLostMs"], 890);
        assert_eq!(result["snapshots"][0]["writesLostMsAtMs"], 1234567890_u64);
        assert!(result["snapshots"][0].get("hostOnly").is_none());
        assert!(result.get("hostOnly").is_none());
        let calls = host.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "list");
        assert_eq!(
            calls[0].1,
            json!({"tenantId":"team","workerId":"team:worker","uniqueKey":KEY})
        );
    }

    #[tokio::test]
    async fn unconfirmed_restore_returns_the_write_loss_estimate_as_done() {
        let host = FakeHost::new(
            (StatusCode::OK, json!({"ok": true, "snapshots": []})),
            (
                StatusCode::BAD_REQUEST,
                json!({
                    "error": "confirmation required",
                    "confirmationRequired": true,
                    "writesLostMs": 1234,
                    "snapshotAtMs": 1234567000_u64,
                    "replacedVersion": "v-old",
                    "version": "v-new",
                    "hostOnly": "dropped"
                }),
            ),
        );
        let base = spawn_host(host.clone()).await;
        let exec = DoPreDeployExecutor::new(
            &[("pod-0".into(), base)],
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .unwrap();
        let desired = desired(None);
        let ack = terminal(
            exec.execute(
                &op(
                    DO_PRE_DEPLOY_RESTORE_KIND,
                    json!({"uniqueKey": KEY, "epoch": 2, "seq": 1234567890_u64}),
                ),
                Some(&desired),
                Some(Utc::now() + chrono::Duration::minutes(5)),
            )
            .await,
        );
        assert_eq!(ack.status, "DONE");
        let result = ack.result.unwrap();
        assert_eq!(result["confirmationRequired"], true);
        assert_eq!(result["writesLostMs"], 1234);
        assert_eq!(result["snapshotAtMs"], 1234567000_u64);
        assert!(result.get("hostOnly").is_none());
        let calls = host.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].1["confirm"], false);
    }

    #[tokio::test]
    async fn confirmed_restore_relays_the_restore_outcome() {
        let host = FakeHost::new(
            (StatusCode::OK, json!({"ok": true, "snapshots": []})),
            (
                StatusCode::OK,
                json!({
                    "ok": true,
                    "epoch": 2,
                    "seq": 1234567890_u64,
                    "manifest": format!("do/{KEY}/2/snap-1234567890.json"),
                    "writesLostMs": 1234,
                    "replacedVersion": "v-old",
                    "version": "v-new",
                    "fencedEpoch": 4,
                    "resumedEpoch": 5,
                    "backupKept": true,
                    "hostOnly": "dropped"
                }),
            ),
        );
        let base = spawn_host(host.clone()).await;
        let exec = DoPreDeployExecutor::new(
            &[("pod-0".into(), base)],
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .unwrap();
        let desired = desired(None);
        let ack = terminal(
            exec.execute(
                &op(
                    DO_PRE_DEPLOY_RESTORE_KIND,
                    json!({
                        "uniqueKey": KEY,
                        "epoch": 2,
                        "seq": 1234567890_u64,
                        "confirm": true
                    }),
                ),
                Some(&desired),
                Some(Utc::now() + chrono::Duration::minutes(5)),
            )
            .await,
        );
        assert_eq!(ack.status, "DONE");
        let result = ack.result.unwrap();
        assert_eq!(result["fencedEpoch"], 4);
        assert_eq!(result["resumedEpoch"], 5);
        assert_eq!(result["backupKept"], true);
        assert_eq!(result["writesLostMs"], 1234);
        assert!(result.get("hostOnly").is_none());
        assert!(result.get("ok").is_none());
        let calls = host.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].1["confirm"], true);
    }

    #[tokio::test]
    async fn pod_exclusion_moves_the_relay_to_the_new_placement_pod() {
        let source_host = FakeHost::empty_list();
        let target_host = FakeHost::empty_list();
        let source_base = spawn_host(source_host.clone()).await;
        let target_base = spawn_host(target_host.clone()).await;
        let ids = vec!["pod-0".to_string(), "pod-1".to_string()];
        let first = crate::assign::rendezvous_pick("team", "team:worker", &ids)
            .unwrap()
            .to_string();
        let exclusions = Arc::new(crate::pod_exclusion::PodExclusions::open(None).unwrap());
        exclusions.exclude(&first, &ids).unwrap();
        let exec = DoPreDeployExecutor::new(
            &[("pod-0".into(), source_base), ("pod-1".into(), target_base)],
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .unwrap()
        .with_exclusions(exclusions);
        let desired = desired(None);
        let ack = terminal(
            exec.execute(
                &op(DO_PRE_DEPLOY_SNAPSHOT_LIST_KIND, json!({"uniqueKey": KEY})),
                Some(&desired),
                Some(Utc::now() + chrono::Duration::minutes(5)),
            )
            .await,
        );
        assert_eq!(ack.status, "DONE");
        let source_calls = source_host.calls();
        let target_calls = target_host.calls();
        assert_eq!(source_calls.len() + target_calls.len(), 1);
        let moved_to = if first == "pod-0" { "pod-1" } else { "pod-0" };
        let expected_calls = if moved_to == "pod-0" {
            source_calls.len()
        } else {
            target_calls.len()
        };
        assert_eq!(expected_calls, 1);
    }

    #[tokio::test]
    async fn transferred_class_lineage_still_uses_the_current_worker_declaration() {
        let host = FakeHost::empty_list();
        let base = spawn_host(host.clone()).await;
        let exec = DoPreDeployExecutor::new(
            &[("pod-0".into(), base)],
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .unwrap();
        let desired = desired(Some("team:old-worker"));
        let ack = terminal(
            exec.execute(
                &op(DO_PRE_DEPLOY_SNAPSHOT_LIST_KIND, json!({"uniqueKey": KEY})),
                Some(&desired),
                Some(Utc::now() + chrono::Duration::minutes(5)),
            )
            .await,
        );
        assert_eq!(ack.status, "DONE");
        assert_eq!(host.calls()[0].1["workerId"], "team:worker");
    }

    #[tokio::test]
    async fn undeclared_class_fails_closed_before_any_host_call() {
        let host = FakeHost::empty_list();
        let base = spawn_host(host.clone()).await;
        let exec = DoPreDeployExecutor::new(
            &[("pod-0".into(), base)],
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .unwrap();
        let desired = desired(None);
        let other = "b".repeat(64);
        let mut bad = op(
            DO_PRE_DEPLOY_SNAPSHOT_LIST_KIND,
            json!({"uniqueKey": other}),
        );
        bad.resource_key = other;
        let ack = terminal(
            exec.execute(
                &bad,
                Some(&desired),
                Some(Utc::now() + chrono::Duration::minutes(5)),
            )
            .await,
        );
        assert_eq!(ack.status, "FAILED");
        assert_eq!(ack.error.as_deref(), Some("class.undeclared"));
        assert!(host.calls().is_empty());
    }

    #[tokio::test]
    async fn connect_refused_defers_because_the_host_never_received_the_request() {
        // A bound-then-dropped listener leaves a port that refuses connections.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let exec = DoPreDeployExecutor::new(
            &[("pod-0".into(), format!("http://127.0.0.1:{port}"))],
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .unwrap();
        let desired = desired(None);
        for (kind, payload) in [
            (DO_PRE_DEPLOY_SNAPSHOT_LIST_KIND, json!({"uniqueKey": KEY})),
            (
                DO_PRE_DEPLOY_RESTORE_KIND,
                json!({
                    "uniqueKey": KEY,
                    "epoch": 2,
                    "seq": 1234567890_u64,
                    "confirm": true
                }),
            ),
        ] {
            let execution = exec
                .execute(
                    &op(kind, payload),
                    Some(&desired),
                    Some(Utc::now() + chrono::Duration::minutes(5)),
                )
                .await;
            assert_eq!(
                execution,
                DoPreDeployExecution::Defer,
                "{kind} must defer on connect-refused"
            );
        }
    }

    #[tokio::test]
    async fn pre_fence_placement_conflict_defers_without_journaling() {
        let host = FakeHost::new(
            (StatusCode::OK, json!({"ok": true, "snapshots": []})),
            (
                StatusCode::CONFLICT,
                json!({"error": "class is held by another host; fence or stop it first"}),
            ),
        );
        let base = spawn_host(host).await;
        let exec = DoPreDeployExecutor::new(
            &[("pod-0".into(), base)],
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .unwrap();
        let desired = desired(None);
        let execution = exec
            .execute(
                &op(
                    DO_PRE_DEPLOY_RESTORE_KIND,
                    json!({
                        "uniqueKey": KEY,
                        "epoch": 2,
                        "seq": 1234567890_u64,
                        "confirm": true
                    }),
                ),
                Some(&desired),
                Some(Utc::now() + chrono::Duration::minutes(5)),
            )
            .await;
        assert_eq!(execution, DoPreDeployExecution::Defer);
    }

    #[test]
    fn payload_validation_rejects_extra_fields_bad_keys_and_unsafe_numbers() {
        assert!(serde_json::from_value::<DoPreDeployListPayload>(
            json!({"uniqueKey": KEY, "tenantId": "team"})
        )
        .is_err());
        assert!(DoPreDeployListPayload {
            unique_key: "A".repeat(64)
        }
        .validate()
        .is_err());
        assert!(DoPreDeployRestorePayload {
            unique_key: KEY.into(),
            epoch: MAX_SAFE_INTEGER + 1,
            seq: 1,
            confirm: false,
        }
        .validate()
        .is_err());
    }

    // ---- wfops_tick integration: journaling + defer semantics ----

    #[derive(Clone)]
    struct PlaneState {
        ops: Vec<serde_json::Value>,
        acks: Arc<Mutex<Vec<serde_json::Value>>>,
    }

    async fn plane_ops(State(st): State<PlaneState>) -> Json<serde_json::Value> {
        Json(json!({"data": {"ops": st.ops}}))
    }

    async fn plane_ack(
        State(st): State<PlaneState>,
        Json(body): Json<serde_json::Value>,
    ) -> Json<serde_json::Value> {
        st.acks.lock().unwrap().push(body);
        Json(json!({"ok": true}))
    }

    async fn plane_server(
        ops: Vec<serde_json::Value>,
    ) -> (String, Arc<Mutex<Vec<serde_json::Value>>>) {
        let acks = Arc::new(Mutex::new(Vec::new()));
        let state = PlaneState {
            ops,
            acks: acks.clone(),
        };
        let app = Router::new()
            .route("/api/internal/clusters/cell-1/of/cell-ops", get(plane_ops))
            .route(
                "/api/internal/clusters/cell-1/of/cell-ops/ack",
                post(plane_ack),
            )
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://127.0.0.1:{port}/"), acks)
    }

    fn wire_op(id: &str, kind: &str, payload: serde_json::Value) -> serde_json::Value {
        json!({
            "id": id,
            "seq": 91,
            "kind": kind,
            "workerId": "team:worker",
            "resourceKey": KEY,
            "payload": payload,
            "expiresAt": Utc::now().timestamp() + 120,
        })
    }

    struct TickHarness {
        src: crate::wfops::HttpCellOpsSource,
        sink: crate::wfops::HttpCellOpsAckSink,
    }

    impl TickHarness {
        async fn new(plane: &str) -> Self {
            Self {
                src: crate::wfops::HttpCellOpsSource::new(
                    plane,
                    "cell-1",
                    "token",
                    Duration::from_secs(2),
                )
                .unwrap(),
                sink: crate::wfops::HttpCellOpsAckSink::new(
                    plane,
                    "cell-1",
                    "token",
                    Duration::from_secs(2),
                )
                .unwrap(),
            }
        }

        #[allow(clippy::too_many_arguments)]
        async fn tick(
            &self,
            exec: &DoPreDeployExecutor,
            seen: &mut crate::execset::SeenSet,
            executed: &mut crate::execset::ExecutedSet,
            desired: &snapshot_protocol::compute_desired::ComputeDesired,
        ) {
            crate::wfops::wfops_tick(
                &self.src,
                &self.sink,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                Some(exec),
                None,
                seen,
                executed,
                Some(desired),
                Some(Utc::now() + chrono::Duration::minutes(5)),
                &crate::d1ops::D1OrderGuard::default(),
                &mut crate::d1ops::D1LongOpTracker::default(),
                64,
            )
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn journaled_confirmed_restore_replays_on_redelivery_without_redriving() {
        let host = FakeHost::new(
            (StatusCode::OK, json!({"ok": true, "snapshots": []})),
            (
                StatusCode::OK,
                json!({
                    "ok": true,
                    "epoch": 2,
                    "seq": 1234567890_u64,
                    "manifest": format!("do/{KEY}/2/snap-1234567890.json"),
                    "writesLostMs": 1234,
                    "replacedVersion": "v-old",
                    "version": "v-new",
                    "fencedEpoch": 4,
                    "resumedEpoch": 5,
                    "backupKept": true
                }),
            ),
        );
        let base = spawn_host(host.clone()).await;
        let exec = DoPreDeployExecutor::new(
            &[("pod-0".into(), base)],
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .unwrap();
        let plane_op = wire_op(
            "op-restore-1",
            DO_PRE_DEPLOY_RESTORE_KIND,
            json!({
                "uniqueKey": KEY,
                "epoch": 2,
                "seq": 1234567890_u64,
                "confirm": true
            }),
        );
        let (plane, plane_acks) = plane_server(vec![plane_op]).await;
        let harness = TickHarness::new(&plane).await;
        let desired = desired(None);
        let dir = tempfile::tempdir().unwrap();
        let journal_path = dir.path().join("ops-executed.json");

        let mut seen: crate::execset::SeenSet = Default::default();
        let mut executed = crate::execset::ExecutedSet::load(journal_path.clone());
        harness
            .tick(&exec, &mut seen, &mut executed, &desired)
            .await;
        assert_eq!(host.calls().len(), 1);
        assert_eq!(plane_acks.lock().unwrap().len(), 1);

        // Redelivery after a restart: the durable journal replays the ack
        // and the host restore is never driven a second time.
        let mut seen: crate::execset::SeenSet = Default::default();
        let mut executed = crate::execset::ExecutedSet::load(journal_path);
        harness
            .tick(&exec, &mut seen, &mut executed, &desired)
            .await;
        assert_eq!(
            host.calls().len(),
            1,
            "journaled restore must never be re-driven"
        );
        assert_eq!(plane_acks.lock().unwrap().len(), 2);
        let acks = plane_acks.lock().unwrap();
        assert_eq!(acks[0]["acks"][0]["status"], "DONE");
        assert_eq!(acks[1]["acks"][0]["status"], "DONE");
        assert_eq!(acks[1]["acks"][0]["result"]["fencedEpoch"], 4);
    }

    #[tokio::test]
    async fn deferred_pre_fence_conflict_is_neither_acked_nor_journaled() {
        let host = FakeHost::new(
            (StatusCode::OK, json!({"ok": true, "snapshots": []})),
            (
                StatusCode::CONFLICT,
                json!({"error": "class is reserved for another operation"}),
            ),
        );
        let base = spawn_host(host.clone()).await;
        let exec = DoPreDeployExecutor::new(
            &[("pod-0".into(), base)],
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .unwrap();
        let plane_op = wire_op(
            "op-restore-defer",
            DO_PRE_DEPLOY_RESTORE_KIND,
            json!({
                "uniqueKey": KEY,
                "epoch": 2,
                "seq": 1234567890_u64,
                "confirm": true
            }),
        );
        let (plane, plane_acks) = plane_server(vec![plane_op]).await;
        let harness = TickHarness::new(&plane).await;
        let desired = desired(None);
        let mut seen: crate::execset::SeenSet = Default::default();
        let mut executed = crate::execset::ExecutedSet::memory();
        harness
            .tick(&exec, &mut seen, &mut executed, &desired)
            .await;
        // The host was asked (and proved nothing consumed), but the op
        // stays PENDING: no ack posted, no journal entry, not even a
        // process-local seen mark — it is re-pulled next tick.
        assert_eq!(host.calls().len(), 1);
        assert!(plane_acks.lock().unwrap().is_empty());
        assert!(executed.get("op-restore-defer").is_none());
    }
}
