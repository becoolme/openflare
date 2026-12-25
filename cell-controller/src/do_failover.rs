//! Durable Object cross-cell failover-fence cell-op.
//!
//! `DO_FAILOVER_FENCE` relays the control-plane failover decision to the
//! target cell host's loopback admin endpoint. The op payload names the
//! worker, class and lost cell only. Routing authority still comes from the
//! cell's installed signed `compute.desired`: the tenant id is resolved
//! there, the class must be declared there, and the pod is the same
//! exclusion-aware rendezvous placement used for delivery. The host resolves
//! the current placement epoch and reserves the class for its own holder.
//!
//! The host operation is deliberately idempotent. Its idempotency key does
//! not include an epoch, so a re-issued fence operation (or a repeated direct
//! host request) after a target-process restart renews the reservation for
//! the current same-cell process instead of failing on an operator-supplied
//! stale epoch/identity. A redelivery of the SAME cell op still replays the
//! journaled first outcome: once the worker has acquired the fenced epoch, a
//! blind re-fence would be indistinguishable from a live foreign holder.

use crate::control_auth::ControlAuth;
use crate::execset::{truncate_utf16, CellOp, CellOpAck};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use snapshot_protocol::compute_desired::MAX_IDENTIFIER_LEN;
use std::collections::BTreeMap;
use std::time::Duration;

pub const DO_FAILOVER_FENCE_KIND: &str = "DO_FAILOVER_FENCE";

pub fn is_do_failover_kind(kind: &str) -> bool {
    kind == DO_FAILOVER_FENCE_KIND
}

/// JSON numbers cross a TypeScript control-plane boundary. Reject values it
/// cannot represent exactly instead of letting two sides disagree on them.
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
const MAX_HOST_BODY_BYTES: usize = 64 * 1024;
const MAX_ERROR_DETAIL_CHARS: usize = 160;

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

fn valid_cell_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 63
        && id
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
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

/// Payload for `DO_FAILOVER_FENCE`. `resourceKey` on the enclosing op must
/// equal `classKey`; `workerId` must equal the enclosing op's worker id.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DoFailoverFencePayload {
    pub worker_id: String,
    pub class_key: String,
    pub lost_cell_id: String,
}

impl DoFailoverFencePayload {
    pub fn validate(&self) -> Result<(), &'static str> {
        if !valid_identifier(&self.worker_id) {
            return Err("invalid workerId");
        }
        if !valid_unique_key(&self.class_key) {
            return Err("invalid classKey");
        }
        if !valid_cell_id(&self.lost_cell_id) {
            return Err("invalid lostCellId");
        }
        Ok(())
    }
}

/// Executor result. `Defer` is used only for host answers that prove the
/// fence request was never consumed (the replacement pod is still converging
/// the signed desired document).
#[derive(Debug, PartialEq)]
pub enum DoFailoverExecution {
    Terminal(CellOpAck),
    Defer,
}

/// Relay executor over the loopback pod map. Cloneable so the long-lived ops
/// task can share one client and pod table.
#[derive(Clone)]
pub struct DoFailoverFenceExecutor {
    pods: BTreeMap<String, String>,
    http: reqwest::Client,
    timeout: Duration,
    exclusions: Option<std::sync::Arc<crate::pod_exclusion::PodExclusions>>,
}

/// Build the production relay from the file-channel pod specification. An
/// invalid pod map disables the capability rather than stranding ops.
pub fn production_executor(
    pods: &[crate::file_channel::FilePodSpec],
    timeout: Duration,
    exclusions: std::sync::Arc<crate::pod_exclusion::PodExclusions>,
) -> Option<DoFailoverFenceExecutor> {
    if pods.is_empty() {
        return None;
    }
    let entries: Vec<(String, String)> = pods
        .iter()
        .map(|pod| (pod.id.clone(), pod.readyz.clone()))
        .collect();
    match DoFailoverFenceExecutor::new(&entries, timeout) {
        Ok(executor) => Some(executor.with_exclusions(exclusions)),
        Err(error) => {
            tracing::error!(%error, "do failover executor init failed -- kind disabled");
            None
        }
    }
}

impl DoFailoverFenceExecutor {
    pub fn new(pods: &[(String, String)], timeout: Duration) -> Result<Self, String> {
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
            .map_err(|e| format!("do failover http client: {e}"))?;
        Ok(Self {
            pods: map,
            http,
            timeout,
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

    async fn post(
        &self,
        base: &str,
        req: &serde_json::Value,
        idem: &str,
    ) -> Result<(u16, serde_json::Value), String> {
        let builder = self
            .http
            .post(format!("{base}/v1/do/failover-fence"))
            .control_auth(base)
            .header("x-of-do-migrate-key", idem);
        let fetch = async move {
            let mut resp = builder
                .json(req)
                .send()
                .await
                .map_err(|e| format!("transport: {e}"))?;
            let status = resp.status().as_u16();
            let mut body = Vec::with_capacity(1024);
            loop {
                match resp.chunk().await {
                    Ok(Some(chunk)) => {
                        if body.len() + chunk.len() > MAX_HOST_BODY_BYTES {
                            return Err("host response too large".to_string());
                        }
                        body.extend_from_slice(&chunk);
                    }
                    Ok(None) => break,
                    Err(e) => return Err(format!("read body: {e}")),
                }
            }
            let value = serde_json::from_slice::<serde_json::Value>(&body)
                .map_err(|_| "host non-JSON response".to_string())?;
            Ok((status, value))
        };
        match tokio::time::timeout(self.timeout, fetch).await {
            Ok(out) => out,
            Err(_) => Err("request timeout".to_string()),
        }
    }

    /// Execute one op. `desired` and `desired_expires_at` must be the
    /// controller's installed signed snapshot read under one lock.
    pub async fn execute(
        &self,
        op: &CellOp,
        desired: Option<&snapshot_protocol::compute_desired::ComputeDesired>,
        desired_expires_at: Option<DateTime<Utc>>,
    ) -> DoFailoverExecution {
        if op.kind != DO_FAILOVER_FENCE_KIND {
            return DoFailoverExecution::Terminal(fail(op, "unknown op kind"));
        }
        if !valid_identifier(&op.worker_id) {
            return DoFailoverExecution::Terminal(fail(op, "invalid workerId"));
        }
        let Some(deadline) = op.expires_at else {
            return DoFailoverExecution::Terminal(fail(op, "missing expiresAt"));
        };
        if Utc::now().timestamp() >= deadline {
            return DoFailoverExecution::Terminal(expired(op));
        }
        let payload = match serde_json::from_value::<DoFailoverFencePayload>(op.payload.clone()) {
            Ok(payload) => payload,
            Err(_) => return DoFailoverExecution::Terminal(fail(op, "malformed payload")),
        };
        if let Err(error) = payload.validate() {
            return DoFailoverExecution::Terminal(fail(op, error));
        }
        if payload.worker_id != op.worker_id {
            return DoFailoverExecution::Terminal(fail(op, "workerId mismatch"));
        }
        if op.resource_key != payload.class_key {
            return DoFailoverExecution::Terminal(fail(op, "resourceKey mismatch"));
        }
        let Some(desired) = desired else {
            return DoFailoverExecution::Terminal(fail(op, "no desired installed"));
        };
        let now = Utc::now();
        if desired_expires_at.is_none_or(|expires| now >= expires) {
            return DoFailoverExecution::Terminal(fail(op, "desired.expired"));
        }
        let Some((tenant_id, worker)) = desired
            .tenants
            .iter()
            .flat_map(|t| t.workers.iter().map(move |w| (t.tenant_id.as_str(), w)))
            .find(|(_, w)| w.worker_id == op.worker_id)
        else {
            return DoFailoverExecution::Terminal(fail(op, "worker.undeployed"));
        };
        if !worker
            .durable_object_classes
            .iter()
            .any(|class| class.unique_key == payload.class_key)
        {
            return DoFailoverExecution::Terminal(fail(op, "class.undeclared"));
        }
        let Some(pod_id) = self.pod_for(tenant_id, &op.worker_id) else {
            return DoFailoverExecution::Terminal(fail(op, "no pod available"));
        };
        let Some(base) = self.pods.get(&pod_id).cloned() else {
            return DoFailoverExecution::Terminal(fail(op, "no pod available"));
        };

        let idem = format!(
            "{}:{}:{}:cell:{}",
            tenant_id, op.worker_id, payload.class_key, payload.lost_cell_id
        );
        let request = serde_json::json!({
            "tenantId": tenant_id,
            "workerId": op.worker_id,
            "uniqueKey": payload.class_key,
            "expectHolderCell": payload.lost_cell_id,
            "reserveForSelf": true,
        });
        let (status, body) = match self.post(&base, &request, &idem).await {
            Ok(pair) => pair,
            Err(_) => {
                return DoFailoverExecution::Terminal(fail(
                    op,
                    "internal: failover fence transport failed",
                ))
            }
        };

        if provably_unconsumed(status, &body) {
            return DoFailoverExecution::Defer;
        }
        match status {
            200 => match parse_fence_result(body) {
                Ok(result) => DoFailoverExecution::Terminal(done(op, result)),
                Err(error) => DoFailoverExecution::Terminal(fail(op, error)),
            },
            409 => {
                let detail = sanitized_host_error(&body)
                    .unwrap_or_else(|| "placement precondition failed".to_string());
                DoFailoverExecution::Terminal(fail(op, &format!("precondition: {detail}")))
            }
            503 => DoFailoverExecution::Terminal(fail(op, "store: object store unavailable")),
            _ => DoFailoverExecution::Terminal(fail(op, "internal: host failover fence failed")),
        }
    }
}

fn error_string(body: &serde_json::Value) -> Option<&str> {
    body.get("error").and_then(|v| v.as_str())
}

/// Typed negative answers made before any fence write. They prove nothing was
/// consumed, so the op may honestly stay pending while the replacement pod
/// converges the signed desired document.
fn provably_unconsumed(status: u16, body: &serde_json::Value) -> bool {
    status == 404
        && matches!(
            error_string(body),
            Some("unknown tenant" | "tenant declares no DO storage" | "class not in desired")
        )
}

/// Host preconditions are operator-visible diagnostics, not raw store errors:
/// keep one printable line, bound it, and never propagate response fields
/// such as `previousHolder`/`reservedFor`.
fn sanitized_host_error(body: &serde_json::Value) -> Option<String> {
    let raw = error_string(body)?.lines().next()?.trim();
    if raw.is_empty() || raw.len() > 512 {
        return None;
    }
    // Whitelist the fixed controller-form precondition strings. Unknown
    // text collapses to a generic diagnostic so a future host message can
    // never leak a placement holder, hostname, endpoint or store error into
    // the control-plane ACK.
    let detail = match raw {
        "cannot fence the serving host's own cell" => raw.to_string(),
        "record is held by another cell" => raw.to_string(),
        "already fenced and reserved for another cell" => raw.to_string(),
        value if value.starts_with("record at epoch ") => {
            truncate_utf16(value, MAX_ERROR_DETAIL_CHARS).0
        }
        _ => "placement precondition failed".to_string(),
    };
    Some(detail)
}

fn parse_fence_result(body: serde_json::Value) -> Result<serde_json::Value, &'static str> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct HostFence {
        ok: bool,
        fenced_epoch: Option<u64>,
        target_epoch: Option<u64>,
        already_fenced: bool,
        no_record: bool,
    }
    let parsed: HostFence =
        serde_json::from_value(body).map_err(|_| "internal: invalid host response")?;
    if !parsed.ok {
        return Err("internal: invalid host response");
    }
    let numbers_valid = match (parsed.fenced_epoch, parsed.target_epoch, parsed.no_record) {
        (None, None, true) => true,
        (Some(fenced), Some(target), false) => {
            fenced <= MAX_SAFE_INTEGER
                && target <= MAX_SAFE_INTEGER
                && fenced.checked_add(1) == Some(target)
        }
        _ => false,
    };
    if !numbers_valid {
        return Err("internal: invalid host response");
    }
    Ok(serde_json::json!({
        "fencedEpoch": parsed.fenced_epoch,
        "targetEpoch": parsed.target_epoch,
        "alreadyFenced": parsed.already_fenced,
        "noRecord": parsed.no_record,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use serde_json::json;
    use std::sync::{Arc, Mutex};

    const KEY: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    #[derive(Clone)]
    struct FakeHost {
        calls: Arc<Mutex<Vec<(String, serde_json::Value, Option<String>, Option<String>)>>>,
        response: Arc<(StatusCode, serde_json::Value)>,
    }

    impl FakeHost {
        fn new(response: (StatusCode, serde_json::Value)) -> Self {
            Self {
                calls: Arc::new(Mutex::new(Vec::new())),
                response: Arc::new(response),
            }
        }

        fn success() -> Self {
            Self::new((
                StatusCode::OK,
                json!({
                    "ok": true,
                    "fencedEpoch": 7,
                    "targetEpoch": 8,
                    "alreadyFenced": false,
                    "previousHolder": "cell-a:source-host:1:2",
                    "reservedFor": "cell-b:target-host:1:3",
                    "noRecord": false,
                    "futureField": "not relayed"
                }),
            ))
        }

        fn calls(&self) -> Vec<(String, serde_json::Value, Option<String>, Option<String>)> {
            self.calls.lock().unwrap().clone()
        }
    }

    async fn fence_handler(
        State(host): State<FakeHost>,
        headers: HeaderMap,
        Json(body): Json<serde_json::Value>,
    ) -> (StatusCode, Json<serde_json::Value>) {
        host.calls.lock().unwrap().push((
            "/v1/do/failover-fence".to_string(),
            body,
            headers
                .get("x-of-do-migrate-key")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string),
            headers
                .get(axum::http::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string),
        ));
        let (status, response) = &*host.response;
        (*status, Json(response.clone()))
    }

    async fn spawn_host(host: FakeHost) -> String {
        let app = Router::new()
            .route("/v1/do/failover-fence", post(fence_handler))
            .with_state(host);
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
            "cellId": "cell-b",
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

    fn op(payload: serde_json::Value) -> CellOp {
        CellOp {
            id: "op-failover".into(),
            seq: 7,
            kind: DO_FAILOVER_FENCE_KIND.into(),
            worker_id: "team:worker".into(),
            resource_key: KEY.into(),
            payload,
            tenant_id: None,
            expires_at: Some(Utc::now().timestamp() + 120),
        }
    }

    fn valid_payload() -> serde_json::Value {
        json!({
            "workerId": "team:worker",
            "classKey": KEY,
            "lostCellId": "cell-a"
        })
    }

    fn terminal(execution: DoFailoverExecution) -> CellOpAck {
        match execution {
            DoFailoverExecution::Terminal(ack) => ack,
            DoFailoverExecution::Defer => panic!("expected terminal execution"),
        }
    }

    async fn executor(base: String) -> DoFailoverFenceExecutor {
        DoFailoverFenceExecutor::new(&[("pod-0".into(), base)], Duration::from_secs(5)).unwrap()
    }

    #[test]
    fn production_executor_fail_closed_without_or_with_non_loopback_pods() {
        let exclusions =
            std::sync::Arc::new(crate::pod_exclusion::PodExclusions::open(None).unwrap());
        assert!(production_executor(&[], Duration::from_secs(1), exclusions.clone()).is_none());
        let specs = [crate::file_channel::FilePodSpec {
            id: "pod-0".into(),
            dir: "/tmp/unused".into(),
            readyz: "http://192.0.2.10:9091".into(),
        }];
        assert!(production_executor(&specs, Duration::from_secs(1), exclusions).is_none());
    }

    #[tokio::test]
    async fn relays_controller_form_and_returns_exact_public_result() {
        let host = FakeHost::success();
        let base = spawn_host(host.clone()).await;
        let token_dir = tempfile::tempdir().unwrap();
        std::fs::write(
            token_dir.path().join(crate::control_auth::TOKEN_FILE_NAME),
            "relay-token",
        )
        .unwrap();
        crate::control_auth::register_pod_dir(&base, token_dir.path());
        let exec = executor(base).await;
        let ack = terminal(
            exec.execute(
                &op(valid_payload()),
                Some(&desired()),
                Some(Utc::now() + chrono::Duration::minutes(5)),
            )
            .await,
        );
        assert_eq!(ack.status, "DONE");
        assert_eq!(
            ack.result.unwrap(),
            json!({
                "fencedEpoch": 7,
                "targetEpoch": 8,
                "alreadyFenced": false,
                "noRecord": false
            })
        );
        let calls = host.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "/v1/do/failover-fence");
        assert_eq!(
            calls[0].1,
            json!({
                "tenantId": "team",
                "workerId": "team:worker",
                "uniqueKey": KEY,
                "expectHolderCell": "cell-a",
                "reserveForSelf": true
            })
        );
        assert_eq!(
            calls[0].2.as_deref(),
            Some(format!("team:team:worker:{KEY}:cell:cell-a").as_str())
        );
        assert_eq!(calls[0].3.as_deref(), Some("Bearer relay-token"));
    }

    #[tokio::test]
    async fn no_record_result_keeps_null_epochs() {
        let host = FakeHost::new((
            StatusCode::OK,
            json!({
                "ok": true,
                "fencedEpoch": null,
                "targetEpoch": null,
                "alreadyFenced": false,
                "previousHolder": "",
                "reservedFor": "cell-b:host:1:3",
                "noRecord": true
            }),
        ));
        let base = spawn_host(host).await;
        let exec = executor(base).await;
        let ack = terminal(
            exec.execute(
                &op(valid_payload()),
                Some(&desired()),
                Some(Utc::now() + chrono::Duration::minutes(5)),
            )
            .await,
        );
        assert_eq!(ack.status, "DONE");
        assert_eq!(
            ack.result.unwrap(),
            json!({
                "fencedEpoch": null,
                "targetEpoch": null,
                "alreadyFenced": false,
                "noRecord": true
            })
        );
    }

    #[tokio::test]
    async fn conflict_store_internal_and_transport_statuses_map_to_typed_failures() {
        let desired = desired();
        let expiry = Some(Utc::now() + chrono::Duration::minutes(5));
        for (status, body, expected) in [
            (
                StatusCode::CONFLICT,
                json!({"error": "record is held by another cell"}),
                "precondition: record is held by another cell",
            ),
            (
                StatusCode::CONFLICT,
                json!({"error": "already fenced and reserved for cell-z:secret-host:1:2"}),
                "precondition: placement precondition failed",
            ),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error": "s3 endpoint credential detail"}),
                "store: object store unavailable",
            ),
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({"error": "panic detail"}),
                "internal: host failover fence failed",
            ),
        ] {
            let host = FakeHost::new((status, body));
            let base = spawn_host(host).await;
            let exec = executor(base).await;
            let ack = terminal(
                exec.execute(&op(valid_payload()), Some(&desired), expiry)
                    .await,
            );
            assert_eq!(ack.status, "FAILED");
            assert_eq!(ack.error.as_deref(), Some(expected), "status {status}");
        }

        // A bound-then-dropped listener leaves a port that refuses connections.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let exec = executor(format!("http://127.0.0.1:{port}")).await;
        let ack = terminal(
            exec.execute(&op(valid_payload()), Some(&desired), expiry)
                .await,
        );
        assert_eq!(ack.status, "FAILED");
        assert_eq!(
            ack.error.as_deref(),
            Some("internal: failover fence transport failed")
        );
    }

    #[tokio::test]
    async fn not_converged_host_answers_defer_without_a_terminal_ack() {
        let host = FakeHost::new((
            StatusCode::NOT_FOUND,
            json!({"error": "class not in desired"}),
        ));
        let base = spawn_host(host.clone()).await;
        let exec = executor(base).await;
        let execution = exec
            .execute(
                &op(valid_payload()),
                Some(&desired()),
                Some(Utc::now() + chrono::Duration::minutes(5)),
            )
            .await;
        assert_eq!(execution, DoFailoverExecution::Defer);
        assert_eq!(host.calls().len(), 1, "the host was consulted once");
    }

    #[tokio::test]
    async fn validation_and_signed_desired_checks_happen_before_any_host_call() {
        let host = FakeHost::success();
        let base = spawn_host(host.clone()).await;
        let exec = executor(base).await;
        let expiry = Some(Utc::now() + chrono::Duration::minutes(5));

        let mut wrong_worker = op(valid_payload());
        wrong_worker.payload["workerId"] = json!("team:other");
        let ack = terminal(exec.execute(&wrong_worker, Some(&desired()), expiry).await);
        assert_eq!(ack.error.as_deref(), Some("workerId mismatch"));

        let mut wrong_resource = op(valid_payload());
        wrong_resource.resource_key = "b".repeat(64);
        let ack = terminal(
            exec.execute(&wrong_resource, Some(&desired()), expiry)
                .await,
        );
        assert_eq!(ack.error.as_deref(), Some("resourceKey mismatch"));

        let mut wrong_class_payload = valid_payload();
        wrong_class_payload["classKey"] = json!("b".repeat(64));
        let mut wrong_class = op(wrong_class_payload);
        wrong_class.resource_key = "b".repeat(64);
        let ack = terminal(exec.execute(&wrong_class, Some(&desired()), expiry).await);
        assert_eq!(ack.error.as_deref(), Some("class.undeclared"));

        let ack = terminal(exec.execute(&op(valid_payload()), None, expiry).await);
        assert_eq!(ack.error.as_deref(), Some("no desired installed"));
        let ack = terminal(
            exec.execute(&op(valid_payload()), Some(&desired()), Some(Utc::now()))
                .await,
        );
        assert_eq!(ack.error.as_deref(), Some("desired.expired"));
        assert!(host.calls().is_empty(), "no rejected op reached the host");
    }

    #[derive(Clone)]
    struct PlaneState {
        op: serde_json::Value,
        acks: Arc<Mutex<Vec<serde_json::Value>>>,
    }

    async fn plane_ops(State(st): State<PlaneState>) -> Json<serde_json::Value> {
        Json(json!({"data": {"ops": [st.op]}}))
    }

    async fn plane_ack(
        State(st): State<PlaneState>,
        Json(body): Json<serde_json::Value>,
    ) -> Json<serde_json::Value> {
        st.acks.lock().unwrap().push(body);
        Json(json!({"ok": true}))
    }

    async fn plane_server(op: serde_json::Value) -> (String, Arc<Mutex<Vec<serde_json::Value>>>) {
        let acks = Arc::new(Mutex::new(Vec::new()));
        let app = Router::new()
            .route("/api/internal/clusters/cell-1/of/cell-ops", get(plane_ops))
            .route(
                "/api/internal/clusters/cell-1/of/cell-ops/ack",
                post(plane_ack),
            )
            .with_state(PlaneState {
                op,
                acks: acks.clone(),
            });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}/"), acks)
    }

    async fn tick_once(
        plane: &str,
        exec: &DoFailoverFenceExecutor,
        seen: &mut crate::execset::SeenSet,
        executed: &mut crate::execset::ExecutedSet,
        desired: &snapshot_protocol::compute_desired::ComputeDesired,
    ) {
        let src =
            crate::wfops::HttpCellOpsSource::new(plane, "cell-1", "token", Duration::from_secs(2))
                .unwrap();
        let sink =
            crate::wfops::HttpCellOpsAckSink::new(plane, "cell-1", "token", Duration::from_secs(2))
                .unwrap();
        crate::wfops::wfops_tick(
            &src,
            &sink,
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
            crate::wfops::StandaloneCellOps::default(),
            None,
            None,
            Some(exec),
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

    #[tokio::test]
    async fn journaled_terminal_result_replays_without_refencing_on_redelivery() {
        let host = FakeHost::success();
        let host_base = spawn_host(host.clone()).await;
        let exec = executor(host_base).await;
        let wire_op = json!({
            "id": "op-failover",
            "seq": 91,
            "kind": DO_FAILOVER_FENCE_KIND,
            "workerId": "team:worker",
            "resourceKey": KEY,
            "payload": valid_payload(),
            "expiresAt": Utc::now().timestamp() + 120,
        });
        let (plane, plane_acks) = plane_server(wire_op).await;
        let desired = desired();
        let dir = tempfile::tempdir().unwrap();
        let journal = dir.path().join("ops-executed.json");

        let mut seen = crate::execset::SeenSet::default();
        let mut executed = crate::execset::ExecutedSet::load(journal.clone());
        tick_once(&plane, &exec, &mut seen, &mut executed, &desired).await;
        assert_eq!(host.calls().len(), 1);
        assert_eq!(plane_acks.lock().unwrap().len(), 1);

        // Restarted controller, empty in-memory pull dedup, durable journal intact:
        // the redelivered row ACKs the stored outcome without another host fence.
        let mut seen = crate::execset::SeenSet::default();
        let mut executed = crate::execset::ExecutedSet::load(journal);
        tick_once(&plane, &exec, &mut seen, &mut executed, &desired).await;
        assert_eq!(
            host.calls().len(),
            1,
            "redelivery must not re-drive the fence"
        );
        assert_eq!(plane_acks.lock().unwrap().len(), 2);
        for ack in plane_acks.lock().unwrap().iter() {
            assert_eq!(ack["acks"][0]["status"], "DONE");
            assert_eq!(ack["acks"][0]["result"]["fencedEpoch"], 7);
        }
    }

    #[test]
    fn malformed_success_results_fail_closed() {
        for body in [
            json!({"ok":false,"fencedEpoch":1,"targetEpoch":2,"alreadyFenced":false,"noRecord":false}),
            json!({"ok":true,"fencedEpoch":1,"targetEpoch":3,"alreadyFenced":false,"noRecord":false}),
            json!({"ok":true,"fencedEpoch":null,"targetEpoch":null,"alreadyFenced":false,"noRecord":false}),
            json!({"ok":true,"fencedEpoch":1,"targetEpoch":null,"alreadyFenced":false,"noRecord":false}),
            json!({"ok":true,"fencedEpoch":9007199254740992_u64,"targetEpoch":9007199254740993_u64,"alreadyFenced":false,"noRecord":false}),
        ] {
            assert!(parse_fence_result(body).is_err());
        }
    }

    #[test]
    fn payload_validation_rejects_extra_fields_and_bad_shapes() {
        assert!(serde_json::from_value::<DoFailoverFencePayload>(
            json!({"workerId":"team:worker","classKey":KEY,"lostCellId":"cell-a","tenantId":"team"})
        )
        .is_err());
        for payload in [
            json!({"workerId":"team:worker","classKey":"A".repeat(64),"lostCellId":"cell-a"}),
            json!({"workerId":"team:worker","classKey":KEY,"lostCellId":"Cell-A"}),
            json!({"workerId":"team:worker","classKey":KEY,"lostCellId":"cell:a"}),
        ] {
            let parsed: DoFailoverFencePayload = serde_json::from_value(payload).unwrap();
            assert!(parsed.validate().is_err());
        }
    }
}
