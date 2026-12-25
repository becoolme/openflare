use super::*;
use crate::execset::{CellOp, ExecutedSet, SeenSet};
use crate::lease::{LeaseClaim, LeaseError, MemoryLeaseStore};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Duration as ChronoDuration;
use serde_json::json;
use std::sync::{Arc, Mutex};

fn desired() -> ComputeDesired {
    serde_json::from_value(json!({
        "schemaVersion": 1,
        "cellId": "cell-1",
        "revision": 3,
        "tenants": [{
            "tenantId": "team-a",
            "workers": [{
                "workerId": "team-a:w1", "name": "w1",
                "activeVersion": {
                    "versionId": "of_v1",
                    "artifactDigest": "a".repeat(64),
                    "compatibilityDate": "2024-01-01",
                    "compatibilityFlags": []
                },
                "bindings": [],
                "crons": [{"scheduleId": "c1", "expression": "15 3 * * *"}],
                "quotas": {"cpuMs": 10, "memoryMb": 32, "outboundConnections": 4, "subrequests": 10},
                "routes": []
            }]
        }]
    }))
    .unwrap()
}

fn desired_without_crons() -> ComputeDesired {
    let mut d = desired();
    d.tenants[0].workers[0].crons.clear();
    d
}

fn op(id: &str, payload: serde_json::Value, expires_at: Option<i64>) -> CellOp {
    CellOp {
        id: id.into(),
        seq: 77,
        kind: CRON_RUN_KIND.into(),
        worker_id: "team-a:w1".into(),
        resource_key: String::new(),
        payload,
        tenant_id: None,
        expires_at,
    }
}

fn future_expiry() -> Option<DateTime<Utc>> {
    Some(Utc::now() + ChronoDuration::minutes(5))
}

#[derive(Clone)]
struct HostState {
    hits: Arc<Mutex<Vec<(serde_json::Value, String)>>>,
    status: StatusCode,
    body: serde_json::Value,
}

async fn host_trigger(
    State(st): State<HostState>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> (StatusCode, Json<serde_json::Value>) {
    let key = headers
        .get("x-of-cron-idempotency-key")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let duplicate = {
        let mut hits = st.hits.lock().unwrap();
        let duplicate = hits.iter().any(|(_, prior)| prior == &key);
        hits.push((body, key));
        duplicate
    };
    if duplicate {
        return (
            StatusCode::OK,
            Json(json!({"delivered": false, "duplicate": true})),
        );
    }
    (st.status, Json(st.body.clone()))
}

async fn host_server(
    status: StatusCode,
    body: serde_json::Value,
) -> (String, Arc<Mutex<Vec<(serde_json::Value, String)>>>) {
    let hits = Arc::new(Mutex::new(Vec::new()));
    let app = Router::new()
        .route("/v1/cron/trigger", post(host_trigger))
        .with_state(HostState {
            hits: hits.clone(),
            status,
            body,
        });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://127.0.0.1:{port}"), hits)
}

fn executor(host: &str) -> (CronRunExecutor, MemoryLeaseStore) {
    let lease = MemoryLeaseStore::default();
    let lease_dyn: Arc<dyn LeaseStore> = Arc::new(lease.clone());
    (
        CronRunExecutor::new(
            &[("pod-0".into(), host.into())],
            Duration::from_secs(3),
            lease_dyn,
            "ctrl-0",
            ChronoDuration::minutes(3),
        )
        .unwrap(),
        lease,
    )
}

fn terminal(execution: CronRunExecution) -> CellOpAck {
    match execution {
        CronRunExecution::Terminal(ack) => ack,
        CronRunExecution::Defer => panic!("expected terminal ack"),
    }
}

#[derive(Clone)]
struct ManualClock {
    now: Arc<Mutex<DateTime<Utc>>>,
}

impl ManualClock {
    fn new(now: DateTime<Utc>) -> Self {
        Self {
            now: Arc::new(Mutex::new(now)),
        }
    }

    fn get(&self) -> DateTime<Utc> {
        *self.now.lock().unwrap()
    }

    fn set(&self, now: DateTime<Utc>) {
        *self.now.lock().unwrap() = now;
    }
}

struct BlockingLease {
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
    claim: Mutex<Option<LeaseClaim>>,
}

impl BlockingLease {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            entered: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
            claim: Mutex::new(None),
        })
    }

    async fn wait_for_claim(&self) {
        self.entered.notified().await;
    }

    fn release_claim(&self) {
        self.release.notify_one();
    }
}

#[async_trait::async_trait]
impl LeaseStore for BlockingLease {
    async fn claim(
        &self,
        holder: &str,
        ttl: ChronoDuration,
        now: DateTime<Utc>,
    ) -> Result<LeaseOutcome, LeaseError> {
        self.entered.notify_one();
        self.release.notified().await;
        let claim = LeaseClaim {
            holder: holder.into(),
            until: now + ttl,
            epoch: 7,
        };
        *self.claim.lock().unwrap() = Some(claim.clone());
        Ok(LeaseOutcome::Held(claim))
    }

    fn held(&self, claim: &LeaseClaim, now: DateTime<Utc>) -> bool {
        self.claim.lock().unwrap().as_ref().is_some_and(|current| {
            current.holder == claim.holder && current.epoch == claim.epoch && now < current.until
        })
    }
}

const BLOCKED_CLAIM_TEST_START_SECS: i64 = 4_000_000_000;

async fn execute_after_claim_time_jump(
    op_valid_for_secs: i64,
    desired_valid_for_secs: i64,
    advance_by_secs: i64,
    lease_ttl_ms: i64,
) -> (
    CronRunExecution,
    Arc<Mutex<Vec<(serde_json::Value, String)>>>,
) {
    let (host, hits) = host_server(
        StatusCode::OK,
        json!({"delivered": true, "outcome": "ok", "duplicate": false}),
    )
    .await;
    let start = DateTime::from_timestamp(BLOCKED_CLAIM_TEST_START_SECS, 0).unwrap();
    let clock = ManualClock::new(start);
    let lease = BlockingLease::new();
    let lease_dyn: Arc<dyn LeaseStore> = lease.clone();
    let mut exec = CronRunExecutor::new(
        &[("pod-0".into(), host)],
        Duration::from_secs(3),
        lease_dyn,
        "ctrl-0",
        ChronoDuration::milliseconds(lease_ttl_ms),
    )
    .unwrap();
    let exec_clock = clock.clone();
    exec.clock = Arc::new(move || exec_clock.get());

    let op = op(
        "op-blocked-claim",
        json!({"scheduleId": "c1"}),
        Some((start + ChronoDuration::seconds(op_valid_for_secs)).timestamp()),
    );
    let desired_expiry = Some(start + ChronoDuration::seconds(desired_valid_for_secs));
    let task = tokio::spawn(async move {
        let desired = desired();
        exec.execute(&op, Some(&desired), desired_expiry).await
    });
    tokio::time::timeout(Duration::from_secs(5), lease.wait_for_claim())
        .await
        .expect("execution did not reach the lease claim");
    clock.set(start + ChronoDuration::seconds(advance_by_secs));
    lease.release_claim();
    let execution = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("execution did not finish after the lease claim")
        .unwrap();
    (execution, hits)
}

#[tokio::test]
async fn op_expiring_during_lease_claim_is_expired_without_dispatch() {
    let (execution, hits) = execute_after_claim_time_jump(10, 3_600, 11, 3_600_000).await;
    let ack = terminal(execution);
    assert_eq!(ack.status, "EXPIRED");
    assert_eq!(ack.error.as_deref(), Some("dispatch deadline passed"));
    assert!(hits.lock().unwrap().is_empty());
}

#[tokio::test]
async fn desired_expiring_during_lease_claim_fails_without_dispatch() {
    let (execution, hits) = execute_after_claim_time_jump(3_600, 10, 11, 3_600_000).await;
    let ack = terminal(execution);
    assert_eq!(ack.status, "FAILED");
    assert_eq!(ack.error.as_deref(), Some("desired.expired"));
    assert!(hits.lock().unwrap().is_empty());
}

#[tokio::test]
async fn valid_run_after_lease_claim_still_dispatches_once_with_stable_identity() {
    let (execution, hits) = execute_after_claim_time_jump(3_600, 3_600, 1, 3_600_000).await;
    let ack = terminal(execution);
    assert_eq!(ack.status, "DONE");
    let expected_scheduled_time = DateTime::from_timestamp(
        BLOCKED_CLAIM_TEST_START_SECS + 3_600 - CRON_RUN_DEFAULT_TTL_SECS,
        0,
    )
    .unwrap()
    .to_rfc3339_opts(SecondsFormat::Millis, true);
    assert_eq!(
        ack.result.unwrap()["scheduledTime"],
        expected_scheduled_time
    );

    let hits = hits.lock().unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(
        hits[0].0["scheduleId"],
        manual_schedule_slot("op-blocked-claim")
    );
    assert_eq!(hits[0].0["scheduledTime"], expected_scheduled_time);
    assert_eq!(
        hits[0].1,
        format!(
            "team-a:w1:of_v1:{}:{}",
            manual_schedule_slot("op-blocked-claim"),
            expected_scheduled_time
        )
    );
}

#[tokio::test]
async fn lease_loss_after_claim_still_defers_without_dispatch() {
    let (execution, hits) = execute_after_claim_time_jump(3_600, 3_600, 2, 1_500).await;
    assert_eq!(execution, CronRunExecution::Defer);
    assert!(hits.lock().unwrap().is_empty());
}

#[tokio::test]
async fn schedule_run_dispatches_real_trigger_with_independent_manual_slot() {
    let (host, hits) = host_server(
        StatusCode::OK,
        json!({"delivered": true, "outcome": "ok", "duplicate": false}),
    )
    .await;
    let (exec, _lease) = executor(&host);
    let op = op(
        "op-manual-1",
        json!({"scheduleId": "c1"}),
        Some(Utc::now().timestamp() + 120),
    );
    let ack = terminal(exec.execute(&op, Some(&desired()), future_expiry()).await);
    assert_eq!(ack.status, "DONE");
    let result = ack.result.unwrap();
    assert_eq!(result["delivered"], true);
    assert_eq!(result["outcome"], "ok");
    assert_eq!(result["cron"], "15 3 * * *");
    assert!(result["scheduledTime"].as_str().unwrap().contains('T'));

    let hits = hits.lock().unwrap();
    assert_eq!(hits.len(), 1);
    let (body, key) = &hits[0];
    assert_eq!(body["tenantId"], "team-a");
    assert_eq!(body["workerId"], "team-a:w1");
    assert_eq!(body["versionId"], "of_v1");
    assert_eq!(body["cron"], "15 3 * * *");
    assert_eq!(body["scheduleId"], manual_schedule_slot("op-manual-1"));
    assert!(body["scheduleId"].as_str().unwrap().starts_with("manual!"));
    assert_ne!(body["scheduleId"], "c1");
    assert_eq!(body["scheduledTime"], result["scheduledTime"]);
    assert!(body["leaseEpoch"].as_u64().unwrap() >= 1);
    let expected_key = format!(
        "{}:{}:{}:{}",
        body["workerId"].as_str().unwrap(),
        body["versionId"].as_str().unwrap(),
        body["scheduleId"].as_str().unwrap(),
        body["scheduledTime"].as_str().unwrap()
    );
    assert_eq!(key, &expected_key);
    // The manual namespace is outside the signed schedule-id grammar, so
    // automatic minute slots cannot collide with it even by configuration.
    assert!(manual_schedule_slot("op-manual-1").contains('!'));
}

#[tokio::test]
async fn same_op_reuses_exact_host_idempotency_key_across_attempts() {
    let (host, hits) =
        host_server(StatusCode::OK, json!({"delivered": true, "outcome": "ok"})).await;
    let (exec, _lease) = executor(&host);
    let deadline = Utc::now().timestamp() + CRON_RUN_DEFAULT_TTL_SECS;
    let op = op("op-stable-key", json!({"scheduleId": "c1"}), Some(deadline));
    let first = terminal(exec.execute(&op, Some(&desired()), future_expiry()).await);
    assert_eq!(first.status, "DONE");

    // Directly re-executing simulates the worst crash-before-journal
    // fallback. The deterministic op-minting time makes the host see
    // the exact same key, so its dedupe — not luck — prevents a second
    // scheduled() invocation. The executor honestly reports the duplicate
    // as an uncertain terminal failure rather than firing again.
    let second = terminal(exec.execute(&op, Some(&desired()), future_expiry()).await);
    assert_eq!(second.status, "FAILED");
    assert_eq!(
        second.error.as_deref(),
        Some("duplicate trigger outcome unknown")
    );
    let hits = hits.lock().unwrap();
    assert_eq!(hits.len(), 2);
    assert_eq!(hits[0].1, hits[1].1, "idempotency key must be stable");
    assert_eq!(hits[0].0["scheduledTime"], hits[1].0["scheduledTime"]);
    assert!(
        hits[0].0["scheduledTime"]
            .as_str()
            .unwrap()
            .ends_with(".000Z"),
        "op-minting time is second-precision: {:?}",
        hits[0].0["scheduledTime"]
    );
}

#[tokio::test]
async fn adhoc_expression_dispatches_on_worker_without_configured_crons() {
    let (host, hits) =
        host_server(StatusCode::OK, json!({"delivered": true, "outcome": "ok"})).await;
    let (exec, _lease) = executor(&host);
    let op = op(
        "op-adhoc",
        json!({"expression": "*/5 * * * *"}),
        Some(Utc::now().timestamp() + 120),
    );
    let ack = terminal(
        exec.execute(&op, Some(&desired_without_crons()), future_expiry())
            .await,
    );
    assert_eq!(ack.status, "DONE");
    assert_eq!(ack.result.unwrap()["cron"], "*/5 * * * *");
    assert_eq!(hits.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn ttl_expired_op_is_expired_without_dispatch() {
    let (host, hits) = host_server(StatusCode::OK, json!({"delivered": true})).await;
    let (exec, _lease) = executor(&host);
    let op = op(
        "op-expired",
        json!({"expression": "* * * * *"}),
        Some(Utc::now().timestamp() - 1),
    );
    let ack = terminal(exec.execute(&op, Some(&desired()), future_expiry()).await);
    assert_eq!(ack.status, "EXPIRED");
    assert!(hits.lock().unwrap().is_empty());
}

#[tokio::test]
async fn garbage_expression_and_bad_selector_shapes_fail_before_dispatch() {
    let (host, hits) = host_server(StatusCode::OK, json!({"delivered": true})).await;
    let (exec, _lease) = executor(&host);
    for payload in [
        json!({"expression": "not a cron"}),
        json!({"expression": "* * *"}),
        json!({"expression": "*/0 * * * *"}),
        json!({"scheduleId": "c1", "expression": "* * * * *"}),
        json!({}),
    ] {
        let op = op("op-bad", payload, Some(Utc::now().timestamp() + 120));
        let ack = terminal(exec.execute(&op, Some(&desired()), future_expiry()).await);
        assert_eq!(ack.status, "FAILED", "{:?}", ack.error);
    }
    assert!(hits.lock().unwrap().is_empty());
}

#[tokio::test]
async fn schedule_not_on_active_version_and_undeployed_worker_fail_honestly() {
    let (host, hits) = host_server(StatusCode::OK, json!({"delivered": true})).await;
    let (exec, _lease) = executor(&host);
    let missing = op(
        "op-missing-schedule",
        json!({"scheduleId": "other"}),
        Some(Utc::now().timestamp() + 120),
    );
    let ack = terminal(
        exec.execute(&missing, Some(&desired()), future_expiry())
            .await,
    );
    assert_eq!(ack.status, "FAILED");
    assert_eq!(ack.error.as_deref(), Some("schedule.not-configured"));

    let mut absent = op(
        "op-missing-worker",
        json!({"scheduleId": "c1"}),
        Some(Utc::now().timestamp() + 120),
    );
    absent.worker_id = "team-a:absent".into();
    let ack = terminal(
        exec.execute(&absent, Some(&desired()), future_expiry())
            .await,
    );
    assert_eq!(ack.status, "FAILED");
    assert_eq!(ack.error.as_deref(), Some("worker.undeployed"));
    assert!(hits.lock().unwrap().is_empty());
}

#[tokio::test]
async fn absent_or_expired_desired_fails_closed_without_dispatch() {
    let (host, hits) = host_server(StatusCode::OK, json!({"delivered": true})).await;
    let (exec, _lease) = executor(&host);
    let op = op(
        "op-desired",
        json!({"scheduleId": "c1"}),
        Some(Utc::now().timestamp() + 120),
    );
    assert_eq!(
        terminal(exec.execute(&op, None, future_expiry()).await).status,
        "FAILED"
    );
    let expired = Some(Utc::now() - ChronoDuration::seconds(1));
    let ack = terminal(exec.execute(&op, Some(&desired()), expired).await);
    assert_eq!(ack.status, "FAILED");
    assert_eq!(ack.error.as_deref(), Some("desired.expired"));
    assert!(hits.lock().unwrap().is_empty());
}

#[tokio::test]
async fn non_leader_defers_without_dispatch_ack_or_journalable_outcome() {
    let (host, hits) = host_server(StatusCode::OK, json!({"delivered": true})).await;
    let (exec, lease) = executor(&host);
    lease
        .claim("other-controller", ChronoDuration::minutes(3), Utc::now())
        .await
        .unwrap();
    let op = op(
        "op-nonleader",
        json!({"scheduleId": "c1"}),
        Some(Utc::now().timestamp() + 120),
    );
    assert_eq!(
        exec.execute(&op, Some(&desired()), future_expiry()).await,
        CronRunExecution::Defer
    );
    assert!(hits.lock().unwrap().is_empty());
}

#[tokio::test]
async fn host_typed_not_delivered_defers_but_facade_exception_is_done() {
    let op = op(
        "op-host",
        json!({"scheduleId": "c1"}),
        Some(Utc::now().timestamp() + 120),
    );

    let (host, _hits) = host_server(
        StatusCode::SERVICE_UNAVAILABLE,
        json!({"error": {"code": "OF_CRON_WORKER_NOT_READY"}}),
    )
    .await;
    let (exec, _lease) = executor(&host);
    assert_eq!(
        exec.execute(&op, Some(&desired()), future_expiry()).await,
        CronRunExecution::Defer
    );

    let (host, _hits) = host_server(
        StatusCode::BAD_GATEWAY,
        json!({"error": {"code": "OF_CRON_DELIVERY_FAILED"}, "outcome": "exception"}),
    )
    .await;
    let (exec, _lease) = executor(&host);
    let ack = terminal(exec.execute(&op, Some(&desired()), future_expiry()).await);
    assert_eq!(ack.status, "DONE");
    let result = ack.result.unwrap();
    assert_eq!(result["delivered"], true);
    assert_eq!(result["outcome"], "exception");
}

#[tokio::test]
async fn ambiguous_delivery_failure_is_terminal_and_never_retried() {
    let (host, hits) = host_server(
        StatusCode::BAD_GATEWAY,
        json!({"error": {"code": "OF_CRON_DELIVERY_FAILED"}}),
    )
    .await;
    let (exec, _lease) = executor(&host);
    let op = op(
        "op-ambiguous",
        json!({"scheduleId": "c1"}),
        Some(Utc::now().timestamp() + 120),
    );
    let ack = terminal(exec.execute(&op, Some(&desired()), future_expiry()).await);
    assert_eq!(ack.status, "FAILED");
    assert_eq!(hits.lock().unwrap().len(), 1);
}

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

async fn plane_server(ops: Vec<serde_json::Value>) -> (String, Arc<Mutex<Vec<serde_json::Value>>>) {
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
        "workerId": "team-a:w1",
        "resourceKey": "",
        "payload": payload,
        "expiresAt": Utc::now().timestamp() + 120,
    })
}

#[tokio::test]
async fn journaled_redelivery_replays_ack_without_refiring_trigger() {
    let (host, host_hits) =
        host_server(StatusCode::OK, json!({"delivered": true, "outcome": "ok"})).await;
    let (cron_exec, _lease) = executor(&host);
    let plane_op = wire_op("op-journal", CRON_RUN_KIND, json!({"scheduleId": "c1"}));
    let (plane, plane_acks) = plane_server(vec![plane_op]).await;
    let src =
        crate::wfops::HttpCellOpsSource::new(&plane, "cell-1", "token", Duration::from_secs(2))
            .unwrap();
    let sink =
        crate::wfops::HttpCellOpsAckSink::new(&plane, "cell-1", "token", Duration::from_secs(2))
            .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let journal_path = dir.path().join("ops-executed.json");
    let order = crate::d1ops::D1OrderGuard::default();
    let desired = desired();

    let mut seen: SeenSet = Default::default();
    let mut executed = ExecutedSet::load(journal_path.clone());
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
        Some(&cron_exec),
        None,
        crate::wfops::StandaloneCellOps::default(),
        None,
        None,
        None,
        &mut seen,
        &mut executed,
        Some(&desired),
        future_expiry(),
        &order,
        &mut crate::d1ops::D1LongOpTracker::default(),
        64,
    )
    .await
    .unwrap();
    assert_eq!(host_hits.lock().unwrap().len(), 1);
    assert_eq!(plane_acks.lock().unwrap().len(), 1);

    // Simulate a restart/redelivery: process-local dedup is empty, but
    // the durable journal still carries the outcome. The ack is replayed;
    // `/v1/cron/trigger` is not hit again.
    let mut seen: SeenSet = Default::default();
    let mut executed = ExecutedSet::load(journal_path);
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
        Some(&cron_exec),
        None,
        crate::wfops::StandaloneCellOps::default(),
        None,
        None,
        None,
        &mut seen,
        &mut executed,
        Some(&desired),
        future_expiry(),
        &order,
        &mut crate::d1ops::D1LongOpTracker::default(),
        64,
    )
    .await
    .unwrap();
    assert_eq!(host_hits.lock().unwrap().len(), 1);
    assert_eq!(plane_acks.lock().unwrap().len(), 2);
    let acks = plane_acks.lock().unwrap();
    assert_eq!(acks[0]["acks"][0]["status"], "DONE");
    assert_eq!(acks[1]["acks"][0]["status"], "DONE");
}

#[tokio::test]
async fn unknown_future_kind_is_left_pending_even_when_workflow_executor_exists() {
    let (host, host_hits) = host_server(StatusCode::OK, json!({"delivered": true})).await;
    let wf_exec =
        crate::wfops::WfOpsExecutor::new(&[("pod-0".into(), host.clone())], Duration::from_secs(2))
            .unwrap();
    let plane_op = wire_op("op-future", "FUTURE_KIND", json!({}));
    let (plane, plane_acks) = plane_server(vec![plane_op]).await;
    let src =
        crate::wfops::HttpCellOpsSource::new(&plane, "cell-1", "token", Duration::from_secs(2))
            .unwrap();
    let sink =
        crate::wfops::HttpCellOpsAckSink::new(&plane, "cell-1", "token", Duration::from_secs(2))
            .unwrap();
    let mut seen: SeenSet = Default::default();
    let mut executed = ExecutedSet::memory();
    let order = crate::d1ops::D1OrderGuard::default();
    crate::wfops::wfops_tick(
        &src,
        &sink,
        Some(&wf_exec),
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
        None,
        &mut seen,
        &mut executed,
        None,
        None,
        &order,
        &mut crate::d1ops::D1LongOpTracker::default(),
        64,
    )
    .await
    .unwrap();
    assert!(plane_acks.lock().unwrap().is_empty());
    assert!(host_hits.lock().unwrap().is_empty());
}
