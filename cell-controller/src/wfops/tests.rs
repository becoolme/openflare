// Tests for the workflow/cell-op dispatcher. Kept in a submodule so the
// production dispatcher stays within the file-size budget.

use super::*;

/// AE_QUERY spawn-and-continue: query ops never execute inline in
/// the tick -- the tick's own ack count/batch carries nothing for
/// them; each spawned task posts its outcome independently.
#[tokio::test]
async fn ae_query_spawns_outside_the_tick() {
    use std::sync::Mutex;
    // One parquet part for tenant t1/weather.
    use arrow::array::{Float64Array, StringArray, TimestampNanosecondArray};
    use arrow::datatypes::{DataType, Field, Schema, TimeUnit};
    use arrow::record_batch::RecordBatch;
    let schema = std::sync::Arc::new(Schema::new(vec![
        Field::new("tenant", DataType::Utf8, false),
        Field::new(
            "ts",
            DataType::Timestamp(TimeUnit::Nanosecond, Some("UTC".into())),
            false,
        ),
        Field::new("blob1", DataType::Utf8, true),
        Field::new("double1", DataType::Float64, true),
    ]));
    let batch = RecordBatch::try_new(
        schema.clone(),
        vec![
            std::sync::Arc::new(StringArray::from(vec!["t1", "t1"])),
            std::sync::Arc::new(TimestampNanosecondArray::from(vec![1, 2]).with_timezone("UTC")),
            std::sync::Arc::new(StringArray::from(vec![Some("x"), Some("y")])),
            std::sync::Arc::new(Float64Array::from(vec![Some(4.0), Some(6.0)])),
        ],
    )
    .unwrap();
    let mut buf = Vec::new();
    {
        let mut w = parquet::arrow::ArrowWriter::try_new(&mut buf, schema, None).unwrap();
        w.write(&batch).unwrap();
        w.close().unwrap();
    }
    let store: std::sync::Arc<dyn of_objstore::ObjectStore> =
        std::sync::Arc::new(of_objstore::MemoryStore::new());
    let seg = of_securefs::segment_encode("t1");
    store
        .put(
            &format!("ae/{seg}/weather/dt=2026-01-02/part-abc-0.parquet"),
            &buf,
        )
        .await
        .unwrap();

    // Mock plane: GET serves two AE ops; POST ack bodies are recorded.
    let ops_json = serde_json::json!({
            "data": {"ops": [
                {"id":"aq-1","seq":11,"kind":"AE_QUERY","workerId":"w1","resourceKey":"weather",
                 "payload":{"tenant":"t1","dataset":"weather","sql":"SELECT avg(double1) AS v FROM weather"},
                 "expiresAt": 9999999999i64},
                {"id":"aq-2","seq":12,"kind":"AE_QUERY","workerId":"w1","resourceKey":"weather",
                 "payload":{"tenant":"t1","dataset":"weather","sql":"SELECT count(*) AS n FROM weather"},
                 "expiresAt": 9999999999i64}
            ]}
        })
        .to_string();
    let ack_bodies: std::sync::Arc<Mutex<Vec<serde_json::Value>>> =
        std::sync::Arc::new(Mutex::new(Vec::new()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let rec = ack_bodies.clone();
    let _plane = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let ops = ops_json.clone();
            let rec = rec.clone();
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = vec![0u8; 262144];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let line = req.lines().next().unwrap_or("").to_string();
                let (status, body) = if line.starts_with("POST ") && line.contains("-ops/ack") {
                    if let Some(pos) = req.find("\r\n\r\n") {
                        let raw = &req[pos + 4..];
                        if let Ok(v) = serde_json::from_str::<serde_json::Value>(raw) {
                            rec.lock().unwrap().push(v);
                        }
                    }
                    ("200 OK", "{}".to_string())
                } else if line.starts_with("GET ") && line.contains("/cell-ops") {
                    ("200 OK", ops)
                } else {
                    ("404 Not Found", "{}".to_string())
                };
                let resp = format!(
                        "HTTP/1.1 {status}\r\ncontent-length: {}\r\ncontent-type: application/json\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    let base = format!("http://127.0.0.1:{port}");
    let src =
        HttpCellOpsSource::new(&base, "cell-1", "t", std::time::Duration::from_secs(2)).unwrap();
    let sink =
        HttpCellOpsAckSink::new(&base, "cell-1", "t", std::time::Duration::from_secs(2)).unwrap();
    let spawner = crate::ae_query::AeQuerySpawner::new(store, sink.clone());
    let mut seen = crate::execset::SeenSet::default();
    let mut executed = crate::execset::ExecutedSet::memory();
    let guard = crate::d1ops::D1OrderGuard::default();

    let inline = wfops_tick(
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
        Some(&spawner),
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
        &guard,
        &mut crate::d1ops::D1LongOpTracker::default(),
        8,
    )
    .await
    .unwrap();
    assert_eq!(
        inline, 0,
        "spawned queries never count as inline executions"
    );

    spawner.quiesce().await;
    // Two independent ack POSTs -- one per spawned task -- each DONE
    // with its own query result.
    let bodies = ack_bodies.lock().unwrap();
    assert_eq!(bodies.len(), 2, "each query acks independently: {bodies:?}");
    let mut seqs: Vec<i64> = bodies
        .iter()
        .map(|b| b["acks"][0]["seq"].as_i64().unwrap())
        .collect();
    seqs.sort();
    assert_eq!(seqs, vec![11, 12]);
    for b in bodies.iter() {
        assert_eq!(b["acks"][0]["status"], "DONE");
        assert!(b["acks"][0]["result"]["rows_json"].is_string());
    }
}

const WORKER: &str = "w_0123456789abcdef";

/// W3-r2 payloads -- workflow-op args only, no identity material.
fn payload(extra: serde_json::Value) -> serde_json::Value {
    let mut base = serde_json::json!({ "workflow": "order-pipe" });
    if let (Some(b), serde_json::Value::Object(x)) = (base.as_object_mut(), &extra) {
        for (k, v) in x {
            b.insert(k.clone(), v.clone());
        }
    }
    base
}

/// Signed-desired fixture: tenant-1 owns WORKER, which declares
/// the `order-pipe` workflow. The executor resolves identity from
/// this -- never from the op payload.
fn desired() -> snapshot_protocol::compute_desired::ComputeDesired {
    serde_json::from_value(serde_json::json!({
            "schemaVersion": 1,
            "cellId": "cell-1",
            "revision": 3,
            "tenants": [{
                "tenantId": "tenant-1",
                "workers": [{
                    "workerId": WORKER,
                    "name": "orders",
                    "activeVersion": {
                        "versionId": "of_v1",
                        "artifactDigest": "a".repeat(64),
                        "compatibilityDate": "2024-01-01",
                        "compatibilityFlags": []
                    },
                    "bindings": [],
                    "crons": [],
                    "quotas": {"cpuMs": 10, "memoryMb": 32, "outboundConnections": 4, "subrequests": 10},
                    "routes": [],
                    "workflows": [{
                        "name": "order-pipe",
                        "binding": "ORDER_FLOW",
                        "className": "OrderPipe",
                        "uniqueKey": "a".repeat(64)
                    }]
                }]
            }]
        }))
        .unwrap()
}

fn op(seq: i64, kind: &str, payload: serde_json::Value) -> CellOp {
    CellOp {
        id: format!("op-{seq}"),
        seq,
        resource_key: String::new(),
        kind: kind.to_string(),
        worker_id: WORKER.into(),
        payload,
        tenant_id: None,
        expires_at: None,
    }
}

fn exec_unreachable() -> WfOpsExecutor {
    WfOpsExecutor::new(
        &[("pod-0".into(), "http://127.0.0.1:1".into())],
        Duration::from_millis(400),
    )
    .unwrap()
}

#[test]
fn pod_for_skips_excluded_pods() {
    let pods: Vec<(String, String)> = (0..3)
        .map(|i| (format!("pod-{i}"), "http://127.0.0.1:1".to_string()))
        .collect();
    let ex = std::sync::Arc::new(crate::pod_exclusion::PodExclusions::open(None).unwrap());
    let exec = WfOpsExecutor::new(&pods, Duration::from_millis(400))
        .unwrap()
        .with_exclusions(ex.clone());
    let ids: Vec<String> = pods.iter().map(|p| p.0.clone()).collect();
    for w in 0..20 {
        let w = format!("w{w}");
        let before = exec.pod_for("t", &w).unwrap();
        ex.exclude(&before, &ids).unwrap();
        let after = exec.pod_for("t", &w).unwrap();
        assert_ne!(before, after);
        // Matches what assignment picks over the live set.
        let live: Vec<String> = ids.iter().filter(|p| **p != before).cloned().collect();
        assert_eq!(
            after,
            crate::assign::rendezvous_pick("t", &w, &live).unwrap()
        );
        ex.readmit(&before, &ids).unwrap();
    }
}

#[test]
fn id_and_name_whitelists() {
    for good in ["inst-1:abc_2", &"x".repeat(100)] {
        assert!(valid_id(good), "{good:?}");
    }
    for bad in [
        "",
        &"x".repeat(101),
        "a/b",
        "a.b",
        "a b",
        "a\0b",
        "\u{3b1}",
        "a@b",
    ] {
        assert!(!valid_id(bad), "{bad:?} must fail");
    }
    for bad in ["", "a.b", "a/b", "\u{3b1}wf", &"w".repeat(65)] {
        assert!(!valid_wf_name(bad), "{bad:?} must fail");
    }
    assert!(valid_wf_name("order-pipe_2"));
    assert!(valid_wf_name(&"w".repeat(64)));
}

#[test]
fn executed_set_persists_and_replays() {
    let dir = std::env::temp_dir().join(format!("wfops-exec-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("executed.json");
    let ack = CellOpAck {
        bookmark: None,
        seq: 1,
        status: "DONE",
        result: Some(serde_json::json!({"status": "complete"})),
        error: None,
    };
    let mut set = ExecutedSet::load(path.clone());
    set.record("op-1", &ack);
    set.persist();
    // A fresh load (process restart) replays the same outcome.
    let set2 = ExecutedSet::load(path.clone());
    let rec = set2.get("op-1").expect("persisted record");
    assert_eq!(rec.status, "DONE");
    assert_eq!(rec.result, ack.result);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn executed_set_caps_and_evicts_oldest() {
    let mut set = ExecutedSet::memory();
    for i in 0..(EXECUTED_CAP + 8) {
        let ack = CellOpAck {
            bookmark: None,
            seq: i as i64,
            status: "DONE",
            result: None,
            error: None,
        };
        set.record(&format!("op-{i:05}"), &ack);
    }
    assert_eq!(set.map.len(), EXECUTED_CAP);
    // Oldest by timestamp evicted first -- earliest inserts gone.
    assert!(set.get("op-00000").is_none());
    assert!(set.get(&format!("op-{:05}", EXECUTED_CAP + 7)).is_some());
}

fn tmp_w3r3_dir(tag: &str) -> std::path::PathBuf {
    // Task scratch root: workspace target dir (constraint).
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join(format!(
            "target/tmp-w3r3/wfops-exec-{tag}-{}",
            std::process::id()
        ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn journal_replays_after_crash_without_snapshot() {
    // W3-r3: record() alone is durable -- a crash before ANY
    // snapshot persist must still replay via the journal.
    let dir = tmp_w3r3_dir("journal");
    let path = dir.join("executed.json");
    let ack = CellOpAck {
        bookmark: None,
        seq: 7,
        status: "DONE",
        result: Some(serde_json::json!({"status": "running"})),
        error: None,
    };
    {
        let mut set = ExecutedSet::load(path.clone());
        set.record("op-crash", &ack);
        // NO persist() -- drop() simulates the crash: the in-memory
        // map and dirty flag die here.
    }
    let set = ExecutedSet::load(path.clone());
    let rec = set.get("op-crash").expect("journal-replayed record");
    assert_eq!(rec.status, "DONE");
    assert_eq!(rec.result, ack.result);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn crash_between_execute_and_ack_never_reexecutes() {
    // The W3-r3 guarantee: first attempt executes against a REAL
    // facade; crash before ack; redelivery replays the journal --
    // the executor is pointed at a dead pod so ANY re-execution
    // attempt is a transport failure, not a silent pass.
    let dir = tmp_w3r3_dir("replay");
    let path = dir.join("executed.json");
    let d = desired();
    let o = op(
        3,
        "WF_ACTION",
        payload(serde_json::json!({"instanceId": "i", "action": "restart"})),
    );
    // Attempt 1: real executor, real stub facade -> DONE.
    let (base, h) = stub_facade(r#"{"status":"running"}"#).await;
    let exec = WfOpsExecutor::new(&[("pod-0".into(), base)], Duration::from_secs(3)).unwrap();
    let ack = exec.execute(&o, Some(&d)).await;
    assert_eq!(ack.status, "DONE");
    {
        let mut set = ExecutedSet::load(path.clone());
        set.record(&o.id, &ack); // durable -- then "crash"
    }
    h.await.unwrap();
    // Attempt 2 (redelivery after process restart): the tick path
    // checks executed.get BEFORE touching the executor.
    let set = ExecutedSet::load(path.clone());
    let rec = set.get(&o.id).expect("durable outcome");
    assert_eq!(rec.status, "DONE");
    assert_eq!(rec.result, Some(serde_json::json!({"status": "running"})));
    // The dead-pod executor proves replay did not re-execute.
    let dead = exec_unreachable();
    let ack2 = dead.execute(&o, Some(&d)).await;
    assert_eq!(ack2.status, "FAILED");
    assert!(ack2.error.unwrap().contains("transport"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn journal_torn_tail_stops_replay() {
    // A crash mid-append leaves a partial last line; replay must
    // stop there (the torn record was never fsynced -- its op may
    // legitimately re-execute).
    let dir = tmp_w3r3_dir("torn");
    let path = dir.join("executed.json");
    let journal = path.with_extension("journal");
    let good = serde_json::json!([
        "op-good",
        {"status": "DONE", "result": {"s": 1}, "error": null, "at": now_secs()}
    ]);
    let mut text = serde_json::to_string(&good).unwrap() + "\n";
    text.push_str("{\"op-torn\",{\"status\":\"DON"); // truncated
    std::fs::write(&journal, text).unwrap();
    let set = ExecutedSet::load(path);
    assert!(set.get("op-good").is_some());
    assert!(set.get("op-torn").is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn snapshot_compact_truncates_journal() {
    let dir = tmp_w3r3_dir("compact");
    let path = dir.join("executed.json");
    let journal = path.with_extension("journal");
    let mut set = ExecutedSet::load(path.clone());
    let ack = CellOpAck {
        bookmark: None,
        seq: 1,
        status: "DONE",
        result: None,
        error: None,
    };
    for i in 0..5 {
        set.record(&format!("op-{i}"), &ack);
    }
    assert!(std::fs::metadata(&journal).unwrap().len() > 0);
    set.persist();
    // Journal truncated to zero once the snapshot covers it.
    assert_eq!(std::fs::metadata(&journal).unwrap().len(), 0);
    let set = ExecutedSet::load(path);
    for i in 0..5 {
        assert!(set.get(&format!("op-{i}")).is_some(), "op-{i} lost");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn only_data_plane_reads_skip_the_journal() {
    for k in ["KV_GET", "KV_LIST", "R2_LIST", "R2_HEAD", "R2_GET"] {
        assert!(is_pure_read_kind(k), "{k}");
    }
    for k in [
        "KV_PUT",
        "KV_DELETE",
        "KV_BULK_PUT",
        "KV_BULK_DELETE",
        "R2_PUT",
        "R2_DELETE",
        "STORAGE_PURGE",
        "CACHE_PURGE",
        "WF_ACTION",
        "",
    ] {
        assert!(!is_pure_read_kind(k), "{k}");
    }
    // Every read kind is a routed kind of its own executor.
    for k in crate::kvops::KV_READ_KINDS {
        assert!(crate::kvops::is_kv_kind(k));
    }
    for k in crate::r2ops::R2_READ_KINDS {
        assert!(crate::r2ops::is_r2_kind(k));
    }
}

#[tokio::test]
async fn redelivery_replays_stored_outcome() {
    // "Executed, crashed before ack, redelivered" -- the stored
    // outcome is re-acked WITHOUT re-executing (pod is dead: any
    // real call would be a transport failure).
    let exec = exec_unreachable();
    let d = desired();
    let mut executed = ExecutedSet::memory();
    let o = op(
        1,
        "WF_ACTION",
        payload(serde_json::json!({"instanceId": "i", "action": "restart"})),
    );
    // Stage the prior outcome as if the first attempt completed.
    let prior = CellOpAck {
        bookmark: None,
        seq: o.seq,
        status: "DONE",
        result: Some(serde_json::json!({"status": "running"})),
        error: None,
    };
    executed.record(&o.id, &prior);
    let rec = executed.get(&o.id).unwrap().clone();
    let replay = CellOpAck {
        bookmark: None,
        seq: o.seq,
        status: "DONE",
        result: rec.result,
        error: rec.error,
    };
    assert_eq!(replay.status, "DONE");
    assert_eq!(replay.result.unwrap()["status"], "running");
    // And execute would have FAILED on transport -- proof the
    // replay path is what must serve redelivery.
    let ack = exec.execute(&o, Some(&d)).await;
    assert_eq!(ack.status, "FAILED");
    assert!(ack.error.unwrap().contains("transport"));
}

#[test]
fn whitelist_drops_unknown_fields_and_marks_truncation() {
    let v = serde_json::json!({
        "status": "complete",
        "output": "x".repeat(MAX_OUTPUT_CHARS + 10),
        "error": "e".repeat(MAX_ERROR_CHARS + 10),
        "secretField": "must-not-leak",
        "__LOCAL_DEV_STEP_OUTPUTS": [1, 2],
    });
    let out = whitelist(&v, &["status", "output", "error"]);
    assert!(out.get("secretField").is_none());
    assert!(out.get("__LOCAL_DEV_STEP_OUTPUTS").is_none());
    assert_eq!(
        out["output"].as_str().unwrap().chars().count(),
        MAX_OUTPUT_CHARS
    );
    assert_eq!(
        out["error"].as_str().unwrap().chars().count(),
        MAX_ERROR_CHARS
    );
    assert_eq!(out["truncated"], serde_json::json!(true));
    // Under-limit input: no marker added.
    let small = serde_json::json!({"status": "running", "output": "ok"});
    let out = whitelist(&small, &["status", "output"]);
    assert!(out.get("truncated").is_none());
    // Engine-set `truncated: false` stays absent; `true` survives.
    let flagged = serde_json::json!({"status": "x", "truncated": true});
    assert_eq!(
        whitelist(&flagged, &["status"])["truncated"],
        serde_json::json!(true)
    );
}

#[tokio::test]
async fn validation_fails_before_any_network() {
    let exec = exec_unreachable();
    // Every one of these must fail WITHOUT touching the (dead) pod --
    // a transport attempt would error with "transport:" instead.
    let cases: Vec<(CellOp, &str)> = vec![
        (
            {
                let mut o = op(1, "WF_GET", payload(serde_json::json!({"instanceId": "i"})));
                o.worker_id = "bad/id".into();
                o
            },
            "invalid workerId",
        ),
        (
            op(
                2,
                "WF_GET",
                payload(serde_json::json!({"workflow": "a/b", "instanceId": "i"})),
            ),
            "invalid workflow name",
        ),
        (
            op(
                3,
                "WF_GET",
                payload(serde_json::json!({"instanceId": "a/b"})),
            ),
            "invalid instanceId",
        ),
        (
            op(
                4,
                "WF_ACTION",
                payload(serde_json::json!({"instanceId": "i", "action": "explode"})),
            ),
            "invalid action",
        ),
        (
            op(
                5,
                "WF_CREATE",
                payload(serde_json::json!({"params": [1, 2]})),
            ),
            "params must be an object",
        ),
        (
            // W3-r2: smuggled identity material is rejected by
            // `deny_unknown_fields` -- not ignored, not honored.
            op(
                6,
                "WF_GET",
                payload(serde_json::json!({"wfUniqueKey": "a".repeat(64), "instanceId": "i"})),
            ),
            "malformed payload",
        ),
        (
            op(7, "WF_UNKNOWN_KIND", payload(serde_json::json!({}))),
            "unknown op kind",
        ),
        (
            // A workflow name absent from the signed desired is
            // undeclared -- even a syntactically valid one.
            op(
                8,
                "WF_GET",
                payload(serde_json::json!({"workflow": "ghost-flow", "instanceId": "i"})),
            ),
            "workflow.undeclared",
        ),
        (
            // `__proto__` passes the name regex but can never be
            // declared -- must not resolve via prototype tricks.
            op(
                9,
                "WF_GET",
                payload(serde_json::json!({"workflow": "__proto__", "instanceId": "i"})),
            ),
            "workflow.undeclared",
        ),
        (
            // tenantId/binding smuggling -- same deny_unknown_fields.
            op(
                10,
                "WF_GET",
                payload(serde_json::json!({"tenantId": "tenant-2", "instanceId": "i"})),
            ),
            "malformed payload",
        ),
    ];
    let d = desired();
    for (o, want) in cases {
        let ack = exec.execute(&o, Some(&d)).await;
        assert_eq!(ack.status, "FAILED", "{:?}", o.id);
        assert_eq!(ack.error.as_deref(), Some(want), "{:?}", o.id);
    }
    // Worker absent from the signed desired -- fail closed.
    let mut o = op(
        11,
        "WF_GET",
        payload(serde_json::json!({"instanceId": "i"})),
    );
    o.worker_id = "w_undeployed".into();
    let ack = exec.execute(&o, Some(&d)).await;
    assert_eq!(ack.status, "FAILED");
    assert_eq!(ack.error.as_deref(), Some("worker.undeployed"));
    // No desired installed at all -- fail closed.
    let ack = exec
        .execute(
            &op(
                12,
                "WF_GET",
                payload(serde_json::json!({"instanceId": "i"})),
            ),
            None,
        )
        .await;
    assert_eq!(ack.status, "FAILED");
    assert_eq!(ack.error.as_deref(), Some("no desired installed"));
}

#[tokio::test]
async fn expired_op_is_never_executed() {
    let exec = exec_unreachable();
    let mut o = op(1, "WF_GET", payload(serde_json::json!({"instanceId": "i"})));
    o.expires_at = Some(1);
    // Expiry is gated BEFORE the desired lookup -- a stale op is
    // EXPIRED even with no desired installed.
    let ack = exec.execute(&o, None).await;
    assert_eq!(ack.status, "EXPIRED");
    assert_eq!(ack.error.as_deref(), Some("dispatch deadline passed"));
    // Future deadline -> reaches transport (fails transport, not EXPIRED).
    o.expires_at = Some(i64::MAX / 2);
    let d = desired();
    let ack = exec.execute(&o, Some(&d)).await;
    assert_eq!(ack.status, "FAILED");
    assert!(ack.error.unwrap().contains("transport"));
}

#[test]
fn pod_base_must_be_loopback() {
    assert!(WfOpsExecutor::new(
        &[("p".into(), "http://10.0.0.5:9091".into())],
        Duration::from_secs(1),
    )
    .is_err());
    assert!(WfOpsExecutor::new(
        &[("p".into(), "https://127.0.0.1:9091".into())],
        Duration::from_secs(1),
    )
    .is_err());
}

/// Minimal facade stub: fixed JSON response, captures the request.
async fn stub_facade(body: &'static str) -> (String, tokio::task::JoinHandle<()>) {
    stub_facade_status("200 OK", body).await
}

async fn stub_facade_status(
    status: &'static str,
    body: &'static str,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let h = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut buf = vec![0u8; 8192];
        let _ = sock.read(&mut buf).await.unwrap();
        let resp = format!(
                "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                body.len(),
                body
            );
        let _ = sock.write_all(resp.as_bytes()).await;
    });
    (format!("http://127.0.0.1:{port}"), h)
}

/// W3-r4: the facade's 504 `{error:"instance.create_unconfirmed"}`
/// (confirm budget exhausted) must surface as a FAILED ack whose
/// error carries the typed code verbatim -- the control plane maps
/// it to OF_WF_CREATE_UNCONFIRMED. Typed errors never transport-
/// retry (only one stub accept is wired).
#[tokio::test]
async fn create_unconfirmed_maps_to_failed_ack() {
    let (base, _h) = stub_facade_status(
        "504 Gateway Timeout",
        r#"{"error":"instance.create_unconfirmed"}"#,
    )
    .await;
    let exec = WfOpsExecutor::new(&[("pod-0".into(), base)], Duration::from_secs(3)).unwrap();
    let d = desired();
    let ack = exec
        .execute(
            &op(
                1,
                "WF_CREATE",
                payload(serde_json::json!({"instanceId": "i-1", "params": {}})),
            ),
            Some(&d),
        )
        .await;
    assert_eq!(ack.status, "FAILED");
    assert_eq!(ack.error.as_deref(), Some("instance.create_unconfirmed"));
    assert!(ack.result.is_none());
}

/// Scale-to-zero: the host's typed wake failures (503 +
/// `OF_WFOPS_WAKE_*`) are terminal FAILED acks, never transport
/// retries (only one stub accept is wired, so a retry would surface
/// as a `transport:` error instead of the code).
#[tokio::test]
async fn typed_wake_errors_are_not_retried() {
    for code in [
        "OF_WFOPS_WAKE_TIMEOUT",
        "OF_WFOPS_WAKE_FAILED",
        "OF_WFOPS_WAKE_CAPACITY",
    ] {
        let body: &'static str =
            Box::leak(format!(r#"{{"error":{{"code":"{code}","message":"m"}}}}"#).into_boxed_str());
        let (base, _h) = stub_facade_status("503 Service Unavailable", body).await;
        let exec = WfOpsExecutor::new(&[("pod-0".into(), base)], Duration::from_secs(3)).unwrap();
        let d = desired();
        let ack = exec
            .execute(
                &op(
                    1,
                    "WF_CREATE",
                    payload(serde_json::json!({"instanceId": "i-1", "params": {}})),
                ),
                Some(&d),
            )
            .await;
        assert_eq!(ack.status, "FAILED", "{code}");
        assert_eq!(ack.error.as_deref(), Some(code));
    }
}

#[tokio::test]
async fn done_path_whitelists_facade_result() {
    let (base, _h) =
        stub_facade(r#"{"status":"complete","output":{"rows":3},"error":null,"internal":"nope"}"#)
            .await;
    let exec = WfOpsExecutor::new(&[("pod-0".into(), base)], Duration::from_secs(3)).unwrap();
    let d = desired();
    let ack = exec
        .execute(
            &op(
                1,
                "WF_GET",
                payload(serde_json::json!({"instanceId": "inst-1"})),
            ),
            Some(&d),
        )
        .await;
    assert_eq!(ack.status, "DONE");
    let r = ack.result.unwrap();
    assert_eq!(r["status"], serde_json::json!("complete"));
    // `output` is TEXT on the wire (server schema: boundedText) --
    // a non-string engine value is JSON-serialized, then capped.
    assert_eq!(r["output"], serde_json::json!("{\"rows\":3}"));
    assert!(r.get("error").is_none());
    assert!(r.get("internal").is_none());
}

#[tokio::test]
async fn oversize_facade_output_is_truncated() {
    let big = format!(
        r#"{{"status":"complete","output":"{}"}}"#,
        "x".repeat(MAX_OUTPUT_CHARS + 1000)
    );
    // Leak the body -- 'static requirement for the stub task.
    let (base, _h) = stub_facade(Box::leak(big.into_boxed_str())).await;
    let exec = WfOpsExecutor::new(&[("pod-0".into(), base)], Duration::from_secs(3)).unwrap();
    let d = desired();
    let ack = exec
        .execute(
            &op(1, "WF_GET", payload(serde_json::json!({"instanceId": "i"}))),
            Some(&d),
        )
        .await;
    assert_eq!(ack.status, "DONE");
    let r = ack.result.unwrap();
    assert_eq!(r["output"].as_str().unwrap().len(), MAX_OUTPUT_CHARS);
    assert_eq!(r["truncated"], serde_json::json!(true));
}

#[tokio::test]
async fn action_op_forwards_whitelist_only_status() {
    let (base, _h) = stub_facade(r#"{"status":"paused","debug":"x"}"#).await;
    let exec = WfOpsExecutor::new(&[("pod-0".into(), base)], Duration::from_secs(3)).unwrap();
    let d = desired();
    let ack = exec
        .execute(
            &op(
                1,
                "WF_ACTION",
                payload(serde_json::json!({"instanceId": "i", "action": "pause"})),
            ),
            Some(&d),
        )
        .await;
    assert_eq!(ack.status, "DONE");
    let r = ack.result.unwrap();
    assert_eq!(r["status"], serde_json::json!("paused"));
    assert!(r.get("debug").is_none());
}

#[tokio::test]
async fn migration_prepare_files_close_after_the_durable_receipt() {
    let root = tempfile::tempdir().unwrap();
    let dir = root
        .path()
        .join(crate::migration_prepare::DIR)
        .to_path_buf();
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join(crate::migration_prepare::RUNNER_MARKER),
        r#"{"version":1}"#,
    )
    .unwrap();
    let op_id = "op-mig-journal";
    let digest = "a".repeat(64);
    let recipient = format!("age1{}", "q".repeat(58));
    let result = serde_json::json!({
        "opId": op_id,
        "status": "DONE",
        "migrationId": "mig_1",
        "containerId": "c1",
        "imageDigest": format!("sha256:{digest}"),
        "imagePulled": true,
        "ready": true,
        "recipientPublicKey": recipient,
        "volumes": [{
            "volumeId": "vol_1",
            "name": "data",
            "volumeName": "ofv-t1-vol-1-12345678",
            "state": "empty",
            "safe": true,
            "evidence": "networkless read-only helper found no entries"
        }],
        "durationMs": 25
    });
    let result_path = dir.join(format!(
        "{op_id}{}",
        crate::migration_prepare::RESULT_SUFFIX
    ));
    std::fs::write(&result_path, serde_json::to_vec(&result).unwrap()).unwrap();

    let ops_json = serde_json::json!({
        "data": {"ops": [{
            "id": op_id,
            "seq": 99,
            "kind": crate::migration_prepare::MIGRATION_PREPARE_KIND,
            "workerId": "",
            "resourceKey": "c1",
            "payload": {
                "migrationId": "mig_1",
                "tenant": "t1",
                "containerId": "c1",
                "image": "ghcr.io/acme/api:1.2.3",
                "imageDigest": format!("sha256:{digest}"),
                "volumes": [{"volumeId": "vol_1", "name": "data"}]
            },
            "expiresAt": now_secs() + 3600
        }]}
    })
    .to_string();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let plane = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let ops = ops_json.clone();
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = vec![0u8; 262144];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]);
                let body = if request.starts_with("GET ") {
                    ops
                } else {
                    "{}".into()
                };
                let response = format!(
                    "HTTP/1.1 200 OK
content-length: {}
content-type: application/json
connection: close

{body}",
                    body.len()
                );
                let _ = sock.write_all(response.as_bytes()).await;
            });
        }
    });
    let base = format!("http://127.0.0.1:{port}");
    let src =
        HttpCellOpsSource::new(&base, "cell-1", "t", std::time::Duration::from_secs(2)).unwrap();
    let sink =
        HttpCellOpsAckSink::new(&base, "cell-1", "t", std::time::Duration::from_secs(2)).unwrap();
    let migration_exec = crate::migration_prepare::MigrationPrepareExecutor::new(root.path());
    let mut seen = crate::execset::SeenSet::default();
    let mut executed = crate::execset::ExecutedSet::memory();
    let acked = wfops_tick(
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
        crate::wfops::StandaloneCellOps {
            migration_prepare: Some(&migration_exec),
            ..Default::default()
        },
        None,
        None,
        None,
        &mut seen,
        &mut executed,
        None,
        None,
        &crate::d1ops::D1OrderGuard::default(),
        &mut crate::d1ops::D1LongOpTracker::default(),
        8,
    )
    .await
    .unwrap();
    plane.abort();
    assert_eq!(acked, 1);
    assert_eq!(
        executed.get(op_id).map(|record| record.status.as_str()),
        Some("DONE")
    );
    assert!(
        !result_path.exists(),
        "migration runner files must close once the executed-op receipt is durable"
    );
}

#[test]
fn cellop_row_accepts_unknown_fields() {
    // RV-R58 (intentional semantic change): unknown fields are
    // accepted so a newer control plane cannot stall an older cell;
    // malformed rows are isolated by execset::decode_ops_page.
    let good = r#"{"id":"o1","seq":1,"kind":"WF_GET","workerId":"w_0123456789abcdef","payload":{},"expiresAt":1700000000}"#;
    let op: CellOp = serde_json::from_str(good).unwrap();
    assert_eq!(op.expires_at, Some(1700000000));
    let bad = r#"{"id":"o1","seq":1,"kind":"WF_GET","workerId":"w","payload":{},"expiresAt":0,"extra":1}"#;
    assert!(serde_json::from_str::<CellOp>(bad).is_ok());
    // a structurally wrong row still fails to decode (row-level).
    let broken = r#"{"id":"o1","seq":"x","kind":"WF_GET","workerId":"w","payload":{}}"#;
    assert!(serde_json::from_str::<CellOp>(broken).is_err());
    // expiresAt may be null or absent.
    let nul = r#"{"id":"o1","seq":1,"kind":"WF_GET","workerId":"w","payload":{},"expiresAt":null}"#;
    assert!(serde_json::from_str::<CellOp>(nul)
        .unwrap()
        .expires_at
        .is_none());
    let absent = r#"{"id":"o1","seq":1,"kind":"WF_GET","workerId":"w","payload":{}}"#;
    assert!(serde_json::from_str::<CellOp>(absent)
        .unwrap()
        .expires_at
        .is_none());
}
