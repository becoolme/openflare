//! Real HTTP e2e for the periodic cell report: a fake pod serves
//! `/metrics` + `/v1/introspect/instances`, a fake control plane captures
//! `/of/metrics`, and the reporter runs its production `HttpReportIo` against
//! both. No traits are mocked here.

use axum::extract::Json;
use axum::routing::{get, post};
use axum::Router;
use cell_controller::assign::{AssignedWorker, PodAssignment};
use cell_controller::report::{
    HttpReportIo, InstanceTarget, ReportIo, Reporter, MAX_INSTANCE_BYTES, MAX_SCRAPE_BYTES,
    REPORT_SCHEMA_VERSION,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

struct PodState {
    counter: AtomicU64,
}

async fn metrics(axum::extract::State(s): axum::extract::State<Arc<PodState>>) -> String {
    let c = s.counter.fetch_add(5, Ordering::SeqCst);
    format!(
        "process_start_time_seconds 1000\n\
         of_worker_requests_total{{worker_id=\"team:w\",status_class=\"2xx\"}} {c}\n\
         of_worker_request_duration_seconds_bucket{{worker_id=\"team:w\",le=\"0.005\"}} {c}\n\
         of_worker_request_duration_seconds_sum{{worker_id=\"team:w\"}} 0.1\n\
         of_worker_request_duration_seconds_count{{worker_id=\"team:w\"}} {c}\n\
         of_tenant_cpu_seconds_total{{tenant_id=\"team\"}} {c}\n\
         of_host_launches_total{{outcome=\"ready\",reason=\"none\"}} 1\n"
    )
}

async fn instances(Json(q): Json<Value>) -> Json<Value> {
    assert_eq!(q["tenantId"], "team");
    assert_eq!(q["workerId"], "team:w");
    Json(json!({
        "tenantId": "team",
        "workerId": "team:w",
        "classKey": q["classKey"],
        "declared": true,
        "instances": [{"id": "a".repeat(64), "bytes": 4096}],
        "storageBytes": 4096,
        "truncated": false,
        "sampledAtMs": 1000,
        "usage": {
            "processStartedAtMs": 1000,
            "workers": {
                "team:w": {
                    "Counter": {
                        "sqlRowsRead": 7,
                        "sqlRowsWritten": 2,
                        "kvRowsReadEstimated": 3,
                        "kvRowsWrittenEstimated": 1,
                        "deleteAllCalls": 1,
                        "alarmRowsWritten": 1,
                        "requests": {
                            "http": 4,
                            "rpc": 2,
                            "alarm": 1,
                            "wsUpgrade": 1,
                            "wsMessagesIn": 6
                        },
                        "activeSeconds": 1.5,
                        "complete": true
                    }
                }
            }
        }
    }))
}

async fn capture(
    axum::extract::State(pushes): axum::extract::State<Arc<Mutex<Vec<Value>>>>,
    Json(body): Json<Value>,
) -> axum::http::StatusCode {
    pushes.lock().unwrap().push(body);
    axum::http::StatusCode::OK
}

async fn serve(app: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

fn desired() -> Value {
    json!({
        "schemaVersion": 1,
        "cellId": "cell-1",
        "revision": 1,
        "tenants": [{
            "tenantId": "team",
            "workers": [{
                "workerId": "team:w",
                "name": "w",
                "activeVersion": {
                    "versionId": "v1",
                    "artifactDigest": "a".repeat(64),
                    "compatibilityDate": "2024-09-25",
                    "compatibilityFlags": []
                },
                "bindings": [{
                    "type": "d1", "name": "DB", "databaseId": "b".repeat(26),
                    "epoch": 1, "permissions": {"read": true, "write": true}
                }],
                "routes": [],
                "crons": [],
                "durableObjectClasses": [{
                    "className": "Counter", "uniqueKey": "c".repeat(64), "enableSql": true
                }],
                "workflows": [{
                    "name": "flow", "binding": "FLOW", "className": "Flow",
                    "uniqueKey": "d".repeat(64)
                }],
                "quotas": {"cpuMs": 50, "memoryMb": 128, "outboundConnections": 16, "subrequests": 50}
            }]
        }]
    })
}

#[tokio::test]
async fn reporter_pushes_real_http_metrics_and_instances() {
    let pod = serve(
        Router::new()
            .route("/metrics", get(metrics))
            .route("/v1/introspect/instances", post(instances))
            .with_state(Arc::new(PodState {
                counter: AtomicU64::new(10),
            })),
    )
    .await;
    let pushes = Arc::new(Mutex::new(Vec::new()));
    let plane = serve(
        Router::new()
            .route("/api/internal/clusters/{cell}/of/metrics", post(capture))
            .with_state(pushes.clone()),
    )
    .await;
    let io = cell_controller::report::HttpReportIo::new(
        &[("pod-0".to_string(), pod)],
        &plane,
        "cell-1",
        "token".into(),
        None,
        std::time::Duration::from_secs(5),
    )
    .unwrap();
    let mut reporter = Reporter::new(io, "cell-1");
    let desired: snapshot_protocol::compute_desired::ComputeDesired =
        serde_json::from_value(desired()).unwrap();
    let assignments = BTreeMap::from([(
        "pod-0".to_string(),
        PodAssignment {
            pod_id: "pod-0".into(),
            revision: 1,
            payload_digest: "a".repeat(64),
            envelope_digest: String::new(),
            generated_at: String::new(),
            workers: vec![AssignedWorker {
                tenant_id: "team".into(),
                worker_id: "team:w".into(),
            }],
        },
    )]);
    let first = reporter
        .tick(&desired, &assignments, 1_060_000)
        .await
        .unwrap();
    assert_eq!(first.pods, 1);
    assert_eq!(first.workflows, 1);
    assert_eq!(first.do_classes, 1);
    assert!(first.errors.is_empty(), "{:?}", first.errors);
    let second = reporter
        .tick(&desired, &assignments, 1_090_000)
        .await
        .unwrap();
    assert_eq!(second.pods, 1);

    let captured = pushes.lock().unwrap();
    assert_eq!(captured.len(), 2);
    assert_eq!(captured[0]["schemaVersion"], REPORT_SCHEMA_VERSION);
    assert_eq!(captured[0]["cellId"], "cell-1");
    assert_eq!(captured[0]["pods"][0]["workers"][0]["requests"], 10);
    assert_eq!(captured[0]["pods"][0]["windowMs"], 60_000);
    assert_eq!(captured[1]["pods"][0]["workers"][0]["requests"], 5);
    assert_eq!(captured[1]["pods"][0]["windowMs"], 30_000);
    let resources = &captured[1]["resources"];
    assert_eq!(
        resources["workflows"]["team:w"]["flow"]["instances"][0]["bytes"],
        4096
    );
    assert_eq!(
        resources["durableObjects"]["team:w"]["Counter"]["instances"][0]["id"],
        "a".repeat(64)
    );
    let usage = &captured[0]["resources"]["durableObjects"]["team:w"]["Counter"]["usage"];
    assert_eq!(usage["rowsRead"], 7, "{usage}");
    assert_eq!(usage["rowsWritten"], 3, "SQL + setAlarm rows: {usage}");
    assert_eq!(usage["kvRowsReadEstimated"], 3, "{usage}");
    assert_eq!(usage["deleteAllCalls"], 1, "{usage}");
    assert_eq!(usage["requests"]["wsMessagesIn"], 6, "{usage}");
    assert_eq!(usage["activeSeconds"], 1.5, "{usage}");
    assert_eq!(usage["complete"], true, "{usage}");
    // The second tick sees the same cumulative counters: a zero window.
    let second_usage = &captured[1]["resources"]["durableObjects"]["team:w"]["Counter"]["usage"];
    assert_eq!(second_usage["rowsRead"], 0, "{second_usage}");
    assert_eq!(second_usage["rowsWritten"], 0, "{second_usage}");
    assert_eq!(second_usage["activeSeconds"], 0.0, "{second_usage}");
}

// ======================= issue #598: bounded peer bodies =======================

fn pod_io(base: &str) -> HttpReportIo {
    HttpReportIo::new(
        &[("pod-0".to_string(), base.to_string())],
        "http://127.0.0.1:1",
        "cell-1",
        "token".into(),
        None,
        std::time::Duration::from_secs(5),
    )
    .unwrap()
}

fn instance_target() -> InstanceTarget {
    InstanceTarget {
        tenant_id: "team".into(),
        worker_id: "team:w".into(),
        name: "w".into(),
        class_name: "Counter".into(),
        class_key: "c".repeat(64),
    }
}

/// Serve one request answering with a declared Content-Length far above the
/// caller's cap, then hold the socket open without sending the body. A client
/// that checks the cap up front answers immediately; one that buffers first
/// blocks until its own timeout.
async fn serve_declared_oversized(declared: usize) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let Ok((mut sock, _)) = listener.accept().await else {
            return;
        };
        let mut req = [0u8; 4096];
        let _ = sock.read(&mut req).await;
        let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {declared}\r\n\r\n");
        if sock.write_all(head.as_bytes()).await.is_err() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    });
    format!("http://{addr}")
}

const BODY_CHUNK: usize = 8 * 1024;
const BODY_OFFERED: usize = 64 * 1024 * 1024;

/// Serve one request with an endless chunked body (no Content-Length), count
/// the bytes the writer managed to push, and report when the writer stopped.
async fn serve_chunked_overflow() -> (String, Arc<AtomicU64>, Arc<tokio::sync::Notify>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let written = Arc::new(AtomicU64::new(0));
    let stopped = Arc::new(tokio::sync::Notify::new());
    let written2 = written.clone();
    let stopped2 = stopped.clone();
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let Ok((mut sock, _)) = listener.accept().await else {
            return;
        };
        let mut req = [0u8; 4096];
        let _ = sock.read(&mut req).await;
        let head = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n";
        if sock.write_all(head).await.is_err() {
            stopped2.notify_one();
            return;
        }
        let frame = format!("{BODY_CHUNK:x}\r\n");
        let payload = vec![b'a'; BODY_CHUNK];
        let mut sent = 0usize;
        while sent < BODY_OFFERED {
            let ok = sock.write_all(frame.as_bytes()).await.is_ok()
                && sock.write_all(&payload).await.is_ok()
                && sock.write_all(b"\r\n").await.is_ok();
            if !ok {
                break; // the controller closed the connection at the cap
            }
            sent += BODY_CHUNK;
            written2.store(sent as u64, Ordering::SeqCst);
        }
        stopped2.notify_one();
    });
    (format!("http://{addr}"), written, stopped)
}

/// The reader must stop at the cap and drop the connection instead of
/// buffering the whole (unbounded) body and checking its size afterwards.
async fn assert_stopped_at_cap(written: &AtomicU64, stopped: &tokio::sync::Notify, cap: usize) {
    tokio::time::timeout(std::time::Duration::from_secs(2), stopped.notified())
        .await
        .expect("controller must drop the oversized body early");
    let sent = written.load(Ordering::SeqCst) as usize;
    assert!(
        sent >= cap,
        "the peer should have filled the cap before the abort: {sent}"
    );
    // Kernel socket buffers can absorb a few MiB past the cap, so allow a
    // wide margin; what matters is that the reader stopped far short of the
    // offered stream instead of buffering all of it.
    assert!(
        sent < BODY_OFFERED / 2,
        "body read ran past the cap: {sent} for cap {cap}"
    );
}

/// Issue #598: `/metrics` used `resp.bytes()` first, so a compromised pod
/// could make the controller buffer an arbitrary body. A chunked body (no
/// Content-Length to preflight) must be cut at `MAX_SCRAPE_BYTES`.
#[tokio::test]
async fn scrape_stops_a_chunked_metrics_body_at_the_cap() {
    let (base, written, stopped) = serve_chunked_overflow().await;
    let err = pod_io(&base).scrape("pod-0").await.unwrap_err();
    assert!(err.contains("too large"), "{err}");
    assert_stopped_at_cap(&written, &stopped, MAX_SCRAPE_BYTES).await;
}

/// A truthful Content-Length over the cap is refused before any body byte is
/// read, so the error arrives without waiting for the peer.
#[tokio::test]
async fn scrape_refuses_a_declared_oversized_body_before_reading() {
    let base = serve_declared_oversized(MAX_SCRAPE_BYTES + 1).await;
    let err = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        pod_io(&base).scrape("pod-0"),
    )
    .await
    .expect("preflight rejection must be immediate")
    .unwrap_err();
    assert!(err.contains("too large"), "{err}");
}

/// `read_instances` (per class from every tick) had the same buffering bug.
#[tokio::test]
async fn instances_refuse_a_declared_oversized_body_before_reading() {
    let base = serve_declared_oversized(MAX_INSTANCE_BYTES + 1).await;
    let err = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        pod_io(&base).instances("pod-0", &instance_target()),
    )
    .await
    .expect("preflight rejection must be immediate")
    .unwrap_err();
    assert!(err.contains("too large"), "{err}");
}

/// The alarm scan is the third per-class body; it must stop at the cap too.
#[tokio::test]
async fn alarms_stop_a_chunked_body_at_the_cap() {
    let (base, written, stopped) = serve_chunked_overflow().await;
    let err = pod_io(&base)
        .alarms("pod-0", &instance_target())
        .await
        .unwrap_err();
    assert!(err.contains("too large"), "{err}");
    assert_stopped_at_cap(&written, &stopped, MAX_INSTANCE_BYTES).await;
}
