//! HTTP e2e for `/v1/introspect/instances`: the real control router resolves
//! a declared class dir from the serving tenant and returns the sqlite files.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use of_host::introspect;
use of_host::supervisor::{DoStorageView, TenantRegistry, TenantRuntime};
use std::collections::BTreeMap;
use tower::ServiceExt;

#[tokio::test]
async fn introspect_lists_declared_class_instances_over_http() {
    let tmp = tempfile::tempdir().unwrap();
    let key = "a".repeat(64);
    let dir = tmp.path().join("team:w").join(&key);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(format!("{}.sqlite", "b".repeat(64))), b"12345").unwrap();
    std::fs::write(dir.join(format!("{}.sqlite", "c".repeat(64))), b"12").unwrap();
    std::fs::write(dir.join(format!("{}.sqlite-wal", "b".repeat(64))), b"wal").unwrap();

    let registry = TenantRegistry::new();
    let rt = TenantRuntime::new("team");
    rt.set_do_storage_view(Some(DoStorageView {
        tenant_dir: tmp.path().to_path_buf(),
        worker_classes: BTreeMap::from([("team:w".to_string(), vec![key.clone()])]),
    }));
    registry.insert("team".into(), rt);

    let app = introspect::router(registry);
    let req = Request::builder()
        .method("POST")
        .uri("/v1/introspect/instances")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "tenantId": "team",
                "workerId": "team:w",
                "classKey": key,
            })
            .to_string(),
        ))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body: serde_json::Value =
        serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["declared"], true, "{body}");
    assert_eq!(body["instances"][0]["id"], "b".repeat(64));
    assert_eq!(body["instances"][0]["bytes"], 5);
    assert_eq!(body["instances"][1]["id"], "c".repeat(64));
    // main files + the wal sidecar
    assert_eq!(body["storageBytes"], 5 + 2 + 3);
    assert_eq!(body["truncated"], false);

    // Undeclared class: fast fail-closed answer, no filesystem probe.
    let req = Request::builder()
        .method("POST")
        .uri("/v1/introspect/instances")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "tenantId": "team",
                "workerId": "team:w",
                "classKey": "d".repeat(64),
            })
            .to_string(),
        ))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let body: serde_json::Value =
        serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["declared"], false, "{body}");
    assert_eq!(body["instances"].as_array().unwrap().len(), 0);

    #[cfg(unix)]
    {
        // A class dir symlinked outside the tenant root is refused, never listed.
        let tenant_root = tmp.path().join("tenant2");
        std::fs::create_dir_all(tenant_root.join("team2:w2")).unwrap();
        let outside = tmp.path().join("outside2");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join(format!("{}.sqlite", "f".repeat(64))), b"x").unwrap();
        let escape_key = "9".repeat(64);
        std::os::unix::fs::symlink(&outside, tenant_root.join("team2:w2").join(&escape_key))
            .unwrap();
        let registry2 = TenantRegistry::new();
        let rt2 = TenantRuntime::new("team2");
        rt2.set_do_storage_view(Some(DoStorageView {
            tenant_dir: tenant_root,
            worker_classes: BTreeMap::from([("team2:w2".to_string(), vec![escape_key.clone()])]),
        }));
        registry2.insert("team2".into(), rt2);
        let app2 = introspect::router(registry2.clone());
        let req = Request::builder()
            .method("POST")
            .uri("/v1/introspect/instances")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "tenantId": "team2",
                    "workerId": "team2:w2",
                    "classKey": escape_key,
                })
                .to_string(),
            ))
            .unwrap();
        let res = app2.oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
    }

    // Forged shapes never reach a path.
    for bad in [
        serde_json::json!({"tenantId": "team", "workerId": "../x", "classKey": "a".repeat(64)}),
        serde_json::json!({"tenantId": "team", "workerId": "team:w", "classKey": "A".repeat(64)}),
        serde_json::json!({"tenantId": "team", "workerId": "team:w", "classKey": "a".repeat(64), "path": "/etc/passwd"}),
    ] {
        let req = Request::builder()
            .method("POST")
            .uri("/v1/introspect/instances")
            .header("content-type", "application/json")
            .body(Body::from(bad.to_string()))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert!(
            matches!(
                res.status(),
                StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY
            ),
            "{bad}"
        );
    }
}

#[tokio::test]
async fn alarm_introspection_reads_the_device_alarm_over_http() {
    let tmp = tempfile::tempdir().unwrap();
    let key = "a".repeat(64);
    let dir = tmp.path().join("team:w").join(&key);
    std::fs::create_dir_all(&dir).unwrap();
    let id = "b".repeat(64);
    let conn = rusqlite::Connection::open(dir.join(format!("{id}.sqlite"))).unwrap();
    conn.execute_batch(
        "CREATE TABLE _cf_METADATA (key INTEGER PRIMARY KEY, value BLOB);\
         INSERT INTO _cf_METADATA VALUES (1, 1700000000123000000);",
    )
    .unwrap();
    drop(conn);

    let registry = TenantRegistry::new();
    let rt = TenantRuntime::new("team");
    rt.set_do_storage_view(Some(DoStorageView {
        tenant_dir: tmp.path().to_path_buf(),
        worker_classes: BTreeMap::from([("team:w".to_string(), vec![key.clone()])]),
    }));
    registry.insert("team".into(), rt);

    let app = introspect::router(registry);
    let req = Request::builder()
        .method("POST")
        .uri("/v1/introspect/alarms")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "tenantId": "team",
                "workerId": "team:w",
                "classKey": key,
            })
            .to_string(),
        ))
        .unwrap();
    let res = app.oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body: serde_json::Value =
        serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["instances"][0]["id"], id);
    assert_eq!(body["instances"][0]["alarmAtMs"], 1_700_000_000_123u64);
    assert_eq!(body["instances"][0]["alarmKnown"], true);
}

/// A scan that blocks on locked SQLite files must not occupy the tokio worker
/// thread that also serves `/readyz`. The test uses a current-thread runtime so
/// an inline scan would delay `/readyz` by the whole scan; with the scan on the
/// blocking pool, `/readyz` answers while the scan is still waiting.
#[tokio::test]
async fn a_blocked_scan_does_not_stall_readyz() {
    use of_host::status::{control_router, new_status};
    use of_host::supervisor::SwitchHoldParams;
    use std::time::{Duration, Instant};

    let tmp = tempfile::tempdir().unwrap();
    let key = "a".repeat(64);
    let dir = tmp.path().join("team:w").join(&key);
    std::fs::create_dir_all(&dir).unwrap();

    // EXCLUSIVE locks make every read-only alarm probe wait out its 100 ms
    // busy timeout. Six files keep the scan blocked for roughly 600 ms.
    let mut locks = Vec::new();
    for prefix in ["a", "b", "c", "d", "e", "f"] {
        let conn =
            rusqlite::Connection::open(dir.join(format!("{}.sqlite", prefix.repeat(64)))).unwrap();
        conn.execute_batch("CREATE TABLE _cf_METADATA (key INTEGER PRIMARY KEY, value BLOB);")
            .unwrap();
        conn.execute_batch("BEGIN EXCLUSIVE").unwrap();
        locks.push(conn);
    }

    let registry = TenantRegistry::new();
    let rt = TenantRuntime::new("team");
    rt.set_do_storage_view(Some(DoStorageView {
        tenant_dir: tmp.path().to_path_buf(),
        worker_classes: BTreeMap::from([("team:w".to_string(), vec![key.clone()])]),
    }));
    registry.insert("team".into(), rt);

    let status = new_status();
    status.write().unwrap().revision = Some(1);
    let app = control_router(status, registry, SwitchHoldParams::default());

    let scan_req = Request::builder()
        .method("POST")
        .uri("/v1/introspect/alarms")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({"tenantId": "team", "workerId": "team:w", "classKey": key})
                .to_string(),
        ))
        .unwrap();
    let started = Instant::now();
    let scan = tokio::spawn({
        let app = app.clone();
        async move { app.oneshot(scan_req).await }
    });
    // Give the scan a moment to reach the blocking pool and hit a lock.
    tokio::time::sleep(Duration::from_millis(20)).await;

    let ready = Request::builder()
        .uri("/readyz")
        .body(Body::empty())
        .unwrap();
    let res = tokio::time::timeout(Duration::from_millis(300), app.clone().oneshot(ready))
        .await
        .expect("readyz stalled behind the scan")
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(
        started.elapsed() < Duration::from_millis(300),
        "readyz answered only after {:?}",
        started.elapsed()
    );

    let res = scan.await.unwrap().unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body: serde_json::Value =
        serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["instances"].as_array().unwrap().len(), 6);

    drop(locks);
}

/// #464: the introspect view carries the host-process-cumulative DO
/// usage for the queried worker (keyed by class name) plus the
/// process start instant consumers use to detect host restarts.
#[tokio::test]
async fn introspect_publishes_cumulative_do_usage_with_process_start() {
    use of_host::do_usage::{DoRequestCounters, DoUsageCounters};
    let tmp = tempfile::tempdir().unwrap();
    let key = "a".repeat(64);
    let dir = tmp.path().join("team:w").join(&key);
    std::fs::create_dir_all(&dir).unwrap();

    let registry = TenantRegistry::new();
    let rt = TenantRuntime::new("team");
    rt.set_do_storage_view(Some(DoStorageView {
        tenant_dir: tmp.path().to_path_buf(),
        worker_classes: BTreeMap::from([("team:w".to_string(), vec![key.clone()])]),
    }));
    // Fold two generations' worth of deltas for this worker, plus a
    // counter for a different worker (never published on this
    // worker's view).
    let mut deltas: BTreeMap<(String, String), DoUsageCounters> = BTreeMap::new();
    deltas.insert(
        ("team:w".to_string(), "Counter".to_string()),
        DoUsageCounters {
            sql_rows_read: 5,
            sql_rows_written: 3,
            active_seconds: 1.25,
            requests: DoRequestCounters {
                http: 2,
                ..Default::default()
            },
            ..Default::default()
        },
    );
    deltas.insert(
        ("team:other".to_string(), "Counter".to_string()),
        DoUsageCounters {
            sql_rows_read: 99,
            ..Default::default()
        },
    );
    rt.record_do_usage_deltas(&deltas);
    registry.insert("team".into(), rt);

    let app = introspect::router(registry);
    let get = |app: axum::Router, class_key: String| {
        let app = app.clone();
        async move {
            app.oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/introspect/instances")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "tenantId": "team",
                            "workerId": "team:w",
                            "classKey": class_key,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap()
        }
    };

    let res = get(app.clone(), key.clone()).await;
    assert_eq!(res.status(), StatusCode::OK);
    let body: serde_json::Value =
        serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["declared"], true, "{body}");
    let started = body["usage"]["processStartedAtMs"]
        .as_i64()
        .expect("processStartedAtMs present");
    assert!(started > 0, "{body}");
    let counter = &body["usage"]["workers"]["team:w"]["Counter"];
    assert_eq!(counter["sqlRowsRead"], 5, "{body}");
    assert_eq!(counter["sqlRowsWritten"], 3, "{body}");
    assert_eq!(counter["activeSeconds"], 1.25, "{body}");
    assert_eq!(counter["complete"], true, "{body}");
    assert_eq!(counter["requests"]["http"], 2, "{body}");
    assert!(
        body["usage"]["workers"]["team:other"].is_null(),
        "usage is filtered to the queried worker: {body}"
    );

    // An undeclared class keeps the same process start (usage is
    // process-scoped, not class-scoped).
    let res = get(app.clone(), "d".repeat(64)).await;
    let body2: serde_json::Value =
        serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body2["declared"], false, "{body2}");
    assert_eq!(
        body2["usage"]["processStartedAtMs"], started,
        "same process, same start: {body2}"
    );

    // A different runtime in the SAME process shares the start
    // instant (only a host restart resets it) but starts with empty
    // cumulative counters.
    let rt2 = TenantRuntime::new("team2");
    assert_eq!(rt2.do_usage_view("team:w").process_started_at_ms, started);
    assert!(rt2.do_usage_view("team:w").workers.is_empty());
}

/// Issue #944: one unreadable workflow instance (corrupt, deleted
/// mid-scan, or locked past the busy timeout) must not fail the whole
/// listing for the class. The file list stays intact and the view is
/// reported as truncated, exactly like an exhausted read budget.
#[tokio::test]
async fn unreadable_workflow_instance_truncates_instead_of_failing() {
    let tmp = tempfile::tempdir().unwrap();
    let key = "a".repeat(64);
    let dir = tmp.path().join("team:wf").join(&key);
    std::fs::create_dir_all(&dir).unwrap();
    // Not a SQLite database: opening succeeds, the state query fails.
    let id = "b".repeat(64);
    std::fs::write(dir.join(format!("{id}.sqlite")), b"not a database").unwrap();

    let registry = TenantRegistry::new();
    let rt = TenantRuntime::new("team");
    rt.set_do_storage_view(Some(DoStorageView {
        tenant_dir: tmp.path().to_path_buf(),
        worker_classes: BTreeMap::from([("team:wf".to_string(), vec![key.clone()])]),
    }));
    registry.insert("team".into(), rt);

    let res = introspect::router(registry)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/introspect/instances?workflow=true")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "tenantId": "team",
                        "workerId": "team:wf",
                        "classKey": key,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body: serde_json::Value =
        serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["truncated"], true, "{body}");
    assert!(
        body["workflowStates"].is_null(),
        "partial counts must not be reported: {body}"
    );
    assert_eq!(
        body["instances"].as_array().unwrap().len(),
        1,
        "the unreadable instance stays in the file list: {body}"
    );
    assert_eq!(body["instances"][0]["id"], id);
}
