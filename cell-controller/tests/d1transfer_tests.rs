//! End-to-end D1 transfer: the cell executor drives a real of-sql service
//! (signed wire) and a mock control-plane artifact channel. EXPORT must
//! land digest-verified bytes on the plane BEFORE the op outcome is
//! shaped; IMPORT must apply the artifact exactly once under dedup.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::response::IntoResponse;
use axum::Router;
use cell_controller::d1ops::{
    D1Op, D1OpKind, D1OpsExecutor, D1SqlConfig, D1TransferPlane, TRANSFER_BYTES_HEADER,
    TRANSFER_SHA256_HEADER,
};
use of_sql::engine::{EngineRegistry, ResultsFormat, SqlStmt, TxnCtx};
use of_sql::paths::ResourceKind::D1;
use of_sql::service::ServiceAuth;
use of_sql::wire::{self, AppState};
use tempfile::TempDir;

const SECRET: &[u8] = b"transfer-test-secret-0123456789abcdef-42";
const DB1: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaa";
const DB2: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbb";

fn ctx() -> TxnCtx {
    TxnCtx {
        epoch: 1,
        deadline: Instant::now() + Duration::from_secs(30),
        dedup: None,
        query_source: of_sql::qstats::QuerySource::Internal,
    }
}

#[derive(Clone, Default)]
struct PlaneStore {
    artifacts: Arc<std::sync::Mutex<HashMap<String, (Vec<u8>, String, u64)>>>,
}

async fn start_plane() -> (String, PlaneStore) {
    let store = PlaneStore::default();
    let st = store.clone();
    let st2 = store.clone();
    let app = Router::new().route(
        "/api/internal/clusters/{cell}/of/d1-transfer-artifacts/{id}",
        axum::routing::put(
            move |axum::extract::Path((_cell, id)): axum::extract::Path<(String, String)>,
                  headers: axum::http::HeaderMap,
                  body: axum::body::Bytes| {
                let st = st.clone();
                async move {
                    let sha = headers
                        .get(TRANSFER_SHA256_HEADER)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    let bytes: u64 = headers
                        .get(TRANSFER_BYTES_HEADER)
                        .and_then(|v| v.to_str().ok())
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                    use sha2::Digest;
                    assert_eq!(
                        hex::encode(sha2::Sha256::digest(&body)),
                        sha,
                        "plane digest check"
                    );
                    assert_eq!(body.len() as u64, bytes);
                    st.artifacts
                        .lock()
                        .unwrap()
                        .insert(id, (body.to_vec(), sha, bytes));
                    axum::Json(serde_json::json!({"ok": true}))
                }
            },
        )
        .get(
            move |axum::extract::Path((_cell, id)): axum::extract::Path<(String, String)>| {
                let st = st2.clone();
                async move {
                    let map = st.artifacts.lock().unwrap();
                    match map.get(&id) {
                        Some((bytes, _, _)) => {
                            (axum::http::StatusCode::OK, bytes.clone()).into_response()
                        }
                        None => axum::http::StatusCode::NOT_FOUND.into_response(),
                    }
                }
            },
        ),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), store)
}

async fn start_of_sql(tmp: &TempDir) -> (String, EngineRegistry) {
    let registry = EngineRegistry::new(tmp.path().join("dbs"));
    let spool = tmp.path().join("spool");
    let mut st = AppState::new(tmp.path().join("dbs"), [0u8; 32]);
    st.registry = Arc::new(registry.clone());
    st = st
        .with_auth(ServiceAuth::new(SECRET.to_vec()))
        .with_transfer(Duration::from_secs(60), 64 * 1024 * 1024, spool);
    let app = wire::app(st);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), registry)
}

fn make_executor(endpoint: &str, tmp: &TempDir, plane: Arc<D1TransferPlane>) -> D1OpsExecutor {
    let secret_file = tmp.path().join("svc.secret");
    of_securefs::atomic_write(&secret_file, SECRET, 0o600).unwrap();
    let cfg = D1SqlConfig {
        endpoint: endpoint.to_string(),
        auth_secret_file: secret_file.to_string_lossy().into(),
        timeout_secs: 30,
        promote_endpoint: None,
        auto_failover: Vec::new(),
    };
    D1OpsExecutor::new(&cfg).unwrap().with_transfer_plane(plane)
}

fn write_rows(registry: &EngineRegistry, db: &str) {
    let engine = registry
        .get_until(D1, db, Instant::now() + Duration::from_secs(10))
        .unwrap();
    engine
        .query_batch_sync(
            &[
                SqlStmt {
                    sql: "CREATE TABLE t (id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT)".into(),
                    params: None,
                },
                SqlStmt {
                    sql: "INSERT INTO t (v) VALUES ('alpha'), ('beta'), ('gamma')".into(),
                    params: None,
                },
            ],
            &ctx(),
            ResultsFormat::ArrayOfObjects,
        )
        .unwrap();
}

fn count_rows(registry: &EngineRegistry, db: &str) -> i64 {
    let engine = registry
        .get_until(D1, db, Instant::now() + Duration::from_secs(10))
        .unwrap();
    let out = engine
        .query_batch_sync(
            &[SqlStmt {
                sql: "SELECT COUNT(*) AS c FROM t".into(),
                params: None,
            }],
            &ctx(),
            ResultsFormat::ArrayOfObjects,
        )
        .unwrap();
    out[0].results[0]["c"].as_i64().unwrap()
}

fn op(id: &str, seq: i64, kind: D1OpKind, db: &str, payload: serde_json::Value) -> D1Op {
    D1Op {
        id: id.to_string(),
        seq,
        chan: 1, // generic cell-ops channel
        kind,
        database_id: db.to_string(),
        payload,
        tenant_id: Some("tenant-a".to_string()),
        expires_at: None,
    }
}

#[tokio::test]
async fn export_then_import_roundtrip_through_cell_and_plane() {
    let tmp = TempDir::new().unwrap();
    let (sql_url, registry) = start_of_sql(&tmp).await;
    let (plane_url, plane_store) = start_plane().await;
    write_rows(&registry, DB1);
    let plane = Arc::new(
        D1TransferPlane::new(&plane_url, "cell-1", "token", Duration::from_secs(30)).unwrap(),
    );
    let exec = make_executor(&sql_url, &tmp, plane);

    // EXPORT.
    let export_op = op(
        "op-export-1",
        100,
        D1OpKind::Export,
        DB1,
        serde_json::json!({}),
    );
    let result = exec.transfer_export(&export_op).await.expect("export");
    let bytes = result["bytes"].as_u64().unwrap();
    let sha = result["sha256"].as_str().unwrap();
    assert_eq!(result["tables"], 1);
    assert_eq!(result["artifactRef"]["kind"], "plane-d1-transfer-artifact");
    assert_eq!(result["artifactRef"]["opId"], "op-export-1");
    // Bytes landed on the plane keyed by op id with the same digest.
    let stored = plane_store.artifacts.lock().unwrap();
    let (artifact, stored_sha, stored_bytes) = stored.get("op-export-1").expect("artifact stored");
    assert_eq!(stored_sha, sha);
    assert_eq!(*stored_bytes, bytes);
    let script = String::from_utf8(artifact.clone()).unwrap();
    assert!(script.contains("INSERT INTO \"t\""), "{script}");
    assert!(script.contains("alpha"), "{script}");
    drop(stored);

    // IMPORT into DB2 -- payload shape the plane would attest. Artifact
    // ids are plane-minted 26-hex, independent of the export op id, so the
    // mock re-keys the stored bytes the way the real plane would.
    let asset_id = "0123456789abcdef0123456789";
    {
        let mut map = plane_store.artifacts.lock().unwrap();
        let entry = map.get("op-export-1").unwrap().clone();
        map.insert(asset_id.to_string(), entry);
    }
    let import_payload = serde_json::json!({
        "assetId": asset_id,
        "sha256": sha,
        "bytes": bytes,
    });
    let import_op = op(
        "op-import-1",
        200,
        D1OpKind::Import,
        DB2,
        import_payload.clone(),
    );
    let outcome = exec.transfer_import(&import_op).await.expect("import");
    assert!(outcome["statements"].as_u64().unwrap() > 0);
    assert_eq!(count_rows(&registry, DB2), 3);

    // Redelivered import op: same op id + seq => engine dedup replays, no double-apply.
    let outcome2 = exec
        .transfer_import(&import_op)
        .await
        .expect("redelivered import");
    assert!(outcome2["statements"].as_u64().unwrap() > 0);
    assert_eq!(
        count_rows(&registry, DB2),
        3,
        "dedup must prevent double-apply"
    );
}

#[tokio::test]
async fn import_digest_mismatch_fails_closed() {
    let tmp = TempDir::new().unwrap();
    let (sql_url, registry) = start_of_sql(&tmp).await;
    let (plane_url, plane_store) = start_plane().await;
    write_rows(&registry, DB1);
    let plane = Arc::new(
        D1TransferPlane::new(&plane_url, "cell-1", "token", Duration::from_secs(30)).unwrap(),
    );
    let exec = make_executor(&sql_url, &tmp, plane);
    // Plant an artifact, then claim a wrong digest.
    plane_store.artifacts.lock().unwrap().insert(
        "0123456789abcdef0123456789".into(),
        (b"SELECT 1;".to_vec(), "0".repeat(64), 9),
    );
    let import_op = op(
        "op-import-bad",
        300,
        D1OpKind::Import,
        DB2,
        serde_json::json!({
            "assetId": "0123456789abcdef0123456789",
            "sha256": "f".repeat(64),
            "bytes": 9,
        }),
    );
    let err = exec.transfer_import(&import_op).await.unwrap_err();
    assert!(err.contains("digest mismatch"), "{err}");
    // And the database was never created/touched with data.
    let db_path = tmp.path().join("dbs").join(format!("{DB2}.sqlite3"));
    assert!(!db_path.exists(), "failed import must not create the db");
}

#[tokio::test]
async fn export_payload_validation_is_strict() {
    let tmp = TempDir::new().unwrap();
    let (sql_url, registry) = start_of_sql(&tmp).await;
    let (plane_url, _store) = start_plane().await;
    write_rows(&registry, DB1);
    let plane = Arc::new(
        D1TransferPlane::new(&plane_url, "cell-1", "token", Duration::from_secs(30)).unwrap(),
    );
    let exec = make_executor(&sql_url, &tmp, plane);
    for (name, payload) in [
        ("bad mode", serde_json::json!({"mode": "everything"})),
        ("unknown field", serde_json::json!({"surprise": 1})),
        ("empty tables", serde_json::json!({"tables": []})),
        (
            "huge tables",
            serde_json::json!({"tables": vec![serde_json::json!("x"); 300]}),
        ),
    ] {
        let export_op = op("op-bad", 400, D1OpKind::Export, DB1, payload);
        let err = exec.transfer_export(&export_op).await.unwrap_err();
        assert!(!err.is_empty(), "{name} must fail");
    }
    // Missing tables in the db fail through the of-sql job, not the validator.
    let export_op = op(
        "op-ghost",
        401,
        D1OpKind::Export,
        DB1,
        serde_json::json!({"tables": ["ghost-table"]}),
    );
    let err = exec.transfer_export(&export_op).await.unwrap_err();
    assert!(err.contains("ghost-table"), "{err}");
}

#[tokio::test]
async fn import_payload_validation_is_strict() {
    let tmp = TempDir::new().unwrap();
    let (sql_url, _) = start_of_sql(&tmp).await;
    let (plane_url, _store) = start_plane().await;
    let plane = Arc::new(
        D1TransferPlane::new(&plane_url, "cell-1", "token", Duration::from_secs(30)).unwrap(),
    );
    let exec = make_executor(&sql_url, &tmp, plane);
    for payload in [
        serde_json::json!({"assetId": "../etc/passwd", "sha256": "a".repeat(64), "bytes": 10}),
        serde_json::json!({"assetId": "x", "sha256": "not-hex", "bytes": 10}),
        serde_json::json!({"assetId": "x", "sha256": "a".repeat(64), "bytes": 0}),
        serde_json::json!({"assetId": "x", "sha256": "a".repeat(64)}),
        serde_json::json!({"assetId": "x", "sha256": "a".repeat(64), "bytes": 10, "extra": 1}),
    ] {
        let import_op = op("op-badimp", 500, D1OpKind::Import, DB2, payload);
        assert!(exec.transfer_import(&import_op).await.is_err());
    }
}

#[tokio::test]
async fn transfer_ops_require_control_plane_tenant_attribution() {
    let tmp = TempDir::new().unwrap();
    // Neither endpoint is contacted: tenant validation must fail before any
    // artifact download/upload or of-sql submission.
    let plane = Arc::new(
        D1TransferPlane::new(
            "http://127.0.0.1:9",
            "cell-1",
            "token",
            Duration::from_secs(1),
        )
        .unwrap(),
    );
    let exec = make_executor("http://127.0.0.1:9", &tmp, plane);
    let mut export_op = op(
        "op-no-tenant",
        600,
        D1OpKind::Export,
        DB1,
        serde_json::json!({}),
    );
    export_op.tenant_id = None;
    let err = exec.transfer_export(&export_op).await.unwrap_err();
    assert!(err.contains("tenantId"), "{err}");

    let mut import_op = op(
        "op-no-tenant-import",
        601,
        D1OpKind::Import,
        DB1,
        serde_json::json!({"assetId": "x", "sha256": "a".repeat(64), "bytes": 1}),
    );
    import_op.tenant_id = None;
    let err = exec.transfer_import(&import_op).await.unwrap_err();
    assert!(err.contains("tenantId"), "{err}");
}
