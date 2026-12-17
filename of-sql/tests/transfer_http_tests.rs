//! D1 transfer HTTP endpoints: EXPORT spools a digest-hashed artifact the
//! cell downloads, IMPORT spools the ingress script and executes it in one
//! deduped transaction. Job ids are idempotent-start keys; mismatched
//! replays fail closed.

use of_sql::engine::{EngineRegistry, ResultsFormat, SqlStmt, TxnCtx};
use of_sql::paths::ResourceKind::D1;
use of_sql::service::ServiceAuth;
use of_sql::wire::{self, AppState, TransferJob, TransferStatus};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;

const KEY: [u8; 32] = [3u8; 32];
const DB: &str = "abcdefghijklmnopqrstuvwxyz";

fn ctx() -> TxnCtx {
    TxnCtx {
        epoch: 1,
        deadline: Instant::now() + Duration::from_secs(30),
        dedup: None,
        query_source: of_sql::qstats::QuerySource::Internal,
    }
}

fn state(root: &std::path::Path) -> (AppState, EngineRegistry) {
    let registry = EngineRegistry::new(root.to_path_buf());
    let mut st = AppState::new(root.to_path_buf(), KEY);
    st.registry = Arc::new(registry.clone());
    let spool = root.join("spool");
    st = st.with_transfer(Duration::from_secs(60), 4 * 1024 * 1024, spool);
    (st, registry)
}

fn write(registry: &EngineRegistry, sqls: &[&str]) {
    let engine = registry
        .get_until(D1, DB, Instant::now() + Duration::from_secs(10))
        .unwrap();
    let stmts: Vec<SqlStmt> = sqls
        .iter()
        .map(|s| SqlStmt {
            sql: s.to_string(),
            params: None,
        })
        .collect();
    engine
        .query_batch_sync(&stmts, &ctx(), ResultsFormat::ArrayOfObjects)
        .unwrap();
}

async fn post(app: &axum::Router, uri: &str, body: axum::body::Body) -> (u16, serde_json::Value) {
    use tower::ServiceExt;
    let req = axum::http::Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/octet-stream")
        .body(body)
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status().as_u16();
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or_default())
}

async fn get(app: &axum::Router, uri: &str) -> (u16, serde_json::Value) {
    use tower::ServiceExt;
    let req = axum::http::Request::builder()
        .method("GET")
        .uri(uri)
        .body(axum::body::Body::empty())
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status().as_u16();
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or_default())
}

async fn get_bytes(app: &axum::Router, uri: &str) -> (u16, axum::http::HeaderMap, Vec<u8>) {
    use tower::ServiceExt;
    let req = axum::http::Request::builder()
        .method("GET")
        .uri(uri)
        .body(axum::body::Body::empty())
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status().as_u16();
    let headers = res.headers().clone();
    let bytes = axum::body::to_bytes(res.into_body(), 8 << 20)
        .await
        .unwrap();
    (status, headers, bytes.to_vec())
}

async fn wait_job(app: &axum::Router, uri: &str) -> serde_json::Value {
    for _ in 0..200 {
        let (_, v) = get(app, uri).await;
        match v.get("status").and_then(|s| s.as_str()) {
            Some("done") | Some("failed") => return v,
            _ => tokio::time::sleep(Duration::from_millis(15)).await,
        }
    }
    panic!("job did not reach a terminal state")
}

fn export_uri(job: &str) -> String {
    format!("/internal/dbs/{DB}/export/{job}")
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// Seed transfer ledger state directly. Quota admission must be deterministic;
/// using ledger entries avoids depending on how fast a real tiny job finishes.
fn seed_transfer_job(
    st: &AppState,
    db: &str,
    job: &str,
    tenant: &str,
    charge_bytes: u64,
    running: bool,
) {
    let status = if running {
        TransferStatus::Running
    } else {
        TransferStatus::Done(serde_json::json!({"bytes": charge_bytes}))
    };
    st.transfer_jobs.lock().unwrap().insert(
        (db.to_string(), "export", job.to_string()),
        TransferJob {
            status,
            fingerprint: "seed".into(),
            tenant: tenant.into(),
            charge_bytes,
            spool_path: st.transfer_spool.join(db).join(format!("{job}.export.sql")),
            terminal_at: if running { None } else { Some(now_secs()) },
        },
    );
}

async fn post_export(
    app: &axum::Router,
    db: &str,
    job: &str,
    tenant: Option<&str>,
    max_bytes: u64,
) -> (u16, serde_json::Value) {
    use tower::ServiceExt;
    let body = serde_json::json!({"jobId": job, "maxBytes": max_bytes}).to_string();
    let mut req = axum::http::Request::builder()
        .method("POST")
        .uri(format!("/internal/dbs/{db}/export"))
        .header("content-type", "application/json");
    if let Some(tenant) = tenant {
        req = req.header("x-of-d1-tenant", tenant);
    }
    let res = app
        .clone()
        .oneshot(req.body(axum::body::Body::from(body)).unwrap())
        .await
        .unwrap();
    let status = res.status().as_u16();
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or_default())
}

fn test_db(n: u32) -> String {
    format!("db{:024}", n)
}

#[tokio::test]
async fn export_job_spools_and_downloads_a_digest_matching_artifact() {
    let tmp = TempDir::new().unwrap();
    let (st, registry) = state(tmp.path());
    write(
        &registry,
        &[
            "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)",
            "INSERT INTO t VALUES (1, 'alpha'), (2, 'beta')",
        ],
    );
    let app = wire::app(st.clone());
    let body = serde_json::json!({"jobId": "job-1"}).to_string();
    let (status, v) = post(
        &app,
        &format!("/internal/dbs/{DB}/export"),
        axum::body::Body::from(body),
    )
    .await;
    assert_eq!(status, 202, "{v}");
    let done = wait_job(&app, &export_uri("job-1")).await;
    assert_eq!(done["status"], "done", "{done}");
    let outcome = &done["outcome"];
    let bytes = outcome["bytes"].as_u64().unwrap();
    let sha = outcome["sha256"].as_str().unwrap().to_string();
    assert!(bytes > 0);
    let key = (DB.to_string(), "export", "job-1".to_string());
    assert_eq!(
        st.transfer_jobs.lock().unwrap()[&key].charge_bytes,
        bytes,
        "a terminal export must charge only its retained artifact bytes"
    );
    assert_eq!(outcome["tables"], 1);
    assert_eq!(outcome["mode"], "full");

    let (status, headers, data) = get_bytes(&app, &format!("{}/data", export_uri("job-1"))).await;
    assert_eq!(status, 200);
    assert_eq!(data.len() as u64, bytes);
    use sha2::Digest;
    assert_eq!(hex::encode(sha2::Sha256::digest(&data)), sha);
    assert_eq!(headers.get("x-of-export-sha256").unwrap(), &sha);
    let text = String::from_utf8(data).unwrap();
    assert!(
        text.starts_with("PRAGMA defer_foreign_keys=TRUE;"),
        "{text}"
    );
    assert!(text.contains("INSERT INTO \"t\""), "{text}");
    assert!(text.contains("alpha"), "{text}");

    // Idempotent start: replaying the same job id returns the terminal state.
    let body = serde_json::json!({"jobId": "job-1"}).to_string();
    let (status, v) = post(
        &app,
        &format!("/internal/dbs/{DB}/export"),
        axum::body::Body::from(body),
    )
    .await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["status"], "done");
    // A replay with different input fails closed.
    let body = serde_json::json!({"jobId": "job-1", "mode": "schema"}).to_string();
    let (status, _) = post(
        &app,
        &format!("/internal/dbs/{DB}/export"),
        axum::body::Body::from(body),
    )
    .await;
    assert_eq!(status, 409);
}

#[tokio::test]
async fn export_subset_validation_and_missing_table_failure() {
    let tmp = TempDir::new().unwrap();
    let (st, registry) = state(tmp.path());
    write(&registry, &["CREATE TABLE real (id INTEGER PRIMARY KEY)"]);
    let app = wire::app(st);
    // Missing table -> the job fails closed, never an empty artifact.
    let body = serde_json::json!({"jobId": "bad-subset", "tables": ["real", "ghost"]}).to_string();
    let (status, _) = post(
        &app,
        &format!("/internal/dbs/{DB}/export"),
        axum::body::Body::from(body),
    )
    .await;
    assert_eq!(status, 202);
    let done = wait_job(&app, &export_uri("bad-subset")).await;
    assert_eq!(done["status"], "failed", "{done}");
    assert!(done["error"].as_str().unwrap().contains("ghost"), "{done}");
    // And no downloadable artifact exists for it.
    let (status, _, _) = get_bytes(&app, &format!("{}/data", export_uri("bad-subset"))).await;
    assert_eq!(status, 409);
    // Valid subset succeeds.
    let body = serde_json::json!({"jobId": "good-subset", "tables": ["real"]}).to_string();
    let (status, _) = post(
        &app,
        &format!("/internal/dbs/{DB}/export"),
        axum::body::Body::from(body),
    )
    .await;
    assert_eq!(status, 202);
    let done = wait_job(&app, &export_uri("good-subset")).await;
    assert_eq!(done["status"], "done", "{done}");
}

#[tokio::test]
async fn import_job_executes_and_dedups_by_seq() {
    let tmp = TempDir::new().unwrap();
    let (st, registry) = state(tmp.path());
    write(
        &registry,
        &["CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)"],
    );
    let app = wire::app(st.clone());
    let script = "INSERT INTO t VALUES (1, 'one');\nINSERT INTO t VALUES (2, 'two');";
    // Dedup headers are mandatory.
    let (status, v) = post(
        &app,
        &format!("/internal/dbs/{DB}/import?jobId=imp-1"),
        axum::body::Body::from(script.to_string()),
    )
    .await;
    assert_eq!(status, 400, "{v}");

    // Signed request shape: the test app carries no ServiceAuth, so the
    // headers are simply trusted pass-through (unit-test mode).
    use tower::ServiceExt;
    let req = axum::http::Request::builder()
        .method("POST")
        .uri(format!("/internal/dbs/{DB}/import?jobId=imp-1"))
        .header("x-of-epoch", "1")
        .header("x-of-seq", "4242")
        .body(axum::body::Body::from(script.to_string()))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status().as_u16(), 202);
    let done = wait_job(&app, &format!("/internal/dbs/{DB}/import/imp-1")).await;
    assert_eq!(done["status"], "done", "{done}");
    assert_eq!(done["outcome"]["statements"], 2);
    assert_eq!(done["outcome"]["rowsWritten"], 2);
    let key = (DB.to_string(), "import", "imp-1".to_string());
    assert_eq!(
        st.transfer_jobs.lock().unwrap()[&key].charge_bytes,
        0,
        "a terminal import deletes its ingress script and releases the byte charge"
    );

    // The rows really landed.
    let engine = registry
        .get_until(D1, DB, Instant::now() + Duration::from_secs(10))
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
    assert_eq!(out[0].results[0]["c"], 2);

    // Replay same job id + same script -> same stored outcome, no double-apply.
    let req = axum::http::Request::builder()
        .method("POST")
        .uri(format!("/internal/dbs/{DB}/import?jobId=imp-1"))
        .header("x-of-epoch", "1")
        .header("x-of-seq", "4242")
        .body(axum::body::Body::from(script.to_string()))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status().as_u16(), 200);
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
    assert_eq!(out[0].results[0]["c"], 2, "replay must not double-apply");

    // A NEW job id but the same dedup seq + same script: executes through the
    // engine ledger, which replays the stored outcome (still no double-apply).
    let req = axum::http::Request::builder()
        .method("POST")
        .uri(format!("/internal/dbs/{DB}/import?jobId=imp-2"))
        .header("x-of-epoch", "1")
        .header("x-of-seq", "4242")
        .body(axum::body::Body::from(script.to_string()))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status().as_u16(), 202);
    let done = wait_job(&app, &format!("/internal/dbs/{DB}/import/imp-2")).await;
    assert_eq!(done["status"], "done", "{done}");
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
    assert_eq!(
        out[0].results[0]["c"], 2,
        "ledger replay must not double-apply"
    );

    // Same dedup seq with a DIFFERENT script fails closed (collision).
    let req = axum::http::Request::builder()
        .method("POST")
        .uri(format!("/internal/dbs/{DB}/import?jobId=imp-3"))
        .header("x-of-epoch", "1")
        .header("x-of-seq", "4242")
        .body(axum::body::Body::from(
            "INSERT INTO t VALUES (9, 'nine');".to_string(),
        ))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status().as_u16(), 202);
    let done = wait_job(&app, &format!("/internal/dbs/{DB}/import/imp-3")).await;
    assert_eq!(done["status"], "failed", "{done}");
    assert!(
        done["error"]
            .as_str()
            .unwrap()
            .contains("dedup key collision"),
        "{done}"
    );
}

#[tokio::test]
async fn export_import_roundtrip_through_the_wire() {
    let tmp = TempDir::new().unwrap();
    let (st, registry) = state(tmp.path());
    write(
        &registry,
        &[
            "CREATE TABLE t (id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT)",
            "INSERT INTO t (v) VALUES ('x'), ('y')",
        ],
    );
    let app = wire::app(st);
    let body = serde_json::json!({"jobId": "rt"}).to_string();
    post(
        &app,
        &format!("/internal/dbs/{DB}/export"),
        axum::body::Body::from(body),
    )
    .await;
    let done = wait_job(&app, &export_uri("rt")).await;
    assert_eq!(done["status"], "done");
    let (_, _, data) = get_bytes(&app, &format!("{}/data", export_uri("rt"))).await;
    let script = String::from_utf8(data).unwrap();

    // Import into a second database on the same service.
    const DB2: &str = "zzzzzzzzzzzzzzzzzzzzzzzzzz";
    use tower::ServiceExt as _;
    let req = axum::http::Request::builder()
        .method("POST")
        .uri(format!("/internal/dbs/{DB2}/import?jobId=rt-import"))
        .header("x-of-epoch", "1")
        .header("x-of-seq", "77")
        .body(axum::body::Body::from(script))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status().as_u16(), 202);
    let done = wait_job(&app, &format!("/internal/dbs/{DB2}/import/rt-import")).await;
    assert_eq!(done["status"], "done", "{done}");
    let engine = registry
        .get_until(D1, DB2, Instant::now() + Duration::from_secs(10))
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
    assert_eq!(out[0].results[0]["c"], 2);
}

#[tokio::test]
async fn startup_sweep_removes_orphaned_spool() {
    let tmp = TempDir::new().unwrap();
    let spool = tmp.path().join("spool");
    std::fs::create_dir_all(spool.join("somedb")).unwrap();
    std::fs::write(spool.join("somedb").join("x.export.sql"), b"data").unwrap();
    std::fs::write(spool.join("loose.part"), b"partial").unwrap();
    wire::sweep_transfer_spool(&spool);
    assert!(!spool.join("somedb").exists());
    assert!(!spool.join("loose.part").exists());
    // The root itself is preserved.
    assert!(spool.exists());
}

/// Count regular files anywhere under `root` (missing root = 0).
fn spool_file_count(root: &std::path::Path) -> usize {
    let mut count = 0;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else {
                count += 1;
            }
        }
    }
    count
}

/// A body that delivers bytes and then stays open (no EOF), the shape a
/// slow-drip peer produces. Returns the request and the writer half.
async fn open_ended_request(
    uri: &str,
    first_chunk: &[u8],
) -> (
    axum::http::Request<axum::body::Body>,
    tokio::io::DuplexStream,
) {
    use tokio::io::AsyncWriteExt as _;
    let (mut tx, rx) = tokio::io::duplex(8192);
    tx.write_all(first_chunk).await.unwrap();
    let body = axum::body::Body::from_stream(tokio_util::io::ReaderStream::new(rx));
    let req = axum::http::Request::builder()
        .method("POST")
        .uri(uri)
        .body(body)
        .unwrap();
    (req, tx)
}

#[tokio::test]
async fn import_ingress_permit_bounds_streams_before_the_body_is_read() {
    // Issue #672: concurrent import ingress must be bounded before any
    // body bytes are consumed, in a pool that is not the writer pool.
    let tmp = TempDir::new().unwrap();
    let (st, registry) = state(tmp.path());
    write(&registry, &["CREATE TABLE t (id INTEGER PRIMARY KEY)"]);
    let st = st.with_transfer_permits(1);
    let spool = tmp.path().join("spool");
    // Occupy the only ingress slot (shares the semaphore with the app).
    let _held = st.transfer_permits.clone().try_acquire_owned().unwrap();
    let app = wire::app(st.clone());
    let (req, _writer) = open_ended_request(
        &format!("/internal/dbs/{DB}/import?jobId=held-1"),
        b"INSERT INTO t VALUES (1);",
    )
    .await;
    use tower::ServiceExt as _;
    // The request is refused on the permit alone: it must not wait for the
    // (never-ending) body or the transfer deadline.
    let res = tokio::time::timeout(Duration::from_secs(2), app.clone().oneshot(req))
        .await
        .expect("ingress-permit refusal waited on the body")
        .unwrap();
    assert_eq!(res.status().as_u16(), 429);
    assert_eq!(spool_file_count(&spool), 0, "refused stream must not spool");
    // The writer pool is untouched by import ingress.
    assert_eq!(st.permits.available_permits(), 64);
    assert!(registry.diagnostics().is_empty());
}

#[tokio::test]
async fn import_streaming_past_the_cap_without_content_length_fails_closed() {
    // No Content-Length precheck can save a chunked body: the streamed cap
    // must abort it mid-stream, before EOF, and leave no spool behind.
    let tmp = TempDir::new().unwrap();
    let (st0, registry) = state(tmp.path());
    write(&registry, &["CREATE TABLE t (id INTEGER PRIMARY KEY)"]);
    let spool = tmp.path().join("spool");
    let mut st = st0;
    st.registry = Arc::new(registry.clone());
    st = st.with_transfer(Duration::from_secs(60), 128, spool.clone());
    let app = wire::app(st);
    let (req, _writer) = open_ended_request(
        &format!("/internal/dbs/{DB}/import?jobId=chunked-big"),
        b"INSERT INTO t VALUES (1);INSERT INTO t VALUES (2);INSERT INTO t VALUES (3);INSERT INTO t VALUES (4);INSERT INTO t VALUES (5);INSERT INTO t VALUES (6);",
    )
    .await;
    use tower::ServiceExt as _;
    let res = tokio::time::timeout(Duration::from_secs(2), app.clone().oneshot(req))
        .await
        .expect("streamed cap did not abort before EOF")
        .unwrap();
    assert_eq!(res.status().as_u16(), 413);
    assert_eq!(
        spool_file_count(&spool),
        0,
        "over-cap temp spool must be removed"
    );
    let (status, _) = get(&app, &format!("/internal/dbs/{DB}/import/chunked-big")).await;
    assert_eq!(status, 404, "refused import must not register a job");
}

#[tokio::test]
async fn import_authenticates_the_streamed_digest_and_cleans_up_on_refusal() {
    // Issue #672: auth runs over the streamed sha256, so an unauthenticated
    // script is spooled-then-refused (never executed, spool removed) and a
    // correctly signed script executes exactly as before.
    let tmp = TempDir::new().unwrap();
    let (st0, registry) = state(tmp.path());
    write(
        &registry,
        &["CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)"],
    );
    let spool = tmp.path().join("spool");
    let auth = of_sql::service::ServiceAuth::new(b"import-test-secret".to_vec());
    let mut st = st0;
    st.registry = Arc::new(registry.clone());
    st = st.with_auth(auth.clone());
    let app = wire::app(st);
    let script = "INSERT INTO t VALUES (1, 'one');";
    let uri = format!("/internal/dbs/{DB}/import?jobId=imp-auth");
    use tower::ServiceExt as _;
    // Unsigned: refused after streaming, spool temp removed, nothing run.
    let req = axum::http::Request::builder()
        .method("POST")
        .uri(&uri)
        .header("x-of-epoch", "1")
        .header("x-of-seq", "99")
        .body(axum::body::Body::from(script.to_string()))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status().as_u16(), 401);
    assert_eq!(
        spool_file_count(&spool),
        0,
        "unauthenticated spool must be removed"
    );
    let engine = registry
        .get_until(D1, DB, Instant::now() + Duration::from_secs(10))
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
    assert_eq!(
        out[0].results[0]["c"], 0,
        "unauthenticated import must not execute"
    );

    // Signed for this exact body: digest verification accepts and the job runs.
    // Authenticated transfers also carry the signed tenant attribution.
    let token = auth.sign_with_tenant(
        "POST",
        &uri,
        script.as_bytes(),
        Some(1),
        Some(99),
        Some("tenant-a"),
    );
    let req = axum::http::Request::builder()
        .method("POST")
        .uri(&uri)
        .header("x-of-epoch", "1")
        .header("x-of-seq", "99")
        .header("x-of-d1-tenant", "tenant-a")
        .header(of_sql::service::AUTH_HEADER, token)
        .body(axum::body::Body::from(script.to_string()))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status().as_u16(), 202);
    // The status endpoint verifies auth too (over the empty GET body), so
    // poll it with signed requests instead of the unsigned helper.
    let status_uri = format!("/internal/dbs/{DB}/import/imp-auth");
    let mut done = serde_json::Value::Null;
    for _ in 0..200 {
        let token = auth.sign("GET", &status_uri, b"", None, None);
        let req = axum::http::Request::builder()
            .method("GET")
            .uri(&status_uri)
            .header(of_sql::service::AUTH_HEADER, token)
            .body(axum::body::Body::empty())
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
            .await
            .unwrap();
        done = serde_json::from_slice(&bytes).unwrap_or_default();
        match done.get("status").and_then(|s| s.as_str()) {
            Some("done") | Some("failed") => break,
            _ => tokio::time::sleep(Duration::from_millis(15)).await,
        }
    }
    assert_eq!(done["status"], "done", "{done}");
    use sha2::Digest as _;
    assert_eq!(
        done["outcome"]["sha256"],
        hex::encode(sha2::Sha256::digest(script.as_bytes()))
    );
}

#[tokio::test]
async fn unauthenticated_import_leaves_no_per_db_spool_state() {
    // Ingress is spooled before auth (the signature covers the streamed
    // digest), so a refused request must not create per-db spool
    // directories: an unauthenticated loop over fresh valid db ids would
    // otherwise grow directories/inodes without bound until restart.
    let tmp = TempDir::new().unwrap();
    let (st0, _registry) = state(tmp.path());
    let spool = tmp.path().join("spool");
    let auth = of_sql::service::ServiceAuth::new(b"import-test-secret".to_vec());
    let st = st0.with_auth(auth.clone());
    let app = wire::app(st);
    use tower::ServiceExt as _;
    let dbs = [
        "aaaaaaaaaaaaaaaaaaaaaaaaaa",
        "bbbbbbbbbbbbbbbbbbbbbbbbbb",
        "0123456789abcdef0123456789abcdef",
    ];
    for (i, db) in dbs.iter().enumerate() {
        let uri = format!("/internal/dbs/{db}/import?jobId=a");
        let mut builder = axum::http::Request::builder()
            .method("POST")
            .uri(&uri)
            .header("x-of-epoch", "1")
            .header("x-of-seq", "1");
        if i % 2 == 1 {
            // Signed for a different body: present but wrong.
            let token = auth.sign("POST", &uri, b"y", Some(1), Some(1));
            builder = builder.header(of_sql::service::AUTH_HEADER, token);
        }
        let req = builder.body(axum::body::Body::from("x")).unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status().as_u16(), 401, "db {db}");
        assert!(
            !spool.join(db).exists(),
            "refused import must not create a per-db spool dir for {db}"
        );
    }
    let ingress = spool.join("_ingress");
    let leftovers: Vec<_> = std::fs::read_dir(&ingress)
        .map(|rd| rd.flatten().map(|e| e.path()).collect())
        .unwrap_or_default();
    assert!(
        leftovers.is_empty(),
        "ingress temp files left behind: {leftovers:?}"
    );
    // Nothing but the flat ingress dir may exist under the spool root.
    let roots: Vec<_> = std::fs::read_dir(&spool)
        .map(|rd| rd.flatten().map(|e| e.file_name()).collect())
        .unwrap_or_default();
    assert!(
        roots.iter().all(|n| n == "_ingress"),
        "unexpected spool root entries: {roots:?}"
    );
    // The startup sweep reclaims the ingress dir with the rest of the tree.
    std::fs::write(ingress.join("orphan.part"), b"partial").unwrap();
    wire::sweep_transfer_spool(&spool);
    assert!(!ingress.exists());
}

#[tokio::test]
async fn import_cap_fails_closed() {
    let tmp = TempDir::new().unwrap();
    let (_st, registry) = state(tmp.path());
    write(&registry, &["CREATE TABLE t (id INTEGER PRIMARY KEY)"]);
    // Shrink the cap for the test.
    let spool = tmp.path().join("spool");
    let mut st2 = AppState::new(tmp.path().to_path_buf(), KEY);
    st2.registry = Arc::new(registry);
    st2 = st2.with_transfer(Duration::from_secs(60), 128, spool);
    let app = wire::app(st2);
    let big = "INSERT INTO t VALUES (1);".repeat(20);
    use tower::ServiceExt as _;
    let req = axum::http::Request::builder()
        .method("POST")
        .uri(format!("/internal/dbs/{DB}/import?jobId=too-big"))
        .header("x-of-epoch", "1")
        .header("x-of-seq", "5")
        .header("content-length", big.len().to_string())
        .body(axum::body::Body::from(big))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status().as_u16(), 413);
}

#[tokio::test]
async fn transfer_job_quotas_are_enforced_per_database_and_tenant() {
    let tmp = TempDir::new().unwrap();
    let (st, _registry) = state(tmp.path());
    let app = wire::app(st.clone());

    // Four running jobs are the per-database ceiling. A fifth is refused
    // before it is inserted, even when it belongs to a different tenant.
    for i in 0..4 {
        seed_transfer_job(
            &st,
            DB,
            &format!("db-job-{i}"),
            &format!("tenant-{i}"),
            1,
            true,
        );
    }
    let (status, v) = post_export(&app, DB, "db-extra", Some("tenant-new"), 1024).await;
    assert_eq!(status, 429, "{v}");
    assert!(v["error"].as_str().unwrap().contains("database"), "{v}");
    assert_eq!(st.transfer_jobs.lock().unwrap().len(), 4);
    assert!(st.registry.diagnostics().is_empty());

    // The tenant ceiling counts running jobs across database ids. Eight
    // seeded jobs on other databases therefore refuse a ninth for tenant-a.
    for i in 0..8 {
        seed_transfer_job(
            &st,
            &test_db(i),
            &format!("tenant-job-{i}"),
            "tenant-a",
            1,
            true,
        );
    }
    let db = test_db(20);
    let (status, v) = post_export(&app, &db, "tenant-extra", Some("tenant-a"), 1024).await;
    assert_eq!(status, 429, "{v}");
    assert!(v["error"].as_str().unwrap().contains("tenant"), "{v}");
    assert_eq!(st.transfer_jobs.lock().unwrap().len(), 12);
    assert!(st.registry.diagnostics().is_empty());
}

#[tokio::test]
async fn transfer_byte_quotas_are_enforced_before_allocation() {
    let tmp = TempDir::new().unwrap();
    let (st, _registry) = state(tmp.path());
    let app = wire::app(st.clone());
    let unit = st.transfer_max_bytes as u64;

    // One database cannot exceed two transfer-caps of charged bytes. The
    // seeded job is deliberately running, so this tests in-flight admission
    // rather than terminal-artifact retention policy.
    seed_transfer_job(&st, DB, "db-bytes", "tenant-a", 2 * unit, true);
    let (status, v) = post_export(&app, DB, "db-bytes-extra", Some("tenant-b"), 1024).await;
    assert_eq!(status, 429, "{v}");
    assert!(
        v["error"]
            .as_str()
            .unwrap()
            .contains("database transfer byte quota"),
        "{v}"
    );
    assert_eq!(st.transfer_jobs.lock().unwrap().len(), 1);
    assert!(st.registry.diagnostics().is_empty());

    // The tenant cap spans databases: tenant-a already has two units on DB
    // and reaches four units with a second database, so a further small job
    // on a third database is over quota.
    seed_transfer_job(&st, &test_db(1), "tenant-bytes", "tenant-a", 2 * unit, true);
    let db = test_db(2);
    let (status, v) = post_export(&app, &db, "tenant-bytes-extra", Some("tenant-a"), 1024).await;
    assert_eq!(status, 429, "{v}");
    assert!(
        v["error"]
            .as_str()
            .unwrap()
            .contains("tenant transfer byte quota"),
        "{v}"
    );
    assert_eq!(st.transfer_jobs.lock().unwrap().len(), 2);
    assert!(st.registry.diagnostics().is_empty());
}

#[tokio::test]
async fn retained_export_does_not_block_reexport_or_import_of_the_database() {
    let tmp = TempDir::new().unwrap();
    let (st, _registry) = state(tmp.path());
    let app = wire::app(st.clone());
    let unit = st.transfer_max_bytes as u64;

    // A finished export of DB stays charged at its real size for the
    // terminal TTL. A default-size re-export reserves a full transfer unit;
    // the database quota must still admit it instead of refusing every
    // re-export of the database for an hour.
    seed_transfer_job(&st, DB, "finished-export", "tenant-a", 10 * 1024, false);
    let (status, v) = post_export(&app, DB, "re-export", Some("tenant-a"), unit).await;
    assert_eq!(status, 202, "{v}");

    // With that default-size export now running, a further job on the same
    // database (an import-sized reservation) still fits the database quota.
    let (status, v) = post_export(&app, DB, "while-running", Some("tenant-a"), 1024).await;
    assert_eq!(status, 202, "{v}");
    assert!(st.transfer_jobs.lock().unwrap().contains_key(&(
        DB.to_string(),
        "export",
        "finished-export".to_string()
    )));
}

#[tokio::test]
async fn transfer_global_spool_byte_cap_refuses_when_only_running_jobs_remain() {
    let tmp = TempDir::new().unwrap();
    let (st, _registry) = state(tmp.path());
    let app = wire::app(st.clone());
    let unit = st.transfer_max_bytes as u64;

    // Global capacity is eight transfer units. Fill it with running jobs
    // spread across tenants/databases so no terminal artifact can be evicted
    // and no per-tenant/per-database check fires first.
    for i in 0..8 {
        seed_transfer_job(
            &st,
            &test_db(i),
            &format!("global-{i}"),
            &format!("tenant-{i}"),
            unit,
            true,
        );
    }
    let db = test_db(40);
    let (status, v) = post_export(&app, &db, "global-extra", Some("tenant-new"), 1024).await;
    assert_eq!(status, 429, "{v}");
    assert!(
        v["error"].as_str().unwrap().contains("spool byte capacity"),
        "{v}"
    );
    assert_eq!(st.transfer_jobs.lock().unwrap().len(), 8);
    assert!(st.registry.diagnostics().is_empty());
}

#[tokio::test]
async fn running_transfer_holds_a_writer_permit_until_terminal() {
    let tmp = TempDir::new().unwrap();
    let (st, registry) = state(tmp.path());
    let st = st.with_permits(1);
    write(&registry, &["CREATE TABLE t (id INTEGER PRIMARY KEY)"]);
    let app = wire::app(st.clone());

    // One compact recursive insert keeps the job running long enough to make
    // the permit assertion deterministic while staying below SQLite's
    // per-statement length limit.
    let script = "WITH RECURSIVE cnt(x) AS (\
        SELECT 1 UNION ALL SELECT x + 1 FROM cnt WHERE x < 50000\
    ) INSERT INTO t SELECT x FROM cnt;";
    use tower::ServiceExt;
    let req = axum::http::Request::builder()
        .method("POST")
        .uri(format!("/internal/dbs/{DB}/import?jobId=permit-holder"))
        .header("x-of-epoch", "1")
        .header("x-of-seq", "901")
        .body(axum::body::Body::from(script))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status().as_u16(), 202);
    assert_eq!(
        st.permits.available_permits(),
        0,
        "the accepted transfer job must own the writer permit"
    );

    // With the only permit held by the transfer, another transfer is refused
    // before job insertion or spool allocation.
    let (status, v) = post_export(&app, DB, "permit-extra", Some("tenant-x"), 1024).await;
    assert_eq!(status, 429, "{v}");
    assert!(v["error"].as_str().unwrap().contains("overloaded"), "{v}");
    assert!(!st.transfer_jobs.lock().unwrap().contains_key(&(
        DB.to_string(),
        "export",
        "permit-extra".to_string()
    )));

    let done = wait_job(&app, &format!("/internal/dbs/{DB}/import/permit-holder")).await;
    assert_eq!(done["status"], "done", "{done}");
    for _ in 0..100 {
        if st.permits.available_permits() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(
        st.permits.available_permits(),
        1,
        "the permit must be returned when the transfer task exits"
    );
}

#[tokio::test]
async fn authenticated_transfer_requires_a_signed_tenant_header() {
    let tmp = TempDir::new().unwrap();
    let (st, registry) = state(tmp.path());
    write(&registry, &["CREATE TABLE t (id INTEGER PRIMARY KEY)"]);
    let auth = ServiceAuth::new(b"transfer-auth-secret".to_vec());
    let st = st.with_auth(auth.clone());
    let app = wire::app(st);
    let path = format!("/internal/dbs/{DB}/export");
    let body = serde_json::to_vec(&serde_json::json!({"jobId": "signed-job"})).unwrap();
    let handles_before = registry.diagnostics().len();

    // A legacy signature without the tenant header is still a valid service
    // signature, but transfer admission fails closed because the quota key
    // is absent.
    let legacy = auth.sign("POST", &path, &body, Some(0), Some(0));
    use tower::ServiceExt;
    let req = axum::http::Request::builder()
        .method("POST")
        .uri(&path)
        .header("x-of-sql-auth", legacy)
        .header("x-of-epoch", "0")
        .header("x-of-seq", "0")
        .body(axum::body::Body::from(body.clone()))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status().as_u16(), 400);
    assert_eq!(
        registry.diagnostics().len(),
        handles_before,
        "the refused transfer must not allocate another database handle"
    );

    // The correctly signed tenant is accepted.
    let signed = auth.sign_with_tenant(
        "POST",
        &path,
        &body,
        Some(0),
        Some(0),
        Some("team.alpha:01"),
    );
    let req = axum::http::Request::builder()
        .method("POST")
        .uri(&path)
        .header("x-of-sql-auth", signed.clone())
        .header("x-of-epoch", "0")
        .header("x-of-seq", "0")
        .header("x-of-d1-tenant", "team.alpha:01")
        .body(axum::body::Body::from(body.clone()))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status().as_u16(), 202);

    // Reusing that MAC with a different tenant is authentication failure:
    // the quota attribution itself is inside the signed bytes.
    let req = axum::http::Request::builder()
        .method("POST")
        .uri(&path)
        .header("x-of-sql-auth", signed)
        .header("x-of-epoch", "0")
        .header("x-of-seq", "0")
        .header("x-of-d1-tenant", "tenant-b")
        .body(axum::body::Body::from(body))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status().as_u16(), 401);
}

#[tokio::test]
async fn quota_refusal_does_not_evict_terminal_artifacts() {
    let tmp = TempDir::new().unwrap();
    let (st, _registry) = state(tmp.path());
    let app = wire::app(st.clone());
    let unit = st.transfer_max_bytes as u64;

    // Fill the global spool budget with terminal exports. The oldest one is
    // another tenant's artifact; evicting it would not make room within
    // tenant-a's own byte quota.
    let victim_db = test_db(0);
    let victim_path = st.transfer_spool.join(&victim_db).join("oldest.export.sql");
    std::fs::create_dir_all(victim_path.parent().unwrap()).unwrap();
    std::fs::write(&victim_path, b"artifact").unwrap();
    seed_transfer_job(&st, &victim_db, "oldest", "tenant-z", unit, false);
    for i in 1..5 {
        seed_transfer_job(
            &st,
            &test_db(i),
            &format!("tenant-a-{i}"),
            "tenant-a",
            unit,
            false,
        );
    }
    for i in 5..8 {
        seed_transfer_job(
            &st,
            &test_db(i),
            &format!("global-{i}"),
            &format!("tenant-{i}"),
            unit,
            false,
        );
    }
    // Make the other tenant's artifact the unambiguous oldest eviction
    // candidate.
    let victim_key = (victim_db.clone(), "export", "oldest".to_string());
    st.transfer_jobs
        .lock()
        .unwrap()
        .get_mut(&victim_key)
        .unwrap()
        .terminal_at = Some(now_secs() - 60);

    let db = test_db(30);
    let (status, v) = post_export(&app, &db, "tenant-a-extra", Some("tenant-a"), 1024).await;
    assert_eq!(status, 429, "{v}");
    assert!(
        v["error"]
            .as_str()
            .unwrap()
            .contains("tenant transfer byte quota"),
        "{v}"
    );
    assert_eq!(
        st.transfer_jobs.lock().unwrap().len(),
        8,
        "a refused admission must not commit terminal eviction"
    );
    assert!(victim_path.exists(), "refusal must not delete the artifact");
}

#[tokio::test]
async fn global_spool_pressure_evicts_oldest_terminal_after_quota_passes() {
    let tmp = TempDir::new().unwrap();
    let (st, _registry) = state(tmp.path());
    let app = wire::app(st.clone());
    let unit = st.transfer_max_bytes as u64;

    let victim_db = test_db(0);
    let victim_path = st.transfer_spool.join(&victim_db).join("oldest.export.sql");
    std::fs::create_dir_all(victim_path.parent().unwrap()).unwrap();
    std::fs::write(&victim_path, b"artifact").unwrap();
    seed_transfer_job(&st, &victim_db, "oldest", "tenant-z", unit, false);
    for i in 1..8 {
        seed_transfer_job(
            &st,
            &test_db(i),
            &format!("global-{i}"),
            &format!("tenant-{i}"),
            unit,
            false,
        );
    }
    let victim_key = (victim_db.clone(), "export", "oldest".to_string());
    st.transfer_jobs
        .lock()
        .unwrap()
        .get_mut(&victim_key)
        .unwrap()
        .terminal_at = Some(now_secs() - 60);

    let db = test_db(30);
    let (status, v) = post_export(
        &app,
        &db,
        "admitted-after-eviction",
        Some("tenant-new"),
        1024,
    )
    .await;
    assert_eq!(status, 202, "{v}");
    assert!(
        !st.transfer_jobs.lock().unwrap().contains_key(&victim_key),
        "the successful admission commits the planned eviction"
    );
    assert!(!victim_path.exists());
    assert_eq!(st.transfer_jobs.lock().unwrap().len(), 8);
}
