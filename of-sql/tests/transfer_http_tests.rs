//! D1 transfer HTTP endpoints: EXPORT spools a digest-hashed artifact the
//! cell downloads, IMPORT spools the ingress script and executes it in one
//! deduped transaction. Job ids are idempotent-start keys; mismatched
//! replays fail closed.

use of_sql::engine::{EngineRegistry, ResultsFormat, SqlStmt, TxnCtx};
use of_sql::paths::ResourceKind::D1;
use of_sql::wire::{self, AppState};
use std::path::PathBuf;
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
    let engine = registry.get_until(D1, DB, Instant::now() + Duration::from_secs(10)).unwrap();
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
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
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
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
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
    let bytes = axum::body::to_bytes(res.into_body(), 8 << 20).await.unwrap();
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
    let app = wire::app(st);
    let body = serde_json::json!({"jobId": "job-1"}).to_string();
    let (status, v) = post(&app, &format!("/internal/dbs/{DB}/export"), axum::body::Body::from(body)).await;
    assert_eq!(status, 202, "{v}");
    let done = wait_job(&app, &export_uri("job-1")).await;
    assert_eq!(done["status"], "done", "{done}");
    let outcome = &done["outcome"];
    let bytes = outcome["bytes"].as_u64().unwrap();
    let sha = outcome["sha256"].as_str().unwrap().to_string();
    assert!(bytes > 0);
    assert_eq!(outcome["tables"], 1);
    assert_eq!(outcome["mode"], "full");

    let (status, headers, data) = get_bytes(&app, &format!("{}/data", export_uri("job-1"))).await;
    assert_eq!(status, 200);
    assert_eq!(data.len() as u64, bytes);
    use sha2::Digest;
    assert_eq!(hex::encode(sha2::Sha256::digest(&data)), sha);
    assert_eq!(headers.get("x-of-export-sha256").unwrap(), &sha);
    let text = String::from_utf8(data).unwrap();
    assert!(text.starts_with("PRAGMA defer_foreign_keys=TRUE;"), "{text}");
    assert!(text.contains("INSERT INTO \"t\""), "{text}");
    assert!(text.contains("alpha"), "{text}");

    // Idempotent start: replaying the same job id returns the terminal state.
    let body = serde_json::json!({"jobId": "job-1"}).to_string();
    let (status, v) = post(&app, &format!("/internal/dbs/{DB}/export"), axum::body::Body::from(body)).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["status"], "done");
    // A replay with different input fails closed.
    let body = serde_json::json!({"jobId": "job-1", "mode": "schema"}).to_string();
    let (status, _) = post(&app, &format!("/internal/dbs/{DB}/export"), axum::body::Body::from(body)).await;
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
    let (status, _) = post(&app, &format!("/internal/dbs/{DB}/export"), axum::body::Body::from(body)).await;
    assert_eq!(status, 202);
    let done = wait_job(&app, &export_uri("bad-subset")).await;
    assert_eq!(done["status"], "failed", "{done}");
    assert!(done["error"].as_str().unwrap().contains("ghost"), "{done}");
    // And no downloadable artifact exists for it.
    let (status, _, _) = get_bytes(&app, &format!("{}/data", export_uri("bad-subset"))).await;
    assert_eq!(status, 409);
    // Valid subset succeeds.
    let body = serde_json::json!({"jobId": "good-subset", "tables": ["real"]}).to_string();
    let (status, _) = post(&app, &format!("/internal/dbs/{DB}/export"), axum::body::Body::from(body)).await;
    assert_eq!(status, 202);
    let done = wait_job(&app, &export_uri("good-subset")).await;
    assert_eq!(done["status"], "done", "{done}");
}

#[tokio::test]
async fn import_job_executes_and_dedups_by_seq() {
    let tmp = TempDir::new().unwrap();
    let (st, registry) = state(tmp.path());
    write(&registry, &["CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)"]);
    let app = wire::app(st);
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

    // The rows really landed.
    let engine = registry.get_until(D1, DB, Instant::now() + Duration::from_secs(10)).unwrap();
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
    use tower::ServiceExt as _;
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
    assert_eq!(out[0].results[0]["c"], 2, "ledger replay must not double-apply");

    // Same dedup seq with a DIFFERENT script fails closed (collision).
    let req = axum::http::Request::builder()
        .method("POST")
        .uri(format!("/internal/dbs/{DB}/import?jobId=imp-3"))
        .header("x-of-epoch", "1")
        .header("x-of-seq", "4242")
        .body(axum::body::Body::from("INSERT INTO t VALUES (9, 'nine');".to_string()))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status().as_u16(), 202);
    let done = wait_job(&app, &format!("/internal/dbs/{DB}/import/imp-3")).await;
    assert_eq!(done["status"], "failed", "{done}");
    assert!(done["error"].as_str().unwrap().contains("dedup key collision"), "{done}");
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
    post(&app, &format!("/internal/dbs/{DB}/export"), axum::body::Body::from(body)).await;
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
    let engine = registry.get_until(D1, DB2, Instant::now() + Duration::from_secs(10)).unwrap();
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
) -> (axum::http::Request<axum::body::Body>, tokio::io::DuplexStream) {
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
    assert_eq!(spool_file_count(&spool), 0, "over-cap temp spool must be removed");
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
    write(&registry, &["CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)"]);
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
    assert_eq!(spool_file_count(&spool), 0, "unauthenticated spool must be removed");
    let engine = registry.get_until(D1, DB, Instant::now() + Duration::from_secs(10)).unwrap();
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
    assert_eq!(out[0].results[0]["c"], 0, "unauthenticated import must not execute");

    // Signed for this exact body: digest verification accepts and the job runs.
    let token = auth.sign("POST", &uri, script.as_bytes(), Some(1), Some(99));
    let req = axum::http::Request::builder()
        .method("POST")
        .uri(&uri)
        .header("x-of-epoch", "1")
        .header("x-of-seq", "99")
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
        let bytes = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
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
    let (st, registry) = state(tmp.path());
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
