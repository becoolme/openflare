//! Online time-travel HTTP endpoints: the writer stays up, POST quiesces+restores+reopens,
//! GET polls the outcome, dry runs never disturb the serving engine.

use of_objstore::{MemoryStore, ObjectStore};
use of_sql::clock::{Clock, TestClock};
use of_sql::engine::{EngineRegistry, PersisterPair, ResultsFormat, SqlStmt, TxnCtx};
use of_sql::paths::ResourceKind::D1;
use of_sql::paths::{k2_root_for, queue_root_for};
use of_sql::persist::{PersistConfig, Persister};
use of_sql::wire::{self, AppState};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

const KEY: [u8; 32] = [3u8; 32];
const DB: &str = "abcdefghijklmnopqrstuvwxyz";

fn stmt(sql: &str) -> SqlStmt {
    SqlStmt {
        sql: sql.into(),
        params: None,
    }
}

fn ctx() -> TxnCtx {
    TxnCtx {
        epoch: 1,
        deadline: Instant::now() + Duration::from_secs(30),
        dedup: None,
        query_source: of_sql::qstats::QuerySource::Worker,
    }
}

struct Fixture {
    registry: EngineRegistry,
    persister: Arc<Persister>,
    clock: Arc<TestClock>,
}

fn fixture(root: PathBuf) -> Fixture {
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let cfg = PersistConfig {
        lease_ms: 10_000,
        clock_skew_margin_ms: 500,
        holder: "writer".into(),
        checkpoint_every_commits: 0,
        retention_ms: 60_000,
        snapshot_max_bytes: 1 << 30,
    };
    let d1 = Arc::new(Persister::new(
        store.clone(),
        cfg.clone(),
        clock.clone(),
        root.clone(),
        D1,
    ));
    let queue = Arc::new(Persister::new(
        store.clone(),
        cfg.clone(),
        clock.clone(),
        queue_root_for(&root),
        of_sql::paths::ResourceKind::Queue,
    ));
    let k2 = Arc::new(Persister::new(
        store,
        cfg,
        clock.clone(),
        k2_root_for(&root),
        of_sql::paths::ResourceKind::K2,
    ));
    let registry = EngineRegistry::new(root).with_persisters(PersisterPair {
        d1: d1.clone(),
        queue,
        k2,
    });
    Fixture {
        registry,
        persister: d1,
        clock,
    }
}

fn state_with(fx: &Fixture) -> AppState {
    let mut st = AppState::new(PathBuf::from("/unused"), KEY);
    st.registry = Arc::new(fx.registry.clone());
    st
}

async fn post(app: axum::Router, uri: &str, body: &serde_json::Value) -> (u16, serde_json::Value) {
    use tower::ServiceExt;
    let req = axum::http::Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json")
        .body(axum::body::Body::from(body.to_string()))
        .unwrap();
    let res = app.oneshot(req).await.unwrap();
    let status = res.status().as_u16();
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or_default())
}

async fn get(app: axum::Router, uri: &str) -> (u16, serde_json::Value) {
    use tower::ServiceExt;
    let req = axum::http::Request::builder()
        .method("GET")
        .uri(uri)
        .body(axum::body::Body::empty())
        .unwrap();
    let res = app.oneshot(req).await.unwrap();
    let status = res.status().as_u16();
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or_default())
}

fn row_count(p: &Persister) -> i64 {
    let conn = rusqlite::Connection::open(p.db_file_path(DB)).unwrap();
    conn.query_row("SELECT count(*) FROM t", [], |r| r.get(0))
        .unwrap()
}

#[tokio::test]
async fn online_restore_end_to_end_over_http() {
    let tmp = tempfile::tempdir().unwrap();
    let fx = fixture(tmp.path().join("writer"));
    let st = state_with(&fx);
    let app = wire::app(st);

    // Live writer: schema + one row, then more rows later in time.
    let e = fx.registry.get(D1, DB).unwrap();
    e.query_batch_sync(
        &[stmt("CREATE TABLE t(v INTEGER)")],
        &ctx(),
        ResultsFormat::ArrayOfObjects,
    )
    .unwrap();
    // Sixteen commits trigger the natural timeline flush -- production resolution is likewise
    // bounded by the flush cadence.
    for i in 0..16 {
        fx.clock.advance(10);
        e.query_batch_sync(
            &[stmt(&format!("INSERT INTO t VALUES ({i})"))],
            &ctx(),
            ResultsFormat::ArrayOfObjects,
        )
        .unwrap();
    }
    let target = fx.clock.now_ms();
    fx.clock.advance(10);
    e.query_batch_sync(
        &[stmt("INSERT INTO t VALUES (99)")],
        &ctx(),
        ResultsFormat::ArrayOfObjects,
    )
    .unwrap();
    drop(e);

    // Dry run: synchronous, does not disturb the engine.
    let (code, body) = post(
        app.clone(),
        &format!("/internal/dbs/{DB}/time-travel"),
        &serde_json::json!({"atMs": target, "dryRun": true}),
    )
    .await;
    assert_eq!(code, 200, "{body}");
    assert_eq!(body["status"], "done");
    assert_eq!(body["outcome"]["dryRun"], true);
    // Engine untouched: the db never got gated.
    assert!(fx.registry.get(D1, DB).is_ok());

    // Real restore: 202 + poll.
    let (code, body) = post(
        app.clone(),
        &format!("/internal/dbs/{DB}/time-travel"),
        &serde_json::json!({"atMs": target}),
    )
    .await;
    assert_eq!(code, 202, "{body}");
    let rid = body["restoreId"].as_str().unwrap().to_string();

    // While the restore runs the db fails closed; once done the poll reports the outcome.
    let mut outcome = serde_json::Value::Null;
    for _ in 0..200 {
        let (code, body) = get(
            app.clone(),
            &format!("/internal/dbs/{DB}/time-travel/{rid}"),
        )
        .await;
        assert_eq!(code, 200, "{body}");
        if body["status"] == "done" {
            outcome = body["outcome"].clone();
            break;
        }
        if body["status"] == "failed" {
            panic!("restore failed: {body}");
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(outcome["dryRun"], false, "never completed: {outcome}");
    assert!(outcome["newBookmark"].is_string());
    let undo_bookmark = outcome["previousBookmark"]
        .as_str()
        .expect("undo bookmark returned")
        .to_string();

    // Cold-open at the restored state: the second insert is gone, writes resume.
    let e = fx.registry.get(D1, DB).unwrap();
    assert_eq!(row_count(&fx.persister), 16);
    e.query_batch_sync(
        &[stmt("INSERT INTO t VALUES (100)")],
        &ctx(),
        ResultsFormat::ArrayOfObjects,
    )
    .unwrap();
    assert_eq!(row_count(&fx.persister), 17);
    drop(e);

    // Issue #311: undo the restore through the same online endpoint. The undo bookmark
    // points at the pre-restore head (rows 0..15 plus 99); the post-restore write (100)
    // must disappear exactly.
    let (code, body) = post(
        app.clone(),
        &format!("/internal/dbs/{DB}/time-travel"),
        &serde_json::json!({"bookmark": undo_bookmark}),
    )
    .await;
    assert_eq!(code, 202, "{body}");
    let rid = body["restoreId"].as_str().unwrap().to_string();
    let mut undo_outcome = serde_json::Value::Null;
    for _ in 0..200 {
        let (code, body) = get(
            app.clone(),
            &format!("/internal/dbs/{DB}/time-travel/{rid}"),
        )
        .await;
        assert_eq!(code, 200, "{body}");
        if body["status"] == "done" {
            undo_outcome = body["outcome"].clone();
            break;
        }
        if body["status"] == "failed" {
            panic!("undo restore failed: {body}");
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(undo_outcome["dryRun"], false, "never completed: {undo_outcome}");

    // The writer cold-opens the undo-restored head: 99 is back, 100 is gone.
    let e = fx.registry.get(D1, DB).unwrap();
    let conn = rusqlite::Connection::open(fx.persister.db_file_path(DB)).unwrap();
    let n99: i64 = conn
        .query_row("SELECT count(*) FROM t WHERE v = 99", [], |r| r.get(0))
        .unwrap();
    let n100: i64 = conn
        .query_row("SELECT count(*) FROM t WHERE v = 100", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!((n99, n100, row_count(&fx.persister)), (1, 0, 17));
    drop(conn);
    drop(e);
}

#[tokio::test]
async fn rejects_bad_requests_and_unknown_ids() {
    let tmp = tempfile::tempdir().unwrap();
    let fx = fixture(tmp.path().join("writer"));
    let app = wire::app(state_with(&fx));

    // Both atMs and bookmark -> 400.
    let (code, _) = post(
        app.clone(),
        &format!("/internal/dbs/{DB}/time-travel"),
        &serde_json::json!({"atMs": 1, "bookmark": "x"}),
    )
    .await;
    assert_eq!(code, 400);
    // Neither -> 400.
    let (code, _) = post(
        app.clone(),
        &format!("/internal/dbs/{DB}/time-travel"),
        &serde_json::json!({}),
    )
    .await;
    assert_eq!(code, 400);
    // Invalid database id -> 400.
    let (code, _) = post(
        app.clone(),
        "/internal/dbs/INVALID/time-travel",
        &serde_json::json!({"atMs": 1}),
    )
    .await;
    assert_eq!(code, 400);
    // Unknown restoreId -> 404.
    let (code, _) = get(app.clone(), &format!("/internal/dbs/{DB}/time-travel/nope")).await;
    assert_eq!(code, 404);
}

/// Issue #1000: both the dry-run and the real-restore branches must be
/// bounded by the writer permits (and drain slots); when the pool is
/// exhausted both reject 429 instead of spawning unbounded work.
#[tokio::test]
async fn time_travel_rejects_when_writer_permits_are_exhausted() {
    let tmp = tempfile::tempdir().unwrap();
    let fx = fixture(tmp.path().join("writer"));
    // One writer permit, held by the test for most of the test.
    let st = state_with(&fx).with_permits(1);
    let held = st.permits.clone().try_acquire_owned().unwrap();
    let app = wire::app(st);

    // Seed a restorable database (release flushes the timeline tail).
    let e = fx.registry.get(D1, DB).unwrap();
    e.query_batch_sync(
        &[stmt("CREATE TABLE t(v INTEGER)")],
        &ctx(),
        ResultsFormat::ArrayOfObjects,
    )
    .unwrap();
    let target = fx.clock.now_ms();
    e.query_batch_sync(
        &[stmt("INSERT INTO t VALUES (1)")],
        &ctx(),
        ResultsFormat::ArrayOfObjects,
    )
    .unwrap();
    e.release_lease();
    drop(e);

    let (code, body) = post(
        app.clone(),
        &format!("/internal/dbs/{DB}/time-travel"),
        &serde_json::json!({"atMs": target, "dryRun": true}),
    )
    .await;
    assert_eq!(code, 429, "dry run must be bounded: {body}");
    let (code, body) = post(
        app.clone(),
        &format!("/internal/dbs/{DB}/time-travel"),
        &serde_json::json!({"atMs": target}),
    )
    .await;
    assert_eq!(code, 429, "real restore must be bounded: {body}");

    // Releasing the permit lets the dry run through again.
    drop(held);
    let (code, body) = post(
        app.clone(),
        &format!("/internal/dbs/{DB}/time-travel"),
        &serde_json::json!({"atMs": target, "dryRun": true}),
    )
    .await;
    assert_eq!(code, 200, "{body}");
    assert_eq!(body["status"], "done");
}

#[tokio::test]
async fn restore_of_unknown_database_fails_cleanly() {
    let tmp = tempfile::tempdir().unwrap();
    let fx = fixture(tmp.path().join("writer"));
    let app = wire::app(state_with(&fx));
    // No manifest at all: the restore reports failure, not a hang, and the gate clears.
    let (code, body) = post(
        app.clone(),
        &format!("/internal/dbs/{DB}/time-travel"),
        &serde_json::json!({"atMs": 1}),
    )
    .await;
    assert_eq!(code, 202, "{body}");
    let rid = body["restoreId"].as_str().unwrap().to_string();
    for _ in 0..200 {
        let (_, body) = get(
            app.clone(),
            &format!("/internal/dbs/{DB}/time-travel/{rid}"),
        )
        .await;
        if body["status"] == "failed" {
            return;
        }
        assert_ne!(
            body["status"], "done",
            "no-manifest restore must not succeed"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    panic!("never reached a terminal state");
}
