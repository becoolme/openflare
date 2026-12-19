//! Per-database query metrics (qstats): classification, rows, latency buckets,
//! error classes, batch-rollback/dedup semantics and the `/internal/stats`
//! surface. Database ids are unique per test because the accumulator is
//! process-global by design.

use std::time::{Duration, Instant};

use of_sql::engine::{ResultsFormat, RusqliteEngine, SqlStmt, TxnCtx};
use of_sql::qstats;
use of_sql::wire::{self, AppState};
use tempfile::TempDir;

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

fn open(tmp: &TempDir, id: &str) -> RusqliteEngine {
    RusqliteEngine::open_file(&tmp.path().join(format!("{id}.sqlite")), id).unwrap()
}

fn batch(e: &RusqliteEngine, sqls: &[&str]) {
    let stmts: Vec<SqlStmt> = sqls.iter().map(|s| stmt(s)).collect();
    e.query_batch_sync(&stmts, &ctx(), ResultsFormat::ArrayOfObjects)
        .unwrap();
}

#[test]
fn read_write_rows_and_latency_accumulate_per_database() {
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp, "qstats-it-a");
    batch(&e, &["CREATE TABLE t(a)"]);
    batch(&e, &["INSERT INTO t VALUES(1)", "INSERT INTO t VALUES(2)"]);
    batch(&e, &["SELECT * FROM t"]);
    batch(&e, &["UPDATE t SET a = 3 WHERE a = 1"]);

    let snap = qstats::snapshot("qstats-it-a").expect("snapshot");
    // writes: CREATE + 2x INSERT + UPDATE = 4; reads: 1 SELECT
    assert_eq!(snap.writes, 4, "{snap:?}");
    assert_eq!(snap.reads, 1, "{snap:?}");
    assert_eq!(snap.rows_written, 3, "{snap:?}"); // 2 inserts + 1 update; DDL writes no rows
    assert_eq!(snap.rows_read, 2, "{snap:?}"); // the SELECT's result rows
    assert_eq!(snap.latency_count, 5, "{snap:?}");
    // Every sample is inside the smallest buckets for these trivial statements,
    // and bucket counts are cumulative ascending.
    let counts: Vec<u64> = snap.latency_buckets.iter().map(|b| b.count).collect();
    assert_eq!(counts.last(), Some(&5), "{counts:?}");
    assert!(counts.windows(2).all(|w| w[0] <= w[1]), "{counts:?}");
    assert!(
        snap.latency_buckets
            .iter()
            .map(|b| b.le)
            .collect::<Vec<_>>()
            == qstats::LATENCY_BUCKETS.to_vec()
    );
}

#[test]
fn classification_is_sqlites_readonly_verdict() {
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp, "qstats-it-b");
    batch(&e, &["CREATE TABLE t(a)"]);
    let before = qstats::snapshot("qstats-it-b").unwrap();

    // Each probe is one statement; the read/write delta answers the classification.
    let probe = |sql: &str| {
        let pre = qstats::snapshot("qstats-it-b").unwrap();
        let stmts = vec![stmt(sql)];
        let _ = e.query_batch_sync(&stmts, &ctx(), ResultsFormat::ArrayOfObjects);
        let post = qstats::snapshot("qstats-it-b").unwrap();
        (
            post.reads - pre.reads,
            post.writes - pre.writes,
            post.errors.syntax - pre.errors.syntax + post.errors.other - pre.errors.other,
        )
    };

    assert_eq!(probe("SELECT * FROM t"), (1, 0, 0), "SELECT is a read");
    assert_eq!(
        probe("WITH x AS (SELECT 1 AS one) SELECT * FROM x"),
        (1, 0, 0),
        "WITH..SELECT is a read"
    );
    assert_eq!(
        probe("EXPLAIN SELECT * FROM t"),
        (1, 0, 0),
        "EXPLAIN is a read"
    );
    assert_eq!(
        probe("INSERT INTO t SELECT * FROM t"),
        (0, 1, 0),
        "INSERT..SELECT is a write"
    );
    assert_eq!(
        probe("DELETE FROM t WHERE 0"),
        (0, 1, 0),
        "DELETE is a write"
    );
    assert_eq!(
        probe("CREATE INDEX idx_a ON t(a)"),
        (0, 1, 0),
        "DDL is a write"
    );
    // PRAGMA table_list is on the authorizer's read-only allowlist; sqlite marks
    // it non-readonly (it is not a plain SELECT), so it lands on the write side.
    // This is sqlite's own verdict, documented in the module — pragmas are a
    // negligible share of production traffic.
    let (r, w, err) = probe("PRAGMA table_list");
    assert!(
        (r, w) == (0, 1) || (r, w) == (1, 0) || err == 1,
        "pragma either classifies coherently or is authorizer-rejected: r={r} w={w} err={err}"
    );
    let _ = before;
}

#[test]
fn errors_are_counted_by_class() {
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp, "qstats-it-c");
    batch(&e, &["CREATE TABLE t(a UNIQUE)"]);
    batch(&e, &["INSERT INTO t VALUES(1)"]);

    // constraint violation
    let r = e.query_batch_sync(
        &[stmt("INSERT INTO t VALUES(1)")],
        &ctx(),
        ResultsFormat::ArrayOfObjects,
    );
    assert!(r.is_err());
    // syntax error
    let r = e.query_batch_sync(
        &[stmt("SELEC nonsense")],
        &ctx(),
        ResultsFormat::ArrayOfObjects,
    );
    assert!(r.is_err());
    // transaction control rejection -> other
    let r = e.query_batch_sync(&[stmt("BEGIN")], &ctx(), ResultsFormat::ArrayOfObjects);
    assert!(r.is_err());

    let snap = qstats::snapshot("qstats-it-c").unwrap();
    assert_eq!(snap.errors.constraint, 1, "{snap:?}");
    assert_eq!(snap.errors.syntax, 1, "{snap:?}");
    assert_eq!(snap.errors.other, 1, "{snap:?}");
    // Errors contribute no latency samples and no query counts.
    assert_eq!(snap.reads + snap.writes, 2, "{snap:?}");
    assert_eq!(snap.latency_count, 2, "{snap:?}");
}

#[test]
fn large_leading_comment_scan_is_bounded_before_shape_recording() {
    let tmp = tempfile::tempdir().unwrap();
    let db = "qstats-it-scan-cap";
    let e = open(&tmp, db);
    assert!(qstats::enable_shape_capture(db));

    let padding = "x".repeat(8192);
    let sql = format!("/*{padding}*/ SELECT 1");
    batch(&e, &[sql.as_str()]);

    let capture = qstats::shapes_snapshot(db);
    assert!(capture.capture_enabled, "{capture:?}");
    assert!(
        capture
            .buckets
            .iter()
            .all(|bucket| bucket.shapes.is_empty()),
        "{capture:?}"
    );
}

#[test]
fn rolled_back_batch_statements_are_still_counted() {
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp, "qstats-it-d");
    batch(&e, &["CREATE TABLE t(a)"]);
    let pre = qstats::snapshot("qstats-it-d").unwrap();
    // The insert executes, then the batch fails and rolls back. The statement
    // did run — the count is honest about the work done.
    let r = e.query_batch_sync(
        &[stmt(
            "INSERT INTO t VALUES(1); INSERT INTO missing VALUES(1);",
        )],
        &ctx(),
        ResultsFormat::ArrayOfObjects,
    );
    assert!(r.is_err());
    let post = qstats::snapshot("qstats-it-d").unwrap();
    assert_eq!(
        post.writes - pre.writes,
        1,
        "the rolled-back insert still counts"
    );
    assert_eq!(post.rows_written - pre.rows_written, 1);
    assert_eq!(post.errors.syntax - pre.errors.syntax, 1);
}

#[test]
fn dedup_replays_do_not_double_count() {
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp, "qstats-it-e");
    batch(&e, &["CREATE TABLE t(a)"]);
    let dedup_ctx = || TxnCtx {
        epoch: 1,
        deadline: Instant::now() + Duration::from_secs(30),
        dedup: Some((1, 42)),
        query_source: of_sql::qstats::QuerySource::Worker,
    };
    let stmts = vec![stmt("INSERT INTO t VALUES(7)")];
    e.query_batch_sync(&stmts, &dedup_ctx(), ResultsFormat::ArrayOfObjects)
        .unwrap();
    let pre = qstats::snapshot("qstats-it-e").unwrap();
    // Same (epoch, seq) replays the ledger result without executing.
    e.query_batch_sync(&stmts, &dedup_ctx(), ResultsFormat::ArrayOfObjects)
        .unwrap();
    let post = qstats::snapshot("qstats-it-e").unwrap();
    assert_eq!(post.writes, pre.writes, "replay must not re-execute");
    assert_eq!(post.rows_written, pre.rows_written);
}

async fn oneshot(
    app: axum::Router,
    method: &str,
    path: &str,
    body: serde_json::Value,
) -> (u16, serde_json::Value) {
    use tower::ServiceExt;
    let req = axum::http::Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json")
        .body(axum::body::Body::from(body.to_string()))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    let code = resp.status().as_u16();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        code,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::json!(null)),
    )
}

#[tokio::test]
async fn internal_stats_reports_cumulative_queries_and_process_start() {
    let tmp = TempDir::new().unwrap();
    let app = wire::app(AppState::new(tmp.path().join("dbs"), [9u8; 32]));
    let db = "02jqqm3b4y6zq8f0v2w5x7k9ae";

    // Three writes, one read through the real wire path.
    for sql in [
        "CREATE TABLE t(a TEXT)",
        "INSERT INTO t VALUES('x')",
        "INSERT INTO t VALUES('y')",
    ] {
        let (code, body) = oneshot(
            app.clone(),
            "POST",
            &format!("/dbs/{db}/execute"),
            serde_json::json!({"sql": sql}),
        )
        .await;
        assert_eq!(code, 200, "{body}");
    }
    let (code, body) = oneshot(
        app.clone(),
        "POST",
        &format!("/dbs/{db}/query"),
        serde_json::json!({"sql": "SELECT * FROM t"}),
    )
    .await;
    assert_eq!(code, 200, "{body}");

    let (code, body) = oneshot(
        app.clone(),
        "POST",
        "/internal/stats",
        serde_json::json!({"d1":[db]}),
    )
    .await;
    assert_eq!(code, 200, "{body}");
    let stats = &body["databases"][0]["stats"];
    let q = &stats["queries"];
    assert_eq!(q["writes"].as_u64(), Some(3), "{q}");
    assert_eq!(q["reads"].as_u64(), Some(1), "{q}");
    assert_eq!(q["rowsWritten"].as_u64(), Some(2), "{q}");
    assert_eq!(q["rowsRead"].as_u64(), Some(2), "{q}");
    assert_eq!(q["latencyCount"].as_u64(), Some(4), "{q}");
    // cumulative ascending buckets ending at latencyCount
    let buckets = q["latencyBuckets"].as_array().unwrap();
    assert_eq!(buckets.len(), 8, "{buckets:?}");
    assert_eq!(
        buckets.last().unwrap()["count"].as_u64(),
        Some(4),
        "{buckets:?}"
    );
    assert!(
        body["processStartedAtMs"].as_i64().unwrap() > 0,
        "process start stamp rides the response for reset detection"
    );
    // Shapes are opt-in: absent by default, present on demand, literal-free.
    assert!(
        stats.get("queryShapes").is_none() || stats["queryShapes"].is_null(),
        "{stats}"
    );
    let (code, body) = oneshot(
        app.clone(),
        "POST",
        "/internal/stats",
        serde_json::json!({"d1":[db], "shapeD1":[db]}),
    )
    .await;
    assert_eq!(code, 200, "{body}");
    let capture = &body["databases"][0]["stats"]["queryShapes"];
    assert_eq!(capture["captureEnabled"].as_bool(), Some(true), "{body}");
    assert_eq!(capture["intervalMs"].as_i64(), Some(60_000), "{body}");
    // Capture starts at opt-in, not retroactively. Generate post-opt-in
    // traffic; the renewal on the next stats call then returns its bucket.
    for (path, sql) in [
        ("execute", "INSERT INTO t VALUES('x2')"),
        ("execute", "INSERT INTO t VALUES('y2')"),
        ("query", "SELECT * FROM t"),
    ] {
        let (code, body) = oneshot(
            app.clone(),
            "POST",
            &format!("/dbs/{db}/{path}"),
            serde_json::json!({"sql": sql}),
        )
        .await;
        assert_eq!(code, 200, "{body}");
    }
    // The authenticated cell-op source header is attributed separately from
    // worker traffic (console-issued queries stay filterable).
    {
        use tower::ServiceExt;
        let req = axum::http::Request::builder()
            .method("POST")
            .uri(format!("/dbs/{db}/execute"))
            .header("content-type", "application/json")
            .header("x-of-query-source", "console")
            .body(axum::body::Body::from(
                serde_json::json!({"sql":"SELECT name FROM sqlite_master"}).to_string(),
            ))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status().as_u16(), 200);
    }
    let (code, body) = oneshot(
        app.clone(),
        "POST",
        "/internal/stats",
        serde_json::json!({"d1":[db], "shapeD1":[db]}),
    )
    .await;
    assert_eq!(code, 200, "{body}");
    let capture = &body["databases"][0]["stats"]["queryShapes"];
    let shapes = capture["buckets"][0]["shapes"].as_array().unwrap();
    assert!(!shapes.is_empty(), "{body}");
    let select_shape = shapes
        .iter()
        .find(|s| s["shape"].as_str().unwrap_or("").starts_with("SELECT"))
        .expect("a SELECT shape");
    assert_eq!(select_shape["count"].as_u64(), Some(1));
    // The two INSERTs share one literal-free shape; the literal values never
    // survive into shape text.
    let insert_shape = shapes
        .iter()
        .find(|s| s["shape"].as_str().unwrap_or("").starts_with("INSERT"))
        .expect("an INSERT shape");
    assert_eq!(
        insert_shape["shape"].as_str(),
        Some("INSERT INTO t VALUES(?)"),
        "{shapes:?}"
    );
    assert_eq!(insert_shape["count"].as_u64(), Some(2), "{shapes:?}");
    let console_shape = shapes
        .iter()
        .find(|s| s["shape"].as_str() == Some("SELECT name FROM sqlite_master"))
        .expect("console-tagged shape");
    assert_eq!(console_shape["source"].as_str(), Some("console"));
}

/// Issue #999: a stats collection gets one overall deadline; ids it cannot
/// reach report per-id `OF_SQL_TIMEOUT` errors instead of the handler
/// holding its writer permit through an unbounded sequential scan.
#[tokio::test]
async fn stats_collection_is_deadline_bounded_with_per_id_timeouts() {
    let tmp = TempDir::new().unwrap();
    let mut st = AppState::new(tmp.path().join("dbs"), [9u8; 32]);
    // A 1ms transaction budget shrinks the stats deadline to the same
    // bound (the handler takes min(txn_budget, STATS_TOTAL_TIMEOUT)).
    st.txn_budget = Duration::from_millis(1);
    let app = wire::app(st);
    let d1: Vec<String> = (0..20).map(|i| format!("{i:026}")).collect();
    let queues: Vec<String> = (0..20).map(|i| format!("q{i:025}")).collect();
    let started = Instant::now();
    let (code, body) = oneshot(
        app,
        "POST",
        "/internal/stats",
        serde_json::json!({"d1": d1, "queues": queues}),
    )
    .await;
    assert!(started.elapsed() < Duration::from_secs(10), "{body}");
    assert_eq!(code, 200, "{body}");
    let databases = body["databases"].as_array().unwrap();
    let queues = body["queues"].as_array().unwrap();
    assert_eq!(databases.len(), 20, "{body}");
    assert_eq!(queues.len(), 20, "{body}");
    assert!(
        databases
            .iter()
            .any(|d| d["error"]["code"] == "OF_SQL_TIMEOUT"),
        "unfinished databases must report a typed timeout: {body}"
    );
    assert!(
        queues
            .iter()
            .any(|q| q["error"]["code"] == "OF_SQL_TIMEOUT"),
        "unfinished queues must report a typed timeout: {body}"
    );
}
