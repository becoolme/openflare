//! Engine behavior tests (section 3): transaction/meta/format/BLOB/authorizer/limits/timeout/path/single-writer/dedup.

use of_sql::paths::ResourceKind::D1;
use std::time::{Duration, Instant};

use of_sql::engine::{EngineError, ResultsFormat, RusqliteEngine, SqlStmt, TxnCtx};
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

fn open(tmp: &TempDir) -> RusqliteEngine {
    RusqliteEngine::open_file(&tmp.path().join("db.sqlite"), "db").unwrap()
}

fn batch(
    e: &RusqliteEngine,
    sqls: &[&str],
) -> Result<Vec<of_sql::engine::QueryResult>, EngineError> {
    let stmts: Vec<SqlStmt> = sqls.iter().map(|s| stmt(s)).collect();
    e.query_batch_sync(&stmts, &ctx(), ResultsFormat::ArrayOfObjects)
}

#[test]
fn single_txn_rolls_back_whole_batch() {
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp);
    // Second statement fails -> whole batch rolls back: CREATE should not exist either
    let r = batch(
        &e,
        &[
            "CREATE TABLE t(a)",
            "INSERT INTO t VALUES(1)",
            "SELECT * FROM nonexistent",
        ],
    );
    assert!(r.is_err());
    // Table does not exist = rollback took effect
    let r2 = batch(&e, &["SELECT * FROM t"]);
    assert!(r2.is_err());
    assert!(r2.unwrap_err().wire_message().contains("t"));
}

#[test]
fn multi_statement_sql_executes_every_statement_in_order() {
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp);
    let script = "CREATE TABLE first_table(a);\nCREATE TABLE second_table(a);\nINSERT INTO first_table VALUES(1);";
    let stmts = vec![stmt(script)];
    let r = e
        .query_batch_sync(&stmts, &ctx(), ResultsFormat::ArrayOfObjects)
        .unwrap();
    assert_eq!(r.len(), 3, "{r:?}");
    assert!(r.iter().all(|result| result.success));
    let check = batch(&e, &["SELECT a FROM first_table"]).unwrap();
    assert_eq!(check[0].results, serde_json::json!([{ "a": 1 }]));
    batch(&e, &["SELECT * FROM second_table"]).unwrap();
}

#[test]
fn multi_statement_sql_rolls_back_when_a_later_statement_fails() {
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp);
    let script = "CREATE TABLE partial_table(a);\nINSERT INTO definitely_missing_table VALUES(1);";
    let stmts = vec![stmt(script)];
    let r = e.query_batch_sync(&stmts, &ctx(), ResultsFormat::ArrayOfObjects);
    assert!(r.is_err());
    let check = batch(&e, &["SELECT * FROM partial_table"]);
    assert!(check.is_err(), "first statement committed despite rollback");
}

#[test]
fn multi_statement_sql_uses_sqlite_trigger_boundaries() {
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp);
    let script = "CREATE TABLE trigger_log(a);\nCREATE TRIGGER log_trigger AFTER INSERT ON trigger_log BEGIN\n  UPDATE trigger_log SET a = new.a || ';triggered' WHERE rowid = new.rowid;\nEND;\nINSERT INTO trigger_log VALUES('x');";
    let stmts = vec![stmt(script)];
    let r = e
        .query_batch_sync(&stmts, &ctx(), ResultsFormat::ArrayOfObjects)
        .unwrap();
    assert_eq!(r.len(), 3, "{r:?}");
    let check = batch(&e, &["SELECT a FROM trigger_log"]).unwrap();
    assert_eq!(
        check[0].results,
        serde_json::json!([{ "a": "x;triggered" }])
    );
}

#[test]
fn transaction_control_cannot_escape_the_engine_transaction() {
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp);
    let script = "CREATE TABLE tx_escape(a);\nCOMMIT;\nCREATE TABLE later_table(a);";
    let stmts = vec![stmt(script)];
    let r = e.query_batch_sync(&stmts, &ctx(), ResultsFormat::ArrayOfObjects);
    assert!(r.is_err());
    let check = batch(&e, &["SELECT * FROM tx_escape"]);
    assert!(check.is_err(), "user COMMIT escaped the engine transaction");
    for sql in ["COMMIT", "BEGIN", "ROLLBACK", "END"] {
        assert!(batch(&e, &[sql]).is_err(), "{sql} must be engine-managed");
    }
}

#[test]
fn first_error_only_returned() {
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp);
    let r = batch(&e, &["SELECT * FROM missing1", "SELECT * FROM missing2"]).unwrap_err();
    let msg = r.wire_message();
    assert!(
        msg.contains("missing1") && !msg.contains("missing2"),
        "{msg}"
    );
}

#[test]
fn meta_fields() {
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp);
    batch(&e, &["CREATE TABLE t(a)"]).unwrap();
    let r = batch(&e, &["INSERT INTO t VALUES(1)", "SELECT a FROM t"]).unwrap();
    let ins = &r[0].meta;
    assert_eq!(ins.changes, 1);
    assert_eq!(ins.last_row_id, 1);
    assert!(ins.changed_db);
    assert!(ins.size_after > 0);
    let sel = &r[1].meta;
    assert_eq!(sel.rows_read, 1);
    assert_eq!(sel.rows_written, 0); // SELECT does not write
    assert!(!sel.changed_db);
}

#[test]
fn results_format_variants() {
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp);
    batch(&e, &["CREATE TABLE t(a,b)", "INSERT INTO t VALUES(1,'x')"]).unwrap();
    let stmts = vec![stmt("SELECT a,b FROM t")];
    let c = ctx();
    let r = e
        .query_batch_sync(&stmts, &c, ResultsFormat::RowsAndColumns)
        .unwrap();
    let v = &r[0].results;
    assert_eq!(v["columns"], serde_json::json!(["a", "b"]));
    assert_eq!(v["rows"], serde_json::json!([[1, "x"]]));
    let r = e
        .query_batch_sync(&stmts, &c, ResultsFormat::ArrayOfObjects)
        .unwrap();
    assert_eq!(r[0].results, serde_json::json!([{ "a": 1, "b": "x" }]));
    // NONE: same as miniflare, still returned as an array of objects
    let r = e.query_batch_sync(&stmts, &c, ResultsFormat::None).unwrap();
    assert!(r[0].results.is_array());
}

#[test]
fn results_format_invalid_falls_back() {
    assert_eq!(ResultsFormat::parse(None), ResultsFormat::ArrayOfObjects);
    assert_eq!(
        ResultsFormat::parse(Some("bogus")),
        ResultsFormat::ArrayOfObjects
    );
    assert_eq!(
        ResultsFormat::parse(Some("")),
        ResultsFormat::ArrayOfObjects
    );
}

#[test]
fn empty_and_comment_only_batches_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp);
    // miniflare filters `^\s+--`: line comments after indentation/newline are stripped -> no "no statement" error
    for sql in ["", "   ", "  -- c", "  -- c\n   -- d"] {
        let r = batch(&e, &[sql]);
        assert!(
            matches!(
                r.unwrap_err(),
                EngineError::Message(m) if m == "No SQL statements detected."
            ),
            "{sql}"
        );
    }
    // `--` at the very start of the string (no leading whitespace) is not stripped -> reaches SQLite, which reports a "no statement"-class error
    assert!(batch(&e, &["-- comment"]).is_err());
    assert!(batch(&e, &["-- a\n-- b"]).is_err());
}

#[test]
fn blob_roundtrip() {
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp);
    batch(&e, &["CREATE TABLE t(b BLOB)"]).unwrap();
    let stmts = vec![SqlStmt {
        sql: "INSERT INTO t VALUES(?)".into(),
        params: Some(vec![of_sql::engine::SqlValue::Blob(vec![0, 1, 2, 255])]),
    }];
    e.query_batch_sync(&stmts, &ctx(), ResultsFormat::ArrayOfObjects)
        .unwrap();
    let r = batch(&e, &["SELECT b FROM t"]).unwrap();
    assert_eq!(r[0].results, serde_json::json!([{ "b": [0, 1, 2, 255] }]));
}

#[test]
fn big_int_and_float() {
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp);
    let stmts = vec![stmt(
        "SELECT 9223372036854775807 as big, 1.5e300 as f, -0.0 as z",
    )];
    let r = e
        .query_batch_sync(&stmts, &ctx(), ResultsFormat::ArrayOfObjects)
        .unwrap();
    assert_eq!(
        r[0].results[0]["big"],
        serde_json::json!(9223372036854775807i64)
    );
    assert!(r[0].results[0]["f"].as_f64().unwrap() > 1e299);
}

// ---------- authorizer deny items ----------

#[test]
fn attach_and_variants_denied() {
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp);
    for sql in [
        "ATTACH DATABASE 'x.db' AS x",
        "ATTACH ':memory:' AS x",
        "attach 'file:victim?mode=ro' as v",
        "DETACH DATABASE main",
        "ATTACH 't2' as t2; CREATE TABLE t2.evil(a)",
    ] {
        let r = batch(&e, &[sql]);
        assert!(r.is_err(), "should deny: {sql}");
    }
}

#[test]
fn pragma_restrictions() {
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp);
    // read allowlist passes
    assert!(batch(&e, &["PRAGMA table_info(t)"]).is_ok());
    assert!(batch(&e, &["PRAGMA integrity_check"]).is_ok());
    // writes and engine-managed items rejected
    for sql in [
        "PRAGMA journal_mode=WAL",
        "PRAGMA synchronous=OFF",
        "PRAGMA foreign_keys=ON",
        "PRAGMA cache_size=1000",
        "PRAGMA wal_checkpoint",
        "PRAGMA miniflare_d1_export('/tmp/x', '', '')",
    ] {
        assert!(batch(&e, &[sql]).is_err(), "should deny: {sql}");
    }
    // foreign_keys read allowed
    assert!(batch(&e, &["PRAGMA foreign_keys"]).is_ok());
    // dump() starts with this statement; restoring a dump must work.
    assert!(batch(&e, &["PRAGMA defer_foreign_keys=TRUE"]).is_ok());
    assert!(batch(&e, &["PRAGMA defer_foreign_keys"]).is_ok());
    assert!(batch(&e, &["PRAGMA defer_foreign_keys=banana"]).is_err());
}

#[test]
fn function_denylist() {
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp);
    for sql in [
        "SELECT load_extension('/tmp/evil')",
        "SELECT fts3_tokenizer('simple')",
        "SELECT sqlite_dbpage(1)",
        "SELECT pragma_table_info('t')", // pragma_*() function form
        "SELECT pragma_journal_mode()",
    ] {
        assert!(batch(&e, &[sql]).is_err(), "should deny: {sql}");
    }
}

#[test]
fn sqlite_master_write_denied() {
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp);
    // the authorizer does not block sqlite_master (internal DDL depends on it); rejected by SQLite itself
    assert!(batch(&e, &["INSERT INTO sqlite_master VALUES('x','y','z',1,'s')"]).is_err());
    assert!(batch(&e, &["SELECT name FROM sqlite_master"]).is_ok());
}

#[test]
fn dedup_table_invisible_to_users() {
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp);
    assert!(batch(&e, &["SELECT * FROM _of_dedup"]).is_err());
    assert!(batch(&e, &["INSERT INTO _of_dedup VALUES(1,1,'{}',0)"]).is_err());
    assert!(batch(&e, &["DROP TABLE _of_dedup"]).is_err());
}

#[test]
fn vacuum_all_forms_denied() {
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp);
    // T33: VACUUM entirely banned (internal Attach{''} is indistinguishable from the user's ATTACH)
    assert!(batch(&e, &["VACUUM INTO '/tmp/escape.db'"]).is_err());
    assert!(batch(&e, &["VACUUM"]).is_err());
    assert!(batch(&e, &["vacuum;"]).is_err());
    assert!(batch(&e, &["vacuum main"]).is_err());
    assert!(batch(&e, &["  VACUUM INTO 'x'"]).is_err());
    assert!(batch(&e, &["/*c*/ VACUUM"]).is_err());
    assert!(batch(&e, &["-- c\nVACUUM"]).is_err());
    // Every statement of a multi-statement entry is checked, not only the first.
    let err = batch(&e, &["SELECT 1; VACUUM"]).unwrap_err();
    assert!(err.to_string().contains("VACUUM is disabled"), "{err}");
    let err = batch(&e, &["SELECT 1;\n/*c*/ vacuum INTO 'x'"]).unwrap_err();
    assert!(err.to_string().contains("VACUUM is disabled"), "{err}");
}

#[test]
fn vacuum_word_in_values_and_identifiers_is_not_the_statement() {
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp);
    assert!(batch(&e, &["SELECT 'vacuum'"]).is_ok());
    assert!(batch(
        &e,
        &["CREATE TABLE vacuum_log (id INTEGER PRIMARY KEY, name TEXT)"]
    )
    .is_ok());
    assert!(batch(
        &e,
        &["INSERT INTO vacuum_log (name) VALUES ('Dyson Vacuum')"]
    )
    .is_ok());
    assert!(batch(
        &e,
        &["SELECT name FROM vacuum_log WHERE name LIKE '%vacuum%'"]
    )
    .is_ok());
}

// ---------- limits and timeout ----------

#[test]
fn oversized_sql_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp);
    let sql = format!("SELECT '{}'", "x".repeat(200 * 1024));
    assert!(batch(&e, &[&sql]).is_err());
}

#[test]
fn too_many_params_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp);
    let placeholders = (0..101).map(|_| "?").collect::<Vec<_>>().join(",");
    let sql = format!("SELECT {placeholders}");
    assert!(batch(&e, &[&sql]).is_err());
}

#[test]
fn infinite_cte_interrupted() {
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp);
    let c = TxnCtx {
        epoch: 1,
        deadline: Instant::now() + Duration::from_millis(500),
        dedup: None,
        query_source: of_sql::qstats::QuerySource::Worker,
    };
    let t0 = Instant::now();
    let r = e.query_batch_sync(
        &[stmt(
            "WITH RECURSIVE r(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM r) SELECT * FROM r",
        )],
        &c,
        ResultsFormat::ArrayOfObjects,
    );
    assert!(r.is_err());
    assert!(
        t0.elapsed() < Duration::from_secs(5),
        "timeout took too long"
    );
}

// ---------- path/single-writer ----------

#[test]
fn invalid_db_id_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    for bad in ["../x", "a", "A".repeat(26).as_str(), &"b".repeat(27)] {
        assert!(of_sql::paths::derive_db_file(tmp.path(), bad).is_err());
    }
}

#[test]
fn double_open_fails_closed() {
    let tmp = tempfile::tempdir().unwrap();
    let f = tmp.path().join("db.sqlite");
    let _e1 = RusqliteEngine::open_file(&f, "db").unwrap();
    assert!(matches!(
        RusqliteEngine::open_file(&f, "db"),
        Err(EngineError::AlreadyOpen)
    ));
}

// ---------- dedup ----------

#[test]
fn dedup_replay_returns_stored_result() {
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp);
    batch(&e, &["CREATE TABLE t(a)"]).unwrap();
    let stmts = vec![stmt("INSERT INTO t VALUES(9)")];
    let c = TxnCtx {
        epoch: 1,
        deadline: Instant::now() + Duration::from_secs(5),
        dedup: Some((1, 42)),
        query_source: of_sql::qstats::QuerySource::Worker,
    };
    let r1 = e
        .query_batch_sync(&stmts, &c, ResultsFormat::ArrayOfObjects)
        .unwrap();
    // Replay with the same (epoch,seq): not executed again (row count should still be 1), original result returned
    let r2 = e
        .query_batch_sync(&stmts, &c, ResultsFormat::ArrayOfObjects)
        .unwrap();
    // The replay returns the stored original result payload (except dynamic fields such as duration in meta)
    assert_eq!(r1[0].results, r2[0].results);
    assert_eq!(r1.len(), r2.len());
    let cnt = batch(&e, &["SELECT COUNT(*) c FROM t"]).unwrap();
    assert_eq!(cnt[0].results[0]["c"], serde_json::json!(1));
    // Different seq -> really executes
    let c2 = TxnCtx {
        dedup: Some((1, 43)),
        query_source: of_sql::qstats::QuerySource::Worker,
        ..c
    };
    e.query_batch_sync(&stmts, &c2, ResultsFormat::ArrayOfObjects)
        .unwrap();
    let cnt = batch(&e, &["SELECT COUNT(*) c FROM t"]).unwrap();
    assert_eq!(cnt[0].results[0]["c"], serde_json::json!(2));
}

#[test]
fn dedup_collision_different_payload_rejected() {
    // T34b: same (epoch,seq) with a different payload => seq allocation collision (e.g. provider restart
    // wraparound) -- fail closed, never replay the old result.
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp);
    batch(&e, &["CREATE TABLE t(a)"]).unwrap();
    let c = TxnCtx {
        epoch: 1,
        deadline: Instant::now() + Duration::from_secs(5),
        dedup: Some((1, 42)),
        query_source: of_sql::qstats::QuerySource::Worker,
    };
    e.query_batch_sync(
        &[stmt("INSERT INTO t VALUES(9)")],
        &c,
        ResultsFormat::ArrayOfObjects,
    )
    .unwrap();
    let err = e
        .query_batch_sync(
            &[stmt("INSERT INTO t VALUES(10)")],
            &c,
            ResultsFormat::ArrayOfObjects,
        )
        .unwrap_err();
    assert!(err.to_string().contains("dedup key collision"), "{err}");
    // The conflicting write was not executed: the table still has only the first row.
    let cnt = batch(&e, &["SELECT COUNT(*) c FROM t"]).unwrap();
    assert_eq!(cnt[0].results[0]["c"], serde_json::json!(1));
    // Same (epoch,seq) with the same payload => still a legitimate replay (no error, no re-execution).
    e.query_batch_sync(
        &[stmt("INSERT INTO t VALUES(9)")],
        &c,
        ResultsFormat::ArrayOfObjects,
    )
    .unwrap();
    let cnt = batch(&e, &["SELECT COUNT(*) c FROM t"]).unwrap();
    assert_eq!(cnt[0].results[0]["c"], serde_json::json!(1));
}

#[test]
fn dedup_not_committed_on_business_failure() {
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp);
    batch(&e, &["CREATE TABLE t(a UNIQUE)"]).unwrap();
    batch(&e, &["INSERT INTO t VALUES(1)"]).unwrap();
    // Business failure (unique constraint) -> dedup must not be recorded; retrying the same seq should re-execute and fail again
    let stmts = vec![stmt("INSERT INTO t VALUES(1)")];
    let c = TxnCtx {
        epoch: 1,
        deadline: Instant::now() + Duration::from_secs(5),
        dedup: Some((1, 77)),
        query_source: of_sql::qstats::QuerySource::Worker,
    };
    assert!(e
        .query_batch_sync(&stmts, &c, ResultsFormat::ArrayOfObjects)
        .is_err());
    let c2 = TxnCtx {
        dedup: Some((1, 77)),
        query_source: of_sql::qstats::QuerySource::Worker,
        ..c
    };
    assert!(e
        .query_batch_sync(&stmts, &c2, ResultsFormat::ArrayOfObjects)
        .is_err());
}

/// Raw `_of_dedup` contents (epoch, seq, result_json, committed_at),
/// read with a plain connection after the engine is dropped: the
/// authorizer makes the ledger unreachable through the engine itself.
fn raw_dedup_rows(tmp: &TempDir) -> Vec<(i64, i64, String, i64)> {
    let conn = rusqlite::Connection::open(tmp.path().join("db.sqlite")).unwrap();
    let mut st = conn
        .prepare("SELECT epoch, seq, result_json, committed_at FROM _of_dedup ORDER BY seq ASC")
        .unwrap();
    let rows = st
        .query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
            ))
        })
        .unwrap();
    rows.collect::<Result<Vec<_>, _>>().unwrap()
}

fn dedup_ctx(seq: u64) -> TxnCtx {
    TxnCtx {
        epoch: 1,
        deadline: Instant::now() + Duration::from_secs(30),
        dedup: Some((1, seq)),
        query_source: of_sql::qstats::QuerySource::Worker,
    }
}

#[test]
fn readonly_batches_skip_dedup_ledger_and_commit_position() {
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp);
    batch(&e, &["CREATE TABLE t(a)"]).unwrap();
    batch(&e, &["INSERT INTO t VALUES(1)"]).unwrap();
    let lsn0 = e.commit_lsn();

    // A read-only batch under a dedup seq executes, but records no
    // ledger row and does not move the commit position.
    let read_stmts = vec![stmt("SELECT COUNT(*) c FROM t")];
    let c = dedup_ctx(100);
    let r1 = e
        .query_batch_sync(&read_stmts, &c, ResultsFormat::ArrayOfObjects)
        .unwrap();
    assert_eq!(r1[0].results[0]["c"], serde_json::json!(1));
    assert_eq!(e.commit_lsn(), lsn0);

    // The same read replayed after the data changed returns fresh
    // data (no stored result to replay), still without ledger/lsn moved.
    batch(&e, &["INSERT INTO t VALUES(2)"]).unwrap();
    assert_eq!(e.commit_lsn(), lsn0 + 1);
    let r2 = e
        .query_batch_sync(&read_stmts, &c, ResultsFormat::ArrayOfObjects)
        .unwrap();
    assert_eq!(r2[0].results[0]["c"], serde_json::json!(2));
    assert_eq!(e.commit_lsn(), lsn0 + 1);

    // A mixed read+write batch under a dedup seq still dedups: the
    // replay returns the stored outcome without re-executing.
    let mixed = vec![
        stmt("SELECT COUNT(*) c FROM t"),
        stmt("INSERT INTO t VALUES(3)"),
    ];
    let cm = dedup_ctx(101);
    e.query_batch_sync(&mixed, &cm, ResultsFormat::ArrayOfObjects)
        .unwrap();
    e.query_batch_sync(&mixed, &cm, ResultsFormat::ArrayOfObjects)
        .unwrap();
    let cnt = batch(&e, &["SELECT COUNT(*) c FROM t"]).unwrap();
    assert_eq!(cnt[0].results[0]["c"], serde_json::json!(3));

    // Only the mixed batch reached the ledger.
    drop(e);
    let rows = raw_dedup_rows(&tmp);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].1, 101);
}

#[test]
fn dedup_prune_removes_expired_rows_in_bounded_batches() {
    use of_sql::engine::DEDUP_PRUNE_BATCH_PER_COMMIT;
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp);
    batch(&e, &["CREATE TABLE t(a)"]).unwrap();
    e.query_batch_sync(
        &[stmt("INSERT INTO t VALUES(1)")],
        &dedup_ctx(200),
        ResultsFormat::ArrayOfObjects,
    )
    .unwrap();
    drop(e);

    // Seed a backlog of expired rows plus one fresh old-seq row
    // directly (the authorizer blocks this through the engine).
    let expired_total = DEDUP_PRUNE_BATCH_PER_COMMIT + 44;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    {
        let mut conn = rusqlite::Connection::open(tmp.path().join("db.sqlite")).unwrap();
        let tx = conn.transaction().unwrap();
        for i in 0..expired_total {
            tx.execute(
                "INSERT INTO _of_dedup(epoch,seq,result_json,req_sha,committed_at) VALUES(1,?1,'[]','',0)",
                (1000 + i,),
            )
            .unwrap();
        }
        tx.execute(
            "INSERT INTO _of_dedup(epoch,seq,result_json,req_sha,committed_at) VALUES(1,999,'[]','',?1)",
            (now,),
        )
        .unwrap();
        tx.commit().unwrap();
    }

    // One committing write prunes at most one bounded batch.
    let e = open(&tmp);
    e.query_batch_sync(
        &[stmt("INSERT INTO t VALUES(2)")],
        &dedup_ctx(201),
        ResultsFormat::ArrayOfObjects,
    )
    .unwrap();
    drop(e);
    let rows = raw_dedup_rows(&tmp);
    let expired_left = rows.iter().filter(|r| r.3 == 0).count() as i64;
    assert_eq!(expired_left, 44, "one batch pruned: {rows:?}");
    for present in [200, 201, 999] {
        assert!(
            rows.iter().any(|r| r.1 == present),
            "fresh row seq {present} kept: {rows:?}"
        );
    }

    // The next committing write drains the rest of the backlog.
    let e = open(&tmp);
    e.query_batch_sync(
        &[stmt("INSERT INTO t VALUES(3)")],
        &dedup_ctx(202),
        ResultsFormat::ArrayOfObjects,
    )
    .unwrap();
    drop(e);
    let rows = raw_dedup_rows(&tmp);
    assert_eq!(rows.iter().filter(|r| r.3 == 0).count(), 0, "{rows:?}");
}

/// Soak scale: `OF_SOAK_OPS` overrides the default iteration count
/// (clamped by the caller to its meaningful minimum).
fn soak_ops(default: i64) -> i64 {
    std::env::var("OF_SOAK_OPS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// Growth soak (#402, `_of_dedup` bound): a long stream of read-only
/// deduped batches records no ledger rows and moves no commit position,
/// and a seeded backlog of expired ledger rows drains to zero under
/// subsequent committing writes (at the bounded per-commit prune rate),
/// leaving exactly the fresh rows written since. The ledger therefore
/// stays bounded by write traffic inside the retention window instead of
/// growing with all traffic forever.
#[test]
#[ignore = "soak growth test; run with --ignored via scripts/soak.sh"]
fn growth_soak_dedup_ledger_stays_bounded() {
    let ops = soak_ops(1_500).clamp(300, 20_000);
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp);
    batch(&e, &["CREATE TABLE t(a)"]).unwrap();
    batch(&e, &["INSERT INTO t VALUES(1)"]).unwrap();
    let lsn0 = e.commit_lsn();

    // Read-only stream under dedup seqs: no ledger growth, no lsn drift.
    let read_stmts = vec![stmt("SELECT COUNT(*) c FROM t")];
    for seq in 0..ops {
        let c = dedup_ctx(10_000 + seq as u64);
        e.query_batch_sync(&read_stmts, &c, ResultsFormat::ArrayOfObjects)
            .unwrap();
    }
    assert_eq!(
        e.commit_lsn(),
        lsn0,
        "read-only batches moved the commit position"
    );
    println!(
        "OF_SOAK_SAMPLE {{\"metric\":\"of_sql_dedup_readonly_lsn_delta\",\"value\":{},\"max\":0,\"round\":0}}",
        e.commit_lsn() - lsn0
    );
    drop(e);
    assert_eq!(
        raw_dedup_rows(&tmp).len(),
        0,
        "read-only batches wrote ledger rows"
    );

    // Seed an expired backlog directly (the authorizer blocks this
    // through the engine), then commit fresh writes until it drains.
    let expired_total = ops;
    {
        let mut conn = rusqlite::Connection::open(tmp.path().join("db.sqlite")).unwrap();
        let tx = conn.transaction().unwrap();
        for i in 0..expired_total {
            tx.execute(
                "INSERT INTO _of_dedup(epoch,seq,result_json,req_sha,committed_at) VALUES(1,?1,'[]','',0)",
                (900_000 + i,),
            )
            .unwrap();
        }
        tx.commit().unwrap();
    }
    let e = open(&tmp);
    // One fresh committing write per seeded row is far more than the
    // bounded prune needs (256/commit) to drain the whole backlog.
    for seq in 0..ops {
        e.query_batch_sync(
            &[stmt("INSERT INTO t VALUES(2)")],
            &dedup_ctx(20_000 + seq as u64),
            ResultsFormat::ArrayOfObjects,
        )
        .unwrap();
    }
    drop(e);
    let rows = raw_dedup_rows(&tmp);
    let expired_left = rows.iter().filter(|r| r.3 == 0).count();
    assert_eq!(expired_left, 0, "expired backlog did not drain: {rows:?}");
    assert_eq!(
        rows.len() as i64,
        ops,
        "ledger must hold exactly the fresh writes inside the retention window"
    );
    println!(
        "OF_SOAK_SAMPLE {{\"metric\":\"of_sql_dedup_expired_rows\",\"value\":{expired_left},\"max\":0,\"round\":1}}"
    );
    println!(
        "OF_SOAK_SAMPLE {{\"metric\":\"of_sql_dedup_rows_after_drain\",\"value\":{},\"max\":{ops},\"round\":1}}",
        rows.len()
    );
}

#[test]
fn oversize_dedup_result_replays_fail_closed() {
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp);
    batch(&e, &["CREATE TABLE t(n)"]).unwrap();
    // One write batch whose RETURNING output serializes past the
    // stored-result cap: the write itself must succeed exactly once.
    let sql = "WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM c WHERE n < 200000) \
               INSERT INTO t(n) SELECT n FROM c RETURNING n";
    let stmts = vec![stmt(sql)];
    let c = dedup_ctx(300);
    let r1 = e
        .query_batch_sync(&stmts, &c, ResultsFormat::ArrayOfObjects)
        .unwrap();
    assert_eq!(r1[0].results.as_array().unwrap().len(), 200_000);

    // Replay fails closed instead of re-executing or fabricating.
    let err = e
        .query_batch_sync(&stmts, &c, ResultsFormat::ArrayOfObjects)
        .unwrap_err();
    assert!(err.to_string().contains("oversize"), "{err}");
    let cnt = batch(&e, &["SELECT COUNT(*) c FROM t"]).unwrap();
    assert_eq!(cnt[0].results[0]["c"], serde_json::json!(200_000));

    // The ledger holds only the marker, not the megabyte result.
    drop(e);
    let rows = raw_dedup_rows(&tmp);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].2, "{\"ofDedupResult\":\"oversize\"}");
}

#[test]
fn commit_lsn_advances() {
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp);
    let l0 = e.commit_lsn();
    batch(&e, &["CREATE TABLE t(a)"]).unwrap();
    batch(&e, &["INSERT INTO t VALUES(1)"]).unwrap();
    assert_eq!(e.commit_lsn(), l0 + 2);
}

// ---------- T33b S1: reserved-name DDL / trigger bypass ----------

#[test]
fn reserved_ddl_on_of_objects_denied() {
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp);
    batch(&e, &["CREATE TABLE t(a)"]).unwrap();
    for sql in [
        // bypass path where the trigger body runs inside the internal window -- refuse to even create it
        "CREATE TRIGGER evil AFTER INSERT ON _of_dedup BEGIN UPDATE t SET a=0; END",
        "CREATE TRIGGER evil2 AFTER INSERT ON _of_dedup BEGIN SELECT 1; END",
        "CREATE INDEX i ON _of_dedup(seq)",
        "DROP TABLE _of_dedup",
        "ALTER TABLE _of_dedup RENAME TO x",
        "CREATE TABLE _of_evil(a)",
        "CREATE TABLE _of_x AS SELECT 1",
    ] {
        assert!(batch(&e, &[sql]).is_err(), "should deny: {sql}");
    }
    // sqlite_ prefix (SQLite itself also rejects, stacking defense in depth)
    assert!(batch(&e, &["CREATE TABLE sqlite_evil(a)"]).is_err());
    // CREATE VIEW does not parse the SELECT body (SQLite lazy authorization) -- the view can be created
    // but reading through to _of_dedup is rejected with Read at SELECT time (the real security boundary)
    assert!(batch(&e, &["CREATE VIEW v AS SELECT * FROM _of_dedup"]).is_ok());
    assert!(batch(&e, &["SELECT * FROM v"]).is_err());
    // normal DDL is unaffected
    assert!(batch(&e, &["CREATE TABLE u2(a UNIQUE)"]).is_ok()); // autoindex
    assert!(batch(&e, &["CREATE INDEX iu ON t(a)"]).is_ok());
    assert!(batch(
        &e,
        &["CREATE TRIGGER tr AFTER INSERT ON t BEGIN SELECT 1; END"]
    )
    .is_ok());
}

#[test]
fn dedup_write_safe_against_trigger_bypass() {
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp);
    batch(&e, &["CREATE TABLE t(a)"]).unwrap();
    // no trigger can be attached -> the dedup write path has no hijack point
    assert!(batch(
        &e,
        &["CREATE TRIGGER e AFTER INSERT ON _of_dedup BEGIN INSERT INTO t VALUES(999); END"]
    )
    .is_err());
    let c = TxnCtx {
        epoch: 1,
        deadline: Instant::now() + Duration::from_secs(5),
        dedup: Some((1, 1)),
        query_source: of_sql::qstats::QuerySource::Worker,
    };
    e.query_batch_sync(
        &[stmt("INSERT INTO t VALUES(1)")],
        &c,
        ResultsFormat::ArrayOfObjects,
    )
    .unwrap();
    let r = batch(&e, &["SELECT COUNT(*) c FROM t"]).unwrap();
    assert_eq!(r[0].results[0]["c"], serde_json::json!(1)); // no 999
}

// ---------- T33b S2: function allowlist ----------

#[test]
fn function_whitelist_matches_bundled_universe() {
    // every allowlisted function really exists in bundled 3.53.2
    let c = rusqlite::Connection::open_in_memory().unwrap();
    let mut st = c
        .prepare("SELECT DISTINCT name FROM pragma_function_list")
        .unwrap();
    let universe: std::collections::HashSet<String> = st
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .flatten()
        .collect();
    // table-valued functions do not appear in function_list; no allowlist element should be missing
    let allow = FUNCTION_ALLOW_FOR_TEST;
    for f in allow {
        assert!(
            universe.contains(*f),
            "whitelist fn missing from bundled: {f}"
        );
    }
    // every function in the full set is either on the allowlist or on the explicit deny list -- no unevaluated functions
    for f in &universe {
        let allowed = allow.iter().any(|a| a.eq_ignore_ascii_case(f));
        let known_denied = of_sql::security::FUNCTION_KNOWN_DENY
            .iter()
            .any(|d| d.eq_ignore_ascii_case(f));
        assert!(
            allowed || known_denied,
            "unaccounted function in bundled: {f}"
        );
    }
}

// Kept in sync with the allowlist in security.rs (re-listed explicitly on the test side to prevent mistaken edits going unnoticed)
const FUNCTION_ALLOW_FOR_TEST: &[&str] = &[
    "abs",
    "changes",
    "char",
    "coalesce",
    "concat",
    "concat_ws",
    "format",
    "glob",
    "hex",
    "if",
    "ifnull",
    "iif",
    "instr",
    "last_insert_rowid",
    "length",
    "like",
    "likelihood",
    "likely",
    "lower",
    "ltrim",
    "max",
    "min",
    "nullif",
    "octet_length",
    "printf",
    "quote",
    "random",
    "randomblob",
    "replace",
    "round",
    "rtrim",
    "sign",
    "soundex",
    "sqlite_version",
    "substr",
    "substring",
    "subtype",
    "total_changes",
    "trim",
    "typeof",
    "unhex",
    "unicode",
    "unistr",
    "unistr_quote",
    "unlikely",
    "upper",
    "zeroblob",
    "->",
    "->>",
    "avg",
    "count",
    "group_concat",
    "string_agg",
    "sum",
    "total",
    "cume_dist",
    "dense_rank",
    "first_value",
    "lag",
    "last_value",
    "lead",
    "nth_value",
    "ntile",
    "percent_rank",
    "rank",
    "row_number",
    "date",
    "time",
    "datetime",
    "julianday",
    "unixepoch",
    "strftime",
    "timediff",
    "current_date",
    "current_time",
    "current_timestamp",
    "json",
    "json_array",
    "json_array_insert",
    "json_array_length",
    "json_error_position",
    "json_extract",
    "json_group_array",
    "json_group_object",
    "json_insert",
    "json_object",
    "json_patch",
    "json_pretty",
    "json_quote",
    "json_remove",
    "json_replace",
    "json_set",
    "json_type",
    "json_valid",
    "jsonb",
    "jsonb_array",
    "jsonb_array_insert",
    "jsonb_extract",
    "jsonb_group_array",
    "jsonb_group_object",
    "jsonb_insert",
    "jsonb_object",
    "jsonb_patch",
    "jsonb_remove",
    "jsonb_replace",
    "jsonb_set",
];

#[test]
fn function_whitelist_smoke() {
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp);
    // allowlisted functions work normally
    assert!(batch(
        &e,
        &["SELECT typeof(1), upper('a'), json_extract('{\"x\":1}','$.x'), strftime('%Y','now')"]
    )
    .is_ok());
    assert!(batch(
        &e,
        &["SELECT unistr('a'), concat('a','b'), octet_length('x')"]
    )
    .is_ok());
    // non-allowlisted ones (including those absent from bundled) are always rejected
    for sql in [
        "SELECT load_extension('/x')",
        "SELECT fts3_tokenizer('simple')",
        "SELECT sqlite_offset(1)",
        "SELECT nonexistent_fn(1)",
        "SELECT sqlite_source_id()",
        "SELECT sqlite_compileoption_get(0)",
        "SELECT sqlite_log('x')",
        "SELECT bm25(t)",
        "SELECT matchinfo(t)",
        "SELECT rtreenode(1,'x')",
    ] {
        assert!(batch(&e, &[sql]).is_err(), "should deny: {sql}");
    }
}

#[test]
fn oversized_value_hit_length_limit() {
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp);
    assert!(batch(&e, &["SELECT zeroblob(64*1024*1024)"]).is_err());
    assert!(batch(&e, &["SELECT randomblob(64*1024*1024)"]).is_err());
}

#[test]
fn large_sorter_and_temp_table_spill_rather_than_grow_heap() {
    // Temporary B-trees live in temp files (temp_store=FILE with cache
    // spill), not the process heap: a sorter and a temp table well
    // past the 2 MiB cache budget must still produce correct results
    // via the spill path.
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp);
    batch(
        &e,
        &[
            "CREATE TEMP TABLE tt(x TEXT)",
            "WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM c WHERE n<100000) \
             INSERT INTO tt SELECT printf('%099d', n) FROM c",
        ],
    )
    .unwrap();
    let r = batch(
        &e,
        &["SELECT count(*) AS n, min(x) AS lo, max(x) AS hi FROM \
           (SELECT x FROM tt ORDER BY x DESC)"],
    )
    .unwrap();
    assert_eq!(r[0].results[0]["n"], serde_json::json!(100_000));
    assert_eq!(
        r[0].results[0]["lo"],
        serde_json::json!(format!("{n:099}", n = 1))
    );
    assert_eq!(
        r[0].results[0]["hi"],
        serde_json::json!(format!("{n:099}", n = 100_000))
    );
    // A tenant cannot flip its own connection back to an unbounded
    // heap temp store or raise the spill/cache bounds.
    for sql in [
        "PRAGMA temp_store=MEMORY",
        "PRAGMA temp_store",
        "PRAGMA cache_spill=OFF",
        "PRAGMA cache_size=-2147483648",
        "PRAGMA hard_heap_limit=0",
    ] {
        assert!(batch(&e, &[sql]).is_err(), "should deny: {sql}");
    }
}

// ---------- T33b S3: information leak ----------

#[test]
fn info_leak_pragmas_denied() {
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp);
    for sql in [
        "PRAGMA database_list",   // absolute path
        "PRAGMA compile_options", // build details
        "PRAGMA function_list",   // build details
    ] {
        assert!(batch(&e, &[sql]).is_err(), "should deny: {sql}");
    }
    // sqlite_version() allowed: version number only, no paths/keys, commonly used for compatibility probes
    assert!(batch(&e, &["SELECT sqlite_version()"]).is_ok());
    assert!(batch(&e, &["PRAGMA table_info(t)"]).is_ok());
}

// ---------- T33b S4: dedup epoch consistency ----------

#[test]
fn dedup_epoch_mismatch_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp);
    batch(&e, &["CREATE TABLE t(a)"]).unwrap();
    // dedup.epoch != ctx.epoch → fail closed
    let c = TxnCtx {
        epoch: 2,
        deadline: Instant::now() + Duration::from_secs(5),
        dedup: Some((1, 5)),
        query_source: of_sql::qstats::QuerySource::Worker,
    };
    let r = e.query_batch_sync(
        &[stmt("INSERT INTO t VALUES(1)")],
        &c,
        ResultsFormat::ArrayOfObjects,
    );
    assert!(r.is_err());
    let cnt = batch(&e, &["SELECT COUNT(*) c FROM t"]).unwrap();
    assert_eq!(cnt[0].results[0]["c"], serde_json::json!(0)); // not executed
}

// ---------- T35b: restricted DROP (data-plane delete) ----------

#[test]
fn registry_drop_removes_db_dir_idempotent() {
    use of_sql::engine::EngineRegistry;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("dbs");
    std::fs::create_dir(&root).unwrap();
    let reg = EngineRegistry::new(root.clone());
    let db_id = "01jqqm3b4y6zq8f0v2w5x7k9ae";
    // open the engine -> directory/file exists
    let e = reg.get(D1, db_id).unwrap();
    let leaf = of_sql::paths::derive_db_dir_readonly(&root, db_id)
        .unwrap()
        .expect("leaf exists after open");
    assert!(leaf.join("db.sqlite").exists());
    drop(e);
    // DROP -> true, directory gone
    assert!(reg.drop_db(D1, db_id).unwrap());
    assert!(!leaf.exists());
    // idempotent: delete again -> false (does not exist), no error
    assert!(!reg.drop_db(D1, db_id).unwrap());
    // T35c: after deletion get() is always Dropped -- the tombstone takes effect, the directory does not come back.
    assert!(matches!(
        reg.get(D1, db_id),
        Err(of_sql::engine::EngineError::Dropped)
    ));
    assert!(!leaf.exists());
}

#[test]
fn registry_drop_rejects_bad_id_and_missing() {
    use of_sql::engine::EngineRegistry;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("dbs");
    std::fs::create_dir(&root).unwrap();
    let reg = EngineRegistry::new(root.clone());
    for bad in [
        "../escape",
        "a/b",
        "short",
        &"A".repeat(26),
        &"x".repeat(27),
    ] {
        assert!(reg.drop_db(D1, bad).is_err(), "{bad} must fail");
    }
    // root had no directories created outside its authority
    assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
    // a legal id that never existed -> Ok(false)
    assert!(!reg.drop_db(D1, "zzzzzzzzzzzzzzzzzzzzzzzz26").unwrap());
}

// ---------- T35c: DROP concurrency safety (tombstone / drain / anti-resurrection) ----------

/// A dropped id: the tombstone marker is persisted, the directory goes into .trash and is then deleted, and any
/// get()/open() is Dropped forever; the directory is never lazily rebuilt (resurrection protection).
#[test]
fn drop_tombstone_blocks_reopen_and_resurrection() {
    use of_sql::engine::EngineRegistry;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("dbs");
    std::fs::create_dir(&root).unwrap();
    let reg = EngineRegistry::new(root.clone());
    let db_id = "01jqqm3b4y6zq8f0v2w5x7k9ae";
    let _e = reg.get(D1, db_id).unwrap();
    assert!(reg.drop_db(D1, db_id).unwrap());
    // persistent marker is written
    assert!(of_sql::paths::marker_exists(&root, db_id).unwrap());
    // both get() and a bare open() are Dropped
    assert!(matches!(reg.get(D1, db_id), Err(EngineError::Dropped)));
    assert!(matches!(
        RusqliteEngine::open(&root, db_id),
        Err(EngineError::Dropped)
    ));
    // the directory did not come back
    assert!(of_sql::paths::derive_db_dir_readonly(&root, db_id)
        .unwrap()
        .is_none());
}

/// tombstone across a process restart: a new registry scans the disk to pre-fill markers + the get() cold path's
/// stat backstop, so opening is likewise refused after the restart (persistence semantics).
#[test]
fn drop_tombstone_survives_registry_restart() {
    use of_sql::engine::EngineRegistry;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("dbs");
    std::fs::create_dir(&root).unwrap();
    let db_id = "01jqqm3b4y6zq8f0v2w5x7k9ae";
    {
        let reg = EngineRegistry::new(root.clone());
        let _e = reg.get(D1, db_id).unwrap();
        assert!(reg.drop_db(D1, db_id).unwrap());
    }
    // simulate a process restart: a brand-new registry (the startup scan already fed the markers into the tombstone set)
    let reg2 = EngineRegistry::new(root.clone());
    assert!(matches!(reg2.get(D1, db_id), Err(EngineError::Dropped)));
    assert!(of_sql::paths::derive_db_dir_readonly(&root, db_id)
        .unwrap()
        .is_none());
}

/// marker precedes all writes: DROP on an id that never existed also leaves a tombstone,
/// after which that id can never be created/opened (ids are never reused; fail closed).
#[test]
fn drop_missing_db_still_tombstones() {
    use of_sql::engine::EngineRegistry;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("dbs");
    std::fs::create_dir(&root).unwrap();
    let reg = EngineRegistry::new(root.clone());
    let db_id = "zzzzzzzzzzzzzzzzzzzzzzzz26";
    assert!(!reg.drop_db(D1, db_id).unwrap()); // no entity deleted -> false
    assert!(matches!(reg.get(D1, db_id), Err(EngineError::Dropped)));
    // but under the root only the marker's shard and .trash exist, no db leaf
    assert!(of_sql::paths::derive_db_dir_readonly(&root, db_id)
        .unwrap()
        .is_none());
}

/// Session of a detached engine's holder: after DROP, a new batch issued with the already-held Arc
/// is directly Dropped -- there is no false success of "write succeeded but the directory was deleted".
#[test]
fn dropped_engine_rejects_new_batches() {
    use of_sql::engine::EngineRegistry;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("dbs");
    std::fs::create_dir(&root).unwrap();
    let reg = EngineRegistry::new(root.clone());
    let db_id = "01jqqm3b4y6zq8f0v2w5x7k9ae";
    let e = reg.get(D1, db_id).unwrap();
    batch(&e, &["CREATE TABLE t(x)"]).unwrap();
    assert!(reg.drop_db(D1, db_id).unwrap());
    // the previously held Arc: the new batch is rejected (entry flag check)
    assert!(matches!(
        batch(&e, &["INSERT INTO t VALUES (1)"]),
        Err(EngineError::Dropped)
    ));
}

/// DROP interleaved with concurrent get/query: after the drop completes any get must fail;
/// the directory must not be rebuilt; no "write succeeded but data lost" is allowed.
#[test]
fn drop_vs_concurrent_get_no_resurrection() {
    use of_sql::engine::EngineRegistry;
    use std::sync::Arc;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("dbs");
    std::fs::create_dir(&root).unwrap();
    let reg = Arc::new(EngineRegistry::new(root.clone()));
    let db_id = "01jqqm3b4y6zq8f0v2w5x7k9ae";

    // multiple workers keep doing get+write; the drop lands midway.
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut handles = Vec::new();
    for _ in 0..4 {
        let reg = reg.clone();
        let stop = stop.clone();
        handles.push(std::thread::spawn(move || {
            let mut post_drop_success = 0u32;
            while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                // Tombstones are monotonic: sample BEFORE get(). A get()
                // that started after the tombstone was visible must never
                // succeed. Sampling after get() raced (get linearized
                // before drop, tombstone observed later) and flaked in CI.
                let dropped_before_get = reg.state_tombstoned_for_test(D1, db_id);
                match reg.get(D1, db_id) {
                    Ok(e) => {
                        // after DROP, getting an engine or a successful write is never allowed again
                        if dropped_before_get {
                            post_drop_success += 1;
                        }
                        let _ = batch(
                            &e,
                            &[
                                "CREATE TABLE IF NOT EXISTS t(x)",
                                "INSERT INTO t VALUES (1)",
                            ],
                        );
                    }
                    Err(EngineError::Dropped) => {}
                    Err(_) => {}
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            post_drop_success
        }));
    }
    std::thread::sleep(Duration::from_millis(50));
    assert!(reg.drop_db(D1, db_id).unwrap());
    std::thread::sleep(Duration::from_millis(30));
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    let mut violations = 0;
    for h in handles {
        violations += h.join().unwrap();
    }
    assert_eq!(violations, 0, "get() returned a live engine after drop");
    // confirm again: the directory does not come back, get is refused forever
    assert!(matches!(reg.get(D1, db_id), Err(EngineError::Dropped)));
    assert!(of_sql::paths::derive_db_dir_readonly(&root, db_id)
        .unwrap()
        .is_none());
}

/// The drain wait must not hold the registry lock: while one db's drop (the in-flight Arc is slow
/// to return, running the whole drain) is in progress, another db's get+query must finish within a bounded
/// time -- verifying the lock is not held across drain/remove_dir_all.
#[test]
fn drop_drain_does_not_starve_other_dbs() {
    use of_sql::engine::EngineRegistry;
    use std::sync::Arc;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("dbs");
    std::fs::create_dir(&root).unwrap();
    let reg = Arc::new(EngineRegistry::new(root.clone()));
    let victim = "01jqqm3b4y6zq8f0v2w5x7k9ae";
    let other = "aaaaaaaaaaaaaaaaaaaaaaaaaa";
    // victim's Arc is held externally -> drop_db runs the full drain window
    let held = reg.get(D1, victim).unwrap();
    let reg2 = reg.clone();
    let dropper = std::thread::spawn(move || reg2.drop_db(D1, victim).unwrap());
    std::thread::sleep(Duration::from_millis(100)); // make sure drop enters the drain
    let t0 = Instant::now();
    let e = reg.get(D1, other).unwrap();
    batch(&e, &["CREATE TABLE t(x)", "INSERT INTO t VALUES (1)"]).unwrap();
    let latency = t0.elapsed();
    assert!(
        latency < Duration::from_secs(5),
        "other-db query starved by drain: {latency:?}"
    );
    drop(held);
    assert!(dropper.join().unwrap());
}

/// Startup sweep: debris in .trash (a crash after the last drop) is cleared in new().
#[test]
fn registry_new_sweeps_stale_trash() {
    use of_sql::engine::EngineRegistry;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("dbs");
    std::fs::create_dir(&root).unwrap();
    let stale = root.join(".trash").join("deadbeefdeadbeefdeadbeef00-1");
    std::fs::create_dir_all(&stale).unwrap();
    std::fs::write(stale.join("db.sqlite"), b"x").unwrap();
    let _reg = EngineRegistry::new(root.clone());
    assert!(!stale.exists());
}

#[test]
fn db_enforces_max_page_count_against_zeroblob_disk_amplification() {
    let tmp = tempfile::tempdir().unwrap();
    // SAFETY: unit test sets an isolated env var read only by RusqliteEngine::open.
    unsafe {
        std::env::set_var("OF_SQL_MAX_PAGE_COUNT", "64");
    }
    let e = open(&tmp);
    // SAFETY: unit test restores the isolated env var immediately after open().
    unsafe {
        std::env::remove_var("OF_SQL_MAX_PAGE_COUNT");
    }
    batch(&e, &["CREATE TABLE blob_bomb(b BLOB)"]).unwrap();
    let res = batch(&e, &["INSERT INTO blob_bomb VALUES (zeroblob(512 * 1024))"]);
    assert!(
        res.is_err(),
        "zeroblob exceeding max_page_count must fail with database full, got: {res:?}"
    );
}

#[test]
fn registry_evicts_idle_engines_to_stay_within_the_open_cap() {
    use of_sql::engine::EngineRegistry;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("dbs");
    std::fs::create_dir(&root).unwrap();
    let reg = EngineRegistry::new(root).with_max_open_engines(2);
    let db1 = "aaaaaaaaaaaaaaaaaaaaaaaaaa";
    let db2 = "bbbbbbbbbbbbbbbbbbbbbbbbbb";
    let db3 = "cccccccccccccccccccccccccc";

    // Populate the cache, then drop the caller Arcs: the registry map is the
    // only remaining owner, making those engines eviction candidates.
    let first = reg.get(D1, db1).unwrap();
    batch(&first, &["CREATE TABLE t(x)", "INSERT INTO t VALUES (1)"]).unwrap();
    drop(first);
    drop(reg.get(D1, db2).unwrap());
    assert_eq!(reg.open_engine_count(), 2);

    let third = reg.get(D1, db3).unwrap();
    assert_eq!(
        reg.open_engine_count(),
        2,
        "opening a third database must evict an idle cached engine"
    );

    // Eviction is a cache event, not deletion: the evicted database cold-opens
    // lazily on the next use with its data intact.
    batch(&third, &["CREATE TABLE t(x)", "INSERT INTO t VALUES (1)"]).unwrap();
    drop(third);
    let first = reg.get(D1, db1).unwrap();
    let rows = batch(&first, &["SELECT x FROM t"]).unwrap();
    assert_eq!(rows[0].results, serde_json::json!([{ "x": 1 }]));
}

#[test]
fn registry_cap_refuses_to_evict_busy_engines() {
    use of_sql::engine::EngineRegistry;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("dbs");
    std::fs::create_dir(&root).unwrap();
    let reg = EngineRegistry::new(root).with_max_open_engines(2);
    let db1 = "aaaaaaaaaaaaaaaaaaaaaaaaaa";
    let db2 = "bbbbbbbbbbbbbbbbbbbbbbbbbb";
    let db3 = "cccccccccccccccccccccccccc";

    // Holding both Arcs means neither engine is idle; a third cold open must
    // receive bounded backpressure rather than growing fd/memory use past the cap.
    let _first = reg.get(D1, db1).unwrap();
    let _second = reg.get(D1, db2).unwrap();
    let err = match reg.get(D1, db3) {
        Ok(_) => panic!("third database opened while every cached engine was busy"),
        Err(err) => err,
    };
    assert!(matches!(err, EngineError::Unavailable(_)), "{err:?}");
    assert_eq!(reg.open_engine_count(), 2);
}
