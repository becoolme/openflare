//! `dump()` + the documented 50 MB query-result cap.
//!
//! The expected dump text is copied from workerd's own golden vectors
//! (`src/workerd/server/tests/d1/d1-export-test.js`, upstream commit
//! 7545be644952d71d76b904b37ae71b10c0ba8cad), which record what
//! Miniflare's `dumpSql` answers for the same fixture. Keeping the exact
//! bytes here means a Rust-side change cannot silently drift from the
//! format Cloudflare's runtime produces.
//!
//! One deliberate divergence: workerd encodes a real newline/CR as the
//! literal text `\n`/`\r` and restores it with `replace()`, which corrupts
//! values that already contain those two characters. This implementation
//! emits `char(10)`/`char(13)` concatenation instead so the export is
//! round-trip safe (issue #343); `round_trip_preserves_escaped_text` below
//! pins that guarantee.

use std::time::{Duration, Instant};

use of_sql::engine::{
    EngineError, ResultsFormat, RusqliteEngine, SqlStmt, TxnCtx, D1_BATCH_RESULT_MAX_BYTES,
    D1_RESULT_MAX_BYTES, D1_RESULT_TOO_LARGE,
};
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
        deadline: Instant::now() + Duration::from_secs(60),
        dedup: None,
        query_source: of_sql::qstats::QuerySource::Worker,
    }
}

fn open(tmp: &TempDir) -> RusqliteEngine {
    RusqliteEngine::open_file(&tmp.path().join("db.sqlite"), "db").unwrap()
}

fn batch(e: &RusqliteEngine, sqls: &[&str]) -> Result<(), EngineError> {
    let stmts: Vec<SqlStmt> = sqls.iter().map(|s| stmt(s)).collect();
    e.query_batch_sync(&stmts, &ctx(), ResultsFormat::ArrayOfObjects)
        .map(|_| ())
}

fn dump(e: &RusqliteEngine) -> String {
    String::from_utf8(e.dump_sync(&ctx()).unwrap()).unwrap()
}

const SELECT_ROWS: &str = "SELECT id, t, r, n, hex(b) AS h FROM plain ORDER BY id";

const FIXTURE: &[&str] = &[
    "CREATE TABLE plain (id INTEGER PRIMARY KEY, t TEXT, r REAL, b BLOB, n)",
    "CREATE TABLE \"Quoted \"\"T\"\"\" (id INTEGER PRIMARY KEY AUTOINCREMENT, \"select\" TEXT)",
    "CREATE TABLE child (id INTEGER PRIMARY KEY, p INTEGER REFERENCES plain(id) ON DELETE CASCADE)",
    "INSERT INTO plain VALUES (1, 'it''s', 1.5, X'00ff10', NULL)",
    "INSERT INTO plain VALUES (2, 'line1\nline2\rend', 9e999, X'', 'x')",
    "INSERT INTO plain VALUES (3, '', -9e999, NULL, 42)",
    "INSERT INTO \"Quoted \"\"T\"\"\" (\"select\") VALUES ('a'), ('b')",
    "INSERT INTO child VALUES (1, 1)",
    "CREATE INDEX plain_t ON plain (t)",
    "CREATE VIEW v AS SELECT id, t FROM plain",
    "CREATE TRIGGER trg AFTER INSERT ON child BEGIN UPDATE plain SET n = 1 WHERE id = new.p; END",
];

/// workerd golden vector `GOLDEN.all`, verbatim.
const GOLDEN: &[&str] = &[
    "PRAGMA defer_foreign_keys=TRUE;",
    "CREATE TABLE plain (id INTEGER PRIMARY KEY, t TEXT, r REAL, b BLOB, n);",
    "INSERT INTO \"plain\" (\"id\",\"t\",\"r\",\"b\",\"n\") VALUES(1,'it''s',1.5,X'00ff10',NULL);",
    "INSERT INTO \"plain\" (\"id\",\"t\",\"r\",\"b\",\"n\") VALUES(2,'line1'||char(10)||'line2'||char(13)||'end',9e999,X'','x');",
    "INSERT INTO \"plain\" (\"id\",\"t\",\"r\",\"b\",\"n\") VALUES(3,'',-9e999,NULL,42);",
    "CREATE TABLE IF NOT EXISTS \"Quoted \"\"T\"\"\" (id INTEGER PRIMARY KEY AUTOINCREMENT, \"select\" TEXT);",
    "INSERT INTO \"Quoted \"\"T\"\"\" (\"id\",\"select\") VALUES(1,'a');",
    "INSERT INTO \"Quoted \"\"T\"\"\" (\"id\",\"select\") VALUES(2,'b');",
    "CREATE TABLE child (id INTEGER PRIMARY KEY, p INTEGER REFERENCES plain(id) ON DELETE CASCADE);",
    "INSERT INTO \"child\" (\"id\",\"p\") VALUES(1,1);",
    "DELETE FROM sqlite_sequence;",
    "INSERT INTO \"sqlite_sequence\" (\"name\",\"seq\") VALUES('Quoted \"T\"',2);",
    "CREATE INDEX plain_t ON plain (t);",
    "CREATE TRIGGER trg AFTER INSERT ON child BEGIN UPDATE plain SET n = 1 WHERE id = new.p; END;",
    "CREATE VIEW v AS SELECT id, t FROM plain;",
];

#[test]
fn dump_matches_workerd_golden_vector() {
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp);
    batch(&e, FIXTURE).unwrap();
    assert_eq!(dump(&e), GOLDEN.join("\n"));
}

#[test]
fn empty_database_dump_is_the_leading_pragma_only() {
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp);
    // The engine's internal ledger table must not leak into the export.
    assert_eq!(dump(&e), "PRAGMA defer_foreign_keys=TRUE;");
}

#[test]
fn dump_executes_back_into_a_fresh_database() {
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp);
    batch(&e, FIXTURE).unwrap();
    let before = e
        .query_batch_sync(&[stmt(SELECT_ROWS)], &ctx(), ResultsFormat::RowsAndColumns)
        .unwrap();
    let script = dump(&e);

    // Drop and restore from the dump itself (each line is one exec statement,
    // matching how d1-api's exec() submits it).
    batch(
        &e,
        &[
            "DROP TABLE plain",
            "DROP TABLE child",
            "DROP TABLE \"Quoted \"\"T\"\"\"",
            "DROP VIEW v",
        ],
    )
    .unwrap();
    let restore: Vec<&str> = script
        .split('\n')
        .filter(|l| !l.is_empty() && *l != "PRAGMA defer_foreign_keys=TRUE;")
        .collect();
    batch(&e, &restore).unwrap();

    let after = e
        .query_batch_sync(&[stmt(SELECT_ROWS)], &ctx(), ResultsFormat::RowsAndColumns)
        .unwrap();
    assert_eq!(
        serde_json::to_value(&before[0].results).unwrap(),
        serde_json::to_value(&after[0].results).unwrap()
    );
}

#[test]
fn round_trip_preserves_escaped_text() {
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp);
    batch(
        &e,
        &[
            "CREATE TABLE rt (id INTEGER PRIMARY KEY, s TEXT)",
            // Real LF next to a literal two-character `\n`.
            "INSERT INTO rt VALUES (1, 'real'||char(10)||'newline and literal '||char(92)||'n')",
            // Real CR next to a literal two-character `\r`.
            "INSERT INTO rt VALUES (2, 'real'||char(13)||'cr and literal '||char(92)||'r')",
            // NUL inside TEXT: emitted raw it would end SQLite's tokenizer.
            "INSERT INTO rt VALUES (3, 'nul'||char(0)||'inside')",
            // Invalid UTF-8 must survive byte-for-byte (not lossy-decoded).
            "INSERT INTO rt VALUES (4, CAST(X'80ff00' AS TEXT))",
        ],
    )
    .unwrap();
    let before = e
        .query_batch_sync(
            &[stmt("SELECT id, hex(s) AS h FROM rt ORDER BY id")],
            &ctx(),
            ResultsFormat::RowsAndColumns,
        )
        .unwrap();
    let script = dump(&e);
    assert!(script.contains("char(10)"), "{script}");
    assert!(script.contains("char(13)"), "{script}");
    assert!(script.contains("char(0)"), "{script}");
    assert!(script.contains("CAST(X'80ff00' AS TEXT)"), "{script}");

    batch(&e, &["DROP TABLE rt"]).unwrap();
    let restore: Vec<&str> = script
        .split('\n')
        .filter(|l| !l.is_empty() && *l != "PRAGMA defer_foreign_keys=TRUE;")
        .collect();
    batch(&e, &restore).unwrap();

    let after = e
        .query_batch_sync(
            &[stmt("SELECT id, hex(s) AS h FROM rt ORDER BY id")],
            &ctx(),
            ResultsFormat::RowsAndColumns,
        )
        .unwrap();
    assert_eq!(
        serde_json::to_value(&before[0].results).unwrap(),
        serde_json::to_value(&after[0].results).unwrap()
    );
}

#[test]
fn oversized_query_result_is_rejected_with_the_documented_text() {
    assert_eq!(D1_RESULT_MAX_BYTES, 50_000_000);
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp);
    // ~55 x 1,000,000 chars of text -> serialized result > 50 MB.
    let sql = "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x<55) \
               SELECT x, replace(hex(zeroblob(1000000)), '00', 'a') AS s FROM c";
    let err = e
        .query_batch_sync(&[stmt(sql)], &ctx(), ResultsFormat::ArrayOfObjects)
        .unwrap_err();
    assert_eq!(err.wire_message(), D1_RESULT_TOO_LARGE);
}

#[test]
fn oversized_blob_result_is_rejected_from_its_raw_length() {
    // A BLOB is rendered as one JSON number per byte. The old path built
    // that array first and only then compared the serialized row with the
    // 50 MB cap, so a just-under-SQLITE_LIMIT_LENGTH BLOB expanded to
    // ~33.5 million numbers (hundreds of MB of heap) before failing here.
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp);
    let sql = format!("SELECT zeroblob({}) AS b", 32 * 1024 * 1024 - 1);
    let err = e
        .query_batch_sync(&[stmt(&sql)], &ctx(), ResultsFormat::ArrayOfObjects)
        .unwrap_err();
    assert_eq!(err.wire_message(), D1_RESULT_TOO_LARGE);
}

#[test]
fn repeated_wide_text_result_is_rejected_before_duplicate_collapse() {
    // Four references to one 2.1 MB control-byte TEXT value expand past
    // the 50 MB statement budget in JSON (each byte becomes a six-byte
    // escape). In ARRAY_OF_OBJECTS the duplicate `x` keys collapse to one
    // final copy, so this regression test only passes when every repeated
    // column is charged before it is cloned; the old post-serialization
    // check saw just the collapsed row and returned success after
    // materializing every duplicate.
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp);
    let sql = "WITH c(x) AS (SELECT replace(hex(zeroblob(2100000)), '00', char(1))) \
               SELECT x, x, x, x FROM c";
    let err = match e.query_batch_sync(&[stmt(sql)], &ctx(), ResultsFormat::ArrayOfObjects) {
        Err(err) => err,
        Ok(_) => panic!("repeated wide TEXT result unexpectedly succeeded"),
    };
    assert_eq!(err.wire_message(), D1_RESULT_TOO_LARGE);
}

#[test]
fn batch_result_cap_is_cumulative_across_statements() {
    // The 50 MB response limit bounds the whole batch response, not
    // each statement: two statements that each fit under the
    // per-statement cap must still fail together once their combined
    // serialized results exceed it, and the batch must roll back.
    assert_eq!(D1_BATCH_RESULT_MAX_BYTES, D1_RESULT_MAX_BYTES);
    let tmp = tempfile::tempdir().unwrap();
    let e = open(&tmp);
    // 30 rows x 1,000,000 chars ~= 30 MB per statement: under the cap alone.
    // (`replace` halves the hex text: 1,000,000 zero bytes -> 1,000,000 chars.)
    let big = "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x<30) \
               SELECT replace(hex(zeroblob(1000000)), '00', 'a') AS s FROM c";
    let ok = e
        .query_batch_sync(&[stmt(big)], &ctx(), ResultsFormat::ArrayOfObjects)
        .unwrap();
    assert_eq!(ok[0].results.as_array().unwrap().len(), 30);

    let err = e
        .query_batch_sync(
            &[stmt("CREATE TABLE t(a)"), stmt(big), stmt(big)],
            &ctx(),
            ResultsFormat::ArrayOfObjects,
        )
        .unwrap_err();
    assert_eq!(err.wire_message(), D1_RESULT_TOO_LARGE);
    // The whole batch rolled back, including the CREATE TABLE.
    assert!(batch(&e, &["SELECT * FROM t"]).is_err());
}
