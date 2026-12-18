//! EXPORT/IMPORT engine primitives: round-trip fidelity, FK-cycle handling,
//! all-or-nothing atomicity, dedup-ledger idempotency, and the authorizer
//! boundary inside imports.
//!
//! These pin the semantics the control-plane transfer ops rely on; the
//! wire/async-job surfaces sit on top of exactly these methods.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use of_sql::engine::{
    DumpMode, DumpOptions, EngineError, ResultsFormat, RusqliteEngine, SqlStmt, TxnCtx,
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
        query_source: of_sql::qstats::QuerySource::Internal,
    }
}

fn dedup_ctx(seq: u64) -> TxnCtx {
    TxnCtx {
        epoch: 1,
        deadline: Instant::now() + Duration::from_secs(60),
        dedup: Some((1, seq)),
        query_source: of_sql::qstats::QuerySource::Internal,
    }
}

fn open(tmp: &TempDir, name: &str) -> RusqliteEngine {
    RusqliteEngine::open_file(&tmp.path().join(name), "db").unwrap()
}

fn batch(e: &RusqliteEngine, sqls: &[&str]) -> Result<(), EngineError> {
    let stmts: Vec<SqlStmt> = sqls.iter().map(|s| stmt(s)).collect();
    e.query_batch_sync(&stmts, &ctx(), ResultsFormat::ArrayOfObjects)
        .map(|_| ())
}

fn export(e: &RusqliteEngine) -> String {
    let mut buf: Vec<u8> = Vec::new();
    e.export_sql_streaming(&ctx(), &mut buf, &DumpOptions::default())
        .unwrap();
    String::from_utf8(buf).unwrap()
}

fn export_opts(e: &RusqliteEngine, opts: &DumpOptions<'_>) -> String {
    let mut buf: Vec<u8> = Vec::new();
    e.export_sql_streaming(&ctx(), &mut buf, opts).unwrap();
    String::from_utf8(buf).unwrap()
}

fn import(e: &RusqliteEngine, script: &str) -> Result<of_sql::engine::ImportOutcome, EngineError> {
    e.import_sql_sync(script, &ctx())
}

fn scalar(e: &RusqliteEngine, sql: &str) -> i64 {
    let out = e
        .query_batch_sync(&[stmt(sql)], &ctx(), ResultsFormat::ArrayOfObjects)
        .unwrap();
    out[0].results[0]
        .as_object()
        .unwrap()
        .values()
        .next()
        .unwrap()
        .as_i64()
        .unwrap()
}

fn user_schema(e: &RusqliteEngine) -> Vec<String> {
    let out = e
        .query_batch_sync(
            &[stmt(
                "SELECT type||'|'||name||'|'||COALESCE(sql,'') AS s FROM sqlite_schema \
                 WHERE name NOT LIKE '\\_of\\_%' ESCAPE '\\' AND name NOT LIKE 'sqlite_%' \
                 ORDER BY type, name",
            )],
            &ctx(),
            ResultsFormat::ArrayOfObjects,
        )
        .unwrap();
    out[0]
        .results
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["s"].as_str().unwrap().to_string())
        .collect()
}

fn hex_values(e: &RusqliteEngine, sql: &str) -> Vec<String> {
    let out = e
        .query_batch_sync(&[stmt(sql)], &ctx(), ResultsFormat::ArrayOfObjects)
        .unwrap();
    out[0]
        .results
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["h"].as_str().unwrap().to_string())
        .collect()
}

/// Acceptance: export → import round-trip yields identical schema and row
/// counts in a fresh database.
#[test]
fn export_import_roundtrip_is_identical() {
    let tmp = TempDir::new().unwrap();
    let src = open(&tmp, "src.sqlite");
    batch(
        &src,
        &[
            "CREATE TABLE t1 (id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT)",
            "CREATE TABLE t2 (id INTEGER PRIMARY KEY, t1 INTEGER REFERENCES t1(id))",
            "INSERT INTO t1 (v) VALUES ('a'), ('b'), ('c')",
            "INSERT INTO t2 VALUES (1, 1), (2, 3)",
            "CREATE INDEX t2_t1 ON t2 (t1)",
            "CREATE VIEW tv AS SELECT id, v FROM t1",
            "CREATE TRIGGER trg AFTER INSERT ON t2 BEGIN UPDATE t1 SET v = 'x' WHERE id = new.t1; END",
        ],
    )
    .unwrap();

    let script = export(&src);
    assert!(script.starts_with("PRAGMA defer_foreign_keys=TRUE;"));

    let dst = open(&tmp, "dst.sqlite");
    let outcome = import(&dst, &script).unwrap();
    assert!(outcome.statements > 0);
    assert_eq!(outcome.skipped_transaction_control, 0);

    assert_eq!(user_schema(&src), user_schema(&dst));
    for table in ["t1", "t2"] {
        let q = format!("SELECT COUNT(*) AS c FROM {table}");
        assert_eq!(scalar(&src, &q), scalar(&dst, &q), "row counts for {table}");
    }
    // AUTOINCREMENT watermark round-trips through sqlite_sequence rows.
    let seq_q = "SELECT COUNT(*) AS c FROM sqlite_sequence";
    assert_eq!(scalar(&src, seq_q), scalar(&dst, seq_q));
}

/// The exported TEXT encoding must survive the real import path too: a
/// literal `\n`/`\r` next to a real control character, a NUL, and invalid
/// UTF-8 all stay byte-identical.
#[test]
fn export_import_roundtrip_preserves_escaped_text() {
    let tmp = TempDir::new().unwrap();
    let src = open(&tmp, "src-text.sqlite");
    batch(
        &src,
        &[
            "CREATE TABLE t (id INTEGER PRIMARY KEY, s TEXT)",
            "INSERT INTO t VALUES (1, 'real'||char(10)||'literal '||char(92)||'n')",
            "INSERT INTO t VALUES (2, 'real'||char(13)||'literal '||char(92)||'r')",
            "INSERT INTO t VALUES (3, 'nul'||char(0)||'inside')",
            "INSERT INTO t VALUES (4, CAST(X'80ff00' AS TEXT))",
        ],
    )
    .unwrap();
    let script = export(&src);
    let dst = open(&tmp, "dst-text.sqlite");
    import(&dst, &script).unwrap();

    let q = "SELECT hex(s) AS h FROM t ORDER BY id";
    assert_eq!(hex_values(&src, q), hex_values(&dst, q));
}

/// Acceptance: an FK cycle imports cleanly in one pass because the leading
/// `PRAGMA defer_foreign_keys=TRUE` defers enforcement to commit time —
/// and a genuinely violating script still fails at commit.
#[test]
fn import_handles_fk_cycles_and_enforces_at_commit() {
    let tmp = TempDir::new().unwrap();
    let dst = open(&tmp, "cyclic.sqlite");
    // Rows reference each other: neither ordering satisfies immediate FKs.
    let cyclic = "PRAGMA defer_foreign_keys=TRUE;
CREATE TABLE a (id INTEGER PRIMARY KEY, b_id INTEGER REFERENCES b(id));
CREATE TABLE b (id INTEGER PRIMARY KEY, a_id INTEGER REFERENCES a(id));
INSERT INTO a VALUES (1, 1);
INSERT INTO b VALUES (1, 1);";
    let outcome = import(&dst, cyclic).unwrap();
    // 2 CREATEs + 2 INSERTs + the defer pragma itself executes as a statement.
    assert_eq!(outcome.statements, 5);
    assert_eq!(scalar(&dst, "SELECT COUNT(*) AS c FROM a"), 1);
    assert_eq!(scalar(&dst, "SELECT COUNT(*) AS c FROM b"), 1);

    // A violating script must fail the whole import at commit time even
    // though defer_foreign_keys was requested — nothing may persist.
    let dst2 = open(&tmp, "violating.sqlite");
    let violating = "PRAGMA defer_foreign_keys=TRUE;
CREATE TABLE p (id INTEGER PRIMARY KEY);
CREATE TABLE c (id INTEGER PRIMARY KEY, p INTEGER REFERENCES p(id));
INSERT INTO c VALUES (1, 999);";
    let err = import(&dst2, violating).unwrap_err();
    match err {
        EngineError::Sqlite(_) | EngineError::Message(_) => {}
        other => panic!("expected sqlite/commit failure, got {other:?}"),
    }
    // Atomic: neither the rows nor even the schema may survive.
    assert_eq!(user_schema(&dst2), Vec::<String>::new());
}

/// Acceptance: a mid-script error rolls the whole import back — no partial
/// state, not even objects created before the failure.
#[test]
fn failed_import_is_transactional() {
    let tmp = TempDir::new().unwrap();
    let dst = open(&tmp, "atomic.sqlite");
    batch(&dst, &["CREATE TABLE pre (id INTEGER PRIMARY KEY)"]).unwrap();
    let script = "CREATE TABLE mid (id INTEGER PRIMARY KEY);
INSERT INTO mid VALUES (1);
INSERT INTO nope_missing_table VALUES (1);
INSERT INTO mid VALUES (2);";
    assert!(import(&dst, script).is_err());
    // `mid` was created inside the rolled-back transaction: gone; only the
    // pre-existing table remains in the user schema.
    let schema = user_schema(&dst);
    assert_eq!(
        schema.len(),
        1,
        "rolled-back objects must not survive: {schema:?}"
    );
    assert!(schema[0].contains("pre"), "{schema:?}");
}

/// Acceptance: the dedup ledger makes import execution idempotent — replay
/// with the same (epoch, seq) returns the stored outcome without
/// re-executing; a reused key with a different payload fails closed.
#[test]
fn import_is_idempotent_through_the_dedup_ledger() {
    let tmp = TempDir::new().unwrap();
    let dst = open(&tmp, "dedup.sqlite");
    let script = "CREATE TABLE d (id INTEGER PRIMARY KEY);
INSERT INTO d VALUES (1);";

    let first = dst.import_sql_sync(script, &dedup_ctx(42)).unwrap();
    assert_eq!(first.statements, 2);

    // Replay: same key + same payload — outcome replayed, no re-execution.
    let replay = dst.import_sql_sync(script, &dedup_ctx(42)).unwrap();
    assert_eq!(replay, first);
    // Table still has exactly one row — the INSERT did not run twice
    // (a re-execution would actually error on the existing table, which is
    // precisely what the ledger is there to prevent surfacing).
    assert_eq!(scalar(&dst, "SELECT COUNT(*) AS c FROM d"), 1);

    // Same key, different payload: fail closed as a collision.
    let other = "CREATE TABLE evil (id INTEGER PRIMARY KEY);";
    assert!(dst.import_sql_sync(other, &dedup_ctx(42)).is_err());
}

/// Real-world sqlite3-shell dumps carry a transaction wrapper and the
/// foreign_keys pragma: they import cleanly, the no-op skips are counted
/// transparently, and atomicity is never weakened.
#[test]
fn import_accepts_sqlite3_shell_dump_shape() {
    let tmp = TempDir::new().unwrap();
    let dst = open(&tmp, "shell.sqlite");
    let shell_dump = "PRAGMA foreign_keys=OFF;
BEGIN TRANSACTION;
CREATE TABLE s (id INTEGER PRIMARY KEY, v TEXT);
INSERT INTO s VALUES (1, 'x');
COMMIT;
";
    let outcome = import(&dst, shell_dump).unwrap();
    assert_eq!(outcome.statements, 2);
    assert_eq!(outcome.skipped_transaction_control, 2);
    assert_eq!(outcome.skipped_foreign_keys_pragma, 1);
    assert_eq!(scalar(&dst, "SELECT COUNT(*) AS c FROM s"), 1);
}

/// Import scripts run under the standard authorizer: engine-internal tables
/// are unreachable, write pragmas rejected.
#[test]
fn import_cannot_touch_internal_tables() {
    let tmp = TempDir::new().unwrap();
    let dst = open(&tmp, "guarded.sqlite");
    batch(&dst, &["CREATE TABLE u (id INTEGER PRIMARY KEY)"]).unwrap();

    let evil =
        "INSERT INTO _of_dedup(epoch,seq,result_json,req_sha,committed_at) VALUES(9,9,'{}','',0);";
    assert!(import(&dst, evil).is_err());
    let evil2 = "DROP TABLE _of_dedup;";
    assert!(import(&dst, evil2).is_err());

    // defer_foreign_keys stays allowed (the export format depends on it).
    let fine = "PRAGMA defer_foreign_keys=TRUE;
INSERT INTO u VALUES (1);";
    assert!(import(&dst, fine).is_ok());
}

/// The control-plane CSV import submits ordinary `INSERT ... VALUES('...')`
/// statements; data or identifiers that merely contain the word "vacuum"
/// must not be mistaken for a VACUUM statement.
#[test]
fn import_accepts_vacuum_word_in_data_and_identifiers() {
    let tmp = TempDir::new().unwrap();
    let dst = open(&tmp, "vacuum.sqlite");
    let script = "CREATE TABLE vacuum_log (id INTEGER PRIMARY KEY, name TEXT);
INSERT INTO vacuum_log (id, name) VALUES (1, 'Dyson Vacuum');
";
    let outcome = import(&dst, script).unwrap();
    assert_eq!(outcome.statements, 2);
    assert_eq!(scalar(&dst, "SELECT COUNT(*) AS c FROM vacuum_log"), 1);
}

/// Mode shaping: schema-only carries no INSERTs, data-only carries no
/// CREATEs, and a table subset excludes other tables plus all views.
#[test]
fn export_modes_and_table_subsets() {
    let tmp = TempDir::new().unwrap();
    let src = open(&tmp, "modes.sqlite");
    batch(
        &src,
        &[
            "CREATE TABLE a (id INTEGER PRIMARY KEY, v TEXT)",
            "CREATE TABLE b (id INTEGER PRIMARY KEY)",
            "INSERT INTO a VALUES (1, 'x')",
            "INSERT INTO b VALUES (1)",
            "CREATE INDEX a_v ON a (v)",
            "CREATE VIEW av AS SELECT id FROM a",
        ],
    )
    .unwrap();

    let schema = export_opts(
        &src,
        &DumpOptions {
            mode: DumpMode::Schema,
            tables: None,
            max_bytes: 64 * 1024 * 1024,
        },
    );
    assert!(schema.contains("CREATE TABLE a"));
    assert!(
        !schema.contains("INSERT INTO \"a\""),
        "schema-only must carry no data: {schema}"
    );
    assert!(schema.contains("CREATE VIEW av"));

    let data = export_opts(
        &src,
        &DumpOptions {
            mode: DumpMode::Data,
            tables: None,
            max_bytes: 64 * 1024 * 1024,
        },
    );
    assert!(data.contains("INSERT INTO \"a\""));
    assert!(
        !data.contains("CREATE TABLE a ("),
        "data-only must carry no schema: {data}"
    );

    let subset: HashSet<String> = ["a".to_string()].into_iter().collect();
    let partial = export_opts(
        &src,
        &DumpOptions {
            mode: DumpMode::Full,
            tables: Some(&subset),
            max_bytes: 64 * 1024 * 1024,
        },
    );
    assert!(partial.contains("CREATE TABLE a"));
    assert!(
        partial.contains("CREATE INDEX a_v"),
        "indexes follow their table"
    );
    assert!(
        !partial.contains("CREATE TABLE b"),
        "unlisted tables excluded: {partial}"
    );
    assert!(
        !partial.contains("INSERT INTO \"b\""),
        "unlisted table data excluded"
    );
    assert!(
        !partial.contains("CREATE VIEW av"),
        "views excluded under a subset"
    );

    // The subset export imports cleanly into a fresh database.
    let dst = open(&tmp, "subset.sqlite");
    import(&dst, &partial).unwrap();
    assert_eq!(scalar(&dst, "SELECT COUNT(*) AS c FROM a"), 1);
}

/// Subset validation fails closed BEFORE any bytes stream: a requested table
/// that does not exist is an error naming the missing tables, and internal
/// names (sqlite_, _of_, _cf_) never count as existing.
#[test]
fn export_subset_missing_tables_fail_closed() {
    let tmp = TempDir::new().unwrap();
    let src = open(&tmp, "missing.sqlite");
    batch(&src, &["CREATE TABLE a (id INTEGER PRIMARY KEY)"]).unwrap();

    let subset: HashSet<String> = ["a".to_string(), "nope".to_string(), "zz".to_string()]
        .into_iter()
        .collect();
    let mut buf: Vec<u8> = Vec::new();
    let err = src
        .export_sql_streaming(
            &ctx(),
            &mut buf,
            &DumpOptions {
                mode: DumpMode::Full,
                tables: Some(&subset),
                max_bytes: 64 * 1024 * 1024,
            },
        )
        .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("nope"), "missing tables named sorted: {msg}");
    assert!(msg.contains("zz"), "missing tables named sorted: {msg}");
    assert!(
        msg.find("nope").unwrap() < msg.find("zz").unwrap(),
        "sorted: {msg}"
    );
    assert!(
        buf.is_empty(),
        "validation precedes streaming, no torn bytes"
    );

    // Internal bookkeeping tables exist physically in every database file
    // (_of_dedup is created by the engine itself) yet must never satisfy a
    // subset -- they are not user data, so the prefix filtering is what this
    // assertion actually proves.
    let internal: HashSet<String> = ["_of_dedup".to_string()].into_iter().collect();
    let err = src
        .export_sql_streaming(
            &ctx(),
            &mut buf,
            &DumpOptions {
                mode: DumpMode::Full,
                tables: Some(&internal),
                max_bytes: 64 * 1024 * 1024,
            },
        )
        .unwrap_err();
    assert!(
        err.to_string().contains("_of_dedup"),
        "internal names never exist: {err}"
    );
}

/// Fail-closed cap: an export that would exceed max_bytes errors instead of
/// producing a truncated artifact.
#[test]
fn export_cap_fails_closed() {
    let tmp = TempDir::new().unwrap();
    let src = open(&tmp, "cap.sqlite");
    batch(
        &src,
        &[
            "CREATE TABLE big (id INTEGER PRIMARY KEY, v TEXT)",
            "INSERT INTO big VALUES (1, printf('%.4000c','x'))",
        ],
    )
    .unwrap();
    let mut buf: Vec<u8> = Vec::new();
    let err = src
        .export_sql_streaming(
            &ctx(),
            &mut buf,
            &DumpOptions {
                mode: DumpMode::Full,
                tables: None,
                max_bytes: 128,
            },
        )
        .unwrap_err();
    match err {
        EngineError::Message(m) => assert!(m.contains("export limit"), "{m}"),
        other => panic!("expected size-cap message, got {other:?}"),
    }
}

/// The streaming export observes a consistent snapshot through a second
/// connection while the writer keeps working — here: a write that lands
/// before the export starts is visible; the export does not disturb the
/// writer's lock at all (it never touches the main connection).
#[test]
fn export_runs_alongside_the_writer() {
    let tmp = TempDir::new().unwrap();
    let src = open(&tmp, "snap.sqlite");
    batch(
        &src,
        &[
            "CREATE TABLE w (id INTEGER PRIMARY KEY)",
            "INSERT INTO w VALUES (1)",
        ],
    )
    .unwrap();
    let script = export(&src);
    assert!(script.contains("INSERT INTO \"w\""));
    // The writer is fully operational during/after exports.
    batch(&src, &["INSERT INTO w VALUES (2)"]).unwrap();
    assert_eq!(scalar(&src, "SELECT COUNT(*) AS c FROM w"), 2);
    let script2 = export(&src);
    assert!(
        script2.contains("VALUES(2);")
            || script2.contains("VALUES(1);\nINSERT INTO \"w\" (\"id\") VALUES(2);")
            || script2.matches("INSERT INTO \"w\"").count() == 2
    );
}
