//! Per-database D1 query observation accumulator (control-plane query metrics).
//!
//! What is measured, exactly: every statement that reaches execution inside
//! [`crate::engine::RusqliteEngine::query_batch_sync`] — the single funnel for
//! worker D1 bindings, console query ops, migrations and read-only replica
//! reads — records exactly one outcome here:
//!
//! - **read** vs **write** is SQLite's own `sqlite3_stmt_readonly` verdict on
//!   the prepared statement: writes are INSERT/UPDATE/DELETE/DDL and write
//!   pragmas; reads are SELECT/EXPLAIN and read-only pragmas. Transaction
//!   control never executes (the engine manages the batch transaction), so it
//!   is never classified as either.
//! - **rows_read** is the number of rows materialized into the statement's
//!   result set — the same number `meta.rows_read` already reports on the wire.
//!   It is NOT the number of rows examined: a filtered scan that returns one
//!   row counts one, not the scan size. **rows_written** is the
//!   `total_changes` delta of the statement (DML row mutations; DDL is zero).
//! - **latency** is the statement's execution wall time — the same timer as
//!   `meta.duration` — accumulated into the fixed bucket layout shared with
//!   the `of_sql_query_duration_seconds` Prometheus histogram.
//! - **errors** are statements that did not complete, split into
//!   `constraint|syntax|timeout|busy|other` by primary SQLite result code.
//!
//! Statements that succeed inside a batch that a later statement rolls back
//! are still counted: they did execute and consume the resources. Replayed
//! dedup hits return the ledger's stored result without executing, so they are
//! never counted. `dump` exports bypass the statement path entirely and are
//! not query traffic.
//!
//! State is per-process and cumulative since process start. Engine eviction,
//! fencing or replica generation swaps do not reset it (the accumulator is
//! keyed by database id, not by engine instance); a process restart does, and
//! the consumer detects that through [`process_started_at_ms`]. Memory is
//! bounded two ways: at most [`MAX_DATABASES`] database entries (least
//! recently updated evicted) and at most [`MAX_SHAPES_PER_DB`] normalized
//! query shapes per database (overflow counted in `droppedShapes`).

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

/// Latency bucket upper bounds in seconds — the same layout as the
/// `of_sql_query_duration_seconds` Prometheus histogram in `metrics.rs`, so
/// both channels tell the same story.
pub const LATENCY_BUCKETS: [f64; 8] = [0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1.0, 5.0];

/// Hard cap on tracked database ids; beyond it the least recently updated
/// entry is evicted (its counters restart from zero on the next observation,
/// which the consumer's counter-reset rule absorbs).
const MAX_DATABASES: usize = 1024;

/// Hard cap on normalized shapes retained per database. Additional shapes are
/// counted in `dropped_shapes` only — a fingerprint never grows unboundedly
/// and shape text is literal-free by construction (see [`fingerprint`]).
const MAX_SHAPES_PER_DB: usize = 24;

/// Shape text cap in bytes (a normalized statement with literals already
/// replaced by `?`); longer shapes are truncated.
const SHAPE_MAX_BYTES: usize = 160;

/// Shapes returned per database in one snapshot, ordered by count desc.
pub const SHAPES_SNAPSHOT_LIMIT: usize = 8;

/// Error classes the control plane surfaces. `syntax` is SQLite's primary
/// `SQLITE_ERROR` result — predominantly prepare/parse failures; `timeout`
/// covers the deadline interrupt (`SQLITE_INTERRUPT`) and the engine's own
/// deadline errors; `busy` is `SQLITE_BUSY` and `SQLITE_LOCKED`; `constraint`
/// is every `SQLITE_CONSTRAINT_*`; everything else (read-only rejection,
/// authorization, io, engine policy rejections such as transaction control or
/// VACUUM blocks) is `other`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorClass {
    Constraint,
    Syntax,
    Timeout,
    Busy,
    Other,
}

pub fn classify_error(e: &crate::engine::EngineError) -> ErrorClass {
    use crate::engine::EngineError;
    match e {
        EngineError::Timeout | EngineError::DeadlineExceeded | EngineError::ResultUnknown => {
            ErrorClass::Timeout
        }
        EngineError::Sqlite(inner) => {
            // rusqlite represents prepare-time errors two ways depending on
            // the SQLite version/features: SqliteFailure for runtime
            // failures, SqlInputError (with error offset) for syntax and
            // other parse-time errors. Both carry the same ffi::Error code.
            let ffi_err = match inner {
                rusqlite::Error::SqliteFailure(e, _) => e,
                rusqlite::Error::SqlInputError { error, .. } => error,
                _ => return ErrorClass::Other,
            };
            match ffi_err.code {
                rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked => {
                    ErrorClass::Busy
                }
                rusqlite::ErrorCode::ConstraintViolation => ErrorClass::Constraint,
                rusqlite::ErrorCode::OperationInterrupted => ErrorClass::Timeout,
                rusqlite::ErrorCode::Unknown => ErrorClass::Syntax,
                _ => ErrorClass::Other,
            }
        }
        _ => ErrorClass::Other,
    }
}

/// Normalize a statement into an aggregation fingerprint: comments removed,
/// single-quoted string literals and numeric literals replaced by `?`,
/// whitespace collapsed, length capped. Double-quoted identifiers are kept
/// (they are part of the query's shape, not its data). This is a scanner, not
/// a SQL parser — exotic quoting can split one logical shape in two, but a
/// literal value never survives into shape text.
pub fn fingerprint(sql: &str) -> String {
    let bytes = sql.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len().min(SHAPE_MAX_BYTES));
    let mut i = 0;
    let mut pending_space = false;
    while i < bytes.len() && out.len() < SHAPE_MAX_BYTES {
        let c = bytes[i];
        // Line comment: -- through newline. Block comment: /* through */.
        if c == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if c == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        // String literal: single quotes, '' is the escaped quote. The quote
        // scan also neutralizes blob literal bodies (x'..').
        if c == b'\'' {
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\'' {
                    if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            push_token(&mut out, pending_space, b"?");
            pending_space = false;
            continue;
        }
        if c.is_ascii_whitespace() {
            pending_space = true;
            i += 1;
            continue;
        }
        // Statement terminators are never shape-significant (the engine's
        // expansion leaves them attached to the statement text).
        if c == b';' {
            i += 1;
            continue;
        }
        // Numeric literal run: digits/fraction/exponent characters. A sign
        // continues the run only directly after an exponent marker (1e-5).
        // A digit directly following an identifier character is part of the
        // identifier (`c0` is a column name, not a literal).
        if c.is_ascii_digit()
            && (pending_space
                || !matches!(out.last(), Some(p) if p.is_ascii_alphanumeric() || matches!(p, b'_' | b'$')))
        {
            while i < bytes.len() {
                let b = bytes[i];
                if b.is_ascii_alphanumeric() || b == b'.' {
                    i += 1;
                } else if (b == b'+' || b == b'-')
                    && i > 0
                    && matches!(bytes[i - 1], b'e' | b'E')
                {
                    i += 1;
                } else {
                    break;
                }
            }
            push_token(&mut out, pending_space, b"?");
            pending_space = false;
            continue;
        }
        if pending_space && !out.is_empty() {
            out.push(b' ');
        }
        pending_space = false;
        out.push(c);
        i += 1;
    }
    // Multi-byte UTF-8 may be byte-truncated at the cap; lossy conversion
    // replaces a partial sequence with U+FFFD, which is fine for a shape.
    String::from_utf8_lossy(&out).trim().to_string()
}

fn push_token(out: &mut Vec<u8>, pending_space: bool, token: &[u8]) {
    if pending_space && !out.is_empty() {
        out.push(b' ');
    }
    out.extend_from_slice(token);
}

#[derive(Clone, Debug, Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShapeSnapshot {
    pub shape: String,
    pub count: u64,
    pub errors: u64,
    pub rows_read: u64,
    pub rows_written: u64,
    pub total_seconds: f64,
    pub max_seconds: f64,
    pub last_seen_ms: i64,
}

#[derive(Clone, Debug, Default)]
struct ShapeAccum {
    count: u64,
    errors: u64,
    rows_read: u64,
    rows_written: u64,
    total_seconds: f64,
    max_seconds: f64,
    last_seen_ms: i64,
}

#[derive(Clone, Debug, Default)]
struct DbEntry {
    reads: u64,
    writes: u64,
    rows_read: u64,
    rows_written: u64,
    err_constraint: u64,
    err_syntax: u64,
    err_timeout: u64,
    err_busy: u64,
    err_other: u64,
    latency_count: u64,
    latency_sum_seconds: f64,
    /// Per-bucket (non-cumulative) counts; the snapshot exports cumulative
    /// `le` counts, the Prometheus/cell-report convention.
    latency_buckets: [u64; LATENCY_BUCKETS.len()],
    shapes: HashMap<String, ShapeAccum>,
    dropped_shapes: u64,
    last_update_ms: i64,
}

/// Cumulative per-database snapshot, serialized into `/internal/stats`.
#[derive(Clone, Debug, Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DbQuerySnapshot {
    pub reads: u64,
    pub writes: u64,
    pub rows_read: u64,
    pub rows_written: u64,
    pub errors: ErrorSnapshot,
    pub latency_count: u64,
    pub latency_sum_seconds: f64,
    /// Cumulative `le` counts, ascending. The implicit `+Inf` bucket is
    /// `latency_count` itself and is never duplicated in the list.
    pub latency_buckets: Vec<LatencyBucket>,
    /// Statements whose shape was not retained because the per-database shape
    /// cap was full (count of statements, not of distinct shapes).
    pub dropped_shapes: u64,
}

#[derive(Clone, Debug, Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ErrorSnapshot {
    pub constraint: u64,
    pub syntax: u64,
    pub timeout: u64,
    pub busy: u64,
    pub other: u64,
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct LatencyBucket {
    pub le: f64,
    pub count: u64,
}

#[derive(Default)]
struct Registry {
    entries: HashMap<String, DbEntry>,
}

fn registry() -> &'static Mutex<Registry> {
    static REG: OnceLock<Mutex<Registry>> = OnceLock::new();
    REG.get_or_init(|| Mutex::new(Registry::default()))
}

fn lock() -> std::sync::MutexGuard<'static, Registry> {
    registry().lock().unwrap_or_else(|e| e.into_inner())
}

/// Process-start stamp used by consumers for counter-reset detection. First
/// use stamps it; within a process it never changes, across restarts it
/// always does. Millisecond resolution is enough — restarts are seconds apart.
pub fn process_started_at_ms() -> i64 {
    static STAMP: OnceLock<i64> = OnceLock::new();
    *STAMP.get_or_init(now_ms)
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

/// Ids outside the D1/K2 shape vocabulary (tests use synthetic ids) are still
/// tracked; only unreasonably long keys fold into one shared entry so memory
/// stays bounded regardless of input.
fn key_for(database_id: &str) -> String {
    if database_id.len() <= 64 {
        database_id.to_string()
    } else {
        "_overflow".to_string()
    }
}

fn entry<'a>(reg: &'a mut Registry, database_id: &str) -> &'a mut DbEntry {
    let key = key_for(database_id);
    if !reg.entries.contains_key(&key) && reg.entries.len() >= MAX_DATABASES {
        // Evict the least recently updated entry. The scan runs only when the
        // cap is hit, never per statement.
        if let Some(victim) = reg
            .entries
            .iter()
            .min_by_key(|(_, e)| e.last_update_ms)
            .map(|(k, _)| k.clone())
        {
            reg.entries.remove(&victim);
        }
    }
    reg.entries.entry(key).or_default()
}

#[allow(clippy::too_many_arguments)]
fn record_shape(
    db: &mut DbEntry,
    shape: String,
    seconds: f64,
    rows_read: u64,
    rows_written: u64,
    error: bool,
    now: i64,
) {
    if shape.is_empty() {
        return;
    }
    if !db.shapes.contains_key(&shape) && db.shapes.len() >= MAX_SHAPES_PER_DB {
        db.dropped_shapes += 1;
        return;
    }
    let s = db.shapes.entry(shape).or_default();
    s.count += 1;
    if error {
        s.errors += 1;
    }
    s.rows_read += rows_read;
    s.rows_written += rows_written;
    s.total_seconds += seconds;
    s.max_seconds = s.max_seconds.max(seconds);
    s.last_seen_ms = now;
}

/// One successfully executed statement. `readonly` is sqlite's verdict on the
/// prepared statement; `seconds` the execution wall time.
pub fn record_statement(
    database_id: &str,
    sql: &str,
    readonly: bool,
    rows_read: u64,
    rows_written: u64,
    seconds: f64,
) {
    let now = now_ms();
    let mut reg = lock();
    let db = entry(&mut reg, database_id);
    if readonly {
        db.reads += 1;
    } else {
        db.writes += 1;
    }
    db.rows_read += rows_read;
    db.rows_written += rows_written;
    db.latency_count += 1;
    db.latency_sum_seconds += seconds;
    for (i, le) in LATENCY_BUCKETS.iter().enumerate() {
        if seconds <= *le {
            db.latency_buckets[i] += 1;
            break;
        }
    }
    db.last_update_ms = now;
    let shape = fingerprint(sql);
    record_shape(db, shape, seconds, rows_read, rows_written, false, now);
}

/// One statement that failed. Errors contribute no latency sample and no
/// rows: the statement did not complete, so both would be fabricated.
pub fn record_error(database_id: &str, sql: &str, class: ErrorClass) {
    let now = now_ms();
    let mut reg = lock();
    let db = entry(&mut reg, database_id);
    match class {
        ErrorClass::Constraint => db.err_constraint += 1,
        ErrorClass::Syntax => db.err_syntax += 1,
        ErrorClass::Timeout => db.err_timeout += 1,
        ErrorClass::Busy => db.err_busy += 1,
        ErrorClass::Other => db.err_other += 1,
    }
    db.last_update_ms = now;
    let shape = fingerprint(sql);
    record_shape(db, shape, 0.0, 0, 0, true, now);
}

/// Cumulative snapshot for one database, or `None` when the process has never
/// observed a statement for it (distinct from all-zero counters, which mean
/// observed-but-idle traffic).
pub fn snapshot(database_id: &str) -> Option<DbQuerySnapshot> {
    let reg = lock();
    let db = reg.entries.get(&key_for(database_id))?;
    let mut cumulative = 0u64;
    let mut buckets = Vec::with_capacity(LATENCY_BUCKETS.len());
    for (i, le) in LATENCY_BUCKETS.iter().enumerate() {
        cumulative += db.latency_buckets[i];
        buckets.push(LatencyBucket {
            le: *le,
            count: cumulative,
        });
    }
    Some(DbQuerySnapshot {
        reads: db.reads,
        writes: db.writes,
        rows_read: db.rows_read,
        rows_written: db.rows_written,
        errors: ErrorSnapshot {
            constraint: db.err_constraint,
            syntax: db.err_syntax,
            timeout: db.err_timeout,
            busy: db.err_busy,
            other: db.err_other,
        },
        latency_count: db.latency_count,
        latency_sum_seconds: db.latency_sum_seconds,
        latency_buckets: buckets,
        dropped_shapes: db.dropped_shapes,
    })
}

/// Top shapes by count for one database — the Query Insights foundation
/// (openflare-control #259). Nothing periodic consumes this; `/internal/stats`
/// exposes it only when the caller explicitly opts in, so shape text (already
/// literal-free) never rides an unattended channel.
pub fn shapes_snapshot(database_id: &str) -> Vec<ShapeSnapshot> {
    let reg = lock();
    let Some(db) = reg.entries.get(&key_for(database_id)) else {
        return Vec::new();
    };
    let mut shapes: Vec<ShapeSnapshot> = db
        .shapes
        .iter()
        .map(|(shape, s)| ShapeSnapshot {
            shape: shape.clone(),
            count: s.count,
            errors: s.errors,
            rows_read: s.rows_read,
            rows_written: s.rows_written,
            total_seconds: s.total_seconds,
            max_seconds: s.max_seconds,
            last_seen_ms: s.last_seen_ms,
        })
        .collect();
    shapes.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.shape.cmp(&b.shape)));
    shapes.truncate(SHAPES_SNAPSHOT_LIMIT);
    shapes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_strips_literals_and_comments() {
        assert_eq!(
            fingerprint("SELECT * FROM t WHERE a = 'secret' AND b = 42"),
            "SELECT * FROM t WHERE a = ? AND b = ?"
        );
        assert_eq!(
            fingerprint("insert into t values('it''s', 1.5e-3) -- tail comment"),
            "insert into t values(?, ?)"
        );
        assert_eq!(
            fingerprint("SELECT /* mid */ x FROM t\n-- line\nWHERE y='a'"),
            "SELECT x FROM t WHERE y=?"
        );
        assert_eq!(fingerprint(""), "");
        // escaped quotes do not end the literal
        assert_eq!(fingerprint("select 'a''b'"), "select ?");
        // double-quoted identifiers are shape, not data
        assert_eq!(
            fingerprint(r#"SELECT "weird col" FROM t WHERE x = 'v'"#),
            "SELECT \"weird col\" FROM t WHERE x = ?"
        );
        // non-ASCII identifier bytes survive as UTF-8 text
        assert_eq!(fingerprint("SELECT café"), "SELECT café");
    }

    #[test]
    fn fingerprint_caps_length() {
        let long = format!("SELECT {}", "a".repeat(500));
        assert!(fingerprint(&long).len() <= SHAPE_MAX_BYTES + 4);
    }

    #[test]
    fn cumulative_snapshot_counts() {
        let db = "qstats-test-cumulative";
        record_statement(db, "SELECT 1", true, 3, 0, 0.0005);
        record_statement(db, "INSERT INTO t VALUES(1)", false, 0, 1, 0.02);
        let snap = snapshot(db).expect("snapshot");
        assert_eq!(snap.reads, 1);
        assert_eq!(snap.writes, 1);
        assert_eq!(snap.rows_read, 3);
        assert_eq!(snap.rows_written, 1);
        assert_eq!(snap.latency_count, 2);
        // 0.0005s lands in the first bucket (le 0.001); 0.02 in le 0.05.
        assert_eq!(snap.latency_buckets[0].count, 1);
        assert_eq!(snap.latency_buckets[3].count, 2); // le 0.05 cumulative
        assert_eq!(snap.latency_buckets[7].count, 2);
    }

    #[test]
    fn error_classes_accumulate() {
        let db = "qstats-test-errors";
        record_error(db, "INSERT INTO t VALUES(1)", ErrorClass::Constraint);
        record_error(db, "SELEC", ErrorClass::Syntax);
        let snap = snapshot(db).expect("snapshot");
        assert_eq!(snap.errors.constraint, 1);
        assert_eq!(snap.errors.syntax, 1);
        assert_eq!(snap.reads + snap.writes, 0);
    }

    #[test]
    fn shapes_are_bounded_and_literal_free() {
        let db = "qstats-test-shapes";
        for i in 0..(MAX_SHAPES_PER_DB + 5) {
            record_statement(
                db,
                &format!("SELECT c{i} FROM t WHERE x = 'v{i}'"),
                true,
                1,
                0,
                0.001,
            );
        }
        let shapes = shapes_snapshot(db);
        assert!(shapes.len() <= SHAPES_SNAPSHOT_LIMIT);
        let snap = snapshot(db).expect("snapshot");
        // every shape is distinct (`c0`..`cN`); overflow drops are counted
        assert_eq!(snap.dropped_shapes, 5);
        // literal values never survive in shape text
        assert!(shapes.iter().all(|s| !s.shape.contains("'v")));
    }

    #[test]
    fn long_ids_fold_into_overflow() {
        let long = "x".repeat(100);
        record_statement(&long, "SELECT 1", true, 1, 0, 0.001);
        assert!(snapshot("_overflow").is_some());
    }

    #[test]
    fn classify_maps_primary_codes() {
        use crate::engine::EngineError;
        let mk = |code: rusqlite::ErrorCode| {
            EngineError::Sqlite(rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error {
                    code,
                    extended_code: 0,
                },
                None,
            ))
        };
        assert_eq!(
            classify_error(&mk(rusqlite::ErrorCode::ConstraintViolation)),
            ErrorClass::Constraint
        );
        assert_eq!(
            classify_error(&mk(rusqlite::ErrorCode::DatabaseBusy)),
            ErrorClass::Busy
        );
        assert_eq!(
            classify_error(&mk(rusqlite::ErrorCode::OperationInterrupted)),
            ErrorClass::Timeout
        );
        assert_eq!(
            classify_error(&mk(rusqlite::ErrorCode::Unknown)),
            ErrorClass::Syntax
        );
        assert_eq!(
            classify_error(&mk(rusqlite::ErrorCode::ReadOnly)),
            ErrorClass::Other
        );
        assert_eq!(
            classify_error(&EngineError::Timeout),
            ErrorClass::Timeout
        );
    }
}
