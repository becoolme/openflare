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
//! recently updated evicted) and, for Query Insights only, a bounded set of
//! normalized query shapes per opted-in database and minute.
//!
//! Query Insights privacy boundary: detailed shape capture is **off unless
//! `/internal/stats` is called with `includeShapes` for that database**. The
//! opt-in call renews capture for a short TTL; when the cell stops renewing
//! it, capture and the retained shape text expire. Shape text is literal-free
//! by construction, but it can still reveal schema semantics, so it never
//! rides the ordinary periodic stats request.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Mutex, OnceLock};

/// Latency bucket upper bounds in seconds — the same layout as the
/// `of_sql_query_duration_seconds` Prometheus histogram in `metrics.rs`, so
/// both channels tell the same story.
pub const LATENCY_BUCKETS: [f64; 8] = [0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1.0, 5.0];

/// Hard cap on tracked database ids; beyond it the least recently updated
/// entry is evicted (its counters restart from zero on the next observation,
/// which the consumer's counter-reset rule absorbs).
const MAX_DATABASES: usize = 1024;

/// Shape text cap in bytes (a normalized statement with literals already
/// replaced by `?`); longer shapes are truncated.
const SHAPE_MAX_BYTES: usize = 160;

/// Input byte cap for shape scanning. Comments and quoted literals can make
/// the scanner consume many input bytes while emitting few output bytes, so
/// the input needs its own bound for normalization cost to stay independent
/// of the caller-controlled statement length.
const SHAPE_SCAN_MAX_BYTES: usize = 4096;

/// Query Insights shape aggregation interval. The runtime does not know the
/// cell's report cadence, so shapes aggregate into fixed UTC-minute buckets;
/// the plane keys and upserts those buckets idempotently.
pub const SHAPE_INTERVAL_MS: i64 = 60_000;

/// How long one `includeShapes` stats call keeps capture armed without another
/// renewal. The collector samples far more often than this, while disabling
/// insights stops new shape capture within a few minutes even if no explicit
/// disable signal reaches the data plane.
const SHAPE_CAPTURE_TTL_MS: i64 = 3 * 60_000;

/// Databases that can have detailed shape capture armed at once. This is a
/// memory bound, not a product limit on how many databases can opt in over
/// time; activations are per-cell and normally few.
const MAX_SHAPE_DATABASES: usize = 64;

/// Distinct `(shape, source)` entries retained per database per minute. The
/// snapshot exports the union of the top entries by total duration and rows
/// read. High-cardinality overflow is counted in `droppedShapes` rather than
/// evicting silently or growing memory.
const MAX_SHAPES_PER_BUCKET: usize = 256;

/// Per ranking dimension exported from one minute. Since retention is capped
/// at [`MAX_SHAPES_PER_BUCKET`], the union of total-duration and rows-read
/// leaders is bounded even though each list asks for 200.
const SHAPES_SNAPSHOT_PER_DIMENSION: usize = 200;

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
/// quoted string literals, numeric literals and bound parameter tokens
/// replaced by `?`, whitespace collapsed, simple `IN (?, ?, ...)` lists
/// collapsed, length capped. The scanner reads at most
/// [`SHAPE_SCAN_MAX_BYTES`] input bytes, so normalization cost is bounded
/// independently of the caller-controlled statement length. This is a scanner,
/// not a SQL parser — exotic quoting can split one logical shape in two, but a
/// literal value never survives into shape text. Double-quoted text is also
/// redacted: SQLite can
/// interpret it as a string in expression positions, so treating it as an
/// identifier would be a privacy leak.
pub fn fingerprint(sql: &str) -> String {
    let bytes = sql.as_bytes();
    let scan_end = bytes.len().min(SHAPE_SCAN_MAX_BYTES);
    let mut out: Vec<u8> = Vec::with_capacity(scan_end.min(SHAPE_MAX_BYTES));
    let mut i = 0;
    let mut pending_space = false;
    while i < scan_end && out.len() < SHAPE_MAX_BYTES {
        let c = bytes[i];
        // Line comment: -- through newline. Block comment: /* through */.
        if c == b'-' && i + 1 < scan_end && bytes[i + 1] == b'-' {
            while i < scan_end && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if c == b'/' && i + 1 < scan_end && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < scan_end && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(scan_end);
            continue;
        }
        // String/quoted text: single and double quotes, with the SQL doubled
        // quote escape. The quote scan also neutralizes blob literal bodies
        // (x'..'). Double quotes are redacted as explained above.
        if c == b'\'' || c == b'"' {
            let quote = c;
            i += 1;
            while i < scan_end {
                if bytes[i] == quote {
                    if i + 1 < scan_end && bytes[i + 1] == quote {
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
        // Bound parameter tokens: ?, ?NNN, :name, @name and $name. Keeping
        // parameter names would split equivalent queries and expose more query
        // semantics than aggregation needs.
        if c == b'?' {
            i += 1;
            while i < scan_end && bytes[i].is_ascii_digit() {
                i += 1;
            }
            push_token(&mut out, pending_space, b"?");
            pending_space = false;
            continue;
        }
        if matches!(c, b':' | b'@' | b'$')
            && i + 1 < scan_end
            && (bytes[i + 1].is_ascii_alphabetic() || bytes[i + 1] == b'_')
        {
            i += 2;
            while i < scan_end
                && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'$'))
            {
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
            while i < scan_end {
                let b = bytes[i];
                if b.is_ascii_alphanumeric() || b == b'.' {
                    i += 1;
                } else if (b == b'+' || b == b'-') && i > 0 && matches!(bytes[i - 1], b'e' | b'E') {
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
    let raw = String::from_utf8_lossy(&out).trim().to_string();
    collapse_in_lists(&raw)
}

fn push_token(out: &mut Vec<u8>, pending_space: bool, token: &[u8]) {
    if pending_space && !out.is_empty() {
        out.push(b' ');
    }
    out.extend_from_slice(token);
}

fn ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$')
}

/// Collapse simple parameter-only IN lists. The normalized scanner has
/// already turned literals and parameters into `?`, so `IN (1,2)` and
/// `IN (?,?)` reach this pass in the same form. Subqueries and expressions do
/// not match the simple-list test and are left intact.
fn collapse_in_lists(shape: &str) -> String {
    let bytes = shape.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let word_in = (bytes[i] == b'i' || bytes[i] == b'I')
            && i + 1 < bytes.len()
            && (bytes[i + 1] == b'n' || bytes[i + 1] == b'N')
            && (i == 0 || !ident_byte(bytes[i - 1]))
            && (i + 2 >= bytes.len() || !ident_byte(bytes[i + 2]));
        if !word_in {
            out.push(bytes[i]);
            i += 1;
            continue;
        }
        let mut ws_end = i + 2;
        while ws_end < bytes.len() && bytes[ws_end].is_ascii_whitespace() {
            ws_end += 1;
        }
        if ws_end >= bytes.len() || bytes[ws_end] != b'(' {
            out.push(bytes[i]);
            i += 1;
            continue;
        }
        let mut depth = 1usize;
        let mut end = ws_end + 1;
        while end < bytes.len() && depth > 0 {
            match bytes[end] {
                b'(' => depth += 1,
                b')' => depth -= 1,
                _ => {}
            }
            end += 1;
        }
        if depth != 0 {
            out.push(bytes[i]);
            i += 1;
            continue;
        }
        let inner = &bytes[ws_end + 1..end - 1];
        let simple = inner.iter().any(|b| *b == b'?')
            && inner
                .iter()
                .all(|b| *b == b'?' || *b == b',' || b.is_ascii_whitespace());
        if simple {
            out.extend_from_slice(&bytes[i..i + 2]);
            out.extend_from_slice(b" (?)");
            i = end;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

/// Where a statement entered the data plane. `Worker` is the default for
/// binding traffic because only the internal cell query/migration paths set
/// an explicit source; `Unknown` is reserved for direct/test callers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum QuerySource {
    #[default]
    Worker,
    Console,
    Migration,
    Internal,
    Unknown,
}

impl QuerySource {
    pub fn parse(value: Option<&str>) -> Self {
        match value.unwrap_or("worker") {
            "console" => Self::Console,
            "migration" => Self::Migration,
            "internal" => Self::Internal,
            "unknown" => Self::Unknown,
            _ => Self::Worker,
        }
    }
}

#[derive(Clone, Debug, Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShapeSnapshot {
    pub shape: String,
    pub source: QuerySource,
    pub count: u64,
    pub errors: u64,
    pub rows_read: u64,
    pub rows_written: u64,
    pub total_seconds: f64,
    pub max_seconds: f64,
    pub last_seen_ms: i64,
    /// Cumulative `le` counts for this shape inside this one interval. The
    /// implicit +Inf bucket is `count`; errored statements carry no latency
    /// sample and therefore only raise `count` through the error path.
    pub latency_buckets: Vec<LatencyBucket>,
}

#[derive(Clone, Debug, Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShapeBucketSnapshot {
    pub bucket_start_ms: i64,
    pub complete: bool,
    /// Statements whose shape was not retained because the minute's bounded
    /// shape table was full. This is a count of statements, not distinct
    /// shapes, and means the exported leaders are approximate under very high
    /// cardinality.
    pub dropped_shapes: u64,
    pub shapes: Vec<ShapeSnapshot>,
}

/// Opt-in shape capture state and the retained minute buckets for one
/// database. Absent buckets mean either capture has just been enabled or no
/// query executed; they are never zero-filled into fake traffic.
#[derive(Clone, Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShapeCaptureSnapshot {
    pub capture_enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled_until_ms: Option<i64>,
    pub interval_ms: i64,
    pub buckets: Vec<ShapeBucketSnapshot>,
}

#[derive(Clone, Debug, Default)]
struct ShapeAccum {
    count: u64,
    errors: u64,
    rows_read: u64,
    rows_written: u64,
    total_seconds: f64,
    max_seconds: f64,
    latency_buckets: [u64; LATENCY_BUCKETS.len()],
    last_seen_ms: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ShapeKey {
    shape: String,
    source: QuerySource,
}

#[derive(Clone, Debug, Default)]
struct ShapeMinute {
    shapes: HashMap<ShapeKey, ShapeAccum>,
    dropped_shapes: u64,
}

#[derive(Clone, Debug)]
struct ShapeCapture {
    enabled_until_ms: i64,
    /// Current minute plus the previous minute. A one-minute grace lets the
    /// collector ship the final version of a just-completed bucket even when
    /// its tick lands just after the minute boundary.
    buckets: BTreeMap<i64, ShapeMinute>,
    dropped_shapes: u64,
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
    shape_capture: Option<ShapeCapture>,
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
    /// Statements whose detailed shape was not retained because a bounded
    /// minute table was full. This counter covers only capture-enabled time.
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

fn cumulative_latency(source: &[u64; LATENCY_BUCKETS.len()]) -> Vec<LatencyBucket> {
    let mut cumulative = 0u64;
    LATENCY_BUCKETS
        .iter()
        .enumerate()
        .map(|(i, le)| {
            cumulative += source[i];
            LatencyBucket {
                le: *le,
                count: cumulative,
            }
        })
        .collect()
}

fn add_latency(buckets: &mut [u64; LATENCY_BUCKETS.len()], seconds: f64) {
    for (i, le) in LATENCY_BUCKETS.iter().enumerate() {
        if seconds <= *le {
            buckets[i] += 1;
            break;
        }
    }
}

fn current_bucket_start(now: i64) -> i64 {
    now - now.rem_euclid(SHAPE_INTERVAL_MS)
}

fn prune_capture(capture: &mut ShapeCapture, now: i64) {
    // Keep the current bucket and exactly one completed bucket. The previous
    // minute is the finalization grace described on ShapeCapture.
    let keep_from = current_bucket_start(now) - SHAPE_INTERVAL_MS;
    capture.buckets = capture.buckets.split_off(&keep_from);
}

/// Arm or renew detailed shape capture for one database. Called only by the
/// explicit `/internal/stats` opt-in path. Returns false when the bounded
/// active-capture capacity is already full.
pub fn enable_shape_capture(database_id: &str) -> bool {
    let now = now_ms();
    let key = key_for(database_id);
    let mut reg = lock();
    let already_active = reg
        .entries
        .get(&key)
        .and_then(|db| db.shape_capture.as_ref())
        .is_some_and(|capture| capture.enabled_until_ms > now);
    if !already_active {
        let active = reg
            .entries
            .values()
            .filter(|db| {
                db.shape_capture
                    .as_ref()
                    .is_some_and(|capture| capture.enabled_until_ms > now)
            })
            .count();
        if active >= MAX_SHAPE_DATABASES {
            return false;
        }
    }
    let db = entry(&mut reg, database_id);
    db.last_update_ms = now;
    match &mut db.shape_capture {
        Some(capture) => {
            capture.enabled_until_ms = now + SHAPE_CAPTURE_TTL_MS;
            prune_capture(capture, now);
        }
        None => {
            db.shape_capture = Some(ShapeCapture {
                enabled_until_ms: now + SHAPE_CAPTURE_TTL_MS,
                buckets: BTreeMap::new(),
                dropped_shapes: 0,
            });
        }
    }
    true
}

/// Opportunistically delete an expired capture even when the caller is not
/// renewing it. Periodic stats still names every database, so disabling
/// insights removes retained shape text on the next collection tick instead
/// of merely stopping new observations.
pub fn expire_shape_capture(database_id: &str) {
    let now = now_ms();
    let mut reg = lock();
    if let Some(db) = reg.entries.get_mut(&key_for(database_id)) {
        if db
            .shape_capture
            .as_ref()
            .is_some_and(|capture| capture.enabled_until_ms <= now)
        {
            db.shape_capture = None;
        }
    }
}

/// Expire every stale capture. This is deliberately independent of the set of
/// databases in one stats request: if a database is unbound entirely, its
/// schema-revealing shape text must still age out rather than being retained
/// in memory merely because the periodic collector no longer names it.
pub fn expire_shape_captures() {
    let now = now_ms();
    let mut reg = lock();
    for db in reg.entries.values_mut() {
        if db
            .shape_capture
            .as_ref()
            .is_some_and(|capture| capture.enabled_until_ms <= now)
        {
            db.shape_capture = None;
        }
    }
}

fn record_shape(
    db: &mut DbEntry,
    shape: String,
    source: QuerySource,
    seconds: f64,
    rows_read: u64,
    rows_written: u64,
    error: bool,
    now: i64,
) {
    if shape.is_empty() {
        return;
    }
    let Some(capture) = &mut db.shape_capture else {
        return;
    };
    if capture.enabled_until_ms <= now {
        // Expiry deletes the shape text, not just the ability to append to
        // it. This is the privacy promise behind the short renewal TTL.
        db.shape_capture = None;
        return;
    }
    let capture = db.shape_capture.as_mut().expect("capture checked");
    prune_capture(capture, now);
    let bucket_start = current_bucket_start(now);
    let minute = capture.buckets.entry(bucket_start).or_default();
    let key = ShapeKey { shape, source };
    if !minute.shapes.contains_key(&key) && minute.shapes.len() >= MAX_SHAPES_PER_BUCKET {
        minute.dropped_shapes += 1;
        capture.dropped_shapes += 1;
        return;
    }
    let s = minute.shapes.entry(key).or_default();
    s.count += 1;
    if error {
        s.errors += 1;
    } else {
        add_latency(&mut s.latency_buckets, seconds);
    }
    s.rows_read += rows_read;
    s.rows_written += rows_written;
    s.total_seconds += seconds;
    s.max_seconds = s.max_seconds.max(seconds);
    s.last_seen_ms = now;
}

/// One successfully executed statement. `readonly` is sqlite's verdict on the
/// prepared statement; `seconds` the execution wall time. Worker traffic is
/// the default source; internal callers use the sourced variant.
pub fn record_statement(
    database_id: &str,
    sql: &str,
    readonly: bool,
    rows_read: u64,
    rows_written: u64,
    seconds: f64,
) {
    record_statement_sourced(
        database_id,
        sql,
        QuerySource::Worker,
        readonly,
        rows_read,
        rows_written,
        seconds,
    );
}

#[allow(clippy::too_many_arguments)]
pub fn record_statement_sourced(
    database_id: &str,
    sql: &str,
    source: QuerySource,
    readonly: bool,
    rows_read: u64,
    rows_written: u64,
    seconds: f64,
) {
    let shape = fingerprint(sql);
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
    add_latency(&mut db.latency_buckets, seconds);
    db.last_update_ms = now;
    record_shape(
        db,
        shape,
        source,
        seconds,
        rows_read,
        rows_written,
        false,
        now,
    );
}

/// One statement that failed. Errors contribute no latency sample and no
/// rows: the statement did not complete, so both would be fabricated.
pub fn record_error(database_id: &str, sql: &str, class: ErrorClass) {
    record_error_sourced(database_id, sql, QuerySource::Worker, class);
}

pub fn record_error_sourced(database_id: &str, sql: &str, source: QuerySource, class: ErrorClass) {
    let shape = fingerprint(sql);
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
    record_shape(db, shape, source, 0.0, 0, 0, true, now);
}

/// Cumulative snapshot for one database, or `None` when the process has never
/// observed a statement for it (distinct from all-zero counters, which mean
/// observed-but-idle traffic).
pub fn snapshot(database_id: &str) -> Option<DbQuerySnapshot> {
    let reg = lock();
    let db = reg.entries.get(&key_for(database_id))?;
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
        latency_buckets: cumulative_latency(&db.latency_buckets),
        dropped_shapes: db
            .shape_capture
            .as_ref()
            .map(|capture| capture.dropped_shapes)
            .unwrap_or(0),
    })
}

fn shape_snapshot(key: &ShapeKey, s: &ShapeAccum) -> ShapeSnapshot {
    ShapeSnapshot {
        shape: key.shape.clone(),
        source: key.source,
        count: s.count,
        errors: s.errors,
        rows_read: s.rows_read,
        rows_written: s.rows_written,
        total_seconds: s.total_seconds,
        max_seconds: s.max_seconds,
        last_seen_ms: s.last_seen_ms,
        latency_buckets: cumulative_latency(&s.latency_buckets),
    }
}

/// Opt-in per-minute shape buckets for one database — the Query Insights
/// foundation (openflare-control #259). `/internal/stats` exposes this only
/// after the caller explicitly opts in with `includeShapes`; nothing periodic
/// carries shape text. Capture is approximate under very high cardinality and
/// says so through `droppedShapes` instead of pretending to be exact.
pub fn shapes_snapshot(database_id: &str) -> ShapeCaptureSnapshot {
    let now = now_ms();
    let mut reg = lock();
    let empty = ShapeCaptureSnapshot {
        capture_enabled: false,
        enabled_until_ms: None,
        interval_ms: SHAPE_INTERVAL_MS,
        buckets: Vec::new(),
    };
    let Some(db) = reg.entries.get_mut(&key_for(database_id)) else {
        return empty;
    };
    let Some(capture) = &mut db.shape_capture else {
        return empty;
    };
    if capture.enabled_until_ms <= now {
        db.shape_capture = None;
        return empty;
    }
    prune_capture(capture, now);
    let enabled_until_ms = capture.enabled_until_ms;
    let mut buckets = Vec::with_capacity(capture.buckets.len());
    for (bucket_start, minute) in capture.buckets.iter() {
        let entries: Vec<(&ShapeKey, &ShapeAccum)> = minute.shapes.iter().collect();
        let mut selected: HashSet<&ShapeKey> = HashSet::new();
        let mut by_time = entries.clone();
        by_time.sort_by(|(ka, a), (kb, b)| {
            b.total_seconds
                .total_cmp(&a.total_seconds)
                .then_with(|| b.rows_read.cmp(&a.rows_read))
                .then_with(|| ka.shape.cmp(&kb.shape))
        });
        for (key, _) in by_time.iter().take(SHAPES_SNAPSHOT_PER_DIMENSION) {
            selected.insert(*key);
        }
        let mut by_rows = entries;
        by_rows.sort_by(|(ka, a), (kb, b)| {
            b.rows_read
                .cmp(&a.rows_read)
                .then_with(|| b.total_seconds.total_cmp(&a.total_seconds))
                .then_with(|| ka.shape.cmp(&kb.shape))
        });
        for (key, _) in by_rows.iter().take(SHAPES_SNAPSHOT_PER_DIMENSION) {
            selected.insert(*key);
        }
        let mut shapes: Vec<ShapeSnapshot> = minute
            .shapes
            .iter()
            .filter(|(key, _)| selected.contains(key))
            .map(|(key, accum)| shape_snapshot(key, accum))
            .collect();
        shapes.sort_by(|a, b| {
            b.total_seconds
                .total_cmp(&a.total_seconds)
                .then_with(|| b.rows_read.cmp(&a.rows_read))
                .then_with(|| a.shape.cmp(&b.shape))
        });
        buckets.push(ShapeBucketSnapshot {
            bucket_start_ms: *bucket_start,
            complete: bucket_start + SHAPE_INTERVAL_MS <= now,
            dropped_shapes: minute.dropped_shapes,
            shapes,
        });
    }
    ShapeCaptureSnapshot {
        capture_enabled: true,
        enabled_until_ms: Some(enabled_until_ms),
        interval_ms: SHAPE_INTERVAL_MS,
        buckets,
    }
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
        // double-quoted text is redacted too: SQLite can treat it as a string
        // in expression positions, so it is not safe to call it schema.
        assert_eq!(
            fingerprint(r#"SELECT "weird col" FROM t WHERE x = 'v'"#),
            "SELECT ? FROM t WHERE x = ?"
        );
        // non-ASCII identifier bytes survive as UTF-8 text
        assert_eq!(fingerprint("SELECT café"), "SELECT café");
    }

    #[test]
    fn fingerprint_normalizes_parameters_and_collapses_in_lists() {
        assert_eq!(
            fingerprint("SELECT * FROM t WHERE id IN (1, 2, 3) AND x = :x"),
            "SELECT * FROM t WHERE id IN (?) AND x = ?"
        );
        assert_eq!(
            fingerprint("SELECT * FROM t WHERE id IN (?, ?, ?)"),
            "SELECT * FROM t WHERE id IN (?)"
        );
        assert_eq!(
            fingerprint("SELECT * FROM t WHERE id IN (SELECT id FROM u)"),
            "SELECT * FROM t WHERE id IN (SELECT id FROM u)"
        );
        assert_eq!(
            fingerprint("SELECT * FROM t WHERE a=?1 AND b=@b AND c=$c"),
            "SELECT * FROM t WHERE a=? AND b=? AND c=?"
        );
    }

    #[test]
    fn fingerprint_caps_length() {
        let long = format!("SELECT {}", "a".repeat(500));
        assert!(fingerprint(&long).len() <= SHAPE_MAX_BYTES + 4);
    }

    #[test]
    fn fingerprint_scan_input_is_bounded() {
        let padding = "x".repeat(SHAPE_SCAN_MAX_BYTES + 32);
        let sql = format!("/*{padding}*/ SELECT 'after the scan cap'");
        assert_eq!(fingerprint(&sql), "");
    }

    #[test]
    fn scan_cap_bounds_shape_recording_for_success_and_error() {
        let padding = "x".repeat(SHAPE_SCAN_MAX_BYTES + 32);
        let sql = format!("/*{padding}*/ SELECT 'after the scan cap'");
        let success_db = "qstats-test-scan-cap-success";
        let error_db = "qstats-test-scan-cap-error";

        assert!(enable_shape_capture(success_db));
        assert!(enable_shape_capture(error_db));
        record_statement_sourced(success_db, &sql, QuerySource::Worker, true, 1, 0, 0.001);
        record_error_sourced(error_db, &sql, QuerySource::Worker, ErrorClass::Syntax);

        for db in [success_db, error_db] {
            let capture = shapes_snapshot(db);
            assert!(capture.capture_enabled, "{db}: {capture:?}");
            assert!(
                capture
                    .buckets
                    .iter()
                    .all(|bucket| bucket.shapes.is_empty()),
                "{db}: {capture:?}"
            );
        }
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
    fn shapes_require_opt_in_and_are_bounded_and_literal_free() {
        let db = "qstats-test-shapes";
        record_statement(db, "SELECT 'pre-opt-in'", true, 1, 0, 0.001);
        assert!(shapes_snapshot(db).buckets.is_empty());
        assert!(enable_shape_capture(db));
        for i in 0..(MAX_SHAPES_PER_BUCKET + 5) {
            record_statement(
                db,
                &format!("SELECT c{i} FROM t WHERE x = 'v{i}'"),
                true,
                1,
                0,
                0.001,
            );
        }
        let capture = shapes_snapshot(db);
        assert!(capture.capture_enabled);
        let shapes = &capture.buckets[0].shapes;
        assert!(shapes.len() <= MAX_SHAPES_PER_BUCKET);
        assert_eq!(capture.buckets[0].dropped_shapes, 5);
        // literal values never survive in shape text
        assert!(shapes.iter().all(|s| !s.shape.contains("'v")));
        assert!(shapes.iter().all(|s| !s.shape.contains("pre-opt-in")));
    }

    #[test]
    fn shape_sources_are_separate_rows() {
        let db = "qstats-test-shape-sources";
        assert!(enable_shape_capture(db));
        record_statement(db, "SELECT * FROM t WHERE id=1", true, 1, 0, 0.001);
        record_statement_sourced(
            db,
            "SELECT * FROM t WHERE id=2",
            QuerySource::Console,
            true,
            1,
            0,
            0.001,
        );
        let capture = shapes_snapshot(db);
        let shapes = &capture.buckets[0].shapes;
        let same: Vec<_> = shapes
            .iter()
            .filter(|s| s.shape == "SELECT * FROM t WHERE id=?")
            .collect();
        assert_eq!(same.len(), 2, "{shapes:?}");
        assert!(same.iter().any(|s| s.source == QuerySource::Worker));
        assert!(same.iter().any(|s| s.source == QuerySource::Console));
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
        assert_eq!(classify_error(&EngineError::Timeout), ErrorClass::Timeout);
    }
}
