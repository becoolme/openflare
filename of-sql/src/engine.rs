//! SqlEngine trait + RusqliteEngine (the P3a implementation of the section 10 trait draft).
//!
//! Durability level (T33): local fsync only, no replication; the epoch field is reserved.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rusqlite::types::Value;
use rusqlite::{params_from_iter, Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use sha2::Digest;
use thiserror::Error;

use crate::paths::{self, PathError};
use crate::security;

// ---------- wire types (aligned with the D1 protocol, section 2 table) ----------

/// `Value = number | string | null | number[]` (number[] -> BLOB).
#[derive(Debug, Clone, PartialEq)]
pub enum SqlValue {
    Null,
    Integer(i64),
    Real(f64),
    Text(String),
    Blob(Vec<u8>),
}

impl SqlValue {
    fn to_rusqlite(&self) -> Value {
        match self {
            SqlValue::Null => Value::Null,
            SqlValue::Integer(i) => Value::Integer(*i),
            SqlValue::Real(f) => Value::Real(*f),
            SqlValue::Text(t) => Value::Text(t.clone()),
            SqlValue::Blob(b) => Value::Blob(b.clone()),
        }
    }
}

impl<'de> Deserialize<'de> for SqlValue {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = serde_json::Value::deserialize(d)?;
        match v {
            serde_json::Value::Null => Ok(SqlValue::Null),
            serde_json::Value::Bool(_) => Err(serde::de::Error::custom("D1_TYPE_ERROR")),
            serde_json::Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    Ok(SqlValue::Integer(i))
                } else {
                    Ok(SqlValue::Real(n.as_f64().unwrap_or(0.0)))
                }
            }
            serde_json::Value::String(t) => Ok(SqlValue::Text(t)),
            serde_json::Value::Array(items) => {
                // number[] -> BLOB; a non-number element is a schema violation
                let mut out = Vec::with_capacity(items.len());
                for it in items {
                    match it.as_u64().filter(|u| *u <= 255) {
                        Some(u) => out.push(u as u8),
                        None => {
                            return Err(serde::de::Error::custom(
                                "params array items must be numbers 0-255",
                            ))
                        }
                    }
                }
                Ok(SqlValue::Blob(out))
            }
            _ => Err(serde::de::Error::custom("unsupported param type")),
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct SqlStmt {
    pub sql: String,
    #[serde(default)]
    pub params: Option<Vec<SqlValue>>,
}

/// `?resultsFormat=`: invalid/missing falls back to ARRAY_OF_OBJECTS (miniflare `.catch`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResultsFormat {
    ArrayOfObjects,
    RowsAndColumns,
    None,
}

impl ResultsFormat {
    pub fn parse(param: Option<&str>) -> Self {
        match param {
            Some("ROWS_AND_COLUMNS") => Self::RowsAndColumns,
            Some("NONE") => Self::None,
            _ => Self::ArrayOfObjects,
        }
    }
}

/// Cloudflare's documented maximum query result size is 50 MB
/// (https://developers.cloudflare.com/d1/platform/limits/), enforced
/// since 2026-11-04. D1 counts MB as 10^6 bytes on the same page
/// (100 KB = 100,000 bytes, 2 MB = 2,000,000 bytes), so the cap is
/// expressed the same way here.
pub const D1_RESULT_MAX_BYTES: usize = 50_000_000;

/// Documented error text for an oversized query result
/// (https://developers.cloudflare.com/d1/observability/debug-d1/#error-list).
/// workerd's `d1-api` adds the `D1_ERROR: ` prefix when it throws.
pub const D1_RESULT_TOO_LARGE: &str =
    "D1 query result exceeded the maximum response size limit of 50 MB";

/// Cumulative cap on the serialized results of one whole batch: every
/// statement's counted result bytes (plus a conservative per-statement
/// envelope reserve) are summed as the batch runs, and the statement
/// that would push the running total over this bound fails the whole
/// batch with [`D1_RESULT_TOO_LARGE`] before the excess rows are
/// materialized. The wire response and the dedup ledger both serialize
/// the whole batch, so the response-size limit applies to the batch
/// total, not to each statement separately -- without this, a small
/// request body repeating a just-under-the-cap statement could grow
/// the shared of-sql process heap without bound.
pub const D1_BATCH_RESULT_MAX_BYTES: usize = D1_RESULT_MAX_BYTES;

/// Conservative reserve (bytes) for one statement's `QueryResult`
/// envelope (success flag, keys, and meta) in the serialized batch.
/// Deliberately larger than the real envelope (~200 bytes) so the
/// counted batch total never undercounts the serialized length; this
/// is the length the dedup-ledger cap below is decided on.
const RESULT_ENVELOPE_RESERVE_BYTES: usize = 512;

/// Process-wide SQLite heap backstop set with
/// `PRAGMA hard_heap_limit` on every engine connection. SQLite heap
/// limits are process-global (the pragma can only lower the limit,
/// never raise it), so this is a generous backstop against any
/// remaining in-heap allocation path -- 2 GiB is far above the
/// per-connection caches and the largest single value the length
/// limit allows -- while the primary per-connection bounds are the
/// file temp store, cache spill, and the explicit cache sizes in
/// `sqlite_memory_pragmas_sql`.
pub const SQLITE_HARD_HEAP_LIMIT_BYTES: i64 = 2_147_483_648;

/// Explicit per-connection page-cache size in KiB (negative form:
/// 2000 KiB = 2 MiB, SQLite's default made explicit so a compile-time
/// default change cannot silently unbound the temp-store cache).
const SQLITE_CACHE_KIB: i64 = -2000;

/// Connection pragmas that bound SQLite heap growth from
/// tenant-controlled auxiliary storage: temporary B-trees go to temp
/// files (in the standalone deployment a size-bounded tmpfs) instead
/// of the process heap, the main and temp page caches are capped, and
/// cache spill is on so both caches spill to file rather than growing
/// past their budgets. Users cannot change any of these (the pragma
/// authorizer allowlist does not include them).
fn sqlite_memory_pragmas_sql() -> String {
    format!(
        "PRAGMA temp_store=FILE; PRAGMA cache_size={cache_kib}; \
         PRAGMA temp.cache_size={cache_kib}; PRAGMA cache_spill=ON; \
         PRAGMA hard_heap_limit={heap_bytes};",
        cache_kib = SQLITE_CACHE_KIB,
        heap_bytes = SQLITE_HARD_HEAP_LIMIT_BYTES,
    )
}

/// In-process ceiling for `dump()`: unlike query results, D1 export is
/// documented as *not* subject to the 50 MB query-result limit, but the
/// provider's transport cap is 64 MiB and the whole export is buffered
/// in memory. Exceeding this fails closed with a bounded error instead
/// of an unbounded allocation.
pub const D1_DUMP_MAX_BYTES: usize = 64 * 1024 * 1024;
const D1_DUMP_TOO_LARGE: &str = "D1 dump exceeded the local 64 MiB export limit";

/// Default `PRAGMA max_page_count` for every opened database: 10 GiB at
/// SQLite's default 4096-byte page, matching Cloudflare D1's documented
/// per-database size limit. `OF_SQL_MAX_PAGE_COUNT` overrides it (values
/// below 16 or unparsable fall back to this default); the value is read
/// when a database is opened, so a change takes effect after `of-sql`
/// restarts.
pub const D1_DEFAULT_MAX_PAGE_COUNT: u32 = 2_621_440;

#[derive(Debug, Serialize, Deserialize)]
pub struct Meta {
    pub served_by: String,
    pub duration: f64,
    pub changes: i64,
    pub last_row_id: i64,
    pub changed_db: bool,
    pub size_after: i64,
    pub rows_read: i64,
    pub rows_written: i64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct QueryResult {
    pub success: bool,
    pub results: serde_json::Value,
    pub meta: Meta,
}

// ---------- errors ----------

#[derive(Debug, Error)]
pub enum EngineError {
    #[error("{0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("{0}")]
    Message(String),
    #[error("request timed out")]
    Timeout,
    #[error("writer is fenced (epoch {0} expired)")]
    Fenced(u64),
    #[error("database already open (single writer)")]
    AlreadyOpen,
    /// T35c: the id was tombstoned by a DROP op (in-memory set + on-disk `.dropped`
    /// marker). Fail closed; the wire surface maps it to `{success:false}`.
    #[error("database dropped")]
    Dropped,
    /// T36: transiently unavailable (lease alive elsewhere / persistence layer unreachable / restore failed).
    /// Wire maps it to 503 + `code:"OF_UNAVAILABLE"` + retryable.
    #[error("unavailable: {0}")]
    Unavailable(&'static str),
    /// RV-R71: the call's deadline expired BEFORE anything was
    /// committed (lock wait / lease renew / cold open / outer cutoff).
    /// wire: 503 + `code:"OF_SQL_TIMEOUT"` + retryable (safe to retry).
    #[error("deadline exceeded before commit")]
    DeadlineExceeded,
    /// RV-R71: the deadline expired AFTER the local commit started
    /// (durable-publish or outer cutoff) — whether the write took
    /// effect is unknown. wire: 503 + `code:"OF_SQL_RESULT_UNKNOWN"`;
    /// retry only with the SAME `(epoch, seq)` idempotency key (the
    /// dedup ledger commits in the same transaction).
    #[error("commit outcome unknown (deadline exceeded after commit)")]
    ResultUnknown,
    /// Read-only replica refused a statement that would write. The wire maps this to
    /// HTTP 409 + `code:"OF_REPLICA_READ_ONLY"` so the provider can retry on the writer.
    /// Never produced by the writer engine.
    #[error("attempt to write a readonly database")]
    ReadOnly,
    #[error("path: {0}")]
    Path(#[from] PathError),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

impl EngineError {
    /// Wire `{error}` text (the object golden compares against).
    pub fn wire_message(&self) -> String {
        match self {
            EngineError::Sqlite(e) => e.to_string(),
            other => other.to_string(),
        }
    }
}

// ---------- trait (section 10 draft, trimmed for P3a: synchronous engine) ----------

/// RV-R71: set by the engine the moment `tx.commit()` returns Ok, so a
/// caller that abandons a blocking call at its deadline can tell
/// "nothing committed" (retry-safe) from "commit outcome unknown".
/// Scoped per blocking task via [`with_commit_probe`] — no `TxnCtx`
/// field churn, no global state.
#[derive(Clone, Default, Debug)]
pub struct CommitProbe(Arc<std::sync::atomic::AtomicBool>);

impl CommitProbe {
    pub fn new() -> Self {
        Self::default()
    }
    /// True once a local commit happened under this probe.
    pub fn committed(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

thread_local! {
    static COMMIT_PROBE: std::cell::RefCell<Option<CommitProbe>> =
        const { std::cell::RefCell::new(None) };
}

/// Run `f` (synchronously, same thread) with `probe` armed.
pub fn with_commit_probe<R>(probe: &CommitProbe, f: impl FnOnce() -> R) -> R {
    struct Reset(Option<CommitProbe>);
    impl Drop for Reset {
        fn drop(&mut self) {
            COMMIT_PROBE.with(|c| *c.borrow_mut() = self.0.take());
        }
    }
    let prev = COMMIT_PROBE.with(|c| c.borrow_mut().replace(probe.clone()));
    let _reset = Reset(prev);
    f()
}

fn mark_committed() {
    COMMIT_PROBE.with(|c| {
        if let Some(p) = c.borrow().as_ref() {
            p.0.store(true, Ordering::SeqCst);
        }
    });
}

pub struct TxnCtx {
    pub epoch: u64,
    pub deadline: Instant,
    /// `(epoch, seq)` dedup key; None = no dedup (compatible with direct-connect tests).
    pub dedup: Option<(u64, u64)>,
    /// Query Insights source attribution; worker binding traffic is the default.
    pub query_source: crate::qstats::QuerySource,
}

pub struct LtxSegment;

pub struct Snapshot;

#[async_trait::async_trait]
pub trait SqlEngine: Send + Sync {
    /// Execute the whole batch in a single transaction; on failure the whole batch rolls back and only the first error is returned.
    /// resultsFormat is a wire concern; the trait defaults to the array-of-objects form.
    async fn query_batch(
        &self,
        batch: &[SqlStmt],
        ctx: &TxnCtx,
    ) -> Result<Vec<QueryResult>, EngineError>;
    /// Current commit position (bare lsn; HMAC/fixed-width wrapping lives in the wire-layer BookmarkSigner).
    async fn bookmark(&self) -> Result<u64, EngineError>;
    /// Force a checkpoint and return the uploadable LTX segment (replication is not implemented in P3a -> error).
    async fn checkpoint(&self) -> Result<LtxSegment, EngineError>;
    /// Restore from a snapshot (not implemented in P3a -> error).
    async fn restore(&self, snap: &Snapshot) -> Result<(), EngineError>;
    fn size_bytes(&self) -> u64;
}

// ---------- engine ----------

/// Canonical digest of the request payload (used for dedup key-collision detection; covers sql+params).
fn req_digest(stmts: &[&SqlStmt]) -> String {
    let mut h = sha2::Sha256::new();
    for q in stmts {
        h.update((q.sql.len() as u64).to_be_bytes());
        h.update(q.sql.as_bytes());
        for p in q.params.as_deref().unwrap_or_default() {
            match p {
                SqlValue::Null => h.update([0u8]),
                SqlValue::Integer(i) => {
                    h.update([1u8]);
                    h.update(i.to_be_bytes());
                }
                SqlValue::Real(f) => {
                    h.update([2u8]);
                    h.update(f.to_bits().to_be_bytes());
                }
                SqlValue::Text(t) => {
                    h.update([3u8]);
                    h.update((t.len() as u64).to_be_bytes());
                    h.update(t.as_bytes());
                }
                SqlValue::Blob(b) => {
                    h.update([4u8]);
                    h.update((b.len() as u64).to_be_bytes());
                    h.update(b);
                }
            }
        }
        h.update([0xffu8]); // statement separator
    }
    hex::encode(h.finalize())
}

const DEDUP_DDL: &str = "CREATE TABLE IF NOT EXISTS _of_dedup(
    epoch INTEGER NOT NULL,
    seq INTEGER NOT NULL,
    result_json TEXT NOT NULL,
    req_sha TEXT NOT NULL DEFAULT '',
    committed_at INTEGER NOT NULL,
    PRIMARY KEY (epoch, seq)
);
CREATE INDEX IF NOT EXISTS _of_dedup_committed_at_idx ON _of_dedup(committed_at);";

/// How long a committed `_of_dedup` row is kept for replay (wall-clock
/// seconds). The window only has to cover every in-repo retry horizon:
/// the signed-request replay window (+-30s, `service::AUTH_SKEW_SECS`),
/// provider request deadlines (30s budget), the legacy cell-op dispatch
/// window (120s), and transfer-import polling (capped at 20 min). 24h
/// leaves an order of magnitude of margin over the longest of those
/// while bounding the ledger by roughly one day of *write* traffic
/// instead of one day of all traffic (read-only batches are no longer
/// recorded at all).
pub const DEDUP_RETENTION_SECS: i64 = 24 * 60 * 60;

/// Maximum expired dedup rows deleted inside one write transaction.
/// Pruning runs on every committing write (after the current batch's
/// ledger row is inserted), so a backlog left by a quiet period drains
/// at this rate per commit instead of in one unbounded DELETE.
pub const DEDUP_PRUNE_BATCH_PER_COMMIT: i64 = 256;

/// Largest serialized result stored in the dedup ledger. A write batch
/// whose full result exceeds this (possible with large
/// `INSERT ... RETURNING` output) still commits its writes exactly
/// once, but the ledger keeps [`DEDUP_RESULT_OVERSIZE_MARKER`] instead
/// of the megabytes; replaying that seq then fails closed instead of
/// resurrecting (or re-executing) the result.
pub const DEDUP_RESULT_MAX_BYTES: usize = 1024 * 1024;

/// Sentinel stored in `result_json` when the real result exceeded
/// [`DEDUP_RESULT_MAX_BYTES`]. Deliberately not a valid `Vec<QueryResult>`
/// or `ImportOutcome`, so it must be checked before deserialization.
const DEDUP_RESULT_OVERSIZE_MARKER: &str = "{\"ofDedupResult\":\"oversize\"}";

fn dedup_now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

/// Delete dedup rows older than [`DEDUP_RETENTION_SECS`], oldest first,
/// at most [`DEDUP_PRUNE_BATCH_PER_COMMIT`] per call. Runs inside the
/// committing write transaction (under the internal authorizer bypass),
/// so the prune commits or rolls back with the batch it rides along
/// with and never needs a second durable publish. The
/// `committed_at` index keeps the subquery a bounded range scan.
fn prune_dedup(
    tx: &rusqlite::Transaction<'_>,
    internal: &security::InternalFlag,
) -> Result<(), EngineError> {
    let cutoff = dedup_now_secs().saturating_sub(DEDUP_RETENTION_SECS);
    internal.set(true);
    let r = tx.execute(
        "DELETE FROM _of_dedup WHERE (epoch, seq) IN \
         (SELECT epoch, seq FROM _of_dedup WHERE committed_at < ?1 \
          ORDER BY committed_at ASC LIMIT ?2)",
        (cutoff, DEDUP_PRUNE_BATCH_PER_COMMIT),
    );
    internal.set(false);
    r.map_err(EngineError::Sqlite)?;
    Ok(())
}

/// The same non-empty check as miniflare: `sql.replace(/^\s+--.*/gm, "").trim().len() > 0`
/// (database.worker.js:175-176). Note `\s+` can swallow newlines: "blank line + comment line"
/// is stripped as a whole; but `--` directly at line start (no leading whitespace on the line) is not stripped -- a string-initial
/// `"-- comment"` reaches SQLite unchanged and reports "did not contain a statement".
fn is_nonempty_sql(sql: &str) -> bool {
    !strip_comment_lines(sql).iter().all(|&b| is_sql_space(b))
}

fn is_sql_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

/// Hand-written equivalent of `/^\s+--.*/gm`: starting at a "line-start position" (pos0 or after a newline),
/// if consecutive whitespace is followed by `--`, strip from line start to line end (newline excluded).
fn strip_comment_lines(sql: &str) -> Vec<u8> {
    let b = sql.as_bytes();
    let n = b.len();
    let mut out = Vec::with_capacity(n);
    let mut i = 0;
    let mut at_line_start = true;
    while i < n {
        if at_line_start {
            let mut j = i;
            while j < n && is_sql_space(b[j]) {
                j += 1;
            }
            if j > i && j + 1 < n && b[j] == b'-' && b[j + 1] == b'-' {
                // Hit: discard [i, next newline)
                let mut k = j;
                while k < n && b[k] != b'\n' {
                    k += 1;
                }
                i = k;
                at_line_start = false;
                continue;
            }
        }
        out.push(b[i]);
        at_line_start = b[i] == b'\n';
        i += 1;
    }
    out
}

/// First keyword of an already isolated statement, skipping SQLite whitespace
/// and comments. Transaction control is deliberately rejected on the user path:
/// the engine owns the surrounding transaction and a user COMMIT/ROLLBACK would
/// otherwise end it early and defeat whole-batch atomicity.
pub(crate) fn first_sql_keyword(sql: &str) -> Option<&str> {
    let bytes = sql.as_bytes();
    let mut i = 0usize;
    loop {
        while i < bytes.len() && is_sql_space(bytes[i]) {
            i += 1;
        }
        if i + 1 < bytes.len() && bytes[i] == b'-' && bytes[i + 1] == b'-' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            if i + 1 >= bytes.len() {
                return None;
            }
            i += 2;
            continue;
        }
        break;
    }
    let start = i;
    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
        i += 1;
    }
    (i > start).then_some(&sql[start..i])
}

fn is_transaction_control_statement(sql: &str) -> bool {
    first_sql_keyword(sql).is_some_and(|keyword| {
        keyword.eq_ignore_ascii_case("begin")
            || keyword.eq_ignore_ascii_case("commit")
            || keyword.eq_ignore_ascii_case("end")
            || keyword.eq_ignore_ascii_case("rollback")
    })
}

/// Return the byte length of the first SQLite statement in `sql` and whether
/// SQLite recognized a statement there. rusqlite's public `prepare` deliberately
/// rejects trailing statements, so use SQLite's own parser to find the boundary;
/// the recognized statement itself is finalized without being stepped and the
/// caller re-prepares the bounded slice through rusqlite for execution.
fn sqlite_first_statement_span(conn: &Connection, sql: &str) -> Result<(usize, bool), EngineError> {
    if sql.is_empty() {
        return Ok((0, false));
    }
    let len = std::ffi::c_int::try_from(sql.len()).map_err(|_| {
        EngineError::Sqlite(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_TOOBIG),
            None,
        ))
    })?;
    // Safety: the handle is valid for the lifetime of `conn`, all use is
    // synchronous on the connection's owning thread, and the prepared
    // statement is finalized exactly once before this function returns.
    let db = unsafe { conn.handle() };
    let base = sql.as_bytes().as_ptr().cast::<std::ffi::c_char>();
    let mut raw_stmt = std::ptr::null_mut();
    let mut tail = std::ptr::null();
    // Safety: `base` points to `len` valid bytes of `sql`, the output pointers
    // are valid, and positive `len` bounds SQLite's read exactly as in
    // rusqlite's own prepare implementation.
    let rc = unsafe { rusqlite::ffi::sqlite3_prepare_v2(db, base, len, &mut raw_stmt, &mut tail) };
    let has_statement = !raw_stmt.is_null();
    if has_statement {
        // Safety: `raw_stmt` is a live statement returned by the successful or
        // failed prepare call above and is never used after this finalization.
        unsafe {
            rusqlite::ffi::sqlite3_finalize(raw_stmt);
        }
    }
    if rc != rusqlite::ffi::SQLITE_OK {
        // Re-prepare through rusqlite to preserve its detailed error shape
        // (authorizer, syntax, and schema errors all originate in the first
        // statement, so the multiple-statement guard is not the error here).
        if let Err(e) = conn.prepare(sql) {
            return Err(EngineError::Sqlite(e));
        }
        return Err(EngineError::Sqlite(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rc),
            None,
        )));
    }
    if tail.is_null() {
        return Ok((0, has_statement));
    }
    let offset = (tail as isize).saturating_sub(base as isize);
    let consumed = usize::try_from(offset.max(0)).unwrap_or(0).min(sql.len());
    if !sql.is_char_boundary(consumed) {
        return Err(EngineError::Message(
            "SQLite statement boundary is not valid UTF-8".into(),
        ));
    }
    Ok((consumed, has_statement))
}

struct EngineInner {
    conn: Connection,
    /// Authorizer bypass for engine-internal statements (set only by engine code)
    internal: security::InternalFlag,
    /// T36: page size (segment encoding / snapshot parsing).
    page_size: u32,
    /// T36: committed WAL frame index watermark (mxFrame). Read and written only
    /// under the single-writer lock; observed by PASSIVE checkpoint, zeroed after TRUNCATE.
    wal_frames: u64,
    /// RV-R31 #1: current WAL generation salt pair -- frame capture only accepts this generation.
    /// `None` = not seeded (the first capture after open/TRUNCATE seeds from the then-current
    /// header; when the watermark is 0 no generation-switch distinction is needed).
    wal_salt: Option<(u32, u32)>,
    /// RV-R31 #1: cumulative checksum after the watermark frame -- the
    /// verification seed for the next frame chain. Cleared to 0 with the generation after TRUNCATE.
    wal_cksum: (u32, u32),
    /// RV-R31 #1: WAL checksum byte order (last bit of the header magic).
    wal_be: bool,
    /// T36: lease + persistence slot (when a persistence backend exists).
    persist: Option<PersistSlot>,
    /// Time Travel index: commits not yet flushed to a timeline chunk. Best-effort history --
    /// a crash loses at most [`crate::timeline::FLUSH_COMMITS`] entries.
    timeline: Vec<crate::timeline::TimelineEntry>,
}

/// Hook installation needs exclusive connection access before BEGIN.
/// Clear it even when BEGIN or a later transaction step returns early.
struct DeadlineGuard<'a>(&'a mut EngineInner);

impl<'a> DeadlineGuard<'a> {
    fn new(inner: &'a mut EngineInner, deadline: Instant) -> Self {
        security::arm_deadline(&mut inner.conn, deadline);
        Self(inner)
    }
}

impl Drop for DeadlineGuard<'_> {
    fn drop(&mut self) {
        security::disarm_deadline(&mut self.0.conn);
    }
}

/// T36: persistence state held by the engine (maintained under the inner lock -- all persistence
/// operations and the local commit share the single-writer critical section, so ordering is naturally serial).
struct PersistSlot {
    handle: crate::persist::ManifestHandle,
    persister: std::sync::Arc<crate::persist::Persister>,
    /// T36b: dynamic checkpoint interval (commits) -- doubles on failure,
    /// capped at `every*64`; resets to `every` on success. Prevents the pathological loop of
    /// "snapshot over limit / store flapping -> whole db re-uploaded on every commit".
    ckpt_gap: u64,
    /// Best-effort timeline upload backoff. The lsn is the commit counter the
    /// writer already exposes, so the retry cadence is measured in acknowledged
    /// commits rather than wall time.
    timeline_flush: TimelineFlushState,
}

#[derive(Default)]
struct TimelineFlushState {
    next_retry_lsn: u64,
    failures: u32,
}

const TIMELINE_FLUSH_INITIAL_BACKOFF_COMMITS: u64 = 4;
const TIMELINE_FLUSH_MAX_BACKOFF_COMMITS: u64 = 256;
/// Flush attempts outside a client commit (checkpoint/release) still have to
/// finish promptly: they share the writer lock and must not turn a best-effort
/// history upload into an unbounded stall.
const TIMELINE_FLUSH_BEST_EFFORT_BUDGET: Duration = Duration::from_secs(2);
/// Cache eviction shares one short deadline across every victim. Flushing the
/// small in-memory timeline tail keeps an idle eviction transparent to Time
/// Travel without letting a store outage turn a cold open into an unbounded
/// serial drain of the cache.
const EVICTION_TIMELINE_FLUSH_BUDGET: Duration = Duration::from_millis(500);

pub struct RusqliteEngine {
    inner: Mutex<EngineInner>,
    commit_lsn: AtomicU64,
    served_by: String,
    #[allow(dead_code)]
    database_id: String,
    /// T35c: registry drop_db sets this inside the same critical section that removes the engine.
    /// Checked once at query_batch entry and once before commit -- new writes in the window between removal and directory rename/
    /// deletion can no longer "succeed and then get deleted".
    dropped: AtomicBool,
    /// T36: lease lost / persistence failed -> fenced; afterwards all reads and writes are rejected,
    /// and the registry rebuilds via the recovery path after removal.
    fenced: AtomicBool,
    /// T36b: the latest checkpoint was rejected for exceeding the snapshot limit (diagnostics/alerting surface).
    snapshot_over_cap: AtomicBool,
    /// T36: writer epoch (the epoch component of bookmarks; 1 without persistence,
    /// equivalent to the old behavior -- the old bookmark's epoch field came from the caller).
    lease_epoch: AtomicU64,
    /// T36: the last renewal failed but is still within the margin (read for diagnostics/metrics).
    degraded: AtomicBool,
    /// T36: db file path (to locate the WAL sidecar).
    db_file: PathBuf,
    /// Writer engines hold an flock for their lifetime; a read-only replica generation is
    /// immutable and has no lock.
    _lock_file: Option<std::fs::File>,
    /// Feature follow-up (D1 follower): read-only replica engine. Skips commit-lsn accounting
    /// and maps SQLITE_READONLY to [`EngineError::ReadOnly`].
    read_only: bool,
}

impl RusqliteEngine {
    /// Open (creating if necessary) the database file; the Registry guarantees a single open within the process,
    /// and flock(LOCK_EX|LOCK_NB) covers duplicate opens across processes (fail closed).
    pub fn open(db_root: &Path, database_id: &str) -> Result<Self, EngineError> {
        // T35c tombstone: check the `.dropped` marker first, then derive --
        // derive_db_file creates directories; the reverse order would "resurrect" a deleted id.
        if paths::marker_exists(db_root, database_id)? {
            return Err(EngineError::Dropped);
        }
        let db_file = paths::derive_db_file(db_root, database_id)?;
        Self::open_file_opts(&db_file, database_id, false)
    }

    /// T36: when `wal_capture=true` (persistence enabled), disable auto-checkpoint
    /// and TRUNCATE-checkpoint at open: from then on the WAL file only shrinks on our explicit
    /// checkpoint, which makes byte-watermark capture valid (`persist_commit`).
    pub fn open_opts(
        db_root: &Path,
        database_id: &str,
        wal_capture: bool,
    ) -> Result<Self, EngineError> {
        if paths::marker_exists(db_root, database_id)? {
            return Err(EngineError::Dropped);
        }
        let db_file = paths::derive_db_file(db_root, database_id)?;
        Self::open_file_opts(&db_file, database_id, wal_capture)
    }

    /// Tests/embedded use: specify the file path directly (still goes through flock + safe initialization).
    pub fn open_file(db_file: &Path, database_id: &str) -> Result<Self, EngineError> {
        Self::open_file_opts(db_file, database_id, false)
    }

    pub fn open_file_opts(
        db_file: &Path,
        database_id: &str,
        wal_capture: bool,
    ) -> Result<Self, EngineError> {
        if let Some(parent) = db_file.parent() {
            std::fs::create_dir_all(parent)?;
        }
        // File lock: sidecar {db}.lock (the db itself is not locked -- on macOS flock goes through fcntl
        // and would conflict with SQLite's own POSIX locks, producing SQLITE_BUSY).
        let lock_path = db_file.with_extension("lock");
        let lock_file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .open(&lock_path)?;
        // SAFETY: flock(2) only requires an fd open on the lock file; the fd is a live owned or borrowed File.
        if unsafe { libc::flock(lock_file_fd(&lock_file), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(EngineError::AlreadyOpen);
        }

        let mut conn = Connection::open_with_flags(
            db_file,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_FULL_MUTEX,
        )?;
        let internal = security::configure(&mut conn)?;
        internal.set(true);
        // T36: wal_capture disables auto-checkpoint -- the WAL may only shrink on our explicit
        // checkpoint, making the file byte watermark a monotonic sequence (capture correctness).
        // RV-R31 #2: a persistent db must fsync the WAL before commit returns --
        // the `.of-lsn` marker promises "the local file has reached manifest.lsn";
        // under synchronous=NORMAL commit returns once data is in OS buffers; after power loss the
        // WAL tail is lost while the marker remains -> at claim time the missing data is trusted (fail
        // closed: switched to FULL; the cost is one fsync per commit, far below the object-store RTT of
        // synchronously uploading a segment). Dbs without persistence make no such promise and are untouched.
        // Bound database growth. Temporary B-trees (sorters,
        // materialized CTEs, temp tables) spill to temp files instead
        // of growing the process heap without limit; see
        // `sqlite_memory_pragmas_sql`.
        let max_pages: u32 = std::env::var("OF_SQL_MAX_PAGE_COUNT")
            .ok()
            .and_then(|v| v.parse::<u32>().ok())
            .filter(|&n| n >= 16)
            .unwrap_or(D1_DEFAULT_MAX_PAGE_COUNT);
        let memory_pragmas = sqlite_memory_pragmas_sql();
        let init_sql = if wal_capture {
            format!(
                "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; PRAGMA synchronous=FULL; {memory_pragmas} PRAGMA max_page_count={max_pages};"
            )
        } else {
            format!(
                "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; {memory_pragmas} PRAGMA max_page_count={max_pages};"
            )
        };
        let init = conn
            .execute_batch(&init_sql)
            .and_then(|_| conn.execute_batch(DEDUP_DDL));
        let page_size = conn
            .query_row("PRAGMA page_size", [], |r| r.get::<_, u32>(0))
            .unwrap_or(4096);
        // T36: in capture mode TRUNCATE at open -- committed frames are merged into the db
        // file, dead frames left by a crash are cleared too, the wal file is zeroed, and the watermark starts from 0.
        // busy -> fail closed (a single connection should not be busy during open).
        let wal_frames = if wal_capture {
            match conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                r.get::<_, i64>(0)
            }) {
                Ok(0) => 0,
                Ok(_) => {
                    internal.set(false);
                    return Err(EngineError::Message("wal checkpoint busy at open".into()));
                }
                Err(e) => {
                    internal.set(false);
                    return Err(EngineError::Sqlite(e));
                }
            }
        } else {
            0
        };
        internal.set(false);
        init?;
        Ok(Self {
            inner: Mutex::new(EngineInner {
                conn,
                internal,
                page_size,
                wal_frames,
                wal_salt: None,
                wal_cksum: (0, 0),
                wal_be: false,
                persist: None,
                timeline: Vec::new(),
            }),
            commit_lsn: AtomicU64::new(0),
            served_by: "of-sql".into(),
            database_id: database_id.into(),
            dropped: AtomicBool::new(false),
            fenced: AtomicBool::new(false),
            snapshot_over_cap: AtomicBool::new(false),
            lease_epoch: AtomicU64::new(1),
            degraded: AtomicBool::new(false),
            db_file: db_file.to_path_buf(),
            _lock_file: Some(lock_file),
            read_only: false,
        })
    }

    /// Open a published follower generation as a read-only engine.
    ///
    /// The file is immutable by construction (the follower renames a completed generation into
    /// place and never writes it again), so `immutable=1` is safe and avoids requiring a writable
    /// `-shm`. No lock file is created: readers do not exclude the follower.
    ///
    /// `epoch`/`lsn` are the follower watermark that produced this generation; they seed the
    /// engine position for diagnostics and bookmark minting.
    pub fn open_immutable(
        db_file: &Path,
        database_id: &str,
        epoch: u64,
        lsn: u64,
    ) -> Result<Self, EngineError> {
        let path = std::fs::canonicalize(db_file)?;
        let uri = format!(
            "file:{}?immutable=1",
            crate::follower::sqlite_uri_path(&path)
        );
        let mut conn = Connection::open_with_flags(
            uri,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_URI
                | OpenFlags::SQLITE_OPEN_FULL_MUTEX,
        )?;
        let internal = security::configure(&mut conn)?;
        // Same heap bounds as the writable open path: a read-only
        // replica still runs tenant SQL (sorters, materialized CTEs)
        // whose temp B-trees must spill to file, not the heap.
        internal.set(true);
        let init = conn.execute_batch(&sqlite_memory_pragmas_sql());
        internal.set(false);
        init?;
        let page_size = conn
            .query_row("PRAGMA page_size", [], |r| r.get::<_, u32>(0))
            .unwrap_or(4096);
        Ok(Self {
            inner: Mutex::new(EngineInner {
                conn,
                internal,
                page_size,
                wal_frames: 0,
                wal_salt: None,
                wal_cksum: (0, 0),
                wal_be: false,
                persist: None,
                timeline: Vec::new(),
            }),
            commit_lsn: AtomicU64::new(lsn),
            served_by: "of-sql-replica".into(),
            database_id: database_id.into(),
            dropped: AtomicBool::new(false),
            fenced: AtomicBool::new(false),
            snapshot_over_cap: AtomicBool::new(false),
            lease_epoch: AtomicU64::new(epoch),
            degraded: AtomicBool::new(false),
            db_file: path,
            _lock_file: None,
            read_only: true,
        })
    }

    /// Whether this engine is a read-only follower generation.
    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// T36: the registry installs persistence state after a successful claim; commit_lsn and
    /// the writer epoch are aligned with the manifest (never rolled back across takeovers).
    pub fn install_persistence(
        &self,
        handle: crate::persist::ManifestHandle,
        persister: std::sync::Arc<crate::persist::Persister>,
    ) {
        self.commit_lsn.store(handle.lsn, Ordering::SeqCst);
        self.lease_epoch.store(handle.epoch, Ordering::SeqCst);
        let mut inner = self.inner.lock().unwrap();
        inner.persist = Some(PersistSlot {
            ckpt_gap: persister.config().checkpoint_every_commits,
            handle,
            persister,
            timeline_flush: TimelineFlushState::default(),
        });
    }

    /// T36: whether this engine is already fenced (lease lost or persistence failed).
    pub fn is_fenced(&self) -> bool {
        self.fenced.load(Ordering::SeqCst)
    }
    /// T36: mark fenced (all later reads and writes are rejected). The swap ensures the same engine
    /// fencing multiple times counts only +1 (paired with the -1 in Drop, so the gauge does not leak).
    fn fence(&self, epoch: u64) -> EngineError {
        if !self.fenced.swap(true, Ordering::SeqCst) {
            crate::metrics::set_fenced_dbs_delta(1);
        }
        EngineError::Fenced(epoch)
    }
    /// T36b: graceful shutdown -- CAS `expires_at=now` under the inner lock (epoch/
    /// holder/lsn unchanged), then force fence: this engine must not write again
    /// (even if release did not complete due to a store error -- fencing is the baseline).
    /// Called by `EngineRegistry::release_leases`.
    pub fn release_lease(&self) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let epoch = self.lease_epoch();
        // Best effort: persist the timeline tail before the next writer takes
        // over. This final flush ignores the commit-path retry backoff: after
        // release there is no later commit that can retry the buffered entries.
        self.flush_timeline_final(&mut inner);
        if let Some(slot) = inner.persist.as_mut() {
            let p = slot.persister.clone();
            let now = p.clock().now_ms();
            match p.release(&self.database_id, &mut slot.handle, now) {
                Ok(()) => {
                    tracing::info!(db = %self.database_id, epoch, "lease released");
                }
                Err(e) => {
                    tracing::warn!(db = %self.database_id, epoch, error = %e,
                        "lease release failed (next holder waits out the lease)");
                }
            }
        }
        let _ = self.fence(epoch);
    }

    /// T36: degraded (renewal failed but lease valid) observation hook.
    pub fn is_degraded(&self) -> bool {
        self.degraded.load(Ordering::SeqCst)
    }

    /// T36: lease gate (section 4.3) -- usable only if `expiry-margin > now`;
    /// renew when due; renewal failure but not yet expired -> degraded (reads allowed, writes proceed,
    /// publish has its own CAS backstop); already unusable -> renew once, fenced on failure.
    /// Precondition: holds the inner lock.
    /// RV-R71: take the single-writer lock but give up at `deadline`
    /// (poll `try_lock`; std `Mutex` has no timed lock). A hung
    /// persistence call holding the lock can therefore pin at most the
    /// owner, never every queued request's blocking thread.
    fn lock_inner(
        &self,
        deadline: Instant,
    ) -> Result<std::sync::MutexGuard<'_, EngineInner>, EngineError> {
        let mut pause = std::time::Duration::from_micros(200);
        loop {
            match self.inner.try_lock() {
                Ok(g) => return Ok(g),
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    return Err(EngineError::Message("engine lock poisoned".into()))
                }
                Err(std::sync::TryLockError::WouldBlock) => {
                    let now = Instant::now();
                    if now >= deadline {
                        crate::metrics::persistence_failure("lock_wait_timeout");
                        return Err(EngineError::DeadlineExceeded);
                    }
                    std::thread::sleep(pause.min(deadline - now));
                    pause = (pause * 2).min(std::time::Duration::from_millis(5));
                }
            }
        }
    }

    fn ensure_lease(&self, inner: &mut EngineInner, deadline: Instant) -> Result<(), EngineError> {
        let Some(slot) = inner.persist.as_mut() else {
            return Ok(());
        };
        let p = slot.persister.clone();
        let cfg = p.config().clone();
        let now = p.clock().now_ms();
        let epoch = slot.handle.epoch;
        if slot.handle.usable(now, cfg.clock_skew_margin_ms) {
            if slot
                .handle
                .due_renew(now, cfg.clock_skew_margin_ms, cfg.lease_ms)
            {
                match p.renew_until(&self.database_id, &mut slot.handle, Some(deadline)) {
                    Ok(()) => {
                        self.degraded.store(false, Ordering::SeqCst);
                    }
                    Err(crate::persist::PersistError::Fenced) => {
                        return Err(self.fence(epoch));
                    }
                    Err(e) => {
                        // Renewal failed but lease valid -> degraded.
                        slot.handle.degraded = true;
                        self.degraded.store(true, Ordering::SeqCst);
                        crate::metrics::lease_renew_failure("store");
                        tracing::warn!(db = %self.database_id, error = %e, "lease renew failed (degraded)");
                    }
                }
            }
            return Ok(());
        }
        // Lease unusable -> renewal is the only self-rescue; any failure fences.
        match p.renew_until(&self.database_id, &mut slot.handle, Some(deadline)) {
            Ok(()) => {
                self.degraded.store(false, Ordering::SeqCst);
                Ok(())
            }
            Err(e) => {
                crate::metrics::lease_renew_failure("expired");
                tracing::warn!(db = %self.database_id, error = %e, "lease renew failed (fencing)");
                Err(self.fence(epoch))
            }
        }
    }

    /// T36 section 4.2 option 1: the WAL frames produced by this commit -> of-seg v1 -> synchronous
    /// upload -> CAS manifest lsn -> return the new lsn. Read-only transactions return None.
    /// Precondition: tx is committed and the inner lock is held (single-writer critical section).
    ///
    /// RV-R31 #1: the capture upper bound = the last **commit frame** in the verified chain
    /// (`commit_db_size!=0`), not the physical end of file. Rolled-back spill dead frames
    /// remain after mxFrame, and their checksum is still a legitimate continuation of this chain -- chain verification
    /// cannot exclude them, only the commit boundary can; conversely a new commit may also fall entirely within the old
    /// file length (zero physical growth; the old `len==0` read-only check -> dropped confirmed
    /// writes). "Are there new frames" is judged by the verified frame count, not the file length.
    ///
    /// Generation anchoring: when `wal_frames>0` the header salt must equal the seeded
    /// generation, otherwise the WAL was rebuilt outside the lock -> fail closed; watermark 0 seeds from the current
    /// header (the correct starting point for the first write after open/TRUNCATE). If not even one frame
    /// can be verified at the watermark while the file does have tail bytes = bookkeeping diverged from reality ->
    /// fail closed.
    ///
    /// Do not read mxFrame via `PRAGMA wal_checkpoint` -- after a PASSIVE checkpoint
    /// completes SQLite resets the WAL (mxFrame goes to 0), invalidating the watermark's self-proof.
    fn persist_commit(
        &self,
        inner: &mut EngineInner,
        deadline: Instant,
    ) -> Result<Option<u64>, EngineError> {
        let slot_epoch = inner.persist.as_ref().map(|s| s.handle.epoch).unwrap_or(0);
        let prev_lsn = inner.persist.as_ref().map(|s| s.handle.lsn).unwrap_or(0);
        let ps = inner.page_size;
        let wal_path = format!("{}-wal", self.db_file.display());
        let wal_len = match std::fs::metadata(&wal_path) {
            Ok(m) => m.len(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
            Err(e) => return Err(EngineError::Message(format!("wal stat: {e}"))),
        };
        if wal_len < crate::wal::WAL_HDR as u64 {
            if wal_len == 0 && inner.wal_frames == 0 {
                // After TRUNCATE the wal has not been rebuilt yet (read-only batch) -- no new frames.
                return Ok(None);
            }
            // Watermark non-zero but the file is gone/torn -> outside interference, fail closed.
            return Err(EngineError::Message("wal header torn".into()));
        }
        let f = std::fs::File::open(&wal_path)
            .map_err(|e| EngineError::Message(format!("wal open: {e}")))?;
        use std::os::unix::fs::FileExt;
        let mut hbuf = [0u8; crate::wal::WAL_HDR];
        f.read_exact_at(&mut hbuf, 0)
            .map_err(|e| EngineError::Message(format!("wal header read: {e}")))?;
        let Some(hdr) = crate::wal::wal_header(&hbuf) else {
            return Err(EngineError::Message("wal header invalid".into()));
        };
        if hdr.page_size() != ps {
            return Err(EngineError::Message(format!(
                "wal page_size drift: {} != {ps}",
                hdr.page_size()
            )));
        }
        let (salt, cksum_seed, be) = if inner.wal_frames == 0 {
            (
                (hdr.salt1, hdr.salt2),
                (
                    u32::from_be_bytes(hbuf[24..28].try_into().unwrap()),
                    u32::from_be_bytes(hbuf[28..32].try_into().unwrap()),
                ),
                hdr.cksum_be(),
            )
        } else {
            let Some(s0) = inner.wal_salt else {
                return Err(EngineError::Message("wal salt not seeded".into()));
            };
            if s0 != (hdr.salt1, hdr.salt2) {
                return Err(EngineError::Message(
                    "wal generation changed under live watermark".into(),
                ));
            }
            (s0, inner.wal_cksum, inner.wal_be)
        };
        let fsz = (crate::wal::WAL_FRAME_HDR + ps as usize) as u64;
        let fsz_usize = crate::wal::WAL_FRAME_HDR + ps as usize;
        let start = crate::wal::WAL_HDR as u64 + inner.wal_frames * fsz;
        if wal_len < start {
            return Err(EngineError::Message("wal watermark regressed".into()));
        }
        if wal_len == start {
            return Ok(None); // physical tail exactly at the watermark -> no new bytes
        }

        // First pass: verify the chain and find the last commit frame using one
        // reusable frame buffer. This pass deliberately does not retain frame
        // data: a single transaction can write a multi-GiB WAL tail, and sizing
        // one Vec from the physical tail multiplied that tail several-fold in
        // heap (raw tail + copied frames + every encoded segment) before the
        // first byte was published.
        let tail_frames = (wal_len - start) / fsz;
        let mut frame = vec![0u8; fsz_usize];
        let mut ck = cksum_seed;
        let mut verified = 0u64;
        let mut last_commit = None;
        let mut last_commit_ck = cksum_seed;
        for index in 0..tail_frames {
            let off = start + index * fsz;
            f.read_exact_at(&mut frame, off)
                .map_err(|e| EngineError::Message(format!("wal frame read: {e}")))?;
            let salt1 = u32::from_be_bytes(frame[8..12].try_into().unwrap());
            let salt2 = u32::from_be_bytes(frame[12..16].try_into().unwrap());
            if (salt1, salt2) != salt {
                break;
            }
            ck = crate::wal::wal_cksum(be, ck, &frame[..8]);
            ck = crate::wal::wal_cksum(be, ck, &frame[crate::wal::WAL_FRAME_HDR..]);
            let stored_ck = (
                u32::from_be_bytes(frame[16..20].try_into().unwrap()),
                u32::from_be_bytes(frame[20..24].try_into().unwrap()),
            );
            if ck != stored_ck {
                break;
            }
            verified += 1;
            if u32::from_be_bytes(frame[4..8].try_into().unwrap()) != 0 {
                last_commit = Some(verified - 1);
                last_commit_ck = ck;
            }
        }
        if verified == 0 {
            return Err(EngineError::Message(
                "wal unreadable at capture watermark".into(),
            ));
        }
        let Some(last_commit) = last_commit else {
            // Only non-commit frames on the chain = a pure dead-frame tail -- no new commit.
            return Ok(None);
        };
        let take = last_commit + 1;
        let frames_before = inner.wal_frames;
        let max_segment_bytes = inner
            .persist
            .as_ref()
            .map(|s| s.persister.max_segment_bytes())
            .unwrap_or(crate::seg::SEG_MAX_BYTES);
        let frames_per_chunk = crate::seg::frames_per_segment(ps, max_segment_bytes) as u64;
        let mut publish_ck = cksum_seed;
        let mut frame_index = 0u64;
        let mut new_lsn = prev_lsn;
        let publish_result = (|| -> Result<(), crate::persist::PersistError> {
            let slot = inner.persist.as_mut().expect("persist slot");
            let p = slot.persister.clone();
            while frame_index < take {
                let chunk_frames = (take - frame_index).min(frames_per_chunk);
                let chunk_len = chunk_frames as usize;
                new_lsn += 1;
                let byte_len = chunk_len * fsz_usize;
                let mut chunk = vec![0u8; byte_len];
                let chunk_off = start + frame_index * fsz;
                f.read_exact_at(&mut chunk, chunk_off).map_err(|e| {
                    crate::persist::PersistError::LocalIo(format!(
                        "wal chunk read during publish: {e}"
                    ))
                })?;
                let mut frames = Vec::with_capacity(chunk_len);
                for i in 0..chunk_len {
                    let fbuf = &chunk[i * fsz_usize..(i + 1) * fsz_usize];
                    let salt1 = u32::from_be_bytes(fbuf[8..12].try_into().unwrap());
                    let salt2 = u32::from_be_bytes(fbuf[12..16].try_into().unwrap());
                    if (salt1, salt2) != salt {
                        return Err(crate::persist::PersistError::Corrupt(
                            "wal generation changed during bounded publish".into(),
                        ));
                    }
                    publish_ck = crate::wal::wal_cksum(be, publish_ck, &fbuf[..8]);
                    publish_ck =
                        crate::wal::wal_cksum(be, publish_ck, &fbuf[crate::wal::WAL_FRAME_HDR..]);
                    let stored_ck = (
                        u32::from_be_bytes(fbuf[16..20].try_into().unwrap()),
                        u32::from_be_bytes(fbuf[20..24].try_into().unwrap()),
                    );
                    if publish_ck != stored_ck {
                        return Err(crate::persist::PersistError::Corrupt(
                            "wal checksum changed during bounded publish".into(),
                        ));
                    }
                    frames.push(crate::seg::SegFrame {
                        page_no: u32::from_be_bytes(fbuf[0..4].try_into().unwrap()),
                        commit_db_size: u32::from_be_bytes(fbuf[4..8].try_into().unwrap()),
                        data: fbuf
                            [crate::wal::WAL_FRAME_HDR..crate::wal::WAL_FRAME_HDR + ps as usize]
                            .to_vec(),
                    });
                }
                // The copied page images now own the bytes the segment needs;
                // release the raw WAL chunk before encode() builds the object
                // body so the peak stays bounded rather than holding both copies.
                drop(chunk);
                let segment = crate::seg::Segment {
                    database_id: self.database_id.clone(),
                    epoch: slot_epoch,
                    lsn: new_lsn,
                    prev_lsn: new_lsn - 1,
                    page_size: ps,
                    wal_begin: frames_before + frame_index,
                    frames,
                };
                let encoded = crate::seg::encode(&segment);
                p.put_segment_until(
                    &self.database_id,
                    new_lsn,
                    &encoded,
                    &slot.handle,
                    Some(deadline),
                )?;
                frame_index += chunk_frames;
            }
            // The sidecar records the WAL physical frame count (including the dead-frame tail) -- the baseline for
            // the local-file integrity check at claim time (truncation / junk bytes both deviate from it).
            let file_frames = (wal_len - crate::wal::WAL_HDR as u64) / fsz;
            p.finish_publish_until(
                &self.database_id,
                prev_lsn + 1,
                new_lsn,
                file_frames,
                &mut slot.handle,
                Some(deadline),
            )
        })();
        match publish_result {
            Ok(()) => {
                inner.wal_frames += take;
                inner.wal_salt = Some(salt);
                inner.wal_cksum = last_commit_ck;
                inner.wal_be = be;
                self.commit_lsn.store(new_lsn, Ordering::SeqCst);
                let slot = inner.persist.as_ref().expect("persist slot");
                self.degraded.store(slot.handle.degraded, Ordering::SeqCst);
                inner.timeline.push(crate::timeline::TimelineEntry {
                    lsn: new_lsn,
                    epoch: slot_epoch,
                    committed_at_ms: slot.persister.clock().now_ms(),
                });
            }
            Err(e) => {
                crate::metrics::persistence_failure("publish");
                tracing::warn!(db = %self.database_id, error = %e, "publish failed; fencing writer");
                // RV-R71: always fence (fail closed — the in-flight put /
                // CAS may or may not land); but a deadline cut is reported
                // as an UNKNOWN outcome, not a plain fence.
                let fenced = self.fence(slot_epoch);
                if crate::persist::is_deadline(&e) {
                    crate::metrics::persistence_failure("publish_deadline");
                    return Err(EngineError::ResultUnknown);
                }
                return Err(fenced);
            }
        }
        if inner.timeline.len() >= crate::timeline::FLUSH_COMMITS {
            self.flush_timeline(inner, Some(deadline));
        }
        // Periodic checkpoint: TRUNCATE wal + upload snapshot. Superseded segments and
        // snapshots are not touched here; a successful checkpoint queues the database for
        // the background orphan-GC sweep, which runs off the writer lock.
        // T36b: trigger on the dynamic `ckpt_gap` (exponential backoff on failure) rather than the fixed
        // `every` -- over-limit/flapping dbs do not retry a whole-db upload on every commit.
        let p = inner
            .persist
            .as_ref()
            .map(|s| s.persister.clone())
            .expect("persist slot");
        let every = p.config().checkpoint_every_commits;
        let gap_due = every > 0
            && inner
                .persist
                .as_ref()
                .map(|s| s.handle.commits_since_ckpt >= s.ckpt_gap)
                .unwrap_or(false);
        if gap_due {
            if let Err(e) = self.checkpoint_now(inner) {
                // Checkpoint failure is not fatal (the segment chain is still complete); lease loss -> fenced.
                let (reason, is_cap) = match &e {
                    EngineError::Message(m) if m.starts_with("checkpoint: snapshot over cap") => {
                        ("snapshot_over_cap", true)
                    }
                    _ => ("checkpoint", false),
                };
                crate::metrics::persistence_failure(reason);
                tracing::warn!(db = %self.database_id, error = %e, "checkpoint failed");
                if is_cap {
                    self.snapshot_over_cap.store(true, Ordering::SeqCst);
                }
                if matches!(e, EngineError::Fenced(_)) {
                    return Err(e);
                }
                // Backoff: gap doubles, capped at every*64 -- this failure already consumed this
                // commits_since_ckpt trigger bit; the next trigger comes after +gap commits.
                if let Some(slot) = inner.persist.as_mut() {
                    slot.handle.commits_since_ckpt = 0;
                    slot.ckpt_gap =
                        (slot.ckpt_gap.saturating_mul(2)).min(every.saturating_mul(64).max(every));
                }
            } else if let Some(slot) = inner.persist.as_mut() {
                slot.ckpt_gap = every;
                self.snapshot_over_cap.store(false, Ordering::SeqCst);
            }
        }
        Ok(Some(new_lsn))
    }

    /// T36: TRUNCATE checkpoint + snapshot upload (under the inner lock).
    fn checkpoint_now(&self, inner: &mut EngineInner) -> Result<(), EngineError> {
        let Some(slot) = inner.persist.as_mut() else {
            return Ok(());
        };
        let p = slot.persister.clone();
        let epoch = slot.handle.epoch;
        inner.internal.clone().set(true);
        let ck = inner
            .conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                r.get::<_, i64>(0)
            });
        inner.internal.clone().set(false);
        match ck {
            Ok(0) => {
                // TRUNCATE resets mxFrame and switches the WAL generation (salt1++) --
                // the watermark is zeroed and the generation anchor is cleared to 0 as well; the next capture
                // reseeds from the new header.
                inner.wal_frames = 0;
                inner.wal_salt = None;
                inner.wal_cksum = (0, 0);
            }
            Ok(_) => {
                // busy: there are un-checkpointed frames -- skip this time (retry next time).
                return Ok(());
            }
            Err(e) => return Err(EngineError::Sqlite(e)),
        }
        match p.checkpoint(
            &self.database_id,
            &mut inner.persist.as_mut().unwrap().handle,
            &self.db_file,
        ) {
            Ok(()) => {
                self.flush_timeline(inner, None);
                // Issue #394: the manifest now covers the segments/snapshots the
                // previous checkpoint published. Queue the bounded sweep for the
                // background task; this only records the id, so the writer lock
                // is not held across listing/deleting store calls.
                if let Some(slot) = inner.persist.as_ref() {
                    slot.persister.schedule_orphan_gc(&self.database_id);
                }
                Ok(())
            }
            Err(crate::persist::PersistError::Fenced) => Err(self.fence(epoch)),
            Err(e) => Err(EngineError::Message(format!("checkpoint: {e}"))),
        }
    }

    /// Persist the buffered Time Travel timeline (best effort: history must never fail a commit).
    ///
    /// The upload inherits the committing write's deadline when one exists and
    /// uses a short internal budget otherwise. Consecutive failures back off in
    /// units of committed lsn, so a permanently rejected timeline chunk cannot
    /// add a store round trip to every later commit acknowledgement.
    fn flush_timeline(&self, inner: &mut EngineInner, deadline: Option<Instant>) {
        self.flush_timeline_impl(inner, deadline, false);
    }

    /// Final flush before lease release. Commit-path backoff must not suppress
    /// this attempt: once the lease is gone there is no later commit on this
    /// engine that can carry the buffered timeline tail.
    fn flush_timeline_final(&self, inner: &mut EngineInner) {
        self.flush_timeline_impl(inner, None, true);
    }

    fn flush_timeline_impl(&self, inner: &mut EngineInner, deadline: Option<Instant>, force: bool) {
        if inner.timeline.is_empty() {
            return;
        }
        let Some(slot) = inner.persist.as_mut() else {
            inner.timeline.clear();
            return;
        };
        let commit_lsn = slot.handle.lsn;
        if !force && slot.timeline_flush.next_retry_lsn > commit_lsn {
            return;
        }
        let now = Instant::now();
        let dl = deadline.unwrap_or(now + TIMELINE_FLUSH_BEST_EFFORT_BUDGET);
        if dl <= now {
            return;
        }
        let p = slot.persister.clone();
        match p.upload_timeline_until(&self.database_id, &inner.timeline, Some(dl)) {
            Ok(()) => {
                inner.timeline.clear();
                if let Some(slot) = inner.persist.as_mut() {
                    slot.timeline_flush = TimelineFlushState::default();
                }
            }
            Err(e) => {
                let failures = slot.timeline_flush.failures.saturating_add(1);
                slot.timeline_flush.failures = failures;
                let shift = failures.saturating_sub(1).min(16);
                let backoff = TIMELINE_FLUSH_INITIAL_BACKOFF_COMMITS
                    .saturating_mul(1u64 << shift)
                    .min(TIMELINE_FLUSH_MAX_BACKOFF_COMMITS);
                slot.timeline_flush.next_retry_lsn = commit_lsn.saturating_add(backoff);
                tracing::warn!(db = %self.database_id, error = %e, backoff_commits = backoff,
                    "timeline flush failed; keeping entries for a later attempt");
                if inner.timeline.len() > crate::timeline::MAX_BUFFERED_ENTRIES {
                    let drop = inner.timeline.len() - crate::timeline::MAX_BUFFERED_ENTRIES;
                    inner.timeline.drain(..drop);
                }
            }
        }
    }

    /// Read-only size/shape snapshot for the control-plane stats report.
    /// Uses the engine-internal authorizer bypass (pragma_* functions are
    /// rejected for tenant SQL) and never changes data.
    pub fn stats_sync(&self) -> Result<DbStats, EngineError> {
        self.stats_sync_until(None)
    }

    /// `stats_sync` bounded by a lock-acquisition deadline (issue #999): an
    /// already-expired deadline fails with `DeadlineExceeded` before any
    /// work, and a contended engine mutex is polled with `try_lock` until
    /// the deadline instead of blocking unboundedly behind a long tenant
    /// batch. `None` is the legacy unbounded wait.
    pub fn stats_sync_until(
        &self,
        deadline: Option<std::time::Instant>,
    ) -> Result<DbStats, EngineError> {
        if self.dropped.load(Ordering::SeqCst) {
            return Err(EngineError::Dropped);
        }
        if self.fenced.load(Ordering::SeqCst) {
            return Err(EngineError::Fenced(self.lease_epoch()));
        }
        let inner = match deadline {
            None => self.inner.lock().unwrap_or_else(|e| e.into_inner()),
            Some(deadline) => {
                if std::time::Instant::now() >= deadline {
                    return Err(EngineError::DeadlineExceeded);
                }
                loop {
                    match self.inner.try_lock() {
                        Ok(guard) => break guard,
                        Err(std::sync::TryLockError::Poisoned(e)) => break e.into_inner(),
                        Err(std::sync::TryLockError::WouldBlock) => {
                            if std::time::Instant::now() >= deadline {
                                return Err(EngineError::DeadlineExceeded);
                            }
                            std::thread::sleep(std::time::Duration::from_millis(1));
                        }
                    }
                }
            }
        };
        inner.internal.set(true);
        let out = (|| -> rusqlite::Result<DbStats> {
            let page_count: i64 =
                inner
                    .conn
                    .query_row("SELECT page_count FROM pragma_page_count()", [], |r| {
                        r.get(0)
                    })?;
            let page_size: i64 =
                inner
                    .conn
                    .query_row("SELECT page_size FROM pragma_page_size()", [], |r| r.get(0))?;
            let user_version: i64 = inner.conn.query_row(
                "SELECT user_version FROM pragma_user_version()",
                [],
                |r| r.get(0),
            )?;
            let tables: Vec<String> = {
                let mut stmt = inner.conn.prepare(
                    "select name from sqlite_master
                      where type='table'
                        and name not like 'sqlite_%'
                        and name not like '\\_of\\_%' escape '\\'
                      order by name",
                )?;
                let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
                rows.filter_map(|r| r.ok()).collect()
            };
            let index_count: i64 = inner.conn.query_row(
                "select count(*) from sqlite_master
                  where type='index' and name not like 'sqlite_%'
                         and name not like '\\_of\\_%' escape '\\'",
                [],
                |r| r.get(0),
            )?;
            Ok(DbStats {
                database_bytes: page_count.saturating_mul(page_size),
                page_count,
                page_size,
                table_count: tables.len() as i64,
                tables,
                index_count,
                user_version,
            })
        })();
        inner.internal.set(false);
        out.map_err(EngineError::Sqlite)
    }

    /// size_after: pragma_*() functions are rejected by the authorizer; go through the internal bypass.
    fn size_after(conn: &Connection, internal: &security::InternalFlag) -> i64 {
        internal.set(true);
        let r = conn
            .query_row(
                "SELECT page_count * page_size FROM pragma_page_count(), pragma_page_size()",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        internal.set(false);
        r
    }

    /// Execute the whole batch in a single transaction; any failure rolls back the whole batch and only the first error is returned (section 3).
    /// `format` affects only the shape of results, not execution semantics.
    pub fn query_batch_sync(
        &self,
        batch: &[SqlStmt],
        ctx: &TxnCtx,
        format: ResultsFormat,
    ) -> Result<Vec<QueryResult>, EngineError> {
        // T35c: drop has already removed this engine -> reject directly (prevents "write succeeded but directory already deleted").
        if self.dropped.load(Ordering::SeqCst) {
            return Err(EngineError::Dropped);
        }
        // T36: a fenced engine rejects all reads and writes (recovery is rebuilt by the registry).
        if self.fenced.load(Ordering::SeqCst) {
            return Err(EngineError::Fenced(self.lease_epoch.load(Ordering::SeqCst)));
        }
        let mut inner = self.lock_inner(ctx.deadline)?;
        // T36: lease gate (section 4.3) -- reads and writes use the same decision.
        self.ensure_lease(&mut inner, ctx.deadline)?;
        let internal = inner.internal.clone();
        // T36: take the intent lsn before the tx is created (while tx holds a mutable borrow of inner.conn,
        // inner cannot be accessed again).
        let persist_intent = inner
            .persist
            .as_ref()
            .map(|s| (s.persister.clone(), s.handle.lsn + 1));

        // Same filter semantics as miniflare
        let stmts: Vec<&SqlStmt> = batch.iter().filter(|q| is_nonempty_sql(&q.sql)).collect();
        if stmts.is_empty() {
            return Err(EngineError::Message("No SQL statements detected.".into()));
        }

        // Dedup hit -> no replay (the ledger commits in the same transaction inside the db, see section 3 R4;
        // _of_dedup is unreadable by users, the engine goes through the internal bypass)
        // S4: the dedup epoch must equal the current writer epoch -- replaying a seq
        // across epochs could commit an old position's result as a new position's, fail closed.
        if let Some((depoch, _)) = ctx.dedup {
            if depoch != ctx.epoch {
                return Err(EngineError::Message(format!(
                    "dedup epoch {depoch} != writer epoch {}",
                    ctx.epoch
                )));
            }
        }
        // T34b: the dedup key validates the payload with idempotency-key semantics -- same
        // (epoch,seq) but different payload => seq allocation collision (provider restart wraparound,
        // etc.), fail closed rather than replay the old result. Discriminated byte encoding avoids serialization ambiguity.
        let req_sha = ctx.dedup.map(|_| req_digest(&stmts));
        if let Some((depoch, dseq)) = ctx.dedup {
            internal.set(true);
            let hit = inner.conn.query_row(
                "SELECT result_json, req_sha FROM _of_dedup WHERE epoch=?1 AND seq=?2",
                (depoch as i64, dseq as i64),
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
            );
            internal.set(false);
            if let Ok((json, stored_sha)) = hit {
                if stored_sha != *req_sha.as_ref().unwrap() {
                    return Err(EngineError::Message(
                        "dedup key collision: (epoch,seq) reused with different payload".into(),
                    ));
                }
                if json == DEDUP_RESULT_OVERSIZE_MARKER {
                    // The write committed exactly once but its result was
                    // too large to keep: fail closed rather than
                    // re-executing it or fabricating a result.
                    return Err(EngineError::Message(
                        "dedup result oversize: stored result unavailable for replay \
                         (the write was applied exactly once under this seq)"
                            .into(),
                    ));
                }
                return serde_json::from_str::<Vec<QueryResult>>(&json)
                    .map_err(|e| EngineError::Message(e.to_string()));
            }
        }

        let deadline = ctx.deadline;
        let guard = DeadlineGuard::new(&mut inner, deadline);
        let inner = &mut *guard.0;
        let tx = inner.conn.transaction().map_err(EngineError::Sqlite)?;

        let mut out = Vec::with_capacity(stmts.len());
        // Running serialized size of the whole batch result (the two
        // brackets of the `Vec<QueryResult>` array included; each
        // statement adds its counted result bytes plus the envelope
        // reserve and a separator). This is the cumulative bound the
        // wire response and the dedup ledger are sized by.
        let mut batch_result_bytes: usize = 2;
        let mut failed: Option<EngineError> = None;

        // Returns the result plus SQLite's own readonly verdict for the
        // statement (`sqlite3_stmt_readonly`): the batch-level commit
        // decision (dedup ledger, persist, lsn) keys off whether any
        // statement was NOT readonly, never off the endpoint used.
        let run_statement = |sql: &str,
                             params_input: Option<&[SqlValue]>,
                             stmt_limit: usize|
         -> Result<(QueryResult, bool, usize), EngineError> {
            if is_transaction_control_statement(sql) {
                // Engine policy rejection before execution: counted as an
                // errored statement of class `other` (the client did send a
                // statement and it did not complete).
                crate::qstats::record_error_sourced(
                    &self.database_id,
                    sql,
                    ctx.query_source,
                    crate::qstats::ErrorClass::Other,
                );
                return Err(EngineError::Message(
                    "transaction control statements are managed by the engine".into(),
                ));
            }
            let t0 = Instant::now();
            let before_changes = tx.total_changes() as i64;
            let before_size = Self::size_after(&tx, &internal);
            let before_rowid = tx.last_insert_rowid();

            let run = (|| -> Result<(serde_json::Value, i64, bool, usize), EngineError> {
                let mut st = tx.prepare(sql).map_err(EngineError::Sqlite)?;
                // sqlite3_stmt_readonly: false covers INSERT/UPDATE/DELETE,
                // DDL and write-pragmas — the write side of the read/write
                // split is sqlite's own verdict, not the endpoint used.
                let readonly = st.readonly();
                let cols: Vec<String> = st.column_names().map(|s| s.to_string()).collect();
                let params: Vec<Value> = params_input
                    .unwrap_or_default()
                    .iter()
                    .map(SqlValue::to_rusqlite)
                    .collect();
                let mut rows_cur = st
                    .query(params_from_iter(params.iter()))
                    .map_err(EngineError::Sqlite)?;
                // D1's documented 50 MB cap bounds one statement's
                // result and the batch total (the caller folds both
                // into `stmt_limit`). Count the serialized shape while
                // rows are produced so a huge result fails closed
                // before the whole set is materialized.
                let mut result_bytes: usize = match format {
                    ResultsFormat::RowsAndColumns => serde_json::to_vec(&cols)
                        .map_err(|e| EngineError::Message(e.to_string()))?
                        .len()
                        .saturating_add(32),
                    _ => 2,
                };
                let mut rows: Vec<serde_json::Value> = Vec::new();
                while let Some(row) = rows_cur.next().map_err(EngineError::Sqlite)? {
                    let mut r = Vec::with_capacity(cols.len());
                    // Serialized headroom left for this row. Wide TEXT
                    // and BLOB values are charged their exact expanded
                    // width below before `value_to_json` clones them, so
                    // repeated large columns cannot be amplified past the
                    // statement budget on their way to the same check.
                    let mut remaining = stmt_limit.saturating_sub(result_bytes);
                    for i in 0..cols.len() {
                        let (value, charged) = value_to_json(row.get_ref(i)?, remaining)?;
                        remaining = remaining.saturating_sub(charged);
                        r.push(value);
                    }
                    let row_value = format_row(format, &cols, r);
                    result_bytes = result_bytes.saturating_add(
                        serde_json::to_vec(&row_value)
                            .map_err(|e| EngineError::Message(e.to_string()))?
                            .len()
                            .saturating_add(1),
                    );
                    if result_bytes > stmt_limit {
                        return Err(EngineError::Message(D1_RESULT_TOO_LARGE.into()));
                    }
                    rows.push(row_value);
                }
                let nrows = rows.len() as i64;
                let results = match format {
                    ResultsFormat::RowsAndColumns => {
                        serde_json::json!({ "columns": cols, "rows": rows })
                    }
                    _ => serde_json::Value::Array(rows),
                };
                Ok((results, nrows, readonly, result_bytes))
            })();

            let (results, nrows, readonly, result_bytes) = match run {
                Ok(v) => v,
                Err(e) => {
                    // The statement did not complete: one error observation
                    // by primary-code class, no latency/row fabrication.
                    crate::qstats::record_error_sourced(
                        &self.database_id,
                        sql,
                        ctx.query_source,
                        crate::qstats::classify_error(&e),
                    );
                    return Err(e);
                }
            };
            let after_changes = tx.total_changes() as i64;
            let after_size = Self::size_after(&tx, &internal);
            let after_rowid = tx.last_insert_rowid();
            let changes = after_changes - before_changes;
            let elapsed_secs = t0.elapsed().as_secs_f64();
            // Per-database control-plane query metrics. The same numbers the
            // wire meta reports, so the aggregate can never diverge from what
            // the caller was told.
            crate::qstats::record_statement_sourced(
                &self.database_id,
                sql,
                ctx.query_source,
                readonly,
                nrows.max(0) as u64,
                changes.max(0) as u64,
                elapsed_secs,
            );
            Ok((
                QueryResult {
                    success: true,
                    results,
                    meta: Meta {
                        served_by: self.served_by.clone(),
                        duration: elapsed_secs * 1000.0,
                        changes,
                        last_row_id: after_rowid,
                        changed_db: changes != 0
                            || after_rowid != before_rowid
                            || after_size != before_size,
                        size_after: after_size,
                        rows_read: nrows,
                        rows_written: changes,
                    },
                },
                readonly,
                result_bytes,
            ))
        };

        // Flips on the first statement SQLite reports as non-readonly.
        // A batch that never flips wrote nothing: it gets no dedup row,
        // no commit and no persist (see the `None` arm below).
        let mut batch_wrote = false;

        // The migration contract keeps one file in one `sql` field all the way
        // from the CLI through the cell. This execution layer is the only layer
        // that both owns SQLite's exact statement boundaries and already wraps
        // each HTTP batch in one transaction, so script expansion happens here
        // rather than in the CLI or cell.
        'batch: for q in &stmts {
            // Text pre-check for `VACUUM`/`VACUUM INTO` statements (the authorizer has no VACUUM
            // action code; a bare VACUUM's internal Attach{''} is indistinguishable from a user ATTACH)
            if security::looks_like_vacuum(&q.sql) {
                // Policy rejection before expansion: one error observation of
                // class `other` for the entry, consistent with the
                // transaction-control rejection inside run_statement.
                crate::qstats::record_error_sourced(
                    &self.database_id,
                    &q.sql,
                    ctx.query_source,
                    crate::qstats::ErrorClass::Other,
                );
                failed = Some(EngineError::Message(
                    "not authorized: VACUUM is disabled".into(),
                ));
                break;
            }
            let mut rest = q.sql.as_str();
            let mut statement_count = 0usize;
            loop {
                if Instant::now() >= deadline {
                    failed = Some(EngineError::Timeout);
                    break 'batch;
                }
                let (consumed, has_statement) = match sqlite_first_statement_span(&tx, rest) {
                    Ok(span) => span,
                    Err(e) => {
                        // Prepare/parse failures surface here (the span scan
                        // compiles the first statement), never inside
                        // run_statement — count them or syntax errors would
                        // be invisible. `rest` leads with the failing
                        // statement; the fingerprint caps the tail.
                        let e = self.normalize_error(e);
                        crate::qstats::record_error_sourced(
                            &self.database_id,
                            rest,
                            ctx.query_source,
                            crate::qstats::classify_error(&e),
                        );
                        failed = Some(e);
                        break 'batch;
                    }
                };
                if consumed == 0 {
                    break;
                }
                let statement_sql = &rest[..consumed];
                rest = &rest[consumed..];
                if !has_statement {
                    continue;
                }
                if security::looks_like_vacuum(statement_sql) {
                    crate::qstats::record_error_sourced(
                        &self.database_id,
                        statement_sql,
                        ctx.query_source,
                        crate::qstats::ErrorClass::Other,
                    );
                    failed = Some(EngineError::Message(
                        "not authorized: VACUUM is disabled".into(),
                    ));
                    break 'batch;
                }
                if statement_count > 0
                    && q.params.as_deref().is_some_and(|params| !params.is_empty())
                {
                    failed = Some(EngineError::Message(
                        "multi-statement SQL cannot use parameters".into(),
                    ));
                    break 'batch;
                }
                // One statement may use at most the remaining batch
                // budget (and never more than the per-statement cap);
                // the envelope reserve keeps the counted total an
                // overestimate of the serialized batch.
                let stmt_limit = D1_RESULT_MAX_BYTES
                    .min(D1_BATCH_RESULT_MAX_BYTES.saturating_sub(batch_result_bytes))
                    .saturating_sub(RESULT_ENVELOPE_RESERVE_BYTES);
                match run_statement(statement_sql, q.params.as_deref(), stmt_limit) {
                    Ok((result, readonly, result_bytes)) => {
                        if !readonly {
                            batch_wrote = true;
                        }
                        batch_result_bytes = batch_result_bytes
                            .saturating_add(result_bytes)
                            .saturating_add(RESULT_ENVELOPE_RESERVE_BYTES)
                            .saturating_add(1);
                        if batch_result_bytes > D1_BATCH_RESULT_MAX_BYTES {
                            // Backstop for a result whose counted rows
                            // fit the remaining budget but whose
                            // envelope does not: fail the whole batch
                            // (rolled back below) without pushing it.
                            crate::qstats::record_error_sourced(
                                &self.database_id,
                                statement_sql,
                                ctx.query_source,
                                crate::qstats::ErrorClass::Other,
                            );
                            failed = Some(EngineError::Message(D1_RESULT_TOO_LARGE.into()));
                            break 'batch;
                        }
                        out.push(result);
                    }
                    Err(e) => {
                        failed = Some(self.normalize_error(e));
                        break 'batch;
                    }
                }
                statement_count += 1;
                if rest.is_empty() {
                    break;
                }
            }
            if statement_count == 0 {
                // Preserve SQLite's established no-statement error shape for a
                // comment that the miniflare-compatible filter intentionally
                // did not remove before execution.
                let stmt_limit = D1_RESULT_MAX_BYTES
                    .min(D1_BATCH_RESULT_MAX_BYTES.saturating_sub(batch_result_bytes))
                    .saturating_sub(RESULT_ENVELOPE_RESERVE_BYTES);
                match run_statement(&q.sql, q.params.as_deref(), stmt_limit) {
                    Err(e) => failed = Some(self.normalize_error(e)),
                    Ok(_) => {
                        failed = Some(EngineError::Message("No SQL statements detected.".into()))
                    }
                }
                break;
            }
        }

        let result = match failed {
            Some(e) => {
                drop(tx); // roll back the whole batch (including dedup rows -- the ledger of a failed business op is not persisted)
                Err(e)
            }
            None => {
                if !batch_wrote {
                    // Every statement was readonly (SQLite's own verdict),
                    // so the transaction wrote nothing. Retrying such a
                    // batch is always safe, hence no dedup row; and with
                    // nothing to commit there is no commit, no persist
                    // (no WAL segment, no snapshot share) and no lsn
                    // advance -- which also keeps the reply a pure read
                    // for the caller's deadline handling. Rollback of a
                    // read transaction changes nothing.
                    if self.dropped.load(Ordering::SeqCst) {
                        drop(tx);
                        return Err(EngineError::Dropped);
                    }
                    drop(tx);
                    Ok(out)
                } else {
                    // The dedup ledger commits in the same transaction as the business writes
                    if let Some((depoch, dseq)) = ctx.dedup {
                        // `batch_result_bytes` is the conservative
                        // (overcounting) serialized length accumulated
                        // as each statement ran, so an oversize result
                        // never pays for serializing the whole batch
                        // (up to the batch cap) just to discard the
                        // string. Only an under-cap result -- whose
                        // exact serialization is no larger than the
                        // counted length -- is serialized here.
                        // Oversize results commit the writes exactly
                        // once but keep only the marker: replaying the
                        // seq then fails closed (see the lookup above)
                        // instead of storing megabytes per ledger row.
                        let result_json = if batch_result_bytes > DEDUP_RESULT_MAX_BYTES {
                            DEDUP_RESULT_OVERSIZE_MARKER.to_string()
                        } else {
                            serde_json::to_string(&out)
                                .map_err(|e| EngineError::Message(e.to_string()))?
                        };
                        internal.set(true);
                        let r = tx.execute(
                            "INSERT INTO _of_dedup(epoch,seq,result_json,req_sha,committed_at) VALUES(?,?,?,?,?)",
                            (
                                depoch as i64,
                                dseq as i64,
                                result_json,
                                req_sha.clone().unwrap_or_default(),
                                dedup_now_secs(),
                            ),
                        );
                        internal.set(false);
                        r.map_err(EngineError::Sqlite)?;
                    }
                    // Bound the ledger oldest-first in this same
                    // transaction (bounded per commit; see
                    // `DEDUP_RETENTION_SECS`). Runs even when this batch
                    // carries no dedup key, so the ledger drains on any
                    // committing write.
                    prune_dedup(&tx, &internal)?;
                    // T35c: final check before commit -- if dropped during batch execution, roll back and report an error,
                    // so writes never land on a file already renamed into .trash and still return success.
                    if self.dropped.load(Ordering::SeqCst) {
                        drop(tx);
                        return Err(EngineError::Dropped);
                    }
                    // T36: write the intent lsn before commit (prevents "committed locally but not acked
                    // being trusted" -- an unpersisted commit in the crash window would leave the sidecar ahead of
                    // manifest.lsn; claim forces recovery to clear it).
                    if let Some((p, lsn)) = &persist_intent {
                        if p.mark_intent(&self.database_id, *lsn).is_err() {
                            // RV-R31 #2: if the intent marker cannot be written to disk = the local persistence layer
                            // is untrustworthy -- roll back this batch and refuse to ack (fail closed).
                            drop(tx);
                            return Err(EngineError::Unavailable(
                                "local intent marker write failed",
                            ));
                        }
                    }
                    tx.commit().map_err(EngineError::Sqlite)?;
                    mark_committed();
                    // T36 section 4.2: with persistence -> segment upload + manifest CAS before ack
                    // (serial under the lock; failure fences and does not ack); without persistence the old semantics are kept.
                    if inner.persist.is_some() {
                        // the conn borrow was released along with tx -- call directly on inner.
                        match self.persist_commit(inner, ctx.deadline) {
                            Ok(_) => Ok(out),
                            Err(e) => Err(e),
                        }
                    } else if self.read_only {
                        // A read transaction commits as a no-op; the replica watermark does not move.
                        Ok(out)
                    } else {
                        self.commit_lsn.fetch_add(1, Ordering::SeqCst);
                        Ok(out)
                    }
                }
            }
        };
        drop(guard);
        result
    }

    /// Map a statement error on a read-only engine to a typed routing signal.
    fn normalize_error(&self, e: EngineError) -> EngineError {
        if self.read_only {
            if let EngineError::Sqlite(ref sqlite) = e {
                if sqlite.sqlite_error_code() == Some(rusqlite::ErrorCode::ReadOnly) {
                    return EngineError::ReadOnly;
                }
            }
        }
        e
    }

    /// `dump()`: export the user database as a SQLite-compatible SQL
    /// script. Read-only: it takes the same dropped/fenced/lease gates as
    /// a query but opens a deferred (snapshot) transaction and never
    /// commits, so no lsn advances and no dedup row is written.
    pub fn dump_sync(&self, ctx: &TxnCtx) -> Result<Vec<u8>, EngineError> {
        if self.dropped.load(Ordering::SeqCst) {
            return Err(EngineError::Dropped);
        }
        if self.fenced.load(Ordering::SeqCst) {
            return Err(EngineError::Fenced(self.lease_epoch.load(Ordering::SeqCst)));
        }
        let mut inner = self.lock_inner(ctx.deadline)?;
        self.ensure_lease(&mut inner, ctx.deadline)?;
        let guard = DeadlineGuard::new(&mut inner, ctx.deadline);
        let inner = &mut *guard.0;
        let tx = inner.conn.transaction().map_err(EngineError::Sqlite)?;
        let result = dump_sql(&tx, ctx.deadline);
        drop(tx); // read-only: always rolled back
        drop(guard);
        // T35c: a concurrent DROP while the export ran must not return a
        // dump of a database the control plane already removed.
        if self.dropped.load(Ordering::SeqCst) {
            return Err(EngineError::Dropped);
        }
        result
    }

    /// IMPORT primitive: execute a whole `.sql` script in ONE transaction
    /// with the exact same durability, fencing, lease, dedup-ledger and
    /// persistence-before-ack invariants as `query_batch_sync`. Differs from
    /// the batch path in three deliberate ways:
    ///
    /// - rows are never materialized (an import script's SELECTs/RETURNINGs
    ///   are side-effect-free noise; only the counts matter), so memory is
    ///   proportional to the script text, not its row output;
    /// - the dedup ledger stores the compact [`ImportOutcome`] rather than
    ///   per-statement results, so replaying a 200 MiB import does not
    ///   resurrect a megabyte-large result JSON;
    /// - transaction-control and `PRAGMA foreign_keys` lines are skipped
    ///   (counted in the outcome) instead of rejected, so dumps produced by
    ///   the sqlite3 shell — `BEGIN TRANSACTION;`/`COMMIT;`/`PRAGMA
    ///   foreign_keys=OFF;` wrapper and all — import cleanly, while the
    ///   atomicity the engine provides is never weaker than what the script
    ///   asked for.
    ///
    /// `PRAGMA defer_foreign_keys=TRUE;` (the first line of every engine
    /// export) is NOT skipped: it is the mechanism that lets FK-cyclic
    /// schemas load in one pass, and SQLite still enforces the constraints
    /// at `tx.commit()` — a violating script fails the whole import there.
    ///
    /// Statements run under the standard connection authorizer exactly like
    /// user SQL (the internal bypass is raised only around `_of_dedup`
    /// ledger reads/writes): `_of_*` tables are unreachable and write
    /// pragmas stay forbidden inside an import.
    pub fn import_sql_sync(
        &self,
        script: &str,
        ctx: &TxnCtx,
    ) -> Result<ImportOutcome, EngineError> {
        if self.dropped.load(Ordering::SeqCst) {
            return Err(EngineError::Dropped);
        }
        if self.fenced.load(Ordering::SeqCst) {
            return Err(EngineError::Fenced(self.lease_epoch.load(Ordering::SeqCst)));
        }
        let mut inner = self.lock_inner(ctx.deadline)?;
        self.ensure_lease(&mut inner, ctx.deadline)?;
        let internal = inner.internal.clone();
        let persist_intent = inner
            .persist
            .as_ref()
            .map(|s| (s.persister.clone(), s.handle.lsn + 1));

        if !is_nonempty_sql(script) {
            return Err(EngineError::Message("No SQL statements detected.".into()));
        }

        // Same dedup-ledger idempotency contract as query_batch_sync: the
        // request hash covers exactly one synthetic batch entry (the whole
        // script), a hit replays the stored compact outcome without
        // re-executing, a hash mismatch fails closed.
        if let Some((depoch, _)) = ctx.dedup {
            if depoch != ctx.epoch {
                return Err(EngineError::Message(format!(
                    "dedup epoch {depoch} != writer epoch {}",
                    ctx.epoch
                )));
            }
        }
        let synthetic = SqlStmt {
            sql: script.to_string(),
            params: None,
        };
        let stmts: Vec<&SqlStmt> = vec![&synthetic];
        let req_sha = ctx.dedup.map(|_| req_digest(&stmts));
        if let Some((depoch, dseq)) = ctx.dedup {
            internal.set(true);
            let hit = inner.conn.query_row(
                "SELECT result_json, req_sha FROM _of_dedup WHERE epoch=?1 AND seq=?2",
                (depoch as i64, dseq as i64),
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
            );
            internal.set(false);
            if let Ok((json, stored_sha)) = hit {
                if stored_sha != *req_sha.as_ref().unwrap() {
                    return Err(EngineError::Message(
                        "dedup key collision: (epoch,seq) reused with different payload".into(),
                    ));
                }
                if json == DEDUP_RESULT_OVERSIZE_MARKER {
                    // Same fail-closed replay rule as the query path: an
                    // oversize marker can only be here via a colliding
                    // query-batch seq (import outcomes are compact).
                    return Err(EngineError::Message(
                        "dedup result oversize: stored result unavailable for replay \
                         (the write was applied exactly once under this seq)"
                            .into(),
                    ));
                }
                return serde_json::from_str::<ImportOutcome>(&json)
                    .map_err(|e: serde_json::Error| EngineError::Message(e.to_string()));
            }
        }

        let deadline = ctx.deadline;
        let guard = DeadlineGuard::new(&mut inner, deadline);
        let inner = &mut *guard.0;
        let tx = inner.conn.transaction().map_err(EngineError::Sqlite)?;

        let before_changes = tx.total_changes();
        let mut outcome = ImportOutcome {
            statements: 0,
            rows_written: 0,
            skipped_transaction_control: 0,
            skipped_foreign_keys_pragma: 0,
        };
        let mut failed: Option<EngineError> = None;
        let mut rest = script;
        while !rest.is_empty() {
            if Instant::now() >= deadline {
                failed = Some(EngineError::Timeout);
                break;
            }
            let span = sqlite_first_statement_span(&tx, rest);
            let (consumed, has_statement) = match span {
                Ok(span) => span,
                Err(e) => {
                    // The authorizer rejects `PRAGMA foreign_keys=...` writes
                    // at compile time — inside the boundary scan, before the
                    // statement text is even known. Import policy skips that
                    // exact statement (it is engine-managed and a documented
                    // no-op inside a transaction), so on an authorization
                    // denial whose leading statement is the foreign_keys
                    // pragma, consume it textually through its terminating
                    // semicolon and count the skip. The pragma grammar
                    // (`name = token`) carries no string literal that could
                    // embed a semicolon in well-formed use; a pathological
                    // input merely fails to parse what follows — fail closed,
                    // never silent, and execution of every non-skipped
                    // statement still goes through the full authorizer.
                    if is_auth_denial(&e) && is_foreign_keys_pragma(rest) {
                        match rest.find(';') {
                            Some(i) => {
                                outcome.skipped_foreign_keys_pragma += 1;
                                rest = &rest[i + 1..];
                                continue;
                            }
                            None => {
                                failed = Some(self.normalize_error(e));
                                break;
                            }
                        }
                    }
                    failed = Some(self.normalize_error(e));
                    break;
                }
            };
            if consumed == 0 {
                break;
            }
            let statement_sql = &rest[..consumed];
            rest = &rest[consumed..];
            if !has_statement {
                continue;
            }
            if is_transaction_control_statement(statement_sql) {
                outcome.skipped_transaction_control += 1;
                continue;
            }
            if security::looks_like_vacuum(statement_sql) {
                failed = Some(EngineError::Message(
                    "not authorized: VACUUM is disabled".into(),
                ));
                break;
            }
            if is_foreign_keys_pragma(statement_sql) {
                outcome.skipped_foreign_keys_pragma += 1;
                continue;
            }
            let run = (|| -> Result<(), EngineError> {
                let mut st = tx.prepare(statement_sql).map_err(EngineError::Sqlite)?;
                // Consume and discard every row so INSERT...RETURNING and
                // stray SELECTs fully execute without materializing.
                let mut rows = st.query([]).map_err(EngineError::Sqlite)?;
                while let Some(_row) = rows.next().map_err(EngineError::Sqlite)? {}
                Ok(())
            })();
            if let Err(e) = run {
                failed = Some(self.normalize_error(e));
                break;
            }
            outcome.statements += 1;
        }
        outcome.rows_written = tx.total_changes().saturating_sub(before_changes);

        let result = match failed {
            Some(e) => {
                // All-or-nothing: the whole script rolls back, the dedup
                // ledger row is never written, the lsn does not advance.
                drop(tx);
                Err(e)
            }
            None => {
                if let Some((depoch, dseq)) = ctx.dedup {
                    let result_json = serde_json::to_string(&outcome)
                        .map_err(|e| EngineError::Message(e.to_string()))?;
                    internal.set(true);
                    let r = tx.execute(
                        "INSERT INTO _of_dedup(epoch,seq,result_json,req_sha,committed_at) VALUES(?,?,?,?,?)",
                        (
                            depoch as i64,
                            dseq as i64,
                            result_json,
                            req_sha.clone().unwrap_or_default(),
                            dedup_now_secs(),
                        ),
                    );
                    internal.set(false);
                    if let Err(e) = r {
                        drop(tx);
                        return Err(EngineError::Sqlite(e));
                    }
                }
                // Same bounded-ledger prune as the query path, in this
                // transaction (see `DEDUP_RETENTION_SECS`).
                prune_dedup(&tx, &internal)?;
                if self.dropped.load(Ordering::SeqCst) {
                    drop(tx);
                    return Err(EngineError::Dropped);
                }
                if let Some((p, lsn)) = &persist_intent {
                    if p.mark_intent(&self.database_id, *lsn).is_err() {
                        drop(tx);
                        return Err(EngineError::Unavailable("local intent marker write failed"));
                    }
                }
                match tx.commit() {
                    Err(e) => Err(EngineError::Sqlite(e)),
                    Ok(()) => {
                        mark_committed();
                        if inner.persist.is_some() {
                            match self.persist_commit(inner, ctx.deadline) {
                                Ok(_) => Ok(outcome),
                                Err(e) => Err(e),
                            }
                        } else if self.read_only {
                            Ok(outcome)
                        } else {
                            self.commit_lsn.fetch_add(1, Ordering::SeqCst);
                            Ok(outcome)
                        }
                    }
                }
            }
        };
        drop(guard);
        result
    }

    /// Streaming export primitive for the control-plane EXPORT op: reads the
    /// database through a SECOND read-only connection's snapshot transaction
    /// so a long export never holds the writer lock — concurrent writes
    /// proceed normally and the export simply observes the snapshot it
    /// started at. Streams generation into `out` (a spool file at the
    /// caller), so memory stays proportional to the largest row rather than
    /// the database. Fails closed (no truncated output) past `opts.max_bytes`.
    ///
    /// Consistency note: WAL gives the snapshot a consistent point-in-time
    /// view. The second connection carries none of the engine bootstrap —
    /// it only ever reads user tables through `dump_sql_into`, which
    /// excludes `_of_*` internals by construction.
    pub fn export_sql_streaming(
        &self,
        ctx: &TxnCtx,
        out: &mut dyn std::io::Write,
        opts: &DumpOptions<'_>,
    ) -> Result<DumpStats, EngineError> {
        if self.dropped.load(Ordering::SeqCst) {
            return Err(EngineError::Dropped);
        }
        if self.fenced.load(Ordering::SeqCst) {
            return Err(EngineError::Fenced(self.lease_epoch.load(Ordering::SeqCst)));
        }
        let db_file = {
            let mut inner = self.lock_inner(ctx.deadline)?;
            // The lease gate proves this writer still owns the database —
            // exporting a fenced-away file would race its replacement.
            self.ensure_lease(&mut inner, ctx.deadline)?;
            self.db_file.clone()
        };
        let mut conn = Connection::open_with_flags(
            &db_file,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(EngineError::Sqlite)?;
        conn.busy_timeout(std::time::Duration::from_millis(500))
            .map_err(EngineError::Sqlite)?;
        security::arm_deadline(&mut conn, ctx.deadline);
        let tx = conn.transaction().map_err(EngineError::Sqlite)?;
        // Subset validation inside the SAME snapshot as the generation: a
        // named table that does not exist as a user table must fail the
        // export closed. Silently skipping it would produce an artifact that
        // is indistinguishable from "the table was empty/absent" — a partial
        // migration the operator never asked for. Checked before any byte is
        // written so a bad subset never leaves a spooled partial file.
        if let Some(subset) = opts.tables {
            // Only EXPORTABLE user tables count: internals (`sqlite_*`,
            // `_of_*`, `_cf_*`) exist in sqlite_schema but never export, so
            // naming one must fail exactly like a typo'd user table.
            let existing: HashSet<String> = {
                let mut st = tx
                    .prepare("SELECT name FROM sqlite_schema WHERE type='table' AND sql NOT NULL")
                    .map_err(EngineError::Sqlite)?;
                let rows = st
                    .query_map([], |r| r.get::<_, String>(0))
                    .map_err(EngineError::Sqlite)?;
                rows.collect::<Result<Vec<_>, _>>()
                    .map_err(EngineError::Sqlite)?
                    .into_iter()
                    .filter(|name| {
                        !name.starts_with("sqlite_")
                            && !name.starts_with("_of_")
                            && !name.starts_with("_cf_")
                    })
                    .collect()
            };
            let mut missing: Vec<&str> = subset
                .iter()
                .filter(|t| !existing.contains(t.as_str()))
                .map(String::as_str)
                .collect();
            missing.sort_unstable();
            if !missing.is_empty() {
                let shown: Vec<&str> = missing.iter().take(8).copied().collect();
                return Err(EngineError::Message(format!(
                    "export tables not present in the database: {}{}",
                    shown.join(", "),
                    if missing.len() > 8 {
                        format!(" (+{} more)", missing.len() - 8)
                    } else {
                        String::new()
                    }
                )));
            }
        }
        let result = dump_sql_into(&tx, ctx.deadline, out, opts);
        drop(tx); // read-only snapshot: always rolled back, never committed
        if self.dropped.load(Ordering::SeqCst) {
            // A concurrent DROP mid-export must not yield a database artifact
            // the control plane already removed.
            return Err(EngineError::Dropped);
        }
        result
    }

    /// T37: engine-internal transaction -- the only commit path for non-user-SQL surfaces
    /// such as QueueBackend (pub(crate): unreachable from the tenant `/query` path). Shares all invariants with
    /// `query_batch_sync`: dropped/fenced gate, lease
    /// gate, deadline progress handle, final dropped check before commit, intent lsn,
    /// commit -> persist_commit persistence before ack; the whole thing runs under the InternalFlag bypass
    /// (the `_of_q_*` internal tables are reachable), with no dedup ledger and no result-set materialization.
    ///
    /// `f` runs synchronously and must not cross an await (this method itself holds the lock synchronously);
    /// the `&Transaction` borrow does not escape the closure (T is separate from the handle type, so a
    /// handle cannot be returned); f Err -> whole batch rolled back, lsn not advanced, no persist.
    /// InternalFlag is reset via an RAII guard -- reset on f panic too,
    /// and the panic is caught by catch_unwind and collected as Err (does not poison the inner lock).
    pub(crate) fn exec_internal<T>(
        &self,
        ctx: &TxnCtx,
        f: impl FnOnce(&rusqlite::Transaction<'_>) -> Result<T, EngineError>,
    ) -> Result<T, EngineError> {
        if self.dropped.load(Ordering::SeqCst) {
            return Err(EngineError::Dropped);
        }
        if self.fenced.load(Ordering::SeqCst) {
            return Err(EngineError::Fenced(self.lease_epoch.load(Ordering::SeqCst)));
        }
        let mut inner = self.lock_inner(ctx.deadline)?;
        self.ensure_lease(&mut inner, ctx.deadline)?;
        let internal = inner.internal.clone();
        let persist_intent = inner
            .persist
            .as_ref()
            .map(|s| (s.persister.clone(), s.handle.lsn + 1));

        let guard = DeadlineGuard::new(&mut inner, ctx.deadline);
        let inner = &mut *guard.0;
        let tx = inner.conn.transaction().map_err(EngineError::Sqlite)?;
        // Drop guard: the bypass flag is reset whether f returns early / Errs / panics.
        struct FlagReset(security::InternalFlag);
        impl Drop for FlagReset {
            fn drop(&mut self) {
                self.0.set(false);
            }
        }
        internal.set(true);
        let _guard = FlagReset(internal);
        let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&tx)));
        let result = match out {
            Err(_panic) => {
                drop(tx);
                Err(EngineError::Message("internal op panicked".into()))
            }
            Ok(Err(e)) => {
                drop(tx);
                Err(e)
            }
            Ok(Ok(v)) => {
                if self.dropped.load(Ordering::SeqCst) {
                    drop(tx);
                    return Err(EngineError::Dropped);
                }
                if let Some((p, lsn)) = &persist_intent {
                    if p.mark_intent(&self.database_id, *lsn).is_err() {
                        // RV-R31 #2: same as query_batch_sync -- marker failure
                        // means the local persistence layer is untrustworthy; roll back and refuse to ack.
                        drop(tx);
                        return Err(EngineError::Unavailable("local intent marker write failed"));
                    }
                }
                match tx.commit() {
                    Err(e) => Err(EngineError::Sqlite(e)),
                    Ok(()) => {
                        mark_committed();
                        if inner.persist.is_some() {
                            match self.persist_commit(inner, ctx.deadline) {
                                Ok(_) => Ok(v),
                                Err(e) => Err(e),
                            }
                        } else {
                            self.commit_lsn.fetch_add(1, Ordering::SeqCst);
                            Ok(v)
                        }
                    }
                }
            }
        };
        drop(_guard);
        drop(guard);
        result
    }

    /// Engine-internal read transaction -- the same gate/lease/deadline handling as
    /// [`Self::exec_internal`], but the transaction is never committed and no LSN
    /// advances. Any write the closure performs is rolled back when the transaction
    /// is dropped, so callers may only use it for bounded read-only probes.
    ///
    /// This exists for polling paths such as the queue dispatcher's backlog hint:
    /// a durable commit on every idle poll would upload a WAL segment and eventually
    /// a snapshot for a queue that has no traffic.
    pub(crate) fn read_internal<T>(
        &self,
        ctx: &TxnCtx,
        f: impl FnOnce(&rusqlite::Transaction<'_>) -> Result<T, EngineError>,
    ) -> Result<T, EngineError> {
        if self.dropped.load(Ordering::SeqCst) {
            return Err(EngineError::Dropped);
        }
        if self.fenced.load(Ordering::SeqCst) {
            return Err(EngineError::Fenced(self.lease_epoch.load(Ordering::SeqCst)));
        }
        let mut inner = self.lock_inner(ctx.deadline)?;
        self.ensure_lease(&mut inner, ctx.deadline)?;
        let internal = inner.internal.clone();

        let guard = DeadlineGuard::new(&mut inner, ctx.deadline);
        let result = {
            let tx = guard.0.conn.transaction().map_err(EngineError::Sqlite)?;
            // Drop guard: the bypass flag is reset whether f returns, Errs or panics.
            struct FlagReset(security::InternalFlag);
            impl Drop for FlagReset {
                fn drop(&mut self) {
                    self.0.set(false);
                }
            }
            internal.set(true);
            let _guard = FlagReset(internal);
            let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&tx)));
            match out {
                Err(_panic) => Err(EngineError::Message("internal read panicked".into())),
                Ok(Err(e)) => Err(e),
                Ok(Ok(v)) => {
                    if self.dropped.load(Ordering::SeqCst) {
                        Err(EngineError::Dropped)
                    } else {
                        Ok(v)
                    }
                }
            }
            // `tx` is dropped here: an intentionally uncommitted read transaction.
        };
        drop(guard);
        result
    }

    /// Current commit position (the source of the bookmark's lsn).
    pub fn commit_lsn(&self) -> u64 {
        self.commit_lsn.load(Ordering::SeqCst)
    }

    /// T36: writer lease epoch (the epoch component of bookmarks).
    pub fn lease_epoch(&self) -> u64 {
        self.lease_epoch.load(Ordering::SeqCst)
    }

    /// T36b: segment chain length (lsn - base snapshot lsn); no persist -> None.
    pub fn chain_len(&self) -> Option<u64> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.persist.as_ref().map(|s| {
            s.handle
                .lsn
                .saturating_sub(s.handle.snapshot.as_ref().map(|x| x.lsn).unwrap_or(0))
        })
    }

    /// T36: whether this engine has persistence attached.
    pub fn persistence_enabled(&self) -> bool {
        self.inner.lock().unwrap().persist.is_some()
    }
}

#[async_trait::async_trait]
impl SqlEngine for RusqliteEngine {
    async fn query_batch(
        &self,
        batch: &[SqlStmt],
        ctx: &TxnCtx,
    ) -> Result<Vec<QueryResult>, EngineError> {
        self.query_batch_sync(batch, ctx, ResultsFormat::ArrayOfObjects)
    }

    async fn bookmark(&self) -> Result<u64, EngineError> {
        Ok(self.commit_lsn())
    }

    async fn checkpoint(&self) -> Result<LtxSegment, EngineError> {
        Err(EngineError::Message(
            "P3a: LTX replication not implemented".into(),
        ))
    }

    async fn restore(&self, _snap: &Snapshot) -> Result<(), EngineError> {
        Err(EngineError::Message(
            "P3a: snapshot restore not implemented".into(),
        ))
    }

    fn size_bytes(&self) -> u64 {
        let inner = self.inner.lock().unwrap();
        let internal = inner.internal.clone();
        Self::size_after(&inner.conn, &internal) as u64
    }
}

/// Build one result row in the wire's result shape. Counting the
/// serialized row is what enforces [`D1_RESULT_MAX_BYTES`].
fn format_row(
    format: ResultsFormat,
    cols: &[String],
    values: Vec<serde_json::Value>,
) -> serde_json::Value {
    match format {
        ResultsFormat::RowsAndColumns => serde_json::Value::Array(values),
        _ => {
            let mut obj = serde_json::Map::with_capacity(cols.len());
            for (name, value) in cols.iter().zip(values) {
                obj.insert(name.clone(), value);
            }
            serde_json::Value::Object(obj)
        }
    }
}

/// Export content selection for `dump()`/EXPORT dumps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DumpMode {
    /// Schema + data (the `dump()` default).
    Full,
    /// CREATE statements only, no INSERTs.
    Schema,
    /// INSERTs only, no CREATEs.
    Data,
}

/// Optional shaping of a dump. The default (Full, no table filter) keeps
/// the workerd `dumpSql` statement shape pinned by the golden vectors;
/// control characters in TEXT are emitted as round-trip-safe `char()`
/// concatenation (see `dump_quote`).
#[derive(Debug, Clone, Copy)]
pub struct DumpOptions<'a> {
    pub mode: DumpMode,
    /// Table subset; `None` covers every user table. With a subset,
    /// indexes/triggers follow their parent table and views are excluded
    /// entirely — a view's table dependencies cannot be proven statically,
    /// so exporting it could emit a schema referencing missing tables.
    /// `sqlite_sequence` rows are restricted to the subset's AUTOINCREMENT
    /// tables.
    pub tables: Option<&'a HashSet<String>>,
    /// Byte cap — exceeding it fails the dump closed; a dump is never
    /// silently truncated.
    pub max_bytes: usize,
}

impl<'a> Default for DumpOptions<'a> {
    fn default() -> Self {
        Self {
            mode: DumpMode::Full,
            tables: None,
            max_bytes: D1_DUMP_MAX_BYTES,
        }
    }
}

fn dump_too_large(max_bytes: usize) -> EngineError {
    if max_bytes == D1_DUMP_MAX_BYTES {
        return EngineError::Message(D1_DUMP_TOO_LARGE.into());
    }
    if max_bytes % (1024 * 1024) == 0 {
        return EngineError::Message(format!(
            "D1 dump exceeded the local {} MiB export limit",
            max_bytes / (1024 * 1024)
        ));
    }
    EngineError::Message(format!(
        "D1 dump exceeded the local {max_bytes} byte export limit"
    ))
}

/// Counting dump sink: writes stream to `out` (a file in the EXPORT path,
/// a Vec in the worker-facing `dump()` path); running over `max_bytes`
/// fails closed instead of materializing an unbounded/truncated export.
struct DumpSink<'a> {
    out: &'a mut dyn std::io::Write,
    written: usize,
    max_bytes: usize,
    /// Trailing `\n` suppression happens at finish (the last statement must
    /// not keep its separator); emitting inserts the separator BEFORE the
    /// next statement instead — byte-identical to the golden newline join.
    first: bool,
}

impl<'a> DumpSink<'a> {
    fn new(out: &'a mut dyn std::io::Write, max_bytes: usize) -> Self {
        Self {
            out,
            written: 0,
            max_bytes,
            first: true,
        }
    }

    /// Emit one statement: a newline separator is written between
    /// statements, never after the last one (goldens end without it).
    fn emit(&mut self, bytes: &[u8]) -> Result<(), EngineError> {
        let sep: &[u8] = if self.first { b"" } else { b"\n" };
        self.first = false;
        let total = self
            .written
            .saturating_add(sep.len())
            .saturating_add(bytes.len());
        if total > self.max_bytes {
            return Err(dump_too_large(self.max_bytes));
        }
        self.out.write_all(sep).map_err(EngineError::Io)?;
        self.out.write_all(bytes).map_err(EngineError::Io)?;
        self.written = total;
        Ok(())
    }

    fn written(&self) -> usize {
        self.written
    }
}

/// `dump()`: a SQLite-compatible SQL script for the whole database.
///
/// The statement order, quoting and escaping follow workerd's own D1
/// export (`src/workerd/server/d1/d1.js`, ported from workers-sdk's
/// `dumpSql`), whose golden vectors live in
/// `src/workerd/server/tests/d1/d1-export-test.js`. Engine-internal
/// tables (`_of_*`) are skipped: they are not part of the user
/// database and must never leak through an export.
fn dump_sql(conn: &Connection, deadline: Instant) -> Result<Vec<u8>, EngineError> {
    let mut out: Vec<u8> = Vec::new();
    dump_sql_into(conn, deadline, &mut out, &DumpOptions::default())?;
    Ok(out)
}

/// Streaming dump generation shared by the worker-facing `dump()` and the
/// control-plane EXPORT op. Writes statements one at a time into `out`;
/// memory stays proportional to the largest row, never the database.
/// `conn` must already sit inside a snapshot transaction (deferred is
/// enough — the generation only reads).
pub fn dump_sql_into(
    conn: &Connection,
    deadline: Instant,
    out: &mut dyn std::io::Write,
    opts: &DumpOptions<'_>,
) -> Result<DumpStats, EngineError> {
    let mut sink = DumpSink::new(out, opts.max_bytes);
    let with_schema = opts.mode != DumpMode::Data;
    let with_data = opts.mode != DumpMode::Schema;
    sink.emit(b"PRAGMA defer_foreign_keys=TRUE;")?;
    let tables: Vec<(String, String)> = {
        let mut st = conn
            .prepare(
                "SELECT name, sql FROM sqlite_schema AS o \
                 WHERE (true) AND type=='table' AND sql NOT NULL \
                 ORDER BY tbl_name='sqlite_sequence', rowid",
            )
            .map_err(EngineError::Sqlite)?;
        let rows = st
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
            .map_err(EngineError::Sqlite)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(EngineError::Sqlite)?
    };
    let mut exported_tables: usize = 0;
    for (table, sql) in tables {
        check_dump_deadline(deadline)?;
        // Internal prefixes never export (they are not user data); the
        // filter applies only to real user tables — sqlite_sequence and
        // sqlite_statN are bookkeeping emitted on their own rules below.
        let internal = table == "sqlite_sequence"
            || table.starts_with("sqlite_stat")
            || table.starts_with("_cf_")
            || table.starts_with("sqlite_")
            || table.starts_with("_of_");
        if !internal && opts.tables.is_some_and(|set| !set.contains(&table)) {
            continue;
        }
        if !internal {
            exported_tables += 1;
        }
        if table == "sqlite_sequence" {
            // Sequence reset/restore is data, not schema — the CREATE is
            // implicit in AUTOINCREMENT and never exports anyway.
            if with_data && opts.tables.is_none() {
                sink.emit(b"DELETE FROM sqlite_sequence;")?;
            }
        } else if table.starts_with("sqlite_stat") {
            // As SQLite's shell dump: before the table's contents.
            if with_schema {
                sink.emit(b"ANALYZE sqlite_schema;")?;
            }
        } else if sql.starts_with("CREATE VIRTUAL TABLE") {
            return Err(EngineError::Message(
                "D1 Export error: cannot export databases with Virtual Tables (fts5)".into(),
            ));
        } else if table.starts_with("_cf_")
            || table.starts_with("sqlite_")
            || table.starts_with("_of_")
        {
            continue;
        } else if with_schema {
            if sql.starts_with("CREATE TABLE \"") || sql.starts_with("CREATE TABLE '") {
                // As SQLite's dump: a quoted table name gets IF NOT EXISTS.
                sink.emit(format!("CREATE TABLE IF NOT EXISTS {};", &sql[13..]).as_bytes())?;
            } else {
                sink.emit(format!("{sql};").as_bytes())?;
            }
        }

        if !with_data {
            continue;
        }
        // The schema-arms above already `continue`d `_cf_`/`sqlite_`/`_of_`
        // tables away; sqlite_sequence and sqlite_statN reach the row export
        // exactly as the byte-pinned full dump always emitted them.
        // sqlite_sequence rows round-trip the AUTOINCREMENT watermark. A
        // table subset restricts them to rows of exported tables — the
        // unfiltered dump keeps the historical all-rows shape.
        let sequence_filter = table == "sqlite_sequence" && opts.tables.is_some();
        let cols: Vec<String> = {
            let mut st = conn
                .prepare(&format!("PRAGMA table_info={}", dump_escape_id(&table)))
                .map_err(EngineError::Sqlite)?;
            let names = st
                .query_map([], |r| r.get::<_, String>(1))
                .map_err(EngineError::Sqlite)?;
            names
                .collect::<Result<Vec<_>, _>>()
                .map_err(EngineError::Sqlite)?
        };
        let names = cols
            .iter()
            .map(|c| dump_escape_id(c))
            .collect::<Vec<_>>()
            .join(",");
        let select = format!("SELECT {names} FROM {};", dump_escape_id(&table));
        let mut st = conn.prepare(&select).map_err(EngineError::Sqlite)?;
        let mut it = st.query([]).map_err(EngineError::Sqlite)?;
        while let Some(row) = it.next().map_err(EngineError::Sqlite)? {
            check_dump_deadline(deadline)?;
            if sequence_filter {
                let seq_table: String = row.get(0).map_err(EngineError::Sqlite)?;
                if opts.tables.is_some_and(|set| !set.contains(&seq_table)) {
                    continue;
                }
            }
            let mut cells: Vec<String> = Vec::with_capacity(cols.len());
            for i in 0..cols.len() {
                cells.push(dump_cell(row.get_ref(i).map_err(EngineError::Sqlite)?));
            }
            sink.emit(
                format!(
                    "INSERT INTO {} ({names}) VALUES({});",
                    dump_escape_id(&table),
                    cells.join(",")
                )
                .as_bytes(),
            )?;
        }
    }

    if with_schema {
        let rest: Vec<(String, String, String)> = {
            let mut st = conn
                .prepare(
                    "SELECT type, tbl_name, sql FROM sqlite_schema AS o \
                     WHERE (true) AND sql NOT NULL \
                     AND type IN ('index', 'trigger', 'view') ORDER BY type COLLATE NOCASE",
                )
                .map_err(EngineError::Sqlite)?;
            let rows = st
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                })
                .map_err(EngineError::Sqlite)?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(EngineError::Sqlite)?
        };
        for (kind, tbl_name, sql) in rest {
            check_dump_deadline(deadline)?;
            if let Some(set) = opts.tables {
                // Indexes/triggers follow their parent table. Views are
                // excluded under a subset: their dependencies cannot be
                // proven statically (documented divergence, never silent).
                if kind == "view" || !set.contains(&tbl_name) {
                    continue;
                }
            }
            // Engine-internal objects (the dedup ledger and its
            // `committed_at` index) are never part of a user dump: the
            // receiving engine recreates them at open.
            if tbl_name.starts_with("_of_") {
                continue;
            }
            sink.emit(format!("{sql};").as_bytes())?;
        }
    }
    let _ = exported_tables;
    Ok(DumpStats {
        bytes: sink.written(),
        tables: exported_tables,
    })
}

/// Outcome of a whole-script import — compact by design so the dedup
/// ledger row stays small no matter how large the imported script was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportOutcome {
    /// Data/schema statements executed (INSERT/CREATE/ALTER/...).
    pub statements: u64,
    /// SQLite total-changes delta across the whole script.
    pub rows_written: u64,
    /// BEGIN/COMMIT/END/ROLLBACK lines skipped as no-ops: the engine's
    /// own transaction already wraps the script atomically, so dropping
    /// them never weakens atomicity — it can only widen it. Counted in
    /// the outcome, never silent.
    pub skipped_transaction_control: u64,
    /// `PRAGMA foreign_keys=...` lines skipped: the pragma is
    /// engine-managed and a documented no-op inside a transaction, and
    /// sqlite3-shell dumps carry it. Counted, never silent.
    pub skipped_foreign_keys_pragma: u64,
}

/// True when the failure is SQLite's statement-authorization denial — the
/// shape the connection authorizer produces for forbidden statements.
fn is_auth_denial(e: &EngineError) -> bool {
    matches!(
        e,
        EngineError::Sqlite(sqlite)
            if sqlite.sqlite_error_code() == Some(rusqlite::ErrorCode::AuthorizationForStatementDenied)
    )
}

/// True for `PRAGMA foreign_keys` statements (any value form). Engine-managed
/// and a no-op inside a transaction, so imports skip them — counted, never
/// silent — letting sqlite3-shell dumps load unmodified.
fn is_foreign_keys_pragma(sql: &str) -> bool {
    if !first_sql_keyword(sql).is_some_and(|k| k.eq_ignore_ascii_case("pragma")) {
        return false;
    }
    // Skip the leading keyword and any whitespace/comments-lite, then check
    // the pragma name token. `first_sql_keyword` already established the
    // first word is PRAGMA, so scanning the lowercase text for the name
    // bounded by non-identifier characters is sufficient here.
    let lower = sql.to_ascii_lowercase();
    let after = match lower.find("pragma") {
        Some(i) => &lower[i + "pragma".len()..],
        None => return false,
    };
    let after = after.trim_start();
    after.starts_with("foreign_keys")
}

/// Outcome metadata of a streaming dump — byte size and the number of user
/// tables the export covered (internal bookkeeping tables never count).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DumpStats {
    pub bytes: usize,
    pub tables: usize,
}

fn check_dump_deadline(deadline: Instant) -> Result<(), EngineError> {
    if Instant::now() >= deadline {
        Err(EngineError::Timeout)
    } else {
        Ok(())
    }
}

fn dump_escape_id(id: &str) -> String {
    format!("\"{}\"", id.replace('"', "\"\""))
}

fn dump_cell(v: rusqlite::types::ValueRef<'_>) -> String {
    use rusqlite::types::ValueRef;
    match v {
        ValueRef::Null => "NULL".into(),
        ValueRef::Integer(i) => i.to_string(),
        ValueRef::Real(f) => dump_real(f),
        // Text may hold invalid UTF-8 (SQLite stores TEXT bytes verbatim);
        // those values are emitted as a byte-exact CAST instead of being
        // lossy-decoded.
        ValueRef::Text(t) => dump_text(t),
        ValueRef::Blob(b) => {
            let mut s = String::with_capacity(3 + b.len() * 2);
            s.push_str("X'");
            for byte in b {
                s.push_str(&format!("{byte:02x}"));
            }
            s.push('\'');
            s
        }
    }
}

fn dump_real(f: f64) -> String {
    if f.is_finite() {
        f.to_string()
    } else if f > 0.0 {
        "9e999".into()
    } else {
        "-9e999".into()
    }
}

fn dump_text(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(text) => dump_quote(text),
        Err(_) => {
            let mut s = String::with_capacity(17 + bytes.len() * 2);
            s.push_str("CAST(X'");
            for byte in bytes {
                s.push_str(&format!("{byte:02x}"));
            }
            s.push_str("' AS TEXT)");
            s
        }
    }
}

/// Quote a TEXT value so the dump re-imports it byte-for-byte.
///
/// Newline, carriage return and NUL cannot be embedded in a dump line as
/// literal bytes (NUL also ends SQLite's tokenizer), so they are emitted as
/// `char(10)`, `char(13)` and `char(0)` joined with `||`. Unlike shell.c's
/// `\n`/`\r` escape + `replace()` form, concatenation has no escape sequence
/// to collide with: a value that already contains the literal two-character
/// text `\n` stays that text on re-import.
fn dump_quote(text: &str) -> String {
    let mut segments: Vec<String> = Vec::new();
    let mut literal = String::new();
    for ch in text.chars() {
        match ch {
            '\'' => literal.push_str("''"),
            '\n' | '\r' | '\0' => {
                if !literal.is_empty() {
                    segments.push(format!("'{}'", std::mem::take(&mut literal)));
                }
                segments.push(format!("char({})", ch as u32));
            }
            _ => literal.push(ch),
        }
    }
    if !literal.is_empty() || segments.is_empty() {
        segments.push(format!("'{literal}'"));
    }
    segments.join("||")
}

/// Exact serialized width of a BLOB rendered in the D1/miniflare
/// byte-array shape (`[0,1,255]`), computed from the raw bytes without
/// materializing the array: each byte contributes its decimal digits
/// plus one separating comma, with the two array brackets.
fn blob_json_width(bytes: &[u8]) -> usize {
    let mut width = 2usize;
    for (i, byte) in bytes.iter().enumerate() {
        width += match byte {
            0..=9 => 1,
            10..=99 => 2,
            _ => 3,
        };
        if i != 0 {
            width += 1;
        }
    }
    width
}

/// Width contributed by one byte of valid UTF-8 JSON string content.
/// serde_json uses the short escapes for backspace, tab, line feed,
/// form feed, carriage return, quote and backslash; the other C0
/// controls are emitted as `\u00xx` (six bytes). Non-ASCII UTF-8
/// bytes are written unchanged.
fn json_string_byte_width(byte: u8) -> usize {
    match byte {
        0x08 | b'\t' | b'\n' | 0x0c | b'\r' | b'"' | b'\\' => 2,
        0x00..=0x1f => 6,
        _ => 1,
    }
}

fn json_string_run_width(bytes: &[u8]) -> usize {
    bytes.iter().map(|byte| json_string_byte_width(*byte)).sum()
}

/// Exact serialized width of TEXT after the wire's lossy UTF-8
/// conversion, including the surrounding quotes. Valid input is emitted
/// byte-for-byte apart from JSON escapes; malformed sequences are
/// replaced with U+FFFD using the same `Utf8Error` segmentation as
/// `String::from_utf8_lossy`. Computing this from the raw bytes avoids
/// cloning a wide value only to reject it after the row is serialized.
fn text_json_width(bytes: &[u8]) -> usize {
    let mut width = 2usize;
    let mut rest = bytes;
    loop {
        match std::str::from_utf8(rest) {
            Ok(valid) => {
                width += json_string_run_width(valid.as_bytes());
                return width;
            }
            Err(err) => {
                let valid_up_to = err.valid_up_to();
                width += json_string_run_width(&rest[..valid_up_to]);
                // U+FFFD is three UTF-8 bytes and is not JSON-escaped.
                width += 3;
                let invalid_len = err.error_len().unwrap_or(rest.len() - valid_up_to);
                rest = &rest[valid_up_to + invalid_len..];
            }
        }
    }
}

/// Convert one SQLite value into its wire JSON shape.
///
/// `budget` is the serialized headroom left for the rest of the row.
/// TEXT and BLOB widths are checked against `budget` *before* their
/// values are materialized: one SQL value can be nearly 32 MiB and one
/// row can repeat it up to SQLite's column limit, so cloning first
/// would amplify the process heap far past the serialized-size check.
/// The returned `usize` is the width already charged against `budget`
/// (zero for numbers and NULL, whose exact serialized length is counted
/// after the row is built).
fn value_to_json(
    v: rusqlite::types::ValueRef,
    budget: usize,
) -> Result<(serde_json::Value, usize), EngineError> {
    Ok(match v {
        rusqlite::types::ValueRef::Null => (serde_json::Value::Null, 0),
        rusqlite::types::ValueRef::Integer(i) => (serde_json::json!(i), 0),
        rusqlite::types::ValueRef::Real(f) => (serde_json::json!(f), 0),
        rusqlite::types::ValueRef::Text(t) => {
            let width = text_json_width(t);
            if width > budget {
                return Err(EngineError::Message(D1_RESULT_TOO_LARGE.into()));
            }
            (
                serde_json::Value::String(String::from_utf8_lossy(t).into_owned()),
                width,
            )
        }
        rusqlite::types::ValueRef::Blob(b) => {
            // miniflare convertRows: BLOB -> byte array
            let width = blob_json_width(b);
            if width > budget {
                return Err(EngineError::Message(D1_RESULT_TOO_LARGE.into()));
            }
            (
                serde_json::json!(b.iter().map(|x| *x).collect::<Vec<u8>>()),
                width,
            )
        }
    })
}

#[cfg(unix)]
fn lock_file_fd(f: &std::fs::File) -> libc::c_int {
    use std::os::unix::io::AsRawFd;
    f.as_raw_fd()
}

// ---------- Registry: in-process single-writer map + drop tombstone ----------

/// engines and tombstones share one lock: drop_db's marker->tombstone->evict
/// ->flag->rename and get()'s tombstone/marker check complete in the same critical section,
/// so there is no window between "removed" and "deleted" where the db can be reopened (T35c).
/// T37r: Registry key = (kind, databaseId). A D1 db and a Queue
/// db with the same id are two disjoint engine/db/marker namespaces.
pub type EngineKey = (crate::paths::ResourceKind, String);

#[derive(Default)]
struct RegistryState {
    engines: HashMap<EngineKey, Arc<RusqliteEngine>>,
    /// (kind,id) pairs already DROPped within this process; the on-disk `.dropped` marker is the persistent
    /// copy (after restart it is pre-filled by each of the two roots' scan_dropped_ids +
    /// the get() cold-path stat fallback).
    tombstones: HashSet<EngineKey>,
    /// T36: diagnostics view (`/internal/dbs`) -- per-db lease/position/state.
    diag: HashMap<EngineKey, DbDiag>,
    /// T36b: shutting down -- reject new get/claim (prevents the same process re-acquiring after release).
    closing: bool,
    /// RV-R71: single-flight cold opens. One in-progress open per key;
    /// same-key callers wait on the slot (with a deadline) instead of
    /// re-running claim/restore, and no caller holds the global lock
    /// while the object store is being talked to.
    opening: HashMap<EngineKey, Arc<OpenSlot>>,
    /// 2026-11-15: per-db bounded exponential backoff for restore failures (fail-closed cases such as
    /// corrupt snapshot/segment or sha mismatch): (consecutive failure count, next allowed retry time). Within the window
    /// `get` returns 503 directly and no longer re-fetches the snapshot/segments (before the fix every request for the same db
    /// re-downloaded and recomputed everything, 143 tight-loop iterations). Cleared on successful restore.
    restore_backoff: HashMap<EngineKey, (u32, std::time::Instant)>,
    /// D1 time travel: keys currently being restored in-process. While present, `get` fails
    /// closed (no cold open racing the restore) for both reads and writes.
    restoring: HashSet<EngineKey>,
}

/// Default base/cap of the restore-failure backoff: 1s, 2s, 4s ... capped at 5min.
pub const RESTORE_BACKOFF_BASE: std::time::Duration = std::time::Duration::from_secs(1);
pub const RESTORE_BACKOFF_MAX: std::time::Duration = std::time::Duration::from_secs(300);

/// RV-R71: how long a same-key waiter will wait for someone else's
/// in-flight cold open before failing closed with a retryable 503.
pub const ENGINE_OPEN_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// RV-R71: cloneable projection of an open failure shared with waiters.
#[derive(Clone, Debug)]
enum SharedOpenErr {
    Dropped,
    Unavailable(&'static str),
    Message(String),
}

impl SharedOpenErr {
    fn from_engine(e: &EngineError) -> Self {
        match e {
            EngineError::Dropped => Self::Dropped,
            EngineError::Unavailable(m) => Self::Unavailable(m),
            other => Self::Message(other.to_string()),
        }
    }
    fn into_engine(self) -> EngineError {
        match self {
            Self::Dropped => EngineError::Dropped,
            Self::Unavailable(m) => EngineError::Unavailable(m),
            Self::Message(m) => EngineError::Message(m),
        }
    }
}

/// RV-R71: the shared result cell of one in-flight cold open.
struct OpenSlot {
    done: Mutex<Option<Result<Arc<RusqliteEngine>, SharedOpenErr>>>,
    cv: std::sync::Condvar,
}

impl OpenSlot {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            done: Mutex::new(None),
            cv: std::sync::Condvar::new(),
        })
    }
    fn publish(&self, r: Result<Arc<RusqliteEngine>, SharedOpenErr>) {
        let mut g = self.done.lock().unwrap_or_else(|e| e.into_inner());
        if g.is_none() {
            *g = Some(r);
        }
        self.cv.notify_all();
    }
    /// Wait for the opener's result until `deadline`.
    fn wait(&self, deadline: std::time::Instant) -> Result<Arc<RusqliteEngine>, EngineError> {
        let mut g = self.done.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(r) = g.as_ref() {
                return r.clone().map_err(SharedOpenErr::into_engine);
            }
            let now = std::time::Instant::now();
            if now >= deadline {
                return Err(EngineError::Unavailable("database open timed out"));
            }
            let (ng, _) = self
                .cv
                .wait_timeout(g, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            g = ng;
        }
    }
}

/// RV-R71: removes the opening slot and wakes waiters even if the
/// opener panics (a forgotten slot would wedge the key forever).
struct OpenGuard<'a> {
    reg: &'a EngineRegistry,
    key: EngineKey,
    slot: Arc<OpenSlot>,
}

impl Drop for OpenGuard<'_> {
    fn drop(&mut self) {
        let mut st = self.reg.state.lock().unwrap_or_else(|e| e.into_inner());
        if st
            .opening
            .get(&self.key)
            .is_some_and(|s| Arc::ptr_eq(s, &self.slot))
        {
            st.opening.remove(&self.key);
        }
        drop(st);
        // No-op when the opener already published a real result.
        self.slot
            .publish(Err(SharedOpenErr::Unavailable("database open aborted")));
    }
}

/// Read-only size/shape snapshot of one D1 database (control-plane stats).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DbStats {
    pub database_bytes: i64,
    pub page_count: i64,
    pub page_size: i64,
    pub table_count: i64,
    pub tables: Vec<String>,
    pub index_count: i64,
    pub user_version: i64,
}

/// T36: read-only diagnostic entry (JSON camelCase -- the outward shape of `/internal/dbs`).
#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DbDiag {
    /// T37r: resource kind (`/internal/dbs` outputs `"kind":"d1"|"queue"`).
    pub kind: crate::paths::ResourceKind,
    pub database_id: String,
    pub epoch: u64,
    pub lsn: u64,
    pub expires_at_ms: u64,
    pub degraded: bool,
    pub fenced: bool,
    pub dropped: bool,
    /// T36b: the latest checkpoint was rejected for exceeding `snapshotMaxBytes`
    /// (this db's restore cost grows linearly with segment chain length, see section 4.5).
    pub snapshot_over_cap: bool,
    /// T36b: current segment chain length (lsn - snapshot.lsn) -- the number of segments
    /// a restore must replay; zeroed as the snapshot advances.
    pub chain_len: u64,
}

impl Drop for RusqliteEngine {
    fn drop(&mut self) {
        if self.fenced.load(Ordering::SeqCst) {
            crate::metrics::set_fenced_dbs_delta(-1);
        }
    }
}

/// T36: Registry is Clone (shares the same state/db_root; persist is only
/// assembled at startup -- `with_persister` returns a new instance that overrides the registry inside AppState,
/// semantics unchanged).
#[derive(Clone)]
pub struct EngineRegistry {
    state: std::sync::Arc<Mutex<RegistryState>>,
    /// D1 local root (`.../dbs`, T36 layout unchanged).
    db_root: PathBuf,
    /// T37r: Queue local root (`.../queues`, derived as a sibling of db_root).
    queue_root: PathBuf,
    k2_root: PathBuf,
    /// T36/T37r: object-store persistence surface -- one Persister per kind
    /// (object-key prefix and local root each bound), assembled when `[persistence]` != none.
    persist: Option<PersisterPair>,
    restore_backoff_base: std::time::Duration,
    restore_backoff_max: std::time::Duration,
    max_open_engines: usize,
    /// Issue #848: round-robin start kind for the aggregate orphan-GC budget.
    /// Rotating the start kind prevents a permanently busy kind from starving
    /// the queues of the other kinds when they share one per-round cap.
    orphan_gc_cursor: Arc<AtomicUsize>,
}

/// T37r: Persister pair split by kind -- D1 writes `db/{id}`/`dbs/`,
/// Queue writes `q/{id}`/`queues/`.
/// RV-R53.3: per-round bound on tombstoned-database GC — one round
/// never scans more than this many local markers, so a big backlog
/// can't wedge the periodic task.
pub const GC_TOMBSTONED_MAX_PER_ROUND: usize = 32;
/// RV-R53.3: how often the sweeper runs (constant per spec — the
/// retention bound that matters is already configured per Persister).
pub const GC_SWEEP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(300);

/// Issue #394: how often queued post-checkpoint orphan GC runs. Shorter than
/// the tombstone sweep so a busy writer's superseded segments and snapshots
/// are reclaimed continuously instead of accumulating for the process lifetime.
pub const ORPHAN_GC_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);

/// Issue #848: maximum number of queued databases examined in one orphan-GC
/// round across every resource kind. Per-database passes are already bounded
/// by [`crate::persist::MAX_GC_PASSES_PER_ROUND`], so this cap bounds the whole round.
pub const ORPHAN_GC_MAX_DATABASES_PER_ROUND: usize = 32;

/// RV-R53.3: counters from one bounded GC pass.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TombstoneGcReport {
    /// Local `.dropped` markers inspected this round.
    pub scanned: usize,
    /// Databases fully reclaimed this round (objects freed).
    pub reclaimed: usize,
    /// Total objects deleted.
    pub objects_freed: u64,
    /// Tombstones still inside retention or already empty.
    pub retained: usize,
    /// Per-database failures (isolated, retried next round).
    pub failures: usize,
}

#[derive(Clone)]
/// One Persister per resource kind -- D1 writes `db/{id}`/`dbs/`, Queue
/// `q/{id}`/`queues/`, K2 `s/{id}`/`streams/` (structural namespace separation).
pub struct PersisterPair {
    pub d1: std::sync::Arc<crate::persist::Persister>,
    pub queue: std::sync::Arc<crate::persist::Persister>,
    pub k2: std::sync::Arc<crate::persist::Persister>,
}

impl PersisterPair {
    fn for_kind(
        &self,
        kind: crate::paths::ResourceKind,
    ) -> &std::sync::Arc<crate::persist::Persister> {
        match kind {
            crate::paths::ResourceKind::D1 => &self.d1,
            crate::paths::ResourceKind::Queue => &self.queue,
            crate::paths::ResourceKind::K2 => &self.k2,
        }
    }
}

/// Upper bound on waiting for in-flight Arcs to be returned after an engine is removed (several times the default transaction budget;
/// deletion proceeds after a timeout -- flock/fd do not block unlink+rename).
const DROP_DRAIN: std::time::Duration = std::time::Duration::from_secs(10);

/// Default hard bound on open database engines in one shared `of-sql` process.
/// Each engine owns SQLite db/wal/shm descriptors plus the registry lock-file
/// descriptor. Entries not referenced by any in-flight operation
/// (`Arc::strong_count == 1`, meaning the registry map is the only owner) are
/// evicted to stay below this bound and are reopened lazily on the next use.
pub const MAX_OPEN_ENGINES: usize = 512;

impl EngineRegistry {
    pub fn new(db_root: PathBuf) -> Self {
        let queue_root = paths::queue_root_for(&db_root);
        // Startup sweep of .trash (already-tombstoned debris left by a previous crash),
        // and pre-fill the in-memory tombstone set from on-disk .dropped markers -- the two
        // roots are scanned separately, and tombstone keys carry kind (a D1 drop of the same id does not
        // affect Queue).
        paths::sweep_trash(&db_root);
        paths::sweep_trash(&queue_root);
        let k2_root = paths::k2_root_for(&db_root);
        paths::sweep_trash(&k2_root);
        let tombstones: HashSet<EngineKey> = paths::scan_dropped_ids(&db_root)
            .into_iter()
            .map(|id| (crate::paths::ResourceKind::D1, id))
            .chain(
                paths::scan_dropped_ids(&queue_root)
                    .into_iter()
                    .map(|id| (crate::paths::ResourceKind::Queue, id)),
            )
            .chain(
                paths::scan_dropped_ids(&k2_root)
                    .into_iter()
                    .map(|id| (crate::paths::ResourceKind::K2, id)),
            )
            .collect();
        Self {
            state: std::sync::Arc::new(Mutex::new(RegistryState {
                engines: HashMap::new(),
                tombstones,
                diag: HashMap::new(),
                closing: false,
                opening: HashMap::new(),
                restore_backoff: HashMap::new(),
                restoring: HashSet::new(),
            })),
            db_root,
            queue_root,
            k2_root,
            persist: None,
            restore_backoff_base: RESTORE_BACKOFF_BASE,
            restore_backoff_max: RESTORE_BACKOFF_MAX,
            max_open_engines: MAX_OPEN_ENGINES,
            orphan_gc_cursor: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Override the restore-failure backoff parameters (tests and operational tuning).
    pub fn with_restore_backoff(
        mut self,
        base: std::time::Duration,
        max: std::time::Duration,
    ) -> Self {
        self.restore_backoff_base = base;
        self.restore_backoff_max = max;
        self
    }

    /// Override the open-engine cap (tests and operational tuning). The cap is
    /// a hard bound for concurrent live engines; idle cached engines are the
    /// eviction victims, so normal single-database use is unaffected.
    pub fn with_max_open_engines(mut self, max: usize) -> Self {
        self.max_open_engines = max.max(1);
        self
    }

    /// Detach registry-owned idle engines until `engines <= engine_slots`.
    /// A strong count of one means the map itself is the only Arc owner; such
    /// an engine cannot be inside a query or commit. Busy engines are never
    /// evicted underneath a caller. The detached Arcs are returned so the
    /// caller drops them after releasing the registry lock: closing SQLite can
    /// perform file I/O and must not serialize unrelated cold opens.
    fn detach_idle_engines_locked(
        state: &mut RegistryState,
        engine_slots: usize,
    ) -> Vec<(EngineKey, Arc<RusqliteEngine>)> {
        let mut detached = Vec::new();
        while state.engines.len() > engine_slots {
            let victim = state
                .engines
                .iter()
                .find(|(_, engine)| Arc::strong_count(*engine) == 1)
                .map(|(key, _)| key.clone());
            let Some(victim) = victim else {
                break;
            };
            if let Some(engine) = state.engines.remove(&victim) {
                tracing::debug!(kind = ?victim.0, db = %victim.1, "evicted idle database engine");
                detached.push((victim, engine));
            }
        }
        detached
    }

    /// Record a restore failure and return this backoff duration (base*2^(n-1), capped at max).
    fn note_restore_failure(&self, key: &EngineKey) -> (u32, std::time::Duration) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let n = state
            .restore_backoff
            .get(key)
            .map(|(n, _)| n.saturating_add(1))
            .unwrap_or(1);
        let shift = (n - 1).min(20);
        let wait = self
            .restore_backoff_base
            .saturating_mul(1u32 << shift)
            .min(self.restore_backoff_max);
        state
            .restore_backoff
            .insert(key.clone(), (n, std::time::Instant::now() + wait));
        (n, wait)
    }

    /// T36/T37r: install the persistence surface (called at service startup; not installed for the none backend).
    /// Persisters for both kinds must be installed together -- installing only D1 would make queue
    /// silently take the pure-local path (rejected by the fail-closed principle on persistence gaps).
    pub fn with_persisters(mut self, pair: PersisterPair) -> Self {
        self.persist = Some(pair);
        self
    }

    /// kind -> local root.
    fn root_for(&self, kind: crate::paths::ResourceKind) -> &Path {
        match kind {
            crate::paths::ResourceKind::D1 => &self.db_root,
            crate::paths::ResourceKind::Queue => &self.queue_root,
            crate::paths::ResourceKind::K2 => &self.k2_root,
        }
    }

    /// Number of engines currently cached in the registry. Exposed for
    /// capacity tests and operator diagnostics; the value can change immediately
    /// after it is read.
    pub fn open_engine_count(&self) -> usize {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.engines.len()
    }

    /// Ids of engines of `kind` currently held in memory. After a restart
    /// (or idle eviction) this is empty even though the databases persist
    /// on disk; sweeps that must reach every database use
    /// `ids_including_persisted` / `persisted_ids` instead.
    fn open_ids(&self, kind: crate::paths::ResourceKind) -> Vec<String> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state
            .engines
            .keys()
            .filter(|(k, _)| *k == kind)
            .map(|(_, id)| id.clone())
            .collect()
    }

    /// T36: diagnostics snapshot (read-only, for the auth-protected endpoint).
    /// Queue engines currently owned by this service, including fsync-only mode.
    pub fn queue_ids(&self) -> Vec<String> {
        self.open_ids(crate::paths::ResourceKind::Queue)
    }

    /// Issue #625: K2 stream engines currently owned by this service (open in
    /// memory only -- persisted-but-not-reopened streams are not listed;
    /// see [`Self::k2_ids_including_persisted`]).
    pub fn k2_ids(&self) -> Vec<String> {
        self.open_ids(crate::paths::ResourceKind::K2)
    }

    /// Ids of `kind` with a persisted leaf under the kind's local root
    /// ([`crate::paths::scan_persisted_ids`]), minus tombstoned ids. The
    /// filesystem scan runs without the registry lock held.
    pub fn persisted_ids(&self, kind: crate::paths::ResourceKind) -> Vec<String> {
        let mut ids = crate::paths::scan_persisted_ids(self.root_for(kind), kind);
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        ids.retain(|id| !state.tombstones.contains(&(kind, id.clone())));
        ids
    }

    /// Sorted union of open and persisted ids of `kind`, minus tombstoned
    /// ids. The K2 TTL reaper uses this so a stream that exists only on
    /// disk -- never reopened since a restart, or evicted while idle -- is
    /// still reached; opening it for the sweep is the normal cold-open
    /// path. (The HTTP DLQ sweeper instead reopens persisted queues via
    /// `persisted_ids` and then sweeps the open set, keeping its per-tick
    /// work bounded by the open-engine cap.)
    fn ids_including_persisted(&self, kind: crate::paths::ResourceKind) -> Vec<String> {
        let mut ids: std::collections::BTreeSet<String> = self.open_ids(kind).into_iter().collect();
        ids.extend(self.persisted_ids(kind));
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        ids.retain(|id| !state.tombstones.contains(&(kind, id.clone())));
        ids.into_iter().collect()
    }

    /// Issue #625: every K2 stream this service owns, open or persisted.
    /// The periodic TTL reaper sweeps exactly these ids.
    pub fn k2_ids_including_persisted(&self) -> Vec<String> {
        self.ids_including_persisted(crate::paths::ResourceKind::K2)
    }

    pub fn diagnostics(&self) -> Vec<DbDiag> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<DbDiag> = state.diag.values().cloned().collect();
        // T36b: enrich with live engines (degraded/over_cap/chain_len change
        // with commits; the diag map is snapshotted only once at claim time).
        for d in out.iter_mut() {
            if let Some(e) = state.engines.get(&(d.kind, d.database_id.clone())) {
                d.degraded = e.is_degraded();
                d.fenced = d.fenced || e.is_fenced();
                d.snapshot_over_cap = e.snapshot_over_cap.load(Ordering::SeqCst);
                if let Some(cl) = e.chain_len() {
                    d.chain_len = cl;
                }
            }
        }
        out
    }

    /// Get (or lazily open) the write handle for databaseId. Repeated opens of the same (kind,id)
    /// go through the same handle; duplicate opens across processes fail closed via flock; a DROPped
    /// (kind,id) is rejected forever (the other kind is unaffected).
    /// T36: with persistence on, a cold open = manifest claim (lease claim/
    /// takeover/tombstone/held-elsewhere) -> snapshot+segment restore if needed -> install lease.
    /// A fenced engine self-heals via the same cold path after being removed under the lock.
    pub fn get(
        &self,
        kind: crate::paths::ResourceKind,
        database_id: &str,
    ) -> Result<Arc<RusqliteEngine>, EngineError> {
        self.get_until(
            kind,
            database_id,
            std::time::Instant::now() + ENGINE_OPEN_WAIT,
        )
    }

    /// RV-R71: single-flight cold open. The global state lock is only
    /// held for map bookkeeping — never across claim / S3 restore — so
    /// a slow restore of one database cannot block cached or other
    /// cold databases. Same-key callers share the opener's result and
    /// wait at most until `wait_deadline` (then 503, retryable). A
    /// failed open clears the slot, so the next call retries cleanly.
    pub fn get_until(
        &self,
        kind: crate::paths::ResourceKind,
        database_id: &str,
        wait_deadline: std::time::Instant,
    ) -> Result<Arc<RusqliteEngine>, EngineError> {
        let key: EngineKey = (kind, database_id.into());
        let evicted;
        let slot = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            // T36b: shutting down -- all new access is rejected as 503.
            if state.closing {
                return Err(EngineError::Unavailable("service shutting down"));
            }
            // D1 time travel: a restore is rebuilding this database underneath the writer.
            // Reads and writes both fail closed (retryable) until the restore publishes and
            // the key clears; opening a fresh engine here would race the flock/manifest CAS.
            if state.restoring.contains(&key) {
                return Err(EngineError::Unavailable("time travel restore in progress"));
            }
            if let Some(e) = state.engines.get(&key) {
                if e.is_fenced() {
                    state.engines.remove(&key);
                } else {
                    return Ok(e.clone());
                }
            }
            // The tombstone check is under the lock: serialized with drop_db's marker/tombstone writes.
            if state.tombstones.contains(&key)
                || paths::marker_exists(self.root_for(kind), database_id)
                    .map_err(|e| EngineError::Message(format!("tombstone check: {e}")))?
            {
                state.tombstones.insert(key.clone());
                if let Some(d) = state.diag.get_mut(&key) {
                    d.dropped = true;
                    d.fenced = true;
                }
                return Err(EngineError::Dropped);
            }
            if let Some(existing) = state.opening.get(&key).cloned() {
                drop(state);
                return existing.wait(wait_deadline);
            }
            // Within the restore-failure backoff window: 503 directly (fail closed, no repeated download).
            if let Some((_, until)) = state.restore_backoff.get(&key) {
                if std::time::Instant::now() < *until {
                    return Err(EngineError::Unavailable(
                        "database restore failing; backing off",
                    ));
                }
            }
            // Reserve capacity before becoming the opener. In-flight openings
            // count against the cap even though they are not engines yet;
            // otherwise two cold opens started at cap-1 can both overshoot it.
            let openings_after_this = state.opening.len().saturating_add(1);
            if openings_after_this > self.max_open_engines {
                return Err(EngineError::Unavailable("database engine registry full"));
            }
            let engine_slots = self.max_open_engines - openings_after_this;
            evicted = Self::detach_idle_engines_locked(&mut state, engine_slots);
            if state.engines.len() > engine_slots {
                return Err(EngineError::Unavailable("database engine registry full"));
            }
            let slot = OpenSlot::new();
            state.opening.insert(key.clone(), slot.clone());
            slot
        };
        // We are the opener. Install the cleanup guard before any fallible or
        // panicking eviction work so the opening slot can never wedge the key.
        let _guard = OpenGuard {
            reg: self,
            key: key.clone(),
            slot: slot.clone(),
        };
        // Take each victim's in-memory timeline tail before dropping it. The
        // upload itself happens after the engine is closed: holding the SQLite
        // lock fd across a store round trip could make an immediate reopen of
        // the evicted database fail on its own predecessor. Taking the Vec is
        // intentional -- this is the engine's final chance to flush it.
        let mut timeline_tails = Vec::new();
        for (key, engine) in &evicted {
            let mut inner = engine.inner.lock().unwrap_or_else(|e| e.into_inner());
            if inner.timeline.is_empty() {
                continue;
            }
            if let Some(slot) = inner.persist.as_ref() {
                timeline_tails.push((
                    key.1.clone(),
                    slot.persister.clone(),
                    std::mem::take(&mut inner.timeline),
                ));
            } else {
                inner.timeline.clear();
            }
        }
        // SQLite close and lock-file release can touch the filesystem. Keep
        // them outside the registry critical section (the detach decision was
        // already made atomically inside it).
        drop(evicted);
        if !timeline_tails.is_empty() {
            let flush_deadline = Instant::now() + EVICTION_TIMELINE_FLUSH_BUDGET;
            for (database_id, persister, entries) in timeline_tails {
                if Instant::now() >= flush_deadline {
                    break;
                }
                if let Err(e) =
                    persister.upload_timeline_until(&database_id, &entries, Some(flush_deadline))
                {
                    tracing::warn!(db = %database_id, error = %e,
                        "evicted engine timeline flush failed; dropping the tail");
                }
            }
        }
        let opened = self.open_claimed(kind, database_id);
        let result = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            match opened {
                Err(EngineError::Dropped) => {
                    state.tombstones.insert(key.clone());
                    if let Some(d) = state.diag.get_mut(&key) {
                        d.dropped = true;
                        d.fenced = true;
                    }
                    Err(EngineError::Dropped)
                }
                Err(e) => Err(e),
                // A DROP or shutdown raced the (lock-free) open: the
                // fresh engine is discarded, never published. DROP's
                // manifest tombstone already fenced its lease.
                Ok(_) if state.tombstones.contains(&key) => Err(EngineError::Dropped),
                Ok(_) if state.closing => Err(EngineError::Unavailable("service shutting down")),
                Ok((e, diag)) => {
                    state.restore_backoff.remove(&key);
                    if let Some(d) = diag {
                        state.diag.insert(key.clone(), d);
                    }
                    state.engines.insert(key.clone(), e.clone());
                    Ok(e)
                }
            }
        };
        slot.publish(match &result {
            Ok(e) => Ok(e.clone()),
            Err(e) => Err(SharedOpenErr::from_engine(e)),
        });
        result
    }

    /// Cold open (**without holding the global lock**): persistence -> claim/restore/install.
    /// Returns the engine and the diag entry to be written (published by the caller under the lock).
    /// T37r: kind decides the Persister (object-key prefix) and the local root.
    fn open_claimed(
        &self,
        kind: crate::paths::ResourceKind,
        database_id: &str,
    ) -> Result<(Arc<RusqliteEngine>, Option<DbDiag>), EngineError> {
        let Some(p) = self.persist.as_ref().map(|pp| pp.for_kind(kind).clone()) else {
            return Ok((
                Arc::new(RusqliteEngine::open(self.root_for(kind), database_id)?),
                None,
            ));
        };
        let outcome = p.claim(database_id).map_err(|e| {
            crate::metrics::persistence_failure("claim");
            match e {
                crate::persist::PersistError::Tombstoned => EngineError::Dropped,
                crate::persist::PersistError::HeldByOther => {
                    EngineError::Unavailable("database lease held by another writer")
                }
                crate::persist::PersistError::Store(se) => match se {
                    of_objstore::StoreError::Unavailable { .. } => {
                        EngineError::Unavailable("persistence unavailable")
                    }
                    _ => EngineError::Message(format!("claim: {se}")),
                },
                other => EngineError::Message(format!("claim: {other}")),
            }
        })?;
        let (mut handle, restore) = match outcome {
            crate::persist::ClaimOutcome::Ready { handle, restore } => (handle, restore),
            crate::persist::ClaimOutcome::HeldByOther { .. } => {
                return Err(EngineError::Unavailable(
                    "database lease held by another writer",
                ));
            }
            crate::persist::ClaimOutcome::Tombstoned => {
                // Persistence-layer tombstone -> write the local marker too (offline opens are likewise refused);
                // the in-memory tombstone is added by the caller under the lock.
                let _ = paths::write_marker(self.root_for(kind), database_id);
                return Err(EngineError::Dropped);
            }
        };
        if let Some(plan) = &restore {
            // RV-R31 #5: during restore the lease is renewed every half period -- pass &mut
            // handle; a renewal failure aborts the restore (fail closed, the db is not opened).
            p.restore(database_id, plan, &mut handle).map_err(|e| {
                crate::metrics::persistence_failure("restore");
                // Only "data corruption / verification mismatch" failures enter bounded backoff: they do not self-heal,
                // retrying merely repeats the download; transient store/renewal errors keep retrying immediately.
                if matches!(e, crate::persist::PersistError::Corrupt(_)) {
                    let (n, wait) = self.note_restore_failure(&(kind, database_id.to_string()));
                    crate::metrics::restore_corrupt_backoff();
                    tracing::error!(
                        db = %database_id,
                        kind = ?kind,
                        error = %e,
                        consecutive_failures = n,
                        backoff_ms = wait.as_millis() as u64,
                        "restore failed closed (corrupt snapshot/segment); backing off — see ops runbook"
                    );
                } else {
                    tracing::warn!(db = %database_id, error = %e, "restore failed");
                }
                EngineError::Unavailable("database restore failed")
            })?;
        }
        let e = Arc::new(RusqliteEngine::open_opts(
            self.root_for(kind),
            database_id,
            true,
        )?);
        e.install_persistence(handle.clone(), p.clone());
        let diag = DbDiag {
            kind,
            database_id: database_id.into(),
            epoch: handle.epoch,
            lsn: handle.lsn,
            expires_at_ms: handle.expires_at_ms,
            degraded: false,
            fenced: false,
            dropped: false,
            snapshot_over_cap: false,
            chain_len: handle
                .lsn
                .saturating_sub(handle.snapshot.as_ref().map(|s| s.lsn).unwrap_or(0)),
        };
        Ok((e, Some(diag)))
    }

    /// T36b: shutdown starting point -- from then on `get()` always returns `Unavailable` (on top of the section 4.3 read
    /// rule: shutdown stops service). diag keeps its last state for queries during shutdown.
    pub fn begin_shutdown(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.closing = true;
    }

    /// T36b: gracefully release all held leases -- CAS `expires_at=
    /// now` under the inner lock, each engine fails independently (warn and continue), total time bounded by `deadline`
    /// (one store round trip per db, stop at the deadline -- remaining dbs wait for their leases to expire naturally).
    pub fn release_leases(&self, deadline: std::time::Instant) {
        let engines: Vec<(EngineKey, Arc<RusqliteEngine>)> = {
            let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state
                .engines
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        };
        for (key, e) in engines {
            if std::time::Instant::now() >= deadline {
                tracing::warn!(remaining = ?key, "lease release deadline reached; skip rest");
                break;
            }
            e.release_lease();
        }
    }

    /// T36: remove a fenced engine (called by wire after Fenced -- the next get goes through the
    /// recovery path). diag is marked fenced.
    pub fn evict_fenced(&self, kind: crate::paths::ResourceKind, database_id: &str, epoch: u64) {
        let key: EngineKey = (kind, database_id.into());
        let mut state = self.state.lock().unwrap();
        if let Some(e) = state.engines.get(&key) {
            if e.is_fenced() {
                state.engines.remove(&key);
            }
        }
        let d = state.diag.entry(key).or_insert(DbDiag {
            kind,
            database_id: database_id.into(),
            epoch,
            lsn: 0,
            expires_at_ms: 0,
            degraded: false,
            fenced: false,
            dropped: false,
            snapshot_over_cap: false,
            chain_len: 0,
        });
        if !d.fenced {
            d.fenced = true;
        }
    }

    /// DROP (T35b interface / T35c concurrency-safe rewrite).
    ///
    /// Atomic section under the lock: write the persistent marker -> set the in-memory tombstone -> remove the engine and set its
    /// dropped flag -> atomically rename the leaf directory into `{db_root}/.trash/`.
    /// D1 time travel: evict the cached engine for `(kind,id)` and block cold opens until
    /// [`Self::end_time_travel`] clears the key. Returns the evicted engine so the caller can
    /// release its lease (timeline tail flush + force fence) and drain in-flight Arcs before
    /// the restore takes the local flock. Fails closed while a cold open is in flight (the
    /// opener would publish a pre-restore engine after the eviction) or a restore is already
    /// running -- both retryable.
    pub fn begin_time_travel(
        &self,
        kind: crate::paths::ResourceKind,
        database_id: &str,
    ) -> Result<Option<Arc<RusqliteEngine>>, EngineError> {
        crate::paths::validate_database_id(database_id)
            .map_err(|_| EngineError::Message("invalid database id".into()))?;
        let key: EngineKey = (kind, database_id.into());
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.closing {
            return Err(EngineError::Unavailable("service shutting down"));
        }
        if state.tombstones.contains(&key) {
            return Err(EngineError::Dropped);
        }
        if state.restoring.contains(&key) {
            return Err(EngineError::Unavailable(
                "time travel restore already in progress",
            ));
        }
        if state.opening.contains_key(&key) {
            return Err(EngineError::Unavailable("database open in flight; retry"));
        }
        state.restoring.insert(key.clone());
        Ok(state.engines.remove(&key))
    }

    /// D1 time travel: clear the restoring gate. MUST be called on every outcome path after
    /// [`Self::begin_time_travel`] succeeded -- the next `get` cold-opens at the restored epoch.
    pub fn end_time_travel(&self, kind: crate::paths::ResourceKind, database_id: &str) {
        let key: EngineKey = (kind, database_id.into());
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.restoring.remove(&key);
    }

    /// Object-store persister for `kind`, when `[persistence]` is configured.
    pub fn persister_for(
        &self,
        kind: crate::paths::ResourceKind,
    ) -> Option<std::sync::Arc<crate::persist::Persister>> {
        self.persist.as_ref().map(|pp| pp.for_kind(kind).clone())
    }

    /// Outside the lock: bounded wait for in-flight Arcs to be returned (DROP_DRAIN), then remove_dir_all.
    /// Failure in any phase: marker/tombstone are already committed, retry resumes safely (idempotent).
    /// Ok(false) only when the id never existed and is not tombstoned.
    pub fn drop_db(
        &self,
        kind: crate::paths::ResourceKind,
        database_id: &str,
    ) -> Result<bool, EngineError> {
        crate::paths::validate_database_id(database_id)
            .map_err(|_| EngineError::Message("invalid database id".into()))?;

        // T36 section 7: first CAS the manifest tombstone (fencing every leased/expired
        // writer), then clean up locally on success. Failure -> retryable error, nothing deleted locally
        // (the control plane DROP op is redispatched). Idempotent: already tombstoned passes straight through.
        // T37r: tombstone/marker/removal are all split by kind -- a db of the same id in the other
        // kind is unaffected.
        if let Some(p) = self.persist.as_ref().map(|pp| pp.for_kind(kind)) {
            p.tombstone(database_id).map_err(|e| {
                crate::metrics::persistence_failure("tombstone");
                match e {
                    crate::persist::PersistError::Store(of_objstore::StoreError::Unavailable {
                        ..
                    }) => EngineError::Unavailable("manifest tombstone failed"),
                    other => EngineError::Message(format!("manifest tombstone: {other}")),
                }
            })?;
        }

        let root = self.root_for(kind);
        let key: EngineKey = (kind, database_id.into());
        let (evicted, existed);
        {
            let mut state = self.state.lock().unwrap();
            let tombstoned = state.tombstones.contains(&key)
                || paths::marker_exists(root, database_id)
                    .map_err(|e| EngineError::Message(format!("drop tombstone check: {e}")))?;
            if !tombstoned {
                // Write the persistent marker first -- on failure return before any state changes.
                paths::write_marker(root, database_id)
                    .map_err(|e| EngineError::Message(format!("drop marker: {e}")))?;
                state.tombstones.insert(key.clone());
                if let Some(d) = state.diag.get_mut(&key) {
                    d.dropped = true;
                    d.fenced = true;
                }
            }
            let engine = state.engines.remove(&key);
            if let Some(e) = &engine {
                // Set the flag in the same critical section: from then on this engine's new batches and its pre-commit final check
                // are rejected.
                e.dropped.store(true, Ordering::SeqCst);
            }
            // leaf -> .trash/{id}-{nonce} (atomic rename on the same filesystem). Missing
            // leaf: not "half deleted"; it means the db file was never created or has already gone into .trash/ or been deleted.
            let leaf = crate::paths::derive_db_dir_readonly(root, database_id)
                .map_err(|e| EngineError::Message(format!("drop path derive: {e}")))?;
            let mut trashed = false;
            if let Some(leaf) = leaf {
                let tdir = paths::ensure_trash_dir(root)
                    .map_err(|e| EngineError::Message(format!("drop trash dir: {e}")))?;
                let nonce = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos();
                let dest = tdir.join(format!("{database_id}-{nonce}"));
                std::fs::rename(&leaf, &dest)
                    .map_err(|e| EngineError::Message(format!("drop rename to trash: {e}")))?;
                trashed = true;
            }
            existed = engine.is_some() || trashed;
            // `dropped` reports whether this call deleted an entity -- a retry on an already
            // tombstoned id returns false idempotently (consistent with the T35b contract), and the tombstone still
            // holds: any later get() is always Dropped.
            evicted = engine;
        } // lock released: the tombstone is in effect, get() is always Dropped from this moment on

        if let Some(e) = evicted {
            // In-flight requests may still hold an Arc -- wait for it to be returned with a bound, never indefinitely.
            // The blocking sleep happens only on the caller's spawn_blocking worker thread.
            let deadline = std::time::Instant::now() + DROP_DRAIN;
            while Arc::strong_count(&e) > 1 && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            drop(e);
        }
        // Remove .trash as a whole (including leftovers from drain timeout; the next drop/restart sweep is the backstop).
        if let Ok(tdir) = paths::ensure_trash_dir(root) {
            if let Ok(entries) = std::fs::read_dir(&tdir) {
                for e in entries.flatten() {
                    if e.file_name().to_string_lossy().starts_with(database_id) {
                        std::fs::remove_dir_all(e.path()).map_err(|e| {
                            EngineError::Message(format!("drop remove_dir_all: {e}"))
                        })?;
                    }
                }
            }
        }
        // The tombstone is permanent from here on: drop the database's
        // metric series (in-flight holders may recreate them once by
        // emitting after this point; the cap bounds that residue).
        crate::metrics::forget_database(database_id);
        Ok(existed)
    }

    /// RV-R53.3: one bounded tombstone-GC pass over the local
    /// `.dropped` markers of EVERY kind. For each id whose tombstone
    /// aged past `retention_ms` the Persister reclaims the object
    /// prefix; the LOCAL marker stays — it is the permanent
    /// open-refusal record, and a finished reclaim makes later rounds
    /// a cheap no-manifest no-op. Per-database failures are isolated
    /// (logged + counted, never block the rest) and the whole round is
    /// bounded by [`GC_TOMBSTONED_MAX_PER_ROUND`].
    pub fn gc_tombstoned_round(&self) -> TombstoneGcReport {
        let mut out = TombstoneGcReport::default();
        let Some(pair) = &self.persist else {
            return out;
        };
        'outer: for kind in [
            crate::paths::ResourceKind::D1,
            crate::paths::ResourceKind::Queue,
            crate::paths::ResourceKind::K2,
        ] {
            let root = self.root_for(kind);
            for id in crate::paths::scan_gc_pending_ids(root) {
                if out.scanned >= GC_TOMBSTONED_MAX_PER_ROUND {
                    break 'outer;
                }
                out.scanned += 1;
                match pair.for_kind(kind).gc_tombstoned(&id) {
                    Ok(crate::persist::GcTombstonedOutcome::Reclaimed(freed)) => {
                        out.reclaimed += 1;
                        out.objects_freed += freed;
                        crate::metrics::forget_database(&id);
                        // best-effort sentinel; a failed write only means one more rescan next round,
                        // idempotent and cheap.
                        let _ = crate::paths::write_gc_done(root, &id);
                        tracing::info!(
                            kind = ?kind,
                            database = %id,
                            freed,
                            "tombstoned database reclaimed past retention"
                        );
                    }
                    Ok(crate::persist::GcTombstonedOutcome::Empty) => {
                        out.reclaimed += 1;
                        crate::metrics::forget_database(&id);
                        let _ = crate::paths::write_gc_done(root, &id);
                    }
                    Ok(crate::persist::GcTombstonedOutcome::Retained) => {
                        out.retained += 1;
                    }
                    Err(e) => {
                        out.failures += 1;
                        tracing::warn!(
                            kind = ?kind,
                            database = %id,
                            %e,
                            "tombstoned gc failed — retried next round"
                        );
                    }
                }
            }
        }
        crate::metrics::tombstone_gc_round(out.reclaimed, out.objects_freed, out.failures);
        out
    }

    /// Issues #394/#848: drain a bounded share of the queued post-checkpoint
    /// orphan GC of every kind.
    ///
    /// Checkpoints only queue database ids; this round reads each current manifest
    /// and runs the bounded, rate-limited pass loop off the writer lock. At most
    /// [`ORPHAN_GC_MAX_DATABASES_PER_ROUND`] queued databases are examined
    /// across all kinds; the rest stay queued for later rounds. The
    /// starting kind rotates so a busy kind cannot starve the other kinds of the
    /// shared budget.
    pub fn gc_orphans_round(&self) -> crate::persist::OrphanGcRoundReport {
        let mut out = crate::persist::OrphanGcRoundReport::default();
        let Some(pair) = &self.persist else {
            return out;
        };
        const KINDS: [crate::paths::ResourceKind; 3] = [
            crate::paths::ResourceKind::D1,
            crate::paths::ResourceKind::Queue,
            crate::paths::ResourceKind::K2,
        ];
        let start = self.orphan_gc_cursor.fetch_add(1, Ordering::Relaxed) % KINDS.len();
        let mut remaining = ORPHAN_GC_MAX_DATABASES_PER_ROUND;
        for offset in 0..KINDS.len() {
            let kind = KINDS[(start + offset) % KINDS.len()];
            let rep = pair.for_kind(kind).gc_pending_orphans(remaining);
            out.databases += rep.databases;
            out.deleted += rep.deleted;
            out.failed += rep.failed;
            out.requeued += rep.requeued;
            remaining = remaining.saturating_sub(rep.databases);
        }
        crate::metrics::orphan_gc_round(out.deleted, out.failed, out.requeued);
        out
    }

    /// Test probe: whether the id is tombstoned (in-memory set or on-disk marker).
    /// Concurrency tests use it to decide "DROP has completed", after which get() must always fail.
    #[doc(hidden)]
    pub fn state_tombstoned_for_test(
        &self,
        kind: crate::paths::ResourceKind,
        database_id: &str,
    ) -> bool {
        let state = self.state.lock().unwrap();
        state.tombstones.contains(&(kind, database_id.into()))
            || paths::marker_exists(self.root_for(kind), database_id).unwrap_or(false)
    }
}

#[cfg(test)]
mod memory_pragma_tests {
    use super::*;
    use std::time::Duration;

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
            query_source: crate::qstats::QuerySource::Worker,
        }
    }

    /// (temp_store, cache_size, temp.cache_size, cache_spill, hard_heap_limit)
    /// read directly off the connection under the internal bypass.
    /// SQLite pragma codes: temp_store 1 = FILE, 2 = MEMORY.
    fn pragma_values(e: &RusqliteEngine) -> (i64, i64, i64, i64, i64) {
        let inner = e.inner.lock().unwrap();
        inner.internal.set(true);
        let read = |sql: &str| {
            inner
                .conn
                .query_row(sql, [], |r| r.get::<_, i64>(0))
                .unwrap_or_else(|err| panic!("{sql}: {err}"))
        };
        let values = (
            read("PRAGMA temp_store"),
            read("PRAGMA cache_size"),
            read("PRAGMA temp.cache_size"),
            read("PRAGMA cache_spill"),
            read("PRAGMA hard_heap_limit"),
        );
        inner.internal.set(false);
        values
    }

    fn assert_memory_pragmas(e: &RusqliteEngine) {
        let (temp_store, cache_size, temp_cache_size, cache_spill, hard_heap_limit) =
            pragma_values(e);
        assert_eq!(temp_store, 1, "temp_store must be FILE, not MEMORY");
        assert_eq!(cache_size, SQLITE_CACHE_KIB);
        assert_eq!(temp_cache_size, SQLITE_CACHE_KIB);
        assert_ne!(cache_spill, 0, "cache spill must be on");
        assert_eq!(hard_heap_limit, SQLITE_HARD_HEAP_LIMIT_BYTES);
    }

    #[test]
    fn writable_open_bounds_temp_btrees_to_file() {
        let tmp = tempfile::tempdir().unwrap();
        let e = RusqliteEngine::open_file(&tmp.path().join("db.sqlite"), "db").unwrap();
        assert_memory_pragmas(&e);
    }

    #[test]
    fn immutable_open_bounds_temp_btrees_to_file() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("db.sqlite");
        {
            let e = RusqliteEngine::open_file(&path, "db").unwrap();
            e.query_batch_sync(
                &[stmt("CREATE TABLE t(a)")],
                &ctx(),
                ResultsFormat::ArrayOfObjects,
            )
            .unwrap();
        }
        let e = RusqliteEngine::open_immutable(&path, "db", 1, 1).unwrap();
        assert_memory_pragmas(&e);
    }
}

#[cfg(test)]
mod text_budget_tests {
    use super::*;

    #[test]
    fn text_width_matches_serialized_lossy_text() {
        assert_eq!(text_json_width(b""), 2);
        assert_eq!(text_json_width(b"abc"), 5);
        assert_eq!(text_json_width(b"a\nb"), 6);
        assert_eq!(text_json_width(b"\0"), 8);
        assert_eq!(text_json_width(b"\xff"), 5);

        let cases: [&[u8]; 13] = [
            b"plain",
            b"quote\"slash\\",
            b"\t\n\r\x08\x0c",
            b"\x00\x01\x1f",
            "\u{2603}".as_bytes(),
            b"\xff",
            b"\xff\xff",
            b"\xf0\x9f",
            b"\xf0\x9fabc",
            b"\xe2\x82",
            b"\xed\xa0\x80",
            b"\xf0(\x8c\xbc",
            b"valid\xffthen\xf0\x9fend",
        ];
        for bytes in cases {
            let expected = serde_json::to_string(&String::from_utf8_lossy(bytes))
                .unwrap()
                .len();
            assert_eq!(text_json_width(bytes), expected, "{bytes:?}");
        }
    }

    #[test]
    fn text_over_budget_is_rejected_before_cloning() {
        let text = vec![b'a'; 1024];
        let err = value_to_json(rusqlite::types::ValueRef::Text(&text), 10).unwrap_err();
        assert_eq!(err.wire_message(), D1_RESULT_TOO_LARGE);
    }

    #[test]
    fn text_escape_expansion_counts_against_budget() {
        // Four NUL bytes are only four raw bytes, but serialize as four
        // six-byte unicode escapes. A budget that fits the raw string must
        // still reject the expanded JSON width before cloning it.
        let text = [0u8; 4];
        let err =
            value_to_json(rusqlite::types::ValueRef::Text(&text), text.len() + 2).unwrap_err();
        assert_eq!(err.wire_message(), D1_RESULT_TOO_LARGE);
    }

    #[test]
    fn text_within_budget_is_charged_its_projected_width() {
        let text = b"a\nb";
        let width = text_json_width(text);
        let (value, charged) = value_to_json(rusqlite::types::ValueRef::Text(text), width).unwrap();
        assert_eq!(value, serde_json::json!("a\nb"));
        assert_eq!(serde_json::to_vec(&value).unwrap().len(), width);
        assert_eq!(charged, width);
    }

    #[test]
    fn malformed_text_uses_the_same_lossy_value_it_measured() {
        let text = b"bad\xff\xf0\x9fend";
        let width = text_json_width(text);
        let (value, charged) = value_to_json(rusqlite::types::ValueRef::Text(text), width).unwrap();
        assert_eq!(value, serde_json::json!("bad\u{fffd}\u{fffd}end"));
        assert_eq!(serde_json::to_vec(&value).unwrap().len(), width);
        assert_eq!(charged, width);
    }
}

#[cfg(test)]
mod blob_budget_tests {
    use super::*;

    #[test]
    fn blob_width_projection_matches_serialized_array() {
        assert_eq!(blob_json_width(&[]), 2);
        for bytes in [vec![0u8], vec![9, 10, 99, 100, 255], vec![255u8; 1024]] {
            let actual = serde_json::to_vec(&bytes).unwrap().len();
            assert_eq!(blob_json_width(&bytes), actual);
        }
        // The issue's worst case: a maximum-length (32 MiB) BLOB cannot
        // fit the 50 MB result cap once expanded, so the raw bytes are
        // enough to reject it without building the number array.
        assert!(blob_json_width(&vec![0u8; 32 * 1024 * 1024]) > D1_RESULT_MAX_BYTES);
    }

    #[test]
    fn blob_over_budget_is_rejected_before_expansion() {
        let blob = vec![0u8; 1024];
        let err = value_to_json(rusqlite::types::ValueRef::Blob(&blob), 10).unwrap_err();
        assert_eq!(err.wire_message(), D1_RESULT_TOO_LARGE);
    }

    #[test]
    fn blob_within_budget_is_charged_its_projected_width() {
        let blob = vec![0u8, 1, 2, 255];
        let (value, charged) =
            value_to_json(rusqlite::types::ValueRef::Blob(&blob), usize::MAX).unwrap();
        assert_eq!(value, serde_json::json!([0, 1, 2, 255]));
        assert_eq!(charged, blob_json_width(&blob));
    }
}

#[cfg(test)]
mod stats_deadline_tests {
    use super::*;

    #[test]
    fn failed_begin_does_not_leave_an_expired_progress_handler() {
        let tmp = tempfile::tempdir().unwrap();
        let engine =
            RusqliteEngine::open_file(&tmp.path().join("deadline.sqlite"), "deadline-test")
                .unwrap();
        let mut inner = engine.inner.lock().unwrap();
        inner.conn.execute_batch("BEGIN").unwrap();
        {
            let guard = DeadlineGuard::new(&mut inner, Instant::now());
            assert!(guard.0.conn.transaction().is_err());
        }
        inner.conn.execute_batch("ROLLBACK").unwrap();
        // Execute more than one progress interval on the same connection.
        let count: i64 = inner.conn.query_row(
            "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<20000) SELECT count(*) FROM n",
            [],
            |row| row.get(0),
        ).unwrap();
        assert_eq!(count, 20000);
    }

    /// Issue #999: the bounded stats path must fail fast on an expired
    /// deadline instead of waiting on the engine mutex unboundedly.
    #[test]
    fn stats_sync_until_rejects_an_expired_deadline() {
        let tmp = tempfile::tempdir().unwrap();
        let e = RusqliteEngine::open_file(&tmp.path().join("stats.sqlite"), "stats-deadline-test")
            .unwrap();
        assert!(matches!(
            e.stats_sync_until(Some(std::time::Instant::now())),
            Err(EngineError::DeadlineExceeded)
        ));
        assert!(e
            .stats_sync_until(Some(
                std::time::Instant::now() + std::time::Duration::from_secs(5)
            ))
            .is_ok());
        assert!(e.stats_sync().is_ok());
    }
}
