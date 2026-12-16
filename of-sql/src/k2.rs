//! K2Backend — Cloudflare K2 (durable ordered event log) storage core.
//!
//! One independent of-sql database per stream, reusing all SqlEngine invariants
//! (lease/fencing/tombstone/pre-ack persistence, committed as a single
//! transaction via `exec_internal`, **never bypassing persistence**) — the same
//! architecture as `queue.rs` (one db per queue).
//!
//! Semantics follow the CF K2 public contract
//! (developers.cloudflare.com/k2 — public beta):
//! - Records `{content ≤1MiB, headers map<string,string>}`; batches are atomic;
//!   timestamps are server-assigned.
//! - A subscription is an independent read pointer (`earliest` | `latest`),
//!   immutable after creation; creating with the same name AND start_at is
//!   idempotent, same name with different start_at conflicts (422).
//! - `consume` leases a batch to a `worker_id` for LEASE_MS (5 min); one live
//!   lease per worker; re-consume by the holder replays the same batch and
//!   refreshes the lease; expiry/nack returns the records to the pending set
//!   (at-least-once). ≤128 live leases per subscription.
//! - `ack` is idempotent (unknown/already-acked batch → success); `extend`
//!   requires the lease holder and never shortens; `nack` releases immediately.
//! - TTL deletes expired records in the background (`reap`); records may
//!   remain readable briefly past expiry — matches CF's documented behavior.
//!
//! Delivery coverage is explicit, not pointer arithmetic: `_of_k2_dlv` holds
//! one row per (subscription, delivered seq) (`acked` flag) — coverage is
//! per subscription, never global to the stream, so one subscription's
//! lease/ack cannot hide a record from another subscription. A consume
//! returns the earliest `max_records` records at/after the subscription's
//! `start_seq` with no coverage row for that subscription — nack/expiry
//! simply deletes that subscription's coverage, so the same seqs are
//! re-picked in order for it. Acked coverage rows persist while their
//! record does (they are the "already consumed" tombstone for that
//! subscription) and are reaped with it.

use crate::engine::{EngineError, EngineRegistry, RusqliteEngine, TxnCtx};
use rusqlite::params;
use serde::Serialize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;
use thiserror::Error;

/// CF limits (decimal bytes / counts).
pub const RECORD_MAX_BYTES: usize = 1_000_000;
pub const BATCH_MAX_BYTES: usize = 5_000_000;
pub const HEADERS_MAX: usize = 64;
pub const HEADER_KV_MAX_BYTES: usize = 1024;
pub const SUBSCRIPTION_NAME_MAX: usize = 128;
pub const SUBSCRIPTIONS_MAX: usize = 100;
pub const LEASES_MAX: usize = 128;
pub const WORKER_ID_MAX: usize = 256;
pub const MAX_RECORDS_MAX: u32 = 10_000;
/// Local hardening: CF K2 limits produce by bytes, not record count. A
/// single transaction still inserts one row per record, so a body full
/// of empty records would force one insert per element. Cap a produce
/// batch at the same ceiling as one consume request.
pub const BATCH_MAX_RECORDS: usize = MAX_RECORDS_MAX as usize;
/// CF lease period: five minutes.
pub const LEASE_MS: i64 = 300_000;
/// Retention bounds: 1h..30d, default 7d.
pub const RETENTION_MIN_MS: i64 = 3_600_000;
pub const RETENTION_MAX_MS: i64 = 2_592_000_000;
pub const RETENTION_DEFAULT_MS: i64 = 604_800_000;
/// Internal transaction budget (same as queue ops).
pub const OP_BUDGET_MS: u64 = 5_000;
/// Serialized consume-response budget of the generic cell-op transport.
/// Record content crosses that channel hex-encoded; 2 MiB is large enough
/// for every record accepted by `produce` (content + raw headers is capped
/// at `RECORD_MAX_BYTES`, so the worst legal hex expansion is 2,000,000
/// bytes) while staying well inside the control plane's 16 MiB ack body
/// limit. Keep this aligned with the K2 read cap in cell-controller.
pub const CONSUME_RESPONSE_MAX_BYTES: usize = 2 * 1024 * 1024;

/// streamId shape = CF `^[0-9a-f]{32}$`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct StreamId(String);

impl StreamId {
    pub fn parse(id: &str) -> Result<Self, K2Error> {
        crate::paths::validate_stream_id(id)
            .map_err(|_| K2Error::InvalidInput(format!("invalid stream id: {id:?}")))?;
        Ok(Self(id.to_string()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for StreamId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Clone, Debug)]
pub struct K2Record {
    pub content: Vec<u8>,
    /// Opaque JSON object `map<string,string>` — shape-checked at the edge.
    pub headers: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct K2Subscription {
    pub id: String,
    pub name: String,
    pub start_at: String,
    pub created_ms: i64,
}

#[derive(Clone, Debug)]
pub struct ConsumedRecord {
    pub seq: i64,
    pub timestamp_ms: i64,
    pub content: Vec<u8>,
    pub headers: String,
}

#[derive(Clone, Debug)]
pub struct ConsumeBatch {
    /// `None` when nothing was pending (CF `{batch_id: null, records: []}`).
    pub batch_id: Option<String>,
    pub leased_until_ms: Option<i64>,
    pub records: Vec<ConsumedRecord>,
}

/// Serialize one consume batch in the internal wire shape. Record content
/// is hex on this channel; the control plane translates it to the public
/// base64 shape after the op completes.
pub(crate) fn consume_response_json(batch: &ConsumeBatch) -> serde_json::Value {
    let records: Vec<_> = batch
        .records
        .iter()
        .map(|r| {
            serde_json::json!({
                "seq": r.seq,
                "timestampMs": r.timestamp_ms,
                "content": hex::encode(&r.content),
                "headers": serde_json::from_str::<serde_json::Value>(&r.headers)
                    .unwrap_or_else(|_| serde_json::json!({})),
            })
        })
        .collect();
    serde_json::json!({
        "success": true,
        "batch": {
            "batchId": batch.batch_id,
            "leasedUntilMs": batch.leased_until_ms,
            "records": records,
        }
    })
}

/// Private consume result: an oversized first record is still leased so its
/// batch id can be returned for explicit ack/nack recovery, but the lease
/// itself commits as data rather than being rolled back with the error.
enum ConsumeSelection {
    Batch(ConsumeBatch),
    Oversized {
        batch_id: String,
        leased_until_ms: i64,
        seq: i64,
        encoded_bytes: usize,
    },
}

#[derive(Debug, Error)]
pub enum K2Error {
    /// 10204-class invalid request (400).
    #[error("invalid k2 input: {0}")]
    InvalidInput(String),
    /// Stream/subscription missing or input disabled (404).
    #[error("k2 not found")]
    NotFound,
    /// Subscription name taken with different settings, or cap hit (422).
    #[error("k2 conflict: {0}")]
    Conflict(String),
    /// All parallel read slots for the subscription are in use (429, code 10216).
    #[error("k2 read slots exhausted")]
    SlotsFull,
    /// Lease expired/released/reassigned (409, code 10218).
    #[error("k2 lease lost")]
    LeaseLost,
    /// Batch > 5MB, > 10k records, or record > 1MB (413).
    #[error("k2 payload too large")]
    TooLarge,
    /// One leased record cannot fit the serialized consume-response budget.
    /// The batch id is deliberately part of the error: acking skips the
    /// unreadable record, while nacking returns it to the pending set.
    #[error(
        "k2 record seq {seq} is too large for the consume response transport ({encoded_bytes} encoded bytes > {limit}); batch {batch_id} is leased until {leased_until_ms}; ack the batch to skip the record, or nack it to leave it pending"
    )]
    ConsumeTooLarge {
        seq: i64,
        batch_id: String,
        leased_until_ms: i64,
        encoded_bytes: usize,
        limit: usize,
    },
    #[error("k2 backend unavailable: {reason}")]
    Unavailable { retryable: bool, reason: String },
    /// Writer fenced (lease lost at the persistence layer).
    #[error("k2 writer fenced at epoch {0}")]
    Fenced(u64),
    /// Stream dropped.
    #[error("k2 stream dropped")]
    Dropped,
}

/// wire error codes (typed, for provider mapping) — same contract as QueueError.
impl K2Error {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidInput(_) => "OF_K2_INVALID",
            Self::NotFound => "OF_K2_NOT_FOUND",
            Self::Conflict(_) => "OF_K2_CONFLICT",
            Self::SlotsFull => "OF_K2_SLOTS_FULL",
            Self::LeaseLost => "OF_K2_LEASE_LOST",
            Self::TooLarge | Self::ConsumeTooLarge { .. } => "OF_K2_TOO_LARGE",
            Self::Unavailable { .. } => "OF_UNAVAILABLE",
            Self::Fenced(_) => "OF_FENCED",
            Self::Dropped => "OF_K2_DROPPED",
        }
    }
    pub fn status(&self) -> axum::http::StatusCode {
        use axum::http::StatusCode as S;
        match self {
            Self::InvalidInput(_) => S::BAD_REQUEST,
            Self::NotFound => S::NOT_FOUND,
            Self::Conflict(_) => S::UNPROCESSABLE_ENTITY,
            Self::SlotsFull => S::TOO_MANY_REQUESTS,
            Self::LeaseLost => S::CONFLICT,
            Self::TooLarge | Self::ConsumeTooLarge { .. } => S::PAYLOAD_TOO_LARGE,
            Self::Unavailable { .. } | Self::Fenced(_) => S::SERVICE_UNAVAILABLE,
            Self::Dropped => S::GONE,
        }
    }
    pub fn retryable(&self) -> bool {
        matches!(
            self,
            Self::Unavailable {
                retryable: true,
                ..
            } | Self::Fenced(_)
        )
    }
}

/// exec_internal discriminant sentinels (Message payload → typed K2Error).
const KIND_MISMATCH: &str = "OF_K2_KIND_MISMATCH";
const LEASE_LOST: &str = "OF_K2_LEASE_LOST";
const SLOTS_FULL: &str = "OF_K2_SLOTS_FULL";
const CONFLICT: &str = "OF_K2_CONFLICT|";
const NOT_FOUND: &str = "OF_K2_NOT_FOUND";
const TOO_LARGE: &str = "OF_K2_TOO_LARGE";

fn map_engine_error(e: EngineError) -> K2Error {
    match e {
        EngineError::Dropped => K2Error::Dropped,
        EngineError::Fenced(epoch) => K2Error::Fenced(epoch),
        EngineError::Timeout => K2Error::Unavailable {
            retryable: true,
            reason: "op timed out".into(),
        },
        EngineError::Unavailable(reason) => K2Error::Unavailable {
            retryable: true,
            reason: reason.to_string(),
        },
        EngineError::Message(m) if m == KIND_MISMATCH => {
            K2Error::InvalidInput("database is not a k2 stream (kind mismatch)".into())
        }
        EngineError::Message(m) if m == LEASE_LOST => K2Error::LeaseLost,
        EngineError::Message(m) if m == SLOTS_FULL => K2Error::SlotsFull,
        EngineError::Message(m) if m == NOT_FOUND => K2Error::NotFound,
        EngineError::Message(m) if m == TOO_LARGE => K2Error::TooLarge,
        EngineError::Message(m) if m.starts_with(CONFLICT) => {
            K2Error::Conflict(m[CONFLICT.len()..].to_string())
        }
        EngineError::Message(m) => K2Error::Unavailable {
            retryable: false,
            reason: m,
        },
        other => K2Error::Unavailable {
            retryable: true,
            reason: format!("{other}"),
        },
    }
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS _of_k2_stream(
  k TEXT PRIMARY KEY,
  v TEXT NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS _of_k2_records(
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  ts_ms INTEGER NOT NULL,
  content BLOB NOT NULL,
  headers TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS _of_k2_records_ts ON _of_k2_records(ts_ms);
CREATE TABLE IF NOT EXISTS _of_k2_subs(
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL COLLATE NOCASE,
  start_type TEXT NOT NULL,
  start_seq INTEGER NOT NULL,
  created_ms INTEGER NOT NULL
) WITHOUT ROWID;
CREATE UNIQUE INDEX IF NOT EXISTS _of_k2_subs_name ON _of_k2_subs(name);
CREATE TABLE IF NOT EXISTS _of_k2_leases(
  batch_id TEXT PRIMARY KEY,
  sub_id TEXT NOT NULL,
  worker_id TEXT NOT NULL,
  leased_until_ms INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS _of_k2_leases_sub ON _of_k2_leases(sub_id);
CREATE TABLE IF NOT EXISTS _of_k2_dlv(
  sub_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  batch_id TEXT NOT NULL,
  acked INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(sub_id, seq)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS _of_k2_dlv_batch ON _of_k2_dlv(sub_id, batch_id);
CREATE INDEX IF NOT EXISTS _of_k2_dlv_seq ON _of_k2_dlv(seq);
";

/// Migrate a pre-subscription-scoped `_of_k2_dlv` (primary key `seq` only)
/// to the per-subscription shape (primary key `(sub_id, seq)`).
///
/// The old table is global to the stream: one row per seq, whatever
/// subscription leased/acked it. Migration in the same transaction:
/// - unacked rows follow their live lease (`batch_id` -> leases.sub_id),
///   so a leased record stays leased only for the leasing subscription;
/// - acked rows have no lease left to name their subscription (ack deletes
///   it), so each acked row is expanded to one copy per subscription that
///   exists at migration time — preserving the old "already consumed"
///   state for exactly those subscriptions, while subscriptions created
///   afterwards start independently from their `start_seq`;
/// - unacked rows with no lease are orphans (no live batch owns them) and
///   are dropped, returning their records to the pending set.
///
/// Detection reads the stored DDL in `sqlite_master` (the internal
/// authorizer does not admit `PRAGMA table_info`). Idempotent: a table
/// whose DDL already mentions `sub_id` is left untouched.
fn migrate_k2_dlv(tx: &rusqlite::Transaction<'_>) -> Result<(), EngineError> {
    let ddl: Option<String> = tx
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='_of_k2_dlv'",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(EngineError::Sqlite)?;
    let Some(ddl) = ddl else {
        // No coverage table yet; the caller's SCHEMA batch creates the
        // current shape.
        return Ok(());
    };
    if ddl.to_ascii_lowercase().contains("sub_id") {
        return Ok(());
    }
    tx.execute_batch(
        "DROP TABLE IF EXISTS _of_k2_dlv_new;
         CREATE TABLE _of_k2_dlv_new(
           sub_id TEXT NOT NULL,
           seq INTEGER NOT NULL,
           batch_id TEXT NOT NULL,
           acked INTEGER NOT NULL DEFAULT 0,
           PRIMARY KEY(sub_id, seq)
         ) WITHOUT ROWID;
         INSERT OR IGNORE INTO _of_k2_dlv_new(sub_id,seq,batch_id,acked)
           SELECT l.sub_id, d.seq, d.batch_id, d.acked FROM _of_k2_dlv d
           JOIN _of_k2_leases l ON l.batch_id = d.batch_id;
         INSERT OR IGNORE INTO _of_k2_dlv_new(sub_id,seq,batch_id,acked)
           SELECT s.id, d.seq, d.batch_id, 1 FROM _of_k2_dlv d, _of_k2_subs s
           WHERE d.acked = 1;
         DROP TABLE _of_k2_dlv;
         ALTER TABLE _of_k2_dlv_new RENAME TO _of_k2_dlv;
         CREATE INDEX _of_k2_dlv_batch ON _of_k2_dlv(sub_id, batch_id);
         CREATE INDEX _of_k2_dlv_seq ON _of_k2_dlv(seq);",
    )
    .map_err(EngineError::Sqlite)?;
    Ok(())
}

/// Database type gate + schema initialization (same transaction) — same
/// contract as `queue.rs`: `kind='k2'` passes; an unkinded database with no
/// user tables initializes; anything else fails closed.
fn ensure_k2_db(tx: &rusqlite::Transaction<'_>) -> Result<(), EngineError> {
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS _of_k2_meta(k TEXT PRIMARY KEY, v TEXT NOT NULL) WITHOUT ROWID;",
    )
    .map_err(EngineError::Sqlite)?;
    let kind: Option<String> = tx
        .query_row("SELECT v FROM _of_k2_meta WHERE k='kind'", [], |r| r.get(0))
        .ok();
    match kind.as_deref() {
        Some("k2") => {
            // CREATE IF NOT EXISTS is idempotent (adds any missing table to
            // an older stream); an old-shape `_of_k2_dlv` is then rebuilt
            // per-subscription by `migrate_k2_dlv`.
            tx.execute_batch(SCHEMA).map_err(EngineError::Sqlite)?;
            migrate_k2_dlv(tx)
        }
        Some(_) => Err(EngineError::Message(KIND_MISMATCH.into())),
        None => {
            let mut st = tx
                .prepare("SELECT name FROM sqlite_master WHERE type='table'")
                .map_err(EngineError::Sqlite)?;
            let names = st
                .query_map([], |r| r.get::<_, String>(0))
                .map_err(EngineError::Sqlite)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(EngineError::Sqlite)?;
            if names
                .iter()
                .any(|n| !n.to_ascii_lowercase().starts_with("_of_"))
            {
                return Err(EngineError::Message(KIND_MISMATCH.into()));
            }
            tx.execute_batch(SCHEMA).map_err(EngineError::Sqlite)?;
            tx.execute("INSERT INTO _of_k2_meta(k,v) VALUES('kind','k2')", [])
                .map_err(EngineError::Sqlite)?;
            // A pre-kind database could still carry an old-shape coverage
            // table; SCHEMA's CREATE IF NOT EXISTS left it in place.
            migrate_k2_dlv(tx)
        }
    }
}

/// batch/subscription id generation: nanos + pid + monotonic counter (32-hex,
/// same shape as CF ids; no rand dependency).
static ID_SEQ: AtomicU64 = AtomicU64::new(0);

fn gen_id() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64;
    let seq = ID_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{nanos:016x}{:04x}{seq:012x}", std::process::id() & 0xffff)
}

/// Exact serialized length of one record in [`consume_response_json`]. The
/// hex alphabet never needs JSON escaping; headers are already JSON but are
/// canonicalized because the output parser drops whitespace and falls back
/// to `{}` for malformed legacy rows.
fn consume_record_wire_len(r: &ConsumedRecord) -> usize {
    let headers_len = serde_json::from_str::<serde_json::Value>(&r.headers)
        .map(|v| v.to_string().len())
        .unwrap_or(2);
    "{\"seq\":"
        .len()
        .saturating_add(r.seq.to_string().len())
        .saturating_add(",\"timestampMs\":".len())
        .saturating_add(r.timestamp_ms.to_string().len())
        .saturating_add(",\"content\":".len())
        .saturating_add(2)
        .saturating_add(r.content.len().saturating_mul(2))
        .saturating_add(",\"headers\":".len())
        .saturating_add(headers_len)
        .saturating_add("}".len())
}

/// Length of the successful consume envelope with an empty records array.
fn consume_envelope_wire_len(batch_id_len: usize, leased_until_ms: i64) -> usize {
    "{\"success\":true,\"batch\":{\"batchId\":\""
        .len()
        .saturating_add(batch_id_len)
        .saturating_add("\",\"leasedUntilMs\":".len())
        .saturating_add(leased_until_ms.to_string().len())
        .saturating_add(",\"records\":[]}}".len())
}

fn consume_response_wire_len(
    batch_id_len: usize,
    leased_until_ms: i64,
    records: &[ConsumedRecord],
) -> usize {
    let mut len = consume_envelope_wire_len(batch_id_len, leased_until_ms);
    for (i, r) in records.iter().enumerate() {
        len = len.saturating_add(consume_record_wire_len(r));
        if i > 0 {
            len = len.saturating_add(1);
        }
    }
    len
}

/// Run one `exec_internal` transaction on a blocking thread (same contract as
/// `queue.rs::run_internal`).
async fn run_internal<T, F>(engine: Arc<RusqliteEngine>, ctx: TxnCtx, f: F) -> Result<T, K2Error>
where
    T: Send + 'static,
    F: FnOnce(&rusqlite::Transaction<'_>) -> Result<T, EngineError> + Send + 'static,
{
    let probe = crate::engine::CommitProbe::new();
    let cutoff = tokio::time::Instant::from_std(ctx.deadline) + std::time::Duration::from_secs(2);
    let task = {
        let probe = probe.clone();
        tokio::task::spawn_blocking(move || {
            crate::engine::with_commit_probe(&probe, || engine.exec_internal(&ctx, f))
        })
    };
    match tokio::time::timeout_at(cutoff, task).await {
        Ok(Ok(r)) => r.map_err(map_engine_error),
        Ok(Err(_)) => Err(K2Error::Unavailable {
            retryable: true,
            reason: "k2 op task failed".into(),
        }),
        Err(_) => Err(map_engine_error(if probe.committed() {
            EngineError::ResultUnknown
        } else {
            EngineError::DeadlineExceeded
        })),
    }
}

fn sub_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<K2Subscription> {
    Ok(K2Subscription {
        id: r.get(0)?,
        name: r.get(1)?,
        start_at: r.get(2)?,
        created_ms: r.get(3)?,
    })
}

fn validate_worker_id(id: &str) -> Result<(), K2Error> {
    if id.is_empty() || id.len() > WORKER_ID_MAX {
        return Err(K2Error::InvalidInput(
            "worker_id must be 1-256 chars".into(),
        ));
    }
    Ok(())
}

fn validate_sub_name(name: &str) -> Result<(), K2Error> {
    let ok = !name.is_empty()
        && name.len() <= SUBSCRIPTION_NAME_MAX
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if !ok {
        return Err(K2Error::InvalidInput(
            "subscription name must be 1-128 letters, numbers, underscores, or hyphens".into(),
        ));
    }
    Ok(())
}

/// SQLite implementation — one independent db per stream, lazily claimed via
/// the EngineRegistry (same lease/fencing/recovery path as D1/queue).
pub struct SqliteK2Backend {
    registry: Arc<EngineRegistry>,
    op_budget_ms: u64,
    lease_ms: i64,
    clock: Arc<dyn crate::clock::Clock>,
}

impl SqliteK2Backend {
    pub fn new(registry: Arc<EngineRegistry>) -> Self {
        Self {
            registry,
            op_budget_ms: OP_BUDGET_MS,
            lease_ms: LEASE_MS,
            clock: Arc::new(crate::clock::SystemClock),
        }
    }
    pub fn with_op_budget_ms(mut self, ms: u64) -> Self {
        self.op_budget_ms = ms;
        self
    }
    /// Lease period override (CF default is LEASE_MS; shorter values let
    /// callers/tests exercise the real expiry path instead of waiting 5 min).
    pub fn with_lease_ms(mut self, ms: i64) -> Self {
        self.lease_ms = ms;
        self
    }
    /// Injectable clock (T36): timestamps, lease expiry and TTL decisions all
    /// go through it so tests advance time deterministically.
    pub fn with_clock(mut self, clock: Arc<dyn crate::clock::Clock>) -> Self {
        self.clock = clock;
        self
    }

    async fn engine(&self, stream: &StreamId) -> Result<Arc<RusqliteEngine>, K2Error> {
        let registry = self.registry.clone();
        let id = stream.as_str().to_string();
        tokio::task::spawn_blocking(move || registry.get(crate::paths::ResourceKind::K2, &id))
            .await
            .map_err(|_| K2Error::Unavailable {
                retryable: true,
                reason: "engine open task failed".into(),
            })?
            .map_err(map_engine_error)
    }

    fn ctx(&self, engine: &RusqliteEngine) -> TxnCtx {
        TxnCtx {
            epoch: engine.lease_epoch(),
            deadline: Instant::now() + std::time::Duration::from_millis(self.op_budget_ms),
            dedup: None,
            query_source: crate::qstats::QuerySource::Internal,
        }
    }

    /// Initialize the stream's config row (create-time). `name` is checked
    /// for CF's `1-128 [A-Za-z0-9_]` shape at the resource layer; the db only
    /// stores it. Idempotent — an already-configured stream keeps its values.
    pub async fn configure(
        &self,
        stream: &StreamId,
        name: &str,
        retention_ms: i64,
    ) -> Result<(), K2Error> {
        if !(RETENTION_MIN_MS..=RETENTION_MAX_MS).contains(&retention_ms) {
            return Err(K2Error::InvalidInput(format!(
                "retention_ms must be {RETENTION_MIN_MS}..={RETENTION_MAX_MS}"
            )));
        }
        let name = name.to_string();
        let engine = self.engine(stream).await?;
        let ctx = self.ctx(&engine);
        run_internal(engine, ctx, move |tx| {
            ensure_k2_db(tx)?;
            tx.execute(
                "INSERT OR IGNORE INTO _of_k2_stream(k,v) VALUES('name',?1),('retention_ms',?2)",
                params![name, retention_ms.to_string()],
            )
            .map_err(EngineError::Sqlite)?;
            Ok(())
        })
        .await
    }

    /// Stream config (`retention_ms`, `name`) — `None` when unconfigured.
    pub async fn stream_config(&self, stream: &StreamId) -> Result<Option<(String, i64)>, K2Error> {
        let engine = self.engine(stream).await?;
        let ctx = self.ctx(&engine);
        run_internal(engine, ctx, move |tx| {
            ensure_k2_db(tx)?;
            let get = |k: &str| -> Option<String> {
                tx.query_row("SELECT v FROM _of_k2_stream WHERE k=?1", params![k], |r| {
                    r.get(0)
                })
                .ok()
            };
            match (get("name"), get("retention_ms")) {
                (Some(n), Some(r)) => Ok(Some((n, r.parse().unwrap_or(RETENTION_DEFAULT_MS)))),
                _ => Ok(None),
            }
        })
        .await
    }

    /// Atomic batch append (CF `/produce`): all records or none. Timestamps
    /// are server-assigned (single `now` for the whole batch — CF writes one
    /// receive time per batch).
    pub async fn produce(&self, stream: &StreamId, records: &[K2Record]) -> Result<u32, K2Error> {
        if records.is_empty() {
            return Err(K2Error::InvalidInput("empty record batch".into()));
        }
        if records.len() > BATCH_MAX_RECORDS {
            return Err(K2Error::TooLarge);
        }
        let mut total = 0usize;
        for r in records {
            if r.content.len().saturating_add(r.headers.len()) > RECORD_MAX_BYTES {
                return Err(K2Error::TooLarge);
            }
            total = total
                .saturating_add(r.content.len())
                .saturating_add(r.headers.len());
        }
        if total > BATCH_MAX_BYTES {
            return Err(K2Error::TooLarge);
        }
        let rows: Vec<(Vec<u8>, String)> = records
            .iter()
            .map(|r| (r.content.clone(), r.headers.clone()))
            .collect();
        let engine = self.engine(stream).await?;
        let ctx = self.ctx(&engine);
        let ts = self.clock.now_ms() as i64;
        run_internal(engine, ctx, move |tx| {
            ensure_k2_db(tx)?;
            let n = rows.len() as u32;
            {
                let mut st = tx
                    .prepare("INSERT INTO _of_k2_records(ts_ms,content,headers) VALUES(?1,?2,?3)")
                    .map_err(EngineError::Sqlite)?;
                for (content, headers) in &rows {
                    st.execute(params![ts, content, headers])
                        .map_err(EngineError::Sqlite)?;
                }
            }
            Ok(n)
        })
        .await
    }

    /// Create a subscription. Idempotent per CF: same name + same start_at
    /// returns the existing id; same name + different start_at → Conflict.
    /// `start_seq`: `earliest` → 0 (all retained), `latest` → max(seq)+1.
    pub async fn create_subscription(
        &self,
        stream: &StreamId,
        name: &str,
        start_at: &str,
    ) -> Result<K2Subscription, K2Error> {
        validate_sub_name(name)?;
        if start_at != "earliest" && start_at != "latest" {
            return Err(K2Error::InvalidInput(
                "start_at.type must be 'earliest' or 'latest'".into(),
            ));
        }
        let name = name.to_string();
        let start_at = start_at.to_string();
        let engine = self.engine(stream).await?;
        let ctx = self.ctx(&engine);
        let created_now = self.clock.now_ms() as i64;
        run_internal(engine, ctx, move |tx| {
            ensure_k2_db(tx)?;
            // Idempotency check by (case-insensitive) name.
            let existing: Option<(String, String, i64)> = tx
                .query_row(
                    "SELECT id, start_type, created_ms FROM _of_k2_subs WHERE name=?1",
                    params![name],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .ok();
            if let Some((id, ty, created)) = existing {
                if ty == start_at {
                    return Ok(K2Subscription {
                        id,
                        name: name.clone(),
                        start_at: ty,
                        created_ms: created,
                    });
                }
                return Err(EngineError::Message(format!(
                    "{CONFLICT}subscription name {name:?} exists with different start_at"
                )));
            }
            let count: i64 = tx
                .query_row("SELECT COUNT(*) FROM _of_k2_subs", [], |r| r.get(0))
                .map_err(EngineError::Sqlite)?;
            if count >= SUBSCRIPTIONS_MAX as i64 {
                return Err(EngineError::Message(format!(
                    "{CONFLICT}subscription limit {SUBSCRIPTIONS_MAX} reached"
                )));
            }
            let start_seq: i64 = if start_at == "earliest" {
                0
            } else {
                tx.query_row(
                    "SELECT COALESCE(MAX(seq),0)+1 FROM _of_k2_records",
                    [],
                    |r| r.get(0),
                )
                .map_err(EngineError::Sqlite)?
            };
            let id = gen_id();
            let created = created_now;
            tx.execute(
                "INSERT INTO _of_k2_subs(id,name,start_type,start_seq,created_ms) VALUES(?1,?2,?3,?4,?5)",
                params![id, name, start_at, start_seq, created],
            )
            .map_err(EngineError::Sqlite)?;
            Ok(K2Subscription {
                id,
                name,
                start_at,
                created_ms: created,
            })
        })
        .await
    }

    /// List subscriptions (oldest first).
    pub async fn list_subscriptions(
        &self,
        stream: &StreamId,
    ) -> Result<Vec<K2Subscription>, K2Error> {
        let engine = self.engine(stream).await?;
        let ctx = self.ctx(&engine);
        run_internal(engine, ctx, move |tx| {
            ensure_k2_db(tx)?;
            let mut st = tx
                .prepare(
                    "SELECT id,name,start_type,created_ms FROM _of_k2_subs ORDER BY created_ms, id",
                )
                .map_err(EngineError::Sqlite)?;
            let out = st
                .query_map([], sub_from_row)
                .map_err(EngineError::Sqlite)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(EngineError::Sqlite)?;
            Ok(out)
        })
        .await
    }

    /// Delete a subscription and every lease/coverage row it owns.
    pub async fn delete_subscription(
        &self,
        stream: &StreamId,
        sub_id: &str,
    ) -> Result<bool, K2Error> {
        let sub = sub_id.to_string();
        let engine = self.engine(stream).await?;
        let ctx = self.ctx(&engine);
        run_internal(engine, ctx, move |tx| {
            ensure_k2_db(tx)?;
            let existed = tx
                .execute("DELETE FROM _of_k2_subs WHERE id=?1", params![sub])
                .map_err(EngineError::Sqlite)?
                > 0;
            if existed {
                // Coverage is per subscription: delete only this
                // subscription's rows (leased and acked alike), never a
                // batch another subscription may share a sequence with.
                tx.execute("DELETE FROM _of_k2_dlv WHERE sub_id=?1", params![sub])
                    .map_err(EngineError::Sqlite)?;
                tx.execute("DELETE FROM _of_k2_leases WHERE sub_id=?1", params![sub])
                    .map_err(EngineError::Sqlite)?;
            }
            Ok(existed)
        })
        .await
    }

    /// CF `/consume`: lease a batch to `worker_id`. Holder re-consume replays
    /// the same batch and refreshes the lease (CF recovery semantics). Fresh
    /// batches are trimmed to the serialized cell-op response budget before
    /// the lease is written, so a multi-record batch can never become an
    /// acknowledgeable-in-name-only empty result upstream.
    pub async fn consume(
        &self,
        stream: &StreamId,
        sub_id: &str,
        worker_id: &str,
        max_records: u32,
    ) -> Result<ConsumeBatch, K2Error> {
        validate_worker_id(worker_id)?;
        if max_records == 0 || max_records > MAX_RECORDS_MAX {
            return Err(K2Error::InvalidInput(format!(
                "max_records must be 1..={MAX_RECORDS_MAX}"
            )));
        }
        let sub = sub_id.to_string();
        let worker = worker_id.to_string();
        let lease_ms = self.lease_ms;
        let engine = self.engine(stream).await?;
        let ctx = self.ctx(&engine);
        let now = self.clock.now_ms() as i64;
        let selection = run_internal(engine, ctx, move |tx| {
            ensure_k2_db(tx)?;
            let start_seq: i64 = tx
                .query_row(
                    "SELECT start_seq FROM _of_k2_subs WHERE id=?1",
                    params![sub],
                    |r| r.get(0),
                )
                .optional()
                .map_err(EngineError::Sqlite)?
                .ok_or_else(|| EngineError::Message(NOT_FOUND.into()))?;

            // Expire stale leases of THIS subscription only: its coverage
            // returns to its pending set; other subscriptions' coverage
            // for the same seqs is untouched.
            tx.execute(
                "DELETE FROM _of_k2_dlv WHERE sub_id=?1 AND acked=0 AND batch_id IN (SELECT batch_id FROM _of_k2_leases WHERE sub_id=?1 AND leased_until_ms<?2)",
                params![sub, now],
            )
            .map_err(EngineError::Sqlite)?;
            tx.execute(
                "DELETE FROM _of_k2_leases WHERE sub_id=?1 AND leased_until_ms<?2",
                params![sub, now],
            )
            .map_err(EngineError::Sqlite)?;

            // Holder replay: same batch, refreshed lease (CF). A legacy or
            // otherwise unreadable batch is different: renewing it would
            // hide the recovery path forever. A one-record batch stays
            // leased at its existing deadline so the error can name a valid
            // batch id; an oversized multi-record batch is released whole
            // and re-selected below at a size the transport can carry.
            let held: Option<(String, i64)> = tx
                .query_row(
                    "SELECT batch_id, leased_until_ms FROM _of_k2_leases WHERE sub_id=?1 AND worker_id=?2",
                    params![sub, worker],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(EngineError::Sqlite)?;
            if let Some((batch_id, leased_until)) = held {
                let records = read_batch(tx, &sub, &batch_id)?;
                if !records.is_empty() {
                    let renewed_until = now + lease_ms;
                    let encoded_bytes =
                        consume_response_wire_len(batch_id.len(), renewed_until, &records);
                    if encoded_bytes <= CONSUME_RESPONSE_MAX_BYTES {
                        tx.execute(
                            "UPDATE _of_k2_leases SET leased_until_ms=?1 WHERE sub_id=?2 AND batch_id=?3",
                            params![renewed_until, sub, batch_id],
                        )
                        .map_err(EngineError::Sqlite)?;
                        return Ok(ConsumeSelection::Batch(ConsumeBatch {
                            batch_id: Some(batch_id),
                            leased_until_ms: Some(renewed_until),
                            records,
                        }));
                    }
                    if records.len() == 1 {
                        return Ok(ConsumeSelection::Oversized {
                            batch_id,
                            leased_until_ms: leased_until,
                            seq: records[0].seq,
                            encoded_bytes,
                        });
                    }
                }

                // Release the held batch whole and fall through to ordinary
                // selection. Either it is an oversized multi-record batch, or
                // the replay is empty: read_batch joins coverage to records, so
                // an empty replay means no coverage row in this batch has a
                // surviving record. A TTL sweep can remove those records while
                // the lease is still live; renewing the lease here would pin
                // the holder to an empty batch and hide newer records.
                tx.execute(
                    "DELETE FROM _of_k2_dlv WHERE sub_id=?1 AND batch_id=?2",
                    params![sub, batch_id],
                )
                .map_err(EngineError::Sqlite)?;
                tx.execute(
                    "DELETE FROM _of_k2_leases WHERE sub_id=?1 AND batch_id=?2",
                    params![sub, batch_id],
                )
                .map_err(EngineError::Sqlite)?;
            }

            let live: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM _of_k2_leases WHERE sub_id=?1",
                    params![sub],
                    |r| r.get(0),
                )
                .map_err(EngineError::Sqlite)?;
            if live >= LEASES_MAX as i64 {
                return Err(EngineError::Message(SLOTS_FULL.into()));
            }

            // Read-time TTL: records past retention are never delivered even
            // before the reaper physically deletes them.
            let retention: i64 = tx
                .query_row(
                    "SELECT v FROM _of_k2_stream WHERE k='retention_ms'",
                    [],
                    |r| r.get::<_, String>(0),
                )
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(RETENTION_DEFAULT_MS);
            let cutoff = now - retention;

            // Earliest records at/after the subscription start with no
            // coverage row FOR THIS SUBSCRIPTION (another subscription's
            // lease/ack of the same seq does not hide it here). Rows are
            // accumulated only while their exact serialized response fits;
            // iteration stops at the first row that crosses the budget, so
            // the raw bytes of a huge tail are never materialized.
            let until = now + lease_ms;
            // Generate the id before sizing so the exact id length is the
            // length being budgeted; an empty result merely leaves the id
            // unused, which is harmless because ids do not need to be dense.
            let batch_id = gen_id();
            let mut encoded_len = consume_envelope_wire_len(batch_id.len(), until);
            let (pending, oversized_first) = {
                let mut st = tx
                    .prepare(
                        "SELECT r.seq, r.ts_ms, r.content, r.headers FROM _of_k2_records r \
                     WHERE r.seq >= ?1 AND r.ts_ms >= ?3 \
                     AND NOT EXISTS(SELECT 1 FROM _of_k2_dlv d WHERE d.sub_id = ?4 AND d.seq = r.seq) \
                     ORDER BY r.seq LIMIT ?2",
                    )
                    .map_err(EngineError::Sqlite)?;
                let rows = st
                    .query_map(params![start_seq, max_records as i64, cutoff, sub], |r| {
                        Ok(ConsumedRecord {
                            seq: r.get(0)?,
                            timestamp_ms: r.get(1)?,
                            content: r.get(2)?,
                            headers: r.get(3)?,
                        })
                    })
                    .map_err(EngineError::Sqlite)?;
                let mut pending = Vec::new();
                let mut oversized_first = None;
                for row in rows {
                    let record = row.map_err(EngineError::Sqlite)?;
                    let comma = usize::from(!pending.is_empty());
                    let next_len = encoded_len
                        .saturating_add(consume_record_wire_len(&record))
                        .saturating_add(comma);
                    if next_len > CONSUME_RESPONSE_MAX_BYTES {
                        if pending.is_empty() {
                            oversized_first = Some((record, next_len));
                        }
                        break;
                    }
                    encoded_len = next_len;
                    pending.push(record);
                }
                (pending, oversized_first)
            };

            if let Some((first, encoded_bytes)) = oversized_first {
                let seq = first.seq;
                let batch_id = gen_id();
                insert_lease(tx, &sub, &worker, &batch_id, until, &[first])?;
                return Ok(ConsumeSelection::Oversized {
                    batch_id,
                    leased_until_ms: until,
                    seq,
                    encoded_bytes,
                });
            }
            if pending.is_empty() {
                return Ok(ConsumeSelection::Batch(ConsumeBatch {
                    batch_id: None,
                    leased_until_ms: None,
                    records: Vec::new(),
                }));
            }
            insert_lease(tx, &sub, &worker, &batch_id, until, &pending)?;
            Ok(ConsumeSelection::Batch(ConsumeBatch {
                batch_id: Some(batch_id),
                leased_until_ms: Some(until),
                records: pending,
            }))
        })
        .await?;
        match selection {
            ConsumeSelection::Batch(batch) => Ok(batch),
            ConsumeSelection::Oversized {
                batch_id,
                leased_until_ms,
                seq,
                encoded_bytes,
            } => Err(K2Error::ConsumeTooLarge {
                seq,
                batch_id,
                leased_until_ms,
                encoded_bytes,
                limit: CONSUME_RESPONSE_MAX_BYTES,
            }),
        }
    }

    /// CF `/ack`: mark coverage acked + release the lease. Idempotent —
    /// unknown or already-acked batches succeed silently.
    pub async fn ack(
        &self,
        stream: &StreamId,
        sub_id: &str,
        batch_id: &str,
    ) -> Result<(), K2Error> {
        let sub = sub_id.to_string();
        let batch = batch_id.to_string();
        let engine = self.engine(stream).await?;
        let ctx = self.ctx(&engine);
        let now = self.clock.now_ms() as i64;
        run_internal(engine, ctx, move |tx| {
            ensure_k2_db(tx)?;
            // An expired-but-not-yet-reaped lease is already lost: treat it as
            // an unknown batch (idempotent success) rather than tombstoning
            // records that are owed a redelivery.
            let has = tx
                .query_row(
                    "SELECT 1 FROM _of_k2_leases WHERE sub_id=?1 AND batch_id=?2 AND leased_until_ms>=?3",
                    params![sub, batch, now],
                    |_| Ok(()),
                )
                .optional()
                .map_err(EngineError::Sqlite)?
                .is_some();
            if has {
                tx.execute(
                    "UPDATE _of_k2_dlv SET acked=1 WHERE sub_id=?1 AND batch_id=?2",
                    params![sub, batch],
                )
                .map_err(EngineError::Sqlite)?;
                tx.execute(
                    "DELETE FROM _of_k2_leases WHERE sub_id=?1 AND batch_id=?2",
                    params![sub, batch],
                )
                .map_err(EngineError::Sqlite)?;
            }
            Ok(())
        })
        .await
    }

    /// CF `/nack`: release the batch — coverage deletes, so the same seqs
    /// return to the pending set for the next consume (any worker).
    pub async fn nack(
        &self,
        stream: &StreamId,
        sub_id: &str,
        batch_id: &str,
    ) -> Result<(), K2Error> {
        let sub = sub_id.to_string();
        let batch = batch_id.to_string();
        let engine = self.engine(stream).await?;
        let ctx = self.ctx(&engine);
        let now = self.clock.now_ms() as i64;
        run_internal(engine, ctx, move |tx| {
            ensure_k2_db(tx)?;
            let has = tx
                .query_row(
                    "SELECT 1 FROM _of_k2_leases WHERE sub_id=?1 AND batch_id=?2 AND leased_until_ms>=?3",
                    params![sub, batch, now],
                    |_| Ok(()),
                )
                .optional()
                .map_err(EngineError::Sqlite)?
                .is_some();
            if has {
                tx.execute(
                    "DELETE FROM _of_k2_dlv WHERE sub_id=?1 AND batch_id=?2",
                    params![sub, batch],
                )
                .map_err(EngineError::Sqlite)?;
                tx.execute(
                    "DELETE FROM _of_k2_leases WHERE sub_id=?1 AND batch_id=?2",
                    params![sub, batch],
                )
                .map_err(EngineError::Sqlite)?;
            }
            Ok(())
        })
        .await
    }

    /// CF `/extend`: holder-only, never shortens (new expiry is now+LEASE_MS
    /// only when later than the current one).
    pub async fn extend(
        &self,
        stream: &StreamId,
        sub_id: &str,
        batch_id: &str,
        worker_id: &str,
    ) -> Result<i64, K2Error> {
        validate_worker_id(worker_id)?;
        let sub = sub_id.to_string();
        let batch = batch_id.to_string();
        let worker = worker_id.to_string();
        let lease_ms = self.lease_ms;
        let engine = self.engine(stream).await?;
        let ctx = self.ctx(&engine);
        let now = self.clock.now_ms() as i64;
        run_internal(engine, ctx, move |tx| {
            ensure_k2_db(tx)?;
            let cur: Option<(String, i64)> = tx
                .query_row(
                    "SELECT worker_id, leased_until_ms FROM _of_k2_leases WHERE sub_id=?1 AND batch_id=?2 AND leased_until_ms>=?3",
                    params![sub, batch, now],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(EngineError::Sqlite)?;
            match cur {
                Some((holder, until)) if holder == worker => {
                    let next = until.max(now + lease_ms);
                    tx.execute(
                        "UPDATE _of_k2_leases SET leased_until_ms=?1 WHERE sub_id=?2 AND batch_id=?3",
                        params![next, sub, batch],
                    )
                    .map_err(EngineError::Sqlite)?;
                    Ok(next)
                }
                _ => Err(EngineError::Message(LEASE_LOST.into())),
            }
        })
        .await
    }

    /// TTL reaper: delete expired records and every coverage row (for every
    /// subscription) whose record no longer exists — a dead record's
    /// coverage is dead for all subscriptions. Expired rows are selected in
    /// the `(ts_ms, seq)` order of the retention index so one chunk does not
    /// sort the whole expired backlog before applying its `LIMIT`. Work is
    /// bounded in both dimensions: each `DELETE` selects at most
    /// [`K2_REAP_DELETE_CHUNK`]
    /// rows and one reap runs at most [`K2_REAP_MAX_CHUNKS_PER_TABLE`] chunks
    /// for each table. A larger backlog converges over later reaper rounds
    /// instead of monopolizing the writer lock in one unbounded transaction.
    pub async fn reap(&self, stream: &StreamId) -> Result<(u64, u64), K2Error> {
        let engine = self.engine(stream).await?;
        let ctx = self.ctx(&engine);
        let now = self.clock.now_ms() as i64;
        run_internal(engine, ctx, move |tx| {
            ensure_k2_db(tx)?;
            let retention: i64 = tx
                .query_row(
                    "SELECT v FROM _of_k2_stream WHERE k='retention_ms'",
                    [],
                    |r| r.get::<_, String>(0),
                )
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(RETENTION_DEFAULT_MS);
            let cutoff = now - retention;
            let chunk = K2_REAP_DELETE_CHUNK as i64;
            let mut records = 0u64;
            for _ in 0..K2_REAP_MAX_CHUNKS_PER_TABLE {
                let n = tx
                    .execute(
                        K2_REAP_RECORD_CHUNK_DELETE_SQL,
                        params![cutoff, chunk],
                    )
                    .map_err(EngineError::Sqlite)? as u64;
                records = records.saturating_add(n);
                if n < chunk as u64 {
                    break;
                }
            }
            let mut coverage = 0u64;
            for _ in 0..K2_REAP_MAX_CHUNKS_PER_TABLE {
                let n = tx
                    .execute(
                        "DELETE FROM _of_k2_dlv WHERE (sub_id, seq) IN (
                           SELECT sub_id, seq FROM _of_k2_dlv
                           WHERE seq NOT IN (SELECT seq FROM _of_k2_records)
                           ORDER BY seq, sub_id LIMIT ?1
                         )",
                        params![chunk],
                    )
                    .map_err(EngineError::Sqlite)? as u64;
                coverage = coverage.saturating_add(n);
                if n < chunk as u64 {
                    break;
                }
            }
            Ok((records, coverage))
        })
        .await
    }

    /// Delete the stream (same T35c/T36 drop path as `drop_queue`: manifest
    /// tombstone -> removal -> rename; idempotent).
    pub fn drop_stream(&self, stream: &StreamId) -> Result<bool, K2Error> {
        self.registry
            .drop_db(crate::paths::ResourceKind::K2, stream.as_str())
            .map_err(map_engine_error)
    }
}

/// Issue #625: cadence of the periodic K2 TTL reaper. Retention is at least
/// one hour, so a five-minute sweep keeps physical storage close to the
/// configured retention without reaping on the produce/consume hot path.
pub const K2_REAP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(300);

/// Issue #625: maximum streams reaped by one round. `of-sql` may own many
/// streams; the rotating cursor guarantees each one is reached even when the
/// registry is larger than one round's bound.
pub const K2_REAP_MAX_STREAMS_PER_ROUND: usize = 64;

/// Maximum rows removed by one chunked K2 reap `DELETE`.
pub const K2_REAP_DELETE_CHUNK: usize = 2000;

const K2_REAP_RECORD_CHUNK_DELETE_SQL: &str = "DELETE FROM _of_k2_records WHERE seq IN (
   SELECT seq FROM _of_k2_records
   WHERE ts_ms < ?1 ORDER BY ts_ms, seq LIMIT ?2
 )";
/// Maximum chunks deleted from each of the records and coverage tables in one
/// reap call. The bounds keep one reap transaction finite; leftover rows are
/// reclaimed by subsequent periodic rounds.
pub const K2_REAP_MAX_CHUNKS_PER_TABLE: usize = 16;

/// Outcome of one bounded K2 TTL sweep round.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct K2ReapReport {
    pub streams: usize,
    pub records: u64,
    pub coverage: u64,
    pub failures: usize,
}

/// Issue #625: periodic, bounded TTL reaper over the registry's K2 streams,
/// open in memory or persisted on disk. [`SqliteK2Backend::reap`] only runs
/// when called, so without this task expired records stay on disk forever
/// and one tenant's stream can grow the shared volume without bound.
/// Enumerating only open engines would miss every stream that has not been
/// reopened since a restart (or since idle eviction): those records would
/// never be reaped even though the sweep runs.
pub struct K2Reaper {
    backend: SqliteK2Backend,
    registry: Arc<EngineRegistry>,
    interval: std::time::Duration,
    max_streams: usize,
    cursor: usize,
}

impl K2Reaper {
    pub fn new(backend: SqliteK2Backend, registry: Arc<EngineRegistry>) -> Self {
        Self {
            backend,
            registry,
            interval: K2_REAP_INTERVAL,
            max_streams: K2_REAP_MAX_STREAMS_PER_ROUND,
            cursor: 0,
        }
    }

    /// Override the sweep cadence (tests / operational tuning).
    pub fn with_interval(mut self, interval: std::time::Duration) -> Self {
        self.interval = interval;
        self
    }

    /// Override the per-round stream bound (tests).
    pub fn with_max_streams_per_round(mut self, max_streams: usize) -> Self {
        self.max_streams = max_streams.max(1);
        self
    }

    /// Reap one bounded round. Stream ids are the sorted union of open and
    /// persisted streams (see [`EngineRegistry::k2_ids_including_persisted`]),
    /// so a stream that is only on disk is cold-opened by its reap; a
    /// contiguous window of at most `max_streams` ids is reaped starting at
    /// the rotating cursor; failures are isolated per stream and retried on
    /// the next round.
    pub async fn round(&mut self) -> K2ReapReport {
        // The persisted-id scan walks the k2 root's directories; keep that
        // filesystem work off the async runtime like the other sweeps.
        let registry = self.registry.clone();
        let mut ids = match tokio::task::spawn_blocking(move || {
            registry.k2_ids_including_persisted()
        })
        .await
        {
            Ok(ids) => ids,
            Err(e) => {
                tracing::warn!(error = %e, "k2 reap round: persisted stream scan failed; skipping round");
                crate::metrics::k2_reap_round(0, 0, 1);
                return K2ReapReport {
                    failures: 1,
                    ..K2ReapReport::default()
                };
            }
        };
        ids.sort_unstable();
        let mut report = K2ReapReport::default();
        if ids.is_empty() {
            self.cursor = 0;
            crate::metrics::k2_reap_round(0, 0, 0);
            return report;
        }
        let start = self.cursor % ids.len();
        let take = ids.len().min(self.max_streams);
        report.streams = take;
        for offset in 0..take {
            let id = &ids[(start + offset) % ids.len()];
            let Ok(stream) = StreamId::parse(id) else {
                continue;
            };
            match self.backend.reap(&stream).await {
                Ok((records, coverage)) => {
                    report.records = report.records.saturating_add(records);
                    report.coverage = report.coverage.saturating_add(coverage);
                }
                Err(e) => {
                    report.failures += 1;
                    tracing::warn!(
                        stream = %id,
                        error = %e,
                        "k2 reap failed; retrying on the next round"
                    );
                }
            }
        }
        self.cursor = (start + take) % ids.len();
        crate::metrics::k2_reap_round(report.records, report.coverage, report.failures);
        report
    }

    /// Run [`Self::round`] on the configured cadence until the task is dropped.
    pub fn spawn(mut self) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(self.interval);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                let report = self.round().await;
                if report.failures > 0 {
                    tracing::warn!(
                        streams = report.streams,
                        records = report.records,
                        coverage = report.coverage,
                        failures = report.failures,
                        "k2 reap round finished with isolated failures"
                    );
                } else if report.records > 0 {
                    tracing::info!(
                        streams = report.streams,
                        records = report.records,
                        coverage = report.coverage,
                        "k2 reap round reclaimed expired records"
                    );
                }
            }
        })
    }
}

/// Issue #625: start the periodic K2 TTL reaper for `of-sql serve`.
pub fn spawn_k2_reaper(registry: Arc<EngineRegistry>) -> tokio::task::JoinHandle<()> {
    K2Reaper::new(SqliteK2Backend::new(registry.clone()), registry).spawn()
}

/// Insert one lease and its per-subscription coverage rows atomically (the
/// caller's transaction is what makes the pair atomic).
fn insert_lease(
    tx: &rusqlite::Transaction<'_>,
    sub_id: &str,
    worker_id: &str,
    batch_id: &str,
    leased_until_ms: i64,
    records: &[ConsumedRecord],
) -> Result<(), EngineError> {
    tx.execute(
        "INSERT INTO _of_k2_leases(batch_id,sub_id,worker_id,leased_until_ms) VALUES(?1,?2,?3,?4)",
        params![batch_id, sub_id, worker_id, leased_until_ms],
    )
    .map_err(EngineError::Sqlite)?;
    let mut ins = tx
        .prepare("INSERT INTO _of_k2_dlv(sub_id,seq,batch_id) VALUES(?1,?2,?3)")
        .map_err(EngineError::Sqlite)?;
    for r in records {
        ins.execute(params![sub_id, r.seq, batch_id])
            .map_err(EngineError::Sqlite)?;
    }
    Ok(())
}

/// Read the records pinned by a live batch of one subscription (join
/// coverage → record, scoped by subscription).
fn read_batch(
    tx: &rusqlite::Transaction<'_>,
    sub_id: &str,
    batch_id: &str,
) -> Result<Vec<ConsumedRecord>, EngineError> {
    let mut st = tx
        .prepare(
            "SELECT r.seq, r.ts_ms, r.content, r.headers FROM _of_k2_dlv d \
             JOIN _of_k2_records r ON r.seq = d.seq \
             WHERE d.sub_id=?1 AND d.batch_id=?2 ORDER BY r.seq",
        )
        .map_err(EngineError::Sqlite)?;
    let out = st
        .query_map(params![sub_id, batch_id], |r| {
            Ok(ConsumedRecord {
                seq: r.get(0)?,
                timestamp_ms: r.get(1)?,
                content: r.get(2)?,
                headers: r.get(3)?,
            })
        })
        .map_err(EngineError::Sqlite)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(EngineError::Sqlite);
    out
}

use rusqlite::OptionalExtension;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{EngineRegistry, RusqliteEngine};
    use tempfile::TempDir;

    fn backend() -> (TempDir, SqliteK2Backend) {
        let tmp = TempDir::new().unwrap();
        let reg = Arc::new(EngineRegistry::new(tmp.path().join("dbs")));
        (tmp, SqliteK2Backend::new(reg))
    }

    fn sid() -> StreamId {
        StreamId::parse("0123456789abcdef0123456789abcdef").unwrap()
    }

    fn rec(b: &[u8]) -> K2Record {
        K2Record {
            content: b.to_vec(),
            headers: "{}".into(),
        }
    }

    fn json_object_headers_of_len(len: usize) -> String {
        if len == 2 {
            return "{}".into();
        }
        assert!(len >= 8);
        format!("{{\"k\":\"{}\"}}", "x".repeat(len - 8))
    }

    fn boundary_record(target_wire_len: usize, seq: i64) -> ConsumedRecord {
        let leased_until_ms = 1_700_000_300_000;
        for headers_len in std::iter::once(2).chain(8..256) {
            let headers = json_object_headers_of_len(headers_len);
            let mut record = ConsumedRecord {
                seq,
                timestamp_ms: 1_700_000_000_000,
                content: Vec::new(),
                headers,
            };
            let fixed = consume_envelope_wire_len(32, leased_until_ms)
                .saturating_add(consume_record_wire_len(&record));
            if target_wire_len >= fixed && (target_wire_len - fixed) % 2 == 0 {
                record.content = vec![b'x'; (target_wire_len - fixed) / 2];
                assert_eq!(
                    consume_response_wire_len(32, leased_until_ms, std::slice::from_ref(&record)),
                    target_wire_len
                );
                return record;
            }
        }
        panic!("no exact boundary record shape for {target_wire_len}");
    }

    fn inject_record(tmp: &TempDir, stream: &StreamId, record: &ConsumedRecord) {
        let db_root = crate::paths::k2_root_for(&tmp.path().join("dbs"));
        let db_file = crate::paths::derive_db_file(&db_root, stream.as_str()).unwrap();
        let conn = rusqlite::Connection::open(db_file).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        assert_eq!(now.to_string().len(), 13);
        conn.execute(
            "INSERT INTO _of_k2_records(ts_ms,content,headers) VALUES(?1,?2,?3)",
            params![now, record.content.clone(), record.headers],
        )
        .unwrap();
    }

    #[test]
    fn consume_wire_len_matches_serialized_json() {
        let batch_id = "b".repeat(32);
        let leased_until_ms = 1_700_000_300_000;
        for headers in ["{}", r#"{ "a" : "b" }"#, "not-json"] {
            let records = vec![
                ConsumedRecord {
                    seq: 1,
                    timestamp_ms: 1_700_000_000_000,
                    content: b"abc".to_vec(),
                    headers: headers.to_string(),
                },
                ConsumedRecord {
                    seq: 20,
                    timestamp_ms: 1_700_000_000_001,
                    content: Vec::new(),
                    headers: "{}".into(),
                },
            ];
            let batch = ConsumeBatch {
                batch_id: Some(batch_id.clone()),
                leased_until_ms: Some(leased_until_ms),
                records: records.clone(),
            };
            let actual = consume_response_json(&batch).to_string().len();
            assert_eq!(
                actual,
                consume_response_wire_len(batch_id.len(), leased_until_ms, &records),
                "headers {headers:?}"
            );
        }
    }

    #[tokio::test]
    async fn consume_trims_multi_record_batch_to_wire_budget() {
        let (_t, b) = backend();
        let s = sid();
        let content = vec![b'x'; 600_000];
        b.produce(&s, &[rec(&content), rec(&content), rec(&content)])
            .await
            .unwrap();
        let sub = b.create_subscription(&s, "c", "earliest").await.unwrap();

        let first = b.consume(&s, &sub.id, "w", 3).await.unwrap();
        assert_eq!(first.records.len(), 1);
        assert_eq!(first.records[0].seq, 1);
        let first_len = consume_response_wire_len(
            first.batch_id.as_deref().unwrap().len(),
            first.leased_until_ms.unwrap(),
            &first.records,
        );
        assert!(first_len <= CONSUME_RESPONSE_MAX_BYTES);

        b.ack(&s, &sub.id, first.batch_id.as_deref().unwrap())
            .await
            .unwrap();
        let second = b.consume(&s, &sub.id, "w", 3).await.unwrap();
        assert_eq!(second.records.len(), 1);
        assert_eq!(second.records[0].seq, 2);
    }

    #[tokio::test]
    async fn consume_delivers_maximum_legal_single_record_within_wire_budget() {
        let (_t, b) = backend();
        let s = sid();
        let content = vec![b'x'; RECORD_MAX_BYTES - 2];
        b.produce(&s, &[rec(&content)]).await.unwrap();
        let sub = b.create_subscription(&s, "c", "earliest").await.unwrap();
        let batch = b.consume(&s, &sub.id, "w", 1).await.unwrap();
        assert_eq!(batch.records.len(), 1);
        assert_eq!(batch.records[0].content.len(), RECORD_MAX_BYTES - 2);
        let encoded = consume_response_wire_len(
            batch.batch_id.as_deref().unwrap().len(),
            batch.leased_until_ms.unwrap(),
            &batch.records,
        );
        assert!(
            encoded <= CONSUME_RESPONSE_MAX_BYTES,
            "maximum legal record must fit the cell transport: {encoded}"
        );
    }

    #[tokio::test]
    async fn consume_response_boundary_exact_fit_then_one_byte_over() {
        let tmp = TempDir::new().unwrap();
        let reg = Arc::new(EngineRegistry::new(tmp.path().join("dbs")));
        let b = SqliteK2Backend::new(reg);
        let s = sid();
        b.configure(&s, "orders", RETENTION_DEFAULT_MS)
            .await
            .unwrap();
        let exact = boundary_record(CONSUME_RESPONSE_MAX_BYTES, 1);
        let over = boundary_record(CONSUME_RESPONSE_MAX_BYTES + 1, 2);
        inject_record(&tmp, &s, &exact);
        inject_record(&tmp, &s, &over);
        let sub = b.create_subscription(&s, "c", "earliest").await.unwrap();

        let batch = b.consume(&s, &sub.id, "w", 2).await.unwrap();
        assert_eq!(batch.records.len(), 1);
        assert_eq!(batch.records[0].seq, 1);
        assert_eq!(
            consume_response_json(&batch).to_string().len(),
            CONSUME_RESPONSE_MAX_BYTES,
            "an exact-fit encoded response must be delivered"
        );
        b.ack(&s, &sub.id, batch.batch_id.as_deref().unwrap())
            .await
            .unwrap();

        let err = b.consume(&s, &sub.id, "w", 1).await.unwrap_err();
        match err {
            K2Error::ConsumeTooLarge {
                seq,
                encoded_bytes,
                limit,
                ..
            } => {
                assert_eq!(seq, 2);
                assert_eq!(encoded_bytes, limit + 1);
            }
            other => panic!("expected ConsumeTooLarge, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn oversized_legacy_multi_record_batch_is_released_and_trimmed() {
        let tmp = TempDir::new().unwrap();
        let reg = Arc::new(EngineRegistry::new(tmp.path().join("dbs")));
        let b = SqliteK2Backend::new(reg);
        let s = sid();
        b.configure(&s, "orders", RETENTION_DEFAULT_MS)
            .await
            .unwrap();
        let content = vec![b'x'; 600_000];
        for seq in [1, 2] {
            inject_record(
                &tmp,
                &s,
                &ConsumedRecord {
                    seq,
                    timestamp_ms: 0,
                    content: content.clone(),
                    headers: "{}".into(),
                },
            );
        }
        let sub = b.create_subscription(&s, "c", "earliest").await.unwrap();

        // Pre-fix cells could lease one batch larger than the transport can
        // return. Replaying it must not renew that unreadable lease; the
        // batch is released and the same records are leased again in a
        // transport-sized prefix.
        let legacy_batch = "1".repeat(32);
        let db_root = crate::paths::k2_root_for(&tmp.path().join("dbs"));
        let db_file = crate::paths::derive_db_file(&db_root, s.as_str()).unwrap();
        let conn = rusqlite::Connection::open(&db_file).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        conn.execute(
            "INSERT INTO _of_k2_leases(batch_id,sub_id,worker_id,leased_until_ms) VALUES(?1,?2,'w',?3)",
            params![legacy_batch, sub.id, now + LEASE_MS],
        )
        .unwrap();
        for seq in [1, 2] {
            conn.execute(
                "INSERT INTO _of_k2_dlv(sub_id,seq,batch_id) VALUES(?1,?2,?3)",
                params![sub.id, seq, legacy_batch],
            )
            .unwrap();
        }
        drop(conn);

        let first = b.consume(&s, &sub.id, "w", 2).await.unwrap();
        let first_id = first.batch_id.as_deref().unwrap();
        assert_ne!(first_id, legacy_batch);
        assert_eq!(first.records.len(), 1);
        assert_eq!(first.records[0].seq, 1);
        assert!(
            consume_response_wire_len(
                first_id.len(),
                first.leased_until_ms.unwrap(),
                &first.records,
            ) <= CONSUME_RESPONSE_MAX_BYTES
        );
        let conn = rusqlite::Connection::open(&db_file).unwrap();
        let legacy_rows: i64 = conn
            .query_row(
                "SELECT (SELECT COUNT(*) FROM _of_k2_leases WHERE batch_id=?1) + (SELECT COUNT(*) FROM _of_k2_dlv WHERE batch_id=?1)",
                params![legacy_batch],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            legacy_rows, 0,
            "the unreadable legacy lease must be released"
        );
        drop(conn);

        let replay = b.consume(&s, &sub.id, "w", 2).await.unwrap();
        assert_eq!(replay.batch_id.as_deref(), Some(first_id));
        assert_eq!(replay.records.len(), 1);
        b.ack(&s, &sub.id, first_id).await.unwrap();
        let second = b.consume(&s, &sub.id, "w", 2).await.unwrap();
        assert_eq!(second.records.len(), 1);
        assert_eq!(second.records[0].seq, 2);
    }

    #[tokio::test]
    async fn oversized_single_record_error_preserves_ack_nack_recovery() {
        let tmp = TempDir::new().unwrap();
        let reg = Arc::new(EngineRegistry::new(tmp.path().join("dbs")));
        let start_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let clock = Arc::new(crate::clock::TestClock::new(start_ms));
        let b = SqliteK2Backend::new(reg).with_clock(clock.clone());
        let s = sid();
        b.configure(&s, "orders", RETENTION_DEFAULT_MS)
            .await
            .unwrap();
        // Corrupt/legacy rows can exceed the produce invariant. Inject one
        // directly so the defensive single-record recovery path is exercised
        // even though current produce validation cannot create it.
        let db_root = crate::paths::k2_root_for(&tmp.path().join("dbs"));
        let db_file = crate::paths::derive_db_file(&db_root, s.as_str()).unwrap();
        let conn = rusqlite::Connection::open(db_file).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        conn.execute(
            "INSERT INTO _of_k2_records(ts_ms,content,headers) VALUES(?1,?2,'{}')",
            params![now, vec![b'x'; RECORD_MAX_BYTES + 100_000]],
        )
        .unwrap();
        drop(conn);
        let sub = b.create_subscription(&s, "c", "earliest").await.unwrap();

        let first = b.consume(&s, &sub.id, "w", 1).await.unwrap_err();
        let (first_batch, first_until) = match &first {
            K2Error::ConsumeTooLarge {
                batch_id,
                leased_until_ms,
                encoded_bytes,
                limit,
                ..
            } => {
                assert_eq!(batch_id.len(), 32);
                assert!(*encoded_bytes > *limit);
                assert!(first.to_string().contains("ack the batch"));
                assert!(first.to_string().contains("nack it"));
                (batch_id.clone(), *leased_until_ms)
            }
            other => panic!("expected ConsumeTooLarge, got {other:?}"),
        };
        clock.advance(1_000);
        let retry = b.consume(&s, &sub.id, "w", 1).await.unwrap_err();
        match &retry {
            K2Error::ConsumeTooLarge {
                batch_id,
                leased_until_ms,
                ..
            } => {
                assert_eq!(batch_id, &first_batch);
                assert_eq!(
                    *leased_until_ms, first_until,
                    "retry renewed an unreadable lease"
                );
            }
            other => panic!("expected ConsumeTooLarge retry, got {other:?}"),
        }

        // NACK re-pends the record; the next consume leases it again with a
        // fresh batch id. ACK of that explicitly named batch is the operator's
        // recovery path when skipping the unreadable record is intended.
        b.nack(&s, &sub.id, &first_batch).await.unwrap();
        let reloaded = b.consume(&s, &sub.id, "w", 1).await.unwrap_err();
        let reloaded_batch = match &reloaded {
            K2Error::ConsumeTooLarge { batch_id, .. } => batch_id.clone(),
            other => panic!("expected ConsumeTooLarge after nack, got {other:?}"),
        };
        assert_ne!(reloaded_batch, first_batch);
        b.ack(&s, &sub.id, &reloaded_batch).await.unwrap();
        let empty = b.consume(&s, &sub.id, "w", 1).await.unwrap();
        assert!(empty.batch_id.is_none() && empty.records.is_empty());
    }

    #[test]
    fn reap_record_chunk_selection_uses_the_retention_index() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(SCHEMA).unwrap();
        let mut st = conn
            .prepare(&format!(
                "EXPLAIN QUERY PLAN {K2_REAP_RECORD_CHUNK_DELETE_SQL}"
            ))
            .unwrap();
        let details = st
            .query_map(params![0, K2_REAP_DELETE_CHUNK as i64], |r| {
                r.get::<_, String>(3)
            })
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert!(
            details.iter().any(|d| d.contains("_of_k2_records_ts")),
            "retention index is not used: {details:?}"
        );
        assert!(
            details.iter().all(|d| !d.contains("USE TEMP B-TREE")),
            "chunk selection must not sort the whole expired backlog: {details:?}"
        );
    }

    #[tokio::test]
    async fn produce_atomic_and_limits() {
        let (_t, b) = backend();
        let s = sid();
        b.configure(&s, "orders", RETENTION_DEFAULT_MS)
            .await
            .unwrap();
        assert_eq!(b.produce(&s, &[rec(b"a"), rec(b"b")]).await.unwrap(), 2);
        assert!(b.produce(&s, &[]).await.is_err());
        assert!(matches!(
            b.produce(&s, &[rec(&vec![0u8; RECORD_MAX_BYTES + 1])])
                .await,
            Err(K2Error::TooLarge)
        ));
        // A body of empty records must not force one insert per element:
        // the count is refused before the stream is opened or rows built.
        let over = vec![rec(b""); BATCH_MAX_RECORDS + 1];
        assert!(matches!(b.produce(&s, &over).await, Err(K2Error::TooLarge)));
    }

    #[tokio::test]
    async fn subscription_idempotent_and_conflicting() {
        let (_t, b) = backend();
        let s = sid();
        b.configure(&s, "orders", RETENTION_DEFAULT_MS)
            .await
            .unwrap();
        let a = b.create_subscription(&s, "sub", "earliest").await.unwrap();
        let again = b.create_subscription(&s, "sub", "earliest").await.unwrap();
        assert_eq!(a.id, again.id);
        // Case-insensitive name uniqueness.
        assert!(matches!(
            b.create_subscription(&s, "Sub", "latest").await,
            Err(K2Error::Conflict(_))
        ));
        assert!(matches!(
            b.create_subscription(&s, "sub", "latest").await,
            Err(K2Error::Conflict(_))
        ));
        assert!(b.create_subscription(&s, "sub", "bogus").await.is_err());
    }

    #[tokio::test]
    async fn consume_lease_ack_nack_cycle() {
        let (_t, b) = backend();
        let s = sid();
        b.configure(&s, "orders", RETENTION_DEFAULT_MS)
            .await
            .unwrap();
        b.produce(&s, &[rec(b"r1"), rec(b"r2"), rec(b"r3")])
            .await
            .unwrap();
        let sub = b.create_subscription(&s, "c", "earliest").await.unwrap();

        // w1 consumes 2 → leased batch.
        let b1 = b.consume(&s, &sub.id, "w1", 2).await.unwrap();
        assert_eq!(b1.records.len(), 2);
        assert_eq!(b1.records[0].content, b"r1");
        // Same worker re-consume replays the same batch (CF recovery).
        let replay = b.consume(&s, &sub.id, "w1", 10).await.unwrap();
        assert_eq!(replay.batch_id, b1.batch_id);
        // w2 gets the NEXT batch, not the leased records.
        let b2 = b.consume(&s, &sub.id, "w2", 10).await.unwrap();
        assert_eq!(b2.records.len(), 1);
        assert_eq!(b2.records[0].content, b"r3");
        // ack b1 → never redelivered; nack b2 → r3 redelivers.
        b.ack(&s, &sub.id, b1.batch_id.as_deref().unwrap())
            .await
            .unwrap();
        b.nack(&s, &sub.id, b2.batch_id.as_deref().unwrap())
            .await
            .unwrap();
        let b3 = b.consume(&s, &sub.id, "w3", 10).await.unwrap();
        assert_eq!(b3.records.len(), 1);
        assert_eq!(b3.records[0].content, b"r3");
        b.ack(&s, &sub.id, b3.batch_id.as_deref().unwrap())
            .await
            .unwrap();
        // Everything acked → empty batch.
        let empty = b.consume(&s, &sub.id, "w4", 10).await.unwrap();
        assert!(empty.batch_id.is_none() && empty.records.is_empty());
    }

    #[tokio::test]
    async fn latest_starts_after_existing_records() {
        let (_t, b) = backend();
        let s = sid();
        b.configure(&s, "orders", RETENTION_DEFAULT_MS)
            .await
            .unwrap();
        b.produce(&s, &[rec(b"old")]).await.unwrap();
        let sub = b.create_subscription(&s, "c", "latest").await.unwrap();
        b.produce(&s, &[rec(b"new")]).await.unwrap();
        let batch = b.consume(&s, &sub.id, "w", 10).await.unwrap();
        assert_eq!(batch.records.len(), 1);
        assert_eq!(batch.records[0].content, b"new");
    }

    #[tokio::test]
    async fn extend_requires_holder_and_never_shortens() {
        let (_t, b) = backend();
        let s = sid();
        b.configure(&s, "orders", RETENTION_DEFAULT_MS)
            .await
            .unwrap();
        b.produce(&s, &[rec(b"r")]).await.unwrap();
        let sub = b.create_subscription(&s, "c", "earliest").await.unwrap();
        let batch = b.consume(&s, &sub.id, "w1", 10).await.unwrap();
        let bid = batch.batch_id.clone().unwrap();
        // Other worker / unknown batch → LeaseLost.
        assert!(matches!(
            b.extend(&s, &sub.id, &bid, "w2").await,
            Err(K2Error::LeaseLost)
        ));
        let until = b.extend(&s, &sub.id, &bid, "w1").await.unwrap();
        assert!(until >= batch.leased_until_ms.unwrap());
    }

    #[tokio::test]
    async fn kind_gate_and_stream_id() {
        assert!(StreamId::parse("xyz").is_err());
        assert!(StreamId::parse(&"a".repeat(32)).is_ok());
        let (_t, b) = backend();
        // Unconfigured stream is still usable (config only gates retention).
        let s = sid();
        assert!(b.stream_config(&s).await.unwrap().is_none());
    }

    #[test]
    fn dlv_migration_scopes_old_global_rows_per_subscription() {
        let tmp = TempDir::new().unwrap();
        let e = RusqliteEngine::open_file(&tmp.path().join("x.db"), "x").unwrap();
        let ctx = || TxnCtx {
            epoch: 0,
            deadline: Instant::now() + std::time::Duration::from_secs(5),
            dedup: None,
            query_source: crate::qstats::QuerySource::Internal,
        };
        // Build a pre-scoping database: `_of_k2_dlv` keyed by seq alone.
        e.exec_internal(&ctx(), |tx| {
            tx.execute_batch(
                "CREATE TABLE _of_k2_meta(k TEXT PRIMARY KEY, v TEXT NOT NULL) WITHOUT ROWID;\
                 CREATE TABLE _of_k2_records(seq INTEGER PRIMARY KEY AUTOINCREMENT, ts_ms INTEGER NOT NULL, content BLOB NOT NULL, headers TEXT NOT NULL);\
                 CREATE TABLE _of_k2_subs(id TEXT PRIMARY KEY, name TEXT NOT NULL COLLATE NOCASE, start_type TEXT NOT NULL, start_seq INTEGER NOT NULL, created_ms INTEGER NOT NULL) WITHOUT ROWID;\
                 CREATE TABLE _of_k2_leases(batch_id TEXT PRIMARY KEY, sub_id TEXT NOT NULL, worker_id TEXT NOT NULL, leased_until_ms INTEGER NOT NULL) WITHOUT ROWID;\
                 CREATE TABLE _of_k2_dlv(seq INTEGER PRIMARY KEY, batch_id TEXT NOT NULL, acked INTEGER NOT NULL DEFAULT 0) WITHOUT ROWID;\
                 CREATE INDEX _of_k2_dlv_batch ON _of_k2_dlv(batch_id);",
            )
            .map_err(EngineError::Sqlite)?;
            tx.execute("INSERT INTO _of_k2_meta(k,v) VALUES('kind','k2')", [])
                .map_err(EngineError::Sqlite)?;
            for (id, name) in [("sub-a", "a"), ("sub-b", "b")] {
                tx.execute(
                    "INSERT INTO _of_k2_subs(id,name,start_type,start_seq,created_ms) VALUES(?1,?2,'earliest',0,1)",
                    params![id, name],
                )
                .map_err(EngineError::Sqlite)?;
            }
            // seq 1 leased by sub-a (live lease), seq 2 acked (lease gone),
            // seq 3 unacked orphan (no lease anywhere).
            tx.execute(
                "INSERT INTO _of_k2_leases(batch_id,sub_id,worker_id,leased_until_ms) VALUES('batch-a','sub-a','w',9999999999)",
                [],
            )
            .map_err(EngineError::Sqlite)?;
            for (seq, batch, acked) in [(1i64, "batch-a", 0i64), (2, "batch-acked", 1), (3, "batch-ghost", 0)] {
                tx.execute(
                    "INSERT INTO _of_k2_dlv(seq,batch_id,acked) VALUES(?1,?2,?3)",
                    params![seq, batch, acked],
                )
                .map_err(EngineError::Sqlite)?;
            }
            Ok(())
        })
        .unwrap();

        let read_rows = |e: &RusqliteEngine| {
            e.exec_internal(&ctx(), |tx| {
                ensure_k2_db(tx)?;
                let ddl: String = tx
                    .query_row(
                        "SELECT sql FROM sqlite_master WHERE type='table' AND name='_of_k2_dlv'",
                        [],
                        |r| r.get(0),
                    )
                    .map_err(EngineError::Sqlite)?;
                let mut st = tx
                    .prepare("SELECT sub_id,seq,batch_id,acked FROM _of_k2_dlv ORDER BY sub_id,seq")
                    .map_err(EngineError::Sqlite)?;
                let rows = st
                    .query_map([], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, i64>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, i64>(3)?,
                        ))
                    })
                    .map_err(EngineError::Sqlite)?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(EngineError::Sqlite)?;
                Ok((ddl, rows))
            })
            .unwrap()
        };

        let (ddl, rows) = read_rows(&e);
        assert!(ddl.to_ascii_lowercase().contains("sub_id"), "{ddl}");
        assert_eq!(
            rows,
            vec![
                // Leased row follows its lease to sub-a only.
                ("sub-a".to_string(), 1, "batch-a".to_string(), 0),
                // Acked row expands to every subscription existing at
                // migration time, preserving its consumed state for them.
                ("sub-a".to_string(), 2, "batch-acked".to_string(), 1),
                ("sub-b".to_string(), 2, "batch-acked".to_string(), 1),
                // seq 3 (orphan, no lease) is dropped back to pending.
            ]
        );
        // Idempotent: a second ensure leaves the migrated shape untouched.
        let (_ddl2, rows2) = read_rows(&e);
        assert_eq!(rows2, rows);
    }

    #[test]
    fn rusqlite_engine_kind_gate() {
        let tmp = TempDir::new().unwrap();
        // A db with user tables (created outside the engine's internal window,
        // which correctly denies user-shaped DDL) is not claimable as k2.
        {
            let raw = rusqlite::Connection::open(tmp.path().join("x.db")).unwrap();
            raw.execute_batch("CREATE TABLE user_t(x)").unwrap();
        }
        let e = RusqliteEngine::open_file(&tmp.path().join("x.db"), "x").unwrap();
        let err = e
            .exec_internal(
                &TxnCtx {
                    epoch: 0,
                    deadline: Instant::now() + std::time::Duration::from_secs(5),
                    dedup: None,
                    query_source: crate::qstats::QuerySource::Internal,
                },
                |tx| ensure_k2_db(tx),
            )
            .unwrap_err();
        assert!(matches!(map_engine_error(err), K2Error::InvalidInput(_)));
    }
}
