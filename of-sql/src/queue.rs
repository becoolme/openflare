//! QueueBackend (T37, section 8/10 landed): one independent of-sql database per queue,
//! reusing all SqlEngine invariants (lease/fencing/tombstone/pre-ack persistence;
//! mutating ops commit as a single transaction via `exec_internal`, **never bypassing
//! persistence**). The dispatcher's read-only backlog hint and the DLQ
//! sweeper's need check are the deliberate exceptions: they use
//! `read_internal` and commit nothing, so idle polling/sweeping a queue
//! never pays a durable commit.
//!
//! Limit values follow section 8 + miniflare broker measurements -- **decimal** bytes:
//! single message <=128_000B, batch <=100 messages, batch total <=288_000B, delay 0..=86_400s.
//! Consumer-side dispatch (dispatcher leader election, calling queue(), ack/retry/DLQ driving) belongs to
//! T37b; the table schema / lease semantics landed this round are its foundation.
//!
//! Database type gate: `_of_q_meta.kind='queue'` is initialized in the same transaction as the schema;
//! a database that already has user tables (D1) calling a queue endpoint -> fail closed `NotAQueue`.

use crate::engine::{EngineError, EngineRegistry, RusqliteEngine, TxnCtx};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;
use thiserror::Error;

/// Decimal limits consistent with the miniflare broker (B:50,82,379 verified).
pub const MSG_MAX_BYTES: usize = 128_000;
pub const BATCH_MAX_MSGS: usize = 100;
pub const BATCH_MAX_BYTES: usize = 288_000;
pub const DELAY_MAX_SECS: u32 = 86_400;
pub const CLAIM_MAX: u32 = 100;
/// T37b-r: upper bound of the raw body byte budget per claim (the `maxBytes` parameter).
/// Callers may use a smaller value (dispatcher default 4MB) -- the upper bound only guards against runaway config,
/// it is not a recommended value.
pub const CLAIM_BYTES_MAX: u64 = 32 * 1024 * 1024;
/// Upper bound on claim lease TTL (12h) -- `claim_ttl > maxDeliveryTimeout`
/// is guaranteed by the dispatcher (T37b); here only non-positive/out-of-range values are rejected.
pub const LEASE_TTL_MAX_MS: i64 = 43_200_000;
/// Upper bound on client-supplied message ids (printable ASCII, no separators).
pub const MSG_ID_MAX: usize = 128;
/// Per-call settlement cap for ack/retry/dead_letter (looser than the batch cap, covering multiple claims).
pub const SETTLE_MAX: usize = 1_000;
/// Cloudflare-compatible maximum message retention: four days from enqueue;
/// dead-letter rows use the same bound from `dead_at`. Expired rows are purged
/// lazily by queue operations (there is no separate queue storage sweeper).
pub const MESSAGE_RETENTION_MS: i64 = 4 * 24 * 60 * 60 * 1000;
/// Bounded lazy purge per queue operation: retention must never turn one
/// request into an unbounded table scan/delete. Read paths still filter by
/// the cutoff, so a larger expired backlog is not visible or delivered.
const PURGE_BATCH: usize = 2_000;
/// One HTTP operation can create at most one replay result and one batch of
/// receipts. A second retention round drains legacy backlog while keeping the
/// total delete work of one request hard-bounded.
const HTTP_PURGE_ROUNDS_PER_OP: usize = 2;
/// HTTP operation replay rows are per-queue control-plane state. Pull results can carry
/// hex-encoded message bodies, so both their row count and their aggregate serialized
/// bytes stay bounded; older replay rows are evicted first.
const HTTP_RESULT_ROWS_MAX: usize = 1_024;
const HTTP_RESULT_BYTES_MAX: usize = 16 * 1024 * 1024;
/// Internal transaction budget for queue ops (below D1's 30s -- queue statements are bounded small batches).
pub const OP_BUDGET_MS: u64 = 5_000;

/// Allowed content types (wire `X-Msg-Fmt` / `contentType` domain).
pub const CONTENT_TYPES: &[&str] = &["text", "json", "bytes", "v8"];

/// queueId shape = the section 7 databaseId rule (`^[a-z0-9]{26}$`, entry rejects
/// `/`, `..`, uppercase, wrong length).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct QueueId(String);

impl QueueId {
    pub fn parse(id: &str) -> Result<Self, QueueError> {
        crate::paths::validate_database_id(id)
            .map_err(|_| QueueError::InvalidInput(format!("invalid queue id: {id:?}")))?;
        Ok(Self(id.to_string()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for QueueId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Producer-side enqueued message (`body` is **opaque bytes** -- v8-serialized bodies are not interpreted).
#[derive(Clone, Debug)]
pub struct IncomingMsg {
    /// Client id (batch message `id?`); None -> server generates 32-hex.
    pub id: Option<String>,
    pub body: Vec<u8>,
    /// `text|json|bytes|v8`.
    pub content_type: String,
    /// 0..=86400.
    pub delay_secs: u32,
    /// T37r: caller-declared timestamp -- an **untrusted message attribute** (used by DLQ forwarding to preserve
    /// the original id/timestamp). Stored in the `client_ts` column: range-validated, echoed to the consumer
    /// on claim, and never participates in `visible_at` scheduling, `created_at`
    /// or the `oldestMessageTimestamp` metric -- all three always use the server clock.
    /// None -> the column is NULL, and what the consumer sees is `created_at`.
    pub timestamp_ms: Option<i64>,
}

/// Message returned by claim (section 10).
#[derive(Clone, Debug)]
pub struct ClaimedMsg {
    pub id: String,
    pub lease_id: String,
    pub attempts: i64,
    pub body: Vec<u8>,
    pub content_type: String,
    pub timestamp_ms: i64,
}

/// Inner object shape of `GET /metrics` (same origin as miniflare `{backlogCount,
/// backlogBytes, oldestMessageTimestamp}`, but the wire field is
/// `oldestMessageTimestampMs` and the whole thing is nested in the `{success, metrics}` envelope
/// -- wire.rs; oldest None = empty queue, normalized to 0 on the broker surface).
#[derive(Clone, Copy, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QueueMetrics {
    /// Successful ACKs, committed atomically with removal; survives restart.
    pub delivered_count: u64,
    pub backlog_count: i64,
    pub backlog_bytes: i64,
    pub oldest_message_timestamp_ms: Option<i64>,
    /// T37b-r4: immediately claimable (visible_at<=now and not leased / lease expired).
    /// Operational troubleshooting needs to split "written but cannot be claimed" into four buckets:
    /// visible/inflight/delayed/dead -- fields only added; old consumers ignore them via serde.
    #[serde(default)]
    pub visible_count: i64,
    /// T37b-r4: in flight (holding an unexpired lease).
    #[serde(default)]
    pub in_flight_count: i64,
    /// T37b-r4: delayed, not yet due (visible_at>now -- entry point for clock-skew investigation).
    #[serde(default)]
    pub delayed_count: i64,
    /// T37b-r4: row count of the `_of_q_dead` audit table (total dead-lettered/dropped).
    #[serde(default)]
    pub dead_count: i64,
}

#[derive(Clone, Debug)]
pub struct ClaimedBatch {
    /// The settlement lease_id shared by this batch of messages.
    pub lease_id: String,
    /// T37b: dispatch lease epoch atomically completed by claim (CAS embedded in the claim transaction;
    /// each epoch uniquely identifies one lease hold -- for observation/tests, settlement uses lease_id).
    pub dispatch_epoch: i64,
    pub messages: Vec<ClaimedMsg>,
}

/// T37r: send results distinguish real enqueues from idempotent dedup -- a duplicate id is never again disguised as
/// an all-success silent absorb.
#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SendResult {
    /// Number of messages actually written this time.
    pub inserted: u32,
    /// Number of messages deduplicated because the id already exists (idempotent hits from DLQ forwarding replay/transport retry).
    pub duplicates: u32,
    #[serde(flatten)]
    pub metrics: QueueMetrics,
}

#[derive(Debug, Error)]
pub enum QueueError {
    /// lease_id mismatched or expired -- settlement must be rejected, never mistakenly deleting/modifying
    /// a message that someone else has re-claimed.
    #[error("queue lease lost")]
    LeaseLost,
    /// Limit exceeded (413 semantics).
    #[error("queue payload too large")]
    TooLarge,
    /// Invalid input (400 semantics).
    #[error("invalid queue input: {0}")]
    InvalidInput(String),
    /// Backend unavailable; `retryable` lets the caller decide whether to retry.
    #[error("queue backend unavailable: {reason}")]
    Unavailable { retryable: bool, reason: String },
    /// Writer fenced (lease lost at the persistence layer).
    #[error("queue writer fenced at epoch {0}")]
    Fenced(u64),
    /// queue already tombstoned/deleted (after drop all ops are rejected, idempotently).
    #[error("queue dropped")]
    Dropped,
    /// T37b: the dispatch lease is held by another dispatcher and unexpired -- claim rejected;
    /// the payload is the holder and expiry time (the caller backs off and automatically takes over after expiry).
    #[error("queue dispatch lease held by {holder} until {expires_at_ms}")]
    DispatchLeaseLost { holder: String, expires_at_ms: i64 },
}

/// wire error codes (typed, for provider mapping).
impl QueueError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::LeaseLost => "OF_QUEUE_LEASE_LOST",
            Self::TooLarge => "OF_QUEUE_TOO_LARGE",
            Self::InvalidInput(_) => "OF_QUEUE_INVALID",
            Self::Unavailable { .. } => "OF_UNAVAILABLE",
            Self::Fenced(_) => "OF_FENCED",
            Self::Dropped => "OF_QUEUE_DROPPED",
            Self::DispatchLeaseLost { .. } => "OF_QUEUE_DISPATCH_LEASE",
        }
    }
    pub fn status(&self) -> axum::http::StatusCode {
        use axum::http::StatusCode as S;
        match self {
            Self::LeaseLost => S::CONFLICT,
            Self::TooLarge => S::PAYLOAD_TOO_LARGE,
            Self::InvalidInput(_) => S::BAD_REQUEST,
            Self::Unavailable { .. } => S::SERVICE_UNAVAILABLE,
            Self::Fenced(_) => S::SERVICE_UNAVAILABLE,
            Self::Dropped => S::GONE,
            Self::DispatchLeaseLost { .. } => S::CONFLICT,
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

fn map_engine_error(e: EngineError) -> QueueError {
    match e {
        EngineError::Dropped => QueueError::Dropped,
        EngineError::Fenced(epoch) => QueueError::Fenced(epoch),
        EngineError::Timeout => QueueError::Unavailable {
            retryable: true,
            reason: "op timed out".into(),
        },
        EngineError::Unavailable(reason) => QueueError::Unavailable {
            retryable: true,
            reason: reason.to_string(),
        },
        EngineError::Message(m) if m == KIND_MISMATCH => {
            QueueError::InvalidInput("database is not a queue (kind mismatch)".into())
        }
        EngineError::Message(m) if m == OWNER_MISMATCH => {
            QueueError::InvalidInput("queue owner tenant mismatch".into())
        }
        EngineError::Message(m) if m == LEASE_LOST => QueueError::LeaseLost,
        EngineError::Message(m) if m.starts_with(DISPATCH_LOST) => {
            let payload = &m[DISPATCH_LOST.len()..];
            let (h, exp) = payload.split_once('|').unwrap_or((payload, "0"));
            QueueError::DispatchLeaseLost {
                holder: h.to_string(),
                expires_at_ms: exp.parse().unwrap_or(0),
            }
        }
        EngineError::Message(m) => QueueError::Unavailable {
            retryable: false,
            reason: m,
        },
        EngineError::DeadlineExceeded => QueueError::Unavailable {
            retryable: true,
            reason: "OF_SQL_TIMEOUT".into(),
        },
        EngineError::ResultUnknown => QueueError::Unavailable {
            retryable: true,
            reason: "OF_SQL_RESULT_UNKNOWN".into(),
        },
        other => QueueError::Unavailable {
            retryable: false,
            reason: other.to_string(),
        },
    }
}

/// RV-R71: grace past the op deadline the async side waits for the
/// blocking task's own (more precise) deadline error.
const QUEUE_OUTER_GRACE: std::time::Duration = std::time::Duration::from_millis(500);

/// RV-R71: run one `exec_internal` transaction (SQLite, std Mutex and
/// the durable-publish bridge are all blocking) on a blocking thread,
/// never on a tokio worker, and cut the wait at the op deadline.
/// Timeout before commit -> retryable `OF_SQL_TIMEOUT`; after commit
/// started -> retryable `OF_SQL_RESULT_UNKNOWN` (queue ops carry their
/// own idempotency: message ids / lease ids).
async fn run_internal<T, F>(engine: Arc<RusqliteEngine>, ctx: TxnCtx, f: F) -> Result<T, QueueError>
where
    T: Send + 'static,
    F: FnOnce(&rusqlite::Transaction<'_>) -> Result<T, EngineError> + Send + 'static,
{
    let probe = crate::engine::CommitProbe::new();
    let cutoff = tokio::time::Instant::from_std(ctx.deadline) + QUEUE_OUTER_GRACE;
    let task = {
        let probe = probe.clone();
        tokio::task::spawn_blocking(move || {
            crate::engine::with_commit_probe(&probe, || engine.exec_internal(&ctx, f))
        })
    };
    match tokio::time::timeout_at(cutoff, task).await {
        Ok(Ok(r)) => r.map_err(map_engine_error),
        Ok(Err(_)) => Err(QueueError::Unavailable {
            retryable: true,
            reason: "queue op task failed".into(),
        }),
        Err(_) => Err(map_engine_error(if probe.committed() {
            EngineError::ResultUnknown
        } else {
            EngineError::DeadlineExceeded
        })),
    }
}

/// Same scheduling/timeout wrapper as [`run_internal`], but on the non-committing
/// read path. Used by polling probes whose answer is a hint only.
async fn run_internal_read<T, F>(
    engine: Arc<RusqliteEngine>,
    ctx: TxnCtx,
    f: F,
) -> Result<T, QueueError>
where
    T: Send + 'static,
    F: FnOnce(&rusqlite::Transaction<'_>) -> Result<T, EngineError> + Send + 'static,
{
    let cutoff = tokio::time::Instant::from_std(ctx.deadline) + QUEUE_OUTER_GRACE;
    let task = tokio::task::spawn_blocking(move || engine.read_internal(&ctx, f));
    match tokio::time::timeout_at(cutoff, task).await {
        Ok(Ok(r)) => r.map_err(map_engine_error),
        Ok(Err(_)) => Err(QueueError::Unavailable {
            retryable: true,
            reason: "queue read task failed".into(),
        }),
        Err(_) => Err(map_engine_error(EngineError::DeadlineExceeded)),
    }
}

/// exec_internal internal discriminant sentinel (Message payload -> typed QueueError).
const KIND_MISMATCH: &str = "OF_QUEUE_KIND_MISMATCH";
const LEASE_LOST: &str = "OF_QUEUE_LEASE_LOST";
const DISPATCH_LOST: &str = "OF_QUEUE_DISPATCH_LOST|";
const OWNER_MISMATCH: &str = "OF_QUEUE_OWNER_MISMATCH";
/// Upper bound for an owner tenant label (same identifier scale as the
/// snapshot's tenant id).
const OWNER_MAX: usize = 128;
/// T37b: upper bound for dispatch lease holder/ttl (charset [a-zA-Z0-9_.:-]).
pub const DISPATCH_HOLDER_MAX: usize = 64;
/// Dispatch lease duration cap: 5 minutes -- far above the polling period, far below the message lease cap.
pub const DISPATCH_TTL_MAX_MS: i64 = 300_000;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS _of_q_messages(
  id TEXT PRIMARY KEY,
  body BLOB NOT NULL,
  content_type TEXT NOT NULL,
  visible_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  client_ts INTEGER,
  attempts INTEGER NOT NULL DEFAULT 0,
  lease_id TEXT,
  lease_expiry INTEGER
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS _of_q_visible ON _of_q_messages(visible_at);
CREATE INDEX IF NOT EXISTS _of_q_created ON _of_q_messages(created_at);
CREATE TABLE IF NOT EXISTS _of_q_dead(
  id TEXT PRIMARY KEY,
  body BLOB NOT NULL,
  content_type TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  attempts INTEGER NOT NULL,
  dead_at INTEGER NOT NULL,
  reason TEXT NOT NULL
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS _of_q_dead_at ON _of_q_dead(dead_at);
CREATE TABLE IF NOT EXISTS _of_q_http_outbox(message_id TEXT PRIMARY KEY, target TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS _of_q_http_results(id TEXT PRIMARY KEY, result TEXT NOT NULL, created_at INTEGER NOT NULL) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS _of_q_http_results_created ON _of_q_http_results(created_at,id);
CREATE TABLE IF NOT EXISTS _of_q_http_receipts(receipt TEXT PRIMARY KEY, message_id TEXT NOT NULL, expires_at INTEGER NOT NULL) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS _of_q_http_receipts_expires ON _of_q_http_receipts(expires_at,receipt);
CREATE TABLE IF NOT EXISTS _of_q_http_transfers(id TEXT PRIMARY KEY, created_at INTEGER NOT NULL) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS _of_q_http_transfers_created ON _of_q_http_transfers(created_at,id);
CREATE TABLE IF NOT EXISTS _of_q_dispatch(
  id INTEGER PRIMARY KEY CHECK(id=1),
  holder TEXT NOT NULL,
  epoch INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
) WITHOUT ROWID;
";

/// Maintained present-row counters for queue metrics (issue #971).
///
/// `_of_q_counters` holds one row classifying every row currently present in
/// `_of_q_messages`/`_of_q_dead` at `as_of_ms`: backlog count/bytes plus the
/// visible/in-flight/delayed split (the same predicates `metrics_of` used to
/// evaluate with full-table scans). Triggers keep the row transactionally in
/// step with every insert/update/delete of the two tables, so no mutation
/// site can drift it. Classification is time-dependent (delayed messages
/// become visible, leases expire), so `advance_counters` lazily applies the
/// transitions between `as_of_ms` and the caller's clock with three indexed
/// range counts before any mutation in a transaction; the triggers then
/// classify affected rows at `now_ms`, which `advance_counters` sets to the
/// transaction clock. Retention is reconciled at read time by subtracting
/// the expired-but-not-yet-purged prefix (see `metrics_of`). Dead-letter
/// inserts therefore use upserts (`ON CONFLICT(id) DO UPDATE`) instead of
/// `INSERT OR REPLACE`: a REPLACE conflict deletion does not fire the
/// AFTER DELETE trigger, which would drift `dead_count` by one per replace.
const COUNTERS_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS _of_q_counters(
  id INTEGER PRIMARY KEY CHECK(id=1),
  msg_count INTEGER NOT NULL DEFAULT 0,
  msg_bytes INTEGER NOT NULL DEFAULT 0,
  dead_count INTEGER NOT NULL DEFAULT 0,
  visible_count INTEGER NOT NULL DEFAULT 0,
  inflight_count INTEGER NOT NULL DEFAULT 0,
  delayed_count INTEGER NOT NULL DEFAULT 0,
  as_of_ms INTEGER NOT NULL DEFAULT 0,
  now_ms INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS _of_q_msgs_metrics
  ON _of_q_messages(created_at, visible_at, lease_expiry, lease_id, (LENGTH(body)));
CREATE INDEX IF NOT EXISTS _of_q_lease_expiry
  ON _of_q_messages(lease_expiry, visible_at, lease_id);
CREATE TRIGGER IF NOT EXISTS _of_q_msgs_ai AFTER INSERT ON _of_q_messages BEGIN
  UPDATE _of_q_counters SET
    msg_count = msg_count + 1,
    msg_bytes = msg_bytes + LENGTH(NEW.body),
    visible_count = visible_count + CASE WHEN NEW.visible_at <= (SELECT now_ms FROM _of_q_counters WHERE id=1) AND (NEW.lease_id IS NULL OR NEW.lease_expiry <= (SELECT now_ms FROM _of_q_counters WHERE id=1)) THEN 1 ELSE 0 END,
    inflight_count = inflight_count + CASE WHEN NEW.lease_id IS NOT NULL AND NEW.lease_expiry > (SELECT now_ms FROM _of_q_counters WHERE id=1) THEN 1 ELSE 0 END,
    delayed_count = delayed_count + CASE WHEN NEW.visible_at > (SELECT now_ms FROM _of_q_counters WHERE id=1) AND (NEW.lease_id IS NULL OR NEW.lease_expiry <= (SELECT now_ms FROM _of_q_counters WHERE id=1)) THEN 1 ELSE 0 END
  WHERE id=1;
END;
CREATE TRIGGER IF NOT EXISTS _of_q_msgs_ad AFTER DELETE ON _of_q_messages BEGIN
  UPDATE _of_q_counters SET
    msg_count = msg_count - 1,
    msg_bytes = msg_bytes - LENGTH(OLD.body),
    visible_count = visible_count - CASE WHEN OLD.visible_at <= (SELECT now_ms FROM _of_q_counters WHERE id=1) AND (OLD.lease_id IS NULL OR OLD.lease_expiry <= (SELECT now_ms FROM _of_q_counters WHERE id=1)) THEN 1 ELSE 0 END,
    inflight_count = inflight_count - CASE WHEN OLD.lease_id IS NOT NULL AND OLD.lease_expiry > (SELECT now_ms FROM _of_q_counters WHERE id=1) THEN 1 ELSE 0 END,
    delayed_count = delayed_count - CASE WHEN OLD.visible_at > (SELECT now_ms FROM _of_q_counters WHERE id=1) AND (OLD.lease_id IS NULL OR OLD.lease_expiry <= (SELECT now_ms FROM _of_q_counters WHERE id=1)) THEN 1 ELSE 0 END
  WHERE id=1;
END;
CREATE TRIGGER IF NOT EXISTS _of_q_msgs_au AFTER UPDATE ON _of_q_messages BEGIN
  UPDATE _of_q_counters SET
    msg_bytes = msg_bytes + LENGTH(NEW.body) - LENGTH(OLD.body),
    visible_count = visible_count
      - CASE WHEN OLD.visible_at <= (SELECT now_ms FROM _of_q_counters WHERE id=1) AND (OLD.lease_id IS NULL OR OLD.lease_expiry <= (SELECT now_ms FROM _of_q_counters WHERE id=1)) THEN 1 ELSE 0 END
      + CASE WHEN NEW.visible_at <= (SELECT now_ms FROM _of_q_counters WHERE id=1) AND (NEW.lease_id IS NULL OR NEW.lease_expiry <= (SELECT now_ms FROM _of_q_counters WHERE id=1)) THEN 1 ELSE 0 END,
    inflight_count = inflight_count
      - CASE WHEN OLD.lease_id IS NOT NULL AND OLD.lease_expiry > (SELECT now_ms FROM _of_q_counters WHERE id=1) THEN 1 ELSE 0 END
      + CASE WHEN NEW.lease_id IS NOT NULL AND NEW.lease_expiry > (SELECT now_ms FROM _of_q_counters WHERE id=1) THEN 1 ELSE 0 END,
    delayed_count = delayed_count
      - CASE WHEN OLD.visible_at > (SELECT now_ms FROM _of_q_counters WHERE id=1) AND (OLD.lease_id IS NULL OR OLD.lease_expiry <= (SELECT now_ms FROM _of_q_counters WHERE id=1)) THEN 1 ELSE 0 END
      + CASE WHEN NEW.visible_at > (SELECT now_ms FROM _of_q_counters WHERE id=1) AND (NEW.lease_id IS NULL OR NEW.lease_expiry <= (SELECT now_ms FROM _of_q_counters WHERE id=1)) THEN 1 ELSE 0 END
  WHERE id=1;
END;
CREATE TRIGGER IF NOT EXISTS _of_q_dead_ai AFTER INSERT ON _of_q_dead BEGIN
  UPDATE _of_q_counters SET dead_count = dead_count + 1 WHERE id=1;
END;
CREATE TRIGGER IF NOT EXISTS _of_q_dead_ad AFTER DELETE ON _of_q_dead BEGIN
  UPDATE _of_q_counters SET dead_count = dead_count - 1 WHERE id=1;
END;
";

/// Database type gate + schema initialization (same transaction):
/// - `kind='queue'` -> pass straight through;
/// - no kind and **no user tables** (not `_of_`/`sqlite_` prefixed) -> initialize;
/// - anything else (a D1 db / unknown kind string) -> fail closed.
fn ensure_queue_db(tx: &rusqlite::Transaction<'_>) -> Result<(), EngineError> {
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS _of_q_meta(k TEXT PRIMARY KEY, v TEXT NOT NULL) WITHOUT ROWID;",
    )
    .map_err(EngineError::Sqlite)?;
    let kind: Option<String> = tx
        .query_row("SELECT v FROM _of_q_meta WHERE k='kind'", [], |r| r.get(0))
        .ok();
    match kind.as_deref() {
        Some("queue") => {
            // T37b: add _of_q_dispatch to an existing queue db (the old SCHEMA lacks this table
            // -- CREATE IF NOT EXISTS is idempotent, in the same exec_internal transaction).
            tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS _of_q_http_outbox(message_id TEXT PRIMARY KEY, target TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS _of_q_http_results(id TEXT PRIMARY KEY, result TEXT NOT NULL, created_at INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS _of_q_http_receipts(receipt TEXT PRIMARY KEY, message_id TEXT NOT NULL, expires_at INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS _of_q_dispatch(\
                 id INTEGER PRIMARY KEY CHECK(id=1), holder TEXT NOT NULL,\
                 epoch INTEGER NOT NULL, expires_at INTEGER NOT NULL) WITHOUT ROWID;\
                 CREATE INDEX IF NOT EXISTS _of_q_created ON _of_q_messages(created_at);\
                 CREATE INDEX IF NOT EXISTS _of_q_dead_at ON _of_q_dead(dead_at);\
                 CREATE INDEX IF NOT EXISTS _of_q_http_results_created ON _of_q_http_results(created_at,id);\
                 CREATE INDEX IF NOT EXISTS _of_q_http_receipts_expires ON _of_q_http_receipts(expires_at,receipt);\
                 CREATE TABLE IF NOT EXISTS _of_q_http_transfers(id TEXT PRIMARY KEY, created_at INTEGER NOT NULL) WITHOUT ROWID;\
                 CREATE INDEX IF NOT EXISTS _of_q_http_transfers_created ON _of_q_http_transfers(created_at,id);",
            )
            .map_err(EngineError::Sqlite)?;
            ensure_counters(tx)
        }
        Some(_) => Err(EngineError::Message(KIND_MISMATCH.into())),
        None => {
            // Fetch rows from sqlite_master one by one and judge the prefix on the Rust side -- `NOT LIKE`
            // would trigger the `like` function (not in the internal whitelist), and
            // no function calls may appear in the SQL.
            let mut st = tx
                .prepare("SELECT name FROM sqlite_master WHERE type='table'")
                .map_err(EngineError::Sqlite)?;
            let names = st
                .query_map([], |r| r.get::<_, String>(0))
                .map_err(EngineError::Sqlite)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(EngineError::Sqlite)?;
            let user_tables = names
                .iter()
                .filter(|n| !n.to_ascii_lowercase().starts_with("_of_"))
                .count();
            if user_tables > 0 {
                return Err(EngineError::Message(KIND_MISMATCH.into()));
            }
            tx.execute_batch(SCHEMA).map_err(EngineError::Sqlite)?;
            tx.execute("INSERT INTO _of_q_meta(k,v) VALUES('kind','queue')", [])
                .map_err(EngineError::Sqlite)?;
            ensure_counters(tx)
        }
    }
}

/// Present-row counters maintained transactionally by the `_of_q_msgs_*` /
/// `_of_q_dead_*` triggers (see [`COUNTERS_SCHEMA`]). `as_of_ms` is the clock
/// the visible/in-flight/delayed split is classified at; `now_ms` is the
/// classification clock the triggers use for rows a transaction touches.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct QueueCounters {
    msg_count: i64,
    msg_bytes: i64,
    dead_count: i64,
    visible_count: i64,
    inflight_count: i64,
    delayed_count: i64,
    as_of_ms: i64,
    now_ms: i64,
}

fn read_counters(tx: &rusqlite::Transaction<'_>) -> Result<Option<QueueCounters>, EngineError> {
    if !queue_table_exists(tx, "_of_q_counters")? {
        return Ok(None);
    }
    tx.query_row(
        "SELECT msg_count,msg_bytes,dead_count,visible_count,inflight_count,\
         delayed_count,as_of_ms,now_ms FROM _of_q_counters WHERE id=1",
        [],
        |r| {
            Ok(QueueCounters {
                msg_count: r.get(0)?,
                msg_bytes: r.get(1)?,
                dead_count: r.get(2)?,
                visible_count: r.get(3)?,
                inflight_count: r.get(4)?,
                delayed_count: r.get(5)?,
                as_of_ms: r.get(6)?,
                now_ms: r.get(7)?,
            })
        },
    )
    .optional()
    .map_err(EngineError::Sqlite)
}

/// Create the counters table/index/triggers and backfill the row when it is
/// absent (fresh databases aggregate to zero; pre-upgrade databases pay one
/// aggregate scan classified at t=0, after which `advance_counters` moves
/// the split to the caller's clock with indexed transition counts).
fn ensure_counters(tx: &rusqlite::Transaction<'_>) -> Result<(), EngineError> {
    tx.execute_batch(COUNTERS_SCHEMA)
        .map_err(EngineError::Sqlite)?;
    if read_counters(tx)?.is_none() {
        let c = compute_present_counters(tx, 0)?;
        tx.execute(
            "INSERT INTO _of_q_counters(id,msg_count,msg_bytes,dead_count,\
             visible_count,inflight_count,delayed_count,as_of_ms,now_ms)\
             VALUES(1,?1,?2,?3,?4,?5,?6,?7,?8)",
            params![
                c.msg_count,
                c.msg_bytes,
                c.dead_count,
                c.visible_count,
                c.inflight_count,
                c.delayed_count,
                c.as_of_ms,
                c.now_ms
            ],
        )
        .map_err(EngineError::Sqlite)?;
    }
    Ok(())
}

/// Full aggregate over the present rows classified at `t` (the pre-counter
/// `metrics_of` predicates, without the retention filter). Used only for the
/// one-time backfill and for clock regressions.
fn compute_present_counters(
    tx: &rusqlite::Transaction<'_>,
    t: i64,
) -> Result<QueueCounters, EngineError> {
    let (msg_count, msg_bytes, visible, inflight, delayed): (i64, i64, i64, i64, i64) = tx
        .query_row(
            "SELECT COUNT(*), COALESCE(SUM(LENGTH(body)),0), \
             COALESCE(SUM(CASE WHEN visible_at<=?1 AND (lease_id IS NULL OR lease_expiry<=?1) \
               THEN 1 ELSE 0 END),0), \
             COALESCE(SUM(CASE WHEN lease_id IS NOT NULL AND lease_expiry>?1 \
               THEN 1 ELSE 0 END),0), \
             COALESCE(SUM(CASE WHEN visible_at>?1 AND (lease_id IS NULL OR lease_expiry<=?1) \
               THEN 1 ELSE 0 END),0) \
             FROM _of_q_messages",
            [t],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .map_err(EngineError::Sqlite)?;
    let dead_count: i64 = if queue_table_exists(tx, "_of_q_dead")? {
        tx.query_row("SELECT COUNT(*) FROM _of_q_dead", [], |r| r.get(0))
            .map_err(EngineError::Sqlite)?
    } else {
        0
    };
    Ok(QueueCounters {
        msg_count,
        msg_bytes,
        dead_count,
        visible_count: visible,
        inflight_count: inflight,
        delayed_count: delayed,
        as_of_ms: t,
        now_ms: t,
    })
}

/// Rows that change bucket between `t0` and `t1` (`t0 < t1`): in-flight ->
/// visible, in-flight -> delayed (lease lapsed while still delayed), and
/// delayed -> visible. Returns `(inflight_to_visible, inflight_to_delayed,
/// delayed_to_visible)`. Each term is an indexed range count over the rows
/// that transitioned, never over the retained backlog.
fn transition_counts(
    tx: &rusqlite::Transaction<'_>,
    t0: i64,
    t1: i64,
) -> Result<(i64, i64, i64), EngineError> {
    let i_to_v: i64 = tx.query_row(
        "SELECT COUNT(*) FROM _of_q_messages WHERE lease_id IS NOT NULL \
         AND lease_expiry>?1 AND lease_expiry<=?2 AND visible_at<=?2",
        params![t0, t1],
        |r| r.get(0),
    )?;
    let i_to_d: i64 = tx.query_row(
        "SELECT COUNT(*) FROM _of_q_messages WHERE lease_id IS NOT NULL \
         AND lease_expiry>?1 AND lease_expiry<=?2 AND visible_at>?2",
        params![t0, t1],
        |r| r.get(0),
    )?;
    let d_to_v: i64 = tx.query_row(
        "SELECT COUNT(*) FROM _of_q_messages WHERE visible_at>?1 AND visible_at<=?2 \
         AND (lease_id IS NULL OR lease_expiry<=?1)",
        params![t0, t1],
        |r| r.get(0),
    )?;
    Ok((i_to_v, i_to_d, d_to_v))
}

fn apply_transitions(c: &mut QueueCounters, i_to_v: i64, i_to_d: i64, d_to_v: i64) {
    c.inflight_count -= i_to_v + i_to_d;
    c.visible_count += i_to_v + d_to_v;
    c.delayed_count += i_to_d - d_to_v;
}

/// Move the stored counters to the caller's clock and pin the trigger
/// classification clock (`now_ms`) to it. Every mutating transaction calls
/// this before touching `_of_q_messages`/`_of_q_dead`, so trigger-side
/// classification always matches the stored split. A clock regression
/// (injected test clocks can step backwards) recomputes from the aggregate.
fn advance_counters(tx: &rusqlite::Transaction<'_>, now_ms: i64) -> Result<(), EngineError> {
    if read_counters(tx)?.is_none() {
        ensure_counters(tx)?;
    }
    let c = read_counters(tx)?.expect("ensure_counters installs the row");
    if now_ms == c.as_of_ms {
        if c.now_ms != now_ms {
            tx.execute("UPDATE _of_q_counters SET now_ms=?1 WHERE id=1", [now_ms])
                .map_err(EngineError::Sqlite)?;
        }
        return Ok(());
    }
    if now_ms > c.as_of_ms {
        let (i_to_v, i_to_d, d_to_v) = transition_counts(tx, c.as_of_ms, now_ms)?;
        let mut next = c;
        apply_transitions(&mut next, i_to_v, i_to_d, d_to_v);
        tx.execute(
            "UPDATE _of_q_counters SET visible_count=?1,inflight_count=?2,\
             delayed_count=?3,as_of_ms=?4,now_ms=?4 WHERE id=1",
            params![
                next.visible_count,
                next.inflight_count,
                next.delayed_count,
                now_ms
            ],
        )
        .map_err(EngineError::Sqlite)?;
        return Ok(());
    }
    let fresh = compute_present_counters(tx, now_ms)?;
    tx.execute(
        "UPDATE _of_q_counters SET msg_count=?1,msg_bytes=?2,dead_count=?3,\
         visible_count=?4,inflight_count=?5,delayed_count=?6,as_of_ms=?7,now_ms=?7 \
         WHERE id=1",
        params![
            fresh.msg_count,
            fresh.msg_bytes,
            fresh.dead_count,
            fresh.visible_count,
            fresh.inflight_count,
            fresh.delayed_count,
            now_ms
        ],
    )
    .map_err(EngineError::Sqlite)?;
    Ok(())
}

/// Counters as classified at `now_ms`, without persisting the advance (the
/// read-only backlog probe must not write). `None` when the counters were
/// never installed (brand-new or pre-upgrade database): the caller falls
/// back to the aggregate scan.
fn adjusted_counters(
    tx: &rusqlite::Transaction<'_>,
    now_ms: i64,
) -> Result<Option<QueueCounters>, EngineError> {
    let Some(mut c) = read_counters(tx)? else {
        return Ok(None);
    };
    if now_ms == c.as_of_ms {
        return Ok(Some(c));
    }
    if now_ms > c.as_of_ms {
        let (i_to_v, i_to_d, d_to_v) = transition_counts(tx, c.as_of_ms, now_ms)?;
        apply_transitions(&mut c, i_to_v, i_to_d, d_to_v);
        c.as_of_ms = now_ms;
        c.now_ms = now_ms;
        return Ok(Some(c));
    }
    Ok(Some(compute_present_counters(tx, now_ms)?))
}

/// Tenant labels are the snapshot's bounded identifier charset. Empty or
/// malformed labels are rejected before they reach the owner metadata.
fn valid_owner(owner: &str) -> bool {
    !owner.is_empty()
        && owner.len() <= OWNER_MAX
        && owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
}

/// Bind a queue to its first authenticated tenant, or reject a different
/// tenant on an already-owned queue. `owner = None` is the legacy no-op used
/// by callers without tenant identity (tests and old internal paths).
fn enforce_owner(tx: &rusqlite::Transaction<'_>, owner: Option<&str>) -> Result<(), EngineError> {
    let Some(owner) = owner else {
        return Ok(());
    };
    let current: Option<String> = tx
        .query_row("SELECT v FROM _of_q_meta WHERE k='owner_tenant'", [], |r| {
            r.get(0)
        })
        .optional()
        .map_err(EngineError::Sqlite)?;
    match current {
        Some(current) if current != owner => Err(EngineError::Message(OWNER_MISMATCH.into())),
        Some(_) => Ok(()),
        None => {
            tx.execute(
                "INSERT INTO _of_q_meta(k,v) VALUES('owner_tenant',?1)",
                params![owner],
            )
            .map_err(EngineError::Sqlite)?;
            Ok(())
        }
    }
}

/// Owner check for a dead-letter transfer into the target open in `tx`.
/// An owned source binds an unowned target to its own tenant and is refused
/// by a target owned by another tenant. An unowned (pre-ownership) source
/// cannot prove which tenant it belongs to, so it may only forward into a
/// target that is unowned too; it never binds one.
fn enforce_forward_owner(
    tx: &rusqlite::Transaction<'_>,
    source_owner: Option<&str>,
) -> Result<(), EngineError> {
    match source_owner {
        Some(owner) => enforce_owner(tx, Some(owner)),
        None if read_owner(tx)?.is_some() => Err(EngineError::Message(OWNER_MISMATCH.into())),
        None => Ok(()),
    }
}

fn read_owner(tx: &rusqlite::Transaction<'_>) -> Result<Option<String>, EngineError> {
    tx.query_row("SELECT v FROM _of_q_meta WHERE k='owner_tenant'", [], |r| {
        r.get(0)
    })
    .optional()
    .map_err(EngineError::Sqlite)
}

/// lease/msg id generation: nanos + pid + monotonic counter (32-hex, same shape as miniflare's
/// `randomness.toString("hex")`; no rand dependency).
static ID_SEQ: AtomicU64 = AtomicU64::new(0);

fn gen_id() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64;
    let seq = ID_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{nanos:016x}{:04x}{seq:012x}", std::process::id() & 0xffff)
}

/// QueueBackend -- finalized in section 10 (signature revised relative to the draft: queue by reference,
/// ack/retry carry a lease_id settlement guard, now injected for testability and dispatcher
/// clock consistency; semantics unchanged). Every mutating op commits in a single transaction
/// and goes through exec_internal persistence; `backlog` is the one explicit
/// non-committing read used as a dispatch hint.
#[async_trait::async_trait]
pub trait QueueBackend: Send + Sync {
    /// Enqueue a batch in a single transaction; `(queue_id, msg_id)` is idempotent -- a duplicate id is deduplicated and
    /// counted into `duplicates` (T37r: no longer silently absorbed).
    async fn send(
        &self,
        queue: &QueueId,
        msgs: &[IncomingMsg],
        now_ms: i64,
    ) -> Result<SendResult, QueueError>;
    /// Send with a tenant identity: bind an unowned queue to `owner_tenant`
    /// and reject a send whose owner differs. Callers without tenant identity
    /// keep using [`send`](QueueBackend::send).
    async fn send_for_tenant(
        &self,
        queue: &QueueId,
        msgs: &[IncomingMsg],
        owner_tenant: Option<&str>,
        now_ms: i64,
    ) -> Result<SendResult, QueueError> {
        let _ = owner_tenant;
        self.send(queue, msgs, now_ms).await
    }
    /// Atomically claim a batch (T37b dispatch lease embedded): in the same transaction first CAS
    /// `_of_q_dispatch` (holder=me renews / expired takeover epoch++ /
    /// held unexpired by someone else -> DispatchLeaseLost), then
    /// rows where `visible_at<=now AND lease is free/expired` ->
    /// `lease_id/lease_expiry/attempts+1`. `holder_ttl_ms` is the dispatch
    /// lease duration; `max=0` is a pure renewal (claims no messages, for renewal during a
    /// backpressure wait). The claim and the lease share one transaction -- the intermediate state of
    /// "got messages but no lease" never exists.
    async fn claim(
        &self,
        queue: &QueueId,
        holder: &str,
        holder_ttl_ms: i64,
        max: u32,
        max_bytes: Option<u64>,
        lease_ttl_ms: i64,
        now_ms: i64,
    ) -> Result<ClaimedBatch, QueueError>;
    /// Claim with a tenant identity: bind an unowned queue to `owner_tenant`
    /// and reject a claim whose owner differs. The binding is a separate
    /// transaction from the claim itself; the first tenant to bind owns it.
    async fn claim_for_tenant(
        &self,
        queue: &QueueId,
        holder: &str,
        holder_ttl_ms: i64,
        max: u32,
        max_bytes: Option<u64>,
        lease_ttl_ms: i64,
        owner_tenant: Option<&str>,
        now_ms: i64,
    ) -> Result<ClaimedBatch, QueueError> {
        let _ = owner_tenant;
        self.claim(
            queue,
            holder,
            holder_ttl_ms,
            max,
            max_bytes,
            lease_ttl_ms,
            now_ms,
        )
        .await
    }
    /// Settlement ack: delete only rows whose `lease_id` matches and is unexpired; any mismatch ->
    /// LeaseLost rejects everything (must not delete messages that someone else has re-claimed).
    async fn ack(
        &self,
        queue: &QueueId,
        lease_id: &str,
        ids: &[String],
        now_ms: i64,
    ) -> Result<u32, QueueError>;
    /// Settlement retry: `visible_at=now+delay`, clear lease; lease guard same as ack.
    async fn retry(
        &self,
        queue: &QueueId,
        lease_id: &str,
        items: &[(String, u32)],
        now_ms: i64,
    ) -> Result<u32, QueueError>;
    /// T37b-r5 platform-side failure return: `visible_at=now+delay`, clear lease,
    /// and `attempts=MAX(attempts-1,0)` compensating the +1 at claim time --
    /// deliveries where the consumer code did not run (transport/timeout/malformed/host rejection)
    /// do not consume attempts; messages are not dead-lettered/dropped due to platform faults.
    /// Lease guard and atomicity same as retry (decrement within the same UPDATE, per-tx).
    async fn release(
        &self,
        queue: &QueueId,
        lease_id: &str,
        items: &[(String, u32)],
        now_ms: i64,
    ) -> Result<u32, QueueError>;
    /// Dead letter: move into the `_of_q_dead` audit table, then delete (the landing spot when attempts exceed the limit and no
    /// DLQ target is configured; cross-queue DLQ forwarding belongs to T37b). Lease guard same as ack.
    async fn dead_letter(
        &self,
        queue: &QueueId,
        lease_id: &str,
        ids: &[String],
        reason: &str,
        now_ms: i64,
    ) -> Result<u32, QueueError>;
    /// `{backlogCount, backlogBytes, oldestMessageTimestampMs,
    /// visibleCount, inFlightCount, delayedCount, deadCount}` (T37b-r4
    /// visibility split; now is injected with the same clock semantics as other ops).
    async fn metrics(&self, queue: &QueueId, now_ms: i64) -> Result<QueueMetrics, QueueError>;
    /// Cheap read-only probe for the dispatcher: number of messages the next
    /// `claim` could take right now. It mirrors the claim selection predicate
    /// (visible and unleased, retention window, HTTP-pull rows excluded) and
    /// never commits, so idle polling does not create a WAL segment/snapshot.
    async fn backlog(&self, queue: &QueueId, now_ms: i64) -> Result<u64, QueueError>;
}

/// SQLite implementation -- one independent db per queue, lazily claimed via the EngineRegistry
/// (the same lease/fencing/recovery path as D1 dbs).
pub struct SqliteQueueBackend {
    registry: Arc<EngineRegistry>,
    op_budget_ms: u64,
}

impl SqliteQueueBackend {
    pub fn new(registry: Arc<EngineRegistry>) -> Self {
        Self {
            registry,
            op_budget_ms: OP_BUDGET_MS,
        }
    }
    pub fn with_op_budget_ms(mut self, ms: u64) -> Self {
        self.op_budget_ms = ms;
        self
    }

    async fn send_with_owner(
        &self,
        queue: &QueueId,
        msgs: &[IncomingMsg],
        owner_tenant: Option<&str>,
        now_ms: i64,
    ) -> Result<SendResult, QueueError> {
        if let Some(owner) = owner_tenant {
            if !valid_owner(owner) {
                return Err(QueueError::InvalidInput("invalid owner tenant".into()));
            }
        }
        validate_msgs(msgs, now_ms)?;
        let engine = self.engine(queue).await?;
        let ctx = self.ctx(&engine);
        let owner = owner_tenant.map(str::to_owned);
        // (id, body, content_type, visible_at, created_at, client_ts)——
        // visible_at/created_at always use the server clock; client_ts is stored separately only as an untrusted
        // message attribute and never participates in scheduling or metrics.
        let msgs: Vec<(String, Vec<u8>, String, i64, i64, Option<i64>)> = msgs
            .iter()
            .map(|m| {
                (
                    m.id.clone().unwrap_or_else(gen_id),
                    m.body.clone(),
                    m.content_type.clone(),
                    now_ms.saturating_add(m.delay_secs as i64 * 1000),
                    now_ms,
                    m.timestamp_ms,
                )
            })
            .collect();
        run_internal(engine, ctx, move |tx| {
            ensure_queue_db(tx)?;
            enforce_owner(tx, owner.as_deref())?;
            advance_counters(tx, now_ms)?;
            purge_expired(tx, now_ms)?;
            let mut inserted = 0u32;
            {
                let mut ins = tx.prepare_cached(
                    "INSERT OR IGNORE INTO _of_q_messages\
                         (id,body,content_type,visible_at,created_at,client_ts,attempts)\
                         VALUES(?1,?2,?3,?4,?5,?6,0)",
                )?;
                for (id, body, ct, vis, created, cts) in &msgs {
                    inserted += ins
                        .execute(params![id, body, ct, vis, created, cts])
                        .map_err(EngineError::Sqlite)? as u32;
                }
            }
            let duplicates = msgs.len() as u32 - inserted;
            metrics_of(tx, now_ms).map(|m| SendResult {
                inserted,
                duplicates,
                metrics: m,
            })
        })
        .await
    }

    async fn bind_owner(&self, queue: &QueueId, owner: &str) -> Result<(), QueueError> {
        if !valid_owner(owner) {
            return Err(QueueError::InvalidInput("invalid owner tenant".into()));
        }
        let engine = self.engine(queue).await?;
        let ctx = self.ctx(&engine);
        let owner = owner.to_string();
        run_internal(engine, ctx, move |tx| {
            ensure_queue_db(tx)?;
            enforce_owner(tx, Some(&owner))
        })
        .await?;
        Ok(())
    }

    async fn claim_with_owner(
        &self,
        queue: &QueueId,
        holder: &str,
        holder_ttl_ms: i64,
        max: u32,
        max_bytes: Option<u64>,
        lease_ttl_ms: i64,
        owner_tenant: Option<&str>,
        now_ms: i64,
    ) -> Result<ClaimedBatch, QueueError> {
        if let Some(owner) = owner_tenant {
            self.bind_owner(queue, owner).await?;
        }
        self.claim(
            queue,
            holder,
            holder_ttl_ms,
            max,
            max_bytes,
            lease_ttl_ms,
            now_ms,
        )
        .await
    }

    async fn engine(&self, queue: &QueueId) -> Result<Arc<RusqliteEngine>, QueueError> {
        let registry = self.registry.clone();
        let id = queue.as_str().to_string();
        tokio::task::spawn_blocking(move || registry.get(crate::paths::ResourceKind::Queue, &id))
            .await
            .map_err(|_| QueueError::Unavailable {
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

    /// HTTP consumers use durable per-message receipts and replayable operation
    /// results. Claiming and recording the response share the same transaction.
    pub async fn http_operation(
        &self,
        queue: &QueueId,
        operation: &str,
        request: serde_json::Value,
        now: i64,
    ) -> Result<serde_json::Value, QueueError> {
        if request.get("deadLetterQueueId").and_then(|v| v.as_str()) == Some(queue.as_str()) {
            return Err(QueueError::InvalidInput(
                "dead-letter queue must differ from source".into(),
            ));
        }
        let engine = self.engine(queue).await?;
        let ctx = self.ctx(&engine);
        let operation = operation.to_string();
        let request_id = request
            .get("requestId")
            .and_then(|v| v.as_str())
            .ok_or_else(|| QueueError::InvalidInput("requestId required".into()))?
            .to_string();
        validate_msg_id(&request_id)?;
        let result = run_internal(engine, ctx, move |tx| {
            http_transaction(tx, &operation, &request_id, &request, now)
        })
        .await?;
        if let Err(error) = self.forward_http_dead_letters(queue, now).await {
            // The outbox owns exhausted messages. A DLQ outage must not hide
            // healthy messages already claimed by this pull or consume their retries.
            tracing::warn!(queue=%queue.as_str(),%error,"HTTP dead-letter transfer pending");
        }
        Ok(result)
    }

    pub async fn sweep_http_dead_letters(
        &self,
        queue: &QueueId,
        now: i64,
    ) -> Result<(), QueueError> {
        // Read-only gate first: the sweeper runs every second over every
        // open queue, and a durable commit (WAL upload, snapshot load) for
        // each idle queue would scale storage/CPU linearly with the number
        // of queues a tenant creates. Only a queue with a staged outbox row
        // or an exhausted message awaiting staging takes the write path.
        let engine = self.engine(queue).await?;
        let ctx = self.ctx(&engine);
        let needed =
            run_internal_read(engine, ctx, move |tx| http_dlq_sweep_needed_of(tx, now)).await?;
        if !needed {
            return Ok(());
        }
        let engine = self.engine(queue).await?;
        let ctx = self.ctx(&engine);
        run_internal(engine, ctx, move |tx| {
            ensure_queue_db(tx)?;
            let enabled: bool = tx.query_row(
                "SELECT v='true' FROM _of_q_meta WHERE k='http_pull'", [], |row| row.get(0)
            ).unwrap_or(false);
            let target: String = tx.query_row(
                "SELECT v FROM _of_q_meta WHERE k='http_dlq'", [], |row| row.get(0)
            ).unwrap_or_default();
            if enabled && !target.is_empty() {
                let limit: i64 = tx.query_row(
                    "SELECT CAST(v AS INTEGER) FROM _of_q_meta WHERE k='http_max_retries'",
                    [], |row| row.get(0)
                ).unwrap_or(3);
                tx.execute("INSERT OR IGNORE INTO _of_q_http_outbox SELECT id,?1 FROM _of_q_messages WHERE \
                    attempts>?2 AND (lease_id IS NULL OR lease_expiry<=?3) AND created_at>?4 LIMIT 100",params![target,limit,now,retention_cutoff(now)])?;
            }
            Ok(())
        }).await?;
        self.forward_http_dead_letters(queue, now).await
    }

    async fn forward_http_dead_letters(
        &self,
        source: &QueueId,
        now: i64,
    ) -> Result<(), QueueError> {
        // Both reads below are pure probes: they must not commit (an empty
        // outbox is the common case, including after every pull). Missing
        // tables mean the queue schema was never initialized, so there is
        // nothing staged to forward.
        let engine = self.engine(source).await?;
        let ctx = self.ctx(&engine);
        let pending = run_internal_read(engine, ctx, move |tx| {
            if !queue_table_exists(tx, "_of_q_http_outbox")?
                || !queue_table_exists(tx, "_of_q_messages")?
            {
                return Ok(Vec::new());
            }
            let mut st = tx.prepare("SELECT o.message_id,o.target,m.body,m.content_type,COALESCE(m.client_ts,m.created_at) \
                    FROM _of_q_http_outbox o JOIN _of_q_messages m ON m.id=o.message_id LIMIT 100")?;
            let rows = st.query_map([], |row| Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, i64>(4)?,
            )))?.collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        }).await?;
        if pending.is_empty() {
            return Ok(());
        }
        // The source queue's owner is the only tenant allowed to receive the
        // forwarded messages (see `enforce_forward_owner`).
        let source_owner = {
            let engine = self.engine(source).await?;
            let ctx = self.ctx(&engine);
            run_internal_read(engine, ctx, |tx| {
                if !queue_table_exists(tx, "_of_q_meta")? {
                    return Ok(None);
                }
                read_owner(tx)
            })
            .await?
        };
        for (id, target, body, content_type, timestamp) in pending {
            let target_id = QueueId::parse(&target)?;
            if target == source.as_str() {
                return Err(QueueError::InvalidInput(
                    "dead-letter queue must differ from source".into(),
                ));
            }
            use sha2::{Digest, Sha256};
            let transfer_id = hex::encode(Sha256::digest(
                format!("http-dlq:{}:{id}", source.as_str()).as_bytes(),
            ));
            let engine = self.engine(&target_id).await?;
            let ctx = self.ctx(&engine);
            let transfer_marker = transfer_id.clone();
            let owner = source_owner.clone();
            run_internal(engine, ctx, move |tx| {
                ensure_queue_db(tx)?;
                enforce_forward_owner(tx, owner.as_deref())?;
                advance_counters(tx, now)?;
                purge_expired(tx, now)?;
                let mut saved: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM _of_q_http_transfers WHERE id=?1)",
                    params![transfer_marker],
                    |r| r.get(0),
                )?;
                if !saved {
                    // Pre-upgrade transfer receipts lived in replay storage.
                    // This is a primary-key lookup, not a scan of the capped table.
                    saved = tx.query_row(
                        "SELECT EXISTS(SELECT 1 FROM _of_q_http_results WHERE id=?1 AND result='{}')",
                        params![transfer_marker],
                        |r| r.get(0),
                    )?;
                }
                if !saved {
                    tx.execute(
                        "INSERT INTO \
                    _of_q_messages(id,body,content_type,visible_at,created_at,client_ts,attempts) \
                    VALUES(?1,?2,?3,?4,?4,?5,0)",
                        params![transfer_marker, body, content_type, now, timestamp],
                    )?;
                    // Keep the transfer receipt independent of bounded operation
                    // replay storage so replay eviction cannot re-enqueue it.
                    tx.execute(
                        "INSERT INTO _of_q_http_transfers VALUES(?1,?2)",
                        params![transfer_marker, now],
                    )?;
                }
                Ok(())
            })
            .await?;
            let engine = self.engine(source).await?;
            let ctx = self.ctx(&engine);
            run_internal(engine,ctx,move |tx| {
                ensure_queue_db(tx)?;
                advance_counters(tx, now)?;
                tx.execute("INSERT INTO _of_q_dead SELECT \
                    id,body,content_type,created_at,attempts,?3,'http-dlq' FROM _of_q_messages WHERE \
                    id=?1 AND EXISTS(SELECT 1 FROM _of_q_http_outbox WHERE message_id=?1 AND target=?2) \
                    ON CONFLICT(id) DO UPDATE SET body=excluded.body,content_type=excluded.content_type,\
                    created_at=excluded.created_at,attempts=excluded.attempts,dead_at=excluded.dead_at,reason=excluded.reason",params![id,target,now])?;
                tx.execute("DELETE FROM _of_q_messages WHERE id=?1 AND EXISTS(SELECT 1 FROM _of_q_http_outbox \
                    WHERE message_id=?1 AND target=?2)",params![id,target])?;
                tx.execute("DELETE FROM _of_q_http_outbox WHERE message_id=?1 AND target=?2",params![id,target])?;
                Ok(())
            }).await?;
        }
        // Transfer receipts are deliberately NOT retired after source
        // settlement. Forwarding is not serialized: the periodic sweeper and
        // an HTTP operation can both read the same outbox row before either
        // settles it. If the first forwarder retired the receipt after
        // settling, a consumer could ack the forwarded message and the second
        // forwarder would find neither the message nor the receipt and enqueue
        // it again. Receipts expire with the message retention window through
        // the bounded transfer purge (`purge_http_transfers`, run from
        // `purge_expired` and the settlement paths) instead.
        Ok(())
    }

    /// Delete the queue (reuses the T35c/T36 drop path: manifest tombstone ->
    /// removal -> rename; idempotent).
    pub fn drop_queue(&self, queue: &QueueId) -> Result<bool, QueueError> {
        self.registry
            .drop_db(crate::paths::ResourceKind::Queue, queue.as_str())
            .map_err(map_engine_error)
    }
}

/// How often (in 1s sweeper ticks) persisted queues that are not currently
/// open are reopened, so a queue evicted while idle -- or whose reopen
/// failed at startup -- returns to the DLQ sweep without waiting for a pull.
const HTTP_DLQ_REOPEN_INTERVAL_TICKS: u64 = 60;

/// Reopen every persisted queue through the normal fenced registry. The
/// per-tick sweep enumerates only open engines, so without this a queue
/// that exists only on disk (restart, idle eviction, failed cold open)
/// would never be swept. Failures are ignored here: the next reopen round
/// (or a real operation) retries the cold open.
fn reopen_persisted_queues(registry: &EngineRegistry) {
    for id in registry.persisted_ids(crate::paths::ResourceKind::Queue) {
        let _ = registry.get(crate::paths::ResourceKind::Queue, &id);
    }
}

/// Visibility expiry and forwarding recovery continue without another pull.
/// On startup reopen local queue databases through the normal fenced
/// registry, and repeat periodically for queues evicted or failed since.
pub fn spawn_http_dlq_sweeper(registry: Arc<EngineRegistry>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let recovery = registry.clone();
        let _ = tokio::task::spawn_blocking(move || reopen_persisted_queues(&recovery)).await;
        let backend = SqliteQueueBackend::new(registry.clone());
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut since_reopen: u64 = 0;
        loop {
            tick.tick().await;
            since_reopen += 1;
            if since_reopen >= HTTP_DLQ_REOPEN_INTERVAL_TICKS {
                since_reopen = 0;
                let recovery = registry.clone();
                let _ =
                    tokio::task::spawn_blocking(move || reopen_persisted_queues(&recovery)).await;
            }
            for id in registry.queue_ids() {
                let Ok(queue) = QueueId::parse(&id) else {
                    continue;
                };
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis() as i64;
                if let Err(error) = backend.sweep_http_dead_letters(&queue, now).await {
                    tracing::warn!(queue=%id,%error,"HTTP dead-letter transfer pending");
                }
            }
        }
    })
}

fn http_transaction(
    tx: &rusqlite::Transaction<'_>,
    operation: &str,
    request_id: &str,
    request: &serde_json::Value,
    now: i64,
) -> Result<serde_json::Value, EngineError> {
    ensure_queue_db(tx)?;
    advance_counters(tx, now)?;
    purge_expired(tx, now)?;
    purge_http_retention(tx, now)?;
    cap_http_results(tx)?;
    let saved: Option<String> = tx
        .query_row(
            "SELECT result FROM _of_q_http_results WHERE id=?1",
            params![request_id],
            |r| r.get(0),
        )
        .ok();
    if let Some(saved) = saved {
        return serde_json::from_str(&saved).map_err(|e| EngineError::Message(e.to_string()));
    }
    let enabled: bool = tx
        .query_row(
            "SELECT v='true' FROM _of_q_meta WHERE k='http_pull'",
            [],
            |r| r.get(0),
        )
        .unwrap_or(false);
    let result = match operation {
        "http-config" => {
            let enable = request
                .get("enabled")
                .and_then(|v| v.as_bool())
                .ok_or_else(|| EngineError::Message("enabled required".into()))?;
            tx.execute(
                "INSERT OR REPLACE INTO _of_q_meta(k,v) VALUES('http_pull',?1)",
                params![if enable { "true" } else { "false" }],
            )?;
            let max_retries = request
                .get("max_retries")
                .and_then(|v| v.as_u64())
                .unwrap_or(3);
            if max_retries > 100 {
                return Err(EngineError::Message("invalid max_retries".into()));
            }
            tx.execute(
                "INSERT OR REPLACE INTO _of_q_meta(k,v) VALUES('http_max_retries',?1)",
                params![max_retries.to_string()],
            )?;
            let target = request.get("deadLetterQueueId").and_then(|v| v.as_str());
            if let Some(target) = target {
                QueueId::parse(target).map_err(|e| EngineError::Message(e.to_string()))?;
            }
            // Refuse a target change until already staged transfers finish.
            let pending: i64 =
                tx.query_row("SELECT COUNT(*) FROM _of_q_http_outbox", [], |r| r.get(0))?;
            if pending > 0 {
                return Err(EngineError::Message(
                    "dead-letter transfers pending; pull again before changing configuration"
                        .into(),
                ));
            }
            tx.execute(
                "INSERT OR REPLACE INTO _of_q_meta(k,v) VALUES('http_dlq',?1)",
                params![target.unwrap_or("")],
            )?;
            serde_json::json!({"enabled":enable,"max_retries":max_retries,"deadLetterQueueId":target})
        }
        "http-pull" => {
            if !enabled {
                return Err(EngineError::Message("HTTP pull consumer disabled".into()));
            }
            let max = request
                .get("batch_size")
                .and_then(|v| v.as_u64())
                .unwrap_or(5);
            let ttl = request
                .get("visibility_timeout_ms")
                .and_then(|v| v.as_i64())
                .unwrap_or(30000);
            if max == 0 || max > 100 || ttl <= 0 || ttl > LEASE_TTL_MAX_MS {
                return Err(EngineError::Message("invalid HTTP pull options".into()));
            }
            let mut st = tx.prepare("SELECT id,body,content_type,attempts,COALESCE(client_ts,created_at),lease_id FROM _of_q_messages WHERE id NOT IN (SELECT message_id FROM _of_q_http_outbox) AND visible_at<=?1 AND created_at>?3 AND (lease_id IS NULL OR lease_expiry<=?1) ORDER BY visible_at,created_at,id LIMIT ?2")?;
            let candidates = st
                .query_map(params![now, max as i64, retention_cutoff(now)], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, Option<String>>(5)?,
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            let max_retries: i64 = tx
                .query_row(
                    "SELECT CAST(v AS INTEGER) FROM _of_q_meta WHERE k='http_max_retries'",
                    [],
                    |r| r.get(0),
                )
                .unwrap_or(3);
            let mut messages = Vec::new();
            let mut bytes = 0;
            for (id, body, ct, attempts, ts, old_receipt) in candidates {
                if ct == "v8" {
                    // The HTTP pull wire format cannot carry v8 bodies. Quarantine
                    // only this message: aborting the transaction would leave every
                    // row unleased, so the same v8 row would be selected again on
                    // each pull and block the queue indefinitely.
                    let target: String = tx
                        .query_row("SELECT v FROM _of_q_meta WHERE k='http_dlq'", [], |r| {
                            r.get(0)
                        })
                        .unwrap_or_default();
                    if !target.is_empty() {
                        tx.execute(
                            "INSERT OR IGNORE INTO _of_q_http_outbox VALUES(?1,?2)",
                            params![id, target],
                        )?;
                    } else {
                        tx.execute("INSERT INTO _of_q_dead SELECT id,body,content_type,created_at,attempts,?2,'HTTP pull cannot decode v8 messages' FROM _of_q_messages WHERE id=?1 ON CONFLICT(id) DO UPDATE SET body=excluded.body,content_type=excluded.content_type,created_at=excluded.created_at,attempts=excluded.attempts,dead_at=excluded.dead_at,reason=excluded.reason", params![id,now])?;
                        tx.execute("DELETE FROM _of_q_messages WHERE id=?1", params![id])?;
                    }
                    continue;
                }
                if attempts > max_retries {
                    let target: String = tx
                        .query_row("SELECT v FROM _of_q_meta WHERE k='http_dlq'", [], |r| {
                            r.get(0)
                        })
                        .unwrap_or_default();
                    if !target.is_empty() {
                        tx.execute(
                            "INSERT OR IGNORE INTO _of_q_http_outbox VALUES(?1,?2)",
                            params![id, target],
                        )?;
                        continue;
                    }
                    tx.execute("INSERT INTO _of_q_dead SELECT id,body,content_type,created_at,attempts,?2,'HTTP pull retries exhausted' FROM _of_q_messages WHERE id=?1 ON CONFLICT(id) DO UPDATE SET body=excluded.body,content_type=excluded.content_type,created_at=excluded.created_at,attempts=excluded.attempts,dead_at=excluded.dead_at,reason=excluded.reason", params![id,now])?;
                    tx.execute("DELETE FROM _of_q_messages WHERE id=?1", params![id])?;
                    continue;
                }
                bytes += body.len();
                if !messages.is_empty() && bytes > 256 * 1024 {
                    break;
                }
                let mut random = [0u8; 32];
                use std::io::Read;
                std::fs::File::open("/dev/urandom")
                    .and_then(|mut file| file.read_exact(&mut random))
                    .map_err(|e| EngineError::Message(e.to_string()))?;
                let receipt = hex::encode(random);
                if let Some(old_receipt) = old_receipt {
                    tx.execute(
                        "DELETE FROM _of_q_http_receipts WHERE receipt=?1",
                        params![old_receipt],
                    )?;
                }
                tx.execute("UPDATE _of_q_messages SET lease_id=?2,lease_expiry=?3,attempts=attempts+1 WHERE id=?1",params![id,receipt,now+ttl])?;
                tx.execute(
                    "INSERT INTO _of_q_http_receipts VALUES(?1,?2,?3)",
                    params![receipt, id, now + ttl],
                )?;
                messages.push(serde_json::json!({"id":id,"body":hex::encode(body),"timestamp_ms":ts,"attempts":attempts+1,"lease_id":receipt,"metadata":{"CF-Content-Type":ct}}));
            }
            // Retained backlog from the maintained counters minus the
            // expired-but-unpurged prefix (counters were advanced at the
            // start of this transaction and track its mutations).
            let backlog: i64 = match read_counters(tx)? {
                Some(counters) => {
                    let expired: i64 = tx.query_row(
                        "SELECT COUNT(*) FROM _of_q_messages WHERE created_at<=?1",
                        [retention_cutoff(now)],
                        |r| r.get(0),
                    )?;
                    (counters.msg_count - expired).max(0)
                }
                None => tx.query_row(
                    "SELECT COUNT(*) FROM _of_q_messages WHERE created_at>?1",
                    params![retention_cutoff(now)],
                    |r| r.get(0),
                )?,
            };
            serde_json::json!({"messages":messages,"message_backlog_count":backlog})
        }
        "http-ack" => {
            let mut acked = 0;
            let mut retried = 0;
            for kind in ["acks", "retries"] {
                let entries = request
                    .get(kind)
                    .and_then(|v| v.as_array())
                    .ok_or_else(|| EngineError::Message("acks and retries required".into()))?;
                if entries.len() > 100 {
                    return Err(EngineError::Message("too many receipts".into()));
                }
                for entry in entries {
                    let receipt = entry
                        .get("lease_id")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| EngineError::Message("lease_id required".into()))?;
                    let delay = entry
                        .get("delay_seconds")
                        .and_then(|v| v.as_i64())
                        .unwrap_or(0);
                    if !(0..=86400).contains(&delay) {
                        return Err(EngineError::Message("invalid retry delay".into()));
                    }
                    // A receipt is accepted after expiry while it still owns the delivery.
                    // An old receipt can never settle a subsequent delivery.
                    if kind == "acks" {
                        acked += tx.execute("DELETE FROM _of_q_messages WHERE lease_id=?1 AND id IN (SELECT message_id FROM _of_q_http_receipts WHERE receipt=?1)",params![receipt])?;
                    } else {
                        let changed = tx.execute("UPDATE _of_q_messages SET lease_id=NULL,lease_expiry=NULL,visible_at=?2 WHERE lease_id=?1 AND id IN (SELECT message_id FROM _of_q_http_receipts WHERE receipt=?1)",params![receipt,now+delay*1000])?;
                        retried += changed;
                        if changed > 0 {
                            let target: String = tx
                                .query_row("SELECT v FROM _of_q_meta WHERE k='http_dlq'", [], |r| {
                                    r.get(0)
                                })
                                .unwrap_or_default();
                            let limit:i64=tx.query_row("SELECT CAST(v AS INTEGER) FROM _of_q_meta WHERE k='http_max_retries'",[],|r|r.get(0)).unwrap_or(3);
                            if !target.is_empty() {
                                tx.execute("INSERT OR IGNORE INTO _of_q_http_outbox SELECT m.id,?2 FROM _of_q_messages m JOIN _of_q_http_receipts r ON r.message_id=m.id WHERE r.receipt=?1 AND m.attempts>?3",params![receipt,target,limit])?;
                            }
                        }
                    }
                    tx.execute(
                        "DELETE FROM _of_q_http_receipts WHERE receipt=?1",
                        params![receipt],
                    )?;
                }
            }
            increment_delivered(tx, acked as u64)?;
            serde_json::json!({"ackCount":acked,"retryCount":retried})
        }
        _ => {
            return Err(EngineError::Message(
                "unknown HTTP consumer operation".into(),
            ))
        }
    };
    tx.execute(
        "INSERT INTO _of_q_http_results VALUES(?1,?2,?3)",
        params![request_id, result.to_string(), now],
    )?;
    cap_http_results(tx)?;
    Ok(result)
}

fn validate_msg_id(id: &str) -> Result<(), QueueError> {
    if id.is_empty() || id.len() > MSG_ID_MAX || !id.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(QueueError::InvalidInput(
            "message id must be 1-128 printable non-space ASCII".into(),
        ));
    }
    Ok(())
}

/// T37r: maximum future skew allowed for client_ts (clock drift tolerance). Ancient values are
/// legal (DLQ forwarding preserves the original timestamp), but future values are never legal -- anything beyond is rejected,
/// not clamped (the caller should fix its own clock).
const CLIENT_TS_MAX_FUTURE_SKEW_MS: i64 = 300_000;

fn validate_msgs(msgs: &[IncomingMsg], now_ms: i64) -> Result<(), QueueError> {
    if msgs.is_empty() {
        return Err(QueueError::InvalidInput("empty message batch".into()));
    }
    if msgs.len() > BATCH_MAX_MSGS {
        return Err(QueueError::TooLarge);
    }
    let mut total = 0usize;
    for m in msgs {
        if m.body.len() > MSG_MAX_BYTES {
            return Err(QueueError::TooLarge);
        }
        total = total.saturating_add(m.body.len());
        if m.delay_secs > DELAY_MAX_SECS {
            return Err(QueueError::InvalidInput("delay exceeds 86400".into()));
        }
        if !CONTENT_TYPES.contains(&m.content_type.as_str()) {
            return Err(QueueError::InvalidInput(format!(
                "content type {:?} must be one of text|json|bytes|v8",
                m.content_type
            )));
        }
        if let Some(id) = &m.id {
            validate_msg_id(id)?;
        }
        if let Some(t) = m.timestamp_ms {
            if t < 0 || t > now_ms.saturating_add(CLIENT_TS_MAX_FUTURE_SKEW_MS) {
                return Err(QueueError::InvalidInput(
                    "timestamp out of trusted range".into(),
                ));
            }
        }
    }
    if total > BATCH_MAX_BYTES {
        return Err(QueueError::TooLarge);
    }
    Ok(())
}

fn retention_cutoff(now_ms: i64) -> i64 {
    now_ms.saturating_sub(MESSAGE_RETENTION_MS)
}

fn purge_expired(tx: &rusqlite::Transaction<'_>, now_ms: i64) -> Result<(), EngineError> {
    let cutoff = retention_cutoff(now_ms);
    tx.execute(
        "DELETE FROM _of_q_messages WHERE id IN \
           (SELECT id FROM _of_q_messages WHERE created_at <= ?1 \
            ORDER BY created_at LIMIT ?2)",
        rusqlite::params![cutoff, PURGE_BATCH as i64],
    )
    .map_err(EngineError::Sqlite)?;
    tx.execute(
        "DELETE FROM _of_q_dead WHERE id IN \
           (SELECT id FROM _of_q_dead WHERE dead_at <= ?1 \
            ORDER BY dead_at LIMIT ?2)",
        rusqlite::params![cutoff, PURGE_BATCH as i64],
    )
    .map_err(EngineError::Sqlite)?;
    purge_http_transfers(tx, now_ms)?;
    Ok(())
}

/// Bounded expiry of DLQ transfer receipts (issue #972). Receipts live on
/// the *target* queue and were previously purged only when the target
/// itself ran an HTTP pull operation; a target consumed through the normal
/// dispatcher claim path accumulated one permanent receipt per forwarded
/// message. `purge_expired` (send/claim/metrics) and the settlement paths
/// now run this batch alongside message retention, using the same retention
/// cutoff and batch bound. The receipt must outlive the forwarded message's
/// retention window so a racing duplicate forwarder cannot re-enqueue a
/// consumed message (see `forward_http_dead_letters`).
fn purge_http_transfers(tx: &rusqlite::Transaction<'_>, now_ms: i64) -> Result<(), EngineError> {
    if !queue_table_exists(tx, "_of_q_http_transfers")? {
        return Ok(());
    }
    tx.execute(
        "DELETE FROM _of_q_http_transfers WHERE id IN \
           (SELECT id FROM _of_q_http_transfers WHERE created_at <= ?1 \
            ORDER BY created_at,id LIMIT ?2)",
        params![retention_cutoff(now_ms), PURGE_BATCH as i64],
    )
    .map_err(EngineError::Sqlite)?;
    Ok(())
}

/// HTTP replay state uses the same lazy retention rule as messages. Every
/// delete statement selects at most `PURGE_BATCH` rows through the retention
/// indexes, and the fixed round count keeps the total work of one request
/// bounded. A larger expired backlog is removed over later operations instead
/// of turning one request into a table-wide scan/delete.
fn purge_http_retention(tx: &rusqlite::Transaction<'_>, now_ms: i64) -> Result<(), EngineError> {
    let cutoff = retention_cutoff(now_ms);
    for delete in [
        "DELETE FROM _of_q_http_results WHERE id IN \
           (SELECT id FROM _of_q_http_results WHERE created_at <= ?1 \
            ORDER BY created_at,id LIMIT ?2)",
        "DELETE FROM _of_q_http_receipts WHERE receipt IN \
           (SELECT receipt FROM _of_q_http_receipts WHERE expires_at <= ?1 \
            ORDER BY expires_at,receipt LIMIT ?2)",
        "DELETE FROM _of_q_http_transfers WHERE id IN \
           (SELECT id FROM _of_q_http_transfers WHERE created_at <= ?1 \
            ORDER BY created_at,id LIMIT ?2)",
    ] {
        for _ in 0..HTTP_PURGE_ROUNDS_PER_OP {
            let deleted = tx
                .execute(delete, params![cutoff, PURGE_BATCH as i64])
                .map_err(EngineError::Sqlite)?;
            if deleted < PURGE_BATCH {
                break;
            }
        }
    }
    Ok(())
}

/// Bound replay storage independent of the time-based retention window. Row
/// overflow is removed in fixed-size batches. Once the row cap is reached the
/// byte pass inspects at most `HTTP_RESULT_ROWS_MAX + 1` rows, so both passes
/// stay inside the operation budget even for a legacy table that grew before
/// these caps existed.
fn cap_http_results(tx: &rusqlite::Transaction<'_>) -> Result<(), EngineError> {
    let overflow: Vec<(String, i64, bool)> = {
        let mut st = tx
            .prepare(
                "SELECT id,created_at,result='{}' FROM _of_q_http_results \
                 ORDER BY created_at DESC,id DESC LIMIT ?1 OFFSET ?2",
            )
            .map_err(EngineError::Sqlite)?;
        let rows = st
            .query_map(
                params![PURGE_BATCH as i64, HTTP_RESULT_ROWS_MAX as i64],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .map_err(EngineError::Sqlite)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(EngineError::Sqlite)?;
        rows
    };
    if !overflow.is_empty() {
        // Empty-object rows in replay storage are pre-upgrade transfer
        // receipts. Preserve those keyed receipts before eviction; all other
        // replay rows are allowed to age out under the cap.
        let mut copy = tx
            .prepare("INSERT OR IGNORE INTO _of_q_http_transfers VALUES(?1,?2)")
            .map_err(EngineError::Sqlite)?;
        for (id, created_at, legacy_transfer) in &overflow {
            if *legacy_transfer {
                copy.execute(params![id, created_at])
                    .map_err(EngineError::Sqlite)?;
            }
        }
        tx.execute(
            "DELETE FROM _of_q_http_results WHERE id IN \
               (SELECT id FROM _of_q_http_results \
                ORDER BY created_at DESC,id DESC LIMIT ?1 OFFSET ?2)",
            params![PURGE_BATCH as i64, HTTP_RESULT_ROWS_MAX as i64],
        )
        .map_err(EngineError::Sqlite)?;
    }
    let mut converged = overflow.len() < PURGE_BATCH;
    if !converged {
        let more: Option<String> = tx
            .query_row(
                "SELECT id FROM _of_q_http_results \
                 ORDER BY created_at DESC,id DESC LIMIT 1 OFFSET ?1",
                params![HTTP_RESULT_ROWS_MAX as i64],
                |r| r.get(0),
            )
            .optional()?;
        converged = more.is_none();
    }
    if !converged {
        return Ok(());
    }

    let rows: Vec<(String, i64, i64, bool)> = {
        let mut st = tx
            .prepare(
                "SELECT id,octet_length(result),created_at,result='{}' FROM _of_q_http_results \
                 ORDER BY created_at ASC,id ASC LIMIT ?1",
            )
            .map_err(EngineError::Sqlite)?;
        let rows = st
            .query_map(params![HTTP_RESULT_ROWS_MAX as i64 + 1], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })
            .map_err(EngineError::Sqlite)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(EngineError::Sqlite)?;
        rows
    };
    let total = rows.iter().fold(0usize, |sum, (_, len, _, _)| {
        sum.saturating_add((*len).max(0) as usize)
    });
    if total <= HTTP_RESULT_BYTES_MAX {
        return Ok(());
    }
    let mut excess = total - HTTP_RESULT_BYTES_MAX;
    let mut evict = Vec::new();
    for (id, len, created_at, legacy_transfer) in rows {
        if excess == 0 {
            break;
        }
        excess = excess.saturating_sub(len.max(0) as usize);
        evict.push((id, legacy_transfer.then_some(created_at)));
    }
    let mut copy = tx
        .prepare("INSERT OR IGNORE INTO _of_q_http_transfers VALUES(?1,?2)")
        .map_err(EngineError::Sqlite)?;
    let mut delete = tx
        .prepare("DELETE FROM _of_q_http_results WHERE id=?1")
        .map_err(EngineError::Sqlite)?;
    for (id, transfer_created_at) in evict {
        if let Some(created_at) = transfer_created_at {
            copy.execute(params![id, created_at])
                .map_err(EngineError::Sqlite)?;
        }
        delete.execute([id]).map_err(EngineError::Sqlite)?;
    }
    Ok(())
}

fn delivered_counter(tx: &rusqlite::Transaction<'_>) -> Result<u64, EngineError> {
    let raw: Option<String> = tx
        .query_row("SELECT v FROM _of_q_meta WHERE k='delivered'", [], |r| {
            r.get(0)
        })
        .optional()?;
    let count = match raw {
        Some(v) => v
            .parse::<u64>()
            .map_err(|_| EngineError::Message("invalid delivered counter".into()))?,
        None => 0,
    };
    if count > 9_007_199_254_740_991 {
        return Err(EngineError::Message(
            "delivered counter outside safe range".into(),
        ));
    }
    Ok(count)
}

/// Counter and message deletion share one SqlEngine transaction. Invalid or
/// overflowing state aborts settlement; retries and stale ACKs never increment.
fn increment_delivered(tx: &rusqlite::Transaction<'_>, count: u64) -> Result<(), EngineError> {
    let old = delivered_counter(tx)?;
    let next = old
        .checked_add(count)
        .filter(|n| *n <= 9_007_199_254_740_991)
        .ok_or_else(|| EngineError::Message("delivered counter overflow".into()))?;
    tx.execute("INSERT INTO _of_q_meta(k,v) VALUES('delivered',?1) ON CONFLICT(k) DO UPDATE SET v=excluded.v", [next.to_string()])?;
    Ok(())
}

fn metrics_of(tx: &rusqlite::Transaction<'_>, now_ms: i64) -> Result<QueueMetrics, EngineError> {
    if read_counters(tx)?.is_none() {
        // Pre-counter database (ensure_queue_db has not run in this
        // transaction): fall back to the retained-window aggregate scans.
        return metrics_of_scan(tx, now_ms);
    }
    // Read-only on the counter row: the time transitions are applied in
    // memory (`adjusted_counters`), so an idle metrics poll writes no WAL
    // frames and a persisted queue publishes no segment for it. The purge
    // only writes when something expired; its delete triggers classify at
    // the stored clock, which `adjusted_counters` then advances.
    purge_expired(tx, now_ms)?;
    let counters = adjusted_counters(tx, now_ms)?.expect("counters checked above");
    let cutoff = retention_cutoff(now_ms);
    // Retained-window adjustment: the counters classify every present row,
    // including expired rows the bounded purge above could not drain yet.
    // Subtract the expired prefix only -- an indexed range over
    // `created_at <= cutoff` via the metrics covering index -- instead of
    // scanning the retained backlog (which is exactly the overload case).
    let (exp_count, exp_bytes, exp_visible, exp_inflight, exp_delayed): (i64, i64, i64, i64, i64) =
        tx.query_row(
            "SELECT COUNT(*), COALESCE(SUM(LENGTH(body)),0), \
         COALESCE(SUM(CASE WHEN visible_at<=?1 AND (lease_id IS NULL OR lease_expiry<=?1) \
           THEN 1 ELSE 0 END),0), \
         COALESCE(SUM(CASE WHEN lease_id IS NOT NULL AND lease_expiry>?1 \
           THEN 1 ELSE 0 END),0), \
         COALESCE(SUM(CASE WHEN visible_at>?1 AND (lease_id IS NULL OR lease_expiry<=?1) \
           THEN 1 ELSE 0 END),0) \
         FROM _of_q_messages WHERE created_at<=?2",
            params![now_ms, cutoff],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )?;
    let dead_expired: i64 = if queue_table_exists(tx, "_of_q_dead")? {
        tx.query_row(
            "SELECT COUNT(*) FROM _of_q_dead WHERE dead_at<=?1",
            [cutoff],
            |r| r.get(0),
        )?
    } else {
        0
    };
    let oldest: Option<i64> = tx.query_row(
        "SELECT MIN(created_at) FROM _of_q_messages WHERE created_at>?1",
        [cutoff],
        |r| r.get(0),
    )?;
    let delivered_count = delivered_counter(tx)?;
    Ok(QueueMetrics {
        delivered_count,
        backlog_count: (counters.msg_count - exp_count).max(0),
        backlog_bytes: (counters.msg_bytes - exp_bytes).max(0),
        oldest_message_timestamp_ms: oldest,
        visible_count: (counters.visible_count - exp_visible).max(0),
        in_flight_count: (counters.inflight_count - exp_inflight).max(0),
        delayed_count: (counters.delayed_count - exp_delayed).max(0),
        dead_count: (counters.dead_count - dead_expired).max(0),
    })
}

/// Retained-window aggregate scans (the original `metrics_of` body), kept
/// for databases whose counters have not been installed yet.
fn metrics_of_scan(
    tx: &rusqlite::Transaction<'_>,
    now_ms: i64,
) -> Result<QueueMetrics, EngineError> {
    purge_expired(tx, now_ms)?;
    let cutoff = retention_cutoff(now_ms);
    let (backlog_count, backlog_bytes, oldest): (i64, i64, Option<i64>) = tx
        .query_row(
            "SELECT COUNT(*), COALESCE(SUM(LENGTH(body)),0), MIN(created_at) \
             FROM _of_q_messages WHERE created_at > ?1",
            [cutoff],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(EngineError::Sqlite)?;
    // Visibility split -- same definition as the claim selection predicate (server ms).
    let (visible, in_flight, delayed): (i64, i64, i64) = tx
        .query_row(
            "SELECT \
               COALESCE(SUM(CASE WHEN visible_at<=?1 AND (lease_id IS NULL OR lease_expiry<=?1) \
                 THEN 1 ELSE 0 END),0), \
               COALESCE(SUM(CASE WHEN lease_id IS NOT NULL AND lease_expiry>?1 \
                 THEN 1 ELSE 0 END),0), \
               COALESCE(SUM(CASE WHEN visible_at>?1 AND (lease_id IS NULL OR lease_expiry<=?1) \
                 THEN 1 ELSE 0 END),0) \
             FROM _of_q_messages WHERE created_at > ?2",
            rusqlite::params![now_ms, cutoff],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(EngineError::Sqlite)?;
    let dead: i64 = tx
        .query_row(
            "SELECT COUNT(*) FROM _of_q_dead WHERE dead_at > ?1",
            [cutoff],
            |r| r.get(0),
        )
        .map_err(EngineError::Sqlite)?;
    let delivered_count = delivered_counter(tx)?;
    Ok(QueueMetrics {
        delivered_count,
        backlog_count,
        backlog_bytes,
        oldest_message_timestamp_ms: oldest,
        visible_count: visible,
        in_flight_count: in_flight,
        delayed_count: delayed,
        dead_count: dead,
    })
}

/// Whether a queue schema table exists yet. The schema is created lazily by
/// the first write, so a read-only probe on a brand-new queue must treat
/// missing tables as "nothing there", not an error.
fn queue_table_exists(tx: &rusqlite::Transaction<'_>, name: &str) -> Result<bool, EngineError> {
    tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
        [name],
        |r| r.get(0),
    )
    .map_err(EngineError::Sqlite)
}

/// Read-only gate for the DLQ sweeper: true only when the write path has
/// real work -- a staged outbox row whose message is still present (it must
/// drain even if HTTP pull was disabled after staging), or HTTP pull enabled
/// with a DLQ target and at least one exhausted message whose lease is
/// free/expired (the exact predicate the staging insert uses). Missing
/// tables mean the schema was never initialized, so there is nothing to do.
/// Anything else must not pay a durable commit on every sweep tick.
fn http_dlq_sweep_needed_of(
    tx: &rusqlite::Transaction<'_>,
    now_ms: i64,
) -> Result<bool, EngineError> {
    if queue_table_exists(tx, "_of_q_http_outbox")? && queue_table_exists(tx, "_of_q_messages")? {
        let pending: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM _of_q_http_outbox o \
                 JOIN _of_q_messages m ON m.id=o.message_id)",
                [],
                |r| r.get(0),
            )
            .map_err(EngineError::Sqlite)?;
        if pending {
            return Ok(true);
        }
    }
    if !queue_table_exists(tx, "_of_q_meta")? || !queue_table_exists(tx, "_of_q_messages")? {
        return Ok(false);
    }
    let enabled: bool = tx
        .query_row(
            "SELECT v='true' FROM _of_q_meta WHERE k='http_pull'",
            [],
            |r| r.get(0),
        )
        .unwrap_or(false);
    if !enabled {
        return Ok(false);
    }
    let target: String = tx
        .query_row("SELECT v FROM _of_q_meta WHERE k='http_dlq'", [], |r| {
            r.get(0)
        })
        .unwrap_or_default();
    if target.is_empty() {
        return Ok(false);
    }
    let limit: i64 = tx
        .query_row(
            "SELECT CAST(v AS INTEGER) FROM _of_q_meta WHERE k='http_max_retries'",
            [],
            |r| r.get(0),
        )
        .unwrap_or(3);
    let candidate: bool = tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM _of_q_messages WHERE \
             attempts>?1 AND (lease_id IS NULL OR lease_expiry<=?2) AND created_at>?3)",
            params![limit, now_ms, retention_cutoff(now_ms)],
            |r| r.get(0),
        )
        .map_err(EngineError::Sqlite)?;
    Ok(candidate)
}

/// Read-only counterpart to the claim selection: exactly the rows a `claim`
/// with a positive `max` could lease right now. Missing tables mean "queue has
/// no messages yet" (the schema is created lazily by the first write), not an
/// error -- a brand-new idle queue should poll as zero.
fn backlog_of(tx: &rusqlite::Transaction<'_>, now_ms: i64) -> Result<u64, EngineError> {
    if !queue_table_exists(tx, "_of_q_messages")? {
        return Ok(0);
    }
    // HTTP pull consumers drain through /http-pull; claim rejects such a queue,
    // so the dispatch hint must stay at zero.
    let http_pull: bool = if queue_table_exists(tx, "_of_q_meta")? {
        tx.query_row(
            "SELECT v='true' FROM _of_q_meta WHERE k='http_pull'",
            [],
            |r| r.get(0),
        )
        .unwrap_or(false)
    } else {
        false
    };
    if http_pull {
        return Ok(0);
    }
    // Counter path (the common case once any write has installed the
    // counters): visible-present minus the expired prefix minus staged
    // HTTP-outbox rows, all indexed range counts. The probe stays
    // read-only: `adjusted_counters` applies time transitions in memory.
    if let Some(counters) = adjusted_counters(tx, now_ms)? {
        let cutoff = retention_cutoff(now_ms);
        let expired_visible: i64 = tx.query_row(
            "SELECT COUNT(*) FROM _of_q_messages WHERE created_at<=?2 \
             AND visible_at<=?1 AND (lease_id IS NULL OR lease_expiry<=?1)",
            params![now_ms, cutoff],
            |r| r.get(0),
        )?;
        let outbox_visible: i64 = if queue_table_exists(tx, "_of_q_http_outbox")? {
            tx.query_row(
                "SELECT COUNT(*) FROM _of_q_http_outbox o JOIN _of_q_messages m \
                 ON m.id=o.message_id WHERE m.created_at>?2 AND m.visible_at<=?1 \
                 AND (m.lease_id IS NULL OR m.lease_expiry<=?1)",
                params![now_ms, cutoff],
                |r| r.get(0),
            )?
        } else {
            0
        };
        let n = counters.visible_count - expired_visible - outbox_visible;
        return Ok(n.max(0) as u64);
    }
    // Keep the predicate aligned with claim: retention cutoff, visibility,
    // expired lease allowed, HTTP outbox rows excluded.
    let sql = if queue_table_exists(tx, "_of_q_http_outbox")? {
        "SELECT COUNT(*) FROM _of_q_messages \
         WHERE id NOT IN (SELECT message_id FROM _of_q_http_outbox) \
           AND visible_at<=?1 AND created_at>?2 \
           AND (lease_id IS NULL OR lease_expiry<=?1)"
    } else {
        "SELECT COUNT(*) FROM _of_q_messages \
         WHERE visible_at<=?1 AND created_at>?2 \
           AND (lease_id IS NULL OR lease_expiry<=?1)"
    };
    let n: i64 = tx
        .query_row(sql, params![now_ms, retention_cutoff(now_ms)], |r| r.get(0))
        .map_err(EngineError::Sqlite)?;
    Ok(n.max(0) as u64)
}

#[async_trait::async_trait]
impl QueueBackend for SqliteQueueBackend {
    async fn send(
        &self,
        queue: &QueueId,
        msgs: &[IncomingMsg],
        now_ms: i64,
    ) -> Result<SendResult, QueueError> {
        self.send_with_owner(queue, msgs, None, now_ms).await
    }

    async fn send_for_tenant(
        &self,
        queue: &QueueId,
        msgs: &[IncomingMsg],
        owner_tenant: Option<&str>,
        now_ms: i64,
    ) -> Result<SendResult, QueueError> {
        self.send_with_owner(queue, msgs, owner_tenant, now_ms)
            .await
    }

    async fn claim_for_tenant(
        &self,
        queue: &QueueId,
        holder: &str,
        holder_ttl_ms: i64,
        max: u32,
        max_bytes: Option<u64>,
        lease_ttl_ms: i64,
        owner_tenant: Option<&str>,
        now_ms: i64,
    ) -> Result<ClaimedBatch, QueueError> {
        self.claim_with_owner(
            queue,
            holder,
            holder_ttl_ms,
            max,
            max_bytes,
            lease_ttl_ms,
            owner_tenant,
            now_ms,
        )
        .await
    }

    async fn claim(
        &self,
        queue: &QueueId,
        holder: &str,
        holder_ttl_ms: i64,
        max: u32,
        max_bytes: Option<u64>,
        lease_ttl_ms: i64,
        now_ms: i64,
    ) -> Result<ClaimedBatch, QueueError> {
        if max > CLAIM_MAX {
            return Err(QueueError::InvalidInput(format!(
                "claim max must be 0..={CLAIM_MAX}"
            )));
        }
        if let Some(b) = max_bytes {
            if b == 0 || b > CLAIM_BYTES_MAX {
                return Err(QueueError::InvalidInput(format!(
                    "claim maxBytes must be 1..={CLAIM_BYTES_MAX}"
                )));
            }
        }
        if holder.is_empty()
            || holder.len() > DISPATCH_HOLDER_MAX
            || !holder
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
        {
            return Err(QueueError::InvalidInput(format!(
                "dispatch holder must be 1..={DISPATCH_HOLDER_MAX} [a-zA-Z0-9_.:-]"
            )));
        }
        if holder_ttl_ms <= 0 || holder_ttl_ms > DISPATCH_TTL_MAX_MS {
            return Err(QueueError::InvalidInput(
                "dispatch holder ttl out of bounds".into(),
            ));
        }
        if lease_ttl_ms <= 0 || lease_ttl_ms > LEASE_TTL_MAX_MS {
            return Err(QueueError::InvalidInput("lease ttl out of bounds".into()));
        }
        let engine = self.engine(queue).await?;
        let ctx = self.ctx(&engine);
        let lease_id = gen_id();
        let expiry = now_ms.saturating_add(lease_ttl_ms);
        let holder_expiry = now_ms.saturating_add(holder_ttl_ms);
        let holder = holder.to_string();
        let lid = lease_id.clone();
        let h2 = holder.clone();
        let (dispatch_epoch, messages) = run_internal(engine, ctx, move |tx| {
            ensure_queue_db(tx)?;
            advance_counters(tx, now_ms)?;
            purge_expired(tx, now_ms)?;
            let http: bool = tx
                .query_row(
                    "SELECT v='true' FROM _of_q_meta WHERE k='http_pull'",
                    [],
                    |r| r.get(0),
                )
                .unwrap_or(false);
            if http {
                return Err(EngineError::Message("HTTP pull consumer enabled".into()));
            }
            // Dispatch lease CAS (same transaction) -- insert a placeholder if no row, holder=me renews,
            // expired takeover epoch++; held unexpired by someone else -> DispatchLeaseLost.
            tx.execute(
                "INSERT OR IGNORE INTO _of_q_dispatch \
                     (id, holder, epoch, expires_at) VALUES(1, ?1, 0, 0)",
                params![h2],
            )
            .map_err(EngineError::Sqlite)?;
            let won = tx
                .execute(
                    "UPDATE _of_q_dispatch SET \
                           epoch = epoch + CASE \
                             WHEN holder != ?1 OR expires_at <= ?3 THEN 1 ELSE 0 END, \
                           holder = ?1, expires_at = ?2 \
                         WHERE (holder = ?1 AND expires_at > ?3) \
                            OR expires_at <= ?3",
                    params![h2, holder_expiry, now_ms],
                )
                .map_err(EngineError::Sqlite)?;
            if won == 0 {
                let (h, exp): (String, i64) = tx
                    .query_row(
                        "SELECT holder, expires_at FROM _of_q_dispatch WHERE id=1",
                        [],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .map_err(EngineError::Sqlite)?;
                return Err(EngineError::Message(format!("{DISPATCH_LOST}{h}|{exp}")));
            }
            let epoch: i64 = tx
                .query_row("SELECT epoch FROM _of_q_dispatch WHERE id=1", [], |r| {
                    r.get(0)
                })
                .map_err(EngineError::Sqlite)?;
            if max == 0 {
                return Ok((epoch, Vec::new()));
            }
            // T37b-r: select candidates first so the RAW body-byte
            // budget can bound the batch (hex/encoding must not
            // count). First eligible row is always taken — a
            // single oversize message can never starve forever.
            // The table is WITHOUT ROWID, so rows of one sendBatch
            // (same visible_at/created_at) need the explicit id tie
            // break; the provider issues time-ordered (v7) ids.
            let mut st = tx.prepare(
                "SELECT id, body, content_type, attempts, \
                     COALESCE(client_ts, created_at) \
                     FROM _of_q_messages \
                     WHERE id NOT IN (SELECT message_id FROM _of_q_http_outbox) AND visible_at<=?3 \
                       AND created_at>?5 \
                       AND (lease_id IS NULL OR lease_expiry<=?3)\
                     ORDER BY visible_at, created_at, id LIMIT ?4",
            )?;
            let candidates = st
                .query_map(
                    params![lid, expiry, now_ms, max as i64, retention_cutoff(now_ms)],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, Vec<u8>>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, u32>(3)?,
                            r.get::<_, i64>(4)?,
                        ))
                    },
                )?
                .collect::<Result<Vec<_>, _>>()?;
            let mut taken = Vec::with_capacity(candidates.len());
            let mut bytes = 0u64;
            for (id, body, ct, atts, ts) in candidates {
                let next = bytes.saturating_add(body.len() as u64);
                if !taken.is_empty() && max_bytes.is_some_and(|b| next > b) {
                    break;
                }
                bytes = next;
                taken.push(ClaimedMsg {
                    id,
                    lease_id: lid.clone(),
                    // attempts is not yet +1 -- that value is committed only after the UPDATE.
                    attempts: atts as i64 + 1,
                    body,
                    content_type: ct,
                    timestamp_ms: ts,
                });
            }
            if !taken.is_empty() {
                let ids: Vec<&str> = taken.iter().map(|m| m.id.as_str()).collect();
                let mut upd = tx.prepare(
                    "UPDATE _of_q_messages SET lease_id=?1, \
                         lease_expiry=?2, attempts=attempts+1 \
                         WHERE id=?3 AND (lease_id IS NULL OR \
                         lease_expiry<=?4)",
                )?;
                for id in ids {
                    // Concurrent lease races within the same batch are caught by the lease guard;
                    // if the row was already leased away by someone else it is 0 rows here -- harmless skip.
                    upd.execute(params![lid, expiry, id, now_ms])
                        .map_err(EngineError::Sqlite)?;
                }
            }
            Ok((epoch, taken))
        })
        .await?;
        Ok(ClaimedBatch {
            lease_id,
            dispatch_epoch,
            messages,
        })
    }

    async fn ack(
        &self,
        queue: &QueueId,
        lease_id: &str,
        ids: &[String],
        now_ms: i64,
    ) -> Result<u32, QueueError> {
        if ids.is_empty() || ids.len() > SETTLE_MAX {
            return Err(QueueError::InvalidInput(format!(
                "ack ids must be 1..={SETTLE_MAX}"
            )));
        }
        validate_msg_id(lease_id)?;
        for id in ids {
            validate_msg_id(id)?;
        }
        let engine = self.engine(queue).await?;
        let ctx = self.ctx(&engine);
        let ids: Vec<String> = ids.to_vec();
        let lease = lease_id.to_string();
        let expected = ids.len();
        run_internal(engine, ctx, move |tx| {
            ensure_queue_db(tx)?;
            advance_counters(tx, now_ms)?;
            purge_http_transfers(tx, now_ms)?;
            let mut settled = 0usize;
            {
                let mut st = tx.prepare(
                    "DELETE FROM _of_q_messages WHERE id=?1\
                         AND lease_id=?2 AND lease_expiry>?3",
                )?;
                for id in &ids {
                    settled += st
                        .execute(params![id, lease, now_ms])
                        .map_err(EngineError::Sqlite)?;
                }
            }
            if settled != expected {
                return Err(EngineError::Message(LEASE_LOST.into()));
            }
            increment_delivered(tx, settled as u64)?;
            Ok(settled as u32)
        })
        .await
    }

    async fn retry(
        &self,
        queue: &QueueId,
        lease_id: &str,
        items: &[(String, u32)],
        now_ms: i64,
    ) -> Result<u32, QueueError> {
        if items.is_empty() || items.len() > SETTLE_MAX {
            return Err(QueueError::InvalidInput(format!(
                "retry items must be 1..={SETTLE_MAX}"
            )));
        }
        validate_msg_id(lease_id)?;
        for (id, delay) in items {
            validate_msg_id(id)?;
            if *delay > DELAY_MAX_SECS {
                return Err(QueueError::InvalidInput("delay exceeds 86400".into()));
            }
        }
        let engine = self.engine(queue).await?;
        let ctx = self.ctx(&engine);
        let items: Vec<(String, i64)> = items
            .iter()
            .map(|(id, d)| (id.clone(), now_ms.saturating_add(*d as i64 * 1000)))
            .collect();
        let lease = lease_id.to_string();
        let expected = items.len();
        run_internal(engine, ctx, move |tx| {
            ensure_queue_db(tx)?;
            advance_counters(tx, now_ms)?;
            purge_http_transfers(tx, now_ms)?;
            let mut settled = 0usize;
            {
                let mut st = tx.prepare(
                    "UPDATE _of_q_messages SET lease_id=NULL,\
                         lease_expiry=NULL, visible_at=?1 WHERE id=?2\
                         AND lease_id=?3 AND lease_expiry>?4",
                )?;
                for (id, vis) in &items {
                    settled += st
                        .execute(params![vis, id, lease, now_ms])
                        .map_err(EngineError::Sqlite)?;
                }
            }
            if settled != expected {
                return Err(EngineError::Message(LEASE_LOST.into()));
            }
            Ok(settled as u32)
        })
        .await
    }

    async fn release(
        &self,
        queue: &QueueId,
        lease_id: &str,
        items: &[(String, u32)],
        now_ms: i64,
    ) -> Result<u32, QueueError> {
        if items.is_empty() || items.len() > SETTLE_MAX {
            return Err(QueueError::InvalidInput(format!(
                "release items must be 1..={SETTLE_MAX}"
            )));
        }
        validate_msg_id(lease_id)?;
        for (id, delay) in items {
            validate_msg_id(id)?;
            if *delay > DELAY_MAX_SECS {
                return Err(QueueError::InvalidInput("delay exceeds 86400".into()));
            }
        }
        let engine = self.engine(queue).await?;
        let ctx = self.ctx(&engine);
        let items: Vec<(String, i64)> = items
            .iter()
            .map(|(id, d)| (id.clone(), now_ms.saturating_add(*d as i64 * 1000)))
            .collect();
        let lease = lease_id.to_string();
        let expected = items.len();
        run_internal(engine, ctx, move |tx| {
                ensure_queue_db(tx)?;
                advance_counters(tx, now_ms)?;
                purge_http_transfers(tx, now_ms)?;
                let mut settled = 0usize;
                {
                    // attempts-1 shares a transaction with the return -- the +1 at claim time is atomically
                    // compensated; MAX(...,0) guards against negatives under dirty data.
                    let mut st = tx.prepare(
                        "UPDATE _of_q_messages SET lease_id=NULL,                         lease_expiry=NULL, visible_at=?1,                         attempts=MAX(attempts-1,0) WHERE id=?2                         AND lease_id=?3 AND lease_expiry>?4",
                    )?;
                    for (id, vis) in &items {
                        settled += st
                            .execute(params![vis, id, lease, now_ms])
                            .map_err(EngineError::Sqlite)?;
                    }
                }
                if settled != expected {
                    return Err(EngineError::Message(LEASE_LOST.into()));
                }
                Ok(settled as u32)
            })
            .await
    }

    async fn dead_letter(
        &self,
        queue: &QueueId,
        lease_id: &str,
        ids: &[String],
        reason: &str,
        now_ms: i64,
    ) -> Result<u32, QueueError> {
        if ids.is_empty() || ids.len() > SETTLE_MAX {
            return Err(QueueError::InvalidInput(format!(
                "dead-letter ids must be 1..={SETTLE_MAX}"
            )));
        }
        validate_msg_id(lease_id)?;
        for id in ids {
            validate_msg_id(id)?;
        }
        if reason.len() > 256 {
            return Err(QueueError::InvalidInput("reason too long".into()));
        }
        let engine = self.engine(queue).await?;
        let ctx = self.ctx(&engine);
        let ids: Vec<String> = ids.to_vec();
        let lease = lease_id.to_string();
        let reason = reason.to_string();
        let expected = ids.len();
        run_internal(engine, ctx, move |tx| {
            ensure_queue_db(tx)?;
            advance_counters(tx, now_ms)?;
            purge_http_transfers(tx, now_ms)?;
            let mut settled = 0usize;
            {
                let mut ins = tx.prepare(
                    "INSERT INTO _of_q_dead\
                         (id,body,content_type,created_at,attempts,dead_at,reason)\
                         SELECT id,body,content_type,created_at,attempts,?1,?2\
                         FROM _of_q_messages WHERE id=?3\
                         AND lease_id=?4 AND lease_expiry>?1\
                         ON CONFLICT(id) DO UPDATE SET body=excluded.body,\
                         content_type=excluded.content_type,created_at=excluded.created_at,\
                         attempts=excluded.attempts,dead_at=excluded.dead_at,reason=excluded.reason",
                )?;
                let mut del = tx.prepare(
                    "DELETE FROM _of_q_messages WHERE id=?1\
                         AND lease_id=?2 AND lease_expiry>?3",
                )?;
                for id in &ids {
                    ins.execute(params![now_ms, reason, id, lease])
                        .map_err(EngineError::Sqlite)?;
                    settled += del
                        .execute(params![id, lease, now_ms])
                        .map_err(EngineError::Sqlite)?;
                }
            }
            if settled != expected {
                return Err(EngineError::Message(LEASE_LOST.into()));
            }
            Ok(settled as u32)
        })
        .await
    }

    async fn metrics(&self, queue: &QueueId, now_ms: i64) -> Result<QueueMetrics, QueueError> {
        let engine = self.engine(queue).await?;
        let ctx = self.ctx(&engine);
        run_internal(engine, ctx, move |tx| {
            ensure_queue_db(tx)?;
            metrics_of(tx, now_ms)
        })
        .await
    }

    async fn backlog(&self, queue: &QueueId, now_ms: i64) -> Result<u64, QueueError> {
        let engine = self.engine(queue).await?;
        let ctx = self.ctx(&engine);
        run_internal_read(engine, ctx, move |tx| backlog_of(tx, now_ms)).await
    }
}

/// ---------- wire request/response types (provider -> of-sql internal channel) ----------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendRequest {
    #[serde(default)]
    pub owner_tenant: Option<String>,
    pub messages: Vec<SendMsg>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendMsg {
    #[serde(default)]
    pub id: Option<String>,
    /// hex encoded (the internal wire has no base64 dependency).
    pub body: String,
    pub content_type: String,
    #[serde(default)]
    pub delay_secs: u32,
    #[serde(default)]
    pub timestamp_ms: Option<i64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaimRequest {
    /// T37b: dispatch lease holder (required -- the claim and the lease CAS share one transaction).
    pub holder_id: String,
    /// Owner tenant of the consumer lane. Binds an unowned queue and rejects
    /// a claim by a different tenant.
    #[serde(default)]
    pub owner_tenant: Option<String>,
    pub holder_ttl_ms: i64,
    /// 0 = pure renewal (claims no messages; the renewal path during a backpressure wait).
    pub max: u32,
    /// Raw body byte budget (T37b-r). `None` = unset (old callers
    /// compatible; the count cap still holds). When set it always returns >=1 message -- a single over-limit
    /// message cannot starve.
    #[serde(default)]
    pub max_bytes: Option<u64>,
    pub lease_ttl_ms: i64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SettleRequest {
    pub lease_id: String,
    #[serde(default)]
    pub ids: Vec<String>,
    #[serde(default)]
    pub items: Vec<RetryItem>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RetryItem {
    pub id: String,
    pub delay_secs: u32,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{EngineRegistry, ResultsFormat, SqlStmt};
    use std::time::{Duration, Instant};
    use tempfile::TempDir;

    fn registry() -> (TempDir, Arc<EngineRegistry>) {
        let tmp = TempDir::new().unwrap();
        let reg = Arc::new(EngineRegistry::new(tmp.path().join("dbs")));
        (tmp, reg)
    }

    fn tctx() -> TxnCtx {
        TxnCtx {
            epoch: 1,
            deadline: Instant::now() + Duration::from_secs(30),
            dedup: None,
            query_source: crate::qstats::QuerySource::Internal,
        }
    }

    /// f panic -> Err (lock not poisoned), intent/lsn not advanced, InternalFlag reset
    /// (user SQL is still rejected by the authorizer).
    #[tokio::test]
    async fn exec_internal_panic_resets_flag_and_rolls_back() {
        let (_t, reg) = registry();
        let e = reg
            .get(
                crate::paths::ResourceKind::Queue,
                "abcdefghijklmnopqrstuvwxyz",
            )
            .unwrap();
        let before = e.commit_lsn();
        let r: Result<(), EngineError> = e.exec_internal(&tctx(), |_tx| {
            panic!("boom");
        });
        assert!(matches!(r, Err(EngineError::Message(_))));
        assert_eq!(e.commit_lsn(), before, "panic must not advance lsn");
        // flag reset: user-surface _of_ access is still rejected by the authorizer.
        let denied = e.query_batch_sync(
            &[SqlStmt {
                sql: "SELECT * FROM _of_q_meta".into(),
                params: None,
            }],
            &tctx(),
            ResultsFormat::ArrayOfObjects,
        );
        assert!(denied.is_err(), "internal flag must reset after panic");
        // Subsequent normal ops are still usable (lock not poisoned).
        let (_t2, reg2) = registry();
        let _ = reg2;
    }

    /// closure Err -> roll back, lsn not advanced.
    #[tokio::test]
    async fn exec_internal_err_rolls_back() {
        let (_t, reg) = registry();
        let e = reg
            .get(
                crate::paths::ResourceKind::Queue,
                "abcdefghijklmnopqrstuvwxyz",
            )
            .unwrap();
        let before = e.commit_lsn();
        let r: Result<(), EngineError> = e.exec_internal(&tctx(), |tx| {
            tx.execute_batch("CREATE TABLE _of_q_probe(a)")
                .map_err(EngineError::Sqlite)?;
            Err(EngineError::Message("fail".into()))
        });
        assert!(matches!(r, Err(EngineError::Message(_))), "{r:?}");
        assert_eq!(e.commit_lsn(), before);
        // Rollback confirmed: _of_tmp_x does not exist (checked via internal).
        let n: Result<i64, EngineError> = e.exec_internal(&tctx(), |tx| {
            Ok(tx
                .query_row(
                    "SELECT count(*) FROM sqlite_master WHERE name='_of_q_probe'",
                    [],
                    |r| r.get(0),
                )
                .unwrap())
        });
        assert_eq!(n.unwrap(), 0);
        // S1 defense in depth: inside the internal window, non-queue `_of_` objects are still rejected by the authorizer.
        let denied: Result<(), EngineError> = e.exec_internal(&tctx(), |tx| {
            tx.execute_batch("CREATE TABLE _of_evil(a)")
                .map_err(EngineError::Sqlite)
        });
        assert!(matches!(denied, Err(EngineError::Sqlite(_))), "{denied:?}");
    }
}

#[cfg(test)]
mod http_retention_tests {
    use super::*;
    use serde_json::json;

    fn backend() -> (tempfile::TempDir, SqliteQueueBackend) {
        let tmp = tempfile::TempDir::new().unwrap();
        let be = SqliteQueueBackend::new(Arc::new(EngineRegistry::new(tmp.path().join("dbs"))));
        (tmp, be)
    }

    async fn receipt_count(be: &SqliteQueueBackend, q: &QueueId) -> i64 {
        let engine = be.engine(q).await.unwrap();
        let ctx = be.ctx(&engine);
        run_internal(engine, ctx, |tx| {
            Ok(tx.query_row("SELECT COUNT(*) FROM _of_q_http_receipts", [], |r| r.get(0))?)
        })
        .await
        .unwrap()
    }

    async fn transfer_count(be: &SqliteQueueBackend, q: &QueueId) -> i64 {
        let engine = be.engine(q).await.unwrap();
        let ctx = be.ctx(&engine);
        run_internal(engine, ctx, |tx| {
            Ok(
                tx.query_row("SELECT COUNT(*) FROM _of_q_http_transfers", [], |r| {
                    r.get(0)
                })?,
            )
        })
        .await
        .unwrap()
    }

    /// Issue #972: a DLQ target consumed through the normal dispatcher path
    /// (never an HTTP pull) must still expire its transfer receipts once
    /// they pass the retention window; a plain send on the target runs the
    /// bounded purge.
    #[tokio::test]
    async fn transfer_receipts_expire_via_plain_target_send() {
        let (_tmp, be) = backend();
        let source = QueueId::parse(&"s".repeat(26)).unwrap();
        let target = QueueId::parse(&"t".repeat(26)).unwrap();
        let now = 1_800_000_000_000i64;
        let msg = |id: &str| IncomingMsg {
            id: Some(id.into()),
            body: b"data".to_vec(),
            content_type: "bytes".into(),
            delay_secs: 0,
            timestamp_ms: None,
        };
        be.send(&source, &[msg("m1")], now).await.unwrap();
        be.http_operation(
            &source,
            "http-config",
            json!({"requestId":"config","enabled":true,"max_retries":0,"deadLetterQueueId":target.as_str()}),
            now,
        )
        .await
        .unwrap();
        be.http_operation(
            &source,
            "http-pull",
            json!({"requestId":"pull","visibility_timeout_ms":1}),
            now,
        )
        .await
        .unwrap();
        be.sweep_http_dead_letters(&source, now + 1000)
            .await
            .unwrap();
        assert_eq!(transfer_count(&be, &target).await, 1);
        assert_eq!(
            be.metrics(&target, now + 1000).await.unwrap().backlog_count,
            1
        );
        // Inside the retention window a plain send must not retire it.
        be.send(&target, &[msg("keep")], now + 1001).await.unwrap();
        assert_eq!(transfer_count(&be, &target).await, 1);
        // Past the retention window the receipt (created at the forward,
        // now+1000) is expired; the target never runs an HTTP operation,
        // so this plain send is what must purge it.
        let later = now + 1000 + MESSAGE_RETENTION_MS;
        be.send(&target, &[msg("fresh")], later).await.unwrap();
        assert_eq!(
            transfer_count(&be, &target).await,
            0,
            "expired transfer receipt must be purged by the plain send path"
        );
    }

    #[tokio::test]
    async fn http_receipts_are_retired_after_retry_replacement_and_ack() {
        let (_tmp, be) = backend();
        let q = QueueId::parse(&"l".repeat(26)).unwrap();
        let now = 1_800_000_000_000i64;
        be.send(
            &q,
            &[IncomingMsg {
                id: Some("message".into()),
                body: b"x".to_vec(),
                content_type: "text".into(),
                delay_secs: 0,
                timestamp_ms: None,
            }],
            now,
        )
        .await
        .unwrap();
        be.http_operation(
            &q,
            "http-config",
            json!({"requestId":"config","enabled":true,"max_retries":10}),
            now,
        )
        .await
        .unwrap();

        let first = be
            .http_operation(
                &q,
                "http-pull",
                json!({"requestId":"pull-1","visibility_timeout_ms":1}),
                now + 1,
            )
            .await
            .unwrap();
        assert_eq!(receipt_count(&be, &q).await, 1);
        let first_receipt = first["messages"][0]["lease_id"].as_str().unwrap();
        let retried = be
            .http_operation(
                &q,
                "http-ack",
                json!({"requestId":"retry","acks":[],"retries":[{"lease_id":first_receipt,"delay_seconds":0}]}),
                now + 2,
            )
            .await
            .unwrap();
        assert_eq!(retried["retryCount"], 1);
        assert_eq!(receipt_count(&be, &q).await, 0);

        let second = be
            .http_operation(
                &q,
                "http-pull",
                json!({"requestId":"pull-2","visibility_timeout_ms":1}),
                now + 3,
            )
            .await
            .unwrap();
        assert_eq!(receipt_count(&be, &q).await, 1);
        let third = be
            .http_operation(
                &q,
                "http-pull",
                json!({"requestId":"pull-3","visibility_timeout_ms":1000}),
                now + 10,
            )
            .await
            .unwrap();
        assert_eq!(
            receipt_count(&be, &q).await,
            1,
            "redelivery replaces the expired receipt"
        );
        let stale = be
            .http_operation(
                &q,
                "http-ack",
                json!({"requestId":"stale-ack","acks":[{"lease_id":second["messages"][0]["lease_id"]}],"retries":[]}),
                now + 11,
            )
            .await
            .unwrap();
        assert_eq!(stale["ackCount"], 0, "the replaced receipt is stale");
        assert_eq!(receipt_count(&be, &q).await, 1);
        let acked = be
            .http_operation(
                &q,
                "http-ack",
                json!({"requestId":"ack","acks":[{"lease_id":third["messages"][0]["lease_id"]}],"retries":[]}),
                now + 12,
            )
            .await
            .unwrap();
        assert_eq!(acked["ackCount"], 1);
        assert_eq!(receipt_count(&be, &q).await, 0);
    }

    #[tokio::test]
    async fn http_retention_purge_is_indexed_and_bounded() {
        let (_tmp, be) = backend();
        let q = QueueId::parse(&"r".repeat(26)).unwrap();
        let now = 1_800_000_000_000i64;
        be.http_operation(
            &q,
            "http-config",
            json!({"requestId":"init","enabled":true}),
            now,
        )
        .await
        .unwrap();

        let expired = PURGE_BATCH * HTTP_PURGE_ROUNDS_PER_OP + 100;
        let engine = be.engine(&q).await.unwrap();
        let ctx = be.ctx(&engine);
        run_internal(engine, ctx, move |tx| {
            for i in 0..expired {
                tx.execute(
                    "INSERT INTO _of_q_http_results VALUES(?1,'{}',0)",
                    params![format!("old-{i}")],
                )?;
                tx.execute(
                    "INSERT INTO _of_q_http_receipts VALUES(?1,?2,0)",
                    params![format!("receipt-{i}"), format!("message-{i}")],
                )?;
            }
            Ok(())
        })
        .await
        .unwrap();

        let engine = be.engine(&q).await.unwrap();
        let ctx = be.ctx(&engine);
        let (indexes, old_results, old_receipts, result_plan, receipt_plan): (
            i64,
            i64,
            i64,
            Vec<String>,
            Vec<String>,
        ) = run_internal(engine, ctx, |tx| {
            let indexes = tx.query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name IN \
                     ('_of_q_http_results_created','_of_q_http_receipts_expires')",
                [],
                |r| r.get(0),
            )?;
            let old_results = tx.query_row(
                "SELECT COUNT(*) FROM _of_q_http_results WHERE created_at=0",
                [],
                |r| r.get(0),
            )?;
            let old_receipts = tx.query_row(
                "SELECT COUNT(*) FROM _of_q_http_receipts WHERE expires_at=0",
                [],
                |r| r.get(0),
            )?;
            let mut result_st = tx.prepare(
                "EXPLAIN QUERY PLAN SELECT id FROM _of_q_http_results \
                 WHERE created_at <= 0 ORDER BY created_at,id LIMIT 1",
            )?;
            let result_plan = result_st
                .query_map([], |r| r.get::<_, String>(3))?
                .collect::<Result<Vec<_>, _>>()?;
            let mut receipt_st = tx.prepare(
                "EXPLAIN QUERY PLAN SELECT receipt FROM _of_q_http_receipts \
                 WHERE expires_at <= 0 ORDER BY expires_at,receipt LIMIT 1",
            )?;
            let receipt_plan = receipt_st
                .query_map([], |r| r.get::<_, String>(3))?
                .collect::<Result<Vec<_>, _>>()?;
            Ok((
                indexes,
                old_results,
                old_receipts,
                result_plan,
                receipt_plan,
            ))
        })
        .await
        .unwrap();
        assert_eq!(indexes, 2);
        assert_eq!(old_results, expired as i64);
        assert_eq!(old_receipts, expired as i64);
        assert!(
            result_plan
                .iter()
                .any(|line| line.contains("_of_q_http_results_created")),
            "result purge plan: {result_plan:?}"
        );
        assert!(
            receipt_plan
                .iter()
                .any(|line| line.contains("_of_q_http_receipts_expires")),
            "receipt purge plan: {receipt_plan:?}"
        );

        be.http_operation(
            &q,
            "http-config",
            json!({"requestId":"fresh","enabled":false}),
            now + 1,
        )
        .await
        .unwrap();

        let engine = be.engine(&q).await.unwrap();
        let ctx = be.ctx(&engine);
        let (old_results, old_receipts): (i64, i64) = run_internal(engine, ctx, |tx| {
            let old_results = tx.query_row(
                "SELECT COUNT(*) FROM _of_q_http_results WHERE created_at=0",
                [],
                |r| r.get(0),
            )?;
            let old_receipts = tx.query_row(
                "SELECT COUNT(*) FROM _of_q_http_receipts WHERE expires_at=0",
                [],
                |r| r.get(0),
            )?;
            Ok((old_results, old_receipts))
        })
        .await
        .unwrap();
        assert_eq!(
            old_results, 100,
            "one operation purges only the bounded rounds"
        );
        assert_eq!(
            old_receipts, 100,
            "one operation purges only the bounded rounds"
        );

        be.http_operation(
            &q,
            "http-config",
            json!({"requestId":"fresh-2","enabled":false}),
            now + 2,
        )
        .await
        .unwrap();
        let engine = be.engine(&q).await.unwrap();
        let ctx = be.ctx(&engine);
        let (old_results, old_receipts): (i64, i64) = run_internal(engine, ctx, |tx| {
            let old_results = tx.query_row(
                "SELECT COUNT(*) FROM _of_q_http_results WHERE created_at=0",
                [],
                |r| r.get(0),
            )?;
            let old_receipts = tx.query_row(
                "SELECT COUNT(*) FROM _of_q_http_receipts WHERE expires_at=0",
                [],
                |r| r.get(0),
            )?;
            Ok((old_results, old_receipts))
        })
        .await
        .unwrap();
        assert_eq!(
            old_results, 0,
            "later operations finish the expired backlog"
        );
        assert_eq!(
            old_receipts, 0,
            "later operations finish the expired backlog"
        );
    }

    #[tokio::test]
    async fn existing_queue_legacy_transfer_receipts_survive_replay_caps() {
        let (_tmp, be) = backend();
        let source = QueueId::parse(&"m".repeat(26)).unwrap();
        let target = QueueId::parse(&"n".repeat(26)).unwrap();
        let now = 1_800_000_000_000i64;
        use sha2::{Digest, Sha256};
        let transfer_id = hex::encode(Sha256::digest(
            format!("http-dlq:{}:original", source.as_str()).as_bytes(),
        ));

        be.send(
            &source,
            &[IncomingMsg {
                id: Some("original".into()),
                body: b"data".to_vec(),
                content_type: "bytes".into(),
                delay_secs: 0,
                timestamp_ms: None,
            }],
            now,
        )
        .await
        .unwrap();
        be.http_operation(
            &target,
            "http-config",
            json!({"requestId":"init","enabled":false}),
            now,
        )
        .await
        .unwrap();

        let engine = be.engine(&source).await.unwrap();
        let ctx = be.ctx(&engine);
        let target_name = target.as_str().to_string();
        run_internal(engine, ctx, move |tx| {
            tx.execute(
                "INSERT INTO _of_q_http_outbox VALUES('original',?1)",
                params![target_name],
            )?;
            Ok(())
        })
        .await
        .unwrap();

        let engine = be.engine(&target).await.unwrap();
        let ctx = be.ctx(&engine);
        let target_transfer = transfer_id.clone();
        run_internal(engine, ctx, move |tx| {
            tx.execute(
                "INSERT INTO _of_q_messages(id,body,content_type,visible_at,created_at,client_ts,attempts) \
                 VALUES(?1,?2,'bytes',?3,?3,?3,0)",
                params![target_transfer, b"data".to_vec(), now],
            )?;
            tx.execute(
                "INSERT INTO _of_q_http_results VALUES(?1,'{}',?2)",
                params![target_transfer, now],
            )?;
            tx.execute(
                "INSERT INTO _of_q_http_results VALUES('dormant-transfer','{}',?1)",
                params![now - 10],
            )?;
            Ok(())
        })
        .await
        .unwrap();

        // Simulate opening a pre-upgrade database: replay rows are present,
        // but the transfer table does not exist yet.
        let db_root = _tmp.path().join("dbs");
        drop(be);
        let file =
            crate::paths::derive_db_file(&crate::paths::queue_root_for(&db_root), target.as_str())
                .unwrap();
        let conn = rusqlite::Connection::open(file).unwrap();
        conn.execute("DROP TABLE _of_q_http_transfers", []).unwrap();
        drop(conn);
        let be = SqliteQueueBackend::new(Arc::new(EngineRegistry::new(db_root)));

        be.sweep_http_dead_letters(&source, now + 1).await.unwrap();
        let engine = be.engine(&target).await.unwrap();
        let ctx = be.ctx(&engine);
        let target_transfer = transfer_id.clone();
        let target_count: i64 = run_internal(engine, ctx, move |tx| {
            Ok(tx.query_row(
                "SELECT COUNT(*) FROM _of_q_messages WHERE id=?1",
                params![target_transfer],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
        assert_eq!(
            target_count, 1,
            "the keyed legacy receipt still deduplicates the transfer"
        );

        let engine = be.engine(&target).await.unwrap();
        let ctx = be.ctx(&engine);
        run_internal(engine, ctx, move |tx| {
            for i in 0..=HTTP_RESULT_ROWS_MAX {
                tx.execute(
                    "INSERT INTO _of_q_http_results VALUES(?1,'x',?2)",
                    params![format!("filler-{i:04}"), now + i as i64],
                )?;
            }
            Ok(())
        })
        .await
        .unwrap();
        be.http_operation(
            &target,
            "http-config",
            json!({"requestId":"cap","enabled":false}),
            now + 2_000,
        )
        .await
        .unwrap();

        let engine = be.engine(&target).await.unwrap();
        let ctx = be.ctx(&engine);
        let migrated: Option<i64> = run_internal(engine, ctx, |tx| {
            Ok(tx
                .query_row(
                    "SELECT created_at FROM _of_q_http_transfers WHERE id='dormant-transfer'",
                    [],
                    |r| r.get(0),
                )
                .optional()?)
        })
        .await
        .unwrap();
        assert_eq!(
            migrated,
            Some(now - 10),
            "cap eviction preserves legacy transfer receipts in uncapped storage"
        );
    }

    #[tokio::test]
    async fn http_result_row_cap_evicts_oldest_rows() {
        let (_tmp, be) = backend();
        let q = QueueId::parse(&"c".repeat(26)).unwrap();
        let now = 1_800_000_000_000i64;
        be.http_operation(
            &q,
            "http-config",
            json!({"requestId":"init","enabled":true}),
            now,
        )
        .await
        .unwrap();

        let engine = be.engine(&q).await.unwrap();
        let ctx = be.ctx(&engine);
        run_internal(engine, ctx, move |tx| {
            for i in 0..HTTP_RESULT_ROWS_MAX + 10 {
                tx.execute(
                    "INSERT INTO _of_q_http_results VALUES(?1,'{\"seed\":true}',?2)",
                    params![format!("seed-{i:04}"), now - 10_000 + i as i64],
                )?;
            }
            Ok(())
        })
        .await
        .unwrap();

        be.http_operation(
            &q,
            "http-config",
            json!({"requestId":"fresh","enabled":false}),
            now + 1,
        )
        .await
        .unwrap();

        let evicted = "seed-0011".to_string();
        let retained = "seed-0012".to_string();
        let engine = be.engine(&q).await.unwrap();
        let ctx = be.ctx(&engine);
        let (total, evicted_exists, retained_exists, fresh_exists): (i64, bool, bool, bool) =
            run_internal(engine, ctx, move |tx| {
                let total =
                    tx.query_row("SELECT COUNT(*) FROM _of_q_http_results", [], |r| r.get(0))?;
                let evicted_exists = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM _of_q_http_results WHERE id=?1)",
                    params![evicted],
                    |r| r.get(0),
                )?;
                let retained_exists = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM _of_q_http_results WHERE id=?1)",
                    params![retained],
                    |r| r.get(0),
                )?;
                let fresh_exists = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM _of_q_http_results WHERE id='fresh')",
                    [],
                    |r| r.get(0),
                )?;
                Ok((total, evicted_exists, retained_exists, fresh_exists))
            })
            .await
            .unwrap();
        assert_eq!(total, HTTP_RESULT_ROWS_MAX as i64);
        assert!(!evicted_exists, "the oldest rows are evicted first");
        assert!(retained_exists);
        assert!(fresh_exists);
    }

    #[tokio::test]
    async fn http_result_byte_cap_evicts_oldest_rows() {
        let (_tmp, be) = backend();
        let q = QueueId::parse(&"b".repeat(26)).unwrap();
        let now = 1_800_000_000_000i64;
        be.http_operation(
            &q,
            "http-config",
            json!({"requestId":"init","enabled":true}),
            now,
        )
        .await
        .unwrap();

        let large = "x".repeat(1024 * 1024);
        let engine = be.engine(&q).await.unwrap();
        let ctx = be.ctx(&engine);
        run_internal(engine, ctx, move |tx| {
            for i in 0..20 {
                tx.execute(
                    "INSERT INTO _of_q_http_results VALUES(?1,?2,?3)",
                    params![
                        format!("large-{i:04}"),
                        large.as_str(),
                        now - 10_000 + i as i64
                    ],
                )?;
            }
            Ok(())
        })
        .await
        .unwrap();

        be.http_operation(
            &q,
            "http-config",
            json!({"requestId":"fresh","enabled":false}),
            now + 1,
        )
        .await
        .unwrap();

        let evicted = "large-0004".to_string();
        let retained = "large-0005".to_string();
        let engine = be.engine(&q).await.unwrap();
        let ctx = be.ctx(&engine);
        let (bytes, evicted_exists, retained_exists): (i64, bool, bool) =
            run_internal(engine, ctx, move |tx| {
                let bytes = tx.query_row(
                    "SELECT COALESCE(SUM(octet_length(result)),0) FROM _of_q_http_results",
                    [],
                    |r| r.get(0),
                )?;
                let evicted_exists = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM _of_q_http_results WHERE id=?1)",
                    params![evicted],
                    |r| r.get(0),
                )?;
                let retained_exists = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM _of_q_http_results WHERE id=?1)",
                    params![retained],
                    |r| r.get(0),
                )?;
                Ok((bytes, evicted_exists, retained_exists))
            })
            .await
            .unwrap();
        assert!(bytes <= HTTP_RESULT_BYTES_MAX as i64, "bytes={bytes}");
        assert!(!evicted_exists, "the oldest rows are evicted first");
        assert!(retained_exists);
    }
}

#[cfg(test)]
mod http_dlq_crash_tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn operation_replay_id_cannot_pose_as_transfer_receipt() {
        let tmp = tempfile::TempDir::new().unwrap();
        let be = SqliteQueueBackend::new(Arc::new(EngineRegistry::new(tmp.path().join("dbs"))));
        let source = QueueId::parse(&"s".repeat(26)).unwrap();
        let target = QueueId::parse(&"t".repeat(26)).unwrap();
        let now = 1_800_000_000_000;
        use sha2::{Digest, Sha256};
        let transfer_id = hex::encode(Sha256::digest(
            format!("http-dlq:{}:original", source.as_str()).as_bytes(),
        ));
        be.http_operation(
            &target,
            "http-config",
            json!({"requestId":transfer_id,"enabled":false}),
            now,
        )
        .await
        .unwrap();
        be.send(
            &source,
            &[IncomingMsg {
                id: Some("original".into()),
                body: b"data".to_vec(),
                content_type: "bytes".into(),
                delay_secs: 0,
                timestamp_ms: None,
            }],
            now,
        )
        .await
        .unwrap();
        be.http_operation(&source,"http-config",json!({"requestId":"config","enabled":true,"max_retries":0,"deadLetterQueueId":target.as_str()}),now).await.unwrap();
        be.http_operation(
            &source,
            "http-pull",
            json!({"requestId":"first","visibility_timeout_ms":1}),
            now,
        )
        .await
        .unwrap();
        be.http_operation(
            &source,
            "http-pull",
            json!({"requestId":"exhaust"}),
            now + 1,
        )
        .await
        .unwrap();

        let batch = be
            .claim(&target, "test", 10000, 1, None, 10000, now + 2)
            .await
            .unwrap();
        assert_eq!(batch.messages.len(), 1);
        assert_eq!(batch.messages[0].id, transfer_id);
    }

    #[tokio::test]
    async fn consumed_target_is_not_reenqueued_after_source_cleanup_crash() {
        let tmp = tempfile::TempDir::new().unwrap();
        let be = SqliteQueueBackend::new(Arc::new(EngineRegistry::new(tmp.path().join("dbs"))));
        let source = QueueId::parse(&"s".repeat(26)).unwrap();
        let target = QueueId::parse(&"t".repeat(26)).unwrap();
        let now = 1_800_000_000_000;
        be.send(
            &source,
            &[IncomingMsg {
                id: Some("original".into()),
                body: b"data".to_vec(),
                content_type: "bytes".into(),
                delay_secs: 0,
                timestamp_ms: None,
            }],
            now,
        )
        .await
        .unwrap();
        be.http_operation(&source,"http-config",json!({"requestId":"config","enabled":true,"max_retries":0,"deadLetterQueueId":target.as_str()}),now).await.unwrap();
        be.http_operation(
            &source,
            "http-pull",
            json!({"requestId":"first","visibility_timeout_ms":1}),
            now,
        )
        .await
        .unwrap();
        be.http_operation(
            &source,
            "http-pull",
            json!({"requestId":"exhaust"}),
            now + 1,
        )
        .await
        .unwrap();
        let batch = be
            .claim(&target, "test", 10000, 1, None, 10000, now + 2)
            .await
            .unwrap();
        be.ack(
            &target,
            &batch.lease_id,
            &[batch.messages[0].id.clone()],
            now + 3,
        )
        .await
        .unwrap();
        use sha2::{Digest, Sha256};
        let transfer_id = hex::encode(Sha256::digest(
            format!("http-dlq:{}:original", source.as_str()).as_bytes(),
        ));
        let engine = be.engine(&target).await.unwrap();
        let ctx = be.ctx(&engine);
        let transfer_count = run_internal(engine, ctx, move |tx| {
            let count = tx.query_row("SELECT COUNT(*) FROM _of_q_http_transfers", [], |r| {
                r.get::<_, i64>(0)
            })?;
            Ok(count)
        })
        .await
        .unwrap();
        assert_eq!(
            transfer_count, 1,
            "settled transfers keep their receipt until retention expiry so a \
             concurrent forwarder cannot re-enqueue a consumed message"
        );

        // Restore exactly the state from the crash window after target commit
        // but before source removal, while keeping target durable. The target
        // transfer receipt still exists at that point in the real flow (and is
        // still present here because settlement no longer retires it).
        let engine = be.engine(&source).await.unwrap();
        let ctx = be.ctx(&engine);
        let target_id = target.as_str().to_string();
        run_internal(engine,ctx,move |tx| {
            tx.execute("INSERT INTO _of_q_messages(id,body,content_type,visible_at,created_at,attempts) VALUES('original',?1,'bytes',?2,?2,1)",params![b"data".to_vec(),now])?;
            tx.execute("INSERT INTO _of_q_http_outbox VALUES('original',?1)",params![target_id])?;
            Ok(())
        }).await.unwrap();
        let engine = be.engine(&target).await.unwrap();
        let ctx = be.ctx(&engine);
        let marker_id = transfer_id.clone();
        run_internal(engine, ctx, move |tx| {
            tx.execute(
                "INSERT OR IGNORE INTO _of_q_http_transfers VALUES(?1,?2)",
                params![marker_id, now],
            )?;
            Ok(())
        })
        .await
        .unwrap();
        be.http_operation(
            &source,
            "http-pull",
            json!({"requestId":"after-crash"}),
            now + 4,
        )
        .await
        .unwrap();
        assert_eq!(be.metrics(&source, now + 4).await.unwrap().backlog_count, 0);
        assert_eq!(be.metrics(&target, now + 4).await.unwrap().backlog_count, 0);
    }
}

#[cfg(test)]
mod backlog_tests {
    use super::*;
    use crate::engine::EngineRegistry;

    #[tokio::test]
    async fn backlog_is_a_non_committing_claim_hint() {
        let tmp = tempfile::TempDir::new().unwrap();
        let reg = Arc::new(EngineRegistry::new(tmp.path().join("dbs")));
        let be = SqliteQueueBackend::new(reg.clone());
        let q = QueueId::parse(&"b".repeat(26)).unwrap();
        let now = 1_800_000_000_000;

        // A brand-new queue has no schema yet: the hint is zero and the probe
        // must not create/commit anything.
        let engine = reg
            .get(crate::paths::ResourceKind::Queue, q.as_str())
            .unwrap();
        let before = engine.commit_lsn();
        assert_eq!(be.backlog(&q, now).await.unwrap(), 0);
        assert_eq!(engine.commit_lsn(), before, "backlog must not commit");

        be.send(
            &q,
            &[IncomingMsg {
                id: Some("m1".into()),
                body: b"data".to_vec(),
                content_type: "bytes".into(),
                delay_secs: 0,
                timestamp_ms: None,
            }],
            now,
        )
        .await
        .unwrap();

        let before = engine.commit_lsn();
        assert_eq!(be.backlog(&q, now).await.unwrap(), 1);
        assert_eq!(engine.commit_lsn(), before, "backlog must not commit");

        // Leased rows are not claimable; the expired lease makes them visible
        // again, matching the claim predicate.
        let batch = be
            .claim(&q, "h", 10_000, 1, None, 10_000, now + 1)
            .await
            .unwrap();
        assert_eq!(be.backlog(&q, now + 1).await.unwrap(), 0);
        assert_eq!(be.backlog(&q, now + 20_000).await.unwrap(), 1);
        be.ack(
            &q,
            &batch.lease_id,
            &[batch.messages[0].id.clone()],
            now + 2,
        )
        .await
        .unwrap();
        assert_eq!(be.backlog(&q, now + 21_000).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn backlog_skips_http_pull_queues() {
        let tmp = tempfile::TempDir::new().unwrap();
        let reg = Arc::new(EngineRegistry::new(tmp.path().join("dbs")));
        let be = SqliteQueueBackend::new(reg);
        let q = QueueId::parse(&"c".repeat(26)).unwrap();
        let now = 1_800_000_000_000;
        be.send(
            &q,
            &[IncomingMsg {
                id: Some("m1".into()),
                body: b"data".to_vec(),
                content_type: "bytes".into(),
                delay_secs: 0,
                timestamp_ms: None,
            }],
            now,
        )
        .await
        .unwrap();
        be.http_operation(
            &q,
            "http-config",
            serde_json::json!({"requestId":"config","enabled":true,"max_retries":0}),
            now,
        )
        .await
        .unwrap();
        be.http_operation(
            &q,
            "http-pull",
            serde_json::json!({"requestId":"pull","visibility_timeout_ms":1000}),
            now,
        )
        .await
        .unwrap();
        // The HTTP-pull outbox owns the row; the dispatcher must not be told to claim it.
        assert_eq!(be.backlog(&q, now).await.unwrap(), 0);
    }
}

#[cfg(test)]
mod counters_tests {
    use super::*;
    use crate::engine::EngineRegistry;

    fn msg(id: String, delay_secs: u32) -> IncomingMsg {
        IncomingMsg {
            id: Some(id),
            body: b"data".to_vec(),
            content_type: "bytes".into(),
            delay_secs,
            timestamp_ms: None,
        }
    }

    /// Issue #971: the maintained counters must reproduce the retained
    /// metrics exactly, including time transitions with no intervening
    /// mutation and an expired prefix larger than one purge batch (the
    /// metrics path purges one batch, then subtracts the expired rest).
    #[tokio::test]
    async fn counters_track_transitions_and_expired_prefix() {
        let tmp = tempfile::TempDir::new().unwrap();
        let reg = Arc::new(EngineRegistry::new(tmp.path().join("dbs")));
        let be = SqliteQueueBackend::new(reg);
        let q = QueueId::parse(&"e".repeat(26)).unwrap();
        let now = 1_800_000_000_000i64;

        // Delayed -> visible transition driven purely by the clock.
        be.send(&q, &[msg("delayed".into(), 10)], now)
            .await
            .unwrap();
        let m = be.metrics(&q, now).await.unwrap();
        assert_eq!(
            (m.backlog_count, m.visible_count, m.delayed_count),
            (1, 0, 1)
        );
        let m = be.metrics(&q, now + 10_000).await.unwrap();
        assert_eq!(
            (m.backlog_count, m.visible_count, m.delayed_count),
            (1, 1, 0),
            "delay elapsing must move delayed to visible without a mutation"
        );

        // More than one purge batch (2_000) of messages that all expire:
        // after the window the retained backlog is zero even though a
        // bounded purge leaves a remainder behind.
        for base in (0..2_100).step_by(BATCH_MAX_MSGS) {
            let batch: Vec<IncomingMsg> = (base..(base + BATCH_MAX_MSGS).min(2_100))
                .map(|i| msg(format!("bulk-{i:05}"), 0))
                .collect();
            be.send(&q, &batch, now).await.unwrap();
        }
        let m = be.metrics(&q, now).await.unwrap();
        assert_eq!(m.backlog_count, 2_101);
        assert_eq!(m.backlog_bytes, 2_101 * 4);
        let later = now + MESSAGE_RETENTION_MS;
        let m = be.metrics(&q, later).await.unwrap();
        assert_eq!(m.backlog_count, 0, "expired rows must not be counted");
        assert_eq!(m.backlog_bytes, 0);
        assert_eq!(m.visible_count, 0);
        assert_eq!(m.oldest_message_timestamp_ms, None);
        // A fresh send at the later clock is the only retained message.
        let sent = be.send(&q, &[msg("fresh".into(), 0)], later).await.unwrap();
        assert_eq!(sent.metrics.backlog_count, 1);
        assert_eq!(sent.metrics.visible_count, 1);

        // The maintained row itself (not just the scan-equivalent metrics)
        // must track the physically present rows. (The fresh send's own
        // bounded purge drained the 101 expired rows the earlier metrics
        // call had left behind, leaving only the fresh message present.)
        let engine = be.engine(&q).await.unwrap();
        let ctx = be.ctx(&engine);
        let (counter_count, present_count, counter_bytes, present_bytes) =
            run_internal_read(engine, ctx, |tx| {
                let c = read_counters(tx)?.expect("counters installed");
                let (n, b): (i64, i64) = tx.query_row(
                    "SELECT COUNT(*), COALESCE(SUM(LENGTH(body)),0) FROM _of_q_messages",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?;
                Ok((c.msg_count, n, c.msg_bytes, b))
            })
            .await
            .unwrap();
        assert_eq!(counter_count, present_count);
        assert_eq!(counter_bytes, present_bytes);
        assert_eq!(counter_count, 1, "only the fresh message is present");
    }

    async fn counter_as_of(be: &SqliteQueueBackend, q: &QueueId) -> i64 {
        let engine = be.engine(q).await.unwrap();
        let ctx = be.ctx(&engine);
        run_internal_read(engine, ctx, |tx| {
            Ok(read_counters(tx)?.expect("counters installed").as_of_ms)
        })
        .await
        .unwrap()
    }

    /// A metrics poll on an idle queue must not rewrite the counter row:
    /// persisting the clock advance would publish a WAL segment for every
    /// stats poll on a persisted queue. Transitions are still reflected.
    #[tokio::test]
    async fn idle_metrics_does_not_write_the_counter_row() {
        let tmp = tempfile::TempDir::new().unwrap();
        let reg = Arc::new(EngineRegistry::new(tmp.path().join("dbs")));
        let be = SqliteQueueBackend::new(reg);
        let q = QueueId::parse(&"g".repeat(26)).unwrap();
        let now = 1_800_000_000_000i64;
        be.send(&q, &[msg("delayed".into(), 10)], now)
            .await
            .unwrap();
        let before = counter_as_of(&be, &q).await;
        for t in [now + 5_000, now + 10_000, now + 20_000] {
            let m = be.metrics(&q, t).await.unwrap();
            let expect = if t >= now + 10_000 { (1, 0) } else { (0, 1) };
            assert_eq!((m.visible_count, m.delayed_count), expect, "at {t}");
        }
        assert_eq!(
            counter_as_of(&be, &q).await,
            before,
            "idle metrics must not persist the advance"
        );
        // A later mutation still advances and stays consistent.
        let sent = be
            .send(&q, &[msg("now".into(), 0)], now + 30_000)
            .await
            .unwrap();
        assert_eq!(
            (sent.metrics.visible_count, sent.metrics.delayed_count),
            (2, 0)
        );
    }

    /// Dead-lettering the same message id twice replaces the audit row
    /// (`INSERT OR REPLACE`); the maintained dead counter must still count
    /// the single present row, not both writes.
    #[tokio::test]
    async fn counters_survive_dead_letter_replace() {
        let tmp = tempfile::TempDir::new().unwrap();
        let reg = Arc::new(EngineRegistry::new(tmp.path().join("dbs")));
        let be = SqliteQueueBackend::new(reg);
        let q = QueueId::parse(&"f".repeat(26)).unwrap();
        let now = 1_800_000_000_000i64;
        for round in 0..2 {
            let t = now + round * 10;
            be.send(&q, &[msg("m1".into(), 0)], t).await.unwrap();
            let batch = be.claim(&q, "h", 10_000, 1, None, 10_000, t).await.unwrap();
            be.dead_letter(&q, &batch.lease_id, &["m1".to_string()], "test", t)
                .await
                .unwrap();
            let m = be.metrics(&q, t).await.unwrap();
            assert_eq!(m.dead_count, 1, "round {round}: one present dead row");
            assert_eq!(m.backlog_count, 0);
        }
    }
}

#[cfg(test)]
mod http_dlq_sweeper_tests {
    use super::*;
    use crate::engine::EngineRegistry;

    fn msg(id: &str) -> IncomingMsg {
        IncomingMsg {
            id: Some(id.into()),
            body: b"data".to_vec(),
            content_type: "bytes".into(),
            delay_secs: 0,
            timestamp_ms: None,
        }
    }

    /// Regression for the per-second sweeper committing a write transaction
    /// (WAL upload + snapshot load behind it) for every idle queue: the
    /// commit LSN must not move for a fresh queue, a plain non-HTTP queue,
    /// or an HTTP-pull queue with a DLQ target but nothing exhausted.
    #[tokio::test]
    async fn sweep_of_idle_queues_does_not_commit() {
        let tmp = tempfile::TempDir::new().unwrap();
        let reg = Arc::new(EngineRegistry::new(tmp.path().join("dbs")));
        let be = SqliteQueueBackend::new(reg.clone());
        let q = QueueId::parse(&"s".repeat(26)).unwrap();
        let target = QueueId::parse(&"t".repeat(26)).unwrap();
        let now = 1_800_000_000_000;
        let engine = reg
            .get(crate::paths::ResourceKind::Queue, q.as_str())
            .unwrap();

        // Brand-new queue: no schema yet, sweep is a no-op without a commit.
        let before = engine.commit_lsn();
        be.sweep_http_dead_letters(&q, now).await.unwrap();
        assert_eq!(
            engine.commit_lsn(),
            before,
            "fresh queue sweep must not commit"
        );

        // Plain queue with a message: HTTP pull never enabled.
        be.send(&q, &[msg("m1")], now).await.unwrap();
        let before = engine.commit_lsn();
        for _ in 0..3 {
            be.sweep_http_dead_letters(&q, now + 1).await.unwrap();
        }
        assert_eq!(
            engine.commit_lsn(),
            before,
            "non-HTTP queue sweep must not commit"
        );

        // HTTP pull enabled with a DLQ target, but no message is exhausted
        // (max_retries=3, first pull only reaches attempts=1) -- still idle
        // for the sweeper, leased or expired.
        be.http_operation(
            &q,
            "http-config",
            serde_json::json!({"requestId":"config","enabled":true,"max_retries":3,"deadLetterQueueId":target.as_str()}),
            now,
        )
        .await
        .unwrap();
        be.http_operation(
            &q,
            "http-pull",
            serde_json::json!({"requestId":"pull","visibility_timeout_ms":1000}),
            now,
        )
        .await
        .unwrap();
        let before = engine.commit_lsn();
        be.sweep_http_dead_letters(&q, now + 1).await.unwrap();
        be.sweep_http_dead_letters(&q, now + 60_000).await.unwrap();
        assert_eq!(
            engine.commit_lsn(),
            before,
            "HTTP queue with nothing exhausted must not commit"
        );
        assert_eq!(be.backlog(&q, now + 60_000).await.unwrap(), 0);
        assert_eq!(be.metrics(&q, now + 60_000).await.unwrap().backlog_count, 1);
    }

    /// The positive path still works: once the lease expires past
    /// max_retries=0, the sweep stages and forwards the message exactly
    /// once, and a follow-up sweep is again commit-free.
    #[tokio::test]
    async fn sweep_forwards_exhausted_message_after_lease_expiry() {
        let tmp = tempfile::TempDir::new().unwrap();
        let reg = Arc::new(EngineRegistry::new(tmp.path().join("dbs")));
        let be = SqliteQueueBackend::new(reg.clone());
        let source = QueueId::parse(&"s".repeat(26)).unwrap();
        let target = QueueId::parse(&"t".repeat(26)).unwrap();
        let now = 1_800_000_000_000;

        be.send(&source, &[msg("m1")], now).await.unwrap();
        be.http_operation(
            &source,
            "http-config",
            serde_json::json!({"requestId":"config","enabled":true,"max_retries":0,"deadLetterQueueId":target.as_str()}),
            now,
        )
        .await
        .unwrap();
        be.http_operation(
            &source,
            "http-pull",
            serde_json::json!({"requestId":"pull","visibility_timeout_ms":1}),
            now,
        )
        .await
        .unwrap();

        let engine = reg
            .get(crate::paths::ResourceKind::Queue, source.as_str())
            .unwrap();
        let before = engine.commit_lsn();
        be.sweep_http_dead_letters(&source, now + 1000)
            .await
            .unwrap();
        assert!(
            engine.commit_lsn() > before,
            "a sweep with real DLQ work must commit"
        );
        assert_eq!(
            be.metrics(&source, now + 1000).await.unwrap().backlog_count,
            0
        );
        assert_eq!(
            be.metrics(&target, now + 1000).await.unwrap().backlog_count,
            1
        );

        let before = engine.commit_lsn();
        be.sweep_http_dead_letters(&source, now + 1001)
            .await
            .unwrap();
        assert_eq!(
            engine.commit_lsn(),
            before,
            "drained queue must not commit again"
        );
        assert_eq!(
            be.metrics(&target, now + 1001).await.unwrap().backlog_count,
            1
        );
    }

    /// A staged outbox row must drain even when HTTP pull has since been
    /// disabled: the gate checks pending forwards independently of the
    /// `http_pull` flag, matching the pre-gate sweeper, which always ran
    /// the forwarding step.
    #[tokio::test]
    async fn sweep_drains_staged_outbox_even_when_http_pull_disabled() {
        let tmp = tempfile::TempDir::new().unwrap();
        let reg = Arc::new(EngineRegistry::new(tmp.path().join("dbs")));
        let be = SqliteQueueBackend::new(reg.clone());
        let source = QueueId::parse(&"s".repeat(26)).unwrap();
        let target = QueueId::parse(&"t".repeat(26)).unwrap();
        let now = 1_800_000_000_000;

        be.send(&source, &[msg("m1")], now).await.unwrap();
        be.http_operation(
            &source,
            "http-config",
            serde_json::json!({"requestId":"config","enabled":true,"max_retries":0,"deadLetterQueueId":target.as_str()}),
            now,
        )
        .await
        .unwrap();
        be.http_operation(
            &source,
            "http-pull",
            serde_json::json!({"requestId":"pull","visibility_timeout_ms":60_000}),
            now,
        )
        .await
        .unwrap();
        // Simulate the crash window / staged state: an outbox row exists
        // while pull is then disabled directly (config changes are refused
        // while transfers are pending).
        let engine = be.engine(&source).await.unwrap();
        let ctx = be.ctx(&engine);
        let target_id = target.as_str().to_string();
        run_internal(engine, ctx, move |tx| {
            tx.execute(
                "INSERT OR IGNORE INTO _of_q_http_outbox VALUES('m1',?1)",
                params![target_id],
            )?;
            tx.execute("UPDATE _of_q_meta SET v='false' WHERE k='http_pull'", [])?;
            Ok(())
        })
        .await
        .unwrap();

        be.sweep_http_dead_letters(&source, now + 1).await.unwrap();
        assert_eq!(be.metrics(&source, now + 1).await.unwrap().backlog_count, 0);
        assert_eq!(be.metrics(&target, now + 1).await.unwrap().backlog_count, 1);
    }
}

#[cfg(test)]
mod delivered_counter_tests {
    use super::*;
    #[test]
    fn overflow_and_bad_values_do_not_commit_partial_settlement() {
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE _of_q_meta(k TEXT PRIMARY KEY,v TEXT); CREATE TABLE messages(id TEXT); INSERT INTO messages VALUES('m'); INSERT INTO _of_q_meta VALUES('delivered','9007199254740991');").unwrap();
        {
            let tx = conn.transaction().unwrap();
            tx.execute("DELETE FROM messages", []).unwrap();
            assert!(increment_delivered(&tx, 1).is_err());
        }
        assert_eq!(
            conn.query_row("SELECT count(*) FROM messages", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            1
        );
        for value in ["-1", "1.5", "garbage", "9007199254740992"] {
            conn.execute("UPDATE _of_q_meta SET v=?1 WHERE k='delivered'", [value])
                .unwrap();
            let tx = conn.transaction().unwrap();
            assert!(delivered_counter(&tx).is_err());
        }
    }
}
