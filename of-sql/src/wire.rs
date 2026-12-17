//! D1 wire layer (section 2 protocol spec): `POST /dbs/{id}/query` and `POST /dbs/{id}/execute`
//! share one handler; `POST /dbs/{id}/dump` returns the SQLite-compatible export as bytes.
//! Two error surfaces: SQL failure = HTTP 200 + `{success:false,error}`;
//! malformed request (schema mismatch) = HTTP 400 + a non-`{success:false}` shape.
//! `dump` errors are non-200 because workerd's d1-api only parses an error body then.

use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::queue::QueueBackend;
use axum::body::Body;
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::post;
use axum::Router;
use serde_json::json;

use crate::bookmark::BookmarkSigner;
use crate::engine::{EngineError, EngineRegistry, ResultsFormat, RusqliteEngine, SqlStmt, TxnCtx};

pub const BOOKMARK_HEADER: &str = "x-cf-d1-session-commit-token";
/// provider->of-sql internal extension headers (the (epoch, seq) dedup key of section 3 R4).
/// **Trust boundary (S4)**: the handler does not read raw headers directly -- the caller constructs
/// `TrustedCallCtx` after internal authentication passes. User Workers cannot control these two values
/// (facade/provider overwrite them). T34 wires in the real provider authentication.
pub const EPOCH_HEADER: &str = "x-of-epoch";
pub const SEQ_HEADER: &str = "x-of-seq";
/// RV-R71: remaining request budget (ms) forwarded by of-provider.
/// Shrink-only: the effective budget is `min(txn_budget, header)`;
/// missing / non-numeric / zero values are ignored and a value larger
/// than `txn_budget` can never enlarge it.
pub const DEADLINE_MS_HEADER: &str = "x-of-deadline-ms";
/// Internal cell-operations source attribution for Query Insights. Untrusted
/// worker traffic does not send it; unknown/absent values mean worker.
pub const QUERY_SOURCE_HEADER: &str = "x-of-query-source";
/// Control-plane tenant attribution for D1 transfer quota accounting. The
/// value is trusted only because the service-to-service signature covers it.
pub const TRANSFER_TENANT_HEADER: &str = "x-of-d1-tenant";

/// RV-R71: pure helper so the clamp rule is unit-testable.
pub fn clamp_budget(own: Duration, header: Option<&str>) -> Duration {
    match header.and_then(|v| v.trim().parse::<u64>().ok()) {
        Some(ms) if ms > 0 => own.min(Duration::from_millis(ms)),
        _ => own,
    }
}

const DEFAULT_TXN_BUDGET_MS: u64 = 30_000;

/// Wall-clock cap on reading one request body. A peer can send request
/// headers (with a valid `Content-Length`) and then stall or drip the body;
/// without this deadline the request task waits forever, which used to keep a
/// writer concurrency permit occupied during the wait.
pub const DEFAULT_BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Trusted call context (S4): can only be constructed by a caller that has passed internal authentication.
/// T34: populated after the of-provider side service-to-service auth (mTLS/HMAC) passes;
/// user Worker traffic never reaches this step.
pub struct TrustedCallCtx {
    /// Current writer epoch (lease position).
    pub epoch: u64,
    /// Caller-supplied dedup sequence number; None = no dedup.
    pub seq: Option<u64>,
    /// Deadline for this batch.
    pub deadline: Instant,
    /// Query Insights source attribution for this batch.
    pub query_source: crate::qstats::QuerySource,
}

impl TrustedCallCtx {
    /// Test/internal pass-through constructor (no dedup).
    pub fn test(deadline: Instant) -> Self {
        Self {
            epoch: 0,
            seq: None,
            deadline,
            query_source: crate::qstats::QuerySource::Worker,
        }
    }
}

pub struct WireResponse {
    pub status: StatusCode,
    pub bookmark: Option<String>,
    pub body: serde_json::Value,
    /// Rows read cumulatively in this batch (section 10 approximation; used for metrics).
    pub rows_read: u64,
    /// Rows written cumulatively in this batch.
    pub rows_written: u64,
}

#[derive(Clone)]
pub struct AppState {
    pub registry: Arc<EngineRegistry>,
    pub signer: BookmarkSigner,
    pub txn_budget: Duration,
    /// T34: provider->of-sql service-to-service auth. `None` is for unit-test pass-through only.
    pub auth: Option<crate::service::ServiceAuth>,
    /// Bounded concurrency (try_acquire, reject when exceeded).
    pub permits: Arc<tokio::sync::Semaphore>,
    /// Request body cap -- Content-Length is validated before reading the body.
    pub body_max: usize,
    /// Wall-clock deadline for reading a complete request body.
    pub body_read_timeout: Duration,
    /// Bounded databaseId -> label.
    pub db_labels: Arc<crate::service::DbLabels>,
    /// Drain counter (graceful shutdown).
    pub inflight: Arc<tokio::sync::Semaphore>,
    /// D1 time travel: in-flight/recent restore outcomes keyed by (databaseId, restoreId).
    pub tt_status: Arc<std::sync::Mutex<std::collections::HashMap<(String, String), TtStatus>>>,
    /// D1 transfer jobs keyed by (databaseId, kind, jobId). Memory-only by
    /// design: a restart loses the jobs, so the spool tree is swept at
    /// startup and clients re-submit (imports stay correct through the
    /// engine dedup ledger).
    pub transfer_jobs: Arc<
        std::sync::Mutex<std::collections::HashMap<(String, &'static str, String), TransferJob>>,
    >,
    /// Whole-job deadline for one export/import (configurable; the 30s
    /// request budget is far too small for a 256 MiB single-transaction
    /// import).
    pub transfer_deadline: Duration,
    /// Byte cap both directions (fail closed).
    pub transfer_max_bytes: usize,
    /// Spool root for export artifacts / ingress import scripts.
    pub transfer_spool: std::path::PathBuf,
    /// Bounds concurrent import-ingress streams. Acquired before the body is
    /// read because the ingress body is spooled to disk while it streams, so
    /// concurrent pre-auth streams must be capped in count (each is bounded
    /// in bytes by `transfer_max_bytes` and in time by the transfer
    /// deadline). Deliberately separate from the writer `permits`: a slow or
    /// stalled pre-auth stream holds one of these slots, never a writer slot
    /// (the #544 rule for peer-controlled waits).
    pub transfer_permits: Arc<tokio::sync::Semaphore>,
    /// Bounds concurrent pre-auth stats bodies (`POST /internal/stats`).
    /// The body is buffered in memory up to `body_max` before the service
    /// signature can be checked, so the number of admitted pre-auth reads
    /// must be capped in count; see `STATS_PRE_AUTH_PERMITS`. Deliberately
    /// separate from the writer `permits` (the #544 rule): a stalled
    /// pre-auth body holds one of these slots, never a writer slot.
    pub stats_permits: Arc<tokio::sync::Semaphore>,
    /// Bounds concurrent pre-auth drop bodies (`/dbs`, `/queues` and
    /// `/streams` drop routes). The body is buffered in memory up to
    /// `body_max` before the service signature can be checked, so the number
    /// of admitted pre-auth reads must be capped in count; see
    /// `DROP_PRE_AUTH_PERMITS`. Deliberately separate from the writer
    /// `permits` (the #544 rule): a stalled pre-auth body holds one of these
    /// slots, never a writer slot.
    pub drop_permits: Arc<tokio::sync::Semaphore>,
}

/// State of one transfer job. `fingerprint` makes a jobId replay with
/// different input fail closed (409) instead of attaching the caller to an
/// unrelated job.
pub struct TransferJob {
    pub status: TransferStatus,
    pub fingerprint: String,
    /// Signed control-plane tenant attribution used by the fairness quotas.
    pub tenant: String,
    /// Conservative spool charge. Running exports reserve their maximum
    /// output size; running imports charge the ingress script size. Terminal
    /// exports are reduced to the actual artifact size and terminal imports
    /// to zero because their script is deleted.
    pub charge_bytes: u64,
    /// Export: the artifact file (kept for download). Import: the ingress
    /// script (deleted when the job reaches a terminal state).
    pub spool_path: std::path::PathBuf,
    /// unix seconds — drives terminal eviction.
    pub terminal_at: Option<i64>,
}

pub enum TransferStatus {
    Running,
    Done(serde_json::Value),
    Failed(String),
}

/// D1 time travel restore state machine for the status endpoint.
pub enum TtStatus {
    Running,
    Done(serde_json::Value),
    Failed(String),
}

impl AppState {
    pub fn new(db_root: std::path::PathBuf, hmac_key: [u8; 32]) -> Self {
        let transfer_spool = crate::paths::transfer_spool_root_for(&db_root);
        Self {
            registry: Arc::new(EngineRegistry::new(db_root)),
            signer: BookmarkSigner::new(hmac_key),
            txn_budget: Duration::from_millis(DEFAULT_TXN_BUDGET_MS),
            auth: None,
            permits: Arc::new(tokio::sync::Semaphore::new(64)),
            body_max: 1024 * 1024,
            body_read_timeout: DEFAULT_BODY_READ_TIMEOUT,
            db_labels: Arc::new(crate::service::DbLabels::default()),
            inflight: Arc::new(tokio::sync::Semaphore::new(Semaphore::MAX_PERMITS)),
            tt_status: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            transfer_jobs: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            transfer_deadline: Duration::from_secs(15 * 60),
            transfer_max_bytes: 256 * 1024 * 1024,
            transfer_spool,
            transfer_permits: Arc::new(tokio::sync::Semaphore::new(TRANSFER_IMPORT_PERMITS)),
            stats_permits: Arc::new(tokio::sync::Semaphore::new(STATS_PRE_AUTH_PERMITS)),
            drop_permits: Arc::new(tokio::sync::Semaphore::new(DROP_PRE_AUTH_PERMITS)),
        }
    }

    /// Transfer job tuning (production wiring reads the service config).
    pub fn with_transfer(
        mut self,
        deadline: Duration,
        max_bytes: usize,
        spool: std::path::PathBuf,
    ) -> Self {
        self.transfer_deadline = deadline;
        self.transfer_max_bytes = max_bytes;
        self.transfer_spool = spool;
        self
    }

    /// Attach service-to-service auth (must be set on the production path).
    pub fn with_auth(mut self, auth: crate::service::ServiceAuth) -> Self {
        self.auth = Some(auth);
        self
    }

    pub fn with_permits(mut self, n: usize) -> Self {
        self.permits = Arc::new(tokio::sync::Semaphore::new(n));
        self
    }

    pub fn with_body_max(mut self, n: usize) -> Self {
        self.body_max = n;
        self
    }

    /// Bound concurrent import-ingress streams (tests).
    pub fn with_transfer_permits(mut self, n: usize) -> Self {
        self.transfer_permits = Arc::new(tokio::sync::Semaphore::new(n));
        self
    }

    /// Bound concurrent pre-auth stats bodies (tests).
    pub fn with_stats_permits(mut self, n: usize) -> Self {
        self.stats_permits = Arc::new(tokio::sync::Semaphore::new(n));
        self
    }

    /// Bound concurrent pre-auth drop bodies (tests).
    pub fn with_drop_permits(mut self, n: usize) -> Self {
        self.drop_permits = Arc::new(tokio::sync::Semaphore::new(n));
        self
    }

    /// Override the request body read deadline (tests, or configs that carry
    /// very large transfer bodies).
    pub fn with_body_read_timeout(mut self, d: Duration) -> Self {
        self.body_read_timeout = d;
        self
    }

    /// Graceful shutdown: wait for all in-flight permits to be returned.
    pub async fn drain(&self) {
        // Full-quota inflight semaphore: if all permits can be acquired at once => nothing is in flight.
        let _ = self
            .inflight
            .clone()
            .acquire_many_owned(Semaphore::MAX_PERMITS as u32)
            .await;
    }
}

use tokio::sync::Semaphore;

/// Build a TrustedCallCtx from raw headers. **Call only after service-to-service auth passes**
/// (T34 landed: query_handler verifies the signature before getting here) -- the epoch/seq header
/// values are already covered by the signature, so tampering is rejected at the verification stage.
fn trusted_ctx_from_headers(headers: &HeaderMap, deadline: Instant) -> Result<TrustedCallCtx, ()> {
    let epoch = headers.get(EPOCH_HEADER);
    let seq = headers.get(SEQ_HEADER);
    let (epoch, seq) = match (epoch, seq) {
        (None, None) => (0, None),
        (Some(e), Some(s)) => {
            let e = e
                .to_str()
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .ok_or(())?;
            let s = s
                .to_str()
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .ok_or(())?;
            (e, Some(s))
        }
        _ => return Err(()),
    };
    let query_source = crate::qstats::QuerySource::parse(
        headers
            .get(QUERY_SOURCE_HEADER)
            .and_then(|v| v.to_str().ok()),
    );
    Ok(TrustedCallCtx {
        epoch,
        seq,
        deadline,
        query_source,
    })
}

/// T36: error surface extension -- additional `code`/`retryable` fields (backward compatible,
/// the D1 `{success,error}` shape is unchanged). Fenced/Unavailable let the provider
/// map to D1 retryable. `pub`: the cross-language wire fixtures take real output directly
/// (RV-R68).
pub fn error_body(e: &EngineError) -> serde_json::Value {
    match e {
        EngineError::Fenced(_) => json!({
            "success": false,
            "error": e.wire_message(),
            "code": "OF_FENCED",
            "retryable": true,
        }),
        EngineError::Unavailable(_) => json!({
            "success": false,
            "error": e.wire_message(),
            "code": "OF_UNAVAILABLE",
            "retryable": true,
        }),
        // RV-R71: deadline expired before anything committed — safe retry.
        EngineError::DeadlineExceeded => json!({
            "success": false,
            "error": e.wire_message(),
            "code": "OF_SQL_TIMEOUT",
            "retryable": true,
        }),
        // RV-R71: deadline expired after commit started — outcome unknown;
        // retry only with the same (epoch, seq) idempotency key.
        EngineError::ResultUnknown => json!({
            "success": false,
            "error": e.wire_message(),
            "code": "OF_SQL_RESULT_UNKNOWN",
            "retryable": true,
        }),
        // Read-only follower: the statement would write. The provider retries on the writer.
        EngineError::ReadOnly => json!({
            "success": false,
            "error": e.wire_message(),
            "code": "OF_REPLICA_READ_ONLY",
            "retryable": true,
        }),
        _ => json!({ "success": false, "error": e.wire_message() }),
    }
}

/// Transient unavailability -> 503 (other error surfaces remain HTTP 200 as before).
/// `pub`: the wire fixtures record both the status code and the body (RV-R68).
pub fn error_status(e: &EngineError) -> StatusCode {
    match e {
        EngineError::Unavailable(_)
        | EngineError::DeadlineExceeded
        | EngineError::ResultUnknown => StatusCode::SERVICE_UNAVAILABLE,
        // Routing signal, not a SQL result: the provider retries the read on the writer.
        EngineError::ReadOnly => StatusCode::CONFLICT,
        _ => StatusCode::OK,
    }
}

/// Parse the D1 statement batch. Malformed input uses the non-`{success:false}` surface,
/// because workerd treats it as a protocol error rather than a SQL error.
fn parse_batch(body: &[u8]) -> Result<Vec<SqlStmt>, WireResponse> {
    let parsed: Result<Vec<SqlStmt>, ()> = (|| {
        let v: serde_json::Value = serde_json::from_slice(body).map_err(|_| ())?;
        let one_or_many = match v {
            serde_json::Value::Array(a) => serde_json::Value::Array(a),
            o @ serde_json::Value::Object(_) => json!([o]),
            _ => return Err(()),
        };
        serde_json::from_value::<Vec<SqlStmt>>(one_or_many).map_err(|_| ())
    })();
    parsed.map_err(|()| WireResponse {
        status: StatusCode::BAD_REQUEST,
        bookmark: None,
        rows_read: 0,
        rows_written: 0,
        body: json!({ "error": "invalid request: expected {sql, params?} or array of such" }),
    })
}

/// Reassemble an `/execute` batch into the SQL text the user posted to
/// `exec()`: workerd's d1-api shim splits that text by lines for transport
/// (a lossless split — `lines.join("\n")` is the original), so the original
/// multi-line statements arrive as fragment entries and must be rejoined
/// before the engine's SQLite-parser iteration can find the true statement
/// boundaries. Batches carrying params are outside the `exec()` contract
/// and fail closed. Single-entry batches need no reassembly.
fn reassemble_execute_batch(stmts: Vec<SqlStmt>) -> Result<Vec<SqlStmt>, WireResponse> {
    if stmts.len() <= 1 {
        return Ok(stmts);
    }
    if stmts
        .iter()
        .any(|q| q.params.as_ref().is_some_and(|p| !p.is_empty()))
    {
        return Err(WireResponse {
            status: StatusCode::BAD_REQUEST,
            bookmark: None,
            rows_read: 0,
            rows_written: 0,
            body: json!({ "error": "invalid request: /execute batches do not carry params" }),
        });
    }
    let joined = stmts
        .iter()
        .map(|q| q.sql.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    Ok(vec![SqlStmt {
        sql: joined,
        params: None,
    }])
}

/// Pure-function handler. `/execute` carries the `exec()` batch — workerd's
/// d1-api shim splits the raw SQL text by lines before transport, so the
/// original multi-line statements arrive as fragment entries. The split is
/// lossless (`lines.join("\n")` is the original text), so reassemble here
/// and let the engine's SQLite-parser iteration execute the real statement
/// boundaries. `/query` entries are independent prepared statements and are
/// executed as posted.
/// `results_format` is parsed from the URL parameter by the caller (invalid values fall back to ARRAY_OF_OBJECTS).
pub async fn handle_d1(
    state: &AppState,
    database_id: &str,
    results_format: Option<&str>,
    call: TrustedCallCtx,
    body: &[u8],
    is_execute: bool,
) -> WireResponse {
    let stmts = match parse_batch(body) {
        Ok(s) => s,
        Err(bad) => return bad,
    };
    let stmts = if is_execute {
        match reassemble_execute_batch(stmts) {
            Ok(s) => s,
            Err(bad) => return bad,
        }
    } else {
        stmts
    };
    let ctx = TxnCtx {
        epoch: call.epoch,
        deadline: call.deadline,
        dedup: call.seq.map(|s| (call.epoch, s)),
        query_source: call.query_source,
    };
    let format = ResultsFormat::parse(results_format);

    // RV-R71: engine open + SQLite + durable publish are all blocking
    // (SQLite, std Mutex, object-store bridge). Run them on a blocking
    // thread, never on a tokio worker, and cut the wait at the call
    // deadline (+ small grace so the engine's own, more precise, deadline
    // errors win the race). The blocking task itself is bounded too:
    // lock wait, lease renew, publish and SQLite's progress handler all
    // honour `ctx.deadline`.
    let probe = crate::engine::CommitProbe::new();
    let task = {
        let registry = state.registry.clone();
        let signer = state.signer.clone();
        let probe = probe.clone();
        let database_id = database_id.to_string();
        let call_epoch = call.epoch;
        tokio::task::spawn_blocking(move || {
            crate::engine::with_commit_probe(&probe, || {
                let engine = registry
                    .get_until(crate::paths::ResourceKind::D1, &database_id, ctx.deadline)
                    .map_err(|e| (e, false))?;
                // The signed epoch is a routing/dedup hint, not the writer
                // authority: the manifest CAS is authoritative and a process
                // restart may advance the epoch before the control plane has
                // republished it. Rejecting a lower epoch here would strand a
                // healthy restarted writer, so the lease/manifest gate below
                // remains the fence.
                match run_query(&engine, &stmts, &ctx, format) {
                    Ok(results) => {
                        // T36: degraded (lease valid but renewal failed) -> reads still allowed but counted.
                        if engine.is_degraded() {
                            crate::metrics::degraded_read();
                        }
                        // T36: bookmark epoch = the writer lease epoch (when persistence is on),
                        // aligned with the manifest epoch; without persistence the caller's epoch is kept.
                        let book_epoch = if engine.persistence_enabled() {
                            engine.lease_epoch()
                        } else {
                            call_epoch
                        };
                        let bookmark = signer.sign(&database_id, book_epoch, engine.commit_lsn());
                        Ok((results, bookmark))
                    }
                    Err(e) => {
                        // T36: fenced -> detach the engine; the next get self-heals via claim/restore.
                        if let EngineError::Fenced(ep) = e {
                            registry.evict_fenced(crate::paths::ResourceKind::D1, &database_id, ep);
                        }
                        Err((e, true))
                    }
                }
            })
        })
    };
    let cutoff = tokio::time::Instant::from_std(call.deadline) + D1_OUTER_GRACE;
    let joined = match tokio::time::timeout_at(cutoff, task).await {
        Ok(j) => j,
        Err(_) => {
            // The blocking task is not cancellable; it will unwind at its
            // own deadline checks. The caller must not be told "success".
            let e = if probe.committed() {
                EngineError::ResultUnknown
            } else {
                EngineError::DeadlineExceeded
            };
            tracing::warn!(db = %database_id, code = %error_body(&e)["code"], "d1 call cut at deadline");
            return WireResponse {
                status: error_status(&e),
                bookmark: None,
                rows_read: 0,
                rows_written: 0,
                body: error_body(&e),
            };
        }
    };
    let outcome = match joined {
        Ok(r) => r,
        Err(_) => {
            // spawn_blocking task panicked: fail closed, retryable, and
            // never claim success. (No SQL text / params are logged.)
            tracing::error!(db = %database_id, "d1 blocking task panicked");
            let e = EngineError::Unavailable("internal task failed");
            return WireResponse {
                status: error_status(&e),
                bookmark: None,
                rows_read: 0,
                rows_written: 0,
                body: error_body(&e),
            };
        }
    };
    match outcome {
        Ok((results, bookmark)) => {
            let rows_read = results.iter().map(|r| r.meta.rows_read.max(0) as u64).sum();
            let rows_written = results
                .iter()
                .map(|r| r.meta.rows_written.max(0) as u64)
                .sum();
            WireResponse {
                status: StatusCode::OK,
                bookmark: Some(bookmark),
                rows_read,
                rows_written,
                body: json!(results),
            }
        }
        // Path/lock/open failure -> {success:false} error surface (same shape as SQL failure);
        // T36: Unavailable -> 503 (held-elsewhere/restore failure is retryable).
        Err((e, _ran)) => WireResponse {
            status: error_status(&e),
            bookmark: None,
            rows_read: 0,
            rows_written: 0,
            body: error_body(&e),
        },
    }
}

/// Execute a D1 batch on one engine, bypassing the registry.
///
/// This is the read-only follower path: the caller has already selected and opened an immutable
/// generation. No dedup ledger and no bookmark are involved -- the replica handler signs its own
/// `(epoch, lsn)` after the call.
pub async fn handle_d1_on_engine(
    engine: Arc<RusqliteEngine>,
    database_id: &str,
    results_format: Option<&str>,
    call: TrustedCallCtx,
    body: &[u8],
) -> WireResponse {
    let stmts = match parse_batch(body) {
        Ok(s) => s,
        Err(bad) => return bad,
    };
    let ctx = TxnCtx {
        epoch: call.epoch,
        deadline: call.deadline,
        dedup: None,
        query_source: call.query_source,
    };
    let format = ResultsFormat::parse(results_format);
    let read_only = engine.is_read_only();
    let probe = crate::engine::CommitProbe::new();
    let task = {
        let probe = probe.clone();
        tokio::task::spawn_blocking(move || {
            crate::engine::with_commit_probe(&probe, || run_query(&engine, &stmts, &ctx, format))
        })
    };
    let cutoff = tokio::time::Instant::from_std(call.deadline) + D1_OUTER_GRACE;
    let joined = match tokio::time::timeout_at(cutoff, task).await {
        Ok(j) => j,
        Err(_) => {
            // On a replica nothing can commit, so a timeout is always retry-safe.
            let e = if !read_only && probe.committed() {
                EngineError::ResultUnknown
            } else {
                EngineError::DeadlineExceeded
            };
            return WireResponse {
                status: error_status(&e),
                bookmark: None,
                rows_read: 0,
                rows_written: 0,
                body: error_body(&e),
            };
        }
    };
    let outcome = match joined {
        Ok(r) => r,
        Err(_) => {
            tracing::error!(db = %database_id, "replica d1 blocking task panicked");
            let e = EngineError::Unavailable("internal task failed");
            return WireResponse {
                status: error_status(&e),
                bookmark: None,
                rows_read: 0,
                rows_written: 0,
                body: error_body(&e),
            };
        }
    };
    match outcome {
        Ok(results) => {
            let rows_read = results.iter().map(|r| r.meta.rows_read.max(0) as u64).sum();
            let rows_written = results
                .iter()
                .map(|r| r.meta.rows_written.max(0) as u64)
                .sum();
            WireResponse {
                status: StatusCode::OK,
                bookmark: None,
                rows_read,
                rows_written,
                body: json!(results),
            }
        }
        Err(e) => WireResponse {
            status: error_status(&e),
            bookmark: None,
            rows_read: 0,
            rows_written: 0,
            body: error_body(&e),
        },
    }
}

/// RV-R71: how long past the call deadline the async side keeps waiting
/// for the blocking task's own (more precise) deadline error.
const D1_OUTER_GRACE: Duration = Duration::from_millis(500);

fn run_query(
    engine: &Arc<RusqliteEngine>,
    stmts: &[SqlStmt],
    ctx: &TxnCtx,
    format: ResultsFormat,
) -> Result<Vec<crate::engine::QueryResult>, EngineError> {
    engine.query_batch_sync(stmts, ctx, format)
}

// ---------- axum wiring ----------

#[derive(serde::Deserialize)]
struct FormatParam {
    #[serde(rename = "resultsFormat")]
    results_format: Option<String>,
}

fn endpoint_label(path: &str) -> &'static str {
    if path.ends_with("/query") {
        "query"
    } else {
        "execute"
    }
}

/// A body read that did not produce a complete body.
pub(crate) enum BodyReadError {
    /// More bytes than the route's cap (or a transport error mid-body).
    TooLarge,
    /// The peer did not finish sending the body before the deadline.
    TimedOut,
}

/// Read the complete request body under a wall-clock deadline.
///
/// `axum::body::to_bytes` bounds the number of bytes but not the time: a peer
/// can send headers, then stall or drip the body for as long as it likes. The
/// timeout future owns the body stream, so its cancellation also closes the
/// stalled connection.
pub(crate) async fn read_body(
    body: Body,
    limit: usize,
    timeout: Duration,
) -> Result<axum::body::Bytes, BodyReadError> {
    match tokio::time::timeout(timeout, axum::body::to_bytes(body, limit)).await {
        Ok(Ok(bytes)) => Ok(bytes),
        Ok(Err(_)) => Err(BodyReadError::TooLarge),
        Err(_) => Err(BodyReadError::TimedOut),
    }
}

/// The writer concurrency permit is deliberately acquired *after* the
/// peer-controlled body read and service auth. A slow or stalled pre-auth body
/// must never occupy one of the bounded writer slots.
fn acquire_query_permit(state: &AppState) -> Result<tokio::sync::OwnedSemaphorePermit, ()> {
    state.permits.clone().try_acquire_owned().map_err(|_| ())
}

/// T34 wiring order: concurrency permit -> Content-Length precheck -> body collection
/// (DefaultBodyLimit as backstop) -> service-to-service signature verification -> only then parse
/// `x-of-epoch`/`x-of-seq` to build TrustedCallCtx. Authentication failures are always
/// 401 + `outcome="unauthorized"`, and x-of-* is never read.
async fn query_handler(State(state): State<AppState>, request: axum::extract::Request) -> Response {
    let started = Instant::now();
    let endpoint = endpoint_label(request.uri().path());
    let fail = |outcome: &'static str, status: StatusCode, body: serde_json::Value| {
        crate::metrics::query(endpoint, outcome, started.elapsed().as_secs_f64());
        Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    // Bounded concurrency (try_acquire, never queue). The permit is taken
    // after the pre-auth body read; see `acquire_query_permit`.
    let _inflight = match state.inflight.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            return fail(
                "unavailable",
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"success": false, "error": "of-sql draining"}),
            )
        }
    };
    // Content-Length precheck: reject oversize outright without reading the body (guards against unauthenticated large bodies).
    if let Some(cl) = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
    {
        if cl > state.body_max {
            return fail(
                "protocol_error",
                StatusCode::PAYLOAD_TOO_LARGE,
                json!({"error": "request body too large"}),
            );
        }
    }
    let database_id = request
        .uri()
        .path()
        .trim_start_matches("/dbs/")
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_string();
    let db_id = request
        .uri()
        .path()
        .strip_prefix("/dbs/")
        .and_then(|rest| rest.rsplit_once('/'))
        .map(|(id, _)| id.to_string())
        .unwrap_or_else(|| database_id.clone());
    let results_format = Query::<FormatParam>::try_from_uri(request.uri())
        .ok()
        .and_then(|q| q.0.results_format);
    let method = request.method().clone();
    let path_query = request
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| request.uri().path().to_string());
    let headers = request.headers().clone();
    let body = match read_body(request.into_body(), state.body_max, state.body_read_timeout).await {
        Ok(b) => b,
        Err(BodyReadError::TooLarge) => {
            return fail(
                "protocol_error",
                StatusCode::PAYLOAD_TOO_LARGE,
                json!({"error": "request body too large"}),
            )
        }
        Err(BodyReadError::TimedOut) => {
            return fail(
                "timeout",
                StatusCode::REQUEST_TIMEOUT,
                json!({"error": "request body read timed out"}),
            )
        }
    };
    // Service-to-service auth: the signature covers method/path+query/body/epoch/seq.
    if let Some(auth) = &state.auth {
        if !auth.verify(&headers, &method, &path_query, &body) {
            return fail(
                "unauthorized",
                StatusCode::UNAUTHORIZED,
                json!({"error": "unauthorized"}),
            );
        }
    }
    // Bounded writer concurrency. Never held across a peer-controlled wait.
    let _permit = match acquire_query_permit(&state) {
        Ok(p) => p,
        Err(()) => {
            return fail(
                "rate_limited",
                StatusCode::TOO_MANY_REQUESTS,
                json!({"success": false, "error": "of-sql overloaded"}),
            )
        }
    };
    // x-of-* may be trusted only after authentication passes.
    let budget = clamp_budget(
        state.txn_budget,
        headers
            .get(DEADLINE_MS_HEADER)
            .and_then(|v| v.to_str().ok()),
    );
    let deadline = Instant::now() + budget;
    let call = match trusted_ctx_from_headers(&headers, deadline) {
        Ok(c) => c,
        Err(()) => {
            return fail(
                "protocol_error",
                StatusCode::BAD_REQUEST,
                json!({ "error": "invalid request: x-of-epoch/x-of-seq must be u64 pair" }),
            )
        }
    };
    let r = handle_d1(
        &state,
        &db_id,
        results_format.as_deref(),
        call,
        &body,
        endpoint == "execute",
    )
    .await;
    // Metrics: endpoint x outcome + rows (bounded db label).
    let outcome = if r.status != StatusCode::OK {
        if r.body.get("code") == Some(&serde_json::Value::String("OF_UNAVAILABLE".into())) {
            "unavailable"
        } else if matches!(
            r.body.get("code").and_then(|c| c.as_str()),
            Some("OF_SQL_TIMEOUT" | "OF_SQL_RESULT_UNKNOWN")
        ) {
            "timeout"
        } else {
            "protocol_error"
        }
    } else if r.body.get("success") == Some(&serde_json::Value::Bool(false)) {
        match r.body.get("code").and_then(|c| c.as_str()) {
            Some("OF_FENCED") => "fenced",
            _ => "sql_error",
        }
    } else {
        "ok"
    };
    crate::metrics::query(endpoint, outcome, started.elapsed().as_secs_f64());
    let db_label = state.db_labels.label(&db_id);
    crate::metrics::rows(&db_label, r.rows_read, r.rows_written);
    let mut b = Response::builder().status(r.status);
    if let Some(bm) = r.bookmark {
        b = b.header(BOOKMARK_HEADER, bm);
    }
    b.header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r.body.to_string()))
        .unwrap()
}

/// `POST /dbs/{id}/dump`: `D1Database.dump()`. Same trust chain as
/// `query_handler` (Content-Length -> bounded body read -> signature ->
/// writer permit -> trusted ctx); the success body is the SQLite-compatible
/// SQL script as `application/octet-stream` -- exactly what workerd's d1-api
/// returns to the tenant as an ArrayBuffer. Errors are non-200 JSON: d1-api
/// only parses an error body when the status is not 200, and would otherwise
/// hand the tenant the JSON error text as if it were a dump.
async fn dump_handler(State(state): State<AppState>, request: axum::extract::Request) -> Response {
    let started = Instant::now();
    let fail = |outcome: &'static str, status: StatusCode, body: serde_json::Value| {
        crate::metrics::query("dump", outcome, started.elapsed().as_secs_f64());
        Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::CACHE_CONTROL, "no-store")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    let _inflight = match state.inflight.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            return fail(
                "unavailable",
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"success": false, "error": "of-sql draining"}),
            )
        }
    };
    if let Some(cl) = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
    {
        if cl > state.body_max {
            return fail(
                "protocol_error",
                StatusCode::PAYLOAD_TOO_LARGE,
                json!({"error": "request body too large"}),
            );
        }
    }
    let db_id = request
        .uri()
        .path()
        .strip_prefix("/dbs/")
        .and_then(|rest| rest.rsplit_once('/'))
        .map(|(id, _)| id.to_string())
        .unwrap_or_default();
    let method = request.method().clone();
    let path_query = request
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| request.uri().path().to_string());
    let headers = request.headers().clone();
    let body = match read_body(request.into_body(), state.body_max, state.body_read_timeout).await {
        Ok(b) => b,
        Err(BodyReadError::TooLarge) => {
            return fail(
                "protocol_error",
                StatusCode::PAYLOAD_TOO_LARGE,
                json!({"error": "request body too large"}),
            )
        }
        Err(BodyReadError::TimedOut) => {
            return fail(
                "timeout",
                StatusCode::REQUEST_TIMEOUT,
                json!({"error": "request body read timed out"}),
            )
        }
    };
    if let Some(auth) = &state.auth {
        if !auth.verify(&headers, &method, &path_query, &body) {
            return fail(
                "unauthorized",
                StatusCode::UNAUTHORIZED,
                json!({"error": "unauthorized"}),
            );
        }
    }
    // Bounded writer concurrency: acquired only after the body read and auth.
    let _permit = match acquire_query_permit(&state) {
        Ok(p) => p,
        Err(()) => {
            return fail(
                "rate_limited",
                StatusCode::TOO_MANY_REQUESTS,
                json!({"success": false, "error": "of-sql overloaded"}),
            )
        }
    };
    let budget = clamp_budget(
        state.txn_budget,
        headers
            .get(DEADLINE_MS_HEADER)
            .and_then(|v| v.to_str().ok()),
    );
    let deadline = Instant::now() + budget;
    let call = match trusted_ctx_from_headers(&headers, deadline) {
        Ok(c) => c,
        Err(()) => {
            return fail(
                "protocol_error",
                StatusCode::BAD_REQUEST,
                json!({ "error": "invalid request: x-of-epoch/x-of-seq must be u64 pair" }),
            )
        }
    };
    let task = {
        let registry = state.registry.clone();
        let db_id = db_id.clone();
        tokio::task::spawn_blocking(move || {
            let engine = registry
                .get_until(crate::paths::ResourceKind::D1, &db_id, deadline)
                .map_err(|e| (e, false))?;
            let ctx = TxnCtx {
                epoch: call.epoch,
                deadline: call.deadline,
                dedup: None,
                query_source: crate::qstats::QuerySource::Worker,
            };
            match engine.dump_sync(&ctx) {
                Ok(bytes) => {
                    if engine.is_degraded() {
                        crate::metrics::degraded_read();
                    }
                    Ok(bytes)
                }
                Err(e) => {
                    if let EngineError::Fenced(ep) = e {
                        registry.evict_fenced(crate::paths::ResourceKind::D1, &db_id, ep);
                    }
                    Err((e, true))
                }
            }
        })
    };
    let cutoff = tokio::time::Instant::from_std(deadline) + D1_OUTER_GRACE;
    let outcome: Result<Vec<u8>, EngineError> = match tokio::time::timeout_at(cutoff, task).await {
        Ok(Ok(Ok(bytes))) => Ok(bytes),
        Ok(Ok(Err((e, _ran)))) => Err(e),
        Ok(Err(_join)) => Err(EngineError::Unavailable("dump task failed")),
        // dump never writes: a cut can only mean "nothing committed".
        Err(_) => Err(EngineError::DeadlineExceeded),
    };
    match outcome {
        Ok(bytes) => {
            crate::metrics::query("dump", "ok", started.elapsed().as_secs_f64());
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .header(header::CACHE_CONTROL, "no-store")
                .body(Body::from(bytes))
                .unwrap()
        }
        Err(e) => {
            // A 200 here would make d1-api treat the JSON body as dump bytes.
            let status = match error_status(&e) {
                StatusCode::OK => StatusCode::INTERNAL_SERVER_ERROR,
                s => s,
            };
            let outcome = match status {
                StatusCode::SERVICE_UNAVAILABLE => "unavailable",
                _ => "error",
            };
            fail(outcome, status, error_body(&e))
        }
    }
}

/// T36: read-only diagnostic `GET /internal/dbs` -- fenced/degraded databases and the last
/// uploaded lsn. Verified with the same ServiceAuth as queries (GET + empty body,
/// epoch=0 seq=none are covered by the signing string). Allowed through when auth is not configured (unit tests).
async fn diag_handler(State(state): State<AppState>, request: axum::extract::Request) -> Response {
    let method = request.method().clone();
    let path_query = request
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| request.uri().path().to_string());
    let headers = request.headers().clone();
    if let Some(auth) = &state.auth {
        if !auth.verify(&headers, &method, &path_query, b"") {
            return Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({"error": "unauthorized"}).to_string()))
                .unwrap();
        }
    }
    let dbs = state.registry.diagnostics();
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(json!({"databases": dbs}).to_string()))
        .unwrap()
}

async fn healthz() -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({"ok": true}).to_string()))
        .unwrap()
}

/// T35b: restricted data-plane delete -- `POST /dbs/{id}/drop`.
/// Same trust chain as query_handler: drain slot -> Content-Length -> bounded
/// pre-auth concurrency -> deadline-bounded body read -> service-to-service
/// signature (covers method/path/body/epoch/seq) -> writer permit ->
/// allowlisted id derives the directory -> registry detaches the engine +
/// deletes the directory. Idempotent: returns dropped:false if absent.
/// The path is composed only of the signature-verified, allowlist-checked databaseId; path/target
/// fields in the body are never read.
///
/// T35c: the whole registry.drop_db (including the in-flight Arc drain wait and directory deletion)
/// is moved onto spawn_blocking -- synchronous blocking no longer stalls tokio worker threads or affects
/// queries of other dbs on the same worker; plus a bounded DROP_TOTAL_TIMEOUT,
/// on timeout it returns a retryable 503 (the control-plane DROP op is re-dispatched and resumes idempotently). The blocking task
/// itself is not cancellable, but the tombstone is already committed, so a retry immediately takes the idempotent path and returns.
const DROP_TOTAL_TIMEOUT: Duration = Duration::from_secs(15);

/// Concurrent drop requests admitted to the pre-authentication body read and
/// service-auth check. Drops are rare control-plane operations, so a small
/// pool is enough. Each admitted request may buffer at most `body_max` bytes
/// (12 MiB by default) and is cut off at `body_read_timeout`, so pre-auth
/// drop memory is bounded to `DROP_PRE_AUTH_PERMITS * body_max`. Like the
/// transfer-ingress pool, this is not the writer pool: a stalled pre-auth
/// body never occupies a writer slot.
const DROP_PRE_AUTH_PERMITS: usize = 4;

async fn drop_handler(State(state): State<AppState>, request: axum::extract::Request) -> Response {
    drop_impl(state, request, crate::paths::ResourceKind::D1, "/dbs/").await
}

/// T37r: queue deletion uses a separate namespace endpoint. `/dbs/{id}/drop` only touches the D1
/// kind and `/queues/{id}/drop` only the Queue kind -- after namespace separation a cross-
/// kind drop would tombstone the wrong namespace and leak the other side's db and objects
/// (or even delete a real D1 db with the same id). The control-plane queue DROP op's payload
/// carries {"kind":"queue"}, and cell-controller routes to this endpoint accordingly.
async fn queue_drop_handler(
    State(state): State<AppState>,
    request: axum::extract::Request,
) -> Response {
    drop_impl(
        state,
        request,
        crate::paths::ResourceKind::Queue,
        "/queues/",
    )
    .await
}

async fn drop_impl(
    state: AppState,
    request: axum::extract::Request,
    kind: crate::paths::ResourceKind,
    prefix: &'static str,
) -> Response {
    let started = Instant::now();
    let fail = |outcome: &'static str, status: StatusCode, body: serde_json::Value| {
        crate::metrics::query("drop", outcome, started.elapsed().as_secs_f64());
        Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    // Drain tracking first, like the query surface: a graceful shutdown
    // waits for this drop instead of cutting it off between the body read
    // and the directory deletion.
    let _inflight = match state.inflight.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            return fail(
                "unavailable",
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"success": false, "error": "of-sql draining"}),
            )
        }
    };
    if let Some(cl) = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
    {
        if cl > state.body_max {
            return fail(
                "protocol_error",
                StatusCode::PAYLOAD_TOO_LARGE,
                json!({"error": "request body too large"}),
            );
        }
    }
    // Bounded pre-authentication concurrency, taken before a single body byte
    // is read: excess drops are refused rather than each buffering a body and
    // spending HMAC work. The permit is released right after authentication;
    // the writer permit below still serializes the actual drop.
    let pre_auth = match state.drop_permits.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            return fail(
                "rate_limited",
                StatusCode::TOO_MANY_REQUESTS,
                json!({"success": false, "error": "too many drop requests in progress"}),
            )
        }
    };
    let db_id = request
        .uri()
        .path()
        .strip_prefix(prefix)
        .and_then(|rest| rest.rsplit_once('/'))
        .map(|(id, _)| id.to_string())
        .unwrap_or_default();
    let method = request.method().clone();
    let path_query = request
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| request.uri().path().to_string());
    let headers = request.headers().clone();
    let body = match read_body(request.into_body(), state.body_max, state.body_read_timeout).await {
        Ok(b) => b,
        Err(BodyReadError::TooLarge) => {
            return fail(
                "protocol_error",
                StatusCode::PAYLOAD_TOO_LARGE,
                json!({"error": "request body too large"}),
            )
        }
        Err(BodyReadError::TimedOut) => {
            return fail(
                "timeout",
                StatusCode::REQUEST_TIMEOUT,
                json!({"error": "request body read timed out"}),
            )
        }
    };
    if let Some(auth) = &state.auth {
        if !auth.verify(&headers, &method, &path_query, &body) {
            return fail(
                "unauthorized",
                StatusCode::UNAUTHORIZED,
                json!({"error": "unauthorized"}),
            );
        }
    }
    // The peer is authenticated and its body is buffered; the pre-auth slot is
    // no longer needed. The writer permit below is a separate, later bound.
    drop(pre_auth);
    let _permit = match acquire_query_permit(&state) {
        Ok(p) => p,
        Err(()) => {
            return fail(
                "rate_limited",
                StatusCode::TOO_MANY_REQUESTS,
                json!({"success": false, "error": "of-sql overloaded"}),
            )
        }
    };
    let registry = state.registry.clone();
    let outcome = tokio::time::timeout(DROP_TOTAL_TIMEOUT, async move {
        tokio::task::spawn_blocking(move || registry.drop_db(kind, &db_id)).await
    })
    .await;
    match outcome {
        Ok(Ok(Ok(dropped))) => {
            crate::metrics::query("drop", "ok", started.elapsed().as_secs_f64());
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"success": true, "dropped": dropped}).to_string(),
                ))
                .unwrap()
        }
        Ok(Ok(Err(e))) => fail(
            "drop_error",
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({"success": false, "error": e.wire_message()}),
        ),
        Ok(Err(_join)) => fail(
            "drop_error",
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({"success": false, "error": "drop task failed"}),
        ),
        Err(_elapsed) => fail(
            "timeout",
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"success": false, "error": "drop timed out; retry"}),
        ),
    }
}

/// Bounded stats request from the cell controller (periodic report).
#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StatsRequest {
    #[serde(default)]
    d1: Vec<String>,
    #[serde(default)]
    queues: Vec<String>,
    /// Legacy direct-diagnostics switch: include the bounded per-shape
    /// breakdown for every requested database. Periodic collectors use the
    /// per-database list below instead.
    #[serde(default)]
    include_shapes: bool,
    /// Per-database Query Insights opt-in list. The legacy boolean remains
    /// accepted for direct diagnostics; periodic collectors use this list so
    /// one database never discloses shapes because another database opted in.
    #[serde(default)]
    shape_d1: Vec<String>,
}

const STATS_MAX_IDS: usize = 500;
/// Concurrent stats requests admitted to the pre-authentication body read
/// and service-auth check. Stats collections are periodic control-plane
/// operations, so a small pool is enough. Each admitted request may buffer
/// at most `body_max` bytes (12 MiB by default) and is cut off at
/// `body_read_timeout`, so pre-auth stats memory is bounded to
/// `STATS_PRE_AUTH_PERMITS * body_max`. Like the transfer-ingress pool,
/// this is not the writer pool: a stalled pre-auth body never occupies a
/// writer slot.
const STATS_PRE_AUTH_PERMITS: usize = 4;
/// Overall wall-clock bound for one stats collection (issue #999). The
/// handler holds a writer permit for the whole collection, so the bound
/// (further shrunk by the configured transaction budget) is what stops a
/// diagnostics call naming hundreds of databases -- one of them
/// cold-opening, restoring, or busy -- from draining the writer pool while
/// the collector retries. Unfinished ids return per-id timeout errors.
const STATS_TOTAL_TIMEOUT: Duration = Duration::from_secs(10);

/// `POST /internal/stats` -- read-only size/shape for the D1 databases and
/// queue metrics the control plane asked about. Same ServiceAuth model and
/// body cap as the D1 endpoints. Per-resource failures are typed inside the
/// response; one broken database never hides the rest. Trust chain: drain
/// slot -> Content-Length -> bounded pre-auth concurrency -> deadline-bounded
/// body read -> service-to-service signature -> release of the pre-auth slot
/// -> writer permit -> collection.
async fn stats_handler(State(state): State<AppState>, request: axum::extract::Request) -> Response {
    let started = Instant::now();
    let label = "stats";
    let fail = |outcome: &'static str, status: StatusCode, body: serde_json::Value| {
        crate::metrics::query(label, outcome, started.elapsed().as_secs_f64());
        Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    // Drain tracking first, like the query surface: a graceful shutdown
    // waits for this stats request instead of cutting it off between the
    // body read and the collection.
    let _inflight = match state.inflight.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            return fail(
                "unavailable",
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"success": false, "error": "of-sql draining"}),
            )
        }
    };
    if let Some(cl) = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
    {
        if cl > state.body_max {
            return fail(
                "protocol_error",
                StatusCode::PAYLOAD_TOO_LARGE,
                json!({"success": false, "error": "request body too large"}),
            );
        }
    }
    // Bounded pre-authentication concurrency, taken before a single body byte
    // is read: excess stats requests are refused rather than each buffering a
    // body and spending HMAC work. The permit is released right after
    // authentication; the writer permit below still bounds the collection.
    let pre_auth = match state.stats_permits.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            return fail(
                "rate_limited",
                StatusCode::TOO_MANY_REQUESTS,
                json!({"success": false, "error": "too many stats requests in progress"}),
            )
        }
    };
    let method = request.method().clone();
    let path_query = request
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| request.uri().path().to_string());
    let headers = request.headers().clone();
    let body = match read_body(request.into_body(), state.body_max, state.body_read_timeout).await {
        Ok(b) => b,
        Err(BodyReadError::TooLarge) => {
            return fail(
                "protocol_error",
                StatusCode::PAYLOAD_TOO_LARGE,
                json!({"success": false, "error": "request body too large"}),
            )
        }
        Err(BodyReadError::TimedOut) => {
            return fail(
                "timeout",
                StatusCode::REQUEST_TIMEOUT,
                json!({"success": false, "error": "request body read timed out"}),
            )
        }
    };
    if let Some(auth) = &state.auth {
        if !auth.verify(&headers, &method, &path_query, &body) {
            return fail(
                "unauthorized",
                StatusCode::UNAUTHORIZED,
                json!({"success": false, "error": "unauthorized"}),
            );
        }
    }
    // The peer is authenticated (or auth is not configured) and its body is
    // buffered; the pre-auth slot is no longer needed. The writer permit
    // below is a separate, later bound.
    drop(pre_auth);
    let req: StatsRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(_) => {
            return fail(
                "protocol_error",
                StatusCode::BAD_REQUEST,
                json!({"success": false, "error": "invalid stats request"}),
            )
        }
    };
    if req.d1.len() > STATS_MAX_IDS || req.queues.len() > STATS_MAX_IDS {
        return fail(
            "protocol_error",
            StatusCode::BAD_REQUEST,
            json!({"success": false, "error": "too many ids"}),
        );
    }
    let _permit = match acquire_query_permit(&state) {
        Ok(p) => p,
        Err(()) => {
            return fail(
                "rate_limited",
                StatusCode::TOO_MANY_REQUESTS,
                json!({"success": false, "error": "of-sql overloaded"}),
            )
        }
    };
    let budget = state.txn_budget.min(STATS_TOTAL_TIMEOUT);
    let deadline_std = Instant::now() + budget;
    let deadline = tokio::time::Instant::from_std(deadline_std);
    let mut databases = Vec::with_capacity(req.d1.len());
    // Expiry is independent of whether this particular collection names any
    // databases at all: even a database that was unbound entirely must not
    // retain schema-revealing shape text past its renewal TTL.
    crate::qstats::expire_shape_captures();
    if !req.d1.is_empty() {
        let registry = state.registry.clone();
        let ids = req.d1.clone();
        let include_shapes = req.include_shapes;
        let shape_d1: std::collections::HashSet<String> = req.shape_d1.into_iter().collect();
        // Entries stream back one by one so a deadline cut keeps the
        // completed prefix: the blocking collector checks the deadline
        // between ids (and inside `get_until`/`stats_sync_until`), and the
        // receive loop stops at the overall deadline even if the collector
        // is stuck in a cold-open restore -- the permit is then released
        // on schedule instead of after the slowest database (issue #999).
        let (tx, mut rx) = tokio::sync::mpsc::channel::<serde_json::Value>(ids.len());
        tokio::task::spawn_blocking(move || {
            for id in ids {
                if Instant::now() >= deadline_std {
                    break;
                }
                let entry = if crate::paths::validate_database_id(&id).is_err() {
                    json!({"databaseId": id, "error": {"code": "OF_INVALID_REQUEST"}})
                } else {
                    match registry.get_until(crate::paths::ResourceKind::D1, &id, deadline_std) {
                        Ok(engine) => match engine.stats_sync_until(Some(deadline_std)) {
                            Ok(s) => {
                                let mut stats =
                                    serde_json::to_value(&s).unwrap_or_else(|_| json!({}));
                                // Cumulative per-process query counters. Absent
                                // (never observed a statement) is distinct from
                                // zero: the consumer treats absence as "no data".
                                if let Some(q) = crate::qstats::snapshot(&id) {
                                    stats["queries"] =
                                        serde_json::to_value(&q).unwrap_or_else(|_| json!(null));
                                }
                                if include_shapes || shape_d1.contains(&id) {
                                    crate::qstats::enable_shape_capture(&id);
                                    stats["queryShapes"] =
                                        serde_json::to_value(crate::qstats::shapes_snapshot(&id))
                                            .unwrap_or_else(|_| json!(null));
                                }
                                json!({"databaseId": id, "stats": stats})
                            }
                            Err(e) => json!({"databaseId": id, "error": error_body(&e)}),
                        },
                        Err(e) => json!({"databaseId": id, "error": error_body(&e)}),
                    }
                };
                // Bounded channel sized for every id: this never blocks;
                // a send error means the handler already gave up.
                if tx.blocking_send(entry).is_err() {
                    break;
                }
            }
        });
        while databases.len() < req.d1.len() {
            match tokio::time::timeout_at(deadline, rx.recv()).await {
                Ok(Some(entry)) => databases.push(entry),
                // Sender finished (all ids reported or stopped at the
                // deadline) or the overall deadline elapsed.
                Ok(None) | Err(_) => break,
            }
        }
        drop(rx);
        for id in req.d1.iter().skip(databases.len()) {
            databases.push(json!({
                "databaseId": id,
                "error": error_body(&EngineError::DeadlineExceeded),
            }));
        }
    }
    let mut queues = Vec::with_capacity(req.queues.len());
    let queue_ids = req.queues;
    let mut queue_iter = queue_ids.iter().enumerate();
    while let Some((idx, id)) = queue_iter.next() {
        if Instant::now() >= deadline_std {
            for rest in &queue_ids[idx..] {
                queues.push(json!({
                    "queueId": rest,
                    "error": {"code": "OF_SQL_TIMEOUT", "error": "stats deadline exceeded", "retryable": true},
                }));
            }
            break;
        }
        let queue = match crate::queue::QueueId::parse(id) {
            Ok(q) => q,
            Err(e) => {
                queues.push(json!({
                    "queueId": id,
                    "error": {"code": "OF_INVALID_REQUEST", "error": e.to_string()},
                }));
                continue;
            }
        };
        let remaining = deadline_std.saturating_duration_since(Instant::now());
        let backend = crate::queue::SqliteQueueBackend::new(state.registry.clone())
            .with_op_budget_ms((remaining.as_millis() as u64).max(1));
        match tokio::time::timeout_at(deadline, backend.metrics(&queue, now_ms())).await {
            Ok(Ok(m)) => queues.push(json!({"queueId": id, "metrics": m})),
            Ok(Err(e)) => queues.push(json!({
                "queueId": id,
                "error": {"code": e.code(), "error": e.to_string()},
            })),
            Err(_) => {
                queues.push(json!({
                    "queueId": id,
                    "error": {"code": "OF_SQL_TIMEOUT", "error": "stats deadline exceeded", "retryable": true},
                }));
                for rest in &queue_ids[idx + 1..] {
                    queues.push(json!({
                        "queueId": rest,
                        "error": {"code": "OF_SQL_TIMEOUT", "error": "stats deadline exceeded", "retryable": true},
                    }));
                }
                break;
            }
        }
    }
    crate::metrics::query(label, "ok", started.elapsed().as_secs_f64());
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(
            json!({
                "success": true,
                "databases": databases,
                "queues": queues,
                // Counter-reset detection for the cumulative per-process
                // query counters: constant within a process, always different
                // across a restart (same role as the pods'
                // processStartTimeSeconds in the cell report).
                "processStartedAtMs": crate::qstats::process_started_at_ms(),
            })
            .to_string(),
        ))
        .unwrap()
}

/// ---------- K2 streams internal wire. Same ServiceAuth + body-cap + op-from-path
/// model as `/queues/*`; streamId is the CF `^[0-9a-f]{32}$` shape, validated
/// at the entry by `StreamId::parse` before any state is touched.
///
/// `/streams/{id}/drop` deletes only the K2 namespace (kind-scoped tombstone).
const K2_BODY_MAX: usize = crate::k2::BATCH_MAX_BYTES * 2 + crate::k2::HEADERS_MAX * 2_048 + 256;

fn k2_fail(
    op: &'static str,
    outcome: &'static str,
    started: Instant,
    e: &crate::k2::K2Error,
) -> Response {
    crate::metrics::query(op, outcome, started.elapsed().as_secs_f64());
    let mut body = json!({
        "success": false,
        "error": e.to_string(),
        "code": e.code(),
        "retryable": e.retryable(),
    });
    if let crate::k2::K2Error::ConsumeTooLarge {
        seq,
        batch_id,
        leased_until_ms,
        encoded_bytes,
        limit,
    } = e
    {
        body["seq"] = json!(seq);
        body["batchId"] = json!(batch_id);
        body["leasedUntilMs"] = json!(leased_until_ms);
        body["encodedBytes"] = json!(encoded_bytes);
        body["transportLimitBytes"] = json!(limit);
    }
    Response::builder()
        .status(e.status())
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

fn k2_bad(
    op: &'static str,
    outcome: &'static str,
    started: Instant,
    status: StatusCode,
    msg: &str,
) -> Response {
    crate::metrics::query(op, outcome, started.elapsed().as_secs_f64());
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({"success": false, "error": msg, "code": "OF_K2_INVALID",
                   "retryable": false})
            .to_string(),
        ))
        .unwrap()
}

/// Headers arrive as a JSON object `map<string,string>`; the storage layer
/// keeps them opaque, so the shape + count/byte caps are enforced here.
fn k2_parse_headers(v: Option<&serde_json::Value>) -> Result<String, crate::k2::K2Error> {
    use crate::k2::K2Error;
    match v {
        None | Some(serde_json::Value::Null) => Ok("{}".into()),
        Some(serde_json::Value::Object(map)) => {
            if map.len() > crate::k2::HEADERS_MAX {
                return Err(K2Error::InvalidInput(format!(
                    "headers: max {} entries",
                    crate::k2::HEADERS_MAX
                )));
            }
            for (k, val) in map {
                let Some(s) = val.as_str() else {
                    return Err(K2Error::InvalidInput(
                        "headers values must be strings".into(),
                    ));
                };
                if k.len() + s.len() > crate::k2::HEADER_KV_MAX_BYTES {
                    return Err(K2Error::InvalidInput("headers entry too large".into()));
                }
            }
            Ok(serde_json::to_string(map)
                .map_err(|e| K2Error::InvalidInput(format!("headers json: {e}")))?)
        }
        _ => Err(K2Error::InvalidInput("headers must be an object".into())),
    }
}

async fn k2_drop_handler(
    State(state): State<AppState>,
    request: axum::extract::Request,
) -> Response {
    drop_impl(state, request, crate::paths::ResourceKind::K2, "/streams/").await
}

async fn k2_handler(State(state): State<AppState>, request: axum::extract::Request) -> Response {
    let started = Instant::now();
    let op: &'static str = match request.uri().path().rsplit('/').next() {
        Some("produce") => "produce",
        Some("consume") => "consume",
        Some("ack") => "ack",
        Some("nack") => "nack",
        Some("extend") => "extend",
        Some("subscribe") => "subscribe",
        Some("subscriptions") => "subscriptions",
        Some("unsubscribe") => "unsubscribe",
        Some("configure") => "configure",
        Some("config") => "config",
        Some("reap") => "reap",
        _ => "bad_op",
    };
    let label: &'static str = op;
    let _inflight = match state.inflight.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            return k2_bad(
                label,
                "unavailable",
                started,
                StatusCode::SERVICE_UNAVAILABLE,
                "of-sql draining",
            )
        }
    };
    if request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
        .is_some_and(|n| n > K2_BODY_MAX.min(state.body_max))
    {
        return k2_bad(
            label,
            "protocol_error",
            started,
            StatusCode::PAYLOAD_TOO_LARGE,
            "request body too large",
        );
    }
    let id_raw = request
        .uri()
        .path()
        .strip_prefix("/streams/")
        .and_then(|rest| rest.rsplit_once('/'))
        .map(|(id, _)| id.to_string())
        .unwrap_or_default();
    let method = request.method().clone();
    let path_query = request
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| request.uri().path().to_string());
    let headers = request.headers().clone();
    let body = match read_body(
        request.into_body(),
        K2_BODY_MAX.min(state.body_max),
        state.body_read_timeout,
    )
    .await
    {
        Ok(b) => b,
        Err(BodyReadError::TooLarge) => {
            return k2_bad(
                label,
                "protocol_error",
                started,
                StatusCode::PAYLOAD_TOO_LARGE,
                "request body too large",
            )
        }
        Err(BodyReadError::TimedOut) => {
            return k2_bad(
                label,
                "timeout",
                started,
                StatusCode::REQUEST_TIMEOUT,
                "request body read timed out",
            )
        }
    };
    if let Some(auth) = &state.auth {
        if !auth.verify(&headers, &method, &path_query, &body) {
            return k2_bad(
                label,
                "unauthorized",
                started,
                StatusCode::UNAUTHORIZED,
                "unauthorized",
            );
        }
    }
    // Bounded writer concurrency: acquired only after the body read and auth.
    let _permit = match acquire_query_permit(&state) {
        Ok(p) => p,
        Err(()) => {
            return k2_bad(
                label,
                "rate_limited",
                started,
                StatusCode::TOO_MANY_REQUESTS,
                "of-sql overloaded",
            )
        }
    };
    let stream = match crate::k2::StreamId::parse(&id_raw) {
        Ok(s) => s,
        Err(e) => return k2_fail(label, "invalid_id", started, &e),
    };
    let backend = crate::k2::SqliteK2Backend::new(state.registry.clone());
    let body_json: serde_json::Value = if body.is_empty() {
        serde_json::Value::Null
    } else {
        match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(e) => {
                return k2_fail(
                    label,
                    "invalid_body",
                    started,
                    &crate::k2::K2Error::InvalidInput(format!("body json: {e}")),
                )
            }
        }
    };
    let need = |key: &str| -> Result<serde_json::Value, crate::k2::K2Error> {
        body_json
            .get(key)
            .cloned()
            .ok_or_else(|| crate::k2::K2Error::InvalidInput(format!("missing {key}")))
    };
    let need_str = |key: &str| -> Result<String, crate::k2::K2Error> {
        need(key)?
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| crate::k2::K2Error::InvalidInput(format!("{key} must be a string")))
    };
    let result: Result<serde_json::Value, crate::k2::K2Error> = (|| async {
        match op {
            "produce" => {
                let arr = need("records")?;
                let arr = arr.as_array().ok_or_else(|| {
                    crate::k2::K2Error::InvalidInput("records must be an array".into())
                })?;
                // Refuse the count before sizing the record vector or
                // decoding any element: a small body can hold a very
                // large number of empty records.
                if arr.len() > crate::k2::BATCH_MAX_RECORDS {
                    return Err(crate::k2::K2Error::TooLarge);
                }
                let mut records = Vec::with_capacity(arr.len());
                for r in arr {
                    let content_hex =
                        r.get("content").and_then(|c| c.as_str()).ok_or_else(|| {
                            crate::k2::K2Error::InvalidInput("record content must be hex".into())
                        })?;
                    let content = hex::decode(content_hex).map_err(|_| {
                        crate::k2::K2Error::InvalidInput("record content must be hex".into())
                    })?;
                    records.push(crate::k2::K2Record {
                        content,
                        headers: k2_parse_headers(r.get("headers"))?,
                    });
                }
                let n = backend.produce(&stream, &records).await?;
                Ok(json!({"success": true, "produced": n}))
            }
            "consume" => {
                let sub_id = need_str("subscriptionId")?;
                let worker_id = need_str("workerId")?;
                let max = body_json
                    .get("maxRecords")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(100);
                let max = u32::try_from(max).unwrap_or(u32::MAX);
                let batch = backend.consume(&stream, &sub_id, &worker_id, max).await?;
                Ok(crate::k2::consume_response_json(&batch))
            }
            "ack" => {
                let sub_id = need_str("subscriptionId")?;
                let batch_id = need_str("batchId")?;
                backend.ack(&stream, &sub_id, &batch_id).await?;
                Ok(json!({"success": true}))
            }
            "nack" => {
                let sub_id = need_str("subscriptionId")?;
                let batch_id = need_str("batchId")?;
                backend.nack(&stream, &sub_id, &batch_id).await?;
                Ok(json!({"success": true}))
            }
            "extend" => {
                let sub_id = need_str("subscriptionId")?;
                let batch_id = need_str("batchId")?;
                let worker_id = need_str("workerId")?;
                let until = backend
                    .extend(&stream, &sub_id, &batch_id, &worker_id)
                    .await?;
                Ok(json!({"success": true, "leasedUntilMs": until}))
            }
            "subscribe" => {
                let name = need_str("name")?;
                let start_at = need_str("startAt")?;
                let sub = backend
                    .create_subscription(&stream, &name, &start_at)
                    .await?;
                Ok(json!({"success": true, "subscription": sub}))
            }
            "subscriptions" => {
                let subs = backend.list_subscriptions(&stream).await?;
                Ok(json!({"success": true, "subscriptions": subs}))
            }
            "unsubscribe" => {
                let sub_id = need_str("subscriptionId")?;
                let deleted = backend.delete_subscription(&stream, &sub_id).await?;
                Ok(json!({"success": true, "deleted": deleted}))
            }
            "configure" => {
                let name = need_str("name")?;
                let retention_s = need("retentionSeconds")?.as_i64().ok_or_else(|| {
                    crate::k2::K2Error::InvalidInput("retentionSeconds must be an integer".into())
                })?;
                backend
                    .configure(&stream, &name, retention_s.saturating_mul(1_000))
                    .await?;
                Ok(json!({"success": true}))
            }
            "config" => {
                let cfg = backend.stream_config(&stream).await?;
                let out = cfg.map(|(name, retention_ms)| {
                    json!({"name": name, "retentionSeconds": retention_ms / 1_000})
                });
                Ok(json!({"success": true, "config": out}))
            }
            "reap" => {
                let (records, coverage) = backend.reap(&stream).await?;
                Ok(json!({"success": true, "records": records, "coverage": coverage}))
            }
            _ => Err(crate::k2::K2Error::InvalidInput(format!("unknown op {op}"))),
        }
    })()
    .await;
    match result {
        Ok(v) => {
            crate::metrics::query(label, "ok", started.elapsed().as_secs_f64());
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(v.to_string()))
                .unwrap()
        }
        Err(e) => k2_fail(label, "op_error", started, &e),
    }
}

/// ---------- D1 time travel (online): the writer process owns the local db files, so the
/// restore must run here -- the offline `of-sql time-travel` primitive requires the writer
/// stopped, which the cell/plane cannot orchestrate. `POST` evicts+fences the serving engine
/// (writes fail fast, in-flight drains bounded), runs the same crash-safe restore library,
/// then clears the gate so the next request cold-opens at the restored epoch. `GET` polls
/// the outcome. Dry runs only read persistence metadata and never disturb the serving engine.

const TT_BODY_MAX: usize = 4 * 1024;
/// Bounded drain of in-flight engine Arcs after the fence (writes already fail fast).
const TT_DRAIN: Duration = Duration::from_secs(30);
/// Cap on retained status entries across all databases.
const TT_STATUS_CAP: usize = 256;

fn tt_json(status: StatusCode, body: serde_json::Value) -> Response {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(body.to_string()))
        .unwrap()
}

fn tt_id_from_path(path: &str) -> Option<(String, Option<String>)> {
    let rest = path.strip_prefix("/internal/dbs/")?;
    let (id, tail) = rest.split_once("/time-travel")?;
    if tail.is_empty() {
        return Some((id.to_string(), None));
    }
    let restore_id = tail.strip_prefix('/')?;
    if restore_id.is_empty() || restore_id.contains('/') {
        return None;
    }
    Some((id.to_string(), Some(restore_id.to_string())))
}

/// Panic guard for the detached restore job (issue #1001): if the blocking
/// closure panics before recording its outcome, the status would otherwise
/// stay `Running` forever and pollers would spin indefinitely. Dropping
/// unfinished writes the terminal `Failed` state (only over a still-running
/// entry) and always ungates the database so it can cold-open again.
struct TtRestoreGuard {
    registry: Arc<EngineRegistry>,
    db: String,
    tt_status: Arc<std::sync::Mutex<std::collections::HashMap<(String, String), TtStatus>>>,
    rid: String,
    finished: bool,
}

impl TtRestoreGuard {
    /// Mark the outcome recorded; drop then only ungates.
    fn finish(&mut self) {
        self.finished = true;
    }
}

impl Drop for TtRestoreGuard {
    fn drop(&mut self) {
        if !self.finished {
            tracing::warn!(
                db = %self.db,
                restore_id = %self.rid,
                "time-travel restore task panicked; recording failed status"
            );
            let mut map = self.tt_status.lock().unwrap_or_else(|e| e.into_inner());
            let entry = map
                .entry((self.db.clone(), self.rid.clone()))
                .or_insert(TtStatus::Failed("restore task panicked".into()));
            if matches!(entry, TtStatus::Running) {
                *entry = TtStatus::Failed("restore task panicked".into());
            }
        }
        self.registry
            .end_time_travel(crate::paths::ResourceKind::D1, &self.db);
    }
}

fn tt_outcome_json(o: &crate::time_travel::TimeTravelOutcome) -> serde_json::Value {
    json!({
        "databaseId": o.database_id,
        "targetMs": o.target_ms,
        "resolvedEpoch": o.resolved_epoch,
        "resolvedLsn": o.resolved_lsn,
        "resolvedAtMs": o.resolved_at_ms,
        "snapshotLsn": o.snapshot_lsn,
        "segmentsReplayed": o.segments_replayed,
        "previousEpoch": o.previous_epoch,
        "previousLsn": o.previous_lsn,
        "newEpoch": o.new_epoch,
        "newLsn": o.new_lsn,
        "previousBookmark": o.previous_bookmark,
        "newBookmark": o.new_bookmark,
        "dryRun": o.dry_run,
        "leaseReleasePending": o.lease_release_pending,
        "leaseReleaseExpiresAtMs": o.lease_release_expires_at_ms,
    })
}

async fn time_travel_handler(
    State(state): State<AppState>,
    request: axum::extract::Request,
) -> Response {
    let method = request.method().clone();
    let path_query = request
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| request.uri().path().to_string());
    let path = request.uri().path().to_string();
    let headers = request.headers().clone();
    if let Some(cl) = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
    {
        if cl > TT_BODY_MAX {
            return tt_json(
                StatusCode::PAYLOAD_TOO_LARGE,
                json!({"error": "request body too large"}),
            );
        }
    }
    let body = match read_body(request.into_body(), TT_BODY_MAX, state.body_read_timeout).await {
        Ok(b) => b,
        Err(BodyReadError::TooLarge) => {
            return tt_json(
                StatusCode::PAYLOAD_TOO_LARGE,
                json!({"error": "request body too large"}),
            )
        }
        Err(BodyReadError::TimedOut) => {
            return tt_json(
                StatusCode::REQUEST_TIMEOUT,
                json!({"error": "request body read timed out"}),
            )
        }
    };
    if let Some(auth) = &state.auth {
        if !auth.verify(&headers, &method, &path_query, &body) {
            return tt_json(StatusCode::UNAUTHORIZED, json!({"error": "unauthorized"}));
        }
    }
    let Some((db_id, _)) = tt_id_from_path(&path) else {
        return tt_json(StatusCode::BAD_REQUEST, json!({"error": "bad path"}));
    };
    if crate::paths::validate_database_id(&db_id).is_err() {
        return tt_json(
            StatusCode::BAD_REQUEST,
            json!({"error": "invalid database id"}),
        );
    }
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct TtBody {
        #[serde(default)]
        at_ms: Option<u64>,
        #[serde(default)]
        bookmark: Option<String>,
        #[serde(default)]
        dry_run: bool,
    }
    let parsed: TtBody = match serde_json::from_slice(&body) {
        Ok(b) => b,
        Err(_) => {
            return tt_json(
                StatusCode::BAD_REQUEST,
                json!({"error": "invalid json body"}),
            )
        }
    };
    if parsed.at_ms.is_some() == parsed.bookmark.is_some() {
        return tt_json(
            StatusCode::BAD_REQUEST,
            json!({"error": "provide exactly one of atMs or bookmark"}),
        );
    }
    let Some(persister) = state.registry.persister_for(crate::paths::ResourceKind::D1) else {
        return tt_json(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error": "time travel requires object-store persistence"}),
        );
    };

    // Bounded concurrency (issue #1000): try-acquire a drain slot and a
    // writer permit before either branch, mirroring the transfer handlers.
    // A dry run holds them for its awaited preview; a real restore moves
    // them into the detached job. Neither branch previously counted
    // against any bound, so preview polling or a bulk restore script could
    // saturate the blocking pool and object-store bandwidth unboundedly.
    let tt_inflight = match state.inflight.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            return tt_json(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error": "of-sql draining"}),
            )
        }
    };
    let tt_permit = match state.permits.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            return tt_json(
                StatusCode::TOO_MANY_REQUESTS,
                json!({"error": "of-sql overloaded"}),
            )
        }
    };

    if parsed.dry_run {
        // Metadata-only preview: no engine eviction, no flock (the restore library skips
        // it for dry runs). Bounded by the object store's own timeouts.
        let signer = state.signer.clone();
        let db = db_id.clone();
        let bookmark = parsed.bookmark.clone();
        let res = tokio::task::spawn_blocking(move || {
            crate::time_travel::restore(
                &persister,
                &db,
                parsed.at_ms,
                bookmark.as_deref(),
                Some(&signer),
                true,
            )
        })
        .await;
        return match res {
            Ok(Ok(outcome)) => tt_json(
                StatusCode::OK,
                json!({"status": "done", "outcome": tt_outcome_json(&outcome)}),
            ),
            Ok(Err(e)) => tt_json(
                StatusCode::CONFLICT,
                json!({"status": "failed", "error": e.to_string()}),
            ),
            Err(_) => tt_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({"error": "restore task failed"}),
            ),
        };
    }

    // Real restore: gate the database first so no cold open can race the rebuild.
    let evicted = match state
        .registry
        .begin_time_travel(crate::paths::ResourceKind::D1, &db_id)
    {
        Ok(e) => e,
        Err(EngineError::Dropped) => {
            return tt_json(StatusCode::NOT_FOUND, json!({"error": "database dropped"}));
        }
        Err(EngineError::Unavailable(m)) => {
            return tt_json(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error": m, "retryable": true}),
            );
        }
        Err(e) => {
            return tt_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({"error": e.to_string()}),
            )
        }
    };

    static TT_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let restore_id = format!(
        "{:x}{:04x}",
        now_ms(),
        TT_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % 0x10000
    );
    {
        let mut map = state.tt_status.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= TT_STATUS_CAP {
            map.retain(|_, v| matches!(v, TtStatus::Running));
        }
        if map.len() >= TT_STATUS_CAP {
            state
                .registry
                .end_time_travel(crate::paths::ResourceKind::D1, &db_id);
            return tt_json(
                StatusCode::TOO_MANY_REQUESTS,
                json!({"error": "too many tracked restores"}),
            );
        }
        map.insert((db_id.clone(), restore_id.clone()), TtStatus::Running);
    }

    let registry = state.registry.clone();
    let signer = state.signer.clone();
    let tt_status = state.tt_status.clone();
    let db = db_id.clone();
    let rid = restore_id.clone();
    let bookmark = parsed.bookmark.clone();
    let at_ms = parsed.at_ms;
    tokio::task::spawn_blocking(move || {
        let _inflight = tt_inflight;
        let _permit = tt_permit;
        // Panic-safe gate release + status recording: whatever happens
        // below, the database must cold-open again and the tracked status
        // must reach a terminal state (issue #1001).
        let mut guard = TtRestoreGuard {
            registry: registry.clone(),
            db: db.clone(),
            tt_status: tt_status.clone(),
            rid: rid.clone(),
            finished: false,
        };
        if let Some(e) = evicted {
            // Flush the timeline tail + release the lease + force-fence: new writes fail fast,
            // in-flight batches complete, then the last Arc drop closes the flock.
            e.release_lease();
            let deadline = Instant::now() + TT_DRAIN;
            while Arc::strong_count(&e) > 1 && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(25));
            }
        }
        let result = crate::time_travel::restore(
            &persister,
            &db,
            at_ms,
            bookmark.as_deref(),
            Some(&signer),
            false,
        );
        let status = match result {
            Ok(outcome) => TtStatus::Done(tt_outcome_json(&outcome)),
            Err(e) => TtStatus::Failed(e.to_string()),
        };
        tt_status
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert((db, rid), status);
        guard.finish();
    });

    tt_json(
        StatusCode::ACCEPTED,
        json!({"status": "accepted", "restoreId": restore_id, "databaseId": db_id}),
    )
}

async fn time_travel_status_handler(
    State(state): State<AppState>,
    request: axum::extract::Request,
) -> Response {
    let method = request.method().clone();
    let path_query = request
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| request.uri().path().to_string());
    let headers = request.headers().clone();
    if let Some(auth) = &state.auth {
        if !auth.verify(&headers, &method, &path_query, b"") {
            return tt_json(StatusCode::UNAUTHORIZED, json!({"error": "unauthorized"}));
        }
    }
    let Some((db_id, Some(restore_id))) = tt_id_from_path(request.uri().path()) else {
        return tt_json(StatusCode::BAD_REQUEST, json!({"error": "bad path"}));
    };
    let map = state.tt_status.lock().unwrap_or_else(|e| e.into_inner());
    match map.get(&(db_id, restore_id)) {
        Some(TtStatus::Running) => tt_json(StatusCode::OK, json!({"status": "running"})),
        Some(TtStatus::Done(outcome)) => tt_json(
            StatusCode::OK,
            json!({"status": "done", "outcome": outcome}),
        ),
        Some(TtStatus::Failed(msg)) => {
            tt_json(StatusCode::OK, json!({"status": "failed", "error": msg}))
        }
        None => tt_json(StatusCode::NOT_FOUND, json!({"error": "unknown restoreId"})),
    }
}

/// ---------- D1 transfer (EXPORT/IMPORT) — control-plane bulk transport.
/// Both directions are async jobs: the POST validates + spools + starts a
/// blocking task, the cell polls the status endpoint, exactly like online
/// time travel. EXPORT streams generation into a spool file through a
/// second-connection WAL snapshot (the writer never blocks); IMPORT streams
/// the ingress body into a spool file through the hasher, then executes it
/// in ONE transaction with the dedup ledger keyed by the signed (epoch,
/// seq). Ingress/export artifacts are never buffered in memory; the import
/// execution task still materializes the spooled script (its size is
/// bounded by the transfer cap — the documented single-transaction
/// trade-off), but only after authentication and under the running-job cap.
const TRANSFER_JOB_CAP: usize = 64;
/// Concurrent import-ingress streams (see `AppState::transfer_permits`).
/// Each stream is bounded by `transfer_max_bytes` on disk, so this also
/// bounds pre-auth spool disk to `TRANSFER_IMPORT_PERMITS *
/// transfer_max_bytes`.
const TRANSFER_IMPORT_PERMITS: usize = 4;
/// Makes concurrent ingress temp spool names unique within the process;
/// combined with the pid they stay unique across restarts until the
/// startup sweep reclaims the tree.
static TRANSFER_TMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// Fairness caps for newly accepted running jobs. Terminal entries do not
/// count against the job caps (they are metadata/artifact retention), but
/// their artifact charge still counts against the byte caps below.
const TRANSFER_DB_JOB_CAP: usize = 4;
const TRANSFER_TENANT_JOB_CAP: usize = 8;
/// Byte caps are multiples of the configured single-transfer cap. With the
/// default 256 MiB transfer cap the shared spool is bounded at 2 GiB, one
/// tenant at 1 GiB, and one database at 512 MiB of charged artifacts.
///
/// A default-size export reserves a full transfer unit while it runs, and a
/// finished export stays charged at its real size for the terminal TTL. The
/// per-database cap is therefore two units, not one: with one unit, any
/// retained byte on a database (a finished export of it, even a few KiB)
/// refused the next default-size export of that database for an hour, and a
/// running export refused every import into it. The tenant cap is likewise
/// sized so a tenant can run more than two default-size jobs at once while
/// staying at half of the shared spool.
const TRANSFER_SPOOL_CAP_MULTIPLIER: u64 = 8;
const TRANSFER_TENANT_BYTE_CAP_MULTIPLIER: u64 = 4;
const TRANSFER_DB_BYTE_CAP_MULTIPLIER: u64 = 2;
/// Terminal jobs (and their export artifacts) are reaped one hour after
/// completion — long enough for cell redelivery/crash recovery, short
/// enough that spool disk stays bounded.
const TRANSFER_TERMINAL_TTL_SECS: i64 = 3600;
const TRANSFER_EXPORT_BODY_MAX: usize = 64 * 1024;

fn transfer_now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn valid_transfer_job_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Tenant attribution is opaque to of-sql, but bounded to the control-plane
/// tenant identifier shape (`[A-Za-z0-9_.:-]`, at most 128 bytes; bare `.` and
/// `..` are not identifiers). The value is a map key only, never a path.
fn valid_transfer_tenant(id: &str) -> bool {
    !id.is_empty()
        && id != "."
        && id != ".."
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
}

/// Extract the signed tenant attribution for a transfer submission. The
/// production authenticated surface fails closed when it is absent; the
/// auth-less unit-test mode falls back to a database-scoped bucket so tests
/// that do not exercise tenancy keep their historical pass-through shape.
fn transfer_tenant(headers: &HeaderMap, state: &AppState, db: &str) -> Result<String, Response> {
    match headers
        .get(TRANSFER_TENANT_HEADER)
        .and_then(|v| v.to_str().ok())
    {
        Some(t) if valid_transfer_tenant(t) => Ok(t.to_string()),
        Some(_) => Err(tt_json(
            StatusCode::BAD_REQUEST,
            json!({"error": "invalid transfer tenant"}),
        )),
        None if state.auth.is_some() => Err(tt_json(
            StatusCode::BAD_REQUEST,
            json!({"error": "missing transfer tenant"}),
        )),
        None => Ok(format!("db-{db}")),
    }
}

fn transfer_spool_dir(state: &AppState, db: &str) -> std::path::PathBuf {
    state.transfer_spool.join(db)
}

/// Flat directory (directly under the spool root) that holds import bodies
/// while they stream, i.e. before the caller is authenticated. Keeping
/// unauthenticated ingress out of the per-db tree means a refused request
/// leaves no per-db directory behind. The leading `_` is outside the
/// database-id charset (`validate_database_id` accepts lowercase ASCII
/// alphanumerics only), so this name can never collide with a per-db
/// spool directory. Same filesystem as the per-db dirs, so the claim-time
/// rename stays atomic; the startup sweep clears it with the rest of the
/// tree.
const TRANSFER_INGRESS_DIR: &str = "_ingress";

fn transfer_ingress_dir(state: &AppState) -> std::path::PathBuf {
    state.transfer_spool.join(TRANSFER_INGRESS_DIR)
}

/// Owns an import-ingress temp spool file until it is renamed into the
/// job's spool path: every early return, and a handler future dropped
/// mid-stream (client disconnect), removes the file.
struct IngressTempGuard {
    path: Option<std::path::PathBuf>,
}

impl IngressTempGuard {
    fn path(&self) -> &std::path::Path {
        self.path
            .as_deref()
            .expect("ingress temp guard already disarmed")
    }

    /// The file was renamed away; nothing is left to clean up.
    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for IngressTempGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            transfer_remove_spool(&path);
        }
    }
}

/// Delete the job's spool artifact if present. Import scripts are removed
/// at terminal time; export artifacts only when the job is evicted (the
/// cell may need the download again after a crash mid-upload).
fn transfer_remove_spool(path: &std::path::Path) {
    let _ = std::fs::remove_file(path);
}

fn transfer_spool_bytes(
    map: &std::collections::HashMap<(String, &'static str, String), TransferJob>,
) -> u64 {
    map.values()
        .fold(0u64, |acc, j| acc.saturating_add(j.charge_bytes))
}

fn transfer_byte_caps(state: &AppState) -> (u64, u64, u64) {
    let unit = state.transfer_max_bytes as u64;
    (
        unit.saturating_mul(TRANSFER_SPOOL_CAP_MULTIPLIER),
        unit.saturating_mul(TRANSFER_TENANT_BYTE_CAP_MULTIPLIER),
        unit.saturating_mul(TRANSFER_DB_BYTE_CAP_MULTIPLIER),
    )
}

/// Plan the terminal-job evictions needed for a new admission: expired jobs
/// plus oldest-terminal-first pressure relief. Returns Err when RUNNING jobs
/// alone still exceed the global job/byte budgets. Nothing is removed here —
/// the caller commits the plan only after every quota check has passed, so a
/// refused submission never destroys retained artifacts as a side effect.
fn transfer_eviction_plan(
    map: &std::collections::HashMap<(String, &'static str, String), TransferJob>,
    spool_cap: u64,
    incoming_bytes: u64,
) -> Result<Vec<(String, &'static str, String)>, &'static str> {
    let now = transfer_now_secs();
    let mut terminal: Vec<((String, &'static str, String), u64, i64, bool)> = map
        .iter()
        .filter_map(|(k, j)| {
            j.terminal_at.map(|at| {
                (
                    k.clone(),
                    j.charge_bytes,
                    at,
                    now - at > TRANSFER_TERMINAL_TTL_SECS,
                )
            })
        })
        .collect();
    terminal.sort_by_key(|(_, _, at, _)| *at);

    let mut len = map.len();
    let mut bytes = transfer_spool_bytes(map);
    let mut evictions = Vec::new();
    for (key, charge, _, expired) in terminal {
        let pressure = len >= TRANSFER_JOB_CAP || bytes.saturating_add(incoming_bytes) > spool_cap;
        if !pressure && !expired {
            break;
        }
        len = len.saturating_sub(1);
        bytes = bytes.saturating_sub(charge);
        evictions.push(key);
    }
    if len >= TRANSFER_JOB_CAP {
        return Err("too many transfer jobs running");
    }
    if bytes.saturating_add(incoming_bytes) > spool_cap {
        return Err("transfer spool byte capacity exhausted");
    }
    Ok(evictions)
}

fn transfer_commit_evictions(
    map: &mut std::collections::HashMap<(String, &'static str, String), TransferJob>,
    evictions: Vec<(String, &'static str, String)>,
) {
    for key in evictions {
        if let Some(job) = map.remove(&key) {
            transfer_remove_spool(&job.spool_path);
        }
    }
}

/// Per-database/per-tenant fairness check for a NEW job. Running jobs are
/// counted for job slots; all charged artifacts (including retained terminal
/// exports) are counted for bytes. Entries in the already-planned global
/// eviction set are excluded because they will be removed before insertion
/// when admission succeeds.
fn transfer_quota_error(
    map: &std::collections::HashMap<(String, &'static str, String), TransferJob>,
    state: &AppState,
    db: &str,
    tenant: &str,
    incoming_bytes: u64,
    evictions: &[(String, &'static str, String)],
) -> Option<&'static str> {
    let (_, tenant_byte_cap, db_byte_cap) = transfer_byte_caps(state);
    let mut db_running = 0usize;
    let mut tenant_running = 0usize;
    let mut db_bytes = 0u64;
    let mut tenant_bytes = 0u64;
    for (key, job) in map {
        if evictions.iter().any(|evicted| evicted == key) {
            continue;
        }
        let job_db = &key.0;
        if job.terminal_at.is_none() {
            if job_db == db {
                db_running += 1;
            }
            if job.tenant == tenant {
                tenant_running += 1;
            }
        }
        if job_db == db {
            db_bytes = db_bytes.saturating_add(job.charge_bytes);
        }
        if job.tenant == tenant {
            tenant_bytes = tenant_bytes.saturating_add(job.charge_bytes);
        }
    }
    if db_running >= TRANSFER_DB_JOB_CAP {
        return Some("too many transfer jobs for database");
    }
    if tenant_running >= TRANSFER_TENANT_JOB_CAP {
        return Some("too many transfer jobs for tenant");
    }
    if db_bytes.saturating_add(incoming_bytes) > db_byte_cap {
        return Some("database transfer byte quota exceeded");
    }
    if tenant_bytes.saturating_add(incoming_bytes) > tenant_byte_cap {
        return Some("tenant transfer byte quota exceeded");
    }
    None
}

/// Response for an idempotent jobId replay, or a conflict when the same key
/// is reused by another tenant or with different input.
fn transfer_existing_response(
    existing: Option<&TransferJob>,
    fingerprint: &str,
    tenant: &str,
    kind: &str,
    job_id: &str,
    db_id: &str,
) -> Option<Response> {
    let existing = existing?;
    if existing.tenant != tenant || existing.fingerprint != fingerprint {
        let error = if kind == "export" {
            "jobId already used with a different export request"
        } else {
            "jobId already used with a different import"
        };
        return Some(tt_json(StatusCode::CONFLICT, json!({"error": error})));
    }
    Some(match &existing.status {
        TransferStatus::Running => tt_json(
            StatusCode::ACCEPTED,
            json!({"status": "accepted", "jobId": job_id, "databaseId": db_id}),
        ),
        _ => tt_json(StatusCode::OK, transfer_status_json(existing)),
    })
}

fn transfer_status_json(job: &TransferJob) -> serde_json::Value {
    match &job.status {
        TransferStatus::Running => json!({"status": "running"}),
        TransferStatus::Done(outcome) => json!({"status": "done", "outcome": outcome}),
        TransferStatus::Failed(msg) => json!({"status": "failed", "error": msg}),
    }
}

/// Panic guard for detached transfer jobs (issue #1001): export/import run
/// in `spawn_blocking` closures that record completion on the normal path
/// only, so a panic would leak the job in `Running` forever -- permanently
/// counting against the per-database/per-tenant job and byte caps until
/// restart. Dropping unfinished finishes the job as failed (which also
/// deletes import scripts) and removes any stranded export spool files;
/// a normal finish disarms the guard and keeps the export artifact.
struct TransferFinishGuard {
    jobs: Arc<
        std::sync::Mutex<std::collections::HashMap<(String, &'static str, String), TransferJob>>,
    >,
    key: (String, &'static str, String),
    cleanup_paths: Vec<std::path::PathBuf>,
    finished: bool,
}

impl TransferFinishGuard {
    fn new(
        jobs: Arc<
            std::sync::Mutex<
                std::collections::HashMap<(String, &'static str, String), TransferJob>,
            >,
        >,
        key: (String, &'static str, String),
        cleanup_paths: Vec<std::path::PathBuf>,
    ) -> Self {
        Self {
            jobs,
            key,
            cleanup_paths,
            finished: false,
        }
    }

    fn finish(&mut self, status: TransferStatus) {
        transfer_finish(
            &self.jobs,
            (self.key.0.clone(), self.key.1, self.key.2.clone()),
            status,
        );
        self.finished = true;
    }
}

impl Drop for TransferFinishGuard {
    fn drop(&mut self) {
        if !self.finished {
            tracing::warn!(
                db = %self.key.0,
                kind = %self.key.1,
                job_id = %self.key.2,
                "transfer task panicked; recording failed job status"
            );
            transfer_finish(
                &self.jobs,
                (self.key.0.clone(), self.key.1, self.key.2.clone()),
                TransferStatus::Failed("transfer task panicked".into()),
            );
            for path in &self.cleanup_paths {
                transfer_remove_spool(path);
            }
        }
    }
}

/// Finish a job terminally, deleting import ingress scripts (they are
/// never needed again — a redelivered op re-uploads through the deduped
/// engine path).
fn transfer_finish(
    jobs: &std::sync::Mutex<std::collections::HashMap<(String, &'static str, String), TransferJob>>,
    key: (String, &'static str, String),
    status: TransferStatus,
) {
    let terminal_charge = if key.1 == "export" {
        match &status {
            TransferStatus::Done(outcome) => {
                outcome.get("bytes").and_then(|v| v.as_u64()).unwrap_or(0)
            }
            _ => 0,
        }
    } else {
        0
    };
    let mut map = jobs.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(job) = map.get_mut(&key) {
        if key.1 == "import" {
            transfer_remove_spool(&job.spool_path);
        }
        job.charge_bytes = terminal_charge;
        job.status = status;
        job.terminal_at = Some(transfer_now_secs());
    }
}

/// Hashing byte counter sink for export generation: streams into the spool
/// file while feeding sha256 — memory stays proportional to the largest
/// row, the digest never requires a second pass over the artifact.
struct HashingWriter {
    file: std::fs::File,
    hasher: sha2::Sha256,
    bytes: u64,
}

impl std::io::Write for HashingWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        use sha2::Digest;
        let n = self.file.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.bytes = self.bytes.saturating_add(n as u64);
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

fn transfer_open_spool_write(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

/// Why an import-ingress stream stopped before a complete spool file existed.
enum ImportSpoolError {
    /// More than the transfer cap arrived (or the transport failed mid-body,
    /// which `read_body` likewise surfaces as an over-cap read).
    TooLarge,
    /// The peer did not finish sending the body before the transfer deadline.
    TimedOut,
    /// The spool file could not be written.
    Io,
}

/// Stream an import body into an already-created spool file frame by frame,
/// hashing as we go.
///
/// The body is never buffered in memory: peak ingress memory is one
/// transport frame, the running byte count aborts the stream the moment it
/// exceeds `cap`, and the whole read is bounded by `timeout` (cancellation
/// drops the body stream, closing a stalled connection). Returns the file
/// (still open, for a later sync), the byte count, and the hex SHA-256 of
/// the exact bytes written — the digest the service signature covers.
async fn stream_import_body_to_file(
    body: Body,
    mut file: tokio::fs::File,
    cap: usize,
    timeout: Duration,
) -> Result<(tokio::fs::File, u64, String), ImportSpoolError> {
    use axum::body::HttpBody as _;
    use sha2::Digest as _;
    use std::pin::Pin;
    use tokio::io::AsyncWriteExt as _;
    let mut body = body;
    let mut hasher = sha2::Sha256::new();
    let mut total: u64 = 0;
    let streaming = async {
        loop {
            let frame = std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await;
            match frame {
                None => break Ok(()),
                Some(Ok(frame)) => {
                    // Trailer frames carry no script bytes.
                    if let Ok(data) = frame.into_data() {
                        if total.saturating_add(data.len() as u64) > cap as u64 {
                            return Err(ImportSpoolError::TooLarge);
                        }
                        total += data.len() as u64;
                        hasher.update(&data);
                        file.write_all(&data)
                            .await
                            .map_err(|_| ImportSpoolError::Io)?;
                    }
                }
                Some(Err(_)) => return Err(ImportSpoolError::TooLarge),
            }
        }
    };
    match tokio::time::timeout(timeout, streaming).await {
        Err(_) => Err(ImportSpoolError::TimedOut),
        Ok(Err(e)) => Err(e),
        Ok(Ok(())) => Ok((file, total, hex::encode(hasher.finalize()))),
    }
}

async fn transfer_export_handler(
    State(state): State<AppState>,
    axum::extract::Path((db_id,)): axum::extract::Path<(String,)>,
    request: axum::extract::Request,
) -> Response {
    let method = request.method().clone();
    let path_query = request
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| request.uri().path().to_string());
    let headers = request.headers().clone();
    if let Some(cl) = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
    {
        if cl > TRANSFER_EXPORT_BODY_MAX {
            return tt_json(
                StatusCode::PAYLOAD_TOO_LARGE,
                json!({"error": "request body too large"}),
            );
        }
    }
    let body = match read_body(
        request.into_body(),
        TRANSFER_EXPORT_BODY_MAX,
        state.body_read_timeout,
    )
    .await
    {
        Ok(b) => b,
        Err(BodyReadError::TooLarge) => {
            return tt_json(
                StatusCode::PAYLOAD_TOO_LARGE,
                json!({"error": "request body too large"}),
            )
        }
        Err(BodyReadError::TimedOut) => {
            return tt_json(
                StatusCode::REQUEST_TIMEOUT,
                json!({"error": "request body read timed out"}),
            )
        }
    };
    if let Some(auth) = &state.auth {
        if !auth.verify(&headers, &method, &path_query, &body) {
            return tt_json(StatusCode::UNAUTHORIZED, json!({"error": "unauthorized"}));
        }
    }
    if crate::paths::validate_database_id(&db_id).is_err() {
        return tt_json(
            StatusCode::BAD_REQUEST,
            json!({"error": "invalid database id"}),
        );
    }
    let tenant = match transfer_tenant(&headers, &state, &db_id) {
        Ok(t) => t,
        Err(response) => return response,
    };
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct ExportBody {
        job_id: String,
        #[serde(default)]
        mode: Option<String>,
        #[serde(default)]
        tables: Option<Vec<String>>,
        #[serde(default)]
        max_bytes: Option<u64>,
    }
    let parsed: ExportBody = match serde_json::from_slice(&body) {
        Ok(b) => b,
        Err(_) => {
            return tt_json(
                StatusCode::BAD_REQUEST,
                json!({"error": "invalid json body"}),
            )
        }
    };
    if !valid_transfer_job_id(&parsed.job_id) {
        return tt_json(StatusCode::BAD_REQUEST, json!({"error": "invalid jobId"}));
    }
    let mode = match parsed.mode.as_deref() {
        None | Some("full") => crate::engine::DumpMode::Full,
        Some("schema") => crate::engine::DumpMode::Schema,
        Some("data") => crate::engine::DumpMode::Data,
        Some(_) => {
            return tt_json(
                StatusCode::BAD_REQUEST,
                json!({"error": "mode must be full|schema|data"}),
            )
        }
    };
    let mode_str = match mode {
        crate::engine::DumpMode::Full => "full",
        crate::engine::DumpMode::Schema => "schema",
        crate::engine::DumpMode::Data => "data",
    };
    let tables: Option<std::collections::HashSet<String>> = match &parsed.tables {
        None => None,
        Some(list) => {
            if list.is_empty() || list.len() > 256 {
                return tt_json(
                    StatusCode::BAD_REQUEST,
                    json!({"error": "tables must be 1-256 entries"}),
                );
            }
            if list.iter().any(|t| t.is_empty() || t.len() > 256) {
                return tt_json(
                    StatusCode::BAD_REQUEST,
                    json!({"error": "table names must be 1-256 bytes"}),
                );
            }
            let set: std::collections::HashSet<String> = list.iter().cloned().collect();
            if set.len() != list.len() {
                return tt_json(
                    StatusCode::BAD_REQUEST,
                    json!({"error": "duplicate table names"}),
                );
            }
            Some(set)
        }
    };
    let max_bytes = match parsed.max_bytes {
        None => state.transfer_max_bytes,
        Some(n) if n >= 1024 && n as usize <= state.transfer_max_bytes => n as usize,
        Some(_) => {
            return tt_json(
                StatusCode::BAD_REQUEST,
                json!({"error": "maxBytes out of range"}),
            )
        }
    };
    // Length-prefixed fingerprint: table names are arbitrary SQLite text,
    // so a naive join could collide distinct subsets.
    let fingerprint = {
        let mut names: Vec<String> = tables
            .as_ref()
            .map(|t| t.iter().cloned().collect())
            .unwrap_or_default();
        names.sort();
        let encoded = names
            .iter()
            .map(|n| format!("{}:{}", n.len(), n))
            .collect::<Vec<_>>()
            .join("|");
        format!("{mode_str};{encoded};{max_bytes}")
    };
    let key = (db_id.clone(), "export", parsed.job_id.clone());
    {
        let map = state
            .transfer_jobs
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(response) = transfer_existing_response(
            map.get(&key),
            &fingerprint,
            &tenant,
            "export",
            &parsed.job_id,
            &db_id,
        ) {
            return response;
        }
    }

    // A new transfer occupies one writer-concurrency permit and one drain
    // slot for the whole blocking job, not just for the accepting request.
    // Both are try-acquired before the job is inserted so a rejected request
    // allocates neither a job nor spool bytes.
    let job_inflight = match state.inflight.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            return tt_json(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error": "of-sql draining"}),
            )
        }
    };
    let job_permit = match state.permits.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            return tt_json(
                StatusCode::TOO_MANY_REQUESTS,
                json!({"error": "of-sql overloaded"}),
            )
        }
    };
    let incoming_bytes = max_bytes as u64;
    {
        let mut map = state
            .transfer_jobs
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(response) = transfer_existing_response(
            map.get(&key),
            &fingerprint,
            &tenant,
            "export",
            &parsed.job_id,
            &db_id,
        ) {
            return response;
        }
        let (spool_cap, _, _) = transfer_byte_caps(&state);
        let evictions = match transfer_eviction_plan(&map, spool_cap, incoming_bytes) {
            Ok(evictions) => evictions,
            Err(error) => {
                return tt_json(StatusCode::TOO_MANY_REQUESTS, json!({"error": error}));
            }
        };
        if let Some(error) =
            transfer_quota_error(&map, &state, &db_id, &tenant, incoming_bytes, &evictions)
        {
            return tt_json(StatusCode::TOO_MANY_REQUESTS, json!({"error": error}));
        }
        transfer_commit_evictions(&mut map, evictions);
        let spool_dir = transfer_spool_dir(&state, &db_id);
        let spool_path = spool_dir.join(format!("{}.export.sql", parsed.job_id));
        map.insert(
            key.clone(),
            TransferJob {
                status: TransferStatus::Running,
                fingerprint,
                tenant,
                charge_bytes: incoming_bytes,
                spool_path,
                terminal_at: None,
            },
        );
    }

    let registry = state.registry.clone();
    let jobs = state.transfer_jobs.clone();
    let spool_dir = transfer_spool_dir(&state, &db_id);
    let deadline = Instant::now() + state.transfer_deadline;
    let job_key = key.clone();
    let job_id = parsed.job_id.clone();
    tokio::task::spawn_blocking(move || {
        let _inflight = job_inflight;
        let _permit = job_permit;
        let part_path = spool_dir.join(format!("{job_id}.export.sql.part"));
        let final_path = spool_dir.join(format!("{job_id}.export.sql"));
        // Panic guard (issue #1001): a panic below must still finish the
        // job terminally and remove the partial spool.
        let mut guard = TransferFinishGuard::new(
            jobs.clone(),
            job_key.clone(),
            vec![part_path.clone(), final_path.clone()],
        );
        let result = (|| -> Result<serde_json::Value, EngineError> {
            use sha2::Digest as _;
            let engine = registry.get_until(crate::paths::ResourceKind::D1, &db_id, deadline)?;
            if of_securefs::ensure_secure_dir(&spool_dir).is_err() {
                return Err(EngineError::Unavailable("transfer spool dir unusable"));
            }
            let file = transfer_open_spool_write(&part_path)
                .map_err(|_| EngineError::Unavailable("transfer spool file create failed"))?;
            let mut sink = HashingWriter {
                file,
                hasher: sha2::Sha256::new(),
                bytes: 0,
            };
            let ctx = TxnCtx {
                epoch: 0,
                deadline,
                dedup: None,
                query_source: crate::qstats::QuerySource::Internal,
            };
            let opts = crate::engine::DumpOptions {
                mode,
                tables: tables.as_ref(),
                max_bytes,
            };
            let generated = engine.export_sql_streaming(&ctx, &mut sink, &opts);
            match generated {
                Ok(stats) => {
                    use std::io::Write;
                    // Every failure after the partial file exists must remove
                    // it: failed jobs charge zero bytes, so a stranded `.part`
                    // would otherwise escape the spool-byte accounting.
                    if let Err(e) = sink.flush() {
                        let _ = std::fs::remove_file(&part_path);
                        return Err(EngineError::Io(e));
                    }
                    if let Err(e) = sink.file.sync_all() {
                        let _ = std::fs::remove_file(&part_path);
                        return Err(EngineError::Io(e));
                    }
                    drop(sink.file);
                    use sha2::Digest;
                    let sha256 = hex::encode(sink.hasher.finalize());
                    if let Err(e) = std::fs::rename(&part_path, &final_path) {
                        let _ = std::fs::remove_file(&part_path);
                        return Err(EngineError::Io(e));
                    }
                    Ok(json!({
                        "bytes": stats.bytes,
                        "sha256": sha256,
                        "tables": stats.tables,
                        "mode": mode_str,
                    }))
                }
                Err(e) => {
                    let _ = std::fs::remove_file(&part_path);
                    Err(e)
                }
            }
        })();
        let status = match result {
            Ok(outcome) => TransferStatus::Done(outcome),
            Err(e) => TransferStatus::Failed(e.wire_message().to_string()),
        };
        guard.finish(status);
    });

    tt_json(
        StatusCode::ACCEPTED,
        json!({"status": "accepted", "jobId": key.2, "databaseId": key.0}),
    )
}

async fn transfer_import_handler(
    State(state): State<AppState>,
    axum::extract::Path((db_id,)): axum::extract::Path<(String,)>,
    request: axum::extract::Request,
) -> Response {
    let method = request.method().clone();
    let path_query = request
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| request.uri().path().to_string());
    let headers = request.headers().clone();
    // Drain tracking first, like the query surface: a graceful shutdown
    // waits for this ingress stream instead of cutting it off mid-spool.
    // The same permit is moved into the blocking job once it is accepted.
    let job_inflight = match state.inflight.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            return tt_json(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"success": false, "error": "of-sql draining"}),
            )
        }
    };
    // Path components are format-checked before they name a spool file; the
    // ingress stream below spools before authentication (the signature is
    // verified against the streamed digest), so an unvalidated id must
    // never reach the filesystem.
    if crate::paths::validate_database_id(&db_id).is_err() {
        return tt_json(
            StatusCode::BAD_REQUEST,
            json!({"error": "invalid database id"}),
        );
    }
    let job_id = request
        .uri()
        .query()
        .and_then(|q| {
            q.split('&').find_map(|kv| {
                let (k, v) = kv.split_once('=')?;
                if k == "jobId" {
                    Some(v.to_string())
                } else {
                    None
                }
            })
        })
        .unwrap_or_default();
    if !valid_transfer_job_id(&job_id) {
        return tt_json(StatusCode::BAD_REQUEST, json!({"error": "invalid jobId"}));
    }
    let cap = state.transfer_max_bytes;
    if let Some(cl) = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
    {
        if cl > cap {
            return tt_json(
                StatusCode::PAYLOAD_TOO_LARGE,
                json!({"error": "import script exceeds the transfer byte cap"}),
            );
        }
    }
    // Bound concurrent ingress streams before reading a single body byte.
    // The stream spools to disk, so this separate pool caps pre-auth disk
    // and task count; it is not the writer pool, so a stalled stream cannot
    // occupy a writer slot (see `AppState::transfer_permits`).
    let _ingress = match state.transfer_permits.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            return tt_json(
                StatusCode::TOO_MANY_REQUESTS,
                json!({"error": "too many transfer imports in progress"}),
            )
        }
    };
    // Spool to a unique temp file first: the job claim (and its replay /
    // conflict answers) can only be decided once the script digest exists,
    // and two concurrent submissions of one jobId must not share a path.
    // The caller is not authenticated yet, so the temp file lives in the
    // flat ingress dir, never in a per-db dir: a refused request must not
    // leave per-db filesystem state behind. The per-db dir is created and
    // the temp file renamed into it only at claim time, after auth; every
    // other path (including a dropped handler future) removes the temp
    // file through the guard, and a crash orphan is reclaimed by the
    // startup sweep.
    let spool_dir = transfer_spool_dir(&state, &db_id);
    let spool_path = spool_dir.join(format!("{job_id}.import.sql"));
    let ingress_dir = transfer_ingress_dir(&state);
    let tmp_path = ingress_dir.join(format!(
        "{db_id}.{job_id}.import.sql.part-{}-{}",
        std::process::id(),
        TRANSFER_TMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let created = {
        let tmp = tmp_path.clone();
        tokio::task::spawn_blocking(move || -> std::io::Result<std::fs::File> {
            of_securefs::ensure_secure_dir(&ingress_dir)?;
            transfer_open_spool_write(&tmp)
        })
        .await
    };
    let std_file = match created {
        Ok(Ok(f)) => f,
        _ => {
            return tt_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({"error": "transfer spool write failed"}),
            )
        }
    };
    // `create_new` succeeded, so this request owns the temp file from here.
    let mut tmp_guard = IngressTempGuard {
        path: Some(tmp_path),
    };
    // An import body may legitimately be up to `transfer_max_bytes` (256 MiB
    // by default, 1 GiB at most), far more than the general body deadline
    // allows on a slow link. It gets the transfer deadline instead; the
    // deadline still bounds a stall, and the byte cap bounds the spool.
    // The cap is the transfer cap, not `body_max`: ingress memory no longer
    // scales with the body (it streams to disk), so the general in-memory
    // body limit must not reject legitimate scripts between the two caps.
    let read_deadline = state.transfer_deadline.max(state.body_read_timeout);
    let (spool_file, spooled_bytes, script_sha256) = match stream_import_body_to_file(
        request.into_body(),
        tokio::fs::File::from_std(std_file),
        cap,
        read_deadline,
    )
    .await
    {
        Ok(done) => done,
        Err(ImportSpoolError::TooLarge) => {
            return tt_json(
                StatusCode::PAYLOAD_TOO_LARGE,
                json!({"error": "import script exceeds the transfer byte cap"}),
            );
        }
        Err(ImportSpoolError::TimedOut) => {
            return tt_json(
                StatusCode::REQUEST_TIMEOUT,
                json!({"error": "request body read timed out"}),
            );
        }
        Err(ImportSpoolError::Io) => {
            return tt_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({"error": "transfer spool write failed"}),
            );
        }
    };
    // Service-to-service auth over the streamed digest: the signature
    // covers method/path+query/body-sha256/epoch/seq(/tenant), exactly as
    // `verify` computes it over a buffered body.
    if let Some(auth) = &state.auth {
        if !auth.verify_body_sha256_hex(&headers, &method, &path_query, &script_sha256) {
            return tt_json(StatusCode::UNAUTHORIZED, json!({"error": "unauthorized"}));
        }
    }
    // The tenant attribution is part of the signed message, so it is only
    // trusted after the signature check above.
    let tenant = match transfer_tenant(&headers, &state, &db_id) {
        Ok(t) => t,
        Err(response) => return response,
    };
    if spooled_bytes == 0 {
        return tt_json(
            StatusCode::BAD_REQUEST,
            json!({"error": "import script is empty"}),
        );
    }
    if spool_file.sync_all().await.is_err() {
        return tt_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({"error": "transfer spool write failed"}),
        );
    }
    drop(spool_file);
    // The dedup (epoch, seq) is mandatory: it is what makes a redelivered
    // import idempotent after a crash between commit and ack. Signed
    // headers, trusted only after auth — same rule as the query surface.
    let deadline_probe = Instant::now() + state.transfer_deadline;
    let call = match trusted_ctx_from_headers(&headers, deadline_probe) {
        Ok(c) => c,
        Err(()) => {
            return tt_json(
                StatusCode::BAD_REQUEST,
                json!({"error": "x-of-epoch/x-of-seq must be a u64 pair"}),
            );
        }
    };
    let Some(seq) = call.seq else {
        return tt_json(
            StatusCode::BAD_REQUEST,
            json!({"error": "import requires a dedup x-of-seq"}),
        );
    };
    let fingerprint = format!("{}|{seq}|{script_sha256}", call.epoch);
    let key = (db_id.clone(), "import", job_id.clone());
    // Claim under the lock: replay/conflict answers are decided here, and
    // the per-db dir creation + rename happen inside the same critical
    // section so a concurrent submission of the same jobId can never
    // observe a half-claimed job or overwrite the winner's spool path.
    // Every refusal removes the temp spool (guard drop).
    {
        let map = state
            .transfer_jobs
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(response) = transfer_existing_response(
            map.get(&key),
            &fingerprint,
            &tenant,
            "import",
            &job_id,
            &db_id,
        ) {
            return response;
        }
    }

    // Same rule as export: the blocking import holds a writer permit and a
    // drain slot for its whole lifetime. Acquire the writer permit before
    // reserving the job so overload cannot create spool pressure behind the
    // back of the concurrency limiter; the drain slot is the one this
    // handler already holds for the ingress stream, moved into the job.
    let job_permit = match state.permits.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            return tt_json(
                StatusCode::TOO_MANY_REQUESTS,
                json!({"error": "of-sql overloaded"}),
            )
        }
    };
    let incoming_bytes = spooled_bytes;
    // Claim under the lock: replay/conflict answers, quota accounting, and
    // the per-db dir creation + rename all happen inside one critical
    // section, so a concurrent submission of the same jobId can never
    // observe a half-claimed job or overwrite the winner's spool path, and
    // concurrent imports cannot both pass the byte caps. Every refusal
    // removes the temp spool (guard drop).
    {
        let mut map = state
            .transfer_jobs
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(response) = transfer_existing_response(
            map.get(&key),
            &fingerprint,
            &tenant,
            "import",
            &job_id,
            &db_id,
        ) {
            return response;
        }
        let (spool_cap, _, _) = transfer_byte_caps(&state);
        let evictions = match transfer_eviction_plan(&map, spool_cap, incoming_bytes) {
            Ok(evictions) => evictions,
            Err(error) => {
                return tt_json(StatusCode::TOO_MANY_REQUESTS, json!({"error": error}));
            }
        };
        if let Some(error) =
            transfer_quota_error(&map, &state, &db_id, &tenant, incoming_bytes, &evictions)
        {
            return tt_json(StatusCode::TOO_MANY_REQUESTS, json!({"error": error}));
        }
        if of_securefs::ensure_secure_dir(&spool_dir).is_err()
            || std::fs::rename(tmp_guard.path(), &spool_path).is_err()
        {
            return tt_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({"error": "transfer spool write failed"}),
            );
        }
        tmp_guard.disarm();
        transfer_commit_evictions(&mut map, evictions);
        map.insert(
            key.clone(),
            TransferJob {
                status: TransferStatus::Running,
                fingerprint,
                tenant,
                charge_bytes: incoming_bytes,
                spool_path: spool_path.clone(),
                terminal_at: None,
            },
        );
    }
    let registry = state.registry.clone();
    let jobs = state.transfer_jobs.clone();
    let deadline = Instant::now() + state.transfer_deadline;
    let epoch = call.epoch;
    let job_key = key.clone();
    tokio::task::spawn_blocking(move || {
        let _inflight = job_inflight;
        let _permit = job_permit;
        // Panic guard (issue #1001): a panic below must still finish the
        // job terminally (which deletes the import spool script).
        let mut guard = TransferFinishGuard::new(jobs.clone(), job_key.clone(), Vec::new());
        let result = (|| -> Result<serde_json::Value, EngineError> {
            let engine = registry.get_until(crate::paths::ResourceKind::D1, &db_id, deadline)?;
            // Memory = script size bounded by the transfer cap: the
            // documented trade-off for single-transaction atomicity.
            let bytes = std::fs::read(&spool_path)
                .map_err(|_| EngineError::Unavailable("transfer spool read failed"))?;
            let script = String::from_utf8(bytes)
                .map_err(|_| EngineError::Message("import script must be valid UTF-8".into()))?;
            let ctx = TxnCtx {
                epoch,
                deadline,
                dedup: Some((epoch, seq)),
                query_source: crate::qstats::QuerySource::Internal,
            };
            let outcome = engine.import_sql_sync(&script, &ctx)?;
            Ok(json!({
                "statements": outcome.statements,
                "rowsWritten": outcome.rows_written,
                "skippedTransactionControl": outcome.skipped_transaction_control,
                "skippedForeignKeysPragma": outcome.skipped_foreign_keys_pragma,
                "bytes": script.len(),
                "sha256": script_sha256,
            }))
        })();
        let status = match result {
            Ok(outcome) => TransferStatus::Done(outcome),
            Err(e) => TransferStatus::Failed(e.wire_message().to_string()),
        };
        guard.finish(status);
    });

    tt_json(
        StatusCode::ACCEPTED,
        json!({"status": "accepted", "jobId": key.2, "databaseId": key.0}),
    )
}

async fn transfer_status_handler(
    State(state): State<AppState>,
    axum::extract::Path((db_id, job_id)): axum::extract::Path<(String, String)>,
    request: axum::extract::Request,
) -> Response {
    let method = request.method().clone();
    let path_query = request
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| request.uri().path().to_string());
    let headers = request.headers().clone();
    if let Some(auth) = &state.auth {
        if !auth.verify(&headers, &method, &path_query, b"") {
            return tt_json(StatusCode::UNAUTHORIZED, json!({"error": "unauthorized"}));
        }
    }
    let kind: &'static str = if request.uri().path().contains("/export/") {
        "export"
    } else {
        "import"
    };
    let key = (db_id, kind, job_id);
    let map = state
        .transfer_jobs
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    match map.get(&key) {
        Some(job) => tt_json(StatusCode::OK, transfer_status_json(job)),
        None => tt_json(StatusCode::NOT_FOUND, json!({"error": "unknown jobId"})),
    }
}

/// Stream the spooled export artifact. The digest/byte headers mirror the
/// metadata the status endpoint reported so the cell verifies what it
/// downloads before anything is uploaded onward — a truncated or torn
/// spool can never masquerade as the real artifact.
async fn transfer_data_handler(
    State(state): State<AppState>,
    axum::extract::Path((db_id, job_id)): axum::extract::Path<(String, String)>,
    request: axum::extract::Request,
) -> Response {
    let method = request.method().clone();
    let path_query = request
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| request.uri().path().to_string());
    let headers = request.headers().clone();
    if let Some(auth) = &state.auth {
        if !auth.verify(&headers, &method, &path_query, b"") {
            return tt_json(StatusCode::UNAUTHORIZED, json!({"error": "unauthorized"}));
        }
    }
    let key = (db_id, "export", job_id);
    let (spool_path, sha256, bytes) = {
        let map = state
            .transfer_jobs
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match map.get(&key) {
            Some(TransferJob {
                status: TransferStatus::Done(outcome),
                spool_path,
                ..
            }) => {
                let sha = outcome
                    .get("sha256")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let n = outcome.get("bytes").and_then(|v| v.as_u64()).unwrap_or(0);
                (spool_path.clone(), sha, n)
            }
            Some(_) => {
                return tt_json(
                    StatusCode::CONFLICT,
                    json!({"error": "export is not complete"}),
                )
            }
            None => return tt_json(StatusCode::NOT_FOUND, json!({"error": "unknown jobId"})),
        }
    };
    let file = match tokio::fs::File::open(&spool_path).await {
        Ok(f) => f,
        Err(_) => {
            return tt_json(
                StatusCode::GONE,
                json!({"error": "export artifact is no longer spooled"}),
            )
        }
    };
    let stream = tokio_util::io::ReaderStream::new(file);
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CACHE_CONTROL, "no-store")
        .header("x-of-export-sha256", sha256)
        .header("x-of-export-bytes", bytes.to_string())
        .body(Body::from_stream(stream))
        .unwrap()
}

/// Startup sweep: transfer job state is memory-only, so every spool file
/// left behind by a previous process is orphaned garbage — exports nobody
/// can download, import scripts nobody will execute. Clearing the tree at
/// boot keeps the disk bounded; live jobs are never affected because none
/// exist yet.
pub fn sweep_transfer_spool(root: &std::path::Path) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            let _ = std::fs::remove_dir_all(&path);
        } else {
            let _ = std::fs::remove_file(&path);
        }
    }
}

pub fn app(state: AppState) -> Router {
    Router::new()
        .route("/dbs/{id}/query", post(query_handler))
        .route("/dbs/{id}/execute", post(query_handler))
        .route("/dbs/{id}/dump", post(dump_handler))
        .route("/dbs/{id}/drop", post(drop_handler))
        .route("/queues/{id}/drop", post(queue_drop_handler))
        .route("/streams/{id}/drop", post(k2_drop_handler))
        .route("/streams/{id}/produce", post(k2_handler))
        .route("/streams/{id}/consume", post(k2_handler))
        .route("/streams/{id}/ack", post(k2_handler))
        .route("/streams/{id}/nack", post(k2_handler))
        .route("/streams/{id}/extend", post(k2_handler))
        .route("/streams/{id}/subscribe", post(k2_handler))
        .route("/streams/{id}/subscriptions", post(k2_handler))
        .route("/streams/{id}/unsubscribe", post(k2_handler))
        .route("/streams/{id}/configure", post(k2_handler))
        .route("/streams/{id}/config", post(k2_handler))
        .route("/streams/{id}/reap", post(k2_handler))
        .route("/queues/{id}/http-config", post(queue_handler))
        .route("/queues/{id}/http-pull", post(queue_handler))
        .route("/queues/{id}/http-ack", post(queue_handler))
        .route("/queues/{id}/send", post(queue_handler))
        .route("/queues/{id}/claim", post(queue_handler))
        .route("/queues/{id}/ack", post(queue_handler))
        .route("/queues/{id}/retry", post(queue_handler))
        // T37b-r6: the release handler/op matcher was already in place (r5),
        // only the route was never mounted -> axum 404 -> client Transport -- fixed here.
        .route("/queues/{id}/release", post(queue_handler))
        // The dispatcher's idle probe (read-only, no commit). Without this
        // mount the client gets an axum 404 and falls back to claiming every
        // tick, which reintroduces idle lease writes.
        .route("/queues/{id}/backlog", post(queue_handler))
        .route("/queues/{id}/dead-letter", post(queue_handler))
        .route(
            "/queues/{id}/metrics",
            axum::routing::get(queue_metrics_handler),
        )
        .route("/internal/dbs", axum::routing::get(diag_handler))
        .route("/internal/dbs/{id}/time-travel", post(time_travel_handler))
        .route(
            "/internal/dbs/{id}/time-travel/{restoreId}",
            axum::routing::get(time_travel_status_handler),
        )
        .route("/internal/dbs/{id}/export", post(transfer_export_handler))
        .route(
            "/internal/dbs/{id}/export/{jobId}",
            axum::routing::get(transfer_status_handler),
        )
        .route(
            "/internal/dbs/{id}/export/{jobId}/data",
            axum::routing::get(transfer_data_handler),
        )
        .route("/internal/dbs/{id}/import", post(transfer_import_handler))
        .route(
            "/internal/dbs/{id}/import/{jobId}",
            axum::routing::get(transfer_status_handler),
        )
        .route("/internal/stats", post(stats_handler))
        .route("/healthz", axum::routing::get(healthz))
        .route("/readyz", axum::routing::get(healthz))
        .with_state(state)
}

/// ---------- T37: Queues internal wire (section 8). Same ServiceAuth model as the
/// D1 endpoints; queueId is validated at the entry per the section 7 databaseId rule.
/// `/dbs/{id}/drop` only deletes the D1 namespace; queue deletion goes through `/queues/{id}/drop`
/// (T37r -- cell-controller picks the path by op payload.kind).

/// Queue request body cap (T37r refinement, applies only to /queues/* routes -- the D1
/// endpoint cap is unaffected by the enlargement): exactly covers "the largest legal batch + JSON overhead".
///   hex(BATCH_MAX_BYTES=288_000)            = 576_000
///   per-message JSON skeleton <=256B x 100 (id 128 + key names/quotes/numbers)
///   + envelope ({"messages":[...]} + commas)   =    +256
/// Anything over is 413 -- before JSON parsing (content-length precheck +
/// to_bytes length limit).
const QUEUE_BODY_MAX: usize =
    crate::queue::BATCH_MAX_BYTES * 2 + crate::queue::BATCH_MAX_MSGS as usize * 256 + 256;

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

fn queue_fail(
    op: &'static str,
    outcome: &'static str,
    started: Instant,
    e: &crate::queue::QueueError,
) -> Response {
    crate::metrics::query(op, outcome, started.elapsed().as_secs_f64());
    Response::builder()
        .status(e.status())
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "success": false,
                "error": e.to_string(),
                "code": e.code(),
                "retryable": e.retryable(),
            })
            .to_string(),
        ))
        .unwrap()
}

fn queue_bad(
    op: &'static str,
    outcome: &'static str,
    started: Instant,
    status: StatusCode,
    msg: &str,
) -> Response {
    crate::metrics::query(op, outcome, started.elapsed().as_secs_f64());
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({"success": false, "error": msg, "code": "OF_QUEUE_INVALID",
                   "retryable": false})
            .to_string(),
        ))
        .unwrap()
}

async fn queue_handler(State(state): State<AppState>, request: axum::extract::Request) -> Response {
    let started = Instant::now();
    let op: &'static str = match request.uri().path().rsplit('/').next() {
        Some("http-config") => "http-config",
        Some("http-pull") => "http-pull",
        Some("http-ack") => "http-ack",
        Some("send") => "send",
        Some("claim") => "claim",
        Some("ack") => "ack",
        Some("retry") => "retry",
        Some("release") => "release",
        Some("backlog") => "backlog",
        Some("dead-letter") => "dead-letter",
        _ => "bad_op",
    };
    let label: &'static str = op;
    let _inflight = match state.inflight.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            return queue_bad(
                label,
                "unavailable",
                started,
                StatusCode::SERVICE_UNAVAILABLE,
                "of-sql draining",
            )
        }
    };
    if request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
        .is_some_and(|n| n > QUEUE_BODY_MAX.min(state.body_max))
    {
        return queue_bad(
            label,
            "protocol_error",
            started,
            StatusCode::PAYLOAD_TOO_LARGE,
            "request body too large",
        );
    }
    let id_raw = request
        .uri()
        .path()
        .strip_prefix("/queues/")
        .and_then(|rest| rest.rsplit_once('/'))
        .map(|(id, _)| id.to_string())
        .unwrap_or_default();
    let method = request.method().clone();
    let path_query = request
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| request.uri().path().to_string());
    let headers = request.headers().clone();
    let body = match read_body(
        request.into_body(),
        QUEUE_BODY_MAX.min(state.body_max),
        state.body_read_timeout,
    )
    .await
    {
        Ok(b) => b,
        Err(BodyReadError::TooLarge) => {
            return queue_bad(
                label,
                "protocol_error",
                started,
                StatusCode::PAYLOAD_TOO_LARGE,
                "request body too large",
            )
        }
        Err(BodyReadError::TimedOut) => {
            return queue_bad(
                label,
                "timeout",
                started,
                StatusCode::REQUEST_TIMEOUT,
                "request body read timed out",
            )
        }
    };
    if let Some(auth) = &state.auth {
        if !auth.verify(&headers, &method, &path_query, &body) {
            return queue_bad(
                label,
                "unauthorized",
                started,
                StatusCode::UNAUTHORIZED,
                "unauthorized",
            );
        }
    }
    // Bounded writer concurrency: acquired only after the body read and auth.
    let _permit = match acquire_query_permit(&state) {
        Ok(p) => p,
        Err(()) => {
            return queue_bad(
                label,
                "rate_limited",
                started,
                StatusCode::TOO_MANY_REQUESTS,
                "of-sql overloaded",
            )
        }
    };
    let queue = match crate::queue::QueueId::parse(&id_raw) {
        Ok(q) => q,
        Err(e) => return queue_fail(label, "invalid_id", started, &e),
    };
    let backend = crate::queue::SqliteQueueBackend::new(state.registry.clone());
    let now = now_ms();
    let result: Result<serde_json::Value, crate::queue::QueueError> = (|| async {
        match op {
            "http-config" | "http-pull" | "http-ack" => {
                let req = serde_json::from_slice(&body)
                    .map_err(|e| crate::queue::QueueError::InvalidInput(e.to_string()))?;
                let mut result = backend.http_operation(&queue, op, req, now).await?;
                result["success"] = serde_json::json!(true);
                Ok(result)
            }
            "send" => {
                let req: crate::queue::SendRequest =
                    serde_json::from_slice(&body).map_err(|e| {
                        crate::queue::QueueError::InvalidInput(format!("body json: {e}"))
                    })?;
                let owner = req.owner_tenant.clone();
                let mut msgs = Vec::with_capacity(req.messages.len());
                for m in req.messages {
                    let body_bytes = hex::decode(&m.body).map_err(|_| {
                        crate::queue::QueueError::InvalidInput("message body must be hex".into())
                    })?;
                    msgs.push(crate::queue::IncomingMsg {
                        id: m.id,
                        body: body_bytes,
                        content_type: m.content_type,
                        delay_secs: m.delay_secs,
                        timestamp_ms: m.timestamp_ms,
                    });
                }
                let r = backend
                    .send_for_tenant(&queue, &msgs, owner.as_deref(), now)
                    .await?;
                Ok(json!({
                    "success": true,
                    "enqueued": r.inserted,
                    "duplicates": r.duplicates,
                    "metrics": r.metrics,
                }))
            }
            "claim" => {
                let req: crate::queue::ClaimRequest =
                    serde_json::from_slice(&body).map_err(|e| {
                        crate::queue::QueueError::InvalidInput(format!("body json: {e}"))
                    })?;
                let batch = backend
                    .claim_for_tenant(
                        &queue,
                        &req.holder_id,
                        req.holder_ttl_ms,
                        req.max,
                        req.max_bytes,
                        req.lease_ttl_ms,
                        req.owner_tenant.as_deref(),
                        now,
                    )
                    .await?;
                let msgs: Vec<serde_json::Value> = batch
                    .messages
                    .iter()
                    .map(|m| {
                        json!({
                            "id": m.id,
                            "leaseId": m.lease_id,
                            "attempts": m.attempts,
                            "body": hex::encode(&m.body),
                            "contentType": m.content_type,
                            "timestampMs": m.timestamp_ms,
                        })
                    })
                    .collect();
                Ok(json!({"success": true, "leaseId": batch.lease_id,
                          "dispatchEpoch": batch.dispatch_epoch, "messages": msgs}))
            }
            "backlog" => {
                // Cheap read-only dispatch hint (no commit): the dispatcher polls
                // this instead of renewing a dispatch lease for an idle queue.
                let visible = backend.backlog(&queue, now).await?;
                Ok(json!({"success": true, "visibleCount": visible}))
            }
            "ack" => {
                let req: crate::queue::SettleRequest =
                    serde_json::from_slice(&body).map_err(|e| {
                        crate::queue::QueueError::InvalidInput(format!("body json: {e}"))
                    })?;
                let n = backend.ack(&queue, &req.lease_id, &req.ids, now).await?;
                Ok(json!({"success": true, "acked": n}))
            }
            "retry" => {
                let req: crate::queue::SettleRequest =
                    serde_json::from_slice(&body).map_err(|e| {
                        crate::queue::QueueError::InvalidInput(format!("body json: {e}"))
                    })?;
                let items: Vec<(String, u32)> = req
                    .items
                    .iter()
                    .map(|i| (i.id.clone(), i.delay_secs))
                    .collect();
                let n = backend.retry(&queue, &req.lease_id, &items, now).await?;
                Ok(json!({"success": true, "retried": n}))
            }
            "release" => {
                let req: crate::queue::SettleRequest =
                    serde_json::from_slice(&body).map_err(|e| {
                        crate::queue::QueueError::InvalidInput(format!("body json: {e}"))
                    })?;
                let items: Vec<(String, u32)> = req
                    .items
                    .iter()
                    .map(|i| (i.id.clone(), i.delay_secs))
                    .collect();
                let n = backend.release(&queue, &req.lease_id, &items, now).await?;
                Ok(json!({"success": true, "released": n}))
            }
            "dead-letter" => {
                let req: crate::queue::SettleRequest =
                    serde_json::from_slice(&body).map_err(|e| {
                        crate::queue::QueueError::InvalidInput(format!("body json: {e}"))
                    })?;
                let n = backend
                    .dead_letter(
                        &queue,
                        &req.lease_id,
                        &req.ids,
                        req.reason.as_deref().unwrap_or("dead-letter"),
                        now,
                    )
                    .await?;
                Ok(json!({"success": true, "deadLettered": n}))
            }
            _ => Err(crate::queue::QueueError::InvalidInput(format!(
                "unsupported queue op {op:?}"
            ))),
        }
    })()
    .await;
    match result {
        Ok(body) => {
            crate::metrics::query(label, "ok", started.elapsed().as_secs_f64());
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap()
        }
        Err(e) => queue_fail(
            label,
            if e.retryable() {
                "unavailable"
            } else {
                "error"
            },
            started,
            &e,
        ),
    }
}

/// `GET /queues/{id}/metrics` -- same ServiceAuth (GET + empty body).
async fn queue_metrics_handler(
    State(state): State<AppState>,
    request: axum::extract::Request,
) -> Response {
    let started = Instant::now();
    let label = "queue_metrics";
    let _permit = match state.permits.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            return queue_bad(
                label,
                "rate_limited",
                started,
                StatusCode::TOO_MANY_REQUESTS,
                "of-sql overloaded",
            )
        }
    };
    let id_raw = request
        .uri()
        .path()
        .strip_prefix("/queues/")
        .and_then(|rest| rest.rsplit_once('/'))
        .map(|(id, _)| id.to_string())
        .unwrap_or_default();
    let method = request.method().clone();
    let path_query = request
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| request.uri().path().to_string());
    let headers = request.headers().clone();
    if let Some(auth) = &state.auth {
        if !auth.verify(&headers, &method, &path_query, b"") {
            return queue_bad(
                label,
                "unauthorized",
                started,
                StatusCode::UNAUTHORIZED,
                "unauthorized",
            );
        }
    }
    let queue = match crate::queue::QueueId::parse(&id_raw) {
        Ok(q) => q,
        Err(e) => return queue_fail(label, "invalid_id", started, &e),
    };
    let backend = crate::queue::SqliteQueueBackend::new(state.registry.clone());
    match backend.metrics(&queue, now_ms()).await {
        Ok(m) => {
            crate::metrics::query(label, "ok", started.elapsed().as_secs_f64());
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::CACHE_CONTROL, "no-store")
                .body(Body::from(
                    json!({"success": true, "metrics": m}).to_string(),
                ))
                .unwrap()
        }
        Err(e) => queue_fail(
            label,
            if e.retryable() {
                "unavailable"
            } else {
                "error"
            },
            started,
            &e,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stmt(sql: &str) -> SqlStmt {
        SqlStmt {
            sql: sql.to_string(),
            params: None,
        }
    }

    /// The exec() happy path: workerd's line-split fragments reassemble
    /// into the exact original multi-statement text.
    #[test]
    fn execute_batch_reassembles_line_fragments() {
        let fragments = vec![
            stmt("CREATE TABLE IF NOT EXISTS entries ("),
            stmt("  id INTEGER PRIMARY KEY,"),
            stmt("  name TEXT"),
            stmt(");"),
            stmt("CREATE INDEX IF NOT EXISTS idx ON entries (id);"),
        ];
        let out = reassemble_execute_batch(fragments)
            .ok()
            .expect("reassemble");
        assert_eq!(out.len(), 1);
        assert_eq!(
            out[0].sql,
            "CREATE TABLE IF NOT EXISTS entries (\n  id INTEGER PRIMARY KEY,\n  name TEXT\n);\nCREATE INDEX IF NOT EXISTS idx ON entries (id);"
        );
        assert!(out[0].params.is_none());
    }

    /// Single-entry batches pass through untouched — a one-line exec()
    /// text must not gain or lose anything.
    #[test]
    fn execute_batch_single_entry_passthrough() {
        let out = reassemble_execute_batch(vec![stmt("select 1; select 2;")])
            .ok()
            .expect("reassemble");
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].sql, "select 1; select 2;");
    }

    /// Params in an /execute batch are outside the exec() contract —
    /// fail closed rather than drop the bindings by reassembly.
    #[test]
    fn execute_batch_with_params_fails_closed() {
        let mut parameterized = stmt("select ?");
        parameterized.params = Some(vec![]);
        // Empty params array is tolerable shape; non-empty is the violation.
        let mut bad = stmt("select ?");
        bad.params = Some(vec![crate::engine::SqlValue::Null]);
        assert!(reassemble_execute_batch(vec![stmt("select 1"), bad]).is_err());
        // The parameterized single entry never reaches reassembly semantics.
        assert!(reassemble_execute_batch(vec![parameterized]).is_ok());
    }

    fn running_job(
        jobs: &Arc<
            std::sync::Mutex<
                std::collections::HashMap<(String, &'static str, String), TransferJob>,
            >,
        >,
        key: &(String, &'static str, String),
        spool_path: std::path::PathBuf,
    ) {
        jobs.lock().unwrap().insert(
            key.clone(),
            TransferJob {
                status: TransferStatus::Running,
                fingerprint: "fp".into(),
                tenant: "tenant".into(),
                charge_bytes: 10,
                spool_path,
                terminal_at: None,
            },
        );
    }

    /// Issue #1001: a transfer guard dropped without `finish` (the panic
    /// path) must terminally fail the job and remove stranded spool files,
    /// instead of leaking `Running` against the job/byte caps.
    #[test]
    fn transfer_guard_drop_fails_unfinished_job_and_cleans_spool() {
        let dir = tempfile::TempDir::new().unwrap();
        let part = dir.path().join("job1.export.sql.part");
        let fin = dir.path().join("job1.export.sql");
        std::fs::write(&part, b"partial").unwrap();
        std::fs::write(&fin, b"final").unwrap();
        let jobs = Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
        let key = ("db".to_string(), "export", "job1".to_string());
        running_job(&jobs, &key, fin.clone());
        {
            let _guard = TransferFinishGuard::new(
                jobs.clone(),
                key.clone(),
                vec![part.clone(), fin.clone()],
            );
            // No finish: this is exactly the state a panicking closure drops in.
        }
        let map = jobs.lock().unwrap();
        let job = &map[&key];
        assert!(matches!(&job.status, TransferStatus::Failed(msg) if msg.contains("panicked")));
        assert!(
            job.terminal_at.is_some(),
            "terminal jobs are evictable again"
        );
        assert_eq!(job.charge_bytes, 0);
        assert!(
            !part.exists() && !fin.exists(),
            "stranded spool must be removed"
        );
    }

    /// The normal path keeps its artifact: a finished guard changes nothing
    /// on drop.
    #[test]
    fn transfer_guard_finished_job_keeps_artifact() {
        let dir = tempfile::TempDir::new().unwrap();
        let fin = dir.path().join("job2.export.sql");
        std::fs::write(&fin, b"final").unwrap();
        let jobs = Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
        let key = ("db".to_string(), "export", "job2".to_string());
        running_job(&jobs, &key, fin.clone());
        {
            let mut guard = TransferFinishGuard::new(jobs.clone(), key.clone(), vec![fin.clone()]);
            guard.finish(TransferStatus::Done(json!({"bytes": 5})));
        }
        let map = jobs.lock().unwrap();
        assert!(matches!(map[&key].status, TransferStatus::Done(_)));
        assert!(
            fin.exists(),
            "finished export artifact must be kept for download"
        );
    }

    /// Issue #1001: a time-travel guard dropped unfinished must record a
    /// terminal failure instead of leaving the status `Running` forever;
    /// a finished guard leaves the recorded outcome alone.
    #[test]
    fn tt_guard_drop_fails_unfinished_restore() {
        let dir = tempfile::TempDir::new().unwrap();
        let registry = Arc::new(EngineRegistry::new(dir.path().join("dbs")));
        let tt_status = Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
        let key = ("db".to_string(), "restore1".to_string());
        tt_status
            .lock()
            .unwrap()
            .insert(key.clone(), TtStatus::Running);
        {
            let _guard = TtRestoreGuard {
                registry: registry.clone(),
                db: "db".into(),
                tt_status: tt_status.clone(),
                rid: "restore1".into(),
                finished: false,
            };
        }
        let map = tt_status.lock().unwrap();
        assert!(matches!(&map[&key], TtStatus::Failed(msg) if msg.contains("panicked")));

        // Finished: a recorded Done survives the drop.
        drop(map);
        tt_status
            .lock()
            .unwrap()
            .insert(key.clone(), TtStatus::Done(json!({"ok": true})));
        {
            let mut guard = TtRestoreGuard {
                registry,
                db: "db".into(),
                tt_status: tt_status.clone(),
                rid: "restore1".into(),
                finished: false,
            };
            guard.finish();
        }
        let map = tt_status.lock().unwrap();
        assert!(matches!(map[&key], TtStatus::Done(_)));
    }
}
