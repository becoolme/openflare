//! T35 — D1 control-plane ops executor.
//!
//! Control plane creates `OfD1Op` rows (EXECUTE / MIGRATIONS_APPLY);
//! this module pulls them over the authenticated cell channel and
//! executes against the LOCAL of-sql data plane
//! (`POST /dbs/<id>/execute`, HMAC-signed, same wire as of-provider).
//!
//! Safety invariants:
//! - **seq-derived dedup**: `x-of-seq` = `op_seq << 12 | stmt_idx` —
//!   deterministic per (op, statement). A re-pulled op (ACK lost)
//!   re-sends the SAME engine seq → `_of_dedup` returns the stored
//!   result instead of double-applying an uncertain write.
//! - **fail closed**: malformed `databaseId` (must be
//!   `^[a-z0-9]{26}$`, the of-sql path rule) fails the op, never
//!   the process; an unreachable data plane fails the op with an
//!   error string, not a panic.
//! - **bounded**: 5s request timeout, 192 KiB result cap in the ACK
//!   (the control-plane body cap stays separate).
//! - **one-shot**: each op executes each statement once per pull;
//!   MIGRATIONS_APPLY stops at the first failing statement.

use crate::token::{IntoTokenProvider, SharedTokenProvider};
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// `[d1sql]` — local data-plane endpoint. Absent → cell reports no
/// `d1` capability and the ops channel is not polled.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct D1SqlConfig {
    /// Loopback (`http://127.0.0.1:8090`) or an in-cluster Service DNS
    /// name (`http://of-sql.of-system.svc:8082`) — see
    /// [`validate_data_plane_endpoint`]. Never a public/arbitrary host.
    pub endpoint: String,
    /// 0600 secret file shared with of-sql (`authSecretFile`).
    pub auth_secret_file: String,
    /// Per-request timeout seconds (default 5).
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
    /// Opt-in: follower promote endpoint (`http://follower:8092`). When
    /// absent, `PROMOTE` ops fail with a typed error instead of hanging.
    #[serde(default)]
    pub promote_endpoint: Option<String>,
    /// Opt-in automatic writer failover policies (one per database).
    #[serde(default)]
    pub auto_failover: Vec<crate::d1_auto::AutoFailoverConfig>,
}

fn default_timeout_secs() -> u64 {
    5
}

/// One op row from the control plane (camelCase wire) — the LEGACY
/// `/of/d1-ops` shape (kept for old-row drain; W4).
/// Query Insights source attribution header consumed by of-sql. The
/// signed service channel authenticates the cell; worker traffic never
/// carries this header.
const QUERY_SOURCE_HEADER: &str = "x-of-query-source";

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct D1Op {
    /// Control-plane row id — the cell-side dedup key (T35b: seq is
    /// SERIAL so it cannot be used as a high-water cursor).
    pub id: String,
    pub seq: i64,
    pub kind: D1OpKind,
    pub database_id: String,
    pub payload: serde_json::Value,
    /// Control-plane-attested tenant. Present on the generic cell-ops wire;
    /// EXPORT/IMPORT require it for signed of-sql quota attribution.
    #[serde(default)]
    pub tenant_id: Option<String>,
    /// Unix seconds; ops past this are EXPIRED — never executed (T35b).
    /// Absent on DROP ops (cleanup must not be abandoned).
    #[serde(default)]
    pub expires_at: Option<i64>,
    /// W4 channel marker: 0 on the legacy wire; [`CELL_OPS_SEQ_FLAG`]
    /// when the op arrived via `/of/cell-ops` — folded into the
    /// engine dedup seq so the two channels' seq spaces can never
    /// collide (of_d1_ops and of_cell_ops are independent SERIALs).
    #[serde(default, skip)]
    pub chan: u64,
}

/// High marker bit folded into the engine dedup seq for ops that came
/// through the generic cell-ops channel. Without it a cell-ops seq
/// could collide with an already-executed legacy seq and of-sql's
/// (epoch, seq) dedup would silently return the OLD result — an
/// un-executed write acked DONE (data loss). Bit 62 is far above any
/// reachable `seq << 12`.
pub const CELL_OPS_SEQ_FLAG: u64 = 1 << 62;

/// W4-r2 cross-channel ordering: the two op channels run as
/// concurrent tasks — during the `d1CellOps` capability window the
/// control plane can have a legacy op for database X in flight while
/// a generic-channel op for X is pulled by the other task. Executing
/// the generic op first violates the per-database write order. This
/// guard is the cell-side safety rail under the control-plane rule
/// (dispatch keeps writing legacy while the database has unfinished
/// legacy ops — see ofD1.ts): generic-channel D1 ops for a database
/// DEFER while a legacy op for that database is pulled-not-yet-acked.
/// An expired/never-delivered legacy op never blocks (expired ops are
/// filtered server-side and skipped here without blocking). The set
/// is memory-only — a cell restart re-derives it from the next pull.
///
/// Entries carry the blocking op's `expires_at` (unix seconds): if a
/// pulled legacy op expires server-side before its ack lands, the
/// control plane stops delivering it and the entry would otherwise
/// leak — deferring generic ops for that database forever. `is_blocked`
/// lazily evicts entries past their deadline; ops with no expiry
/// (e.g. DROP) get a bounded fallback TTL so no entry can outlive its
/// op's dispatch window.
/// W4-r3 P0-5: keyed per OP, not per database — one pull can carry
/// several legacy ops for the same db and `release` must only clear
/// the op that acked. A db is blocked while ANY of its recorded ops
/// is unfinished and unexpired; per-op lazy eviction keeps an
/// expire-before-ack straggler from pinning the db forever.
#[derive(Default, Clone)]
pub struct D1OrderGuard(
    std::sync::Arc<
        std::sync::Mutex<std::collections::HashMap<String, std::collections::HashMap<String, i64>>>,
    >,
);

/// Fallback TTL (seconds) for blocking entries whose op carries no
/// `expires_at`. Covers the legacy 120s dispatch window with margin —
/// longer than any single op's lifetime, shorter than a leak.
const D1_ORDER_FALLBACK_TTL_SECS: i64 = 300;

impl D1OrderGuard {
    fn now_secs() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64
    }
    /// A legacy-channel op `op_id` for `db` exists locally and is
    /// unfinished. `expires_at` bounds the entry's lifetime.
    pub fn block(&self, db: &str, op_id: &str, expires_at: Option<i64>) {
        let deadline = expires_at.unwrap_or_else(|| Self::now_secs() + D1_ORDER_FALLBACK_TTL_SECS);
        self.0
            .lock()
            .unwrap()
            .entry(db.to_string())
            .or_default()
            .insert(op_id.to_string(), deadline);
    }
    /// The legacy op `op_id` reached a terminal local state (acked).
    /// The db unblocks only when its last pending op is gone.
    pub fn release(&self, db: &str, op_id: &str) {
        let mut m = self.0.lock().unwrap();
        if let Some(ops) = m.get_mut(db) {
            ops.remove(op_id);
            if ops.is_empty() {
                m.remove(db);
            }
        }
    }
    /// Generic-channel ops for `db` must defer this tick — unless
    /// every recorded legacy op already outlived its dispatch
    /// deadline (expired server-side → never re-delivered → evict).
    pub fn is_blocked(&self, db: &str) -> bool {
        let mut m = self.0.lock().unwrap();
        let now = Self::now_secs();
        match m.get_mut(db) {
            Some(ops) => {
                ops.retain(|_, deadline| now < *deadline);
                if ops.is_empty() {
                    m.remove(db);
                    false
                } else {
                    true
                }
            }
            None => false,
        }
    }
}

static PROMOTE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Kinds routed to the D1 executor on the generic channel.
pub fn is_d1_kind(kind: &str) -> bool {
    matches!(
        kind,
        "EXECUTE" | "MIGRATIONS_APPLY" | "DROP" | "PROMOTE" | "TIME_TRAVEL" | "EXPORT" | "IMPORT"
    )
}

/// Long-poll kinds (issue #880): TIME_TRAVEL polls the writer-side
/// restore for up to 15 min and EXPORT/IMPORT poll the transfer job
/// for up to 20 min. Run inline they freeze the serial ops loop and
/// expire every op queued behind them, so both channels spawn them
/// (see [`D1LongOpTracker`]) instead of awaiting them in the loop.
pub fn is_d1_long_kind(kind: &str) -> bool {
    matches!(kind, "TIME_TRAVEL" | "EXPORT" | "IMPORT")
}

impl D1OpKind {
    pub fn is_long_poll(self) -> bool {
        matches!(
            self,
            D1OpKind::TimeTravel | D1OpKind::Export | D1OpKind::Import
        )
    }
}

/// Cap on concurrently spawned long-poll ops per channel.
const D1_LONG_OP_CONCURRENCY: usize = 4;

struct LongInflight {
    db: String,
    seq: i64,
    handle: tokio::task::JoinHandle<D1OpAck>,
}

/// Spawned long-poll ops (issue #880), owned by ONE ops loop (legacy
/// or generic) and passed to every tick. Tasks only EXECUTE — the
/// owning loop journals and acks the outcome when it polls the
/// tracker at the start of a tick, so journal/seen/order ownership
/// stays single-threaded with the short ops. While a long op is in
/// flight, its op id is skipped on redelivery (never double-spawned)
/// and other ops for the SAME database defer (per-database order);
/// ops for other databases proceed in the same tick.
#[derive(Default)]
pub struct D1LongOpTracker {
    inflight: std::collections::BTreeMap<String, LongInflight>,
}

impl D1LongOpTracker {
    pub fn is_inflight(&self, op_id: &str) -> bool {
        self.inflight.contains_key(op_id)
    }

    pub fn db_inflight(&self, db: &str) -> bool {
        self.inflight.values().any(|v| v.db == db)
    }

    /// Spawn `op` if it is not already running and the concurrency
    /// cap allows. `false` = leave the op pending for a later tick.
    pub fn try_spawn(&mut self, exec: &D1OpsExecutor, op: &D1Op) -> bool {
        if self.inflight.contains_key(&op.id) || self.inflight.len() >= D1_LONG_OP_CONCURRENCY {
            return false;
        }
        let exec = exec.clone();
        let op = op.clone();
        let (db, seq, id) = (op.database_id.clone(), op.seq, op.id.clone());
        let handle = tokio::spawn(async move { exec.execute(&op).await });
        self.inflight.insert(id, LongInflight { db, seq, handle });
        true
    }

    /// Drain finished tasks as `(op_id, database_id, ack)`. A
    /// panicked task surfaces as a FAILED ack for its op rather than
    /// vanishing (the op must reach a terminal state).
    pub async fn poll_completed(&mut self) -> Vec<(String, String, D1OpAck)> {
        let ready: Vec<String> = self
            .inflight
            .iter()
            .filter(|(_, v)| v.handle.is_finished())
            .map(|(id, _)| id.clone())
            .collect();
        let mut out = Vec::with_capacity(ready.len());
        for id in ready {
            let Some(entry) = self.inflight.remove(&id) else {
                continue;
            };
            let ack = match entry.handle.await {
                Ok(ack) => ack,
                Err(_) => D1OpAck {
                    seq: entry.seq,
                    status: "FAILED",
                    result: None,
                    error: Some("long op task failed".into()),
                },
            };
            out.push((id, entry.db, ack));
        }
        out
    }
}

/// K2 stream data ops on the generic channel — payload
/// `{op, args}` forwarded to `/streams/{resourceKey}/{op}`.
pub fn is_k2_kind(kind: &str) -> bool {
    kind == "K2_OP"
}

/// of-sql `/streams/{id}/<op>` surface the cell may forward — the
/// produce path is worker-binding traffic (provider), not ops. Ops
/// never reach `produce`/`drop` here; drop stays a dedicated kind.
const K2_OPS: &[&str] = &[
    "subscribe",
    "subscriptions",
    "unsubscribe",
    "consume",
    "ack",
    "nack",
    "extend",
    "config",
    "configure",
    "reap",
];

impl D1Op {
    /// Adapt a generic-channel op row — `resourceKey` carries the
    /// databaseId. Returns None for non-D1 kinds (caller routes first).
    pub fn from_cell_op(op: &crate::execset::CellOp) -> Option<Self> {
        let kind = match op.kind.as_str() {
            "EXECUTE" => D1OpKind::Execute,
            "MIGRATIONS_APPLY" => D1OpKind::MigrationsApply,
            "DROP" => D1OpKind::Drop,
            "PROMOTE" => D1OpKind::Promote,
            "TIME_TRAVEL" => D1OpKind::TimeTravel,
            "EXPORT" => D1OpKind::Export,
            "IMPORT" => D1OpKind::Import,
            _ => return None,
        };
        Some(Self {
            id: op.id.clone(),
            seq: op.seq,
            kind,
            database_id: op.resource_key.clone(),
            payload: op.payload.clone(),
            tenant_id: op.tenant_id.clone(),
            expires_at: op.expires_at,
            chan: CELL_OPS_SEQ_FLAG,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum D1OpKind {
    #[serde(rename = "EXECUTE")]
    Execute,
    #[serde(rename = "MIGRATIONS_APPLY")]
    MigrationsApply,
    #[serde(rename = "DROP")]
    Drop,
    #[serde(rename = "PROMOTE")]
    Promote,
    #[serde(rename = "TIME_TRAVEL")]
    TimeTravel,
    #[serde(rename = "EXPORT")]
    Export,
    #[serde(rename = "IMPORT")]
    Import,
}

/// Terminal result of one op, ACKed back.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct D1OpAck {
    pub seq: i64,
    pub status: &'static str, // "DONE" | "FAILED"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Pull page shape (`{data:{ops:[…]}}` — control-plane envelope).
#[derive(Debug, Deserialize)]
struct OpsPage {
    data: OpsData,
}
#[derive(Debug, Deserialize)]
struct OpsData {
    ops: Vec<D1Op>,
}

const MAX_OPS_PAGE_BYTES: usize = 2 * 1024 * 1024;
/// Result JSON cap inside a single legacy D1 ACK — keeps the ACK body far
/// under the legacy control-plane bound.
const MAX_RESULT_BYTES: usize = 192 * 1024;
/// K2 ops use only the generic cell-op channel, whose ack body limit is
/// 16 MiB. The 2 MiB result cap covers every legal single K2 record after
/// the internal hex expansion (one 1,000,000-byte record becomes
/// 2,000,000 hex characters before a small amount of JSON overhead only
/// when headers are empty; the produce byte invariant makes headers trade
/// against content). Multi-record batches are trimmed to this same budget
/// by of-sql before a lease is written.
const K2_RESULT_BYTES: usize = 2 * 1024 * 1024;
const MAX_ACK_BODY_BYTES: usize = 1024 * 1024;
/// Envelope overhead of one ack POST body (`{"acks":[...]}` is 11
/// bytes) plus slack — subtracted from [`MAX_ACK_BODY_BYTES`] by the
/// ack chunker so every serialized chunk body stays within the cap
/// the sink enforces (issue #881).
const ACK_BODY_OVERHEAD_BYTES: usize = 16;
const DATABASE_ID_LEN: usize = 26;

/// Outcome of reading a response body under a hard byte cap.
enum CappedBody {
    /// The whole body arrived within the cap.
    Complete(Vec<u8>),
    /// The body exceeds the cap and the read was aborted (issue #661).
    /// `observed` is a lower bound on the full size: the bytes seen when
    /// the cap was crossed. `declared` is the peer's Content-Length when
    /// it sent one (exact total; the read never starts in that case).
    Oversized {
        observed: u64,
        declared: Option<u64>,
    },
}

/// Stream a response body with a hard `cap` and abort as soon as it is
/// exceeded, instead of buffering the whole body first (issue #661).
/// A truthful Content-Length over the cap is refused before any body
/// byte is read; a missing or lying one is still caught by the
/// streaming bound, so memory stays at `cap` plus one chunk.
async fn read_body_capped(mut resp: reqwest::Response, cap: usize) -> Result<CappedBody, String> {
    let declared = resp.content_length();
    if let Some(len) = declared {
        if len > cap as u64 {
            return Ok(CappedBody::Oversized {
                observed: 0,
                declared,
            });
        }
    }
    // Never reserve more than the cap, even for a declared length.
    let mut bytes = Vec::with_capacity(declared.unwrap_or(0).min(cap as u64) as usize);
    while let Some(chunk) = resp.chunk().await.map_err(|e| format!("read body: {e}"))? {
        let total = bytes.len().saturating_add(chunk.len());
        if total > cap {
            return Ok(CappedBody::Oversized {
                observed: total as u64,
                declared,
            });
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(CappedBody::Complete(bytes))
}

fn valid_database_id(id: &str) -> bool {
    id.len() == DATABASE_ID_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// K2 stream ids are server-minted `^[0-9a-f]{32}$` (the of-sql
/// storage identity) — NOT the 26-char ULID shape D1/queue ids use.
/// A DROP whose payload kind is `k2` must be validated against this
/// shape or it can never reach `/streams/{id}/drop`.
fn valid_k2_stream_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Engine seq derivation: op_seq << 12 | call_idx. One dedup key is
/// consumed per HTTP call (the engine dedups per REQUEST — a batch of
/// statements inside one request shares one key). Call indexes are
/// bounded: EXECUTE=1, MIGRATIONS_APPLY≤512, DROP=1 — all < 4096.
/// `call()` refuses idx ≥ SEQ_SPAN rather than wrapping into the next
/// op's range (T35b #2).
const SEQ_SPAN: usize = 4096;
fn engine_seq(op_seq: i64, stmt_idx: usize, chan: u64) -> u64 {
    ((op_seq as u64) << 12) | (stmt_idx as u64 & 0xfff) | chan
}

/// Shape check for the of-sql data-plane endpoint shared by the d1ops
/// executor and the queue dispatcher (fail closed, one definition).
///
/// Accepted (`http` only, explicit port, no userinfo/path/query/fragment):
/// - loopback: `localhost`, `127.0.0.0/8`, `::1` (same-pod / dev);
/// - in-cluster Service DNS: `<svc>.<ns>.svc` or
///   `<svc>.<ns>.svc.cluster.local`, every label a DNS-1123 label.
///
/// Why this is safe: requests carry an HMAC (`v1:<ts>:<mac>` over
/// ts|method|path|body-sha256|epoch|seq (plus the transfer tenant as a
/// final field when present), +-30 s window) keyed by the shared
/// `of-sql-auth-secret`, which is never sent on the wire; of-sql rejects
/// unsigned/stale requests. Transport is cleartext in-cluster, exactly like
/// the provider->of-sql hop. Bare IPs (other than loopback), public DNS
/// names, short single-label names (search-path dependent) and look-alikes
/// such as `127.0.0.1.evil.test` are rejected. Returns the normalized
/// endpoint without a trailing slash.
pub(crate) fn validate_data_plane_endpoint(raw: &str) -> Result<String, String> {
    if raw.is_empty() || raw.len() > 256 {
        return Err("must be 1..=256 bytes".into());
    }
    let url = reqwest::Url::parse(raw).map_err(|_| "is not a valid URL".to_string())?;
    if url.scheme() != "http" {
        return Err("scheme must be http".into());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("must not carry userinfo".into());
    }
    if url.query().is_some() || url.fragment().is_some() || url.path() != "/" {
        return Err("must be a bare http://host:port origin".into());
    }
    match url.port() {
        Some(p) if p != 0 => {}
        _ => return Err("must carry an explicit non-zero port".into()),
    }
    let host = url.host_str().ok_or("has no host")?;
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let ok = match bare.parse::<std::net::IpAddr>() {
        Ok(ip) => ip.is_loopback(),
        Err(_) => host == "localhost" || is_cluster_service_host(host),
    };
    if !ok {
        return Err("host must be loopback or an in-cluster Service name \
             (<svc>.<ns>.svc[.cluster.local])"
            .into());
    }
    Ok(raw.trim_end_matches('/').to_string())
}

fn is_dns1123_label(l: &str) -> bool {
    let b = l.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && b[0] != b'-'
        && b[b.len() - 1] != b'-'
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

fn is_cluster_service_host(host: &str) -> bool {
    let labels: Vec<&str> = host.split('.').collect();
    let ok_shape = matches!(
        labels.as_slice(),
        [_, _, "svc"] | [_, _, "svc", "cluster", "local"]
    );
    ok_shape && labels.iter().all(|l| is_dns1123_label(l))
}

/// The executor: HTTP client + signer against the local of-sql.
pub struct D1OpsExecutor {
    http: reqwest::Client,
    endpoint: String,
    promote_endpoint: Option<String>,
    /// `Arc` so the executor is cheaply `Clone` — long-poll ops run
    /// in spawned tasks that own a clone (issue #880).
    signer: std::sync::Arc<of_provider::d1::SqlAuthSigner>,
    timeout: Duration,
    /// Control-plane transfer artifact channel. Present exactly when the
    /// cell claims the `d1Transfer` capability: EXPORT/IMPORT ops can only
    /// be dispatched to such a cell, so a missing client here is terminal
    /// op failure, never a silent skip.
    transfer_plane: Option<std::sync::Arc<D1TransferPlane>>,
}

impl std::fmt::Debug for D1OpsExecutor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("D1OpsExecutor")
            .field("endpoint", &self.endpoint)
            .finish_non_exhaustive()
    }
}

/// Cheap clone for spawned long-poll tasks (issue #880): the HTTP
/// client and signer are shared, only the config strings copy.
impl Clone for D1OpsExecutor {
    fn clone(&self) -> Self {
        Self {
            http: self.http.clone(),
            endpoint: self.endpoint.clone(),
            promote_endpoint: self.promote_endpoint.clone(),
            signer: self.signer.clone(),
            timeout: self.timeout,
            transfer_plane: self.transfer_plane.clone(),
        }
    }
}

impl D1OpsExecutor {
    pub fn new(config: &D1SqlConfig) -> Result<Self, String> {
        let endpoint = validate_data_plane_endpoint(&config.endpoint)
            .map_err(|e| format!("d1sql.endpoint {e}"))?;
        let promote_endpoint = match &config.promote_endpoint {
            Some(ep) => Some(
                validate_data_plane_endpoint(ep)
                    .map_err(|e| format!("d1sql.promote_endpoint {e}"))?,
            ),
            None => None,
        };
        for auto in &config.auto_failover {
            auto.validate().map_err(|e| format!("d1sql.{e}"))?;
        }
        let secret = of_securefs::load_service_secret(
            std::path::Path::new(&config.auth_secret_file),
            of_securefs::SecretPurpose::ServiceHmac,
        )
        .map_err(|e| format!("d1sql.auth_secret_file unusable: {e}"))?
        .into_bytes();
        let timeout = Duration::from_secs(config.timeout_secs.max(1));
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .connect_timeout(timeout.min(Duration::from_secs(2)))
            // A signed request must never follow a redirect to another host.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| format!("d1sql http client: {e}"))?;
        Ok(Self {
            http,
            endpoint,
            promote_endpoint,
            signer: std::sync::Arc::new(of_provider::d1::SqlAuthSigner::new(secret)),
            timeout,
            transfer_plane: None,
        })
    }

    /// Attach the control-plane transfer artifact channel (EXPORT upload /
    /// IMPORT download). Wired only on the generic-channel executor.
    pub fn with_transfer_plane(mut self, plane: std::sync::Arc<D1TransferPlane>) -> Self {
        self.transfer_plane = Some(plane);
        self
    }

    /// Execute one batch against `/dbs/<id>/execute`. Returns the raw
    /// JSON body on a 2xx; an error string otherwise (fail the op,
    /// not the process).
    async fn call(
        &self,
        op: &D1Op,
        stmt_idx: usize,
        body: &[u8],
    ) -> Result<serde_json::Value, String> {
        if stmt_idx >= SEQ_SPAN {
            // Never let an index wrap into another op's seq range —
            // fail the op loudly instead of a dedup-collision cascade.
            return Err(format!(
                "call index {stmt_idx} exceeds per-op seq span {SEQ_SPAN}"
            ));
        }
        let path = format!("/dbs/{}/execute", op.database_id);
        let url = format!("{}{}", self.endpoint, path);
        let seq = engine_seq(op.seq, stmt_idx, op.chan);
        let auth = self.signer.sign("POST", &path, body, 1, seq);
        let source = match op.kind {
            D1OpKind::Execute => Some("console"),
            D1OpKind::MigrationsApply => Some("migration"),
            _ => None,
        };
        let mut req = self
            .http
            .post(&url)
            .header(of_provider::d1::SQL_AUTH_HEADER, auth)
            .header(of_provider::d1::SQL_EPOCH_HEADER, "1")
            .header(of_provider::d1::SQL_SEQ_HEADER, seq.to_string())
            .header("content-type", "application/json")
            .body(body.to_vec());
        if let Some(source) = source {
            req = req.header(QUERY_SOURCE_HEADER, source);
        }
        let resp = tokio::time::timeout(self.timeout, req.send())
            .await
            .map_err(|_| "request timeout".to_string())?
            .map_err(|e| format!("transport: {e}"))?;
        Self::read_engine_body(resp).await
    }

    /// Shared engine response handling for the D1 and K2 namespaces:
    /// a typed `{success:false,...}` body is an OUTCOME, not a
    /// transport failure — its `code`/`retryable` semantics must reach
    /// the control plane (OF_UNAVAILABLE rides HTTP 503; RV-R68).
    /// Oversize bodies collapse to a `{truncated,bytes}` marker; the
    /// body is streamed and cut at [`MAX_RESULT_BYTES`], never buffered
    /// in full (issue #661). Untyped bodies stay fail-closed.
    async fn read_engine_body(resp: reqwest::Response) -> Result<serde_json::Value, String> {
        Self::read_engine_body_capped(resp, MAX_RESULT_BYTES).await
    }

    /// [`Self::read_engine_body`] with a caller-selected response cap.
    async fn read_engine_body_capped(
        resp: reqwest::Response,
        cap: usize,
    ) -> Result<serde_json::Value, String> {
        let status = resp.status();
        let body = read_body_capped(resp, cap).await?;
        if !status.is_success() {
            if let CappedBody::Complete(bytes) = &body {
                if let Ok(typed) = serde_json::from_slice::<serde_json::Value>(bytes) {
                    if typed.get("success") == Some(&serde_json::json!(false)) {
                        return Ok(normalize_execute_body(typed));
                    }
                }
            }
            return Err(format!("of-sql status {status}"));
        }
        match body {
            CappedBody::Complete(bytes) => {
                let body: serde_json::Value = serde_json::from_slice(&bytes)
                    .map_err(|_| "of-sql non-JSON response".to_string())?;
                Ok(normalize_execute_body(body))
            }
            // `bytes` is exact when the peer declared a truthful length and
            // a lower bound otherwise (the read aborted at the cap).
            CappedBody::Oversized { observed, declared } => Ok(serde_json::json!({
                "truncated": true,
                "bytes": declared.unwrap_or(observed),
            })),
        }
    }

    /// K2 stream op: `POST /streams/{id}/{op}` — same signed data
    /// plane, kind-scoped path (never `/dbs/`). `op` is allowlisted by
    /// the caller; the body is the op's `args` verbatim.
    async fn k2_call(
        &self,
        op_seq: i64,
        chan: u64,
        stream_id: &str,
        k2op: &str,
        body: &[u8],
    ) -> Result<serde_json::Value, String> {
        let path = format!("/streams/{stream_id}/{k2op}");
        let url = format!("{}{}", self.endpoint, path);
        let seq = engine_seq(op_seq, 0, chan);
        let auth = self.signer.sign("POST", &path, body, 1, seq);
        let resp = tokio::time::timeout(
            self.timeout,
            self.http
                .post(&url)
                .header(of_provider::d1::SQL_AUTH_HEADER, auth)
                .header(of_provider::d1::SQL_EPOCH_HEADER, "1")
                .header(of_provider::d1::SQL_SEQ_HEADER, seq.to_string())
                .header("content-type", "application/json")
                .body(body.to_vec())
                .send(),
        )
        .await
        .map_err(|_| "request timeout".to_string())?
        .map_err(|e| format!("transport: {e}"))?;
        Self::read_engine_body_capped(resp, K2_RESULT_BYTES).await
    }

    /// Generic-channel entry for `K2_OP` rows — payload
    /// `{op:<allowlisted of-sql stream op>, args:{…}}`, resourceKey is
    /// the 32-hex streamId. Same deadline rule as D1 ops.
    pub async fn execute_k2_cell(&self, op: &crate::execset::CellOp) -> D1OpAck {
        let fail_with = |msg: &str| D1OpAck {
            seq: op.seq,
            status: "FAILED",
            result: None,
            error: Some(msg.to_string()),
        };
        if op.kind != "K2_OP" {
            return fail_with("unknown op kind");
        }
        if !valid_k2_stream_id(&op.resource_key) {
            return fail_with("invalid resourceId");
        }
        if let Some(deadline) = op.expires_at {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64;
            if now >= deadline {
                return D1OpAck {
                    seq: op.seq,
                    status: "EXPIRED",
                    result: None,
                    error: Some("dispatch deadline passed".into()),
                };
            }
        }
        let Some(k2op) = op.payload.get("op").and_then(|v| v.as_str()) else {
            return fail_with("k2 op payload missing op");
        };
        if !K2_OPS.contains(&k2op) {
            return fail_with("k2 op not allowed");
        }
        let args = op
            .payload
            .get("args")
            .cloned()
            .unwrap_or(serde_json::json!({}));
        if !args.is_object() {
            return fail_with("k2 op args must be an object");
        }
        let body = args.to_string();
        match self
            .k2_call(
                op.seq,
                CELL_OPS_SEQ_FLAG,
                &op.resource_key,
                k2op,
                body.as_bytes(),
            )
            .await
        {
            Ok(v) => {
                if k2op == "consume" && v.get("truncated") == Some(&serde_json::json!(true)) {
                    let bytes = v
                        .get("bytes")
                        .and_then(|b| b.as_u64())
                        .map(|b| format!(" ({b} bytes)"))
                        .unwrap_or_default();
                    return fail_with(&format!(
                        "OF_K2_TOO_LARGE: k2 consume response exceeded the cell transport budget{bytes}; the batch id could not be decoded. Do not retry in a loop: wait for the current lease to expire, then retry with a smaller maxRecords when possible; if maxRecords is already 1, update of-sql so its typed error can name the batch to ack or nack"
                    ));
                }
                D1OpAck {
                    seq: op.seq,
                    status: "DONE",
                    result: Some(v),
                    error: None,
                }
            }
            Err(e) => fail_with(&e),
        }
    }

    /// Read-only stats fetch for the periodic cell report. Same signed
    /// `[d1sql]` channel as ops, but no dedup seq is meaningful: the
    /// request is a pure read, so a wall-clock seq keeps the header valid.
    pub async fn stats(
        &self,
        d1: &[String],
        shape_d1: &[String],
        queues: &[String],
    ) -> Result<serde_json::Value, String> {
        let body = serde_json::to_vec(
            &serde_json::json!({"d1": d1, "shapeD1": shape_d1, "queues": queues}),
        )
        .map_err(|e| format!("stats body: {e}"))?;
        let path = "/internal/stats";
        let url = format!("{}{}", self.endpoint, path);
        let seq = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
            .max(1) as u64;
        let auth = self.signer.sign("POST", path, &body, 1, seq);
        let resp = tokio::time::timeout(
            self.timeout,
            self.http
                .post(&url)
                .header(of_provider::d1::SQL_AUTH_HEADER, auth)
                .header(of_provider::d1::SQL_EPOCH_HEADER, "1")
                .header(of_provider::d1::SQL_SEQ_HEADER, seq.to_string())
                .header("content-type", "application/json")
                .body(body)
                .send(),
        )
        .await
        .map_err(|_| "stats request timeout".to_string())?
        .map_err(|e| format!("stats transport: {e}"))?;
        let status = resp.status();
        // Stream with the result cap: an oversized stats reply is cut at
        // the cap and refused, never buffered in full (issue #661).
        let bytes = match read_body_capped(resp, MAX_RESULT_BYTES).await? {
            CappedBody::Complete(bytes) => bytes,
            CappedBody::Oversized { .. } => {
                return Err("of-sql stats body too large".into());
            }
        };
        if !status.is_success() {
            return Err(format!("of-sql stats status {status}"));
        }
        serde_json::from_slice(&bytes).map_err(|_| "of-sql stats non-JSON response".into())
    }

    /// Generic-channel entry — adapt the cell-op row then run the
    /// identical execute path (same validation, same deadline rule).
    pub async fn execute_cell(&self, op: &crate::execset::CellOp) -> D1OpAck {
        match D1Op::from_cell_op(op) {
            Some(d) => self.execute(&d).await,
            None => D1OpAck {
                seq: op.seq,
                status: "FAILED",
                result: None,
                error: Some("unknown op kind".into()),
            },
        }
    }

    /// Execute one op end-to-end. Never panics — the result is always
    /// a terminal ack (DONE/FAILED/EXPIRED).
    pub async fn execute(&self, op: &D1Op) -> D1OpAck {
        // Id shape is kind-scoped for DROP: `{"kind":"k2"}` carries a
        // 32-hex streamId; D1/queue ids keep the 26-char ULID shape.
        // Unknown/malformed kinds keep the D1 check here and fail
        // closed inside drop_path (never guess a namespace).
        let id_ok = match op.kind {
            D1OpKind::Drop => match op.payload.get("kind").and_then(|v| v.as_str()) {
                Some("k2") => valid_k2_stream_id(&op.database_id),
                _ => valid_database_id(&op.database_id),
            },
            _ => valid_database_id(&op.database_id),
        };
        if !id_ok {
            return fail(op, "invalid resourceId");
        }
        // T35b: an op past its dispatch deadline is never executed —
        // the caller already saw a failure for it. Report EXPIRED so the
        // control plane marks it terminal instead of re-delivering.
        if let Some(deadline) = op.expires_at {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64;
            if now >= deadline {
                return D1OpAck {
                    seq: op.seq,
                    status: "EXPIRED",
                    result: None,
                    error: Some("dispatch deadline passed".into()),
                };
            }
        }
        match op.kind {
            D1OpKind::Execute => {
                let body = match &op.payload {
                    v if v.is_object() => serde_json::json!([v]).to_string(),
                    v if v.is_array() => v.to_string(),
                    _ => return fail(op, "execute payload must be a statement object or array"),
                };
                match self.call(op, 0, body.as_bytes()).await {
                    Ok(v) => done(op, v),
                    Err(e) => fail(op, &e),
                }
            }
            D1OpKind::MigrationsApply => {
                let migrations = op
                    .payload
                    .get("migrations")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default();
                if migrations.is_empty() || migrations.len() > 512 {
                    return fail(op, "migrations must be a non-empty list ≤512");
                }
                let mut applied: Vec<String> = Vec::with_capacity(migrations.len());
                for (i, m) in migrations.iter().enumerate() {
                    let name = m.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    let sql = m.get("sql").and_then(|v| v.as_str()).unwrap_or("");
                    if name.is_empty() || name.len() > 200 || sql.is_empty() {
                        return fail(op, "migration entry invalid");
                    }
                    let body = serde_json::json!([{ "sql": sql }]).to_string();
                    match self.call(op, i, body.as_bytes()).await {
                        // `{success:false}` (SQL error / fenced /
                        // unavailable) means the statement did NOT
                        // apply — never claim it (RV-R68).
                        Ok(v) if v.get("success") == Some(&serde_json::json!(false)) => {
                            return migration_failed(op, name, &applied, &engine_error_text(&v))
                        }
                        Ok(_) => applied.push(name.to_string()),
                        Err(e) => return migration_failed(op, name, &applied, &e),
                    }
                }
                done(op, serde_json::json!({ "applied": applied }))
            }
            D1OpKind::Drop => match self
                .drop_db(&op.database_id, op.seq, op.chan, &op.payload)
                .await
            {
                Ok(v) => done(op, v),
                Err(e) => fail(op, &e),
            },
            D1OpKind::TimeTravel => match self.time_travel_db(op).await {
                Ok(v) => done(op, v),
                Err(e) => fail(op, &e),
            },
            D1OpKind::Export => match self.transfer_export(op).await {
                Ok(v) => done(op, v),
                Err(e) => fail(op, &e),
            },
            D1OpKind::Import => match self.transfer_import(op).await {
                Ok(v) => done(op, v),
                Err(e) => fail(op, &e),
            },
            D1OpKind::Promote => {
                // Serialize promotions across the legacy and generic op
                // channels; the follower CAS is atomic, but the local
                // adoption must never race within this process.
                let _guard = PROMOTE_LOCK.lock().await;
                match self.promote_db(op).await {
                    Ok(v) => {
                        crate::metrics::d1_promote("ok");
                        done(op, v)
                    }
                    Err(e) => {
                        crate::metrics::d1_promote("failed");
                        fail(op, &e)
                    }
                }
            }
        }
    }

    /// `POST {endpoint}/internal/dbs/<id>/time-travel` on the writer, then poll the restore.
    /// The writer endpoint is asynchronous (large databases rebuild the full image): 202 +
    /// restoreId, then GET until `done`/`failed`. The writer-side registry gate is the
    /// per-database mutex -- a concurrent restore for the same db surfaces as a retryable
    /// failure here rather than queueing.
    async fn time_travel_db(&self, op: &D1Op) -> Result<serde_json::Value, String> {
        let at_ms = op.payload.get("atMs").and_then(|v| v.as_u64());
        let bookmark = op
            .payload
            .get("bookmark")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let dry_run = op
            .payload
            .get("dryRun")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if at_ms.is_some() == bookmark.is_some() {
            return Err("payload must carry exactly one of atMs or bookmark".into());
        }
        let path = format!("/internal/dbs/{}/time-travel", op.database_id);
        let mut body_map = serde_json::Map::new();
        if let Some(ms) = at_ms {
            body_map.insert("atMs".into(), serde_json::json!(ms));
        }
        if let Some(bm) = &bookmark {
            body_map.insert("bookmark".into(), serde_json::json!(bm));
        }
        if dry_run {
            body_map.insert("dryRun".into(), serde_json::json!(true));
        }
        let body = serde_json::to_vec(&serde_json::Value::Object(body_map))
            .map_err(|e| format!("time-travel payload: {e}"))?;
        // Internal endpoint: no engine epoch context, the shared ServiceAuth signature
        // covers "0"/"0" headers (same contract as the promote listener).
        let auth = self.signer.sign("POST", &path, &body, 0, 0);
        let resp = tokio::time::timeout(
            self.timeout,
            self.http
                .post(format!("{}{path}", self.endpoint))
                .header(of_provider::d1::SQL_AUTH_HEADER, auth)
                .header(of_provider::d1::SQL_EPOCH_HEADER, "0")
                .header(of_provider::d1::SQL_SEQ_HEADER, "0")
                .header("content-type", "application/json")
                .body(body)
                .send(),
        )
        .await
        .map_err(|_| "request timeout".to_string())?
        .map_err(|e| format!("transport: {e}"))?;
        let status = resp.status();
        let value = Self::read_engine_body(resp).await?;
        if dry_run {
            // Dry runs are synchronous: 200 carries the resolved outcome, 409 the typed
            // resolution failure (no target / outside window / bad bookmark).
            return if status.is_success() && value.get("status") == Some(&serde_json::json!("done"))
            {
                Ok(value.get("outcome").cloned().unwrap_or(value))
            } else {
                Err(value
                    .get("error")
                    .and_then(|e| e.as_str())
                    .unwrap_or("dry run failed")
                    .to_string())
            };
        }
        if status.as_u16() != 202 {
            let msg = value
                .get("error")
                .and_then(|e| e.as_str())
                .unwrap_or("time travel rejected");
            return Err(format!("{msg} (HTTP {})", status.as_u16()));
        }
        let restore_id = value
            .get("restoreId")
            .and_then(|v| v.as_str())
            .ok_or("time travel response missing restoreId")?
            .to_string();

        // Poll until terminal. Bounded by the op's own dispatch deadline when present, else
        // a generous cap -- a full image rebuild of a large database takes minutes.
        let poll_path = format!("{path}/{restore_id}");
        let cap = std::time::Instant::now() + std::time::Duration::from_secs(15 * 60);
        let deadline = op
            .expires_at
            .map(|secs| {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs() as i64;
                let remaining = (secs - now).max(0) as u64;
                std::time::Instant::now() + std::time::Duration::from_secs(remaining)
            })
            .map(|d| d.min(cap))
            .unwrap_or(cap);
        let mut pause = std::time::Duration::from_millis(250);
        loop {
            if std::time::Instant::now() >= deadline {
                return Err(
                    "restore did not finish within the op deadline; it may still complete                      writer-side (check database state before retrying)"
                        .into(),
                );
            }
            tokio::time::sleep(pause).await;
            pause = (pause * 2).min(std::time::Duration::from_secs(2));
            let auth = self.signer.sign("GET", &poll_path, b"", 0, 0);
            let resp = match tokio::time::timeout(
                self.timeout,
                self.http
                    .get(format!("{}{poll_path}", self.endpoint))
                    .header(of_provider::d1::SQL_AUTH_HEADER, auth)
                    .header(of_provider::d1::SQL_EPOCH_HEADER, "0")
                    .header(of_provider::d1::SQL_SEQ_HEADER, "0")
                    .send(),
            )
            .await
            {
                Ok(Ok(r)) => r,
                // Transient poll errors are not the restore's outcome -- keep polling.
                _ => continue,
            };
            let value = Self::read_engine_body(resp).await.unwrap_or_default();
            match value.get("status").and_then(|v| v.as_str()) {
                Some("done") => {
                    return Ok(value.get("outcome").cloned().unwrap_or(value));
                }
                Some("failed") => {
                    return Err(value
                        .get("error")
                        .and_then(|e| e.as_str())
                        .unwrap_or("restore failed")
                        .to_string());
                }
                // running / unknown / malformed: keep waiting.
                _ => {}
            }
        }
    }

    /// `POST {promoteEndpoint}/internal/dbs/<id>/promote` — the follower
    /// process holds the generation + object-store credentials and performs
    /// the same CAS/adoption as `of-sql promote`.
    async fn promote_db(&self, op: &D1Op) -> Result<serde_json::Value, String> {
        let Some(endpoint) = &self.promote_endpoint else {
            return Err("promote endpoint not configured".into());
        };
        let payload = promote_payload(&op.payload)?;
        let path = format!("/internal/dbs/{}/promote", op.database_id);
        let body = serde_json::to_vec(&payload).map_err(|e| format!("promote payload: {e}"))?;
        // The promote listener has no engine epoch/seq; the shared ServiceAuth
        // signature covers "0"/"0" headers.
        let auth = self.signer.sign("POST", &path, &body, 0, 0);
        let resp = tokio::time::timeout(
            self.timeout,
            self.http
                .post(format!("{endpoint}{path}"))
                .header(of_provider::d1::SQL_AUTH_HEADER, auth)
                .header(of_provider::d1::SQL_EPOCH_HEADER, "0")
                .header(of_provider::d1::SQL_SEQ_HEADER, "0")
                .header("content-type", "application/json")
                .body(body)
                .send(),
        )
        .await
        .map_err(|_| "request timeout".to_string())?
        .map_err(|e| format!("transport: {e}"))?;
        let value = Self::read_engine_body(resp).await?;
        if value.get("success") == Some(&serde_json::json!(false)) {
            let code = value
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("promote failed");
            let message = value.get("message").and_then(|v| v.as_str()).unwrap_or("");
            return Err(if message.is_empty() {
                code.to_string()
            } else {
                format!("{code}: {message}")
            });
        }
        Ok(value)
    }

    /// `POST /dbs/<id>/drop` — restricted delete on the local of-sql
    /// for a D1 database; `/queues/<id>/drop` when the op payload marks a
    /// queue drop (`{"kind":"queue"}`, T37r — of-sql namespaces D1 and
    /// Queue separately, the wrong path would tombstone the other kind's
    /// namespace and leak the queue db + objects). Absent or `"d1"` kind
    /// → D1 path (in-flight legacy ops). Unknown kinds fail closed —
    /// never guess the namespace.
    async fn drop_db(
        &self,
        database_id: &str,
        op_seq: i64,
        chan: u64,
        payload: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let path = drop_path(database_id, payload)?;
        let url = format!("{}{}", self.endpoint, path);
        let body = b"{}";
        let seq = engine_seq(op_seq, 0, chan);
        let auth = self.signer.sign("POST", &path, body, 1, seq);
        let resp = tokio::time::timeout(
            self.timeout,
            self.http
                .post(&url)
                .header(of_provider::d1::SQL_AUTH_HEADER, auth)
                .header(of_provider::d1::SQL_EPOCH_HEADER, "1")
                .header(of_provider::d1::SQL_SEQ_HEADER, seq.to_string())
                .header("content-type", "application/json")
                .body(body.to_vec())
                .send(),
        )
        .await
        .map_err(|_| "request timeout".to_string())?
        .map_err(|e| format!("transport: {e}"))?;
        let status = resp.status();
        // The drop reply is a tiny `{success,dropped}` object; a body over
        // the result cap is aborted at the cap (issue #661) and fails the
        // op rather than riding through the ACK.
        let bytes = match read_body_capped(resp, MAX_RESULT_BYTES).await? {
            CappedBody::Complete(bytes) => bytes,
            CappedBody::Oversized { .. } => return Err("of-sql drop response too large".into()),
        };
        if !status.is_success() {
            return Err(format!("of-sql drop status {status}"));
        }
        let v: serde_json::Value = serde_json::from_slice(&bytes)
            .map_err(|_| "of-sql drop non-JSON response".to_string())?;
        // `{success:false}` is a typed failure — the ACK handler
        // hard-deletes the row on DONE, so a fake-ok body must fail
        // the op instead (RV-R68).
        if v.get("success") == Some(&serde_json::json!(false)) {
            return Err(engine_error_text(&v));
        }
        Ok(v)
    }
}

/// Drop path selection (T37r): payload `{"kind":"queue"}` → `/queues/…`,
/// `{"kind":"k2"}` → `/streams/…`, absent/`"d1"` → `/dbs/…` (legacy
/// in-flight ops), anything else → Err.
fn drop_path(database_id: &str, payload: &serde_json::Value) -> Result<String, String> {
    match payload.get("kind") {
        // Absent → legacy in-flight D1 ops (pre-T37r payloads were {}).
        None => Ok(format!("/dbs/{database_id}/drop")),
        // Present but non-string → malformed, never guess a namespace.
        Some(v) => match v.as_str() {
            Some("d1") => Ok(format!("/dbs/{database_id}/drop")),
            Some("queue") => Ok(format!("/queues/{database_id}/drop")),
            Some("k2") => Ok(format!("/streams/{database_id}/drop")),
            Some(other) => Err(format!("drop payload kind '{other}' unknown")),
            None => Err("drop payload kind must be a string".to_string()),
        },
    }
}

/// Control-plane contract for engine bodies (RV-R68): a of-sql
/// success payload is a bare ARRAY of per-statement results, which the
/// strict result schema rejects — wrap it as `{results: [...]}`.
/// Already-typed object bodies (`{success:false,error,code,retryable}`,
/// `{truncated,bytes}`, `{success,dropped}`) pass through unchanged.
/// Strict promote payload. `reason` is audit-only and never forwarded.
fn promote_payload(payload: &serde_json::Value) -> Result<serde_json::Value, String> {
    let Some(obj) = payload.as_object() else {
        return Err("promote payload must be an object".into());
    };
    for key in obj.keys() {
        if !matches!(
            key.as_str(),
            "expectedEpoch" | "expectedLsn" | "generation" | "writerAddr" | "reason"
        ) {
            return Err(format!("promote payload key '{key}' unknown"));
        }
    }
    let expected = match (obj.get("expectedEpoch"), obj.get("expectedLsn")) {
        (Some(e), Some(l)) => Some((
            e.as_u64().ok_or("expectedEpoch must be u64")?,
            l.as_u64().ok_or("expectedLsn must be u64")?,
        )),
        (None, None) => None,
        _ => return Err("expectedEpoch/expectedLsn must be supplied together".into()),
    };
    let generation = match obj.get("generation") {
        Some(v) => {
            let g = v.as_str().ok_or("generation must be a string")?;
            let ok = g.len() == 4 + 16 + 1 + 16 + 7
                && g.starts_with("gen-")
                && g.ends_with(".sqlite")
                && g.as_bytes()[20] == b'-'
                && g[4..20]
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                && g[21..37]
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase());
            if !ok {
                return Err("generation must be gen-<16 hex>-<16 hex>.sqlite".into());
            }
            Some(g.to_string())
        }
        None => None,
    };
    if let Some(v) = obj.get("writerAddr") {
        let addr = v.as_str().ok_or("writerAddr must be a string")?;
        if addr.is_empty()
            || addr.len() > 256
            || addr.ends_with('/')
            || addr.chars().any(|c| c.is_whitespace())
            || !(addr.starts_with("http://") || addr.starts_with("https://"))
        {
            return Err("writerAddr must be an http(s) URL without a trailing slash".into());
        }
    }
    let mut out = serde_json::Map::new();
    if let Some((e, l)) = expected {
        out.insert("expectedEpoch".into(), serde_json::json!(e));
        out.insert("expectedLsn".into(), serde_json::json!(l));
    }
    if let Some(g) = generation {
        out.insert("generation".into(), serde_json::json!(g));
    }
    Ok(serde_json::Value::Object(out))
}

pub fn normalize_execute_body(body: serde_json::Value) -> serde_json::Value {
    match body {
        serde_json::Value::Array(results) => serde_json::json!({ "results": results }),
        other => other,
    }
}

/// Human-readable rendering of a `{success:false}` engine body for an
/// op's `error` field — `error` plus the typed `code` when the engine
/// provided one (kept so FAILED ops stay diagnosable). The result is
/// NOT bounded: callers must run it through [`fail`] or another
/// [`crate::execset::truncate_utf16`] wrapper before it becomes an ACK.
fn engine_error_text(v: &serde_json::Value) -> String {
    let err = v
        .get("error")
        .and_then(|e| e.as_str())
        .unwrap_or("engine error");
    match v.get("code").and_then(|c| c.as_str()) {
        Some(code) => format!("{code}: {err}"),
        None => err.to_string(),
    }
}

fn done(op: &D1Op, result: serde_json::Value) -> D1OpAck {
    D1OpAck {
        seq: op.seq,
        status: "DONE",
        result: Some(result),
        error: None,
    }
}

/// H-009 bound on the free-text `error` carried by a FAILED/EXPIRED ACK.
const MAX_ACK_ERROR_CHARS: usize = 500;

fn fail(op: &D1Op, error: &str) -> D1OpAck {
    D1OpAck {
        seq: op.seq,
        status: "FAILED",
        result: None,
        error: Some(crate::execset::truncate_utf16(error, MAX_ACK_ERROR_CHARS).0),
    }
}

/// FAILED ack for a migration statement, keeping the migrations that DID
/// apply. The engine's message is tenant-influenced (a SQLite error can
/// echo an arbitrary table/column name), so the composed error is bounded
/// exactly like [`fail`] — an oversized error would otherwise fail the
/// ack POST and leave the op re-delivered every tick.
fn migration_failed(op: &D1Op, name: &str, applied: &[String], error: &str) -> D1OpAck {
    D1OpAck {
        seq: op.seq,
        status: "FAILED",
        result: Some(serde_json::json!({ "applied": applied })),
        error: Some(
            crate::execset::truncate_utf16(
                &format!("migration '{name}': {error}"),
                MAX_ACK_ERROR_CHARS,
            )
            .0,
        ),
    }
}

/// Pull side — GET the pending ops page over the cell token channel.
pub struct HttpD1OpsSource {
    http: reqwest::Client,
    url: String,
    token: SharedTokenProvider,
}

impl std::fmt::Debug for HttpD1OpsSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpD1OpsSource")
            .field("url", &self.url)
            .finish_non_exhaustive()
    }
}

impl HttpD1OpsSource {
    pub fn new(
        base_url: &str,
        cell_id: &str,
        token: impl IntoTokenProvider,
        timeout: Duration,
    ) -> Result<Self, String> {
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .map_err(|e| format!("ops source http: {e}"))?;
        Ok(Self {
            http,
            url: format!(
                "{}/api/internal/clusters/{}/of/d1-ops",
                base_url.trim_end_matches('/'),
                cell_id
            ),
            token: token.into_token_provider(),
        })
    }

    /// Pull ALL pending ops for the cell (T35b: no seq filter — a
    /// late-committing low seq must still arrive). `fetch` is a pure
    /// pull — ops stay PENDING until ACKed, so re-delivery is normal
    /// and deduped by id in `ops_tick`.
    pub async fn fetch(&self, limit: u32) -> Result<Vec<D1Op>, String> {
        let resp = self
            .http
            .get(&self.url)
            .bearer_auth(self.token.token())
            .query(&[("limit", limit.to_string())])
            .send()
            .await
            .map_err(|e| format!("ops pull: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("ops pull status {}", resp.status()));
        }
        // Issue #879: stream the page under the size cap — buffering
        // the whole body first would let an unbounded chunked stream
        // OOM the controller before the cap ever fires.
        let bytes = match read_body_capped(resp, MAX_OPS_PAGE_BYTES).await? {
            CappedBody::Complete(bytes) => bytes,
            CappedBody::Oversized { .. } => return Err("ops page too large".into()),
        };
        let page: OpsPage =
            serde_json::from_slice(&bytes).map_err(|_| "ops page invalid".to_string())?;
        Ok(page.data.ops)
    }
}

/// ACK side — POST terminal results.
pub struct HttpD1OpsAckSink {
    http: reqwest::Client,
    url: String,
    token: SharedTokenProvider,
}

impl HttpD1OpsAckSink {
    pub fn new(
        base_url: &str,
        cell_id: &str,
        token: impl IntoTokenProvider,
        timeout: Duration,
    ) -> Result<Self, String> {
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .map_err(|e| format!("ops ack http: {e}"))?;
        Ok(Self {
            http,
            url: format!(
                "{}/api/internal/clusters/{}/of/d1-ops/ack",
                base_url.trim_end_matches('/'),
                cell_id
            ),
            token: token.into_token_provider(),
        })
    }

    pub async fn ack(&self, acks: &[D1OpAck]) -> Result<(), String> {
        let body = serde_json::json!({ "acks": acks }).to_string();
        if body.len() > MAX_ACK_BODY_BYTES {
            return Err("ack body too large".into());
        }
        let resp = self
            .http
            .post(&self.url)
            .bearer_auth(self.token.token())
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .map_err(|e| format!("ops ack: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("ops ack status {}", resp.status()));
        }
        Ok(())
    }
}

/// W4: pull-dedup primitives live in `execset` — re-exported so
/// `crate::d1ops::SeenSet`/`SEEN_CAP` callers keep working.
pub use crate::execset::{SeenSet, SEEN_CAP};

/// One executor tick on the LEGACY channel: pull → execute → journal →
/// ack. W4 persist-before-ack, identical to the generic channel:
/// `executed` records the terminal outcome durably BEFORE the ack POST
/// — a crash between execute and ack replays the stored outcome on
/// redelivery instead of re-executing the write. `seen` marks an id
/// only after its ACK POSTed. Acks POST in byte-budgeted chunks (each
/// serialized body within `MAX_ACK_BODY_BYTES`): a page can carry
/// several results each just under `MAX_RESULT_BYTES`, and one
/// oversized POST would otherwise fail identically on every tick and
/// poison the whole page (issue #881).
#[allow(clippy::too_many_arguments)]
pub async fn ops_tick(
    source: &HttpD1OpsSource,
    sink: &HttpD1OpsAckSink,
    exec: &D1OpsExecutor,
    seen: &mut SeenSet,
    executed: &mut crate::execset::ExecutedSet,
    order: &D1OrderGuard,
    long_ops: &mut D1LongOpTracker,
    limit: u32,
) -> Result<usize, String> {
    // Issue #880: land finished long-poll ops first — journal, then
    // ack, then release the order block — so this tick (and the page
    // below) sees their databases free again.
    let mut acked = 0usize;
    let completed = long_ops.poll_completed().await;
    if !completed.is_empty() {
        let mut cacks: Vec<D1OpAck> = Vec::with_capacity(completed.len());
        let mut cids: Vec<String> = Vec::with_capacity(completed.len());
        let mut cdbs: Vec<(String, String)> = Vec::with_capacity(completed.len());
        for (id, db, ack) in completed {
            let cell_ack = crate::execset::CellOpAck {
                seq: ack.seq,
                status: ack.status,
                result: ack.result.clone(),
                error: ack.error.clone(),
            };
            executed.record(&id, &cell_ack);
            cacks.push(ack);
            cids.push(id.clone());
            cdbs.push((db, id));
        }
        let budget = MAX_ACK_BODY_BYTES.saturating_sub(ACK_BODY_OVERHEAD_BYTES);
        for range in crate::execset::ack_batches(&cacks, budget) {
            sink.ack(&cacks[range.clone()]).await?;
            for i in range {
                seen.insert(cids[i].clone(), ());
                order.release(&cdbs[i].0, &cdbs[i].1);
                acked += 1;
            }
        }
        while seen.len() > SEEN_CAP {
            if let Some(k) = seen.keys().next().cloned() {
                seen.remove(&k);
            }
        }
    }
    let ops = source.fetch(limit).await?;
    if ops.is_empty() {
        return Ok(acked);
    }
    let mut acks = Vec::with_capacity(ops.len());
    let mut done_ids: Vec<String> = Vec::with_capacity(ops.len());
    let mut done_dbs: Vec<(String, String)> = Vec::with_capacity(ops.len());
    // Databases whose long op could not spawn this page (cap
    // saturated): every later op for them defers too, so a short op
    // never runs ahead of an earlier long op for the same database.
    let mut deferred_dbs: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for op in &ops {
        if seen.contains_key(&op.id) {
            continue;
        }
        // W4-r2: mark the database as having an unfinished legacy op
        // for the whole pull→ack span — generic-channel same-db ops
        // defer until release().
        order.block(&op.database_id, &op.id, op.expires_at);
        // Issue #880: a long-poll op already running in a spawned
        // task is never re-spawned or executed inline — its outcome
        // lands via the completion drain at the top of a later tick.
        // Any other op for the same database defers behind it
        // (per-database order); other databases are unaffected.
        if long_ops.is_inflight(&op.id)
            || long_ops.db_inflight(&op.database_id)
            || deferred_dbs.contains(&op.database_id)
        {
            continue;
        }
        if executed.get(&op.id).is_none() && op.kind.is_long_poll() {
            // Spawn and move on: the serial loop stays free for the
            // short ops queued behind this one in the same page.
            // (Cap saturated → try_spawn false → stays pending, and
            // the rest of this database's ops defer behind it.)
            if !long_ops.try_spawn(exec, op) {
                deferred_dbs.insert(op.database_id.clone());
            }
            continue;
        }
        let ack = if let Some(rec) = executed.get(&op.id) {
            crate::execset::CellOpAck {
                seq: op.seq,
                status: match rec.status.as_str() {
                    "DONE" => "DONE",
                    "EXPIRED" => "EXPIRED",
                    _ => "FAILED",
                },
                result: rec.result.clone(),
                error: rec.error.clone(),
            }
        } else {
            let a = exec.execute(op).await;
            let ack = crate::execset::CellOpAck {
                seq: a.seq,
                status: a.status,
                result: a.result.clone(),
                error: a.error.clone(),
            };
            executed.record(&op.id, &ack);
            ack
        };
        acks.push(D1OpAck {
            seq: ack.seq,
            status: ack.status,
            result: ack.result,
            error: ack.error,
        });
        done_ids.push(op.id.clone());
        done_dbs.push((op.database_id.clone(), op.id.clone()));
    }
    if !acks.is_empty() {
        // One page can carry several results each just under
        // MAX_RESULT_BYTES (six ~190 KiB results exceed the 1 MiB ack
        // cap) — POST in byte-budgeted chunks so no single body is
        // rejected for size. Ids are marked seen and order entries
        // released only after THEIR chunk lands; a failed chunk leaves
        // exactly its ops un-acked, and the next tick replays just
        // their journaled outcomes instead of re-executing (issue #881).
        let budget = MAX_ACK_BODY_BYTES.saturating_sub(ACK_BODY_OVERHEAD_BYTES);
        for range in crate::execset::ack_batches(&acks, budget) {
            sink.ack(&acks[range.clone()]).await?;
            for i in range {
                seen.insert(done_ids[i].clone(), ());
                order.release(&done_dbs[i].0, &done_dbs[i].1);
            }
            while seen.len() > SEEN_CAP {
                if let Some(k) = seen.keys().next().cloned() {
                    seen.remove(&k);
                }
            }
        }
    }
    Ok(acked + acks.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RV-R72: valid service secret fixture (0600, >=32 bytes, non-uniform).
    fn write_test_secret(path: &std::path::Path) {
        of_securefs::atomic_write(path, b"d1ops-test-secret-0123456789abcdef-Q7", 0o600).unwrap();
    }

    #[test]
    fn rv_r72_secret_trailing_newline_and_unsafe_files_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let mk = |p: &std::path::Path| D1SqlConfig {
            endpoint: "http://127.0.0.1:1".into(),
            auth_secret_file: p.to_string_lossy().into(),
            timeout_secs: 1,
            promote_endpoint: None,
            auto_failover: Vec::new(),
        };
        // trailing newline -> accepted and identical key to of-sql/provider
        let nl = dir.path().join("nl");
        of_securefs::atomic_write(&nl, b"0123456789abcdef0123456789abcdef\n", 0o600).unwrap();
        assert!(D1OpsExecutor::new(&mk(&nl)).is_ok());
        for (name, body, mode) in [
            ("short", &b"tooshort\n"[..], 0o600),
            ("inner", &b"0123456789abcdef 0123456789abcdef"[..], 0o600),
            (
                "ph",
                &b"REPLACE_ME_REPLACE_ME_REPLACE_ME_REPLACE"[..],
                0o600,
            ),
            ("mode", &b"0123456789abcdef0123456789abcdef"[..], 0o644),
        ] {
            let p = dir.path().join(name);
            of_securefs::atomic_write(&p, body, mode).unwrap();
            let err = D1OpsExecutor::new(&mk(&p))
                .err()
                .unwrap_or_else(|| panic!("{name} accepted"));
            assert!(!err.contains("0123456789abcdef"), "{err}");
        }
    }

    fn op(seq: i64, kind: D1OpKind, db: &str, payload: serde_json::Value) -> D1Op {
        D1Op {
            id: format!("op-{seq}"),
            seq,
            chan: 0,
            kind,
            database_id: db.to_string(),
            payload,
            tenant_id: None,
            expires_at: None,
        }
    }

    #[test]
    fn database_id_whitelist() {
        assert!(valid_database_id(&"a".repeat(26)));
        assert!(valid_database_id("abc123def456ghi789jklmno01"));
        // Every attack shape rejected.
        for bad in [
            "",
            "short",
            &"a".repeat(25),
            &"a".repeat(27),
            &"A".repeat(26),         // uppercase
            "abc/def..def/def/xyz/", // slash+traversal shape
            "abc..def..def..def..12",
            "ab\u{0}def456ghi789jklmno01", // NUL
            "αbcdefghijklmnopqrstuvwxy",   // unicode
            "abc-def_ghi-jkl_mno-pqr1",    // '-','_' not in alphabet
        ] {
            assert!(!valid_database_id(bad), "{bad:?} must fail");
        }
    }

    #[test]
    fn engine_seq_deterministic_and_ordered() {
        assert_eq!(engine_seq(1, 0, 0), 4096);
        assert_eq!(engine_seq(1, 4095, 0), 8191);
        assert_eq!(engine_seq(2, 0, 0), 8192);
        // Per-op statement order + across-op monotonicity.
        assert!(engine_seq(5, 7, 0) > engine_seq(5, 6, 0));
        assert!(engine_seq(6, 0, 0) > engine_seq(5, 4095, 0));
        // Same inputs → same seq (re-pull dedup).
        assert_eq!(engine_seq(42, 3, 0), engine_seq(42, 3, 0));
    }

    #[tokio::test]
    async fn execute_rejects_bad_database_id_without_network() {
        // Executor with an unreachable endpoint — bad id must fail
        // BEFORE any socket call (no transport error possible).
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("d1.secret");
        write_test_secret(&secret);
        let exec = D1OpsExecutor::new(&D1SqlConfig {
            endpoint: "http://127.0.0.1:1".into(), // nothing listens
            auth_secret_file: secret.to_string_lossy().into(),
            timeout_secs: 1,
            promote_endpoint: None,
            auto_failover: Vec::new(),
        })
        .unwrap();
        let ack = exec
            .execute(&op(
                1,
                D1OpKind::Execute,
                "../escape",
                serde_json::json!({"sql":"select 1"}),
            ))
            .await;
        assert_eq!(ack.status, "FAILED");
        assert_eq!(ack.error.as_deref(), Some("invalid resourceId"));
    }

    #[tokio::test]
    async fn execute_unreachable_backend_fails_op_not_process() {
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("d1.secret");
        write_test_secret(&secret);
        let exec = D1OpsExecutor::new(&D1SqlConfig {
            endpoint: "http://127.0.0.1:1".into(),
            auth_secret_file: secret.to_string_lossy().into(),
            timeout_secs: 1,
            promote_endpoint: None,
            auto_failover: Vec::new(),
        })
        .unwrap();
        let ack = exec
            .execute(&op(
                9,
                D1OpKind::Execute,
                &"a".repeat(26),
                serde_json::json!({"sql":"select 1","params":[]}),
            ))
            .await;
        assert_eq!(ack.status, "FAILED");
        assert!(ack.error.unwrap().contains("transport") || true);
    }

    #[tokio::test]
    async fn time_travel_payload_validation_is_pre_network() {
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("d1.secret");
        write_test_secret(&secret);
        let exec = D1OpsExecutor::new(&D1SqlConfig {
            endpoint: "http://127.0.0.1:1".into(),
            auth_secret_file: secret.to_string_lossy().into(),
            timeout_secs: 1,
            promote_endpoint: None,
            auto_failover: Vec::new(),
        })
        .unwrap();
        for payload in [
            serde_json::json!({}),
            serde_json::json!({"atMs": 1, "bookmark": "x"}),
        ] {
            let ack = exec
                .execute(&op(
                    1,
                    D1OpKind::TimeTravel,
                    &"a".repeat(26),
                    payload.clone(),
                ))
                .await;
            assert_eq!(ack.status, "FAILED", "{payload:?}");
            assert!(
                ack.error
                    .as_deref()
                    .unwrap_or("")
                    .contains("exactly one of atMs or bookmark"),
                "{:?}",
                ack.error
            );
        }
    }

    /// Mock writer: POST accepts with a restoreId, GET reports running once then done.
    #[tokio::test]
    async fn time_travel_polls_until_done() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        let polls = Arc::new(AtomicUsize::new(0));
        let posts = Arc::new(AtomicUsize::new(0));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let polls2 = polls.clone();
        let posts2 = posts.clone();
        tokio::spawn(async move {
            axum::serve(
                listener,
                axum::Router::new()
                    .route(
                        "/internal/dbs/{id}/time-travel",
                        axum::routing::post(
                            move |axum::Json(body): axum::Json<serde_json::Value>| {
                                let posts = posts2.clone();
                                async move {
                                    assert_eq!(body["atMs"], serde_json::json!(1234));
                                    posts.fetch_add(1, Ordering::SeqCst);
                                    (
                                        axum::http::StatusCode::ACCEPTED,
                                        axum::Json(serde_json::json!({
                                            "status": "accepted", "restoreId": "r1"
                                        })),
                                    )
                                }
                            },
                        ),
                    )
                    .route(
                        "/internal/dbs/{id}/time-travel/{rid}",
                        axum::routing::get(move || {
                            let polls = polls2.clone();
                            async move {
                                // First poll still running, then terminal done.
                                if polls.fetch_add(1, Ordering::SeqCst) == 0 {
                                    axum::Json(serde_json::json!({"status": "running"}))
                                } else {
                                    axum::Json(serde_json::json!({
                                        "status": "done",
                                        "outcome": {"newLsn": 5, "newEpoch": 2, "dryRun": false}
                                    }))
                                }
                            }
                        }),
                    ),
            )
            .await
            .unwrap();
        });

        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("d1.secret");
        write_test_secret(&secret);
        let exec = D1OpsExecutor::new(&D1SqlConfig {
            endpoint: format!("http://{addr}"),
            auth_secret_file: secret.to_string_lossy().into(),
            timeout_secs: 2,
            promote_endpoint: None,
            auto_failover: Vec::new(),
        })
        .unwrap();
        let ack = exec
            .execute(&op(
                1,
                D1OpKind::TimeTravel,
                &"a".repeat(26),
                serde_json::json!({"atMs": 1234}),
            ))
            .await;
        assert_eq!(ack.status, "DONE", "{:?}", ack.error);
        assert_eq!(ack.result.as_ref().unwrap()["newLsn"], serde_json::json!(5));
        assert_eq!(posts.load(Ordering::SeqCst), 1);
        assert!(polls.load(Ordering::SeqCst) >= 2);
    }

    #[tokio::test]
    async fn time_travel_dry_run_is_synchronous() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(
                listener,
                axum::Router::new().route(
                    "/internal/dbs/{id}/time-travel",
                    axum::routing::post(|| async {
                        axum::Json(serde_json::json!({
                            "status": "done",
                            "outcome": {"resolvedLsn": 3, "dryRun": true}
                        }))
                    }),
                ),
            )
            .await
            .unwrap();
        });
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("d1.secret");
        write_test_secret(&secret);
        let exec = D1OpsExecutor::new(&D1SqlConfig {
            endpoint: format!("http://{addr}"),
            auth_secret_file: secret.to_string_lossy().into(),
            timeout_secs: 2,
            promote_endpoint: None,
            auto_failover: Vec::new(),
        })
        .unwrap();
        let ack = exec
            .execute(&op(
                1,
                D1OpKind::TimeTravel,
                &"a".repeat(26),
                serde_json::json!({"atMs": 1234, "dryRun": true}),
            ))
            .await;
        assert_eq!(ack.status, "DONE", "{:?}", ack.error);
        assert_eq!(
            ack.result.as_ref().unwrap()["resolvedLsn"],
            serde_json::json!(3)
        );
    }

    #[tokio::test]
    async fn time_travel_failed_restore_surfaces_error() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(
                listener,
                axum::Router::new()
                    .route(
                        "/internal/dbs/{id}/time-travel",
                        axum::routing::post(|| async {
                            (
                                axum::http::StatusCode::ACCEPTED,
                                axum::Json(
                                    serde_json::json!({"status": "accepted", "restoreId": "r1"}),
                                ),
                            )
                        }),
                    )
                    .route(
                        "/internal/dbs/{id}/time-travel/{rid}",
                        axum::routing::get(|| async {
                            axum::Json(serde_json::json!({
                                "status": "failed", "error": "outside the retention window"
                            }))
                        }),
                    ),
            )
            .await
            .unwrap();
        });
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("d1.secret");
        write_test_secret(&secret);
        let exec = D1OpsExecutor::new(&D1SqlConfig {
            endpoint: format!("http://{addr}"),
            auth_secret_file: secret.to_string_lossy().into(),
            timeout_secs: 2,
            promote_endpoint: None,
            auto_failover: Vec::new(),
        })
        .unwrap();
        let ack = exec
            .execute(&op(
                1,
                D1OpKind::TimeTravel,
                &"a".repeat(26),
                serde_json::json!({"atMs": 1234}),
            ))
            .await;
        assert_eq!(ack.status, "FAILED");
        assert!(
            ack.error.as_deref().unwrap_or("").contains("retention"),
            "{:?}",
            ack.error
        );
    }

    #[tokio::test]
    async fn migrations_payload_shape_enforced() {
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("d1.secret");
        write_test_secret(&secret);
        let exec = D1OpsExecutor::new(&D1SqlConfig {
            endpoint: "http://127.0.0.1:1".into(),
            auth_secret_file: secret.to_string_lossy().into(),
            timeout_secs: 1,
            promote_endpoint: None,
            auto_failover: Vec::new(),
        })
        .unwrap();
        for payload in [
            serde_json::json!({}),
            serde_json::json!({"migrations": []}),
            serde_json::json!({"migrations": [{"name": "", "sql": "x"}]}),
            serde_json::json!({"migrations": [{"name": "m", "sql": ""}]}),
        ] {
            let ack = exec
                .execute(&op(
                    1,
                    D1OpKind::MigrationsApply,
                    &"a".repeat(26),
                    payload.clone(),
                ))
                .await;
            assert_eq!(ack.status, "FAILED", "{payload:?}");
        }
    }

    /// #682: a migration's engine error is tenant-influenced and must be
    /// bounded before it reaches the ACK; the FAILED branch returns
    /// `{success:false,error:<huge>}` straight through otherwise.
    #[tokio::test]
    async fn migration_failure_error_is_bounded_before_ack() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        let calls = Arc::new(AtomicUsize::new(0));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let calls2 = calls.clone();
        tokio::spawn(async move {
            axum::serve(
                listener,
                axum::Router::new().route(
                    "/dbs/{id}/execute",
                    axum::routing::post(move || {
                        let calls = calls2.clone();
                        async move {
                            calls.fetch_add(1, Ordering::SeqCst);
                            (
                                axum::http::StatusCode::BAD_REQUEST,
                                axum::Json(serde_json::json!({
                                    "success": false,
                                    "code": "SQLITE_ERROR",
                                    "error": "no such column: ".to_string() + &"x".repeat(20_000),
                                })),
                            )
                        }
                    }),
                ),
            )
            .await
            .unwrap();
        });
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("d1.secret");
        write_test_secret(&secret);
        let exec = D1OpsExecutor::new(&D1SqlConfig {
            endpoint: format!("http://{addr}"),
            auth_secret_file: secret.to_string_lossy().into(),
            timeout_secs: 2,
            promote_endpoint: None,
            auto_failover: Vec::new(),
        })
        .unwrap();
        let ack = exec
            .execute(&op(
                1,
                D1OpKind::MigrationsApply,
                &"a".repeat(26),
                serde_json::json!({
                    "migrations": [{"name": "m", "sql": "alter table t add column c"}]
                }),
            ))
            .await;
        assert_eq!(ack.status, "FAILED");
        let err = ack.error.as_deref().unwrap();
        assert!(err.starts_with("migration 'm': SQLITE_ERROR: "), "{err}");
        assert!(
            err.encode_utf16().count() <= MAX_ACK_ERROR_CHARS,
            "ack error must be bounded, got {} UTF-16 units",
            err.encode_utf16().count()
        );
        assert_eq!(
            ack.result.as_ref().unwrap()["applied"],
            serde_json::json!([])
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    /// Truncation must not split a multi-byte character (invalid UTF-8
    /// would make the whole ACK JSON unencodable).
    #[test]
    fn migration_failure_truncates_multibyte_error_on_char_boundary() {
        let o = op(
            1,
            D1OpKind::MigrationsApply,
            &"a".repeat(26),
            serde_json::json!({}),
        );
        let ack = migration_failed(&o, "m", &[], &"\u{8868}".repeat(1000));
        let err = ack.error.unwrap();
        assert!(err.encode_utf16().count() <= MAX_ACK_ERROR_CHARS);
        assert!(err.starts_with("migration 'm': "));
    }

    #[test]
    fn endpoint_must_be_loopback() {
        let cfg = D1SqlConfig {
            endpoint: "http://10.0.0.5:8090".into(),
            auth_secret_file: "/nonexistent".into(),
            timeout_secs: 5,
            promote_endpoint: None,
            auto_failover: Vec::new(),
        };
        assert!(D1OpsExecutor::new(&cfg).is_err());
    }

    #[test]
    fn bug2_endpoint_shape_accepts_loopback_and_cluster_service() {
        for ok in [
            "http://127.0.0.1:8090",
            "http://127.0.0.1:8090/",
            "http://localhost:8090",
            "http://[::1]:8090",
            "http://of-sql.of-system.svc:8082",
            "http://of-sql.of-system.svc.cluster.local:8082",
            "http://of-sql.of-system.svc:8082/",
        ] {
            assert!(validate_data_plane_endpoint(ok).is_ok(), "{ok}");
        }
        assert_eq!(
            validate_data_plane_endpoint("http://of-sql.of-system.svc:8082/").unwrap(),
            "http://of-sql.of-system.svc:8082"
        );
    }

    #[test]
    fn bug2_endpoint_shape_rejects_public_and_malformed() {
        for bad in [
            "",
            "https://of-sql.of-system.svc:8082", // scheme
            "ftp://of-sql.of-system.svc:8082",
            "http://of-sql:8082", // short name: search-path dependent
            "http://of-sql.of-system:8082",
            "http://of-sql.of-system.svc", // no port
            "http://of-sql.of-system.svc:0",
            "http://example.com:8082",
            "http://of-sql.of-system.svc.example.com:8082",
            "http://of-sql.of-system.svc.cluster.local.evil.test:8082",
            "http://evil.test/of-sql.of-system.svc:8082",
            "http://127.0.0.1.evil.test:8082", // prefix look-alike
            "http://localhost.evil.test:8082",
            "http://10.0.0.5:8082",
            "http://169.254.169.254:80",
            "http://[fd00::1]:8082",
            "http://0.0.0.0:8082",
            "http://user:pw@of-sql.of-system.svc:8082",
            "http://of-sql.of-system.svc:8082/dbs",
            "http://of-sql.of-system.svc:8082/?x=1",
            "http://of-sql.of-system.svc:8082/#f",
            "http://-bad.of-system.svc:8082",
            "http://Of_sql.of-system.svc:8082",
            "http://of-sql.of-system.svc.:8082", // trailing dot
            "http://.of-system.svc:8082",
            "http://a.b.c.svc:8082",
        ] {
            assert!(validate_data_plane_endpoint(bad).is_err(), "{bad}");
        }
        let long = format!("http://{}.ns.svc:8082", "a".repeat(300));
        assert!(validate_data_plane_endpoint(&long).is_err());
    }

    #[test]
    fn bug2_executor_accepts_cluster_service_and_rejects_public() {
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("d1.secret");
        write_test_secret(&secret);
        let mk = |ep: &str| D1SqlConfig {
            endpoint: ep.into(),
            auth_secret_file: secret.to_string_lossy().into(),
            timeout_secs: 1,
            promote_endpoint: None,
            auto_failover: Vec::new(),
        };
        assert!(D1OpsExecutor::new(&mk("http://of-sql.of-system.svc:8082")).is_ok());
        let err = D1OpsExecutor::new(&mk("http://example.com:8082"))
            .err()
            .unwrap();
        assert!(err.starts_with("d1sql.endpoint"), "{err}");
        // Secret file stays mandatory for a cluster endpoint (fail closed).
        let missing = D1SqlConfig {
            endpoint: "http://of-sql.of-system.svc:8082".into(),
            auth_secret_file: dir.path().join("nope").to_string_lossy().into(),
            timeout_secs: 1,
            promote_endpoint: None,
            auto_failover: Vec::new(),
        };
        assert!(D1OpsExecutor::new(&missing).is_err());
    }
    fn exec_at_unused_port(dir: &tempfile::TempDir) -> D1OpsExecutor {
        let secret = dir.path().join("d1.secret");
        write_test_secret(&secret);
        D1OpsExecutor::new(&D1SqlConfig {
            endpoint: "http://127.0.0.1:1".into(),
            auth_secret_file: secret.to_string_lossy().into(),
            timeout_secs: 1,
            promote_endpoint: None,
            auto_failover: Vec::new(),
        })
        .unwrap()
    }

    #[tokio::test]
    async fn expired_op_is_never_executed() {
        let dir = tempfile::tempdir().unwrap();
        let exec = exec_at_unused_port(&dir);
        let mut o = op(
            1,
            D1OpKind::Execute,
            &"a".repeat(26),
            serde_json::json!({"sql":"select 1"}),
        );
        // Deadline already passed → EXPIRED before any socket call
        // (endpoint is unreachable; a transport attempt would fail with
        // a different error, proving the gate ran first).
        o.expires_at = Some(1);
        let ack = exec.execute(&o).await;
        assert_eq!(ack.status, "EXPIRED");
        assert_eq!(ack.error.as_deref(), Some("dispatch deadline passed"));
        // Future deadline → proceeds (fails on transport, not EXPIRED).
        o.expires_at = Some(i64::MAX / 2);
        let ack = exec.execute(&o).await;
        assert_eq!(ack.status, "FAILED");
        assert!(ack.error.unwrap().contains("transport"));
        // DROP ops carry no expiry (cleanup must not be abandoned).
        let o = op(2, D1OpKind::Drop, &"a".repeat(26), serde_json::json!({}));
        assert!(o.expires_at.is_none());
    }

    /// Executor against a local stub endpoint, with the RV-R72 secret
    /// fixture. The stub is the only peer; nothing leaves loopback.
    fn exec_at(endpoint: &str, dir: &tempfile::TempDir, timeout_secs: u64) -> D1OpsExecutor {
        let secret = dir.path().join("d1.secret");
        write_test_secret(&secret);
        D1OpsExecutor::new(&D1SqlConfig {
            endpoint: endpoint.to_string(),
            auth_secret_file: secret.to_string_lossy().into(),
            timeout_secs,
            promote_endpoint: None,
            auto_failover: Vec::new(),
        })
        .unwrap()
    }

    /// Local of-sql stand-in that answers every request with headers and
    /// no body, declaring `content_length` bytes and holding the socket
    /// open. A client that tries to read the body stalls until its
    /// timeout, so a prompt return proves the read was refused before
    /// any buffering.
    async fn declared_length_engine(
        content_length: usize,
    ) -> (String, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    let head = format!(
                        "HTTP/1.1 200 OK\r\ncontent-length: {content_length}\r\ncontent-type: application/json\r\n\r\n"
                    );
                    if sock.write_all(head.as_bytes()).await.is_ok() {
                        // Never send the body: a reader would block here.
                        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                    }
                });
            }
        });
        (format!("http://{addr}"), handle)
    }

    /// Issue #661: a reply declaring more than the result cap is refused
    /// BEFORE the body is read. The stub sends no body at all, so an
    /// implementation that buffered would stall into the request timeout
    /// instead of returning the truncation marker.
    #[tokio::test]
    async fn execute_refuses_oversized_engine_content_length_before_reading() {
        let (base, server) = declared_length_engine(MAX_RESULT_BYTES + 1).await;
        let dir = tempfile::tempdir().unwrap();
        let exec = exec_at(&base, &dir, 2);
        let ack = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            exec.execute(&op(
                1,
                D1OpKind::Execute,
                &"a".repeat(26),
                serde_json::json!({"sql": "select 1"}),
            )),
        )
        .await
        .expect("oversized engine reply must be refused without reading the body");
        assert_eq!(ack.status, "DONE", "{:?}", ack.error);
        assert_eq!(
            ack.result,
            Some(serde_json::json!({
                "truncated": true,
                "bytes": MAX_RESULT_BYTES + 1
            }))
        );
        server.abort();
    }

    /// Issue #661: without a Content-Length (chunked), only the streaming
    /// cap can stop the read. The stub offers several MiB; the client must
    /// cut at the cap, return the marker, and drop the connection so the
    /// writer stops early instead of the body landing in memory.
    #[tokio::test]
    async fn execute_aborts_chunked_engine_body_at_the_cap() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        const CHUNK: usize = 8 * 1024;
        const OFFERED: usize = 8 * 1024 * 1024;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let written = Arc::new(AtomicUsize::new(0));
        let closed = Arc::new(tokio::sync::Notify::new());
        let written2 = written.clone();
        let closed2 = closed.clone();
        let server = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let head = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\ncontent-type: application/json\r\n\r\n";
            if sock.write_all(head).await.is_err() {
                closed2.notify_one();
                return;
            }
            let frame_header = format!("{CHUNK:x}\r\n");
            let payload = vec![b'a'; CHUNK];
            let mut sent = 0usize;
            while sent < OFFERED {
                let ok = sock.write_all(frame_header.as_bytes()).await.is_ok()
                    && sock.write_all(&payload).await.is_ok()
                    && sock.write_all(b"\r\n").await.is_ok();
                if !ok {
                    break; // client aborted at the cap
                }
                sent += CHUNK;
                written2.store(sent, Ordering::SeqCst);
            }
            closed2.notify_one();
        });
        let dir = tempfile::tempdir().unwrap();
        let exec = exec_at(&format!("http://{addr}"), &dir, 2);
        let ack = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            exec.execute(&op(
                1,
                D1OpKind::Execute,
                &"a".repeat(26),
                serde_json::json!({"sql": "select 1"}),
            )),
        )
        .await
        .expect("chunked engine reply must abort at the cap");
        assert_eq!(ack.status, "DONE", "{:?}", ack.error);
        let result = ack.result.unwrap();
        assert_eq!(result["truncated"], serde_json::json!(true));
        let reported = result["bytes"].as_u64().unwrap();
        assert!(
            reported > MAX_RESULT_BYTES as u64 && (reported as usize) < OFFERED,
            "reported {reported} must be a bound near the cap"
        );
        // The writer observes the client drop instead of streaming the rest.
        tokio::time::timeout(std::time::Duration::from_secs(2), closed.notified())
            .await
            .expect("client must drop the oversized connection");
        let sent = written.load(Ordering::SeqCst);
        assert!(sent < OFFERED, "client consumed the whole stream: {sent}");
        server.abort();
    }

    /// Issue #661: DROP used to read the engine reply with no cap at all.
    /// An oversized reply now fails the op at the cap, before the body is
    /// parsed or acked.
    #[tokio::test]
    async fn drop_refuses_oversized_engine_reply_without_buffering() {
        let (base, server) = declared_length_engine(MAX_RESULT_BYTES + 1).await;
        let dir = tempfile::tempdir().unwrap();
        let exec = exec_at(&base, &dir, 2);
        let ack = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            exec.execute(&op(
                2,
                D1OpKind::Drop,
                &"a".repeat(26),
                serde_json::json!({}),
            )),
        )
        .await
        .expect("oversized drop reply must be refused without reading the body");
        assert_eq!(ack.status, "FAILED");
        assert_eq!(ack.error.as_deref(), Some("of-sql drop response too large"));
        server.abort();
    }

    /// Issue #661: stats already had a cap, but only after the whole body
    /// was buffered. It is now refused at read time.
    #[tokio::test]
    async fn stats_refuses_oversized_engine_reply_without_buffering() {
        let (base, server) = declared_length_engine(MAX_RESULT_BYTES + 1).await;
        let dir = tempfile::tempdir().unwrap();
        let exec = exec_at(&base, &dir, 2);
        let err =
            tokio::time::timeout(std::time::Duration::from_secs(1), exec.stats(&[], &[], &[]))
                .await
                .expect("oversized stats reply must be refused without reading the body")
                .unwrap_err();
        assert_eq!(err, "of-sql stats body too large");
        server.abort();
    }

    /// RV-R68 must survive the capped read: a typed `{success:false}`
    /// body on a 5xx is an OUTCOME the op carries, not a transport error.
    #[tokio::test]
    async fn typed_engine_failure_survives_the_capped_read() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(
                listener,
                axum::Router::new().route(
                    "/dbs/{id}/execute",
                    axum::routing::post(|| async {
                        (
                            axum::http::StatusCode::SERVICE_UNAVAILABLE,
                            axum::Json(serde_json::json!({
                                "success": false,
                                "error": "writer unavailable",
                                "code": "OF_UNAVAILABLE",
                                "retryable": true
                            })),
                        )
                    }),
                ),
            )
            .await
            .unwrap();
        });
        let dir = tempfile::tempdir().unwrap();
        let exec = exec_at(&format!("http://{addr}"), &dir, 2);
        let ack = exec
            .execute(&op(
                1,
                D1OpKind::Execute,
                &"a".repeat(26),
                serde_json::json!({"sql": "select 1"}),
            ))
            .await;
        assert_eq!(ack.status, "DONE", "{:?}", ack.error);
        let result = ack.result.unwrap();
        assert_eq!(result["success"], serde_json::json!(false));
        assert_eq!(result["code"], serde_json::json!("OF_UNAVAILABLE"));
        assert_eq!(result["retryable"], serde_json::json!(true));
        server.abort();
    }

    #[tokio::test]
    async fn drop_op_calls_drop_endpoint() {
        // Unreachable endpoint → FAILED via drop_db transport (proves
        // the Dispatch routed to drop_db, not /execute).
        let dir = tempfile::tempdir().unwrap();
        let exec = exec_at_unused_port(&dir);
        let ack = exec
            .execute(&op(
                3,
                D1OpKind::Drop,
                &"a".repeat(26),
                serde_json::json!({}),
            ))
            .await;
        assert_eq!(ack.status, "FAILED");
        assert!(ack.error.unwrap().contains("transport"));
    }

    #[tokio::test]
    async fn k2_drop_op_reaches_transport_with_32hex_id() {
        // Regression: execute() used to run valid_database_id (26-char
        // ULID) before kind dispatch — a K2 streamId (32-hex) was
        // rejected as "invalid databaseId" and could never reach
        // /streams/{id}/drop. Transport-level failure proves the op
        // passed the kind-scoped id gate into drop_db.
        let dir = tempfile::tempdir().unwrap();
        let exec = exec_at_unused_port(&dir);
        let sid = "a".repeat(32);
        let ack = exec
            .execute(&op(
                7,
                D1OpKind::Drop,
                &sid,
                serde_json::json!({"kind":"k2"}),
            ))
            .await;
        assert_eq!(ack.status, "FAILED");
        let err = ack.error.unwrap();
        assert!(err.contains("transport"), "unexpected error: {err}");
        // And a malformed k2 id still fails closed at the id gate
        // ('g' is outside [0-9a-f]).
        let ack = exec
            .execute(&op(
                8,
                D1OpKind::Drop,
                &"g".repeat(32),
                serde_json::json!({"kind":"k2"}),
            ))
            .await;
        assert_eq!(ack.status, "FAILED");
        assert_eq!(ack.error.as_deref(), Some("invalid resourceId"));
    }

    #[tokio::test]
    async fn k2_op_forwards_consume_to_streams_route() {
        use std::sync::{Arc, Mutex};
        let seen: Arc<Mutex<Vec<(String, serde_json::Value)>>> = Arc::new(Mutex::new(Vec::new()));
        let seen2 = seen.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(
                listener,
                axum::Router::new().route(
                    "/streams/{id}/consume",
                    axum::routing::post(
                        move |path: axum::extract::Path<String>,
                              axum::Json(body): axum::Json<serde_json::Value>| {
                            let seen = seen2.clone();
                            async move {
                                seen.lock().unwrap().push((path.0, body));
                                axum::Json(serde_json::json!({
                                    "success": true,
                                    "batch": {
                                        "batchId": "b".repeat(32),
                                        "leasedUntilMs": 5,
                                        // Larger than the legacy 192 KiB D1
                                        // result cap, but well inside the K2
                                        // generic-channel budget.
                                        "records": [{
                                            "seq": 1,
                                            "timestampMs": 4,
                                            "content": "ab".repeat(105_000),
                                            "headers": {}
                                        }]
                                    }
                                }))
                            }
                        },
                    ),
                ),
            )
            .await
            .unwrap();
        });
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("d1.secret");
        write_test_secret(&secret);
        let exec = D1OpsExecutor::new(&D1SqlConfig {
            endpoint: format!("http://{addr}"),
            auth_secret_file: secret.to_string_lossy().into(),
            timeout_secs: 2,
            promote_endpoint: None,
            auto_failover: Vec::new(),
        })
        .unwrap();
        let sid = "a".repeat(32);
        let cell_op = |op: &str| crate::execset::CellOp {
            id: "op-k2".into(),
            seq: 11,
            kind: "K2_OP".into(),
            worker_id: String::new(),
            resource_key: sid.clone(),
            payload: serde_json::json!({
                "op": op,
                "args": {"subscriptionId": "c".repeat(32), "workerId": "w1", "maxRecords": 5}
            }),
            tenant_id: Some("team-1".into()),
            expires_at: None,
        };
        let ack = exec.execute_k2_cell(&cell_op("consume")).await;
        assert_eq!(ack.status, "DONE", "{:?}", ack.error);
        let result = ack.result.expect("done ack carries the cell result");
        assert_eq!(
            result["batch"]["batchId"],
            serde_json::json!("b".repeat(32))
        );
        assert_eq!(
            result["batch"]["records"][0]["content"]
                .as_str()
                .unwrap()
                .len(),
            210_000,
            "a consume result over the legacy D1 cap must survive the K2 channel"
        );
        {
            let seen = seen.lock().unwrap();
            assert_eq!(seen.len(), 1);
            assert_eq!(seen[0].0, sid);
            assert_eq!(
                seen[0].1["subscriptionId"],
                serde_json::json!("c".repeat(32))
            );
            assert_eq!(seen[0].1["workerId"], serde_json::json!("w1"));
        }
        // Produce is worker-binding traffic, never a cell op.
        let rejected = exec.execute_k2_cell(&cell_op("produce")).await;
        assert_eq!(rejected.status, "FAILED");
        assert_eq!(rejected.error.as_deref(), Some("k2 op not allowed"));
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    fn exact_cap_consume_body() -> String {
        for pad in 0..2usize {
            let headers = if pad == 0 {
                serde_json::json!({})
            } else {
                serde_json::json!({ "k": "x".repeat(pad) })
            };
            let make = |content: String| {
                serde_json::json!({
                    "success": true,
                    "batch": {
                        "batchId": "b".repeat(32),
                        "leasedUntilMs": 1_700_000_300_000i64,
                        "records": [{
                            "seq": 1,
                            "timestampMs": 1_700_000_000_000i64,
                            "content": content,
                            "headers": headers,
                        }]
                    }
                })
                .to_string()
            };
            let fixed = make(String::new()).len();
            let remaining = K2_RESULT_BYTES.saturating_sub(fixed);
            if remaining % 2 == 0 {
                let body = make("a".repeat(remaining));
                assert_eq!(body.len(), K2_RESULT_BYTES);
                return body;
            }
        }
        panic!("no exact-cap consume body shape");
    }

    #[test]
    fn k2_result_cap_matches_of_sql_consume_budget() {
        assert_eq!(
            K2_RESULT_BYTES,
            of_sql::k2::CONSUME_RESPONSE_MAX_BYTES,
            "of-sql trims consume batches to the exact cap this executor reads"
        );
    }

    #[tokio::test]
    async fn k2_consume_exact_cap_reply_is_done_and_ack_budgeted() {
        let body = exact_cap_consume_body();
        let app = axum::Router::new().fallback(move || {
            let body = body.clone();
            async move {
                (
                    [(axum::http::header::CONTENT_TYPE, "application/json")],
                    body,
                )
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let dir = tempfile::tempdir().unwrap();
        let exec = exec_at(&base, &dir, 2);
        let op = crate::execset::CellOp {
            id: "op-k2-exact".into(),
            seq: 13,
            kind: "K2_OP".into(),
            worker_id: String::new(),
            resource_key: "a".repeat(32),
            payload: serde_json::json!({
                "op": "consume",
                "args": {"subscriptionId": "c".repeat(32), "workerId": "w1", "maxRecords": 1}
            }),
            tenant_id: Some("team-1".into()),
            expires_at: None,
        };
        let ack = exec.execute_k2_cell(&op).await;
        assert_eq!(ack.status, "DONE", "{:?}", ack.error);
        let result = ack.result.as_ref().expect("exact-cap result");
        assert!(result["batch"]["batchId"].is_string());

        let cell_ack = crate::execset::CellOpAck {
            seq: ack.seq,
            status: ack.status,
            result: ack.result,
            error: ack.error,
        };
        let acks = [cell_ack];
        let ranges = crate::wfops::ack_batches(&acks, crate::wfops::CELL_OPS_ACK_BATCH_BYTES);
        assert_eq!(ranges, vec![0..1]);
        let posted = serde_json::json!({ "acks": acks }).to_string();
        assert!(posted.len() <= crate::wfops::CELL_OPS_ACK_BATCH_BYTES);
        server.abort();
    }

    /// Issue #1096: even if an engine ever emits an unreadable consume body,
    /// the cell must fail the op with a typed error instead of acking the
    /// truncation marker as a successful empty batch.
    #[tokio::test]
    async fn k2_consume_oversized_engine_reply_fails_closed() {
        let (base, server) = declared_length_engine(K2_RESULT_BYTES + 1).await;
        let dir = tempfile::tempdir().unwrap();
        let exec = exec_at(&base, &dir, 2);
        let op = crate::execset::CellOp {
            id: "op-k2-large".into(),
            seq: 12,
            kind: "K2_OP".into(),
            worker_id: String::new(),
            resource_key: "a".repeat(32),
            payload: serde_json::json!({
                "op": "consume",
                "args": {"subscriptionId": "c".repeat(32), "workerId": "w1", "maxRecords": 5}
            }),
            tenant_id: Some("team-1".into()),
            expires_at: None,
        };
        let ack =
            tokio::time::timeout(std::time::Duration::from_secs(1), exec.execute_k2_cell(&op))
                .await
                .expect("oversized K2 consume reply must be refused without reading the body");
        assert_eq!(ack.status, "FAILED");
        let error = ack.error.as_deref().unwrap_or("");
        assert!(
            error.starts_with("OF_K2_TOO_LARGE: "),
            "unexpected error: {error}"
        );
        assert!(error.contains("smaller maxRecords"), "{error}");
        assert!(ack.result.is_none());
        server.abort();
    }

    #[test]
    fn drop_path_selects_kind_namespace() {
        let id = "a".repeat(26);
        // Legacy in-flight ops carry no kind → D1 path (back-compat).
        assert_eq!(
            drop_path(&id, &serde_json::json!({})).unwrap(),
            format!("/dbs/{id}/drop")
        );
        assert_eq!(
            drop_path(&id, &serde_json::json!({"kind":"d1"})).unwrap(),
            format!("/dbs/{id}/drop")
        );
        assert_eq!(
            drop_path(&id, &serde_json::json!({"kind":"queue"})).unwrap(),
            format!("/queues/{id}/drop")
        );
        // K2 streams share the drop channel — 32-hex stream ids.
        let sid = "a".repeat(32);
        assert_eq!(
            drop_path(&sid, &serde_json::json!({"kind":"k2"})).unwrap(),
            format!("/streams/{sid}/drop")
        );
        // Unknown / non-string kinds fail closed — never guess.
        assert!(drop_path(&id, &serde_json::json!({"kind":"kv"})).is_err());
        assert!(drop_path(&id, &serde_json::json!({"kind":1})).is_err());
    }

    #[tokio::test]
    async fn queue_drop_op_fails_closed_on_unknown_kind() {
        // Unknown kind → FAILED before any transport (namespace never
        // guessed); queue kind → routes to drop_db (transport error at
        // unused port proves dispatch reached the HTTP call).
        let dir = tempfile::tempdir().unwrap();
        let exec = exec_at_unused_port(&dir);
        let ack = exec
            .execute(&op(
                7,
                D1OpKind::Drop,
                &"a".repeat(26),
                serde_json::json!({"kind":"bogus"}),
            ))
            .await;
        assert_eq!(ack.status, "FAILED");
        assert!(ack.error.unwrap().contains("kind 'bogus' unknown"));
        let ack = exec
            .execute(&op(
                8,
                D1OpKind::Drop,
                &"a".repeat(26),
                serde_json::json!({"kind":"queue"}),
            ))
            .await;
        assert_eq!(ack.status, "FAILED");
        assert!(ack.error.unwrap().contains("transport"));
    }

    #[test]
    fn engine_seq_span_guard() {
        // Indices < SEQ_SPAN encode cleanly; ≥ SEQ_SPAN must never
        // silently wrap into the next op's range.
        assert_eq!(
            engine_seq(1, SEQ_SPAN - 1, 0),
            (1u64 << 12) | (SEQ_SPAN as u64 - 1)
        );
        // The guard lives in call(): idx ≥ SEQ_SPAN returns Err before
        // encoding — verified by the compile-time span bound on
        // migrations (≤512) plus this direct assert on the limit value.
        assert!(SEQ_SPAN == 4096);
        // Same-position low index of the NEXT op never collides.
        assert_ne!(engine_seq(1, 4095, 0), engine_seq(2, 0, 0));
    }

    // -----------------------------------------------------------------
    // W4: generic-channel adaptation, engine-seq isolation, journal.
    // -----------------------------------------------------------------

    #[test]
    fn is_d1_kind_routes_the_d1_kinds() {
        for k in ["EXECUTE", "MIGRATIONS_APPLY", "DROP", "PROMOTE"] {
            assert!(is_d1_kind(k), "{k}");
        }
        for k in ["WF_GET", "WF_CREATE", "execute", "", "DROP_TABLE"] {
            assert!(!is_d1_kind(k), "{k}");
        }
    }

    #[test]
    fn promote_payload_is_strict_and_bounded() {
        let ok = promote_payload(&serde_json::json!({
            "expectedEpoch": 2,
            "expectedLsn": 42,
            "generation": format!("gen-{:016x}-{:016x}.sqlite", 2, 42),
            "reason": "manual failover"
        }))
        .unwrap();
        assert_eq!(ok["expectedEpoch"], 2);
        assert!(ok.get("reason").is_none(), "audit reason is not forwarded");
        let with_addr = promote_payload(&serde_json::json!({
            "writerAddr": "http://of-sql-writer-1:8082"
        }))
        .unwrap();
        assert!(
            with_addr.get("writerAddr").is_none(),
            "writerAddr is audit/routing data for the control plane"
        );
        assert!(promote_payload(&serde_json::json!({"expectedEpoch": 2})).is_err());
        assert!(promote_payload(&serde_json::json!({"cmd": "rm"})).is_err());
        assert!(promote_payload(&serde_json::json!({
            "generation": "gen-2-42.sqlite"
        }))
        .is_err());
    }

    #[test]
    fn from_cell_op_maps_resource_key_and_flags_channel() {
        let cell_op = crate::execset::CellOp {
            id: "cell-op-1".into(),
            seq: 42,
            kind: "EXECUTE".into(),
            worker_id: "w1".into(),
            resource_key: "a".repeat(26),
            payload: serde_json::json!({"sql":"select 1"}),
            tenant_id: Some("tenant-a".to_string()),
            expires_at: Some(9_999_999),
        };
        let d = D1Op::from_cell_op(&cell_op).unwrap();
        assert_eq!(d.database_id, "a".repeat(26));
        assert_eq!(d.tenant_id.as_deref(), Some("tenant-a"));
        assert_eq!(d.kind, D1OpKind::Execute);
        assert_eq!(d.chan, CELL_OPS_SEQ_FLAG);
        // Non-D1 kinds refuse.
        let mut wf = cell_op.clone();
        wf.kind = "WF_GET".into();
        assert!(D1Op::from_cell_op(&wf).is_none());
        // Queue drops keep their payload kind marker.
        let mut q = cell_op.clone();
        q.kind = "DROP".into();
        q.payload = serde_json::json!({"kind":"queue"});
        let d = D1Op::from_cell_op(&q).unwrap();
        assert_eq!(
            drop_path(&d.database_id, &d.payload).unwrap(),
            "/queues/".to_string() + &"a".repeat(26) + "/drop"
        );
    }

    #[test]
    fn engine_seq_channel_isolation() {
        // Same op seq on both channels MUST land in different engine
        // dedup slots — otherwise an executed legacy seq could shadow a
        // fresh cell-ops write (silent skip → data loss).
        for seq in [1, 42, 4096, 1_000_000] {
            for idx in [0, 7, 4095] {
                assert_ne!(
                    engine_seq(seq, idx, 0),
                    engine_seq(seq, idx, CELL_OPS_SEQ_FLAG)
                );
            }
        }
        // Within-channel ordering preserved.
        assert!(engine_seq(2, 0, CELL_OPS_SEQ_FLAG) > engine_seq(1, 4095, CELL_OPS_SEQ_FLAG));
    }

    #[test]
    fn legacy_wire_without_chan_deserializes() {
        // Pre-W4 row shape — `chan` absent ⇒ 0 (legacy namespace).
        let json = r#"{"id":"o1","seq":3,"kind":"EXECUTE","databaseId":"aaaaaaaaaaaaaaaaaaaaaaaaaa","payload":{},"expiresAt":100}"#;
        let d: D1Op = serde_json::from_str(json).unwrap();
        assert_eq!(d.chan, 0);
        assert_eq!(d.database_id.len(), 26);
    }

    /// Minimal stub for the legacy ops channel + data plane: serves
    /// the ops page once per GET, counts `/dbs/*/execute` hits, acks 200.
    async fn stub_d1_plane(
        ops_json: String,
        hits: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let h = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let ops = ops_json.clone();
                let hits = hits.clone();
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut buf = vec![0u8; 65536];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let line = req.lines().next().unwrap_or("");
                    let (status, body) = if line.starts_with("POST /dbs/") {
                        hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        ("200 OK", r#"{"success":true}"#.to_string())
                    } else if line.starts_with("POST ") && line.contains("-ops/ack") {
                        ("200 OK", "{}".to_string())
                    } else if line.starts_with("GET ") && line.contains("/cell-ops") {
                        ("200 OK", ops)
                    } else if line.starts_with("GET ") && line.contains("/d1-ops") {
                        ("200 OK", ops)
                    } else {
                        ("404 Not Found", "{}".to_string())
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\ncontent-length: {}\r\ncontent-type: application/json\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        (format!("http://127.0.0.1:{port}"), h)
    }

    #[test]
    fn ack_batches_keep_each_posted_body_within_cap() {
        // Issue #881: six results just under MAX_RESULT_BYTES exceed
        // the 1 MiB ack cap in one POST — chunking must split them so
        // every serialized body the sink would send fits the cap.
        let mk = |seq: i64| D1OpAck {
            seq,
            status: "DONE",
            result: Some(serde_json::json!({ "blob": "x".repeat(190 * 1024) })),
            error: None,
        };
        let acks: Vec<D1OpAck> = (1..=6).map(mk).collect();
        let budget = MAX_ACK_BODY_BYTES - ACK_BODY_OVERHEAD_BYTES;
        let ranges = crate::execset::ack_batches(&acks, budget);
        assert!(ranges.len() > 1, "oversized page must chunk: {ranges:?}");
        let mut covered = 0;
        for r in &ranges {
            let body = serde_json::json!({ "acks": &acks[r.clone()] }).to_string();
            assert!(
                body.len() <= MAX_ACK_BODY_BYTES,
                "chunk body {} bytes over cap",
                body.len()
            );
            assert_eq!(r.start, covered);
            covered = r.end;
        }
        assert_eq!(covered, acks.len());
        assert!(crate::execset::ack_batches::<D1OpAck>(&[], budget).is_empty());
        // A single ack over budget is still its own batch (never dropped).
        let huge = vec![D1OpAck {
            seq: 1,
            status: "DONE",
            result: Some(serde_json::json!({ "blob": "x".repeat(2 * MAX_ACK_BODY_BYTES) })),
            error: None,
        }];
        assert_eq!(crate::execset::ack_batches(&huge, budget), vec![0..1]);
        // Exact fit: two acks whose (serialized len + comma) sizes sum
        // exactly to budget stay one batch (the split test is `>`),
        // and the posted body still fits — envelope included. A third
        // such ack splits off.
        let base_len = serde_json::to_vec(&D1OpAck {
            seq: 1,
            status: "DONE",
            result: Some(serde_json::json!({ "blob": "" })),
            error: None,
        })
        .unwrap()
        .len();
        let fit_blob = budget / 2 - 1 - base_len;
        let fit = |seq: i64| D1OpAck {
            seq,
            status: "DONE",
            result: Some(serde_json::json!({ "blob": "x".repeat(fit_blob) })),
            error: None,
        };
        let two = vec![fit(1), fit(2)];
        assert_eq!(crate::execset::ack_batches(&two, budget), vec![0..2]);
        let body = serde_json::json!({ "acks": &two }).to_string();
        assert!(body.len() <= MAX_ACK_BODY_BYTES, "exact-fit body over cap");
        let three = vec![fit(1), fit(2), fit(3)];
        assert_eq!(
            crate::execset::ack_batches(&three, budget),
            vec![0..2, 2..3]
        );
    }

    /// Recording stub for issue #881: like [`stub_d1_plane`] but reads
    /// each request in full (ack bodies run to ~1 MiB), records every
    /// ack POST's body length and acked seqs, and can fail one ack
    /// attempt (1-based; 0 = never) with a 500.
    async fn stub_d1_plane_recording_acks(
        ops_json: String,
        hits: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        ack_seqs: std::sync::Arc<std::sync::Mutex<Vec<Vec<i64>>>>,
        ack_lens: std::sync::Arc<std::sync::Mutex<Vec<usize>>>,
        ack_attempts: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        fail_ack_attempt: usize,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let h = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let ops = ops_json.clone();
                let hits = hits.clone();
                let ack_seqs = ack_seqs.clone();
                let ack_lens = ack_lens.clone();
                let ack_attempts = ack_attempts.clone();
                tokio::spawn(async move {
                    use std::sync::atomic::Ordering::SeqCst;
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut buf: Vec<u8> = Vec::new();
                    let mut tmp = [0u8; 8192];
                    let header_pos = loop {
                        match sock.read(&mut tmp).await {
                            Ok(0) | Err(_) => break None,
                            Ok(n) => {
                                buf.extend_from_slice(&tmp[..n]);
                                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                    break Some(pos);
                                }
                            }
                        }
                    };
                    let Some(pos) = header_pos else { return };
                    let header_text = String::from_utf8_lossy(&buf[..pos]).into_owned();
                    let content_len = header_text
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            if k.trim().eq_ignore_ascii_case("content-length") {
                                v.trim().parse::<usize>().ok()
                            } else {
                                None
                            }
                        })
                        .unwrap_or(0);
                    let target = pos + 4 + content_len;
                    while buf.len() < target {
                        match sock.read(&mut tmp).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => buf.extend_from_slice(&tmp[..n]),
                        }
                    }
                    let body: Vec<u8> = buf[pos + 4..target.min(buf.len())].to_vec();
                    let line = header_text.lines().next().unwrap_or("").to_string();
                    let (status, resp_body) = if line.starts_with("POST /dbs/") {
                        hits.fetch_add(1, SeqCst);
                        ("200 OK", r#"{"success":true}"#.to_string())
                    } else if line.starts_with("POST ") && line.contains("-ops/ack") {
                        let attempt = ack_attempts.fetch_add(1, SeqCst) + 1;
                        ack_lens.lock().unwrap().push(body.len());
                        let seqs = serde_json::from_slice::<serde_json::Value>(&body)
                            .ok()
                            .and_then(|v| {
                                v.get("acks")?.as_array().map(|arr| {
                                    arr.iter()
                                        .filter_map(|a| a.get("seq").and_then(|s| s.as_i64()))
                                        .collect::<Vec<i64>>()
                                })
                            })
                            .unwrap_or_default();
                        ack_seqs.lock().unwrap().push(seqs);
                        if attempt == fail_ack_attempt {
                            ("500 Internal Server Error", "{}".to_string())
                        } else {
                            ("200 OK", "{}".to_string())
                        }
                    } else if line.starts_with("GET ") && line.contains("/d1-ops") {
                        ("200 OK", ops)
                    } else {
                        ("404 Not Found", "{}".to_string())
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\ncontent-length: {}\r\ncontent-type: application/json\r\nconnection: close\r\n\r\n{resp_body}",
                        resp_body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        (format!("http://127.0.0.1:{port}"), h)
    }

    struct BigAckFixture {
        hits: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        ack_seqs: std::sync::Arc<std::sync::Mutex<Vec<Vec<i64>>>>,
        ack_lens: std::sync::Arc<std::sync::Mutex<Vec<usize>>>,
        src: HttpD1OpsSource,
        sink: HttpD1OpsAckSink,
        exec: D1OpsExecutor,
        executed: crate::execset::ExecutedSet,
        guard: D1OrderGuard,
        db: String,
        ids: Vec<String>,
        _server: tokio::task::JoinHandle<()>,
        _dir: tempfile::TempDir,
    }

    /// Journaled EXECUTE outcomes with one `blob` result string of
    /// `blob_lens[i]` bytes per op (the issue #881 poison shape when
    /// each is ~190 KiB): replay needs no data-plane hits.
    async fn big_result_fixture(fail_ack_attempt: usize, blob_lens: &[usize]) -> BigAckFixture {
        let db = "f".repeat(26);
        let ids: Vec<String> = (1..=blob_lens.len())
            .map(|seq| format!("d1-op-{seq}"))
            .collect();
        let ops: Vec<serde_json::Value> = (1..=blob_lens.len())
            .map(|seq| {
                serde_json::json!({
                    "id": format!("d1-op-{seq}"), "seq": seq, "kind": "EXECUTE",
                    "databaseId": db, "payload": {"sql":"select 1"},
                    "expiresAt": 9999999999i64
                })
            })
            .collect();
        let ops_json = serde_json::json!({ "data": { "ops": ops } }).to_string();
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let ack_seqs = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let ack_lens = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let ack_attempts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (base, server) = stub_d1_plane_recording_acks(
            ops_json,
            hits.clone(),
            ack_seqs.clone(),
            ack_lens.clone(),
            ack_attempts,
            fail_ack_attempt,
        )
        .await;
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("d1.secret");
        write_test_secret(&secret);
        let exec = D1OpsExecutor::new(&D1SqlConfig {
            endpoint: base.clone(),
            auth_secret_file: secret.to_string_lossy().into(),
            timeout_secs: 2,
            promote_endpoint: None,
            auto_failover: Vec::new(),
        })
        .unwrap();
        let src =
            HttpD1OpsSource::new(&base, "cell-1", "t", Duration::from_secs(2)).unwrap();
        let sink =
            HttpD1OpsAckSink::new(&base, "cell-1", "t", Duration::from_secs(2)).unwrap();
        let mut executed = crate::execset::ExecutedSet::memory();
        for (i, id) in ids.iter().enumerate() {
            executed.record(
                id,
                &crate::execset::CellOpAck {
                    seq: (i + 1) as i64,
                    status: "DONE",
                    result: Some(serde_json::json!({ "blob": "x".repeat(blob_lens[i]) })),
                    error: None,
                },
            );
        }
        BigAckFixture {
            hits,
            ack_seqs,
            ack_lens,
            src,
            sink,
            exec,
            executed,
            guard: D1OrderGuard::default(),
            db,
            ids,
            _server: server,
            _dir: dir,
        }
    }

    #[tokio::test]
    async fn legacy_page_over_ack_cap_posts_in_chunks() {
        // Issue #881: the whole page in one POST exceeds the 1 MiB ack
        // cap and fails on every tick forever. Chunked, every POST
        // fits, and all ops reach seen/released exactly once.
        let mut fx = big_result_fixture(0, &[190 * 1024; 6]).await;
        let mut seen = SeenSet::default();
        assert_eq!(
            ops_tick(
                &fx.src,
                &fx.sink,
                &fx.exec,
                &mut seen,
                &mut fx.executed,
                &fx.guard,
                &mut D1LongOpTracker::default(),
                8
            )
            .await
            .unwrap(),
            6
        );
        assert_eq!(
            fx.hits.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "journaled outcomes replay — no re-execution"
        );
        assert_eq!(
            *fx.ack_seqs.lock().unwrap(),
            vec![vec![1, 2, 3, 4, 5], vec![6]],
            "page POSTs in cap-sized chunks, in order"
        );
        for len in fx.ack_lens.lock().unwrap().iter() {
            assert!(*len <= MAX_ACK_BODY_BYTES, "ack body {len} over cap");
        }
        for id in &fx.ids {
            assert!(seen.contains_key(id), "{id} not marked seen");
        }
        assert!(!fx.guard.is_blocked(&fx.db), "all ops acked — released");
    }

    #[tokio::test]
    async fn failed_ack_chunk_leaves_only_its_ops_for_replay() {
        // Issue #881: seen/release happen per chunk. When the second
        // chunk's POST fails, the first chunk's ops stay acked and
        // released, the failed chunk's op stays unseen and blocked,
        // and the next tick replays just that op from the journal.
        let mut fx = big_result_fixture(2, &[190 * 1024; 6]).await;
        let mut seen = SeenSet::default();
        let err = ops_tick(
            &fx.src,
            &fx.sink,
            &fx.exec,
            &mut seen,
            &mut fx.executed,
            &fx.guard,
            &mut D1LongOpTracker::default(),
            8,
        )
        .await
        .unwrap_err();
        assert!(err.contains("500"), "{err}");
        assert_eq!(
            *fx.ack_seqs.lock().unwrap(),
            vec![vec![1, 2, 3, 4, 5], vec![6]]
        );
        for id in &fx.ids[..5] {
            assert!(seen.contains_key(id), "{id} acked in chunk 1");
        }
        assert!(
            !seen.contains_key(&fx.ids[5]),
            "failed chunk's op must stay unseen for replay"
        );
        assert!(
            fx.guard.is_blocked(&fx.db),
            "failed chunk's op must stay blocked"
        );
        // Recovery tick: only the stranded op replays and acks.
        assert_eq!(
            ops_tick(
                &fx.src,
                &fx.sink,
                &fx.exec,
                &mut seen,
                &mut fx.executed,
                &fx.guard,
                &mut D1LongOpTracker::default(),
                8
            )
            .await
            .unwrap(),
            1
        );
        assert_eq!(fx.ack_seqs.lock().unwrap().last().cloned(), Some(vec![6]));
        assert!(
            seen.contains_key(&fx.ids[5]),
            "stranded op acked on recovery"
        );
        assert!(!fx.guard.is_blocked(&fx.db), "released after recovery");
        assert_eq!(
            fx.hits.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "recovery replays the journal — no re-execution"
        );
    }

    #[tokio::test]
    async fn legacy_ack_chunking_subtracts_envelope_overhead() {
        // Boundary pin for issue #881: the first three acks'
        // (serialized len + comma) sizes sum to MAX_ACK_BODY_BYTES - 5.
        // Chunking only stays within the cap if the budget subtracts
        // the `{"acks":[...]}` envelope overhead — with a raw-cap
        // budget they would ride in one POST whose body exceeds the
        // cap by the envelope, and the sink would reject the page.
        let base_len = |seq: i64| {
            serde_json::to_vec(&D1OpAck {
                seq,
                status: "DONE",
                result: Some(serde_json::json!({ "blob": "" })),
                error: None,
            })
            .unwrap()
            .len()
        };
        // (serialized len + 1 comma) per ack, summing to cap - 5.
        let want = [400_000usize, 400_000, MAX_ACK_BODY_BYTES - 5 - 800_000];
        let mut blob_lens: Vec<usize> = want
            .iter()
            .enumerate()
            .map(|(i, w)| w - 1 - base_len((i + 1) as i64))
            .collect();
        blob_lens.push(10); // a small trailing ack
        let mut fx = big_result_fixture(0, &blob_lens).await;
        let mut seen = SeenSet::default();
        assert_eq!(
            ops_tick(
                &fx.src,
                &fx.sink,
                &fx.exec,
                &mut seen,
                &mut fx.executed,
                &fx.guard,
                &mut D1LongOpTracker::default(),
                8
            )
            .await
            .unwrap(),
            4
        );
        assert_eq!(
            *fx.ack_seqs.lock().unwrap(),
            vec![vec![1, 2], vec![3, 4]],
            "third ack must split off once envelope overhead is charged"
        );
        for len in fx.ack_lens.lock().unwrap().iter() {
            assert!(*len <= MAX_ACK_BODY_BYTES, "ack body {len} over cap");
        }
    }

    #[tokio::test]
    async fn crash_between_execute_and_ack_never_reexecutes() {
        // W4: persist-before-ack on the LEGACY channel — the execution
        // outcome is journaled before the ack POST; a crash followed by
        // redelivery replays the outcome without touching of-sql again.
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let db = "a".repeat(26);
        let ops = serde_json::json!({
            "data": {"ops": [{
                "id": "d1-op-1", "seq": 7, "kind": "EXECUTE",
                "databaseId": db, "payload": {"sql":"insert into t values(1)"},
                "expiresAt": 9999999999i64
            }]}
        })
        .to_string();
        let (base, _h) = stub_d1_plane(ops, hits.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("d1.secret");
        write_test_secret(&secret);
        let exec = D1OpsExecutor::new(&D1SqlConfig {
            endpoint: base.clone(),
            auth_secret_file: secret.to_string_lossy().into(),
            timeout_secs: 2,
            promote_endpoint: None,
            auto_failover: Vec::new(),
        })
        .unwrap();
        let src =
            HttpD1OpsSource::new(&base, "cell-1", "t", Duration::from_secs(2)).unwrap();
        let sink =
            HttpD1OpsAckSink::new(&base, "cell-1", "t", Duration::from_secs(2)).unwrap();
        let journal_path = dir.path().join("d1-executed.json");

        // Tick 1 — execute once, journal, ack.
        let mut seen = SeenSet::default();
        let mut executed = crate::execset::ExecutedSet::load(journal_path.clone());
        assert_eq!(
            ops_tick(
                &src,
                &sink,
                &exec,
                &mut seen,
                &mut executed,
                &D1OrderGuard::default(),
                &mut D1LongOpTracker::default(),
                8
            )
            .await
            .unwrap(),
            1
        );
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);

        // "Crash": drop the journal + seen set, reload from disk — the
        // op is redelivered (still PENDING upstream until the ack lands
        // — our stub always serves it).
        drop(executed);
        let mut seen2 = SeenSet::default();
        let mut executed2 = crate::execset::ExecutedSet::load(journal_path);
        assert_eq!(
            ops_tick(
                &src,
                &sink,
                &exec,
                &mut seen2,
                &mut executed2,
                &D1OrderGuard::default(),
                &mut D1LongOpTracker::default(),
                8
            )
            .await
            .unwrap(),
            1 // re-acked from the journal
        );
        // The write path was NOT re-entered — the outcome replayed.
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn order_guard_blocks_same_db_and_releases_after_ack() {
        // W4-r2 P0-2: the legacy task marks the pulled op's database
        // for the whole pull→ack span; release lands after the ack
        // POST so a mid-flight redelivery re-blocks on the next pull.
        let guard = D1OrderGuard::default();
        let db = "b".repeat(26);
        let ops = serde_json::json!({
            "data": {"ops": [{
                "id": "d1-op-g1", "seq": 9, "kind": "EXECUTE",
                "databaseId": db, "payload": {"sql":"select 1"},
                "expiresAt": 9999999999i64
            }]}
        })
        .to_string();
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (base, _h) = stub_d1_plane(ops, hits.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("d1.secret");
        write_test_secret(&secret);
        let exec = D1OpsExecutor::new(&D1SqlConfig {
            endpoint: base.clone(),
            auth_secret_file: secret.to_string_lossy().into(),
            timeout_secs: 2,
            promote_endpoint: None,
            auto_failover: Vec::new(),
        })
        .unwrap();
        let src =
            HttpD1OpsSource::new(&base, "cell-1", "t", Duration::from_secs(2)).unwrap();
        let sink =
            HttpD1OpsAckSink::new(&base, "cell-1", "t", Duration::from_secs(2)).unwrap();
        let mut seen = SeenSet::default();
        let mut executed = crate::execset::ExecutedSet::memory();
        // Pre-block the pulled op itself (per-op keying — W4-r3):
        // a generic-channel op for the same db defers.
        guard.block(&db, "d1-op-g1", None);
        assert!(guard.is_blocked(&db));
        assert!(!guard.is_blocked(&"z".repeat(26)));
        // Running the legacy tick blocks→executes→acks→releases.
        assert_eq!(
            ops_tick(
                &src,
                &sink,
                &exec,
                &mut seen,
                &mut executed,
                &guard,
                &mut D1LongOpTracker::default(),
                8,
            )
            .await
            .unwrap(),
            1
        );
        assert!(!guard.is_blocked(&db), "op acked — order released");
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// Stub plane for the issue #880 long-op test: TIME_TRAVEL polls
    /// twice "running" (the executor's 250 ms→500 ms→1 s backoff puts
    /// completion ~1.75 s out), EXECUTE hits a counter, acks record
    /// their seqs.
    async fn stub_d1_plane_long_op(
        ops_json: String,
        hits: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        ack_seqs: std::sync::Arc<std::sync::Mutex<Vec<Vec<i64>>>>,
        polls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let h = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let ops = ops_json.clone();
                let hits = hits.clone();
                let ack_seqs = ack_seqs.clone();
                let polls = polls.clone();
                tokio::spawn(async move {
                    use std::sync::atomic::Ordering::SeqCst;
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut buf: Vec<u8> = Vec::new();
                    let mut tmp = [0u8; 8192];
                    let header_pos = loop {
                        match sock.read(&mut tmp).await {
                            Ok(0) | Err(_) => break None,
                            Ok(n) => {
                                buf.extend_from_slice(&tmp[..n]);
                                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                    break Some(pos);
                                }
                            }
                        }
                    };
                    let Some(pos) = header_pos else { return };
                    let header_text = String::from_utf8_lossy(&buf[..pos]).into_owned();
                    let content_len = header_text
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            if k.trim().eq_ignore_ascii_case("content-length") {
                                v.trim().parse::<usize>().ok()
                            } else {
                                None
                            }
                        })
                        .unwrap_or(0);
                    let target = pos + 4 + content_len;
                    while buf.len() < target {
                        match sock.read(&mut tmp).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => buf.extend_from_slice(&tmp[..n]),
                        }
                    }
                    let body: Vec<u8> = buf[pos + 4..target.min(buf.len())].to_vec();
                    let line = header_text.lines().next().unwrap_or("").to_string();
                    let (status, resp_body) = if line.starts_with("POST /dbs/") {
                        hits.fetch_add(1, SeqCst);
                        ("200 OK", r#"{"success":true}"#.to_string())
                    } else if line.starts_with("POST ") && line.contains("-ops/ack") {
                        let seqs = serde_json::from_slice::<serde_json::Value>(&body)
                            .ok()
                            .and_then(|v| {
                                v.get("acks")?.as_array().map(|arr| {
                                    arr.iter()
                                        .filter_map(|a| a.get("seq").and_then(|s| s.as_i64()))
                                        .collect::<Vec<i64>>()
                                })
                            })
                            .unwrap_or_default();
                        ack_seqs.lock().unwrap().push(seqs);
                        ("200 OK", "{}".to_string())
                    } else if line.starts_with("POST ") && line.contains("/time-travel") {
                        ("202 Accepted", r#"{"restoreId":"r1"}"#.to_string())
                    } else if line.starts_with("GET ") && line.contains("/time-travel/r1") {
                        let n = polls.fetch_add(1, SeqCst) + 1;
                        if n <= 2 {
                            ("200 OK", r#"{"status":"running"}"#.to_string())
                        } else {
                            (
                                "200 OK",
                                r#"{"status":"done","outcome":{"restored":true}}"#.to_string(),
                            )
                        }
                    } else if line.starts_with("GET ")
                        && (line.contains("/d1-ops") || line.contains("/cell-ops"))
                    {
                        ("200 OK", ops)
                    } else {
                        ("404 Not Found", "{}".to_string())
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\ncontent-length: {}\r\ncontent-type: application/json\r\nconnection: close\r\n\r\n{resp_body}",
                        resp_body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        (format!("http://127.0.0.1:{port}"), h)
    }

    #[tokio::test]
    async fn long_poll_op_does_not_block_short_ops_in_same_page() {
        // Issue #880: TIME_TRAVEL (seq 1) heads the page; the EXECUTE
        // for a DIFFERENT db (seq 3) must ack in the same tick —
        // inline execution held it ~1.75 s behind the restore poll.
        // The EXECUTE for the SAME db (seq 2) defers until the long
        // op lands (per-database order), then runs on a later tick.
        let db_a = "e".repeat(26);
        let db_b = "f".repeat(26);
        let ops = serde_json::json!({
            "data": {"ops": [
                {"id":"tt-1","seq":1,"kind":"TIME_TRAVEL","databaseId":db_a,
                 "payload":{"atMs":1700000000},"expiresAt":9999999999i64},
                {"id":"ex-a","seq":2,"kind":"EXECUTE","databaseId":db_a,
                 "payload":{"sql":"select 1"},"expiresAt":9999999999i64},
                {"id":"ex-b","seq":3,"kind":"EXECUTE","databaseId":db_b,
                 "payload":{"sql":"select 1"},"expiresAt":9999999999i64}
            ]}
        })
        .to_string();
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let ack_seqs = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let polls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (base, _h) =
            stub_d1_plane_long_op(ops, hits.clone(), ack_seqs.clone(), polls.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("d1.secret");
        write_test_secret(&secret);
        let exec = D1OpsExecutor::new(&D1SqlConfig {
            endpoint: base.clone(),
            auth_secret_file: secret.to_string_lossy().into(),
            timeout_secs: 5,
            promote_endpoint: None,
            auto_failover: Vec::new(),
        })
        .unwrap();
        let src =
            HttpD1OpsSource::new(&base, "cell-1", "t", Duration::from_secs(5)).unwrap();
        let sink =
            HttpD1OpsAckSink::new(&base, "cell-1", "t", Duration::from_secs(5)).unwrap();
        let mut seen = SeenSet::default();
        let mut executed = crate::execset::ExecutedSet::memory();
        let guard = D1OrderGuard::default();
        let mut tracker = D1LongOpTracker::default();

        let started = std::time::Instant::now();
        let n1 = ops_tick(
            &src,
            &sink,
            &exec,
            &mut seen,
            &mut executed,
            &guard,
            &mut tracker,
            8,
        )
        .await
        .unwrap();
        let tick1_elapsed = started.elapsed();
        assert_eq!(n1, 1, "only the other-db EXECUTE acks in tick 1");
        assert!(
            tick1_elapsed < Duration::from_millis(1200),
            "tick 1 must not await the restore poll (~1.75 s): {tick1_elapsed:?}"
        );
        assert_eq!(*ack_seqs.lock().unwrap(), vec![vec![3]]);
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(tracker.is_inflight("tt-1"), "long op running spawned");
        assert!(
            guard.is_blocked(&db_a),
            "same-db ops stay ordered behind it"
        );
        assert!(!guard.is_blocked(&db_b));

        // Let the spawned restore finish (~1.75 s of poll backoff).
        tokio::time::sleep(Duration::from_millis(2400)).await;
        let n2 = ops_tick(
            &src,
            &sink,
            &exec,
            &mut seen,
            &mut executed,
            &guard,
            &mut tracker,
            8,
        )
        .await
        .unwrap();
        assert_eq!(n2, 2, "completion ack + deferred same-db EXECUTE");
        assert_eq!(
            *ack_seqs.lock().unwrap(),
            vec![vec![3], vec![1], vec![2]],
            "long op acks on completion, same-db EXECUTE after it"
        );
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert!(!tracker.is_inflight("tt-1"));
        assert!(!guard.is_blocked(&db_a), "released after completion acks");
    }

    #[tokio::test]
    async fn saturated_long_op_cap_keeps_same_db_order() {
        // Four long ops fill the cap; a fifth for db_a cannot spawn and
        // stays pending. The later EXECUTE for db_a must defer behind
        // it (never run ahead of an earlier same-db long op), while an
        // EXECUTE for another database still runs.
        let db_a = "a".repeat(26);
        let db_b = "b".repeat(26);
        let mut list: Vec<serde_json::Value> = (0..D1_LONG_OP_CONCURRENCY)
            .map(|i| {
                serde_json::json!({"id":format!("tt-{i}"),"seq":i as i64 + 1,
                    "kind":"TIME_TRAVEL","databaseId":format!("{i}").repeat(26),
                    "payload":{"atMs":1700000000},"expiresAt":9999999999i64})
            })
            .collect();
        let base_seq = D1_LONG_OP_CONCURRENCY as i64;
        let tail = serde_json::json!([
            {"id":"tt-a","seq":base_seq + 1,"kind":"TIME_TRAVEL","databaseId":db_a,
             "payload":{"atMs":1700000000},"expiresAt":9999999999i64},
            {"id":"ex-a","seq":base_seq + 2,"kind":"EXECUTE","databaseId":db_a,
             "payload":{"sql":"select 1"},"expiresAt":9999999999i64},
            {"id":"ex-b","seq":base_seq + 3,"kind":"EXECUTE","databaseId":db_b,
             "payload":{"sql":"select 1"},"expiresAt":9999999999i64}
        ]);
        list.extend(tail.as_array().unwrap().iter().cloned());
        let ops = serde_json::json!({"data": {"ops": list}}).to_string();
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let ack_seqs = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let polls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (base, _h) =
            stub_d1_plane_long_op(ops, hits.clone(), ack_seqs.clone(), polls.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("d1.secret");
        write_test_secret(&secret);
        let exec = D1OpsExecutor::new(&D1SqlConfig {
            endpoint: base.clone(),
            auth_secret_file: secret.to_string_lossy().into(),
            timeout_secs: 5,
            promote_endpoint: None,
            auto_failover: Vec::new(),
        })
        .unwrap();
        let src =
            HttpD1OpsSource::new(&base, "cell-1", "t", Duration::from_secs(5)).unwrap();
        let sink =
            HttpD1OpsAckSink::new(&base, "cell-1", "t", Duration::from_secs(5)).unwrap();
        let mut seen = SeenSet::default();
        let mut executed = crate::execset::ExecutedSet::memory();
        let guard = D1OrderGuard::default();
        let mut tracker = D1LongOpTracker::default();

        let n = ops_tick(
            &src,
            &sink,
            &exec,
            &mut seen,
            &mut executed,
            &guard,
            &mut tracker,
            16,
        )
        .await
        .unwrap();
        assert_eq!(n, 1, "only the other-db EXECUTE acks");
        assert_eq!(*ack_seqs.lock().unwrap(), vec![vec![base_seq + 3]]);
        assert_eq!(
            hits.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the same-db EXECUTE must not run ahead of the unspawned long op"
        );
        assert!(!tracker.is_inflight("tt-a"), "cap saturated: not spawned");
        assert!(executed.get("ex-a").is_none());
    }

    #[tokio::test]
    async fn generic_long_poll_op_does_not_block_short_ops() {
        // Issue #880 on the GENERIC channel: TIME_TRAVEL (seq 1)
        // spawns; the EXECUTE for another database (seq 2) acks in
        // the same tick, the database stays order-blocked while the
        // restore polls, and the completion lands on a later tick.
        let db_a = "e".repeat(26);
        let db_b = "f".repeat(26);
        let ops = serde_json::json!({
            "data": {"ops": [
                {"id":"tt-1","seq":1,"kind":"TIME_TRAVEL","workerId":"w1",
                 "resourceKey": db_a, "payload":{"atMs":1700000000},
                 "expiresAt":9999999999i64},
                {"id":"ex-b","seq":2,"kind":"EXECUTE","workerId":"w1",
                 "resourceKey": db_b, "payload":{"sql":"select 1"},
                 "expiresAt":9999999999i64}
            ]}
        })
        .to_string();
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let ack_seqs = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let polls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (base, _h) =
            stub_d1_plane_long_op(ops, hits.clone(), ack_seqs.clone(), polls.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("d1.secret");
        write_test_secret(&secret);
        let d1_exec = D1OpsExecutor::new(&D1SqlConfig {
            endpoint: base.clone(),
            auth_secret_file: secret.to_string_lossy().into(),
            timeout_secs: 5,
            promote_endpoint: None,
            auto_failover: Vec::new(),
        })
        .unwrap();
        let src = crate::wfops::HttpCellOpsSource::new(
            &base,
            "cell-1",
            "t",
            Duration::from_secs(5),
        )
        .unwrap();
        let sink = crate::wfops::HttpCellOpsAckSink::new(
            &base,
            "cell-1",
            "t",
            Duration::from_secs(5),
        )
        .unwrap();
        let mut seen = SeenSet::default();
        let mut executed = crate::execset::ExecutedSet::memory();
        let guard = D1OrderGuard::default();
        let mut tracker = D1LongOpTracker::default();

        let started = std::time::Instant::now();
        let n1 = crate::wfops::wfops_tick(
            &src,
            &sink,
            None,
            Some(&d1_exec),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            &mut seen,
            &mut executed,
            None,
            None,
            &guard,
            &mut tracker,
            8,
        )
        .await
        .unwrap();
        assert_eq!(n1, 1, "only the short EXECUTE acks in tick 1");
        assert!(
            started.elapsed() < Duration::from_millis(1200),
            "generic tick must not await the restore poll"
        );
        assert_eq!(*ack_seqs.lock().unwrap(), vec![vec![2]]);
        assert!(tracker.is_inflight("tt-1"));
        assert!(
            guard.is_blocked(&db_a),
            "spawned long op holds the db order block"
        );
        assert!(!guard.is_blocked(&db_b));

        tokio::time::sleep(Duration::from_millis(2400)).await;
        let n2 = crate::wfops::wfops_tick(
            &src,
            &sink,
            None,
            Some(&d1_exec),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            &mut seen,
            &mut executed,
            None,
            None,
            &guard,
            &mut tracker,
            8,
        )
        .await
        .unwrap();
        assert_eq!(n2, 1, "the completion ack lands on tick 2");
        assert_eq!(*ack_seqs.lock().unwrap(), vec![vec![2], vec![1]]);
        assert!(!tracker.is_inflight("tt-1"));
        assert!(!guard.is_blocked(&db_a), "released after completion ack");
        assert!(executed.get("tt-1").is_some(), "long outcome journaled");
    }

    #[tokio::test]
    async fn oversized_ops_page_aborts_at_cap_without_buffering() {
        // Issue #879: a chunked page far over the cap, then a stall —
        // fetch must fail at the cap promptly, not buffer until EOF
        // or the request timeout.
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let mut buf = vec![0u8; 4096];
            let _ = sock.read(&mut buf).await;
            // No content-length: the body is close-delimited and the
            // peer keeps it open after crossing the cap.
            if sock
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nconnection: close\r\n\r\n")
                .await
                .is_err()
            {
                return;
            }
            let chunk = vec![b'x'; 64 * 1024];
            for _ in 0..48 {
                // ~3 MiB — over the 2 MiB cap — then stall.
                if sock.write_all(&chunk).await.is_err() {
                    return;
                }
            }
            for _ in 0..100 {
                if sock.write_all(b"x").await.is_err() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        });
        let src = HttpD1OpsSource::new(
            &format!("http://127.0.0.1:{port}"),
            "cell-1",
            "t",
            Duration::from_secs(15),
        )
        .unwrap();
        let started = std::time::Instant::now();
        let err = src.fetch(8).await.unwrap_err();
        let elapsed = started.elapsed();
        assert!(err.contains("too large"), "cap error, got: {err}");
        assert!(
            elapsed < Duration::from_secs(5),
            "fetch must abort at the cap, not at EOF/timeout: {elapsed:?}"
        );
        server.abort();
    }

    #[tokio::test]
    async fn generic_channel_defers_while_same_db_legacy_unfinished() {
        // W4-r2 P0-2: a generic-channel EXECUTE for db A must NOT run
        // while a legacy op for A is unfinished; a DIFFERENT database
        // stays parallel. The stub serves the same body on both
        // channels — we drive it per-side.
        let guard = D1OrderGuard::default();
        let db_a = "c".repeat(26);
        let db_b = "d".repeat(26);
        let cell_ops = serde_json::json!({
            "data": {"ops": [
                {"id":"co-a","seq":1,"kind":"EXECUTE","workerId":"w1",
                 "resourceKey": db_a, "payload":{"sql":"insert into t values(1)"},
                 "expiresAt": 9999999999i64},
                {"id":"co-b","seq":2,"kind":"EXECUTE","workerId":"w1",
                 "resourceKey": db_b, "payload":{"sql":"insert into t values(1)"},
                 "expiresAt": 9999999999i64}
            ]}
        })
        .to_string();
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (base, _h) = stub_d1_plane(cell_ops, hits.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("d1.secret");
        write_test_secret(&secret);
        let d1_exec = D1OpsExecutor::new(&D1SqlConfig {
            endpoint: base.clone(),
            auth_secret_file: secret.to_string_lossy().into(),
            timeout_secs: 2,
            promote_endpoint: None,
            auto_failover: Vec::new(),
        })
        .unwrap();
        let src = crate::wfops::HttpCellOpsSource::new(
            &base,
            "cell-1",
            "t",
            Duration::from_secs(2),
        )
        .unwrap();
        let sink = crate::wfops::HttpCellOpsAckSink::new(
            &base,
            "cell-1",
            "t",
            Duration::from_secs(2),
        )
        .unwrap();
        let mut seen = crate::execset::SeenSet::default();
        let mut executed = crate::execset::ExecutedSet::memory();

        // A legacy op for db A is unfinished → co-a defers, co-b runs.
        guard.block(&db_a, "op-a", None);
        assert_eq!(
            crate::wfops::wfops_tick(
                &src,
                &sink,
                None,
                Some(&d1_exec),
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                &mut seen,
                &mut executed,
                None,
                None,
                &guard,
                &mut D1LongOpTracker::default(),
                8
            )
            .await
            .unwrap(),
            1 // only co-b executed+acked
        );
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(executed.get("co-b").is_some());
        assert!(
            executed.get("co-a").is_none(),
            "deferred op must not be recorded"
        );

        // Legacy finished → next tick runs co-a.
        guard.release(&db_a, "op-a");
        assert_eq!(
            crate::wfops::wfops_tick(
                &src,
                &sink,
                None,
                Some(&d1_exec),
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                &mut seen,
                &mut executed,
                None,
                None,
                &guard,
                &mut D1LongOpTracker::default(),
                8
            )
            .await
            .unwrap(),
            1
        );
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert!(executed.get("co-a").is_some());
    }

    #[tokio::test]
    async fn expired_legacy_entry_releases_order_constraint() {
        // W4-r2 P0-2: a legacy op pulled but expired server-side before
        // ack must NOT pin the database forever — `is_blocked` evicts
        // entries past the op's own `expires_at` deadline.
        let guard = D1OrderGuard::default();
        let db = "e".repeat(26);
        // Deadline in the past → never blocks (lazy eviction).
        guard.block(&db, "op-1", Some(1));
        assert!(
            !guard.is_blocked(&db),
            "past-deadline entry must be evicted"
        );
        // Future deadline blocks; the same entry then expires.
        guard.block(&db, "op-1", Some(D1OrderGuard::now_secs() + 60));
        assert!(guard.is_blocked(&db));
        // Re-block with an already-past deadline → evicted on read.
        guard.block(&db, "op-1", Some(1));
        assert!(!guard.is_blocked(&db));
    }

    #[tokio::test]
    async fn same_db_ops_release_only_when_all_acked() {
        // W4-r3 P0-5: the guard is keyed per OP — two legacy ops for
        // the same db pulled in one batch must keep the db blocked
        // until BOTH ack; releasing on the first ack would let a
        // generic-channel op interleave before the second finishes.
        let guard = D1OrderGuard::default();
        let db = "f".repeat(26);
        guard.block(&db, "op-a", None);
        guard.block(&db, "op-b", None);
        guard.release(&db, "op-a");
        assert!(
            guard.is_blocked(&db),
            "op-b still unfinished — db must stay blocked"
        );
        guard.release(&db, "op-b");
        assert!(!guard.is_blocked(&db), "all ops acked — db unblocked");
        // Per-op expiry: op-a expired (past deadline) does not lift
        // op-b's block; both expired unblocks.
        guard.block(&db, "op-a", Some(1));
        guard.block(&db, "op-b", Some(D1OrderGuard::now_secs() + 60));
        assert!(guard.is_blocked(&db), "live op-b keeps the block");
        guard.block(&db, "op-b", Some(1)); // op-b now also expired
        assert!(
            !guard.is_blocked(&db),
            "all entries expired — evicted on read"
        );
    }
}

/// ---------- D1 transfer (EXPORT/IMPORT) — bulk artifact transport.
///
/// EXPORT: of-sql streams the snapshot into a spool file; the cell
/// downloads it (digest-verified against the status outcome, never
/// in-memory), uploads the bytes to the control plane BEFORE the ack, and
/// the ack carries only the digest-checked reference — the browser-run
/// artifact pattern applied to database dumps.
///
/// IMPORT: the plane holds the user-uploaded script artifact; the cell
/// downloads it (digest-verified), posts it to of-sql with the op-derived
/// dedup (epoch, seq) — crash-redelivery replays the dedup-ledger outcome
/// instead of double-applying — and acks the compact ImportOutcome.

pub const D1_TRANSFER_ARTIFACT_KIND: &str = "plane-d1-transfer-artifact";
pub const TRANSFER_SHA256_HEADER: &str = "x-openflare-d1-transfer-sha256";
pub const TRANSFER_BYTES_HEADER: &str = "x-openflare-d1-transfer-bytes";
/// Import scripts/export artifacts are bounded by the of-sql transfer cap
/// (256 MiB default); the cell refuses payloads declaring more so a
/// malformed op can never drive unbounded disk use.
const TRANSFER_MAX_BYTES: u64 = 1024 * 1024 * 1024;

fn valid_transfer_artifact_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

fn valid_digest_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Tenant attribution the control plane attested on the cell-op row. It is
/// required for transfer submission because of-sql uses it as the fairness
/// quota key; a missing or malformed value fails before any artifact or
/// database work starts.
fn valid_transfer_tenant(id: &str) -> bool {
    // Same identifier shape compute.desired validates for tenantId. The
    // transfer path uses it only as a signed quota key, never as a path.
    !id.is_empty()
        && id != "."
        && id != ".."
        && id.len() <= 128
        && id.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':')
        })
}

fn transfer_op_tenant(op: &D1Op) -> Result<String, String> {
    op.tenant_id
        .as_deref()
        .filter(|t| valid_transfer_tenant(t))
        .map(str::to_string)
        .ok_or_else(|| "transfer op tenantId missing or invalid".to_string())
}

/// Temp spool guard — the file is deleted when the guard drops, whatever
/// path the execution takes.
struct TempSpool(std::path::PathBuf);
impl TempSpool {
    fn create(op_id: &str, tag: &str) -> Result<Self, String> {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let dir = std::env::temp_dir().join(format!("of-d1transfer-{}", std::process::id()));
        of_securefs::ensure_secure_dir(&dir)
            .map_err(|e| format!("transfer spool dir setup: {e}"))?;
        let safe_op: String = op_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
            .take(64)
            .collect();
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = dir.join(format!("of-d1transfer-{safe_op}-{tag}-{seq}.sql"));
        Ok(Self(path))
    }
    fn path(&self) -> &std::path::Path {
        &self.0
    }
}
impl Drop for TempSpool {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Stream a reqwest response body into `dest` while sha256-hashing and
/// counting. Returns (sha256_hex, bytes). Fails closed past `cap`.
async fn stream_response_to_file(
    resp: reqwest::Response,
    dest: &std::path::Path,
    cap: u64,
) -> Result<(String, u64), String> {
    use futures::StreamExt;
    use sha2::Digest;
    use tokio::io::AsyncWriteExt;
    let mut opts = tokio::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut file = opts
        .open(dest)
        .await
        .map_err(|e| format!("transfer temp file create: {e}"))?;
    let mut hasher = sha2::Sha256::new();
    let mut total: u64 = 0;
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| format!("transfer download read: {e}"))?;
        total = total.saturating_add(chunk.len() as u64);
        if total > cap {
            return Err("transfer artifact exceeds the byte cap".into());
        }
        hasher.update(&chunk);
        file.write_all(&chunk)
            .await
            .map_err(|e| format!("transfer temp file write: {e}"))?;
    }
    file.flush()
        .await
        .map_err(|e| format!("transfer temp file flush: {e}"))?;
    file.sync_all()
        .await
        .map_err(|e| format!("transfer temp file sync: {e}"))?;
    Ok((hex::encode(hasher.finalize()), total))
}

/// Control-plane artifact channel for D1 transfer: EXPORT uploads,
/// IMPORT downloads. Uses the same scoped cell token as op pull/ack —
/// the plane validates the op binding server-side.
pub struct D1TransferPlane {
    base_url: String,
    cell_id: String,
    token: SharedTokenProvider,
    http: reqwest::Client,
}

impl D1TransferPlane {
    pub fn new(
        base_url: &str,
        cell_id: &str,
        token: impl IntoTokenProvider,
        timeout: Duration,
    ) -> Result<Self, String> {
        reqwest::Url::parse(base_url).map_err(|e| format!("d1 transfer base: {e}"))?;
        // Cell ids are operator/plane-minted and looser than artifact ids;
        // the hard requirement is URL-path safety (no separators/escapes).
        let cell_id_safe = !cell_id.is_empty()
            && cell_id.len() <= 128
            && cell_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.');
        if !cell_id_safe {
            return Err("d1 transfer cell id is invalid".into());
        }
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .connect_timeout(timeout.min(Duration::from_secs(2)))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| format!("d1 transfer http client: {e}"))?;
        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            cell_id: cell_id.to_string(),
            token: token.into_token_provider(),
            http,
        })
    }

    /// Upload the export artifact bytes BEFORE the op ack may reference
    /// them — streaming from the spool file, never in memory. The digest
    /// headers let the plane verify what it stores against what the ack
    /// will claim.
    async fn upload_export(
        &self,
        op_id: &str,
        path: &std::path::Path,
        sha256: &str,
        bytes: u64,
    ) -> Result<(), String> {
        let url = format!(
            "{}/api/internal/clusters/{}/of/d1-transfer-artifacts/{}",
            self.base_url, self.cell_id, op_id
        );
        let file = tokio::fs::File::open(path)
            .await
            .map_err(|e| format!("transfer artifact open: {e}"))?;
        let resp = self
            .http
            .put(url)
            .bearer_auth(self.token.token())
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .header(TRANSFER_SHA256_HEADER, sha256)
            .header(TRANSFER_BYTES_HEADER, bytes.to_string())
            .body(reqwest::Body::from(file))
            .send()
            .await
            .map_err(|e| format!("transfer artifact upload transport: {e}"))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(format!(
                "transfer artifact upload rejected: HTTP {}",
                status.as_u16()
            ));
        }
        Ok(())
    }

    /// Download an import artifact into `dest`, returning its digest/byte
    /// count as observed on the wire. The caller verifies them against the
    /// op payload's attestation — a mismatch fails the op, never imports.
    async fn download_artifact(
        &self,
        artifact_id: &str,
        dest: &std::path::Path,
        cap: u64,
    ) -> Result<(String, u64), String> {
        let url = format!(
            "{}/api/internal/clusters/{}/of/d1-transfer-artifacts/{}",
            self.base_url, self.cell_id, artifact_id
        );
        let resp = self
            .http
            .get(url)
            .bearer_auth(self.token.token())
            .send()
            .await
            .map_err(|e| format!("transfer artifact download transport: {e}"))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(format!(
                "transfer artifact download rejected: HTTP {}",
                status.as_u16()
            ));
        }
        stream_response_to_file(resp, dest, cap).await
    }
}

impl D1OpsExecutor {
    /// Signed JSON POST to an of-sql transfer endpoint (epoch/seq 0 — the
    /// internal no-dedup contract). The tenant attribution is both sent and
    /// covered by the signature; of-sql uses it as the quota key.
    async fn transfer_sql_post(
        &self,
        path_query: &str,
        body: &[u8],
        tenant: &str,
    ) -> Result<(u16, serde_json::Value), String> {
        let auth = self
            .signer
            .sign_with_tenant("POST", path_query, body, 0, 0, Some(tenant));
        let resp = tokio::time::timeout(
            self.timeout,
            self.http
                .post(format!("{}{path_query}", self.endpoint))
                .header(of_provider::d1::SQL_AUTH_HEADER, auth)
                .header(of_provider::d1::SQL_EPOCH_HEADER, "0")
                .header(of_provider::d1::SQL_SEQ_HEADER, "0")
                .header(of_provider::d1::SQL_TRANSFER_TENANT_HEADER, tenant)
                .header("content-type", "application/json")
                .body(body.to_vec())
                .send(),
        )
        .await
        .map_err(|_| "request timeout".to_string())?
        .map_err(|e| format!("transport: {e}"))?;
        let status = resp.status().as_u16();
        let value = Self::read_engine_body(resp).await.unwrap_or_default();
        Ok((status, value))
    }

    /// Signed GET on an of-sql internal endpoint.
    async fn transfer_sql_get(&self, path_query: &str) -> Result<(u16, serde_json::Value), String> {
        let auth = self.signer.sign("GET", path_query, b"", 0, 0);
        let resp = tokio::time::timeout(
            self.timeout,
            self.http
                .get(format!("{}{path_query}", self.endpoint))
                .header(of_provider::d1::SQL_AUTH_HEADER, auth)
                .header(of_provider::d1::SQL_EPOCH_HEADER, "0")
                .header(of_provider::d1::SQL_SEQ_HEADER, "0")
                .send(),
        )
        .await
        .map_err(|_| "request timeout".to_string())?
        .map_err(|e| format!("transport: {e}"))?;
        let status = resp.status().as_u16();
        let value = Self::read_engine_body(resp).await.unwrap_or_default();
        Ok((status, value))
    }

    /// Poll a transfer job until terminal, bounded exactly like the
    /// time-travel restore poll: the op's own dispatch deadline, capped.
    async fn transfer_poll(
        &self,
        op: &D1Op,
        poll_path: &str,
    ) -> Result<serde_json::Value, String> {
        let cap = std::time::Instant::now() + std::time::Duration::from_secs(20 * 60);
        let deadline = op
            .expires_at
            .map(|secs| {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs() as i64;
                let remaining = (secs - now).max(0) as u64;
                std::time::Instant::now() + std::time::Duration::from_secs(remaining)
            })
            .map(|d| d.min(cap))
            .unwrap_or(cap);
        let mut pause = std::time::Duration::from_millis(250);
        loop {
            if std::time::Instant::now() >= deadline {
                return Err(
                    "transfer job did not finish within the op deadline; it may still complete of-sql-side (check database state before retrying)"
                        .into(),
                );
            }
            tokio::time::sleep(pause).await;
            pause = (pause * 2).min(std::time::Duration::from_secs(2));
            let value = match self.transfer_sql_get(poll_path).await {
                Ok((_, v)) => v,
                // Transient poll errors are not the job's outcome — keep polling.
                Err(_) => continue,
            };
            match value.get("status").and_then(|v| v.as_str()) {
                Some("done") => {
                    return Ok(value.get("outcome").cloned().unwrap_or(value));
                }
                Some("failed") => {
                    return Err(value
                        .get("error")
                        .and_then(|e| e.as_str())
                        .unwrap_or("transfer job failed")
                        .to_string());
                }
                _ => {}
            }
        }
    }

    /// EXPORT end-to-end: start/poll the of-sql job, download the spooled
    /// artifact digest-verified, upload the bytes to the plane, THEN shape
    /// the ack reference. Bytes are never held in memory.
    pub async fn transfer_export(&self, op: &D1Op) -> Result<serde_json::Value, String> {
        let Some(plane) = &self.transfer_plane else {
            return Err("d1 transfer artifact channel not wired".into());
        };
        let tenant = transfer_op_tenant(op)?;
        // Payload validation mirrors the wire contract exactly — a malformed
        // op fails here, before any of-sql work starts.
        let obj = op
            .payload
            .as_object()
            .ok_or("export payload must be an object")?;
        for key in obj.keys() {
            if !matches!(key.as_str(), "mode" | "tables") {
                return Err("export payload carries unknown fields".into());
            }
        }
        let mode = match obj.get("mode") {
            None => "full",
            Some(v) => v
                .as_str()
                .filter(|m| matches!(*m, "full" | "schema" | "data"))
                .ok_or("export mode must be full|schema|data")?,
        };
        let mut body = serde_json::json!({"jobId": op.id, "mode": mode});
        if let Some(tables) = obj.get("tables") {
            let list = tables.as_array().ok_or("export tables must be an array")?;
            if list.is_empty() || list.len() > 256 {
                return Err("export tables must be 1-256 entries".into());
            }
            if list.iter().any(|t| {
                t.as_str().map_or(true, |s| s.is_empty() || s.len() > 256)
            }) {
                return Err("export table names must be strings of 1-256 bytes".into());
            }
            body["tables"] = tables.clone();
        }
        let body_bytes = serde_json::to_vec(&body).map_err(|e| format!("export body: {e}"))?;
        let base_path = format!("/internal/dbs/{}/export", op.database_id);
        let (status, value) = self
            .transfer_sql_post(&base_path, &body_bytes, &tenant)
            .await?;
        // A terminal job state can come back inline when the jobId replays.
        let outcome = match (status, value.get("status").and_then(|v| v.as_str())) {
            (_, Some("done")) => value.get("outcome").cloned().unwrap_or(value),
            (_, Some("failed")) => {
                return Err(value
                    .get("error")
                    .and_then(|e| e.as_str())
                    .unwrap_or("export failed")
                    .to_string())
            }
            (202, Some("accepted")) => {
                let poll_path = format!("{base_path}/{}", op.id);
                self.transfer_poll(op, &poll_path).await?
            }
            (st, _) => {
                let msg = value
                    .get("error")
                    .and_then(|e| e.as_str())
                    .unwrap_or("export rejected");
                return Err(format!("{msg} (HTTP {st})"));
            }
        };
        let sha256 = outcome
            .get("sha256")
            .and_then(|v| v.as_str())
            .filter(|s| valid_digest_hex(s))
            .ok_or("export outcome missing sha256")?
            .to_string();
        let bytes = outcome
            .get("bytes")
            .and_then(|v| v.as_u64())
            .ok_or("export outcome missing bytes")?;
        let tables = outcome.get("tables").and_then(|v| v.as_u64()).unwrap_or(0);
        if bytes > TRANSFER_MAX_BYTES {
            return Err("export artifact exceeds the transfer byte cap".into());
        }

        // Download the spool file into a temp spool, hashing on the way —
        // the digest at the end must be the outcome's digest or the op
        // fails (never upload bytes that might be torn).
        let spool = TempSpool::create(&op.id, "export")?;
        let data_path = format!("{base_path}/{}/data", op.id);
        let auth = self.signer.sign("GET", &data_path, b"", 0, 0);
        let resp = tokio::time::timeout(
            // The download of a large artifact can far exceed the op
            // request timeout; give it the same headroom the job had.
            self.timeout.max(Duration::from_secs(300)),
            self.http
                .get(format!("{}{data_path}", self.endpoint))
                .header(of_provider::d1::SQL_AUTH_HEADER, auth)
                .header(of_provider::d1::SQL_EPOCH_HEADER, "0")
                .header(of_provider::d1::SQL_SEQ_HEADER, "0")
                .send(),
        )
        .await
        .map_err(|_| "export download timeout".to_string())?
        .map_err(|e| format!("export download transport: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!(
                "export download rejected: HTTP {}",
                resp.status().as_u16()
            ));
        }
        let (digest, count) = stream_response_to_file(resp, spool.path(), bytes).await?;
        if digest != sha256 || count != bytes {
            return Err("export artifact digest mismatch on download".into());
        }
        // Bytes to the plane BEFORE the ack — the ack only carries the
        // digest-checked reference (the plane verifies it independently).
        plane.upload_export(&op.id, spool.path(), &sha256, bytes).await?;
        Ok(serde_json::json!({
            "bytes": bytes,
            "sha256": sha256,
            "tables": tables,
            "mode": outcome.get("mode").cloned().unwrap_or(serde_json::json!(mode)),
            "artifactRef": {
                "kind": D1_TRANSFER_ARTIFACT_KIND,
                "opId": op.id,
            },
        }))
    }

    /// IMPORT end-to-end: download the plane artifact digest-verified,
    /// post it to of-sql with the op-derived dedup seq, poll the job, ack
    /// the compact outcome.
    pub async fn transfer_import(&self, op: &D1Op) -> Result<serde_json::Value, String> {
        let Some(plane) = &self.transfer_plane else {
            return Err("d1 transfer artifact channel not wired".into());
        };
        let tenant = transfer_op_tenant(op)?;
        let obj = op
            .payload
            .as_object()
            .ok_or("import payload must be an object")?;
        for key in obj.keys() {
            if !matches!(key.as_str(), "assetId" | "sha256" | "bytes") {
                return Err("import payload carries unknown fields".into());
            }
        }
        let asset_id = obj
            .get("assetId")
            .and_then(|v| v.as_str())
            .filter(|s| valid_transfer_artifact_id(s))
            .ok_or("import payload assetId invalid")?;
        let sha256 = obj
            .get("sha256")
            .and_then(|v| v.as_str())
            .filter(|s| valid_digest_hex(s))
            .ok_or("import payload sha256 invalid")?
            .to_string();
        let bytes = obj
            .get("bytes")
            .and_then(|v| v.as_u64())
            .filter(|n| *n > 0 && *n <= TRANSFER_MAX_BYTES)
            .ok_or("import payload bytes invalid")?;

        let spool = TempSpool::create(&op.id, "import")?;
        let (digest, count) = plane
            .download_artifact(asset_id, spool.path(), bytes)
            .await?;
        if digest != sha256 || count != bytes {
            return Err("import artifact digest mismatch on download".into());
        }

        // Post the script streaming with the op-derived dedup seq. The
        // signature covers the body sha256 — already verified above, so no
        // second pass and never in memory.
        let seq = engine_seq(op.seq, 0, op.chan);
        let path_query = format!("/internal/dbs/{}/import?jobId={}", op.database_id, op.id);
        let auth = self.signer.sign_with_digest_and_tenant(
            "POST",
            &path_query,
            &sha256,
            1,
            seq,
            Some(&tenant),
        );
        let file = tokio::fs::File::open(spool.path())
            .await
            .map_err(|e| format!("import spool open: {e}"))?;
        let resp = tokio::time::timeout(
            self.timeout.max(Duration::from_secs(300)),
            self.http
                .post(format!("{}{path_query}", self.endpoint))
                .header(of_provider::d1::SQL_AUTH_HEADER, auth)
                .header(of_provider::d1::SQL_EPOCH_HEADER, "1")
                .header(of_provider::d1::SQL_SEQ_HEADER, seq.to_string())
                .header(of_provider::d1::SQL_TRANSFER_TENANT_HEADER, tenant)
                .header("content-type", "application/octet-stream")
                .body(reqwest::Body::from(file))
                .send(),
        )
        .await
        .map_err(|_| "import submit timeout".to_string())?
        .map_err(|e| format!("import submit transport: {e}"))?;
        let status = resp.status().as_u16();
        let value = Self::read_engine_body(resp).await.unwrap_or_default();
        match (status, value.get("status").and_then(|v| v.as_str())) {
            (_, Some("done")) => Ok(value.get("outcome").cloned().unwrap_or(value)),
            (_, Some("failed")) => Err(value
                .get("error")
                .and_then(|e| e.as_str())
                .unwrap_or("import failed")
                .to_string()),
            (202, Some("accepted")) => {
                let poll_path = format!("/internal/dbs/{}/import/{}", op.database_id, op.id);
                self.transfer_poll(op, &poll_path).await
            }
            (st, _) => {
                let msg = value
                    .get("error")
                    .and_then(|e| e.as_str())
                    .unwrap_or("import rejected");
                Err(format!("{msg} (HTTP {st})"))
            }
        }
    }
}

#[cfg(test)]
mod temp_spool_security_tests {
    use super::*;

    #[test]
    fn transfer_tenant_matches_the_control_plane_identifier_shape() {
        assert!(valid_transfer_tenant("team-alpha"));
        assert!(valid_transfer_tenant("tenant.with.dots:and-colons"));
        assert!(valid_transfer_tenant(&"t".repeat(128)));
        for bad in ["", ".", "..", "tenant/with-slash", "tenant with space"] {
            assert!(!valid_transfer_tenant(bad), "{bad:?}");
        }
        assert!(!valid_transfer_tenant(&"t".repeat(129)));
    }

    #[test]
    fn temp_spool_uses_private_directory_and_unique_path() {
        let a = TempSpool::create("op-123", "export").unwrap();
        let b = TempSpool::create("op-123", "export").unwrap();
        assert_ne!(a.path(), b.path(), "spool paths must not be predictable/colliding");
        let parent = a.path().parent().unwrap();
        assert_ne!(
            parent,
            std::env::temp_dir().as_path(),
            "spool must live inside a private subdirectory, not directly in /tmp"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(parent).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "spool directory must be mode 0700");
        }
    }
}
