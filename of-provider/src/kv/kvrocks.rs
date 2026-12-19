//! Kvrocks (Redis-protocol) [`KvProvider`].
//!
//! Layout per `(tenantId, namespaceId)` — both segment-encoded so `:`/`/`
//! cannot be injected:
//! - `of:kv:{t}:{ns}:{key}` — HASH `{v: value bytes, e: expires_i64
//!   ascii, m: canonical metadata json}` (`e` absent → persistent, `m`
//!   absent → no metadata). One hash per key makes reads atomic: a single
//!   `HGETALL`/`HMGET` can never pair the value of one put with the
//!   metadata of another (the two-key layout could, since a pipeline is
//!   not atomic against other connections' `MULTI`s).
//! - `of:kx:{t}:{ns}` — ZSET lexicographic index of live keys (score 0).
//!   Every member has the same score, which is what makes
//!   `ZRANGEBYLEX` pagination well defined.
//! - `of:ke:{t}:{ns}` — ZSET expiry index of the same keys, score = the
//!   key's absolute expiry in unix ms. Persistent keys have no member
//!   here. The score lets the expiration sweep find dead members with
//!   `ZRANGEBYSCORE` instead of scanning every key.
//!
//! `put` rewrites the whole hash inside `MULTI/EXEC` (`DEL` first so a
//! stale `m`/`e` field or TTL never survives an overwrite); the lex and
//! expiry indexes are updated in the same transaction, so they can
//! never disagree with the stored `e` field. `delete` removes hash +
//! both index entries atomically. `list` walks the lex index with
//! `ZRANGEBYLEX` chunks, resolves `e`/`m` via `HMGET`, filters expiries
//! client-side, and `ZREM`s dead entries opportunistically in bounded
//! chunks.
//!
//! Bounds (#637): one `list` examines at most [`LIST_MAX_EXAMINED`]
//! index members and stops at the binding deadline, so a namespace full
//! of expired/dead members cannot turn a single request into an
//! unbounded scan. A bounded background sweep ([`KvrocksKvProvider::sweep_expired`])
//! reaps expired members from the expiry index, then advances a bounded
//! migration scan that gives members written by older releases (which
//! had no expiry index) their expiry entry and drops the ones whose
//! hash is already gone.
//!
//! Consistency: list is a best-effort snapshot — concurrent puts may or
//! may not appear; keyset semantics (`key > after`) guarantee a stable
//! resume point so pagination never skips committed keys on a quiescent
//! namespace.

use crate::context::BindingContext;
use crate::encoding::segment_encode;
use crate::error::ProviderError;
use crate::limits::{KV_MAX_KEY_BYTES, KV_MAX_LIST_LIMIT, KV_MAX_VALUE_BYTES};
use async_trait::async_trait;
use redis::aio::MultiplexedConnection;
use redis::{AsyncCommands, AsyncConnectionConfig, RedisError};
use std::time::Duration;

use super::{KvEntry, KvListPage, KvListRow, KvProvider, KvPutOptions};

const LIST_CHUNK: usize = 128;
/// #637: maximum index members one `list` call may inspect. Together
/// with the binding deadline this bounds a page request even when the
/// index is full of expired members whose hashes are already gone.
const LIST_MAX_EXAMINED: usize = LIST_CHUNK * 32;
/// #637: dead index members are removed while the page is built, in
/// batches of this size, so a request never accumulates the whole dead
/// set for one final `ZREM`.
const DEAD_FLUSH_CHUNK: usize = LIST_CHUNK;
/// `SCAN COUNT` hint for one sweep pass over the namespace indexes.
/// The per-index work limits are `sweepBatch` (see `sweep_expired`).
const SWEEP_SCAN_COUNT: usize = 256;
/// get_many phase-2 value fetch chunk (RV-R8 #4) — bounds both the
/// per-pipeline reply size and the worst-case fetch amplification.
const VALUE_CHUNK: usize = 16;
const META_NO_EXPIRY: i64 = -1;

/// The lex index key `of:kx:{t}:{n}` -> its entry-key prefix
/// `of:kv:{t}:{n}:`, used by the sweep scripts to check hashes.
fn entry_prefix_for_index(ikey: &str) -> Option<String> {
    ikey.strip_prefix("of:kx:")
        .map(|rest| format!("of:kv:{rest}:"))
}

/// `of:kx:{t}:{ns}` -> `of:ke:{t}:{ns}`, the matching expiry index.
fn expiry_index_for_index(ikey: &str) -> Option<String> {
    ikey.strip_prefix("of:kx:")
        .map(|rest| format!("of:ke:{rest}"))
}

const FIELD_VALUE: &[u8] = b"v";
const FIELD_EXPIRES: &[u8] = b"e";
const FIELD_META: &[u8] = b"m";

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

fn ns_parts(ctx: &BindingContext) -> (String, String) {
    match ctx.resource() {
        crate::context::BindingResource::KvNamespace { id } => {
            (segment_encode(ctx.tenant_id()), segment_encode(id))
        }
        _ => unreachable!("KvProvider invoked with non-KV resource"),
    }
}

fn entry_key(t: &str, n: &str, key: &[u8]) -> Vec<u8> {
    let mut out = format!("of:kv:{t}:{n}:").into_bytes();
    out.extend_from_slice(key);
    out
}

fn index_key(t: &str, n: &str) -> String {
    format!("of:kx:{t}:{n}")
}

/// Expiry index: same members as [`index_key`], score = absolute expiry
/// in unix ms. Persistent keys are absent.
fn expiry_index_key(t: &str, n: &str) -> String {
    format!("of:ke:{t}:{n}")
}

/// Validate stored canonical metadata bytes exactly like upstream's
/// `validate_stored_metadata` — bytes must be canonical JSON already.
fn validate_stored_metadata(metadata: &[u8]) -> Result<(), ProviderError> {
    let parsed: serde_json::Value =
        serde_json::from_slice(metadata).map_err(|_| ProviderError::KvCorrupt)?;
    if super::frame::canonical_metadata(&parsed).map_err(|_| ProviderError::KvCorrupt)? != metadata
    {
        return Err(ProviderError::KvCorrupt);
    }
    Ok(())
}

/// Fold one hash's `e`/`m`/`v` fields into a `KvEntry`. `v` missing →
/// corrupt; expired → `Ok(None)` by the caller's now-check.
fn entry_from_fields(
    value: Option<Vec<u8>>,
    expires_raw: Option<Vec<u8>>,
    meta: Option<Vec<u8>>,
) -> Result<KvEntry, ProviderError> {
    let Some(value) = value else {
        return Err(ProviderError::KvCorrupt);
    };
    let expires_at_ms = match expires_raw {
        Some(raw) => {
            let text = std::str::from_utf8(&raw).map_err(|_| ProviderError::KvCorrupt)?;
            let parsed: i64 = text.parse().map_err(|_| ProviderError::KvCorrupt)?;
            if parsed == META_NO_EXPIRY {
                None
            } else {
                Some(parsed)
            }
        }
        None => None,
    };
    if let Some(metadata) = &meta {
        validate_stored_metadata(metadata)?;
    }
    Ok(KvEntry {
        value,
        metadata_json: meta,
        expires_at_ms,
    })
}

fn map_redis(write: bool, error: &RedisError) -> ProviderError {
    // A connection-level failure on a mutation is ambiguous — the command
    // may have committed before the link dropped. Deterministic server
    // errors (the command was parsed and rejected) are known failures.
    if write && error.is_io_error() {
        ProviderError::KvResultUnknown
    } else {
        ProviderError::KvUnavailable
    }
}

/// RV-R71: minimum gap between two connect attempts after a failure, so
/// a down kvrocks costs one bounded dial per window, not one per request.
const RECONNECT_COOLDOWN: Duration = Duration::from_secs(1);

/// The client library caps connects at 1 s and replies at 500 ms by
/// default. Both bounds belong to this provider (`connect_timeout` and
/// `with_timeout`), so the library caps are off: a reply slower than
/// 500 ms must not turn into an unknown write outcome and a redial.
fn connection_config() -> AsyncConnectionConfig {
    AsyncConnectionConfig::new()
        .set_connection_timeout(None)
        .set_response_timeout(None)
}

#[derive(Debug)]
struct ManagedState {
    /// `(generation, connection)`; `None` = needs (re)connect.
    conn: Option<(u64, MultiplexedConnection)>,
    next_gen: u64,
    last_failure: Option<tokio::time::Instant>,
}

/// RV-R71: lazily connecting, self-healing connection source. A
/// `MultiplexedConnection` never reconnects by itself: after an IO error
/// every later command fails forever. Here an IO error / timeout drops
/// the slot (by generation, so a stale failure can't evict a fresh
/// connection) and the next call dials again, single-flight, bounded by
/// `connect_timeout`, and rate-limited by [`RECONNECT_COOLDOWN`].
#[derive(Debug)]
struct Managed {
    client: redis::Client,
    connect_timeout: Duration,
    state: tokio::sync::Mutex<ManagedState>,
}

#[derive(Debug)]
enum ConnSource {
    /// Caller-owned connection (tests, one-shot purge executor).
    Fixed(MultiplexedConnection),
    Managed(Box<Managed>),
}

impl Managed {
    async fn acquire(&self) -> Result<(u64, MultiplexedConnection), ProviderError> {
        let mut st = self.state.lock().await;
        if let Some((g, c)) = &st.conn {
            return Ok((*g, c.clone()));
        }
        if st
            .last_failure
            .is_some_and(|t| t.elapsed() < RECONNECT_COOLDOWN)
        {
            return Err(ProviderError::KvUnavailable);
        }
        let dial = tokio::time::timeout(
            self.connect_timeout,
            self.client
                .get_multiplexed_async_connection_with_config(&connection_config()),
        )
        .await;
        match dial {
            Ok(Ok(c)) => {
                st.next_gen += 1;
                let g = st.next_gen;
                st.conn = Some((g, c.clone()));
                st.last_failure = None;
                Ok((g, c))
            }
            Ok(Err(_)) | Err(_) => {
                st.last_failure = Some(tokio::time::Instant::now());
                tracing::warn!("kvrocks connect failed; will retry after cooldown");
                Err(ProviderError::KvUnavailable)
            }
        }
    }

    async fn invalidate(&self, generation: u64) {
        let mut st = self.state.lock().await;
        if st.conn.as_ref().is_some_and(|(g, _)| *g == generation) {
            st.conn = None;
            // No cooldown here: the first redial after a broken link is
            // immediate (so the single read retry can succeed); only a
            // FAILED dial starts the cooldown.
        }
    }
}

/// #637: per-process progress of the one-time legacy index migration.
/// Old releases wrote no expiry index, so each index is scanned once,
/// in bounded chunks between sweep passes. A restart simply scans again
/// (the migration is idempotent).
#[derive(Debug, Default)]
struct SweepProgress {
    /// Next lex member to examine per index key.
    cursors: std::collections::HashMap<String, Vec<u8>>,
    /// Index keys fully migrated by this process.
    complete: std::collections::HashSet<String>,
    /// Most-recently-touched migration keys. Namespace churn otherwise
    /// grows the two maps above forever; eviction only repeats the
    /// idempotent migration scan, never affects correctness.
    lru: std::collections::VecDeque<String>,
}

/// Migration progress retained per process. A long-lived provider can
/// serve many short-lived namespaces; the cap keeps that churn bounded.
/// Losing an entry is safe: the sweep scans the index again in bounded
/// chunks and the migration writes are idempotent.
const MIGRATION_PROGRESS_CAP: usize = 4096;

impl SweepProgress {
    fn lookup(&mut self, ikey: &str) -> (bool, Option<Vec<u8>>) {
        let known = self.complete.contains(ikey) || self.cursors.contains_key(ikey);
        if known {
            self.touch(ikey);
        }
        (
            self.complete.contains(ikey),
            self.cursors.get(ikey).cloned(),
        )
    }

    fn record(&mut self, ikey: &str, last: Option<Vec<u8>>) {
        match last {
            Some(cursor) => {
                self.cursors.insert(ikey.to_string(), cursor);
                self.complete.remove(ikey);
            }
            None => {
                self.cursors.remove(ikey);
                self.complete.insert(ikey.to_string());
            }
        }
        self.touch(ikey);
    }

    fn clear(&mut self, ikey: &str) {
        self.cursors.remove(ikey);
        self.complete.remove(ikey);
        self.lru.retain(|key| key != ikey);
    }

    fn touch(&mut self, ikey: &str) {
        self.lru.retain(|key| key != ikey);
        self.lru.push_back(ikey.to_string());
        while self.lru.len() > MIGRATION_PROGRESS_CAP {
            let Some(evicted) = self.lru.pop_front() else {
                break;
            };
            self.cursors.remove(&evicted);
            self.complete.remove(&evicted);
        }
    }
}

/// Redis-protocol KV provider for Kvrocks.
#[derive(Debug)]
pub struct KvrocksKvProvider {
    src: ConnSource,
    /// Per-command timeout.
    timeout: Duration,
    /// One bounded retry on idempotent reads only.
    retry_reads: bool,
    /// Progress of the legacy index migration (see [`SweepProgress`]).
    migration: std::sync::Mutex<SweepProgress>,
}

impl KvrocksKvProvider {
    /// Wrap an existing multiplexed connection.
    pub fn new(conn: MultiplexedConnection) -> Self {
        Self {
            src: ConnSource::Fixed(conn),
            timeout: Duration::from_secs(10),
            retry_reads: true,
            migration: std::sync::Mutex::new(SweepProgress::default()),
        }
    }

    /// RV-R71: lazy, reconnecting provider. Never dials at construction,
    /// so a kvrocks outage at startup does not take the whole provider
    /// (D1/R2/queues) down; KV calls fail closed with the retryable
    /// `KV_UNAVAILABLE` until the first successful dial.
    pub fn lazy(url: &str, connect_timeout: Duration) -> Result<Self, ProviderError> {
        let client = redis::Client::open(url).map_err(|_| ProviderError::KvUnavailable)?;
        Ok(Self {
            src: ConnSource::Managed(Box::new(Managed {
                client,
                connect_timeout,
                state: tokio::sync::Mutex::new(ManagedState {
                    conn: None,
                    next_gen: 0,
                    last_failure: None,
                }),
            })),
            timeout: Duration::from_secs(10),
            retry_reads: true,
            migration: std::sync::Mutex::new(SweepProgress::default()),
        })
    }

    /// RV-R71: real readiness probe — `PING` bounded by the command
    /// timeout (dials first if disconnected). The error carries only the
    /// fixed code; never the address or credentials.
    pub async fn probe(&self) -> Result<(), ProviderError> {
        self.run(false, |mut conn| async move {
            redis::cmd("PING").query_async::<String>(&mut conn).await
        })
        .await
        .map(|_| ())
    }

    async fn acquire(&self) -> Result<(u64, MultiplexedConnection), ProviderError> {
        match &self.src {
            ConnSource::Fixed(c) => Ok((0, c.clone())),
            ConnSource::Managed(m) => m.acquire().await,
        }
    }

    async fn invalidate(&self, generation: u64) {
        if let ConnSource::Managed(m) = &self.src {
            m.invalidate(generation).await;
        }
    }

    /// One attempt: acquire, run under the command timeout, and drop the
    /// connection on link-level failure so the next call redials.
    async fn attempt<T, F, Fut>(&self, write: bool, op: &F) -> Result<T, ProviderError>
    where
        F: Fn(MultiplexedConnection) -> Fut + Send,
        Fut: std::future::Future<Output = Result<T, RedisError>> + Send,
    {
        // Connect failure: nothing was sent, so even for writes the
        // outcome is known (KvUnavailable, safe to retry).
        let (generation, conn) = self.acquire().await?;
        match tokio::time::timeout(self.timeout, op(conn)).await {
            Ok(Ok(v)) => Ok(v),
            Ok(Err(e)) => {
                if e.is_connection_dropped() || e.is_io_error() {
                    self.invalidate(generation).await;
                }
                Err(map_redis(write, &e))
            }
            Err(_) => {
                self.invalidate(generation).await;
                Err(if write {
                    ProviderError::KvResultUnknown
                } else {
                    ProviderError::KvUnavailable
                })
            }
        }
    }

    /// Override the per-command timeout (default 10 s).
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Disable read retries (tests, strict single-flight deployments).
    pub fn without_read_retry(mut self) -> Self {
        self.retry_reads = false;
        self
    }

    async fn run<T, F, Fut>(&self, write: bool, op: F) -> Result<T, ProviderError>
    where
        F: Fn(MultiplexedConnection) -> Fut + Send,
        Fut: std::future::Future<Output = Result<T, RedisError>> + Send,
    {
        let outcome = self.attempt(write, &op).await;
        match outcome {
            Err(e) if !write && self.retry_reads => {
                tracing::warn!(code = e.code(), "kvrocks read failed; retrying once");
                self.attempt(write, &op).await
            }
            other => other,
        }
    }
}

impl KvrocksKvProvider {
    /// Connect to a kvrocks/redis URL with bounded connect + per-command
    /// timeouts — the constructor cell-controller's STORAGE_PURGE
    /// executor uses (redis stays inside this crate).
    pub async fn connect(
        url: &str,
        connect_timeout: Duration,
        command_timeout: Duration,
    ) -> Result<Self, ProviderError> {
        let client = redis::Client::open(url).map_err(|_| ProviderError::KvUnavailable)?;
        let conn = tokio::time::timeout(
            connect_timeout,
            client.get_multiplexed_async_connection_with_config(&connection_config()),
        )
        .await
        .map_err(|_| ProviderError::KvUnavailable)?
        .map_err(|_| ProviderError::KvUnavailable)?;
        Ok(Self::new(conn).with_timeout(command_timeout))
    }

    /// RV-R70: bounded purge of EVERY key under the namespace's physical
    /// prefix — `of:kv:{enc(t)}:{enc(ns)}:*` plus the `of:kx:{t}:{ns}`
    /// and `of:ke:{t}:{ns}` indexes.
    ///
    /// Work queue: one atomic script pops a bounded batch off the lex
    /// index and deletes each member's entry hash (the index doubles as a
    /// resumable work queue — no cursor state needed across ops).
    ///
    /// Completeness witness: `put` writes the entry hash and its index
    /// member in one `MULTI`, `delete` removes both in one `MULTI`, and
    /// the drain below removes them in one script, so a live entry hash
    /// written through this provider always has its index member. An
    /// empty drain therefore proves the namespace holds no live key, and
    /// `complete` is true only after that clean drain; a budget cut
    /// always reports `complete:false`.
    ///
    /// #673: the old phase 2 ran `SCAN MATCH of:kv:{t}:{n}:*` to look
    /// for entry hashes that had lost their index member. `SCAN MATCH`
    /// filters server-side, so the pass walked the whole shared keyspace
    /// and could not be bounded by `max_keys`: purging an empty
    /// namespace cost O(all keys) round trips. Nothing short of that
    /// full traversal can prove that no unindexed hash exists, so the
    /// scan is gone; a purge never enumerates the shared keyspace. An
    /// entry hash whose index member was removed out of band (manual
    /// administration or a restore that carried entry keys without their
    /// index) is not visible to the drain, so it survives the purge; a
    /// bounded background sweep, not a per-op keyspace walk, is the right
    /// place to reclaim it.
    ///
    /// Boundary safety: `segment_encode` cannot emit `:`, so
    /// `of:kv:{t}:{ns}:` never prefixes a sibling namespace's keys
    /// (`…:a:` ≠ `…:ab:`). One drain script call covers at most
    /// `min(max_keys, PURGE_CHUNK)` members, so the whole pass is bounded
    /// by `max_keys`; every command goes through the per-command timeout
    /// in `run`.
    pub async fn purge_namespace(
        &self,
        tenant_id: &str,
        namespace_id: &str,
        max_keys: usize,
    ) -> Result<crate::purge::PurgeOutcome, ProviderError> {
        if !crate::purge::valid_kv_purge_id(namespace_id)
            || !crate::purge::valid_purge_tenant(tenant_id)
            || max_keys == 0
        {
            return Err(ProviderError::KvInvalidOptions);
        }
        let t = segment_encode(tenant_id);
        let n = segment_encode(namespace_id);
        let ikey = index_key(&t, &n);
        let prefix = format!("of:kv:{t}:{n}:");
        let mut deleted = 0u64;
        // Index-driven drain: one atomic script pops a bounded batch off
        // the lex index and deletes each member's entry hash. Pop and
        // delete must not be split across round trips — the drained index
        // is now the only completeness witness (#673), so a failure
        // between the two would leave an unindexed hash behind forever.
        loop {
            if deleted as usize >= max_keys {
                return Ok(crate::purge::PurgeOutcome {
                    deleted,
                    complete: false,
                });
            }
            let want = (max_keys - deleted as usize).min(PURGE_CHUNK);
            let drained: i64 = self
                .run(true, {
                    let ikey = ikey.clone();
                    let prefix = prefix.clone();
                    move |mut conn| {
                        let ikey = ikey.clone();
                        let prefix = prefix.clone();
                        async move {
                            redis::cmd("EVAL")
                                .arg(PURGE_DRAIN_SCRIPT)
                                .arg(1)
                                .arg(&ikey)
                                .arg(&prefix)
                                .arg(want)
                                .query_async::<i64>(&mut conn)
                                .await
                        }
                    }
                })
                .await?;
            let drained = usize::try_from(drained.max(0)).unwrap_or(0);
            if drained == 0 {
                break;
            }
            deleted += drained as u64;
        }
        // After the drain — the expiry index is derived from the hashes;
        // nothing under the namespace is live, so drop it instead of
        // leaving scores behind after a completed purge. No `SCAN`
        // follows (#673): the drained index is the completeness witness,
        // and a shared-keyspace scan would be unbounded.
        let eikey = expiry_index_key(&t, &n);
        self.run(true, move |mut conn| {
            let eikey = eikey.clone();
            async move { conn.del::<_, usize>(&eikey).await }
        })
        .await?;
        // The namespace is gone. Its migration completion must not leak
        // into a later namespace that happens to reuse the same index key.
        self.migration
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear(&ikey);
        Ok(crate::purge::PurgeOutcome {
            deleted,
            complete: true,
        })
    }

    /// #637: bounded reclaim of expired index members.
    ///
    /// One pass walks every `of:kx:*` index with `SCAN`. For each index
    /// it first reaps at most `max_per_index` expired members from the
    /// expiry index, then advances the one-time legacy migration by one
    /// bounded lex chunk. Work is therefore bounded by the number of
    /// indexes and `max_per_index`, never by the number of expired keys
    /// in one namespace. A failing index is counted in
    /// [`KvrocksSweepReport::failed`] and retried next pass; only a
    /// `SCAN` failure fails the pass.
    pub async fn sweep_expired(
        &self,
        max_per_index: usize,
    ) -> Result<KvrocksSweepReport, ProviderError> {
        let limit = i64::try_from(max_per_index).map_err(|_| ProviderError::KvInvalidOptions)?;
        if limit == 0 {
            return Err(ProviderError::KvInvalidOptions);
        }
        let cutoff = now_ms();
        let mut cursor = 0u64;
        let mut report = KvrocksSweepReport::default();
        loop {
            let (next, keys): (u64, Vec<String>) = self
                .run(false, move |mut conn| async move {
                    redis::cmd("SCAN")
                        .arg(cursor)
                        .arg("MATCH")
                        .arg("of:kx:*")
                        .arg("COUNT")
                        .arg(SWEEP_SCAN_COUNT)
                        .query_async(&mut conn)
                        .await
                })
                .await?;
            for ikey in keys {
                let Some(prefix) = entry_prefix_for_index(&ikey) else {
                    continue;
                };
                let Some(eikey) = expiry_index_for_index(&ikey) else {
                    continue;
                };
                report.indexes += 1;
                // Phase 1: reaped members are known expired, so drop
                // them from both indexes in one atomic script (a
                // concurrent put that refreshes a member updates its
                // expiry score, which makes it fall outside the range).
                let reap_ikey = ikey.clone();
                let reap_eikey = eikey.clone();
                let reaped: Result<i64, ProviderError> = self
                    .run(true, move |mut conn| {
                        let ikey = reap_ikey.clone();
                        let eikey = reap_eikey.clone();
                        async move {
                            redis::cmd("EVAL")
                                .arg(SWEEP_REAP_SCRIPT)
                                .arg(2)
                                .arg(&ikey)
                                .arg(&eikey)
                                .arg(cutoff)
                                .arg(limit)
                                .query_async::<i64>(&mut conn)
                                .await
                        }
                    })
                    .await;
                match reaped {
                    Ok(n) => report.reaped = report.reaped.saturating_add(n.max(0) as u64),
                    Err(_) => {
                        report.failed += 1;
                        continue;
                    }
                }
                // Phase 2: migrate members written before the expiry
                // index existed. One bounded chunk per index per pass.
                let (done, after) = {
                    let mut progress = self.migration.lock().unwrap_or_else(|e| e.into_inner());
                    progress.lookup(&ikey)
                };
                if done {
                    continue;
                }
                let min: Vec<u8> = match &after {
                    // Cursor is the last member examined; resume after it.
                    Some(c) => {
                        let mut min = Vec::with_capacity(c.len() + 1);
                        min.push(b'(');
                        min.extend_from_slice(c);
                        min
                    }
                    None => b"-".to_vec(),
                };
                let migrate_ikey = ikey.clone();
                let migrate_eikey = eikey.clone();
                let result: Result<(i64, String), ProviderError> = self
                    .run(true, move |mut conn| {
                        let ikey = migrate_ikey.clone();
                        let eikey = migrate_eikey.clone();
                        let prefix = prefix.clone();
                        let min = min.clone();
                        async move {
                            redis::cmd("EVAL")
                                .arg(SWEEP_MIGRATE_SCRIPT)
                                .arg(2)
                                .arg(&ikey)
                                .arg(&eikey)
                                .arg(&prefix)
                                .arg(cutoff)
                                .arg(limit)
                                .arg(&min)
                                .query_async::<(i64, String)>(&mut conn)
                                .await
                        }
                    })
                    .await;
                match result {
                    Ok((removed, last)) => {
                        report.reaped = report
                            .reaped
                            .saturating_add(u64::try_from(removed).unwrap_or(0));
                        let mut progress = self.migration.lock().unwrap_or_else(|e| e.into_inner());
                        if last.is_empty() {
                            progress.record(&ikey, None);
                        } else {
                            progress.record(&ikey, Some(last.into_bytes()));
                        }
                    }
                    Err(_) => report.failed += 1,
                }
            }
            if next == 0 {
                return Ok(report);
            }
            cursor = next;
        }
    }
}

/// Outcome of one [`KvrocksKvProvider::sweep_expired`] pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KvrocksSweepReport {
    /// Namespace indexes visited.
    pub indexes: u64,
    /// Dead or expired index members removed.
    pub reaped: u64,
    /// Indexes whose sweep script failed and will be retried next pass.
    pub failed: u64,
}

/// #637: phase 1, bounded and atomic. Expired members are removed from
/// the expiry index and the lex index together. A concurrent put is
/// serialized with the script and rewrites both indexes in its own
/// `MULTI`, so it either runs before the script (and its new score is
/// outside the expired range) or after it (and both rows are re-added).
const SWEEP_REAP_SCRIPT: &str = r#"
local ikey = KEYS[1]
local ekey = KEYS[2]
local cutoff = tonumber(ARGV[1])
local limit = tonumber(ARGV[2])
local removed = 0
local expired = redis.call('ZRANGEBYSCORE', ekey, '-inf', cutoff, 'LIMIT', 0, limit)
for _, member in ipairs(expired) do
  redis.call('ZREM', ekey, member)
  redis.call('ZREM', ikey, member)
  removed = removed + 1
end
return removed
"#;

/// #637: phase 2, bounded legacy migration. Older releases kept the
/// expiry only in the hash, so one lex chunk per pass adopts live
/// expiring members into the expiry index and drops members whose hash
/// is gone or already expired. The next cursor is the last member
/// examined; an empty last member means the index is fully migrated.
///
/// The hash read and both index writes happen inside the script, so a
/// concurrent put cannot leave a stale score behind: the script sees the
/// old hash and writes its score, or the put runs later and overwrites
/// both the hash and the score.
const SWEEP_MIGRATE_SCRIPT: &str = r#"
local ikey = KEYS[1]
local ekey = KEYS[2]
local prefix = ARGV[1]
local cutoff = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local min = ARGV[4]
local removed = 0
local last = ''
local members = redis.call('ZRANGEBYLEX', ikey, min, '+', 'LIMIT', 0, limit)
for _, member in ipairs(members) do
  last = member
  local expires = redis.call('HGET', prefix .. member, 'e')
  if not expires then
    redis.call('ZREM', ikey, member)
    redis.call('ZREM', ekey, member)
    removed = removed + 1
  else
    local at = tonumber(expires)
    if at == nil then
      redis.call('ZREM', ikey, member)
      redis.call('ZREM', ekey, member)
      removed = removed + 1
    elseif at < 0 then
      redis.call('ZREM', ekey, member)
    elseif at <= cutoff then
      redis.call('ZREM', ikey, member)
      redis.call('ZREM', ekey, member)
      removed = removed + 1
    else
      redis.call('ZADD', ekey, expires, member)
    end
  end
end
if #members < limit then
  last = ''
end
return {removed, last}
"#;

/// Purge chunk — members drained per script call.
const PURGE_CHUNK: usize = 256;

/// RV-R70/#673: one atomic purge chunk. Pops up to `want` members off
/// the lex index and deletes each member's entry hash in the same script,
/// so an interrupted pass can never pop index rows while leaving their
/// hashes behind (the drained index is the completeness witness, and no
/// keyspace scan follows it up anymore). `ZRANGEBYLEX`/`ZREM`/`DEL` are
/// the same commands the sweep scripts use; the lex index has score 0 for
/// every member, so the lex range covers it exactly.
const PURGE_DRAIN_SCRIPT: &str = r#"
local ikey = KEYS[1]
local prefix = ARGV[1]
local want = tonumber(ARGV[2])
local members = redis.call('ZRANGEBYLEX', ikey, '-', '+', 'LIMIT', 0, want)
if #members == 0 then
  return 0
end
for _, member in ipairs(members) do
  redis.call('ZREM', ikey, member)
  redis.call('DEL', prefix .. member)
end
return #members
"#;

#[async_trait]
impl KvProvider for KvrocksKvProvider {
    async fn get(
        &self,
        ctx: &BindingContext,
        key: &[u8],
    ) -> Result<Option<KvEntry>, ProviderError> {
        let (t, n) = ns_parts(ctx);
        self.get_scoped(&t, &n, key).await
    }

    async fn get_many(
        &self,
        ctx: &BindingContext,
        keys: &[Vec<u8>],
    ) -> Result<Vec<Option<KvEntry>>, ProviderError> {
        let (t, n) = ns_parts(ctx);
        self.get_many_scoped(&t, &n, keys).await
    }

    async fn put(
        &self,
        ctx: &BindingContext,
        key: &[u8],
        value: &[u8],
        options: &KvPutOptions,
    ) -> Result<(), ProviderError> {
        let (t, n) = ns_parts(ctx);
        self.put_scoped(&t, &n, key, value, options).await
    }

    async fn delete(&self, ctx: &BindingContext, key: &[u8]) -> Result<(), ProviderError> {
        let (t, n) = ns_parts(ctx);
        self.delete_scoped(&t, &n, key).await
    }

    async fn list(
        &self,
        ctx: &BindingContext,
        prefix: &str,
        after: Option<&[u8]>,
        limit: u16,
    ) -> Result<KvListPage, ProviderError> {
        let (t, n) = ns_parts(ctx);
        self.list_scoped(&t, &n, prefix, after, limit, ctx.deadline())
            .await
    }
}

impl KvrocksKvProvider {
    /// KV1: `(tenant, namespace)`-scoped data-plane methods behind
    /// [`KvDataBackend`]. The op channel carries namespace-scope (no
    /// binding context exists for an unbound namespace) — callers
    /// validate ids via `purge::valid_*` and we segment-encode both
    /// before they ever reach a physical key.
    async fn get_scoped(
        &self,
        t: &str,
        n: &str,
        key: &[u8],
    ) -> Result<Option<KvEntry>, ProviderError> {
        let ekey = entry_key(t, n, key);
        // HMGET v e m — one command, atomic snapshot of all three fields.
        let fields: Vec<Option<Vec<u8>>> = self
            .run(false, move |mut conn| {
                let ekey = ekey.clone();
                async move {
                    conn.hmget(&ekey, (FIELD_VALUE, FIELD_EXPIRES, FIELD_META))
                        .await
                }
            })
            .await?;
        if fields.iter().all(Option::is_none) {
            return Ok(None);
        }
        let entry = entry_from_fields(
            fields.first().cloned().flatten(),
            fields.get(1).cloned().flatten(),
            fields.get(2).cloned().flatten(),
        )?;
        if entry.expires_at_ms.is_some_and(|e| e <= now_ms()) {
            return Ok(None);
        }
        Ok(Some(entry))
    }

    async fn get_many_scoped(
        &self,
        t: &str,
        n: &str,
        keys: &[Vec<u8>],
    ) -> Result<Vec<Option<KvEntry>>, ProviderError> {
        let ekeys: Vec<Vec<u8>> = keys.iter().map(|k| entry_key(t, n, k)).collect();
        // RV-R8 #4 phase 1: metadata + DECLARED value size only —
        // `HMGET e m` + `HSTRLEN v` per key. The aggregate budget is
        // charged here, before a single value byte moves: an oversized
        // batch dies on the length probe, not after ~GiB of HGETs.
        // (HSTRLEN on a missing hash/field returns 0 — presence is
        // decided by the HMGET row.)
        let metas: Vec<Vec<Option<Vec<u8>>>> = self
            .run(false, {
                let ekeys = ekeys.clone();
                move |mut conn| {
                    let ekeys = ekeys.clone();
                    async move {
                        let mut pipe = redis::pipe();
                        for key in &ekeys {
                            pipe.hmget(key, (FIELD_EXPIRES, FIELD_META));
                        }
                        pipe.query_async(&mut conn).await
                    }
                }
            })
            .await?;
        let vlens: Vec<u64> = self
            .run(false, {
                let ekeys = ekeys.clone();
                move |mut conn| {
                    let ekeys = ekeys.clone();
                    async move {
                        let mut pipe = redis::pipe();
                        for key in &ekeys {
                            pipe.cmd("HSTRLEN").arg(key).arg(FIELD_VALUE);
                        }
                        pipe.query_async(&mut conn).await
                    }
                }
            })
            .await?;
        if metas.len() != keys.len() || vlens.len() != keys.len() {
            return Err(ProviderError::KvUnavailable);
        }
        let now = now_ms();
        let mut aggregate = 0usize;
        let mut entries: Vec<Option<KvEntry>> = vec![None; keys.len()];
        let mut plan: Vec<usize> = Vec::with_capacity(keys.len());
        for (i, fields) in metas.iter().enumerate() {
            if fields.iter().all(Option::is_none) {
                continue;
            }
            let meta = fields.get(1).cloned().flatten();
            // Validates expires + metadata without the value (list()
            // uses the same empty-value probe).
            let probe = entry_from_fields(
                Some(Vec::new()),
                fields.first().cloned().flatten(),
                meta.clone(),
            )?;
            if probe.expires_at_ms.is_some_and(|e| e <= now) {
                continue;
            }
            let declared = usize::try_from(vlens[i]).unwrap_or(usize::MAX);
            aggregate = super::multi_get_budget_add(
                aggregate,
                declared,
                meta.as_ref().map_or(0, Vec::len),
            )?;
            entries[i] = Some(KvEntry {
                value: Vec::new(),
                metadata_json: meta,
                expires_at_ms: probe.expires_at_ms,
            });
            plan.push(i);
        }
        // Phase 2: pull values only for keys that fit the DECLARED
        // budget, in bounded chunks; actual bytes are re-charged as
        // they arrive — a value that grew between HSTRLEN and HGET
        // still fails closed.
        let mut actual = 0usize;
        for chunk in plan.chunks(VALUE_CHUNK) {
            let wanted: Vec<Vec<u8>> = chunk.iter().map(|i| ekeys[*i].clone()).collect();
            let values: Vec<Option<Vec<u8>>> = self
                .run(false, move |mut conn| {
                    let wanted = wanted.clone();
                    async move {
                        let mut pipe = redis::pipe();
                        for key in &wanted {
                            pipe.hget(key, FIELD_VALUE);
                        }
                        pipe.query_async(&mut conn).await
                    }
                })
                .await?;
            if values.len() != chunk.len() {
                return Err(ProviderError::KvUnavailable);
            }
            for (idx, value) in chunk.iter().zip(values) {
                match value {
                    // Vanished between phase 1 and 2 — a racing
                    // delete is an absence, not corruption.
                    None => entries[*idx] = None,
                    Some(value) => {
                        if value.len() > KV_MAX_VALUE_BYTES {
                            return Err(ProviderError::KvCorrupt);
                        }
                        let meta_len = entries[*idx]
                            .as_ref()
                            .and_then(|e| e.metadata_json.as_ref().map(Vec::len))
                            .unwrap_or(0);
                        actual = super::multi_get_budget_add(actual, value.len(), meta_len)?;
                        if let Some(e) = entries[*idx].as_mut() {
                            e.value = value;
                        }
                    }
                }
            }
        }
        Ok(entries)
    }

    async fn put_scoped(
        &self,
        t: &str,
        n: &str,
        key: &[u8],
        value: &[u8],
        options: &KvPutOptions,
    ) -> Result<(), ProviderError> {
        if value.len() > KV_MAX_VALUE_BYTES {
            return Err(ProviderError::KvValueTooLarge);
        }
        if let Some(metadata) = &options.metadata_json {
            validate_stored_metadata(metadata)?;
        }
        let ekey = entry_key(t, n, key);
        let ikey = index_key(t, n);
        let eikey = expiry_index_key(t, n);
        let mut items: Vec<(&[u8], Vec<u8>)> = vec![
            (FIELD_VALUE, value.to_vec()),
            (
                FIELD_EXPIRES,
                options
                    .expires_at_ms
                    .unwrap_or(META_NO_EXPIRY)
                    .to_string()
                    .into_bytes(),
            ),
        ];
        if let Some(metadata) = &options.metadata_json {
            items.push((FIELD_META, metadata.clone()));
        }
        let expires = options.expires_at_ms;
        self.run(true, move |mut conn| {
            let ekey = ekey.clone();
            let ikey = ikey.clone();
            let eikey = eikey.clone();
            let items = items.clone();
            let key = key.to_vec();
            async move {
                let mut pipe = redis::pipe();
                pipe.atomic();
                // DEL first so a stale `m`/`e` field or TTL never
                // survives an overwrite inside the same MULTI.
                pipe.del(&ekey);
                pipe.hset_multiple(&ekey, &items);
                // The lex index keeps score 0 for every member so
                // ZRANGEBYLEX ordering stays well defined; the separate
                // expiry index carries the absolute expiry as its score.
                // Both are written in this transaction, so neither can
                // disagree with the hash's `e` field.
                pipe.zadd(&ikey, &key, 0.0);
                match expires {
                    Some(pxat) => {
                        pipe.pexpire_at(&ekey, pxat);
                        pipe.zadd(&eikey, &key, pxat as f64);
                    }
                    // A persistent overwrite must drop any expiry score
                    // left by the previous value.
                    None => {
                        pipe.zrem(&eikey, &key);
                    }
                }
                pipe.query_async(&mut conn).await
            }
        })
        .await
    }

    async fn delete_scoped(&self, t: &str, n: &str, key: &[u8]) -> Result<(), ProviderError> {
        let ekey = entry_key(t, n, key);
        let ikey = index_key(t, n);
        let eikey = expiry_index_key(t, n);
        self.run(true, move |mut conn| {
            let ekey = ekey.clone();
            let ikey = ikey.clone();
            let eikey = eikey.clone();
            let key = key.to_vec();
            async move {
                redis::pipe()
                    .atomic()
                    .del(&ekey)
                    .zrem(&ikey, &key)
                    .zrem(&eikey, &key)
                    .query_async(&mut conn)
                    .await
            }
        })
        .await
    }

    async fn list_scoped(
        &self,
        t: &str,
        n: &str,
        prefix: &str,
        after: Option<&[u8]>,
        limit: u16,
        deadline: tokio::time::Instant,
    ) -> Result<KvListPage, ProviderError> {
        if limit == 0 || limit > KV_MAX_LIST_LIMIT {
            return Err(ProviderError::KvInvalidOptions);
        }
        if prefix.len() > KV_MAX_KEY_BYTES {
            return Err(ProviderError::KvKeyTooLarge);
        }
        if let Some(after) = after {
            if after.len() > KV_MAX_KEY_BYTES || std::str::from_utf8(after).is_err() {
                return Err(ProviderError::KvCursorInvalid);
            }
        }
        let ikey = index_key(t, n);
        let now = now_ms();
        let wanted = usize::from(limit) + 1;
        let mut rows: Vec<KvListRow> = Vec::with_capacity(wanted);
        let mut cursor: Vec<u8> = after
            .map(|a| a.to_vec())
            .unwrap_or_else(|| prefix.as_bytes().to_vec());
        let mut inclusive = after.is_none();
        let mut dead: Vec<Vec<u8>> = Vec::new();
        let mut examined = 0usize;
        // Walk the index in bounded ZRANGEBYLEX chunks until the page is
        // full or the index is exhausted. The first chunk is inclusive on
        // `prefix` (or exclusive on `after`); every later chunk resumes
        // exclusive on the last member returned.
        //
        // #637: a namespace can hold an unbounded run of dead index
        // members (expired hashes). Stop at the binding deadline or after
        // LIST_MAX_EXAMINED members instead of doing one Redis round trip
        // per member for the whole index.
        loop {
            if tokio::time::Instant::now() >= deadline {
                return Err(ProviderError::KvBusy);
            }
            if examined >= LIST_MAX_EXAMINED {
                // Work budget spent before the page filled. Served rows
                // are still a valid keyset page; an empty page has no
                // cursor to advance, so it fails closed as retryable
                // `KV_BUSY` (the sweep drains the dead run meanwhile).
                flush_dead(self, &ikey, &mut dead).await;
                if rows.is_empty() {
                    return Err(ProviderError::KvBusy);
                }
                return finish_page(rows, limit, false, dead, self, &ikey).await;
            }
            let chunk: Vec<Vec<u8>> = self
                .run(false, {
                    let ikey = ikey.clone();
                    let cursor = cursor.clone();
                    let inclusive = inclusive;
                    move |mut conn| {
                        let ikey = ikey.clone();
                        let cursor = cursor.clone();
                        async move {
                            let min = if inclusive {
                                format!("[{}", String::from_utf8_lossy(&cursor))
                            } else {
                                format!("({}", String::from_utf8_lossy(&cursor))
                            };
                            conn.zrangebylex_limit(&ikey, min, "+", 0isize, LIST_CHUNK as isize)
                                .await
                        }
                    }
                })
                .await?;
            inclusive = false;
            if chunk.is_empty() {
                break;
            }
            let exhausted = chunk.len() < LIST_CHUNK;
            // Resolve `e`/`m` fields for the chunk in one pipelined HMGET
            // per member — value bytes are never transferred for listing.
            let metas: Vec<Vec<Option<Vec<u8>>>> = self
                .run(false, {
                    let ekeys: Vec<Vec<u8>> = chunk.iter().map(|k| entry_key(t, n, k)).collect();
                    move |mut conn| {
                        let ekeys = ekeys.clone();
                        async move {
                            let mut pipe = redis::pipe();
                            for key in &ekeys {
                                pipe.hmget(key, (FIELD_EXPIRES, FIELD_META));
                            }
                            pipe.query_async(&mut conn).await
                        }
                    }
                })
                .await?;
            if metas.len() != chunk.len() {
                return Err(ProviderError::KvUnavailable);
            }
            for (member, fields) in chunk.iter().zip(metas.iter()) {
                if tokio::time::Instant::now() >= deadline {
                    return Err(ProviderError::KvBusy);
                }
                examined += 1;
                cursor = member.clone();
                if !member.starts_with(prefix.as_bytes()) {
                    // Sorted walk has moved past the prefix range.
                    let complete = rows.len() <= usize::from(limit);
                    return finish_page(rows, limit, complete, dead, self, &ikey).await;
                }
                if fields.iter().all(Option::is_none) {
                    // Index member whose hash vanished (mid-delete or
                    // expired by TTL between index write and field
                    // write) — collect for opportunistic cleanup.
                    dead.push(member.clone());
                } else {
                    let entry = match entry_from_fields(
                        Some(Vec::new()),
                        fields.first().cloned().flatten(),
                        fields.get(1).cloned().flatten(),
                    ) {
                        Ok(entry) => Some(entry),
                        // A malformed expiry or non-canonical metadata is
                        // deterministic per-member corruption. Treat the
                        // member like a dead one: failing the page here
                        // would make the same member poison every
                        // pagination that reaches it.
                        Err(ProviderError::KvCorrupt) => {
                            dead.push(member.clone());
                            None
                        }
                        Err(e) => return Err(e),
                    };
                    match entry {
                        Some(entry) if entry.expires_at_ms.is_some_and(|e| e <= now) => {
                            dead.push(member.clone());
                        }
                        Some(entry) => rows.push(KvListRow {
                            key: member.clone(),
                            metadata_json: entry.metadata_json,
                            expires_at_ms: entry.expires_at_ms,
                        }),
                        None => {}
                    }
                }
                if dead.len() >= DEAD_FLUSH_CHUNK {
                    flush_dead(self, &ikey, &mut dead).await;
                }
                if rows.len() >= wanted {
                    break;
                }
            }
            if rows.len() >= wanted || exhausted {
                break;
            }
        }
        let complete = rows.len() <= usize::from(limit);
        finish_page(rows, limit, complete, dead, self, &ikey).await
    }
}

#[async_trait]
impl super::KvDataBackend for KvrocksKvProvider {
    async fn data_get(
        &self,
        tenant_id: &str,
        namespace_id: &str,
        key: &[u8],
    ) -> Result<Option<KvEntry>, ProviderError> {
        let (t, n) = (segment_encode(tenant_id), segment_encode(namespace_id));
        self.get_scoped(&t, &n, key).await
    }

    async fn data_put(
        &self,
        tenant_id: &str,
        namespace_id: &str,
        key: &[u8],
        value: &[u8],
        options: &KvPutOptions,
    ) -> Result<(), ProviderError> {
        let (t, n) = (segment_encode(tenant_id), segment_encode(namespace_id));
        self.put_scoped(&t, &n, key, value, options).await
    }

    async fn data_delete(
        &self,
        tenant_id: &str,
        namespace_id: &str,
        key: &[u8],
    ) -> Result<(), ProviderError> {
        let (t, n) = (segment_encode(tenant_id), segment_encode(namespace_id));
        self.delete_scoped(&t, &n, key).await
    }

    async fn data_list(
        &self,
        tenant_id: &str,
        namespace_id: &str,
        prefix: &str,
        after: Option<&[u8]>,
        limit: u16,
    ) -> Result<KvListPage, ProviderError> {
        let (t, n) = (segment_encode(tenant_id), segment_encode(namespace_id));
        // No binding deadline on the cell-op path — the cell bounds the
        // op end-to-end; keep list work itself bounded like the binding
        // path (same 30 s budget the fs backend uses).
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
        self.list_scoped(&t, &n, prefix, after, limit, deadline)
            .await
    }
}

/// #637: remove dead index members in a bounded batch. Failure is
/// non-fatal — the sweep retries and `list` hides the members anyway.
async fn flush_dead(provider: &KvrocksKvProvider, ikey: &str, dead: &mut Vec<Vec<u8>>) {
    if dead.is_empty() {
        return;
    }
    let batch = std::mem::take(dead);
    let ikey = ikey.to_string();
    let eikey = expiry_index_for_index(&ikey);
    let _: Result<(), ProviderError> = provider
        .run(false, move |mut conn| {
            let ikey = ikey.clone();
            let eikey = eikey.clone();
            let batch = batch.clone();
            async move {
                let mut pipe = redis::pipe();
                pipe.atomic();
                pipe.zrem(&ikey, &batch);
                if let Some(eikey) = eikey {
                    pipe.zrem(eikey, &batch);
                }
                pipe.query_async(&mut conn).await
            }
        })
        .await;
}

async fn finish_page(
    mut rows: Vec<KvListRow>,
    limit: u16,
    complete: bool,
    dead: Vec<Vec<u8>>,
    provider: &KvrocksKvProvider,
    ikey: &str,
) -> Result<KvListPage, ProviderError> {
    rows.truncate(usize::from(limit));
    let mut dead = dead;
    flush_dead(provider, ikey, &mut dead).await;
    Ok(KvListPage { rows, complete })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_key_maps_to_its_entry_and_expiry_indexes() {
        assert_eq!(
            entry_prefix_for_index("of:kx:t:n").as_deref(),
            Some("of:kv:t:n:")
        );
        assert_eq!(entry_prefix_for_index("of:kv:t:n"), None);
        assert_eq!(
            expiry_index_for_index("of:kx:t:n").as_deref(),
            Some("of:ke:t:n")
        );
        assert_eq!(expiry_index_for_index("of:ke:t:n"), None);
    }

    #[test]
    fn migration_progress_is_bounded_and_clearable() {
        let mut progress = SweepProgress::default();
        for i in 0..MIGRATION_PROGRESS_CAP + 8 {
            progress.record(&format!("of:kx:t:n{i:03}"), Some(vec![i as u8]));
        }
        assert_eq!(progress.cursors.len(), MIGRATION_PROGRESS_CAP);
        assert!(
            !progress.cursors.contains_key("of:kx:t:n000"),
            "the least recently used cursor is evicted"
        );
        assert!(progress
            .cursors
            .contains_key(&format!("of:kx:t:n{:03}", MIGRATION_PROGRESS_CAP + 7)));

        progress.record("of:kx:t:n900", Some(b"cursor".to_vec()));
        let (_, cursor) = progress.lookup("of:kx:t:n900");
        assert_eq!(cursor.as_deref(), Some(&b"cursor"[..]));
        progress.clear("of:kx:t:n900");
        let (_, cursor) = progress.lookup("of:kx:t:n900");
        assert!(cursor.is_none());

        progress.record("of:kx:t:done", None);
        let (done, _) = progress.lookup("of:kx:t:done");
        assert!(done, "a completed migration is reported complete");
        progress.clear("of:kx:t:done");
        let (done, _) = progress.lookup("of:kx:t:done");
        assert!(!done, "purge clears stale completion state");
    }

    #[test]
    fn list_bounds_keep_the_scan_finite() {
        // 32 chunks per request and a chunk-sized dead flush: both are
        // constants, so a regression that removes them fails here.
        assert_eq!(LIST_MAX_EXAMINED, LIST_CHUNK * 32);
        assert_eq!(DEAD_FLUSH_CHUNK, LIST_CHUNK);
    }
}
