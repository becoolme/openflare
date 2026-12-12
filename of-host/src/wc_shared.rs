//! Workers Cache shared upper tier (A4) — the cross-pod layer.
//!
//! The lower tier (`wc::Store`) is pod-local. This module defines the
//! optional shared port and the semantics the ingress relies on:
//!
//! * read: lower miss → shared; a shared hit is backfilled into the lower
//!   tier so subsequent requests stay local;
//! * write: write-through (lower first, then shared); a shared failure never
//!   fails the response and never yields a fake HIT (a hit is always a real
//!   stored entry);
//! * purge: fans out to both tiers (worker / tag / prefix / everything).
//!
//! This slice ships the typed port, the expiry/classification helpers and an
//! in-memory implementation used by tests and the control-plane e2e. The
//! Redis/Kvrocks adapter and the `[cache.upper]` config land next; until then
//! production constructs `Store::new()` and behaves exactly as before.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use base64::Engine as _;
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode, Version};
use redis::aio::ConnectionManager;
use redis::AsyncCommands;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::wc::{
    entry_accounted_size, Entry, Lookup, MAX_ENTRY_BYTES, MAX_GLOBAL_BYTES, MAX_TENANT_BYTES,
};

/// One shared-tier failure. The caller logs it and degrades to the lower
/// tier — it must never surface as a cache hit.
#[derive(Debug, Clone)]
pub struct SharedError(pub String);

impl std::fmt::Display for SharedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for SharedError {}

/// Cross-pod cache port. Implementations must be `Send + Sync` and bound
/// every operation with their own timeout (the caller never blocks on a
/// shared outage for the response path).
#[async_trait]
pub trait SharedTier: Send + Sync {
    /// Matching, still-live entry for `base`, if any.
    async fn get(
        &self,
        base: &str,
        req: &HeaderMap,
        now: SystemTime,
    ) -> Result<Option<Entry>, SharedError>;
    /// Store/replace one variant (write-through).
    async fn put(&self, base: &str, entry: &Entry) -> Result<(), SharedError>;
    async fn purge_worker(&self, tenant: &str, worker: &str) -> Result<usize, SharedError>;
    async fn purge_tags(&self, tenant: &str, tags: &[String]) -> Result<usize, SharedError>;
    async fn purge_prefix(&self, tenant: &str, prefix: &str) -> Result<usize, SharedError>;
    async fn purge_all(&self, tenant: &str) -> Result<usize, SharedError>;
}

/// Log a shared-tier failure with NO key material (paths can carry
/// sensitive query strings). The caller degrades to the lower tier.
pub fn log_shared_failure(op: &'static str, error: &SharedError) {
    tracing::warn!(
        op,
        error = %error,
        "workers cache shared tier failed; degrading to the lower tier"
    );
}

/// `Entry::matches`, shared so a non-local tier matches Vary exactly like the
/// lower store (all variants share a purge identity but not a hit identity).
pub fn entry_matches(entry: &Entry, req: &HeaderMap) -> bool {
    entry.vary.iter().all(|(name, want)| {
        let got = req
            .get(name.as_str())
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        got.as_deref() == want.as_deref()
    })
}

/// Classify a stored entry against `now` without touching a store (shared
/// hits have their original `stored_at`; the caller decides HIT/UPDATING/
/// STALE/EXPIRED exactly like the lower tier).
pub fn classify_entry(entry: Entry, now: SystemTime) -> Lookup {
    let age = now.duration_since(entry.stored_at).unwrap_or_default();
    let has_swr = entry.swr_for > std::time::Duration::ZERO;
    if entry.no_cache && !has_swr {
        return Lookup::Expired;
    }
    if age >= entry.fresh_for && has_swr && age < entry.fresh_for + entry.swr_for {
        return Lookup::Updating(entry);
    }
    if entry.no_cache {
        return Lookup::Expired;
    }
    if age >= entry.fresh_for {
        if age < entry.fresh_for + entry.stale_for {
            return Lookup::Stale(entry);
        }
        return Lookup::Expired;
    }
    Lookup::Hit(entry)
}

/// True once an entry is past every serving window (upper tiers may drop it).
pub fn entry_expired(entry: &Entry, now: SystemTime) -> bool {
    let age = now.duration_since(entry.stored_at).unwrap_or_default();
    let extra = entry.stale_for.max(entry.swr_for);
    age >= entry.fresh_for + extra
}

/// Path component of a base key (`tenant\u{1f}worker\u{1f}version\u{1f}entrypoint\u{1f}path?query`).
fn key_path(key: &str) -> Option<&str> {
    let path = key.split('\u{1f}').nth(4)?;
    Some(path.split('?').next().unwrap_or(path))
}

/// In-memory shared tier: one process, no cross-pod reach. Used by tests and
/// the control-plane e2e; the Redis adapter implements the same port.
#[derive(Default)]
pub struct InMemorySharedTier {
    inner: Mutex<HashMap<String, Vec<Entry>>>,
    quotas: SharedQuotas,
}

impl InMemorySharedTier {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().values().map(Vec::len).sum()
    }

    pub fn clear(&self) {
        self.inner.lock().unwrap().clear();
    }
}

/// One base may hold at most this many Vary variants (prevents a hostile
/// stream of variants growing a shared key without bound).
const MAX_VARIANTS_PER_BASE: usize = 64;

/// Admission limits every shared-tier implementation must enforce inside
/// `put`, for direct callers as well as tiered writes. The defaults mirror
/// the lower store (`wc::MAX_ENTRY_BYTES`/`MAX_TENANT_BYTES`/
/// `MAX_GLOBAL_BYTES`); `put_tiered` gating on local admission is the
/// second line of defence, not a substitute for these checks.
#[derive(Clone, Copy, Debug)]
struct SharedQuotas {
    max_entry_bytes: usize,
    max_tenant_bytes: usize,
    max_global_bytes: usize,
    max_variants_per_base: usize,
}

impl Default for SharedQuotas {
    fn default() -> Self {
        Self {
            max_entry_bytes: MAX_ENTRY_BYTES,
            max_tenant_bytes: MAX_TENANT_BYTES,
            max_global_bytes: MAX_GLOBAL_BYTES,
            max_variants_per_base: MAX_VARIANTS_PER_BASE,
        }
    }
}

/// Decide whether one shared-tier `put` may proceed. `tenant_used` and
/// `global_used` are the charged bytes before this put (including any
/// entry this put replaces, whose `replaced_size` is credited back);
/// `quota_size` is the byte basis the tier charges (accounted size for
/// the in-memory tier, encoded length for Redis). `entry_size` is the
/// accounted size checked against the per-entry cap. Rejection is an
/// error (never a silent drop) so the caller logs and degrades locally.
/// Error text carries no key material.
#[allow(clippy::too_many_arguments)]
fn admit_put(
    entry_size: usize,
    quota_size: usize,
    replaced_size: usize,
    variant_count: usize,
    is_replacement: bool,
    tenant_used: usize,
    global_used: usize,
    quotas: &SharedQuotas,
) -> Result<(), SharedError> {
    if entry_size > quotas.max_entry_bytes {
        return Err(SharedError(
            "shared cache entry exceeds per-entry limit".to_string(),
        ));
    }
    if !is_replacement && variant_count >= quotas.max_variants_per_base {
        return Err(SharedError(
            "shared cache variant limit reached".to_string(),
        ));
    }
    if tenant_used
        .saturating_sub(replaced_size)
        .saturating_add(quota_size)
        > quotas.max_tenant_bytes
    {
        return Err(SharedError(
            "shared cache tenant quota exceeded".to_string(),
        ));
    }
    if global_used
        .saturating_sub(replaced_size)
        .saturating_add(quota_size)
        > quotas.max_global_bytes
    {
        return Err(SharedError(
            "shared cache global quota exceeded".to_string(),
        ));
    }
    Ok(())
}

#[async_trait]
impl SharedTier for InMemorySharedTier {
    async fn get(
        &self,
        base: &str,
        req: &HeaderMap,
        now: SystemTime,
    ) -> Result<Option<Entry>, SharedError> {
        let mut inner = self.inner.lock().unwrap();
        let Some(entries) = inner.get_mut(base) else {
            return Ok(None);
        };
        entries.retain(|e| !entry_expired(e, now));
        if entries.is_empty() {
            inner.remove(base);
            return Ok(None);
        }
        Ok(entries.iter().find(|e| entry_matches(e, req)).cloned())
    }

    async fn put(&self, base: &str, entry: &Entry) -> Result<(), SharedError> {
        let now = SystemTime::now();
        let size = entry_accounted_size(entry);
        let tenant = base.split('\u{1f}').next().unwrap_or("");
        let tenant_prefix = format!("{tenant}\u{1f}");
        let mut inner = self.inner.lock().unwrap();
        let (replaced_size, is_replacement, variant_count) = {
            let entries = inner.entry(base.to_string()).or_default();
            entries.retain(|e| !entry_expired(e, now));
            let replaced_size: usize = entries
                .iter()
                .filter(|e| same_variant(e, entry))
                .map(entry_accounted_size)
                .sum();
            let is_replacement = entries.iter().any(|e| same_variant(e, entry));
            (replaced_size, is_replacement, entries.len())
        };
        // Charge the tenant/global totals before this put (the replaced
        // variant's bytes are credited back inside admit_put). Expired
        // entries elsewhere do not count.
        let mut tenant_used = 0usize;
        let mut global_used = 0usize;
        for (key, variants) in inner.iter() {
            for e in variants.iter().filter(|e| !entry_expired(e, now)) {
                let charged = entry_accounted_size(e);
                global_used = global_used.saturating_add(charged);
                if key.starts_with(&tenant_prefix) {
                    tenant_used = tenant_used.saturating_add(charged);
                }
            }
        }
        admit_put(
            size,
            size,
            replaced_size,
            variant_count,
            is_replacement,
            tenant_used,
            global_used,
            &self.quotas,
        )?;
        let entries = inner.entry(base.to_string()).or_default();
        entries.retain(|e| !same_variant(e, entry));
        entries.push(entry.clone());
        Ok(())
    }

    async fn purge_worker(&self, tenant: &str, worker: &str) -> Result<usize, SharedError> {
        let prefix = format!("{tenant}\u{1f}{worker}\u{1f}");
        Ok(self.purge_where(|base, _| base.starts_with(&prefix)))
    }

    async fn purge_tags(&self, tenant: &str, tags: &[String]) -> Result<usize, SharedError> {
        let want: Vec<String> = tags.iter().map(|t| t.to_ascii_lowercase()).collect();
        let tenant_prefix = format!("{tenant}\u{1f}");
        let mut inner = self.inner.lock().unwrap();
        let mut removed = 0usize;
        for (base, entries) in inner.iter_mut() {
            if !base.starts_with(&tenant_prefix) {
                continue;
            }
            let before = entries.len();
            entries.retain(|e| {
                !e.tags
                    .iter()
                    .any(|t| want.iter().any(|w| w == &t.to_ascii_lowercase()))
            });
            removed += before - entries.len();
        }
        inner.retain(|_, entries| !entries.is_empty());
        Ok(removed)
    }

    async fn purge_prefix(&self, tenant: &str, prefix: &str) -> Result<usize, SharedError> {
        let tenant_prefix = format!("{tenant}\u{1f}");
        Ok(self.purge_where(|base, _| {
            base.starts_with(&tenant_prefix)
                && key_path(base).is_some_and(|p| p.starts_with(prefix))
        }))
    }

    async fn purge_all(&self, tenant: &str) -> Result<usize, SharedError> {
        let tenant_prefix = format!("{tenant}\u{1f}");
        Ok(self.purge_where(|base, _| base.starts_with(&tenant_prefix)))
    }
}

impl InMemorySharedTier {
    fn purge_where(&self, pred: impl Fn(&str, &[Entry]) -> bool) -> usize {
        let mut inner = self.inner.lock().unwrap();
        let mut removed = 0usize;
        let keys: Vec<String> = inner
            .iter()
            .filter(|(base, entries)| pred(base, entries))
            .map(|(base, _)| base.clone())
            .collect();
        for key in keys {
            removed += inner.remove(&key).map(|e| e.len()).unwrap_or(0);
        }
        removed
    }
}

fn same_variant(a: &Entry, b: &Entry) -> bool {
    a.vary.len() == b.vary.len()
        && a.vary
            .iter()
            .all(|(n, v)| b.vary.iter().any(|(bn, bv)| bn == n && bv == v))
}

/// One stored entry on the shared wire (body base64; metadata JSON). Kept
/// explicit so a future adapter (Redis/Kvrocks) can evolve the encoding
/// without touching the `Entry` type.
#[derive(Debug, Serialize, Deserialize)]
struct SharedRecord {
    status: u16,
    version: u16,
    headers: Vec<(String, String)>,
    body: String,
    stored_at_ms: u64,
    fresh_for_ms: u64,
    stale_for_ms: u64,
    swr_for_ms: u64,
    no_cache: bool,
    vary: Vec<(String, Option<String>)>,
    tags: Vec<String>,
}

impl From<&Entry> for SharedRecord {
    fn from(entry: &Entry) -> Self {
        Self {
            status: entry.status.as_u16(),
            version: match entry.version {
                Version::HTTP_10 => 10,
                Version::HTTP_2 => 2,
                Version::HTTP_3 => 3,
                _ => 11,
            },
            headers: entry
                .headers
                .iter()
                .filter_map(|(n, v)| Some((n.as_str().to_string(), v.to_str().ok()?.to_string())))
                .collect(),
            body: base64::engine::general_purpose::STANDARD.encode(&entry.body),
            stored_at_ms: entry
                .stored_at
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64,
            fresh_for_ms: entry.fresh_for.as_millis() as u64,
            stale_for_ms: entry.stale_for.as_millis() as u64,
            swr_for_ms: entry.swr_for.as_millis() as u64,
            no_cache: entry.no_cache,
            vary: entry.vary.clone(),
            tags: entry.tags.clone(),
        }
    }
}

impl SharedRecord {
    fn into_entry(self) -> Option<Entry> {
        let status = StatusCode::from_u16(self.status).ok()?;
        let version = match self.version {
            10 => Version::HTTP_10,
            2 => Version::HTTP_2,
            3 => Version::HTTP_3,
            _ => Version::HTTP_11,
        };
        let headers = self
            .headers
            .into_iter()
            .filter_map(|(n, v)| {
                Some((
                    HeaderName::from_bytes(n.as_bytes()).ok()?,
                    HeaderValue::from_str(&v).ok()?,
                ))
            })
            .collect();
        let body = base64::engine::general_purpose::STANDARD
            .decode(self.body.as_bytes())
            .ok()?;
        Some(Entry {
            status,
            version,
            headers,
            body: Bytes::from(body),
            stored_at: UNIX_EPOCH + Duration::from_millis(self.stored_at_ms),
            fresh_for: Duration::from_millis(self.fresh_for_ms),
            stale_for: Duration::from_millis(self.stale_for_ms),
            swr_for: Duration::from_millis(self.swr_for_ms),
            no_cache: self.no_cache,
            vary: self.vary,
            tags: self.tags,
            size: 0,
        })
    }
}

/// Stable per-variant hash (the response's captured Vary pairs). No Vary
/// entries share the `default` field.
fn variant_field(entry: &Entry) -> String {
    if entry.vary.is_empty() {
        return "default".to_string();
    }
    let mut pairs = entry.vary.clone();
    pairs.sort_by(|a, b| a.0.cmp(&b.0));
    let mut h = Sha256::new();
    for (name, value) in &pairs {
        h.update(name.as_bytes());
        h.update(b"\0");
        match value {
            Some(v) => h.update(v.as_bytes()),
            None => h.update(b"\x01"),
        };
        h.update(b"\x1f");
    }
    hex::encode(h.finalize())
}

fn redis_key(base: &str) -> String {
    format!("of:wc:{base}")
}
fn tag_key(tenant: &str, tag: &str) -> String {
    format!("of:wc:tag:{tenant}:{tag}")
}
fn tenant_quota_key(tenant: &str) -> String {
    format!("of:wc:quota:tenant:{tenant}")
}
const GLOBAL_QUOTA_KEY: &str = "of:wc:quota:global";

/// Atomic admission + write for one variant. KEYS: base hash, tenant quota
/// counter, global quota counter. ARGV: field, encoded value, ttl_ms,
/// accounted entry size, encoded size, then the four limits, then tenant,
/// then one lower-cased tag per remaining argument. The quota counters
/// charge encoded bytes; their expiry is only ever extended to cover the
/// longest entry counted, so natural hash expiry cannot leave them
/// permanently inflated (purges decrement them explicitly instead).
const REDIS_PUT_SCRIPT: &str = r#"
local existing = redis.call('HGET', KEYS[1], ARGV[1])
local replaced = 0
if existing then replaced = #existing end
if tonumber(ARGV[4]) > tonumber(ARGV[6]) then
  return redis.error_reply('shared cache entry exceeds per-entry limit')
end
if not existing and redis.call('HLEN', KEYS[1]) >= tonumber(ARGV[9]) then
  return redis.error_reply('shared cache variant limit reached')
end
local delta = tonumber(ARGV[5]) - replaced
if tonumber(redis.call('GET', KEYS[2]) or '0') + delta > tonumber(ARGV[7]) then
  return redis.error_reply('shared cache tenant quota exceeded')
end
if tonumber(redis.call('GET', KEYS[3]) or '0') + delta > tonumber(ARGV[8]) then
  return redis.error_reply('shared cache global quota exceeded')
end
redis.call('HSET', KEYS[1], ARGV[1], ARGV[2])
redis.call('PEXPIRE', KEYS[1], ARGV[3])
if delta ~= 0 then
  redis.call('INCRBY', KEYS[2], delta)
  redis.call('INCRBY', KEYS[3], delta)
end
local function extend(key)
  local pttl = redis.call('PTTL', key)
  if pttl < tonumber(ARGV[3]) then redis.call('PEXPIRE', key, ARGV[3]) end
end
extend(KEYS[2])
extend(KEYS[3])
for i = 11, #ARGV do
  redis.call('SADD', 'of:wc:tag:' .. ARGV[10] .. ':' .. ARGV[i], KEYS[1])
end
return 1
"#;

/// Decrement both quota counters by ARGV[1] bytes, clamped at zero and
/// preserving any existing TTL. KEYS: tenant counter, global counter.
const REDIS_RELEASE_SCRIPT: &str = r#"
local function dec(key, amount)
  local current = tonumber(redis.call('GET', key) or '0') - amount
  if current < 0 then current = 0 end
  if current == 0 and redis.call('EXISTS', key) == 0 then return end
  local pttl = redis.call('PTTL', key)
  redis.call('SET', key, current)
  if pttl > 0 then redis.call('PEXPIRE', key, pttl) end
end
dec(KEYS[1], tonumber(ARGV[1]))
dec(KEYS[2], tonumber(ARGV[1]))
return 1
"#;

fn base_of_key(key: &str) -> &str {
    key.strip_prefix("of:wc:").unwrap_or(key)
}

/// Redis/Kvrocks shared tier: one Redis hash per base key (field = variant),
/// a tag SET per (tenant, tag), bounded commands with a timeout. Any command
/// error/timeout surfaces as `SharedError` and the ingress degrades locally.
/// One lazy reconnect attempt per window. A Redis that is down at startup
/// therefore keeps the host local-only but recovers automatically when the
/// backend appears, without a host restart.
const REDIS_RETRY_AFTER: Duration = Duration::from_secs(5);

pub struct RedisSharedTier {
    client: redis::Client,
    conn: tokio::sync::Mutex<Option<ConnectionManager>>,
    last_attempt: std::sync::Mutex<Option<std::time::Instant>>,
    timeout: Duration,
    quotas: SharedQuotas,
}

impl RedisSharedTier {
    /// Build the adapter without connecting: the first command attempts a
    /// bounded lazy connect. An invalid URL fails here (configuration
    /// error); a valid but unreachable URL is retried with backoff.
    pub fn new(url: &str, timeout_ms: u64) -> Result<Self, SharedError> {
        let client = redis::Client::open(url).map_err(|e| SharedError(e.to_string()))?;
        Ok(Self {
            client,
            conn: tokio::sync::Mutex::new(None),
            last_attempt: std::sync::Mutex::new(None),
            timeout: Duration::from_millis(timeout_ms.max(1)),
            quotas: SharedQuotas::default(),
        })
    }

    async fn connection(&self) -> Result<ConnectionManager, SharedError> {
        if let Some(conn) = self.conn.lock().await.as_ref() {
            return Ok(conn.clone());
        }
        {
            let mut last = self
                .last_attempt
                .lock()
                .map_err(|_| SharedError("shared tier lock poisoned".to_string()))?;
            if let Some(at) = *last {
                if at.elapsed() < REDIS_RETRY_AFTER {
                    return Err(SharedError("shared tier reconnecting".to_string()));
                }
            }
            *last = Some(std::time::Instant::now());
        }
        let manager = self.cmd(self.client.get_connection_manager()).await?;
        *self.conn.lock().await = Some(manager.clone());
        Ok(manager)
    }

    async fn cmd<F, T>(&self, future: F) -> Result<T, SharedError>
    where
        F: std::future::Future<Output = redis::RedisResult<T>>,
    {
        match tokio::time::timeout(self.timeout, future).await {
            Ok(Ok(value)) => Ok(value),
            Ok(Err(error)) => Err(SharedError(error.to_string())),
            Err(_) => Err(SharedError("redis command timed out".to_string())),
        }
    }

    async fn keys_with_prefix(&self, tenant: &str) -> Result<Vec<String>, SharedError> {
        let pattern = format!("of:wc:{tenant}\u{1f}*");
        let mut cursor = "0".to_string();
        let mut out = Vec::new();
        loop {
            let mut conn = self.connection().await?;
            let (next, batch): (String, Vec<String>) = self
                .cmd(
                    redis::cmd("SCAN")
                        .arg(&cursor)
                        .arg("MATCH")
                        .arg(&pattern)
                        .arg("COUNT")
                        .arg(500)
                        .query_async(&mut conn),
                )
                .await?;
            out.extend(batch);
            if next == "0" {
                break;
            }
            cursor = next;
        }
        Ok(out)
    }

    /// Credit `bytes` back to the tenant/global quota counters after a
    /// purge removed the entries that were charged for them.
    async fn release_quota(&self, tenant: &str, bytes: usize) -> Result<(), SharedError> {
        if bytes == 0 {
            return Ok(());
        }
        let mut conn = self.connection().await?;
        let _: i64 = self
            .cmd(
                redis::cmd("EVAL")
                    .arg(REDIS_RELEASE_SCRIPT)
                    .arg(2)
                    .arg(tenant_quota_key(tenant))
                    .arg(GLOBAL_QUOTA_KEY)
                    .arg(i64::try_from(bytes).unwrap_or(i64::MAX))
                    .query_async(&mut conn),
            )
            .await?;
        Ok(())
    }

    async fn delete_matching(
        &self,
        tenant: &str,
        pred: impl Fn(&str) -> bool,
    ) -> Result<usize, SharedError> {
        let keys = self.keys_with_prefix(tenant).await?;
        let keys: Vec<String> = keys.into_iter().filter(|k| pred(base_of_key(k))).collect();
        if keys.is_empty() {
            return Ok(0);
        }
        // Charge-out must be measured before DEL: the quota counters are
        // charged by encoded value length at put time.
        let mut bytes = 0usize;
        {
            let mut conn = self.connection().await?;
            for key in &keys {
                let map: HashMap<String, String> = self.cmd(conn.hgetall(key)).await?;
                bytes += map.values().map(String::len).sum::<usize>();
            }
        }
        {
            let mut conn = self.connection().await?;
            let _: () = self
                .cmd(redis::cmd("DEL").arg(&keys).query_async(&mut conn))
                .await?;
        }
        self.release_quota(tenant, bytes).await?;
        Ok(keys.len())
    }
}

#[async_trait]
impl SharedTier for RedisSharedTier {
    async fn get(
        &self,
        base: &str,
        req: &HeaderMap,
        now: SystemTime,
    ) -> Result<Option<Entry>, SharedError> {
        let mut conn = self.connection().await?;
        let map: HashMap<String, String> = self.cmd(conn.hgetall(redis_key(base))).await?;
        for raw in map.values() {
            let Ok(record) = serde_json::from_str::<SharedRecord>(raw) else {
                continue;
            };
            let Some(entry) = record.into_entry() else {
                continue;
            };
            if entry_expired(&entry, now) {
                continue;
            }
            if entry_matches(&entry, req) {
                return Ok(Some(entry));
            }
        }
        Ok(None)
    }

    async fn put(&self, base: &str, entry: &Entry) -> Result<(), SharedError> {
        let key = redis_key(base);
        let field = variant_field(entry);
        let tenant = base.split('\u{1f}').next().unwrap_or("");
        // Reject oversize entries before encoding or contacting Redis;
        // the Lua script re-checks every limit atomically with the write
        // so concurrent pods cannot race past a quota.
        let accounted = entry_accounted_size(entry);
        if accounted > self.quotas.max_entry_bytes {
            return Err(SharedError(
                "shared cache entry exceeds per-entry limit".to_string(),
            ));
        }
        let value = serde_json::to_string(&SharedRecord::from(entry))
            .map_err(|e| SharedError(e.to_string()))?;
        let ttl = (entry.fresh_for + entry.stale_for.max(entry.swr_for))
            .as_millis()
            .max(1) as i64;
        let to_i64 = |v: usize| i64::try_from(v).unwrap_or(i64::MAX);
        // One round trip: admission (variant cap, tenant/global quotas on
        // encoded bytes), metadata + TTL + every tag-index membership. A
        // response may carry up to MAX_TAGS tags; per-tag commands would
        // make a single store cost thousands of round trips.
        let mut cmd = redis::cmd("EVAL");
        cmd.arg(REDIS_PUT_SCRIPT)
            .arg(3)
            .arg(&key)
            .arg(tenant_quota_key(tenant))
            .arg(GLOBAL_QUOTA_KEY)
            .arg(&field)
            .arg(&value)
            .arg(ttl)
            .arg(to_i64(accounted))
            .arg(to_i64(value.len()))
            .arg(to_i64(self.quotas.max_entry_bytes))
            .arg(to_i64(self.quotas.max_tenant_bytes))
            .arg(to_i64(self.quotas.max_global_bytes))
            .arg(to_i64(self.quotas.max_variants_per_base))
            .arg(tenant);
        for tag in &entry.tags {
            cmd.arg(tag.to_ascii_lowercase());
        }
        let mut conn = self.connection().await?;
        let _: i64 = self.cmd(cmd.query_async(&mut conn)).await?;
        Ok(())
    }

    async fn purge_worker(&self, tenant: &str, worker: &str) -> Result<usize, SharedError> {
        let prefix = format!("{tenant}\u{1f}{worker}\u{1f}");
        self.delete_matching(tenant, |base| base.starts_with(&prefix))
            .await
    }

    async fn purge_tags(&self, tenant: &str, tags: &[String]) -> Result<usize, SharedError> {
        let want: Vec<String> = tags.iter().map(|t| t.to_ascii_lowercase()).collect();
        let mut removed = 0usize;
        let mut removed_bytes = 0usize;
        for tag in &want {
            let idx = tag_key(tenant, tag);
            let mut conn = self.connection().await?;
            let members: Vec<String> = self.cmd(conn.smembers(&idx)).await?;
            for key in members {
                let mut conn = self.connection().await?;
                let map: HashMap<String, String> = self.cmd(conn.hgetall(&key)).await?;
                let mut fields = Vec::new();
                for (field, raw) in &map {
                    let Ok(record) = serde_json::from_str::<SharedRecord>(raw) else {
                        continue;
                    };
                    if record
                        .tags
                        .iter()
                        .any(|t| want.iter().any(|w| w == &t.to_ascii_lowercase()))
                    {
                        fields.push(field.clone());
                        removed_bytes = removed_bytes.saturating_add(raw.len());
                    }
                }
                if !fields.is_empty() {
                    removed += fields.len();
                    let mut conn = self.connection().await?;
                    let _: () = self.cmd(conn.hdel(&key, fields)).await?;
                }
                let mut conn = self.connection().await?;
                let remaining: usize = self.cmd(conn.hlen(&key)).await?;
                if remaining == 0 {
                    let mut conn = self.connection().await?;
                    let _: () = self.cmd(conn.del(&key)).await?;
                }
            }
            let mut conn = self.connection().await?;
            let _: () = self.cmd(conn.del(&idx)).await?;
        }
        self.release_quota(tenant, removed_bytes).await?;
        Ok(removed)
    }

    async fn purge_prefix(&self, tenant: &str, prefix: &str) -> Result<usize, SharedError> {
        self.delete_matching(tenant, |base| {
            key_path(base).is_some_and(|p| p.starts_with(prefix))
        })
        .await
    }

    async fn purge_all(&self, tenant: &str) -> Result<usize, SharedError> {
        self.delete_matching(tenant, |_| true).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::{HeaderName, HeaderValue};
    use std::time::Duration;

    fn base() -> String {
        "t\u{1f}w\u{1f}v\u{1f}default\u{1f}/x?".to_string()
    }

    fn entry() -> Entry {
        Entry {
            status: http::StatusCode::OK,
            version: http::Version::HTTP_11,
            headers: vec![],
            body: bytes::Bytes::from_static(b"x"),
            stored_at: SystemTime::now(),
            fresh_for: Duration::from_secs(60),
            stale_for: Duration::ZERO,
            swr_for: Duration::ZERO,
            no_cache: false,
            vary: vec![],
            tags: vec!["page".to_string()],
            size: 0,
        }
    }

    #[tokio::test]
    async fn put_get_purge_shared() {
        let tier = InMemorySharedTier::new();
        let b = base();
        tier.put(&b, &entry()).await.unwrap();
        assert!(tier
            .get(&b, &HeaderMap::new(), SystemTime::now())
            .await
            .unwrap()
            .is_some());
        assert_eq!(tier.purge_worker("t", "w").await.unwrap(), 1);
        assert!(tier
            .get(&b, &HeaderMap::new(), SystemTime::now())
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn vary_variants_match_exactly() {
        let tier = InMemorySharedTier::new();
        let b = base();
        let mut e = entry();
        e.vary = vec![("x-v".to_string(), Some("a".to_string()))];
        tier.put(&b, &e).await.unwrap();
        let mut h = HeaderMap::new();
        h.insert(
            HeaderName::from_static("x-v"),
            HeaderValue::from_static("b"),
        );
        assert!(tier.get(&b, &h, SystemTime::now()).await.unwrap().is_none());
        h.insert(
            HeaderName::from_static("x-v"),
            HeaderValue::from_static("a"),
        );
        assert!(tier.get(&b, &h, SystemTime::now()).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn purge_tags_and_prefix() {
        let tier = InMemorySharedTier::new();
        let b = base();
        tier.put(&b, &entry()).await.unwrap();
        assert_eq!(
            tier.purge_tags("t", &["PAGE".to_string()]).await.unwrap(),
            1
        );
        tier.put(&b, &entry()).await.unwrap();
        assert_eq!(tier.purge_prefix("t", "/x").await.unwrap(), 1);
        tier.put(&b, &entry()).await.unwrap();
        assert_eq!(tier.purge_all("t").await.unwrap(), 1);
    }

    #[test]
    fn expired_after_all_windows() {
        let mut e = entry();
        e.stored_at = SystemTime::now() - Duration::from_secs(61);
        assert!(entry_expired(&e, SystemTime::now()));
        assert!(matches!(
            classify_entry(e, SystemTime::now()),
            Lookup::Expired
        ));
    }
    #[test]
    fn shared_record_roundtrip() {
        let mut e = entry();
        e.headers = vec![(
            HeaderName::from_static("x-a"),
            HeaderValue::from_static("b"),
        )];
        e.body = Bytes::from_static(b"hello");
        e.vary = vec![("x-v".to_string(), Some("a".to_string()))];
        let back = SharedRecord::from(&e).into_entry().unwrap();
        assert_eq!(back.status, e.status);
        assert_eq!(back.body, e.body);
        assert_eq!(back.vary, e.vary);
        assert_eq!(back.tags, e.tags);
        assert_eq!(back.headers.len(), 1);
    }

    #[test]
    fn admit_put_boundaries() {
        let quotas = SharedQuotas {
            max_entry_bytes: 100,
            max_tenant_bytes: 1_000,
            max_global_bytes: 1_000,
            max_variants_per_base: 2,
        };
        // Exactly at every limit is admitted.
        assert!(admit_put(100, 100, 0, 0, false, 900, 900, &quotas).is_ok());
        // One byte over the per-entry cap.
        assert!(admit_put(101, 1, 0, 0, false, 0, 0, &quotas).is_err());
        // A new variant at the cap is refused; replacing one is not.
        assert!(admit_put(50, 50, 0, 2, false, 0, 0, &quotas).is_err());
        assert!(admit_put(50, 50, 50, 2, true, 1_000, 1_000, &quotas).is_ok());
        // Tenant quota, then global quota (replaced bytes credited back).
        assert!(admit_put(1, 1, 0, 0, false, 1_000, 0, &quotas).is_err());
        assert!(admit_put(1, 1, 0, 0, false, 0, 1_000, &quotas).is_err());
        assert!(admit_put(1, 1, 1, 0, true, 1_000, 1_000, &quotas).is_ok());
    }

    #[tokio::test]
    async fn inmemory_variant_cap_rejects_new_but_allows_replacement() {
        let tier = InMemorySharedTier::new();
        let b = base();
        let variant = |i: usize, body: &'static [u8]| {
            let mut e = entry();
            e.body = Bytes::from_static(body);
            e.vary = vec![("x-v".to_string(), Some(format!("v{i}")))];
            e
        };
        for i in 0..MAX_VARIANTS_PER_BASE {
            tier.put(&b, &variant(i, b"x")).await.unwrap();
        }
        let err = tier.put(&b, &variant(999, b"x")).await.unwrap_err();
        assert!(err.0.contains("variant"), "{err}");
        // Replacing an existing variant at the cap still works.
        tier.put(&b, &variant(0, b"y")).await.unwrap();
        assert_eq!(tier.len(), MAX_VARIANTS_PER_BASE);
    }

    #[tokio::test]
    async fn inmemory_quotas_reject_oversize_and_overquota() {
        // Accounted size of entry() is 1 body byte + 0 headers + 256
        // overhead = 257, so a 300-byte entry cap and 550-byte tenant cap
        // admit exactly two default entries.
        let mut tier = InMemorySharedTier::new();
        tier.quotas = SharedQuotas {
            max_entry_bytes: 300,
            max_tenant_bytes: 550,
            max_global_bytes: 10_000,
            max_variants_per_base: MAX_VARIANTS_PER_BASE,
        };
        let b1 = "t\u{1f}w\u{1f}v\u{1f}default\u{1f}/a?".to_string();
        let b2 = "t\u{1f}w\u{1f}v\u{1f}default\u{1f}/b?".to_string();
        let b3 = "t\u{1f}w\u{1f}v\u{1f}default\u{1f}/c?".to_string();
        tier.put(&b1, &entry()).await.unwrap();
        tier.put(&b2, &entry()).await.unwrap();
        let err = tier.put(&b3, &entry()).await.unwrap_err();
        assert!(err.0.contains("tenant"), "{err}");
        // Oversize is refused by the per-entry cap first.
        let mut big = entry();
        big.body = Bytes::from(vec![0u8; 100]);
        let err = tier.put(&b3, &big).await.unwrap_err();
        assert!(err.0.contains("per-entry"), "{err}");
        // Replacing with a larger body that crosses the tenant cap fails;
        // a same-size replacement succeeds.
        let mut grown = entry();
        grown.body = Bytes::from(vec![0u8; 44]);
        assert!(tier.put(&b1, &grown).await.is_err());
        tier.put(&b1, &entry()).await.unwrap();

        // The global quota binds across tenants.
        let mut tier = InMemorySharedTier::new();
        tier.quotas = SharedQuotas {
            max_entry_bytes: MAX_ENTRY_BYTES,
            max_tenant_bytes: MAX_TENANT_BYTES,
            max_global_bytes: 600,
            max_variants_per_base: MAX_VARIANTS_PER_BASE,
        };
        for tenant in ["t1", "t2"] {
            let b = format!("{tenant}\u{1f}w\u{1f}v\u{1f}default\u{1f}/a?");
            tier.put(&b, &entry()).await.unwrap();
        }
        let b3 = "t3\u{1f}w\u{1f}v\u{1f}default\u{1f}/a?".to_string();
        let err = tier.put(&b3, &entry()).await.unwrap_err();
        assert!(err.0.contains("global"), "{err}");
    }

    #[tokio::test]
    async fn redis_put_rejects_oversized_before_connecting() {
        // Unreachable Redis: an oversize entry must be refused by the
        // per-entry check, before any connection or encoding-sized write.
        let mut tier = RedisSharedTier::new("redis://127.0.0.1:1", 100).unwrap();
        tier.quotas.max_entry_bytes = 10;
        let err = tier.put(&base(), &entry()).await.unwrap_err();
        assert!(err.0.contains("per-entry"), "{err}");
    }

    #[tokio::test]
    async fn redis_roundtrip_when_configured() {
        let Ok(url) = std::env::var("OF_TEST_REDIS_URL") else {
            return;
        };
        let tier = RedisSharedTier::new(&url, 1_000).unwrap();
        let tenant = format!("rt-{}", std::process::id());
        let worker = "w";
        let base = format!("{tenant}\u{1f}{worker}\u{1f}v\u{1f}default\u{1f}/rt?");
        tier.put(&base, &entry()).await.unwrap();
        assert!(tier
            .get(&base, &HeaderMap::new(), SystemTime::now())
            .await
            .unwrap()
            .is_some());
        assert_eq!(tier.purge_worker(&tenant, worker).await.unwrap(), 1);
        assert!(tier
            .get(&base, &HeaderMap::new(), SystemTime::now())
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn redis_limits_when_configured() {
        let Ok(url) = std::env::var("OF_TEST_REDIS_URL") else {
            return;
        };
        let mut tier = RedisSharedTier::new(&url, 1_000).unwrap();
        let tenant = format!("rl-{}", std::process::id());
        let base = format!("{tenant}\u{1f}w\u{1f}v\u{1f}default\u{1f}/lim?");
        let variant = |value: &str, body: &'static [u8]| {
            let mut e = entry();
            e.body = Bytes::from_static(body);
            e.vary = vec![("x-v".to_string(), Some(value.to_string()))];
            e
        };
        let _ = tier.purge_all(&tenant).await;
        tier.quotas.max_variants_per_base = 2;
        tier.put(&base, &variant("a", b"x")).await.unwrap();
        tier.put(&base, &variant("b", b"x")).await.unwrap();
        let err = tier.put(&base, &variant("c", b"x")).await.unwrap_err();
        assert!(err.0.contains("variant"), "{err}");
        // Replacing an existing variant at the cap is admitted.
        tier.put(&base, &variant("a", b"z")).await.unwrap();

        // Tenant quota charges encoded bytes: two stored variants already
        // exceed a one-entry quota, so a new base is refused until purge
        // credits the counters back.
        let encoded = serde_json::to_string(&SharedRecord::from(&variant("a", b"x")))
            .unwrap()
            .len();
        tier.quotas.max_tenant_bytes = encoded;
        let other = format!("{tenant}\u{1f}w\u{1f}v\u{1f}default\u{1f}/other?");
        let err = tier.put(&other, &entry()).await.unwrap_err();
        assert!(err.0.contains("tenant"), "{err}");
        tier.purge_all(&tenant).await.unwrap();
        tier.put(&other, &entry()).await.unwrap();
        tier.purge_all(&tenant).await.unwrap();
    }

    #[tokio::test]
    async fn redis_tier_lazy_connect_degrades_fast_and_backs_off() {
        // Nothing listens on port 1: the first lazy connect must fail within
        // the command timeout, and an immediate retry must be suppressed by
        // the backoff (no second blocking connect).
        let tier = RedisSharedTier::new("redis://127.0.0.1:1", 100).unwrap();
        let base = "t\u{1f}w\u{1f}v\u{1f}default\u{1f}/lazy?";
        let first = std::time::Instant::now();
        assert!(tier
            .get(base, &HeaderMap::new(), SystemTime::now())
            .await
            .is_err());
        assert!(first.elapsed() < Duration::from_secs(2));
        let second = std::time::Instant::now();
        assert!(tier
            .get(base, &HeaderMap::new(), SystemTime::now())
            .await
            .is_err());
        assert!(second.elapsed() < Duration::from_millis(100));
    }
}
