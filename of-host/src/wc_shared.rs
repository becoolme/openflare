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
//! * purge: fans out to both tiers (worker / tag / prefix / everything);
//!   a shared purge failure is returned to the caller instead of being
//!   reported as a successful local purge, so stale cross-pod entries are
//!   not hidden behind a success response.
//!
//! This slice ships the typed port, the expiry/classification helpers and an
//! in-memory implementation used by tests and the control-plane e2e. The
//! Redis/Kvrocks adapter and the `[cache.upper]` config land next; until then
//! production constructs `Store::new()` and behaves exactly as before.

use std::collections::{HashMap, HashSet};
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
    entry_accounted_size, Entry, Lookup, MAX_ENTRY_BYTES, MAX_GLOBAL_BYTES, MAX_TAGS, MAX_TAG_LEN,
    MAX_TENANT_BYTES,
};

/// One shared-tier failure. For reads and writes the caller logs it and
/// degrades to the lower tier — it must never surface as a cache hit. For
/// purges the caller propagates it instead of reporting success.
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
    vary_matches(&entry.vary, req)
}

/// Vary match on bare pairs — the Redis tier matches variant METADATA
/// (no body loaded) before fetching the one matching variant's body.
fn vary_matches(vary: &[(String, Option<String>)], req: &HeaderMap) -> bool {
    vary.iter().all(|(name, want)| {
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
    if entry.no_cache {
        return Lookup::Expired;
    }
    if age >= entry.fresh_for && has_swr && age < entry.fresh_for + entry.swr_for {
        return Lookup::Updating(entry);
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

/// Match metadata for one variant, stored in a SEPARATE Redis hash
/// (`of:wc-meta:<base>`, field = variant field) from the bodies.
/// `get` HGETALLs only this small hash, selects the variant whose
/// Vary matches and is still live, and HGETs just that body — a
/// lookup never transfers or parses every variant body of the base.
/// Deliberately body/status/header-free: the record re-checks
/// expiry + Vary after the body fetch (a racing rewrite cannot
/// smuggle in a different variant under the same field).
#[derive(Debug, Serialize, Deserialize)]
struct SharedMeta {
    stored_at_ms: u64,
    fresh_for_ms: u64,
    stale_for_ms: u64,
    swr_for_ms: u64,
    vary: Vec<(String, Option<String>)>,
}

impl From<&Entry> for SharedMeta {
    fn from(entry: &Entry) -> Self {
        Self {
            stored_at_ms: entry
                .stored_at
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64,
            fresh_for_ms: entry.fresh_for.as_millis() as u64,
            stale_for_ms: entry.stale_for.as_millis() as u64,
            swr_for_ms: entry.swr_for.as_millis() as u64,
            vary: entry.vary.clone(),
        }
    }
}

impl SharedMeta {
    fn expired(&self, now: SystemTime) -> bool {
        // Checked arithmetic throughout: the metadata is parsed from
        // Redis on every lookup, so a corrupt/hostile timestamp must
        // read as "expired", never overflow-panic the request path.
        let Some(stored_at) = UNIX_EPOCH.checked_add(Duration::from_millis(self.stored_at_ms))
        else {
            return true;
        };
        let age = now.duration_since(stored_at).unwrap_or_default();
        let extra =
            Duration::from_millis(self.stale_for_ms).max(Duration::from_millis(self.swr_for_ms));
        match Duration::from_millis(self.fresh_for_ms).checked_add(extra) {
            Some(window) => age >= window,
            // Absurd-but-valid durations mean "lives forever", not crash.
            None => false,
        }
    }

    fn matches(&self, req: &HeaderMap) -> bool {
        vary_matches(&self.vary, req)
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
/// Variant metadata hash for one base (see `SharedMeta`). The
/// `of:wc-meta:` prefix deliberately does NOT match the
/// `of:wc:{tenant}<US>*` SCAN pattern the purge walks use for data
/// keys, so a metadata hash is never mistaken for a charged base.
fn redis_meta_key(base: &str) -> String {
    format!("of:wc-meta:{base}")
}
fn tag_key(tenant: &str, tag: &str) -> String {
    format!("of:wc:tag:{tenant}:{tag}")
}
/// Per-tenant registry of indexed tags: a sorted set whose members are tag
/// names scored by their tag-index expiry (epoch ms). It makes the
/// distinct-tag count O(1) (`ZCARD` after pruning expired scores) without a
/// `SCAN` over every tag key on each store, and the key itself carries an
/// extend-only TTL so an idle registry disappears with its last tag.
fn tenant_tag_registry_key(tenant: &str) -> String {
    format!("of:wc:tags:{tenant}")
}
fn base_of_key(key: &str) -> &str {
    key.strip_prefix("of:wc:").unwrap_or(key)
}

/// Live bytes charged to one tenant (string counter). The Lua scripts
/// below rebuild this key from a data key's tenant segment as
/// `'of:wc:quota:tenant:' .. tenant`; keep the two spellings identical.
fn tenant_quota_key(tenant: &str) -> String {
    format!("of:wc:quota:tenant:{tenant}")
}
/// Live bytes charged across every tenant (string counter).
const GLOBAL_QUOTA_KEY: &str = "of:wc:quota:global";
/// Charged data keys: a sorted set of base hash keys scored by the hash's
/// expiry (epoch ms). Pruning its expired scores is how bytes of entries
/// that Redis expired on its own are credited back to the counters.
const QUOTA_EXPIRY_KEY: &str = "of:wc:quota:exp";
/// Bytes currently charged per data key (hash field = base hash key).
/// Needed because an expired hash can no longer be measured.
const QUOTA_SIZE_KEY: &str = "of:wc:quota:size";
/// Most expired charged keys one store prunes. Bounds the work a single
/// script does inside Redis; a backlog drains over subsequent stores and
/// the counters only ever over-count (never admit past a quota) meanwhile.
const QUOTA_PRUNE_BATCH: usize = 256;

/// Shared Lua helpers for quota accounting. `charge(member, delta)` moves
/// both the owning tenant's counter (tenant = data key segment before the
/// first U+001F, matching `base.split('\u{1f}').next()`) and the global
/// counter; a counter that reaches zero is deleted instead of lingering.
const REDIS_QUOTA_LUA_PRELUDE: &str = r#"
local function adjust(key, delta)
  if delta == 0 then return end
  local v = tonumber(redis.call('GET', key) or '0') + delta
  if v <= 0 then redis.call('DEL', key) else redis.call('SET', key, v) end
end
local function charge(member, global_key, delta)
  local tenant = string.match(member, '^of:wc:([^\31]*)')
  if tenant then adjust('of:wc:quota:tenant:' .. tenant, delta) end
  adjust(global_key, delta)
end
"#;

/// Atomic quota admission + write + tag indexing for one variant.
///
/// KEYS: 1 base hash, 2 tenant counter, 3 global counter, 4 expiry zset,
/// 5 size hash, 6 tenant tag registry, then one tag SET per planned tag,
/// then the variant-metadata hash (last).
/// ARGV: 1 field, 2 encoded value, 3 ttl_ms, 4 now_ms, 5 tenant limit,
/// 6 global limit, 7 variant limit, 8 prune batch, 9 registry expiry ms
/// (0 = keep), 10 planned tag count, then per tag: name, tag expiry ms
/// (0 = keep), registry score, and finally the encoded metadata value.
///
/// Counters charge encoded bytes of live entries only: expired charged
/// keys are pruned (bytes credited) before admission, this key's charge
/// is reconciled to what the hash really holds, and an overwrite charges
/// just the size difference.
const REDIS_PUT_SCRIPT_BODY: &str = r#"
local data, tenant_ctr, global_ctr, exp, sizes = KEYS[1], KEYS[2], KEYS[3], KEYS[4], KEYS[5]
local now = tonumber(ARGV[4])
local n = tonumber(ARGV[10])
local expired = redis.call('ZRANGEBYSCORE', exp, '-inf', now, 'LIMIT', 0, tonumber(ARGV[8]))
for _, member in ipairs(expired) do
  local pttl = redis.call('PTTL', member)
  if pttl == -2 then
    local bytes = tonumber(redis.call('HGET', sizes, member) or '0')
    redis.call('HDEL', sizes, member)
    redis.call('ZREM', exp, member)
    charge(member, global_ctr, -bytes)
  else
    -- Still stored (clock skew, or a later store extended the hash):
    -- keep it charged and re-score it to its real expiry.
    if pttl < 0 then pttl = 60000 end
    redis.call('ZADD', exp, now + pttl, member)
  end
end
local live = 0
for _, f in ipairs(redis.call('HKEYS', data)) do
  live = live + redis.call('HSTRLEN', data, f)
end
local tracked = tonumber(redis.call('HGET', sizes, data) or '0')
if live ~= tracked then
  charge(data, global_ctr, live - tracked)
  if live == 0 then
    redis.call('HDEL', sizes, data)
    redis.call('ZREM', exp, data)
  else
    redis.call('HSET', sizes, data, live)
    local pttl = redis.call('PTTL', data)
    if pttl < 0 then pttl = 60000 end
    redis.call('ZADD', exp, now + pttl, data)
  end
end
local replaced = redis.call('HSTRLEN', data, ARGV[1])
if redis.call('HEXISTS', data, ARGV[1]) == 0
  and redis.call('HLEN', data) >= tonumber(ARGV[7]) then
  return redis.error_reply('shared cache variant limit reached')
end
local delta = #ARGV[2] - replaced
if tonumber(redis.call('GET', tenant_ctr) or '0') + delta > tonumber(ARGV[5]) then
  return redis.error_reply('shared cache tenant quota exceeded')
end
if tonumber(redis.call('GET', global_ctr) or '0') + delta > tonumber(ARGV[6]) then
  return redis.error_reply('shared cache global quota exceeded')
end
redis.call('HSET', data, ARGV[1], ARGV[2])
redis.call('PEXPIRE', data, ARGV[3])
-- Variant metadata in its own hash (last KEYS entry, value = last
-- ARGV after the per-tag triples) so lookups never load every body.
local meta_key = KEYS[6 + n + 1]
redis.call('HSET', meta_key, ARGV[1], ARGV[11 + 3 * n])
redis.call('PEXPIRE', meta_key, ARGV[3])
redis.call('HSET', sizes, data, live + delta)
redis.call('ZADD', exp, now + tonumber(ARGV[3]), data)
charge(data, global_ctr, delta)
if n > 0 then
  local registry = KEYS[6]
  redis.call('ZREMRANGEBYSCORE', registry, '-inf', now)
  for i = 1, n do
    local at = 10 + (i - 1) * 3
    local idx = KEYS[6 + i]
    redis.call('SADD', idx, data)
    if tonumber(ARGV[at + 2]) > 0 then redis.call('PEXPIREAT', idx, ARGV[at + 2]) end
    redis.call('ZADD', registry, ARGV[at + 3], ARGV[at + 1])
  end
  if tonumber(ARGV[9]) > 0 then redis.call('PEXPIREAT', registry, ARGV[9]) end
end
return 1
"#;

/// Delete whole base hashes and credit what they were charged, atomically.
/// KEYS: 1 expiry zset, 2 size hash, 3 global counter. ARGV: base hash keys.
const REDIS_DROP_KEYS_SCRIPT_BODY: &str = r#"
local exp, sizes, global_ctr = KEYS[1], KEYS[2], KEYS[3]
for i = 1, #ARGV do
  local member = ARGV[i]
  local bytes = tonumber(redis.call('HGET', sizes, member) or '0')
  redis.call('DEL', member)
  redis.call('DEL', 'of:wc-meta:' .. string.sub(member, 7))
  redis.call('HDEL', sizes, member)
  redis.call('ZREM', exp, member)
  charge(member, global_ctr, -bytes)
end
return #ARGV
"#;

/// Delete some variants of one base hash and credit their bytes,
/// atomically; a hash left empty is deleted (with its metadata hash)
/// and its whole charge released.
/// KEYS: 1 base hash, 2 expiry zset, 3 size hash, 4 global counter,
/// 5 metadata hash.
/// ARGV: fields to delete (may be empty to just settle an emptied hash).
const REDIS_DROP_FIELDS_SCRIPT_BODY: &str = r#"
local data, exp, sizes, global_ctr, meta = KEYS[1], KEYS[2], KEYS[3], KEYS[4], KEYS[5]
local freed = 0
for i = 1, #ARGV do
  freed = freed + redis.call('HSTRLEN', data, ARGV[i])
end
if #ARGV > 0 then
  redis.call('HDEL', data, unpack(ARGV))
  redis.call('HDEL', meta, unpack(ARGV))
end
local tracked = tonumber(redis.call('HGET', sizes, data) or '0')
local credit = freed
if redis.call('HLEN', data) == 0 then
  redis.call('DEL', data)
  redis.call('DEL', meta)
  redis.call('HDEL', sizes, data)
  redis.call('ZREM', exp, data)
  credit = tracked
else
  if credit > tracked then credit = tracked end
  if tracked - credit > 0 then
    redis.call('HSET', sizes, data, tracked - credit)
  else
    redis.call('HDEL', sizes, data)
    redis.call('ZREM', exp, data)
  end
end
charge(data, global_ctr, -credit)
return 1
"#;

fn quota_script(body: &str) -> String {
    format!("{REDIS_QUOTA_LUA_PRELUDE}{body}")
}

/// Most members (cached base keys) one tag-index SET may hold. A tenant
/// Worker controls `Cache-Tag` values, so without this bound a single
/// popular tag could grow one Redis SET without limit. At the cap the
/// shared store is refused *before* anything is written (the local tier
/// still holds the entry); re-storing an already-indexed base key stays
/// admissible because it does not grow the set.
pub const MAX_TAG_INDEX_MEMBERS_PER_TAG: usize = 10_000;
/// Most distinct tag-index keys one tenant may hold in Redis at once. A
/// tenant can mint one tag per response, so without this bound it could
/// create unlimited permanent SET keys; each admitted tag occupies one
/// slot in the tenant registry until its index expiry passes.
pub const MAX_DISTINCT_TAG_INDEX_KEYS_PER_TENANT: usize = 10_000;
/// `SCAN`/`SSCAN` page size for purge walks (memory bound per round trip).
const TAG_INDEX_SCAN_COUNT: usize = 500;

/// Normalize tags about to be indexed in Redis: trim + lowercase, drop
/// empty/overlong/non-printable values, dedupe preserving order, and cap
/// at `MAX_TAGS`. `wc::evaluate` already applies the same rules at parse
/// time; repeating them here keeps direct `put` callers (control-plane
/// entry store, tests) from indexing unbounded or malformed tag names.
fn normalize_index_tags(tags: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for tag in tags {
        let tag = tag.trim().to_ascii_lowercase();
        if tag.is_empty() || tag.len() > MAX_TAG_LEN || seen.contains(&tag) {
            continue;
        }
        if !tag.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            continue;
        }
        seen.insert(tag.clone());
        out.push(tag);
        if out.len() >= MAX_TAGS {
            break;
        }
    }
    out
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// One tag's state probed before a shared store (see
/// `RedisSharedTier::probe_tag_index`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct TagProbe {
    members: usize,
    is_member: bool,
    /// Redis `PTTL`: `-2` no key, `-1` key without expiry, else ms left.
    pttl_ms: i64,
    /// Tenant-registry score (index expiry, epoch ms), if registered.
    registry_score_ms: Option<i64>,
}

/// What one admitted tag needs written to the tag index.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TagIndexItem {
    tag: String,
    /// Extend the tag SET expiry to this epoch-ms instant (`PEXPIREAT`),
    /// or `None` to keep the existing (later) expiry untouched.
    tag_expiry_ms: Option<i64>,
    /// Registry score: the latest expiry known for this tag.
    registry_score_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TagIndexPlan {
    items: Vec<TagIndexItem>,
    /// Extend the tenant registry expiry to this instant, if needed.
    registry_expiry_ms: Option<i64>,
}

/// `PTTL` result -> expiry to set so the key lives until `desired_ms`:
/// set it when the key is new (`-2`) or has no expiry (`-1`, e.g. a legacy
/// unbounded set), or when the desired instant is later than the current
/// one. Never shorten: a short-lived entry sharing a tag must not expire
/// the index out from under a longer-lived entry with the same tag.
fn extend_expiry(current_pttl_ms: i64, now_ms: i64, desired_ms: i64) -> Option<i64> {
    match current_pttl_ms {
        -1 | -2 => Some(desired_ms),
        p if p >= 0 => {
            if now_ms.saturating_add(p) < desired_ms {
                Some(desired_ms)
            } else {
                None
            }
        }
        _ => Some(desired_ms),
    }
}

/// Decide, purely from probed Redis state, whether indexing `tags` for one
/// store fits the member/distinct-tag caps. Refusal happens here, before
/// any allocation in Redis; existing members/registered tags do not
/// consume new capacity. `registered_tags` is the tenant registry size
/// after pruning expired scores.
#[allow(clippy::too_many_arguments)]
fn plan_tag_index(
    tags: &[String],
    probes: &[TagProbe],
    registered_tags: usize,
    registry_pttl_ms: i64,
    now_ms: i64,
    entry_expiry_ms: i64,
    max_members_per_tag: usize,
    max_distinct_tags_per_tenant: usize,
) -> Result<TagIndexPlan, SharedError> {
    if probes.len() != tags.len() {
        return Err(SharedError("tag index probe mismatch".to_string()));
    }
    let mut items = Vec::with_capacity(tags.len());
    let mut new_slots = 0usize;
    for (tag, probe) in tags.iter().zip(probes) {
        if !probe.is_member && probe.members >= max_members_per_tag {
            return Err(SharedError("tag index member cap exceeded".to_string()));
        }
        let registry_score_ms = match probe.registry_score_ms {
            Some(score) => score.max(entry_expiry_ms),
            None => {
                if registered_tags.saturating_add(new_slots).saturating_add(1)
                    > max_distinct_tags_per_tenant
                {
                    return Err(SharedError("tag index tenant cap exceeded".to_string()));
                }
                new_slots += 1;
                entry_expiry_ms
            }
        };
        items.push(TagIndexItem {
            tag: tag.clone(),
            tag_expiry_ms: extend_expiry(probe.pttl_ms, now_ms, entry_expiry_ms),
            registry_score_ms,
        });
    }
    Ok(TagIndexPlan {
        items,
        registry_expiry_ms: extend_expiry(registry_pttl_ms, now_ms, entry_expiry_ms),
    })
}

fn value_i64(value: &redis::Value) -> i64 {
    match value {
        redis::Value::Int(i) => *i,
        redis::Value::BulkString(bytes) => std::str::from_utf8(bytes)
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0),
        redis::Value::SimpleString(s) => s.trim().parse().unwrap_or(0),
        _ => 0,
    }
}

fn value_score_ms(value: &redis::Value) -> Option<i64> {
    fn parse(s: &str) -> Option<i64> {
        if let Ok(ms) = s.trim().parse::<i64>() {
            return Some(ms);
        }
        let score = s.trim().parse::<f64>().ok()?;
        score.is_finite().then_some(score as i64)
    }
    match value {
        redis::Value::Nil => None,
        redis::Value::Int(i) => Some(*i),
        redis::Value::BulkString(bytes) => std::str::from_utf8(bytes).ok().and_then(parse),
        redis::Value::SimpleString(s) => parse(s),
        _ => None,
    }
}

/// Redis/Kvrocks shared tier: one Redis hash per base key (field = variant),
/// a tag SET per (tenant, tag), bounded commands with a timeout. Any command
/// error/timeout surfaces as `SharedError` and the ingress degrades locally.
/// One lazy reconnect attempt per window. A Redis that is down at startup
/// therefore keeps the host local-only but recovers automatically when the
/// backend appears, without a host restart.
///
/// Tag-index keys are bounded and expiring: every tag SET carries an
/// extend-only TTL aligned with the longest entry indexed under it, member
/// and distinct-tag counts per tenant are capped before any write, purges
/// remove the deleted base keys from their tag sets, and tag purges walk
/// sets with `SSCAN` pages instead of loading a whole set into memory.
///
/// Byte quotas track live bytes only: every charged base hash sits in an
/// expiry-scored sorted set, stores prune expired members (crediting their
/// bytes) before admission, overwrites charge the size difference, and
/// purges credit what they delete in the same script that deletes it.
const REDIS_RETRY_AFTER: Duration = Duration::from_secs(5);

pub struct RedisSharedTier {
    client: redis::Client,
    conn: tokio::sync::Mutex<Option<ConnectionManager>>,
    last_attempt: std::sync::Mutex<Option<std::time::Instant>>,
    timeout: Duration,
    max_tag_members_per_tag: usize,
    max_distinct_tag_keys_per_tenant: usize,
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
            max_tag_members_per_tag: MAX_TAG_INDEX_MEMBERS_PER_TAG,
            max_distinct_tag_keys_per_tenant: MAX_DISTINCT_TAG_INDEX_KEYS_PER_TENANT,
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

    /// One bounded `SCAN` page for `pattern` (`COUNT` is a hint, so pages
    /// stay small in practice and callers never hold every matching key).
    async fn scan_page(
        &self,
        pattern: &str,
        cursor: &str,
    ) -> Result<(String, Vec<String>), SharedError> {
        let mut conn = self.connection().await?;
        self.cmd(
            redis::cmd("SCAN")
                .arg(cursor)
                .arg("MATCH")
                .arg(pattern)
                .arg("COUNT")
                .arg(TAG_INDEX_SCAN_COUNT)
                .query_async(&mut conn),
        )
        .await
    }

    /// Probe the tag-index state a store is about to touch, in one
    /// pipeline: prune expired tenant-registry scores, then the registry
    /// size/TTL, then per tag the set cardinality, membership of this
    /// base key, registry score, and set TTL. The caller plans against
    /// this snapshot and refuses over-cap stores before writing anything;
    /// a racing store can overshoot a cap only by the racing degree.
    async fn probe_tag_index(
        &self,
        tenant: &str,
        data_key: &str,
        tags: &[String],
        now_ms: i64,
    ) -> Result<(usize, i64, Vec<TagProbe>), SharedError> {
        let registry = tenant_tag_registry_key(tenant);
        let mut pipe = redis::pipe();
        pipe.cmd("ZREMRANGEBYSCORE")
            .arg(&registry)
            .arg("-inf")
            .arg(now_ms);
        pipe.zcard(&registry).pttl(&registry);
        for tag in tags {
            let idx = tag_key(tenant, tag);
            pipe.scard(&idx)
                .sismember(&idx, data_key)
                .zscore(&registry, tag)
                .pttl(&idx);
        }
        let mut conn = self.connection().await?;
        let values: Vec<redis::Value> = self.cmd(pipe.query_async(&mut conn)).await?;
        if values.len() != 3 + tags.len() * 4 {
            return Err(SharedError("tag index probe mismatch".to_string()));
        }
        let registered_tags = value_i64(&values[1]).max(0) as usize;
        let registry_pttl_ms = value_i64(&values[2]);
        let mut probes = Vec::with_capacity(tags.len());
        for i in 0..tags.len() {
            let at = 3 + i * 4;
            probes.push(TagProbe {
                members: value_i64(&values[at]).max(0) as usize,
                is_member: value_i64(&values[at + 1]) != 0,
                registry_score_ms: value_score_ms(&values[at + 2]),
                pttl_ms: value_i64(&values[at + 3]),
            });
        }
        Ok((registered_tags, registry_pttl_ms, probes))
    }

    /// Delete tag-index keys left empty by a purge and unregister their
    /// tags. Tags still holding other members keep their set and expiry.
    async fn drop_empty_tag_keys(&self, tenant: &str, tags: &[String]) -> Result<(), SharedError> {
        if tags.is_empty() {
            return Ok(());
        }
        let mut pipe = redis::pipe();
        for tag in tags {
            pipe.scard(tag_key(tenant, tag));
        }
        let mut conn = self.connection().await?;
        let counts: Vec<redis::Value> = self.cmd(pipe.query_async(&mut conn)).await?;
        if counts.len() != tags.len() {
            return Err(SharedError("tag index probe mismatch".to_string()));
        }
        let registry = tenant_tag_registry_key(tenant);
        let mut cleanup = redis::pipe();
        let mut any = false;
        for (tag, count) in tags.iter().zip(&counts) {
            if value_i64(count) == 0 {
                cleanup.del(tag_key(tenant, tag)).ignore();
                cleanup.zrem(&registry, tag).ignore();
                any = true;
            }
        }
        if any {
            let mut conn = self.connection().await?;
            let _: () = self.cmd(cleanup.query_async(&mut conn)).await?;
        }
        Ok(())
    }

    /// Delete every data key matching `pred`, streaming `SCAN` pages so a
    /// tenant with very many keys is never materialized as one list. Each
    /// deleted key is also removed from the tag sets its stored variants
    /// were indexed under; sets left empty are dropped and unregistered.
    async fn delete_matching(
        &self,
        tenant: &str,
        pred: impl Fn(&str) -> bool,
    ) -> Result<usize, SharedError> {
        let pattern = format!("of:wc:{tenant}\u{1f}*");
        let mut cursor = "0".to_string();
        let mut removed = 0usize;
        loop {
            let (next, batch) = self.scan_page(&pattern, &cursor).await?;
            let keys: Vec<String> = batch.into_iter().filter(|k| pred(base_of_key(k))).collect();
            if !keys.is_empty() {
                let mut affected: HashMap<String, Vec<String>> = HashMap::new();
                for key in &keys {
                    let mut conn = self.connection().await?;
                    let map: HashMap<String, String> = self.cmd(conn.hgetall(key)).await?;
                    let mut tags: Vec<String> = Vec::new();
                    for raw in map.values() {
                        if let Ok(record) = serde_json::from_str::<SharedRecord>(raw) {
                            tags.extend(record.tags);
                        }
                    }
                    for tag in normalize_index_tags(&tags) {
                        affected.entry(tag).or_default().push(key.clone());
                    }
                }
                let mut pipe = redis::pipe();
                // Delete and credit the deleted keys' quota charge in one
                // atomic script so a racing store cannot observe (or
                // re-charge) a half-released key.
                pipe.cmd("EVAL")
                    .arg(quota_script(REDIS_DROP_KEYS_SCRIPT_BODY))
                    .arg(3)
                    .arg(QUOTA_EXPIRY_KEY)
                    .arg(QUOTA_SIZE_KEY)
                    .arg(GLOBAL_QUOTA_KEY)
                    .arg(&keys)
                    .ignore();
                for (tag, members) in &affected {
                    pipe.srem(tag_key(tenant, tag), members).ignore();
                }
                let mut conn = self.connection().await?;
                let _: () = self.cmd(pipe.query_async(&mut conn)).await?;
                removed += keys.len();
                let affected_tags: Vec<String> = affected.keys().cloned().collect();
                self.drop_empty_tag_keys(tenant, &affected_tags).await?;
            }
            if next == "0" {
                break;
            }
            cursor = next;
        }
        Ok(removed)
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
        // Metadata first: HGETALL only the small per-variant metadata
        // hash, pick the live variant whose Vary matches, then fetch
        // THAT body alone. Loading + parsing every variant body per
        // lookup (the previous shape) let one unmatched Vary value
        // force a full-base transfer on every request.
        let mut conn = self.connection().await?;
        let meta_map: HashMap<String, String> =
            self.cmd(conn.hgetall(redis_meta_key(base))).await?;
        for (field, raw) in &meta_map {
            let Ok(meta) = serde_json::from_str::<SharedMeta>(raw) else {
                continue;
            };
            if meta.expired(now) || !meta.matches(req) {
                continue;
            }
            let raw_body: Option<String> = self.cmd(conn.hget(redis_key(base), field)).await?;
            let Some(raw_body) = raw_body else {
                continue;
            };
            let Ok(record) = serde_json::from_str::<SharedRecord>(&raw_body) else {
                continue;
            };
            let Some(entry) = record.into_entry() else {
                continue;
            };
            // Re-check against the fetched record: a racing rewrite
            // under the same field must not serve a different variant
            // than the metadata selected.
            if entry_expired(&entry, now) || !entry_matches(&entry, req) {
                continue;
            }
            return Ok(Some(entry));
        }
        Ok(None)
    }

    async fn put(&self, base: &str, entry: &Entry) -> Result<(), SharedError> {
        let key = redis_key(base);
        let field = variant_field(entry);
        // Reject oversize entries before encoding or contacting Redis;
        // the Lua script checks the variant and byte quotas atomically
        // with the write so concurrent pods cannot race past them.
        if entry_accounted_size(entry) > self.quotas.max_entry_bytes {
            return Err(SharedError(
                "shared cache entry exceeds per-entry limit".to_string(),
            ));
        }
        let value = serde_json::to_string(&SharedRecord::from(entry))
            .map_err(|e| SharedError(e.to_string()))?;
        let meta_value = serde_json::to_string(&SharedMeta::from(entry))
            .map_err(|e| SharedError(e.to_string()))?;
        let ttl = (entry.fresh_for + entry.stale_for.max(entry.swr_for))
            .as_millis()
            .max(1) as i64;
        // Bound the tag index *before* allocating anything: probe the
        // per-tag sets and the tenant registry, then plan. An over-cap
        // store is refused here (no data key and no index membership is
        // written) instead of growing Redis without limit. The caller
        // degrades to the local tier, exactly like any shared failure.
        let tenant = base.split('\u{1f}').next().filter(|t| !t.is_empty());
        let tags = match tenant {
            Some(_) => normalize_index_tags(&entry.tags),
            None => Vec::new(),
        };
        let now_ms = now_ms();
        let entry_expiry_ms = now_ms.saturating_add(ttl);
        let plan = if tags.is_empty() {
            None
        } else {
            let tenant = tenant.unwrap_or_default();
            let (registered, registry_pttl, probes) =
                self.probe_tag_index(tenant, &key, &tags, now_ms).await?;
            Some(plan_tag_index(
                &tags,
                &probes,
                registered,
                registry_pttl,
                now_ms,
                entry_expiry_ms,
                self.max_tag_members_per_tag,
                self.max_distinct_tag_keys_per_tenant,
            )?)
        };
        let tenant = tenant.unwrap_or_default();
        let items: &[TagIndexItem] = plan.as_ref().map_or(&[], |p| p.items.as_slice());
        let registry_expiry_ms = plan
            .as_ref()
            .and_then(|p| p.registry_expiry_ms)
            .unwrap_or(0);
        let to_i64 = |v: usize| i64::try_from(v).unwrap_or(i64::MAX);
        // One round trip: quota admission (live-byte tenant/global
        // quotas, variant cap), metadata + TTL, quota charge, and every
        // tag-index membership with its extend-only expiry and tenant
        // registry entry. A response may carry up to MAX_TAGS tags;
        // per-tag round trips would make a single store cost thousands.
        let mut cmd = redis::cmd("EVAL");
        cmd.arg(quota_script(REDIS_PUT_SCRIPT_BODY))
            .arg(7 + items.len())
            .arg(&key)
            .arg(tenant_quota_key(tenant))
            .arg(GLOBAL_QUOTA_KEY)
            .arg(QUOTA_EXPIRY_KEY)
            .arg(QUOTA_SIZE_KEY)
            .arg(tenant_tag_registry_key(tenant));
        for item in items {
            cmd.arg(tag_key(tenant, &item.tag));
        }
        // Metadata hash key LAST (the script derives it as
        // KEYS[6 + tag_count + 1]); its value rides as the final ARGV.
        cmd.arg(redis_meta_key(base));
        cmd.arg(&field)
            .arg(&value)
            .arg(ttl)
            .arg(now_ms)
            .arg(to_i64(self.quotas.max_tenant_bytes))
            .arg(to_i64(self.quotas.max_global_bytes))
            .arg(to_i64(self.quotas.max_variants_per_base))
            .arg(QUOTA_PRUNE_BATCH)
            .arg(registry_expiry_ms)
            .arg(items.len());
        for item in items {
            cmd.arg(&item.tag)
                .arg(item.tag_expiry_ms.unwrap_or(0))
                .arg(item.registry_score_ms);
        }
        cmd.arg(&meta_value);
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
        let want = normalize_index_tags(tags);
        if want.is_empty() {
            return Ok(0);
        }
        let registry = tenant_tag_registry_key(tenant);
        let mut removed = 0usize;
        for tag in &want {
            let idx = tag_key(tenant, tag);
            // Walk the set with bounded `SSCAN` pages (never `SMEMBERS`,
            // which would load a legacy or hostile set wholesale).
            // Processed members are `SREM`ed page by page, so memory stays
            // at one page plus one entry hash at a time however large the
            // set is; members whose data key already expired are simply
            // dropped from the index.
            let mut cursor = "0".to_string();
            loop {
                let mut conn = self.connection().await?;
                let (next, members): (String, Vec<String>) = self
                    .cmd(
                        redis::cmd("SSCAN")
                            .arg(&idx)
                            .arg(&cursor)
                            .arg("COUNT")
                            .arg(TAG_INDEX_SCAN_COUNT)
                            .query_async(&mut conn),
                    )
                    .await?;
                for key in &members {
                    let mut conn = self.connection().await?;
                    let map: HashMap<String, String> = self.cmd(conn.hgetall(key)).await?;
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
                        }
                    }
                    removed += fields.len();
                    // Delete the matching variants, drop a hash left
                    // empty, and credit the freed bytes back to the
                    // quota counters in one atomic script.
                    let mut conn = self.connection().await?;
                    let _: i64 = self
                        .cmd(
                            redis::cmd("EVAL")
                                .arg(quota_script(REDIS_DROP_FIELDS_SCRIPT_BODY))
                                .arg(5)
                                .arg(key)
                                .arg(QUOTA_EXPIRY_KEY)
                                .arg(QUOTA_SIZE_KEY)
                                .arg(GLOBAL_QUOTA_KEY)
                                .arg(redis_meta_key(base_of_key(key)))
                                .arg(&fields)
                                .query_async(&mut conn),
                        )
                        .await?;
                }
                if !members.is_empty() {
                    let mut conn = self.connection().await?;
                    let dropped: usize = self.cmd(conn.srem(&idx, &members)).await?;
                    if dropped == 0 {
                        // Members vanished under a race; rescanning the
                        // same page would spin without progress.
                        break;
                    }
                }
                if next == "0" {
                    break;
                }
                cursor = next;
            }
            // The purged tag's index is gone (empty, or holding only
            // members raced in after the walk; keep those and their
            // expiry by not deleting a non-empty set here).
            let mut conn = self.connection().await?;
            let left: usize = self.cmd(conn.scard(&idx)).await?;
            if left == 0 {
                let mut pipe = redis::pipe();
                pipe.del(&idx).ignore();
                pipe.zrem(&registry, tag).ignore();
                let mut conn = self.connection().await?;
                let _: () = self.cmd(pipe.query_async(&mut conn)).await?;
            }
        }
        Ok(removed)
    }

    async fn purge_prefix(&self, tenant: &str, prefix: &str) -> Result<usize, SharedError> {
        self.delete_matching(tenant, |base| {
            key_path(base).is_some_and(|p| p.starts_with(prefix))
        })
        .await
    }

    async fn purge_all(&self, tenant: &str) -> Result<usize, SharedError> {
        let removed = self.delete_matching(tenant, |_| true).await?;
        // Drop any tag-index keys left behind (members whose data keys had
        // already expired) and the tenant registry, in `SCAN` pages.
        let pattern = format!("of:wc:tag:{tenant}:*");
        let mut cursor = "0".to_string();
        loop {
            let (next, batch) = self.scan_page(&pattern, &cursor).await?;
            if !batch.is_empty() {
                let mut conn = self.connection().await?;
                let _: () = self
                    .cmd(redis::cmd("DEL").arg(&batch).query_async(&mut conn))
                    .await?;
            }
            if next == "0" {
                break;
            }
            cursor = next;
        }
        let mut conn = self.connection().await?;
        let _: () = self.cmd(conn.del(tenant_tag_registry_key(tenant))).await?;
        Ok(removed)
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
    fn no_cache_with_swr_classifies_expired() {
        let mut e = entry();
        e.stored_at = SystemTime::now() - Duration::from_secs(5);
        e.fresh_for = Duration::ZERO;
        e.swr_for = Duration::from_secs(10);
        e.no_cache = true;
        assert!(matches!(
            classify_entry(e, SystemTime::now()),
            Lookup::Expired
        ));
    }

    #[test]
    fn shared_meta_matches_and_expires_without_body() {
        // The metadata record alone must drive variant selection:
        // Vary match + expiry, with no body/status present.
        let mut e = entry();
        e.vary = vec![("x-v".to_string(), Some("a".to_string()))];
        e.body = Bytes::from(vec![7u8; 1024 * 1024]);
        let meta = SharedMeta::from(&e);
        // The encoded meta stays small however large the body is.
        let encoded = serde_json::to_string(&meta).unwrap();
        assert!(
            encoded.len() < 512,
            "meta encoding grew: {} bytes",
            encoded.len()
        );

        let mut h = HeaderMap::new();
        h.insert(
            HeaderName::from_static("x-v"),
            HeaderValue::from_static("a"),
        );
        assert!(meta.matches(&h));
        h.insert(
            HeaderName::from_static("x-v"),
            HeaderValue::from_static("b"),
        );
        assert!(!meta.matches(&h));
        assert!(!meta.expired(SystemTime::now()));

        let mut stale = entry();
        stale.stored_at = SystemTime::now() - Duration::from_secs(3600);
        assert!(SharedMeta::from(&stale).expired(SystemTime::now()));
    }

    #[test]
    fn shared_meta_expired_tolerates_absurd_timestamps() {
        // Metadata is parsed from Redis per lookup: absurd values
        // must classify, never overflow-panic.
        let mut meta = SharedMeta::from(&entry());
        meta.stored_at_ms = u64::MAX;
        // Representable-but-absurd: a far-future stored_at clamps the
        // age to zero (the Redis TTL still bounds the entry itself);
        // the point is classification without overflow-panic.
        assert!(!meta.expired(SystemTime::now()));
        meta.stored_at_ms = 0;
        meta.fresh_for_ms = u64::MAX;
        meta.stale_for_ms = u64::MAX;
        meta.swr_for_ms = u64::MAX;
        assert!(
            !meta.expired(SystemTime::now()),
            "absurd fresh window reads as never-expiring"
        );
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
    fn normalize_index_tags_bounds_and_dedupes() {
        let tags = vec![
            "Page".to_string(),
            "PAGE".to_string(),
            " ok-tag ".to_string(),
            "".to_string(),
            "bad tag".to_string(),
            "x".repeat(MAX_TAG_LEN + 1),
        ];
        assert_eq!(
            normalize_index_tags(&tags),
            vec!["page".to_string(), "ok-tag".to_string()]
        );
    }

    fn probe(
        members: usize,
        is_member: bool,
        pttl_ms: i64,
        registry_score_ms: Option<i64>,
    ) -> TagProbe {
        TagProbe {
            members,
            is_member,
            pttl_ms,
            registry_score_ms,
        }
    }

    #[test]
    fn tag_plan_refuses_new_distinct_tag_at_tenant_cap() {
        // Registry already holds the tenant cap of 2; a brand-new tag from
        // a dummy tenant must be refused during planning, before any
        // Redis allocation for it.
        let plan = plan_tag_index(
            &["brand-new".to_string()],
            &[probe(0, false, -2, None)],
            2,
            50_000,
            1_000,
            61_000,
            10,
            2,
        );
        assert!(plan.is_err());
        // Two new tags in one store also refuse cumulatively: the second
        // one would exceed the cap even though each fits alone against
        // the probed count of 1.
        let plan = plan_tag_index(
            &["a".to_string(), "b".to_string()],
            &[probe(0, false, -2, None), probe(0, false, -2, None)],
            1,
            50_000,
            1_000,
            61_000,
            10,
            2,
        );
        assert!(plan.is_err());
        // A tag already registered for the tenant consumes no new slot
        // and is admitted at the cap.
        let plan = plan_tag_index(
            &["known".to_string()],
            &[probe(1, false, 50_000, Some(61_000))],
            2,
            50_000,
            1_000,
            61_000,
            10,
            2,
        )
        .unwrap();
        assert_eq!(plan.items.len(), 1);
        assert_eq!(plan.items[0].tag, "known");
    }

    #[test]
    fn tag_plan_refuses_member_growth_at_per_tag_cap() {
        // A new base key under a full tag set is refused...
        let plan = plan_tag_index(
            &["popular".to_string()],
            &[probe(10, false, 50_000, Some(61_000))],
            1,
            50_000,
            1_000,
            61_000,
            10,
            100,
        );
        assert!(plan.is_err());
        // ...but re-storing a base key already in the set grows nothing
        // and stays admissible at the cap.
        let plan = plan_tag_index(
            &["popular".to_string()],
            &[probe(10, true, 50_000, Some(61_000))],
            1,
            50_000,
            1_000,
            61_000,
            10,
            100,
        )
        .unwrap();
        assert_eq!(plan.items.len(), 1);
    }

    #[test]
    fn tag_plan_extends_expiry_only_and_keeps_longest_score() {
        let tags = vec![
            "new".to_string(),
            "legacy-no-expiry".to_string(),
            "shorter".to_string(),
            "longer".to_string(),
        ];
        let probes = vec![
            probe(0, false, -2, None),
            probe(3, false, -1, None),
            probe(1, false, 10_000, Some(200_000)),
            probe(1, false, 100_000, Some(200_000)),
        ];
        let plan = plan_tag_index(&tags, &probes, 2, 5_000, 1_000, 61_000, 10, 100).unwrap();
        // New and legacy (no-expiry) sets gain the entry expiry.
        assert_eq!(plan.items[0].tag_expiry_ms, Some(61_000));
        assert_eq!(plan.items[1].tag_expiry_ms, Some(61_000));
        // A later existing expiry is never shortened by this entry...
        assert_eq!(plan.items[3].tag_expiry_ms, None);
        // ...and the registry keeps the longest known score per tag.
        assert_eq!(plan.items[2].registry_score_ms, 200_000);
        assert_eq!(plan.items[3].registry_score_ms, 200_000);
        assert_eq!(plan.items[0].registry_score_ms, 61_000);
        // The registry key itself is extended to the entry expiry when
        // its probed TTL would end sooner.
        assert_eq!(plan.registry_expiry_ms, Some(61_000));
    }

    #[test]
    fn value_decoders_read_probe_replies() {
        assert_eq!(value_i64(&redis::Value::Int(-2)), -2);
        assert_eq!(value_score_ms(&redis::Value::Nil), None);
        assert_eq!(
            value_score_ms(&redis::Value::BulkString(b"1730000000000".to_vec())),
            Some(1_730_000_000_000)
        );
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
    async fn inmemory_quota_ignores_expired_entries() {
        let mut tier = InMemorySharedTier::new();
        tier.quotas.max_tenant_bytes = 2 * entry_accounted_size(&entry());
        let base_for = |path: &str| format!("t\u{1f}w\u{1f}v\u{1f}default\u{1f}{path}?");
        tier.put(&base_for("/live"), &entry()).await.unwrap();
        let mut gone = entry();
        gone.stored_at = SystemTime::now() - Duration::from_secs(120);
        tier.put(&base_for("/gone"), &gone).await.unwrap();
        // The expired entry no longer counts, so a new one fits.
        tier.put(&base_for("/new"), &entry()).await.unwrap();
        assert!(tier.put(&base_for("/over"), &entry()).await.is_err());
    }

    #[tokio::test]
    async fn redis_quota_credits_expired_and_deleted_bytes_when_configured() {
        let Ok(url) = std::env::var("OF_TEST_REDIS_URL") else {
            return;
        };
        async fn charged(tier: &RedisSharedTier, tenant: &str) -> i64 {
            let mut conn = tier.connection().await.unwrap();
            let v: Option<i64> = tier.cmd(conn.get(tenant_quota_key(tenant))).await.unwrap();
            v.unwrap_or(0)
        }
        async fn pttl(tier: &RedisSharedTier, key: &str) -> i64 {
            let mut conn = tier.connection().await.unwrap();
            tier.cmd(conn.pttl(key)).await.unwrap()
        }
        let encoded = |e: &Entry| -> i64 {
            serde_json::to_string(&SharedRecord::from(e)).unwrap().len() as i64
        };
        let mut tier = RedisSharedTier::new(&url, 1_000).unwrap();
        let tenant = format!("rq-{}", std::process::id());
        let base_for = |path: &str| format!("{tenant}\u{1f}w\u{1f}v\u{1f}default\u{1f}{path}?");
        tier.purge_all(&tenant).await.unwrap();

        let mut long = entry();
        long.tags = vec!["keep".to_string()];
        let mut short = entry();
        short.tags = vec![];
        short.fresh_for = Duration::from_millis(300);
        let mut fresh = short.clone();
        fresh.fresh_for = Duration::from_secs(60);
        fresh.tags = vec!["drop".to_string()];
        // Room for the long-lived entry plus one short one (with slack),
        // never for both short ones at once.
        let quota = encoded(&long) + encoded(&short) + encoded(&short) / 2;
        assert!(encoded(&fresh) <= encoded(&short) + encoded(&short) / 2);
        tier.quotas.max_tenant_bytes = quota as usize;

        tier.put(&base_for("/long"), &long).await.unwrap();
        tier.put(&base_for("/short"), &short).await.unwrap();
        assert_eq!(
            charged(&tier, &tenant).await,
            encoded(&long) + encoded(&short)
        );
        assert!(tier.put(&base_for("/fresh"), &fresh).await.is_err());

        // Let Redis expire the short entry on its own (no purge). Its
        // bytes must be credited back, so the next store is admitted
        // even though the long entry keeps the tenant active.
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while pttl(&tier, &redis_key(&base_for("/short"))).await != -2 {
            assert!(std::time::Instant::now() < deadline, "entry never expired");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        tier.put(&base_for("/fresh"), &fresh).await.unwrap();
        assert_eq!(
            charged(&tier, &tenant).await,
            encoded(&long) + encoded(&fresh)
        );

        // Overwriting a variant charges only the difference.
        tier.put(&base_for("/long"), &long).await.unwrap();
        assert_eq!(
            charged(&tier, &tenant).await,
            encoded(&long) + encoded(&fresh)
        );

        // Explicit deletes credit what they remove.
        assert_eq!(
            tier.purge_tags(&tenant, &["drop".to_string()])
                .await
                .unwrap(),
            1
        );
        assert_eq!(charged(&tier, &tenant).await, encoded(&long));
        tier.purge_all(&tenant).await.unwrap();
        assert_eq!(charged(&tier, &tenant).await, 0);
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

    #[tokio::test]
    async fn redis_tag_index_is_capped_expiring_and_cleaned_when_configured() {
        let Ok(url) = std::env::var("OF_TEST_REDIS_URL") else {
            return;
        };
        fn tagged(tags: &[&str], fresh_secs: u64) -> Entry {
            let mut e = entry();
            e.tags = tags.iter().map(|t| t.to_string()).collect();
            e.fresh_for = Duration::from_secs(fresh_secs);
            e
        }
        fn base_for(tenant: &str, path: &str) -> String {
            format!("{tenant}\u{1f}w\u{1f}v\u{1f}default\u{1f}{path}?")
        }
        async fn pttl(tier: &RedisSharedTier, key: &str) -> i64 {
            let mut conn = tier.connection().await.unwrap();
            tier.cmd(conn.pttl(key)).await.unwrap()
        }
        async fn exists(tier: &RedisSharedTier, key: &str) -> bool {
            let mut conn = tier.connection().await.unwrap();
            tier.cmd(conn.exists(key)).await.unwrap()
        }
        async fn scard(tier: &RedisSharedTier, key: &str) -> i64 {
            let mut conn = tier.connection().await.unwrap();
            tier.cmd(conn.scard(key)).await.unwrap()
        }
        async fn zscore(tier: &RedisSharedTier, tenant: &str, tag: &str) -> Option<String> {
            let mut conn = tier.connection().await.unwrap();
            tier.cmd(conn.zscore(tenant_tag_registry_key(tenant), tag))
                .await
                .unwrap()
        }
        let pid = std::process::id();

        // Distinct-tag cap: a dummy tenant minting a new tag per request
        // is refused before the data key or the tag SET is allocated.
        let tenant = format!("rt-tags-cap-{pid}");
        let mut tier = RedisSharedTier::new(&url, 1_000).unwrap();
        tier.max_distinct_tag_keys_per_tenant = 2;
        tier.max_tag_members_per_tag = 10;
        tier.purge_all(&tenant).await.unwrap();
        let b1 = base_for(&tenant, "/a");
        tier.put(&b1, &tagged(&["a", "b"], 60)).await.unwrap();
        assert!(tier
            .get(&b1, &HeaderMap::new(), SystemTime::now())
            .await
            .unwrap()
            .is_some());
        let b2 = base_for(&tenant, "/b");
        assert!(tier.put(&b2, &tagged(&["a", "b", "c"], 60)).await.is_err());
        assert!(tier
            .get(&b2, &HeaderMap::new(), SystemTime::now())
            .await
            .unwrap()
            .is_none());
        let b3 = base_for(&tenant, "/c");
        assert!(tier.put(&b3, &tagged(&["c"], 60)).await.is_err());
        assert!(!exists(&tier, &tag_key(&tenant, "c")).await);
        tier.purge_all(&tenant).await.unwrap();

        // Per-tag member cap: the third distinct base key under one tag
        // is refused and not stored.
        let tenant = format!("rt-tags-mem-{pid}");
        let mut tier = RedisSharedTier::new(&url, 1_000).unwrap();
        tier.max_distinct_tag_keys_per_tenant = 10;
        tier.max_tag_members_per_tag = 2;
        tier.purge_all(&tenant).await.unwrap();
        for path in ["/m1", "/m2"] {
            tier.put(&base_for(&tenant, path), &tagged(&["shared"], 60))
                .await
                .unwrap();
        }
        let b3 = base_for(&tenant, "/m3");
        assert!(tier.put(&b3, &tagged(&["shared"], 60)).await.is_err());
        assert!(tier
            .get(&b3, &HeaderMap::new(), SystemTime::now())
            .await
            .unwrap()
            .is_none());
        tier.purge_all(&tenant).await.unwrap();

        // Tag SETs expire with their entries, a short entry never
        // shortens a shared tag's expiry, and a legacy no-expiry set
        // gains an expiry on the next store under it.
        let tenant = format!("rt-tags-ttl-{pid}");
        let tier = RedisSharedTier::new(&url, 1_000).unwrap();
        tier.purge_all(&tenant).await.unwrap();
        tier.put(&base_for(&tenant, "/long"), &tagged(&["shared"], 60))
            .await
            .unwrap();
        tier.put(&base_for(&tenant, "/short"), &tagged(&["shared"], 1))
            .await
            .unwrap();
        let shared_pttl = pttl(&tier, &tag_key(&tenant, "shared")).await;
        assert!(
            shared_pttl > 30_000,
            "shared tag TTL shortened: {shared_pttl}"
        );
        tier.put(&base_for(&tenant, "/ttl"), &tagged(&["only-ttl"], 1))
            .await
            .unwrap();
        let only_pttl = pttl(&tier, &tag_key(&tenant, "only-ttl")).await;
        assert!((0..=1_500).contains(&only_pttl), "tag TTL: {only_pttl}");
        // The whole tag key expires instead of living forever.
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while pttl(&tier, &tag_key(&tenant, "only-ttl")).await != -2 {
            assert!(
                std::time::Instant::now() < deadline,
                "tag key never expired"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        {
            let mut conn = tier.connection().await.unwrap();
            let _: i64 = tier
                .cmd(conn.sadd(tag_key(&tenant, "legacy"), "of:wc:orphan"))
                .await
                .unwrap();
        }
        assert_eq!(pttl(&tier, &tag_key(&tenant, "legacy")).await, -1);
        tier.put(&base_for(&tenant, "/legacy"), &tagged(&["legacy"], 60))
            .await
            .unwrap();
        assert!(pttl(&tier, &tag_key(&tenant, "legacy")).await > 0);
        tier.purge_all(&tenant).await.unwrap();

        // Purges remove base keys from their tag sets: a worker purge
        // leaves only the surviving member indexed, a tag purge drops
        // the emptied tag key and its registry entry, and purge-all
        // drops the rest.
        let tenant = format!("rt-tags-purge-{pid}");
        let tier = RedisSharedTier::new(&url, 1_000).unwrap();
        tier.purge_all(&tenant).await.unwrap();
        let p1 = base_for(&tenant, "/p1");
        let p2 = base_for(&tenant, "/p2");
        let p3 = format!("{tenant}\u{1f}w2\u{1f}v\u{1f}default\u{1f}/p3?");
        tier.put(&p1, &tagged(&["one"], 60)).await.unwrap();
        tier.put(&p2, &tagged(&["one", "two"], 60)).await.unwrap();
        tier.put(&p3, &tagged(&["one"], 60)).await.unwrap();
        assert_eq!(scard(&tier, &tag_key(&tenant, "one")).await, 3);
        assert_eq!(tier.purge_worker(&tenant, "w").await.unwrap(), 2);
        assert!(tier
            .get(&p1, &HeaderMap::new(), SystemTime::now())
            .await
            .unwrap()
            .is_none());
        assert!(tier
            .get(&p3, &HeaderMap::new(), SystemTime::now())
            .await
            .unwrap()
            .is_some());
        // Only the surviving member stays indexed under "one", and
        // "two" (whose only member was purged) is dropped entirely.
        assert_eq!(scard(&tier, &tag_key(&tenant, "one")).await, 1);
        assert!(!exists(&tier, &tag_key(&tenant, "two")).await);
        assert!(zscore(&tier, &tenant, "two").await.is_none());
        assert_eq!(
            tier.purge_tags(&tenant, &["ONE".to_string()])
                .await
                .unwrap(),
            1
        );
        assert!(tier
            .get(&p3, &HeaderMap::new(), SystemTime::now())
            .await
            .unwrap()
            .is_none());
        assert!(!exists(&tier, &tag_key(&tenant, "one")).await);
        assert!(zscore(&tier, &tenant, "one").await.is_none());
        assert_eq!(tier.purge_all(&tenant).await.unwrap(), 0);
        assert!(!exists(&tier, &tenant_tag_registry_key(&tenant)).await);
    }
}
