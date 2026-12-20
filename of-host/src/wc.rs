//! Workers Cache (Cloudflare `[cache]`): per-worker ingress response cache.
//!
//! This is the execution-front HTTP cache, independent of the C1 Cache API
//! (`caches.default`, `cache.rs`). A hit returns the stored response without
//! invoking the tenant Worker. The cache is keyed by tenant/worker/version/
//! entrypoint/path+query — never by host — and is version-scoped unless
//! `crossVersionCache` is set.
//!
//! Phase 1 semantics implemented here:
//! - GET/HEAD only (HEAD is served from the GET entry; callers pass the
//!   effective method), WebSocket/other methods bypass upstream.
//! - RFC 9111 freshness: `Cache-Control`/`Expires` + heuristic TTL table,
//!   `no-store`/`private`/`Authorization`/`Set-Cookie` bypass, `no-cache`
//!   store-but-expire, `Vary` variants, `Cache-Tag` + purge, `Cf-Cache-Status`.
//! - Cache Deception Armor: under heuristic freshness, a text or application
//!   response is only stored when the URL's extension is a known static
//!   extension with a matching MIME; unknown extensions and extensionless
//!   segments (including `/` and a trailing slash) bypass.
//! - Bounded per-pod store with per-tenant/global byte quotas and LRU.
//!
//! Not yet wired here: shared upper tier (entries are pod-local by design)
//! and `ctx.cache`. Single-flight collapsing, Range slicing and
//! `stale-if-error` serving are wired in ingress.rs — keep this list
//! current or delete it.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime};

use axum::body::Body;
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Version};
use axum::response::Response;
use bytes::Bytes;

/// Single-entry cap (headers + body + accounting overhead).
pub const MAX_ENTRY_BYTES: usize = 64 * 1024 * 1024;
/// Per-tenant stored bytes on this pod.
pub const MAX_TENANT_BYTES: usize = 256 * 1024 * 1024;
/// Whole-store stored bytes on this pod.
pub const MAX_GLOBAL_BYTES: usize = 512 * 1024 * 1024;
/// Per-entry tag count (Cloudflare zone-cache limit).
pub const MAX_TAGS: usize = 1000;
/// Single tag length cap.
pub const MAX_TAG_LEN: usize = 1024;
/// Vary header-name cap (defensive; a client-supplied response can't fan
/// out the variant index unboundedly).
pub const MAX_VARY: usize = 16;
/// Per-entry header block cap.
const MAX_HEADER_BYTES: usize = 32 * 1024;
/// Accounting overhead per entry (key + metadata).
const ENTRY_OVERHEAD: usize = 256;
/// Whole-pod bound on bytes buffered by concurrent cache fills. The
/// store's own caps are only consulted at `put` time, after a fill has
/// the complete body resident, so they bound what is STORED, not what
/// transiently sits in memory: a burst of distinct large keys (or a
/// worker that sends headers then stalls its body) would otherwise grow
/// RSS with concurrency. Two worst-case entries, or many small ones.
pub const MAX_COLLECT_BYTES: usize = 2 * MAX_ENTRY_BYTES;
/// Per-tenant share of [`MAX_COLLECT_BYTES`]: one worst-case entry, so
/// no single tenant can hold the pod-wide budget on its own.
pub const MAX_TENANT_COLLECT_BYTES: usize = MAX_ENTRY_BYTES;

/// `Cf-Cache-Status` values emitted by the host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Hit,
    Miss,
    Expired,
    Bypass,
    Stale,
    Revalidated,
    Updating,
}

impl Status {
    pub fn header(self) -> &'static str {
        match self {
            Self::Hit => "HIT",
            Self::Miss => "MISS",
            Self::Expired => "EXPIRED",
            Self::Bypass => "BYPASS",
            Self::Stale => "STALE",
            Self::Revalidated => "REVALIDATED",
            Self::Updating => "UPDATING",
        }
    }
}

/// A stored response variant.
#[derive(Clone, Debug)]
pub struct Entry {
    pub status: StatusCode,
    pub version: Version,
    pub headers: Vec<(HeaderName, HeaderValue)>,
    pub body: Bytes,
    pub stored_at: SystemTime,
    pub fresh_for: Duration,
    /// How long past freshness a stale copy may still serve on upstream
    /// error (`stale-if-error`; bounded to 24h, zero disables).
    pub stale_for: Duration,
    /// How long past freshness a stale copy may be served immediately
    /// while a background refresh runs (`stale-while-revalidate`; bounded
    /// to 24h, zero disables).
    pub swr_for: Duration,
    /// `no-cache` stores the entry but never serves it without revalidation.
    pub no_cache: bool,
    /// Header names from `Vary` plus the request values captured at store.
    pub vary: Vec<(String, Option<String>)>,
    pub tags: Vec<String>,
    pub size: usize,
}

/// Bytes charged against the entry cap and the tenant/global quotas for
/// one entry: body + stored headers + fixed accounting overhead. Shared
/// tiers must charge the same size so they cannot admit what the local
/// store rejects (or charge a different, smaller amount).
pub fn entry_accounted_size(entry: &Entry) -> usize {
    entry
        .body
        .len()
        .saturating_add(header_bytes(&entry.headers))
        .saturating_add(ENTRY_OVERHEAD)
}

impl Entry {
    pub fn age_seconds(&self, now: SystemTime) -> u64 {
        now.duration_since(self.stored_at)
            .unwrap_or_default()
            .as_secs()
    }

    fn matches(&self, req: &HeaderMap) -> bool {
        self.vary.iter().all(|(name, want)| {
            let got = req
                .get(name.as_str())
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            got.as_deref() == want.as_deref()
        })
    }
}

/// Cache-key plan for one request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyPlan {
    /// Base key (all variants share it).
    pub key: String,
    pub head: bool,
}

impl KeyPlan {
    /// Tenant segment of the base key (the fill-budget charge target).
    pub fn tenant(&self) -> &str {
        self.key.split('\u{1f}').next().unwrap_or("")
    }
}

/// Public HTTP requests always target the default export.
pub const DEFAULT_ENTRYPOINT: &str = "default";

/// Build the base key: tenant/worker/(version|*)/entrypoint/path+query.
/// Host is deliberately excluded (CF semantics). The entrypoint segment is
/// explicit so named entrypoints (A3) can never share a key with the
/// default export; an empty or separator-bearing name disables caching.
pub fn key_plan(
    tenant_id: &str,
    worker_id: &str,
    version_id: &str,
    cross_version: bool,
    entrypoint: &str,
    include_query: &[String],
    exclude_query: &[String],
    uri: &axum::http::Uri,
    method: &Method,
) -> Option<KeyPlan> {
    if !matches!(*method, Method::GET | Method::HEAD)
        || entrypoint.is_empty()
        || entrypoint.contains('\u{1f}')
    {
        return None;
    }
    let path = uri.path();
    let query = normalize_query(uri.query().unwrap_or(""), include_query, exclude_query);
    let version = if cross_version { "*" } else { version_id };
    Some(KeyPlan {
        key: format!(
            "{tenant_id}\u{1f}{worker_id}\u{1f}{version}\u{1f}{entrypoint}\u{1f}{path}?{query}"
        ),
        head: *method == Method::HEAD,
    })
}

/// Normalize the query for the cache key: optional include allowlist,
/// exclude always wins, pairs sorted so `b=2&a=1` == `a=1&b=2`.
fn normalize_query(raw: &str, include: &[String], exclude: &[String]) -> String {
    let mut pairs: Vec<(String, String)> = raw
        .split('&')
        .filter(|kv| !kv.is_empty())
        .map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            (k.to_string(), v.to_string())
        })
        .filter(|(k, _)| include.is_empty() || include.iter().any(|i| i == k))
        .filter(|(k, _)| !exclude.iter().any(|e| e == k))
        .collect();
    pairs.sort();
    pairs
        .into_iter()
        .map(|(k, v)| if v.is_empty() { k } else { format!("{k}={v}") })
        .collect::<Vec<_>>()
        .join("&")
}

/// Result of a lookup.
pub enum Lookup {
    Hit(Entry),
    /// Past freshness but within the `stale-while-revalidate` window: serve
    /// this copy now and refresh it in the background (deduped).
    Updating(Entry),
    /// Past freshness but within the `stale-if-error` window; kept for a
    /// possible fallback if the upstream fails.
    Stale(Entry),
    /// Entry existed but is past its freshness window (and was dropped).
    Expired,
    Miss,
}

/// Freshness/bypass decision for a response.
pub struct Policy {
    pub ttl: Option<Duration>,
    pub stale_for: Duration,
    pub swr_for: Duration,
    pub no_cache: bool,
    pub vary: Vec<String>,
    pub tags: Vec<String>,
    pub bypass: bool,
}

/// Evaluate response cacheability. `req` is the effective (cache) request:
/// callers must apply HEAD→GET before invoking this. A request-side
/// `no-store` always bypasses, whatever the response says; `no-cache` and
/// `max-age=0` only bypass the lookup, so their responses stay storable.
pub fn evaluate(req: &HeaderMap, status: StatusCode, resp: &HeaderMap, path: &str) -> Policy {
    let mut policy = Policy {
        ttl: None,
        stale_for: Duration::ZERO,
        swr_for: Duration::ZERO,
        no_cache: false,
        vary: Vec::new(),
        tags: Vec::new(),
        bypass: false,
    };

    // Request-side no-store forbids storing any part of the request or its
    // response (RFC 9111 §5.2.1.5). The store paths also refuse before key
    // derivation; repeating the predicate here keeps every current and
    // future caller of `evaluate` from storing under such a request.
    if request_no_store(req) {
        policy.bypass = true;
        return policy;
    }

    // Cacheable status set: 206/520-526 are never stored.
    if status == StatusCode::PARTIAL_CONTENT || (520..=526).contains(&status.as_u16()) {
        policy.bypass = true;
        return policy;
    }
    let cacheable_status = matches!(
        status.as_u16(),
        200 | 203 | 204 | 206 | 300 | 301 | 404 | 405 | 410 | 414 | 501
    );
    if !cacheable_status {
        policy.bypass = true;
        return policy;
    }

    // `Vary: *` disables caching. Every Vary field line contributes; a line
    // that is not visible ASCII cannot be honoured, so it bypasses rather
    // than silently dropping a variant dimension. Stop as soon as the list
    // is over MAX_VARY so a huge header cannot drive quadratic dedup work.
    let mut names: Vec<String> = Vec::new();
    for value in resp.get_all(header::VARY).iter() {
        let Ok(value) = value.to_str() else {
            policy.bypass = true;
            return policy;
        };
        for name in value
            .split(',')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
        {
            if name == "*" {
                policy.bypass = true;
                return policy;
            }
            if !names.contains(&name) {
                names.push(name);
                if names.len() > MAX_VARY {
                    policy.bypass = true;
                    return policy;
                }
            }
        }
    }
    policy.vary = names;

    // Effective cache-control: cloudflare-cdn-cache-control > cdn-cache-control
    // > cache-control.
    let cc_raw = [
        "cloudflare-cdn-cache-control",
        "cdn-cache-control",
        "cache-control",
    ]
    .iter()
    .find_map(|n| resp.get(*n).and_then(|v| v.to_str().ok()));
    let mut directives: HashMap<String, Option<String>> = HashMap::new();
    let mut explicit = false;
    if let Some(cc) = cc_raw {
        explicit = true;
        for part in cc.split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let mut it = part.splitn(2, '=');
            let name = it.next().unwrap_or("").trim().to_ascii_lowercase();
            let value = it.next().map(|v| v.trim().trim_matches('"').to_string());
            directives.insert(name, value);
        }
    }
    let flag = |name: &str| directives.contains_key(name);
    if flag("no-store") || flag("private") {
        policy.bypass = true;
        return policy;
    }
    policy.no_cache = flag("no-cache");

    // Authorization requires an explicit shared-cache grant (RFC 9111 §3.5).
    if req.contains_key(header::AUTHORIZATION)
        && !(flag("public") || flag("must-revalidate") || flag("s-maxage"))
    {
        policy.bypass = true;
        return policy;
    }
    // Set-Cookie is never cached (the `private="set-cookie"` carve-out is
    // deferred; fail closed and bypass).
    if resp.contains_key(header::SET_COOKIE) {
        policy.bypass = true;
        return policy;
    }

    // TTL: s-maxage > max-age > Expires > heuristic.
    let secs = |name: &str| {
        directives
            .get(name)
            .and_then(|v| v.as_deref())
            .and_then(|v| v.parse::<u64>().ok())
    };
    if let Some(v) = secs("s-maxage").or_else(|| secs("max-age")) {
        policy.ttl = Some(Duration::from_secs(v));
    } else if let Some(exp) = resp.get(header::EXPIRES).and_then(|v| v.to_str().ok()) {
        if let Ok(t) = httpdate_secs(exp) {
            let now = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64;
            policy.ttl = Some(Duration::from_secs((t - now).max(0) as u64));
        }
    }
    if policy.ttl.is_none() {
        policy.ttl = heuristic_ttl(status.as_u16());
    }
    if policy.ttl.is_none() {
        policy.bypass = true;
        return policy;
    }
    if policy.ttl == Some(Duration::ZERO) && !policy.no_cache {
        // max-age=0 is legal: store but immediately stale. Treat like
        // no-cache (never served without revalidation).
        policy.no_cache = true;
    }

    // stale-if-error: default 24h unless a directive forbids stale
    // (s-maxage/must-revalidate/proxy-revalidate); explicit 0 disables.
    let stale_capped = !flag("s-maxage") && !flag("must-revalidate") && !flag("proxy-revalidate");
    let stale_secs = secs("stale-if-error").unwrap_or(if stale_capped { 86_400 } else { 0 });
    policy.stale_for = Duration::from_secs(stale_secs.min(86_400));

    // stale-while-revalidate: serve the stale copy immediately and refresh
    // in the background. Same disabling directives as stale-if-error (an
    // `s-maxage`/must-revalidate contract forbids serving stale without
    // revalidation); explicit 0 disables; capped to 24h.
    let swr_secs = secs("stale-while-revalidate").unwrap_or(0);
    policy.swr_for = if stale_capped {
        Duration::from_secs(swr_secs.min(86_400))
    } else {
        Duration::ZERO
    };

    // Cache Deception Armor: only for heuristic freshness (no explicit
    // Cache-Control/Expires), text/* or application/*, extension mismatch.
    // Unknown extensions and extensionless segments fail closed.
    if !explicit
        && policy.ttl.is_some()
        && extension_mismatch(
            path,
            resp.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()),
        )
    {
        policy.bypass = true;
        return policy;
    }

    policy.tags = parse_tags(resp.get("cache-tag").and_then(|v| v.to_str().ok()));
    if policy.tags.len() > MAX_TAGS {
        policy.tags.truncate(MAX_TAGS);
    }
    policy
}

/// Invoke `f` for every request `Cache-Control` directive. Repeat field
/// lines are equivalent to one comma-separated value (RFC 9110 §5.2), so a
/// directive must not become invisible just because a proxy split the field.
fn for_each_cache_control_directive(headers: &HeaderMap, mut f: impl FnMut(&str, Option<&str>)) {
    for value in headers.get_all(header::CACHE_CONTROL).iter() {
        let Ok(value) = value.to_str() else {
            continue;
        };
        for token in value.split(',').map(str::trim).filter(|t| !t.is_empty()) {
            let (name, value) = match token.split_once('=') {
                Some((name, value)) => (name.trim(), Some(value.trim().trim_matches('"'))),
                None => (token, None),
            };
            if !name.is_empty() {
                f(name, value);
            }
        }
    }
}

/// Request-side `no-store`: neither the request nor its response may be
/// stored. This is stricter than `no-cache`/`max-age=0`, which bypass the
/// lookup but still allow the revalidated response to be stored.
pub fn request_no_store(headers: &HeaderMap) -> bool {
    let mut no_store = false;
    for_each_cache_control_directive(headers, |name, _| {
        if name.eq_ignore_ascii_case("no-store") {
            no_store = true;
        }
    });
    no_store
}

/// Request-side bypass: a request `no-store`, `no-cache`, or `max-age=0`
/// must not be served from the cache. Only `no-store` also forbids storing
/// the revalidated response; see [`request_no_store`].
pub fn request_bypass(headers: &HeaderMap) -> bool {
    // HTTP/1.0 clients signal "revalidate" with Pragma.
    if headers
        .get(header::PRAGMA)
        .and_then(|v| v.to_str().ok())
        .map(|v| {
            v.split(',')
                .any(|t| t.trim().eq_ignore_ascii_case("no-cache"))
        })
        .unwrap_or(false)
    {
        return true;
    }
    let mut bypass = false;
    for_each_cache_control_directive(headers, |name, value| {
        if name.eq_ignore_ascii_case("no-store") || name.eq_ignore_ascii_case("no-cache") {
            bypass = true;
            return;
        }
        if name.eq_ignore_ascii_case("max-age")
            && value.and_then(|v| v.parse::<u64>().ok()) == Some(0)
        {
            bypass = true;
        }
    });
    bypass
}

/// Heuristic freshness table (RFC 9111 §4.2.2 defaults used by CF).
fn heuristic_ttl(status: u16) -> Option<Duration> {
    let secs = match status {
        200 | 203 | 204 => 7_200,
        300 | 301 => 1_200,
        404 | 410 => 180,
        405 | 414 | 501 => 60,
        _ => return None,
    };
    Some(Duration::from_secs(secs))
}

/// Parse `Cache-Tag`: comma-separated, printable ASCII, ≤1024 chars,
/// case-insensitive dedupe, invalid values dropped silently.
fn parse_tags(raw: Option<&str>) -> Vec<String> {
    let Some(raw) = raw else {
        return Vec::new();
    };
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for tag in raw.split(',') {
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

/// Cache Deception Armor: a static-looking extension whose response MIME
/// does not match must not be cached under heuristic freshness.
///
/// The check fails closed. An unknown extension is just as dangerous as a
/// known one with the wrong MIME: the victim's browser renders the private
/// document while the cache stores it under an asset URL. A final segment
/// without an extension (including `/` and a trailing slash) has the same
/// problem, so it is a mismatch too. Only the static table below may be
/// stored under heuristic freshness for text/* and application/* responses.
fn extension_mismatch(path: &str, content_type: Option<&str>) -> bool {
    let Some(ct) = content_type else {
        return false;
    };
    let ct = ct
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if !(ct.starts_with("text/") || ct.starts_with("application/")) {
        return false;
    }
    let Some(ext) = requested_extension(path) else {
        return true;
    };
    match static_extension_mimes(&ext.to_ascii_lowercase()) {
        Some(allowed) => !allowed.contains(&ct.as_str()),
        None => true,
    }
}

/// Extension of the final path segment, if it has one. Dotfiles such as
/// `.well-known` are names, not extensions.
fn requested_extension(path: &str) -> Option<&str> {
    let segment = path.rsplit('/').next().unwrap_or("");
    let (name, ext) = segment.rsplit_once('.')?;
    if name.is_empty() || ext.is_empty() {
        return None;
    }
    Some(ext)
}

/// Static extensions that may use heuristic freshness, mapped to the MIME
/// types a text/* or application/* response for that extension may declare.
/// Extensions outside this table are mismatches (fail closed).
fn static_extension_mimes(ext: &str) -> Option<&'static [&'static str]> {
    const JS: &[&str] = &[
        "text/javascript",
        "application/javascript",
        "application/x-javascript",
    ];
    const HTML: &[&str] = &["text/html", "application/xhtml+xml"];
    const JSON: &[&str] = &["application/json", "text/json"];
    const XML: &[&str] = &["application/xml", "text/xml"];
    const PLAIN: &[&str] = &["text/plain"];
    Some(match ext {
        "css" => &["text/css"],
        "js" | "mjs" => JS,
        "html" | "htm" => HTML,
        "json" => JSON,
        "xml" => XML,
        "txt" => PLAIN,
        "md" | "markdown" => &["text/markdown"],
        "csv" => &["text/csv"],
        "svg" => &["image/svg+xml"],
        "png" => &["image/png"],
        "jpg" | "jpeg" => &["image/jpeg"],
        "gif" => &["image/gif"],
        "webp" => &["image/webp"],
        "avif" => &["image/avif"],
        "ico" => &["image/x-icon", "image/vnd.microsoft.icon"],
        "pdf" => &["application/pdf"],
        "wasm" => &["application/wasm"],
        "map" => &["application/json", "text/plain"],
        "webmanifest" => &["application/manifest+json"],
        "woff" => &["font/woff", "application/font-woff"],
        "woff2" => &["font/woff2", "application/font-woff2"],
        "ttf" => &["font/ttf", "application/x-font-ttf"],
        "otf" => &["font/otf", "application/x-font-opentype"],
        _ => return None,
    })
}

/// Minimal IMF-fixdate parser (Expires). Returns UNIX seconds.
fn httpdate_secs(s: &str) -> Result<i64, ()> {
    // RFC 7231 IMF-fixdate: "Sun, 06 Nov 1994 08:49:37 GMT".
    let parts: Vec<&str> = s.split_whitespace().collect();
    if parts.len() != 6 || !parts[5].eq_ignore_ascii_case("GMT") {
        return Err(());
    }
    let day: i64 = parts[1].parse().map_err(|_| ())?;
    let month = match parts[2].to_ascii_lowercase().as_str() {
        "jan" => 1,
        "feb" => 2,
        "mar" => 3,
        "apr" => 4,
        "may" => 5,
        "jun" => 6,
        "jul" => 7,
        "aug" => 8,
        "sep" => 9,
        "oct" => 10,
        "nov" => 11,
        "dec" => 12,
        _ => return Err(()),
    };
    let year: i64 = parts[3].parse().map_err(|_| ())?;
    let hms: Vec<&str> = parts[4].split(':').collect();
    if hms.len() != 3 {
        return Err(());
    }
    let (h, m, sec) = (
        hms[0].parse::<i64>().map_err(|_| ())?,
        hms[1].parse::<i64>().map_err(|_| ())?,
        hms[2].parse::<i64>().map_err(|_| ())?,
    );
    if !(1..=31).contains(&day)
        || !(0..=23).contains(&h)
        || !(0..=59).contains(&m)
        || !(0..=60).contains(&sec)
    {
        return Err(());
    }
    Ok(days_from_civil(year, month, day) * 86_400 + h * 3600 + m * 60 + sec)
}

/// Howard Hinnant's days-from-civil (proleptic Gregorian), 1970-01-01 = 0.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// In-flight byte budget for cache fills. A fill reserves the response's
/// declared length before buffering the body and releases it when the
/// response is stored or streamed on; an exhausted budget means the
/// response bypasses the cache (it is never buffered on speculation).
#[derive(Clone, Default)]
pub struct CollectBudget {
    inner: Arc<Mutex<CollectInner>>,
}

#[derive(Default)]
struct CollectInner {
    global: usize,
    tenants: HashMap<String, usize>,
}

/// RAII reservation of fill-buffer bytes; released on drop, including a
/// cancelled request or a panicking task.
pub struct CollectPermit {
    budget: CollectBudget,
    tenant: String,
    bytes: usize,
}

impl CollectBudget {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reserve `bytes` for one fill, or `None` when either the tenant or
    /// the pod budget would be exceeded.
    pub fn try_reserve(&self, tenant: &str, bytes: usize) -> Option<CollectPermit> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let used = inner.tenants.get(tenant).copied().unwrap_or(0);
        if used.saturating_add(bytes) > MAX_TENANT_COLLECT_BYTES
            || inner.global.saturating_add(bytes) > MAX_COLLECT_BYTES
        {
            return None;
        }
        inner.global += bytes;
        *inner.tenants.entry(tenant.to_string()).or_insert(0) += bytes;
        Some(CollectPermit {
            budget: self.clone(),
            tenant: tenant.to_string(),
            bytes,
        })
    }

    /// Bytes currently reserved (diagnostics/tests).
    pub fn in_flight(&self) -> usize {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).global
    }
}

impl Drop for CollectPermit {
    fn drop(&mut self) {
        let mut inner = self.budget.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.global = inner.global.saturating_sub(self.bytes);
        if let Some(used) = inner.tenants.get_mut(&self.tenant) {
            *used = used.saturating_sub(self.bytes);
            if *used == 0 {
                inner.tenants.remove(&self.tenant);
            }
        }
    }
}

/// Bounded per-pod store.
pub struct Store {
    inner: Mutex<Inner>,
    /// Optional cross-pod upper tier (A4); absent = local-only.
    shared: OnceLock<Arc<dyn crate::wc_shared::SharedTier>>,
    /// Bounded transient memory for in-flight fills.
    collect: CollectBudget,
}

/// Hashmap-linked LRU list: touch/remove are O(1) (no scan and no
/// element shifting under the store mutex, unlike a VecDeque-backed
/// order). `head` is the oldest entry, `tail` the newest.
#[derive(Default)]
struct LruList {
    /// key -> (prev, next)
    nodes: HashMap<String, (Option<String>, Option<String>)>,
    head: Option<String>,
    tail: Option<String>,
}

impl LruList {
    fn is_empty(&self) -> bool {
        self.head.is_none()
    }

    fn oldest(&self) -> Option<String> {
        self.head.clone()
    }

    fn push_back(&mut self, key: &str) {
        if self.nodes.contains_key(key) {
            self.touch(key);
            return;
        }
        let key = key.to_string();
        let prev = self.tail.take();
        match &prev {
            Some(p) => {
                if let Some(node) = self.nodes.get_mut(p) {
                    node.1 = Some(key.clone());
                }
            }
            None => self.head = Some(key.clone()),
        }
        self.nodes.insert(key.clone(), (prev, None));
        self.tail = Some(key);
    }

    fn touch(&mut self, key: &str) {
        if self.remove(key) {
            self.push_back(key);
        }
    }

    fn remove(&mut self, key: &str) -> bool {
        let Some((prev, next)) = self.nodes.remove(key) else {
            return false;
        };
        match &prev {
            Some(p) => {
                if let Some(node) = self.nodes.get_mut(p) {
                    node.1 = next.clone();
                }
            }
            None => self.head = next.clone(),
        }
        match &next {
            Some(n) => {
                if let Some(node) = self.nodes.get_mut(n) {
                    node.0 = prev.clone();
                }
            }
            None => self.tail = prev,
        }
        true
    }
}

struct Inner {
    /// variant key -> entry
    entries: HashMap<String, Entry>,
    /// base key -> variant keys
    base_index: HashMap<String, Vec<String>>,
    /// variant key -> base key (reverse of `base_index`, recorded at
    /// put time so `remove` only touches the one affected base vec
    /// instead of scanning every base's vec).
    key_base: HashMap<String, String>,
    /// tag -> variant keys
    tags: HashMap<String, HashSet<String>>,
    tenant_bytes: HashMap<String, usize>,
    global_bytes: usize,
    /// Global LRU order (oldest at the head).
    lru: LruList,
    /// Per-tenant LRU orders (oldest at each head) so tenant eviction
    /// finds its victim in O(1) instead of scanning the global order.
    tenant_lru: HashMap<String, LruList>,
}

impl Default for Store {
    fn default() -> Self {
        Self {
            inner: Mutex::new(Inner {
                entries: HashMap::new(),
                base_index: HashMap::new(),
                key_base: HashMap::new(),
                tags: HashMap::new(),
                tenant_bytes: HashMap::new(),
                global_bytes: 0,
                lru: LruList::default(),
                tenant_lru: HashMap::new(),
            }),
            shared: OnceLock::new(),
            collect: CollectBudget::default(),
        }
    }
}

impl Store {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reserve `bytes` of the pod-wide fill budget before buffering a
    /// response body. `None` means the caller must stream the response
    /// instead of collecting it. The permit releases on drop.
    pub fn try_reserve_collect(&self, tenant: &str, bytes: usize) -> Option<CollectPermit> {
        self.collect.try_reserve(tenant, bytes)
    }

    /// Bytes currently reserved for in-flight fills (diagnostics/tests).
    pub fn collect_in_flight(&self) -> usize {
        self.collect.in_flight()
    }

    /// Attach the optional cross-pod upper tier (A4). Tests/control-plane use
    /// the in-memory implementation; production wires the Redis adapter.
    pub fn with_shared(shared: Arc<dyn crate::wc_shared::SharedTier>) -> Self {
        let store = Self::default();
        let _ = store.set_shared(shared);
        store
    }

    /// Install the cross-pod upper tier once (later calls are ignored).
    pub fn set_shared(&self, shared: Arc<dyn crate::wc_shared::SharedTier>) -> bool {
        self.shared.set(shared).is_ok()
    }

    /// Look up a matching, fresh entry. Expired entries are removed.
    pub fn get(&self, base: &str, req: &HeaderMap, now: SystemTime) -> Lookup {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(keys) = inner.base_index.get(base).cloned() else {
            return Lookup::Miss;
        };
        for key in keys {
            let Some(entry) = inner.entries.get(&key) else {
                continue;
            };
            if !entry.matches(req) {
                continue;
            }
            let age = now.duration_since(entry.stored_at).unwrap_or_default();
            let has_swr = entry.swr_for > Duration::ZERO;
            if entry.no_cache {
                inner.remove(&key);
                return Lookup::Expired;
            }
            if age >= entry.fresh_for && has_swr && age < entry.fresh_for + entry.swr_for {
                return Lookup::Updating(entry.clone());
            }
            if age >= entry.fresh_for {
                if age < entry.fresh_for + entry.stale_for {
                    return Lookup::Stale(entry.clone());
                }
                inner.remove(&key);
                return Lookup::Expired;
            }
            let hit = entry.clone();
            inner.touch(&key);
            return Lookup::Hit(hit);
        }
        Lookup::Miss
    }

    /// Store a response variant. Returns true when stored.
    pub fn put(&self, base: &str, entry: Entry) -> bool {
        let size = entry_accounted_size(&entry);
        if size > MAX_ENTRY_BYTES {
            return false;
        }
        let tenant = base.split('\u{1f}').next().unwrap_or("");
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let tenant_used = *inner.tenant_bytes.get(tenant).unwrap_or(&0);
        if tenant_used.saturating_add(size) > MAX_TENANT_BYTES {
            inner.evict_tenant(tenant, size);
        }
        inner.evict_global(size);
        if inner.global_bytes.saturating_add(size) > MAX_GLOBAL_BYTES {
            return false;
        }
        let key = variant_key(base, &entry.vary, &entry);
        let mut stored = entry;
        stored.size = size;
        // Replace any previous variant with the same key.
        inner.remove(&key);
        inner.global_bytes += size;
        *inner.tenant_bytes.entry(tenant.to_string()).or_insert(0) += size;
        for tag in &stored.tags {
            inner
                .tags
                .entry(tag.clone())
                .or_default()
                .insert(key.clone());
        }
        inner
            .base_index
            .entry(base.to_string())
            .or_default()
            .push(key.clone());
        inner.key_base.insert(key.clone(), base.to_string());
        inner.entries.insert(key.clone(), stored);
        inner.lru.push_back(&key);
        inner
            .tenant_lru
            .entry(tenant.to_string())
            .or_default()
            .push_back(&key);
        true
    }

    /// Tiered lookup: local first, then the optional shared tier; a shared
    /// hit is backfilled locally. A shared outage degrades to the local
    /// result — never a fake hit.
    pub async fn get_tiered(&self, base: &str, req: &HeaderMap, now: SystemTime) -> Lookup {
        let local = self.get(base, req, now);
        if !matches!(local, Lookup::Miss | Lookup::Expired) {
            return local;
        }
        let Some(shared) = self.shared.get() else {
            return local;
        };
        match shared.get(base, req, now).await {
            Ok(Some(entry)) => {
                let _ = self.put(base, entry.clone());
                crate::wc_shared::classify_entry(entry, now)
            }
            Ok(None) => local,
            Err(error) => {
                crate::wc_shared::log_shared_failure("get", &error);
                local
            }
        }
    }

    /// Write-through: local first, then shared. Returns the local admission
    /// verdict; a shared failure is logged and never fails the response.
    pub async fn put_tiered(&self, base: &str, entry: Entry) -> bool {
        let stored = self.put(base, entry.clone());
        // Replicate only entries the lower tier admitted. Replicating a
        // locally rejected entry (oversize, or over the tenant/global
        // quotas) would let one tenant grow the shared tier past every
        // per-pod bound.
        if stored {
            if let Some(shared) = self.shared.get() {
                if let Err(error) = shared.put(base, &entry).await {
                    crate::wc_shared::log_shared_failure("put", &error);
                }
            }
        }
        stored
    }

    /// Purge one worker from both tiers. Returns the number of lower-tier
    /// entries removed. When a shared tier is configured and its purge
    /// fails, the error is returned instead of the local count: reporting
    /// the local count as success would leave stale entries on other pods
    /// until their TTL expires. The local purge has already run and purge
    /// is idempotent, so the caller may retry the whole operation.
    pub async fn purge_worker_tiered(
        &self,
        tenant: &str,
        worker: &str,
    ) -> Result<usize, crate::wc_shared::SharedError> {
        let local = self.purge_worker(tenant, worker);
        if let Some(shared) = self.shared.get() {
            shared.purge_worker(tenant, worker).await?;
        }
        Ok(local)
    }

    /// Tag purge across both tiers; see [`Store::purge_worker_tiered`] for
    /// the shared-failure contract.
    pub async fn purge_tags_tiered(
        &self,
        tenant: &str,
        tags: &[String],
    ) -> Result<usize, crate::wc_shared::SharedError> {
        let local = self.purge_tags(tenant, tags);
        if let Some(shared) = self.shared.get() {
            shared.purge_tags(tenant, tags).await?;
        }
        Ok(local)
    }

    /// Prefix purge across both tiers; see [`Store::purge_worker_tiered`]
    /// for the shared-failure contract.
    pub async fn purge_prefix_tiered(
        &self,
        tenant: &str,
        prefix: &str,
    ) -> Result<usize, crate::wc_shared::SharedError> {
        let local = self.purge_prefix(tenant, prefix);
        if let Some(shared) = self.shared.get() {
            shared.purge_prefix(tenant, prefix).await?;
        }
        Ok(local)
    }

    /// Tenant-wide purge across both tiers; see
    /// [`Store::purge_worker_tiered`] for the shared-failure contract.
    pub async fn purge_all_tiered(
        &self,
        tenant: &str,
    ) -> Result<usize, crate::wc_shared::SharedError> {
        let local = self.purge_all(tenant);
        if let Some(shared) = self.shared.get() {
            shared.purge_all(tenant).await?;
        }
        Ok(local)
    }

    pub fn purge_tags(&self, tenant: &str, tags: &[String]) -> usize {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut targets = HashSet::new();
        let want: HashSet<String> = tags.iter().map(|t| t.to_ascii_lowercase()).collect();
        for (tag, keys) in &inner.tags {
            if want.contains(tag) {
                targets.extend(keys.iter().cloned());
            }
        }
        let tenants: Vec<String> = targets
            .into_iter()
            .filter(|k| k.starts_with(&format!("{tenant}\u{1f}")))
            .collect();
        let n = tenants.len();
        for key in tenants {
            inner.remove(&key);
        }
        n
    }

    pub fn purge_prefix(&self, tenant: &str, prefix: &str) -> usize {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let tenant_prefix = format!("{tenant}\u{1f}");
        let keys: Vec<String> = inner
            .entries
            .keys()
            .filter(|k| k.starts_with(&tenant_prefix))
            .filter(|k| key_path(k).is_some_and(|p| p.starts_with(prefix)))
            .cloned()
            .collect();
        let n = keys.len();
        for key in keys {
            inner.remove(&key);
        }
        n
    }

    /// Purge every entry of one worker (all versions/entrypoints/paths).
    pub fn purge_worker(&self, tenant: &str, worker: &str) -> usize {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let prefix = format!("{tenant}\u{1f}{worker}\u{1f}");
        let keys: Vec<String> = inner
            .entries
            .keys()
            .filter(|k| k.starts_with(&prefix))
            .cloned()
            .collect();
        let n = keys.len();
        for key in keys {
            inner.remove(&key);
        }
        n
    }

    pub fn purge_all(&self, tenant: &str) -> usize {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let prefix = format!("{tenant}\u{1f}");
        let keys: Vec<String> = inner
            .entries
            .keys()
            .filter(|k| k.starts_with(&prefix))
            .cloned()
            .collect();
        let n = keys.len();
        for key in keys {
            inner.remove(&key);
        }
        n
    }

    pub fn stats(&self) -> (usize, usize, usize) {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        (inner.entries.len(), inner.global_bytes, inner.tags.len())
    }
}

impl Inner {
    fn touch(&mut self, key: &str) {
        self.lru.touch(key);
        let tenant = key.split('\u{1f}').next().unwrap_or("");
        if let Some(list) = self.tenant_lru.get_mut(tenant) {
            list.touch(key);
        }
    }

    fn remove(&mut self, key: &str) {
        let Some(entry) = self.entries.remove(key) else {
            return;
        };
        self.global_bytes = self.global_bytes.saturating_sub(entry.size);
        let tenant_owned = key.split('\u{1f}').next().unwrap_or("").to_string();
        if let Some(used) = self.tenant_bytes.get_mut(&tenant_owned) {
            *used = used.saturating_sub(entry.size);
            if *used == 0 {
                self.tenant_bytes.remove(&tenant_owned);
            }
        }
        self.lru.remove(key);
        let tenant_list_empty = self
            .tenant_lru
            .get_mut(&tenant_owned)
            .map(|list| {
                list.remove(key);
                list.is_empty()
            })
            .unwrap_or(false);
        if tenant_list_empty {
            self.tenant_lru.remove(&tenant_owned);
        }
        for tag in entry.tags {
            if let Some(keys) = self.tags.get_mut(&tag) {
                keys.remove(key);
                if keys.is_empty() {
                    self.tags.remove(&tag);
                }
            }
        }
        // Only the removed variant's own base vec is scanned (its
        // length is that base's variant count), via the reverse map.
        if let Some(base) = self.key_base.remove(key) {
            let base_empty = self
                .base_index
                .get_mut(&base)
                .map(|keys| {
                    keys.retain(|k| k != key);
                    keys.is_empty()
                })
                .unwrap_or(false);
            if base_empty {
                self.base_index.remove(&base);
            }
        }
    }

    fn evict_tenant(&mut self, tenant: &str, need: usize) {
        while self.tenant_bytes.get(tenant).copied().unwrap_or(0) + need > MAX_TENANT_BYTES {
            let Some(key) = self.tenant_lru.get(tenant).and_then(LruList::oldest) else {
                break;
            };
            self.remove(&key);
        }
    }

    fn evict_global(&mut self, need: usize) {
        while self.global_bytes + need > MAX_GLOBAL_BYTES {
            let Some(key) = self.lru.oldest() else {
                break;
            };
            self.remove(&key);
        }
    }
}

/// Path component of a cache key (5th `\u{1f}`-separated field).
fn key_path(key: &str) -> Option<&str> {
    key.split('\u{1f}').nth(4)
}

fn header_bytes(headers: &[(HeaderName, HeaderValue)]) -> usize {
    headers
        .iter()
        .map(|(n, v)| n.as_str().len() + v.as_bytes().len() + 4)
        .sum()
}

fn variant_key(base: &str, vary: &[(String, Option<String>)], entry: &Entry) -> String {
    if vary.is_empty() {
        return base.to_string();
    }
    // FNV-1a over names/values keeps the key bounded without a dep.
    let mut h: u64 = 0xcbf29ce484222325;
    for (name, value) in vary {
        for b in name
            .as_bytes()
            .iter()
            .chain(value.as_deref().unwrap_or("").as_bytes())
            .chain([0u8].iter())
        {
            h ^= *b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
    }
    let _ = entry;
    format!("{base}\u{1f}v={h:016x}")
}

/// Build a response from a stored entry. `head` strips the body; `range`
/// slices a cached full 200 into `206`/`416` (CF semantics: the Worker is
/// never invoked for a cached range).
pub fn response(
    entry: &Entry,
    head: bool,
    status: Status,
    now: SystemTime,
    range: Option<&str>,
) -> Response {
    let mut builder = Response::builder();
    let (code, body, content_range) = match range {
        Some(raw) => match slice_range(entry.body.len(), raw) {
            Ok((start, end)) => (
                StatusCode::PARTIAL_CONTENT,
                Bytes::copy_from_slice(&entry.body[start..=end]),
                Some(format!("bytes {start}-{end}/{}", entry.body.len())),
            ),
            Err(()) => (
                StatusCode::RANGE_NOT_SATISFIABLE,
                Bytes::new(),
                Some(format!("bytes */{}", entry.body.len())),
            ),
        },
        None => (entry.status, entry.body.clone(), None),
    };
    builder = builder.status(code);
    for (name, value) in &entry.headers {
        if name == header::SET_COOKIE
            || name.as_str() == "cache-tag"
            || name == header::CONTENT_RANGE
            || (range.is_some() && name == header::CONTENT_LENGTH)
        {
            continue;
        }
        builder = builder.header(name, value);
    }
    if let Some(cr) = &content_range {
        builder = builder.header(header::CONTENT_RANGE, cr);
    }
    if range.is_some() {
        builder = builder.header(header::CONTENT_LENGTH, body.len().to_string());
    }
    let age = entry.age_seconds(now);
    builder = builder
        .header("cf-cache-status", status.header())
        .header(header::AGE, age.to_string());
    let body = if head {
        Body::empty()
    } else {
        Body::from(body)
    };
    builder
        .body(body)
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

/// Parse a single `Range: bytes=…` against a full body length.
/// Returns an inclusive `(start, end)` or `Err` for 416.
fn slice_range(total: usize, raw: &str) -> Result<(usize, usize), ()> {
    let spec = raw.strip_prefix("bytes=").ok_or(())?;
    let spec = spec.split(',').next().ok_or(())?.trim();
    if total == 0 {
        return Err(());
    }
    let (a, b) = spec.split_once('-').ok_or(())?;
    let (start, end) = if a.is_empty() {
        // suffix: -N (last N bytes)
        let n: usize = b.trim().parse().map_err(|_| ())?;
        if n == 0 {
            return Err(());
        }
        (total.saturating_sub(n), total - 1)
    } else {
        let start: usize = a.trim().parse().map_err(|_| ())?;
        let end = if b.trim().is_empty() {
            total - 1
        } else {
            b.trim().parse::<usize>().map_err(|_| ())?
        };
        (start, end.min(total - 1))
    };
    if start > end || start >= total {
        return Err(());
    }
    Ok((start, end))
}

/// Strip internal headers before storing; reject oversize header blocks.
pub fn storable_headers(resp: &HeaderMap) -> Option<Vec<(HeaderName, HeaderValue)>> {
    let mut out = Vec::new();
    let mut bytes = 0usize;
    for (name, value) in resp.iter() {
        if name == header::SET_COOKIE
            || name.as_str() == "cache-tag"
            || name.as_str() == "cf-cache-status"
            || name == header::CONNECTION
            || name == header::TRANSFER_ENCODING
        {
            continue;
        }
        bytes += name.as_str().len() + value.as_bytes().len() + 4;
        if bytes > MAX_HEADER_BYTES {
            return None;
        }
        out.push((name.clone(), value.clone()));
    }
    Some(out)
}

/// Capture `Vary` request values at store time.
pub fn vary_values(names: &[String], req: &HeaderMap) -> Vec<(String, Option<String>)> {
    names
        .iter()
        .map(|n| {
            (
                n.clone(),
                req.get(n.as_str())
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string),
            )
        })
        .collect()
}

/// Single-flight registry: concurrent misses for one cache key collapse
/// into one upstream run per pod. The leader stores (or bypasses) and
/// notifies; followers re-check the store before falling back to a direct
/// upstream request (fail-open, never a fake hit).
#[derive(Clone, Default)]
pub struct Flights {
    inner: std::sync::Arc<Mutex<HashMap<String, std::sync::Arc<tokio::sync::Notify>>>>,
}

pub enum FlightEntry {
    Leader(FlightGuard),
    Follower(std::sync::Arc<tokio::sync::Notify>),
}

pub struct FlightGuard {
    flights: Flights,
    key: String,
}

impl Flights {
    pub fn enter(&self, key: &str) -> FlightEntry {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = map.get(key) {
            return FlightEntry::Follower(n.clone());
        }
        let n = std::sync::Arc::new(tokio::sync::Notify::new());
        map.insert(key.to_string(), n);
        FlightEntry::Leader(FlightGuard {
            flights: self.clone(),
            key: key.to_string(),
        })
    }

    pub async fn wait(n: std::sync::Arc<tokio::sync::Notify>, timeout: Duration) {
        let _ = tokio::time::timeout(timeout, n.notified()).await;
    }
}

impl Drop for FlightGuard {
    fn drop(&mut self) {
        let mut flights = self.flights.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = flights.remove(&self.key) {
            n.notify_waiters();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000)
    }

    fn req(headers: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (n, v) in headers {
            h.insert(
                HeaderName::from_bytes(n.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        h
    }

    #[test]
    fn collect_budget_bounds_per_tenant_and_pod_wide() {
        let budget = CollectBudget::new();
        // One worst-case entry per tenant; two tenants fill the pod.
        let a = budget
            .try_reserve("a", MAX_TENANT_COLLECT_BYTES)
            .expect("tenant share");
        assert!(budget.try_reserve("a", 1).is_none(), "tenant cap holds");
        let b = budget
            .try_reserve("b", MAX_TENANT_COLLECT_BYTES)
            .expect("second tenant share");
        assert_eq!(budget.in_flight(), MAX_COLLECT_BYTES);
        assert!(
            budget.try_reserve("c", 1).is_none(),
            "the pod budget is exhausted"
        );
        // Small fills share what is left; release is exact.
        drop(b);
        assert_eq!(budget.in_flight(), MAX_TENANT_COLLECT_BYTES);
        let small = budget.try_reserve("c", 1024).expect("room after release");
        assert_eq!(budget.in_flight(), MAX_TENANT_COLLECT_BYTES + 1024);
        drop(small);
        drop(a);
        assert_eq!(budget.in_flight(), 0);
        assert!(budget.try_reserve("c", MAX_TENANT_COLLECT_BYTES).is_some());
    }

    #[test]
    fn key_plan_reports_its_tenant_segment() {
        let uri = "/x".parse::<axum::http::Uri>().unwrap();
        let plan = key_plan(
            "tenant-1",
            "w",
            "v",
            false,
            "default",
            &[],
            &[],
            &uri,
            &Method::GET,
        )
        .unwrap();
        assert_eq!(plan.tenant(), "tenant-1");
    }

    #[test]
    fn request_no_store_is_distinct_from_revalidation() {
        let no_store = req(&[("cache-control", "public, No-Store")]);
        assert!(request_no_store(&no_store));
        assert!(request_bypass(&no_store));

        for value in ["no-cache", "max-age=0"] {
            let revalidate = req(&[("cache-control", value)]);
            assert!(
                !request_no_store(&revalidate),
                "{value} must remain storable"
            );
            assert!(request_bypass(&revalidate));
        }

        let storable = req(&[("cache-control", "max-age=60")]);
        assert!(!request_no_store(&storable));
        assert!(!request_bypass(&storable));

        // Repeat Cache-Control field lines are combined for parsing.
        let mut split = HeaderMap::new();
        split.append(
            header::CACHE_CONTROL,
            HeaderValue::from_static("max-age=60"),
        );
        split.append(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        assert!(request_no_store(&split));
        assert!(request_bypass(&split));
    }

    #[test]
    fn evaluate_refuses_storage_under_request_no_store() {
        let resp = req(&[("cache-control", "public, max-age=3600")]);

        // A cacheable response cannot override the request's no-store.
        let no_store = req(&[("cache-control", "no-store")]);
        assert!(
            evaluate(&no_store, StatusCode::OK, &resp, "/").bypass,
            "request no-store must bypass storage"
        );

        // Repeat field lines are combined, so a directive on a later line
        // still counts.
        let mut split = HeaderMap::new();
        split.append(header::CACHE_CONTROL, HeaderValue::from_static("max-age=0"));
        split.append(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        assert!(evaluate(&split, StatusCode::OK, &resp, "/").bypass);

        // Revalidation-only directives bypass the lookup but leave the
        // response storable for later clients.
        for value in ["no-cache", "max-age=0"] {
            let p = evaluate(
                &req(&[("cache-control", value)]),
                StatusCode::OK,
                &resp,
                "/",
            );
            assert!(!p.bypass, "{value} must remain storable");
            assert_eq!(p.ttl, Some(Duration::from_secs(3600)));
        }
    }

    #[test]
    fn ttl_and_heuristic() {
        let p = evaluate(
            &HeaderMap::new(),
            StatusCode::OK,
            &req(&[("cache-control", "public, max-age=60")]),
            "/",
        );
        assert_eq!(p.ttl, Some(Duration::from_secs(60)));
        assert!(!p.bypass);

        // No headers: heuristic 2h for 200, 3m for 404.
        let p = evaluate(&HeaderMap::new(), StatusCode::OK, &HeaderMap::new(), "/");
        assert_eq!(p.ttl, Some(Duration::from_secs(7200)));
        let p = evaluate(
            &HeaderMap::new(),
            StatusCode::NOT_FOUND,
            &HeaderMap::new(),
            "/api/users",
        );
        assert_eq!(p.ttl, Some(Duration::from_secs(180)));

        // s-maxage wins over max-age.
        let p = evaluate(
            &HeaderMap::new(),
            StatusCode::OK,
            &req(&[("cache-control", "max-age=10, s-maxage=99")]),
            "/",
        );
        assert_eq!(p.ttl, Some(Duration::from_secs(99)));
    }

    #[test]
    fn bypass_rules() {
        // no-store / private
        let p = evaluate(
            &HeaderMap::new(),
            StatusCode::OK,
            &req(&[("cache-control", "no-store")]),
            "/",
        );
        assert!(p.bypass);
        let p = evaluate(
            &HeaderMap::new(),
            StatusCode::OK,
            &req(&[("cache-control", "private, max-age=60")]),
            "/",
        );
        assert!(p.bypass);
        // Set-Cookie
        let p = evaluate(
            &HeaderMap::new(),
            StatusCode::OK,
            &req(&[("set-cookie", "a=b"), ("cache-control", "max-age=60")]),
            "/",
        );
        assert!(p.bypass);
        // Authorization without a shared grant
        let p = evaluate(
            &req(&[("authorization", "Bearer x")]),
            StatusCode::OK,
            &req(&[("cache-control", "max-age=60")]),
            "/",
        );
        assert!(p.bypass);
        // Authorization + public is storable
        let p = evaluate(
            &req(&[("authorization", "Bearer x")]),
            StatusCode::OK,
            &req(&[("cache-control", "public, max-age=60")]),
            "/",
        );
        assert!(!p.bypass);
        // Vary: *
        let p = evaluate(
            &HeaderMap::new(),
            StatusCode::OK,
            &req(&[("vary", "*")]),
            "/",
        );
        assert!(p.bypass);
    }

    #[test]
    fn no_cache_is_stored_but_never_served() {
        let mut h = HeaderMap::new();
        h.insert(
            "cache-control",
            HeaderValue::from_static("no-cache, max-age=60"),
        );
        let p = evaluate(&HeaderMap::new(), StatusCode::OK, &h, "/");
        assert!(p.no_cache);
        let store = Store::new();
        let base = "t\u{1f}w\u{1f}v\u{1f}default\u{1f}/x?";
        assert!(store.put(
            base,
            Entry {
                status: StatusCode::OK,
                version: Version::HTTP_11,
                headers: vec![],
                body: Bytes::from_static(b"x"),
                stored_at: now(),
                fresh_for: Duration::from_secs(60),
                stale_for: Duration::ZERO,
                swr_for: Duration::ZERO,
                no_cache: true,
                vary: vec![],
                tags: vec![],
                size: 0,
            }
        ));
        assert!(matches!(
            store.get(base, &HeaderMap::new(), now()),
            Lookup::Expired
        ));
        assert_eq!(store.stats().0, 0, "expired entry dropped");
    }

    #[test]
    fn vary_variants_and_purge() {
        let store = Store::new();
        let base = "t\u{1f}w\u{1f}v\u{1f}default\u{1f}/x?";
        for accept in ["json", "html"] {
            let mut h = HeaderMap::new();
            h.insert("vary", HeaderValue::from_static("accept"));
            h.insert("cache-tag", HeaderValue::from_static("Page, page"));
            let p = evaluate(&HeaderMap::new(), StatusCode::OK, &h, "/x");
            assert_eq!(p.vary, vec!["accept".to_string()]);
            assert_eq!(p.tags, vec!["page".to_string()]);
            let req_h = req(&[("accept", accept)]);
            let mut stored = HeaderMap::new();
            stored.insert("content-type", HeaderValue::from_static("text/plain"));
            let headers = storable_headers(&stored).unwrap();
            assert!(store.put(
                base,
                Entry {
                    status: StatusCode::OK,
                    version: Version::HTTP_11,
                    headers,
                    body: Bytes::from(accept.to_string()),
                    stored_at: now(),
                    fresh_for: Duration::from_secs(60),
                    stale_for: Duration::ZERO,
                    swr_for: Duration::ZERO,
                    no_cache: false,
                    vary: vary_values(&p.vary, &req_h),
                    tags: p.tags,
                    size: 0,
                }
            ));
        }
        assert_eq!(store.stats().0, 2);
        let hit = store.get(base, &req(&[("accept", "json")]), now());
        let Lookup::Hit(e) = hit else { panic!() };
        assert_eq!(&e.body[..], b"json");
        assert!(matches!(
            store.get(base, &req(&[("accept", "raw")]), now()),
            Lookup::Miss
        ));
        assert_eq!(store.purge_tags("t", &["PAGE".to_string()]), 2);
        assert_eq!(store.stats().0, 0);
    }

    #[test]
    fn all_vary_field_lines_shape_variants() {
        let mut resp = req(&[("cache-control", "max-age=60")]);
        resp.append(header::VARY, HeaderValue::from_static("Accept-Encoding"));
        resp.append(header::VARY, HeaderValue::from_static("Cookie"));
        let p = evaluate(&HeaderMap::new(), StatusCode::OK, &resp, "/x");
        assert_eq!(
            p.vary,
            vec!["accept-encoding".to_string(), "cookie".to_string()]
        );

        let store = Store::new();
        let base = "t\u{1f}w\u{1f}v\u{1f}default\u{1f}/x?";
        let first_req = req(&[("accept-encoding", "gzip"), ("cookie", "user=a")]);
        assert!(store.put(
            base,
            Entry {
                status: StatusCode::OK,
                version: Version::HTTP_11,
                headers: vec![],
                body: Bytes::from_static(b"user-a"),
                stored_at: now(),
                fresh_for: Duration::from_secs(60),
                stale_for: Duration::ZERO,
                swr_for: Duration::ZERO,
                no_cache: false,
                vary: vary_values(&p.vary, &first_req),
                tags: vec![],
                size: 0,
            }
        ));
        assert!(matches!(store.get(base, &first_req, now()), Lookup::Hit(_)));
        assert!(
            matches!(
                store.get(
                    base,
                    &req(&[("accept-encoding", "gzip"), ("cookie", "user=b")]),
                    now()
                ),
                Lookup::Miss
            ),
            "a later Vary field line must isolate cookie variants"
        );
    }

    #[test]
    fn non_ascii_vary_field_line_bypasses() {
        let mut resp = req(&[("cache-control", "max-age=60")]);
        resp.append(header::VARY, HeaderValue::from_static("accept-encoding"));
        resp.append(
            header::VARY,
            HeaderValue::from_bytes(b"cookie\xff").unwrap(),
        );
        let p = evaluate(&HeaderMap::new(), StatusCode::OK, &resp, "/x");
        assert!(p.bypass);
    }

    #[test]
    fn oversized_vary_list_bypasses_early() {
        let mut resp = req(&[("cache-control", "max-age=60")]);
        let many: Vec<String> = (0..10_000).map(|i| format!("h{i}")).collect();
        resp.append(
            header::VARY,
            HeaderValue::from_str(&many.join(",")).unwrap(),
        );
        let p = evaluate(&HeaderMap::new(), StatusCode::OK, &resp, "/x");
        assert!(p.bypass);
        assert!(p.vary.is_empty());
    }

    #[test]
    fn vary_asterisk_on_any_field_line_bypasses() {
        let mut resp = req(&[("cache-control", "max-age=60")]);
        resp.append(header::VARY, HeaderValue::from_static("accept-encoding"));
        resp.append(header::VARY, HeaderValue::from_static("*"));
        let p = evaluate(&HeaderMap::new(), StatusCode::OK, &resp, "/x");
        assert!(p.bypass);
    }

    #[test]
    fn key_query_include_exclude() {
        let uri: axum::http::Uri = "/p?b=2&a=1&utm=z&c=3".parse().unwrap();
        let all = key_plan(
            "t",
            "w",
            "v",
            false,
            "default",
            &[],
            &[],
            &uri,
            &Method::GET,
        )
        .unwrap();
        assert!(all.key.ends_with("/p?a=1&b=2&c=3&utm=z"));
        let inc = vec!["a".to_string(), "b".to_string()];
        let only = key_plan(
            "t",
            "w",
            "v",
            false,
            "default",
            &inc,
            &[],
            &uri,
            &Method::GET,
        )
        .unwrap();
        assert!(only.key.ends_with("/p?a=1&b=2"));
        let exc = vec!["utm".to_string()];
        let without = key_plan(
            "t",
            "w",
            "v",
            false,
            "default",
            &[],
            &exc,
            &uri,
            &Method::GET,
        )
        .unwrap();
        assert!(without.key.ends_with("/p?a=1&b=2&c=3"));
    }

    #[test]
    fn request_directives_bypass() {
        let mut h = HeaderMap::new();
        assert!(!request_bypass(&h));
        h.insert(header::CACHE_CONTROL, "max-age=60".parse().unwrap());
        assert!(!request_bypass(&h));
        h.insert(header::CACHE_CONTROL, "max-age=0".parse().unwrap());
        assert!(request_bypass(&h));
        h.insert(header::CACHE_CONTROL, "public, No-Cache".parse().unwrap());
        assert!(request_bypass(&h));
        h.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
        assert!(request_bypass(&h));
        let mut p = HeaderMap::new();
        p.insert(header::PRAGMA, "no-cache".parse().unwrap());
        assert!(request_bypass(&p));
    }

    #[test]
    fn stale_window_keeps_then_drops() {
        let store = Store::new();
        let base = "t\u{1f}w\u{1f}v\u{1f}default\u{1f}/x?";
        let mk = |stale_for: Duration| Entry {
            status: StatusCode::OK,
            version: Version::HTTP_11,
            headers: vec![],
            body: Bytes::from_static(b"x"),
            stored_at: now() - Duration::from_secs(2),
            fresh_for: Duration::from_secs(1),
            stale_for,
            swr_for: Duration::ZERO,
            no_cache: false,
            vary: vec![],
            tags: vec![],
            size: 0,
        };
        assert!(store.put(base, mk(Duration::from_secs(60))));
        assert!(matches!(
            store.get(base, &HeaderMap::new(), now()),
            Lookup::Stale(_)
        ));
        assert!(store.put(base, mk(Duration::ZERO)));
        assert!(matches!(
            store.get(base, &HeaderMap::new(), now()),
            Lookup::Expired
        ));
    }

    #[test]
    fn purge_worker_is_tenant_scoped() {
        let store = Store::new();
        let put = |tenant: &str, worker: &str, path: &str| {
            store.put(
                &format!("{tenant}\u{1f}{worker}\u{1f}v\u{1f}default\u{1f}{path}?"),
                Entry {
                    status: StatusCode::OK,
                    version: Version::HTTP_11,
                    headers: vec![],
                    body: Bytes::from_static(b"x"),
                    stored_at: now(),
                    fresh_for: Duration::from_secs(60),
                    stale_for: Duration::ZERO,
                    swr_for: Duration::ZERO,
                    no_cache: false,
                    vary: vec![],
                    tags: vec![],
                    size: 0,
                },
            )
        };
        assert!(put("t", "w1", "/a"));
        assert!(put("t", "w2", "/b"));
        assert!(put("t2", "w1", "/c"));
        assert_eq!(store.purge_worker("t", "w1"), 1);
        assert_eq!(store.stats().0, 2);
        assert_eq!(store.purge_all("t2"), 1);
        assert_eq!(store.stats().0, 1);
    }

    #[test]
    fn lru_list_touch_remove_and_oldest() {
        let mut list = LruList::default();
        assert!(list.is_empty());
        list.push_back("a");
        list.push_back("b");
        list.push_back("c");
        assert_eq!(list.oldest().as_deref(), Some("a"));
        // Touching the oldest makes the second-oldest the victim.
        list.touch("a");
        assert_eq!(list.oldest().as_deref(), Some("b"));
        // Touching a missing key is a no-op (get() can race expiry).
        list.touch("missing");
        assert_eq!(list.oldest().as_deref(), Some("b"));
        // Remove head, then tail, then the last node.
        assert!(list.remove("b"));
        assert_eq!(list.oldest().as_deref(), Some("c"));
        assert!(list.remove("a"));
        assert_eq!(list.oldest().as_deref(), Some("c"));
        assert!(list.remove("c"));
        assert!(list.is_empty());
        assert!(!list.remove("c"));
        // Re-push after draining rebuilds head/tail cleanly.
        list.push_back("x");
        list.push_back("y");
        assert_eq!(list.oldest().as_deref(), Some("x"));
    }

    #[test]
    fn lru_touch_protects_entry_from_global_eviction() {
        let store = Store::new();
        let entry = |path: &str| {
            (
                format!("t\u{1f}w\u{1f}v\u{1f}default\u{1f}{path}?"),
                Entry {
                    status: StatusCode::OK,
                    version: Version::HTTP_11,
                    headers: vec![],
                    body: Bytes::from_static(b"x"),
                    stored_at: now(),
                    fresh_for: Duration::from_secs(60),
                    stale_for: Duration::ZERO,
                    swr_for: Duration::ZERO,
                    no_cache: false,
                    vary: vec![],
                    tags: vec![],
                    size: 0,
                },
            )
        };
        for p in ["/a", "/b", "/c"] {
            let (base, e) = entry(p);
            assert!(store.put(&base, e));
        }
        // Touch /a (the oldest) via a hit; /b becomes the victim.
        let (base_a, _) = entry("/a");
        assert!(matches!(
            store.get(&base_a, &HeaderMap::new(), now()),
            Lookup::Hit(_)
        ));
        let mut inner = store.inner.lock().unwrap();
        // Force exactly one global eviction.
        inner.global_bytes = MAX_GLOBAL_BYTES;
        inner.evict_global(1);
        let key = |p: &str| format!("t\u{1f}w\u{1f}v\u{1f}default\u{1f}{p}?");
        assert!(
            !inner.entries.contains_key(&key("/b")),
            "/b was LRU after touch"
        );
        assert!(
            inner.entries.contains_key(&key("/a")),
            "touched /a survives"
        );
        assert!(inner.entries.contains_key(&key("/c")));
    }

    #[test]
    fn lru_evicts_within_tenant() {
        let store = Store::new();
        let base = |i: usize| format!("t\u{1f}w\u{1f}v\u{1f}default\u{1f}/x{i}?");
        // Two entries: the tenant cap is large, so just verify LRU stats and
        // prefix purge behavior.
        for i in 0..2 {
            assert!(store.put(
                &base(i),
                Entry {
                    status: StatusCode::OK,
                    version: Version::HTTP_11,
                    headers: vec![],
                    body: Bytes::from_static(b"x"),
                    stored_at: now(),
                    fresh_for: Duration::from_secs(60),
                    stale_for: Duration::ZERO,
                    swr_for: Duration::ZERO,
                    no_cache: false,
                    vary: vec![],
                    tags: vec![],
                    size: 0,
                }
            ));
        }
        assert_eq!(store.stats().0, 2);
        assert_eq!(store.purge_prefix("t", "/x0"), 1);
        assert_eq!(store.stats().0, 1);
        assert_eq!(store.purge_all("t"), 1);
        assert_eq!(store.stats().0, 0);
    }

    #[test]
    fn deception_armor_and_tag_limits() {
        let mut h = HeaderMap::new();
        h.insert("content-type", HeaderValue::from_static("text/html"));
        // No explicit Cache-Control + `/style.css` → mismatch → bypass.
        let p = evaluate(&HeaderMap::new(), StatusCode::OK, &h, "/style.css");
        assert!(p.bypass);
        // Explicit directive skips the check.
        h.insert("cache-control", HeaderValue::from_static("max-age=60"));
        let p = evaluate(&HeaderMap::new(), StatusCode::OK, &h, "/style.css");
        assert!(!p.bypass);

        let tags = parse_tags(Some("ok, bad tag,  \u{00e9}, ok"));
        assert_eq!(tags, vec!["ok".to_string()]);
    }

    #[test]
    fn deception_armor_fails_closed_for_unknown_or_missing_extension() {
        let html = req(&[("content-type", "text/html; charset=utf-8")]);
        // The reported path: a private HTML page fetched through an
        // attacker-chosen extension that is not in the static table.
        for path in [
            "/account/avatar.woff",
            "/account/avatar.bin",
            "/account/avatar.unknown-ext",
        ] {
            let p = evaluate(&HeaderMap::new(), StatusCode::OK, &html, path);
            assert!(p.bypass, "{path} must not be stored under heuristics");
        }
        // Extensionless final segments (including `/` and a trailing slash)
        // are the same ambiguity, so they fail closed too.
        for path in ["/account/avatar", "/account/", "/"] {
            let p = evaluate(&HeaderMap::new(), StatusCode::OK, &html, path);
            assert!(p.bypass, "{path} must not be stored under heuristics");
        }
        // JSON is no safer than HTML under a static-looking URL.
        let json = req(&[("content-type", "application/json")]);
        let p = evaluate(&HeaderMap::new(), StatusCode::OK, &json, "/api/state.woff");
        assert!(p.bypass);

        // Known static extensions with a matching MIME still use heuristics.
        let css = req(&[("content-type", "text/css")]);
        let p = evaluate(&HeaderMap::new(), StatusCode::OK, &css, "/style.css");
        assert!(!p.bypass);
        assert_eq!(p.ttl, Some(Duration::from_secs(7_200)));
        let js = req(&[("content-type", "application/javascript")]);
        assert!(!evaluate(&HeaderMap::new(), StatusCode::OK, &js, "/app.js").bypass);
        let font = req(&[("content-type", "font/woff2")]);
        // Non-text MIME is outside the armor's scope.
        assert!(!evaluate(&HeaderMap::new(), StatusCode::OK, &font, "/f.woff2").bypass);

        // An explicit Cache-Control remains the tenant's own decision.
        let explicit = req(&[
            ("content-type", "text/html"),
            ("cache-control", "max-age=60"),
        ]);
        assert!(!evaluate(&HeaderMap::new(), StatusCode::OK, &explicit, "/avatar.woff").bypass);
    }

    #[test]
    fn expires_parsing() {
        assert_eq!(
            httpdate_secs("Sun, 06 Nov 1994 08:49:37 GMT").unwrap(),
            784111777
        );
        assert!(httpdate_secs("nonsense").is_err());
    }

    #[tokio::test]
    async fn single_flight_wakes_followers() {
        let flights = Flights::default();
        let FlightEntry::Leader(leader) = flights.enter("k") else {
            panic!("first is leader")
        };
        let FlightEntry::Follower(n) = flights.enter("k") else {
            panic!("second is follower")
        };
        let waiter = tokio::spawn(async move { Flights::wait(n, Duration::from_secs(5)).await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!waiter.is_finished(), "follower waits for the leader");
        drop(leader);
        tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("followers wake when the leader finishes")
            .unwrap();
    }

    #[test]
    fn range_slicing_serves_206_and_416() {
        let entry = Entry {
            status: StatusCode::OK,
            version: Version::HTTP_11,
            headers: vec![(header::CONTENT_LENGTH, HeaderValue::from_static("10"))],
            body: Bytes::from_static(b"0123456789"),
            stored_at: now(),
            fresh_for: Duration::from_secs(60),
            stale_for: Duration::ZERO,
            swr_for: Duration::ZERO,
            no_cache: false,
            vary: vec![],
            tags: vec![],
            size: 0,
        };
        let r = response(&entry, false, Status::Hit, now(), Some("bytes=2-4"));
        assert_eq!(r.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(r.headers()[header::CONTENT_RANGE], "bytes 2-4/10");
        assert_eq!(r.headers()[header::CONTENT_LENGTH], "3");

        let r = response(&entry, false, Status::Hit, now(), Some("bytes=-3"));
        assert_eq!(r.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(r.headers()[header::CONTENT_RANGE], "bytes 7-9/10");

        let r = response(&entry, false, Status::Hit, now(), Some("bytes=20-"));
        assert_eq!(r.status(), StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(r.headers()[header::CONTENT_RANGE], "bytes */10");

        let r = response(&entry, true, Status::Hit, now(), None);
        assert_eq!(r.status(), StatusCode::OK);
    }

    #[test]
    fn key_excludes_host_and_scopes_version() {
        let uri: axum::http::Uri = "/a/b?x=1".parse().unwrap();
        let k = key_plan(
            "t",
            "w",
            "v1",
            false,
            "default",
            &[],
            &[],
            &uri,
            &Method::GET,
        )
        .unwrap();
        assert_eq!(k.key, "t\u{1f}w\u{1f}v1\u{1f}default\u{1f}/a/b?x=1");
        let k = key_plan(
            "t",
            "w",
            "v1",
            true,
            "default",
            &[],
            &[],
            &uri,
            &Method::GET,
        )
        .unwrap();
        assert!(k.key.contains("\u{1f}*\u{1f}"));
        assert!(key_plan(
            "t",
            "w",
            "v1",
            false,
            "default",
            &[],
            &[],
            &uri,
            &Method::POST
        )
        .is_none());
    }
    #[test]
    fn swr_serves_stale_for_background_update() {
        let store = Store::new();
        let base = "swr\u{1f}w\u{1f}v\u{1f}default\u{1f}/x?";
        let entry = Entry {
            status: StatusCode::OK,
            version: Version::HTTP_11,
            headers: vec![],
            body: Bytes::from_static(b"x"),
            stored_at: now() - Duration::from_secs(70),
            fresh_for: Duration::from_secs(60),
            stale_for: Duration::ZERO,
            swr_for: Duration::from_secs(30),
            no_cache: false,
            vary: vec![],
            tags: vec![],
            size: 0,
        };
        assert!(store.put(base, entry));
        assert!(matches!(
            store.get(base, &HeaderMap::new(), now()),
            Lookup::Updating(_)
        ));
        // Past fresh+swr with stale_for=0 => dropped.
        assert!(matches!(
            store.get(base, &HeaderMap::new(), now() + Duration::from_secs(30)),
            Lookup::Expired
        ));
    }

    #[test]
    fn swr_directive_parses_and_yields_to_s_maxage() {
        let mut resp = HeaderMap::new();
        resp.insert(
            header::CACHE_CONTROL,
            "max-age=60, stale-while-revalidate=30".parse().unwrap(),
        );
        let p = evaluate(&HeaderMap::new(), StatusCode::OK, &resp, "/");
        assert_eq!(p.ttl, Some(Duration::from_secs(60)));
        assert_eq!(p.swr_for, Duration::from_secs(30));
        resp.insert(
            header::CACHE_CONTROL,
            "s-maxage=60, stale-while-revalidate=30".parse().unwrap(),
        );
        let p = evaluate(&HeaderMap::new(), StatusCode::OK, &resp, "/");
        assert_eq!(p.swr_for, Duration::ZERO);
    }

    #[test]
    fn no_cache_with_swr_is_never_served_stale() {
        let store = Store::new();
        let base = "swr-nc\u{1f}w\u{1f}v\u{1f}default\u{1f}/x?";
        let entry = Entry {
            status: StatusCode::OK,
            version: Version::HTTP_11,
            headers: vec![],
            body: Bytes::from_static(b"x"),
            stored_at: now() - Duration::from_secs(5),
            fresh_for: Duration::ZERO,
            stale_for: Duration::ZERO,
            swr_for: Duration::from_secs(10),
            no_cache: true,
            vary: vec![],
            tags: vec![],
            size: 0,
        };
        assert!(store.put(base, entry));
        assert!(matches!(
            store.get(base, &HeaderMap::new(), now()),
            Lookup::Expired
        ));
        assert_eq!(
            store.stats().0,
            0,
            "no-cache entry dropped before stale serving"
        );
    }

    #[tokio::test]
    async fn tiered_lookup_backfills_and_purge_fans_out() {
        use crate::wc_shared::{InMemorySharedTier, SharedTier};
        let shared = std::sync::Arc::new(InMemorySharedTier::new());
        let store = Store::with_shared(shared.clone());
        let base = "t\u{1f}w\u{1f}v\u{1f}default\u{1f}/x?";
        let entry = Entry {
            status: StatusCode::OK,
            version: Version::HTTP_11,
            headers: vec![],
            body: Bytes::from_static(b"x"),
            stored_at: now(),
            fresh_for: Duration::from_secs(60),
            stale_for: Duration::ZERO,
            swr_for: Duration::ZERO,
            no_cache: false,
            vary: vec![],
            tags: vec![],
            size: 0,
        };
        shared.put(base, &entry).await.unwrap();
        assert!(matches!(
            store.get_tiered(base, &HeaderMap::new(), now()).await,
            Lookup::Hit(_)
        ));
        // The upper hit is backfilled into the lower tier.
        assert!(matches!(
            store.get(base, &HeaderMap::new(), now()),
            Lookup::Hit(_)
        ));
        assert_eq!(
            store
                .purge_worker_tiered("t", "w")
                .await
                .expect("shared purge"),
            1
        );
        assert!(shared
            .get(base, &HeaderMap::new(), now())
            .await
            .unwrap()
            .is_none());
        assert!(matches!(
            store.get(base, &HeaderMap::new(), now()),
            Lookup::Miss
        ));
    }

    #[tokio::test]
    async fn two_pods_share_the_upper_tier() {
        use crate::wc_shared::{InMemorySharedTier, SharedTier};
        let shared = std::sync::Arc::new(InMemorySharedTier::new());
        let pod_a = Store::with_shared(shared.clone());
        let pod_b = Store::with_shared(shared.clone());
        let base = "t\u{1f}w\u{1f}v\u{1f}default\u{1f}/x?";
        let entry = Entry {
            status: StatusCode::OK,
            version: Version::HTTP_11,
            headers: vec![],
            body: Bytes::from_static(b"x"),
            stored_at: now(),
            fresh_for: Duration::from_secs(60),
            stale_for: Duration::ZERO,
            swr_for: Duration::ZERO,
            no_cache: false,
            vary: vec![],
            tags: vec![],
            size: 0,
        };
        assert!(pod_a.put_tiered(base, entry).await);
        // Another pod has no local copy; the upper hit backfills it.
        assert!(matches!(
            pod_b.get_tiered(base, &HeaderMap::new(), now()).await,
            Lookup::Hit(_)
        ));
        assert!(matches!(
            pod_b.get(base, &HeaderMap::new(), now()),
            Lookup::Hit(_)
        ));
        // A worker purge fans out to the upper; a fresh pod sees nothing.
        assert_eq!(
            pod_a
                .purge_worker_tiered("t", "w")
                .await
                .expect("shared purge"),
            1
        );
        assert!(shared
            .get(base, &HeaderMap::new(), now())
            .await
            .unwrap()
            .is_none());
        let pod_c = Store::with_shared(shared.clone());
        assert!(matches!(
            pod_c.get_tiered(base, &HeaderMap::new(), now()).await,
            Lookup::Miss
        ));
        // The already-backfilled lower copy on B is purged by B's own purge.
        assert!(matches!(
            pod_b.get(base, &HeaderMap::new(), now()),
            Lookup::Hit(_)
        ));
        pod_b
            .purge_worker_tiered("t", "w")
            .await
            .expect("shared purge");
    }

    #[tokio::test]
    async fn shared_failure_degrades_reads_and_writes_but_not_purges() {
        use crate::wc_shared::{SharedError, SharedTier};
        struct Down;
        #[async_trait::async_trait]
        impl SharedTier for Down {
            async fn get(
                &self,
                _: &str,
                _: &HeaderMap,
                _: SystemTime,
            ) -> Result<Option<Entry>, SharedError> {
                Err(SharedError("down".into()))
            }
            async fn put(&self, _: &str, _: &Entry) -> Result<(), SharedError> {
                Err(SharedError("down".into()))
            }
            async fn purge_worker(&self, _: &str, _: &str) -> Result<usize, SharedError> {
                Err(SharedError("down".into()))
            }
            async fn purge_tags(&self, _: &str, _: &[String]) -> Result<usize, SharedError> {
                Err(SharedError("down".into()))
            }
            async fn purge_prefix(&self, _: &str, _: &str) -> Result<usize, SharedError> {
                Err(SharedError("down".into()))
            }
            async fn purge_all(&self, _: &str) -> Result<usize, SharedError> {
                Err(SharedError("down".into()))
            }
        }
        let store = Store::with_shared(std::sync::Arc::new(Down));
        let base = "t\u{1f}w\u{1f}v\u{1f}default\u{1f}/y?";
        // No fake hit while the upper is down; the local path still works.
        assert!(matches!(
            store.get_tiered(base, &HeaderMap::new(), now()).await,
            Lookup::Miss
        ));
        let entry = Entry {
            status: StatusCode::OK,
            version: Version::HTTP_11,
            headers: vec![],
            body: Bytes::from_static(b"y"),
            stored_at: now(),
            fresh_for: Duration::from_secs(60),
            stale_for: Duration::ZERO,
            swr_for: Duration::ZERO,
            no_cache: false,
            vary: vec![],
            tags: vec![],
            size: 0,
        };
        assert!(store.put_tiered(base, entry).await);
        assert!(matches!(
            store.get(base, &HeaderMap::new(), now()),
            Lookup::Hit(_)
        ));
        // Unlike reads and writes, a purge must not degrade silently: the
        // shared failure is returned so the caller does not report the
        // local count as a successful cross-pod purge. The local entry
        // is gone (purge is idempotent, so a retry can finish the job).
        assert!(store.purge_worker_tiered("t", "w").await.is_err());
        assert_eq!(store.stats().0, 0);
    }

    #[tokio::test]
    async fn shared_purge_failure_is_returned_for_every_mode() {
        use crate::wc_shared::{SharedError, SharedTier};
        struct PurgeDown;
        #[async_trait::async_trait]
        impl SharedTier for PurgeDown {
            async fn get(
                &self,
                _: &str,
                _: &HeaderMap,
                _: SystemTime,
            ) -> Result<Option<Entry>, SharedError> {
                Ok(None)
            }
            async fn put(&self, _: &str, _: &Entry) -> Result<(), SharedError> {
                Ok(())
            }
            async fn purge_worker(&self, _: &str, _: &str) -> Result<usize, SharedError> {
                Err(SharedError("down".into()))
            }
            async fn purge_tags(&self, _: &str, _: &[String]) -> Result<usize, SharedError> {
                Err(SharedError("down".into()))
            }
            async fn purge_prefix(&self, _: &str, _: &str) -> Result<usize, SharedError> {
                Err(SharedError("down".into()))
            }
            async fn purge_all(&self, _: &str) -> Result<usize, SharedError> {
                Err(SharedError("down".into()))
            }
        }
        // Dummy tenant "t": a local entry exists, so the old code would
        // have reported a successful local count for the worker purge.
        // Every tiered purge mode must instead surface the shared error,
        // including after the local tier is already empty (other pods may
        // still hold shared entries).
        let store = Store::with_shared(std::sync::Arc::new(PurgeDown));
        let base = "t\u{1f}w\u{1f}v\u{1f}default\u{1f}/y?";
        assert!(store.put(
            base,
            Entry {
                status: StatusCode::OK,
                version: Version::HTTP_11,
                headers: vec![],
                body: Bytes::from_static(b"y"),
                stored_at: now(),
                fresh_for: Duration::from_secs(60),
                stale_for: Duration::ZERO,
                swr_for: Duration::ZERO,
                no_cache: false,
                vary: vec![],
                tags: vec!["page".to_string()],
                size: 0,
            }
        ));
        assert!(store.purge_worker_tiered("t", "w").await.is_err());
        assert!(store
            .purge_tags_tiered("t", &["page".to_string()])
            .await
            .is_err());
        assert!(store.purge_prefix_tiered("t", "/y").await.is_err());
        assert!(store.purge_all_tiered("t").await.is_err());
    }

    #[tokio::test]
    async fn put_tiered_skips_shared_when_local_rejects() {
        use crate::wc_shared::{SharedError, SharedTier};
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Spy {
            puts: AtomicUsize,
        }
        #[async_trait::async_trait]
        impl SharedTier for Spy {
            async fn get(
                &self,
                _: &str,
                _: &HeaderMap,
                _: SystemTime,
            ) -> Result<Option<Entry>, SharedError> {
                Ok(None)
            }
            async fn put(&self, _: &str, _: &Entry) -> Result<(), SharedError> {
                self.puts.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
            async fn purge_worker(&self, _: &str, _: &str) -> Result<usize, SharedError> {
                Ok(0)
            }
            async fn purge_tags(&self, _: &str, _: &[String]) -> Result<usize, SharedError> {
                Ok(0)
            }
            async fn purge_prefix(&self, _: &str, _: &str) -> Result<usize, SharedError> {
                Ok(0)
            }
            async fn purge_all(&self, _: &str) -> Result<usize, SharedError> {
                Ok(0)
            }
        }
        let shared = std::sync::Arc::new(Spy {
            puts: AtomicUsize::new(0),
        });
        let store = Store::with_shared(shared.clone());
        let base = "t\u{1f}w\u{1f}v\u{1f}default\u{1f}/oversize?";
        // One byte over the per-entry cap: the lower tier rejects it, so
        // nothing may reach the shared tier.
        let oversized = Entry {
            status: StatusCode::OK,
            version: Version::HTTP_11,
            headers: vec![],
            body: Bytes::from(vec![0u8; MAX_ENTRY_BYTES + 1]),
            stored_at: now(),
            fresh_for: Duration::from_secs(60),
            stale_for: Duration::ZERO,
            swr_for: Duration::ZERO,
            no_cache: false,
            vary: vec![],
            tags: vec![],
            size: 0,
        };
        assert!(!store.put_tiered(base, oversized).await);
        assert_eq!(shared.puts.load(Ordering::SeqCst), 0);
        // An admitted entry still replicates exactly once.
        let small = Entry {
            status: StatusCode::OK,
            version: Version::HTTP_11,
            headers: vec![],
            body: Bytes::from_static(b"x"),
            stored_at: now(),
            fresh_for: Duration::from_secs(60),
            stale_for: Duration::ZERO,
            swr_for: Duration::ZERO,
            no_cache: false,
            vary: vec![],
            tags: vec![],
            size: 0,
        };
        assert!(store.put_tiered(base, small).await);
        assert_eq!(shared.puts.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn entrypoint_is_part_of_the_key() {
        let uri: axum::http::Uri = "/x?a=1".parse().unwrap();
        let default = key_plan(
            "t",
            "w",
            "v",
            false,
            "default",
            &[],
            &[],
            &uri,
            &Method::GET,
        )
        .unwrap();
        let named = key_plan("t", "w", "v", false, "api", &[], &[], &uri, &Method::GET).unwrap();
        assert_ne!(default.key, named.key);
        assert!(named.key.contains("\u{1f}api\u{1f}"));
        assert!(key_plan("t", "w", "v", false, "", &[], &[], &uri, &Method::GET).is_none());
        assert!(key_plan(
            "t",
            "w",
            "v",
            false,
            "a\u{1f}b",
            &[],
            &[],
            &uri,
            &Method::GET
        )
        .is_none());
    }
}
