//! Per-hostname traffic analytics collector.
//!
//! Each of-host pod counts completed responses into in-memory minute tables
//! and exposes them through the loopback-only, token-gated
//! `POST {base}/internal/traffic/collect` endpoint (`of_host::traffic_admin`).
//! That endpoint is read-and-delete: a minute is handed out once and then
//! dropped from the pod. This module is the only consumer. It drains every
//! pod, merges the pods' minutes into one snapshot per host-minute and pushes
//! the snapshots to the control plane
//! (`POST /api/internal/clusters/{cell}/of/traffic`) with the cell token.
//!
//! Delivery contract:
//! - **Snapshot, not delta.** The control plane stores a host-minute by
//!   replacing the bucket. A pod's data for one minute can arrive in a later
//!   tick than another pod's (the collection boundary is per pod), so the
//!   collector keeps each bucket for [`RETAIN_MINUTES`] and re-pushes the
//!   merged total whenever new data lands in it. Pushing the same snapshot
//!   twice is harmless.
//! - **Retry until accepted.** A bucket stays dirty until a push containing
//!   it succeeds; pod data already drained is never lost to a push failure
//!   unless the bucket outlives [`MAX_DIRTY_MINUTES`].
//! - **Bounded.** Buckets are capped at [`MAX_BUCKETS`] (oldest evicted
//!   first), every window is clamped to the plane's cardinality limits before
//!   it leaves the process, and pushes are chunked below the plane body cap.
//! - **Fail closed on shape.** The plane rejects a whole report for one bad
//!   window, so every field is normalized here: invalid hostnames are
//!   dropped, unknown status/method keys are folded, and the runtime's
//!   `other` overflow path becomes [`OVERFLOW_PATH`].
//! - **Fail soft on the request path.** Nothing here touches tenant traffic;
//!   failures only move counters.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

/// Header the of-host collection endpoint authenticates.
pub const TOKEN_HEADER: &str = "x-of-traffic-token";
/// Hard cap on one pod's collection body.
pub const MAX_COLLECT_BYTES: usize = 32 * 1024 * 1024;
/// Push body target; the plane accepts up to 8 MiB.
pub const MAX_PUSH_BYTES: usize = 6 * 1024 * 1024;
/// Windows per push; the plane accepts up to 20 000.
pub const MAX_WINDOWS_PER_PUSH: usize = 2_000;
/// Minutes a pushed bucket is kept so late pod data can be merged into it.
/// of-host keeps 8 minute slots, so no pod can hand out a minute later than
/// this.
pub const RETAIN_MINUTES: u64 = 15;
/// Minutes an unpushed bucket is kept while the plane is unreachable.
pub const MAX_DIRTY_MINUTES: u64 = 60;
/// Cap on retained host-minute buckets.
pub const MAX_BUCKETS: usize = 50_000;

/// Plane limits (`apps/plane/src/traffic/schema.ts`).
pub const MAX_PATHS_PER_WINDOW: usize = 2_000;
pub const MAX_VISITORS_PER_WINDOW: usize = 4_096;
pub const MAX_COUNTRIES_PER_WINDOW: usize = 250;
pub const MAX_PATH_LENGTH: usize = 512;
/// Path that carries folded overflow. The runtime names it `other`, which
/// the plane would reject because stored paths must start with `/`.
pub const OVERFLOW_PATH: &str = "/*";

const STATUS_KEYS: [&str; 5] = ["1xx", "2xx", "3xx", "4xx", "5xx"];
const METHOD_KEYS: [&str; 8] = [
    "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "OTHER",
];

/// `[traffic_analytics]` — collector wiring. The token is the same secret
/// every of-host process reads from `OF_TRAFFIC_ANALYTICS_TOKEN` (one Secret
/// projected into both containers). Absent section, unset or empty token, or
/// no `[[pods]]` ⇒ the collector does not run and pods keep their bounded
/// minute rings.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrafficConfig {
    #[serde(default = "default_token_env")]
    pub token_env: String,
    /// Collection interval in seconds.
    #[serde(default = "default_interval_secs")]
    pub interval_secs: u64,
    /// Per-request timeout in milliseconds (pod collection and plane push).
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

fn default_token_env() -> String {
    "OF_TRAFFIC_ANALYTICS_TOKEN".to_string()
}

fn default_interval_secs() -> u64 {
    30
}

fn default_timeout_ms() -> u64 {
    10_000
}

// ---- of-host wire format (`of_host::traffic::TrafficCollection`) ----

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SeriesIn {
    #[serde(default)]
    pub requests: u64,
    #[serde(default)]
    pub bytes_in: u64,
    #[serde(default)]
    pub bytes_out: u64,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostIn {
    pub hostname: String,
    #[serde(default)]
    pub requests: u64,
    #[serde(default)]
    pub bytes_in: u64,
    #[serde(default)]
    pub bytes_out: u64,
    #[serde(default)]
    pub approximate: bool,
    #[serde(default)]
    pub statuses: BTreeMap<String, SeriesIn>,
    #[serde(default)]
    pub methods: BTreeMap<String, SeriesIn>,
    #[serde(default)]
    pub paths: BTreeMap<String, SeriesIn>,
    #[serde(default)]
    pub countries: BTreeMap<String, SeriesIn>,
    #[serde(default)]
    pub visitor_hashes: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowIn {
    /// Minute start in epoch seconds.
    pub minute_start: u64,
    #[serde(default)]
    pub approximate: bool,
    #[serde(default)]
    pub hosts: Vec<HostIn>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CollectionIn {
    pub version: u32,
    #[serde(default)]
    pub windows: Vec<WindowIn>,
}

// ---- plane wire format (`trafficReportSchema`) ----

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PathOut {
    pub path: String,
    pub requests: u64,
    pub bytes_out: u64,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CountryOut {
    pub country: String,
    pub requests: u64,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WindowOut {
    pub hostname: String,
    pub bucket_start_ms: u64,
    pub requests: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub status: BTreeMap<&'static str, u64>,
    pub methods: BTreeMap<&'static str, u64>,
    pub visitors: Vec<String>,
    pub approximate: bool,
    pub paths: Vec<PathOut>,
    pub countries: Vec<CountryOut>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficReport {
    pub schema_version: u32,
    pub cell_id: String,
    pub generated_at_ms: u64,
    pub windows: Vec<WindowOut>,
}

// ---- validation mirroring the plane schema ----

/// Lowercase DNS name with at least two labels (plane `trafficHostname`).
pub fn valid_hostname(host: &str) -> bool {
    let bytes = host.as_bytes();
    if bytes.len() < 3 || bytes.len() > 253 || !host.contains('.') || host.contains("..") {
        return false;
    }
    let edge_ok = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    edge_ok(bytes[0])
        && edge_ok(bytes[bytes.len() - 1])
        && bytes.iter().all(|&b| edge_ok(b) || b == b'.' || b == b'-')
}

/// Normalized path the plane will store (plane `trafficPath`).
pub fn valid_path(path: &str) -> bool {
    path.starts_with('/')
        && path.len() <= MAX_PATH_LENGTH
        && !path.contains('?')
        && !path.contains('#')
        && path.chars().all(|c| (c as u32) >= 0x20 && c as u32 != 0x7f)
}

fn valid_visitor(hash: &str) -> bool {
    !hash.is_empty()
        && hash.len() <= 32
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn normalize_country(country: &str) -> String {
    if country.len() == 2 && country.bytes().all(|b| b.is_ascii_uppercase()) {
        country.to_string()
    } else {
        "unknown".to_string()
    }
}

// ---- merge state ----

#[derive(Clone, Debug, Default)]
struct Bucket {
    requests: u64,
    bytes_in: u64,
    bytes_out: u64,
    approximate: bool,
    status: BTreeMap<&'static str, u64>,
    methods: BTreeMap<&'static str, u64>,
    /// path → (requests, bytesOut)
    paths: BTreeMap<String, (u64, u64)>,
    countries: BTreeMap<String, u64>,
    visitors: BTreeSet<String>,
    dirty: bool,
}

impl Bucket {
    fn merge(&mut self, host: &HostIn, window_approximate: bool) {
        self.requests = self.requests.saturating_add(host.requests);
        self.bytes_in = self.bytes_in.saturating_add(host.bytes_in);
        self.bytes_out = self.bytes_out.saturating_add(host.bytes_out);
        self.approximate |= host.approximate || window_approximate;
        for (key, series) in &host.statuses {
            // Unknown classes cannot be expressed in the plane schema; the
            // total still counts them.
            if let Some(k) = STATUS_KEYS.iter().find(|k| **k == key.as_str()) {
                let slot = self.status.entry(k).or_default();
                *slot = slot.saturating_add(series.requests);
            }
        }
        for (key, series) in &host.methods {
            let k = METHOD_KEYS
                .iter()
                .find(|k| **k == key.as_str())
                .copied()
                .unwrap_or("OTHER");
            let slot = self.methods.entry(k).or_default();
            *slot = slot.saturating_add(series.requests);
        }
        for (path, series) in &host.paths {
            let key = if path == "other" || !valid_path(path) {
                OVERFLOW_PATH.to_string()
            } else {
                path.clone()
            };
            let slot = self.paths.entry(key).or_default();
            slot.0 = slot.0.saturating_add(series.requests);
            slot.1 = slot.1.saturating_add(series.bytes_out);
        }
        for (country, series) in &host.countries {
            let slot = self
                .countries
                .entry(normalize_country(country))
                .or_default();
            *slot = slot.saturating_add(series.requests);
        }
        for hash in &host.visitor_hashes {
            if valid_visitor(hash) {
                if self.visitors.len() >= MAX_VISITORS_PER_WINDOW {
                    if !self.visitors.contains(hash) {
                        self.approximate = true;
                    }
                    continue;
                }
                self.visitors.insert(hash.clone());
            }
        }
        self.dirty = true;
    }

    fn to_window(&self, hostname: &str, minute_ms: u64) -> WindowOut {
        let mut approximate = self.approximate;
        let mut status = BTreeMap::new();
        for k in STATUS_KEYS {
            status.insert(k, self.status.get(k).copied().unwrap_or(0));
        }
        let mut methods = BTreeMap::new();
        for k in METHOD_KEYS {
            methods.insert(k, self.methods.get(k).copied().unwrap_or(0));
        }

        // Keep the busiest paths; fold the rest into the overflow path.
        let mut paths: Vec<PathOut> = self
            .paths
            .iter()
            .map(|(path, (requests, bytes_out))| PathOut {
                path: path.clone(),
                requests: *requests,
                bytes_out: *bytes_out,
            })
            .collect();
        if paths.len() > MAX_PATHS_PER_WINDOW {
            approximate = true;
            paths.sort_by(|a, b| b.requests.cmp(&a.requests).then(a.path.cmp(&b.path)));
            let mut overflow = PathOut {
                path: OVERFLOW_PATH.to_string(),
                requests: 0,
                bytes_out: 0,
            };
            let mut kept = Vec::with_capacity(MAX_PATHS_PER_WINDOW);
            for row in paths {
                if row.path == OVERFLOW_PATH || kept.len() >= MAX_PATHS_PER_WINDOW - 1 {
                    overflow.requests = overflow.requests.saturating_add(row.requests);
                    overflow.bytes_out = overflow.bytes_out.saturating_add(row.bytes_out);
                } else {
                    kept.push(row);
                }
            }
            kept.push(overflow);
            paths = kept;
        }

        let mut countries: Vec<CountryOut> = self
            .countries
            .iter()
            .map(|(country, requests)| CountryOut {
                country: country.clone(),
                requests: *requests,
            })
            .collect();
        if countries.len() > MAX_COUNTRIES_PER_WINDOW {
            // 249 ISO codes plus `unknown` fit; anything beyond is folded.
            approximate = true;
            countries.sort_by(|a, b| b.requests.cmp(&a.requests).then(a.country.cmp(&b.country)));
            let mut unknown = 0u64;
            let mut kept = Vec::with_capacity(MAX_COUNTRIES_PER_WINDOW);
            for row in countries {
                if row.country == "unknown" || kept.len() >= MAX_COUNTRIES_PER_WINDOW - 1 {
                    unknown = unknown.saturating_add(row.requests);
                } else {
                    kept.push(row);
                }
            }
            kept.push(CountryOut {
                country: "unknown".to_string(),
                requests: unknown,
            });
            countries = kept;
        }

        WindowOut {
            hostname: hostname.to_string(),
            bucket_start_ms: minute_ms,
            requests: self.requests,
            bytes_in: self.bytes_in,
            bytes_out: self.bytes_out,
            status,
            methods,
            visitors: self.visitors.iter().cloned().collect(),
            approximate,
            paths,
            countries,
        }
    }
}

/// Bucket key: (minute start ms, hostname).
pub type BucketKey = (u64, String);
/// One push: the bucket keys it covers and their snapshots.
pub type PushChunk = (Vec<BucketKey>, Vec<WindowOut>);

/// Merges pod collections into host-minute snapshots.
#[derive(Debug, Default)]
pub struct TrafficAccumulator {
    /// (minute start ms, hostname) → bucket
    buckets: BTreeMap<(u64, String), Bucket>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MergeStats {
    pub hosts: usize,
    pub invalid_hosts: usize,
    pub stale_windows: usize,
}

impl TrafficAccumulator {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.buckets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buckets.is_empty()
    }

    pub fn dirty(&self) -> usize {
        self.buckets.values().filter(|b| b.dirty).count()
    }

    /// Merge one pod's collection. Windows older than [`RETAIN_MINUTES`]
    /// relative to `now_ms` are skipped: the plane would accept them, but
    /// a clean bucket that old may already have been evicted here, and
    /// pushing a partial snapshot would overwrite the complete one.
    pub fn merge(&mut self, collection: &CollectionIn, now_ms: u64) -> MergeStats {
        let mut stats = MergeStats::default();
        let horizon = now_ms.saturating_sub(RETAIN_MINUTES * 60_000);
        for window in &collection.windows {
            let minute_ms = window.minute_start.saturating_mul(1_000);
            if minute_ms % 60_000 != 0 {
                stats.stale_windows += 1;
                continue;
            }
            if minute_ms < horizon {
                stats.stale_windows += 1;
                continue;
            }
            for host in &window.hosts {
                if host.requests == 0 {
                    continue;
                }
                let hostname = host.hostname.to_ascii_lowercase();
                if !valid_hostname(&hostname) {
                    stats.invalid_hosts += 1;
                    continue;
                }
                self.buckets
                    .entry((minute_ms, hostname))
                    .or_default()
                    .merge(host, window.approximate);
                stats.hosts += 1;
            }
        }
        stats
    }

    /// Snapshot every dirty bucket, oldest first, in push-sized chunks.
    /// Returns `(keys, windows)` pairs so the caller can mark exactly the
    /// pushed buckets clean.
    pub fn dirty_chunks(&self) -> Vec<PushChunk> {
        let mut chunks = Vec::new();
        let mut keys = Vec::new();
        let mut windows = Vec::new();
        let mut size = 0usize;
        for ((minute_ms, hostname), bucket) in &self.buckets {
            if !bucket.dirty {
                continue;
            }
            let window = bucket.to_window(hostname, *minute_ms);
            let estimate = serde_json::to_vec(&window).map(|v| v.len()).unwrap_or(0);
            if !windows.is_empty()
                && (windows.len() >= MAX_WINDOWS_PER_PUSH || size + estimate > MAX_PUSH_BYTES)
            {
                chunks.push((std::mem::take(&mut keys), std::mem::take(&mut windows)));
                size = 0;
            }
            size += estimate;
            keys.push((*minute_ms, hostname.clone()));
            windows.push(window);
        }
        if !windows.is_empty() {
            chunks.push((keys, windows));
        }
        chunks
    }

    pub fn mark_clean(&mut self, keys: &[(u64, String)]) {
        for key in keys {
            if let Some(bucket) = self.buckets.get_mut(key) {
                bucket.dirty = false;
            }
        }
    }

    /// Drop clean buckets past the merge horizon and dirty buckets past the
    /// retry horizon, then enforce [`MAX_BUCKETS`] oldest first. Returns the
    /// number of dirty buckets dropped (data that never reached the plane).
    pub fn evict(&mut self, now_ms: u64) -> usize {
        let clean_horizon = now_ms.saturating_sub(RETAIN_MINUTES * 60_000);
        let dirty_horizon = now_ms.saturating_sub(MAX_DIRTY_MINUTES * 60_000);
        let mut lost = 0usize;
        self.buckets.retain(|(minute_ms, _), bucket| {
            if bucket.dirty {
                if *minute_ms < dirty_horizon {
                    lost += 1;
                    return false;
                }
                true
            } else {
                *minute_ms >= clean_horizon
            }
        });
        while self.buckets.len() > MAX_BUCKETS {
            let Some(key) = self.buckets.keys().next().cloned() else {
                break;
            };
            if let Some(bucket) = self.buckets.remove(&key) {
                if bucket.dirty {
                    lost += 1;
                }
            }
        }
        lost
    }
}

// ---- IO ----

#[async_trait]
pub trait TrafficSource: Send + Sync {
    async fn collect(&self, pod: &str) -> Result<CollectionIn, String>;
}

#[async_trait]
pub trait TrafficSink: Send + Sync {
    async fn push(&self, report: &TrafficReport) -> Result<(), String>;
}

/// Loopback-only HTTP source over the `[[pods]]` bases.
pub struct HttpTrafficSource {
    pods: BTreeMap<String, String>,
    token: Arc<str>,
    http: reqwest::Client,
}

impl HttpTrafficSource {
    /// Fails when the token env is unset or empty, or a pod base is not
    /// loopback http. The caller treats an error as collector-off.
    pub fn connect(config: &TrafficConfig, pods: &[(String, String)]) -> Result<Self, String> {
        if pods.is_empty() {
            return Err("traffic collection requires [[pods]] loopback bases".to_string());
        }
        let token = std::env::var(&config.token_env)
            .map_err(|_| format!("{} is not set", config.token_env))?;
        if token.is_empty() {
            return Err(format!("{} is empty", config.token_env));
        }
        let mut map = BTreeMap::new();
        for (id, base) in pods {
            if id.is_empty() || map.contains_key(id) {
                return Err(format!("duplicate or empty pod id: {id}"));
            }
            let url = reqwest::Url::parse(base).map_err(|e| format!("pod {id} base: {e}"))?;
            if url.scheme() != "http" {
                return Err(format!("pod {id} base must be http (loopback)"));
            }
            let host = url
                .host_str()
                .ok_or_else(|| format!("pod {id} base: no host"))?;
            let loopback = host == "localhost"
                || host
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .parse::<std::net::IpAddr>()
                    .map(|ip| ip.is_loopback())
                    .unwrap_or(false);
            if !loopback {
                return Err(format!("pod {id} base must be loopback"));
            }
            map.insert(id.clone(), base.trim_end_matches('/').to_string());
        }
        let timeout = Duration::from_millis(config.timeout_ms);
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .connect_timeout(timeout.min(Duration::from_secs(2)))
            .build()
            .map_err(|e| format!("traffic http client: {e}"))?;
        Ok(Self {
            pods: map,
            token: Arc::from(token.as_str()),
            http,
        })
    }

    pub fn pod_ids(&self) -> Vec<String> {
        self.pods.keys().cloned().collect()
    }
}

/// Stream a collection body under a hard `cap`, aborting as soon as the
/// cap is crossed instead of buffering the whole body first. A truthful
/// Content-Length over the cap is refused before any body byte is read;
/// a missing or lying one is still caught by the streaming bound, so a
/// wedged pod answering chunked controls at most `cap` plus one chunk
/// of memory — not gigabytes until the client timeout fires.
async fn read_collect_body(mut resp: reqwest::Response, cap: usize) -> Result<Vec<u8>, String> {
    if resp.content_length().is_some_and(|l| l as usize > cap) {
        return Err("traffic collection too large".into());
    }
    // Never reserve more than the cap, even for a declared length.
    let mut bytes = Vec::with_capacity(resp.content_length().unwrap_or(0).min(cap as u64) as usize);
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("traffic collect body: {e}"))?
    {
        let total = bytes.len().saturating_add(chunk.len());
        if total > cap {
            return Err("traffic collection too large".into());
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

#[async_trait]
impl TrafficSource for HttpTrafficSource {
    async fn collect(&self, pod: &str) -> Result<CollectionIn, String> {
        let base = self.pods.get(pod).ok_or("unknown pod")?;
        let resp = self
            .http
            .post(format!("{base}/internal/traffic/collect"))
            .header(TOKEN_HEADER, self.token.as_ref())
            .send()
            .await
            .map_err(|e| format!("traffic collect: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("traffic collect status {}", resp.status()));
        }
        let bytes = read_collect_body(resp, MAX_COLLECT_BYTES).await?;
        let collection: CollectionIn =
            serde_json::from_slice(&bytes).map_err(|e| format!("traffic collect decode: {e}"))?;
        if collection.version != 1 {
            return Err(format!(
                "unsupported traffic collection version {}",
                collection.version
            ));
        }
        Ok(collection)
    }
}

/// Control-plane push.
pub struct HttpTrafficSink {
    http: reqwest::Client,
    url: String,
    token: String,
}

impl HttpTrafficSink {
    pub fn new(
        base_url: &str,
        cell_id: &str,
        token: String,
        timeout: Duration,
    ) -> Result<Self, String> {
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .connect_timeout(timeout.min(Duration::from_secs(5)))
            .build()
            .map_err(|e| format!("traffic push http: {e}"))?;
        Ok(Self {
            http,
            url: format!(
                "{}/api/internal/clusters/{}/of/traffic",
                base_url.trim_end_matches('/'),
                cell_id
            ),
            token,
        })
    }
}

#[async_trait]
impl TrafficSink for HttpTrafficSink {
    async fn push(&self, report: &TrafficReport) -> Result<(), String> {
        let body = serde_json::to_vec(report).map_err(|e| format!("traffic encode: {e}"))?;
        let resp = self
            .http
            .post(&self.url)
            .bearer_auth(&self.token)
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .map_err(|e| format!("traffic push: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("traffic push status {}", resp.status()));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TickResult {
    pub collected: usize,
    pub collect_failed: usize,
    pub windows_pushed: usize,
    pub push_failed: usize,
    pub dropped: usize,
}

/// Drains every pod, merges, pushes dirty snapshots.
pub struct TrafficShipper<S: TrafficSource, K: TrafficSink> {
    source: S,
    sink: K,
    pods: Vec<String>,
    cell_id: String,
    acc: TrafficAccumulator,
}

impl<S: TrafficSource, K: TrafficSink> TrafficShipper<S, K> {
    pub fn new(source: S, sink: K, pods: Vec<String>, cell_id: String) -> Self {
        Self {
            source,
            sink,
            pods,
            cell_id,
            acc: TrafficAccumulator::new(),
        }
    }

    pub fn pending(&self) -> usize {
        self.acc.dirty()
    }

    pub async fn tick(&mut self, now_ms: u64) -> TickResult {
        let mut result = TickResult::default();
        for pod in self.pods.clone() {
            match self.source.collect(&pod).await {
                Ok(collection) => {
                    result.collected += 1;
                    let stats = self.acc.merge(&collection, now_ms);
                    if stats.invalid_hosts > 0 || stats.stale_windows > 0 {
                        tracing::debug!(
                            pod = %pod,
                            invalid_hosts = stats.invalid_hosts,
                            stale_windows = stats.stale_windows,
                            "traffic windows skipped"
                        );
                        crate::metrics::traffic_skipped(stats.invalid_hosts + stats.stale_windows);
                    }
                }
                Err(e) => {
                    result.collect_failed += 1;
                    tracing::warn!(pod = %pod, error = %e, "traffic collect failed");
                    crate::metrics::traffic_event("collect_failed", 0);
                }
            }
        }
        for (keys, windows) in self.acc.dirty_chunks() {
            let report = TrafficReport {
                schema_version: 1,
                cell_id: self.cell_id.clone(),
                generated_at_ms: now_ms,
                windows,
            };
            match self.sink.push(&report).await {
                Ok(()) => {
                    self.acc.mark_clean(&keys);
                    result.windows_pushed += report.windows.len();
                    crate::metrics::traffic_event("pushed", report.windows.len());
                }
                Err(e) => {
                    // Keep the chunk dirty; the next tick re-sends the
                    // (possibly larger) snapshot. Stop here so a down plane
                    // is not hit once per chunk.
                    result.push_failed += 1;
                    tracing::warn!(error = %e, "traffic push failed");
                    crate::metrics::traffic_event("push_failed", 0);
                    break;
                }
            }
        }
        result.dropped = self.acc.evict(now_ms);
        if result.dropped > 0 {
            tracing::warn!(
                dropped = result.dropped,
                "traffic buckets dropped before push"
            );
            crate::metrics::traffic_event("dropped", result.dropped);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    const MINUTE: u64 = 60_000;
    const NOW: u64 = 1_800_000_000_000 - (1_800_000_000_000 % MINUTE);

    fn host(name: &str, requests: u64) -> HostIn {
        let mut statuses = BTreeMap::new();
        statuses.insert(
            "2xx".to_string(),
            SeriesIn {
                requests,
                bytes_in: 0,
                bytes_out: 0,
            },
        );
        let mut methods = BTreeMap::new();
        methods.insert(
            "GET".to_string(),
            SeriesIn {
                requests,
                ..Default::default()
            },
        );
        let mut paths = BTreeMap::new();
        paths.insert(
            "/users/:id".to_string(),
            SeriesIn {
                requests,
                bytes_in: 0,
                bytes_out: 10 * requests,
            },
        );
        let mut countries = BTreeMap::new();
        countries.insert(
            "US".to_string(),
            SeriesIn {
                requests,
                ..Default::default()
            },
        );
        HostIn {
            hostname: name.to_string(),
            requests,
            bytes_in: requests,
            bytes_out: 10 * requests,
            approximate: false,
            statuses,
            methods,
            paths,
            countries,
            visitor_hashes: vec![format!("{:016x}", requests)],
        }
    }

    fn collection(minute_ms: u64, hosts: Vec<HostIn>) -> CollectionIn {
        CollectionIn {
            version: 1,
            windows: vec![WindowIn {
                minute_start: minute_ms / 1_000,
                approximate: false,
                hosts,
            }],
        }
    }

    #[test]
    fn decodes_the_of_host_collection_shape() {
        let json = serde_json::json!({
            "version": 1,
            "collectedAt": 1_800_000_000u64,
            "windows": [{
                "minuteStart": 1_799_999_880u64,
                "approximate": false,
                "hosts": [{
                    "hostname": "app.example.com",
                    "requests": 3, "bytesIn": 1, "bytesOut": 2,
                    "approximate": false,
                    "statuses": {"2xx": {"requests": 3, "bytesIn": 1, "bytesOut": 2}},
                    "methods": {"GET": {"requests": 3, "bytesIn": 1, "bytesOut": 2}},
                    "paths": {"other": {"requests": 3, "bytesIn": 1, "bytesOut": 2}},
                    "countries": {"unknown": {"requests": 3, "bytesIn": 1, "bytesOut": 2}},
                    "uniqueVisitors": 1,
                    "visitorHashes": ["00000000000000ab"]
                }]
            }]
        });
        let parsed: CollectionIn = serde_json::from_value(json).expect("decode");
        let mut acc = TrafficAccumulator::new();
        acc.merge(&parsed, NOW);
        let chunks = acc.dirty_chunks();
        let w = &chunks[0].1[0];
        assert_eq!(w.bucket_start_ms, 1_799_999_880_000);
        assert_eq!(w.paths[0].path, OVERFLOW_PATH);
        assert_eq!(w.countries[0].country, "unknown");
        assert_eq!(w.visitors, vec!["00000000000000ab".to_string()]);
    }

    #[test]
    fn merges_pods_into_one_snapshot_with_every_status_and_method_key() {
        let minute = NOW - 2 * MINUTE;
        let mut acc = TrafficAccumulator::new();
        acc.merge(&collection(minute, vec![host("app.example.com", 2)]), NOW);
        acc.merge(&collection(minute, vec![host("app.example.com", 3)]), NOW);
        let chunks = acc.dirty_chunks();
        assert_eq!(chunks.len(), 1);
        let w = &chunks[0].1[0];
        assert_eq!(w.requests, 5);
        assert_eq!(w.bytes_out, 50);
        assert_eq!(w.status.len(), 5);
        assert_eq!(w.status["2xx"], 5);
        assert_eq!(w.methods.len(), 8);
        assert_eq!(w.methods["GET"], 5);
        assert_eq!(w.paths[0].requests, 5);
        assert_eq!(w.paths[0].bytes_out, 50);
        assert_eq!(w.countries[0].requests, 5);
        assert_eq!(w.visitors.len(), 2);
        let encoded = serde_json::to_value(w).unwrap();
        assert!(encoded.get("bucketStartMs").is_some());
        assert!(encoded.get("bytesIn").is_some());
        assert!(encoded["paths"][0].get("bytesOut").is_some());
    }

    #[test]
    fn late_pod_data_re_pushes_the_merged_total() {
        let minute = NOW - 3 * MINUTE;
        let mut acc = TrafficAccumulator::new();
        acc.merge(&collection(minute, vec![host("app.example.com", 2)]), NOW);
        let (keys, windows) = acc.dirty_chunks().remove(0);
        assert_eq!(windows[0].requests, 2);
        acc.mark_clean(&keys);
        assert!(acc.dirty_chunks().is_empty());
        acc.merge(&collection(minute, vec![host("app.example.com", 4)]), NOW);
        let (_, windows) = acc.dirty_chunks().remove(0);
        assert_eq!(windows[0].requests, 6, "snapshot, not delta");
    }

    #[test]
    fn invalid_hosts_and_stale_windows_are_skipped() {
        let mut acc = TrafficAccumulator::new();
        let stats = acc.merge(
            &collection(
                NOW - MINUTE,
                vec![
                    host("localhost", 1),
                    host("10.0.0.1:8080", 1),
                    host("App.Example.com", 1),
                ],
            ),
            NOW,
        );
        assert_eq!(stats.invalid_hosts, 2);
        assert_eq!(stats.hosts, 1);
        let stale = acc.merge(
            &collection(
                NOW - (RETAIN_MINUTES + 1) * MINUTE,
                vec![host("app.example.com", 1)],
            ),
            NOW,
        );
        assert_eq!(stale.stale_windows, 1);
        assert_eq!(acc.len(), 1);
        let (_, windows) = acc.dirty_chunks().remove(0);
        assert_eq!(windows[0].hostname, "app.example.com");
    }

    #[test]
    fn clamps_paths_visitors_and_countries_to_plane_limits() {
        let mut h = host("app.example.com", 1);
        h.paths.clear();
        for i in 0..(MAX_PATHS_PER_WINDOW + 50) {
            h.paths.insert(
                format!("/p{i}"),
                SeriesIn {
                    requests: 1,
                    ..Default::default()
                },
            );
        }
        h.paths.insert(
            "/bad?query".to_string(),
            SeriesIn {
                requests: 7,
                ..Default::default()
            },
        );
        h.visitor_hashes = (0..(MAX_VISITORS_PER_WINDOW + 10))
            .map(|i| format!("{i:016x}"))
            .collect();
        h.visitor_hashes.push("NOT-HEX".to_string());
        h.countries.clear();
        for a in b'A'..=b'Z' {
            for b in b'A'..=b'Z' {
                h.countries.insert(
                    String::from_utf8(vec![a, b]).unwrap(),
                    SeriesIn {
                        requests: 1,
                        ..Default::default()
                    },
                );
            }
        }
        h.countries.insert(
            "zz".to_string(),
            SeriesIn {
                requests: 1,
                ..Default::default()
            },
        );
        let mut acc = TrafficAccumulator::new();
        acc.merge(&collection(NOW - MINUTE, vec![h]), NOW);
        let (_, windows) = acc.dirty_chunks().remove(0);
        let w = &windows[0];
        assert!(w.approximate);
        assert_eq!(w.paths.len(), MAX_PATHS_PER_WINDOW);
        assert!(w.paths.iter().all(|p| valid_path(&p.path)));
        let overflow = w.paths.iter().find(|p| p.path == OVERFLOW_PATH).unwrap();
        assert!(overflow.requests >= 7);
        assert_eq!(w.visitors.len(), MAX_VISITORS_PER_WINDOW);
        assert!(w.visitors.iter().all(|v| valid_visitor(v)));
        assert_eq!(w.countries.len(), MAX_COUNTRIES_PER_WINDOW);
        assert_eq!(
            w.countries
                .iter()
                .filter(|c| c.country == "unknown")
                .count(),
            1
        );
        let total: u64 = w.countries.iter().map(|c| c.requests).sum();
        assert_eq!(total, 26 * 26 + 1);
    }

    #[test]
    fn eviction_keeps_dirty_buckets_until_the_retry_horizon() {
        let mut acc = TrafficAccumulator::new();
        acc.merge(
            &collection(NOW - 10 * MINUTE, vec![host("app.example.com", 1)]),
            NOW,
        );
        assert_eq!(acc.evict(NOW + (RETAIN_MINUTES + 1) * MINUTE), 0);
        assert_eq!(acc.len(), 1, "dirty bucket survives the merge horizon");
        let dropped = acc.evict(NOW + MAX_DIRTY_MINUTES * MINUTE);
        assert_eq!(dropped, 1);
        assert!(acc.is_empty());

        acc.merge(
            &collection(NOW - 2 * MINUTE, vec![host("app.example.com", 1)]),
            NOW,
        );
        let (keys, _) = acc.dirty_chunks().remove(0);
        acc.mark_clean(&keys);
        assert_eq!(acc.evict(NOW + RETAIN_MINUTES * MINUTE), 0);
        assert!(
            acc.is_empty(),
            "clean bucket evicted after the merge horizon"
        );
    }

    struct FakeSource {
        data: Mutex<BTreeMap<String, Vec<CollectionIn>>>,
    }

    #[async_trait]
    impl TrafficSource for FakeSource {
        async fn collect(&self, pod: &str) -> Result<CollectionIn, String> {
            let mut data = self.data.lock().unwrap();
            match data
                .get_mut(pod)
                .and_then(|q| (!q.is_empty()).then(|| q.remove(0)))
            {
                Some(c) => Ok(c),
                None => Ok(CollectionIn {
                    version: 1,
                    windows: vec![],
                }),
            }
        }
    }

    struct FakeSink {
        fail: Mutex<bool>,
        reports: Mutex<Vec<TrafficReport>>,
    }

    #[async_trait]
    impl TrafficSink for Arc<FakeSink> {
        async fn push(&self, report: &TrafficReport) -> Result<(), String> {
            if *self.fail.lock().unwrap() {
                return Err("down".into());
            }
            self.reports.lock().unwrap().push(report.clone());
            Ok(())
        }
    }

    #[tokio::test]
    async fn failed_push_is_retried_with_the_full_snapshot() {
        let minute = NOW - 2 * MINUTE;
        let mut data = BTreeMap::new();
        data.insert(
            "pod-a".to_string(),
            vec![collection(minute, vec![host("app.example.com", 2)])],
        );
        data.insert(
            "pod-b".to_string(),
            vec![
                CollectionIn {
                    version: 1,
                    windows: vec![],
                },
                collection(minute, vec![host("app.example.com", 3)]),
            ],
        );
        let sink = Arc::new(FakeSink {
            fail: Mutex::new(true),
            reports: Mutex::new(vec![]),
        });
        let mut shipper = TrafficShipper::new(
            FakeSource {
                data: Mutex::new(data),
            },
            sink.clone(),
            vec!["pod-a".to_string(), "pod-b".to_string()],
            "cell-1".to_string(),
        );
        let r = shipper.tick(NOW).await;
        assert_eq!(r.collected, 2);
        assert_eq!(r.push_failed, 1);
        assert_eq!(shipper.pending(), 1);

        *sink.fail.lock().unwrap() = false;
        let r = shipper.tick(NOW + MINUTE).await;
        assert_eq!(r.windows_pushed, 1);
        assert_eq!(shipper.pending(), 0);
        let reports = sink.reports.lock().unwrap();
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].cell_id, "cell-1");
        assert_eq!(reports[0].schema_version, 1);
        assert_eq!(reports[0].windows[0].requests, 5);
    }

    #[test]
    fn chunks_respect_the_window_cap() {
        let mut acc = TrafficAccumulator::new();
        let hosts: Vec<HostIn> = (0..(MAX_WINDOWS_PER_PUSH + 5))
            .map(|i| host(&format!("h{i}.example.com"), 1))
            .collect();
        acc.merge(&collection(NOW - MINUTE, hosts), NOW);
        let chunks = acc.dirty_chunks();
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].1.len(), MAX_WINDOWS_PER_PUSH);
        assert_eq!(chunks[1].1.len(), 5);
    }

    #[tokio::test]
    async fn http_source_sends_the_token_and_requires_loopback() {
        use axum::http::{HeaderMap, StatusCode};
        use axum::routing::post;
        use axum::Router;

        std::env::set_var("OF_TRAFFIC_TEST_TOKEN", "t0k");
        let app = Router::new().route(
            "/internal/traffic/collect",
            post(|headers: HeaderMap| async move {
                if headers.get(TOKEN_HEADER).and_then(|v| v.to_str().ok()) != Some("t0k") {
                    return (StatusCode::FORBIDDEN, String::new());
                }
                (
                    StatusCode::OK,
                    serde_json::json!({"version": 1, "collectedAt": 0, "windows": []}).to_string(),
                )
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let config = TrafficConfig {
            token_env: "OF_TRAFFIC_TEST_TOKEN".to_string(),
            interval_secs: 30,
            timeout_ms: 3_000,
        };
        let source = HttpTrafficSource::connect(
            &config,
            &[(
                "pod-a".to_string(),
                format!("http://127.0.0.1:{}", addr.port()),
            )],
        )
        .expect("connect");
        let collection = source.collect("pod-a").await.expect("collect");
        assert!(collection.windows.is_empty());

        assert!(HttpTrafficSource::connect(
            &config,
            &[("pod-a".to_string(), "http://10.0.0.1:9091".to_string())]
        )
        .is_err());
        let unset = TrafficConfig {
            token_env: "OF_TRAFFIC_TEST_TOKEN_UNSET".to_string(),
            ..config.clone()
        };
        assert!(HttpTrafficSource::connect(
            &unset,
            &[("pod-a".to_string(), "http://127.0.0.1:9091".to_string())]
        )
        .is_err());
    }

    #[tokio::test]
    async fn collect_body_read_aborts_chunked_body_over_cap() {
        use axum::body::Body;
        use axum::routing::get;
        use axum::Router;

        let app = Router::new()
            .route(
                "/big",
                get(|| async {
                    Body::from_stream(futures::stream::iter((0..64).map(|_| {
                        Ok::<bytes::Bytes, std::io::Error>(bytes::Bytes::from(vec![b'x'; 4096]))
                    })))
                }),
            )
            .route("/small", get(|| async { Body::from("hello") }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let client = reqwest::Client::new();

        // Chunked (no Content-Length to pre-check): the streaming bound
        // must abort once the accumulated body crosses the cap.
        let resp = client
            .get(format!("http://127.0.0.1:{}/big", addr.port()))
            .send()
            .await
            .unwrap();
        assert!(resp.content_length().is_none());
        let err = read_collect_body(resp, 1024).await;
        assert_eq!(err.unwrap_err(), "traffic collection too large");

        let resp = client
            .get(format!("http://127.0.0.1:{}/small", addr.port()))
            .send()
            .await
            .unwrap();
        assert_eq!(read_collect_body(resp, 1024).await.unwrap(), b"hello");
    }
}
