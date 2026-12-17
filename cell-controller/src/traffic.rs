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
//! - **Restart-safe merge state.** Before a dirty snapshot is pushed it is
//!   written to the cell state dir, and clean buckets stay there for the merge
//!   horizon. A controller restart therefore reloads the last complete merge
//!   and adds late pod data to it instead of replacing the plane's stored
//!   minute with only the late pod's partial counts.
//! - **Bounded.** Buckets are capped at [`MAX_BUCKETS`] (oldest evicted
//!   first), every window is clamped to the plane's cardinality limits before
//!   it leaves the process, and pushes are chunked below the plane body cap.
//! - **Fail closed on shape.** The plane rejects a whole report for one bad
//!   window, so every field is normalized here: invalid hostnames are
//!   dropped, unknown status/method keys are folded, and the runtime's
//!   `other` overflow path becomes [`OVERFLOW_PATH`].
//! - **Fail soft on the request path.** Nothing here touches tenant traffic;
//!   failures only move counters.

use crate::token::{IntoTokenProvider, SharedTokenProvider};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use rusqlite::{params, OpenFlags};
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
    #[serde(default)]
    pub security_events: Vec<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub security_counts: Vec<serde_json::Value>,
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
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub security_events: Vec<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub security_counts: Vec<serde_json::Value>,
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
    /// True when SQLite holds exactly this in-memory row. Not persisted:
    /// a row loaded from SQLite is by definition current there.
    persisted: bool,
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
        self.persisted = false;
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

/// JSON payload stored inside the SQLite state row. Counts stay inside the
/// payload (rather than columns) so unsigned values never pass through
/// SQLite's signed integer conversion.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StoredBucket {
    version: u32,
    requests: u64,
    bytes_in: u64,
    bytes_out: u64,
    approximate: bool,
    status: BTreeMap<String, u64>,
    methods: BTreeMap<String, u64>,
    paths: BTreeMap<String, (u64, u64)>,
    countries: BTreeMap<String, u64>,
    visitors: BTreeSet<String>,
    dirty: bool,
}

impl StoredBucket {
    fn from_bucket(bucket: &Bucket) -> Self {
        Self {
            version: 1,
            requests: bucket.requests,
            bytes_in: bucket.bytes_in,
            bytes_out: bucket.bytes_out,
            approximate: bucket.approximate,
            status: bucket
                .status
                .iter()
                .map(|(key, value)| ((*key).to_string(), *value))
                .collect(),
            methods: bucket
                .methods
                .iter()
                .map(|(key, value)| ((*key).to_string(), *value))
                .collect(),
            paths: bucket.paths.clone(),
            countries: bucket.countries.clone(),
            visitors: bucket.visitors.clone(),
            dirty: bucket.dirty,
        }
    }

    fn into_bucket(self) -> Result<Bucket, String> {
        if self.version != 1 {
            return Err(format!(
                "unsupported traffic bucket version {}",
                self.version
            ));
        }
        let status_key = |key: &String| -> Option<&'static str> {
            STATUS_KEYS.iter().copied().find(|known| *known == key)
        };
        let method_key = |key: &String| -> Option<&'static str> {
            METHOD_KEYS.iter().copied().find(|known| *known == key)
        };
        let mut status = BTreeMap::new();
        for (key, value) in self.status {
            let Some(key) = status_key(&key) else {
                return Err("traffic bucket has an unknown status key".to_string());
            };
            status.insert(key, value);
        }
        let mut methods = BTreeMap::new();
        for (key, value) in self.methods {
            let Some(key) = method_key(&key) else {
                return Err("traffic bucket has an unknown method key".to_string());
            };
            methods.insert(key, value);
        }
        for path in self.paths.keys() {
            if path != OVERFLOW_PATH && !valid_path(path) {
                return Err("traffic bucket has an invalid path".to_string());
            }
        }
        for country in self.countries.keys() {
            if country != "unknown"
                && !(country.len() == 2 && country.bytes().all(|b| b.is_ascii_uppercase()))
            {
                return Err("traffic bucket has an invalid country".to_string());
            }
        }
        for visitor in &self.visitors {
            if !valid_visitor(visitor) {
                return Err("traffic bucket has an invalid visitor hash".to_string());
            }
        }
        Ok(Bucket {
            requests: self.requests,
            bytes_in: self.bytes_in,
            bytes_out: self.bytes_out,
            approximate: self.approximate,
            status,
            methods,
            paths: self.paths,
            countries: self.countries,
            visitors: self.visitors,
            dirty: self.dirty,
            persisted: true,
        })
    }
}

fn encode_bucket(bucket: &Bucket) -> Result<Vec<u8>, String> {
    serde_json::to_vec(&StoredBucket::from_bucket(bucket))
        .map_err(|e| format!("traffic bucket encode: {e}"))
}

fn decode_bucket(bytes: &[u8]) -> Result<Bucket, String> {
    serde_json::from_slice::<StoredBucket>(bytes)
        .map_err(|e| format!("traffic bucket decode: {e}"))?
        .into_bucket()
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

    fn rows_for_keys<'a>(&'a self, keys: &'a [BucketKey]) -> Vec<(u64, &'a str, &'a Bucket)> {
        keys.iter()
            .filter_map(|key| {
                self.buckets
                    .get(key)
                    .map(|bucket| (key.0, key.1.as_str(), bucket))
            })
            .collect()
    }

    fn restore_bucket(
        &mut self,
        minute_ms: u64,
        hostname: String,
        bucket: Bucket,
    ) -> Result<(), String> {
        if self.buckets.len() >= MAX_BUCKETS {
            return Err("traffic state exceeds the bucket cap".to_string());
        }
        if self.buckets.insert((minute_ms, hostname), bucket).is_some() {
            return Err("traffic state contains a duplicate bucket".to_string());
        }
        Ok(())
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
                if bucket.dirty {
                    bucket.dirty = false;
                    bucket.persisted = false;
                }
            }
        }
    }

    fn mark_persisted(&mut self, keys: &[BucketKey]) {
        for key in keys {
            if let Some(bucket) = self.buckets.get_mut(key) {
                bucket.persisted = true;
            }
        }
    }

    /// Drop clean buckets past the merge horizon and dirty buckets past the
    /// retry horizon, then enforce [`MAX_BUCKETS`] oldest first. Returns the
    /// number of dirty buckets dropped (data that never reached the plane).
    pub fn evict(&mut self, now_ms: u64) -> usize {
        self.evict_with_keys(now_ms).0
    }

    fn eviction_keys(&self, now_ms: u64) -> Vec<BucketKey> {
        let clean_horizon = now_ms.saturating_sub(RETAIN_MINUTES * 60_000);
        let dirty_horizon = now_ms.saturating_sub(MAX_DIRTY_MINUTES * 60_000);
        let mut expired = BTreeSet::new();
        for (key, bucket) in &self.buckets {
            let expired_key = if bucket.dirty {
                key.0 < dirty_horizon
            } else {
                key.0 < clean_horizon
            };
            if expired_key {
                expired.insert(key.clone());
            }
        }
        let mut removed: Vec<BucketKey> = expired.iter().cloned().collect();
        let over_cap = self
            .buckets
            .len()
            .saturating_sub(expired.len())
            .saturating_sub(MAX_BUCKETS);
        if over_cap > 0 {
            let mut extra = 0usize;
            for key in self.buckets.keys() {
                if extra >= over_cap {
                    break;
                }
                if !expired.contains(key) {
                    removed.push(key.clone());
                    extra += 1;
                }
            }
        }
        removed
    }

    fn remove_evicted(&mut self, keys: &[BucketKey]) -> usize {
        let mut lost = 0usize;
        for key in keys {
            if let Some(bucket) = self.buckets.remove(key) {
                if bucket.dirty {
                    lost += 1;
                }
            }
        }
        lost
    }

    fn evict_with_keys(&mut self, now_ms: u64) -> (usize, Vec<BucketKey>) {
        let keys = self.eviction_keys(now_ms);
        let lost = self.remove_evicted(&keys);
        (lost, keys)
    }
}

// ---- restart-safe accumulator state ----

/// SQLite-backed durable copy of the merge accumulator. The in-memory
/// accumulator remains the merge authority; this store is written before a
/// dirty snapshot may be pushed, so the control plane can never be ahead of
/// the state a restarted controller would need to keep that snapshot
/// monotonic. One collector task owns the connection.
pub struct TrafficStateStore {
    conn: rusqlite::Connection,
}

impl TrafficStateStore {
    /// Open `<dir>/traffic-buckets.sqlite3` and load every retained bucket.
    /// The directory is private (0700): visitor hashes are pseudonymous, but
    /// they are still tenant traffic data. Corrupt or unknown-shape state
    /// fails closed because silently dropping it can recreate the partial
    /// overwrite this store exists to prevent.
    pub fn open(dir: &Path) -> Result<(Self, TrafficAccumulator), String> {
        of_securefs::ensure_secure_dir(dir).map_err(|e| format!("traffic state dir: {e}"))?;
        let path = dir.join("traffic-buckets.sqlite3");
        ensure_traffic_db_file(&path)?;
        let mut conn =
            rusqlite::Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_WRITE)
                .map_err(|e| format!("traffic state open: {e}"))?;
        conn.busy_timeout(Duration::from_secs(5))
            .map_err(|e| format!("traffic state busy timeout: {e}"))?;
        conn.pragma_update(None, "synchronous", "FULL")
            .map_err(|e| format!("traffic state synchronous pragma: {e}"))?;
        let tables: BTreeSet<String> = conn
            .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
            .map_err(|e| format!("traffic state schema read: {e}"))?
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|e| format!("traffic state schema read: {e}"))?
            .collect::<rusqlite::Result<BTreeSet<_>>>()
            .map_err(|e| format!("traffic state schema read: {e}"))?;
        if tables.is_empty() {
            // SQLite DDL is transactional too: a crash here cannot leave a
            // half-initialized database that every later start rejects.
            let tx = conn
                .transaction()
                .map_err(|e| format!("traffic state schema transaction: {e}"))?;
            tx.execute_batch(
                "CREATE TABLE meta (
                   key TEXT PRIMARY KEY,
                   value TEXT NOT NULL
                 );
                 CREATE TABLE buckets (
                   minute_ms INTEGER NOT NULL,
                   hostname TEXT NOT NULL,
                   payload BLOB NOT NULL,
                   PRIMARY KEY (minute_ms, hostname)
                 );
                 INSERT INTO meta (key, value) VALUES ('schema_version', '1')",
            )
            .map_err(|e| format!("traffic state schema create: {e}"))?;
            tx.commit()
                .map_err(|e| format!("traffic state schema commit: {e}"))?;
        } else {
            let expected = BTreeSet::from(["buckets".to_string(), "meta".to_string()]);
            if tables != expected {
                return Err("traffic state schema has unknown or missing tables".to_string());
            }
            let version: String = conn
                .query_row(
                    "SELECT value FROM meta WHERE key = 'schema_version'",
                    [],
                    |row| row.get(0),
                )
                .map_err(|e| format!("traffic state version read: {e}"))?;
            if version != "1" {
                return Err(format!(
                    "traffic state schema version {version} unsupported"
                ));
            }
        }
        conn.pragma_update(None, "secure_delete", "ON")
            .map_err(|e| format!("traffic state secure-delete pragma: {e}"))?;

        let mut stmt = conn
            .prepare(
                "SELECT minute_ms, hostname, payload FROM buckets ORDER BY minute_ms, hostname",
            )
            .map_err(|e| format!("traffic state load prepare: {e}"))?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                ))
            })
            .map_err(|e| format!("traffic state load: {e}"))?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|e| format!("traffic state load: {e}"))?;
        drop(stmt);

        let mut acc = TrafficAccumulator::new();
        for (minute_i64, hostname, payload) in rows {
            let minute_ms = u64::try_from(minute_i64)
                .map_err(|_| "traffic state has a negative minute".to_string())?;
            if minute_ms % 60_000 != 0 || !valid_hostname(&hostname) {
                return Err("traffic state has an invalid bucket key".to_string());
            }
            let bucket = decode_bucket(&payload)?;
            acc.restore_bucket(minute_ms, hostname, bucket)?;
        }
        Ok((Self { conn }, acc))
    }

    /// Replace the durable rows for `rows` in one transaction. Encoding is
    /// completed before the transaction starts; SQLite then makes the batch
    /// all-or-nothing even across a process crash.
    #[cfg(test)]
    fn upsert_rows(&mut self, rows: &[(u64, &str, &Bucket)]) -> Result<(), String> {
        let encoded = encode_rows(rows)?;
        self.upsert_encoded(&encoded)
    }

    fn upsert_encoded(&mut self, encoded: &[EncodedBucketRow]) -> Result<(), String> {
        if encoded.is_empty() {
            return Ok(());
        }
        let tx = self
            .conn
            .transaction()
            .map_err(|e| format!("traffic state write transaction: {e}"))?;
        {
            let mut stmt = tx
                .prepare(
                    "INSERT OR REPLACE INTO buckets (minute_ms, hostname, payload)
                     VALUES (?, ?, ?)",
                )
                .map_err(|e| format!("traffic state write prepare: {e}"))?;
            for (minute, hostname, payload) in encoded {
                stmt.execute(params![minute, hostname.as_str(), payload.as_slice()])
                    .map_err(|e| format!("traffic state write: {e}"))?;
            }
        }
        tx.commit()
            .map_err(|e| format!("traffic state write commit: {e}"))
    }

    fn remove_keys(&mut self, keys: &[BucketKey]) -> Result<(), String> {
        if keys.is_empty() {
            return Ok(());
        }
        let tx = self
            .conn
            .transaction()
            .map_err(|e| format!("traffic state delete transaction: {e}"))?;
        {
            let mut stmt = tx
                .prepare("DELETE FROM buckets WHERE minute_ms = ? AND hostname = ?")
                .map_err(|e| format!("traffic state delete prepare: {e}"))?;
            for (minute_ms, hostname) in keys {
                let minute = i64::try_from(*minute_ms)
                    .map_err(|_| "traffic bucket minute does not fit SQLite INTEGER".to_string())?;
                stmt.execute(params![minute, hostname])
                    .map_err(|e| format!("traffic state delete: {e}"))?;
            }
        }
        tx.commit()
            .map_err(|e| format!("traffic state delete commit: {e}"))
    }
}

type EncodedBucketRow = (i64, String, Vec<u8>);

fn encode_rows(rows: &[(u64, &str, &Bucket)]) -> Result<Vec<EncodedBucketRow>, String> {
    let mut encoded = Vec::with_capacity(rows.len());
    for (minute_ms, hostname, bucket) in rows {
        let minute = i64::try_from(*minute_ms)
            .map_err(|_| "traffic bucket minute does not fit SQLite INTEGER".to_string())?;
        encoded.push((minute, (*hostname).to_string(), encode_bucket(bucket)?));
    }
    Ok(encoded)
}

fn ensure_traffic_db_file(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_file() {
                return Err("traffic state path is not a regular file".to_string());
            }
            if meta.permissions().mode() & 0o7777 != 0o600 || meta.nlink() != 1 {
                return Err("traffic state file has unsafe permissions or links".to_string());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .map_err(|e| format!("traffic state create: {e}"))?;
        }
        Err(e) => return Err(format!("traffic state metadata: {e}")),
    }
    Ok(())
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
    if resp.content_length().is_some_and(|l| l > cap as u64) {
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
    token: SharedTokenProvider,
}

impl HttpTrafficSink {
    pub fn new(
        base_url: &str,
        cell_id: &str,
        token: impl IntoTokenProvider,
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
            token: token.into_token_provider(),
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
            .bearer_auth(self.token.token())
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
    /// Chunks or delete batches whose durable merge-state update failed.
    pub persist_failed: usize,
    pub dropped: usize,
}

/// Drains every pod, merges, pushes dirty snapshots.
pub struct TrafficShipper<S: TrafficSource, K: TrafficSink> {
    source: S,
    sink: K,
    pods: Vec<String>,
    cell_id: String,
    acc: TrafficAccumulator,
    state: Option<Arc<Mutex<TrafficStateStore>>>,
}

impl<S: TrafficSource, K: TrafficSink> TrafficShipper<S, K> {
    /// In-memory constructor used by legacy accumulator tests. Production
    /// wiring must use [`Self::new_with_state`].
    #[cfg(test)]
    pub fn new(source: S, sink: K, pods: Vec<String>, cell_id: String) -> Self {
        Self {
            source,
            sink,
            pods,
            cell_id,
            acc: TrafficAccumulator::new(),
            state: None,
        }
    }

    /// Construct a shipper whose accumulator survives process restarts.
    /// Opening or loading the state must succeed: running without it would
    /// silently reintroduce the partial-overwrite failure.
    pub fn new_with_state(
        source: S,
        sink: K,
        pods: Vec<String>,
        cell_id: String,
        state_dir: &Path,
    ) -> Result<Self, String> {
        let (state, acc) = TrafficStateStore::open(state_dir)?;
        Ok(Self {
            source,
            sink,
            pods,
            cell_id,
            acc,
            state: Some(Arc::new(Mutex::new(state))),
        })
    }

    pub fn pending(&self) -> usize {
        self.acc.dirty()
    }

    async fn persist_keys(&mut self, keys: &[BucketKey]) -> Result<(), String> {
        let missing = keys.iter().any(|key| !self.acc.buckets.contains_key(key));
        if missing {
            return Err("traffic merge state is missing a dirty bucket".to_string());
        }
        let rows = self.acc.rows_for_keys(keys);
        let stale: Vec<_> = rows
            .into_iter()
            .filter(|(_, _, bucket)| !bucket.persisted)
            .collect();
        if stale.is_empty() {
            return Ok(());
        }
        let written: Vec<BucketKey> = stale
            .iter()
            .map(|(minute_ms, hostname, _)| (*minute_ms, (*hostname).to_string()))
            .collect();
        let encoded = encode_rows(&stale)?;
        if let Some(state) = self.state.as_ref() {
            // synchronous=FULL means every commit fsyncs. Keep that blocking
            // work off the tokio worker, as with the other cell state files.
            let state = Arc::clone(state);
            tokio::task::spawn_blocking(move || {
                let mut store = state
                    .lock()
                    .map_err(|_| "traffic state lock poisoned".to_string())?;
                store.upsert_encoded(&encoded)
            })
            .await
            .map_err(|e| format!("traffic state write task: {e}"))??;
        }
        self.acc.mark_persisted(&written);
        Ok(())
    }

    fn note_persist_failure(&self, error: &str) {
        tracing::warn!(error = %error, "traffic merge-state persistence failed");
        crate::metrics::traffic_event("persist_failed", 0);
    }

    /// Evict expired rows. Memory is always evicted so a disk failure cannot
    /// defeat [`MAX_BUCKETS`]; the durable delete is attempted first in the
    /// normal path. If that delete fails, the stale rows are reported loudly
    /// and are rejected by the retention pass again if a restart reloads them.
    /// Returns `(dirty rows dropped, persistence failure)`.
    async fn evict_expired(&mut self, now_ms: u64) -> (usize, bool) {
        let keys = self.acc.eviction_keys(now_ms);
        if keys.is_empty() {
            return (0, false);
        }
        let mut persist_failed = false;
        if let Some(state) = self.state.as_ref() {
            let state = Arc::clone(state);
            let delete_keys = keys.clone();
            let delete = tokio::task::spawn_blocking(move || {
                let mut store = state
                    .lock()
                    .map_err(|_| "traffic state lock poisoned".to_string())?;
                store.remove_keys(&delete_keys)
            })
            .await
            .map_err(|e| format!("traffic state delete task: {e}"))
            .and_then(|result| result);
            if let Err(e) = delete {
                persist_failed = true;
                self.note_persist_failure(&e);
            }
        }
        (self.acc.remove_evicted(&keys), persist_failed)
    }

    pub async fn tick(&mut self, now_ms: u64) -> TickResult {
        let mut result = TickResult::default();
        let (dropped, persist_failed) = self.evict_expired(now_ms).await;
        result.dropped += dropped;
        result.persist_failed += usize::from(persist_failed);
        for pod in self.pods.clone() {
            match self.source.collect(&pod).await {
                Ok(mut collection) => {
                    result.collected += 1;
                    // Samples never participate in the retryable minute counters.
                    if !collection.security_events.is_empty()
                        || !collection.security_counts.is_empty()
                    {
                        let report = TrafficReport {
                            schema_version: 1,
                            cell_id: self.cell_id.clone(),
                            generated_at_ms: now_ms,
                            windows: vec![],
                            security_events: std::mem::take(&mut collection.security_events),
                            security_counts: std::mem::take(&mut collection.security_counts),
                        };
                        if let Err(error) = self.sink.push(&report).await {
                            tracing::warn!(%error,"security samples dropped");
                        }
                    }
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
            // Persist the merged rows before exposing them to the plane. If
            // the push outcome is ambiguous (or the process dies right after
            // the plane accepts), a restart still has every contribution the
            // plane may have stored and re-pushes a snapshot that cannot go
            // backwards.
            if let Err(e) = self.persist_keys(&keys).await {
                result.persist_failed += 1;
                self.note_persist_failure(&e);
                break;
            }
            let report = TrafficReport {
                security_events: vec![],
                security_counts: vec![],
                schema_version: 1,
                cell_id: self.cell_id.clone(),
                generated_at_ms: now_ms,
                windows,
            };
            match self.sink.push(&report).await {
                Ok(()) => {
                    self.acc.mark_clean(&keys);
                    // Keep the clean row for the merge horizon: late pod data
                    // must be added to this same total after a restart. If
                    // this write fails the older dirty row remains instead,
                    // which only causes an idempotent re-push after restart.
                    if let Err(e) = self.persist_keys(&keys).await {
                        result.persist_failed += 1;
                        self.note_persist_failure(&e);
                    }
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
        let (dropped, persist_failed) = self.evict_expired(now_ms).await;
        result.dropped += dropped;
        result.persist_failed += usize::from(persist_failed);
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
            security_events: vec![],
            security_counts: vec![],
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
                    security_events: vec![],
                    security_counts: vec![],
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
    async fn edge_security_samples_ship_without_completed_windows() {
        let source=FakeSource {data:Mutex::new(BTreeMap::from([("pod".into(),vec![
            serde_json::from_value(serde_json::json!({"version":1,"securityCounts":[{"count":600}],"securityEvents":[{"rule":"test"}],"windows":[]})).unwrap()
        ])]))};
        let sink = Arc::new(FakeSink {
            fail: Mutex::new(false),
            reports: Mutex::new(vec![]),
        });
        let mut shipper =
            TrafficShipper::new(source, sink.clone(), vec!["pod".into()], "cell".into());
        shipper.tick(NOW).await;
        shipper.tick(NOW).await;
        let reports = sink.reports.lock().unwrap();
        assert_eq!(reports.len(), 1);
        assert_eq!(
            serde_json::to_value(&reports[0]).unwrap()["securityCounts"][0]["count"],
            600
        );
        assert_eq!(
            serde_json::to_value(&reports[0]).unwrap()["securityEvents"][0]["rule"],
            "test"
        );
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
                    security_events: vec![],
                    security_counts: vec![],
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
    fn sqlite_state_roundtrips_a_merged_bucket() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join("state");
        let minute = NOW - 2 * MINUTE;
        let mut acc = TrafficAccumulator::new();
        acc.merge(&collection(minute, vec![host("app.example.com", 2)]), NOW);
        acc.merge(&collection(minute, vec![host("app.example.com", 3)]), NOW);
        let keys: Vec<BucketKey> = acc.buckets.keys().cloned().collect();
        let rows = acc.rows_for_keys(&keys);
        {
            let (mut store, empty) = TrafficStateStore::open(&state_dir).expect("open state");
            assert!(empty.is_empty());
            store.upsert_rows(&rows).expect("write state");
        }

        let (_store, restored) = TrafficStateStore::open(&state_dir).expect("reload state");
        assert_eq!(restored.len(), 1);
        assert_eq!(restored.dirty(), 1);
        let (_, windows) = restored.dirty_chunks().remove(0);
        let w = &windows[0];
        assert_eq!(w.requests, 5);
        assert_eq!(w.bytes_in, 5);
        assert_eq!(w.bytes_out, 50);
        assert_eq!(w.status["2xx"], 5);
        assert_eq!(w.methods["GET"], 5);
        assert_eq!(w.paths[0].requests, 5);
        assert_eq!(w.countries[0].requests, 5);
        assert_eq!(w.visitors.len(), 2);
    }

    #[test]
    fn corrupt_state_payload_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join("state");
        let minute = NOW - 2 * MINUTE;
        let mut acc = TrafficAccumulator::new();
        acc.merge(&collection(minute, vec![host("app.example.com", 2)]), NOW);
        let keys: Vec<BucketKey> = acc.buckets.keys().cloned().collect();
        let rows = acc.rows_for_keys(&keys);
        {
            let (mut store, _) = TrafficStateStore::open(&state_dir).expect("open state");
            store.upsert_rows(&rows).expect("write state");
        }
        let conn = rusqlite::Connection::open(state_dir.join("traffic-buckets.sqlite3"))
            .expect("open corruption connection");
        conn.execute(
            "UPDATE buckets SET payload = ?",
            params![b"not-json".as_slice()],
        )
        .expect("corrupt payload");
        drop(conn);

        assert!(
            TrafficStateStore::open(&state_dir).is_err(),
            "corrupt state must not be silently discarded"
        );
    }

    #[tokio::test]
    async fn restart_merges_late_pod_data_into_the_reloaded_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join("state");
        let minute = NOW - 2 * MINUTE;
        let sink = Arc::new(FakeSink {
            fail: Mutex::new(false),
            reports: Mutex::new(vec![]),
        });
        let mut first_data = BTreeMap::new();
        first_data.insert(
            "pod-a".to_string(),
            vec![collection(minute, vec![host("app.example.com", 2)])],
        );
        let mut first = TrafficShipper::new_with_state(
            FakeSource {
                data: Mutex::new(first_data),
            },
            sink.clone(),
            vec!["pod-a".to_string(), "pod-b".to_string()],
            "cell-1".to_string(),
            &state_dir,
        )
        .expect("first shipper");
        let r = first.tick(NOW).await;
        assert_eq!(r.windows_pushed, 1);
        assert_eq!(r.persist_failed, 0);
        drop(first);

        // A new controller process starts empty in memory but reopens the
        // same cell state dir. Only pod-b has new data for the same minute.
        let mut second_data = BTreeMap::new();
        second_data.insert(
            "pod-b".to_string(),
            vec![collection(minute, vec![host("app.example.com", 3)])],
        );
        let mut second = TrafficShipper::new_with_state(
            FakeSource {
                data: Mutex::new(second_data),
            },
            sink.clone(),
            vec!["pod-a".to_string(), "pod-b".to_string()],
            "cell-1".to_string(),
            &state_dir,
        )
        .expect("second shipper");
        let r = second.tick(NOW + 30_000).await;
        assert_eq!(r.windows_pushed, 1);
        assert_eq!(r.persist_failed, 0);

        let reports = sink.reports.lock().unwrap();
        let pushed: Vec<u64> = reports.iter().map(|r| r.windows[0].requests).collect();
        assert_eq!(
            pushed,
            vec![2, 5],
            "the post-restart snapshot must add pod-b to the stored total, not replace it"
        );
    }

    #[tokio::test]
    async fn expired_state_rows_are_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join("state");
        let minute = NOW - 2 * MINUTE;
        let sink = Arc::new(FakeSink {
            fail: Mutex::new(false),
            reports: Mutex::new(vec![]),
        });
        let mut data = BTreeMap::new();
        data.insert(
            "pod-a".to_string(),
            vec![collection(minute, vec![host("app.example.com", 2)])],
        );
        let mut shipper = TrafficShipper::new_with_state(
            FakeSource {
                data: Mutex::new(data),
            },
            sink,
            vec!["pod-a".to_string()],
            "cell-1".to_string(),
            &state_dir,
        )
        .expect("shipper");
        let r = shipper.tick(NOW).await;
        assert_eq!(r.windows_pushed, 1);
        let r = shipper.tick(NOW + (RETAIN_MINUTES + 3) * MINUTE).await;
        assert_eq!(r.persist_failed, 0);
        drop(shipper);

        let (_store, restored) = TrafficStateStore::open(&state_dir).expect("reload state");
        assert!(restored.is_empty());
    }

    #[tokio::test]
    async fn unpushed_dirty_snapshot_survives_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join("state");
        let minute = NOW - 2 * MINUTE;
        let sink = Arc::new(FakeSink {
            fail: Mutex::new(true),
            reports: Mutex::new(vec![]),
        });
        let mut first_data = BTreeMap::new();
        first_data.insert(
            "pod-a".to_string(),
            vec![collection(minute, vec![host("app.example.com", 2)])],
        );
        let mut first = TrafficShipper::new_with_state(
            FakeSource {
                data: Mutex::new(first_data),
            },
            sink.clone(),
            vec!["pod-a".to_string()],
            "cell-1".to_string(),
            &state_dir,
        )
        .expect("first shipper");
        let r = first.tick(NOW).await;
        assert_eq!(r.push_failed, 1);
        drop(first);

        let mut second = TrafficShipper::new_with_state(
            FakeSource {
                data: Mutex::new(BTreeMap::new()),
            },
            sink.clone(),
            vec!["pod-a".to_string()],
            "cell-1".to_string(),
            &state_dir,
        )
        .expect("second shipper");
        assert_eq!(second.pending(), 1);
        *sink.fail.lock().unwrap() = false;
        let r = second.tick(NOW + 30_000).await;
        assert_eq!(r.windows_pushed, 1);
        let reports = sink.reports.lock().unwrap();
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].windows[0].requests, 2);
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
