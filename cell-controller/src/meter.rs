//! Worker usage meter: scrapes each of-host pod's Prometheus text
//! (`GET {base}/metrics`), computes per-scrape deltas, and pushes a bounded
//! batch to the control plane
//! (`POST /api/internal/clusters/{cell}/of/meter/batch`) over the same scoped
//! cell token as every other cell->control-plane channel.
//!
//! See `doc/platform/workers-runtime-metering.md`.
//!
//! Delivery contract:
//! - **Delta, not cumulative**: counters are process-local and reset on
//!   of-host restart. A sample lower than the previous one is treated as a
//!   reset and its full value becomes the delta; otherwise `new - old`.
//! - **First scrape is baseline-only** (issue #958): a fresh shipper has no
//!   previous sample for a pod, so the first scrape only establishes the
//!   baseline and emits nothing — the pod's lifetime counters must never
//!   be re-billed as one giant window after a controller restart.
//! - **Commit-on-push**: the previous sample is only advanced after the
//!   control plane accepts the batch. A failed push keeps the whole
//!   pending batch per pod and replays it byte-identical (same entries,
//!   same `(bootId, seq)`) on the next tick; the control plane dedupes
//!   by that key, so a partially-delivered tick can never double count.
//! - **Unique boot id per process start**: the control plane dedupes on
//!   `(cellId, podId, bootId, seq)` and `seq` restarts at 1 with every
//!   process, so `bootId` must never repeat across restarts. It comes from
//!   [`new_boot_id`] (wall clock + per-process OS randomness), never from
//!   the PID alone: in a container the PID is 1 on every start, which made
//!   every post-restart batch collide with an old one and get dropped as a
//!   "duplicate". A fresh batch the control plane reports as a duplicate is
//!   counted (`outcome="duplicate"`) and logged, never silently accepted.
//! - **Unique seq allocation** (issue #959): `seq` is drawn from one
//!   monotonic allocator at batch-build time and never reused for
//!   different data — a failed push for pod A can therefore never
//!   squat on the `(bootId, seq)` key pod B's batch needs. Reuse
//!   happens only for the identical pending batch being retried.
//! - **Bounded**: one scrape + one push per pod per tick, body capped, no
//!   unbounded retry queue. Scrape/push failures only move counters.
//! - **Fail soft**: nothing here touches the tenant request path.
//!
//! Trust boundary: the counters are incremented on the platform-trusted path
//! (of-host ingress proxy + provider dispatch), never by worker code. Only
//! `worker_id`/binding labels are read; tenant/version attribution is done by
//! the control plane.

use crate::token::{IntoTokenProvider, SharedTokenProvider};
use async_trait::async_trait;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

/// Hard cap on a scraped metrics body.
pub const MAX_SCRAPE_BYTES: usize = 8 * 1024 * 1024;
/// Hard cap on a push body.
pub const MAX_PUSH_BYTES: usize = 4 * 1024 * 1024;
/// Entries per batch (one per worker).
pub const MAX_ENTRIES: usize = 5_000;
/// Binding types tracked per worker (defensive; the control plane caps too).
pub const MAX_BINDINGS: usize = 32;

const M_REQUESTS: &str = "of_worker_requests_total";
const M_REQ_BYTES: &str = "of_worker_request_bytes_total";
const M_RESP_BYTES: &str = "of_worker_response_bytes_total";
const M_SUBREQ: &str = "of_worker_subrequests_total";
const M_CRON: &str = "of_worker_cron_invocations_total";
const M_ERRORS: &str = "of_worker_exceptions_total";
// The pinned runtime does not emit per-worker CPU yet; supporting the
// family here lets that export roll out without another controller change.
const M_CPU_MS: &str = "of_worker_cpu_ms_total";
const M_COLD_STARTS: &str = "of_worker_cold_starts_total";

/// One parsed Prometheus text sample.
#[derive(Clone, Debug, PartialEq)]
pub struct Sample {
    pub name: String,
    pub labels: BTreeMap<String, String>,
    pub value: f64,
}

/// Parse the subset of Prometheus text we need. Unknown families are dropped
/// later; `#` comments, blank lines and non-finite values are skipped.
pub fn parse_metrics(text: &str) -> Vec<Sample> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((head, value_str)) = split_value(line) else {
            continue;
        };
        let Ok(value) = value_str.parse::<f64>() else {
            continue;
        };
        if !value.is_finite() {
            continue;
        }
        let Some((name, labels)) = split_name_labels(head) else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        out.push(Sample {
            name: name.to_string(),
            labels,
            value,
        });
    }
    out
}

/// Split `metric<labels> value` at the last whitespace before the value.
fn split_value(line: &str) -> Option<(&str, &str)> {
    // Values never contain spaces; skip a trailing timestamp if present.
    let mut parts = line.rsplitn(3, ' ');
    let value = parts.next()?;
    let head = parts.next()?;
    // If head still looks like a number it was a timestamp: drop it and retry.
    if head.parse::<f64>().is_ok() {
        let head = parts.next()?;
        return Some((head, value));
    }
    Some((head, value))
}

/// Split `name{k="v",...}` into the metric name and decoded labels.
fn split_name_labels(head: &str) -> Option<(&str, BTreeMap<String, String>)> {
    match head.find('{') {
        None => Some((head, BTreeMap::new())),
        Some(open) => {
            if !head.ends_with('}') {
                return None;
            }
            let name = &head[..open];
            let inner = &head[open + 1..head.len() - 1];
            let mut labels = BTreeMap::new();
            for pair in split_labels(inner) {
                let eq = pair.find('=')?;
                let key = pair[..eq].trim();
                let raw = pair[eq + 1..].trim();
                let value = raw
                    .strip_prefix('"')
                    .and_then(|v| v.strip_suffix('"'))
                    .unwrap_or(raw);
                if key.is_empty() {
                    return None;
                }
                labels.insert(key.to_string(), unescape_label(value));
            }
            Some((name, labels))
        }
    }
}

/// Split a label list on commas that are not inside quoted values.
fn split_labels(inner: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    for (i, ch) in inner.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => {
                out.push(inner[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    if start < inner.len() {
        out.push(inner[start..].trim());
    }
    out.into_iter().filter(|s| !s.is_empty()).collect()
}

fn unescape_label(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('\\') => out.push('\\'),
            Some('"') => out.push('"'),
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

fn sample_key(sample: &Sample) -> String {
    let mut key = sample.name.clone();
    for (k, v) in &sample.labels {
        key.push('\u{1f}');
        key.push_str(k);
        key.push('=');
        key.push_str(v);
    }
    key
}

/// Per-worker accumulator built from one tick's deltas.
#[derive(Default, Clone, Debug)]
pub struct WorkerUsage {
    pub requests: u64,
    pub request_bytes: u64,
    pub response_bytes: u64,
    pub subrequests: BTreeMap<String, u64>,
    pub cron_invocations: u64,
    pub errors: u64,
    pub cpu_ms: u64,
    pub cold_starts: u64,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MeterEntry {
    pub worker_id: String,
    pub requests: u64,
    pub request_bytes: u64,
    pub response_bytes: u64,
    pub subrequests: BTreeMap<String, u64>,
    pub cron_invocations: u64,
    pub errors: u64,
    /// CPU milliseconds in this window. `None` means the runtime did not
    /// measure per-worker CPU for this worker; it is never a zero fill.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_ms: Option<u64>,
    /// Cold starts in this window, with the same unmeasured-is-absent
    /// contract as `cpu_ms`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cold_starts: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MeterBatch {
    pub schema_version: u32,
    pub pod_id: String,
    pub boot_id: String,
    pub seq: u64,
    pub window_start: String,
    pub window_end: String,
    pub entries: Vec<MeterEntry>,
}

#[async_trait]
pub trait MeterSource: Send + Sync {
    /// Scrape one pod's Prometheus text.
    async fn scrape(&self, pod: &str) -> Result<Vec<Sample>, String>;
}

/// What the control plane said about an accepted batch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PushAck {
    /// The `(podId, bootId, seq)` key was already stored, so this body was
    /// not written. Expected for a retry of an ambiguous attempt; for a
    /// freshly built batch it means the key collided with different data.
    pub duplicate: bool,
}

#[async_trait]
pub trait MeterSink: Send + Sync {
    async fn push(&self, batch: &MeterBatch) -> Result<PushAck, String>;
}

/// A boot id that is unique to this process start. The meter `seq` restarts
/// at 1 with every process, so the boot id is what keeps
/// `(podId, bootId, seq)` from repeating across restarts. The PID is not
/// enough: in a container it is the same (usually 1) on every start.
pub fn new_boot_id(cell: &str) -> String {
    use std::hash::{BuildHasher, Hasher};
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    // `RandomState` keys come from OS randomness once per process and are
    // bumped on every `new()`, so two starts in the same nanosecond (or two
    // calls in one process) still differ.
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u128(nanos);
    h.write_u32(std::process::id());
    format!("{cell}-{nanos:x}-{:016x}", h.finish())
}

/// Additional trusted counters; these endpoints are never host routing targets.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeterSourceConfig {
    pub id: String,
    pub base: String,
}

/// Loopback-only HTTP source over `[[pods]]` bases, mirroring the log source.
pub struct HttpMeterSource {
    pods: BTreeMap<String, String>,
    http: reqwest::Client,
}

impl HttpMeterSource {
    pub fn for_cell(
        pods: &[crate::file_channel::FilePodSpec],
        extra: &[MeterSourceConfig],
        timeout: Duration,
    ) -> Result<Self, String> {
        let mut sources: Vec<(String, String)> = pods
            .iter()
            .map(|p| (p.id.clone(), p.readyz.clone()))
            .collect();
        sources.extend(extra.iter().map(|s| (s.id.clone(), s.base.clone())));
        Self::new(&sources, timeout)
    }
    pub fn new(pods: &[(String, String)], timeout: Duration) -> Result<Self, String> {
        let mut map = BTreeMap::new();
        let mut bases = std::collections::BTreeSet::new();
        for (id, base) in pods {
            if id.is_empty() || map.contains_key(id) {
                return Err(format!("duplicate or empty meter source id: {id}"));
            }
            let url = reqwest::Url::parse(base).map_err(|e| format!("pod {id} base: {e}"))?;
            if url.scheme() != "http" {
                return Err(format!("pod {id} base must be http"));
            }
            let host = url
                .host_str()
                .ok_or_else(|| format!("pod {id} base: no host"))?;
            let loopback = host == "localhost"
                || host
                    .parse::<std::net::IpAddr>()
                    .map(|ip| ip.is_loopback())
                    .unwrap_or(false);
            if !loopback {
                return Err(format!("pod {id} base {host} is not loopback"));
            }
            if url.username() != ""
                || url.password().is_some()
                || url.query().is_some()
                || url.fragment().is_some()
                || url.path() != "/"
            {
                return Err(format!(
                    "meter source {id} must be an origin without credentials"
                ));
            }
            let normalized = url.to_string().trim_end_matches('/').to_string();
            if !bases.insert(normalized.clone()) {
                return Err(format!("duplicate meter source base: {normalized}"));
            }
            map.insert(id.clone(), normalized);
        }
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .connect_timeout(timeout.min(Duration::from_secs(2)))
            .build()
            .map_err(|e| format!("meter http client: {e}"))?;
        Ok(Self { pods: map, http })
    }

    pub fn pod_ids(&self) -> Vec<String> {
        self.pods.keys().cloned().collect()
    }
}

#[async_trait]
impl MeterSource for HttpMeterSource {
    async fn scrape(&self, pod: &str) -> Result<Vec<Sample>, String> {
        let base = self.pods.get(pod).ok_or("unknown pod")?;
        let resp = self
            .http
            .get(format!("{base}/metrics"))
            .send()
            .await
            .map_err(|e| format!("metrics scrape: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("metrics scrape status {}", resp.status()));
        }
        if resp
            .content_length()
            .map(|l| l as usize > MAX_SCRAPE_BYTES)
            .unwrap_or(false)
        {
            return Err("metrics body too large".into());
        }
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| format!("metrics body: {e}"))?;
        if bytes.len() > MAX_SCRAPE_BYTES {
            return Err("metrics body too large".into());
        }
        let text = std::str::from_utf8(&bytes).map_err(|_| "metrics not utf8".to_string())?;
        Ok(parse_metrics(text))
    }
}

/// Control-plane push.
pub struct HttpMeterSink {
    http: reqwest::Client,
    url: String,
    token: SharedTokenProvider,
}

impl HttpMeterSink {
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
            .map_err(|e| format!("meter push http: {e}"))?;
        Ok(Self {
            http,
            url: format!(
                "{}/api/internal/clusters/{}/of/meter/batch",
                base_url.trim_end_matches('/'),
                cell_id
            ),
            token: token.into_token_provider(),
        })
    }
}

#[async_trait]
impl MeterSink for HttpMeterSink {
    async fn push(&self, batch: &MeterBatch) -> Result<PushAck, String> {
        let body = serde_json::to_vec(batch).map_err(|e| format!("meter encode: {e}"))?;
        if body.len() > MAX_PUSH_BYTES {
            return Err("meter push body too large".into());
        }
        let resp = self
            .http
            .post(&self.url)
            .bearer_auth(self.token.token())
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .map_err(|e| format!("meter push: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("meter push status {}", resp.status()));
        }
        // `{"data":{"duplicate":true,...}}`; an unreadable body is still an
        // accepted push (2xx), just without the duplicate signal.
        let duplicate = resp
            .json::<serde_json::Value>()
            .await
            .ok()
            .and_then(|v| v.pointer("/data/duplicate").and_then(|d| d.as_bool()))
            .unwrap_or(false);
        Ok(PushAck { duplicate })
    }
}

/// Fold a tick's per-sample deltas into per-worker usage.
pub fn accumulate(out: &mut BTreeMap<String, WorkerUsage>, sample: &Sample, delta: f64) {
    let Some(worker) = sample.labels.get("worker_id") else {
        return;
    };
    // of-metrics folds cardinality overflow into the literal `_overflow`
    // worker id; it is not a real worker, so it must never reach the control
    // plane as a usage entry.
    if worker.is_empty() || worker == "_overflow" || !delta.is_finite() || delta <= 0.0 {
        return;
    }
    if out.len() >= MAX_ENTRIES && !out.contains_key(worker) {
        return;
    }
    let d = delta.round() as u64;
    if d == 0 {
        return;
    }
    let acc = out.entry(worker.clone()).or_default();
    match sample.name.as_str() {
        M_REQUESTS => acc.requests += d,
        M_REQ_BYTES => acc.request_bytes += d,
        M_RESP_BYTES => acc.response_bytes += d,
        M_CRON => acc.cron_invocations += d,
        M_ERRORS => acc.errors += d,
        M_CPU_MS => acc.cpu_ms += d,
        M_COLD_STARTS => acc.cold_starts += d,
        M_SUBREQ => {
            let binding = sample
                .labels
                .get("binding_type")
                .filter(|b| !b.is_empty())
                .cloned()
                .unwrap_or_else(|| "unknown".to_string());
            if acc.subrequests.len() < MAX_BINDINGS || acc.subrequests.contains_key(&binding) {
                *acc.subrequests.entry(binding).or_default() += d;
            }
        }
        _ => {}
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TickResult {
    pub entries: usize,
    pub scraped: usize,
    pub scrape_failed: usize,
    pub pushed: bool,
    /// Fresh batches the control plane reported as already stored.
    pub duplicates: usize,
}

/// A built batch whose push has not been accepted yet (issue #959).
/// Retried byte-identical — same entries, same `(bootId, seq)` — so
/// the control-plane dedupe key still matches the original attempt;
/// `current` is the scrape snapshot the batch's deltas were computed
/// against and becomes the baseline only when the retry lands.
#[derive(Clone)]
struct PendingBatch {
    batch: MeterBatch,
    current: BTreeMap<String, f64>,
}

/// Per-pod delta shipper with commit-on-push semantics.
pub struct MeterShipper<S: MeterSource, K: MeterSink> {
    source: S,
    sink: K,
    pods: Vec<String>,
    prev: BTreeMap<String, BTreeMap<String, f64>>,
    boot_id: String,
    /// Monotonic seq allocator (issue #959): drawn once per built
    /// batch and never reused for different data — across pods or
    /// across attempts. Entries stay in `pending` until accepted.
    next_seq: u64,
    pending: BTreeMap<String, PendingBatch>,
}

impl<S: MeterSource, K: MeterSink> MeterShipper<S, K> {
    pub fn new(source: S, sink: K, pods: Vec<String>, boot_id: String) -> Self {
        Self {
            source,
            sink,
            pods,
            prev: BTreeMap::new(),
            boot_id,
            next_seq: 0,
            pending: BTreeMap::new(),
        }
    }

    /// Scrape every pod, push one batch per pod that produced deltas. The
    /// previous sample advances only after a successful push; a batch
    /// that failed (or whose acceptance is ambiguous) stays pending
    /// per pod and is retried byte-identical before any fresher delta
    /// for that pod is built (issue #959).
    pub async fn tick(&mut self, window_start_ms: i64, window_end_ms: i64) -> TickResult {
        let mut result = TickResult::default();
        for pod in self.pods.clone() {
            // Issue #959: land this pod's pending batch FIRST. The
            // retry carries the identical entries and (bootId, seq),
            // so a control plane that actually accepted the original
            // attempt dedupes it — and on acceptance the baseline
            // advances to the pending snapshot, keeping the fresh
            // scrape below an exact incremental delta.
            if let Some(pending) = self.pending.get(&pod).cloned() {
                match self.sink.push(&pending.batch).await {
                    // A duplicate here is the expected outcome when the
                    // original attempt landed but its response was lost.
                    Ok(_) => {
                        self.prev.insert(pod.clone(), pending.current);
                        self.pending.remove(&pod);
                        result.entries += pending.batch.entries.len();
                        result.pushed = true;
                        crate::metrics::meter_event("pushed", pending.batch.entries.len());
                    }
                    Err(e) => {
                        // Keep the pending batch untouched: same
                        // entries, same seq, next tick. This pod's
                        // fresh counters keep accumulating into the
                        // delta computed once the pending batch lands.
                        tracing::warn!(pod = %pod, error = %e, "meter pending push retry failed");
                        crate::metrics::meter_event("push_failed", 0);
                        continue;
                    }
                }
            }
            let samples = match self.source.scrape(&pod).await {
                Ok(s) => s,
                Err(e) => {
                    result.scrape_failed += 1;
                    tracing::warn!(pod = %pod, error = %e, "meter scrape failed");
                    crate::metrics::meter_event("scrape_failed", 0);
                    continue;
                }
            };
            result.scraped += 1;

            // Issue #958: no baseline for this pod yet (fresh shipper,
            // e.g. after a controller restart while pods kept running)
            // — this scrape only establishes the baseline. Emitting
            // `full - 0` here would re-bill the pod's whole lifetime.
            let has_baseline = self.prev.contains_key(&pod);
            let prev = self.prev.get(&pod).cloned().unwrap_or_default();
            let mut current = BTreeMap::new();
            let mut usage: BTreeMap<String, WorkerUsage> = BTreeMap::new();
            let mut cpu_measured = BTreeSet::new();
            let mut cold_starts_measured = BTreeSet::new();
            let mut overflow_dropped: u64 = 0;
            for sample in &samples {
                let key = sample_key(sample);
                current.insert(key.clone(), sample.value);
                if sample
                    .labels
                    .get("worker_id")
                    .map(|w| w == "_overflow")
                    .unwrap_or(false)
                {
                    // Baseline still advances above, but the folded series is
                    // not attributable to a worker.
                    overflow_dropped += 1;
                    continue;
                }
                if let Some(worker) = sample.labels.get("worker_id").filter(|w| !w.is_empty()) {
                    match sample.name.as_str() {
                        M_CPU_MS => {
                            cpu_measured.insert(worker.clone());
                        }
                        M_COLD_STARTS => {
                            cold_starts_measured.insert(worker.clone());
                        }
                        _ => {}
                    }
                }
                if !has_baseline {
                    continue;
                }
                let old = prev.get(&key).copied().unwrap_or(0.0);
                let delta = if sample.name == M_CPU_MS {
                    // Trace CPU can carry sub-millisecond fractions. Round the
                    // cumulative endpoints rather than each delta so fractions
                    // accrue across ticks instead of being either lost or
                    // overcounted (the usage wire unit stays whole ms).
                    if sample.value < old {
                        // Counter reset (of-host restart): the new value is the delta.
                        sample.value.round()
                    } else {
                        sample.value.round() - old.round()
                    }
                } else if sample.value >= old {
                    sample.value - old
                } else {
                    // Counter reset (of-host restart): the new value is the delta.
                    sample.value
                };
                accumulate(&mut usage, sample, delta);
            }
            if overflow_dropped > 0 {
                crate::metrics::meter_overflow_dropped(overflow_dropped);
            }
            if usage.is_empty() {
                // No deltas (including the baseline-only first
                // scrape): advance the baseline without pushing.
                self.prev.insert(pod.clone(), current);
                continue;
            }

            let entries: Vec<MeterEntry> = usage
                .into_iter()
                .map(|(worker_id, u)| MeterEntry {
                    cpu_ms: cpu_measured.contains(&worker_id).then_some(u.cpu_ms),
                    cold_starts: cold_starts_measured
                        .contains(&worker_id)
                        .then_some(u.cold_starts),
                    worker_id,
                    requests: u.requests,
                    request_bytes: u.request_bytes,
                    response_bytes: u.response_bytes,
                    subrequests: u.subrequests,
                    cron_invocations: u.cron_invocations,
                    errors: u.errors,
                })
                .collect();

            // Issue #959: allocate from the monotonic allocator NOW
            // and never hand this seq to different data again. The
            // pending entry below is the only reuse path, and it
            // replays the identical batch.
            self.next_seq = self.next_seq.saturating_add(1);
            let seq = self.next_seq;
            let batch = MeterBatch {
                schema_version: 1,
                pod_id: pod.clone(),
                boot_id: self.boot_id.clone(),
                seq,
                window_start: rfc3339_ms(window_start_ms),
                window_end: rfc3339_ms(window_end_ms),
                entries,
            };
            self.pending.insert(
                pod.clone(),
                PendingBatch {
                    batch: batch.clone(),
                    current: current.clone(),
                },
            );
            match self.sink.push(&batch).await {
                Ok(ack) => {
                    // Commit: the same deltas must never be pushed again.
                    self.prev.insert(pod.clone(), current);
                    self.pending.remove(&pod);
                    if ack.duplicate {
                        // This seq was never sent before, so the stored row
                        // holds different data: the key collided (a reused
                        // boot id) and these deltas were not recorded.
                        // Re-sending under the same key cannot fix that, so
                        // make the loss visible instead of calling it pushed.
                        result.duplicates += 1;
                        tracing::warn!(
                            pod = %pod,
                            boot_id = %self.boot_id,
                            seq,
                            entries = batch.entries.len(),
                            "meter batch key collided with an already stored batch; usage not recorded"
                        );
                        crate::metrics::meter_event("duplicate", 0);
                    } else {
                        result.entries += batch.entries.len();
                        result.pushed = true;
                        crate::metrics::meter_event("pushed", batch.entries.len());
                    }
                }
                Err(e) => {
                    // Pending batch stays for an identical retry next
                    // tick; the baseline does not advance.
                    tracing::warn!(pod = %pod, error = %e, "meter push failed");
                    crate::metrics::meter_event("push_failed", 0);
                }
            }
        }
        result
    }
}

fn rfc3339_ms(ms: i64) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp_millis(ms)
        .map(|d| d.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
        .unwrap_or_else(|| "1970-01-01T00:00:00.000Z".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn parses_names_labels_escapes_and_comments() {
        let text = r#"
# HELP of_worker_requests_total x
of_worker_requests_total{worker_id="w1",status_class="2xx"} 12
of_worker_request_bytes_total{worker_id="w1"} 1024
of_worker_subrequests_total{worker_id="w1",binding_type="kv"} 3
bad_metric{worker_id="x" 5
of_worker_requests_total{worker_id="w2",status_class="5xx"} NaN
"#;
        let samples = parse_metrics(text);
        assert_eq!(samples.len(), 3);
        assert_eq!(samples[0].name, M_REQUESTS);
        assert_eq!(samples[0].labels.get("worker_id").unwrap(), "w1");
        assert_eq!(samples[0].value, 12.0);
        assert_eq!(samples[2].labels.get("binding_type").unwrap(), "kv");
    }

    #[test]
    fn label_escapes_are_decoded_and_commas_in_quotes_do_not_split() {
        let text = r#"m{a="x,\"y\"",b="line\nnext"} 1"#;
        let samples = parse_metrics(text);
        assert_eq!(samples.len(), 1);
        assert_eq!(samples[0].labels.get("a").unwrap(), "x,\"y\"");
        assert_eq!(samples[0].labels.get("b").unwrap(), "line\nnext");
    }

    #[test]
    fn accumulates_per_worker_and_binding() {
        let mut out = BTreeMap::new();
        let s = |name: &str, labels: &[(&str, &str)], value: f64| Sample {
            name: name.to_string(),
            labels: labels
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            value,
        };
        accumulate(&mut out, &s(M_REQUESTS, &[("worker_id", "w1")], 2.0), 2.0);
        accumulate(&mut out, &s(M_REQUESTS, &[("worker_id", "w1")], 3.0), 3.0);
        accumulate(
            &mut out,
            &s(
                M_SUBREQ,
                &[("worker_id", "w1"), ("binding_type", "kv")],
                5.0,
            ),
            5.0,
        );
        let w = out.get("w1").unwrap();
        assert_eq!(w.requests, 5);
        assert_eq!(w.subrequests.get("kv"), Some(&5));
    }

    struct FakeSource {
        samples: Mutex<BTreeMap<String, Vec<Vec<Sample>>>>,
    }

    fn fake_source(pods: Vec<(&str, Vec<Vec<Sample>>)>) -> FakeSource {
        FakeSource {
            samples: Mutex::new(
                pods.into_iter()
                    .map(|(pod, v)| (pod.to_string(), v))
                    .collect(),
            ),
        }
    }

    #[async_trait]
    impl MeterSource for FakeSource {
        async fn scrape(&self, pod: &str) -> Result<Vec<Sample>, String> {
            let mut g = self.samples.lock().unwrap();
            match g.get_mut(pod) {
                Some(queue) if !queue.is_empty() => Ok(queue.remove(0)),
                _ => Ok(vec![]),
            }
        }
    }

    type Plane = std::sync::Arc<Mutex<BTreeMap<(String, String, u64), MeterBatch>>>;

    /// Models the control plane: `batches` is every push it saw, and it
    /// stores (and dedupes) on `(podId, bootId, seq)` like
    /// `on conflict (cell_id, pod_id, boot_id, seq) do nothing`. `stored` is
    /// shared, so two shippers (a restart) can talk to the same plane.
    struct FakeSink {
        fail: Mutex<bool>,
        fail_pods: Mutex<std::collections::BTreeSet<String>>,
        batches: Mutex<Vec<MeterBatch>>,
        stored: Plane,
    }

    fn fake_sink() -> FakeSink {
        fake_sink_sharing(Default::default())
    }

    fn fake_sink_sharing(stored: Plane) -> FakeSink {
        FakeSink {
            fail: Mutex::new(false),
            fail_pods: Mutex::new(std::collections::BTreeSet::new()),
            batches: Mutex::new(vec![]),
            stored,
        }
    }

    #[async_trait]
    impl MeterSink for FakeSink {
        async fn push(&self, batch: &MeterBatch) -> Result<PushAck, String> {
            if *self.fail.lock().unwrap() || self.fail_pods.lock().unwrap().contains(&batch.pod_id)
            {
                return Err("down".into());
            }
            self.batches.lock().unwrap().push(batch.clone());
            let key = (batch.pod_id.clone(), batch.boot_id.clone(), batch.seq);
            let mut stored = self.stored.lock().unwrap();
            if stored.contains_key(&key) {
                return Ok(PushAck { duplicate: true });
            }
            stored.insert(key, batch.clone());
            Ok(PushAck { duplicate: false })
        }
    }

    fn sample(worker: &str, value: f64) -> Sample {
        counter_sample(M_REQUESTS, worker, value)
    }

    fn counter_sample(name: &str, worker: &str, value: f64) -> Sample {
        Sample {
            name: name.to_string(),
            labels: BTreeMap::from([("worker_id".to_string(), worker.to_string())]),
            value,
        }
    }

    #[tokio::test]
    async fn first_scrape_is_baseline_only_then_sends_the_delta() {
        // Issue #958: a fresh shipper must NOT bill the pod's lifetime
        // counters. The first scrape only establishes the baseline;
        // usage is billed from the second scrape on, as deltas.
        let src = fake_source(vec![(
            "p1",
            vec![vec![sample("w1", 10.0)], vec![sample("w1", 14.0)]],
        )]);
        let mut shipper = MeterShipper::new(src, fake_sink(), vec!["p1".into()], "boot".into());
        let r1 = shipper.tick(0, 1000).await;
        assert!(!r1.pushed, "first scrape is baseline-only");
        assert!(shipper.sink.batches.lock().unwrap().is_empty());
        let r2 = shipper.tick(1000, 2000).await;
        assert!(r2.pushed);
        let batches = shipper.sink.batches.lock().unwrap();
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].entries[0].requests, 4);
        assert_eq!(batches[0].seq, 1);
    }

    #[tokio::test]
    async fn counter_reset_sends_the_new_value_once() {
        let src = fake_source(vec![(
            "p1",
            vec![vec![sample("w1", 50.0)], vec![sample("w1", 3.0)]],
        )]);
        let mut shipper = MeterShipper::new(src, fake_sink(), vec!["p1".into()], "boot".into());
        shipper.tick(0, 1000).await; // baseline 50 (not billed)
        shipper.tick(1000, 2000).await;
        let batches = shipper.sink.batches.lock().unwrap();
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].entries[0].requests, 3);
    }

    #[tokio::test]
    async fn optional_usage_deltas_reset_and_unmeasured_workers_omit_fields() {
        let scrape = |req1, cpu1, cold1, req2, req3| {
            vec![
                sample("w1", req1),
                counter_sample(M_CPU_MS, "w1", cpu1),
                counter_sample(M_COLD_STARTS, "w1", cold1),
                sample("w2", req2),
                sample("w3", req3),
                counter_sample(M_CPU_MS, "w3", 0.0),
                counter_sample(M_COLD_STARTS, "w3", 0.0),
            ]
        };
        let src = fake_source(vec![(
            "p1",
            vec![
                scrape(10.0, 100.0, 2.0, 5.0, 1.0),
                scrape(15.0, 130.0, 3.0, 7.0, 2.0),
                // Both optional counters reset lower; their whole new
                // values are the next deltas, exactly like the other
                // process-local counters.
                scrape(16.0, 4.0, 1.0, 8.0, 3.0),
            ],
        )]);
        let mut shipper = MeterShipper::new(src, fake_sink(), vec!["p1".into()], "boot".into());
        shipper.tick(0, 1000).await; // baseline
        shipper.tick(1000, 2000).await;
        {
            let batches = shipper.sink.batches.lock().unwrap();
            assert_eq!(batches.len(), 1);
            let entries = &batches[0].entries;
            assert_eq!(entries.len(), 3);
            assert_eq!(entries[0].worker_id, "w1");
            assert_eq!(entries[0].cpu_ms, Some(30));
            assert_eq!(entries[0].cold_starts, Some(1));
            assert_eq!(entries[1].worker_id, "w2");
            assert_eq!(entries[1].cpu_ms, None);
            assert_eq!(entries[1].cold_starts, None);
            assert_eq!(entries[2].worker_id, "w3");
            assert_eq!(
                entries[2].cpu_ms,
                Some(0),
                "a measured zero is not the same as an omitted measurement"
            );
            assert_eq!(entries[2].cold_starts, Some(0));
            let json = serde_json::to_value(&batches[0]).unwrap();
            assert!(json["entries"][1].get("cpuMs").is_none());
            assert!(json["entries"][1].get("coldStarts").is_none());
            assert_eq!(json["entries"][2]["cpuMs"], 0);
            assert_eq!(json["entries"][2]["coldStarts"], 0);
        }
        shipper.tick(2000, 3000).await;
        let batches = shipper.sink.batches.lock().unwrap();
        assert_eq!(batches.len(), 2);
        assert_eq!(batches[1].entries[0].cpu_ms, Some(4));
        assert_eq!(batches[1].entries[0].cold_starts, Some(1));
        assert_eq!(batches[1].entries[1].cpu_ms, None);
        assert_eq!(batches[1].entries[1].cold_starts, None);
    }

    #[tokio::test]
    async fn fractional_cpu_is_rounded_on_cumulative_endpoints() {
        let cpu = |v| vec![counter_sample(M_CPU_MS, "w1", v)];
        let src = fake_source(vec![(
            "p1",
            vec![cpu(0.0), cpu(0.4), cpu(0.8), cpu(1.2), cpu(1.6), cpu(2.0)],
        )]);
        let mut shipper = MeterShipper::new(src, fake_sink(), vec!["p1".into()], "boot".into());
        shipper.tick(0, 1000).await; // baseline
        shipper.tick(1000, 2000).await; // 0.4: no whole ms yet
        assert!(shipper.sink.batches.lock().unwrap().is_empty());
        shipper.tick(2000, 3000).await; // 0.8 rounds to the first ms
        shipper.tick(3000, 4000).await; // 1.2 keeps the same rounded total
        shipper.tick(4000, 5000).await; // 1.6 rounds to the second ms
        shipper.tick(5000, 6000).await; // 2.0 keeps the same rounded total
        let batches = shipper.sink.batches.lock().unwrap();
        assert_eq!(batches.len(), 2, "{batches:?}");
        assert_eq!(batches[0].entries[0].cpu_ms, Some(1));
        assert_eq!(batches[1].entries[0].cpu_ms, Some(1));
        assert_eq!(
            batches
                .iter()
                .map(|b| b.entries[0].cpu_ms.unwrap())
                .sum::<u64>(),
            2,
            "fractions must accumulate instead of rounding every window independently"
        );
    }

    #[tokio::test]
    async fn failed_push_replays_optional_fields_byte_identically() {
        let scrape = || {
            vec![
                sample("w1", 15.0),
                counter_sample(M_CPU_MS, "w1", 130.0),
                counter_sample(M_COLD_STARTS, "w1", 3.0),
            ]
        };
        let src = fake_source(vec![(
            "p1",
            vec![
                vec![
                    sample("w1", 10.0),
                    counter_sample(M_CPU_MS, "w1", 100.0),
                    counter_sample(M_COLD_STARTS, "w1", 2.0),
                ],
                scrape(),
                scrape(),
            ],
        )]);
        let mut shipper = MeterShipper::new(src, fake_sink(), vec!["p1".into()], "boot".into());
        shipper.tick(0, 1000).await; // baseline
        *shipper.sink.fail.lock().unwrap() = true;
        shipper.tick(1000, 2000).await;
        let pending = serde_json::to_string(&shipper.pending.get("p1").unwrap().batch).unwrap();
        *shipper.sink.fail.lock().unwrap() = false;
        let r = shipper.tick(2000, 3000).await;
        assert!(r.pushed);
        let batches = shipper.sink.batches.lock().unwrap();
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].entries[0].cpu_ms, Some(30));
        assert_eq!(batches[0].entries[0].cold_starts, Some(1));
        assert_eq!(serde_json::to_string(&batches[0]).unwrap(), pending);
    }

    #[tokio::test]
    async fn failed_push_replays_identical_pending_batch() {
        // Baseline 10; tick 2 builds delta 5 (15) but the push fails;
        // tick 3 replays the IDENTICAL pending batch — same entries,
        // same (bootId, seq) — so control-plane dedupe still matches.
        let src = fake_source(vec![(
            "p1",
            vec![
                vec![sample("w1", 10.0)],
                vec![sample("w1", 15.0)],
                vec![sample("w1", 15.0)],
            ],
        )]);
        let mut shipper = MeterShipper::new(src, fake_sink(), vec!["p1".into()], "boot".into());
        shipper.tick(0, 1000).await; // baseline
        *shipper.sink.fail.lock().unwrap() = true;
        let r2 = shipper.tick(1000, 2000).await;
        assert!(!r2.pushed);
        assert!(shipper.sink.batches.lock().unwrap().is_empty());
        *shipper.sink.fail.lock().unwrap() = false;
        let r3 = shipper.tick(2000, 3000).await;
        assert!(r3.pushed);
        let batches = shipper.sink.batches.lock().unwrap();
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].entries[0].requests, 5);
        assert_eq!(batches[0].seq, 1);
    }

    #[tokio::test]
    async fn pending_retry_then_fresh_delta_in_same_tick() {
        // Counters keep growing while a push is failing. When the
        // pending batch finally lands, the same tick bills only the
        // increment since the pending snapshot — nothing lost, and
        // the fresh batch gets the NEXT seq (never the pending one).
        let src = fake_source(vec![(
            "p1",
            vec![
                vec![sample("w1", 10.0)],
                vec![sample("w1", 15.0)],
                vec![sample("w1", 20.0)],
            ],
        )]);
        let mut shipper = MeterShipper::new(src, fake_sink(), vec!["p1".into()], "boot".into());
        shipper.tick(0, 1000).await; // baseline 10
        *shipper.sink.fail.lock().unwrap() = true;
        shipper.tick(1000, 2000).await; // builds 5 @seq1, push fails
        *shipper.sink.fail.lock().unwrap() = false;
        shipper.tick(2000, 3000).await; // retry 5 @seq1, then fresh 5 @seq2
        let batches = shipper.sink.batches.lock().unwrap();
        assert_eq!(batches.len(), 2);
        assert_eq!(batches[0].entries[0].requests, 5);
        assert_eq!(batches[0].seq, 1);
        assert_eq!(batches[1].entries[0].requests, 5);
        assert_eq!(batches[1].seq, 2);
    }

    #[tokio::test]
    async fn failed_push_for_one_pod_never_reuses_its_seq_for_another() {
        // Issue #959 regression: pod A's push fails (ambiguously),
        // pod B builds its batch in the same tick. B must NOT be
        // handed A's seq — the control plane dedupes by (bootId, seq)
        // without the pod, so B would be dropped as a replay.
        let src = fake_source(vec![
            (
                "p1",
                vec![
                    vec![sample("w1", 10.0)],
                    vec![sample("w1", 20.0)],
                    vec![sample("w1", 20.0)],
                ],
            ),
            (
                "p2",
                vec![
                    vec![sample("w1", 5.0)],
                    vec![sample("w1", 30.0)],
                    vec![sample("w1", 30.0)],
                ],
            ),
        ]);
        let mut shipper = MeterShipper::new(
            src,
            fake_sink(),
            vec!["p1".into(), "p2".into()],
            "boot".into(),
        );
        shipper.tick(0, 1000).await; // baselines for both pods
        shipper
            .sink
            .fail_pods
            .lock()
            .unwrap()
            .insert("p1".to_string());
        let r2 = shipper.tick(1000, 2000).await;
        assert!(r2.pushed, "p2 still pushes");
        {
            let batches = shipper.sink.batches.lock().unwrap();
            assert_eq!(batches.len(), 1);
            assert_eq!(batches[0].pod_id, "p2");
            assert_eq!(batches[0].entries[0].requests, 25);
            assert_ne!(
                batches[0].seq, 1,
                "p1 allocated seq 1 first; p2 must differ"
            );
        }
        shipper.sink.fail_pods.lock().unwrap().clear();
        shipper.tick(2000, 3000).await; // p1 pending retry lands
        let batches = shipper.sink.batches.lock().unwrap();
        assert_eq!(batches.len(), 2);
        assert_eq!(batches[1].pod_id, "p1");
        assert_eq!(batches[1].entries[0].requests, 10);
        assert_eq!(batches[1].seq, 1);
        assert_ne!(
            batches[0].seq, batches[1].seq,
            "no seq ever shared across pods"
        );
    }

    #[tokio::test]
    async fn overflow_worker_id_is_skipped_but_baseline_advances() {
        let overflow = Sample {
            name: M_REQUESTS.to_string(),
            labels: BTreeMap::from([("worker_id".to_string(), "_overflow".to_string())]),
            value: 9.0,
        };
        let src = fake_source(vec![(
            "p1",
            vec![
                vec![sample("w1", 4.0), overflow.clone()],
                vec![sample("w1", 9.0), overflow.clone()],
                vec![sample("w1", 9.0), overflow],
            ],
        )]);
        let mut shipper = MeterShipper::new(src, fake_sink(), vec!["p1".into()], "boot".into());

        let r1 = shipper.tick(0, 1_000).await;
        assert!(!r1.pushed, "first scrape is baseline-only (issue #958)");
        let r2 = shipper.tick(1_000, 2_000).await;
        assert!(r2.pushed);
        {
            let batches = shipper.sink.batches.lock().unwrap();
            assert_eq!(batches.len(), 1);
            assert_eq!(batches[0].entries.len(), 1);
            assert_eq!(batches[0].entries[0].worker_id, "w1");
            assert_eq!(batches[0].entries[0].requests, 5);
        }
        // Same counters next tick: the overflow baseline advanced, so nothing
        // is re-reported and no push happens.
        let r3 = shipper.tick(2_000, 3_000).await;
        assert!(!r3.pushed);
    }

    #[test]
    fn boot_ids_never_repeat_even_with_the_same_pid() {
        // The PID is the same on every start of a container (usually 1), so
        // it must not be what makes the boot id unique.
        let ids: std::collections::BTreeSet<String> =
            (0..1000).map(|_| new_boot_id("local")).collect();
        assert_eq!(ids.len(), 1000);
        assert!(ids.iter().all(|id| id.starts_with("local-")));
        assert!(ids.iter().all(|id| id.len() <= 128));
    }

    /// Two scrapes of a steadily growing counter: the first is the
    /// baseline, the following ones carry deltas.
    fn growing(pod: &str, from: f64, ticks: usize) -> (&str, Vec<Vec<Sample>>) {
        (
            pod,
            (0..ticks)
                .map(|i| vec![sample("w1", from + 5.0 * i as f64)])
                .collect(),
        )
    }

    async fn run(shipper: &mut MeterShipper<FakeSource, FakeSink>, ticks: usize) -> TickResult {
        let mut total = TickResult::default();
        for i in 0..ticks {
            let r = shipper
                .tick(i as i64 * 10_000, (i as i64 + 1) * 10_000)
                .await;
            total.entries += r.entries;
            total.duplicates += r.duplicates;
            total.pushed |= r.pushed;
        }
        total
    }

    #[tokio::test]
    async fn a_restarted_shipper_with_a_fresh_boot_id_is_recorded() {
        // Regression: the controller restarts while the control plane keeps
        // the old run's batches. Every batch of the new process must be
        // stored, even though its seq starts at 1 again.
        let plane = std::sync::Arc::new(Mutex::new(BTreeMap::new()));
        let mut first = MeterShipper::new(
            fake_source(vec![growing("p1", 10.0, 6)]),
            fake_sink_sharing(plane.clone()),
            vec!["p1".into()],
            new_boot_id("local"),
        );
        assert_eq!(run(&mut first, 6).await.entries, 5);

        let mut second = MeterShipper::new(
            fake_source(vec![growing("p1", 100.0, 4)]),
            fake_sink_sharing(plane.clone()),
            vec!["p1".into()],
            new_boot_id("local"),
        );
        let after = run(&mut second, 4).await;
        assert_eq!(after.duplicates, 0);
        assert_eq!(after.entries, 3);
        assert_eq!(plane.lock().unwrap().len(), 8);
    }

    #[tokio::test]
    async fn a_reused_boot_id_is_reported_as_duplicates_not_as_pushed() {
        // What production did with `{cell}-{pid}` in a container: the second
        // process reuses the boot id, its seqs collide, and the control plane
        // keeps the old rows. The shipper must surface that, not report
        // the batches as pushed.
        let plane = std::sync::Arc::new(Mutex::new(BTreeMap::new()));
        let mut first = MeterShipper::new(
            fake_source(vec![growing("p1", 10.0, 6)]),
            fake_sink_sharing(plane.clone()),
            vec!["p1".into()],
            "local-1".into(),
        );
        run(&mut first, 6).await;
        let mut second = MeterShipper::new(
            fake_source(vec![growing("p1", 100.0, 4)]),
            fake_sink_sharing(plane.clone()),
            vec!["p1".into()],
            "local-1".into(),
        );
        let after = run(&mut second, 4).await;
        assert_eq!(after.duplicates, 3);
        assert_eq!(after.entries, 0);
        assert!(!after.pushed);
        // Committed anyway: re-sending under the same key cannot land.
        assert!(second.pending.is_empty());
    }

    #[tokio::test]
    async fn a_retried_pending_batch_that_is_a_duplicate_counts_as_landed() {
        // The original attempt was stored but the response was lost; the
        // byte-identical retry is a duplicate and must not be flagged.
        let plane = std::sync::Arc::new(Mutex::new(BTreeMap::new()));
        let mut shipper = MeterShipper::new(
            fake_source(vec![growing("p1", 10.0, 3)]),
            fake_sink_sharing(plane.clone()),
            vec!["p1".into()],
            new_boot_id("local"),
        );
        shipper.tick(0, 10_000).await;
        *shipper.sink.fail.lock().unwrap() = true;
        shipper.tick(10_000, 20_000).await;
        let pending = shipper.pending.get("p1").unwrap().batch.clone();
        // Simulate "stored, response lost".
        plane.lock().unwrap().insert(
            (pending.pod_id.clone(), pending.boot_id.clone(), pending.seq),
            pending.clone(),
        );
        *shipper.sink.fail.lock().unwrap() = false;
        let r = shipper.tick(20_000, 30_000).await;
        assert_eq!(r.duplicates, 0);
        assert!(r.pushed);
        assert!(shipper.pending.is_empty());
    }

    #[tokio::test]
    async fn http_sink_reads_the_duplicate_flag() {
        use axum::{routing::post, Json, Router};
        let app = Router::new().route(
            "/api/internal/clusters/local/of/meter/batch",
            post(|Json(b): Json<serde_json::Value>| async move {
                let dup = b["seq"].as_u64() == Some(2);
                Json(serde_json::json!({"data": {"stored": !dup, "duplicate": dup}}))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let sink = HttpMeterSink::new(
            &format!("http://{addr}"),
            "local",
            "t",
            Duration::from_secs(5),
        )
        .unwrap();
        let batch = |seq| MeterBatch {
            schema_version: 1,
            pod_id: "p1".into(),
            boot_id: "b".into(),
            seq,
            window_start: rfc3339_ms(0),
            window_end: rfc3339_ms(10_000),
            entries: vec![],
        };
        assert_eq!(sink.push(&batch(1)).await, Ok(PushAck { duplicate: false }));
        assert_eq!(sink.push(&batch(2)).await, Ok(PushAck { duplicate: true }));
    }
}
