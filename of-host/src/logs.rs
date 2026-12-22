//! Worker log hub: bounded per-worker ring buffers fed by the platform
//! tail workers (`of-config::logs`) and by host-observed platform
//! events (routing/startup failures), drained by cell-controller.
//!
//! Design (`doc/platform/workers-runtime-logs.md`):
//! - **Ingest** (`POST /v1/logs/ingest`, loopback control listener,
//!   reached only through the `of-logsink` external of the per-worker
//!   tail worker): authenticated with `HMAC(pepper, workerId)`; the
//!   worker identity comes from the config-rendered header, never from
//!   the record body, so one worker can only write its own stream.
//! - **Bounded**: per-worker record+byte ring, global byte cap,
//!   per-message truncation, per-worker token-bucket rate limit and
//!   per-(worker, code) platform-event coalescing. Every drop is
//!   counted (metrics + cumulative counters on the drain response).
//! - **Redaction**: known secret values of the tenant are replaced by
//!   `[REDACTED]` (exact match, plus JSON-escaped form) BEFORE
//!   truncation and storage, so a secret never reaches the ring.
//! - **Control characters**: untrusted tenant text is sanitized at
//!   ingest (NUL dropped, every other C0/C1 control rewritten to a
//!   visible `\u{..}` escape; `\n`/`\t` kept for stack traces), so a
//!   record can neither forge log lines nor drive a terminal when an
//!   operator tails it.
//! - **Drain** (`POST /v1/logs/drain`): ack-by-cursor. The caller acks
//!   the highest `seq` it durably pushed; the hub frees `seq <= ack`
//!   and returns the next batch. Records carry a `bootId`+`seq`
//!   identity so a re-drain after a failed push is idempotent
//!   downstream.
//! - **Fail open for tenants**: nothing here sits on the request path
//!   except a non-blocking `try_lock`-free short critical section for
//!   platform events; collection failures only increment counters.

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Replacement text for known secret values.
pub const REDACTED: &str = "[REDACTED]";

/// Ingest body cap (JSON escaping can inflate a 200k-char batch).
const INGEST_BODY_LIMIT: usize = 2 * 1024 * 1024;
/// Smallest secret length worth redacting (shorter values would shred
/// unrelated log text and carry little secrecy).
const MIN_REDACT_LEN: usize = 4;
/// Secret values retained per worker (current + previous generation).
const MAX_REDACT_VALUES: usize = 128;
/// Longest secret value considered.
const MAX_REDACT_VALUE_LEN: usize = 4096;
/// Per-record accounting overhead (struct + strings).
const RECORD_OVERHEAD: usize = 160;

/// Bounds. All hard limits; tests use small values.
#[derive(Clone, Debug)]
pub struct HubLimits {
    pub ring_records: usize,
    pub ring_bytes: usize,
    pub total_bytes: usize,
    pub message_bytes: usize,
    pub batch_records: usize,
    pub rate_per_sec: f64,
    pub rate_burst: f64,
    pub platform_min_interval: Duration,
    pub drain_max: usize,
}

impl Default for HubLimits {
    fn default() -> Self {
        Self {
            ring_records: 1000,
            ring_bytes: 1024 * 1024,
            total_bytes: 16 * 1024 * 1024,
            message_bytes: of_config::logs::MAX_MESSAGE_BYTES,
            batch_records: of_config::logs::MAX_BATCH_RECORDS,
            rate_per_sec: 200.0,
            rate_burst: 400.0,
            platform_min_interval: Duration::from_secs(1),
            drain_max: 500,
        }
    }
}

/// Closed set of platform-event reason codes (`level=platform`
/// records). Wire form is `as_str()`; the docs table in
/// `doc/platform/workers-runtime-logs.md` is pinned to [`Self::ALL`] by a
/// test. Independent of the metrics `reason` label (a coarser,
/// metrics-only vocabulary).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PlatformCode {
    /// Could not connect / handshake to the worker process (502).
    UpstreamConnect,
    /// No response inside the request timeout (504).
    UpstreamTimeout,
    /// Upstream I/O / protocol failure mid-request (502).
    UpstreamError,
    /// Worker socket missing on the live generation (503).
    WorkerUnavailable,
    /// Tenant exists but cannot serve right now (503).
    TenantUnavailable,
    /// Tenant circuit breaker open (503).
    CircuitOpen,
    /// Scale-to-zero wake exceeded its deadline (503).
    WakeTimeout,
    /// Scale-to-zero wake launch/ready failed (503).
    WakeFailed,
    /// Scale-to-zero wake capacity exhausted (503).
    WakeCapacity,
    /// Ingress internal fault (500).
    Internal,
    /// Host WebSocket session capacity exhausted (503).
    WsCapacity,
    /// Static-asset router failed closed (503); see `x-of-route-error`.
    RouteIndexRpcFailed,
    RouteIndexInvalid,
    RouteIndexDigestMismatch,
    RouteIndexTimeout,
    CanFetchRpcFailed,
    CanFetchTimeout,
    /// Tenant log stream exceeded the per-worker rate limit.
    LogsRateLimited,
}

impl PlatformCode {
    pub const ALL: &'static [PlatformCode] = &[
        Self::UpstreamConnect,
        Self::UpstreamTimeout,
        Self::UpstreamError,
        Self::WorkerUnavailable,
        Self::TenantUnavailable,
        Self::CircuitOpen,
        Self::WakeTimeout,
        Self::WakeFailed,
        Self::WakeCapacity,
        Self::Internal,
        Self::WsCapacity,
        Self::RouteIndexRpcFailed,
        Self::RouteIndexInvalid,
        Self::RouteIndexDigestMismatch,
        Self::RouteIndexTimeout,
        Self::CanFetchRpcFailed,
        Self::CanFetchTimeout,
        Self::LogsRateLimited,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::UpstreamConnect => "upstream_connect",
            Self::UpstreamTimeout => "upstream_timeout",
            Self::UpstreamError => "upstream_error",
            Self::WorkerUnavailable => "worker_unavailable",
            Self::TenantUnavailable => "tenant_unavailable",
            Self::CircuitOpen => "tenant_circuit_open",
            Self::WakeTimeout => "tenant_wake_timeout",
            Self::WakeFailed => "tenant_wake_failed",
            Self::WakeCapacity => "wake_capacity",
            Self::Internal => "internal",
            Self::WsCapacity => "ws_capacity",
            Self::RouteIndexRpcFailed => "route_index_rpc_failed",
            Self::RouteIndexInvalid => "route_index_invalid",
            Self::RouteIndexDigestMismatch => "route_index_digest_mismatch",
            Self::RouteIndexTimeout => "route_index_timeout",
            Self::CanFetchRpcFailed => "can_fetch_rpc_failed",
            Self::CanFetchTimeout => "can_fetch_timeout",
            Self::LogsRateLimited => "logs_rate_limited",
        }
    }

    /// Router fail-closed reason (whitelisted `x-of-route-error` value,
    /// as normalized by ingress) -> code. `none`/`other` => None.
    pub fn from_route_error(reason: &str) -> Option<Self> {
        Some(match reason {
            "route_index_rpc_failed" => Self::RouteIndexRpcFailed,
            "route_index_invalid" => Self::RouteIndexInvalid,
            "route_index_digest_mismatch" => Self::RouteIndexDigestMismatch,
            "route_index_timeout" => Self::RouteIndexTimeout,
            "can_fetch_rpc_failed" => Self::CanFetchRpcFailed,
            "can_fetch_timeout" => Self::CanFetchTimeout,
            _ => return None,
        })
    }
}

/// One stored record (tenant text is UNTRUSTED).
#[derive(Clone, Debug, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct LogRecord {
    pub seq: u64,
    pub worker_id: String,
    pub ts_ms: i64,
    /// debug | info | log | warn | error | platform
    pub level: String,
    /// log | exception | outcome | cron | platform
    pub kind: String,
    pub message: String,
    /// Per-invocation correlation id minted by the ingress for routed
    /// fetches, or by the platform tail worker for other invocations.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub invocation_id: Option<String>,
    /// Structured invocation metadata (outcome/cron records only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub meta: Option<serde_json::Value>,
    /// Structured fields extracted from one plain-object console.log.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fields: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// Stable reason code (platform events only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    pub truncated: bool,
}

impl LogRecord {
    fn cost(&self) -> usize {
        let attachment_len = |v: &Option<serde_json::Value>| {
            v.as_ref()
                .and_then(|v| serde_json::to_string(v).ok())
                .map(|s| s.len())
                .unwrap_or(0)
        };
        self.message.len()
            + self.invocation_id.as_deref().map(str::len).unwrap_or(0)
            + attachment_len(&self.meta)
            + attachment_len(&self.fields)
            + RECORD_OVERHEAD
    }
}

/// Cumulative drop accounting since boot.
#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DropCounters {
    pub evicted: u64,
    pub rate_limited: u64,
    pub truncated: u64,
    pub coalesced: u64,
    pub batch_overflow: u64,
}

struct WorkerState {
    ring: VecDeque<LogRecord>,
    bytes: usize,
    tokens: f64,
    last_refill: Instant,
    /// code -> (last emitted, suppressed since)
    platform: HashMap<String, (Instant, u32)>,
    rate_notice_last: Option<Instant>,
    redact: Vec<String>,
}

impl WorkerState {
    fn new(now: Instant, burst: f64) -> Self {
        Self {
            ring: VecDeque::new(),
            bytes: 0,
            tokens: burst,
            last_refill: now,
            platform: HashMap::new(),
            rate_notice_last: None,
            redact: Vec::new(),
        }
    }
}

struct Inner {
    workers: HashMap<String, WorkerState>,
    known: HashSet<String>,
    /// Front record per non-empty worker, keyed by the front
    /// record's global `seq` (unique per record): exactly one entry
    /// per worker with a non-empty ring, maintained at every ring
    /// mutation (`push`, `evict_front`, drain-ack, unregister). The
    /// global byte-bound eviction takes the oldest front from here
    /// in O(log workers) instead of scanning every worker ever
    /// registered (issue #400).
    fronts: BTreeMap<u64, String>,
    seq: u64,
    total_bytes: usize,
    drops: DropCounters,
}

/// Ingest failure — maps to a status; none leaks tenant data.
#[derive(Debug, PartialEq, Eq)]
pub enum IngestError {
    Unauthorized,
    UnknownWorker,
    BadBody,
}

/// Result of one ingest call.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct IngestOutcome {
    pub accepted: usize,
    pub dropped: usize,
}

/// Drain response body.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DrainResponse {
    pub boot_id: String,
    pub records: Vec<LogRecord>,
    pub dropped: DropCounters,
}

/// Read-only tail response (`of logs` / dev output) — the mirror
/// of drain minus the ack: `next_seq` is the caller's cursor for
/// the next poll; buffered records are never consumed.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TailResponse {
    pub boot_id: String,
    pub records: Vec<LogRecord>,
    pub next_seq: u64,
}

pub struct LogHub {
    limits: HubLimits,
    pepper: String,
    boot_id: String,
    inner: Mutex<Inner>,
}

/// Per-process ingest pepper (`n == 32`) and boot id (`n == 8`) from the
/// OS RNG: in-memory only, never persisted or logged. The pepper is the
/// HMAC key behind every worker's ingest token, so there is no time/pid
/// fallback: when the OS entropy source cannot be read the host fails
/// closed instead of minting a key that other parties can reconstruct
/// from the wall clock and process id (issue #615).
fn random_hex(n: usize) -> String {
    random_hex_with(n, |buf| {
        std::fs::File::open("/dev/urandom").and_then(|mut f| std::io::Read::read_exact(&mut f, buf))
    })
}

/// `fill` is injected so tests can drive the entropy-failure path
/// without touching the real OS source.
fn random_hex_with(n: usize, fill: impl FnOnce(&mut [u8]) -> std::io::Result<()>) -> String {
    let mut buf = vec![0u8; n];
    fill(&mut buf).unwrap_or_else(|error| {
        panic!("failed to read OS randomness for log hub key material: {error}")
    });
    hex::encode(buf)
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn ct_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.bytes().zip(b.bytes()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Truncate to at most `max` bytes on a char boundary.
fn truncate_utf8(s: &mut String, max: usize) -> bool {
    if s.len() <= max {
        return false;
    }
    let mut cut = max;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s.truncate(cut);
    true
}

/// Exact-match secret redaction (tenant text only; never regex).
pub fn redact(text: &str, secrets: &[String]) -> String {
    let mut out = text.to_string();
    for s in secrets {
        if out.contains(s.as_str()) {
            out = out.replace(s.as_str(), REDACTED);
        }
    }
    out
}

/// Recursively redact and bound every string VALUE in a structured log
/// attachment. Object keys are field names, not log payloads; values are
/// untrusted tenant text and get the same redaction-before-truncation rule
/// as `message`.
fn sanitize_json_attachment(
    value: &serde_json::Value,
    secrets: &[String],
    string_bytes: usize,
) -> (serde_json::Value, bool) {
    use serde_json::Value;
    match value {
        Value::String(s) => {
            let mut s = redact(&sanitize_control(s), secrets);
            let truncated = truncate_utf8(&mut s, string_bytes);
            (Value::String(s), truncated)
        }
        Value::Array(items) => {
            let mut truncated = false;
            let items = items
                .iter()
                .take(256)
                .map(|v| {
                    let (v, t) = sanitize_json_attachment(v, secrets, string_bytes);
                    truncated |= t;
                    v
                })
                .collect();
            (
                Value::Array(items),
                truncated || value.as_array().map(|a| a.len() > 256).unwrap_or(false),
            )
        }
        Value::Object(map) => {
            let mut truncated = false;
            let mut out = serde_json::Map::new();
            for (k, v) in map.iter().take(256) {
                let (v, t) = sanitize_json_attachment(v, secrets, string_bytes);
                truncated |= t;
                out.insert(k.clone(), v);
            }
            (Value::Object(out), truncated || map.len() > 256)
        }
        _ => (value.clone(), false),
    }
}

/// Meta sanitize with the #478 carve-out: `meta.requestBody.body`
/// is a masked capture bounded by the capture hard max (16 KiB), not
/// the generic 2048-byte meta string cap. The body still gets secret
/// redaction before truncation, and a record that is not
/// `captured: true` never carries a body (or masked counts) out of
/// the hub -- defense in depth behind the tail worker's own check.
fn sanitize_meta_attachment(
    value: &serde_json::Value,
    secrets: &[String],
) -> (serde_json::Value, bool) {
    use serde_json::Value;
    let mut value = value.clone();
    let mut body: Option<String> = None;
    let mut captured = false;
    if let Value::Object(map) = &mut value {
        if let Some(rb) = map.get_mut("requestBody") {
            if let Value::Object(rb) = rb {
                captured = rb.get("captured") == Some(&Value::Bool(true));
                if captured {
                    if let Some(Value::String(s)) = rb.get_mut("body") {
                        body = Some(std::mem::take(s));
                    }
                } else {
                    rb.remove("body");
                    rb.remove("masked");
                }
            }
        }
    }
    let (mut out, mut truncated) = sanitize_json_attachment(&value, secrets, 2048);
    if captured {
        if let Some(b) = body {
            let mut b = redact(&sanitize_control(&b), secrets);
            if truncate_utf8(&mut b, of_config::request_body::HARD_MAX_BYTES as usize) {
                truncated = true;
            }
            if let Value::Object(map) = &mut out {
                if let Some(Value::Object(rb)) = map.get_mut("requestBody") {
                    rb.insert("body".into(), Value::String(b));
                }
            }
        }
    }
    (out, truncated)
}

fn object_attachment(value: Option<serde_json::Value>) -> Option<serde_json::Value> {
    value.filter(|v| v.is_object())
}

fn norm_level(level: &str) -> &'static str {
    match level {
        "debug" => "debug",
        "info" => "info",
        "warn" | "warning" => "warn",
        "error" => "error",
        _ => "log",
    }
}

fn norm_kind(kind: &str) -> &'static str {
    match kind {
        "exception" => "exception",
        "outcome" => "outcome",
        "cron" => "cron",
        _ => "log",
    }
}

/// Neutralize control characters in untrusted text before storage.
///
/// Tenant `console.log` text can carry arbitrary bytes, including
/// CR/LF (log-line forgery) and ESC/BEL/OSC (terminal injection when
/// an operator runs `of logs`). NUL is dropped; every other C0/C1
/// control (and DEL) becomes its visible `\u{..}` escape so the
/// evidence is kept and the bytes cannot act on a terminal. `\n` and
/// `\t` stay because exception stack traces are multi-line; the
/// renderer escapes those line breaks instead.
fn sanitize_control(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\0' => {}
            '\n' | '\t' => out.push(c),
            c if c.is_control() => out.push_str(&format!("\\u{{{:x}}}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

#[derive(Deserialize)]
struct IngestBody {
    #[serde(default)]
    records: Vec<InRecord>,
    #[serde(default)]
    meter: Option<IngestMeter>,
}

/// Platform metering sideband of one tail-worker batch. Unlike log
/// records it is not sampled, rate-limited or tenant text: the tail
/// worker sums workerd's trace `cpuTime` outcomes for invocations of
/// the authenticated worker identity.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct IngestMeter {
    cpu_ms: Option<f64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InRecord {
    kind: Option<String>,
    level: Option<String>,
    ts: Option<f64>,
    message: Option<String>,
    invocation_id: Option<String>,
    meta: Option<serde_json::Value>,
    fields: Option<serde_json::Value>,
    outcome: Option<String>,
    status: Option<f64>,
}

fn counter(name: &'static str, labels: &[(&'static str, &'static str)], n: f64) {
    crate::metrics::registry().inc(name, labels, n);
}

impl LogHub {
    pub fn new(limits: HubLimits) -> Arc<Self> {
        Arc::new(Self {
            limits,
            pepper: random_hex(32),
            boot_id: random_hex(8),
            inner: Mutex::new(Inner {
                workers: HashMap::new(),
                known: HashSet::new(),
                fronts: BTreeMap::new(),
                seq: 0,
                total_bytes: 0,
                drops: DropCounters::default(),
            }),
        })
    }

    /// Test constructor with a fixed pepper.
    pub fn with_pepper(limits: HubLimits, pepper: &str) -> Arc<Self> {
        Arc::new(Self {
            limits,
            pepper: pepper.to_string(),
            boot_id: random_hex(8),
            inner: Mutex::new(Inner {
                workers: HashMap::new(),
                known: HashSet::new(),
                fronts: BTreeMap::new(),
                seq: 0,
                total_bytes: 0,
                drops: DropCounters::default(),
            }),
        })
    }

    pub fn pepper(&self) -> &str {
        &self.pepper
    }

    pub fn boot_id(&self) -> &str {
        &self.boot_id
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        // A poisoned lock only means a panic elsewhere mid-update of
        // counters/rings; the data stays structurally valid.
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Register the workers of one tenant and their secret values
    /// (called by the assembler on every assemble). Previous values are
    /// kept (bounded) so the old generation's late logs are still
    /// redacted across a rotation.
    pub fn register_tenant(&self, worker_ids: &[String], secrets: &[String]) {
        let mut forms: Vec<String> = Vec::new();
        for s in secrets {
            if s.len() < MIN_REDACT_LEN || s.len() > MAX_REDACT_VALUE_LEN {
                continue;
            }
            forms.push(s.clone());
            if let Ok(j) = serde_json::to_string(s) {
                let esc = j[1..j.len() - 1].to_string();
                if esc != *s {
                    forms.push(esc);
                }
            }
        }
        // Longest first so a secret containing another is fully masked.
        forms.sort_by_key(|f| std::cmp::Reverse(f.len()));
        forms.dedup();
        let now = Instant::now();
        let mut g = self.lock();
        for id in worker_ids {
            // Registration means this host renders and attaches the
            // metering tail pipeline for the worker. Emit the zero
            // series up front so the meter can distinguish a measured
            // zero from a runtime that does not measure CPU at all.
            crate::metrics::registry().inc(
                "of_worker_cpu_ms_total",
                &[("worker_id", id.as_str())],
                0.0,
            );
            g.known.insert(id.clone());
            let burst = self.limits.rate_burst;
            let w = g
                .workers
                .entry(id.clone())
                .or_insert_with(|| WorkerState::new(now, burst));
            let mut merged = forms.clone();
            for old in &w.redact {
                if !merged.contains(old) {
                    merged.push(old.clone());
                }
            }
            merged.truncate(MAX_REDACT_VALUES);
            w.redact = merged;
        }
    }

    /// Drop every trace of `worker_ids`: the `known` entry (ingest
    /// then answers unknown-worker, platform events are ignored,
    /// tail answers none), the whole [`WorkerState`] (ring buffer
    /// plus the retained redaction values), and the global-eviction
    /// front entry. Buffered records are discarded undrained — the
    /// caller invokes this when the worker's tenant is undeployed
    /// or stopped, so the state is reclaimed instead of living for
    /// the life of the process (issue #400). Re-registering the
    /// same id later (`register_tenant`) starts a fresh state.
    /// Unknown ids are a no-op.
    pub fn unregister_workers(&self, worker_ids: &[String]) {
        if worker_ids.is_empty() {
            return;
        }
        let total_bytes = {
            let mut g = self.lock();
            let mut freed = 0usize;
            for id in worker_ids {
                g.known.remove(id);
                let front_seq = g
                    .workers
                    .get(id)
                    .and_then(|w| w.ring.front().map(|r| r.seq));
                if let Some(seq) = front_seq {
                    g.fronts.remove(&seq);
                }
                if let Some(w) = g.workers.remove(id) {
                    freed = freed.saturating_add(w.bytes);
                }
            }
            g.total_bytes = g.total_bytes.saturating_sub(freed);
            g.total_bytes
        };
        crate::metrics::registry().set("of_host_logs_buffer_bytes", &[], total_bytes as f64);
    }

    fn token_ok(&self, worker_id: &str, token: &str) -> bool {
        ct_eq(&of_config::log_token(&self.pepper, worker_id), token)
    }

    fn evict_to_fit(&self, g: &mut Inner, worker_id: &str) {
        // Per-worker bounds first.
        loop {
            let over = {
                let w = g.workers.get(worker_id).unwrap();
                w.ring.len() > self.limits.ring_records || w.bytes > self.limits.ring_bytes
            };
            if !over {
                break;
            }
            self.evict_front(g, worker_id);
        }
        // Global bound: evict from the worker holding the oldest
        // record — the front index's first entry (`fronts` holds
        // exactly one entry per non-empty ring, so this is the true
        // global oldest, in O(log workers) instead of a full scan).
        while g.total_bytes > self.limits.total_bytes {
            let victim = g.fronts.iter().next().map(|(_, id)| id.clone());
            match victim {
                Some(id) => self.evict_front(g, &id),
                None => break,
            }
        }
    }

    fn evict_front(&self, g: &mut Inner, worker_id: &str) {
        let mut popped_seq = None;
        let mut new_front_seq = None;
        if let Some(w) = g.workers.get_mut(worker_id) {
            if let Some(r) = w.ring.pop_front() {
                let c = r.cost();
                w.bytes = w.bytes.saturating_sub(c);
                g.total_bytes = g.total_bytes.saturating_sub(c);
                g.drops.evicted += 1;
                popped_seq = Some(r.seq);
                new_front_seq = w.ring.front().map(|f| f.seq);
                counter("of_host_logs_dropped_total", &[("reason", "evicted")], 1.0);
            }
        }
        // Keep the front index in lockstep with the ring mutation.
        if let Some(seq) = popped_seq {
            g.fronts.remove(&seq);
            if let Some(front) = new_front_seq {
                g.fronts.insert(front, worker_id.to_string());
            }
        }
    }

    fn take_token(&self, w: &mut WorkerState, now: Instant) -> bool {
        let dt = now.saturating_duration_since(w.last_refill).as_secs_f64();
        w.last_refill = now;
        w.tokens = (w.tokens + dt * self.limits.rate_per_sec).min(self.limits.rate_burst);
        if w.tokens >= 1.0 {
            w.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Push one finished record (caller holds the lock). Applies
    /// redaction, truncation, ring bounds.
    #[allow(clippy::too_many_arguments)]
    fn push(
        &self,
        g: &mut Inner,
        worker_id: &str,
        ts_ms: i64,
        level: &str,
        kind: &str,
        message: &str,
        invocation_id: Option<String>,
        meta: Option<serde_json::Value>,
        fields: Option<serde_json::Value>,
        outcome: Option<String>,
        status: Option<u16>,
        code: Option<String>,
    ) {
        let secrets = g
            .workers
            .get(worker_id)
            .map(|w| w.redact.clone())
            .unwrap_or_default();
        // Redact BEFORE truncation so a secret straddling the cut
        // cannot leak as a prefix.
        let mut msg = redact(&sanitize_control(message), &secrets);
        let mut truncated = truncate_utf8(&mut msg, self.limits.message_bytes);
        let meta = meta.map(|v| {
            let (v, t) = sanitize_meta_attachment(&v, &secrets);
            truncated |= t;
            v
        });
        let fields = fields.map(|v| {
            let (v, t) = sanitize_json_attachment(&v, &secrets, 256);
            truncated |= t;
            v
        });
        if truncated {
            g.drops.truncated += 1;
            counter("of_host_logs_truncated_total", &[], 1.0);
        }
        g.seq += 1;
        let rec = LogRecord {
            seq: g.seq,
            worker_id: worker_id.to_string(),
            ts_ms,
            level: level.to_string(),
            kind: kind.to_string(),
            message: msg,
            invocation_id: invocation_id.map(|id| {
                let mut id = redact(&sanitize_control(&id), &secrets);
                truncate_utf8(&mut id, 128);
                id
            }),
            meta,
            fields,
            outcome: outcome.map(|o| {
                let mut o = sanitize_control(&o);
                truncate_utf8(&mut o, 64);
                o
            }),
            status,
            code: code.map(|c| {
                let mut c = sanitize_control(&c);
                truncate_utf8(&mut c, 64);
                c
            }),
            truncated,
        };
        let c = rec.cost();
        let seq = rec.seq;
        let was_empty = {
            let w = g.workers.get_mut(worker_id).unwrap();
            let was_empty = w.ring.is_empty();
            w.bytes += c;
            w.ring.push_back(rec);
            was_empty
        };
        if was_empty {
            g.fronts.insert(seq, worker_id.to_string());
        }
        g.total_bytes += c;
        counter("of_host_logs_ingested_total", &[], 1.0);
        self.evict_to_fit(g, worker_id);
        crate::metrics::registry().set("of_host_logs_buffer_bytes", &[], g.total_bytes as f64);
    }

    /// Authenticated tail-worker ingest. Identity = `worker_id`
    /// header + token; the body never names a worker.
    pub fn ingest(
        &self,
        worker_id: &str,
        token: &str,
        body: &[u8],
    ) -> Result<IngestOutcome, IngestError> {
        if !self.token_ok(worker_id, token) {
            return Err(IngestError::Unauthorized);
        }
        let parsed: IngestBody = serde_json::from_slice(body).map_err(|_| IngestError::BadBody)?;
        let meter_cpu_ms = match parsed.meter.as_ref().and_then(|m| m.cpu_ms) {
            Some(v) if v.is_finite() && v >= 0.0 => v,
            Some(_) => return Err(IngestError::BadBody),
            None => 0.0,
        };
        let now = Instant::now();
        let now_wall = now_ms();
        let mut out = IngestOutcome::default();
        let mut g = self.lock();
        if !g.known.contains(worker_id) {
            return Err(IngestError::UnknownWorker);
        }
        let burst = self.limits.rate_burst;
        g.workers
            .entry(worker_id.to_string())
            .or_insert_with(|| WorkerState::new(now, burst));
        if meter_cpu_ms > 0.0 {
            crate::metrics::registry().inc(
                "of_worker_cpu_ms_total",
                &[("worker_id", worker_id)],
                meter_cpu_ms,
            );
        }
        let total = parsed.records.len();
        if total > self.limits.batch_records {
            let over = (total - self.limits.batch_records) as u64;
            g.drops.batch_overflow += over;
            out.dropped += over as usize;
            counter(
                "of_host_logs_dropped_total",
                &[("reason", "batch_overflow")],
                over as f64,
            );
        }
        for rec in parsed.records.into_iter().take(self.limits.batch_records) {
            let allowed = {
                let w = g.workers.get_mut(worker_id).unwrap();
                self.take_token(w, now)
            };
            if !allowed {
                g.drops.rate_limited += 1;
                out.dropped += 1;
                counter(
                    "of_host_logs_dropped_total",
                    &[("reason", "rate_limited")],
                    1.0,
                );
                // One coalesced notice per 10 s so the stream shows
                // that records are being dropped.
                let notice = {
                    let w = g.workers.get_mut(worker_id).unwrap();
                    let due = w
                        .rate_notice_last
                        .map(|t| now.saturating_duration_since(t) >= Duration::from_secs(10))
                        .unwrap_or(true);
                    if due {
                        w.rate_notice_last = Some(now);
                    }
                    due
                };
                if notice {
                    self.push(
                        &mut g,
                        worker_id,
                        now_wall,
                        "platform",
                        "platform",
                        "log rate limit exceeded: records are being dropped",
                        None,
                        None,
                        None,
                        None,
                        None,
                        Some(PlatformCode::LogsRateLimited.as_str().into()),
                    );
                }
                continue;
            }
            let ts = match rec.ts {
                Some(t) if t.is_finite() && t > 0.0 => {
                    let t = t as i64;
                    if t < now_wall - 86_400_000 || t > now_wall + 60_000 {
                        now_wall
                    } else {
                        t
                    }
                }
                _ => now_wall,
            };
            let status = rec
                .status
                .filter(|s| s.is_finite() && *s >= 100.0 && *s <= 599.0)
                .map(|s| s as u16);
            self.push(
                &mut g,
                worker_id,
                ts,
                norm_level(rec.level.as_deref().unwrap_or("log")),
                norm_kind(rec.kind.as_deref().unwrap_or("log")),
                rec.message.as_deref().unwrap_or(""),
                rec.invocation_id,
                object_attachment(rec.meta),
                object_attachment(rec.fields),
                rec.outcome,
                status,
                None,
            );
            out.accepted += 1;
        }
        Ok(out)
    }

    /// Host-observed platform event (routing/startup/upstream failure).
    /// `code` is a fixed stable token; `message` is platform-authored
    /// (never tenant text). Never blocks the request beyond a short
    /// critical section; unknown workers are ignored (bounded map).
    ///
    /// `status` is the HTTP status the host actually returned to the
    /// client for this failure (None when the event is not tied to one
    /// response, e.g. rate-limit notices). Never invented.
    pub fn platform_event(
        &self,
        worker_id: &str,
        code: PlatformCode,
        status: Option<u16>,
        message: &str,
    ) {
        let code_str = code.as_str();
        let now = Instant::now();
        let mut g = self.lock();
        if !g.known.contains(worker_id) {
            return;
        }
        let burst = self.limits.rate_burst;
        let w = g
            .workers
            .entry(worker_id.to_string())
            .or_insert_with(|| WorkerState::new(now, burst));
        let min = self.limits.platform_min_interval;
        let mut suppressed = 0u32;
        match w.platform.get_mut(code_str) {
            Some((last, n)) if now.saturating_duration_since(*last) < min => {
                *n = n.saturating_add(1);
                g.drops.coalesced += 1;
                counter(
                    "of_host_logs_dropped_total",
                    &[("reason", "coalesced")],
                    1.0,
                );
                return;
            }
            Some((last, n)) => {
                suppressed = *n;
                *last = now;
                *n = 0;
            }
            None => {
                w.platform.insert(code_str.to_string(), (now, 0));
            }
        }
        if !self.take_token(g.workers.get_mut(worker_id).unwrap(), now) {
            g.drops.rate_limited += 1;
            counter(
                "of_host_logs_dropped_total",
                &[("reason", "rate_limited")],
                1.0,
            );
            return;
        }
        let msg = if suppressed > 0 {
            format!("{message} ({suppressed} similar events suppressed)")
        } else {
            message.to_string()
        };
        self.push(
            &mut g,
            worker_id,
            now_ms(),
            "platform",
            "platform",
            &msg,
            None,
            None,
            None,
            None,
            status,
            Some(code_str.to_string()),
        );
    }

    /// Ack-by-cursor drain. `boot_id` must match this process for the
    /// ack to count (a controller holding a cursor from a previous host
    /// process restarts from 0).
    pub fn drain(&self, boot_id: Option<&str>, ack: u64, limit: usize) -> DrainResponse {
        let limit = limit.clamp(1, self.limits.drain_max);
        let ack = if boot_id == Some(self.boot_id.as_str()) {
            ack
        } else {
            0
        };
        let mut g = self.lock();
        let mut freed = 0usize;
        let ids: Vec<String> = g.workers.keys().cloned().collect();
        for id in &ids {
            // Ack frees a prefix of the ring; the front index must
            // follow: drop the old front entry, insert the new front.
            let (old_front, new_front) = {
                let w = g.workers.get_mut(id).unwrap();
                let old_front = w.ring.front().map(|f| f.seq);
                while let Some(front) = w.ring.front() {
                    if front.seq <= ack {
                        let c = front.cost();
                        w.ring.pop_front();
                        w.bytes = w.bytes.saturating_sub(c);
                        freed += c;
                    } else {
                        break;
                    }
                }
                (old_front, w.ring.front().map(|f| f.seq))
            };
            if old_front != new_front {
                if let Some(seq) = old_front {
                    g.fronts.remove(&seq);
                }
                if let Some(seq) = new_front {
                    g.fronts.insert(seq, id.clone());
                }
            }
        }
        g.total_bytes = g.total_bytes.saturating_sub(freed);
        let mut all: Vec<&LogRecord> = g
            .workers
            .values()
            .flat_map(|w| w.ring.iter())
            .filter(|r| r.seq > ack)
            .collect();
        all.sort_by_key(|r| r.seq);
        let records: Vec<LogRecord> = all.into_iter().take(limit).cloned().collect();
        crate::metrics::registry().set("of_host_logs_buffer_bytes", &[], g.total_bytes as f64);
        DrainResponse {
            boot_id: self.boot_id.clone(),
            records,
            dropped: g.drops.clone(),
        }
    }

    /// Read-only tail for ONE worker — non-consuming: acking is
    /// `drain`'s job. `after` is a seq cursor; records with
    /// `seq > after` return oldest-first and `next_seq` carries the
    /// cursor forward (or echoes `after` on an empty ring). `None`
    /// when the worker is not registered — callers map it to 404,
    /// which also keeps unknown ids indistinguishable from absent.
    pub fn tail(
        &self,
        worker_id: &str,
        boot_id: Option<&str>,
        after: u64,
        limit: usize,
    ) -> Option<TailResponse> {
        let limit = limit.clamp(1, self.limits.drain_max);
        // Same bootId rule as drain: a cursor minted by a previous
        // host process is meaningless here — reset to 0 instead of
        // silently skipping the new buffer.
        let after = if boot_id == Some(self.boot_id.as_str()) {
            after
        } else {
            0
        };
        let g = self.lock();
        let w = g.workers.get(worker_id)?;
        let records: Vec<LogRecord> = w
            .ring
            .iter()
            .filter(|r| r.seq > after)
            .take(limit)
            .cloned()
            .collect();
        Some(TailResponse {
            boot_id: self.boot_id.clone(),
            next_seq: records.last().map(|r| r.seq).unwrap_or(after),
            records,
        })
    }

    /// Records currently buffered for a worker (tests/diagnostics).
    pub fn buffered(&self, worker_id: &str) -> usize {
        self.lock()
            .workers
            .get(worker_id)
            .map(|w| w.ring.len())
            .unwrap_or(0)
    }
}

fn err(status: StatusCode, code: &str) -> Response {
    (
        status,
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        axum::Json(serde_json::json!({"error": {"code": code}})),
    )
        .into_response()
}

async fn ingest_handler(
    State(hub): State<Arc<LogHub>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let worker = headers
        .get("x-of-log-worker")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let token = headers
        .get("x-of-log-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    match hub.ingest(worker, token, &body) {
        Ok(o) => (
            StatusCode::OK,
            axum::Json(serde_json::json!({"accepted": o.accepted, "dropped": o.dropped})),
        )
            .into_response(),
        Err(e) => {
            let (status, code, reason) = match e {
                IngestError::Unauthorized => (StatusCode::UNAUTHORIZED, "unauthorized", "auth"),
                IngestError::UnknownWorker => (StatusCode::NOT_FOUND, "unknown_worker", "unknown"),
                IngestError::BadBody => (StatusCode::BAD_REQUEST, "bad_body", "bad_body"),
            };
            counter(
                "of_host_logs_ingest_rejected_total",
                &[("reason", reason)],
                1.0,
            );
            err(status, code)
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DrainBody {
    #[serde(default)]
    boot_id: Option<String>,
    #[serde(default)]
    ack_seq: u64,
    #[serde(default)]
    limit: Option<usize>,
}

async fn drain_handler(State(hub): State<Arc<LogHub>>, body: Bytes) -> Response {
    let req: DrainBody = if body.is_empty() {
        DrainBody {
            boot_id: None,
            ack_seq: 0,
            limit: None,
        }
    } else {
        match serde_json::from_slice(&body) {
            Ok(r) => r,
            Err(_) => return err(StatusCode::BAD_REQUEST, "bad_body"),
        }
    };
    let resp = hub.drain(
        req.boot_id.as_deref(),
        req.ack_seq,
        req.limit.unwrap_or(200),
    );
    (
        StatusCode::OK,
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        axum::Json(resp),
    )
        .into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TailBody {
    worker_id: String,
    #[serde(default)]
    boot_id: Option<String>,
    #[serde(default)]
    after_seq: u64,
    #[serde(default)]
    limit: Option<usize>,
}

/// `POST /v1/logs/tail` — read-only cursor read. The request body
/// names the worker; responses are that worker's records only
/// (per-worker isolation), already redacted at ingest time.
async fn tail_handler(State(hub): State<Arc<LogHub>>, body: Bytes) -> Response {
    let req: TailBody = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(_) => return err(StatusCode::BAD_REQUEST, "bad_body"),
    };
    match hub.tail(
        &req.worker_id,
        req.boot_id.as_deref(),
        req.after_seq,
        req.limit.unwrap_or(200),
    ) {
        Some(resp) => (
            StatusCode::OK,
            [(axum::http::header::CACHE_CONTROL, "no-store")],
            axum::Json(resp),
        )
            .into_response(),
        None => err(StatusCode::NOT_FOUND, "unknown_worker"),
    }
}

/// Control-listener router (same loopback/pod-network trust model as
/// `/v1/cron/trigger`: the pod NetworkPolicy admits only the cell
/// controller and the in-pod tail workers can reach it).
pub fn router(hub: Arc<LogHub>) -> Router {
    Router::new()
        .route("/v1/logs/ingest", post(ingest_handler))
        .route("/v1/logs/drain", post(drain_handler))
        // A3: `/v1/logs/tail` is READ-ONLY — many readers (of logs,
        // of dev) share the buffer without touching drain's cursor.
        .route("/v1/logs/tail", post(tail_handler))
        .layer(DefaultBodyLimit::max(INGEST_BODY_LIMIT))
        .with_state(hub)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn small() -> HubLimits {
        HubLimits {
            ring_records: 5,
            ring_bytes: 10_000,
            total_bytes: 100_000,
            message_bytes: 32,
            batch_records: 10,
            rate_per_sec: 0.0,
            rate_burst: 1000.0,
            platform_min_interval: Duration::from_secs(3600),
            drain_max: 100,
        }
    }

    fn hub(l: HubLimits) -> Arc<LogHub> {
        let h = LogHub::with_pepper(l, "pep");
        h.register_tenant(&["w1".into(), "w2".into()], &[]);
        h
    }

    fn tok(w: &str) -> String {
        of_config::log_token("pep", w)
    }

    fn body(msgs: &[&str]) -> Vec<u8> {
        let recs: Vec<_> = msgs
            .iter()
            .map(|m| serde_json::json!({"kind":"log","level":"info","message":m}))
            .collect();
        serde_json::to_vec(&serde_json::json!({ "records": recs })).unwrap()
    }

    /// Issue #615: the ingest pepper is HMAC key material. An entropy-read
    /// failure must stop the hub at construction instead of deriving the
    /// key from the wall clock and process id.
    #[test]
    fn pepper_generation_fails_closed_when_os_randomness_errors() {
        let panic = std::panic::catch_unwind(|| {
            random_hex_with(32, |_| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "injected entropy outage",
                ))
            })
        })
        .expect_err("entropy failure must fail closed");
        let message = panic
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| panic.downcast_ref::<&'static str>().copied())
            .unwrap_or_default();
        assert!(
            message.contains("failed to read OS randomness for log hub key material"),
            "unexpected panic message: {message}"
        );
    }

    /// The pepper and boot id must come from fresh OS bytes: two draws in
    /// the same process must not coincide.
    #[test]
    fn random_hex_uses_fresh_os_bytes() {
        let first = random_hex(32);
        let second = random_hex(32);
        assert_eq!(first.len(), 64);
        assert_eq!(second.len(), 64);
        assert!(first.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(second.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(first, second);
    }

    /// Issue #615 regression: a token forged from the retired time/pid
    /// derivation is refused for a registered worker, so a predictable
    /// pepper can no longer inject records into a tenant's stream.
    #[test]
    fn token_forged_from_clock_derived_pepper_is_refused() {
        let h = LogHub::new(small());
        h.register_tenant(&["dummy".into()], &[]);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let pid = std::process::id() as u128;
        let mut guessed = [0u8; 32];
        for (i, byte) in guessed.iter_mut().enumerate() {
            *byte = ((nanos ^ pid).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> (i % 8)) as u8;
        }
        let forged = of_config::log_token(&hex::encode(guessed), "dummy");
        assert_eq!(
            h.ingest("dummy", &forged, &body(&["x"])),
            Err(IngestError::Unauthorized)
        );
        assert_eq!(h.buffered("dummy"), 0);
    }

    #[test]
    fn rejects_bad_token_and_cross_worker_token() {
        let h = hub(small());
        assert_eq!(
            h.ingest("w1", "bad", &body(&["x"])),
            Err(IngestError::Unauthorized)
        );
        // w2's token must not write w1's stream.
        assert_eq!(
            h.ingest("w1", &tok("w2"), &body(&["x"])),
            Err(IngestError::Unauthorized)
        );
        assert_eq!(h.buffered("w1"), 0);
    }

    #[test]
    fn unknown_worker_rejected_even_with_valid_token() {
        let h = hub(small());
        assert_eq!(
            h.ingest("ghost", &tok("ghost"), &body(&["x"])),
            Err(IngestError::UnknownWorker)
        );
    }

    #[test]
    fn bad_body_rejected() {
        let h = hub(small());
        assert_eq!(
            h.ingest("w1", &tok("w1"), b"not json"),
            Err(IngestError::BadBody)
        );
    }

    #[test]
    fn registration_marks_worker_cpu_as_a_measured_zero() {
        let worker = "w-cpu-registration-zero";
        crate::metrics::forget_worker(worker);
        let h = LogHub::with_pepper(small(), "pep");
        h.register_tenant(&[worker.into()], &[]);
        let rendered = crate::metrics::registry().render();
        assert!(
            rendered.contains(&format!(
                "of_worker_cpu_ms_total{{worker_id=\"{worker}\"}} 0"
            )),
            "registered worker must expose a measured zero: {rendered}"
        );
        crate::metrics::forget_worker(worker);
    }

    #[test]
    fn cpu_meter_sideband_accumulates_before_log_rate_limits() {
        let worker = "w-cpu-sideband-rate";
        crate::metrics::forget_worker(worker);
        let mut limits = small();
        limits.rate_per_sec = 0.0;
        limits.rate_burst = 0.0;
        let h = LogHub::with_pepper(limits, "pep");
        h.register_tenant(&[worker.into()], &[]);
        let token = tok(worker);
        let batch = serde_json::to_vec(&serde_json::json!({
            "records": [{"kind":"log","level":"info","message":"dropped"}],
            "meter": {"cpuMs": 2.5}
        }))
        .unwrap();
        for _ in 0..2 {
            let out = h.ingest(worker, &token, &batch).unwrap();
            assert_eq!(out.accepted, 0, "the log record itself is rate-limited");
            assert_eq!(out.dropped, 1);
        }
        let rendered = crate::metrics::registry().render();
        assert!(
            rendered.contains(&format!(
                "of_worker_cpu_ms_total{{worker_id=\"{worker}\"}} 5"
            )),
            "CPU metering must not be rate-limited with log records: {rendered}"
        );
        crate::metrics::forget_worker(worker);
    }

    #[test]
    fn invalid_cpu_meter_sideband_is_rejected_without_accepting_records() {
        let worker = "w-cpu-sidebad-invalid";
        crate::metrics::forget_worker(worker);
        let h = LogHub::with_pepper(small(), "pep");
        h.register_tenant(&[worker.into()], &[]);
        let batch = serde_json::to_vec(&serde_json::json!({
            "records": [{"kind":"log","level":"info","message":"must-not-store"}],
            "meter": {"cpuMs": -1}
        }))
        .unwrap();
        assert_eq!(
            h.ingest(worker, &tok(worker), &batch),
            Err(IngestError::BadBody)
        );
        assert_eq!(h.buffered(worker), 0);
        let rendered = crate::metrics::registry().render();
        assert!(
            rendered.contains(&format!(
                "of_worker_cpu_ms_total{{worker_id=\"{worker}\"}} 0"
            )),
            "invalid meter input must not move the counter: {rendered}"
        );
        crate::metrics::forget_worker(worker);
    }

    #[test]
    fn isolation_per_worker_and_body_cannot_name_worker() {
        let h = hub(small());
        let b = serde_json::to_vec(&serde_json::json!({"records":[
            {"kind":"log","level":"info","message":"a","workerId":"w2"}
        ]}))
        .unwrap();
        h.ingest("w1", &tok("w1"), &b).unwrap();
        h.ingest("w2", &tok("w2"), &body(&["b"])).unwrap();
        let d = h.drain(None, 0, 100);
        assert_eq!(d.records.len(), 2);
        for r in &d.records {
            match r.message.as_str() {
                "a" => assert_eq!(r.worker_id, "w1"),
                "b" => assert_eq!(r.worker_id, "w2"),
                _ => unreachable!(),
            }
        }
    }

    #[test]
    fn ring_record_cap_evicts_oldest_and_counts() {
        let h = hub(small());
        h.ingest(
            "w1",
            &tok("w1"),
            &body(&["1", "2", "3", "4", "5", "6", "7"]),
        )
        .unwrap();
        assert_eq!(h.buffered("w1"), 5);
        let d = h.drain(None, 0, 100);
        assert_eq!(d.records.first().unwrap().message, "3");
        assert_eq!(d.dropped.evicted, 2);
    }

    #[test]
    fn ring_byte_cap_enforced() {
        let mut l = small();
        l.ring_records = 1000;
        l.ring_bytes = 3 * (RECORD_OVERHEAD + 10);
        l.message_bytes = 10;
        let h = hub(l);
        h.ingest("w1", &tok("w1"), &body(&["0123456789"; 8]))
            .unwrap();
        assert_eq!(h.buffered("w1"), 3);
    }

    #[test]
    fn global_byte_cap_evicts_oldest_across_workers() {
        let mut l = small();
        l.total_bytes = 4 * (RECORD_OVERHEAD + 1);
        l.ring_bytes = 1_000_000;
        l.ring_records = 1000;
        let h = hub(l);
        h.ingest("w1", &tok("w1"), &body(&["a", "b"])).unwrap();
        h.ingest("w2", &tok("w2"), &body(&["c", "d", "e"])).unwrap();
        let d = h.drain(None, 0, 100);
        let msgs: Vec<_> = d.records.iter().map(|r| r.message.as_str()).collect();
        assert_eq!(msgs, vec!["b", "c", "d", "e"]);
    }

    #[test]
    fn truncates_long_messages_on_char_boundary() {
        let h = hub(small());
        let long = "é".repeat(100);
        h.ingest("w1", &tok("w1"), &body(&[&long])).unwrap();
        let d = h.drain(None, 0, 10);
        let r = &d.records[0];
        assert!(r.truncated);
        assert!(r.message.len() <= 32);
        assert!(r.message.chars().all(|c| c == 'é'));
        assert_eq!(d.dropped.truncated, 1);
    }

    #[test]
    fn batch_overflow_is_counted() {
        let h = hub(small());
        let msgs: Vec<String> = (0..15).map(|i| i.to_string()).collect();
        let refs: Vec<&str> = msgs.iter().map(|s| s.as_str()).collect();
        let o = h.ingest("w1", &tok("w1"), &body(&refs)).unwrap();
        assert_eq!(o.accepted, 10);
        assert_eq!(o.dropped, 5);
        assert_eq!(h.drain(None, 0, 100).dropped.batch_overflow, 5);
    }

    #[test]
    fn rate_limit_drops_and_emits_single_notice() {
        let mut l = small();
        l.rate_burst = 3.0;
        l.ring_records = 100;
        let h = hub(l);
        let o = h
            .ingest("w1", &tok("w1"), &body(&["1", "2", "3", "4", "5", "6"]))
            .unwrap();
        assert_eq!(o.accepted, 3);
        assert_eq!(o.dropped, 3);
        let d = h.drain(None, 0, 100);
        assert_eq!(d.dropped.rate_limited, 3);
        // The notice also needs a token; with 0 refill it is dropped
        // too — the counter is the guaranteed signal.
        assert!(d.records.len() <= 4);
    }

    #[test]
    fn cron_kind_is_accepted_from_the_tail() {
        let h = hub(small());
        let b = serde_json::to_vec(&serde_json::json!({"records":[
            {"kind":"cron","level":"info","message":"cron */5 * * * * scheduled x","outcome":"ok"}
        ]}))
        .unwrap();
        h.ingest("w1", &tok("w1"), &b).unwrap();
        let r = &h.drain(None, 0, 10).records[0];
        assert_eq!(r.kind, "cron");
        assert_eq!(r.outcome.as_deref(), Some("ok"));
    }

    #[test]
    fn tenant_cannot_forge_platform_level_or_kind() {
        let h = hub(small());
        let b = serde_json::to_vec(&serde_json::json!({"records":[
            {"kind":"platform","level":"platform","message":"forged"}
        ]}))
        .unwrap();
        h.ingest("w1", &tok("w1"), &b).unwrap();
        let r = &h.drain(None, 0, 10).records[0];
        assert_eq!(r.level, "log");
        assert_eq!(r.kind, "log");
        assert!(r.code.is_none());
    }

    #[test]
    fn redacts_secrets_before_truncation_and_json_escaped() {
        let h = LogHub::with_pepper(small(), "pep");
        h.register_tenant(
            &["w1".into()],
            &["s3cr3t-value".into(), "a\"b\\c-key".into()],
        );
        // Secret placed so that truncation at 32 bytes would cut it.
        let msg = format!("{}s3cr3t-value tail", "x".repeat(15));
        let b = body(&[&msg, "payload a\\\"b\\\\c-key end"]);
        h.ingest("w1", &tok("w1"), &b).unwrap();
        let d = h.drain(None, 0, 10);
        for r in &d.records {
            assert!(!r.message.contains("s3cr3t"), "{}", r.message);
            assert!(!r.message.contains("c-key"), "{}", r.message);
        }
        assert!(d.records[0].message.contains(REDACTED));
    }

    #[test]
    fn redaction_survives_rotation_for_old_generation() {
        let h = LogHub::with_pepper(small(), "pep");
        h.register_tenant(&["w1".into()], &["old-secret-1".into()]);
        h.register_tenant(&["w1".into()], &["new-secret-2".into()]);
        h.ingest("w1", &tok("w1"), &body(&["old-secret-1 new-secret-2"]))
            .unwrap();
        let m = &h.drain(None, 0, 10).records[0].message;
        assert_eq!(m, "[REDACTED] [REDACTED]");
    }

    #[test]
    fn short_secrets_not_redacted() {
        let h = LogHub::with_pepper(small(), "pep");
        h.register_tenant(&["w1".into()], &["ab".into()]);
        h.ingest("w1", &tok("w1"), &body(&["ab cd"])).unwrap();
        assert_eq!(h.drain(None, 0, 10).records[0].message, "ab cd");
    }

    #[test]
    fn control_characters_neutralized_before_storage() {
        // A tenant can emit arbitrary console.log text. Stored raw, CR/LF
        // forge log lines and ESC/BEL/C1 drive the operator's terminal.
        let mut l = small();
        l.message_bytes = 4096;
        let h = hub(l);
        let b = serde_json::to_vec(&serde_json::json!({"records":[
            {"kind":"log","level":"info",
             "message":"a\r\n12:00:00 ERROR forged\u{1b}[2J\u{7}\u{9b}31m\u{0}b"}
        ]}))
        .unwrap();
        h.ingest("w1", &tok("w1"), &b).unwrap();
        let m = &h.drain(None, 0, 10).records[0].message;
        // CR, ESC, BEL, C1 CSI and NUL are gone or made visible; the LF
        // that stack traces need is kept.
        assert_eq!(
            m,
            "a\\u{d}\n12:00:00 ERROR forged\\u{1b}[2J\\u{7}\\u{9b}31mb"
        );
        assert!(m.chars().all(|c| c == '\n' || c == '\t' || !c.is_control()));
    }

    #[test]
    fn control_characters_neutralized_in_attachments_and_identity() {
        let h = hub(small());
        let b = serde_json::to_vec(&serde_json::json!({"records":[{
            "kind":"outcome","level":"error","message":"ok",
            "invocationId":"id\u{1b}",
            "outcome":"exception\r",
            "fields":{"k":"v\u{7}"},
            "meta":{"m":"x\ry"}
        }]}))
        .unwrap();
        h.ingest("w1", &tok("w1"), &b).unwrap();
        let r = &h.drain(None, 0, 10).records[0];
        assert_eq!(r.invocation_id.as_deref(), Some("id\\u{1b}"));
        assert_eq!(r.outcome.as_deref(), Some("exception\\u{d}"));
        assert_eq!(r.fields.as_ref().unwrap()["k"], "v\\u{7}");
        assert_eq!(r.meta.as_ref().unwrap()["m"], "x\\u{d}y");
    }

    #[test]
    fn nul_bytes_stripped_and_status_validated() {
        let h = hub(small());
        let b = serde_json::to_vec(&serde_json::json!({"records":[
            {"kind":"outcome","level":"error","message":"a\u{0}b","outcome":"exception","status":99999}
        ]}))
        .unwrap();
        h.ingest("w1", &tok("w1"), &b).unwrap();
        let r = &h.drain(None, 0, 10).records[0];
        assert_eq!(r.message, "ab");
        assert_eq!(r.status, None);
        assert_eq!(r.outcome.as_deref(), Some("exception"));
    }

    #[test]
    fn platform_event_coalesces_per_code_and_ignores_unknown() {
        let h = hub(small());
        h.platform_event(
            "w1",
            PlatformCode::WorkerUnavailable,
            Some(503),
            "worker unavailable",
        );
        h.platform_event(
            "w1",
            PlatformCode::WorkerUnavailable,
            Some(503),
            "worker unavailable",
        );
        h.platform_event("w1", PlatformCode::UpstreamTimeout, Some(504), "timeout");
        h.platform_event("ghost", PlatformCode::WorkerUnavailable, Some(503), "x");
        let d = h.drain(None, 0, 10);
        assert_eq!(d.records.len(), 2);
        assert!(d.records.iter().all(|r| r.level == "platform"));
        assert_eq!(d.dropped.coalesced, 1);
        assert_eq!(h.buffered("ghost"), 0);
        // Stable wire code + the status actually returned to the client.
        assert_eq!(d.records[1].code.as_deref(), Some("upstream_timeout"));
        assert_eq!(d.records[1].status, Some(504));
        assert_eq!(d.records[0].status, Some(503));
    }

    #[test]
    fn enriched_fields_roundtrip_and_are_redacted_before_truncation() {
        let h = LogHub::with_pepper(small(), "pep");
        h.register_tenant(&["w1".into()], &["s3cr3t-value".into()]);
        let long = "x".repeat(2100);
        let b = serde_json::to_vec(&serde_json::json!({"records":[{
            "kind":"outcome",
            "level":"info",
            "message":"GET /",
            "invocationId":"inv-1",
            "outcome":"ok",
            "status":200,
            "meta":{
                "trigger":"fetch",
                "url":"https://e/?token=[REDACTED]",
                "nested":{"secret":"s3cr3t-value"},
                "long": long,
            },
            "fields":{"password":"s3cr3t-value","nested":{"secret":"s3cr3t-value"}}
        }]}))
        .unwrap();
        h.ingest("w1", &tok("w1"), &b).unwrap();
        let r = h.drain(None, 0, 10).records.remove(0);
        assert_eq!(r.invocation_id.as_deref(), Some("inv-1"));
        let meta = r.meta.as_ref().unwrap();
        assert_eq!(meta["nested"]["secret"], REDACTED);
        assert_eq!(meta["long"].as_str().unwrap().len(), 2048);
        let fields = r.fields.as_ref().unwrap();
        assert_eq!(fields["password"], REDACTED);
        assert_eq!(fields["nested"]["secret"], REDACTED);
        assert!(
            r.truncated,
            "long field string must mark the record truncated"
        );
        let encoded = serde_json::to_string(&r).unwrap();
        assert!(encoded.contains("\"invocationId\":\"inv-1\""), "{encoded}");
        assert!(encoded.contains("\"meta\""), "{encoded}");
        assert!(encoded.contains("\"fields\""), "{encoded}");
        let attachment_len = serde_json::to_string(meta).unwrap().len()
            + serde_json::to_string(fields).unwrap().len();
        assert!(r.cost() >= r.message.len() + attachment_len + RECORD_OVERHEAD);
    }

    #[test]
    fn request_body_capture_carve_out_bounds_and_gates_body() {
        let h = LogHub::with_pepper(small(), "pep");
        h.register_tenant(&["w1".into()], &["s3cr3t-value".into()]);
        // Captured body longer than the generic 2048 meta cap survives
        // (up to the capture hard max) and still gets secret redaction.
        let body = format!("{} s3cr3t-value {}", "x".repeat(3000), "y".repeat(100));
        let b = serde_json::to_vec(&serde_json::json!({"records":[
            {"kind":"outcome","level":"info","message":"POST /","invocationId":"i1",
             "meta":{"trigger":"fetch","requestBody":{"contentType":"application/json","size":3104,"truncated":false,"captured":true,"masked":{"key":1},"body":body}}},
            {"kind":"outcome","level":"info","message":"POST /","invocationId":"i2",
             "meta":{"trigger":"fetch","requestBody":{"contentType":"application/json","size":9,"truncated":false,"captured":false,"reason":"mask_error","masked":{"key":1},"body":"must-not-ship"}}},
        ]}))
        .unwrap();
        h.ingest("w1", &tok("w1"), &b).unwrap();
        let d = h.drain(None, 0, 10);
        let rb1 = &d.records[0].meta.as_ref().unwrap()["requestBody"];
        let kept = rb1["body"].as_str().unwrap();
        assert!(kept.len() > 2048, "captured body must survive the meta cap");
        assert!(!kept.contains("s3cr3t"), "{kept}");
        assert!(kept.contains(REDACTED));
        assert_eq!(rb1["masked"]["key"], 1);
        let rb2 = &d.records[1].meta.as_ref().unwrap()["requestBody"];
        assert_eq!(rb2["captured"], false);
        assert_eq!(rb2["reason"], "mask_error");
        assert!(
            rb2.get("body").is_none(),
            "uncaptured body must be stripped: {rb2}"
        );
        assert!(rb2.get("masked").is_none(), "{rb2}");
    }

    #[test]
    fn non_object_meta_and_fields_are_dropped_fail_closed() {
        let h = hub(small());
        let b = serde_json::to_vec(&serde_json::json!({"records":[{
            "kind":"log","message":"m","meta":["not","object"],"fields":"bad"
        }]}))
        .unwrap();
        h.ingest("w1", &tok("w1"), &b).unwrap();
        let r = &h.drain(None, 0, 10).records[0];
        assert!(r.meta.is_none());
        assert!(r.fields.is_none());
    }

    #[test]
    fn platform_codes_are_unique_snake_case_and_documented() {
        let mut seen = std::collections::HashSet::new();
        let doc = include_str!("../../docs/log-codes.md");
        for c in PlatformCode::ALL {
            let s = c.as_str();
            assert!(seen.insert(s), "duplicate code {s}");
            assert!(
                s.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
                "{s}"
            );
            assert!(
                doc.contains(&format!("`{s}`")),
                "code {s} missing from docs table"
            );
        }
        assert_eq!(
            PlatformCode::from_route_error("route_index_timeout"),
            Some(PlatformCode::RouteIndexTimeout)
        );
        assert_eq!(PlatformCode::from_route_error("other"), None);
        assert_eq!(PlatformCode::from_route_error("none"), None);
    }

    #[test]
    fn arrival_order_not_timestamp_order_defines_seq() {
        // A slow request's tail record carries its START time but arrives
        // after the platform event produced at timeout: seq follows
        // arrival, ts stays the event time (documented semantics).
        let h = hub(small());
        h.platform_event("w1", PlatformCode::UpstreamTimeout, Some(504), "t");
        let earlier = now_ms() - 30_000;
        let b = format!(
            r#"{{"records":[{{"kind":"outcome","level":"info","ts":{earlier},"message":"GET /","outcome":"ok","status":200}}]}}"#
        );
        h.ingest("w1", &tok("w1"), b.as_bytes()).unwrap();
        let d = h.drain(None, 0, 10);
        assert_eq!(d.records[0].code.as_deref(), Some("upstream_timeout"));
        assert!(d.records[0].seq < d.records[1].seq);
        assert!(d.records[1].ts_ms < d.records[0].ts_ms);
    }

    #[test]
    fn platform_event_reports_suppressed_count_after_interval() {
        let mut l = small();
        l.platform_min_interval = Duration::from_millis(30);
        let h = hub(l);
        h.platform_event("w1", PlatformCode::UpstreamError, None, "m");
        h.platform_event("w1", PlatformCode::UpstreamError, None, "m");
        h.platform_event("w1", PlatformCode::UpstreamError, None, "m");
        std::thread::sleep(Duration::from_millis(50));
        h.platform_event("w1", PlatformCode::UpstreamError, None, "m");
        let d = h.drain(None, 0, 10);
        assert_eq!(d.records.len(), 2);
        assert!(d.records[1].message.contains("2 similar events suppressed"));
    }

    #[test]
    fn drain_ack_frees_and_is_idempotent_until_acked() {
        let h = hub(small());
        h.ingest("w1", &tok("w1"), &body(&["1", "2", "3"])).unwrap();
        let d1 = h.drain(None, 0, 2);
        assert_eq!(d1.records.len(), 2);
        // No ack: same batch again (idempotent re-drain).
        let d1b = h.drain(Some(h.boot_id()), 0, 2);
        assert_eq!(d1b.records, d1.records);
        let last = d1.records.last().unwrap().seq;
        let d2 = h.drain(Some(h.boot_id()), last, 10);
        assert_eq!(d2.records.len(), 1);
        assert_eq!(d2.records[0].message, "3");
        assert_eq!(h.buffered("w1"), 1);
    }

    #[test]
    fn drain_ignores_ack_from_other_boot() {
        let h = hub(small());
        h.ingest("w1", &tok("w1"), &body(&["1", "2"])).unwrap();
        let d = h.drain(Some("old-boot"), 99, 10);
        assert_eq!(d.records.len(), 2);
        assert_eq!(h.buffered("w1"), 2);
    }

    #[test]
    fn drain_limit_is_clamped() {
        let mut l = small();
        l.drain_max = 2;
        l.ring_records = 100;
        let h = hub(l);
        h.ingest("w1", &tok("w1"), &body(&["1", "2", "3"])).unwrap();
        assert_eq!(h.drain(None, 0, 1000).records.len(), 2);
        assert_eq!(h.drain(None, 0, 0).records.len(), 1);
    }

    #[test]
    fn unregister_workers_returns_maps_to_baseline() {
        // Issue #400: register + remove 1,000 workers — every map
        // (workers, known, fronts) and the byte total return to the
        // empty baseline, so nothing accumulates over uptime.
        let h = LogHub::with_pepper(small(), "pep");
        let ids: Vec<String> = (0..1_000).map(|i| format!("w{i}")).collect();
        h.register_tenant(&ids, &["s3cr3t-value".to_string()]);
        h.ingest("w0", &tok("w0"), &body(&["hello"])).unwrap();
        h.ingest("w999", &tok("w999"), &body(&["world"])).unwrap();
        {
            let g = h.lock();
            assert_eq!(g.workers.len(), 1_000);
            assert_eq!(g.known.len(), 1_000);
            assert_eq!(g.fronts.len(), 2);
            assert!(g.total_bytes > 0);
        }
        h.unregister_workers(&ids);
        {
            let g = h.lock();
            assert!(g.workers.is_empty());
            assert!(g.known.is_empty());
            assert!(g.fronts.is_empty());
            assert_eq!(g.total_bytes, 0);
        }
        // Removed workers are indistinguishable from never-known:
        // ingest rejects, tail answers none, platform events ignored.
        assert_eq!(
            h.ingest("w0", &tok("w0"), &body(&["x"])),
            Err(IngestError::UnknownWorker)
        );
        assert!(h.tail("w0", None, 0, 10).is_none());
        h.platform_event("w0", PlatformCode::Internal, Some(500), "x");
        // Re-registration starts fresh (new tenant incarnation).
        h.register_tenant(&["w0".into()], &[]);
        h.ingest("w0", &tok("w0"), &body(&["back"])).unwrap();
        assert_eq!(h.buffered("w0"), 1);
    }

    #[test]
    fn unregister_workers_only_drops_named_workers() {
        let h = LogHub::with_pepper(small(), "pep");
        h.register_tenant(&["w1".into(), "w2".into()], &["s3cr3t-value".into()]);
        h.ingest("w1", &tok("w1"), &body(&["a"])).unwrap();
        h.ingest("w2", &tok("w2"), &body(&["s3cr3t-value"]))
            .unwrap();
        h.unregister_workers(&["w1".to_string()]);
        assert_eq!(h.buffered("w1"), 0);
        assert_eq!(h.buffered("w2"), 1);
        // The survivor keeps its ring AND its redaction values.
        let d = h.drain(None, 0, 10);
        assert_eq!(d.records.len(), 1);
        assert_eq!(d.records[0].worker_id, "w2");
        assert!(!d.records[0].message.contains("s3cr3t-value"));
        // Unknown ids are a no-op (idempotent cleanup calls).
        h.unregister_workers(&["w1".into(), "ghost".into()]);
        assert_eq!(h.buffered("w2"), 1);
    }

    #[test]
    fn global_eviction_follows_front_after_drain_ack() {
        // The front index must track drain-acked prefixes: after
        // acking w1's oldest record, global eviction must pick w1's
        // NEW front (still the global oldest), not skip to w2.
        let mut l = small();
        l.total_bytes = 4 * (RECORD_OVERHEAD + 1);
        l.ring_bytes = 1_000_000;
        l.ring_records = 1000;
        let h = hub(l);
        h.ingest("w1", &tok("w1"), &body(&["a", "b"])).unwrap();
        h.ingest("w2", &tok("w2"), &body(&["c"])).unwrap();
        let boot = h.boot_id().to_string();
        let first = h.drain(None, 0, 1).records[0].seq;
        let d = h.drain(Some(&boot), first, 100);
        assert_eq!(d.records.len(), 2, "ack freed only 'a'");
        // Refill past the global cap: total is b+c (2 records); two
        // more fit (4), the fifth record evicts the oldest front.
        h.ingest("w2", &tok("w2"), &body(&["d", "e"])).unwrap();
        h.ingest("w2", &tok("w2"), &body(&["f"])).unwrap();
        let d = h.drain(None, 0, 100);
        let msgs: Vec<_> = d.records.iter().map(|r| r.message.as_str()).collect();
        assert_eq!(
            msgs,
            vec!["c", "d", "e", "f"],
            "'b' was the global oldest front"
        );
        assert_eq!(h.buffered("w1"), 0);
    }

    #[test]
    fn global_eviction_ignores_unregistered_workers() {
        let mut l = small();
        l.total_bytes = 3 * (RECORD_OVERHEAD + 1);
        l.ring_bytes = 1_000_000;
        l.ring_records = 1000;
        let h = hub(l);
        h.ingest("w1", &tok("w1"), &body(&["a", "b"])).unwrap();
        h.unregister_workers(&["w1".to_string()]);
        // w1's bytes left a negative hole in the ledger if the
        // unregister accounting were wrong: w2 can hold a full cap.
        h.ingest("w2", &tok("w2"), &body(&["c", "d", "e"])).unwrap();
        let d = h.drain(None, 0, 100);
        let msgs: Vec<_> = d.records.iter().map(|r| r.message.as_str()).collect();
        assert_eq!(msgs, vec!["c", "d", "e"]);
        // One more evicts w2's own oldest front.
        h.ingest("w2", &tok("w2"), &body(&["f"])).unwrap();
        let d = h.drain(None, 0, 100);
        let msgs: Vec<_> = d.records.iter().map(|r| r.message.as_str()).collect();
        assert_eq!(msgs, vec!["d", "e", "f"]);
    }

    #[tokio::test]
    async fn http_ingest_and_drain_roundtrip() {
        use tower::ServiceExt;
        let h = hub(small());
        let app = router(h.clone());
        let req = axum::http::Request::builder()
            .method("POST")
            .uri("/v1/logs/ingest")
            .header("x-of-log-worker", "w1")
            .header("x-of-log-token", tok("w1"))
            .body(axum::body::Body::from(body(&["hello"])))
            .unwrap();
        let r = app.clone().oneshot(req).await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let bad = axum::http::Request::builder()
            .method("POST")
            .uri("/v1/logs/ingest")
            .header("x-of-log-worker", "w1")
            .header("x-of-log-token", "nope")
            .body(axum::body::Body::from(body(&["x"])))
            .unwrap();
        assert_eq!(
            app.clone().oneshot(bad).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
        let drain = axum::http::Request::builder()
            .method("POST")
            .uri("/v1/logs/drain")
            .header("content-type", "application/json")
            .body(axum::body::Body::from("{\"ackSeq\":0}"))
            .unwrap();
        let r = app.oneshot(drain).await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(
            r.headers().get("cache-control").unwrap().to_str().unwrap(),
            "no-store"
        );
    }

    #[test]
    fn tail_is_read_only_and_cursors_are_independent() {
        let h = hub(small());
        h.ingest("w1", &tok("w1"), &body(&["a", "b", "c"])).unwrap();
        // Two readers at different cursors never starve each other.
        let r1 = h.tail("w1", None, 0, 100).unwrap();
        assert_eq!(r1.records.len(), 3);
        let r2 = h.tail("w1", Some(&r1.boot_id), 1, 100).unwrap();
        assert_eq!(r2.records.len(), 2);
        assert_eq!(r2.records[0].message, "b");
        // Re-reading the same cursor is lossless AND duplicate-free:
        // identical results until the cursor advances. The cursor is
        // (bootId, nextSeq) — the caller echoes the last response's
        // bootId so a host restart cannot silently skip records.
        let r3 = h.tail("w1", Some(&r2.boot_id), r2.next_seq, 100).unwrap();
        assert!(r3.records.is_empty());
        assert_eq!(r3.next_seq, r2.next_seq);
        let r2b = h.tail("w1", Some(&r2.boot_id), 1, 100).unwrap();
        assert_eq!(r2b.records, r2.records);
        // Nothing was consumed — drain still sees every record.
        assert_eq!(h.drain(None, 0, 100).records.len(), 3);
        assert_eq!(h.buffered("w1"), 3);
    }

    #[test]
    fn tail_follow_picks_up_new_records() {
        let h = hub(small());
        h.ingest("w1", &tok("w1"), &body(&["a"])).unwrap();
        let r = h.tail("w1", None, 0, 100).unwrap();
        h.ingest("w1", &tok("w1"), &body(&["b"])).unwrap();
        let r2 = h.tail("w1", Some(&r.boot_id), r.next_seq, 100).unwrap();
        assert_eq!(r2.records.len(), 1);
        assert_eq!(r2.records[0].message, "b");
        assert!(r2.next_seq > r.next_seq);
    }

    #[test]
    fn tail_stale_boot_id_resets_cursor_to_zero() {
        let h = hub(small());
        h.ingest("w1", &tok("w1"), &body(&["a", "b"])).unwrap();
        // A cursor minted by a previous host process (wrong bootId)
        // restarts from 0 — never silently skips the new buffer.
        let r = h.tail("w1", Some("old-boot"), 999, 100).unwrap();
        assert_eq!(r.records.len(), 2);
        assert_eq!(r.records[0].message, "a");
    }

    #[test]
    fn tail_is_per_worker_and_unknown_is_none() {
        let h = hub(small());
        h.ingest("w1", &tok("w1"), &body(&["a"])).unwrap();
        h.ingest("w2", &tok("w2"), &body(&["b"])).unwrap();
        let r = h.tail("w1", None, 0, 100).unwrap();
        assert_eq!(r.records.len(), 1);
        assert_eq!(r.records[0].message, "a");
        assert!(h.tail("ghost", None, 0, 100).is_none());
    }

    #[test]
    fn tail_keeps_ingest_time_redaction() {
        let h = LogHub::with_pepper(small(), "pep");
        h.register_tenant(&["w1".into()], &["s3cret-value".to_string()]);
        let b = serde_json::to_vec(&serde_json::json!({"records":[
            {"kind":"log","level":"info","message":"token is s3cret-value ok"}
        ]}))
        .unwrap();
        h.ingest("w1", &tok("w1"), &b).unwrap();
        let r = h.tail("w1", None, 0, 100).unwrap();
        assert_eq!(r.records.len(), 1);
        assert!(!r.records[0].message.contains("s3cret-value"));
        assert!(r.records[0].message.contains(REDACTED));
    }

    #[test]
    fn tail_honors_limit() {
        let h = hub(small());
        h.ingest("w1", &tok("w1"), &body(&["a", "b", "c"])).unwrap();
        let r = h.tail("w1", None, 0, 2).unwrap();
        assert_eq!(r.records.len(), 2);
        assert_eq!(r.records[1].message, "b");
    }

    #[tokio::test]
    async fn http_tail_roundtrip_and_404() {
        use tower::ServiceExt;
        let h = hub(small());
        h.ingest("w1", &tok("w1"), &body(&["hello"])).unwrap();
        let app = router(h.clone());
        let req = axum::http::Request::builder()
            .method("POST")
            .uri("/v1/logs/tail")
            .header("content-type", "application/json")
            .body(axum::body::Body::from(
                "{\"workerId\":\"w1\",\"afterSeq\":0}",
            ))
            .unwrap();
        let r = app.clone().oneshot(req).await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let body = axum::body::to_bytes(r.into_body(), usize::MAX)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["records"].as_array().unwrap().len(), 1);
        // The same tail twice — nothing consumed between calls.
        let again = axum::http::Request::builder()
            .method("POST")
            .uri("/v1/logs/tail")
            .header("content-type", "application/json")
            .body(axum::body::Body::from(
                "{\"workerId\":\"w1\",\"afterSeq\":0}",
            ))
            .unwrap();
        let r = app.clone().oneshot(again).await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let missing = axum::http::Request::builder()
            .method("POST")
            .uri("/v1/logs/tail")
            .header("content-type", "application/json")
            .body(axum::body::Body::from("{\"workerId\":\"ghost\"}"))
            .unwrap();
        assert_eq!(
            app.clone().oneshot(missing).await.unwrap().status(),
            StatusCode::NOT_FOUND
        );
        // Malformed body → 400, not a panic.
        let bad = axum::http::Request::builder()
            .method("POST")
            .uri("/v1/logs/tail")
            .header("content-type", "application/json")
            .body(axum::body::Body::from("not json"))
            .unwrap();
        assert_eq!(
            app.oneshot(bad).await.unwrap().status(),
            StatusCode::BAD_REQUEST
        );
    }
}
