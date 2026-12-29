//! Periodic cell report: the runtime-side collection that turns pod
//! Prometheus exposition + data-plane stats + class-directory instance files
//! into one wire document for the control plane.
//!
//! Design:
//! - **One push per tick**, containing every pod's *deltas* since the previous
//!   scrape plus cell-wide resource stats. Counters are differenced here so the
//!   control plane never has to guess a reset; a newly seen series after the
//!   first sample contributes `0` (its baseline is unknown), never a fake burst.
//! - **Fail soft**: one broken pod/data-plane/class dir only adds an entry to
//!   `errors`; the rest of the report is still pushed. The next tick retries.
//! - **Bounded**: response bodies, per-class instance lists and the whole
//!   report are capped; bad input never panics.
//!
//! The wire shape is mirrored by `plane/src/routes.ts` and
//! `apps/console/app/pages/kit/api.vue`; see `fixtures/of-wire/cell-report.json`.

use crate::alarm_index::{AlarmClass, AlarmIndex, AlarmObservation, AlarmSnapshot};
use crate::assign::PodAssignment;
use crate::control_auth::ControlAuth;
use crate::token::{IntoTokenProvider, SharedTokenProvider};
use serde::{Deserialize, Serialize};
use snapshot_protocol::compute_desired::{BindingDesired, ComputeDesired};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

pub use crate::report_queue::{OfQueueMetrics, QueueStats};

/// Bumped when the wire shape changes incompatibly.
pub const REPORT_SCHEMA_VERSION: u32 = 1;
/// Hard cap on one pod `/metrics` body.
pub const MAX_SCRAPE_BYTES: usize = 4 * 1024 * 1024;
/// Hard cap on one instance response (the host caps its own scan).
pub const MAX_INSTANCE_BYTES: usize = 4 * 1024 * 1024;
/// Instances retained per class in the report (the API can show `truncated`).
pub const MAX_INSTANCES_PER_CLASS: usize = 1000;
/// Total instance entries across every class in one report. A cell with many
/// classes must not build an 8 MiB+ document (the push would be lost).
pub const MAX_TOTAL_INSTANCES: usize = 5000;
/// Table names retained per D1 database (the count stays exact).
pub const MAX_TABLES_PER_DB: usize = 500;
/// Total table names across every D1 database in one report.
pub const MAX_TOTAL_TABLES: usize = 5000;
/// Error strings carried in a report / returned by a tick (the plane caps
/// each at 512 chars; an unbounded error list would fail schema validation).
pub const MAX_REPORT_ERRORS: usize = 500;
pub const MAX_ERROR_CHARS: usize = 512;
/// Hard cap on the report body pushed to the control plane.
pub const MAX_REPORT_BYTES: usize = 8 * 1024 * 1024;
/// Bounded drain of a push response body (diagnostic only): past this
/// many bytes the response is dropped unread instead of being buffered.
const MAX_PUSH_DRAIN_BYTES: usize = 64 * 1024;
/// How long a host trusts one alarm gate before treating DO sleep as unsafe.
pub const ALARM_GATE_TTL_MS: u64 = 90_000;
/// An alarm due inside this window keeps the tenant resident, covering the
/// wake loop period + scan/report latency + clock skew.
pub const ALARM_SAFETY_LEAD_MS: u64 = 60_000;
/// Default collection cadence.
pub const DEFAULT_INTERVAL: Duration = Duration::from_secs(30);
/// Windows longer than this are clamped (a pod that vanished for days).
pub const MAX_WINDOW_MS: i64 = 24 * 60 * 60 * 1000;

// ======================= Prometheus parsing =======================

#[derive(Clone, Debug, PartialEq)]
pub struct Sample {
    pub name: String,
    pub labels: BTreeMap<String, String>,
    pub value: f64,
}

/// Parse the Prometheus text exposition used by `of-host` `/metrics`.
/// Comments/blank lines are skipped; malformed lines are ignored (one bad
/// line must never drop the whole scrape).
pub fn parse_exposition(text: &str) -> Vec<Sample> {
    let mut out = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (name, labels, rest) = match line.find('{') {
            Some(open) => {
                let Some(close) = matching_brace(line, open) else {
                    continue;
                };
                let name = line[..open].trim();
                let labels = parse_labels(&line[open + 1..close]);
                (name, labels, line[close + 1..].trim())
            }
            None => {
                let mut it = line.splitn(2, char::is_whitespace);
                let name = it.next().unwrap_or("").trim();
                (name, BTreeMap::new(), it.next().unwrap_or("").trim())
            }
        };
        if name.is_empty() {
            continue;
        }
        let Some(value) = rest.split_whitespace().next() else {
            continue;
        };
        let Ok(value) = value.parse::<f64>() else {
            continue;
        };
        if !value.is_finite() {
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

fn matching_brace(line: &str, open: usize) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut quoted = false;
    let mut escaped = false;
    for (i, b) in bytes.iter().enumerate().skip(open + 1) {
        if escaped {
            escaped = false;
            continue;
        }
        match *b {
            b'\\' if quoted => escaped = true,
            b'"' => quoted = !quoted,
            b'}' if !quoted => return Some(i),
            _ => {}
        }
    }
    None
}

fn parse_labels(input: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i] == b',' || bytes[i].is_ascii_whitespace()) {
            i += 1;
        }
        let key_start = i;
        while i < bytes.len() && bytes[i] != b'=' && bytes[i] != b',' {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            // Skip the rest of a malformed pair; the next comma starts over.
            while i < bytes.len() && bytes[i] != b',' {
                i += 1;
            }
            continue;
        }
        let key = input[key_start..i].trim();
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'"' {
            continue;
        }
        i += 1;
        let mut value = String::new();
        let mut escaped = false;
        while i < bytes.len() {
            let b = bytes[i];
            i += 1;
            if escaped {
                match b {
                    b'n' => value.push('\n'),
                    b'\\' => value.push('\\'),
                    b'"' => value.push('"'),
                    other => value.push(other as char),
                }
                escaped = false;
                continue;
            }
            match b {
                b'\\' => escaped = true,
                b'"' => break,
                other => value.push(other as char),
            }
        }
        if !key.is_empty() {
            out.insert(key.to_string(), value);
        }
    }
    out
}

fn sample_key(s: &Sample) -> String {
    let mut out = String::with_capacity(s.name.len() + 32);
    out.push_str(&s.name);
    for (k, v) in &s.labels {
        out.push('\u{1f}');
        out.push_str(k);
        out.push('=');
        out.push_str(v);
    }
    out
}

fn is_gauge(name: &str) -> bool {
    matches!(
        name,
        "of_worker_inflight_requests"
            | "of_tenant_memory_rss_bytes"
            | "of_host_tenant_hibernated_seconds"
            | "of_host_do_objects"
            | "of_host_do_storage_bytes"
            | "of_metrics_unsupported"
            | "process_start_time_seconds"
    )
}

// ======================= wire types =======================

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Bucket {
    pub le: f64,
    pub count: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Histogram {
    pub count: u64,
    pub sum_seconds: f64,
    #[serde(default)]
    pub buckets: Vec<Bucket>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct WorkerReport {
    pub worker_id: String,
    pub requests: u64,
    /// 5xx responses + proxy errors before headers.
    pub error_requests: u64,
    /// 5xx responses only.
    pub server_errors: u64,
    /// `of_worker_exceptions_total` (proxy/upstream failures).
    pub exceptions: u64,
    pub request_bytes: u64,
    pub response_bytes: u64,
    pub inflight: u64,
    pub request_duration: Histogram,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct DoStorage {
    pub worker_id: String,
    pub objects: u64,
    pub storage_bytes: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct TenantReport {
    pub tenant_id: String,
    pub cpu_seconds: f64,
    pub memory_rss_bytes: u64,
    /// Point-in-time gauge from `of_host_tenant_hibernated_seconds`:
    /// `> 0` means the tenant is asleep (scale-to-zero). Emitted for
    /// every registered tenant at scrape time, so `0` is a real
    /// "awake" answer — not "not reported". Older planes tolerate the
    /// additive key only once the control schema accepts it, so the
    /// plane upgrade must land before cells with s2z report it.
    #[serde(default)]
    pub hibernated_seconds: f64,
    #[serde(default)]
    pub do_storage: Vec<DoStorage>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Launches {
    pub ready: u64,
    pub failed: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Wakes {
    pub ok: u64,
    pub failed: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PodReport {
    pub pod_id: String,
    /// Process-start identity + pod id (diagnostic; counter resets are
    /// signalled by `reset`/`firstSample`).
    pub boot_id: String,
    pub window_ms: i64,
    pub first_sample: bool,
    pub reset: bool,
    #[serde(default)]
    pub workers: Vec<WorkerReport>,
    #[serde(default)]
    pub tenants: Vec<TenantReport>,
    pub launches: Launches,
    pub wakes: Wakes,
    pub wake_seconds: Histogram,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_start_time_seconds: Option<f64>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct D1Stats {
    pub size_bytes: i64,
    pub page_count: i64,
    pub page_size: i64,
    pub table_count: i64,
    pub tables: Vec<String>,
    pub index_count: i64,
    pub user_version: i64,
    /// Per-window query counters, absent when the data plane is too old to
    /// count queries (vs. present-and-zero, which means observed-but-idle).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queries: Option<D1QueryReport>,
    /// Explicit opt-in per-minute shape buckets passed through verbatim from
    /// the data plane. Only databases present in signed `queryInsights`
    /// desired state ever have this field populated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query_shapes: Option<serde_json::Value>,
}

/// Query errors by primary SQLite result-code class. Transaction-control and
/// VACUUM rejections (which never execute) land in `other`.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct D1QueryErrors {
    pub constraint: u64,
    pub syntax: u64,
    pub timeout: u64,
    pub busy: u64,
    pub other: u64,
}

/// One window's query counters for a database: deltas since the previous
/// report, never process-lifetime values. The cell differences the data
/// plane's cumulative counters so the control plane never has to guess a
/// reset; a re-baseline (first sighting, vrt-sql restart, backwards counter)
/// contributes the current value once, never a negative.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct D1QueryReport {
    /// Statements SQLite's own `sqlite3_stmt_readonly` verdict classed as
    /// read-only. Everything else (writes, DDL, write pragmas) is a write.
    pub reads: u64,
    pub writes: u64,
    /// Rows materialized into result sets — not rows examined; SQLite does
    /// not expose an examined count per statement.
    pub rows_read: u64,
    /// `total_changes` delta across the statement.
    pub rows_written: u64,
    /// Failed statements by class. Errors contribute no latency sample: the
    /// statement did not complete, so a duration would be fabricated.
    pub errors: D1QueryErrors,
    /// Execution latency of completed statements, cumulative `le` buckets in
    /// seconds — the same shape worker `requestDuration` consumers read.
    pub latency: Histogram,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Instance {
    pub id: String,
    pub bytes: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct WorkflowStateCounts {
    pub running: u64,
    pub waiting: u64,
    pub completed: u64,
    pub errored: u64,
}

/// Request counts by kind for one DO class window.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DoRequestUsage {
    pub http: u64,
    pub rpc: u64,
    pub alarm: u64,
    pub ws_upgrade: u64,
    pub ws_messages_in: u64,
}

/// One DO class's usage for this report window, already differenced against
/// the previous window. Never a process-lifetime value.
///
/// SQL rows are exact. `rows_written` also carries one row per `setAlarm()`
/// (Cloudflare bills an alarm write as a row write), while
/// `kv_rows_read_estimated` / `kv_rows_written_estimated` stay separate so a
/// consumer can tell the exact SQL part from the wrapper's per-key KV
/// estimates. `delete_all_calls` has no known row count and remains a
/// separate counter. `active_seconds` is the class's billable active-time
/// estimate (union of busy intervals, docs/metering.md); `complete` is
/// `false` when that estimate missed a busy span.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct DoUsage {
    pub rows_read: u64,
    pub rows_written: u64,
    pub kv_rows_read_estimated: u64,
    pub kv_rows_written_estimated: u64,
    pub delete_all_calls: u64,
    pub requests: DoRequestUsage,
    pub active_seconds: f64,
    pub complete: bool,
}

impl Default for DoUsage {
    fn default() -> Self {
        Self {
            rows_read: 0,
            rows_written: 0,
            kv_rows_read_estimated: 0,
            kv_rows_written_estimated: 0,
            delete_all_calls: 0,
            requests: DoRequestUsage::default(),
            active_seconds: 0.0,
            complete: true,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct InstanceSet {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_instances: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_states: Option<WorkflowStateCounts>,
    /// `false` when the pod's serving desired does not declare the class.
    pub declared: bool,
    pub instances: Vec<Instance>,
    pub instance_count: u64,
    pub storage_bytes: u64,
    pub truncated: bool,
    pub sampled_at_ms: i64,
    /// DO classes only: owning tenant's takeover status after a pod
    /// failover (`waiting-for-lease` | `restoring` | `serving` |
    /// `failed`). Absent while unknown (and for non-DO sets).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub takeover: Option<String>,
    /// DO classes only: this window's per-`worker x class` usage counters.
    /// Absent when the host did not meter the class (older host or no
    /// counters yet), never zero-filled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<DoUsage>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ResourcesReport {
    pub sampled_at_ms: i64,
    #[serde(default)]
    pub d1: BTreeMap<String, D1Stats>,
    #[serde(default)]
    pub queues: BTreeMap<String, QueueStats>,
    /// `workerId → workflowName → instances`.
    #[serde(default)]
    pub workflows: BTreeMap<String, BTreeMap<String, InstanceSet>>,
    /// `workerId → className → instances`.
    #[serde(default)]
    pub durable_objects: BTreeMap<String, BTreeMap<String, InstanceSet>>,
    #[serde(default)]
    pub errors: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct CellReport {
    pub schema_version: u32,
    pub cell_id: String,
    pub sampled_at_ms: i64,
    pub window_ms: i64,
    #[serde(default)]
    pub pods: Vec<PodReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resources: Option<ResourcesReport>,
    /// Whole-host sample; omitted when sampling is off or unsupported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<crate::host_metrics::HostReport>,
    /// Standalone container usage (cpu/net/blk window deltas, memory gauges).
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub containers: Vec<crate::container_usage::ContainerUsageReport>,
}

// ======================= desired → plan =======================

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct InstanceTarget {
    pub tenant_id: String,
    pub worker_id: String,
    pub name: String,
    pub class_name: String,
    pub class_key: String,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ReportPlan {
    pub d1: Vec<String>,
    pub d1_shapes: Vec<String>,
    pub queues: Vec<String>,
    pub workflows: Vec<InstanceTarget>,
    pub do_classes: Vec<InstanceTarget>,
}

impl ReportPlan {
    /// Derive every resource the cell can report on from the signed desired.
    /// Bindings are the deployment's own declaration; this never invents a
    /// resource the control plane did not deploy here.
    pub fn from_desired(desired: &ComputeDesired) -> Self {
        let mut d1 = BTreeSet::new();
        let mut d1_shapes = BTreeSet::new();
        let mut queues = BTreeSet::new();
        let mut workflows = Vec::new();
        let mut do_classes = Vec::new();
        for tenant in &desired.tenants {
            for worker in &tenant.workers {
                for binding in &worker.bindings {
                    match binding {
                        BindingDesired::D1(b) => {
                            d1.insert(b.database_id.clone());
                            if b.query_insights {
                                d1_shapes.insert(b.database_id.clone());
                            }
                        }
                        BindingDesired::Queue(b) => {
                            queues.insert(b.queue_id.clone());
                        }
                        _ => {}
                    }
                }
                for consumer in &worker.queue_consumers {
                    queues.insert(consumer.queue_id.clone());
                }
                for wf in &worker.workflows {
                    let defining = wf
                        .service_worker_id
                        .clone()
                        .unwrap_or_else(|| worker.worker_id.clone());
                    workflows.push(InstanceTarget {
                        tenant_id: tenant.tenant_id.clone(),
                        worker_id: defining,
                        name: wf.name.clone(),
                        class_name: wf.class_name.clone(),
                        class_key: wf.unique_key.clone(),
                    });
                }
                for class in &worker.durable_object_classes {
                    do_classes.push(InstanceTarget {
                        tenant_id: tenant.tenant_id.clone(),
                        worker_id: worker.worker_id.clone(),
                        name: class.class_name.clone(),
                        class_name: class.class_name.clone(),
                        class_key: class.unique_key.clone(),
                    });
                }
            }
        }
        workflows.sort();
        workflows.dedup();
        do_classes.sort();
        do_classes.dedup();
        Self {
            d1: d1.into_iter().collect(),
            d1_shapes: d1_shapes.into_iter().collect(),
            queues: queues.into_iter().collect(),
            workflows,
            do_classes,
        }
    }

    /// Every class whose alarms this cell is authoritative for: declared DO
    /// classes plus workflow engines (which are themselves DO-backed).
    pub fn alarm_classes(&self) -> BTreeSet<AlarmClass> {
        self.workflows
            .iter()
            .chain(self.do_classes.iter())
            .map(|target| AlarmClass {
                tenant_id: target.tenant_id.clone(),
                worker_id: target.worker_id.clone(),
                class_key: target.class_key.clone(),
            })
            .collect()
    }
}

// ======================= delta builder =======================

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PodDelta {
    #[serde(default)]
    sampled_at_ms: i64,
    #[serde(default)]
    process_start_s: Option<f64>,
    #[serde(default)]
    last: BTreeMap<String, f64>,
}

/// Build one pod's delta report and the state for the next tick.
pub fn build_pod_report(
    pod_id: &str,
    samples: &[Sample],
    prev: Option<&PodDelta>,
    now_ms: i64,
) -> (PodReport, PodDelta) {
    let process_start = samples
        .iter()
        .find(|s| s.name == "process_start_time_seconds")
        .map(|s| s.value);
    let first_sample = prev.is_none();
    let reset = prev.is_some_and(|p| match (p.process_start_s, process_start) {
        (Some(a), Some(b)) => (a - b).abs() > 0.5,
        _ => false,
    });
    let window_ms = if first_sample || reset {
        match process_start {
            Some(start) => {
                let start_ms = (start * 1000.0).round() as i64;
                (now_ms - start_ms).clamp(0, MAX_WINDOW_MS)
            }
            None => 0,
        }
    } else {
        (now_ms - prev.map(|p| p.sampled_at_ms).unwrap_or(now_ms)).clamp(0, MAX_WINDOW_MS)
    };

    // One pass: current values + deltas. A series first seen after the
    // initial sample has no baseline: contribution 0, never its lifetime
    // value.
    let mut last = BTreeMap::new();
    let mut values: Vec<(&Sample, f64)> = Vec::with_capacity(samples.len());
    for s in samples {
        let key = sample_key(s);
        let previous = prev.and_then(|p| p.last.get(&key)).copied();
        let delta = if is_gauge(&s.name) {
            s.value
        } else if reset || first_sample {
            s.value
        } else if let Some(p) = previous {
            if s.value >= p {
                s.value - p
            } else {
                // A counter went backwards without a process start change
                // (manual reset/overflow): count the new value, bounded.
                s.value
            }
        } else {
            0.0
        };
        last.insert(key, s.value);
        values.push((s, delta));
    }

    let mut workers: BTreeMap<String, WorkerAcc> = BTreeMap::new();
    let mut tenants: BTreeMap<String, TenantAcc> = BTreeMap::new();
    let mut launches = Launches::default();
    let mut wakes = Wakes::default();
    let mut wake_seconds = HistogramAcc::default();

    for (s, delta) in values {
        match s.name.as_str() {
            "of_worker_requests_total" => {
                let Some(w) = s.labels.get("worker_id") else {
                    continue;
                };
                let acc = workers.entry(w.clone()).or_default();
                acc.requests += delta;
                match s.labels.get("status_class").map(String::as_str) {
                    Some("5xx") => {
                        acc.server_errors += delta;
                        acc.error_requests += delta;
                    }
                    Some("error") => acc.error_requests += delta,
                    _ => {}
                }
            }
            "of_worker_exceptions_total" => {
                if let Some(w) = s.labels.get("worker_id") {
                    workers.entry(w.clone()).or_default().exceptions += delta;
                }
            }
            "of_worker_request_bytes_total" => {
                if let Some(w) = s.labels.get("worker_id") {
                    workers.entry(w.clone()).or_default().request_bytes += delta;
                }
            }
            "of_worker_response_bytes_total" => {
                if let Some(w) = s.labels.get("worker_id") {
                    workers.entry(w.clone()).or_default().response_bytes += delta;
                }
            }
            "of_worker_inflight_requests" => {
                if let Some(w) = s.labels.get("worker_id") {
                    workers.entry(w.clone()).or_default().inflight += delta;
                }
            }
            "of_worker_request_duration_seconds_bucket" => {
                if let (Some(w), Some(le)) = (s.labels.get("worker_id"), s.labels.get("le")) {
                    if let Ok(le) = le.parse::<f64>() {
                        workers
                            .entry(w.clone())
                            .or_default()
                            .duration
                            .bucket(le, delta);
                    }
                }
            }
            "of_worker_request_duration_seconds_sum" => {
                if let Some(w) = s.labels.get("worker_id") {
                    workers.entry(w.clone()).or_default().duration.sum += delta;
                }
            }
            "of_worker_request_duration_seconds_count" => {
                if let Some(w) = s.labels.get("worker_id") {
                    workers.entry(w.clone()).or_default().duration.count += delta;
                }
            }
            "of_tenant_cpu_seconds_total" => {
                if let Some(t) = s.labels.get("tenant_id") {
                    tenants.entry(t.clone()).or_default().cpu_seconds += delta;
                }
            }
            "of_tenant_memory_rss_bytes" => {
                if let Some(t) = s.labels.get("tenant_id") {
                    tenants.entry(t.clone()).or_default().memory_rss_bytes += delta;
                }
            }
            "of_host_tenant_hibernated_seconds" => {
                if let Some(t) = s.labels.get("tenant_id") {
                    tenants.entry(t.clone()).or_default().hibernated_seconds = delta;
                }
            }
            "of_host_do_objects" | "of_host_do_storage_bytes" => {
                let (Some(t), Some(w)) = (s.labels.get("tenant"), s.labels.get("worker")) else {
                    continue;
                };
                let acc = tenants.entry(t.clone()).or_default();
                let entry = acc
                    .do_storage
                    .entry(w.clone())
                    .or_insert_with(|| DoStorage {
                        worker_id: w.clone(),
                        ..Default::default()
                    });
                if s.name == "of_host_do_objects" {
                    entry.objects = delta.round().max(0.0) as u64;
                } else {
                    entry.storage_bytes = delta.round().max(0.0) as u64;
                }
            }
            "of_host_launches_total" => {
                if s.labels.get("outcome").map(String::as_str) == Some("ready") {
                    launches.ready += delta.round().max(0.0) as u64;
                } else {
                    launches.failed += delta.round().max(0.0) as u64;
                }
            }
            "of_host_wake_total" => {
                if s.labels.get("outcome").map(String::as_str) == Some("ok") {
                    wakes.ok += delta.round().max(0.0) as u64;
                } else {
                    wakes.failed += delta.round().max(0.0) as u64;
                }
            }
            "of_host_wake_seconds_bucket" => {
                if let Some(le) = s.labels.get("le").and_then(|l| l.parse::<f64>().ok()) {
                    wake_seconds.bucket(le, delta);
                }
            }
            "of_host_wake_seconds_sum" => wake_seconds.sum += delta,
            "of_host_wake_seconds_count" => wake_seconds.count += delta,
            _ => {}
        }
    }

    let mut worker_reports: Vec<WorkerReport> = workers
        .into_iter()
        .map(|(worker_id, acc)| WorkerReport {
            worker_id,
            requests: acc.requests.round().max(0.0) as u64,
            error_requests: acc.error_requests.round().max(0.0) as u64,
            server_errors: acc.server_errors.round().max(0.0) as u64,
            exceptions: acc.exceptions.round().max(0.0) as u64,
            request_bytes: acc.request_bytes.round().max(0.0) as u64,
            response_bytes: acc.response_bytes.round().max(0.0) as u64,
            inflight: acc.inflight.round().max(0.0) as u64,
            request_duration: acc.duration.finish(),
        })
        .collect();
    worker_reports.sort_by(|a, b| a.worker_id.cmp(&b.worker_id));

    let tenant_reports: Vec<TenantReport> = tenants
        .into_iter()
        .map(|(tenant_id, acc)| {
            let mut do_storage: Vec<DoStorage> = acc.do_storage.into_values().collect();
            do_storage.sort_by(|a, b| a.worker_id.cmp(&b.worker_id));
            TenantReport {
                tenant_id,
                cpu_seconds: acc.cpu_seconds.max(0.0),
                memory_rss_bytes: acc.memory_rss_bytes.round().max(0.0) as u64,
                hibernated_seconds: acc.hibernated_seconds.max(0.0),
                do_storage,
            }
        })
        .collect();

    let start_label = process_start
        .map(|s| format!("{s:.0}"))
        .unwrap_or_else(|| "unknown".into());
    let report = PodReport {
        pod_id: pod_id.to_string(),
        boot_id: format!("{start_label}:{pod_id}"),
        window_ms,
        first_sample,
        reset,
        workers: worker_reports,
        tenants: tenant_reports,
        launches,
        wakes,
        wake_seconds: wake_seconds.finish(),
        process_start_time_seconds: process_start,
    };
    let state = PodDelta {
        sampled_at_ms: now_ms,
        process_start_s: process_start,
        last,
    };
    (report, state)
}

#[derive(Default)]
struct WorkerAcc {
    requests: f64,
    error_requests: f64,
    server_errors: f64,
    exceptions: f64,
    request_bytes: f64,
    response_bytes: f64,
    inflight: f64,
    duration: HistogramAcc,
}

#[derive(Default)]
struct HistogramAcc {
    count: f64,
    sum: f64,
    buckets: BTreeMap<String, (f64, f64)>,
}

impl HistogramAcc {
    fn bucket(&mut self, le: f64, delta: f64) {
        let entry = self.buckets.entry(format!("{le:?}")).or_insert((le, 0.0));
        entry.1 += delta;
    }
    fn finish(self) -> Histogram {
        let mut buckets: Vec<Bucket> = self
            .buckets
            .into_values()
            // The +Inf bucket duplicates the totals in `count`; JSON cannot
            // represent a non-finite f64 (serde_json emits null, which the
            // control plane's strict schema rejects, poisoning every report).
            .filter(|(le, _)| le.is_finite())
            .map(|(le, count)| Bucket {
                le,
                count: count.round().max(0.0) as u64,
            })
            .collect();
        buckets.sort_by(|a, b| a.le.total_cmp(&b.le));
        Histogram {
            count: self.count.round().max(0.0) as u64,
            sum_seconds: self.sum.max(0.0),
            buckets,
        }
    }
}

#[derive(Default)]
struct TenantAcc {
    cpu_seconds: f64,
    memory_rss_bytes: f64,
    hibernated_seconds: f64,
    do_storage: BTreeMap<String, DoStorage>,
}

// ======================= d1 query counter deltas =======================

/// Latency bucket entries trusted from one database document. The data plane
/// emits a fixed 8-bound layout; anything beyond is junk input, dropped
/// rather than propagated.
const MAX_LATENCY_BUCKETS: usize = 64;

/// Per-database query counter baselines plus the vrt-sql process identity
/// they belong to.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct D1QueryState {
    #[serde(default)]
    process_started_at_ms: Option<i64>,
    #[serde(default)]
    last: BTreeMap<String, OfDbQueryCounters>,
}

impl D1QueryState {
    /// Difference one database's cumulative counters against its baseline and
    /// commit the new baseline. A change in the vrt-sql process identity
    /// re-baselines every database: post-restart counters can exceed
    /// pre-restart ones inside one window, so a plain backwards check is not
    /// enough.
    fn diff_and_commit(
        &mut self,
        database_id: &str,
        cur: &OfDbQueryCounters,
        process_started_at_ms: Option<i64>,
    ) -> D1QueryReport {
        let same_process = self.process_started_at_ms == process_started_at_ms;
        let prev = if same_process {
            self.last.get(database_id)
        } else {
            None
        };
        let report = diff_query_counters(cur, prev);
        self.process_started_at_ms = process_started_at_ms;
        self.last.insert(database_id.to_string(), cur.clone());
        report
    }
}

/// Window delta between two cumulative snapshots. No usable baseline (first
/// sighting, process restart) contributes the current value: per-database
/// accumulators are born at zero with the database's first use in the
/// process, so the lifetime value is the honest window contribution in every
/// case but a runtime LRU eviction, which re-counts once and self-corrects.
/// A backwards counter (manual reset/overflow) contributes the new value,
/// bounded — the same rule pod counters use.
fn diff_query_counters(cur: &OfDbQueryCounters, prev: Option<&OfDbQueryCounters>) -> D1QueryReport {
    let scalar = |pick: fn(&OfDbQueryCounters) -> u64| {
        let c = pick(cur);
        match prev {
            Some(p) if c >= pick(p) => c - pick(p),
            Some(_) => c,
            None => c,
        }
    };
    let sum_seconds = {
        let c = cur.latency_sum_seconds;
        let d = match prev {
            Some(p) if c >= p.latency_sum_seconds => c - p.latency_sum_seconds,
            _ => c,
        };
        // A non-finite sum cannot cross the wire (serde_json emits null,
        // which the control plane's strict schema rejects — poisoning the
        // whole report). Zero it instead; the data plane never produces one.
        if d.is_finite() {
            d
        } else {
            0.0
        }
    };
    let mut buckets: Vec<Bucket> = Vec::new();
    for b in cur.latency_buckets.iter().take(MAX_LATENCY_BUCKETS) {
        if !b.le.is_finite() {
            continue;
        }
        let prev_count = prev.and_then(|p| {
            p.latency_buckets
                .iter()
                .find(|x| x.le == b.le)
                .map(|x| x.count)
        });
        let count = match prev_count {
            Some(p) if b.count >= p => b.count - p,
            Some(_) => b.count,
            None => b.count,
        };
        buckets.push(Bucket { le: b.le, count });
    }
    buckets.sort_by(|a, b| a.le.total_cmp(&b.le));
    // Differencing two ascending cumulative histograms yields an ascending
    // cumulative histogram; lift regardless so junk input cannot break the
    // invariant the control plane's common-bounds merge relies on.
    let mut lifted = 0u64;
    for b in buckets.iter_mut() {
        lifted = lifted.max(b.count);
        b.count = lifted;
    }
    D1QueryReport {
        reads: scalar(|c| c.reads),
        writes: scalar(|c| c.writes),
        rows_read: scalar(|c| c.rows_read),
        rows_written: scalar(|c| c.rows_written),
        errors: D1QueryErrors {
            constraint: scalar(|c| c.errors.constraint),
            syntax: scalar(|c| c.errors.syntax),
            timeout: scalar(|c| c.errors.timeout),
            busy: scalar(|c| c.errors.busy),
            other: scalar(|c| c.errors.other),
        },
        latency: Histogram {
            count: scalar(|c| c.latency_count),
            sum_seconds,
            buckets,
        },
    }
}

// ======================= DO usage counter deltas =======================

/// Per-`{tenant, worker, class}` DO usage baselines plus the host process
/// identity each worker was last seen in.
#[derive(Clone, Debug, Default)]
struct DoUsageState {
    /// One host process per worker: different pods have different process
    /// start instants, so a single cell-wide value would mistake every
    /// alternating worker for a restart.
    processes: BTreeMap<(String, String), Option<i64>>,
    last: BTreeMap<(String, String, String), OfDoUsageCounters>,
}

impl DoUsageState {
    /// Difference one class's cumulative counters against its baseline and
    /// commit the new baseline. A change in the worker's host process
    /// identity re-baselines that worker's classes: post-restart counters can
    /// exceed pre-restart ones inside one window, so a plain backwards check
    /// is not enough.
    fn diff_and_commit(
        &mut self,
        tenant_id: &str,
        worker_id: &str,
        class_name: &str,
        cur: &OfDoUsageCounters,
        process_started_at_ms: Option<i64>,
    ) -> DoUsage {
        let process_key = (tenant_id.to_string(), worker_id.to_string());
        if self.processes.get(&process_key).copied() != Some(process_started_at_ms) {
            self.last
                .retain(|(tenant, worker, _), _| !(tenant == tenant_id && worker == worker_id));
            self.processes.insert(process_key, process_started_at_ms);
        }
        let key = (
            tenant_id.to_string(),
            worker_id.to_string(),
            class_name.to_string(),
        );
        let report = diff_do_usage(cur, self.last.get(&key));
        self.last.insert(key, cur.clone());
        report
    }

    /// Baselines track the plan, not the last successful scan: a class whose
    /// scan failed keeps its baseline so the next good sample covers the gap,
    /// while a class dropped from the desired state re-baselines if it is
    /// bound again.
    fn retain_plan(&mut self, targets: &[InstanceTarget]) {
        let in_plan = |tenant: &str, worker: &str| {
            targets
                .iter()
                .any(|t| t.tenant_id == tenant && t.worker_id == worker)
        };
        self.processes
            .retain(|(tenant, worker), _| in_plan(tenant, worker));
        self.last.retain(|(tenant, worker, class), _| {
            in_plan(tenant, worker)
                && targets.iter().any(|t| {
                    t.tenant_id == *tenant && t.worker_id == *worker && t.class_name == *class
                })
        });
    }
}

/// Serializable form of [`DoUsageState`] (JSON object keys must be strings,
/// so the tuple-keyed in-memory maps become bounded entry lists on disk).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DoUsageStateDoc {
    #[serde(default)]
    processes: Vec<DoProcessBaseline>,
    #[serde(default)]
    last: Vec<DoUsageBaseline>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DoProcessBaseline {
    tenant_id: String,
    worker_id: String,
    #[serde(default)]
    process_started_at_ms: Option<i64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DoUsageBaseline {
    tenant_id: String,
    worker_id: String,
    class_name: String,
    counters: OfDoUsageCounters,
}

impl From<&DoUsageState> for DoUsageStateDoc {
    fn from(state: &DoUsageState) -> Self {
        Self {
            processes: state
                .processes
                .iter()
                .map(
                    |((tenant_id, worker_id), process_started_at_ms)| DoProcessBaseline {
                        tenant_id: tenant_id.clone(),
                        worker_id: worker_id.clone(),
                        process_started_at_ms: *process_started_at_ms,
                    },
                )
                .collect(),
            last: state
                .last
                .iter()
                .map(
                    |((tenant_id, worker_id, class_name), counters)| DoUsageBaseline {
                        tenant_id: tenant_id.clone(),
                        worker_id: worker_id.clone(),
                        class_name: class_name.clone(),
                        counters: counters.clone(),
                    },
                )
                .collect(),
        }
    }
}

impl From<DoUsageStateDoc> for DoUsageState {
    fn from(doc: DoUsageStateDoc) -> Self {
        let mut state = Self::default();
        for p in doc.processes {
            state
                .processes
                .insert((p.tenant_id, p.worker_id), p.process_started_at_ms);
        }
        for b in doc.last {
            state
                .last
                .insert((b.tenant_id, b.worker_id, b.class_name), b.counters);
        }
        state
    }
}

/// Window delta between two cumulative DO usage snapshots. No usable
/// baseline (first sighting, host restart) contributes the current value:
/// the host starts every class counter at zero, so that value is the honest
/// window contribution. A backwards counter (manual reset/overflow)
/// contributes the new value, bounded -- the same rule the D1 and pod
/// counters use.
fn diff_do_usage(cur: &OfDoUsageCounters, prev: Option<&OfDoUsageCounters>) -> DoUsage {
    let scalar = |pick: fn(&OfDoUsageCounters) -> u64| {
        let c = pick(cur);
        match prev {
            Some(p) if c >= pick(p) => c - pick(p),
            Some(_) => c,
            None => c,
        }
    };
    let active_seconds = {
        let c = cur.active_seconds;
        let d = match prev {
            Some(p) if c >= p.active_seconds => c - p.active_seconds,
            _ => c,
        };
        if d.is_finite() && d >= 0.0 {
            d
        } else {
            // A non-finite value cannot cross the wire (serde_json emits
            // null, which the control plane rejects). Zero it instead.
            0.0
        }
    };
    DoUsage {
        rows_read: scalar(|c| c.sql_rows_read),
        // Cloudflare bills one row per `setAlarm()`; the host reports it
        // separately, but the report shape has a single written-rows count.
        rows_written: scalar(|c| c.sql_rows_written)
            .saturating_add(scalar(|c| c.alarm_rows_written)),
        kv_rows_read_estimated: scalar(|c| c.kv_rows_read_estimated),
        kv_rows_written_estimated: scalar(|c| c.kv_rows_written_estimated),
        delete_all_calls: scalar(|c| c.delete_all_calls),
        requests: DoRequestUsage {
            http: scalar(|c| c.requests.http),
            rpc: scalar(|c| c.requests.rpc),
            alarm: scalar(|c| c.requests.alarm),
            ws_upgrade: scalar(|c| c.requests.ws_upgrade),
            ws_messages_in: scalar(|c| c.requests.ws_messages_in),
        },
        active_seconds,
        complete: cur.complete,
    }
}

// ======================= collection IO =======================

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StatsPayload {
    #[serde(default)]
    pub databases: Vec<StatsDatabase>,
    #[serde(default)]
    pub queues: Vec<StatsQueue>,
    /// vrt-sql process identity for counter-reset detection. Absent on data
    /// planes too old to stamp it — which also never send query counters.
    #[serde(default)]
    pub process_started_at_ms: Option<i64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StatsDatabase {
    pub database_id: String,
    #[serde(default)]
    pub stats: Option<OfDbStats>,
    #[serde(default)]
    pub error: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OfDbStats {
    pub database_bytes: i64,
    pub page_count: i64,
    pub page_size: i64,
    pub table_count: i64,
    #[serde(default)]
    pub tables: Vec<String>,
    pub index_count: i64,
    pub user_version: i64,
    /// Cumulative process-lifetime query counters; absent when the database
    /// was never observed executing a statement (and on old data planes).
    #[serde(default)]
    pub queries: Option<OfDbQueryCounters>,
    #[serde(default)]
    pub query_shapes: Option<serde_json::Value>,
}

/// The data plane's cumulative per-database counters, as served by
/// `/internal/stats`. Every field defaults so a partial document still
/// diffs; the latency bucket list is trusted to be ascending cumulative
/// `le` counts (the differencing lifts each delta to monotonic regardless).
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OfDbQueryCounters {
    #[serde(default)]
    pub reads: u64,
    #[serde(default)]
    pub writes: u64,
    #[serde(default)]
    pub rows_read: u64,
    #[serde(default)]
    pub rows_written: u64,
    #[serde(default)]
    pub errors: D1QueryErrors,
    #[serde(default)]
    pub latency_count: u64,
    #[serde(default)]
    pub latency_sum_seconds: f64,
    #[serde(default)]
    pub latency_buckets: Vec<Bucket>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StatsQueue {
    pub queue_id: String,
    #[serde(default)]
    pub metrics: Option<OfQueueMetrics>,
    #[serde(default)]
    pub error: Option<serde_json::Value>,
}

/// The host's cumulative DO usage view (`InstancesView.usage`), keyed by
/// worker then DO class name. `process_started_at_ms` is the HOST process
/// start: a host restart resets the counters, a generation switch does not.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DoUsageView {
    /// Absent on hosts that predate process identity stamping.
    #[serde(default)]
    pub process_started_at_ms: Option<i64>,
    #[serde(default)]
    pub workers: BTreeMap<String, BTreeMap<String, OfDoUsageCounters>>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OfDoRequestCounters {
    #[serde(default)]
    pub http: u64,
    #[serde(default)]
    pub rpc: u64,
    #[serde(default)]
    pub alarm: u64,
    #[serde(default)]
    pub ws_upgrade: u64,
    #[serde(default)]
    pub ws_messages_in: u64,
}

fn do_usage_complete() -> bool {
    // Older hosts omit the field, and an omitted completeness marker must
    // not downgrade a class that never overflowed.
    true
}

/// The host's cumulative per-`{worker, class}` counters, as served by
/// `/v1/introspect/instances`. Every field defaults so a partial document
/// still diffs; `complete` defaults to `true` because an absent flag means
/// the host did not report an overflow.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OfDoUsageCounters {
    #[serde(default)]
    pub sql_rows_read: u64,
    #[serde(default)]
    pub sql_rows_written: u64,
    #[serde(default)]
    pub kv_rows_read_estimated: u64,
    #[serde(default)]
    pub kv_rows_written_estimated: u64,
    #[serde(default)]
    pub delete_all_calls: u64,
    #[serde(default)]
    pub alarm_rows_written: u64,
    #[serde(default)]
    pub requests: OfDoRequestCounters,
    #[serde(default)]
    pub active_seconds: f64,
    #[serde(default = "do_usage_complete")]
    pub complete: bool,
}

impl Default for OfDoUsageCounters {
    fn default() -> Self {
        Self {
            sql_rows_read: 0,
            sql_rows_written: 0,
            kv_rows_read_estimated: 0,
            kv_rows_written_estimated: 0,
            delete_all_calls: 0,
            alarm_rows_written: 0,
            requests: OfDoRequestCounters::default(),
            active_seconds: 0.0,
            complete: true,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstancesView {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_instances: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_states: Option<WorkflowStateCounts>,
    pub declared: bool,
    #[serde(default)]
    pub instances: Vec<Instance>,
    #[serde(default)]
    pub storage_bytes: u64,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub sampled_at_ms: i64,
    /// #465: host-process-cumulative DO usage for the queried worker.
    #[serde(default)]
    pub usage: Option<DoUsageView>,
}

/// One object's alarm fields from the host alarm scan.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlarmInstance {
    pub id: String,
    #[serde(default)]
    pub alarm_at_ms: Option<u64>,
    #[serde(default)]
    pub alarm_known: bool,
}

/// `/v1/introspect/alarms` view (same class resolution as instances).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlarmsView {
    pub declared: bool,
    #[serde(default)]
    pub instances: Vec<AlarmInstance>,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub sampled_at_ms: i64,
}

/// One tenant's DO sleep verdict pushed to its pod.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AlarmGate {
    pub tenant_id: String,
    pub safe: bool,
    pub ttl_ms: u64,
}

/// Every external dependency of the periodic report. Tests implement this
/// with in-memory data; production uses [`HttpReportIo`].
#[async_trait::async_trait]
pub trait ReportIo: Send + Sync {
    async fn scrape(&self, pod_id: &str) -> Result<String, String>;
    async fn instances(
        &self,
        pod_id: &str,
        target: &InstanceTarget,
    ) -> Result<InstancesView, String>;
    async fn workflow_instances(
        &self,
        pod_id: &str,
        target: &InstanceTarget,
    ) -> Result<InstancesView, String> {
        self.instances(pod_id, target).await
    }

    /// Alarm scan for the persistent cell alarm index. Defaults to
    /// unsupported so older hosts/tests fail closed (class marked unknown).
    async fn alarms(&self, _pod_id: &str, _target: &InstanceTarget) -> Result<AlarmsView, String> {
        Err("alarm scan unsupported".into())
    }
    async fn stats(
        &self,
        d1: &[String],
        shape_d1: &[String],
        queues: &[String],
    ) -> Result<StatsPayload, String>;
    async fn push(&self, report: &CellReport) -> Result<(), String>;
    /// Push the tenant's DO alarm-sleep verdict to the pod. Default no-op:
    /// older hosts/tests simply keep DO tenants resident.
    async fn push_alarm_gate(&self, _pod_id: &str, _gate: &AlarmGate) -> Result<(), String> {
        Ok(())
    }
    /// Push the cell-wide alarm index snapshot for console visibility.
    async fn push_alarms(&self, _snapshot: &AlarmSnapshot) -> Result<(), String> {
        Ok(())
    }
}

fn instance_set(mut view: InstancesView, budget: usize) -> InstanceSet {
    let instance_count = view.instances.len() as u64;
    let limit = budget.min(MAX_INSTANCES_PER_CLASS);
    if view.instances.len() > limit {
        view.instances.truncate(limit);
        view.truncated = true;
    }
    InstanceSet {
        active_instances: view.active_instances,
        workflow_states: view.workflow_states,
        declared: view.declared,
        instance_count,
        instances: view.instances,
        storage_bytes: view.storage_bytes,
        truncated: view.truncated,
        sampled_at_ms: view.sampled_at_ms,
        takeover: None,
        usage: None,
    }
}

/// Last-resort shrink for an oversize report: drop the point-in-time resource
/// lists (metrics are the important part) and mark them truncated. If the
/// document is still too large, the caller drops `resources` entirely.
fn bounded_error(value: impl std::fmt::Display) -> String {
    value.to_string().chars().take(MAX_ERROR_CHARS).collect()
}

fn shrink_report(mut report: CellReport) -> CellReport {
    report.containers.clear();
    if let Some(resources) = &mut report.resources {
        for classes in resources
            .workflows
            .values_mut()
            .chain(resources.durable_objects.values_mut())
        {
            for set in classes.values_mut() {
                set.instances.clear();
                set.truncated = true;
            }
        }
        for stats in resources.d1.values_mut() {
            stats.tables.clear();
        }
    }
    report
}

// ======================= reporter =======================

/// On-disk report checkpoint format version.
pub const REPORT_STATE_VERSION: u32 = 1;
/// Default checkpoint file name inside the cell state directory.
pub const REPORT_STATE_FILE: &str = "report-state.json";

/// Default checkpoint path inside a cell state directory.
pub fn report_state_path(state_dir: &Path) -> PathBuf {
    state_dir.join(REPORT_STATE_FILE)
}

/// Counter baselines committed to the control plane by the last accepted
/// report (or the candidate baselines belonging to `pending_report` while a
/// push is awaiting acknowledgement). Persisting all of them together keeps
/// a controller-only restart from re-sending process-lifetime counters as a
/// fresh first sample.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReportBaselines {
    #[serde(default)]
    pods: BTreeMap<String, PodDelta>,
    #[serde(default)]
    d1_queries: D1QueryState,
    #[serde(default)]
    do_usage: DoUsageStateDoc,
    #[serde(default)]
    container_usage: Option<crate::container_usage::ContainerUsageState>,
    #[serde(default)]
    last_tick_ms: Option<i64>,
}

/// Durable report checkpoint: the baselines plus, when a push was attempted
/// and not yet acknowledged (including a crash between the control plane
/// storing the report and this file being committed), the exact report body
/// to replay first. The control plane dedupes per `(cell, sampledAtMs)`, so
/// replaying the same report cannot double-count its window.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReportStateDoc {
    v: u32,
    #[serde(default)]
    cell_id: String,
    #[serde(default)]
    baselines: ReportBaselines,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_report: Option<CellReport>,
}

#[derive(Debug, Default)]
pub struct TickReport {
    pub pods: usize,
    pub d1: usize,
    pub queues: usize,
    pub workflows: usize,
    pub do_classes: usize,
    pub errors: Vec<String>,
}

pub struct Reporter<T: ReportIo> {
    io: T,
    cell_id: String,
    state: BTreeMap<String, PodDelta>,
    d1_queries: D1QueryState,
    do_usage: DoUsageState,
    last_tick_ms: Option<i64>,
    /// Durable checkpoint path; `None` keeps baselines and any pending
    /// report in memory only (tests/state-dir-less cells).
    state_path: Option<PathBuf>,
    /// Report built for a push whose acknowledgement has not been committed
    /// yet. Replayed byte-for-byte (same `sampledAtMs`) before any newer
    /// collection so an ambiguous push never double-counts.
    pending_report: Option<CellReport>,
    /// Optional Durable Object alarm index fed by the same pod scans.
    alarm_index: Option<Arc<AlarmIndex>>,
    /// Per-tenant DO takeover status fed by the controller probe tick.
    takeover: Option<Arc<crate::pod_exclusion::TakeoverView>>,
    /// Optional whole-host sampler (CPU/mem/load/disks).
    host_sampler: Option<crate::host_metrics::HostSampler<crate::host_metrics::LinuxProc>>,
    /// Optional standalone container usage reader (`usage.json` deltas).
    container_usage: Option<crate::container_usage::ContainerUsageReader>,
    /// Persisted container baseline awaiting a reader attached after
    /// `with_state_file`.
    container_usage_baseline: Option<crate::container_usage::ContainerUsageState>,
}

impl<T: ReportIo> Reporter<T> {
    pub fn new(io: T, cell_id: impl Into<String>) -> Self {
        Self {
            io,
            cell_id: cell_id.into(),
            state: BTreeMap::new(),
            d1_queries: D1QueryState::default(),
            do_usage: DoUsageState::default(),
            last_tick_ms: None,
            state_path: None,
            pending_report: None,
            alarm_index: None,
            takeover: None,
            host_sampler: None,
            container_usage: None,
            container_usage_baseline: None,
        }
    }

    /// Load the durable report checkpoint at `path` and commit baselines and
    /// any pending report there on subsequent pushes. A missing file starts
    /// fresh (new cell). An unreadable or unknown-version file is logged and
    /// left unapplied; the next successful push rewrites it. Call before
    /// ticking.
    pub fn with_state_file(mut self, path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        match std::fs::read(&path) {
            Ok(raw) => match serde_json::from_slice::<ReportStateDoc>(&raw) {
                Ok(doc) if doc.v == REPORT_STATE_VERSION && doc.cell_id == self.cell_id => {
                    self.apply_baselines(doc.baselines);
                    self.pending_report = doc.pending_report.filter(|report| {
                        report.schema_version == REPORT_SCHEMA_VERSION
                            && report.cell_id == self.cell_id
                    });
                    if let Some(report) = &self.pending_report {
                        self.last_tick_ms = self.last_tick_ms.max(Some(report.sampled_at_ms));
                    }
                }
                Ok(doc) if doc.v == REPORT_STATE_VERSION => tracing::warn!(
                    path = %path.display(),
                    cell = %doc.cell_id,
                    "report state: belongs to another cell; starting without baselines"
                ),
                Ok(doc) => tracing::warn!(
                    path = %path.display(),
                    version = doc.v,
                    "report state: unsupported version; starting without baselines"
                ),
                Err(e) => tracing::warn!(
                    path = %path.display(),
                    error = %e,
                    "report state: unreadable; starting without baselines"
                ),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => tracing::warn!(
                path = %path.display(),
                error = %e,
                "report state: read failed; starting without baselines"
            ),
        }
        self.state_path = Some(path);
        self
    }

    fn capture_baselines(&self) -> ReportBaselines {
        ReportBaselines {
            pods: self.state.clone(),
            d1_queries: self.d1_queries.clone(),
            do_usage: DoUsageStateDoc::from(&self.do_usage),
            container_usage: self
                .container_usage
                .as_ref()
                .map(|reader| reader.snapshot_state())
                .or_else(|| self.container_usage_baseline.clone()),
            last_tick_ms: self.last_tick_ms,
        }
    }

    fn apply_baselines(&mut self, baselines: ReportBaselines) {
        self.state = baselines.pods;
        self.d1_queries = baselines.d1_queries;
        self.do_usage = baselines.do_usage.into();
        match &mut self.container_usage {
            Some(reader) => {
                reader.restore_state(baselines.container_usage.unwrap_or_default());
                self.container_usage_baseline = None;
            }
            None => self.container_usage_baseline = baselines.container_usage,
        }
        self.last_tick_ms = baselines.last_tick_ms;
    }

    /// Atomically persist the current baselines and pending report (if any).
    /// No-op when the reporter has no state file. The fsync runs on a blocking
    /// thread so the report tick does not stall a tokio worker.
    async fn persist_state(&self) -> Result<(), String> {
        let Some(path) = self.state_path.clone() else {
            return Ok(());
        };
        let doc = ReportStateDoc {
            v: REPORT_STATE_VERSION,
            cell_id: self.cell_id.clone(),
            baselines: self.capture_baselines(),
            pending_report: self.pending_report.clone(),
        };
        tokio::task::spawn_blocking(move || -> Result<(), String> {
            let bytes =
                serde_json::to_vec(&doc).map_err(|e| format!("encode report state: {e}"))?;
            if let Some(dir) = path.parent() {
                if !dir.as_os_str().is_empty() {
                    std::fs::create_dir_all(dir)
                        .map_err(|e| format!("report state dir {}: {e}", dir.display()))?;
                }
            }
            of_securefs::atomic_write(&path, &bytes, 0o600)
                .map_err(|e| format!("write report state: {e}"))
        })
        .await
        .map_err(|e| format!("report state persist task: {e}"))?
    }

    /// Attach a whole-host sampler; each tick's report carries its sample.
    pub fn with_host_sampler(
        mut self,
        sampler: crate::host_metrics::HostSampler<crate::host_metrics::LinuxProc>,
    ) -> Self {
        self.host_sampler = Some(sampler);
        self
    }

    /// Attach the standalone container usage reader.
    pub fn with_container_usage(
        mut self,
        mut reader: crate::container_usage::ContainerUsageReader,
    ) -> Self {
        if let Some(state) = self.container_usage_baseline.take() {
            reader.restore_state(state);
        }
        self.container_usage = Some(reader);
        self
    }

    /// Stamp each DO class's report entry with its tenant's takeover status.
    pub fn with_takeover(mut self, view: Arc<crate::pod_exclusion::TakeoverView>) -> Self {
        self.takeover = Some(view);
        self
    }

    /// Fold DO alarm scans into the persistent cell index on every tick.
    pub fn with_alarm_index(mut self, index: Arc<AlarmIndex>) -> Self {
        self.alarm_index = Some(index);
        self
    }

    /// Fold one DO class's usage out of a host instances view into this
    /// window's report. The view carries every metered class of the worker,
    /// so only the queried class is differenced; classes not in the plan do
    /// not advance a baseline here.
    fn do_usage_for(
        &mut self,
        target: &InstanceTarget,
        usage: Option<&DoUsageView>,
    ) -> Option<DoUsage> {
        let usage = usage?;
        let cur = usage
            .workers
            .get(&target.worker_id)?
            .get(&target.class_name)?;
        Some(self.do_usage.diff_and_commit(
            &target.tenant_id,
            &target.worker_id,
            &target.class_name,
            cur,
            usage.process_started_at_ms,
        ))
    }

    /// Update the index from one pod's alarm view. A failed scan, undeclared
    /// class or truncated listing marks the class unknown (fail closed).
    async fn observe_alarms(&self, pod: &str, target: &InstanceTarget, now_ms: i64) {
        let Some(index) = &self.alarm_index else {
            return;
        };
        let class = AlarmClass {
            tenant_id: target.tenant_id.clone(),
            worker_id: target.worker_id.clone(),
            class_key: target.class_key.clone(),
        };
        let now = now_ms.max(0) as u64;
        match self.io.alarms(pod, target).await {
            Ok(view) if view.declared && !view.truncated => {
                let observations: Vec<AlarmObservation> = view
                    .instances
                    .into_iter()
                    .map(|instance| AlarmObservation {
                        object_id: instance.id,
                        at_ms: instance.alarm_at_ms,
                        known: instance.alarm_known,
                    })
                    .collect();
                if let Err(e) = index.observe_class(&class, &observations, now) {
                    tracing::warn!(tenant = %class.tenant_id, class = %class.class_key,
                        error = %e, "do alarm index observe failed");
                }
            }
            Ok(view) => {
                tracing::debug!(
                    tenant = %class.tenant_id,
                    class = %class.class_key,
                    declared = view.declared,
                    truncated = view.truncated,
                    "do alarm scan incomplete; marking class unknown"
                );
                if let Err(e) = index.mark_unknown(&class, now) {
                    tracing::warn!(tenant = %class.tenant_id, class = %class.class_key,
                        error = %e, "do alarm index mark-unknown failed");
                }
            }
            Err(e) => {
                tracing::debug!(tenant = %class.tenant_id, class = %class.class_key,
                    error = %e, "do alarm scan failed; marking class unknown");
                if let Err(e) = index.mark_unknown(&class, now) {
                    tracing::warn!(tenant = %class.tenant_id, class = %class.class_key,
                        error = %e, "do alarm index mark-unknown failed");
                }
            }
        }
    }

    /// Derive and push one tenant gate per pod from the alarm index. A tenant
    /// with any declared DO class that is not fully scanned, unknown, or has an
    /// alarm inside the lead window is published as unsafe.
    async fn publish_alarm_gates(
        &self,
        plan: &ReportPlan,
        assignments: &BTreeMap<String, PodAssignment>,
        now_ms: i64,
    ) {
        let Some(index) = &self.alarm_index else {
            return;
        };
        let now = now_ms.max(0) as u64;
        for assignment in assignments.values() {
            let mut by_tenant: BTreeMap<String, Vec<&InstanceTarget>> = BTreeMap::new();
            for target in &plan.do_classes {
                if assignment
                    .workers
                    .iter()
                    .any(|w| w.tenant_id == target.tenant_id && w.worker_id == target.worker_id)
                {
                    by_tenant
                        .entry(target.tenant_id.clone())
                        .or_default()
                        .push(target);
                }
            }
            for (tenant_id, targets) in by_tenant {
                let safe = targets.iter().all(|target| {
                    let class = AlarmClass {
                        tenant_id: target.tenant_id.clone(),
                        worker_id: target.worker_id.clone(),
                        class_key: target.class_key.clone(),
                    };
                    index.is_safe_to_sleep_stage2(&class, now, ALARM_SAFETY_LEAD_MS)
                });
                crate::metrics::alarm_gate(safe);
                let gate = AlarmGate {
                    tenant_id,
                    safe,
                    ttl_ms: ALARM_GATE_TTL_MS,
                };
                if let Err(e) = self.io.push_alarm_gate(&assignment.pod_id, &gate).await {
                    tracing::debug!(pod = %assignment.pod_id, tenant = %gate.tenant_id,
                        error = %e, "do alarm gate push failed; tenant stays resident");
                }
            }
        }
    }

    /// Collect one report for the pod assignments the controller currently
    /// holds, then push it. A push whose acknowledgement is lost leaves the
    /// report pending and replays it unchanged (same `sampledAtMs`) before
    /// the next collection; the control plane stores reports idempotently
    /// per `(cell, sampledAtMs)`, so no window is doubled. When a state file
    /// is configured the baselines and pending report are persisted, so a
    /// controller-only restart continues from the last acknowledged counters.
    pub async fn tick(
        &mut self,
        desired: &ComputeDesired,
        assignments: &BTreeMap<String, PodAssignment>,
        now_ms: i64,
    ) -> Result<TickReport, String> {
        // Land an earlier push whose response was lost before collecting
        // anything newer. The replayed body and timestamp are identical to
        // the first attempt, so a plane that already stored it dedupes it.
        if let Some(pending) = self.pending_report.clone() {
            match self.io.push(&pending).await {
                Ok(()) => {
                    self.pending_report = None;
                    if let Err(e) = self.persist_state().await {
                        tracing::warn!(
                            error = %e,
                            "report state: pending clear persist failed; replay is idempotent"
                        );
                    }
                }
                Err(e) => return Err(e),
            }
        }
        // The plane dedupes a cell's reports by sampledAtMs. Never reuse a
        // timestamp after a restart or clock step backwards, or a fresh
        // report would be dropped as a duplicate of an earlier window.
        let now_ms = match self.last_tick_ms {
            Some(previous) if now_ms <= previous => previous.saturating_add(1),
            _ => now_ms,
        };
        let plan = ReportPlan::from_desired(desired);
        // Snapshot every counter baseline this tick is about to advance
        // (pod deltas, D1 query counters, DO usage, container usage). The
        // snapshot is persisted TOGETHER with the built report before the
        // push: a failure before that checkpoint restores it, while an
        // ambiguous push keeps the checkpoint so the exact report replays.
        let saved_baselines = self.capture_baselines();
        macro_rules! restore_baselines {
            () => {{
                self.pending_report = None;
                self.apply_baselines(saved_baselines.clone());
            }};
        }
        if let Some(index) = &self.alarm_index {
            match index.apply_plan(&plan.alarm_classes()) {
                Ok(0) => {}
                Ok(pruned) => tracing::info!(pruned, "do alarm index pruned stale classes"),
                Err(e) => tracing::warn!(error = %e, "do alarm index plan prune failed"),
            }
        }
        let mut report = TickReport::default();
        let mut pods = Vec::new();
        for pod_id in assignments.keys() {
            match self.io.scrape(pod_id).await {
                Ok(text) => {
                    let samples = parse_exposition(&text);
                    let (pod, state) =
                        build_pod_report(pod_id, &samples, self.state.get(pod_id), now_ms);
                    self.state.insert(pod_id.clone(), state);
                    report.pods += 1;
                    pods.push(pod);
                }
                Err(e) => report.errors.push(format!("scrape {pod_id}: {e}")),
            }
        }

        let mut resources = ResourcesReport {
            sampled_at_ms: now_ms,
            ..Default::default()
        };
        let mut instance_budget = MAX_TOTAL_INSTANCES;
        let mut table_budget = MAX_TOTAL_TABLES;
        if !plan.d1.is_empty() || !plan.queues.is_empty() {
            match self.io.stats(&plan.d1, &plan.d1_shapes, &plan.queues).await {
                Ok(stats) => {
                    let process_started_at_ms = stats.process_started_at_ms;
                    for entry in stats.databases {
                        match entry.stats {
                            Some(s) => {
                                report.d1 += 1;
                                let mut tables = s.tables;
                                let allowed = table_budget.min(MAX_TABLES_PER_DB);
                                if tables.len() > allowed {
                                    tables.truncate(allowed);
                                }
                                table_budget = table_budget.saturating_sub(tables.len());
                                let queries = s.queries.as_ref().map(|q| {
                                    self.d1_queries.diff_and_commit(
                                        &entry.database_id,
                                        q,
                                        process_started_at_ms,
                                    )
                                });
                                resources.d1.insert(
                                    entry.database_id,
                                    D1Stats {
                                        size_bytes: s.database_bytes,
                                        page_count: s.page_count,
                                        page_size: s.page_size,
                                        table_count: s.table_count,
                                        tables,
                                        index_count: s.index_count,
                                        user_version: s.user_version,
                                        queries,
                                        query_shapes: s.query_shapes,
                                    },
                                );
                            }
                            None => report.errors.push(format!(
                                "d1 {}: {}",
                                entry.database_id,
                                entry
                                    .error
                                    .map(bounded_error)
                                    .unwrap_or_else(|| "unknown error".into())
                            )),
                        }
                    }
                    for entry in stats.queues {
                        match entry.metrics {
                            Some(m) => {
                                report.queues += 1;
                                resources.queues.insert(
                                    entry.queue_id,
                                    QueueStats {
                                        delivered: m.delivered_count,
                                        backlog: m.backlog_count,
                                        backlog_bytes: m.backlog_bytes,
                                        oldest_message_timestamp_ms: m.oldest_message_timestamp_ms,
                                        visible: m.visible_count,
                                        in_flight: m.in_flight_count,
                                        delayed: m.delayed_count,
                                        dead: m.dead_count,
                                        message_retention_ms: m.message_retention_ms,
                                    },
                                );
                            }
                            None => report.errors.push(format!(
                                "queue {}: {}",
                                entry.queue_id,
                                entry
                                    .error
                                    .map(bounded_error)
                                    .unwrap_or_else(|| "unknown error".into())
                            )),
                        }
                    }
                }
                Err(e) => report.errors.push(format!("stats: {e}")),
            }
        }
        // Baselines track the plan, not the stats response: a database whose
        // stats errored keeps its baseline (counts accumulate across the gap
        // and the next good sample diffs correctly), while one dropped from
        // the desired state re-baselines if it is ever bound again.
        self.d1_queries
            .last
            .retain(|id, _| plan.d1.iter().any(|d| d == id));

        let pod_of = |worker_id: &str| -> Option<String> {
            assignments
                .values()
                .find(|a| a.workers.iter().any(|w| w.worker_id == worker_id))
                .map(|a| a.pod_id.clone())
        };
        for target in &plan.workflows {
            if instance_budget == 0 {
                report
                    .errors
                    .push("instances: report budget exhausted; remaining classes skipped".into());
                break;
            }
            let Some(pod) = pod_of(&target.worker_id) else {
                report
                    .errors
                    .push(format!("workflow {}: worker not assigned", target.name));
                continue;
            };
            match self.io.workflow_instances(&pod, target).await {
                Ok(view) => {
                    let set = instance_set(view, instance_budget);
                    instance_budget = instance_budget.saturating_sub(set.instances.len());
                    report.workflows += 1;
                    resources
                        .workflows
                        .entry(target.worker_id.clone())
                        .or_default()
                        .insert(target.name.clone(), set);
                }
                Err(e) => report.errors.push(format!("workflow {}: {e}", target.name)),
            }
            self.observe_alarms(&pod, target, now_ms).await;
        }
        for target in &plan.do_classes {
            if instance_budget == 0 {
                report
                    .errors
                    .push("instances: report budget exhausted; remaining classes skipped".into());
                break;
            }
            let Some(pod) = pod_of(&target.worker_id) else {
                report
                    .errors
                    .push(format!("do class {}: worker not assigned", target.name));
                continue;
            };
            match self.io.instances(&pod, target).await {
                Ok(view) => {
                    let usage = self.do_usage_for(target, view.usage.as_ref());
                    let mut set = instance_set(view, instance_budget);
                    set.usage = usage;
                    set.takeover = self
                        .takeover
                        .as_ref()
                        .and_then(|v| v.get(&target.tenant_id))
                        .map(|s| s.as_str().to_string());
                    instance_budget = instance_budget.saturating_sub(set.instances.len());
                    report.do_classes += 1;
                    resources
                        .durable_objects
                        .entry(target.worker_id.clone())
                        .or_default()
                        .insert(target.class_name.clone(), set);
                }
                Err(e) => report.errors.push(format!("do class {}: {e}", target.name)),
            }
            self.observe_alarms(&pod, target, now_ms).await;
        }
        self.do_usage.retain_plan(&plan.do_classes);
        // One coalesced index flush per tick (all observe/mark-unknown
        // fold-ins above only marked the state dirty). The synchronous
        // fsync runs on a blocking thread, not a tokio worker.
        if let Some(index) = &self.alarm_index {
            let index = index.clone();
            match tokio::task::spawn_blocking(move || index.flush()).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    tracing::warn!(error = %e, "do alarm index flush failed; next tick retries");
                }
                Err(e) => {
                    tracing::warn!(error = %e, "do alarm index flush task failed");
                }
            }
        }
        self.publish_alarm_gates(&plan, assignments, now_ms).await;
        if let Some(index) = &self.alarm_index {
            if let Err(e) = self.io.push_alarms(&index.export()).await {
                tracing::debug!(error = %e, "do alarm snapshot push failed");
            }
        }
        if report.errors.len() > MAX_REPORT_ERRORS {
            report.errors.truncate(MAX_REPORT_ERRORS - 1);
            report.errors.push("errors truncated".into());
        }
        resources.errors = report.errors.clone();

        let window_ms = self
            .last_tick_ms
            .map(|prev| (now_ms - prev).clamp(0, MAX_WINDOW_MS))
            .unwrap_or(0);
        let mut report_body = CellReport {
            schema_version: REPORT_SCHEMA_VERSION,
            cell_id: self.cell_id.clone(),
            sampled_at_ms: now_ms,
            window_ms,
            pods,
            resources: Some(resources),
            host: self.host_sampler.as_mut().and_then(|s| s.sample(now_ms)),
            containers: self
                .container_usage
                .as_mut()
                .map(|r| r.read(now_ms))
                .unwrap_or_default(),
        };
        let encode =
            |body: &CellReport| serde_json::to_vec(body).map_err(|e| format!("encode report: {e}"));
        let mut bytes = match encode(&report_body) {
            Ok(b) => b,
            Err(e) => {
                restore_baselines!();
                return Err(e);
            }
        };
        if bytes.len() > MAX_REPORT_BYTES {
            tracing::warn!(
                bytes = bytes.len(),
                "cell report oversize — dropping point-in-time resource lists"
            );
            report_body = shrink_report(report_body);
            bytes = match encode(&report_body) {
                Ok(b) => b,
                Err(e) => {
                    restore_baselines!();
                    return Err(e);
                }
            };
        }
        if bytes.len() > MAX_REPORT_BYTES {
            report_body.resources = None;
            bytes = match encode(&report_body) {
                Ok(b) => b,
                Err(e) => {
                    restore_baselines!();
                    return Err(e);
                }
            };
        }
        if bytes.len() > MAX_REPORT_BYTES {
            restore_baselines!();
            return Err(format!("report too large ({} bytes)", bytes.len()));
        }
        // Persist the candidate baselines and the exact report before the
        // push so a crash after delivery (or a dropped acknowledgement)
        // replays the same report instead of re-differencing already
        // accepted counters into a new window.
        self.last_tick_ms = Some(now_ms);
        self.pending_report = Some(report_body.clone());
        if let Err(e) = self.persist_state().await {
            restore_baselines!();
            return Err(e);
        }
        match self.io.push(&report_body).await {
            Ok(()) => {
                self.pending_report = None;
                if let Err(e) = self.persist_state().await {
                    tracing::warn!(
                        error = %e,
                        "report state: acknowledged baseline persist failed; next checkpoint retries"
                    );
                }
                Ok(report)
            }
            Err(e) => Err(e),
        }
    }
}

// ======================= production HTTP =======================

pub struct HttpReportIo {
    http: reqwest::Client,
    pods: BTreeMap<String, String>,
    control_plane_url: String,
    cell_id: String,
    token: SharedTokenProvider,
    stats: Option<Box<crate::d1ops::D1OpsExecutor>>,
    timeout: Duration,
}

impl HttpReportIo {
    pub fn new(
        pods: &[(String, String)],
        control_plane_url: &str,
        cell_id: &str,
        token: impl IntoTokenProvider,
        stats: Option<crate::d1ops::D1OpsExecutor>,
        timeout: Duration,
    ) -> Result<Self, String> {
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .connect_timeout(timeout.min(Duration::from_secs(2)))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| format!("report http: {e}"))?;
        let mut map = BTreeMap::new();
        for (id, base) in pods {
            let base = base.trim_end_matches('/').to_string();
            let url = reqwest::Url::parse(&base).map_err(|e| format!("pod {id}: {e}"))?;
            if url.scheme() != "http" {
                return Err(format!("pod {id} must be http"));
            }
            map.insert(id.clone(), base);
        }
        Ok(Self {
            http,
            pods: map,
            control_plane_url: control_plane_url.trim_end_matches('/').to_string(),
            cell_id: cell_id.to_string(),
            token: token.into_token_provider(),
            stats: stats.map(Box::new),
            timeout,
        })
    }

    fn pod(&self, pod_id: &str) -> Result<&str, String> {
        self.pods
            .get(pod_id)
            .map(String::as_str)
            .ok_or_else(|| format!("unknown pod {pod_id}"))
    }
}

/// Stream a pod response body under a hard `cap` and abort as soon as the
/// cap is crossed, instead of buffering the whole body first (issue #598).
/// A truthful Content-Length over the cap is refused before any body byte
/// is read; a missing or lying one is still caught by the streaming bound,
/// so the peer controls at most `cap` plus one chunk of memory.
async fn read_pod_body(
    mut resp: reqwest::Response,
    cap: usize,
    what: &'static str,
) -> Result<Vec<u8>, String> {
    let declared = resp.content_length();
    if declared.map(|len| len > cap as u64).unwrap_or(false) {
        return Err(format!("{what} body too large"));
    }
    // Never reserve more than the cap, even for a declared length.
    let mut bytes = Vec::with_capacity(declared.unwrap_or(0).min(cap as u64) as usize);
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("{what} body: {e}"))?
    {
        let total = bytes.len().saturating_add(chunk.len());
        if total > cap {
            return Err(format!("{what} body too large"));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

/// Discard up to `cap` bytes of a response body (plus at most one chunk
/// past it) so a keep-alive connection can be reused, then drop the
/// rest unread. Returns how many bytes were drained. The body is
/// diagnostic only — it is never materialized whole, however large the
/// peer's chunked error body is.
async fn drain_response_body(mut resp: reqwest::Response, cap: usize) -> usize {
    let mut drained = 0usize;
    while drained < cap {
        match resp.chunk().await {
            // An empty chunk is not end-of-body (reqwest signals that
            // with `None`); keep draining so a peer sending empty
            // frames first cannot cut the keep-alive reuse short.
            Ok(Some(chunk)) => {
                drained = drained.saturating_add(chunk.len());
            }
            _ => break,
        }
    }
    drained
}

#[async_trait::async_trait]
impl ReportIo for HttpReportIo {
    async fn scrape(&self, pod_id: &str) -> Result<String, String> {
        let url = format!("{}/metrics", self.pod(pod_id)?);
        let resp = tokio::time::timeout(self.timeout, self.http.get(&url).send())
            .await
            .map_err(|_| "metrics timeout".to_string())?
            .map_err(|e| format!("metrics transport: {e}"))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(format!("metrics status {status}"));
        }
        let bytes = read_pod_body(resp, MAX_SCRAPE_BYTES, "metrics").await?;
        String::from_utf8(bytes).map_err(|_| "metrics body is not UTF-8".into())
    }

    async fn instances(
        &self,
        pod_id: &str,
        target: &InstanceTarget,
    ) -> Result<InstancesView, String> {
        self.read_instances(pod_id, target, false).await
    }
    async fn workflow_instances(
        &self,
        pod_id: &str,
        target: &InstanceTarget,
    ) -> Result<InstancesView, String> {
        self.read_instances(pod_id, target, true).await
    }

    async fn alarms(&self, pod_id: &str, target: &InstanceTarget) -> Result<AlarmsView, String> {
        let base = self.pod(pod_id)?;
        let url = format!("{base}/v1/introspect/alarms");
        let body = serde_json::json!({
            "tenantId": target.tenant_id,
            "workerId": target.worker_id,
            "classKey": target.class_key,
        });
        let resp = tokio::time::timeout(
            self.timeout,
            self.http
                .post(&url)
                .control_auth(base)
                .header("content-type", "application/json")
                .json(&body)
                .send(),
        )
        .await
        .map_err(|_| "alarms timeout".to_string())?
        .map_err(|e| format!("alarms transport: {e}"))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(format!("alarms status {status}"));
        }
        let bytes = read_pod_body(resp, MAX_INSTANCE_BYTES, "alarms").await?;
        serde_json::from_slice(&bytes).map_err(|e| format!("alarms decode: {e}"))
    }

    async fn push_alarm_gate(&self, pod_id: &str, gate: &AlarmGate) -> Result<(), String> {
        let base = self.pod(pod_id)?;
        let url = format!("{base}/v1/do-alarm/gate");
        let resp = tokio::time::timeout(
            self.timeout,
            self.http
                .post(&url)
                .control_auth(base)
                .header("content-type", "application/json")
                .json(gate)
                .send(),
        )
        .await
        .map_err(|_| "alarm gate timeout".to_string())?
        .map_err(|e| format!("alarm gate transport: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("alarm gate status {}", resp.status()));
        }
        Ok(())
    }

    async fn push_alarms(&self, snapshot: &AlarmSnapshot) -> Result<(), String> {
        let url = format!(
            "{}/api/internal/clusters/{}/of/alarms",
            self.control_plane_url.trim_end_matches('/'),
            self.cell_id
        );
        let resp = tokio::time::timeout(
            self.timeout,
            self.http
                .post(&url)
                .bearer_auth(self.token.token())
                .json(snapshot)
                .send(),
        )
        .await
        .map_err(|_| "alarm snapshot timeout".to_string())?
        .map_err(|e| format!("alarm snapshot transport: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("alarm snapshot status {}", resp.status()));
        }
        Ok(())
    }

    async fn stats(
        &self,
        d1: &[String],
        shape_d1: &[String],
        queues: &[String],
    ) -> Result<StatsPayload, String> {
        let Some(stats) = &self.stats else {
            return Ok(StatsPayload::default());
        };
        let value = stats.stats(d1, shape_d1, queues).await?;
        serde_json::from_value(value).map_err(|e| format!("stats decode: {e}"))
    }

    async fn push(&self, report: &CellReport) -> Result<(), String> {
        let mut status = self.post_report(report).await?;
        // A control plane older than `host.cpuCount` rejects the whole report
        // for the unknown key. Losing the optional CPU count is better than
        // replaying a report it can never accept, so drop it and retry once.
        if status == reqwest::StatusCode::BAD_REQUEST {
            if let Some(legacy) = without_cpu_count(report) {
                status = self.post_report(&legacy).await?;
            }
        }
        if !status.is_success() {
            return Err(format!("report push status {status}"));
        }
        Ok(())
    }
}

/// The same report without `host.cpuCount`; `None` when it carries none.
fn without_cpu_count(report: &CellReport) -> Option<CellReport> {
    report.host.as_ref()?.cpu_count?;
    let mut legacy = report.clone();
    legacy.host.as_mut()?.cpu_count = None;
    Some(legacy)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_labels_escapes_and_values() {
        let text = r#"
# HELP of_worker_requests_total Requests
of_worker_requests_total{cell_id="c",worker_id="team:w",status_class="2xx"} 12
of_worker_request_duration_seconds_bucket{le="0.005",worker_id="team:w"} 3
of_host_build_info{version="1.2.3"} 1 1760000000
bad line
of_worker_inflight_requests{worker_id="a\"b"} 2
"#;
        let samples = parse_exposition(text);
        assert_eq!(samples.len(), 4, "{samples:?}");
        assert_eq!(samples[0].name, "of_worker_requests_total");
        assert_eq!(samples[0].labels["status_class"], "2xx");
        assert_eq!(samples[0].value, 12.0);
        assert_eq!(samples[1].labels["le"], "0.005");
        assert_eq!(samples[2].labels["version"], "1.2.3");
        assert_eq!(samples[2].value, 1.0);
        assert_eq!(samples[3].labels["worker_id"], "a\"b");
    }

    fn samples(counter: f64) -> Vec<Sample> {
        parse_exposition(&format!(
            r#"
process_start_time_seconds 1000
of_worker_requests_total{{worker_id="team:w",status_class="2xx"}} {counter}
of_worker_requests_total{{worker_id="team:w",status_class="5xx"}} 1
of_worker_exceptions_total{{worker_id="team:w",reason="upstream_timeout"}} 1
of_worker_request_duration_seconds_bucket{{worker_id="team:w",le="0.005"}} 2
of_worker_request_duration_seconds_bucket{{worker_id="team:w",le="0.05"}} 3
of_worker_request_duration_seconds_sum{{worker_id="team:w"}} 0.06
of_worker_request_duration_seconds_count{{worker_id="team:w"}} 3
of_worker_inflight_requests{{worker_id="team:w"}} 2
of_tenant_cpu_seconds_total{{tenant_id="team"}} {counter}
of_tenant_memory_rss_bytes{{tenant_id="team"}} 1024
of_host_tenant_hibernated_seconds{{tenant_id="team"}} 45.5
of_host_do_objects{{tenant="team",worker="team:w"}} 4
of_host_do_storage_bytes{{tenant="team",worker="team:w"}} 8192
of_host_launches_total{{outcome="ready",reason="none"}} 2
of_host_wake_total{{source="request",outcome="ok"}} 1
of_host_wake_seconds_bucket{{le="0.05"}} 1
of_host_wake_seconds_sum 0.02
of_host_wake_seconds_count 1
"#
        ))
    }

    #[test]
    fn first_sample_uses_process_uptime_and_next_uses_delta() {
        let (first, state) = build_pod_report("pod-0", &samples(10.0), None, 1_060_000);
        assert!(first.first_sample);
        assert!(!first.reset);
        assert_eq!(first.window_ms, 60_000);
        assert_eq!(first.workers[0].requests, 11);
        assert_eq!(first.workers[0].server_errors, 1);
        assert_eq!(first.workers[0].error_requests, 1);
        assert_eq!(first.workers[0].request_duration.count, 3);
        assert_eq!(first.workers[0].request_duration.buckets.len(), 2);
        assert_eq!(first.workers[0].inflight, 2);
        assert_eq!(first.tenants[0].cpu_seconds, 10.0);
        assert_eq!(first.tenants[0].do_storage[0].objects, 4);
        assert_eq!(first.tenants[0].do_storage[0].storage_bytes, 8192);
        assert_eq!(first.launches.ready, 2);
        assert_eq!(first.wakes.ok, 1);
        assert_eq!(first.wake_seconds.count, 1);

        let (second, _) = build_pod_report("pod-0", &samples(16.0), Some(&state), 1_090_000);
        assert!(!second.first_sample);
        assert_eq!(second.window_ms, 30_000);
        assert_eq!(second.workers[0].requests, 6); // 2xx delta only; the 5xx series did not move
        assert_eq!(second.tenants[0].cpu_seconds, 6.0);
        assert_eq!(second.launches.ready, 0); // unchanged counter
        assert_eq!(second.workers[0].inflight, 2); // gauge, not a delta
                                                   // Gauge passthrough: identical samples → identical value, never
                                                   // a second window's worth accumulated on top.
        assert_eq!(first.tenants[0].hibernated_seconds, 45.5);
        assert_eq!(second.tenants[0].hibernated_seconds, 45.5);
    }

    #[test]
    fn process_restart_marks_reset_and_rebaselines() {
        let (_, state) = build_pod_report("pod-0", &samples(10.0), None, 1_060_000);
        let mut restarted = samples(1.0);
        for s in &mut restarted {
            if s.name == "process_start_time_seconds" {
                s.value = 2000.0;
            }
        }
        let (report, _) = build_pod_report("pod-0", &restarted, Some(&state), 1_100_000);
        assert!(report.reset);
        assert_eq!(report.window_ms, 0.max(1_100_000 - 2_000_000));
        assert_eq!(report.workers[0].requests, 2); // current values counted again
    }

    #[test]
    fn inf_histogram_bucket_never_reaches_the_wire() {
        // Real workerd exposition always ends duration histograms with
        // le="+Inf"; serde_json would serialize the non-finite f64 as null
        // and the control plane's strict schema rejects the whole report.
        let exposition = |counter: f64| {
            parse_exposition(&format!(
                r#"
process_start_time_seconds 1000
of_worker_requests_total{{worker_id="team:w",status_class="2xx"}} {counter}
of_worker_request_duration_seconds_bucket{{worker_id="team:w",le="0.005"}} 2
of_worker_request_duration_seconds_bucket{{worker_id="team:w",le="+Inf"}} 3
of_worker_request_duration_seconds_sum{{worker_id="team:w"}} 0.06
of_worker_request_duration_seconds_count{{worker_id="team:w"}} 3
of_tenant_cpu_seconds_total{{tenant_id="team"}} {counter}
of_tenant_memory_rss_bytes{{tenant_id="team"}} 1024
"#
            ))
        };
        let (_, state) = build_pod_report("pod-0", &exposition(10.0), None, 1_060_000);
        let (report, _) = build_pod_report("pod-0", &exposition(16.0), Some(&state), 1_090_000);
        let duration = &report.workers[0].request_duration;
        assert!(
            duration.buckets.iter().all(|b| b.le.is_finite()),
            "{:?}",
            duration.buckets
        );
        let wire = serde_json::to_string(&report).expect("report serializes");
        assert!(!wire.contains("\"le\":null"), "{wire}");
    }

    #[test]
    fn new_series_after_first_sample_contributes_zero() {
        let (_, state) = build_pod_report("pod-0", &samples(10.0), None, 1_060_000);
        let mut later = samples(10.0);
        later.push(Sample {
            name: "of_worker_requests_total".into(),
            labels: BTreeMap::from([
                ("worker_id".into(), "team:new".into()),
                ("status_class".into(), "2xx".into()),
            ]),
            value: 99.0,
        });
        let (report, _) = build_pod_report("pod-0", &later, Some(&state), 1_090_000);
        let new = report
            .workers
            .iter()
            .find(|w| w.worker_id == "team:new")
            .unwrap();
        assert_eq!(new.requests, 0);
    }

    #[test]
    fn wire_fixture_matches_types_exactly() {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../../fixtures/of-wire/cell-report.json")).unwrap();
        let report: CellReport = serde_json::from_value(fixture.clone()).unwrap();
        assert_eq!(report.schema_version, REPORT_SCHEMA_VERSION);
        assert_eq!(serde_json::to_value(&report).unwrap(), fixture);
    }

    #[test]
    fn instance_budget_truncates_and_marks_the_set() {
        let view = InstancesView {
            active_instances: None,
            workflow_states: None,
            declared: true,
            instances: vec![
                Instance {
                    id: "a".repeat(64),
                    bytes: 1,
                },
                Instance {
                    id: "b".repeat(64),
                    bytes: 2,
                },
                Instance {
                    id: "c".repeat(64),
                    bytes: 3,
                },
            ],
            storage_bytes: 6,
            truncated: false,
            sampled_at_ms: 1,
            usage: None,
        };
        let set = instance_set(view, 2);
        assert_eq!(set.instance_count, 3);
        assert_eq!(set.instances.len(), 2);
        assert!(set.truncated);
    }

    #[test]
    fn instance_set_omits_usage_when_the_host_does_not_meter_it() {
        let view = InstancesView {
            active_instances: None,
            workflow_states: None,
            declared: true,
            instances: Vec::new(),
            storage_bytes: 0,
            truncated: false,
            sampled_at_ms: 1,
            usage: None,
        };
        let set = instance_set(view, 10);
        let v = serde_json::to_value(&set).unwrap();
        assert!(
            !v.as_object().unwrap().contains_key("usage"),
            "usage key absent rather than null: {v}"
        );
    }

    #[test]
    fn errors_are_bounded() {
        let long = "x".repeat(MAX_ERROR_CHARS * 10);
        assert_eq!(bounded_error(long).chars().count(), MAX_ERROR_CHARS);
    }

    #[test]
    fn shrink_report_clears_point_in_time_lists() {
        let report: CellReport =
            serde_json::from_str(include_str!("../../fixtures/of-wire/cell-report.json")).unwrap();
        let original = report.resources.clone().unwrap();
        let counts: Vec<u64> = original
            .workflows
            .values()
            .flat_map(|m| m.values())
            .chain(original.durable_objects.values().flat_map(|m| m.values()))
            .map(|s| s.instance_count)
            .collect();
        let shrunk = shrink_report(report);
        let resources = shrunk.resources.unwrap();
        for (i, set) in resources
            .workflows
            .values()
            .flat_map(|m| m.values())
            .chain(resources.durable_objects.values().flat_map(|m| m.values()))
            .enumerate()
        {
            assert!(set.instances.is_empty());
            assert_eq!(set.instance_count, counts[i]);
            assert!(set.truncated);
        }
        for stats in resources.d1.values() {
            assert!(stats.tables.is_empty());
        }
    }

    #[test]
    fn usage_keeps_a_max_class_report_within_the_size_cap() {
        // 64 is the signed desired's per-worker DO class limit.
        const MAX_CLASSES: usize = 64;
        let mut report: CellReport =
            serde_json::from_str(include_str!("../../fixtures/of-wire/cell-report.json")).unwrap();
        let usage = DoUsage {
            rows_read: 812,
            rows_written: 26,
            kv_rows_read_estimated: 120,
            kv_rows_written_estimated: 40,
            delete_all_calls: 1,
            requests: DoRequestUsage {
                http: 40,
                rpc: 12,
                alarm: 2,
                ws_upgrade: 1,
                ws_messages_in: 3,
            },
            active_seconds: 12.5,
            complete: true,
        };
        let mut workers = BTreeMap::new();
        for worker in 0..2 {
            let mut classes = BTreeMap::new();
            for class in 0..MAX_CLASSES {
                classes.insert(
                    format!("Class{class}"),
                    InstanceSet {
                        declared: true,
                        instances: (0..MAX_INSTANCES_PER_CLASS)
                            .map(|i| Instance {
                                id: format!("{i:064x}"),
                                bytes: 4096,
                            })
                            .collect(),
                        instance_count: MAX_INSTANCES_PER_CLASS as u64,
                        storage_bytes: 4096 * MAX_INSTANCES_PER_CLASS as u64,
                        sampled_at_ms: 1,
                        usage: Some(usage.clone()),
                        ..Default::default()
                    },
                );
            }
            workers.insert(format!("team-001:w{worker}"), classes);
        }
        report.resources.as_mut().unwrap().durable_objects = workers;
        assert!(serde_json::to_vec(&report).unwrap().len() > MAX_REPORT_BYTES);

        let shrunk = shrink_report(report);
        let bytes = serde_json::to_vec(&shrunk).unwrap();
        assert!(bytes.len() < MAX_REPORT_BYTES, "{} bytes", bytes.len());
        for set in shrunk
            .resources
            .as_ref()
            .unwrap()
            .durable_objects
            .values()
            .flat_map(|classes| classes.values())
        {
            assert!(set.instances.is_empty(), "point-in-time list dropped");
            assert_eq!(
                set.usage.as_ref().map(|u| u.rows_read),
                Some(812),
                "usage is a metric and survives the shrink"
            );
        }
    }

    fn usage_row(i: usize) -> crate::container_usage::ContainerUsageReport {
        crate::container_usage::ContainerUsageReport {
            container_id: format!("c{i}"),
            team_id: "t".into(),
            instance: format!("i{i}"),
            sampled_at_ms: 1,
            cpu_seconds: Some(1.0),
            memory_bytes: Some(1),
            memory_max_bytes: None,
            net_rx_bytes: Some(1),
            net_tx_bytes: Some(1),
            blk_read_bytes: Some(1),
            blk_write_bytes: Some(1),
            volumes: vec![],
        }
    }

    #[test]
    fn report_omits_empty_containers() {
        let report: CellReport =
            serde_json::from_str(include_str!("../../fixtures/of-wire/cell-report.json")).unwrap();
        assert!(report.containers.is_empty());
        let v = serde_json::to_value(&report).unwrap();
        assert!(v.get("containers").is_none());
    }

    #[test]
    fn shrink_drops_containers_first() {
        let mut report: CellReport =
            serde_json::from_str(include_str!("../../fixtures/of-wire/cell-report.json")).unwrap();
        report.host = Some(crate::host_metrics::HostReport {
            node: "n".into(),
            sampled_at_ms: 1,
            cpu_usage_ratio: None,
            cpu_count: None,
            mem_total_bytes: None,
            mem_available_bytes: None,
            load1: None,
            disks: vec![],
        });
        report.containers = (0..2000).map(usage_row).collect();
        assert!(serde_json::to_vec(&report).unwrap().len() > 100_000);
        let shrunk = shrink_report(report);
        assert!(shrunk.containers.is_empty());
        assert!(shrunk.host.is_some());
    }

    #[test]
    fn plan_derives_resources_from_desired() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../snapshot-protocol/fixtures/ts_compute_desired.json"
        ))
        .unwrap();
        let envelope: serde_json::Value =
            serde_json::from_str(fixture["envelope"].as_str().unwrap()).unwrap();
        let desired: ComputeDesired = serde_json::from_value(envelope["payload"].clone()).unwrap();
        let plan = ReportPlan::from_desired(&desired);
        assert!(plan.workflows.iter().any(|w| w.name == "notify-flow"));
        assert!(plan.workflows.iter().any(|w| w.name == "order-pipeline"));
        assert!(plan
            .do_classes
            .iter()
            .any(|d| d.class_name == "Counter" && d.worker_id == "worker-a"));
        assert!(plan
            .do_classes
            .iter()
            .any(|d| d.class_name == "Shared" && d.worker_id == "worker-b"));
        assert!(plan.d1.is_empty());
        assert!(plan.queues.is_empty());
        let alarm_classes = plan.alarm_classes();
        assert_eq!(alarm_classes.len(), 4);
        for target in plan.workflows.iter().chain(plan.do_classes.iter()) {
            assert!(alarm_classes.contains(&AlarmClass {
                tenant_id: target.tenant_id.clone(),
                worker_id: target.worker_id.clone(),
                class_key: target.class_key.clone(),
            }));
        }

        // D1 Query Insights is per-database signed desired state: only the
        // explicitly marked database id is passed to the stats collector's
        // shape-renewal list.
        let mut payload = envelope["payload"].clone();
        payload["tenants"][0]["workers"][0]["bindings"] = serde_json::json!([
            {
                "type":"d1",
                "name":"DB",
                "databaseId":"b".repeat(26),
                "epoch":1,
                "permissions":{"read":true,"write":true},
                "queryInsights":true
            },
            {
                "type":"d1",
                "name":"DB2",
                "databaseId":"c".repeat(26),
                "epoch":1,
                "permissions":{"read":true,"write":true}
            }
        ]);
        let desired: ComputeDesired = serde_json::from_value(payload).unwrap();
        let plan = ReportPlan::from_desired(&desired);
        assert_eq!(plan.d1, vec!["b".repeat(26), "c".repeat(26)]);
        assert_eq!(plan.d1_shapes, vec!["b".repeat(26)]);
    }

    struct MemoryIo {
        pushes: std::sync::Arc<std::sync::Mutex<Vec<CellReport>>>,
        gates: std::sync::Arc<std::sync::Mutex<Vec<(String, AlarmGate)>>>,
    }

    #[async_trait::async_trait]
    impl ReportIo for MemoryIo {
        async fn scrape(&self, _pod_id: &str) -> Result<String, String> {
            Ok("process_start_time_seconds 1000\nof_worker_requests_total{worker_id=\"team:w\",status_class=\"2xx\"} 3".into())
        }
        async fn instances(
            &self,
            _pod_id: &str,
            _target: &InstanceTarget,
        ) -> Result<InstancesView, String> {
            Ok(InstancesView {
                active_instances: None,
                workflow_states: None,
                declared: true,
                instances: vec![Instance {
                    id: "a".repeat(64),
                    bytes: 4096,
                }],
                storage_bytes: 4096,
                truncated: false,
                sampled_at_ms: 1,
                usage: None,
            })
        }
        async fn alarms(
            &self,
            _pod_id: &str,
            _target: &InstanceTarget,
        ) -> Result<AlarmsView, String> {
            Ok(AlarmsView {
                declared: true,
                instances: vec![AlarmInstance {
                    id: "a".repeat(64),
                    alarm_at_ms: Some(42),
                    alarm_known: true,
                }],
                truncated: false,
                sampled_at_ms: 1,
            })
        }
        async fn stats(
            &self,
            d1: &[String],
            _: &[String],
            queues: &[String],
        ) -> Result<StatsPayload, String> {
            Ok(StatsPayload {
                process_started_at_ms: Some(1_000),
                databases: d1
                    .iter()
                    .map(|id| StatsDatabase {
                        database_id: id.clone(),
                        stats: Some(OfDbStats {
                            database_bytes: 4096,
                            page_count: 1,
                            page_size: 4096,
                            table_count: 2,
                            tables: vec!["t".into()],
                            index_count: 0,
                            user_version: 0,
                            queries: None,
                            query_shapes: None,
                        }),
                        error: None,
                    })
                    .collect(),
                queues: queues
                    .iter()
                    .map(|id| StatsQueue {
                        queue_id: id.clone(),
                        metrics: Some(OfQueueMetrics {
                            delivered_count: None,
                            backlog_count: 2,
                            backlog_bytes: 20,
                            oldest_message_timestamp_ms: Some(1000),
                            visible_count: 1,
                            in_flight_count: 1,
                            delayed_count: 0,
                            dead_count: 0,
                            message_retention_ms: Some(345_600_000),
                        }),
                        error: None,
                    })
                    .collect(),
            })
        }
        async fn push(&self, report: &CellReport) -> Result<(), String> {
            self.pushes.lock().unwrap().push(report.clone());
            Ok(())
        }
        async fn push_alarm_gate(&self, pod_id: &str, gate: &AlarmGate) -> Result<(), String> {
            self.gates
                .lock()
                .unwrap()
                .push((pod_id.to_string(), gate.clone()));
            Ok(())
        }
    }

    #[tokio::test]
    async fn reporter_collects_pods_resources_and_pushes_once() {
        let desired = {
            let fixture: serde_json::Value = serde_json::from_str(include_str!(
                "../../snapshot-protocol/fixtures/ts_compute_desired.json"
            ))
            .unwrap();
            let envelope: serde_json::Value =
                serde_json::from_str(fixture["envelope"].as_str().unwrap()).unwrap();
            serde_json::from_value::<ComputeDesired>(envelope["payload"].clone()).unwrap()
        };
        let assignments = BTreeMap::from([(
            "pod-0".to_string(),
            PodAssignment {
                pod_id: "pod-0".into(),
                revision: 1,
                payload_digest: "a".repeat(64),
                envelope_digest: String::new(),
                generated_at: String::new(),
                workers: vec![
                    crate::assign::AssignedWorker {
                        tenant_id: "team-001".into(),
                        worker_id: "worker-a".into(),
                    },
                    crate::assign::AssignedWorker {
                        tenant_id: "team-001".into(),
                        worker_id: "worker-b".into(),
                    },
                ],
            },
        )]);
        let pushes = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut reporter = Reporter::new(
            MemoryIo {
                pushes: pushes.clone(),
                gates: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
            },
            "cell-001",
        );
        let tick = reporter
            .tick(&desired, &assignments, 1_060_000)
            .await
            .unwrap();
        assert_eq!(tick.pods, 1);
        assert_eq!(tick.workflows, 2);
        assert_eq!(tick.do_classes, 2);
        assert_eq!(tick.d1, 0);
        let pushed = pushes.lock().unwrap();
        assert_eq!(pushed.len(), 1);
        let report = &pushed[0];
        assert_eq!(report.cell_id, "cell-001");
        assert_eq!(report.pods[0].workers[0].requests, 3);
        assert_eq!(
            report.resources.as_ref().unwrap().workflows["worker-a"]
                .get("notify-flow")
                .unwrap()
                .instance_count,
            1
        );
    }

    #[tokio::test]
    async fn do_class_entries_carry_takeover_status_only_when_known() {
        use crate::pod_exclusion::{TakeoverStatus, TakeoverView};
        let desired = {
            let fixture: serde_json::Value = serde_json::from_str(include_str!(
                "../../snapshot-protocol/fixtures/ts_compute_desired.json"
            ))
            .unwrap();
            let envelope: serde_json::Value =
                serde_json::from_str(fixture["envelope"].as_str().unwrap()).unwrap();
            serde_json::from_value::<ComputeDesired>(envelope["payload"].clone()).unwrap()
        };
        let assignments = BTreeMap::from([(
            "pod-0".to_string(),
            PodAssignment {
                pod_id: "pod-0".into(),
                revision: 1,
                payload_digest: "a".repeat(64),
                envelope_digest: String::new(),
                generated_at: String::new(),
                workers: ["worker-a", "worker-b"]
                    .iter()
                    .map(|w| crate::assign::AssignedWorker {
                        tenant_id: "team-001".into(),
                        worker_id: (*w).into(),
                    })
                    .collect(),
            },
        )]);
        let run = |view: Option<std::sync::Arc<TakeoverView>>| {
            let desired = desired.clone();
            let assignments = assignments.clone();
            async move {
                let pushes = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
                let mut reporter = Reporter::new(
                    MemoryIo {
                        pushes: pushes.clone(),
                        gates: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
                    },
                    "cell-001",
                );
                if let Some(v) = view {
                    reporter = reporter.with_takeover(v);
                }
                reporter
                    .tick(&desired, &assignments, 1_060_000)
                    .await
                    .unwrap();
                let report = pushes.lock().unwrap()[0].clone();
                report
            }
        };

        // No view: field absent from the wire.
        let report = run(None).await;
        let json = serde_json::to_string(&report).unwrap();
        assert!(!json.contains("takeover"), "{json}");

        // View that knows nothing about the tenant: still absent.
        let report = run(Some(std::sync::Arc::new(TakeoverView::default()))).await;
        assert!(!serde_json::to_string(&report).unwrap().contains("takeover"));

        // Known status: every DO class set carries it, camelCase wire.
        let view = std::sync::Arc::new(TakeoverView::default());
        view.replace(BTreeMap::from([(
            "team-001".to_string(),
            TakeoverStatus::WaitingForLease,
        )]));
        let report = run(Some(view)).await;
        let sets: Vec<&InstanceSet> = report
            .resources
            .as_ref()
            .unwrap()
            .durable_objects
            .values()
            .flat_map(|m| m.values())
            .collect();
        assert!(!sets.is_empty());
        assert!(sets
            .iter()
            .all(|s| s.takeover.as_deref() == Some("waiting-for-lease")));
        let v = serde_json::to_value(sets[0]).unwrap();
        assert_eq!(v["takeover"], "waiting-for-lease");
    }

    #[tokio::test]
    async fn reporter_prunes_alarm_entries_for_classes_missing_from_the_plan() {
        let mut desired = {
            let fixture: serde_json::Value = serde_json::from_str(include_str!(
                "../../snapshot-protocol/fixtures/ts_compute_desired.json"
            ))
            .unwrap();
            let envelope: serde_json::Value =
                serde_json::from_str(fixture["envelope"].as_str().unwrap()).unwrap();
            serde_json::from_value::<ComputeDesired>(envelope["payload"].clone()).unwrap()
        };
        desired.tenants.clear();
        let tmp = tempfile::tempdir().unwrap();
        let index = std::sync::Arc::new(AlarmIndex::open(Some(crate::alarm_index::index_path(
            tmp.path(),
        ))));
        let stale = AlarmClass {
            tenant_id: "team-001".into(),
            worker_id: "worker-a".into(),
            class_key: "f".repeat(64),
        };
        index
            .observe_class(
                &stale,
                &[AlarmObservation {
                    object_id: "c".repeat(64),
                    at_ms: Some(42),
                    known: true,
                }],
                0,
            )
            .unwrap();
        assert_eq!(index.due(42).len(), 1);

        let pushes = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut reporter = Reporter::new(
            MemoryIo {
                pushes: pushes.clone(),
                gates: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
            },
            "cell-001",
        )
        .with_alarm_index(index.clone());
        reporter
            .tick(&desired, &BTreeMap::new(), 1_060_000)
            .await
            .unwrap();

        assert!(index.due(42).is_empty());
        assert_eq!(index.snapshot().len(), 0);
    }

    #[tokio::test]
    async fn reporter_feeds_the_persistent_do_alarm_index() {
        let desired = {
            let fixture: serde_json::Value = serde_json::from_str(include_str!(
                "../../snapshot-protocol/fixtures/ts_compute_desired.json"
            ))
            .unwrap();
            let envelope: serde_json::Value =
                serde_json::from_str(fixture["envelope"].as_str().unwrap()).unwrap();
            serde_json::from_value::<ComputeDesired>(envelope["payload"].clone()).unwrap()
        };
        let assignments = BTreeMap::from([(
            "pod-0".to_string(),
            PodAssignment {
                pod_id: "pod-0".into(),
                revision: 1,
                payload_digest: "a".repeat(64),
                envelope_digest: String::new(),
                generated_at: String::new(),
                workers: vec![
                    crate::assign::AssignedWorker {
                        tenant_id: "team-001".into(),
                        worker_id: "worker-a".into(),
                    },
                    crate::assign::AssignedWorker {
                        tenant_id: "team-001".into(),
                        worker_id: "worker-b".into(),
                    },
                ],
            },
        )]);
        let tmp = tempfile::tempdir().unwrap();
        let index = std::sync::Arc::new(AlarmIndex::open(Some(crate::alarm_index::index_path(
            tmp.path(),
        ))));
        let pushes = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let gates = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut reporter = Reporter::new(
            MemoryIo {
                pushes: pushes.clone(),
                gates: gates.clone(),
            },
            "cell-001",
        )
        .with_alarm_index(index.clone());
        reporter
            .tick(&desired, &assignments, 1_060_000)
            .await
            .unwrap();
        assert_eq!(index.earliest().unwrap().at_ms, 42);
        assert!(!index.snapshot().is_empty());
        let gates = gates.lock().unwrap();
        assert!(!gates.is_empty());
        assert!(
            gates.iter().all(|(_, g)| !g.safe),
            "a due alarm must publish an unsafe gate"
        );
        // The file is written in the cell state dir and reloads.
        let reopened = AlarmIndex::open(Some(crate::alarm_index::index_path(tmp.path())));
        assert_eq!(reopened.earliest().unwrap().at_ms, 42);
    }

    #[tokio::test]
    async fn reporter_fails_soft_when_one_pod_is_down() {
        struct DownIo;
        #[async_trait::async_trait]
        impl ReportIo for DownIo {
            async fn scrape(&self, _: &str) -> Result<String, String> {
                Err("boom".into())
            }
            async fn instances(
                &self,
                _: &str,
                _: &InstanceTarget,
            ) -> Result<InstancesView, String> {
                Err("boom".into())
            }
            async fn stats(
                &self,
                _: &[String],
                _: &[String],
                _: &[String],
            ) -> Result<StatsPayload, String> {
                Err("boom".into())
            }
            async fn push(&self, _: &CellReport) -> Result<(), String> {
                Ok(())
            }
        }
        let desired: ComputeDesired = serde_json::from_value(serde_json::json!({
            "schemaVersion": 1,
            "cellId": "cell-001",
            "revision": 1,
            "tenants": [{
                "tenantId": "team",
                "workers": [{
                    "workerId": "worker-a",
                    "name": "a",
                    "activeVersion": {
                        "versionId": "v", "artifactDigest": "a".repeat(64),
                        "compatibilityDate": "2024-09-25", "compatibilityFlags": []
                    },
                    "bindings": [{"type":"d1","name":"DB","databaseId":"b".repeat(26),"epoch":1,"permissions":{"read":true,"write":true}}],
                    "routes": [], "crons": [], "quotas": {
                        "cpuMs":50,"memoryMb":128,"outboundConnections":16,"subrequests":50
                    }
                }]
            }]
        }))
        .unwrap();
        let assignments = BTreeMap::from([(
            "pod-0".into(),
            PodAssignment {
                pod_id: "pod-0".into(),
                revision: 1,
                payload_digest: "a".repeat(64),
                envelope_digest: String::new(),
                generated_at: String::new(),
                workers: vec![crate::assign::AssignedWorker {
                    tenant_id: "team".into(),
                    worker_id: "worker-a".into(),
                }],
            },
        )]);
        let mut reporter = Reporter::new(DownIo, "cell-001");
        let tick = reporter.tick(&desired, &assignments, 1_000).await.unwrap();
        assert_eq!(tick.pods, 0);
        assert!(!tick.errors.is_empty());
    }

    fn query_counters(
        reads: u64,
        writes: u64,
        rows_read: u64,
        rows_written: u64,
        latency_count: u64,
        latency_sum_seconds: f64,
        latency_buckets: &[(f64, u64)],
    ) -> OfDbQueryCounters {
        OfDbQueryCounters {
            reads,
            writes,
            rows_read,
            rows_written,
            errors: D1QueryErrors::default(),
            latency_count,
            latency_sum_seconds,
            latency_buckets: latency_buckets
                .iter()
                .map(|&(le, count)| Bucket { le, count })
                .collect(),
        }
    }

    #[test]
    fn d1_query_diff_without_baseline_contributes_lifetime() {
        let cur = query_counters(9, 4, 90, 8, 13, 0.25, &[(0.05, 10), (5.0, 13)]);
        let report = diff_query_counters(&cur, None);
        assert_eq!(report.reads, 9);
        assert_eq!(report.writes, 4);
        assert_eq!(report.rows_read, 90);
        assert_eq!(report.rows_written, 8);
        assert_eq!(report.latency.count, 13);
        assert!((report.latency.sum_seconds - 0.25).abs() < 1e-9);
        assert_eq!(
            report.latency.buckets,
            vec![
                Bucket {
                    le: 0.05,
                    count: 10
                },
                Bucket { le: 5.0, count: 13 },
            ]
        );
    }

    #[test]
    fn d1_query_diff_against_baseline_is_window_delta() {
        let prev = query_counters(9, 4, 90, 8, 13, 0.25, &[(0.05, 10), (5.0, 13)]);
        let cur = query_counters(14, 4, 95, 8, 18, 0.5, &[(0.05, 14), (5.0, 18)]);
        let report = diff_query_counters(&cur, Some(&prev));
        assert_eq!(report.reads, 5);
        assert_eq!(report.writes, 0);
        assert_eq!(report.rows_read, 5);
        assert_eq!(report.rows_written, 0);
        assert_eq!(report.latency.count, 5);
        assert!((report.latency.sum_seconds - 0.25).abs() < 1e-9);
        // Bucket deltas stay cumulative-across-le.
        assert_eq!(
            report.latency.buckets,
            vec![Bucket { le: 0.05, count: 4 }, Bucket { le: 5.0, count: 5 },]
        );
    }

    #[test]
    fn d1_query_diff_backwards_counter_contributes_current() {
        let prev = query_counters(100, 50, 0, 0, 150, 3.0, &[(5.0, 150)]);
        let cur = query_counters(3, 1, 0, 0, 4, 0.01, &[(5.0, 4)]);
        let report = diff_query_counters(&cur, Some(&prev));
        assert_eq!(report.reads, 3);
        assert_eq!(report.writes, 1);
        assert_eq!(report.latency.count, 4);
    }

    #[test]
    fn d1_query_diff_never_emits_negative_or_nonfinite() {
        // Junk input: descending cumulative buckets and a NaN sum are
        // clamped rather than propagated (a null on the wire would poison
        // the control plane's strict schema validation).
        let mut cur = query_counters(0, 0, 0, 0, 0, f64::NAN, &[(0.05, 5), (5.0, 2)]);
        cur.latency_buckets.push(Bucket {
            le: f64::INFINITY,
            count: 9,
        });
        let report = diff_query_counters(&cur, None);
        assert_eq!(report.latency.sum_seconds, 0.0);
        assert_eq!(
            report.latency.buckets,
            vec![Bucket { le: 0.05, count: 5 }, Bucket { le: 5.0, count: 5 },],
            "monotone lift, non-finite bound dropped"
        );
    }

    fn do_counters(
        rows_read: u64,
        rows_written: u64,
        alarm_rows: u64,
        active_seconds: f64,
    ) -> OfDoUsageCounters {
        OfDoUsageCounters {
            sql_rows_read: rows_read,
            sql_rows_written: rows_written,
            kv_rows_read_estimated: 6,
            kv_rows_written_estimated: 2,
            delete_all_calls: 1,
            alarm_rows_written: alarm_rows,
            requests: OfDoRequestCounters {
                http: 3,
                rpc: 2,
                alarm: 1,
                ws_upgrade: 1,
                ws_messages_in: 4,
            },
            active_seconds,
            complete: true,
        }
    }

    #[test]
    fn do_usage_diff_without_baseline_contributes_the_current_counters() {
        let cur = do_counters(10, 3, 1, 2.5);
        let report = diff_do_usage(&cur, None);
        assert_eq!(report.rows_read, 10);
        assert_eq!(report.rows_written, 4, "SQL rows + one setAlarm row");
        assert_eq!(report.kv_rows_read_estimated, 6);
        assert_eq!(report.kv_rows_written_estimated, 2);
        assert_eq!(report.delete_all_calls, 1);
        assert_eq!(
            report.requests,
            DoRequestUsage {
                http: 3,
                rpc: 2,
                alarm: 1,
                ws_upgrade: 1,
                ws_messages_in: 4,
            }
        );
        assert!((report.active_seconds - 2.5).abs() < 1e-9);
        assert!(report.complete);
    }

    #[test]
    fn do_usage_diff_against_baseline_is_the_window_delta() {
        let prev = do_counters(10, 3, 1, 2.5);
        let cur = do_counters(15, 5, 3, 4.0);
        let report = diff_do_usage(&cur, Some(&prev));
        assert_eq!(report.rows_read, 5);
        assert_eq!(report.rows_written, 4, "2 SQL + 2 alarm rows");
        assert_eq!(report.kv_rows_read_estimated, 0);
        assert_eq!(report.delete_all_calls, 0);
        assert_eq!(report.requests.rpc, 0);
        assert!((report.active_seconds - 1.5).abs() < 1e-9);
    }

    #[test]
    fn do_usage_diff_regression_contributes_current_and_never_negative() {
        let prev = do_counters(100, 50, 10, 30.0);
        let mut cur = do_counters(3, 1, 0, -1.0);
        cur.active_seconds = f64::NAN;
        let report = diff_do_usage(&cur, Some(&prev));
        assert_eq!(report.rows_read, 3);
        assert_eq!(report.rows_written, 1);
        assert_eq!(report.active_seconds, 0.0);
    }

    #[test]
    fn do_usage_state_rebaselines_when_the_host_process_changes() {
        let mut state = DoUsageState::default();
        let first =
            state.diff_and_commit("t", "w", "Counter", &do_counters(4, 1, 0, 0.5), Some(1_000));
        assert_eq!((first.rows_read, first.rows_written), (4, 1));
        let second =
            state.diff_and_commit("t", "w", "Counter", &do_counters(9, 3, 1, 1.5), Some(1_000));
        assert_eq!((second.rows_read, second.rows_written), (5, 3));

        // Host restart: the new process counters are smaller than the
        // pre-restart cumulative values. Re-baseline instead of emitting a
        // huge or negative delta.
        let restarted = state.diff_and_commit(
            "t",
            "w",
            "Counter",
            &do_counters(2, 1, 0, 0.25),
            Some(2_000),
        );
        assert_eq!((restarted.rows_read, restarted.rows_written), (2, 1));
        let after = state.diff_and_commit(
            "t",
            "w",
            "Counter",
            &do_counters(5, 2, 1, 0.75),
            Some(2_000),
        );
        assert_eq!((after.rows_read, after.rows_written), (3, 2));
    }

    #[test]
    fn do_usage_state_tracks_process_identity_per_worker() {
        // Two workers on two hosts have different process start instants; an
        // alternating tick must not treat each as a restart and re-report
        // its cumulative counters.
        let mut state = DoUsageState::default();
        let a = state.diff_and_commit("t", "a", "C", &do_counters(10, 1, 0, 1.0), Some(1_000));
        let b = state.diff_and_commit("t", "b", "C", &do_counters(20, 2, 0, 2.0), Some(5_000));
        assert_eq!(a.rows_read, 10);
        assert_eq!(b.rows_read, 20);

        let a = state.diff_and_commit("t", "a", "C", &do_counters(15, 1, 0, 1.5), Some(1_000));
        let b = state.diff_and_commit("t", "b", "C", &do_counters(26, 2, 0, 2.5), Some(5_000));
        assert_eq!(a.rows_read, 5, "same process on host A: window delta");
        assert_eq!(b.rows_read, 6, "same process on host B: window delta");
    }

    #[test]
    fn do_usage_view_defaults_missing_complete_to_true() {
        // A pre-#508 host does not stamp `activeSeconds` or `complete`; the
        // report must not claim an overflow it never observed.
        let view: DoUsageView = serde_json::from_str(
            r#"{"processStartedAtMs":42,"workers":{"w":{"C":{"sqlRowsRead":1}}}}"#,
        )
        .unwrap();
        let counters = &view.workers["w"]["C"];
        assert_eq!(counters.sql_rows_read, 1);
        assert_eq!(counters.active_seconds, 0.0);
        assert!(counters.complete);
    }

    /// IO whose stats payload is re-scripted between ticks.
    struct ScriptedIo {
        pushes: std::sync::Arc<std::sync::Mutex<Vec<CellReport>>>,
        stats: std::sync::Mutex<Vec<StatsPayload>>,
    }

    #[async_trait::async_trait]
    impl ReportIo for ScriptedIo {
        async fn scrape(&self, _: &str) -> Result<String, String> {
            Ok("process_start_time_seconds 1000".into())
        }
        async fn instances(&self, _: &str, _: &InstanceTarget) -> Result<InstancesView, String> {
            Err("unused".into())
        }
        async fn stats(
            &self,
            d1: &[String],
            _: &[String],
            _: &[String],
        ) -> Result<StatsPayload, String> {
            let mut script = self.stats.lock().unwrap();
            if script.is_empty() {
                return Err("script exhausted".into());
            }
            let mut payload = script.remove(0);
            // The script only carries counters; ids follow the plan.
            for entry in payload.databases.iter_mut() {
                if entry.database_id.is_empty() {
                    entry.database_id = d1.first().cloned().unwrap_or_default();
                }
            }
            Ok(payload)
        }
        async fn push(&self, report: &CellReport) -> Result<(), String> {
            self.pushes.lock().unwrap().push(report.clone());
            Ok(())
        }
    }

    fn scripted_stats(
        process_started_at_ms: Option<i64>,
        queries: Option<OfDbQueryCounters>,
    ) -> StatsPayload {
        StatsPayload {
            process_started_at_ms,
            databases: vec![StatsDatabase {
                database_id: String::new(),
                stats: Some(OfDbStats {
                    database_bytes: 4096,
                    page_count: 1,
                    page_size: 4096,
                    table_count: 1,
                    tables: vec!["t".into()],
                    index_count: 0,
                    user_version: 0,
                    queries,
                    query_shapes: None,
                }),
                error: None,
            }],
            queues: vec![],
        }
    }

    fn d1_desired() -> ComputeDesired {
        serde_json::from_value(serde_json::json!({
            "schemaVersion": 1,
            "cellId": "cell-001",
            "revision": 1,
            "tenants": [{
                "tenantId": "team",
                "workers": [{
                    "workerId": "worker-a",
                    "name": "a",
                    "activeVersion": {
                        "versionId": "v", "artifactDigest": "a".repeat(64),
                        "compatibilityDate": "2024-09-25", "compatibilityFlags": []
                    },
                    "bindings": [{"type":"d1","name":"DB","databaseId":"b".repeat(26),"epoch":1,"permissions":{"read":true,"write":true}}],
                    "routes": [], "crons": [], "quotas": {
                        "cpuMs":50,"memoryMb":128,"outboundConnections":16,"subrequests":50
                    }
                }]
            }]
        }))
        .unwrap()
    }

    fn d1_assignments() -> BTreeMap<String, PodAssignment> {
        BTreeMap::from([(
            "pod-0".into(),
            PodAssignment {
                pod_id: "pod-0".into(),
                revision: 1,
                payload_digest: "a".repeat(64),
                envelope_digest: String::new(),
                generated_at: String::new(),
                workers: vec![crate::assign::AssignedWorker {
                    tenant_id: "team".into(),
                    worker_id: "worker-a".into(),
                }],
            },
        )])
    }

    fn pushed_queries(
        pushes: &std::sync::Arc<std::sync::Mutex<Vec<CellReport>>>,
        index: usize,
    ) -> Option<D1QueryReport> {
        let guard = pushes.lock().unwrap();
        guard[index].resources.as_ref().unwrap().d1[&"b".repeat(26)]
            .queries
            .clone()
    }

    #[tokio::test]
    async fn d1_query_counters_are_window_deltas_across_ticks() {
        let db = "b".repeat(26);
        let _ = db;
        let script = vec![
            // First sighting: the lifetime value is the window contribution.
            scripted_stats(
                Some(1_000),
                Some(query_counters(
                    10,
                    5,
                    100,
                    20,
                    15,
                    0.3,
                    &[(0.05, 12), (5.0, 15)],
                )),
            ),
            // Steady state: only the delta rides the report.
            scripted_stats(
                Some(1_000),
                Some(query_counters(
                    13,
                    5,
                    130,
                    20,
                    19,
                    0.5,
                    &[(0.05, 15), (5.0, 19)],
                )),
            ),
            // vrt-sql restart (new process identity): re-baseline, full value
            // once, never a negative.
            scripted_stats(
                Some(2_000),
                Some(query_counters(2, 1, 5, 1, 3, 0.01, &[(0.05, 3), (5.0, 3)])),
            ),
            // After the re-baseline, plain deltas again.
            scripted_stats(
                Some(2_000),
                Some(query_counters(7, 1, 15, 1, 9, 0.05, &[(0.05, 8), (5.0, 9)])),
            ),
        ];
        let pushes = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let io = ScriptedIo {
            pushes: pushes.clone(),
            stats: std::sync::Mutex::new(script),
        };
        let mut reporter = Reporter::new(io, "cell-001");
        let desired = d1_desired();
        let assignments = d1_assignments();
        for now in [1_000_i64, 2_000, 3_000, 4_000] {
            reporter.tick(&desired, &assignments, now).await.unwrap();
        }
        let first = pushed_queries(&pushes, 0).expect("counters ride the report");
        assert_eq!((first.reads, first.writes, first.rows_read), (10, 5, 100));
        assert_eq!(first.latency.count, 15);
        let second = pushed_queries(&pushes, 1).unwrap();
        assert_eq!((second.reads, second.writes, second.rows_read), (3, 0, 30));
        assert_eq!(second.latency.count, 4);
        assert_eq!(
            second.latency.buckets,
            vec![Bucket { le: 0.05, count: 3 }, Bucket { le: 5.0, count: 4 },]
        );
        let restarted = pushed_queries(&pushes, 2).unwrap();
        assert_eq!((restarted.reads, restarted.writes), (2, 1));
        assert_eq!(restarted.latency.count, 3);
        let after = pushed_queries(&pushes, 3).unwrap();
        assert_eq!((after.reads, after.writes), (5, 0));
        assert_eq!(after.latency.count, 6);
    }

    #[tokio::test]
    async fn d1_queries_absent_when_data_plane_does_not_count() {
        let script = vec![scripted_stats(None, None)];
        let pushes = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let io = ScriptedIo {
            pushes: pushes.clone(),
            stats: std::sync::Mutex::new(script),
        };
        let mut reporter = Reporter::new(io, "cell-001");
        reporter
            .tick(&d1_desired(), &d1_assignments(), 1_000)
            .await
            .unwrap();
        assert!(
            pushed_queries(&pushes, 0).is_none(),
            "old data plane: queries key absent, not zero"
        );
        // And the serialized report omits the key entirely.
        let guard = pushes.lock().unwrap();
        let json = serde_json::to_value(&guard[0]).unwrap();
        let entry = &json["resources"]["d1"]["b".repeat(26).as_str()];
        assert!(
            !entry.as_object().unwrap().contains_key("queries"),
            "queries key absent rather than null: {entry}"
        );
    }

    /// IO whose DO usage snapshots are swapped between ticks, like a host
    /// republishing its cumulative counters.
    struct DoUsageIo {
        pushes: std::sync::Arc<std::sync::Mutex<Vec<CellReport>>>,
        usage: std::sync::Arc<std::sync::Mutex<DoUsageView>>,
    }

    #[async_trait::async_trait]
    impl ReportIo for DoUsageIo {
        async fn scrape(&self, _: &str) -> Result<String, String> {
            Ok("process_start_time_seconds 1000".into())
        }
        async fn instances(&self, _: &str, _: &InstanceTarget) -> Result<InstancesView, String> {
            Ok(InstancesView {
                active_instances: None,
                workflow_states: None,
                declared: true,
                instances: Vec::new(),
                storage_bytes: 0,
                truncated: false,
                sampled_at_ms: 1,
                usage: Some(self.usage.lock().unwrap().clone()),
            })
        }
        async fn stats(
            &self,
            _: &[String],
            _: &[String],
            _: &[String],
        ) -> Result<StatsPayload, String> {
            Err("unused".into())
        }
        async fn push(&self, report: &CellReport) -> Result<(), String> {
            self.pushes.lock().unwrap().push(report.clone());
            Ok(())
        }
    }

    fn do_usage_desired() -> ComputeDesired {
        serde_json::from_value(serde_json::json!({
            "schemaVersion": 1,
            "cellId": "cell-001",
            "revision": 1,
            "tenants": [{
                "tenantId": "team",
                "workers": [{
                    "workerId": "worker-a",
                    "name": "a",
                    "activeVersion": {
                        "versionId": "v", "artifactDigest": "a".repeat(64),
                        "compatibilityDate": "2024-09-25", "compatibilityFlags": []
                    },
                    "bindings": [],
                    "routes": [], "crons": [], "quotas": {
                        "cpuMs":50,"memoryMb":128,"outboundConnections":16,"subrequests":50
                    },
                    "durableObjectClasses": [
                        {"className":"Counter","enableSql":true,"uniqueKey":"d".repeat(64)},
                        {"className":"Shared","enableSql":false,"uniqueKey":"e".repeat(64)}
                    ]
                }]
            }]
        }))
        .unwrap()
    }

    fn do_usage_assignment() -> BTreeMap<String, PodAssignment> {
        BTreeMap::from([(
            "pod-0".into(),
            PodAssignment {
                pod_id: "pod-0".into(),
                revision: 1,
                payload_digest: "a".repeat(64),
                envelope_digest: String::new(),
                generated_at: String::new(),
                workers: vec![crate::assign::AssignedWorker {
                    tenant_id: "team".into(),
                    worker_id: "worker-a".into(),
                }],
            },
        )])
    }

    fn usage_view(
        process: i64,
        counter: OfDoUsageCounters,
        shared: OfDoUsageCounters,
    ) -> DoUsageView {
        DoUsageView {
            process_started_at_ms: Some(process),
            workers: BTreeMap::from([(
                "worker-a".to_string(),
                BTreeMap::from([
                    ("Counter".to_string(), counter),
                    ("Shared".to_string(), shared),
                ]),
            )]),
        }
    }

    fn pushed_do_usage(
        pushes: &std::sync::Arc<std::sync::Mutex<Vec<CellReport>>>,
        index: usize,
        class: &str,
    ) -> DoUsage {
        let guard = pushes.lock().unwrap();
        guard[index].resources.as_ref().unwrap().durable_objects["worker-a"][class]
            .usage
            .clone()
            .expect("metered class carries usage")
    }

    #[tokio::test]
    async fn do_usage_is_window_deltas_and_survives_a_host_restart() {
        let usage = std::sync::Arc::new(std::sync::Mutex::new(usage_view(
            1_000,
            do_counters(10, 3, 1, 2.5),
            do_counters(20, 7, 2, 0.5),
        )));
        let pushes = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let io = DoUsageIo {
            pushes: pushes.clone(),
            usage: usage.clone(),
        };
        let mut reporter = Reporter::new(io, "cell-001");
        let desired = do_usage_desired();
        let assignments = do_usage_assignment();

        reporter.tick(&desired, &assignments, 1_000).await.unwrap();
        // First sighting: each class contributes its current cumulative
        // counters exactly once, never the whole worker map per class.
        let first_counter = pushed_do_usage(&pushes, 0, "Counter");
        let first_shared = pushed_do_usage(&pushes, 0, "Shared");
        assert_eq!(
            (first_counter.rows_read, first_counter.rows_written),
            (10, 4)
        );
        assert_eq!((first_shared.rows_read, first_shared.rows_written), (20, 9));
        assert!((first_counter.active_seconds - 2.5).abs() < 1e-9);

        *usage.lock().unwrap() = usage_view(
            1_000,
            do_counters(15, 5, 2, 4.0),
            do_counters(26, 9, 3, 1.0),
        );
        reporter.tick(&desired, &assignments, 2_000).await.unwrap();
        let second_counter = pushed_do_usage(&pushes, 1, "Counter");
        let second_shared = pushed_do_usage(&pushes, 1, "Shared");
        assert_eq!(
            (second_counter.rows_read, second_counter.rows_written),
            (5, 3)
        );
        assert_eq!(
            (second_shared.rows_read, second_shared.rows_written),
            (6, 3)
        );
        assert!((second_counter.active_seconds - 1.5).abs() < 1e-9);

        // Host restart: process identity changes and every class
        // re-baselines against its post-restart counters.
        *usage.lock().unwrap() =
            usage_view(2_000, do_counters(2, 1, 0, 0.25), do_counters(1, 0, 0, 0.0));
        reporter.tick(&desired, &assignments, 3_000).await.unwrap();
        let restarted_counter = pushed_do_usage(&pushes, 2, "Counter");
        assert_eq!(
            (restarted_counter.rows_read, restarted_counter.rows_written),
            (2, 1)
        );

        *usage.lock().unwrap() =
            usage_view(2_000, do_counters(5, 2, 1, 0.75), do_counters(4, 2, 1, 0.5));
        reporter.tick(&desired, &assignments, 4_000).await.unwrap();
        let after_counter = pushed_do_usage(&pushes, 3, "Counter");
        let after_shared = pushed_do_usage(&pushes, 3, "Shared");
        assert_eq!(
            (after_counter.rows_read, after_counter.rows_written),
            (3, 2)
        );
        assert_eq!((after_shared.rows_read, after_shared.rows_written), (3, 3));

        // Window deltas sum to each process's cumulative total: before the
        // restart 41 read / 19 written, after it 9 read / 6 written.
        let sum = |pick: fn(&DoUsage) -> u64| -> u64 {
            (0..4)
                .map(|i| {
                    pick(&pushed_do_usage(&pushes, i, "Counter"))
                        + pick(&pushed_do_usage(&pushes, i, "Shared"))
                })
                .sum()
        };
        assert_eq!(sum(|u| u.rows_read), 50);
        assert_eq!(sum(|u| u.rows_written), 25);
    }

    /// IO whose cumulative counters the test drives directly and whose
    /// push can be made to fail on demand.
    struct FailOnceIo {
        pushes: std::sync::Arc<std::sync::Mutex<Vec<CellReport>>>,
        fail_push: std::sync::Arc<std::sync::atomic::AtomicBool>,
        counters: std::sync::Arc<std::sync::Mutex<[u64; 3]>>,
    }

    #[async_trait::async_trait]
    impl ReportIo for FailOnceIo {
        async fn scrape(&self, _: &str) -> Result<String, String> {
            let n = self.counters.lock().unwrap()[0];
            Ok(format!(
                "process_start_time_seconds 1000\nof_worker_requests_total{{worker_id=\"worker-a\",status_class=\"2xx\"}} {n}"
            ))
        }
        async fn instances(&self, _: &str, _: &InstanceTarget) -> Result<InstancesView, String> {
            let rows = self.counters.lock().unwrap()[2];
            Ok(InstancesView {
                active_instances: None,
                workflow_states: None,
                declared: true,
                instances: Vec::new(),
                storage_bytes: 0,
                truncated: false,
                sampled_at_ms: 1,
                usage: Some(DoUsageView {
                    process_started_at_ms: Some(1_000),
                    workers: BTreeMap::from([(
                        "worker-a".to_string(),
                        BTreeMap::from([(
                            "Counter".to_string(),
                            OfDoUsageCounters {
                                sql_rows_read: rows,
                                ..Default::default()
                            },
                        )]),
                    )]),
                }),
            })
        }
        async fn stats(
            &self,
            d1: &[String],
            _: &[String],
            _: &[String],
        ) -> Result<StatsPayload, String> {
            let reads = self.counters.lock().unwrap()[1];
            Ok(StatsPayload {
                process_started_at_ms: Some(1_000),
                databases: d1
                    .iter()
                    .map(|id| StatsDatabase {
                        database_id: id.clone(),
                        stats: Some(OfDbStats {
                            database_bytes: 4096,
                            page_count: 1,
                            page_size: 4096,
                            table_count: 1,
                            tables: Vec::new(),
                            index_count: 0,
                            user_version: 0,
                            queries: Some(OfDbQueryCounters {
                                reads,
                                ..Default::default()
                            }),
                            query_shapes: None,
                        }),
                        error: None,
                    })
                    .collect(),
                queues: Vec::new(),
            })
        }
        async fn push(&self, report: &CellReport) -> Result<(), String> {
            if self
                .fail_push
                .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                return Err("control plane unavailable".into());
            }
            self.pushes.lock().unwrap().push(report.clone());
            Ok(())
        }
    }

    fn d1_do_desired(db: &str) -> ComputeDesired {
        serde_json::from_value(serde_json::json!({
            "schemaVersion": 1,
            "cellId": "cell-001",
            "revision": 1,
            "tenants": [{
                "tenantId": "team",
                "workers": [{
                    "workerId": "worker-a",
                    "name": "a",
                    "activeVersion": {
                        "versionId": "v", "artifactDigest": "a".repeat(64),
                        "compatibilityDate": "2024-09-25", "compatibilityFlags": []
                    },
                    "bindings": [{"type":"d1","name":"DB","databaseId":db,"epoch":1,"permissions":{"read":true,"write":true}}],
                    "routes": [], "crons": [], "quotas": {
                        "cpuMs":50,"memoryMb":128,"outboundConnections":16,"subrequests":50
                    },
                    "durableObjectClasses": [
                        {"className":"Counter","enableSql":true,"uniqueKey":"d".repeat(64)}
                    ]
                }]
            }]
        }))
        .unwrap()
    }

    /// A failed push must not lose or duplicate the window: the report built
    /// for tick 1 stays pending and is replayed unchanged on tick 2 before a
    /// fresh report carries the next interval's deltas. Pod, D1-query and
    /// DO-usage windows all add up once across the retry.
    #[tokio::test]
    async fn failed_push_replays_pending_report_then_continues() {
        let db = "b".repeat(26);
        let desired = d1_do_desired(&db);
        let assignments = d1_assignments();
        let pushes = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let fail_push = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let counters = std::sync::Arc::new(std::sync::Mutex::new([100u64, 100, 100]));
        let mut reporter = Reporter::new(
            FailOnceIo {
                pushes: pushes.clone(),
                fail_push,
                counters: counters.clone(),
            },
            "cell-001",
        );

        // Tick 1: counters at 100, push fails.
        assert!(reporter.tick(&desired, &assignments, 1_000).await.is_err());
        assert!(pushes.lock().unwrap().is_empty());

        // Tick 2: counters at 160. The pending tick-1 report replays first
        // (still at sampledAtMs=1_000 with value 100), then the fresh report
        // carries the 60 counted since that baseline.
        *counters.lock().unwrap() = [160, 160, 160];
        reporter.tick(&desired, &assignments, 2_000).await.unwrap();
        {
            let guard = pushes.lock().unwrap();
            assert_eq!(guard.len(), 2);
            let first = &guard[0];
            assert_eq!(first.sampled_at_ms, 1_000);
            assert_eq!(
                first.pods[0]
                    .workers
                    .iter()
                    .find(|w| w.worker_id == "worker-a")
                    .unwrap()
                    .requests,
                100,
                "replayed report keeps the original window value"
            );
            let second = &guard[1];
            assert_eq!(second.sampled_at_ms, 2_000);
            let worker = second.pods[0]
                .workers
                .iter()
                .find(|w| w.worker_id == "worker-a")
                .expect("worker-a pod report");
            assert_eq!(worker.requests, 60, "fresh delta since the pending report");
            let resources = second.resources.as_ref().unwrap();
            assert_eq!(
                resources.d1[&db].queries.as_ref().unwrap().reads,
                60,
                "D1 delta since the pending report"
            );
            assert_eq!(
                resources.durable_objects["worker-a"]["Counter"]
                    .usage
                    .as_ref()
                    .unwrap()
                    .rows_read,
                60,
                "DO usage delta since the pending report"
            );
        }

        // Tick 3: plain window delta again.
        *counters.lock().unwrap() = [200, 200, 200];
        reporter.tick(&desired, &assignments, 3_000).await.unwrap();
        let guard = pushes.lock().unwrap();
        assert_eq!(guard.len(), 3);
        let report = &guard[2];
        let worker = report.pods[0]
            .workers
            .iter()
            .find(|w| w.worker_id == "worker-a")
            .unwrap();
        assert_eq!(worker.requests, 40);
        let resources = report.resources.as_ref().unwrap();
        assert_eq!(resources.d1[&db].queries.as_ref().unwrap().reads, 40);
        assert_eq!(
            resources.durable_objects["worker-a"]["Counter"]
                .usage
                .as_ref()
                .unwrap()
                .rows_read,
            40
        );
    }

    #[derive(Clone, Copy, Debug)]
    enum PlaneOutcome {
        Store,
        StoreThenDropAck,
    }

    #[derive(Default)]
    struct FakePlane {
        reports: BTreeMap<(String, i64), CellReport>,
        pushes: usize,
        duplicates: usize,
    }

    impl FakePlane {
        fn tenant_cpu_seconds(&self, tenant_id: &str) -> f64 {
            self.reports
                .values()
                .flat_map(|report| report.pods.iter())
                .flat_map(|pod| pod.tenants.iter())
                .filter(|tenant| tenant.tenant_id == tenant_id)
                .map(|tenant| tenant.cpu_seconds)
                .sum()
        }
    }

    /// One pod's cumulative tenant CPU counter and process start time.
    #[derive(Clone)]
    struct CounterIo {
        counters: std::sync::Arc<std::sync::Mutex<BTreeMap<String, (f64, f64)>>>,
        plane: std::sync::Arc<std::sync::Mutex<FakePlane>>,
        script: std::sync::Arc<std::sync::Mutex<std::collections::VecDeque<PlaneOutcome>>>,
    }

    impl CounterIo {
        fn new(
            initial: &[(&str, f64, f64)],
        ) -> (
            Self,
            std::sync::Arc<std::sync::Mutex<BTreeMap<String, (f64, f64)>>>,
            std::sync::Arc<std::sync::Mutex<FakePlane>>,
            std::sync::Arc<std::sync::Mutex<std::collections::VecDeque<PlaneOutcome>>>,
        ) {
            let counters = std::sync::Arc::new(std::sync::Mutex::new(
                initial
                    .iter()
                    .map(|(pod, start, cpu)| ((*pod).to_string(), (*start, *cpu)))
                    .collect(),
            ));
            let plane = std::sync::Arc::new(std::sync::Mutex::new(FakePlane::default()));
            let script =
                std::sync::Arc::new(std::sync::Mutex::new(std::collections::VecDeque::new()));
            (
                Self {
                    counters: counters.clone(),
                    plane: plane.clone(),
                    script: script.clone(),
                },
                counters,
                plane,
                script,
            )
        }

        fn for_restart(&self) -> Self {
            Self {
                counters: self.counters.clone(),
                plane: self.plane.clone(),
                script: self.script.clone(),
            }
        }
    }

    #[async_trait::async_trait]
    impl ReportIo for CounterIo {
        async fn scrape(&self, pod_id: &str) -> Result<String, String> {
            let counters = self.counters.lock().unwrap();
            let (start, cpu) = counters.get(pod_id).copied().unwrap_or((1000.0, 0.05));
            Ok(format!(
                "process_start_time_seconds {start}\n\
                 of_tenant_cpu_seconds_total{{tenant_id=\"team\"}} {cpu}\n"
            ))
        }
        async fn instances(&self, _: &str, _: &InstanceTarget) -> Result<InstancesView, String> {
            Err("unused".into())
        }
        async fn stats(
            &self,
            _: &[String],
            _: &[String],
            _: &[String],
        ) -> Result<StatsPayload, String> {
            Err("unused".into())
        }
        async fn push(&self, report: &CellReport) -> Result<(), String> {
            let outcome = self
                .script
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(PlaneOutcome::Store);
            let mut plane = self.plane.lock().unwrap();
            plane.pushes += 1;
            let key = (report.cell_id.clone(), report.sampled_at_ms);
            if plane.reports.contains_key(&key) {
                plane.duplicates += 1;
            } else {
                plane.reports.insert(key, report.clone());
            }
            if matches!(outcome, PlaneOutcome::StoreThenDropAck) {
                return Err("acknowledgement lost".into());
            }
            Ok(())
        }
    }

    fn team_desired(worker_ids: &[&str]) -> ComputeDesired {
        let workers: Vec<serde_json::Value> = worker_ids
            .iter()
            .map(|id| {
                serde_json::json!({
                    "workerId": id,
                    "name": id,
                    "activeVersion": {
                        "versionId": "v", "artifactDigest": "a".repeat(64),
                        "compatibilityDate": "2024-09-25", "compatibilityFlags": []
                    },
                    "bindings": [],
                    "routes": [], "crons": [], "quotas": {
                        "cpuMs":50,"memoryMb":128,"outboundConnections":16,"subrequests":50
                    }
                })
            })
            .collect();
        serde_json::from_value(serde_json::json!({
            "schemaVersion": 1,
            "cellId": "cell-001",
            "revision": 1,
            "tenants": [{"tenantId": "team", "workers": workers}]
        }))
        .unwrap()
    }

    fn team_assignments(pods: &[(&str, &str)]) -> BTreeMap<String, PodAssignment> {
        pods.iter()
            .map(|(pod_id, worker_id)| {
                (
                    (*pod_id).to_string(),
                    PodAssignment {
                        pod_id: (*pod_id).into(),
                        revision: 1,
                        payload_digest: "a".repeat(64),
                        envelope_digest: String::new(),
                        generated_at: String::new(),
                        workers: vec![crate::assign::AssignedWorker {
                            tenant_id: "team".into(),
                            worker_id: (*worker_id).into(),
                        }],
                    },
                )
            })
            .collect()
    }

    #[tokio::test]
    async fn controller_restart_preserves_pod_baseline_and_team_total() {
        let tmp = tempfile::tempdir().unwrap();
        let state_path = report_state_path(tmp.path());
        let desired = team_desired(&["worker-a"]);
        let assignments = team_assignments(&[("pod-0", "worker-a")]);
        let (io, counters, plane, _) = CounterIo::new(&[("pod-0", 1000.0, 10.0)]);

        let mut first = Reporter::new(io.clone(), "cell-001").with_state_file(&state_path);
        first.tick(&desired, &assignments, 1_060_000).await.unwrap();
        {
            let plane = plane.lock().unwrap();
            assert_eq!(plane.tenant_cpu_seconds("team"), 10.0);
            let report = plane.reports.values().next().unwrap();
            let pod = &report.pods[0];
            assert_eq!(pod.boot_id, "1000:pod-0");
            assert!(pod.first_sample);
            assert_eq!(pod.tenants[0].cpu_seconds, 10.0);
        }

        // Controller-only restart while the host keeps running: the same
        // boot returns the next delta (6), not its cumulative lifetime (16).
        counters
            .lock()
            .unwrap()
            .insert("pod-0".into(), (1000.0, 16.0));
        drop(first);
        let mut restarted =
            Reporter::new(io.for_restart(), "cell-001").with_state_file(&state_path);
        restarted
            .tick(&desired, &assignments, 1_090_000)
            .await
            .unwrap();
        let plane = plane.lock().unwrap();
        let report = plane
            .reports
            .get(&("cell-001".to_string(), 1_090_000))
            .unwrap();
        let pod = &report.pods[0];
        assert_eq!(pod.boot_id, "1000:pod-0");
        assert!(!pod.first_sample);
        assert!(!pod.reset);
        assert_eq!(pod.tenants[0].cpu_seconds, 6.0);
        assert_eq!(
            plane.tenant_cpu_seconds("team"),
            16.0,
            "restart matches uninterrupted 10 + 6 reporting"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&state_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "report checkpoint must stay private");
        }
    }

    #[tokio::test]
    async fn host_restart_with_new_boot_counts_fresh_cpu_once_across_restart() {
        let tmp = tempfile::tempdir().unwrap();
        let state_path = report_state_path(tmp.path());
        let desired = team_desired(&["worker-a"]);
        let assignments = team_assignments(&[("pod-0", "worker-a")]);
        let (io, counters, plane, _) = CounterIo::new(&[("pod-0", 1000.0, 10.0)]);
        let mut first = Reporter::new(io.clone(), "cell-001").with_state_file(&state_path);
        first.tick(&desired, &assignments, 1_060_000).await.unwrap();

        // Real host restart: new process start/boot id, fresh counters.
        counters
            .lock()
            .unwrap()
            .insert("pod-0".into(), (2000.0, 3.0));
        let mut restarted =
            Reporter::new(io.for_restart(), "cell-001").with_state_file(&state_path);
        restarted
            .tick(&desired, &assignments, 1_090_000)
            .await
            .unwrap();
        {
            let plane = plane.lock().unwrap();
            let report = plane
                .reports
                .get(&("cell-001".to_string(), 1_090_000))
                .unwrap();
            let pod = &report.pods[0];
            assert_eq!(pod.boot_id, "2000:pod-0");
            assert!(pod.reset);
            assert!(!pod.first_sample);
            assert_eq!(pod.tenants[0].cpu_seconds, 3.0);
            assert_eq!(plane.tenant_cpu_seconds("team"), 13.0);
        }

        // Another controller restart on the new boot continues with deltas.
        counters
            .lock()
            .unwrap()
            .insert("pod-0".into(), (2000.0, 8.0));
        drop(restarted);
        let mut third = Reporter::new(io.for_restart(), "cell-001").with_state_file(&state_path);
        third.tick(&desired, &assignments, 1_120_000).await.unwrap();
        let plane = plane.lock().unwrap();
        let report = plane
            .reports
            .get(&("cell-001".to_string(), 1_120_000))
            .unwrap();
        assert_eq!(report.pods[0].boot_id, "2000:pod-0");
        assert_eq!(report.pods[0].tenants[0].cpu_seconds, 5.0);
        assert_eq!(plane.tenant_cpu_seconds("team"), 18.0);
        assert_eq!(plane.duplicates, 0);
    }

    #[tokio::test]
    async fn controller_restart_continues_d1_and_do_usage_deltas() {
        let tmp = tempfile::tempdir().unwrap();
        let state_path = report_state_path(tmp.path());
        let db = "b".repeat(26);
        let desired = d1_do_desired(&db);
        let assignments = d1_assignments();
        let pushes = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let counters = std::sync::Arc::new(std::sync::Mutex::new([100u64, 100, 100]));
        let io = || FailOnceIo {
            pushes: pushes.clone(),
            fail_push: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            counters: counters.clone(),
        };
        let mut first = Reporter::new(io(), "cell-001").with_state_file(&state_path);
        first.tick(&desired, &assignments, 1_000).await.unwrap();
        *counters.lock().unwrap() = [160, 160, 160];
        drop(first);

        let mut restarted = Reporter::new(io(), "cell-001").with_state_file(&state_path);
        restarted.tick(&desired, &assignments, 2_000).await.unwrap();
        let guard = pushes.lock().unwrap();
        assert_eq!(guard.len(), 2);
        let report = &guard[1];
        let worker = report.pods[0]
            .workers
            .iter()
            .find(|w| w.worker_id == "worker-a")
            .unwrap();
        assert_eq!(
            worker.requests, 60,
            "pod delta since the persisted baseline"
        );
        let resources = report.resources.as_ref().unwrap();
        assert_eq!(
            resources.d1[&db].queries.as_ref().unwrap().reads,
            60,
            "D1 delta since the persisted baseline"
        );
        assert_eq!(
            resources.durable_objects["worker-a"]["Counter"]
                .usage
                .as_ref()
                .unwrap()
                .rows_read,
            60,
            "DO delta since the persisted baseline"
        );
    }

    #[tokio::test]
    async fn corrupted_report_checkpoint_starts_fresh() {
        let tmp = tempfile::tempdir().unwrap();
        let state_path = report_state_path(tmp.path());
        std::fs::write(&state_path, b"{not json").unwrap();
        let desired = team_desired(&["worker-a"]);
        let assignments = team_assignments(&[("pod-0", "worker-a")]);
        let (io, _counters, plane, _) = CounterIo::new(&[("pod-0", 1000.0, 10.0)]);
        let mut reporter = Reporter::new(io, "cell-001").with_state_file(&state_path);
        reporter
            .tick(&desired, &assignments, 1_060_000)
            .await
            .unwrap();
        let plane = plane.lock().unwrap();
        let report = plane
            .reports
            .get(&("cell-001".to_string(), 1_060_000))
            .unwrap();
        assert!(report.pods[0].first_sample);
        assert_eq!(report.pods[0].tenants[0].cpu_seconds, 10.0);
        drop(plane);
        let rewritten: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
        assert_eq!(rewritten["v"], REPORT_STATE_VERSION);
    }

    #[tokio::test]
    async fn dropped_acknowledgement_replays_same_report_without_double_count() {
        let tmp = tempfile::tempdir().unwrap();
        let state_path = report_state_path(tmp.path());
        let desired = team_desired(&["worker-a"]);
        let assignments = team_assignments(&[("pod-0", "worker-a")]);
        let (io, counters, plane, script) = CounterIo::new(&[("pod-0", 1000.0, 10.0)]);
        script
            .lock()
            .unwrap()
            .push_back(PlaneOutcome::StoreThenDropAck);
        let mut reporter = Reporter::new(io, "cell-001").with_state_file(&state_path);

        // Tick 1: the plane stores the 10-second report but the response is
        // lost, so the controller keeps it pending.
        assert!(reporter
            .tick(&desired, &assignments, 1_060_000)
            .await
            .is_err());
        assert_eq!(plane.lock().unwrap().tenant_cpu_seconds("team"), 10.0);
        assert_eq!(plane.lock().unwrap().reports.len(), 1);

        // Tick 2: the identical report (same sampledAtMs) is replayed and
        // deduplicated, then the fresh 6-second window is stored.
        counters
            .lock()
            .unwrap()
            .insert("pod-0".into(), (1000.0, 16.0));
        reporter
            .tick(&desired, &assignments, 1_090_000)
            .await
            .unwrap();
        let plane = plane.lock().unwrap();
        assert_eq!(plane.reports.len(), 2, "pending + fresh report");
        assert_eq!(plane.pushes, 3, "original + replay + fresh");
        assert_eq!(plane.duplicates, 1, "replay deduplicated by timestamp");
        assert_eq!(plane.tenant_cpu_seconds("team"), 16.0);
    }

    #[tokio::test]
    async fn crash_after_delivery_replays_pending_report_after_restart() {
        let tmp = tempfile::tempdir().unwrap();
        let state_path = report_state_path(tmp.path());
        let desired = team_desired(&["worker-a"]);
        let assignments = team_assignments(&[("pod-10", "worker-a")]);
        let (io, counters, plane, script) = CounterIo::new(&[("pod-10", 1000.0, 10.0)]);
        script
            .lock()
            .unwrap()
            .push_back(PlaneOutcome::StoreThenDropAck);
        let mut first = Reporter::new(io.clone(), "cell-001").with_state_file(&state_path);
        assert!(first.tick(&desired, &assignments, 1_060_000).await.is_err());

        // Simulate a process crash right after delivery: the checkpoint on
        // disk still holds the pending report and candidate baseline.
        drop(first);
        counters
            .lock()
            .unwrap()
            .insert("pod-10".into(), (1000.0, 16.0));
        script.lock().unwrap().clear();
        let mut restarted =
            Reporter::new(io.for_restart(), "cell-001").with_state_file(&state_path);
        restarted
            .tick(&desired, &assignments, 1_090_000)
            .await
            .unwrap();
        let plane = plane.lock().unwrap();
        assert_eq!(plane.pushes, 3, "original + duplicate replay + fresh");
        assert_eq!(plane.duplicates, 1, "redelivered report deduplicated");
        assert_eq!(plane.reports.len(), 2);
        assert_eq!(plane.tenant_cpu_seconds("team"), 16.0);
        let state: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
        assert!(
            !state.as_object().unwrap().contains_key("pendingReport"),
            "committed state has no pending report: {state}"
        );
    }

    #[tokio::test]
    async fn independent_pods_with_same_tenant_keep_separate_baselines() {
        let tmp = tempfile::tempdir().unwrap();
        let state_path = report_state_path(tmp.path());
        let desired = team_desired(&["worker-a", "worker-b"]);
        let assignments = team_assignments(&[("pod-0", "worker-a"), ("pod-1", "worker-b")]);
        let (io, counters, plane, _) =
            CounterIo::new(&[("pod-0", 1000.0, 10.0), ("pod-1", 5000.0, 20.0)]);
        let mut first = Reporter::new(io.clone(), "cell-001").with_state_file(&state_path);
        first.tick(&desired, &assignments, 1_060_000).await.unwrap();
        assert_eq!(plane.lock().unwrap().tenant_cpu_seconds("team"), 30.0);

        counters
            .lock()
            .unwrap()
            .insert("pod-0".into(), (1000.0, 16.0));
        counters
            .lock()
            .unwrap()
            .insert("pod-1".into(), (5000.0, 25.0));
        drop(first);
        let mut restarted =
            Reporter::new(io.for_restart(), "cell-001").with_state_file(&state_path);
        restarted
            .tick(&desired, &assignments, 1_090_000)
            .await
            .unwrap();
        {
            let plane = plane.lock().unwrap();
            let report = plane
                .reports
                .get(&("cell-001".to_string(), 1_090_000))
                .unwrap();
            let by_pod: BTreeMap<&str, &PodReport> = report
                .pods
                .iter()
                .map(|pod| (pod.pod_id.as_str(), pod))
                .collect();
            assert_eq!(by_pod["pod-0"].tenants[0].cpu_seconds, 6.0);
            assert_eq!(by_pod["pod-1"].tenants[0].cpu_seconds, 5.0);
            assert_eq!(by_pod["pod-0"].boot_id, "1000:pod-0");
            assert_eq!(by_pod["pod-1"].boot_id, "5000:pod-1");
            assert_eq!(plane.tenant_cpu_seconds("team"), 41.0);
        }

        // One host restarts while its sibling pod keeps its own baseline.
        counters
            .lock()
            .unwrap()
            .insert("pod-0".into(), (2000.0, 2.0));
        counters
            .lock()
            .unwrap()
            .insert("pod-1".into(), (5000.0, 30.0));
        drop(restarted);
        let mut third = Reporter::new(io.for_restart(), "cell-001").with_state_file(&state_path);
        third.tick(&desired, &assignments, 1_120_000).await.unwrap();
        let plane = plane.lock().unwrap();
        let report = plane
            .reports
            .get(&("cell-001".to_string(), 1_120_000))
            .unwrap();
        let by_pod: BTreeMap<&str, &PodReport> = report
            .pods
            .iter()
            .map(|pod| (pod.pod_id.as_str(), pod))
            .collect();
        assert!(by_pod["pod-0"].reset);
        assert_eq!(by_pod["pod-0"].tenants[0].cpu_seconds, 2.0);
        assert!(!by_pod["pod-1"].reset);
        assert_eq!(by_pod["pod-1"].tenants[0].cpu_seconds, 5.0);
        assert_eq!(plane.tenant_cpu_seconds("team"), 48.0);
    }

    /// Pushes a report to a plane answering `reply(has_cpu_count)`; returns the
    /// push result and whether each received report carried `host.cpuCount`.
    async fn push_with_cpu_count(
        cpu_count: Option<u32>,
        reply: fn(bool) -> axum::http::StatusCode,
    ) -> (Result<(), String>, Vec<bool>) {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = seen.clone();
        let app = axum::Router::new().route(
            "/api/internal/clusters/cell-001/of/metrics",
            axum::routing::post(move |axum::Json(v): axum::Json<serde_json::Value>| {
                let has = v["host"].get("cpuCount").is_some();
                assert_eq!(v["host"]["memTotalBytes"], 1024);
                log.lock().unwrap().push(has);
                async move { reply(has) }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let io =
            HttpReportIo::new(&[], &base, "cell-001", "t", None, Duration::from_secs(5)).unwrap();
        let mut report: CellReport =
            serde_json::from_str(include_str!("../../fixtures/of-wire/cell-report.json")).unwrap();
        report.host = Some(crate::host_metrics::HostReport {
            node: "n".into(),
            sampled_at_ms: 1,
            cpu_usage_ratio: None,
            cpu_count,
            mem_total_bytes: Some(1024),
            mem_available_bytes: None,
            load1: None,
            disks: vec![],
        });
        let result = io.push(&report).await;
        let seen = seen.lock().unwrap().clone();
        (result, seen)
    }

    #[tokio::test]
    async fn push_drops_cpu_count_only_for_a_plane_that_rejects_it() {
        use axum::http::StatusCode;
        let older = |has| {
            if has {
                StatusCode::BAD_REQUEST
            } else {
                StatusCode::OK
            }
        };
        let (result, seen) = push_with_cpu_count(Some(4), older).await;
        assert_eq!((result, seen), (Ok(()), vec![true, false]));

        let (result, seen) = push_with_cpu_count(Some(4), |_| StatusCode::OK).await;
        assert_eq!((result, seen), (Ok(()), vec![true]));

        // Still refused without it: one retry, then the error surfaces.
        let (result, seen) = push_with_cpu_count(Some(4), |_| StatusCode::BAD_REQUEST).await;
        assert!(result.is_err());
        assert_eq!(seen, vec![true, false]);

        // Nothing to drop, or not a validation failure: no retry.
        let (result, seen) = push_with_cpu_count(None, |_| StatusCode::BAD_REQUEST).await;
        assert!(result.is_err());
        assert_eq!(seen, vec![false]);
        let (result, seen) =
            push_with_cpu_count(Some(4), |_| StatusCode::SERVICE_UNAVAILABLE).await;
        assert!(result.is_err());
        assert_eq!(seen, vec![true]);
    }

    #[tokio::test]
    async fn push_drain_stops_at_cap_on_huge_chunked_body() {
        use axum::body::Body;
        let app = axum::Router::new().route(
            "/big",
            axum::routing::get(|| async {
                // 1 MiB chunked, well past the test drain cap.
                Body::from_stream(futures::stream::iter((0..256).map(|_| {
                    Ok::<bytes::Bytes, std::io::Error>(bytes::Bytes::from(vec![b'x'; 4096]))
                })))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let resp = reqwest::Client::new()
            .get(format!("http://127.0.0.1:{}/big", addr.port()))
            .send()
            .await
            .unwrap();
        let drained = drain_response_body(resp, 32 * 1024).await;
        assert!(drained >= 32 * 1024, "drained {drained} must reach the cap");
        assert!(
            drained < 32 * 1024 + 64 * 1024,
            "drained {drained} must stop near the cap, not buffer the whole 1 MiB body"
        );
    }
}

impl HttpReportIo {
    /// One POST of the report; the response status, whatever it is.
    async fn post_report(&self, report: &CellReport) -> Result<reqwest::StatusCode, String> {
        let url = format!(
            "{}/api/internal/clusters/{}/of/metrics",
            self.control_plane_url, self.cell_id
        );
        let bytes = serde_json::to_vec(report).map_err(|e| format!("encode: {e}"))?;
        if bytes.len() > MAX_REPORT_BYTES {
            return Err("report too large".into());
        }
        let resp = tokio::time::timeout(
            self.timeout,
            self.http
                .post(&url)
                .header("authorization", format!("Bearer {}", self.token.token()))
                .header("content-type", "application/json")
                .body(bytes)
                .send(),
        )
        .await
        .map_err(|_| "report push timeout".to_string())?
        .map_err(|e| format!("report push transport: {e}"))?;
        let status = resp.status();
        // Drain a bounded slice of the body so the connection can be
        // reused; the body is diagnostic only, so a huge chunked error
        // body must not be buffered whole before the cap stops the drain.
        drain_response_body(resp, MAX_PUSH_DRAIN_BYTES).await;
        Ok(status)
    }

    async fn read_instances(
        &self,
        pod_id: &str,
        target: &InstanceTarget,
        workflow: bool,
    ) -> Result<InstancesView, String> {
        let base = self.pod(pod_id)?;
        let url = format!("{base}/v1/introspect/instances?workflow={workflow}");
        let body = serde_json::json!({
            "tenantId": target.tenant_id,
            "workerId": target.worker_id,
            "classKey": target.class_key,
        });
        let resp = tokio::time::timeout(
            self.timeout,
            self.http
                .post(&url)
                .control_auth(base)
                .header("content-type", "application/json")
                .json(&body)
                .send(),
        )
        .await
        .map_err(|_| "instances timeout".to_string())?
        .map_err(|e| format!("instances transport: {e}"))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(format!("instances status {status}"));
        }
        let bytes = read_pod_body(resp, MAX_INSTANCE_BYTES, "instances").await?;
        serde_json::from_slice(&bytes).map_err(|e| format!("instances decode: {e}"))
    }
}
