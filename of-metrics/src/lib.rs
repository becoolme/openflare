//! B12: minimal Prometheus text-exposition registry — pure std, no
//! external crates (none vendored in Cargo.lock).
//!
//! Design rules enforced here:
//! - **Bounded cardinality**: label *names* are compile-time string
//!   literals at call sites; each metric name caps at
//!   [`MAX_SERIES_PER_METRIC`] distinct label sets — beyond that every
//!   identity label ([`IDENTITY_LABELS`]: `tenant`, `worker_id`,
//!   `queue`, ...) in the label set folds to `_overflow` while bounded
//!   enum labels (e.g. `reason`) are preserved. That overflow layer is
//!   itself capped at [`MAX_OVERFLOW_SERIES`] series, including one
//!   terminal series whose every label value folds to `_overflow`, so a
//!   metric never exceeds [`MAX_TOTAL_SERIES_PER_METRIC`] even when a
//!   supposedly bounded enum label carries dynamic values. A label set
//!   with no identity label folds *every* value to `_overflow`, so no
//!   label name can bypass the cap. The process overflow counter
//!   increments once per folded series creation and, once the hard
//!   ceiling is reached, once per observation that has to fold into the
//!   terminal series (or be dropped because its label shape has no
//!   terminal series). A metric is expected to use one label-name
//!   shape; mixed shapes still cannot grow memory, but an observation
//!   whose shape has no terminal series at the hard ceiling is dropped
//!   after being counted. Folding is a pure function of the label set
//!   and the metric's current series count, so repeated overflow calls
//!   resolve their folded series under the read lock (per-metric counts
//!   are maintained incrementally — no registry-wide scan, no write
//!   lock, no unbounded alias cache).
//! - **Series removal**: [`Registry::remove_series`],
//!   [`Registry::remove_matching`] and
//!   [`Registry::remove_label_value`] delete stale series (deleted
//!   tenants/workers/queues/databases) and free their cap slots.
//! - **Fixed buckets** — no summaries.
//! - Label values are escaped on encode (`\`, `"`, newline).
//!
//! Callers must only ever pass bounded label values: platform
//! `worker_id`/`tenant_id` from the signed desired, `&'static str`
//! enums for status/outcome/reason, NEVER request paths, hosts or
//! bodies.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{RwLock, RwLockReadGuard};

/// Distinct series allowed per metric name before folding to
/// `_overflow` (per B12 cardinality budget).
pub const MAX_SERIES_PER_METRIC: usize = 1024;

/// Overflow series allowed per metric name beyond
/// [`MAX_SERIES_PER_METRIC`]. The terminal all-`_overflow` series is
/// one of these slots, so dynamically valued non-identity labels cannot
/// grow overflow series without bound.
pub const MAX_OVERFLOW_SERIES: usize = 64;

/// Hard ceiling on live series for one metric name, including exact,
/// folded and terminal all-`_overflow` series.
pub const MAX_TOTAL_SERIES_PER_METRIC: usize = MAX_SERIES_PER_METRIC + MAX_OVERFLOW_SERIES;

/// Label value every identity label folds to once a metric hits
/// [`MAX_SERIES_PER_METRIC`].
pub const OVERFLOW_LABEL_VALUE: &str = "_overflow";

/// Label names whose values identify one tenant/worker/queue/
/// database/... and therefore fold to [`OVERFLOW_LABEL_VALUE`] when
/// the per-metric cap is hit. All identity labels present in a label
/// set fold together (e.g. `{tenant, worker_id}` folds both), while
/// bounded enum labels (`reason`, `outcome`, ...) are preserved.
/// Callers must only use names from this list for unbounded identity
/// values; a label set with none of these names folds every value, so
/// an unlisted identity name still cannot bypass the cap.
pub const IDENTITY_LABELS: &[&str] = &[
    "tenant",
    "tenant_id",
    "worker",
    "worker_id",
    "queue",
    "bucket",
    "database",
    "database_id",
    "dataset",
    "container_id",
    "class",
];

fn is_identity_label(name: &str) -> bool {
    IDENTITY_LABELS.contains(&name)
}

pub mod sys;

/// One label pair; values may be dynamic but must be bounded upstream.
pub type LabelSet<'a> = &'a [(&'static str, &'a str)];

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Key {
    metric: &'static str,
    labels: Vec<(String, String)>,
}

/// Monotonic counter (f64 accumulate so sub-second sums work too).
#[derive(Debug)]
pub struct Counter {
    v: AtomicU64, // stores f64 bits
}
impl Counter {
    fn new() -> Self {
        Self {
            v: AtomicU64::new(0f64.to_bits()),
        }
    }
    /// Add `n` (must be ≥ 0 and finite).
    pub fn inc(&self, n: f64) {
        debug_assert!(n >= 0.0 && n.is_finite());
        let mut cur = self.v.load(Ordering::Relaxed);
        loop {
            let next = f64::from_bits(cur) + n;
            match self.v.compare_exchange_weak(
                cur,
                next.to_bits(),
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return,
                Err(c) => cur = c,
            }
        }
    }
    fn get(&self) -> f64 {
        f64::from_bits(self.v.load(Ordering::Relaxed))
    }
}

/// Gauge (may go up and down).
#[derive(Debug)]
pub struct Gauge {
    v: AtomicU64,
}
impl Gauge {
    fn new() -> Self {
        Self {
            v: AtomicU64::new(0f64.to_bits()),
        }
    }
    /// Set to `v`.
    pub fn set(&self, v: f64) {
        self.v.store(v.to_bits(), Ordering::Relaxed);
    }
    /// Add `n`.
    pub fn add(&self, n: f64) {
        let mut cur = self.v.load(Ordering::Relaxed);
        loop {
            let next = f64::from_bits(cur) + n;
            match self.v.compare_exchange_weak(
                cur,
                next.to_bits(),
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return,
                Err(c) => cur = c,
            }
        }
    }
    fn get(&self) -> f64 {
        f64::from_bits(self.v.load(Ordering::Relaxed))
    }
}

/// Fixed-bucket histogram (cumulative counters + sum + count).
#[derive(Debug)]
pub struct Histogram {
    bounds: &'static [f64],
    buckets: Vec<AtomicU64>, // count per bound (non-cumulative)
    count: AtomicU64,
    sum: AtomicU64, // f64 bits
}
impl Histogram {
    fn new(bounds: &'static [f64]) -> Self {
        Self {
            bounds,
            buckets: bounds.iter().map(|_| AtomicU64::new(0)).collect(),
            count: AtomicU64::new(0),
            sum: AtomicU64::new(0f64.to_bits()),
        }
    }
    /// Observe one sample.
    pub fn observe(&self, v: f64) {
        if !v.is_finite() {
            return;
        }
        self.count.fetch_add(1, Ordering::Relaxed);
        let mut cur = self.sum.load(Ordering::Relaxed);
        loop {
            let next = f64::from_bits(cur) + v;
            match self.sum.compare_exchange_weak(
                cur,
                next.to_bits(),
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(c) => cur = c,
            }
        }
        for (i, b) in self.bounds.iter().enumerate() {
            if v <= *b {
                self.buckets[i].fetch_add(1, Ordering::Relaxed);
                break;
            }
        }
        // +Inf bucket = count (implicit on encode).
    }
}

enum Series {
    Counter(Counter),
    Gauge(Gauge),
    Histogram(Histogram),
}

struct MetricMeta {
    kind: &'static str, // "counter" | "gauge" | "histogram"
    help: &'static str,
    /// For histograms: bounds (needed when a series is created lazily).
    buckets: Option<&'static [f64]>,
}

/// Live series plus the per-metric series count, under one lock so
/// the cap check is O(1) (no scan of every key) and removal keeps the
/// count exact.
struct SeriesState {
    /// Live series keyed by (metric, sorted labels).
    series: HashMap<Key, Series>,
    /// Series per metric name; mirrors `series` grouped by metric.
    counts: HashMap<&'static str, usize>,
}

impl SeriesState {
    fn insert(&mut self, key: Key, series: Series) {
        if self.series.insert(key.clone(), series).is_none() {
            *self.counts.entry(key.metric).or_insert(0) += 1;
        }
    }

    fn remove_key(&mut self, key: &Key) -> bool {
        if self.series.remove(key).is_none() {
            return false;
        }
        match self.counts.get_mut(&key.metric) {
            Some(c) if *c > 1 => *c -= 1,
            _ => {
                self.counts.remove(&key.metric);
            }
        }
        true
    }

    /// Remove every series matching `pred`; returns how many went.
    fn remove_matching_keys<F: Fn(&Key) -> bool>(&mut self, pred: F) -> usize {
        let keys: Vec<Key> = self.series.keys().filter(|k| pred(k)).cloned().collect();
        let n = keys.len();
        for k in &keys {
            self.remove_key(k);
        }
        n
    }
}

/// The process-wide metric store. One `Registry` per process; share
/// via `Arc` or a `static`.
pub struct Registry {
    /// `# HELP`/`# TYPE` declarations by metric name.
    decls: RwLock<HashMap<&'static str, MetricMeta>>,
    /// Live series keyed by (metric, sorted labels), with counts.
    series: RwLock<SeriesState>,
    /// `<overflow_metric>` count — folded series creations, plus
    /// terminally folded or dropped observations at the hard ceiling.
    overflow: AtomicU64,
    /// Name of the overflow counter metric (e.g.
    /// `of_host_series_overflow_total`).
    overflow_metric: &'static str,
    /// T28/H2: const labels merged into EVERY emitted series at
    /// render time — process identity (e.g. `cell_id`) sourced from
    /// the process's own config, never from scrape-time relabels.
    const_labels: RwLock<Vec<(String, String)>>,
}

impl Registry {
    /// New registry; `overflow_metric` names the folded-series counter.
    pub fn new(overflow_metric: &'static str) -> Self {
        Self {
            decls: RwLock::new(HashMap::new()),
            series: RwLock::new(SeriesState {
                series: HashMap::new(),
                counts: HashMap::new(),
            }),
            overflow: AtomicU64::new(0),
            overflow_metric,
            const_labels: RwLock::new(Vec::new()),
        }
    }

    /// T28/H2: attach a constant label to every series this process
    /// emits. Bounded: name must be a valid Prom label name, value ≤
    /// 256 chars without `\n`/`"`/`\\` — silently IGNORED otherwise
    /// (a malformed identity must not corrupt exposition).
    pub fn set_const_label(&self, name: &'static str, value: &str) {
        let name_ok = !name.is_empty()
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            && !name.chars().next().unwrap().is_ascii_digit();
        let value_ok = value.len() <= 256 && !value.chars().any(|c| matches!(c, '\n' | '"' | '\\'));
        if !(name_ok && value_ok) {
            return;
        }
        let mut cl = self.const_labels.write().unwrap_or_else(|e| e.into_inner());
        cl.retain(|(n, _)| n != name);
        cl.push((name.to_string(), value.to_string()));
        cl.sort();
    }

    /// Const labels merged into a series' label set (sorted union).
    fn merged_labels(&self, labels: &[(String, String)]) -> Vec<(String, String)> {
        let cl = self.const_labels.read().unwrap_or_else(|e| e.into_inner());
        if cl.is_empty() {
            return labels.to_vec();
        }
        let mut out = labels.to_vec();
        out.extend(cl.iter().cloned());
        out.sort();
        out
    }

    /// Declare a counter; subsequent `counter(...)` calls on the same
    /// name return the same series.
    pub fn declare_counter(&self, name: &'static str, help: &'static str) {
        self.declare(name, "counter", help, None);
    }

    /// Declare a gauge.
    pub fn declare_gauge(&self, name: &'static str, help: &'static str) {
        self.declare(name, "gauge", help, None);
    }

    /// Declare a histogram with fixed `buckets` (upper bounds,
    /// excluding +Inf which is implicit).
    pub fn declare_histogram(
        &self,
        name: &'static str,
        help: &'static str,
        buckets: &'static [f64],
    ) {
        self.declare(name, "histogram", help, Some(buckets));
    }

    fn declare(
        &self,
        name: &'static str,
        kind: &'static str,
        help: &'static str,
        buckets: Option<&'static [f64]>,
    ) {
        let mut d = self.decls.write().unwrap_or_else(|e| e.into_inner());
        d.entry(name).or_insert(MetricMeta {
            kind,
            help,
            buckets,
        });
    }

    fn key(&self, metric: &'static str, labels: LabelSet<'_>) -> Key {
        let mut ls: Vec<(String, String)> = labels
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        ls.sort();
        Key { metric, labels: ls }
    }

    /// Fold `key` when the metric's series cap is hit: every identity
    /// label collapses to `_overflow` (bounded enum labels keep their
    /// values). With no identity label at all, every value folds, so
    /// the result is never the original key unless the label set is
    /// empty (only one such series can exist anyway).
    fn folded(key: &Key) -> Key {
        let has_identity = key.labels.iter().any(|(k, _)| is_identity_label(k));
        let labels = key
            .labels
            .iter()
            .map(|(k, v)| {
                if has_identity && !is_identity_label(k) {
                    (k.clone(), v.clone())
                } else {
                    (k.clone(), OVERFLOW_LABEL_VALUE.to_string())
                }
            })
            .collect();
        Key {
            metric: key.metric,
            labels,
        }
    }

    /// Fold every label value, including bounded enums, to `_overflow`.
    /// This terminal shape is used when the overflow budget is
    /// exhausted, so unbounded non-identity values cannot bypass the
    /// hard ceiling.
    fn hard_folded(key: &Key) -> Key {
        Key {
            metric: key.metric,
            labels: key
                .labels
                .iter()
                .map(|(k, _)| (k.clone(), OVERFLOW_LABEL_VALUE.to_string()))
                .collect(),
        }
    }

    /// Fetch-or-create a series; enforces the per-name soft cap and
    /// hard ceiling.
    fn series_or<F: FnOnce() -> Series>(&self, key: Key, make: F) -> SeriesRef<'_> {
        // Fast path: read lock. A hit on the original key — or, once
        // the metric is at cap, on its folded key — returns here, so
        // steady-state overflow traffic never takes the write lock
        // and never scans the registry (the per-metric count is O(1)).
        {
            let state = self.series.read().unwrap_or_else(|e| e.into_inner());
            if state.series.contains_key(&key) {
                return SeriesRef::Read(state, key);
            }
            let count = state.counts.get(&key.metric).copied().unwrap_or(0);
            if count >= MAX_TOTAL_SERIES_PER_METRIC {
                let hard = Self::hard_folded(&key);
                if state.series.contains_key(&hard) {
                    self.overflow.fetch_add(1, Ordering::Relaxed);
                    return SeriesRef::Read(state, hard);
                }
            } else if count >= MAX_SERIES_PER_METRIC {
                let folded = Self::folded(&key);
                if folded != key && state.series.contains_key(&folded) {
                    return SeriesRef::Read(state, folded);
                }
            }
        }
        let mut state = self.series.write().unwrap_or_else(|e| e.into_inner());
        if !state.series.contains_key(&key) {
            let count = state.counts.get(&key.metric).copied().unwrap_or(0);
            let key = if count >= MAX_SERIES_PER_METRIC {
                let folded = Self::folded(&key);
                if count < MAX_TOTAL_SERIES_PER_METRIC && state.series.contains_key(&folded) {
                    folded
                } else if count >= MAX_TOTAL_SERIES_PER_METRIC {
                    let hard = Self::hard_folded(&key);
                    // Series creation is already counted below the
                    // ceiling; at the ceiling every observation is
                    // counted because terminal folding is lossy. If a
                    // metric mixes label shapes, this shape's terminal
                    // series may not exist and no slot remains to create
                    // it; returning that absent key deliberately drops
                    // the observation after counting it here.
                    self.overflow.fetch_add(1, Ordering::Relaxed);
                    hard
                } else if count >= MAX_TOTAL_SERIES_PER_METRIC - 1
                    && !state.series.contains_key(&Self::hard_folded(&key))
                {
                    // When the terminal series does not exist yet, the
                    // final overflow slot is reserved for it. Reserving
                    // that slot is what keeps a later insertion from
                    // crossing the hard ceiling.
                    let hard = Self::hard_folded(&key);
                    state.insert(hard.clone(), make());
                    self.overflow.fetch_add(1, Ordering::Relaxed);
                    hard
                } else {
                    state.insert(folded.clone(), make());
                    self.overflow.fetch_add(1, Ordering::Relaxed);
                    folded
                }
            } else {
                state.insert(key.clone(), make());
                key
            };
            drop(state);
            let state = self.series.read().unwrap_or_else(|e| e.into_inner());
            return SeriesRef::Read(state, key);
        }
        drop(state);
        SeriesRef::Read(self.series.read().unwrap_or_else(|e| e.into_inner()), key)
    }

    /// Number of live series for `metric` (including any `_overflow`
    /// series). O(1).
    pub fn series_count(&self, metric: &'static str) -> usize {
        let state = self.series.read().unwrap_or_else(|e| e.into_inner());
        state.counts.get(&metric).copied().unwrap_or(0)
    }

    /// Remove every series of `metric` whose label `label` equals
    /// `value` (e.g. all `of_queue_backlog_messages{queue="q1"}` after
    /// queue q1 is deleted). Freed cap slots let later label sets
    /// create real series again. Returns how many series were removed.
    pub fn remove_matching(&self, metric: &'static str, label: &str, value: &str) -> usize {
        let mut state = self.series.write().unwrap_or_else(|e| e.into_inner());
        state.remove_matching_keys(|k| {
            k.metric == metric && k.labels.iter().any(|(n, v)| n == label && v == value)
        })
    }

    /// Remove every series (any metric) whose label `label` equals
    /// `value` — the tenant/worker/database-gone sweep when the
    /// caller does not want to enumerate metric names. Returns how
    /// many series were removed.
    pub fn remove_label_value(&self, label: &str, value: &str) -> usize {
        let mut state = self.series.write().unwrap_or_else(|e| e.into_inner());
        state.remove_matching_keys(|k| k.labels.iter().any(|(n, v)| n == label && v == value))
    }

    /// Remove the exact series `metric` + `labels`, if present.
    /// Returns whether a series was removed.
    pub fn remove_series(&self, metric: &'static str, labels: LabelSet<'_>) -> bool {
        let key = self.key(metric, labels);
        let mut state = self.series.write().unwrap_or_else(|e| e.into_inner());
        state.remove_key(&key)
    }

    /// Increment counter `name` by `n` with `labels`.
    pub fn inc(&self, name: &'static str, labels: LabelSet<'_>, n: f64) {
        let r = self.series_or(self.key(name, labels), || Series::Counter(Counter::new()));
        if let Some(Series::Counter(c)) = r.get(&key_ref(&r)) {
            c.inc(n)
        }
    }

    /// Set gauge `name` to `v`.
    pub fn set(&self, name: &'static str, labels: LabelSet<'_>, v: f64) {
        let r = self.series_or(self.key(name, labels), || Series::Gauge(Gauge::new()));
        if let Some(Series::Gauge(g)) = r.get(&key_ref(&r)) {
            g.set(v)
        }
    }

    /// Add `n` to gauge `name`.
    pub fn add(&self, name: &'static str, labels: LabelSet<'_>, n: f64) {
        let r = self.series_or(self.key(name, labels), || Series::Gauge(Gauge::new()));
        if let Some(Series::Gauge(g)) = r.get(&key_ref(&r)) {
            g.add(n)
        }
    }

    /// Observe `v` into histogram `name` (declared buckets apply).
    pub fn observe(&self, name: &'static str, labels: LabelSet<'_>, v: f64) {
        let bounds = {
            let d = self.decls.read().unwrap_or_else(|e| e.into_inner());
            d.get(name).and_then(|m| m.buckets).unwrap_or(&[])
        };
        let bounds_static: &'static [f64] = bounds;
        let r = self.series_or(self.key(name, labels), || {
            Series::Histogram(Histogram::new(bounds_static))
        });
        if let Some(Series::Histogram(h)) = r.get(&key_ref(&r)) {
            h.observe(v)
        }
    }

    /// Render the whole registry in Prometheus text exposition format.
    pub fn render(&self) -> String {
        let decls = self.decls.read().unwrap_or_else(|e| e.into_inner());
        let state = self.series.read().unwrap_or_else(|e| e.into_inner());
        let map = &state.series;
        let mut names: Vec<&&'static str> = decls.keys().collect();
        names.sort();
        let mut out = String::with_capacity(4096);
        for name in names {
            let meta = &decls[*name];
            let _ = writeln!(out, "# HELP {} {}", name, meta.help);
            let _ = writeln!(out, "# TYPE {} {}", name, meta.kind);
            let mut keys: Vec<&Key> = map.keys().filter(|k| k.metric == *name).collect();
            keys.sort_by(|a, b| a.labels.cmp(&b.labels));
            for key in keys {
                let series = &map[key];
                let merged = self.merged_labels(&key.labels);
                let ls = render_labels(&merged);
                match (series, meta.kind) {
                    (Series::Counter(c), "counter") => {
                        let _ = writeln!(out, "{}{} {}", name, ls, fmt_f64(c.get()));
                    }
                    (Series::Gauge(g), "gauge") => {
                        let _ = writeln!(out, "{}{} {}", name, ls, fmt_f64(g.get()));
                    }
                    (Series::Histogram(h), "histogram") => {
                        let mut cum = 0u64;
                        for (i, b) in h.bounds.iter().enumerate() {
                            cum += h.buckets[i].load(Ordering::Relaxed);
                            let _ = writeln!(
                                out,
                                "{}_bucket{{{}le=\"{}\"}} {}",
                                name,
                                label_prefix(&merged),
                                fmt_f64(*b),
                                cum
                            );
                        }
                        let _ = writeln!(
                            out,
                            "{}_bucket{{{}le=\"+Inf\"}} {}",
                            name,
                            label_prefix(&merged),
                            h.count.load(Ordering::Relaxed)
                        );
                        let _ = writeln!(
                            out,
                            "{}_sum{} {}",
                            name,
                            ls,
                            fmt_f64(f64::from_bits(h.sum.load(Ordering::Relaxed)))
                        );
                        let _ = writeln!(
                            out,
                            "{}_count{} {}",
                            name,
                            ls,
                            h.count.load(Ordering::Relaxed)
                        );
                    }
                    _ => {}
                }
            }
        }
        let _ = writeln!(
            out,
            "# HELP {0} Series folded into an `_overflow` label value after the per-metric cardinality cap, plus terminally folded observations at the hard ceiling.\n# TYPE {0} counter\n{0}{2} {1}",
            self.overflow_metric,
            self.overflow.load(Ordering::Relaxed),
            render_labels(&self.merged_labels(&[])),
        );
        out
    }
}

/// Read guard wrapper exposing the series for a key.
enum SeriesRef<'a> {
    Read(RwLockReadGuard<'a, SeriesState>, Key),
}
impl<'a> SeriesRef<'a> {
    fn get(&'a self, key: &Key) -> Option<&'a Series> {
        match self {
            SeriesRef::Read(state, _) => state.series.get(key),
        }
    }
}
fn key_ref<'a>(r: &'a SeriesRef<'a>) -> &'a Key {
    match r {
        SeriesRef::Read(_, k) => k,
    }
}

/// Escape a label value per the exposition format (`\`, `"`, `\n`).
pub fn escape_label_value(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for ch in v.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out
}

fn render_labels(labels: &[(String, String)]) -> String {
    if labels.is_empty() {
        return String::new();
    }
    let inner: Vec<String> = labels
        .iter()
        .map(|(k, v)| format!("{}=\"{}\"", k, escape_label_value(v)))
        .collect();
    format!("{{{}}}", inner.join(","))
}

/// `le` label appended last inside braces for histogram buckets.
fn label_prefix(labels: &[(String, String)]) -> String {
    labels
        .iter()
        .map(|(k, v)| format!("{}=\"{}\",", k, escape_label_value(v)))
        .collect()
}

/// Format a float like Prometheus does (integers without `.0`).
fn fmt_f64(v: f64) -> String {
    if v.fract() == 0.0 && v.abs() < 1e15 {
        format!("{}", v as i64)
    } else {
        format!("{}", v)
    }
}

/// Standard request-duration buckets (B12, fixed).
pub const DURATION_BUCKETS: &[f64] = &[
    0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];

#[cfg(test)]
mod tests {
    use super::*;

    fn overflow_value(out: &str) -> u64 {
        out.lines()
            .find_map(|line| line.strip_prefix("of_test_overflow_total "))
            .expect("overflow counter line")
            .parse()
            .expect("overflow counter value")
    }

    fn has_rendered_line(out: &str, expected: &str) -> bool {
        out.lines().any(|line| line == expected)
    }

    #[test]
    fn counter_renders_sorted_labels_and_escapes() {
        let r = Registry::new("of_test_overflow_total");
        r.declare_counter("of_x_total", "x");
        r.inc(
            "of_x_total",
            &[("worker_id", "w1\"evil\nline"), ("status_class", "2xx")],
            3.0,
        );
        let out = r.render();
        assert!(out.contains("# TYPE of_x_total counter"));
        // Labels sort by name; values escape quote and newline.
        assert!(out.contains("of_x_total{status_class=\"2xx\",worker_id=\"w1\\\"evil\\nline\"} 3"));
    }

    #[test]
    fn histogram_renders_cumulative_buckets() {
        let r = Registry::new("of_test_overflow_total");
        r.declare_histogram("of_h_seconds", "h", &[0.1, 1.0]);
        for v in [0.05, 0.2, 0.9, 5.0] {
            r.observe("of_h_seconds", &[("worker_id", "w1")], v);
        }
        let out = r.render();
        assert!(out.contains("of_h_seconds_bucket{worker_id=\"w1\",le=\"0.1\"} 1"));
        assert!(out.contains("of_h_seconds_bucket{worker_id=\"w1\",le=\"1\"} 3"));
        assert!(out.contains("of_h_seconds_bucket{worker_id=\"w1\",le=\"+Inf\"} 4"));
        assert!(out.contains("of_h_seconds_count{worker_id=\"w1\"} 4"));
        assert!(out.contains("of_h_seconds_sum{worker_id=\"w1\"} 6.15"));
    }

    #[test]
    fn series_cap_folds_to_overflow_label() {
        let r = Registry::new("of_test_overflow_total");
        r.declare_counter("of_y_total", "y");
        for i in 0..MAX_SERIES_PER_METRIC {
            r.inc("of_y_total", &[("worker_id", &format!("w{i}"))], 1.0);
        }
        // Beyond the cap → folded under `_overflow`.
        r.inc("of_y_total", &[("worker_id", "w-extra")], 5.0);
        r.inc("of_y_total", &[("worker_id", "w-extra2")], 7.0);
        let out = r.render();
        assert!(out.contains("worker_id=\"_overflow\"} 12"), "{out}");
        assert!(out.contains("of_test_overflow_total 1"), "{out}");
    }

    #[test]
    fn series_cap_folds_tenant_label_and_bounds_total() {
        // Issue repro shape: of_provider_quota_exceeded_total{tenant,reason}
        // with 5,000 distinct tenants must stay at cap + 1 series.
        let r = Registry::new("of_test_overflow_total");
        r.declare_counter("of_provider_quota_exceeded_total", "q");
        for i in 0..5_000 {
            r.inc(
                "of_provider_quota_exceeded_total",
                &[("tenant", &format!("t{i}")), ("reason", "qps")],
                1.0,
            );
        }
        assert_eq!(
            r.series_count("of_provider_quota_exceeded_total"),
            MAX_SERIES_PER_METRIC + 1
        );
        let out = r.render();
        // Bounded enum label survives folding; overflow holds the rest.
        let overflowed = 5_000 - MAX_SERIES_PER_METRIC as u64;
        assert!(
            out.contains(&format!(
                "of_provider_quota_exceeded_total{{reason=\"qps\",tenant=\"_overflow\"}} {overflowed}"
            )),
            "{out}"
        );
        assert!(!out.contains("tenant=\"t4999\""), "{out}");
        assert!(out.contains("of_test_overflow_total 1"), "{out}");
        // Re-emitting an already-overflowed label set still sums exactly
        // (and, by construction, resolves under the read lock).
        r.inc(
            "of_provider_quota_exceeded_total",
            &[("tenant", "t4999"), ("reason", "qps")],
            2.0,
        );
        assert!(
            r.render()
                .contains(&format!("tenant=\"_overflow\"}} {}", overflowed + 2)),
            "{}",
            r.render()
        );
    }

    #[test]
    fn dynamic_non_identity_overflow_hits_hard_ceiling() {
        // One identity label plus a mistakenly dynamic non-identity
        // label must not multiply overflow series without bound. The
        // first overflow series preserve `reason`; the final overflow
        // slot is the terminal all-`_overflow` series.
        let r = Registry::new("of_test_overflow_total");
        r.declare_counter("of_dynamic_overflow_total", "d");
        for i in 0..10_000 {
            r.inc(
                "of_dynamic_overflow_total",
                &[("tenant", "t"), ("reason", &format!("r{i}"))],
                1.0,
            );
        }
        assert_eq!(
            r.series_count("of_dynamic_overflow_total"),
            MAX_TOTAL_SERIES_PER_METRIC
        );
        let first_terminal = MAX_SERIES_PER_METRIC + MAX_OVERFLOW_SERIES - 1;
        let terminal_events = 10_000 - first_terminal;
        let out = r.render();
        assert!(
            has_rendered_line(
                &out,
                &format!(
                    "of_dynamic_overflow_total{{reason=\"_overflow\",tenant=\"_overflow\"}} {terminal_events}"
                )
            ),
            "{out}"
        );
        let last_preserved = first_terminal - 1;
        assert!(
            has_rendered_line(
                &out,
                &format!(
                    "of_dynamic_overflow_total{{reason=\"r{last_preserved}\",tenant=\"_overflow\"}} 1"
                )
            ),
            "{out}"
        );
        assert!(
            !out.contains(&format!("reason=\"r{first_terminal}\"")),
            "{out}"
        );
        assert!(!out.contains("reason=\"r9999\""), "{out}");
        // Every overflow series creation is counted. The first terminal
        // observation is the terminal series creation; every following
        // observation at the hard ceiling is counted as an event.
        let overflow_count = (MAX_OVERFLOW_SERIES + terminal_events - 1) as u64;
        assert_eq!(overflow_value(&out), overflow_count, "{out}");

        // Once the terminal series exists, repeat traffic resolves it
        // without growing the metric.
        r.inc(
            "of_dynamic_overflow_total",
            &[("tenant", "t"), ("reason", "r9999")],
            2.0,
        );
        assert_eq!(
            r.series_count("of_dynamic_overflow_total"),
            MAX_TOTAL_SERIES_PER_METRIC
        );
        assert!(
            has_rendered_line(
                &r.render(),
                &format!(
                    "of_dynamic_overflow_total{{reason=\"_overflow\",tenant=\"_overflow\"}} {}",
                    terminal_events + 2
                )
            ),
            "{}",
            r.render()
        );
        assert_eq!(overflow_value(&r.render()), overflow_count + 1);
    }

    #[test]
    fn existing_terminal_allows_final_partial_slot_after_removal() {
        // Once the terminal series exists, a removed exact series frees
        // a slot that may hold one more enum-preserving overflow series.
        // The hard ceiling still includes that terminal series.
        let r = Registry::new("of_test_overflow_total");
        r.declare_counter("of_removal_overflow_total", "d");
        for i in 0..MAX_TOTAL_SERIES_PER_METRIC {
            r.inc(
                "of_removal_overflow_total",
                &[("tenant", "t"), ("reason", &format!("r{i}"))],
                1.0,
            );
        }
        assert_eq!(
            r.series_count("of_removal_overflow_total"),
            MAX_TOTAL_SERIES_PER_METRIC
        );
        assert!(r.remove_series(
            "of_removal_overflow_total",
            &[("tenant", "t"), ("reason", "r0")]
        ));
        assert_eq!(
            r.series_count("of_removal_overflow_total"),
            MAX_TOTAL_SERIES_PER_METRIC - 1
        );

        r.inc(
            "of_removal_overflow_total",
            &[("tenant", "t"), ("reason", "r-extra")],
            2.0,
        );
        assert_eq!(
            r.series_count("of_removal_overflow_total"),
            MAX_TOTAL_SERIES_PER_METRIC
        );
        let out = r.render();
        assert!(
            has_rendered_line(
                &out,
                "of_removal_overflow_total{reason=\"r-extra\",tenant=\"_overflow\"} 2"
            ),
            "{out}"
        );
    }

    #[test]
    fn mixed_label_shapes_stay_capped_and_count_drops() {
        // Metrics are expected to use one label-name shape. If a caller
        // violates that after the ceiling is full, the registry cannot
        // create a differently shaped terminal series without breaking
        // the ceiling, so it drops the observation and counts the loss.
        let r = Registry::new("of_test_overflow_total");
        r.declare_counter("of_mixed_overflow_total", "d");
        for i in 0..MAX_TOTAL_SERIES_PER_METRIC {
            r.inc(
                "of_mixed_overflow_total",
                &[("tenant", "t"), ("reason", &format!("r{i}"))],
                1.0,
            );
        }
        assert_eq!(
            r.series_count("of_mixed_overflow_total"),
            MAX_TOTAL_SERIES_PER_METRIC
        );
        assert_eq!(overflow_value(&r.render()), MAX_OVERFLOW_SERIES as u64);

        r.inc(
            "of_mixed_overflow_total",
            &[("tenant", "t"), ("path", "/dynamic")],
            5.0,
        );
        assert_eq!(
            r.series_count("of_mixed_overflow_total"),
            MAX_TOTAL_SERIES_PER_METRIC
        );
        let out = r.render();
        assert!(!out.contains("path=\"/dynamic\""), "{out}");
        assert!(
            has_rendered_line(
                &out,
                "of_mixed_overflow_total{reason=\"_overflow\",tenant=\"_overflow\"} 1"
            ),
            "{out}"
        );
        assert_eq!(
            overflow_value(&out),
            MAX_OVERFLOW_SERIES as u64 + 1,
            "{out}"
        );
    }

    #[test]
    fn series_cap_folds_every_identity_label_together() {
        let r = Registry::new("of_test_overflow_total");
        r.declare_counter("of_queue_messages_sent_total", "q");
        r.declare_gauge("of_queue_backlog_messages", "b");
        for i in 0..MAX_SERIES_PER_METRIC {
            r.inc(
                "of_queue_messages_sent_total",
                &[
                    ("tenant", &format!("t{i}")),
                    ("worker_id", &format!("w{i}")),
                ],
                1.0,
            );
            r.set(
                "of_queue_backlog_messages",
                &[("tenant", &format!("t{i}")), ("queue", &format!("q{i}"))],
                1.0,
            );
        }
        // Beyond the cap both identity labels fold: distinct overflow
        // pairs share ONE series instead of scaling with tenants.
        r.inc(
            "of_queue_messages_sent_total",
            &[("tenant", "t-extra"), ("worker_id", "w-extra")],
            3.0,
        );
        r.inc(
            "of_queue_messages_sent_total",
            &[("tenant", "t-extra2"), ("worker_id", "w-extra2")],
            4.0,
        );
        r.set(
            "of_queue_backlog_messages",
            &[("tenant", "t-extra"), ("queue", "q-extra")],
            9.0,
        );
        r.set(
            "of_queue_backlog_messages",
            &[("tenant", "t-extra2"), ("queue", "q-extra2")],
            9.0,
        );
        assert_eq!(
            r.series_count("of_queue_messages_sent_total"),
            MAX_SERIES_PER_METRIC + 1
        );
        assert_eq!(
            r.series_count("of_queue_backlog_messages"),
            MAX_SERIES_PER_METRIC + 1
        );
        let out = r.render();
        assert!(
            out.contains(
                "of_queue_messages_sent_total{tenant=\"_overflow\",worker_id=\"_overflow\"} 7"
            ),
            "{out}"
        );
        assert!(
            out.contains("of_queue_backlog_messages{queue=\"_overflow\",tenant=\"_overflow\"} 9"),
            "{out}"
        );
        assert!(!out.contains("t-extra"), "{out}");
    }

    #[test]
    fn series_cap_bounds_unknown_label_names_too() {
        // No identity label: every value folds, so an unlisted label
        // name cannot bypass the cap either.
        let r = Registry::new("of_test_overflow_total");
        r.declare_counter("mystery_total", "m");
        for i in 0..MAX_SERIES_PER_METRIC + 50 {
            r.inc("mystery_total", &[("mystery", &format!("v{i}"))], 1.0);
        }
        assert_eq!(r.series_count("mystery_total"), MAX_SERIES_PER_METRIC + 1);
        assert!(r
            .render()
            .contains("mystery_total{mystery=\"_overflow\"} 50"));
    }

    #[test]
    fn remove_matching_and_remove_series_free_cap_slots() {
        let r = Registry::new("of_test_overflow_total");
        r.declare_counter("quota_total", "q");
        r.declare_gauge("backlog", "b");
        for i in 0..MAX_SERIES_PER_METRIC {
            r.inc(
                "quota_total",
                &[("tenant", &format!("t{i}")), ("reason", "qps")],
                1.0,
            );
        }
        // Overflow first, then remove tenants: freed slots (below the
        // cap again, overflow series included) are reusable.
        r.inc(
            "quota_total",
            &[("tenant", "t-extra"), ("reason", "qps")],
            5.0,
        );
        assert_eq!(r.series_count("quota_total"), MAX_SERIES_PER_METRIC + 1);
        assert_eq!(r.remove_matching("quota_total", "tenant", "t0"), 1);
        assert_eq!(r.remove_matching("quota_total", "tenant", "t1"), 1);
        assert_eq!(r.series_count("quota_total"), MAX_SERIES_PER_METRIC - 1);
        r.inc(
            "quota_total",
            &[("tenant", "t-new"), ("reason", "qps")],
            2.0,
        );
        let out = r.render();
        assert!(
            out.contains("quota_total{reason=\"qps\",tenant=\"t-new\"} 2"),
            "{out}"
        );
        assert!(
            out.contains("quota_total{reason=\"qps\",tenant=\"_overflow\"} 5"),
            "{out}"
        );
        assert!(!out.contains("tenant=\"t0\""), "{out}");

        // remove_matching spans every series of the metric for a value;
        // remove_label_value spans every metric; misses are no-ops.
        r.set("backlog", &[("tenant", "t-new"), ("queue", "q1")], 3.0);
        r.set("backlog", &[("tenant", "t-new"), ("queue", "q2")], 4.0);
        assert_eq!(r.remove_matching("backlog", "tenant", "t-new"), 2);
        assert_eq!(r.remove_matching("backlog", "tenant", "t-new"), 0);
        assert!(r.remove_series("quota_total", &[("tenant", "t-new"), ("reason", "qps")]));
        assert!(!r.remove_series("quota_total", &[("tenant", "t-new"), ("reason", "qps")]));
        assert_eq!(r.remove_label_value("tenant", "t2"), 1);
        let out = r.render();
        assert!(!out.contains("tenant=\"t2\""), "{out}");
        assert!(!out.contains("tenant=\"t-new\""), "{out}");
        // Exact series_count cross-check against the exposition.
        let rendered = out
            .lines()
            .filter(|l| l.starts_with("quota_total{"))
            .count();
        assert_eq!(rendered, r.series_count("quota_total"));
    }

    #[test]
    fn concurrent_increments_are_exact() {
        let r = std::sync::Arc::new(Registry::new("of_test_overflow_total"));
        r.declare_counter("of_c_total", "c");
        let mut hs = Vec::new();
        for _ in 0..8 {
            let r = r.clone();
            hs.push(std::thread::spawn(move || {
                for _ in 0..1000 {
                    r.inc("of_c_total", &[("worker_id", "w1")], 1.0);
                }
            }));
        }
        for h in hs {
            h.join().unwrap();
        }
        let out = r.render();
        assert!(out.contains("of_c_total{worker_id=\"w1\"} 8000"), "{out}");
    }

    #[test]
    fn concurrent_dynamic_overflow_never_exceeds_hard_ceiling() {
        const THREADS: usize = 4;
        const PER_THREAD: usize = 512;

        let r = std::sync::Arc::new(Registry::new("of_test_overflow_total"));
        r.declare_counter("of_concurrent_overflow_total", "c");
        let mut hs = Vec::new();
        for t in 0..THREADS {
            let r = r.clone();
            hs.push(std::thread::spawn(move || {
                for i in 0..PER_THREAD {
                    r.inc(
                        "of_concurrent_overflow_total",
                        &[("tenant", "t"), ("reason", &format!("r{t}-{i}"))],
                        1.0,
                    );
                }
            }));
        }
        for h in hs {
            h.join().unwrap();
        }

        assert_eq!(
            r.series_count("of_concurrent_overflow_total"),
            MAX_TOTAL_SERIES_PER_METRIC
        );
        let first_terminal = MAX_SERIES_PER_METRIC + MAX_OVERFLOW_SERIES - 1;
        let terminal_events = THREADS * PER_THREAD - first_terminal;
        let overflow_count = (MAX_OVERFLOW_SERIES + terminal_events - 1) as u64;
        let out = r.render();
        assert!(
            has_rendered_line(
                &out,
                &format!(
                    "of_concurrent_overflow_total{{reason=\"_overflow\",tenant=\"_overflow\"}} {terminal_events}"
                )
            ),
            "{out}"
        );
        assert_eq!(overflow_value(&out), overflow_count, "{out}");
    }

    /// Soak scale: `OF_SOAK_OPS` overrides the default iteration count
    /// (clamped by each caller to its meaningful minimum).
    fn soak_ops(default: usize) -> usize {
        std::env::var("OF_SOAK_OPS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(default)
    }

    /// Growth soak (#402, metrics series bound): churn far more distinct
    /// worker ids than the per-metric cap across a counter, a gauge and a
    /// histogram family. Each family must stop growing at the cap plus the
    /// single folded `_overflow` series, and a second churn pass over the
    /// same ids must not grow any family at all.
    #[test]
    #[ignore = "soak growth test; run with --ignored via scripts/soak.sh"]
    fn growth_soak_metrics_series_stay_bounded_under_churn() {
        let distinct = soak_ops(20_000).max(MAX_SERIES_PER_METRIC + 1_024);
        let r = Registry::new("of_soak_overflow_total");
        r.declare_counter("of_soak_requests_total", "requests");
        r.declare_gauge("of_soak_inflight", "inflight");
        r.declare_histogram("of_soak_latency_seconds", "latency", &[0.1, 1.0]);
        let churn = |round: u32| {
            for i in 0..distinct {
                let worker = format!("w{i}");
                r.inc("of_soak_requests_total", &[("worker_id", &worker)], 1.0);
                r.set("of_soak_inflight", &[("worker_id", &worker)], i as f64);
                r.observe("of_soak_latency_seconds", &[("worker_id", &worker)], 0.05);
            }
            let out = r.render();
            // One rendered line per series (histograms: one `_count` line
            // per series), so line counts are the series counts.
            let count = |prefix: &str| out.lines().filter(|l| l.starts_with(prefix)).count();
            let counter = count("of_soak_requests_total{");
            let gauge = count("of_soak_inflight{");
            let histogram = count("of_soak_latency_seconds_count{");
            assert!(
                counter <= MAX_SERIES_PER_METRIC + 1,
                "counter series {counter}"
            );
            assert!(gauge <= MAX_SERIES_PER_METRIC + 1, "gauge series {gauge}");
            assert!(
                histogram <= MAX_SERIES_PER_METRIC + 1,
                "histogram series {histogram}"
            );
            assert!(
                // One folded series is created per family (counter,
                // gauge, histogram); repeat churn reuses it.
                out.contains("of_soak_overflow_total 3"),
                "exactly one folded series per family expected: {}",
                out.lines()
                    .find(|l| l.starts_with("of_soak_overflow_total"))
                    .unwrap_or("<missing>")
            );
            for (metric, value) in [
                ("of_metrics_counter_series", counter),
                ("of_metrics_gauge_series", gauge),
                ("of_metrics_histogram_series", histogram),
            ] {
                println!(
                    "OF_SOAK_SAMPLE {{\"metric\":\"{metric}\",\"value\":{value},\"max\":{},\"round\":{round},\"constant\":true,\"max_growth\":0}}",
                    MAX_SERIES_PER_METRIC + 1
                );
            }
            (counter, gauge, histogram)
        };
        let first = churn(0);
        let second = churn(1);
        assert_eq!(first, second, "second churn pass must not grow any family");
    }

    #[test]
    fn gauge_set_and_add() {
        let r = Registry::new("of_test_overflow_total");
        r.declare_gauge("of_g", "g");
        r.set("of_g", &[], 3.0);
        r.add("of_g", &[], -1.0);
        let out = r.render();
        assert!(out.contains("of_g 2"), "{out}");
    }

    #[test]
    fn const_labels_merge_into_every_series() {
        let r = Registry::new("ovf");
        r.declare_counter("reqs", "r");
        r.declare_gauge("up", "u");
        r.declare_histogram("lat", "l", &[0.5, 1.0]);
        r.inc("reqs", &[("worker_id", "w1")], 1.0);
        r.set("up", &[], 1.0);
        r.observe("lat", &[("worker_id", "w1")], 0.5);
        r.set_const_label("cell_id", "cell-a");
        let out = r.render();
        // Every emitted series carries the const label — including
        // histogram buckets/sum/count.
        for line in out.lines().filter(|l| !l.starts_with('#')) {
            assert!(line.contains("cell_id=\"cell-a\""), "{line}");
        }
        // Malformed identity is ignored, never corrupts output.
        r.set_const_label("bad name!", "x");
        r.set_const_label(
            "cell_id", "ok
nope",
        );
        assert!(!r.render().contains("bad name!"));
        assert!(r.render().contains("cell_id=\"cell-a\""));
    }
}
