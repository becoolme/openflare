//! #464: host-side collection of DO usage counters.
//!
//! The platform wrapper inside each workerd generation (#462) serves
//! per-worker x class cumulative counters at `GET /of/do-usage` on the
//! private `of-wu-probe` socket. Those counters reset to zero whenever
//! a new generation (process) starts, so the host folds every snapshot
//! through a per-generation [`DoUsageTracker`]: only the delta since
//! that generation's previous snapshot is added to the tenant's
//! monotonic cumulative totals (published on the introspect endpoint
//! as `InstancesView.usage` and as Prometheus counters). Each
//! generation carries its own tracker, so a generation switch folds
//! the old generation's final snapshot exactly once and starts the
//! new generation from a zero baseline -- no loss, no double count,
//! regardless of overlap timing. A failed probe folds nothing and the
//! last-known totals stand.
//!
//! The #463 `activeSeconds` union accumulates the same way: only the
//! growth since that generation's previous snapshot is added, so its
//! duration survives a generation switch exactly once. `complete` is
//! a flag rather than a magnitude: the cumulative view is complete
//! only while every folded generation was complete, and one overflow
//! keeps it partial for the rest of the host process.

use std::collections::BTreeMap;
use std::sync::OnceLock;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::endpoint::WorkerEndpoint;

/// Request counts by kind, exactly as the #462 wrapper reports them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DoRequestCounters {
    pub http: u64,
    pub rpc: u64,
    pub alarm: u64,
    pub ws_upgrade: u64,
    pub ws_messages_in: u64,
}

impl DoRequestCounters {
    fn is_zero(&self) -> bool {
        self.http == 0
            && self.rpc == 0
            && self.alarm == 0
            && self.ws_upgrade == 0
            && self.ws_messages_in == 0
    }

    fn add(&mut self, other: &Self) {
        self.http = self.http.saturating_add(other.http);
        self.rpc = self.rpc.saturating_add(other.rpc);
        self.alarm = self.alarm.saturating_add(other.alarm);
        self.ws_upgrade = self.ws_upgrade.saturating_add(other.ws_upgrade);
        self.ws_messages_in = self.ws_messages_in.saturating_add(other.ws_messages_in);
    }

    fn delta_since(&self, prev: &Self) -> Self {
        Self {
            http: self.http.saturating_sub(prev.http),
            rpc: self.rpc.saturating_sub(prev.rpc),
            alarm: self.alarm.saturating_sub(prev.alarm),
            ws_upgrade: self.ws_upgrade.saturating_sub(prev.ws_upgrade),
            ws_messages_in: self.ws_messages_in.saturating_sub(prev.ws_messages_in),
        }
    }

    fn observe_max(&mut self, other: &Self) {
        self.http = self.http.max(other.http);
        self.rpc = self.rpc.max(other.rpc);
        self.alarm = self.alarm.max(other.alarm);
        self.ws_upgrade = self.ws_upgrade.max(other.ws_upgrade);
        self.ws_messages_in = self.ws_messages_in.max(other.ws_messages_in);
    }
}

/// One `{worker, class}` counter set, in the exact wire shape the
/// #462 aggregate probe returns (and the introspect endpoint
/// republishes). SQL rows are exact; KV rows are the wrapper's
/// per-key estimates; `alarmRowsWritten` counts one row per
/// `setAlarm()` call. `activeSeconds` is the #463 union of busy
/// intervals and `complete` is false when that generation overflowed
/// its busy-instance cap.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DoUsageCounters {
    pub sql_rows_read: u64,
    pub sql_rows_written: u64,
    pub kv_rows_read_estimated: u64,
    pub kv_rows_written_estimated: u64,
    pub delete_all_calls: u64,
    pub alarm_rows_written: u64,
    pub active_seconds: f64,
    pub requests: DoRequestCounters,
    pub complete: bool,
}

impl Default for DoUsageCounters {
    fn default() -> Self {
        Self {
            sql_rows_read: 0,
            sql_rows_written: 0,
            kv_rows_read_estimated: 0,
            kv_rows_written_estimated: 0,
            delete_all_calls: 0,
            alarm_rows_written: 0,
            active_seconds: 0.0,
            requests: DoRequestCounters::default(),
            // A class that has not overflowed is complete; an absent
            // flag in an older probe body means the same.
            complete: true,
        }
    }
}

impl DoUsageCounters {
    /// Whether every magnitude is zero (`complete` is a flag, not a
    /// magnitude, and does not make a counter set nonzero).
    pub fn is_zero(&self) -> bool {
        self.sql_rows_read == 0
            && self.sql_rows_written == 0
            && self.kv_rows_read_estimated == 0
            && self.kv_rows_written_estimated == 0
            && self.delete_all_calls == 0
            && self.alarm_rows_written == 0
            && self.active_seconds == 0.0
            && self.requests.is_zero()
    }

    /// Saturating add of `other` into `self`. `complete` is sticky:
    /// a class is complete only while every folded generation was
    /// complete, so one partial generation keeps the cumulative view
    /// partial.
    pub fn add(&mut self, other: &Self) {
        self.sql_rows_read = self.sql_rows_read.saturating_add(other.sql_rows_read);
        self.sql_rows_written = self.sql_rows_written.saturating_add(other.sql_rows_written);
        self.kv_rows_read_estimated = self
            .kv_rows_read_estimated
            .saturating_add(other.kv_rows_read_estimated);
        self.kv_rows_written_estimated = self
            .kv_rows_written_estimated
            .saturating_add(other.kv_rows_written_estimated);
        self.delete_all_calls = self.delete_all_calls.saturating_add(other.delete_all_calls);
        self.alarm_rows_written = self
            .alarm_rows_written
            .saturating_add(other.alarm_rows_written);
        self.active_seconds += other.active_seconds;
        self.requests.add(&other.requests);
        self.complete = self.complete && other.complete;
    }

    /// Per-field saturating `self - prev` (a field that went backwards
    /// contributes zero -- isolate counters never decrease in practice;
    /// this only guards against a misbehaving probe). `complete` is
    /// carried as the snapshot's current flag so a generation that
    /// turns partial mid-life marks the cumulative view partial.
    fn delta_since(&self, prev: &Self) -> Self {
        Self {
            sql_rows_read: self.sql_rows_read.saturating_sub(prev.sql_rows_read),
            sql_rows_written: self.sql_rows_written.saturating_sub(prev.sql_rows_written),
            kv_rows_read_estimated: self
                .kv_rows_read_estimated
                .saturating_sub(prev.kv_rows_read_estimated),
            kv_rows_written_estimated: self
                .kv_rows_written_estimated
                .saturating_sub(prev.kv_rows_written_estimated),
            delete_all_calls: self.delete_all_calls.saturating_sub(prev.delete_all_calls),
            alarm_rows_written: self
                .alarm_rows_written
                .saturating_sub(prev.alarm_rows_written),
            active_seconds: (self.active_seconds - prev.active_seconds).max(0.0),
            requests: self.requests.delta_since(&prev.requests),
            complete: self.complete,
        }
    }

    fn observe_max(&mut self, other: &Self) {
        self.sql_rows_read = self.sql_rows_read.max(other.sql_rows_read);
        self.sql_rows_written = self.sql_rows_written.max(other.sql_rows_written);
        self.kv_rows_read_estimated = self
            .kv_rows_read_estimated
            .max(other.kv_rows_read_estimated);
        self.kv_rows_written_estimated = self
            .kv_rows_written_estimated
            .max(other.kv_rows_written_estimated);
        self.delete_all_calls = self.delete_all_calls.max(other.delete_all_calls);
        self.alarm_rows_written = self.alarm_rows_written.max(other.alarm_rows_written);
        self.active_seconds = self.active_seconds.max(other.active_seconds);
        self.requests.observe_max(&other.requests);
        self.complete = self.complete && other.complete;
    }
}

/// The aggregate probe's body shape: `workerId -> className -> counters`.
pub type DoUsageSnapshot = BTreeMap<String, BTreeMap<String, DoUsageCounters>>;

/// The fold key: `InstancesView.usage` / Prometheus labels are
/// `{tenant, worker, class}` -- never per-instance.
pub type DoUsageKey = (String, String);

/// Cumulative DO usage for one worker, published on the introspect
/// endpoint. `process_started_at_ms` is the HOST process start: a
/// restart resets it (and the cumulative values, which live in the
/// process), so consumers can tell a restart apart from a generation
/// switch (which keeps both the start time and the totals).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DoUsageView {
    pub process_started_at_ms: i64,
    #[serde(default)]
    pub workers: BTreeMap<String, BTreeMap<String, DoUsageCounters>>,
}

impl DoUsageView {
    /// A view with no counters yet (undeclared class, unknown tenant).
    pub fn empty() -> Self {
        Self {
            process_started_at_ms: process_started_at_ms(),
            workers: BTreeMap::new(),
        }
    }
}

static PROCESS_STARTED_AT_MS: OnceLock<i64> = OnceLock::new();

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

/// Host-process start (unix ms), fixed at first use. A host restart
/// produces a new process -- and a new value -- while every tenant in
/// the process shares the same one.
pub fn process_started_at_ms() -> i64 {
    *PROCESS_STARTED_AT_MS.get_or_init(now_ms)
}

/// Per-generation fold state: the last snapshot seen FROM THIS
/// GENERATION's process. A fresh tracker (new process) starts at
/// zero, so its first snapshot folds in full; re-folding the same
/// snapshot yields zero deltas (no double count), and a snapshot
/// that is missing a key leaves that key's baseline untouched.
#[derive(Clone, Debug, Default)]
pub struct DoUsageTracker {
    last: BTreeMap<DoUsageKey, DoUsageCounters>,
}

impl DoUsageTracker {
    /// Fold one probe snapshot; returns the per-`{worker, class}`
    /// deltas to add to the cumulative totals.
    pub fn fold(&mut self, snapshot: &DoUsageSnapshot) -> BTreeMap<DoUsageKey, DoUsageCounters> {
        let mut deltas: BTreeMap<DoUsageKey, DoUsageCounters> = BTreeMap::new();
        for (worker, classes) in snapshot {
            if worker.is_empty() {
                continue;
            }
            for (class, counters) in classes {
                if class.is_empty() {
                    continue;
                }
                let key = (worker.clone(), class.clone());
                let prev = self.last.get(&key).copied().unwrap_or_default();
                let delta = counters.delta_since(&prev);
                let mut seen = prev;
                seen.observe_max(counters);
                self.last.insert(key.clone(), seen);
                deltas.insert(key, delta);
            }
        }
        deltas
    }

    /// The last snapshot folded from this generation (diagnostics/tests).
    pub fn last(&self) -> &BTreeMap<DoUsageKey, DoUsageCounters> {
        &self.last
    }
}

/// Publish folded deltas as Prometheus counters. Rows read/written
/// follow Cloudflare billing semantics over the wrapper's numbers:
/// read = exact SQL rows read + estimated KV reads; written = exact
/// SQL rows written + estimated KV writes + one per `setAlarm()`
/// (already inside `alarm_rows_written`). `deleteAllCalls` has an
/// unknown row count and is not folded into either total (it stays
/// visible on the introspect view). `activeSeconds` accumulates into
/// its own counter. Zero deltas emit no series.
pub(crate) fn publish_deltas(tenant: &str, deltas: &BTreeMap<DoUsageKey, DoUsageCounters>) {
    let r = crate::metrics::registry();
    for ((worker, class), d) in deltas {
        let labels: [(&str, &str); 3] = [("tenant", tenant), ("worker", worker), ("class", class)];
        let rows_read = d.sql_rows_read.saturating_add(d.kv_rows_read_estimated);
        if rows_read > 0 {
            r.inc("of_host_do_rows_read_total", &labels, rows_read as f64);
        }
        let rows_written = d
            .sql_rows_written
            .saturating_add(d.kv_rows_written_estimated)
            .saturating_add(d.alarm_rows_written);
        if rows_written > 0 {
            r.inc(
                "of_host_do_rows_written_total",
                &labels,
                rows_written as f64,
            );
        }
        if d.active_seconds > 0.0 {
            r.inc("of_host_do_active_seconds_total", &labels, d.active_seconds);
        }
        for (kind, value) in [
            ("http", d.requests.http),
            ("rpc", d.requests.rpc),
            ("alarm", d.requests.alarm),
            ("wsUpgrade", d.requests.ws_upgrade),
            ("wsMessagesIn", d.requests.ws_messages_in),
        ] {
            if value > 0 {
                r.inc(
                    "of_host_do_requests_total",
                    &[
                        ("tenant", tenant),
                        ("worker", worker),
                        ("class", class),
                        ("kind", kind),
                    ],
                    value as f64,
                );
            }
        }
    }
}

/// Publish the cumulative `complete` flag as a 1/0 gauge. It is set
/// from the accumulated value, not from the delta, so a partial
/// generation cannot be undone by a later complete one.
pub(crate) fn publish_complete(tenant: &str, key: &DoUsageKey, complete: bool) {
    let r = crate::metrics::registry();
    r.set(
        "of_host_do_usage_complete",
        &[
            ("tenant", tenant),
            ("worker", key.0.as_str()),
            ("class", key.1.as_str()),
        ],
        if complete { 1.0 } else { 0.0 },
    );
}

/// Cap on the bytes a DO-usage probe will buffer. The waitUntil probe
/// keeps its own smaller cap; a usage body carries one entry per
/// worker x class, so it gets a larger (still bounded) budget.
pub const DO_USAGE_MAX_BYTES: usize = 256 * 1024;

/// Fetch and parse one aggregate `/of/do-usage` snapshot from a
/// generation's probe endpoint. `None` = probe failed (any
/// io/status/parse problem) -- callers keep last-known totals.
/// Blocking; run under `spawn_blocking` with the socket timeouts
/// keeping it inside `timeout`.
pub fn do_usage_probe(endpoint: &WorkerEndpoint, timeout: Duration) -> Option<DoUsageSnapshot> {
    let body = probe_http_get(
        endpoint,
        of_config::waituntil::DO_USAGE_PATH,
        timeout,
        DO_USAGE_MAX_BYTES,
    )?;
    serde_json::from_str(&body).ok()
}

/// Framing state of a (possibly partial) probe response.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ResponseProgress {
    /// Header not complete yet, or no Content-Length (EOF delimits).
    NeedMore,
    /// Header + Content-Length body are all buffered; the value is
    /// the total byte length of the response (trailing bytes ignored).
    Complete(usize),
    /// Unsupported / invalid framing -- fail closed.
    Reject,
}

/// Pure framing check over the bytes read so far. `Transfer-Encoding`
/// (chunked) is deliberately unsupported -- the private probe endpoint
/// only ever answers with Content-Length -- so it is `Reject`, fail
/// closed. An unparsable, conflicting or over-cap Content-Length is
/// `Reject` too.
pub(crate) fn response_progress(buf: &[u8], max_bytes: usize) -> ResponseProgress {
    let Some(head_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        return ResponseProgress::NeedMore;
    };
    let head = String::from_utf8_lossy(&buf[..head_end]);
    let mut content_length: Option<usize> = None;
    for line in head.lines().skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return ResponseProgress::Reject;
        }
        if name.eq_ignore_ascii_case("content-length") {
            let Ok(n) = value.trim().parse::<usize>() else {
                return ResponseProgress::Reject;
            };
            if content_length.is_some_and(|prev| prev != n) {
                return ResponseProgress::Reject;
            }
            content_length = Some(n);
        }
    }
    let Some(cl) = content_length else {
        return ResponseProgress::NeedMore;
    };
    if cl > max_bytes {
        return ResponseProgress::Reject;
    }
    let total = head_end + 4 + cl;
    if buf.len() >= total {
        ResponseProgress::Complete(total)
    } else {
        ResponseProgress::NeedMore
    }
}

/// One bounded HTTP GET on a generation's private probe endpoint;
/// `Some(body)` on a 200 answer, `None` on any failure. workerd
/// answers with a complete Content-Length response but does NOT
/// close on `connection: close`, so once the header + Content-Length
/// bytes are in we stop (never wait for EOF / the read timeout);
/// without Content-Length, EOF delimits. Runs blocking -- the
/// per-call socket timeouts keep it inside `timeout`.
pub(crate) fn probe_http_get(
    endpoint: &WorkerEndpoint,
    path: &str,
    timeout: Duration,
    max_bytes: usize,
) -> Option<String> {
    use std::io::{Read, Write};
    trait Rw: Read + Write {}
    impl<T: Read + Write> Rw for T {}
    let mut s: Box<dyn Rw> = match endpoint {
        WorkerEndpoint::Unix(path) => {
            let st = std::os::unix::net::UnixStream::connect(path).ok()?;
            st.set_read_timeout(Some(timeout)).ok()?;
            st.set_write_timeout(Some(timeout)).ok()?;
            Box::new(st)
        }
        #[cfg(feature = "dev-stub")]
        WorkerEndpoint::Tcp(addr) => {
            let st = std::net::TcpStream::connect_timeout(addr, timeout).ok()?;
            st.set_read_timeout(Some(timeout)).ok()?;
            st.set_write_timeout(Some(timeout)).ok()?;
            Box::new(st)
        }
    };
    s.write_all(
        format!("GET {path} HTTP/1.1\r\nhost: of-wu-probe\r\nconnection: close\r\n\r\n").as_bytes(),
    )
    .ok()?;
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    while buf.len() <= max_bytes {
        match response_progress(&buf, max_bytes) {
            ResponseProgress::Complete(total) => {
                buf.truncate(total);
                break;
            }
            ResponseProgress::Reject => return None,
            ResponseProgress::NeedMore => {}
        }
        match s.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => return None,
        }
    }
    // The last read may have completed (or invalidated) the framing.
    match response_progress(&buf, max_bytes) {
        ResponseProgress::Complete(total) => buf.truncate(total),
        ResponseProgress::Reject => return None,
        ResponseProgress::NeedMore => {}
    }
    let text = String::from_utf8_lossy(&buf);
    let (head, body) = text.split_once("\r\n\r\n")?;
    if !head
        .lines()
        .next()
        .is_some_and(|l| l.split_whitespace().nth(1) == Some("200"))
    {
        return None;
    }
    Some(body.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counters(sql_read: u64, sql_written: u64) -> DoUsageCounters {
        DoUsageCounters {
            sql_rows_read: sql_read,
            sql_rows_written: sql_written,
            ..Default::default()
        }
    }

    fn snapshot(entries: &[(&str, &str, DoUsageCounters)]) -> DoUsageSnapshot {
        let mut out: DoUsageSnapshot = BTreeMap::new();
        for (worker, class, c) in entries {
            out.entry(worker.to_string())
                .or_default()
                .insert(class.to_string(), *c);
        }
        out
    }

    /// Apply deltas the way `TenantRuntime::record_do_usage_deltas`
    /// does, into a plain cumulative map.
    fn apply(
        cumulative: &mut BTreeMap<DoUsageKey, DoUsageCounters>,
        deltas: &BTreeMap<DoUsageKey, DoUsageCounters>,
    ) {
        for (key, d) in deltas {
            cumulative.entry(key.clone()).or_default().add(d);
        }
    }

    #[test]
    fn fold_first_snapshot_in_full_then_deltas_only() {
        let mut tracker = DoUsageTracker::default();
        let mut cumulative: BTreeMap<DoUsageKey, DoUsageCounters> = BTreeMap::new();

        let first = snapshot(&[("w1", "Counter", counters(5, 3))]);
        apply(&mut cumulative, &tracker.fold(&first));
        assert_eq!(
            cumulative[&("w1".into(), "Counter".into())],
            counters(5, 3),
            "first snapshot of a generation folds in full"
        );

        let second = snapshot(&[("w1", "Counter", counters(9, 6))]);
        apply(&mut cumulative, &tracker.fold(&second));
        assert_eq!(
            cumulative[&("w1".into(), "Counter".into())],
            counters(9, 6),
            "second snapshot folds only the delta, never the total again"
        );

        // Re-folding the same snapshot (e.g. a duplicated probe
        // result) must not double-count.
        apply(&mut cumulative, &tracker.fold(&second));
        assert_eq!(
            cumulative[&("w1".into(), "Counter".into())],
            counters(9, 6),
            "same snapshot folded twice counts once"
        );
    }

    #[test]
    fn generation_switch_loses_nothing_and_double_counts_nothing() {
        // Generation 1 serves, is polled, then drains: its FINAL
        // snapshot folds the tail that no periodic poll saw.
        let mut cumulative: BTreeMap<DoUsageKey, DoUsageCounters> = BTreeMap::new();
        let mut gen1 = DoUsageTracker::default();
        apply(
            &mut cumulative,
            &gen1.fold(&snapshot(&[("w1", "Counter", counters(5, 3))])),
        );
        let gen1_final = snapshot(&[(
            "w1",
            "Counter",
            DoUsageCounters {
                sql_rows_read: 12,
                sql_rows_written: 7,
                active_seconds: 1.25,
                requests: DoRequestCounters {
                    http: 1,
                    rpc: 2,
                    alarm: 1,
                    ..Default::default()
                },
                ..Default::default()
            },
        )]);
        apply(&mut cumulative, &gen1.fold(&gen1_final));

        // Generation 2 is a fresh process: its counters restart at
        // zero, and its tracker folds from that zero baseline.
        let mut gen2 = DoUsageTracker::default();
        let gen2_now = snapshot(&[(
            "w1",
            "Counter",
            DoUsageCounters {
                sql_rows_read: 2,
                sql_rows_written: 1,
                active_seconds: 0.5,
                requests: DoRequestCounters {
                    http: 1,
                    ..Default::default()
                },
                ..Default::default()
            },
        )]);
        apply(&mut cumulative, &gen2.fold(&gen2_now));

        let total = &cumulative[&("w1".into(), "Counter".into())];
        assert_eq!(total.sql_rows_read, 14, "12 (gen1 final) + 2 (gen2)");
        assert_eq!(total.sql_rows_written, 8, "7 (gen1 final) + 1 (gen2)");
        assert_eq!(total.requests.rpc, 2);
        assert_eq!(total.requests.http, 2, "gen1 http 1 + gen2 http 1");
        assert_eq!(total.requests.alarm, 1);
        assert!(
            (total.active_seconds - 1.75).abs() < 1e-9,
            "gen1 1.25 + gen2 0.5 active seconds survive the switch: {total:?}"
        );
        assert!(total.complete, "both generations completed: {total:?}");

        // A late re-delivery of gen1's final snapshot into gen1's
        // tracker folds zero -- the switch cannot double-count.
        let mut extra = BTreeMap::new();
        apply(&mut extra, &gen1.fold(&gen1_final));
        assert!(extra.values().all(|c| c.is_zero()), "{extra:?}");
        assert!(
            (cumulative[&("w1".into(), "Counter".into())].active_seconds - 1.75).abs() < 1e-9,
            "re-delivery must not grow active seconds"
        );
    }

    #[test]
    fn active_seconds_fold_deltas_only_and_complete_is_sticky() {
        let mut tracker = DoUsageTracker::default();
        let mut cumulative: BTreeMap<DoUsageKey, DoUsageCounters> = BTreeMap::new();
        let key = ("w1".to_string(), "Counter".to_string());

        let first = snapshot(&[(
            "w1",
            "Counter",
            DoUsageCounters {
                active_seconds: 1.5,
                ..Default::default()
            },
        )]);
        apply(&mut cumulative, &tracker.fold(&first));
        assert!((cumulative[&key].active_seconds - 1.5).abs() < 1e-9);
        assert!(cumulative[&key].complete);

        // Growth within one generation folds as a delta, not a total.
        let grown = snapshot(&[(
            "w1",
            "Counter",
            DoUsageCounters {
                active_seconds: 2.25,
                ..Default::default()
            },
        )]);
        apply(&mut cumulative, &tracker.fold(&grown));
        assert!(
            (cumulative[&key].active_seconds - 2.25).abs() < 1e-9,
            "second snapshot adds only the 0.75 s delta: {:?}",
            cumulative[&key]
        );

        // An open busy interval that shrinks (probe restarted mid
        // generation) folds zero, never a negative duration.
        let shrunk = snapshot(&[(
            "w1",
            "Counter",
            DoUsageCounters {
                active_seconds: 1.0,
                ..Default::default()
            },
        )]);
        apply(&mut cumulative, &tracker.fold(&shrunk));
        assert!(
            (cumulative[&key].active_seconds - 2.25).abs() < 1e-9,
            "a backwards activeSeconds contributes zero: {:?}",
            cumulative[&key]
        );

        // One partial generation keeps the cumulative view partial,
        // even when a later snapshot reports complete again.
        let partial = snapshot(&[(
            "w1",
            "Counter",
            DoUsageCounters {
                active_seconds: 3.0,
                complete: false,
                ..Default::default()
            },
        )]);
        apply(&mut cumulative, &tracker.fold(&partial));
        assert!(!cumulative[&key].complete);
        let complete_again = snapshot(&[(
            "w1",
            "Counter",
            DoUsageCounters {
                active_seconds: 3.5,
                complete: true,
                ..Default::default()
            },
        )]);
        apply(&mut cumulative, &tracker.fold(&complete_again));
        assert!(
            !cumulative[&key].complete,
            "complete=false is sticky across snapshots and generations"
        );
        assert!((cumulative[&key].active_seconds - 3.5).abs() < 1e-9);
    }

    #[test]
    fn missing_keys_and_decreasing_counters_fold_nothing() {
        let mut tracker = DoUsageTracker::default();
        let _ = tracker.fold(&snapshot(&[("w1", "Counter", counters(5, 3))]));

        // A snapshot missing the key (probe answered `{}` for that
        // worker) leaves the baseline untouched -- the next full
        // snapshot still folds the whole unseen tail, once.
        let empty: DoUsageSnapshot = BTreeMap::new();
        let deltas = tracker.fold(&empty);
        assert!(deltas.is_empty());

        // A counter that went backwards folds zero for that field
        // and never lowers the baseline.
        let backwards = snapshot(&[("w1", "Counter", counters(2, 9))]);
        let deltas = tracker.fold(&backwards);
        let d = &deltas[&("w1".into(), "Counter".into())];
        assert_eq!(d.sql_rows_read, 0, "decreased read folds zero");
        assert_eq!(d.sql_rows_written, 6, "9 - 3 baseline");

        let again = snapshot(&[("w1", "Counter", counters(7, 9))]);
        let deltas = tracker.fold(&again);
        let d = &deltas[&("w1".into(), "Counter".into())];
        assert_eq!(d.sql_rows_read, 2, "7 - 5 (baseline never lowered)");
        assert_eq!(d.sql_rows_written, 0);
    }

    #[test]
    fn process_start_is_stable_within_one_process() {
        let a = process_started_at_ms();
        let b = process_started_at_ms();
        assert_eq!(a, b, "one process, one start instant");
        assert!(a > 0, "unix ms");
        assert!(a <= now_ms(), "start is in the past");
        // Views minted anywhere in the process agree -- a host
        // restart is the only way the value changes.
        assert_eq!(DoUsageView::empty().process_started_at_ms, a);
    }

    #[test]
    fn counters_round_trip_the_probe_wire_shape() {
        // The exact JSON the #462 aggregate probe emits, including
        // the #463 active duration and completeness flag.
        let wire = r#"{"w1":{"Counter":{"sqlRowsRead":5,"sqlRowsWritten":3,"kvRowsReadEstimated":4,"kvRowsWrittenEstimated":3,"deleteAllCalls":1,"alarmRowsWritten":1,"activeSeconds":2.5,"complete":true,"requests":{"http":1,"rpc":2,"alarm":1,"wsUpgrade":1,"wsMessagesIn":2}}}}"#;
        let snap: DoUsageSnapshot = serde_json::from_str(wire).unwrap();
        let c = snap["w1"]["Counter"];
        assert_eq!(c.sql_rows_read, 5);
        assert_eq!(c.sql_rows_written, 3);
        assert_eq!(c.kv_rows_read_estimated, 4);
        assert_eq!(c.kv_rows_written_estimated, 3);
        assert_eq!(c.delete_all_calls, 1);
        assert_eq!(c.alarm_rows_written, 1);
        assert_eq!(c.active_seconds, 2.5);
        assert!(c.complete);
        assert_eq!(c.requests.ws_upgrade, 1);
        assert_eq!(c.requests.ws_messages_in, 2);
        // An older probe body without the two fields means "no active
        // time yet, complete".
        let old: DoUsageSnapshot =
            serde_json::from_str(r#"{"w1":{"Counter":{"sqlRowsRead":1,"requests":{"http":1}}}}"#)
                .unwrap();
        assert_eq!(old["w1"]["Counter"].active_seconds, 0.0);
        assert!(old["w1"]["Counter"].complete);
        // Serializing a view uses the same field names.
        let view = DoUsageView {
            process_started_at_ms: 42,
            workers: snap,
        };
        let text = serde_json::to_string(&view).unwrap();
        assert!(text.contains("\"processStartedAtMs\":42"), "{text}");
        assert!(text.contains("\"sqlRowsRead\":5"), "{text}");
        assert!(text.contains("\"activeSeconds\":2.5"), "{text}");
        assert!(text.contains("\"complete\":true"), "{text}");
        assert!(text.contains("\"wsMessagesIn\":2"), "{text}");
    }

    #[test]
    fn response_progress_framing() {
        assert_eq!(
            response_progress(b"HTTP/1.1 200 OK\r\nContent-Le", 16384),
            ResponseProgress::NeedMore
        );
        let head = "HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\n";
        assert_eq!(
            response_progress(format!("{head}ab").as_bytes(), 16384),
            ResponseProgress::NeedMore
        );
        assert_eq!(
            response_progress(format!("{head}abcdXX").as_bytes(), 16384),
            ResponseProgress::Complete(head.len() + 4)
        );
        assert_eq!(
            response_progress(
                b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n0\r\n\r\n",
                16384
            ),
            ResponseProgress::Reject
        );
        assert_eq!(
            response_progress(b"HTTP/1.1 200 OK\r\ncontent-length: 999999\r\n\r\n", 16384),
            ResponseProgress::Reject,
            "over-cap Content-Length is rejected, never buffered unboundedly"
        );
    }
}
