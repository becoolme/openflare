//! B12: cell-controller metrics — lease, revision/apply lag, ACK
//! outcomes, snapshot verification failures, cron dispatch, poll
//! errors. All labels are fixed enums; revisions are counters/gauges
//! with no label cardinality.

use axum::response::{IntoResponse, Response};
use axum::routing::get;
use of_metrics::Registry;
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

fn reg() -> &'static Registry {
    static REG: OnceLock<Registry> = OnceLock::new();
    REG.get_or_init(|| {
        let r = Registry::new("of_cell_series_overflow_total");
        r.declare_gauge("of_cell_desired_revision", "Latest verified desired revision seen.");
        r.declare_gauge("of_cell_applied_revision", "Latest revision applied to pods.");
        r.declare_gauge("of_cell_apply_lag_seconds", "Seconds from first seeing a desired revision to its apply completing.");
        r.declare_counter("of_cell_ack_total", "ACK reports by outcome (applied|partial|rejected|failed).");
        r.declare_counter("of_cell_snapshot_verify_failures_total", "Envelope verification rejections by reason.");
        r.declare_gauge("of_cell_lease_held", "Cron lease currently held (1/0).");
        r.declare_gauge("of_cell_lease_epoch", "Cron lease fencing epoch.");
        r.declare_counter("of_cell_cron_dispatch_total", "Cron dispatch outcomes (delivered|failed|retried_switching|skipped_lease_lost|skipped_config_expired|skipped_claim_persist|skipped_no_lease|blackout|missed_deadline).");
        r.declare_counter("of_cell_logs_total", "Worker log shipping events by outcome (shipped records|drain_failed|push_failed).");
        r.declare_counter("of_cell_meter_push_total", "Usage meter pushes by outcome (pushed|scrape_failed|push_failed).");
        r.declare_counter("of_cell_meter_entries_total", "Worker usage entries accepted by the control plane.");
        r.declare_counter("of_cell_meter_overflow_dropped_total", "Meter samples skipped because of-metrics folded their worker id to _overflow.");
        r.declare_counter("of_cell_traffic_push_total", "Traffic analytics collector events by outcome (pushed|push_failed|persist_failed|collect_failed|dropped).");
        r.declare_counter("of_cell_traffic_windows_total", "Traffic analytics host-minute windows by outcome (pushed|dropped).");
        r.declare_counter("of_cell_traffic_skipped_total", "Traffic analytics windows skipped before push (invalid hostname or stale minute).");
        r.declare_counter("of_cell_poll_errors_total", "Pull/fetch errors by source (desired|render_inputs).");
        r.declare_counter("of_cell_container_usage_parse_errors_total", "Standalone usage.json contents that failed to parse (one per failed read).");
        r.declare_counter("of_cell_d1_promote_total", "D1 promotion outcomes (ok|failed).");
        r.declare_counter("of_cell_d1_takeover_total", "D1 object-store takeover outcomes (ok|failed).");
        r.declare_counter("of_cell_d1_auto_total", "D1 automatic-failover outcomes (probe_failed|promoted|promote_failed|cooling).");
        r.declare_counter("of_cell_do_alarm_due_total", "Durable Object alarms due during a wake tick.");
        r.declare_counter("of_cell_do_alarm_wake_total", "Durable Object alarm wake requests by outcome (ok|failed|unassigned).");
        r.declare_counter("of_cell_do_alarm_gate_total", "DO sleep gates published by verdict (safe|unsafe).");
        r.declare_counter("of_cell_ae_query_total", "Analytics Engine SQL query outcomes (ok|failed|timeout).");
        r.declare_counter("of_cell_ae_query_seconds_total", "Total wall-clock seconds spent in Analytics Engine SQL queries by outcome.");
        r.declare_gauge("of_cell_volume_backup_oldest_slot_age_seconds", "Age of the oldest live volume-backup upload slot.");
        r.declare_gauge("of_cell_volume_backup_running", "Volume-backup upload tasks currently holding a concurrency permit.");
        r.declare_gauge("of_cell_volume_backup_awaiting_ack", "Finished volume-backup outcomes waiting to be journaled and acked.");
        r
    })
}

pub fn registry() -> &'static Registry {
    reg()
}

static DESIRED_SEEN: Mutex<Option<(u64, Instant)>> = Mutex::new(None);

/// Record a verified desired revision (starts the apply-lag clock).
pub fn desired_revision(revision: u64) {
    reg().set("of_cell_desired_revision", &[], revision as f64);
    let mut seen = DESIRED_SEEN.lock().unwrap_or_else(|e| e.into_inner());
    match *seen {
        Some((r, _)) if r >= revision => {}
        _ => *seen = Some((revision, Instant::now())),
    }
}

/// Record an applied revision; publishes lag when it reaches the
/// newest desired revision.
pub fn applied_revision(revision: u64) {
    let r = reg();
    r.set("of_cell_applied_revision", &[], revision as f64);
    let mut seen = DESIRED_SEEN.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((desired, ts)) = *seen {
        if revision >= desired {
            r.set("of_cell_apply_lag_seconds", &[], ts.elapsed().as_secs_f64());
            *seen = None;
        }
    }
}

/// ACK funnel — call from `report()` with the ack status.
pub fn ack(status: &'static str) {
    reg().inc("of_cell_ack_total", &[("outcome", status)], 1.0);
}

/// T28/H2: export the cell identity on every series.
pub fn set_cell_label(cell_id: &str) {
    reg().set_const_label("cell_id", cell_id);
}

/// Envelope verification rejection (`reason` = `RejectReason::code()`).
pub fn verify_failure(reason: &'static str) {
    reg().inc(
        "of_cell_snapshot_verify_failures_total",
        &[("reason", reason)],
        1.0,
    );
}

/// Lease state from the cron runner each tick.
pub fn lease(held: bool, epoch: u64) {
    let r = reg();
    r.set("of_cell_lease_held", &[], if held { 1.0 } else { 0.0 });
    if held {
        r.set("of_cell_lease_epoch", &[], epoch as f64);
    }
}

/// Cron tick outcome aggregate.
pub fn cron_tick(outcome: &crate::cron::CronTickOutcome) {
    let r = reg();
    for (outcome, n) in [
        ("delivered", outcome.fired.len()),
        ("failed", outcome.failed.len()),
        ("skipped_lease_lost", outcome.skipped_lease_lost),
        ("skipped_no_lease", usize::from(outcome.not_leader)),
        (
            "skipped_blackout",
            usize::from(outcome.post_takeover_blackout),
        ),
        ("missed_deadline", outcome.skipped_deadline),
        ("skipped_config_expired", outcome.skipped_config_expired),
        ("skipped_claim_persist", outcome.skipped_claim_persist),
        // MIG-11: confirmed-undelivered switching retries (attempts).
        ("retried_switching", outcome.retried_switching),
    ] {
        if n > 0 {
            r.inc(
                "of_cell_cron_dispatch_total",
                &[("outcome", outcome)],
                n as f64,
            );
        }
    }
}

/// Analytics Engine query outcome + duration (seconds accumulate —
/// rate/duration derivation happens at the dashboard).
pub fn ae_query(outcome: &'static str, secs: f64) {
    let r = reg();
    r.inc("of_cell_ae_query_total", &[("outcome", outcome)], 1.0);
    r.inc(
        "of_cell_ae_query_seconds_total",
        &[("outcome", outcome)],
        secs,
    );
}

/// Volume-backup upload-slot state, refreshed by the executor maintenance pass.
pub fn volume_backup_slots(oldest_slot_age_seconds: f64, running: usize, awaiting_ack: usize) {
    let r = reg();
    r.set(
        "of_cell_volume_backup_oldest_slot_age_seconds",
        &[],
        oldest_slot_age_seconds,
    );
    r.set("of_cell_volume_backup_running", &[], running as f64);
    r.set(
        "of_cell_volume_backup_awaiting_ack",
        &[],
        awaiting_ack as f64,
    );
}

/// One `usage.json` read whose contents failed to parse.
pub fn container_usage_parse_error() {
    reg().inc("of_cell_container_usage_parse_errors_total", &[], 1.0);
}

/// D1 manual PROMOTE outcome.
pub fn d1_promote(outcome: &'static str) {
    reg().inc("of_cell_d1_promote_total", &[("outcome", outcome)], 1.0);
}

/// D1 writer TAKEOVER outcome.
pub fn d1_takeover(outcome: &'static str) {
    reg().inc("of_cell_d1_takeover_total", &[("outcome", outcome)], 1.0);
}

/// D1 automatic-failover outcome.
pub fn d1_auto(outcome: &'static str) {
    reg().inc("of_cell_d1_auto_total", &[("outcome", outcome)], 1.0);
}

/// One alarm-wake tick (counts are already aggregated).
pub fn alarm_wake(due: usize, ok: usize, failed: usize, unassigned: usize) {
    let r = reg();
    if due > 0 {
        r.inc("of_cell_do_alarm_due_total", &[], due as f64);
    }
    for (outcome, n) in [("ok", ok), ("failed", failed), ("unassigned", unassigned)] {
        if n > 0 {
            r.inc(
                "of_cell_do_alarm_wake_total",
                &[("outcome", outcome)],
                n as f64,
            );
        }
    }
}

/// One tenant DO sleep gate.
pub fn alarm_gate(safe: bool) {
    reg().inc(
        "of_cell_do_alarm_gate_total",
        &[("verdict", if safe { "safe" } else { "unsafe" })],
        1.0,
    );
}

/// Pull/fetch failure (`source` ∈ `desired|render_inputs`).
pub fn poll_error(source: &'static str) {
    reg().inc("of_cell_poll_errors_total", &[("reason", source)], 1.0);
}

/// T37b: queue dispatch — per-message settle outcome
/// (`ack|retry|dlq|dropped`).
pub fn queue_delivered(outcome: &'static str, n: usize) {
    if n > 0 {
        reg().inc(
            "of_queue_delivered_total",
            &[("outcome", outcome)],
            n as f64,
        );
    }
}

/// T37b: settle blocked (lease lost / backend / dlq send failure).
pub fn queue_settle_blocked(reason: &'static str, n: usize) {
    if n > 0 {
        reg().inc(
            "of_queue_settle_blocked_total",
            &[("reason", reason)],
            n as f64,
        );
    }
}

/// T37b-r5: platform-side release — batch returned without consuming
/// attempts (consumer never ran). `of_queue_released_total`.
pub fn queue_released(n: usize) {
    if n > 0 {
        reg().inc("of_queue_released_total", &[], n as f64);
    }
}

/// T37b: delivery latency (claim→settle decision) histogram.
pub fn queue_latency(seconds: f64) {
    reg().observe("of_queue_delivery_latency_seconds", &[], seconds);
}

/// T37b: consumer invocation outcome/error (`ok|timeout|transport|…`).
pub fn queue_consumer_error(reason: &str) {
    reg().inc("of_queue_consumer_errors_total", &[("reason", reason)], 1.0);
}

/// T37b: dispatch lease state — held=1/lost=0 (+epoch when held).
pub fn queue_lease(held: bool, epoch: u64) {
    let r = reg();
    r.set(
        "of_queue_dispatcher_lease",
        &[("state", "held")],
        if held { 1.0 } else { 0.0 },
    );
    if held {
        r.set("of_queue_dispatcher_epoch", &[], epoch as f64);
    }
}

/// `GET /metrics` for the internal metrics listener.
pub async fn metrics_handler() -> Response {
    (
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4",
        )],
        reg().render(),
    )
        .into_response()
}

pub fn router() -> axum::Router {
    axum::Router::new().route("/metrics", get(metrics_handler))
}

/// Worker log shipper outcome (`shipped|drain_failed|push_failed`).
pub fn logs_event(outcome: &'static str, n: usize) {
    if n > 0 {
        reg().inc("of_cell_logs_total", &[("outcome", outcome)], n as f64);
    }
}

pub fn meter_event(outcome: &'static str, entries: usize) {
    reg().inc("of_cell_meter_push_total", &[("outcome", outcome)], 1.0);
    if entries > 0 {
        reg().inc("of_cell_meter_entries_total", &[], entries as f64);
    }
}

pub fn traffic_event(outcome: &'static str, windows: usize) {
    reg().inc("of_cell_traffic_push_total", &[("outcome", outcome)], 1.0);
    if windows > 0 {
        reg().inc(
            "of_cell_traffic_windows_total",
            &[("outcome", outcome)],
            windows as f64,
        );
    }
}

pub fn traffic_skipped(windows: usize) {
    if windows > 0 {
        reg().inc("of_cell_traffic_skipped_total", &[], windows as f64);
    }
}

pub fn meter_overflow_dropped(samples: u64) {
    if samples > 0 {
        reg().inc("of_cell_meter_overflow_dropped_total", &[], samples as f64);
    }
}
