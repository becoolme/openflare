//! of-sql Prometheus metrics (T34). Labels use only fixed enums and
//! the bounded databaseId from [`crate::service::DbLabels`] -- never SQL/error text.

use of_metrics::Registry;
use std::sync::OnceLock;

fn reg() -> &'static Registry {
    static REG: OnceLock<Registry> = OnceLock::new();
    REG.get_or_init(|| {
        let r = Registry::new("of_sql_series_overflow_total");
        r.declare_counter(
            "of_sql_queries_total",
            "D1 wire requests by endpoint/outcome.",
        );
        r.declare_histogram(
            "of_sql_query_duration_seconds",
            "D1 wire request duration.",
            &[0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1.0, 5.0],
        );
        r.declare_counter("of_sql_rows_read_total", "Rows read, per databaseId.");
        r.declare_counter(
            "of_sql_rows_written_total",
            "Rows written, per databaseId.",
        );
        r.declare_gauge("of_sql_open_databases", "Open single-writer handles.");
        r.declare_counter(
            "of_sql_persistence_failures_total",
            "Object-store persistence failures by stage (T36).",
        );
        r.declare_counter(
            "of_sql_restore_corrupt_backoff_total",
            "Restores that failed closed on corrupt/mismatched snapshot or segment and entered bounded backoff (2026-11-15).",
        );
        r.declare_counter(
            "of_sql_degraded_reads_total",
            "Reads served while lease valid but renew failing (T36).",
        );
        r.declare_counter(
            "of_sql_lease_renew_failures_total",
            "Lease renewal CAS failures (T36).",
        );
        r.declare_gauge(
            "of_sql_fenced_dbs",
            "Databases currently fenced in this process (T36).",
        );
        r.declare_counter(
            "of_sql_tombstone_gc_rounds_total",
            "Bounded tombstone-GC passes run by the periodic sweeper (RV-R53.3).",
        );
        r.declare_counter(
            "of_sql_tombstone_gc_reclaimed_total",
            "Tombstoned databases whose objects were reclaimed (RV-R53.3).",
        );
        r.declare_counter(
            "of_sql_tombstone_gc_objects_deleted_total",
            "Objects deleted by tombstone GC (RV-R53.3).",
        );
        r.declare_counter(
            "of_sql_tombstone_gc_failures_total",
            "Per-database tombstone-GC failures (isolated, retried next round).",
        );
        r.declare_gauge(
            "of_sql_orphan_objects",
            "Objects still classified as orphan garbage after a database's latest GC pass (issue #394).",
        );
        r.declare_gauge(
            "of_sql_orphan_bytes",
            "Bytes still classified as orphan garbage after a database's latest GC pass (issue #394).",
        );
        r.declare_counter(
            "of_sql_orphan_gc_rounds_total",
            "Background orphan-GC rounds run by the periodic sweeper (issue #394).",
        );
        r.declare_counter(
            "of_sql_orphan_gc_deleted_total",
            "Objects deleted by background orphan GC (issue #394).",
        );
        r.declare_counter(
            "of_sql_orphan_gc_failures_total",
            "Per-database orphan-GC deletion failures (isolated, retried next round).",
        );
        r.declare_counter(
            "of_sql_orphan_gc_requeued_total",
            "Databases left queued for a later orphan-GC round because the per-round bound was reached (issue #394).",
        );
        r.declare_gauge(
            "of_sql_retained_snapshots",
            "Baseline snapshot objects retained for a database after GC (issue #1392).",
        );
        r.declare_gauge(
            "of_sql_retained_snapshot_bytes",
            "Bytes of baseline snapshot objects retained for a database after GC (issue #1392).",
        );
        r.declare_counter(
            "of_sql_snapshot_budget_drops_total",
            "Baseline snapshots dropped early by the per-database retained-baseline byte budget (issue #1392).",
        );
        r.declare_counter(
            "of_sql_k2_reap_rounds_total",
            "Periodic K2 TTL reaper rounds (issue #625).",
        );
        r.declare_counter(
            "of_sql_k2_records_reaped_total",
            "Expired K2 records physically deleted by the periodic reaper (issue #625).",
        );
        r.declare_counter(
            "of_sql_k2_coverage_rows_reaped_total",
            "K2 delivery-coverage rows deleted with their expired records (issue #625).",
        );
        r.declare_counter(
            "of_sql_k2_reap_failures_total",
            "Per-stream K2 reaper failures (isolated, retried next round; issue #625).",
        );
        r
    })
}

pub fn registry() -> &'static Registry {
    reg()
}

/// `endpoint` ∈ `query|execute|dump`; `outcome` ∈
/// `ok|sql_error|protocol_error|unauthorized|rate_limited|unavailable|error`.
pub fn query(endpoint: &'static str, outcome: &'static str, seconds: f64) {
    let r = reg();
    r.inc(
        "of_sql_queries_total",
        &[("endpoint", endpoint), ("outcome", outcome)],
        1.0,
    );
    r.observe(
        "of_sql_query_duration_seconds",
        &[("endpoint", endpoint)],
        seconds,
    );
}

/// `db` must be a product of DbLabels::label (bounded).
pub fn rows(db: &str, read: u64, written: u64) {
    let r = reg();
    if read > 0 {
        r.inc(
            "of_sql_rows_read_total",
            &[("database_id", db)],
            read as f64,
        );
    }
    if written > 0 {
        r.inc(
            "of_sql_rows_written_total",
            &[("database_id", db)],
            written as f64,
        );
    }
}

pub fn set_open_databases(n: usize) {
    reg().set("of_sql_open_databases", &[], n as f64);
}

/// Forget every series labelled with this database id (`database_id`
/// label): called when a database is dropped or its tombstone GC
/// reclaim finishes, so per-database series do not leak. Ids that
/// [`crate::service::DbLabels`] folded to `_overflow`/`_unknown` have
/// no series under their raw id, so this is a no-op for them (the
/// aggregate overflow series is intentionally retained).
pub fn forget_database(database_id: &str) {
    reg().remove_label_value("database_id", database_id);
}

/// `reason` ∈ `publish|checkpoint|claim|restore|tombstone|gc`.
pub fn persistence_failure(reason: &'static str) {
    reg().inc(
        "of_sql_persistence_failures_total",
        &[("reason", reason)],
        1.0,
    );
}

/// Restore failed closed on corruption/sha mismatch and entered backoff.
pub fn restore_corrupt_backoff() {
    reg().inc("of_sql_restore_corrupt_backoff_total", &[], 1.0);
}

/// degraded read (lease valid but renewal failed).
pub fn degraded_read() {
    reg().inc("of_sql_degraded_reads_total", &[], 1.0);
}

/// `stage` ∈ `store|expired` (the two contexts of a renewal failure).
/// RV-R53.3: one bounded tombstone-GC round's counters.
pub fn tombstone_gc_round(reclaimed: usize, objects_freed: u64, failures: usize) {
    let r = reg();
    r.inc("of_sql_tombstone_gc_rounds_total", &[], 1.0);
    if reclaimed > 0 {
        r.inc("of_sql_tombstone_gc_reclaimed_total", &[], reclaimed as f64);
    }
    if objects_freed > 0 {
        r.inc(
            "of_sql_tombstone_gc_objects_deleted_total",
            &[],
            objects_freed as f64,
        );
    }
    if failures > 0 {
        r.inc("of_sql_tombstone_gc_failures_total", &[], failures as f64);
    }
}

/// Issue #394: orphan objects/bytes left after a database's latest GC pass.
/// `kind` is the fixed object-prefix enum (`db|q|s`); `db` is a bounded id.
pub fn orphan_objects(kind: &'static str, db: &str, objects: usize, bytes: u64) {
    let r = reg();
    let labels = &[("kind", kind), ("database_id", db)];
    r.set("of_sql_orphan_objects", labels, objects as f64);
    r.set("of_sql_orphan_bytes", labels, bytes as f64);
}

/// Issue #394: one background orphan-GC round's counters.
pub fn orphan_gc_round(deleted: usize, failed: usize, requeued: usize) {
    let r = reg();
    r.inc("of_sql_orphan_gc_rounds_total", &[], 1.0);
    if deleted > 0 {
        r.inc("of_sql_orphan_gc_deleted_total", &[], deleted as f64);
    }
    if failed > 0 {
        r.inc("of_sql_orphan_gc_failures_total", &[], failed as f64);
    }
    if requeued > 0 {
        r.inc("of_sql_orphan_gc_requeued_total", &[], requeued as f64);
    }
}

/// Issue #1392: retained baseline snapshot count and bytes for one database.
/// `kind` is the fixed object-prefix enum (`db|q|s`); `db` is a bounded id.
pub fn retained_snapshots(kind: &'static str, db: &str, count: usize, bytes: u64) {
    let r = reg();
    let labels = &[("kind", kind), ("database_id", db)];
    r.set("of_sql_retained_snapshots", labels, count as f64);
    r.set("of_sql_retained_snapshot_bytes", labels, bytes as f64);
}

/// Issue #1392: baseline snapshots dropped by the byte budget in one GC pass.
pub fn snapshot_budget_drops(kind: &'static str, db: &str, dropped: usize) {
    if dropped > 0 {
        reg().inc(
            "of_sql_snapshot_budget_drops_total",
            &[("kind", kind), ("database_id", db)],
            dropped as f64,
        );
    }
}

pub fn lease_renew_failure(stage: &'static str) {
    reg().inc(
        "of_sql_lease_renew_failures_total",
        &[("stage", stage)],
        1.0,
    );
}

/// Issue #625: one periodic K2 TTL reaper round's counters.
pub fn k2_reap_round(records: u64, coverage: u64, failures: usize) {
    let r = reg();
    r.inc("of_sql_k2_reap_rounds_total", &[], 1.0);
    if records > 0 {
        r.inc("of_sql_k2_records_reaped_total", &[], records as f64);
    }
    if coverage > 0 {
        r.inc("of_sql_k2_coverage_rows_reaped_total", &[], coverage as f64);
    }
    if failures > 0 {
        r.inc("of_sql_k2_reap_failures_total", &[], failures as f64);
    }
}

/// Fenced-db counter inc/dec (fence +1; the caller adds -1 on recovery/removal).
pub fn set_fenced_dbs_delta(d: i64) {
    static N: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);
    let v = N.fetch_add(d, std::sync::atomic::Ordering::Relaxed) + d;
    reg().set("of_sql_fenced_dbs", &[], v.max(0) as f64);
}

/// `GET /metrics` handler.
pub async fn metrics_handler() -> axum::response::Response {
    axum::response::IntoResponse::into_response((
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4",
        )],
        reg().render(),
    ))
}

/// metrics listener router (internal port, not public).
pub fn router() -> axum::Router {
    axum::Router::new().route("/metrics", axum::routing::get(metrics_handler))
}
