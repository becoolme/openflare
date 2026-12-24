//! Ingest-path tests for the log hub: the per-worker CPU metering
//! sideband and the ring/global buffer caps. Split out of `logs.rs` to keep
//! that file inside its size budget.
use super::*;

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
