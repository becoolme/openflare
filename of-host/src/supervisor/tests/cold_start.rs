//! Per-worker cold-start metering tests (#1289): the launch-time
//! verdict — which workers of an incoming generation had no warm
//! generation — and the measured-zero series install.

use super::*;

/// Cold starts fan out per worker at launch time: with a serving
/// generation for `w1`, an overlapping generation switch is warm for
/// `w1` and cold only for the newly added `w2`.
#[tokio::test]
async fn launch_marks_only_workers_without_a_warm_generation_cold() {
    let dir = tmpdir("cold-launch-classify");
    let mut actor = test_actor(SupervisorDeps::default());
    let ep = || crate::endpoint::WorkerEndpoint::Unix(dir.join("w.sock"));
    let mut old = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
    old.spec.worker_endpoints.insert("w1".to_string(), ep());
    actor.active = Some(old);
    let mut spec = test_spec(&dir);
    spec.worker_endpoints.insert("w1".to_string(), ep());
    spec.worker_endpoints.insert("w2".to_string(), ep());
    actor.launch_after_preflight(Box::new(spec.clone()), &spec);
    let pending = actor.pending.as_ref().expect("overlapping launch spawned");
    assert_eq!(pending.cold_workers, BTreeSet::from(["w2".to_string()]));
    if let Some(p) = actor.pending.take() {
        p.task.abort();
    }
}

/// Install initializes every served worker's series: one increment for
/// a cold worker, a measured zero for a warm one.
#[tokio::test]
async fn install_records_cold_and_warm_workers() {
    let dir = tmpdir("cold-install-record");
    let warm_worker = "w-cold-supervisor-warm";
    let cold_worker = "w-cold-supervisor-cold";
    crate::metrics::forget_worker(warm_worker);
    crate::metrics::forget_worker(cold_worker);
    let mut actor = test_actor(SupervisorDeps::default());
    let mut pending = fake_pending_gen(&dir).await;
    for worker in [warm_worker, cold_worker] {
        pending.spec.worker_endpoints.insert(
            worker.to_string(),
            crate::endpoint::WorkerEndpoint::Unix(dir.join(format!("{worker}.sock"))),
        );
    }
    actor.install_gen(
        pending,
        "d",
        &BTreeSet::from([cold_worker.to_string()]),
        &[],
    );
    assert_eq!(
        rendered_counter("of_worker_cold_starts_total", cold_worker),
        1.0
    );
    let rendered = crate::metrics::registry().render();
    assert!(
        rendered.contains(&format!(
            "of_worker_cold_starts_total{{worker_id=\"{warm_worker}\"}} 0"
        )),
        "warm worker must be a measured zero: {rendered}"
    );
    crate::metrics::forget_worker(warm_worker);
    crate::metrics::forget_worker(cold_worker);
}

/// With no serving generation at all — first boot, crash restart,
/// wake from hibernation, or a serialized switch whose old writer
/// already exited — every worker in the incoming spec is cold.
#[tokio::test]
async fn launch_without_a_warm_generation_marks_every_worker_cold() {
    let dir = tmpdir("cold-launch-no-active");
    let mut actor = test_actor(SupervisorDeps::default());
    let ep = || crate::endpoint::WorkerEndpoint::Unix(dir.join("w.sock"));
    let mut spec = test_spec(&dir);
    spec.worker_endpoints.insert("w1".to_string(), ep());
    spec.worker_endpoints.insert("w2".to_string(), ep());
    actor.launch_after_preflight(Box::new(spec.clone()), &spec);
    let pending = actor.pending.as_ref().expect("launch spawned");
    assert_eq!(
        pending.cold_workers,
        BTreeSet::from(["w1".to_string(), "w2".to_string()])
    );
    if let Some(p) = actor.pending.take() {
        p.task.abort();
    }
}
