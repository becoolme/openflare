//! Per-worker cold-start metering.
//!
//! A worker cold start is counted when a tenant generation launches
//! without an already-running generation that serves that worker. One
//! workerd process can carry several workers, so the launch-time verdict
//! is fanned out per worker: workers present in the warm generation are
//! initialized at zero, workers absent from it are initialized at zero
//! and incremented once. A generation switch therefore counts only newly
//! added workers; a first boot, crash restart, wake from hibernation, or
//! serialized launch after the old process exited counts every worker in
//! the incoming spec.
//!
//! The verdict is computed when the launch starts, not when it installs:
//! a prewarmed durable-object generation is launched while the old one is
//! still alive, even though its install happens after the old process has
//! drained.

use std::collections::{BTreeMap, BTreeSet};

use crate::endpoint::WorkerEndpoint;

/// Workers in `incoming` that have no serving generation in `warm`.
/// `None` means there is no warm generation at all.
pub fn workers_without_warm_generation(
    warm: Option<&BTreeMap<String, WorkerEndpoint>>,
    incoming: &BTreeMap<String, WorkerEndpoint>,
) -> BTreeSet<String> {
    incoming
        .keys()
        .filter_map(|worker| {
            let cold = warm
                .map(|endpoints| !endpoints.contains_key(worker.as_str()))
                .unwrap_or(true);
            cold.then(|| worker.clone())
        })
        .collect()
}

/// Record one installed generation. Every worker in the generation gets
/// a series even when its increment is zero, so the meter can tell a
/// measured zero from a missing measurement.
pub fn record_install(
    incoming: &BTreeMap<String, WorkerEndpoint>,
    cold_workers: &BTreeSet<String>,
) {
    let registry = crate::metrics::registry();
    for worker in incoming.keys() {
        registry.inc(
            "of_worker_cold_starts_total",
            &[("worker_id", worker.as_str())],
            if cold_workers.contains(worker) {
                1.0
            } else {
                0.0
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn endpoints(workers: &[&str]) -> BTreeMap<String, WorkerEndpoint> {
        workers
            .iter()
            .map(|worker| {
                (
                    (*worker).to_string(),
                    WorkerEndpoint::Unix(PathBuf::from(format!("/tmp/{worker}.sock"))),
                )
            })
            .collect()
    }

    #[test]
    fn cold_workers_are_the_incoming_workers_without_a_warm_generation() {
        let warm = endpoints(&["w1", "w2"]);
        let incoming = endpoints(&["w2", "w3"]);
        assert_eq!(
            workers_without_warm_generation(Some(&warm), &incoming),
            BTreeSet::from(["w3".to_string()])
        );
        assert_eq!(
            workers_without_warm_generation(None, &incoming),
            BTreeSet::from(["w2".to_string(), "w3".to_string()])
        );
    }

    #[test]
    fn install_records_measured_zero_and_one() {
        let warm_worker = "w-cold-start-test-warm";
        let cold_worker = "w-cold-start-test-cold";
        crate::metrics::forget_worker(warm_worker);
        crate::metrics::forget_worker(cold_worker);
        let incoming = endpoints(&[warm_worker, cold_worker]);
        record_install(&incoming, &BTreeSet::from([cold_worker.to_string()]));
        let rendered = crate::metrics::registry().render();
        assert!(
            rendered.contains(&format!(
                "of_worker_cold_starts_total{{worker_id=\"{cold_worker}\"}} 1"
            )),
            "cold worker increments once: {rendered}"
        );
        assert!(
            rendered.contains(&format!(
                "of_worker_cold_starts_total{{worker_id=\"{warm_worker}\"}} 0"
            )),
            "warm worker is a measured zero: {rendered}"
        );
        crate::metrics::forget_worker(warm_worker);
        crate::metrics::forget_worker(cold_worker);
    }
}
