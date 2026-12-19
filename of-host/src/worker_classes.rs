//! Worker class/storage attribution shared by assembly and the supervisor.

use snapshot_protocol::compute_desired::TenantDesired;
use snapshot_protocol::traffic_split::traffic_split_origin;

/// W1-r4 + issue #452: EVERY DO namespace's storage owner — user
/// classes AND system-generated workflow Engine namespaces — as one
/// `storage worker -> class keys` map. This is the single typed
/// source the whole storage layer keys on: the localDisk class dir,
/// the placement `PlacementScope`, fencing, snapshots,
/// `DoStorageView` resolution, storage stats and the stale-sweep
/// keep-set all consume this map, so no consumer can drift into its
/// own subset.
///
/// Attribution follows the PHYSICAL dir capnp.rs renders:
/// - a user DO class stores under the worker that declares it in
///   `durable_object_classes` (a DO *binding*'s `service_worker_id`
///   names the already-declaring target, never a second owner);
/// - a workflow Engine stores under its DEFINING worker
///   (`service_worker_id`, else the declarer) — capnp emits the
///   engine's `durableObjectStorage` on `do-storage-<defining>` and
///   the `do-storage-<wid>` disk service iff the worker owns DO
///   classes or is the defining target of some workflow.
///
/// Exactly one owner per ukey: `wf_delete` resolution fails closed
/// on ambiguity and placement would lease a phantom second dir, so
/// the declarer of a cross-worker workflow never also claims the
/// key. A workflow whose defining id is not a worker of this
/// tenant renders no engine (capnp `wf_targets` never matches it;
/// desired validation rejects it), so it contributes no key here.
pub(crate) fn tenant_worker_classes(
    tenant: &TenantDesired,
) -> std::collections::BTreeMap<String, Vec<String>> {
    use std::collections::BTreeSet;
    let worker_ids: BTreeSet<&str> = tenant
        .workers
        .iter()
        .map(|w| w.worker_id.as_str())
        .collect();
    let mut map: std::collections::BTreeMap<String, Vec<String>> = Default::default();
    for worker in &tenant.workers {
        // Synthetic traffic-split instances carry cloned workflow
        // declarations for binding emission only; their engines and
        // storage belong to the production owner, already counted here.
        if traffic_split_origin(tenant, &worker.worker_id).is_some() {
            continue;
        }
        for c in &worker.durable_object_classes {
            map.entry(worker.worker_id.clone())
                .or_default()
                .push(c.unique_key.clone());
        }
        for wf in &worker.workflows {
            let defining = workflow_defining_id(worker, wf);
            if worker_ids.contains(defining) {
                map.entry(defining.to_string())
                    .or_default()
                    .push(wf.unique_key.clone());
            }
        }
    }
    map
}

/// W7: the DEFINING (storage-owning) worker of a workflow
/// declaration — `service_worker_id` target, else the declarer.
/// Mirrors `wf_defining_id` in of-config's capnp renderer; keep the
/// two in lockstep (the renderer chooses the `localDisk` service,
/// this chooses the host-side dir/keep-set).
pub(crate) fn workflow_defining_id<'a>(
    worker: &'a snapshot_protocol::compute_desired::WorkerDesired,
    wf: &'a snapshot_protocol::compute_desired::WorkflowDesired,
) -> &'a str {
    wf.service_worker_id
        .as_deref()
        .unwrap_or(worker.worker_id.as_str())
}
