//! Workflow declaring-worker resolution shared by the capnp renderer.

use crate::capnp::TenantRenderInput;
use snapshot_protocol::compute_desired::WorkerDesired;
use snapshot_protocol::traffic_split::traffic_split_origin;

pub(crate) fn wf_engine_service_name(worker_id: &str, wf_name: &str) -> String {
    format!("wf-engine-{worker_id}-{wf_name}")
}

/// W7: the DEFINING worker of a workflow declaration — engine
/// service, DO storage, loopback and ops facade all render under it
/// (CF `script_name` ownership: the instance belongs to the target
/// script, not the binding one). `None`/self ⇒ the declarer.
pub(crate) fn wf_defining_id<'a>(
    worker: &'a WorkerDesired,
    wf: &'a snapshot_protocol::compute_desired::WorkflowDesired,
) -> &'a str {
    wf.service_worker_id
        .as_deref()
        .unwrap_or(worker.worker_id.as_str())
}

/// Every `(declaring worker, declaration)` pair whose engine renders
/// under `target_wid` — the worker's own declarations plus foreign
/// `script_name` declarations resolved onto it. Same-tenant
/// containment and (target, name) uniqueness are proven in
/// `validate_tenant` — a dangling target can never reach render.
pub(crate) fn wf_targets<'a>(
    input: &'a TenantRenderInput<'_>,
    target_wid: &str,
) -> Vec<(
    &'a WorkerDesired,
    &'a snapshot_protocol::compute_desired::WorkflowDesired,
)> {
    input
        .tenant
        .workers
        .iter()
        .filter(|w| traffic_split_origin(input.tenant, &w.worker_id).is_none())
        .flat_map(|w| w.workflows.iter().map(move |wf| (w, wf)))
        .filter(|(w, wf)| wf_defining_id(w, wf) == target_wid)
        .collect()
}
