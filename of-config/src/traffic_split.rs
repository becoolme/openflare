//! Weighted version-split rendering expansion: one synthetic workerd
//! worker entry per alternate version referenced by `trafficSplit`.

use crate::error::ConfigError;
use snapshot_protocol::compute_desired::{DesiredError, TenantDesired, WorkerDesired};
use snapshot_protocol::traffic_split::{traffic_split_instance_id, validate_worker_traffic_split};

/// Expand each worker's `trafficSplit` into synthetic single-version
/// worker entries (one per non-active version) so workerd renders and
/// serves every version in the split. The original workers stay in the
/// list (owning routes, crons, queue consumers, durable objects and
/// other side effects); synthetic instances carry only the alternate
/// version's bundle and cloned bindings. Idempotent: existing synthetic
/// entries are left untouched.
pub fn expand_traffic_split_tenant(tenant: &TenantDesired) -> TenantDesired {
    let mut expanded = tenant.clone();
    let originals = tenant.workers.clone();
    for worker in &originals {
        for entry in &worker.traffic_split {
            if entry.version_id == worker.active_version.version_id {
                continue;
            }
            let instance_id = traffic_split_instance_id(&worker.worker_id, &entry.version_id);
            if expanded
                .workers
                .iter()
                .any(|existing| existing.worker_id == instance_id)
            {
                continue;
            }
            let mut instance = worker.clone();
            instance.worker_id = instance_id;
            instance.active_version.version_id = entry.version_id.clone();
            instance.active_version.artifact_digest = entry.artifact_digest.clone();
            instance.routes.clear();
            instance.crons.clear();
            instance.queue_consumers.clear();
            instance.durable_object_classes.clear();
            instance.containers.clear();
            instance.traffic_split.clear();
            instance.preview = None;
            for wf in &mut instance.workflows {
                if wf.service_worker_id.is_none() {
                    wf.service_worker_id = Some(worker.worker_id.clone());
                }
            }
            expanded.workers.push(instance);
        }
    }
    expanded
}

pub(crate) fn validate_traffic_split_for_render(worker: &WorkerDesired) -> Result<(), ConfigError> {
    validate_worker_traffic_split(worker).map_err(|err| match err {
        DesiredError::Capacity(_) => ConfigError::Capacity("trafficSplit"),
        DesiredError::Digest(_) => ConfigError::Digest("trafficSplit.artifactDigest"),
        _ => ConfigError::Identifier("trafficSplit"),
    })
}

/// Log attribution id for a rendered worker: synthetic traffic-split
/// instances log under their production worker so metrics/logs and the
/// log-hub cleanup lifecycle stay keyed by the wire worker id.
pub(crate) fn log_worker_id<'a>(tenant: &'a TenantDesired, worker: &'a WorkerDesired) -> &'a str {
    snapshot_protocol::traffic_split::traffic_split_origin(tenant, &worker.worker_id)
        .map(|origin| origin.worker_id.as_str())
        .unwrap_or(worker.worker_id.as_str())
}
