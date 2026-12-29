//! Capability bits that can change while the controller runs.
//!
//! Most bits are fixed at startup. These are refreshed: the container
//! restore bit comes from the co-located runner, and the edge security v2 bit
//! comes from the hosts. Capabilities only ride desired-state ACKs, so a
//! changed bit also makes the current revision eligible for the existing
//! exact-report re-ACK. Otherwise an idle cell would leave the control plane
//! with a stale bit.

use super::{CellController, ControllerState};
use crate::ack::AckCapabilities;
use crate::assign::PodAssignment;
use crate::pod::{filter_probe_failures_for_assignment, PodError, PodProbeResult};
use chrono::{DateTime, Utc};

impl CellController {
    /// Restore support is proven by the co-located runner marker, which can
    /// appear after this controller starts. The reconcile loop refreshes this
    /// one bit instead of freezing a false negative into every later ACK.
    pub fn set_container_volume_restore_capability(&mut self, enabled: bool) {
        if self.deps.capabilities.container_volume_restore == enabled {
            return;
        }
        self.deps.capabilities.container_volume_restore = enabled;
        re_ack(&mut self.state.lock().unwrap_or_else(|e| e.into_inner()));
    }

    /// D1 takeover support and the shared persistence-store fingerprint are
    /// proven by the signed of-sql capability endpoint, not by local config.
    /// A changed answer re-ACKs so the control plane does not keep a stale bit.
    pub fn set_d1_capabilities(&mut self, takeover: bool, store: Option<String>) {
        if self.deps.capabilities.d1_takeover == takeover
            && self.deps.capabilities.d1_store == store
        {
            return;
        }
        self.deps.capabilities.d1_takeover = takeover;
        self.deps.capabilities.d1_store = store;
        re_ack(&mut self.state.lock().unwrap_or_else(|e| e.into_inner()));
    }

    /// Migration-prepare support is likewise proven by a co-located runner
    /// marker, so refresh it as either process starts or upgrades.
    pub fn set_container_migration_prepare_capability(&mut self, enabled: bool) {
        if self.deps.capabilities.container_migration_prepare == enabled {
            return;
        }
        self.deps.capabilities.container_migration_prepare = enabled;
        re_ack(&mut self.state.lock().unwrap_or_else(|e| e.into_inner()));
    }

    /// Probe one pod and remember whether it enforces edge security v2. A
    /// failed probe proves nothing, so the pod keeps its last answer.
    pub(super) async fn probe_pod(
        &self,
        pod_id: &str,
        assignment: Option<&PodAssignment>,
    ) -> Result<PodProbeResult, PodError> {
        let result = self.deps.channel.probe(pod_id).await?;
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state
            .edge_security_v2_pods
            .insert(pod_id.to_string(), result.edge_security_v2);
        state
            .do_placement_store_pods
            .insert(pod_id.to_string(), result.do_placement_store.clone());
        state
            .tcp_ingress_pods
            .insert(pod_id.to_string(), result.tcp_ingress.clone());
        Ok(filter_probe_failures_for_assignment(result, assignment))
    }

    /// Capabilities for the next ACK. Records the derived bit it carries.
    pub(super) fn ack_capabilities(&self) -> AckCapabilities {
        let pods = self.deps.channel.pods();
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let edge_security_v2 = edge_security_v2(&mut state, &pods);
        let do_placement_store = do_placement_store(&mut state, &pods);
        let tcp_ingress = tcp_ingress(&mut state, &pods);
        state.edge_security_v2_acked = edge_security_v2;
        state.do_placement_store_acked = do_placement_store.clone();
        state.tcp_ingress_acked = tcp_ingress.clone();
        AckCapabilities {
            tcp_ingress: tcp_ingress.is_some(),
            tcp_ingress_ports: tcp_ingress,
            edge_security_v2,
            do_failover_fence: self.deps.capabilities.do_failover_fence
                && do_placement_store.is_some(),
            do_placement_store,
            ..self.deps.capabilities.clone()
        }
    }

    /// Re-ACK the current revision when the hosts' answers no longer match
    /// the bit in the last ACK.
    pub(super) fn refresh_edge_security_v2(&self, pods: &[String]) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if edge_security_v2(&mut state, pods) != state.edge_security_v2_acked
            || do_placement_store(&mut state, pods) != state.do_placement_store_acked
            || tcp_ingress(&mut state, pods) != state.tcp_ingress_acked
        {
            re_ack(&mut state);
        }
    }
}

/// The cell supports v2 policy only when every live pod says so. An older
/// host rejects a snapshot that contains v2 fields, so a pod that has never
/// answered counts as unsupported. Excluded pods are not in `pods`.
fn edge_security_v2(state: &mut ControllerState, pods: &[String]) -> bool {
    let known = &mut state.edge_security_v2_pods;
    known.retain(|id, _| pods.contains(id));
    !pods.is_empty() && pods.iter().all(|id| known.get(id) == Some(&true))
}

/// The cell's inbound TCP range only when every live pod reports the very
/// same range. Route ports are allocated cell-wide and a connection may land
/// on any pod, so a pod without the listener, an older host or mixed ranges
/// all omit the capability (fail closed: the control plane then publishes no
/// TCP routes to this cell).
fn tcp_ingress(
    state: &mut ControllerState,
    pods: &[String],
) -> Option<snapshot_protocol::cell_capabilities::TcpIngressCapability> {
    let known = &mut state.tcp_ingress_pods;
    known.retain(|id, _| pods.contains(id));
    let mut iter = pods.iter();
    let first = known.get(iter.next()?).cloned().flatten()?;
    for id in iter {
        if known.get(id).cloned().flatten().as_ref() != Some(&first) {
            return None;
        }
    }
    Some(first)
}

fn re_ack(state: &mut ControllerState) {
    if let Some(applied) = &mut state.applied {
        if applied.ack_delivered && !applied.ack_terminal && applied.pending_report.is_some() {
            applied.ack_delivered = false;
            applied.next_ack_after = DateTime::<Utc>::MIN_UTC;
        }
    }
}

/// The cell's placement-store descriptor only when every live pod reports
/// exactly the same shared store. A pod that has never answered, a local/fs
/// pod, or mixed answers all omit the capability: the failover relay may be
/// rendezvoused onto any non-excluded pod and must not claim a store that
/// pod cannot write. Excluded pods are absent from `pods` by the wrapping
/// channel.
fn do_placement_store(
    state: &mut ControllerState,
    pods: &[String],
) -> Option<snapshot_protocol::cell_capabilities::DoPlacementStoreCapability> {
    let known = &mut state.do_placement_store_pods;
    known.retain(|id, _| pods.contains(id));
    let mut iter = pods.iter();
    let first = known.get(iter.next()?).cloned().flatten()?;
    let mut aggregate = first.clone();
    for id in iter {
        let store = known.get(id).cloned().flatten()?;
        // Endpoint/bucket/prefix must be uniform. The feature booleans are
        // cell capabilities instead: one host without snapshot/WAL support
        // means the cell as a whole cannot claim that behavior, but it does
        // not erase the shared store identity needed for fencing.
        if store.fingerprint != aggregate.fingerprint {
            return None;
        }
        aggregate.snapshots_enabled &= store.snapshots_enabled;
        aggregate.wal_enabled &= store.wal_enabled;
    }
    Some(aggregate)
}
