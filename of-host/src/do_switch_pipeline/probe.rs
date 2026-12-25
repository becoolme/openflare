//! Background probe for DO classes a degraded launch left out.
//!
//! Runs phase 1 only (acquire, record read, handoff, restore, WAL
//! replay) while the degraded generation keeps serving. No writer
//! claim lands: nothing opens the dir until the full switch, which
//! reaffirms the probed lease and keeps the restored dir without a
//! rescan when nothing moved in between ([`Carry::Probed`]).

use super::*;

/// What a background probe left for a class that passed phase 1: the
/// lease it holds, the record's writer epoch, and the dir's epoch
/// marker after the restore.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProbeProof {
    pub epoch: PlacementEpoch,
    pub writer_epoch: u64,
    pub local_epoch: Option<u64>,
}

/// One class's probe verdict.
#[derive(Debug)]
pub struct ProbeOutcome {
    pub scope: PlacementScope,
    /// #1355: local databases kept on `quick_check` alone because
    /// `integrity_check` ran out of budget during the probe.
    pub unfinished_integrity: Vec<String>,
    /// `Ok(Some(..))`: phase 1 passed under the returned lease, which
    /// the caller now owns. `Ok(None)`: passed with no lease (advisory
    /// placement). `Err`: failed; any lease it took is already
    /// released.
    pub result: Result<Option<(PlacementLease, ProbeProof)>, PipeFail>,
}

/// Probe `inputs` (fresh acquires). Each class stands alone: one
/// failure never stops its siblings. Refused wholesale, with no store
/// or dir work, when a concurrent run holds any of the scopes.
pub fn probe(deps: &PipeDeps<'_>, inputs: &[PipeIn]) -> Vec<ProbeOutcome> {
    probe_with_cancel(deps, inputs, None)
}

/// [`probe`], additionally stopping at the next gate check when
/// `cancel` is set. A cancelled probe releases every lease it took so
/// a superseding launch can acquire the scopes once it returns.
pub fn probe_with_cancel(
    deps: &PipeDeps<'_>,
    inputs: &[PipeIn],
    cancel: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
) -> Vec<ProbeOutcome> {
    let n = inputs.len();
    if n == 0 {
        return Vec::new();
    }
    let keys = scope_keys(deps, inputs);
    let lock_arcs = scope_lock_arcs(&keys);
    let Some(_held) = lock_scopes(deps, &keys, &lock_arcs) else {
        return inputs
            .iter()
            .map(|input| ProbeOutcome {
                scope: input.scope.clone(),
                unfinished_integrity: Vec::new(),
                result: Err(PipeFail::ScopeBusy),
            })
            .collect();
    };
    let k = deps.cfg.concurrency.clamp(1, MAX_CONCURRENCY).min(n);
    let abort = Abort::new_cancellable(cancel);
    // The probe runs while the degraded generation serves, so nothing
    // waits on it: scan the local dir to the end. The launch's scan
    // budget (`PipeCfg::local_scan_budget`) would otherwise fail a large
    // class here on every probe and keep it left out indefinitely.
    let mut p1: Vec<Phase1Out> = fan_out(n, k, |i| {
        phase_one_guard(deps, &inputs[i], &abort.contained(), None)
    });
    // A long restore can outlive the lease taken before it; hand the
    // supervisor only leases that are not already due.
    refresh_due_leases(deps, inputs, &mut p1, k, &abort.contained());
    let mut release: Vec<DoLeaseEntry> = Vec::new();
    let out = inputs
        .iter()
        .zip(p1)
        .map(|(input, o)| {
            let result = match o.result {
                Ok(()) => Ok(o.acquired.map(|lease| {
                    let proof = ProbeProof {
                        epoch: lease.epoch,
                        writer_epoch: o.writer_epoch_before_claim.unwrap_or(0),
                        local_epoch: crate::do_snapshot::local_dir_epoch(&input.scope),
                    };
                    (lease, proof)
                })),
                Err(e) => {
                    if let Some(lease) = o.acquired {
                        release.push(DoLeaseEntry {
                            scope: input.scope.clone(),
                            epoch: lease.epoch,
                            expires_at_ms: lease.expires_at_ms,
                        });
                    }
                    Err(e)
                }
            };
            ProbeOutcome {
                scope: input.scope.clone(),
                unfinished_integrity: o.unfinished_integrity,
                result,
            }
        })
        .collect();
    release_all(deps.placement, deps.tenant, &release, deps.cfg.concurrency);
    out
}
