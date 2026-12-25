//! Pipeline budget accounting and the pre-claim lease refresh.
//!
//! Restore units (snapshot restore, WAL replay) are excluded from the
//! total budget: their duration scales with the class size and they
//! carry their own `restore_timeout`. Because a restore may then outlast
//! a lease taken at the start of phase 1, every lease already due is
//! renewed before the claim.

use super::*;
use std::sync::atomic::AtomicBool;

/// Total-budget gate run BEFORE an op — past `total_budget` nothing
/// new starts (fail closed; the class never launches). Time spent in
/// restore units is excluded (see [`PipeCfg::total_budget`]).
pub(super) fn budget_gate(
    deps: &PipeDeps<'_>,
    abort: &Abort,
    op: &'static str,
) -> Result<(), PipeFail> {
    let wall = deps.t0.elapsed();
    let restoring = abort.restore_wall();
    let charged = wall.saturating_sub(restoring);
    if charged > deps.cfg.total_budget {
        tracing::error!(
            tenant = %deps.tenant,
            %op,
            charged_ms = charged.as_millis() as u64,
            restore_ms = restoring.as_millis() as u64,
            "do placement pipeline budget exhausted; refusing op (fail closed)"
        );
        return Err(PipeFail::Budget(op));
    }
    Ok(())
}

/// Wall time during which at least one restore unit was in flight —
/// the union of the units' intervals, so concurrent restores are not
/// counted twice.
#[derive(Default)]
struct RestoreWall {
    active: usize,
    since: Option<Instant>,
    done: Duration,
}

/// Per-run control shared by every class of one pipeline run.
///
/// MIG-17-r2 (H3): `dead` is the shared fail-fast flag. Any class's
/// real failure — acquire/refusal, store error, budget, panic — flips
/// it once; every class checks it before EVERY external op and skips
/// with `PipeFail::Aborted` instead of starting new acquire/restore/
/// download work after the launch is already dead. Leases already
/// taken still ride `Phase1Out::acquired` into the unified release.
///
/// `restore` tracks restore-unit wall time for the budget gate.
///
/// A degrade-mode run hands a class that may be left out a
/// [`Abort::contained`] view: it still sees the shared flag, but its
/// own failure never flips it, so its siblings carry on.
#[derive(Default)]
pub(super) struct Abort {
    shared: Arc<Shared>,
    contained: bool,
}

#[derive(Default)]
struct Shared {
    dead: AtomicBool,
    /// External cancellation (a deploy superseding the caller):
    /// checked alongside `dead` by every gate, never written here.
    cancel: Option<Arc<AtomicBool>>,
    restore: Mutex<RestoreWall>,
}

/// Marks a restore unit in flight until dropped.
pub(super) struct Restoring<'a>(&'a Abort);

impl Abort {
    pub(super) fn new() -> Self {
        Self::default()
    }

    /// A run that also stops when an external owner flips `cancel`
    /// (e.g. a background degrade probe superseded by a deploy).
    pub(super) fn new_cancellable(cancel: Option<Arc<AtomicBool>>) -> Self {
        Self {
            shared: Arc::new(Shared {
                cancel,
                ..Shared::default()
            }),
            contained: false,
        }
    }

    /// A view of the same run whose own failures stay with its class.
    pub(super) fn contained(&self) -> Self {
        Self {
            shared: self.shared.clone(),
            contained: true,
        }
    }

    pub(super) fn load(&self, order: Ordering) -> bool {
        self.shared.dead.load(order) || self.shared.cancel.as_ref().is_some_and(|c| c.load(order))
    }

    pub(super) fn store(&self, v: bool, order: Ordering) {
        if !(v && self.contained) {
            self.shared.dead.store(v, order)
        }
    }

    pub(super) fn restoring(&self) -> Restoring<'_> {
        let mut w = self
            .shared
            .restore
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if w.active == 0 {
            w.since = Some(Instant::now());
        }
        w.active += 1;
        Restoring(self)
    }

    pub(super) fn restore_wall(&self) -> Duration {
        let w = self
            .shared
            .restore
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        w.done
            + w.since
                .filter(|_| w.active > 0)
                .map_or(Duration::ZERO, |t| t.elapsed())
    }
}

impl Drop for Restoring<'_> {
    fn drop(&mut self) {
        let mut w = self
            .0
            .shared
            .restore
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        w.active = w.active.saturating_sub(1);
        if w.active == 0 {
            if let Some(t) = w.since.take() {
                w.done += t.elapsed();
            }
        }
    }
}

pub(super) fn wall_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// Renew, between the phases, every lease that already fell inside the
/// placement's renew margin. Restore units are not charged to the total
/// budget, so phase 1 can legitimately outlast a lease taken at its
/// start; claiming and launching on it would hand the supervisor a
/// writer whose lease is already at (or past) its kill deadline. A
/// renew only succeeds while the record still names this holder at
/// this epoch, so a takeover during the restore fails the class closed
/// at the acquire stage and the whole attempt is released.
pub(super) fn refresh_due_leases(
    deps: &PipeDeps<'_>,
    inputs: &[PipeIn],
    p1: &mut [Phase1Out],
    k: usize,
    abort: &Abort,
) {
    let margin = deps.placement.renew_margin_ms();
    let kill_margin = deps.placement.kill_margin_ms();
    let now = wall_now_ms();
    let due: Vec<usize> = p1
        .iter()
        .enumerate()
        .filter_map(|(i, o)| {
            let l = o.acquired.as_ref().filter(|_| o.result.is_ok())?;
            (l.expires_at_ms < u64::MAX / 4 && now >= l.expires_at_ms.saturating_sub(margin))
                .then_some(i)
        })
        .collect();
    if due.is_empty() {
        return;
    }
    let scopes: Vec<(PlacementScope, PlacementEpoch)> = due
        .iter()
        .map(|&i| {
            let l = p1[i].acquired.as_ref().expect("due lease");
            (inputs[i].scope.clone(), l.epoch)
        })
        .collect();
    let renewed = fan_out(scopes.len(), k.min(scopes.len()), |j| {
        let (scope, epoch) = &scopes[j];
        let (r, _el) = timed(deps.tenant, "renew", || deps.placement.renew(scope, *epoch));
        r
    });
    for (&i, r) in due.iter().zip(renewed) {
        match r {
            Ok(expiry) => {
                if let Some(l) = p1[i].acquired.as_mut() {
                    l.expires_at_ms = expiry;
                }
            }
            // Same verdicts as the running renewal loop (do_lease.rs):
            // a fence is terminal; a transient failure only blocks the
            // launch once the lease is inside its kill margin, otherwise
            // the loop keeps retrying after launch.
            Err(e) => {
                let terminal = matches!(
                    e,
                    PlacementError::Fenced { .. } | PlacementError::Precondition(_)
                );
                let kill_due = p1[i]
                    .acquired
                    .as_ref()
                    .map_or(0, |l| l.expires_at_ms.saturating_sub(kill_margin));
                if !terminal && wall_now_ms() < kill_due {
                    tracing::warn!(
                        tenant = %deps.tenant,
                        class = %inputs[i].scope.class_key,
                        %e,
                        "do lease renew before claim failed; the renewal loop retries before the kill margin"
                    );
                    continue;
                }
                tracing::error!(
                    tenant = %deps.tenant,
                    class = %inputs[i].scope.class_key,
                    %e,
                    "do lease lapsed during restore and could not be renewed; refusing to launch (fail closed)"
                );
                abort.store(true, Ordering::SeqCst);
                p1[i].result = Err(PipeFail::Acquire(e));
            }
        }
    }
}

/// Persist local-dir provenance before the writer claim. This marker
/// is a launch credential, not informational bookkeeping: when it is
/// absent or stale a later switch cannot tell a fenced stale dir from
/// newer data written after a failed marker update.
pub(super) fn mark_epoch_before_launch(
    tenant: &str,
    scope: &PlacementScope,
    epoch: u64,
) -> Result<(), PipeFail> {
    crate::do_snapshot::mark_local_dir_epoch(scope, epoch).map_err(|e| {
        tracing::error!(
            tenant = %tenant,
            class = %scope.class_key,
            %e,
            "do lease-epoch marker write failed; refusing to launch (fail closed)"
        );
        PipeFail::Restore(format!("lease epoch marker write: {e}"))
    })
}

/// Clear the WAL replay-pending marker with a durable parent-directory
/// fsync. A failure is a fail-closed launch error: leaving the marker
/// behind (or only unlinked in cache) could later replay an old chain
/// over state the launched writer has since committed.
pub(super) fn clear_replay_pending(scope: &PlacementScope) -> Result<(), PipeFail> {
    crate::do_snapshot::clear_replay_pending(scope).map_err(|e| {
        crate::metrics::registry().inc(
            "of_host_do_wal_replay_marker_failures_total",
            &[("tenant", scope.tenant.as_str())],
            1.0,
        );
        tracing::error!(
            tenant = %scope.tenant,
            class = %scope.class_key,
            %e,
            "do wal replay-pending marker clear failed; refusing to launch (fail closed)"
        );
        PipeFail::Restore(format!("replay marker clear: {e}"))
    })
}
