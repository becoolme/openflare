//! Check of a staged snapshot before it becomes a committed one (issue #1301).

use crate::do_placement::PlacementScope;
use crate::do_snapshot::DoSnapOp;
use of_sql::do_snap::{self, SnapError, SnapshotMeta};
use std::path::Path;

/// Budget for `integrity_check` on one periodic snapshot. A class too large
/// to finish in time is still committed once its page structure is proven
/// sound: an unfinished check must not stop backups.
const SNAP_INTEGRITY_BUDGET: std::time::Duration = std::time::Duration::from_secs(60);

/// The same budget for a `Final` snapshot. The class is down while it is
/// taken, so only databases that are quick to check get the full check.
const FINAL_INTEGRITY_BUDGET: std::time::Duration = std::time::Duration::from_secs(5);

/// Refuse to commit a staged snapshot of a damaged database. Only two
/// snapshots are kept, so committing damaged ones would soon delete the last
/// good copy, and a restore would reject them anyway.
pub(crate) fn check_before_commit(
    scope: &PlacementScope,
    seq: u64,
    meta: &SnapshotMeta,
    stage: &Path,
    kind: crate::do_placement_store::SnapKind,
) -> Result<(), DoSnapOp> {
    check_before_commit_with_deadline(scope, seq, meta, stage, kind, None, None)
}

/// Issue #1307: the same check under an optional total deadline/cancel
/// flag. A pre-deploy snapshot must stop before it would outlive the
/// deploy's snapshot budget; it is never committed past that point.
pub(crate) fn check_before_commit_with_deadline(
    scope: &PlacementScope,
    seq: u64,
    meta: &SnapshotMeta,
    stage: &Path,
    kind: crate::do_placement_store::SnapKind,
    deadline: Option<std::time::Instant>,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Result<(), DoSnapOp> {
    use std::sync::atomic::Ordering;
    let cancelled = || cancel.is_some_and(|c| c.load(Ordering::SeqCst));
    let expired = || cancelled() || deadline.is_some_and(|d| std::time::Instant::now() >= d);
    if expired() {
        return Err(DoSnapOp::Timeout);
    }
    let kind_budget = match kind {
        crate::do_placement_store::SnapKind::Periodic => SNAP_INTEGRITY_BUDGET,
        crate::do_placement_store::SnapKind::Final => FINAL_INTEGRITY_BUDGET,
    };
    let budget = match deadline {
        Some(d) => kind_budget.min(d.saturating_duration_since(std::time::Instant::now())),
        None => kind_budget,
    };
    let count = |name: &'static str| {
        crate::metrics::registry().inc(name, &[("tenant", &scope.tenant)], 1.0);
    };
    match do_snap::check_staged_snapshot(meta, stage, budget) {
        Ok(do_snap::StagedCheck::Complete) => {
            if expired() {
                return Err(DoSnapOp::Timeout);
            }
            Ok(())
        }
        Ok(do_snap::StagedCheck::Unfinished) => {
            if expired() {
                return Err(DoSnapOp::Timeout);
            }
            count("of_host_do_snapshot_check_unfinished_total");
            tracing::warn!(
                tenant = %scope.tenant,
                worker = %scope.worker,
                class = %scope.class_key,
                seq,
                budget_s = budget.as_secs(),
                "do snapshot integrity check ran out of time; committing after the structural check only"
            );
            Ok(())
        }
        Err(SnapError::Corrupt(e)) => {
            if expired() {
                return Err(DoSnapOp::Timeout);
            }
            count("of_host_do_snapshot_damaged_total");
            tracing::error!(
                tenant = %scope.tenant,
                worker = %scope.worker,
                class = %scope.class_key,
                seq,
                error = %e,
                "do snapshot NOT committed: the local database is damaged; earlier snapshots are kept, operator action required"
            );
            Err(DoSnapOp::Damaged(e))
        }
        Err(e) => Err(DoSnapOp::Snap(e)),
    }
}
