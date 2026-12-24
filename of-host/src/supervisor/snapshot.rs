//! Off-actor departing `Final` snapshot upload, snapshot flight slots, and final-pending markers.

use super::*;

/// Issue #1019: the departing-`Final` upload that used to run
/// synchronously on the supervisor actor (full scratch copy +
/// object-store puts + manifest commit), now executed on a
/// `spawn_blocking` thread. `held` selects the commit flavor
/// exactly as the old inline retry did: CAS commit while we still
/// hold the lease, fenced commit once the epoch has moved on.
/// A missing/empty source dir uploads the honest 0-file `Final`
/// from a staged empty dir (never clobbering a real baseline is
/// the CALLER's classification, done before dispatch). The WAL
/// tail flush runs here too — also previously on-actor.
pub(super) fn departing_final_upload(
    snap: &DoSnapCtx,
    scope: &crate::do_placement::PlacementScope,
    epoch: u64,
    seq: u64,
    held: bool,
) -> Result<u64, String> {
    if let Some(wal) = &snap.wal {
        wal.flush(scope);
    }
    let mut staged_scope: Option<crate::do_placement::PlacementScope> = None;
    if !crate::do_transfer::dir_nonempty(&scope.class_dir) {
        let staged = snap
            .tmp_root
            .join(format!("empty-{}-{epoch}", scope.class_key));
        let _ = std::fs::remove_dir_all(&staged);
        std::fs::create_dir_all(&staged).map_err(|e| e.to_string())?;
        let mut s = scope.clone();
        s.class_dir = staged;
        staged_scope = Some(s);
    }
    let upload_scope = staged_scope.as_ref().unwrap_or(scope);
    let result = if held {
        crate::do_snapshot::upload_snapshot(
            &snap.store,
            &snap.placement,
            upload_scope,
            crate::do_placement::PlacementEpoch(epoch),
            seq,
            &snap.tmp_root,
            crate::do_placement_store::SnapKind::Final,
            None, // Final adopts no chain — no anchor
        )
        .map(|r| r.bytes)
        .map_err(|e| e.to_string())
    } else {
        let migrator = crate::do_migration::Migrator {
            store: snap.store.clone(),
            placement: snap.placement.clone(),
            tmp_root: snap.tmp_root.clone(),
            stage_timeout: Duration::from_secs(30),
            reserve_ms: 0,
            poll: Duration::from_millis(50),
            wal_replay_max_bytes: 1 << 30,
        };
        migrator
            .snapshot_commit(
                upload_scope,
                epoch,
                seq,
                crate::do_placement_store::SnapKind::Final,
            )
            .map(|r| r.bytes)
            .map_err(|e| e.to_string())
    };
    if let Some(s) = &staged_scope {
        let _ = std::fs::remove_dir_all(&s.class_dir);
    }
    result
}

/// Issue #422: one periodic snapshot running off the actor. At
/// most one flight per actor (like the probe slots): additional
/// due classes stay due and dispatch when the flight lands.
pub(super) struct DoSnapFlight {
    pub(super) seq: u64,
    pub(super) class_key: String,
    pub(super) started_at: Instant,
    pub(super) task: Option<tokio::task::JoinHandle<()>>,
    /// Set once the flight outlived `DO_SNAP_FLIGHT_TIMEOUT` and the
    /// stuck warning was emitted (warn once, not every tick).
    pub(super) stuck_warned: bool,
}

/// Issue #1019: one departing-class `Final` snapshot running off
/// the actor. At most one flight per actor: other due departing
/// entries wait (their leases stay held + renewed) and dispatch
/// when the flight lands. The upload itself (full scratch copy +
/// object puts + manifest commit) previously ran synchronously on
/// the actor, stalling lease renewals and drain deadlines.
pub(super) struct DepartingSnapFlight {
    pub(super) seq: u64,
    pub(super) pair: (String, String),
    /// Epoch of the pending entry this flight uploads for: the fold
    /// applies a result only to that same entry.
    pub(super) epoch: u64,
    pub(super) started_at: Instant,
    pub(super) task: Option<tokio::task::JoinHandle<()>>,
    pub(super) stuck_warned: bool,
}

/// DO1-r2: on-disk persistence for `departing_snap_pending` — a
/// `<key>.final-snap-pending` file in the source worker dir records
/// `epoch` (and `transfer` flag) so a restarted host re-seeds the
/// bounded retry AND the sweep keeps the dir until a baseline lands.
pub const FINAL_PENDING_SUFFIX: &str = ".final-snap-pending";

fn final_pending_path(scope: &crate::do_placement::PlacementScope) -> std::path::PathBuf {
    scope
        .class_dir
        .parent()
        .map(|w| w.join(format!("{}{FINAL_PENDING_SUFFIX}", scope.class_key)))
        .unwrap_or_else(|| scope.class_dir.join(format!("{FINAL_PENDING_SUFFIX}")))
}

pub(super) fn mark_final_pending(
    scope: &crate::do_placement::PlacementScope,
    epoch: u64,
    is_transfer: bool,
) {
    let body = format!(
        "{epoch} {}",
        if is_transfer { "transfer" } else { "delete" }
    );
    let _ = std::fs::write(final_pending_path(scope), body);
}

pub(super) fn clear_final_pending(scope: &crate::do_placement::PlacementScope) {
    let _ = std::fs::remove_file(final_pending_path(scope));
}
