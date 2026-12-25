//! Issue #1307: pre-deploy snapshots. The upload path carries a total
//! deadline and cancellation flag so a slow copy cannot block a deploy
//! past its budget, and commits its pre-deploy pin in the same CAS as
//! the snapshot baseline. The forced restore path replaces a live class
//! directory for the authenticated admin rollback operation, keeping
//! the replaced directory as the usual backup generation and placing
//! only the snapshot files (no old WAL sidecars).

use super::{serr, DoSnapOp};
use crate::do_placement::{PlacementEpoch, PlacementError, PlacementScope};
use crate::do_placement_store::{
    snap_file_key, snap_manifest_key, ManifestDoPlacement, PreDeployPinPolicy, SnapKind, SnapRef,
};
use of_objstore::ObjectStore;
use of_sql::do_snap::{self, SnapError, SnapshotMeta};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn remaining(deadline: Instant, cancel: &AtomicBool) -> Result<Duration, DoSnapOp> {
    if cancel.load(Ordering::SeqCst) {
        return Err(DoSnapOp::Timeout);
    }
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(DoSnapOp::Timeout);
    }
    Ok(left)
}

fn snap_err(e: SnapError) -> DoSnapOp {
    match e {
        SnapError::Timeout(_) => DoSnapOp::Timeout,
        other => DoSnapOp::Snap(other),
    }
}

/// Snapshot a class while the old generation is still serving and commit
/// the snapshot together with its pre-deploy pin. `deadline` bounds the
/// whole copy/check/upload/commit; `cancel` is the actor's supersede/stop
/// signal. The caller owns WAL snapshot begin/commit hooks.
#[allow(clippy::too_many_arguments)]
pub fn upload_snapshot_pre_deploy(
    store: &Arc<dyn ObjectStore>,
    placement: &ManifestDoPlacement,
    scope: &PlacementScope,
    epoch: PlacementEpoch,
    seq: u64,
    tmp_root: &Path,
    deadline: Instant,
    cancel: &AtomicBool,
    replaced_version: &str,
    version: &str,
    policy: PreDeployPinPolicy,
    image_hook: Option<&(dyn Fn() + Send + Sync)>,
) -> Result<SnapRef, DoSnapOp> {
    static STAGE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let stage_n = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let stage = tmp_root.join(format!(
        "predeploy-{}-{seq}-{}-{stage_n}",
        scope.class_key,
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&stage);
    let res = upload_staged(
        store,
        placement,
        scope,
        epoch,
        seq,
        &stage,
        deadline,
        cancel,
        replaced_version,
        version,
        policy,
        image_hook,
    );
    let _ = std::fs::remove_dir_all(&stage);
    res
}

#[allow(clippy::too_many_arguments)]
fn upload_staged(
    store: &Arc<dyn ObjectStore>,
    placement: &ManifestDoPlacement,
    scope: &PlacementScope,
    epoch: PlacementEpoch,
    seq: u64,
    stage: &Path,
    deadline: Instant,
    cancel: &AtomicBool,
    replaced_version: &str,
    version: &str,
    policy: PreDeployPinPolicy,
    image_hook: Option<&(dyn Fn() + Send + Sync)>,
) -> Result<SnapRef, DoSnapOp> {
    let before_marks =
        super::source_marks::capture_source_marks(&scope.class_dir, Some(deadline), Some(cancel));
    let left = remaining(deadline, cancel)?;
    let backup_budget = of_sql::do_snap::SNAP_BACKUP_DEADLINE.min(left);
    let mut meta = do_snap::snapshot_dir_with_deadline(
        &scope.class_dir,
        stage,
        epoch.0,
        seq,
        backup_budget,
        left,
    )
    .map_err(snap_err)?;
    if let Some(h) = image_hook {
        h();
    }
    // Reuse marks are attached only when the live physical state is the same
    // before and after the image. Otherwise a write during the copy could be
    // fingerprinted without being present in the snapshot image. A missing
    // mark only preserves the old copy behavior.
    super::source_marks::attach_source_marks(
        &scope.class_dir,
        &mut meta,
        before_marks,
        Some(deadline),
        Some(cancel),
    );
    remaining(deadline, cancel)?;
    crate::do_snapshot_check::check_before_commit_with_deadline(
        scope,
        seq,
        &meta,
        stage,
        SnapKind::Periodic,
        Some(deadline),
        Some(cancel),
    )?;
    for f in &meta.files {
        remaining(deadline, cancel)?;
        let src = stage.join(&f.path);
        let key = snap_file_key(&scope.class_key, epoch.0, seq, &f.path);
        let out = of_objstore::block_on_store(store.put_file(&key, &src, false)).map_err(serr)?;
        if out.len != f.size {
            return Err(DoSnapOp::Corrupt(format!(
                "staged {} is {} bytes, manifest says {}",
                f.path, out.len, f.size
            )));
        }
    }
    remaining(deadline, cancel)?;
    let mkey = snap_manifest_key(&scope.class_key, epoch.0, seq);
    let mbody = serde_json::to_vec(&meta).map_err(|e| DoSnapOp::Io(std::io::Error::other(e)))?;
    of_objstore::block_on_store(store.put(&mkey, &mbody)).map_err(serr)?;
    remaining(deadline, cancel)?;
    let snap = SnapRef {
        manifest_key: mkey,
        epoch: epoch.0,
        seq,
        files: meta.files.len() as u32,
        bytes: meta.files.iter().map(|f| f.size).sum(),
        at_ms: meta.created_ms,
        kind: SnapKind::Periodic,
    };
    placement
        .commit_snapshot_with_pre_deploy_pin(
            scope,
            epoch,
            snap.clone(),
            replaced_version,
            version,
            policy,
        )
        .map_err(|e| match e {
            PlacementError::Fenced { .. } => DoSnapOp::Fenced,
            _ => DoSnapOp::Store(e.to_string()),
        })?;
    Ok(snap)
}

/// Replace `scope.class_dir` unconditionally with the chosen snapshot
/// (admin rollback). The existing directory is renamed to a rotated
/// `.replaced-bak` generation by the shared restore placement path; only
/// the snapshot files land in the restored directory (no old `-wal` /
/// `-shm` sidecars).
pub fn restore_snapshot_forced(
    store: &Arc<dyn ObjectStore>,
    snap: &SnapRef,
    scope: &PlacementScope,
    deadline: Option<Instant>,
) -> Result<(), DoSnapOp> {
    let obj = of_objstore::block_on_store(store.get(&snap.manifest_key))
        .map_err(serr)?
        .ok_or_else(|| DoSnapOp::Corrupt("manifest object missing".into()))?;
    let meta: SnapshotMeta = serde_json::from_slice(&obj.body)
        .map_err(|e| DoSnapOp::Corrupt(format!("manifest parse: {e}")))?;
    if meta.epoch != snap.epoch || meta.seq != snap.seq {
        return Err(DoSnapOp::Corrupt("manifest epoch/seq mismatch".into()));
    }
    do_snap::validate_snapshot_meta(&meta).map_err(DoSnapOp::Snap)?;
    let stage = scope
        .class_dir
        .with_extension(crate::do_placement::RESTORE_STAGE_SUFFIX.trim_start_matches('.'));
    let _ = std::fs::remove_dir_all(&stage);
    std::fs::create_dir_all(&stage).map_err(DoSnapOp::Io)?;
    let local_nonempty = scope.class_dir.exists();
    let res = super::stage_and_place(
        store,
        snap,
        scope,
        &meta,
        &stage,
        local_nonempty,
        None,
        deadline,
    );
    let _ = std::fs::remove_dir_all(&stage);
    res.map(|_| ())
}
