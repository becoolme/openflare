//! Issue #1307: pre-deploy DO snapshot driver, pin listing and the
//! authenticated host admin restore operation.
//!
//! The snapshot runs while the old generation still serves (the
//! supervisor dispatches it off-actor before the serialized switch
//! opens). Each class is snapshotted under its old lease epoch; a
//! recent committed snapshot is reused by pinning it instead of
//! copying, and an older pin is reused when source-file hashes prove
//! the class unchanged. A fresh copy starts only above the configured
//! staging-volume free-space floor. Success pins the snapshot on the
//! placement record; failures, timeouts and low-disk skips return
//! results to the actor, which counts/logs them and either continues
//! (default) or keeps the old generation serving (strict).
//!
//! Restore is an explicit operator action: the chosen pinned snapshot is
//! restored only after the class is stopped and fenced, the replaced
//! directory is kept as a backup generation, and the replaced data's
//! WAL chain is detached from the restored baseline.

use crate::do_migration::admin::AdminState;
use crate::do_migration::{MigError, Migrator};
use crate::do_placement::{PlacementEpoch, PlacementError, PlacementScope};
use crate::do_placement_store::{ManifestDoPlacement, PreDeployPin, PreDeployPinPolicy, SnapRef};
use crate::supervisor::DoSnapCtx;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use serde::Deserialize;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

/// One class the incoming version keeps whose owning worker version
/// changed (or whose config digest differs on hand-built specs without
/// a relaunch context).
#[derive(Debug, Clone)]
pub struct PreDeployClassPlan {
    pub scope: PlacementScope,
    pub epoch: PlacementEpoch,
    pub replaced_version: String,
    pub version: String,
}

/// Outcome of one class's pre-deploy snapshot.
#[derive(Debug)]
pub enum PreDeployClassOutcome {
    Committed {
        snap: SnapRef,
    },
    Reused {
        snap: SnapRef,
    },
    /// The class never stored anything: workerd creates the class
    /// directory on the first object, so there is nothing to copy.
    Empty,
    /// The staging volume is below the configured free-space floor (or its
    /// free space cannot be measured), so no fresh copy starts. Reuse is
    /// attempted before this check, so this
    /// outcome means even the reuse path could not prove the class unchanged.
    SkippedLowDisk {
        free_bytes: Option<u64>,
        floor_bytes: u64,
    },
    Failed(String),
    Timeout,
}

#[derive(Debug)]
pub struct PreDeployClassResult {
    pub scope: PlacementScope,
    pub outcome: PreDeployClassOutcome,
    pub elapsed_ms: u64,
    /// Whether this attempt switched the class's WAL label with
    /// `on_snapshot_begin`; the actor folds the matching commit/failure
    /// WAL callback on the actor thread.
    pub wal_touched: bool,
}

impl PreDeployClassResult {
    pub fn is_failure(&self) -> bool {
        matches!(
            self.outcome,
            PreDeployClassOutcome::SkippedLowDisk { .. }
                | PreDeployClassOutcome::Failed(_)
                | PreDeployClassOutcome::Timeout
        )
    }
}

fn policy_from_ctx(ctx: &DoSnapCtx) -> PreDeployPinPolicy {
    PreDeployPinPolicy {
        keep: ctx.pre_deploy_keep.max(1),
        retention_ms: ctx.pre_deploy_retention_ms,
    }
}

#[cfg(unix)]
fn volume_free_bytes(path: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let mut cursor = Some(path);
    let mut existing = None;
    while let Some(p) = cursor {
        match p.try_exists() {
            Ok(true) => {
                existing = Some(p);
                break;
            }
            Ok(false) => cursor = p.parent(),
            // An unreadable existing path is not proof that the parent is on
            // the same volume (the path itself may be the data-volume mount).
            // Treat measurement as unavailable instead of charging the floor
            // to the wrong filesystem.
            Err(_) => return None,
        }
    }
    let path = existing?;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: `c_path` is a valid NUL-terminated path and `stat` points at
    // writable memory sized for `statvfs`; the return code is checked before
    // the structure is read.
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), stat.as_mut_ptr()) };
    if rc != 0 {
        return None;
    }
    // SAFETY: statvfs returned success, so the kernel initialized the struct.
    let stat = unsafe { stat.assume_init() };
    let fragment = if stat.f_frsize != 0 {
        stat.f_frsize
    } else {
        stat.f_bsize
    };
    // `fsblkcnt_t` is u32 on macOS and u64 on Linux, so the cast is only
    // redundant on some targets.
    #[allow(clippy::unnecessary_cast)]
    let available = stat.f_bavail as u64;
    available.checked_mul(fragment)
}

#[cfg(not(unix))]
fn volume_free_bytes(_path: &Path) -> Option<u64> {
    None
}

fn reuse_manifest(
    ctx: &DoSnapCtx,
    plan: &PreDeployClassPlan,
    snap: &SnapRef,
    why: &'static str,
) -> Option<of_sql::do_snap::SnapshotMeta> {
    let obj = match of_objstore::block_on_store(ctx.store.get(&snap.manifest_key)) {
        Ok(Some(obj)) => obj,
        Ok(None) => {
            tracing::warn!(
                tenant = %plan.scope.tenant,
                class = %plan.scope.class_key,
                "{why} manifest missing during pre-deploy reuse check; taking a fresh snapshot"
            );
            return None;
        }
        Err(e) => {
            tracing::warn!(
                tenant = %plan.scope.tenant,
                class = %plan.scope.class_key,
                %e,
                "{why} manifest unreadable during pre-deploy reuse check; taking a fresh snapshot"
            );
            return None;
        }
    };
    let meta: of_sql::do_snap::SnapshotMeta = match serde_json::from_slice(&obj.body) {
        Ok(meta) => meta,
        Err(e) => {
            tracing::warn!(
                tenant = %plan.scope.tenant,
                class = %plan.scope.class_key,
                %e,
                "{why} manifest corrupt during pre-deploy reuse check; taking a fresh snapshot"
            );
            return None;
        }
    };
    if let Err(e) = of_sql::do_snap::validate_snapshot_meta(&meta) {
        tracing::warn!(
            tenant = %plan.scope.tenant,
            class = %plan.scope.class_key,
            %e,
            "{why} manifest invalid during pre-deploy reuse check; taking a fresh snapshot"
        );
        return None;
    }
    (meta.epoch == snap.epoch && meta.seq == snap.seq).then_some(meta)
}

fn pin_snapshot(
    ctx: &DoSnapCtx,
    plan: &PreDeployClassPlan,
    snap: &SnapRef,
    policy: PreDeployPinPolicy,
) -> PreDeployClassOutcome {
    match ctx.placement.pin_committed_pre_deploy_snapshot(
        &plan.scope,
        plan.epoch,
        snap,
        &plan.replaced_version,
        &plan.version,
        policy,
    ) {
        Ok(()) => PreDeployClassOutcome::Reused { snap: snap.clone() },
        Err(e) => PreDeployClassOutcome::Failed(e.to_string()),
    }
}

fn record_class_bytes(scope: &PlacementScope, bytes: u64) {
    crate::metrics::registry().set(
        "of_host_do_snapshot_class_bytes",
        &[
            ("tenant", scope.tenant.as_str()),
            ("class", scope.class_key.as_str()),
        ],
        bytes as f64,
    );
}

fn record_pin_bytes(ctx: &DoSnapCtx, scope: &PlacementScope) {
    let Ok(Some(rec)) = ctx.placement.record(scope) else {
        return;
    };
    // Count every pin still present on the placement record, including an
    // expired one awaiting the next commit's pruning: its objects still occupy
    // snapshot storage until that pruning runs.
    let bytes = rec
        .pre_deploy_pins
        .iter()
        .fold(0u64, |sum, p| sum.saturating_add(p.snapshot.bytes));
    crate::metrics::registry().set(
        "of_host_do_pre_deploy_pin_bytes",
        &[
            ("tenant", scope.tenant.as_str()),
            ("class", scope.class_key.as_str()),
        ],
        bytes as f64,
    );
}

fn snapshot_one(
    ctx: &DoSnapCtx,
    plan: &PreDeployClassPlan,
    now_ms: u64,
    deadline: Instant,
    cancel: &AtomicBool,
) -> (PreDeployClassOutcome, bool) {
    if cancel.load(Ordering::SeqCst) || Instant::now() >= deadline {
        return (PreDeployClassOutcome::Timeout, false);
    }
    let policy = policy_from_ctx(ctx);
    let rec = match ctx.placement.record(&plan.scope) {
        Ok(Some(r)) => r,
        Ok(None) => {
            return (
                PreDeployClassOutcome::Failed("no placement record".into()),
                false,
            )
        }
        Err(e) => return (PreDeployClassOutcome::Failed(e.to_string()), false),
    };
    if rec.epoch != plan.epoch.0 || rec.holder != ctx.placement.holder() {
        return (
            PreDeployClassOutcome::Failed(format!(
                "placement record moved before snapshot (epoch {}, holder {})",
                rec.epoch,
                if rec.holder.is_empty() {
                    "fenced"
                } else {
                    "foreign"
                }
            )),
            false,
        );
    }
    // Only a class without any committed snapshot counts as unused. A
    // missing directory for a class that had data stays a failure.
    if rec.snapshot.is_none() && matches!(plan.scope.class_dir.try_exists(), Ok(false)) {
        return (PreDeployClassOutcome::Empty, false);
    }
    if let Some(cur) = &rec.snapshot {
        record_class_bytes(&plan.scope, cur.bytes);
    }
    let reuse_window = ctx.pre_deploy_reuse_ms;
    if reuse_window > 0 {
        // Preserve the original rapid-deploy rule: a verified snapshot inside
        // the time window is pinned without proving the live files unchanged.
        if let Some(cur) = &rec.snapshot {
            let fresh = now_ms.saturating_sub(cur.at_ms) <= reuse_window;
            if fresh && reuse_manifest(ctx, plan, cur, "recent snapshot").is_some() {
                if cancel.load(Ordering::SeqCst) || Instant::now() >= deadline {
                    return (PreDeployClassOutcome::Timeout, false);
                }
                return (pin_snapshot(ctx, plan, cur, policy), false);
            }
        }
        // Outside that window, reuse is still safe when the newest pin's
        // source fingerprints prove the complete live file set is unchanged.
        // The hashes cover data-bearing SQLite sidecars too; any missing mark,
        // extra file, read error or write falls through to a full snapshot.
        if let Some(pin) = rec
            .pre_deploy_pins
            .iter()
            .rev()
            .find(|p| p.expires_at_ms > now_ms)
        {
            let snap = pin.snapshot.clone();
            if let Some(meta) = reuse_manifest(ctx, plan, &snap, "pinned snapshot") {
                let unchanged = crate::do_snapshot::source_matches_marks(
                    &plan.scope.class_dir,
                    &meta,
                    Some(deadline),
                    Some(cancel),
                );
                if unchanged {
                    if cancel.load(Ordering::SeqCst) || Instant::now() >= deadline {
                        return (PreDeployClassOutcome::Timeout, false);
                    }
                    return (pin_snapshot(ctx, plan, &snap, policy), false);
                }
            }
        }
    }
    let floor = ctx.pre_deploy_free_floor_bytes;
    if floor > 0 {
        let free_bytes = volume_free_bytes(&ctx.tmp_root);
        let below_floor = match free_bytes {
            Some(free) => free < floor,
            None => true,
        };
        if below_floor {
            return (
                PreDeployClassOutcome::SkippedLowDisk {
                    free_bytes,
                    floor_bytes: floor,
                },
                false,
            );
        }
    }
    let seq = match &rec.snapshot {
        Some(cur) if cur.epoch == rec.epoch && cur.seq >= now_ms => cur.seq.saturating_add(1),
        _ => now_ms,
    };
    if cancel.load(Ordering::SeqCst) || Instant::now() >= deadline {
        return (PreDeployClassOutcome::Timeout, false);
    }
    let wal_started = if let Some(wal) = &ctx.wal {
        wal.on_snapshot_begin(&plan.scope.class_key, seq);
        true
    } else {
        false
    };
    let image_hook: Option<std::sync::Arc<dyn Fn() + Send + Sync>> = ctx.wal.as_ref().map(|w| {
        let key = plan.scope.class_key.clone();
        let w = w.clone();
        std::sync::Arc::new(move || w.on_snapshot_image_taken(&key, seq))
            as std::sync::Arc<dyn Fn() + Send + Sync>
    });
    let res = crate::do_snapshot::upload_snapshot_pre_deploy(
        &ctx.store,
        &ctx.placement,
        &plan.scope,
        plan.epoch,
        seq,
        &ctx.tmp_root,
        deadline,
        cancel,
        &plan.replaced_version,
        &plan.version,
        policy,
        image_hook
            .as_ref()
            .map(|f| f.as_ref() as &(dyn Fn() + Send + Sync)),
    );
    let outcome = match res {
        Ok(snap) => {
            record_class_bytes(&plan.scope, snap.bytes);
            PreDeployClassOutcome::Committed { snap }
        }
        Err(crate::do_snapshot::DoSnapOp::Timeout) => PreDeployClassOutcome::Timeout,
        Err(e) => PreDeployClassOutcome::Failed(e.to_string()),
    };
    (outcome, wal_started)
}

/// Run all class snapshots sequentially on the caller's blocking thread.
/// The overall deadline bounds the step: once passed, remaining classes
/// are reported as timed out without touching the store.
pub fn run_pre_deploy_snapshots(
    ctx: &DoSnapCtx,
    plans: &[PreDeployClassPlan],
    deadline: Instant,
    cancel: &AtomicBool,
) -> Vec<PreDeployClassResult> {
    let mut out = Vec::with_capacity(plans.len());
    for plan in plans {
        let t0 = Instant::now();
        let (outcome, wal_touched) = if Instant::now() >= deadline || cancel.load(Ordering::SeqCst)
        {
            (PreDeployClassOutcome::Timeout, false)
        } else {
            snapshot_one(ctx, plan, ctx.placement.now_ms(), deadline, cancel)
        };
        record_pin_bytes(ctx, &plan.scope);
        out.push(PreDeployClassResult {
            scope: plan.scope.clone(),
            outcome,
            elapsed_ms: t0.elapsed().as_millis() as u64,
            wal_touched,
        });
    }
    out
}

/// A listed pre-deploy pin with the write-time loss estimate
/// (`now - snapshot_at_ms`) an operator sees before confirming restore.
#[derive(Debug, Clone)]
pub struct PreDeployPinView {
    pub pin: PreDeployPin,
    pub writes_lost_ms: u64,
}

pub fn list_pre_deploy_snapshots(
    placement: &ManifestDoPlacement,
    scope: &PlacementScope,
) -> Result<Vec<PreDeployPinView>, PlacementError> {
    let now = placement.now_ms();
    let pins = placement.pre_deploy_pins(scope)?;
    Ok(pins
        .into_iter()
        .rev()
        .map(|pin| PreDeployPinView {
            writes_lost_ms: now.saturating_sub(pin.snapshot.at_ms),
            pin,
        })
        .collect())
}

/// Outcome of a successful pre-deploy restore.
#[derive(Debug)]
pub struct PreDeployRestoreOutcome {
    pub restored: SnapRef,
    pub replaced_version: String,
    pub version: String,
    pub writes_lost_ms: u64,
    pub fenced_epoch: u64,
    pub resumed_epoch: Option<u64>,
}

/// Restore the pinned pre-deploy snapshot `(epoch, seq)` for `scope`.
///
/// The class is fenced first (dead-marker reserved for `reserved_for`)
/// and the local writer is frozen/awaited dead via `alive` before the
/// class directory is replaced. The replaced directory is kept as a
/// rotated backup generation by the shared restore placement path; the
/// restored directory contains only snapshot files. The placement record
/// then points at the restored snapshot with `writer_epoch = 0`, so the
/// replaced data's WAL chain can never be adopted, and the fence is
/// released/re-acquired for the local actor to resume.
pub fn restore_pre_deploy_snapshot(
    migrator: &Migrator,
    scope: &PlacementScope,
    epoch: u64,
    seq: u64,
    reserved_for: &str,
    alive: impl FnMut() -> bool,
    freeze_notify: impl FnOnce(),
) -> Result<PreDeployRestoreOutcome, MigError> {
    let rec = migrator
        .placement
        .record(scope)
        .map_err(MigError::Placement)?
        .ok_or_else(|| MigError::Precondition("no placement record".into()))?;
    let now = migrator.placement.now_ms();
    let pin = rec
        .pre_deploy_pins
        .iter()
        .find(|p| p.snapshot.epoch == epoch && p.snapshot.seq == seq)
        .cloned()
        .ok_or_else(|| {
            MigError::Precondition("no pinned pre-deploy snapshot at epoch/seq".into())
        })?;
    if pin.expires_at_ms <= now {
        return Err(MigError::Precondition(
            "pre-deploy snapshot pin expired".into(),
        ));
    }
    if !rec.holder.is_empty() && rec.holder != migrator.placement.holder() {
        return Err(MigError::Precondition(
            "class is held by another host; fence or stop it first".into(),
        ));
    }
    if rec.holder.is_empty()
        && rec.reserve_until_ms > now
        && rec
            .reserved_for
            .as_deref()
            .is_some_and(|t| t != reserved_for)
    {
        return Err(MigError::Precondition(
            "class is reserved for another operation".into(),
        ));
    }
    let writes_lost_ms = now.saturating_sub(pin.snapshot.at_ms);
    let fenced_epoch = rec.epoch;
    migrator
        .placement
        .fence_for_migration(
            scope,
            PlacementEpoch(fenced_epoch),
            reserved_for,
            migrator.reserve_ms,
        )
        .map_err(MigError::Placement)?;
    let t0 = Instant::now();
    let drive = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut alive = alive;
        freeze_notify();
        migrator.wait_writer_dead(&mut alive, t0 + migrator.stage_timeout)?;
        if let Some(parent) = scope.class_dir.parent() {
            let replay_tmp = parent.join(format!(
                "{}{}",
                scope.class_key,
                crate::do_placement::WAL_REPLAY_STAGE_SUFFIX
            ));
            let _ = std::fs::remove_dir_all(replay_tmp);
        }
        let deadline = t0 + migrator.stage_timeout;
        crate::do_snapshot::restore_snapshot_forced(
            &migrator.store,
            &pin.snapshot,
            scope,
            Some(deadline),
        )
        .map_err(MigError::Snap)?;
        // Only after the replaced dir is safely staged and placed do we
        // drop any old replay-pending marker; a failed restore leaves the
        // previous dir and its marker untouched for the rollback retry.
        crate::do_snapshot::clear_replay_pending(scope)
            .map_err(|e| MigError::Snap(crate::do_snapshot::DoSnapOp::Io(e)))?;
        migrator
            .placement
            .commit_restored_snapshot(scope, fenced_epoch, pin.snapshot.clone())
            .map_err(MigError::Placement)?;
        let lease = migrator.rollback_source(scope, fenced_epoch, reserved_for)?;
        Ok::<PreDeployRestoreOutcome, MigError>(PreDeployRestoreOutcome {
            restored: pin.snapshot.clone(),
            replaced_version: pin.replaced_version.clone(),
            version: pin.version.clone(),
            writes_lost_ms,
            fenced_epoch,
            resumed_epoch: Some(lease.epoch.0),
        })
    }));
    match drive {
        Ok(Ok(out)) => Ok(out),
        Ok(Err(e)) => {
            migrator.rollback_after_failed_migration(
                scope,
                fenced_epoch,
                reserved_for,
                &e.to_string(),
            );
            Err(e)
        }
        Err(payload) => {
            migrator.rollback_after_failed_migration(
                scope,
                fenced_epoch,
                reserved_for,
                "panic in pre-deploy restore drive after fence",
            );
            std::panic::resume_unwind(payload);
        }
    }
}

// ---- authenticated host admin HTTP operations (loopback control listener) ----

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreDeployListReq {
    pub tenant_id: String,
    pub worker_id: String,
    pub unique_key: String,
}

/// `POST /v1/do/pre-deploy-snapshots` — list a class's active pinned
/// pre-deploy snapshots with their write-loss estimate. Same loopback
/// control-listener trust model as `/v1/do/migrate`.
pub async fn admin_list_pre_deploy(
    State(st): State<AdminState>,
    Json(req): Json<PreDeployListReq>,
) -> impl IntoResponse {
    let scope = match crate::do_migration::admin::resolve_scope(
        &st,
        &req.tenant_id,
        &req.worker_id,
        &req.unique_key,
    ) {
        Ok(s) => s,
        Err((code, body)) => return (code, Json(body)).into_response(),
    };
    let placement = st.migrator.placement.clone();
    let outcome = tokio::task::spawn_blocking(move || {
        let views = list_pre_deploy_snapshots(&placement, &scope)?;
        let now = placement.now_ms();
        Ok::<_, PlacementError>((views, now))
    })
    .await;
    match outcome {
        Ok(Ok((views, now))) => {
            let snapshots: Vec<serde_json::Value> = views
                .into_iter()
                .map(|v| {
                    let p = v.pin;
                    serde_json::json!({
                        "epoch": p.snapshot.epoch,
                        "seq": p.snapshot.seq,
                        "manifest": p.snapshot.manifest_key,
                        "files": p.snapshot.files,
                        "bytes": p.snapshot.bytes,
                        "snapshotAtMs": p.snapshot.at_ms,
                        "pinnedAtMs": p.pinned_at_ms,
                        "expiresAtMs": p.expires_at_ms,
                        "replacedVersion": p.replaced_version,
                        "version": p.version,
                        "writesLostMs": v.writes_lost_ms,
                        "writesLostMsAtMs": now,
                    })
                })
                .collect();
            (
                StatusCode::OK,
                Json(serde_json::json!({"ok": true, "snapshots": snapshots})),
            )
                .into_response()
        }
        Ok(Err(e)) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreDeployRestoreReq {
    pub tenant_id: String,
    pub worker_id: String,
    pub unique_key: String,
    pub epoch: u64,
    pub seq: u64,
    #[serde(default)]
    pub confirm: bool,
}

enum RestoreDrive {
    NeedsConfirm {
        writes_lost_ms: u64,
        snapshot_at_ms: u64,
        replaced_version: String,
        version: String,
    },
    Done(PreDeployRestoreOutcome),
}

/// `POST /v1/do/pre-deploy-restore` — restore a chosen pinned pre-deploy
/// snapshot. Requires explicit `confirm: true`; without it the response
/// reports how much write time would be lost. The class is stopped,
/// fenced, the chosen snapshot restored, and the old directory kept as a
/// backup generation.
pub async fn admin_restore_pre_deploy(
    State(st): State<AdminState>,
    Json(req): Json<PreDeployRestoreReq>,
) -> impl IntoResponse {
    let scope = match crate::do_migration::admin::resolve_scope(
        &st,
        &req.tenant_id,
        &req.worker_id,
        &req.unique_key,
    ) {
        Ok(s) => s,
        Err((code, body)) => return (code, Json(body)).into_response(),
    };
    let migrator = st.migrator.clone();
    let registry = st.registry.clone();
    let rt = registry.get(&req.tenant_id);
    let tenant = req.tenant_id.clone();
    let resp_tenant = tenant.clone();
    let worker = req.worker_id.clone();
    let key = req.unique_key.clone();
    let freeze_key = key.clone();
    let epoch = req.epoch;
    let seq = req.seq;
    let confirm = req.confirm;
    let reserved_for = format!("{}:restore", migrator.placement.holder());
    let started = Instant::now();
    let outcome = tokio::task::spawn_blocking(move || {
        // Precondition/confirmation read before any fence or freeze.
        let rec = migrator
            .placement
            .record(&scope)
            .map_err(MigError::Placement)?
            .ok_or_else(|| MigError::Precondition("no placement record".into()))?;
        let now = migrator.placement.now_ms();
        let pin = rec
            .pre_deploy_pins
            .iter()
            .find(|p| p.snapshot.epoch == epoch && p.snapshot.seq == seq)
            .cloned()
            .ok_or_else(|| {
                MigError::Precondition("no pinned pre-deploy snapshot at epoch/seq".into())
            })?;
        if pin.expires_at_ms <= now {
            return Err(MigError::Precondition(
                "pre-deploy snapshot pin expired".into(),
            ));
        }
        if !confirm {
            return Ok(RestoreDrive::NeedsConfirm {
                writes_lost_ms: now.saturating_sub(pin.snapshot.at_ms),
                snapshot_at_ms: pin.snapshot.at_ms,
                replaced_version: pin.replaced_version,
                version: pin.version,
            });
        }
        let out = {
            let registry = registry.clone();
            let tenant2 = tenant.clone();
            let freeze_rt = rt.clone();
            restore_pre_deploy_snapshot(
                &migrator,
                &scope,
                epoch,
                seq,
                &reserved_for,
                move || {
                    registry
                        .get(&tenant2)
                        .map(|r| r.active_pid() != 0)
                        .unwrap_or(false)
                },
                move || {
                    if let Some(rt) = freeze_rt {
                        rt.request_do_freeze(freeze_key);
                    }
                },
            )
            .map(|mut out| {
                // The restore drive already re-acquired the next epoch;
                // record its real value for the response.
                out.resumed_epoch = migrator
                    .placement
                    .record(&scope)
                    .ok()
                    .flatten()
                    .map(|r| r.epoch);
                out
            })?
        };
        Ok(RestoreDrive::Done(out))
    })
    .await;
    let outcome = match outcome {
        Ok(r) => r,
        Err(e) => Err(MigError::Precondition(format!("join: {e}"))),
    };
    match outcome {
        Ok(RestoreDrive::NeedsConfirm {
            writes_lost_ms,
            snapshot_at_ms,
            replaced_version,
            version,
        }) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "confirmation required",
                "confirmationRequired": true,
                "writesLostMs": writes_lost_ms,
                "snapshotAtMs": snapshot_at_ms,
                "replacedVersion": replaced_version,
                "version": version,
            })),
        )
            .into_response(),
        Ok(RestoreDrive::Done(out)) => {
            crate::metrics::registry().inc(
                "of_host_do_pre_deploy_restores_total",
                &[("tenant", resp_tenant.as_str()), ("outcome", "ok")],
                1.0,
            );
            crate::metrics::registry().observe(
                "of_host_do_pre_deploy_restore_seconds",
                &[("tenant", resp_tenant.as_str())],
                started.elapsed().as_secs_f64(),
            );
            tracing::warn!(
                tenant = %resp_tenant,
                worker = %worker,
                class = %key,
                epoch = out.restored.epoch,
                seq = out.restored.seq,
                writes_lost_ms = out.writes_lost_ms,
                replaced_version = %out.replaced_version,
                restored_version = %out.version,
                "do pre-deploy snapshot RESTORED by admin (old dir kept as backup generation; WAL chain detached)"
            );
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "ok": true,
                    "epoch": out.restored.epoch,
                    "seq": out.restored.seq,
                    "manifest": out.restored.manifest_key,
                    "writesLostMs": out.writes_lost_ms,
                    "replacedVersion": out.replaced_version,
                    "version": out.version,
                    "fencedEpoch": out.fenced_epoch,
                    "resumedEpoch": out.resumed_epoch,
                    "backupKept": true,
                })),
            )
                .into_response()
        }
        Err(MigError::Precondition(msg)) => {
            crate::metrics::registry().inc(
                "of_host_do_pre_deploy_restores_total",
                &[
                    ("tenant", resp_tenant.as_str()),
                    ("outcome", "precondition"),
                ],
                1.0,
            );
            (
                StatusCode::CONFLICT,
                Json(serde_json::json!({"error": msg})),
            )
                .into_response()
        }
        Err(e) => {
            crate::metrics::registry().inc(
                "of_host_do_pre_deploy_restores_total",
                &[("tenant", resp_tenant.as_str()), ("outcome", "failed")],
                1.0,
            );
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({"error": e.to_string()})),
            )
                .into_response()
        }
    }
}
