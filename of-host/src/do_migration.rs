//! P3c-2: frozen cross-cell DO class migration (§6.4 state machine).
//!
//! Source-side coordinator — runs on the pod currently holding the
//! class. Stages (each bounded + retried by the caller's deadline):
//!
//! ```text
//!   read record ──fence──▶ dead-marker(epoch N)      [writers ≤N fenced]
//!        │                wait writer-dead            [registry pid==0]
//!        │                final snapshot → upload     [do/{key}/{N}/snap-*]
//!        │                commit_snapshot_fenced      [manifest N gets ref]
//!        ▼                                         
//!   target cell's OWN converge acquires epoch N+1 → restores the ref
//!   → cutover by desired assignment. Rollback = source re-acquires.
//! ```
//!
//! Safety: after `fence` CAS-commits, NO cell can hold epoch ≤N —
//! the old writer's next renew fails → the supervisor kills it inside
//! `kill_margin_ms` (bounded stop-write window). The final snapshot
//! is taken only after the local writer is confirmed dead, so no
//! committed write is ever lost. If any stage fails BEFORE commit,
//! the source re-acquires (epoch N+1, local data intact) and keeps
//! serving — never a false success, never dual-write.
//!
//! Idempotency: `(uniqueKey, targetEpoch)` — re-driving a completed
//! fence/snapshot for the same epoch is a no-op; a DIFFERENT target
//! epoch is a fresh migration.

use crate::do_placement::{DoPlacement, PlacementEpoch, PlacementError, PlacementScope};
use crate::do_placement_store::{holder_cell, holder_in_cell, ManifestDoPlacement, SnapRef};
use crate::do_snapshot::DoSnapOp;
use of_objstore::ObjectStore;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug)]
pub enum MigError {
    Placement(PlacementError),
    Snap(DoSnapOp),
    /// Bounded wait exceeded — stage did not complete in time.
    Timeout(&'static str),
    /// Caller-supplied coordinates don't match the manifest.
    Precondition(String),
}
impl std::fmt::Display for MigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Placement(e) => write!(f, "placement: {e}"),
            Self::Snap(e) => write!(f, "snapshot: {e}"),
            Self::Timeout(s) => write!(f, "timeout: {s}"),
            Self::Precondition(s) => write!(f, "precondition: {s}"),
        }
    }
}
impl std::error::Error for MigError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigStage {
    Fenced,
    WriterStopped,
    SnapshotUploaded,
    Committed,
    /// Migration object finalized — target cutover is the
    /// control-plane's desired-assignment change (out of band).
    Done,
}

#[derive(Debug)]
pub struct MigrationOutcome {
    pub stage: MigStage,
    pub fenced_epoch: u64,
    pub snapshot: Option<SnapRef>,
    /// Elapsed since the fence — the class's stop-write window.
    pub freeze_ms: u64,
}

/// Staging dir for one migration snapshot attempt. `seq` is
/// wall-clock milliseconds, so two concurrent drives for the same
/// class can land in the same millisecond — the stage name must
/// therefore carry a process-unique counter (and pid, in case the
/// tmp root is ever shared across processes), mirroring
/// `do_snapshot::upload_snapshot`. Without it the drives share one
/// stage dir and each `remove_dir_all` deletes the other's files
/// mid-snapshot/upload.
fn migration_stage_path(tmp_root: &Path, class_key: &str, seq: u64) -> PathBuf {
    static STAGE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let stage_n = STAGE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    tmp_root.join(format!(
        "mig-{class_key}-{seq}-{}-{stage_n}",
        std::process::id()
    ))
}

/// Source-side frozen-migration driver.
pub struct Migrator {
    pub store: Arc<dyn ObjectStore>,
    pub placement: Arc<ManifestDoPlacement>,
    /// Staging dir root for snapshots.
    pub tmp_root: PathBuf,
    /// Per-stage deadline — MUST be derived from the lease params
    /// (`lease_ms + 2*margin`): the cross-cell stop-write bound is
    /// "time until the fenced writer's next renew + kill margin",
    /// i.e. one renewal cadence plus shutdown — never a magic number.
    pub stage_timeout: Duration,
    /// Reservation window on the fenced dead-marker (ms) — bounds the
    /// source-outage; expiry auto-releases so a crashed coordinator
    /// can't wedge the class.
    pub reserve_ms: u64,
    /// Poll cadence for writer-death.
    pub poll: Duration,
    /// Byte bound shared by restore and cold single-object export when
    /// decoding uploaded WAL chains.
    pub wal_replay_max_bytes: u64,
}

impl Migrator {
    /// Stage 1 — fence + RESERVE the current manifest epoch for
    /// `reserved_for` (P3c-2-r1). Idempotent for `(uniqueKey, epoch)`
    /// when the record is already a reserved dead-marker at that
    /// epoch. Without the reservation a fenced source's respawn wins
    /// the next `acquire` — breaking `commit_snapshot_fenced` or
    /// splitting the class across cells. `reserve_ms` bounds the
    /// reservation: expiry auto-releases so an abandoned migration
    /// can never wedge the class.
    pub fn fence(&self, scope: &PlacementScope, reserved_for: &str) -> Result<u64, MigError> {
        let rec = self
            .placement
            .record(scope)
            .map_err(MigError::Placement)?
            .ok_or_else(|| MigError::Precondition("no placement record".into()))?;
        if rec.holder.is_empty() {
            return Ok(rec.epoch); // already fenced (idempotent re-drive)
        }
        self.placement
            .fence_for_migration(
                scope,
                PlacementEpoch(rec.epoch),
                reserved_for,
                self.reserve_ms,
            )
            .map_err(MigError::Placement)?;
        Ok(rec.epoch)
    }

    /// Stage 2 — wait until `alive` reports the local writer is dead
    /// (supervisor kills it inside kill_margin once renew fails).
    /// Bounded: returns Timeout rather than proceed with a live writer.
    pub fn wait_writer_dead(
        &self,
        mut alive: impl FnMut() -> bool,
        deadline: Instant,
    ) -> Result<(), MigError> {
        while Instant::now() < deadline {
            if !alive() {
                return Ok(());
            }
            std::thread::sleep(self.poll.min(Duration::from_millis(200)));
        }
        Err(MigError::Timeout("writer-stop"))
    }

    /// Stage 3+4 — snapshot the (now-frozen) class dir, upload under
    /// the FENCED epoch's keyspace, and commit onto the dead-marker
    /// record via `commit_snapshot_fenced`.
    pub fn snapshot_commit(
        &self,
        scope: &PlacementScope,
        fenced_epoch: u64,
        seq: u64,
        kind: crate::do_placement_store::SnapKind,
    ) -> Result<SnapRef, MigError> {
        let stage = migration_stage_path(&self.tmp_root, &scope.class_key, seq);
        let _ = std::fs::remove_dir_all(&stage);
        // `catch_unwind` so the stage cleanup below also runs when
        // the staged drive panics (round-2 review) — the panic then
        // resumes at the migrate-level guard, which rolls the fence
        // back. Without it a panic strands one full scratch copy.
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.snapshot_commit_staged(scope, fenced_epoch, seq, kind, &stage)
        }));
        // The stage is a full scratch copy of the class; it must never
        // outlive the attempt, success OR failure (issue #681). `seq` is
        // minted per attempt, so leaving it on failure leaks one more
        // copy per retry, fastest exactly when the disk is already full.
        let _ = std::fs::remove_dir_all(&stage);
        match res {
            Ok(r) => r,
            Err(payload) => std::panic::resume_unwind(payload),
        }
    }

    fn snapshot_commit_staged(
        &self,
        scope: &PlacementScope,
        fenced_epoch: u64,
        seq: u64,
        kind: crate::do_placement_store::SnapKind,
        stage: &Path,
    ) -> Result<SnapRef, MigError> {
        // `snapshot_dir` enforces the per-file and total byte caps on the
        // materialized output, not just on the source stat.
        let meta = of_sql::do_snap::snapshot_dir(&scope.class_dir, stage, fenced_epoch, seq)
            .map_err(|e| MigError::Snap(DoSnapOp::Snap(e)))?;
        crate::do_snapshot_check::check_before_commit(scope, seq, &meta, stage, kind)
            .map_err(MigError::Snap)?;
        // Upload objects + manifest object (plain puts -- immutable keys).
        // Payloads stream from the staged copy, manifest LAST -- it is only
        // valid once every listed object exists.
        crate::do_snapshot::upload_staged_files(
            &self.store,
            &scope.class_key,
            fenced_epoch,
            seq,
            &meta,
            stage,
        )
        .map_err(MigError::Snap)?;
        let mkey =
            crate::do_placement_store::snap_manifest_key(&scope.class_key, fenced_epoch, seq);
        let mbody = serde_json::to_vec(&meta).map_err(|e| {
            MigError::Snap(DoSnapOp::Io(std::io::Error::new(
                std::io::ErrorKind::Other,
                e,
            )))
        })?;
        of_objstore::block_on_store(self.store.put(&mkey, &mbody))
            .map_err(|e| MigError::Snap(DoSnapOp::Store(e.to_string())))?;
        let snap = SnapRef {
            manifest_key: mkey,
            epoch: fenced_epoch,
            seq,
            files: meta.files.len() as u32,
            bytes: meta.files.iter().map(|f| f.size).sum(),
            at_ms: meta.created_ms,
            kind,
        };
        self.placement
            .commit_snapshot_fenced(scope, fenced_epoch, snap.clone())
            .map_err(MigError::Placement)?;
        Ok(snap)
    }

    /// Full source-side drive: precondition → fence+reserve →
    /// wait-dead → snapshot → commit.
    ///
    /// `target_epoch` MUST equal `rec.epoch + 1` — the fenced epoch
    /// plus exactly one takeover (P2); anything else is a caller bug
    /// rejected BEFORE fencing (409). `seq` is taken from the wall
    /// clock (monotone-enough unique per attempt — decoupled from
    /// epoch numbering). `freeze_notify` runs right after the fence
    /// CAS lands — the local path uses it to stop the writer
    /// immediately instead of waiting out a renew cadence (P0-2).
    /// On any failure AFTER the fence CAS lands but BEFORE commit,
    /// `migrate` best-effort rolls the fence back itself (guarded
    /// release + source re-acquire at epoch+1, issue #886) and
    /// returns the ORIGINAL error — a failed migration must never
    /// wedge the class behind its dead-marker reservation until
    /// `reserve_until_ms` lapses. Failures before the fence CAS
    /// (precondition / fence errors) touch nothing. After commit
    /// the snapshot IS the restore baseline.
    pub fn migrate(
        &self,
        scope: &PlacementScope,
        alive: impl FnMut() -> bool,
        target_epoch: u64,
        reserved_for: &str,
        freeze_notify: impl FnOnce(),
    ) -> Result<MigrationOutcome, MigError> {
        let t0 = Instant::now();
        // P2: target_epoch precondition BEFORE fencing — a wrong
        // expectation must not disturb the live record.
        let rec = self
            .placement
            .record(scope)
            .map_err(MigError::Placement)?
            .ok_or_else(|| MigError::Precondition("no placement record".into()))?;
        if target_epoch != rec.epoch + 1 {
            return Err(MigError::Precondition(format!(
                "targetEpoch {target_epoch} != fenced epoch + 1 ({})",
                rec.epoch + 1
            )));
        }
        // Fence atomically AT the preconditioned epoch — the inner
        // CAS rejects any record that moved (another acquirer took
        // epoch+1 between read and fence), so a live foreign lease
        // can never be fenced by a stale drive.
        self.placement
            .fence_for_migration(
                scope,
                PlacementEpoch(rec.epoch),
                reserved_for,
                self.reserve_ms,
            )
            .map_err(MigError::Placement)?;
        let epoch = rec.epoch;
        let deadline = t0 + self.stage_timeout;
        // The fence CAS has landed: the class is now a dead-marker
        // reserved for `reserved_for`. Any failure from here to
        // commit must roll that fence back before returning (issue
        // #886) — otherwise every acquire is Reserved/Fenced-
        // rejected until the reservation lapses, even though
        // nothing was committed and the source could simply keep
        // serving epoch+1. `catch_unwind` covers the panic case
        // too: a panicking freeze/probe/snapshot stage must not
        // unwind past the rollback and wedge the class (the admin
        // handler would otherwise only see a join error).
        let drive = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            freeze_notify();
            self.wait_writer_dead(alive, deadline).and_then(|()| {
                let seq = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);
                self.snapshot_commit(
                    scope,
                    epoch,
                    seq,
                    crate::do_placement_store::SnapKind::Final,
                )
                .map(|snap| MigrationOutcome {
                    stage: MigStage::Committed,
                    fenced_epoch: epoch,
                    snapshot: Some(snap),
                    freeze_ms: t0.elapsed().as_millis() as u64,
                })
            })
        }));
        match drive {
            Ok(Ok(out)) => Ok(out),
            Ok(Err(e)) => {
                let cause = e.to_string();
                self.rollback_after_failed_migration(scope, epoch, reserved_for, &cause);
                Err(e)
            }
            Err(payload) => {
                self.rollback_after_failed_migration(
                    scope,
                    epoch,
                    reserved_for,
                    "panic in migration drive after fence",
                );
                std::panic::resume_unwind(payload);
            }
        }
    }

    /// Best-effort rollback of a fence whose migration failed before
    /// commit (issue #886): release OUR reservation — guarded in the
    /// placement CAS to the dead-marker at the fenced epoch reserved
    /// for `reserved_for`, so a record that has since moved on (a
    /// foreign live holder at epoch+1, or another drive's
    /// reservation) is left completely untouched — then re-acquire
    /// epoch+1 so the source resumes from its untouched local dir.
    /// Never masks the original migration error: rollback failures
    /// are logged (the reservation expiry remains the backstop) and
    /// the caller still receives the original failure.
    pub(crate) fn rollback_after_failed_migration(
        &self,
        scope: &PlacementScope,
        epoch: u64,
        reserved_for: &str,
        cause: &str,
    ) {
        match self
            .placement
            .release_reservation_for(scope, epoch, reserved_for)
        {
            Ok(true) => match self.placement.acquire(scope) {
                Ok(lease) => {
                    crate::metrics::registry().inc(
                        "of_do_migration_rollbacks_total",
                        &[("outcome", "rolled-back")],
                        1.0,
                    );
                    tracing::warn!(
                        tenant = %scope.tenant,
                        worker = %scope.worker,
                        class = %scope.class_key,
                        fenced_epoch = epoch,
                        resumed_epoch = lease.epoch.0,
                        reserved_for = %reserved_for,
                        error = %cause,
                        "do migration failed before commit; fence rolled back, source re-acquired and resumes"
                    );
                }
                Err(e) => {
                    crate::metrics::registry().inc(
                        "of_do_migration_rollbacks_total",
                        &[("outcome", "released")],
                        1.0,
                    );
                    tracing::warn!(
                        tenant = %scope.tenant,
                        worker = %scope.worker,
                        class = %scope.class_key,
                        fenced_epoch = epoch,
                        reserved_for = %reserved_for,
                        error = %cause,
                        rollback_error = %e,
                        "do migration failed before commit; reservation released but source re-acquire failed — converge will retry"
                    );
                }
            },
            Ok(false) => {
                crate::metrics::registry().inc(
                    "of_do_migration_rollbacks_total",
                    &[("outcome", "skipped")],
                    1.0,
                );
                tracing::warn!(
                    tenant = %scope.tenant,
                    worker = %scope.worker,
                    class = %scope.class_key,
                    fenced_epoch = epoch,
                    reserved_for = %reserved_for,
                    error = %cause,
                    "do migration failed before commit; record is no longer our reserved dead-marker — leaving it untouched"
                );
            }
            Err(e) => {
                crate::metrics::registry().inc(
                    "of_do_migration_rollbacks_total",
                    &[("outcome", "failed")],
                    1.0,
                );
                tracing::warn!(
                    tenant = %scope.tenant,
                    worker = %scope.worker,
                    class = %scope.class_key,
                    fenced_epoch = epoch,
                    reserved_for = %reserved_for,
                    error = %cause,
                    rollback_error = %e,
                    "do migration failed before commit; guarded rollback release failed — reservation remains until expiry"
                );
            }
        }
    }

    /// Rollback / standalone-resume — release the reservation and
    /// re-acquire the class (epoch+1) so the source resumes from its
    /// (untouched) local dir. The release is GUARDED
    /// (`release_reservation_for`, round-2 review): it clears the
    /// reservation only while the record is still the dead-marker
    /// at `at_epoch` reserved for `reserved_for`, so a stale or
    /// concurrent drive can never release another drive's
    /// reservation. The following `acquire` reaffirms epoch+1 when
    /// the source already holds it and fails closed on a foreign
    /// live holder.
    pub fn rollback_source(
        &self,
        scope: &PlacementScope,
        at_epoch: u64,
        reserved_for: &str,
    ) -> Result<crate::do_placement::PlacementLease, MigError> {
        self.placement
            .release_reservation_for(scope, at_epoch, reserved_for)
            .map_err(MigError::Placement)?;
        self.placement.acquire(scope).map_err(MigError::Placement)
    }

    /// DO failover stage 5 (docs/do-failover.md): operator fence of a
    /// class whose holder is on a LOST cell. Same fence + reservation
    /// semantics as `migrate`'s stage 1, but with NO final snapshot and
    /// NO wait for the writer to die — the source is gone. The
    /// restore baseline is whatever the dead holder last committed
    /// (snapshot + uploaded WAL chain), exactly as for an expired-lease
    /// takeover (stage 1); the RPO is the holder's un-uploaded tail.
    ///
    /// The dead-marker reserves epoch+1 for `reserved_for` (the target
    /// cell's holder id), so any other acquirer, including the fenced
    /// source respawning, gets `Reserved`. It keeps the old lease's
    /// expiry: the target's converge `acquire` gets `Fenced` until
    /// `expires + margin`, then takes `N+1`. A still-alive holder fails
    /// its next renew and stops writing by `expires - margin`, so a
    /// wrong "lost" verdict cannot produce two writers.
    ///
    /// Fails closed: `expect_epoch` must equal the current record epoch
    /// (a moved-on record, e.g. a live E+1 on another cell, is never
    /// fenced), and a class this host itself holds is refused (use
    /// `do-migrate`, which snapshots).
    pub fn failover_fence(
        &self,
        scope: &PlacementScope,
        reserved_for: &str,
        expect_epoch: u64,
    ) -> Result<FailoverFence, MigError> {
        let rec = self
            .placement
            .record(scope)
            .map_err(MigError::Placement)?
            .ok_or_else(|| MigError::Precondition("no placement record".into()))?;
        if rec.epoch != expect_epoch {
            return Err(MigError::Precondition(format!(
                "record epoch {} != expectEpoch {expect_epoch}",
                rec.epoch
            )));
        }
        if !rec.holder.is_empty() && rec.holder == self.placement.holder() {
            return Err(MigError::Precondition(
                "class is held by this host; use do-migrate".into(),
            ));
        }
        let now = self.placement.now_ms();
        if rec.holder.is_empty() {
            // Already fenced. Same target: idempotent. Another target
            // with an unexpired reservation: refuse (never steal).
            match rec.reserved_for.as_deref() {
                // Idempotent only while the reservation still holds; a
                // lapsed one is re-fenced below (expiry kept) so the
                // target is not left unreserved.
                Some(t) if t == reserved_for && rec.reserve_until_ms > now => {
                    return Ok(FailoverFence {
                        fenced_epoch: Some(rec.epoch),
                        already_fenced: true,
                        previous_holder: String::new(),
                        no_record: false,
                    })
                }
                Some(t) if rec.reserve_until_ms > now => {
                    return Err(MigError::Precondition(format!(
                        "already fenced and reserved for {t}"
                    )))
                }
                _ => {}
            }
        }
        self.placement
            .fence_for_failover(
                scope,
                PlacementEpoch(rec.epoch),
                reserved_for,
                self.reserve_ms,
            )
            .map_err(MigError::Placement)?;
        Ok(FailoverFence {
            fenced_epoch: Some(rec.epoch),
            already_fenced: rec.holder.is_empty(),
            previous_holder: rec.holder,
            no_record: false,
        })
    }

    /// Control-plane-driven variant of [`Self::failover_fence`]. The caller
    /// proves only the LOST CELL id, not an epoch or target holder: epochs
    /// can move while the control plane learns state, and the serving host's
    /// own placement identity is the only safe reservation target. The
    /// fence therefore applies to whatever epoch the live lost-cell holder
    /// currently owns. A dead-marker reserved anywhere in this host's cell
    /// is idempotent; when it names an earlier process of the cell it is
    /// renewed for this process. Reservations owned by another cell are
    /// never stolen while unexpired.
    pub fn failover_fence_for_cell(
        &self,
        scope: &PlacementScope,
        lost_cell_id: &str,
    ) -> Result<FailoverFence, MigError> {
        let serving_cell = holder_cell(self.placement.holder());
        if lost_cell_id == serving_cell {
            return Err(MigError::Precondition(
                "cannot fence the serving host's own cell".into(),
            ));
        }
        let Some(rec) = self.placement.record(scope).map_err(MigError::Placement)? else {
            return Ok(FailoverFence {
                fenced_epoch: None,
                already_fenced: false,
                previous_holder: String::new(),
                no_record: true,
            });
        };
        let now = self.placement.now_ms();
        if !rec.holder.is_empty() {
            if !holder_in_cell(&rec.holder, lost_cell_id) {
                return Err(MigError::Precondition(
                    "record is held by another cell".into(),
                ));
            }
        } else {
            match rec.reserved_for.as_deref() {
                // Another cell's live reservation is authoritative. Expired
                // reservations are no longer ownership claims and may be
                // replaced below.
                Some(target)
                    if rec.reserve_until_ms > now && !holder_in_cell(target, serving_cell) =>
                {
                    return Err(MigError::Precondition(
                        "already fenced and reserved for another cell".into(),
                    ))
                }
                // Exact replay for this process while the reservation is
                // live: no write is needed. A reservation for an earlier
                // process of this same cell deliberately falls through and
                // is renewed for the current holder identity.
                Some(target) if target == self.placement.holder() && rec.reserve_until_ms > now => {
                    return Ok(FailoverFence {
                        fenced_epoch: Some(rec.epoch),
                        already_fenced: true,
                        previous_holder: String::new(),
                        no_record: false,
                    })
                }
                _ => {}
            }
        }
        self.placement
            .fence_for_failover_same_cell(
                scope,
                PlacementEpoch(rec.epoch),
                self.placement.holder(),
                self.reserve_ms,
                serving_cell,
            )
            .map_err(MigError::Placement)?;
        Ok(FailoverFence {
            fenced_epoch: Some(rec.epoch),
            already_fenced: rec.holder.is_empty(),
            previous_holder: rec.holder,
            no_record: false,
        })
    }
}

/// Result of [`Migrator::failover_fence`].
#[derive(Debug, PartialEq, Eq)]
pub struct FailoverFence {
    /// Epoch the fence covers. `None` only when there is no placement
    /// record to fence (`no_record`).
    pub fenced_epoch: Option<u64>,
    /// The record was already a dead-marker reserved for this target.
    pub already_fenced: bool,
    /// Holder observed before the fence; empty for an existing dead-marker
    /// or a missing record.
    pub previous_holder: String,
    /// No placement record exists for the class. Nothing was written: an
    /// empty object here would create placement state the lost cell never
    /// created.
    pub no_record: bool,
}

/// Standalone admin trigger — `POST /v1/do/migrate` on the pod's
/// loopback control listener, same trust model + idempotency shape
/// as `/v1/cron/trigger` (header key must equal
/// `{tenantId}:{workerId}:{uniqueKey}:{targetEpoch}`; bounded LRU
/// dedupe makes replays no-ops).
pub mod admin {
    use super::*;
    use crate::supervisor::TenantRegistry;
    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::IntoResponse;
    use axum::routing::post;
    use axum::Json;
    use serde::Deserialize;
    use std::collections::HashMap;
    use std::sync::Mutex;

    #[derive(Clone)]
    pub struct AdminState {
        pub migrator: Arc<Migrator>,
        pub registry: Arc<TenantRegistry>,
        /// Bounded idempotency map (constructed by callers):
        /// key → in-flight (`true`, a drive is running) or completed
        /// (`false`, replay is a no-op). See `claim_seen`.
        pub seen: Arc<Mutex<HashMap<String, bool>>>,
    }

    /// Strict tenant/reservation id shapes — request ids are lookup
    /// keys into trusted state, never path segments (alnum/`-`/`_`, ≤64).
    pub fn valid_id(s: &str) -> bool {
        !s.is_empty()
            && s.len() <= 64
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    }

    /// Control-plane cell ids: `^[a-z0-9][a-z0-9-]{0,62}$`. The id is
    /// also the first colon-delimited segment of every placement holder,
    /// so `:` can never be accepted here.
    pub fn valid_cell_id(s: &str) -> bool {
        !s.is_empty()
            && s.len() <= 63
            && s.bytes()
                .next()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    }

    /// Worker ids are either legacy opaque ids or the control plane's
    /// `<teamId>:<workerName>` form. Keep the admin whitelist narrow
    /// (no `.` or path separators), allow at most one team separator,
    /// and reject the empty segments `:x` / `x:`. The overall bound is
    /// the desired-document identifier bound rather than the shorter
    /// single-id admin bound above.
    pub fn valid_worker_id(s: &str) -> bool {
        if s.is_empty()
            || s.len() > snapshot_protocol::compute_desired::MAX_IDENTIFIER_LEN
            || !s
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b':')
        {
            return false;
        }
        match s.bytes().filter(|b| *b == b':').count() {
            0 => true,
            1 => !s.starts_with(':') && !s.ends_with(':'),
            _ => false,
        }
    }

    /// Resolve the trusted `PlacementScope` for a request triple.
    /// `class_dir` comes ONLY from the tenant's desired DO view —
    /// `tenant_dir/worker_id/unique_key` as `prepare_do_storage`
    /// created it. Any miss is a 404, never a constructed path.
    pub fn resolve_scope(
        st: &AdminState,
        tenant_id: &str,
        worker_id: &str,
        unique_key: &str,
    ) -> Result<PlacementScope, (StatusCode, serde_json::Value)> {
        if !valid_id(tenant_id) || !valid_worker_id(worker_id) {
            return Err((
                StatusCode::BAD_REQUEST,
                serde_json::json!({"error":"id shape"}),
            ));
        }
        if unique_key.len() != 64 || !unique_key.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err((
                StatusCode::BAD_REQUEST,
                serde_json::json!({"error":"uniqueKey shape"}),
            ));
        }
        let rt = st.registry.get(tenant_id).ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                serde_json::json!({"error":"unknown tenant"}),
            )
        })?;
        let view = rt.do_storage_view().ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                serde_json::json!({"error":"tenant declares no DO storage"}),
            )
        })?;
        let class_dir = view.class_dir(worker_id, unique_key).ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                serde_json::json!({"error":"class not in desired"}),
            )
        })?;
        Ok(PlacementScope {
            tenant: tenant_id.to_string(),
            worker: worker_id.to_string(),
            class_key: unique_key.to_string(),
            class_dir,
        })
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct MigrateReq {
        pub tenant_id: String,
        pub worker_id: String,
        /// Class uniqueKey — strict 64-hex (the tenant boundary).
        pub unique_key: String,
        /// Expected `fenced_epoch + 1` — caller's epoch view must be
        /// current (409 on mismatch, checked BEFORE fencing).
        pub target_epoch: u64,
        /// Who the reservation names — the TARGET cell's holder id
        /// for cross-cell drives. Default `{holder}:mig` =
        /// self-reserved (standalone export path).
        #[serde(default)]
        pub reserved_for: Option<String>,
        /// After commit, release the reservation and let the source
        /// re-acquire epoch+1 (standalone cold-backup semantics —
        /// there is no remote target on a single host). Set false
        /// for a genuine cross-cell handoff.
        #[serde(default)]
        pub resume: Option<bool>,
    }

    pub fn router(state: AdminState) -> axum::Router {
        axum::Router::new()
            .route("/v1/do/migrate", post(migrate))
            .route("/v1/do/snapshot", post(snapshot_now))
            .route("/v1/do/failover-fence", post(failover_fence))
            .route("/v1/do/accept-baseline", post(accept_baseline))
            .route(
                "/v1/do/pre-deploy-snapshots",
                post(crate::do_pre_deploy::admin_list_pre_deploy),
            )
            .route(
                "/v1/do/pre-deploy-restore",
                post(crate::do_pre_deploy::admin_restore_pre_deploy),
            )
            .route("/v1/do/export", post(crate::do_export::admin_export_object))
            .with_state(state)
    }

    /// `POST /v1/do/accept-baseline` — DO1-r2 operator escape hatch.
    /// A transferred class whose `Final` snapshot never committed
    /// (lost source cell, exhausted retries) refuses to launch on the
    /// target forever by design; this call explicitly accepts the
    /// LATEST committed snapshot — even a periodic one — as the
    /// handoff baseline. RPO = the accepted seq's age; the response
    /// returns it so the operator sees exactly what was trusted.
    /// Trusted-channel only (same loopback admin listener as
    /// /v1/do/migrate); audited via warn-level log + metric.
    async fn accept_baseline(
        State(st): State<AdminState>,
        Json(req): Json<SnapshotReq>,
    ) -> impl IntoResponse {
        let scope = match resolve_scope(&st, &req.tenant_id, &req.worker_id, &req.unique_key) {
            Ok(s) => s,
            Err((code, body)) => return (code, Json(body)),
        };
        let placement = st.migrator.placement.clone();
        let scope2 = scope.clone();
        match tokio::task::spawn_blocking(move || {
            let snap = placement.accept_baseline(&scope)?;
            // DO1-r3 P1-1: the acceptance is PERSISTED inside the
            // placement record (`accepted_baseline{epoch,seq,at_ms}`)
            // — read it back so the response reports what durable
            // state diagnostics will show, not just what we asked for.
            let pin = placement
                .record(&scope2)
                .ok()
                .flatten()
                .and_then(|r| r.accepted_baseline);
            Ok::<_, PlacementError>((snap, pin))
        })
        .await
        {
            Ok(Ok((snap, pin))) => {
                crate::metrics::registry().inc("of_do_baseline_accepts_total", &[], 1.0);
                tracing::warn!(
                    tenant = %req.tenant_id,
                    worker = %req.worker_id,
                    class = %req.unique_key,
                    epoch = snap.epoch,
                    seq = snap.seq,
                    bytes = snap.bytes,
                    accepted_at_ms = pin.map(|p| p.at_ms),
                    "do baseline ACCEPTED by admin — periodic snapshot may serve a transferred class (RPO loss accepted)"
                );
                (
                    StatusCode::OK,
                    Json(serde_json::json!({
                        "ok": true,
                        "acceptedEpoch": snap.epoch,
                        "acceptedSeq": snap.seq,
                        "acceptedAtMs": pin.map(|p| p.at_ms),
                        "manifest": snap.manifest_key,
                        "bytes": snap.bytes,
                    })),
                )
            }
            Ok(Err(PlacementError::Precondition(m))) => {
                (StatusCode::CONFLICT, Json(serde_json::json!({"error": m})))
            }
            Ok(Err(e)) => (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({"error": e.to_string()})),
            ),
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": e.to_string()})),
            ),
        }
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct FailoverFenceReq {
        pub tenant_id: String,
        pub worker_id: String,
        pub unique_key: String,
        /// Operator form: caller's view of the lost holder's epoch
        /// (409 on mismatch).
        #[serde(default)]
        pub expect_epoch: Option<u64>,
        /// Operator form: REQUIRED target holder id. No self-reservation
        /// default exists for a lost source.
        #[serde(default)]
        pub reserved_for: Option<String>,
        /// Controller form: fence whichever live holder belongs to this
        /// lost cell. Never combined with the epoch/target form.
        #[serde(default)]
        pub expect_holder_cell: Option<String>,
        /// Controller form marker: reserve for the serving host's own
        /// placement holder. Must be present and true.
        #[serde(default)]
        pub reserve_for_self: bool,
    }

    enum FenceMode {
        Operator {
            expect_epoch: u64,
            reserved_for: String,
        },
        Controller {
            lost_cell_id: String,
        },
    }

    impl FailoverFenceReq {
        fn mode(&self) -> Result<FenceMode, &'static str> {
            let operator_parts = self.expect_epoch.is_some() || self.reserved_for.is_some();
            let controller_parts = self.expect_holder_cell.is_some() || self.reserve_for_self;
            match (operator_parts, controller_parts) {
                (true, false) => {
                    let (Some(expect_epoch), Some(reserved_for)) =
                        (self.expect_epoch, self.reserved_for.clone())
                    else {
                        return Err("expectEpoch and reservedFor are required together");
                    };
                    if !valid_id(&reserved_for) {
                        return Err("reservedFor shape");
                    }
                    Ok(FenceMode::Operator {
                        expect_epoch,
                        reserved_for,
                    })
                }
                (false, true) => {
                    if !self.reserve_for_self {
                        return Err("reserveForSelf must be true");
                    }
                    let Some(lost_cell_id) = self.expect_holder_cell.clone() else {
                        return Err("expectHolderCell is required with reserveForSelf");
                    };
                    if !valid_cell_id(&lost_cell_id) {
                        return Err("expectHolderCell shape");
                    }
                    Ok(FenceMode::Controller { lost_cell_id })
                }
                _ => Err("choose exactly one failover fence form"),
            }
        }
    }

    /// `POST /v1/do/failover-fence` — stage 5 cross-cell failover:
    /// fence the class's lease on a lost cell (no final snapshot) and
    /// reserve `epoch+1` for the target. The operator form keeps the
    /// original `{expectEpoch,reservedFor}` contract and idempotency key
    /// `{tenantId}:{workerId}:{uniqueKey}:{expectEpoch}`. The controller
    /// form uses `{expectHolderCell,reserveForSelf:true}` and key
    /// `{tenantId}:{workerId}:{uniqueKey}:cell:{lostCellId}`; it resolves
    /// the current epoch and this host's holder locally. Audited via warn
    /// log + metric.
    async fn failover_fence(
        State(st): State<AdminState>,
        headers: HeaderMap,
        Json(req): Json<FailoverFenceReq>,
    ) -> impl IntoResponse {
        let mode = match req.mode() {
            Ok(mode) => mode,
            Err(error) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({"error": error})),
                )
            }
        };
        let idem = match &mode {
            FenceMode::Operator { expect_epoch, .. } => format!(
                "{}:{}:{}:{}",
                req.tenant_id, req.worker_id, req.unique_key, expect_epoch
            ),
            FenceMode::Controller { lost_cell_id } => format!(
                "{}:{}:{}:cell:{}",
                req.tenant_id, req.worker_id, req.unique_key, lost_cell_id
            ),
        };
        if headers
            .get("x-of-do-migrate-key")
            .and_then(|v| v.to_str().ok())
            != Some(idem.as_str())
        {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error":"idempotency key mismatch"})),
            );
        }
        let scope = match resolve_scope(&st, &req.tenant_id, &req.worker_id, &req.unique_key) {
            Ok(s) => s,
            Err((code, body)) => return (code, Json(body)),
        };
        let migrator = st.migrator.clone();
        let reserved_for_log = match &mode {
            FenceMode::Operator { reserved_for, .. } => reserved_for.clone(),
            FenceMode::Controller { .. } => migrator.placement.holder().to_string(),
        };
        let res = tokio::task::spawn_blocking(move || match mode {
            FenceMode::Operator {
                expect_epoch,
                reserved_for,
            } => migrator.failover_fence(&scope, &reserved_for, expect_epoch),
            FenceMode::Controller { lost_cell_id } => {
                migrator.failover_fence_for_cell(&scope, &lost_cell_id)
            }
        })
        .await;
        match res {
            Ok(Ok(out)) => {
                crate::metrics::registry().inc("of_do_failover_fence_total", &[], 1.0);
                tracing::warn!(
                    tenant = %req.tenant_id,
                    worker = %req.worker_id,
                    class = %req.unique_key,
                    fenced_epoch = ?out.fenced_epoch,
                    previous_holder = %out.previous_holder,
                    reserved_for = %reserved_for_log,
                    already_fenced = out.already_fenced,
                    no_record = out.no_record,
                    "do failover FENCE by admin — lost-cell lease fenced, no final snapshot (RPO = un-uploaded tail)"
                );
                (
                    StatusCode::OK,
                    Json(serde_json::json!({
                        "ok": true,
                        "fencedEpoch": out.fenced_epoch,
                        "targetEpoch": out.fenced_epoch.map(|epoch| epoch.saturating_add(1)),
                        "alreadyFenced": out.already_fenced,
                        "previousHolder": out.previous_holder,
                        "reservedFor": reserved_for_log,
                        "noRecord": out.no_record,
                    })),
                )
            }
            Ok(Err(MigError::Precondition(m))) => {
                (StatusCode::CONFLICT, Json(serde_json::json!({"error": m})))
            }
            // Placement state conflicts are preconditions even when they
            // surface from inside the CAS retry loop (a concurrent fence or
            // epoch move after the first read). Only object-store I/O is 503.
            Ok(Err(MigError::Placement(PlacementError::Precondition(m)))) => {
                (StatusCode::CONFLICT, Json(serde_json::json!({"error": m})))
            }
            Ok(Err(MigError::Placement(
                e @ (PlacementError::Fenced { .. } | PlacementError::Reserved { .. }),
            ))) => (
                StatusCode::CONFLICT,
                Json(serde_json::json!({"error": e.to_string()})),
            ),
            Ok(Err(e)) => (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({"error": e.to_string()})),
            ),
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": e.to_string()})),
            ),
        }
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct SnapshotReq {
        pub tenant_id: String,
        pub worker_id: String,
        pub unique_key: String,
    }

    /// `POST /v1/do/snapshot` — on-demand epoch-fenced snapshot of a
    /// locally-held class. Requires the placement record to still
    /// show THIS host as holder at a usable epoch (fail closed if
    /// the lease moved on). Same loopback control-listener trust
    /// model as `/v1/do/migrate`.
    async fn snapshot_now(
        State(st): State<AdminState>,
        Json(req): Json<SnapshotReq>,
    ) -> impl IntoResponse {
        let scope = match resolve_scope(&st, &req.tenant_id, &req.worker_id, &req.unique_key) {
            Ok(s) => s,
            Err((code, body)) => return (code, Json(body)),
        };
        let migrator = st.migrator.clone();
        let t0 = Instant::now();
        // `block_on_store` inside a runtime thread already offloads to
        // a scoped std thread (drive.rs:39-44 — verified: detects the
        // ambient runtime and spawns a scoped ordinary thread, so no
        // nested block_on panic/deadlock); the remaining hazard is
        // starving a tokio WORKER for the whole upload —
        // spawn_blocking moves it to the elastic blocking pool.
        let outcome = match tokio::task::spawn_blocking(move || {
            let rec = migrator.placement.record(&scope)?;
            let rec =
                rec.ok_or_else(|| PlacementError::Precondition("no placement record".into()))?;
            // Holder must be THIS host — a foreign or empty holder
            // means the lease moved on; only the writer may snapshot.
            if rec.holder.is_empty() {
                return Err(PlacementError::Precondition("class fenced".into()));
            }
            if rec.holder != migrator.placement.holder() {
                return Err(PlacementError::Precondition("not lease holder".into()));
            }
            let seq = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            crate::do_snapshot::upload_snapshot(
                &migrator.store,
                &migrator.placement,
                &scope,
                crate::do_placement::PlacementEpoch(rec.epoch),
                seq,
                &migrator.tmp_root,
                crate::do_placement_store::SnapKind::Periodic,
                // Transfer-side snapshot: the WAL tailer records its
                // own {B,E} anchor at the supervisor's periodic path;
                // a missing anchor just means the chain isn't
                // adoptable for THIS seq (next baseline covers).
                None,
            )
            .map_err(|e| {
                PlacementError::Store(std::io::Error::new(
                    std::io::ErrorKind::Other,
                    e.to_string(),
                ))
            })
        })
        .await
        {
            Ok(Ok(r)) => Ok(r),
            Ok(Err(PlacementError::Precondition(s))) => Err((StatusCode::CONFLICT, s)),
            Ok(Err(e)) => Err((StatusCode::SERVICE_UNAVAILABLE, e.to_string())),
            Err(e) => Err((StatusCode::INTERNAL_SERVER_ERROR, e.to_string())),
        };
        match outcome {
            Ok(r) => {
                crate::metrics::registry().observe(
                    "of_do_migration_duration_seconds",
                    &[("op", "snapshot")],
                    t0.elapsed().as_secs_f64(),
                );
                (
                    StatusCode::OK,
                    Json(serde_json::json!({
                        "ok": true,
                        "epoch": r.epoch,
                        "seq": r.seq,
                        "manifest": r.manifest_key,
                        "files": r.files,
                        "bytes": r.bytes,
                    })),
                )
            }
            Err((code, msg)) => (code, Json(serde_json::json!({"error": msg}))),
        }
    }

    /// Claim an idempotency key as in-flight. Returns false when
    /// the key is already present (in-flight or completed) — the
    /// caller answers `duplicate` without driving. When the map
    /// outgrows its bound only COMPLETED keys are evicted: an
    /// in-flight claim belongs to a running drive and dropping it
    /// would re-open the concurrent-double-drive race the claim
    /// exists to close. (If thousands of drives were genuinely in
    /// flight the map grows past the bound until they finish —
    /// bounded by concurrent requests, never by history.)
    fn claim_seen(seen: &mut HashMap<String, bool>, idem: &str) -> bool {
        if seen.contains_key(idem) {
            return false;
        }
        if seen.len() > 4096 {
            seen.retain(|_, in_flight| *in_flight);
        }
        seen.insert(idem.to_string(), true);
        true
    }

    /// Mark a claimed key completed: replays stay no-op duplicates.
    fn complete_seen(seen: &mut HashMap<String, bool>, idem: &str) {
        if let Some(in_flight) = seen.get_mut(idem) {
            *in_flight = false;
        }
    }

    /// Release a key only while it is still in-flight (a completed
    /// marker is never removed by a late guard drop).
    fn release_seen(seen: &mut HashMap<String, bool>, idem: &str) {
        if seen.get(idem) == Some(&true) {
            seen.remove(idem);
        }
    }

    /// RAII release of an in-flight claim. The handler's guard also
    /// runs when the request future is cancelled (client disconnect
    /// while the blocking drive is still running) or unwinds —
    /// paths no explicit `remove` on the return statements covers,
    /// and any of which would otherwise strand the claim forever
    /// (a retry would get `duplicate` for a drive that may have
    /// failed in the background). On success the claim is first
    /// completed (`complete_seen`), so the guard keeps it.
    struct SeenClaim {
        seen: Arc<Mutex<HashMap<String, bool>>>,
        idem: String,
    }

    impl Drop for SeenClaim {
        fn drop(&mut self) {
            let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
            release_seen(&mut seen, &self.idem);
        }
    }

    async fn migrate(
        State(st): State<AdminState>,
        headers: HeaderMap,
        Json(req): Json<MigrateReq>,
    ) -> impl IntoResponse {
        let idem = format!(
            "{}:{}:{}:{}",
            req.tenant_id, req.worker_id, req.unique_key, req.target_epoch
        );
        let hdr = headers
            .get("x-of-do-migrate-key")
            .and_then(|v| v.to_str().ok());
        if hdr != Some(idem.as_str()) {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error":"idempotency key mismatch"})),
            );
        }
        // Claim the idempotency key BEFORE driving: check-and-insert
        // under one lock hold, so a concurrent retry with the same
        // key (e.g. the controller retrying while this drive is
        // blocked in snapshot upload) sees the in-flight marker and
        // returns duplicate instead of driving a second fence /
        // snapshot / rollback against the same class. The
        // `SeenClaim` guard releases the in-flight marker on every
        // non-success exit — explicit returns, cancellation, and
        // unwind alike — so a sequential retry can re-drive; on
        // success the claim is completed first and stays a no-op.
        let _claim = {
            let mut seen = st.seen.lock().unwrap_or_else(|e| e.into_inner());
            if !claim_seen(&mut seen, &idem) {
                return (
                    StatusCode::OK,
                    Json(serde_json::json!({"duplicate":true,"delivered":false})),
                );
            }
            SeenClaim {
                seen: st.seen.clone(),
                idem: idem.clone(),
            }
        };
        let scope = match resolve_scope(&st, &req.tenant_id, &req.worker_id, &req.unique_key) {
            Ok(s) => s,
            Err((code, body)) => return (code, Json(body)),
        };
        // P3c-2-r1 standalone semantics: there is no remote target
        // cell in a single-host deployment, so the reservation is
        // SELF-reserved (`{holder}:mig`) and the handler releases it
        // after commit — the source re-acquires E+1 and resumes
        // (cold-backup / fence-export semantics). A platform-driven
        // cross-cell drive passes the TARGET cell's holder id and
        // `resume:false`; the target's own acquire completes the
        // handoff.
        let rt = match st.registry.get(&req.tenant_id) {
            Some(rt) => rt,
            None => {
                return (
                    StatusCode::NOT_FOUND,
                    Json(serde_json::json!({"error":"unknown tenant"})),
                );
            }
        };
        let reserved_for = match &req.reserved_for {
            // Caller bug must surface, not silently self-reserve —
            // a mistyped target id would otherwise fence the class
            // for a reservation nobody can take.
            Some(s) if !valid_id(s) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({"error":"reservedFor shape"})),
                );
            }
            Some(s) => s.clone(),
            None => format!("{}:mig", st.migrator.placement.holder()),
        };
        let resume = req.resume.unwrap_or(true);
        let registry = st.registry.clone();
        let migrator = st.migrator.clone();
        let tenant = req.tenant_id.clone();
        let freeze_key = req.unique_key.clone();
        let scope_bg = scope.clone();
        let started = Instant::now();
        // spawn_blocking: the drive blocks on `block_on_store` + poll
        // sleeps — never on a tokio worker thread (P1-2).
        let result = tokio::task::spawn_blocking(move || {
            migrator
                .migrate(
                    &scope_bg,
                    move || {
                        registry
                            .get(&tenant)
                            .map(|r| r.active_pid() != 0)
                            .unwrap_or(false)
                    },
                    req.target_epoch,
                    &reserved_for,
                    // Fence committed → immediate local freeze instead
                    // of waiting out a renew cadence (P0-2).
                    move || rt.request_do_freeze(freeze_key),
                )
                .and_then(|out| {
                    if resume {
                        migrator.rollback_source(&scope_bg, out.fenced_epoch, &reserved_for)?;
                    }
                    Ok(out)
                })
        })
        .await;
        let secs = started.elapsed().as_secs_f64();
        let result = match result {
            Ok(r) => r,
            Err(e) => Err(MigError::Precondition(format!("join: {e}"))),
        };
        match result {
            Ok(out) => {
                // The in-flight claim becomes the completed marker
                // — replays stay no-ops (`SeenClaim`'s drop keeps
                // completed keys).
                complete_seen(
                    &mut st.seen.lock().unwrap_or_else(|e| e.into_inner()),
                    &idem,
                );
                crate::metrics::registry().observe("of_do_migration_duration_seconds", &[], secs);
                (
                    StatusCode::OK,
                    Json(serde_json::json!({
                        "delivered": true,
                        "fencedEpoch": out.fenced_epoch,
                        "snapshot": out.snapshot.map(|s| s.manifest_key),
                        "freezeMs": out.freeze_ms,
                    })),
                )
            }
            Err(e) => {
                // The `SeenClaim` guard releases the in-flight claim
                // as this handler returns, so a sequential retry
                // with the same key can re-drive the migration.
                let stage = match &e {
                    MigError::Timeout(s) => *s,
                    MigError::Placement(_) => "fence",
                    MigError::Snap(_) => "snapshot",
                    MigError::Precondition(_) => "precondition",
                };
                crate::metrics::registry().inc(
                    "of_do_migration_failures_total",
                    &[("stage", stage)],
                    1.0,
                );
                (
                    StatusCode::CONFLICT,
                    Json(serde_json::json!({
                        "error": e.to_string(),
                        "stage": stage,
                    })),
                )
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// Claim lifecycle: in-flight blocks a concurrent duplicate,
        /// completion keeps blocking (replay no-op), and releasing
        /// an in-flight claim (failure/cancel guard) frees the key
        /// for a sequential retry — while never releasing a
        /// completed one.
        #[test]
        fn seen_claim_lifecycle_blocks_in_flight_and_completed() {
            let mut seen: HashMap<String, bool> = HashMap::new();
            assert!(claim_seen(&mut seen, "k"));
            assert!(!claim_seen(&mut seen, "k"), "in-flight duplicate blocked");
            complete_seen(&mut seen, "k");
            assert!(!claim_seen(&mut seen, "k"), "completed replay blocked");
            release_seen(&mut seen, "k");
            assert!(
                !claim_seen(&mut seen, "k"),
                "guard drop must not release a completed marker"
            );

            assert!(claim_seen(&mut seen, "retry"));
            release_seen(&mut seen, "retry");
            assert!(
                claim_seen(&mut seen, "retry"),
                "released in-flight key can be re-driven"
            );
        }

        /// Overflow eviction drops completed keys only — an
        /// in-flight claim keeps blocking its duplicate no matter
        /// how full the completed history gets.
        #[test]
        fn seen_eviction_never_drops_in_flight_claims() {
            let mut seen: HashMap<String, bool> = HashMap::new();
            assert!(claim_seen(&mut seen, "live"));
            for i in 0..5000 {
                seen.insert(format!("done-{i}"), false);
            }
            assert!(claim_seen(&mut seen, "fresh"), "new key still claims");
            assert!(
                !claim_seen(&mut seen, "live"),
                "in-flight claim survived eviction"
            );
            assert!(
                claim_seen(&mut seen, "done-0"),
                "completed keys were evicted to bound the map"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two attempts for the same class in the same millisecond share
    /// `seq` — their staging dirs must still differ, or each drive's
    /// `remove_dir_all` deletes the other's staged files.
    #[test]
    fn migration_stage_paths_are_unique_per_attempt() {
        let root = Path::new("/tmp/of-mig-stage-test");
        let class_key = "a".repeat(64);
        let mut seen = std::collections::HashSet::new();
        for _ in 0..128 {
            let p = migration_stage_path(root, &class_key, 1_700_000_000_000);
            assert!(seen.insert(p.clone()), "stage path collision: {p:?}");
            let name = p.file_name().unwrap().to_str().unwrap();
            assert!(
                name.starts_with(&format!("mig-{class_key}-1700000000000-")),
                "stage name keeps class/seq prefix: {name}"
            );
            assert_eq!(p.parent(), Some(root));
        }
    }
}
