//! MIG-17: bounded-concurrency per-class DO placement pipeline — the
//! serialized-switch critical path.
//!
//! Background: a serialized DO switch previously ran `acquire →
//! handoff → restore → claim → record` **serially per class** on the
//! tenant actor, each step one or more object-store round trips
//! (~8/class on the S3 backend). With 10 classes that was ~6.5 s
//! inside the request-hold window.
//!
//! This module runs the same stage chain per class on a bounded pool
//! of scoped OS threads (`std::thread::scope` — chosen over
//! spawn_blocking + event-reply so actor state can never be installed
//! stale, and no abort/drop path can strand a half-acquired lease
//! set: the whole call still completes synchronously inside the
//! actor turn). Different classes' scopes are fully independent —
//! placement records key on `class_key`, handoff/restore touch only
//! that class's dir — so per-class fan-out preserves semantics.
//!
//! Invariants kept identical to the serial implementation:
//! - one in-flight `run` per scope: a run try-locks every scope it
//!   touches (destination class dir, plus the transfer source dir)
//!   up front and holds the locks to the end; an overlapping run on
//!   any of those scopes is refused whole (`PipeFail::ScopeBusy`)
//!   before any placement or restore work, so two runs can never
//!   restore the same class dir concurrently (#439);
//! - phase 2 (writer-epoch `claim` + WAL seq-label read) starts ONLY
//!   after every phase-1 result is in — a failed launch never
//!   advances `writer_epoch` (WAL1 rule), and `wal.start` still runs
//!   after all claims. The claim fan-out is per class, so it is not
//!   atomic on its own: a claim refused part-way through rolls the
//!   stamps that already landed back to their pre-claim value
//!   (issue #417) before the attempt is released;
//! - any failure releases every lease the pipeline took (the
//!   "partial set") — never a partial launch;
//! - per-op soft timeout + whole-pipeline wall budget fail the class
//!   `Budget` instead of pinning the switch hold. Restore units are not
//!   charged to the wall budget (a large class's local scan has no
//!   useful upper bound); leases that fell due meanwhile are renewed
//!   before the claim, and a lost lease fails the launch closed.
//!
//! MIG-17 lease carry: classes the just-exited generation still held
//! under the SAME worker arrive as [`Carry::Lease`] and are
//! revalidated by `DoPlacement::reaffirm` (one read, a renew CAS only
//! when already due) instead of release+re-acquire.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError, Weak};
use std::time::{Duration, Instant};

use crate::do_placement::{
    DoPlacement, PlacementEpoch, PlacementError, PlacementLease, PlacementScope,
};
use crate::do_placement_store::ManifestDoPlacement;
use crate::do_wal::DoWalReplicator;
use crate::supervisor::DoLeaseEntry;
use of_objstore::ObjectStore;

/// Hard ceiling on the fan-out regardless of configured value — the
/// pool is OS threads doing blocking store calls; unbounded fan-out
/// would pin the shared store runtime instead of helping.
pub const MAX_CONCURRENCY: usize = 64;
/// Default per-class pipeline fan-out.
pub const DEFAULT_CONCURRENCY: usize = 8;

/// Pipeline tuning — `SupervisorParams::do_pipeline` carries it from
/// `[supervisor]` config; validation lives in `config.rs`.
#[derive(Clone, Copy, Debug)]
pub struct PipeCfg {
    /// Max per-class pipelines in flight (clamped `[1, MAX_CONCURRENCY]`).
    pub concurrency: usize,
    /// Soft per-op bound: a placement/restore op RETURNING past this
    /// fails its class (`PipeFail::Budget`). Sync store calls cannot
    /// be aborted, so the bound is enforced on completion and before
    /// each subsequent op.
    pub op_timeout: Duration,
    /// Whole-pipeline wall budget measured from `PipeDeps::t0` —
    /// checked before every op; past it, unstarted ops fail `Budget`.
    /// Wall time during which any class's restore unit was running is
    /// not charged: that work has its own bound (`restore_timeout`, or
    /// none for a local dir that wins), and charging it here refused
    /// every claim after a long local scan, so a large class could never
    /// launch on a cold page cache.
    pub total_budget: Duration,
    /// MIG-17-r2 (B1): bound on the WHOLE restore unit (snapshot
    /// download + epoch mark + WAL replay). The download stage
    /// aborts at this deadline between files (an aborted download
    /// leaves the local dir untouched and `pre_place` unrun); the
    /// replay portion is still judged only after the unit
    /// completes. Wider than `op_timeout`: snapshot pulls
    /// legitimately outlive a placement round trip.
    pub restore_timeout: Duration,
}

impl Default for PipeCfg {
    fn default() -> Self {
        Self {
            concurrency: DEFAULT_CONCURRENCY,
            op_timeout: Duration::from_secs(10),
            total_budget: Duration::from_secs(30),
            restore_timeout: Duration::from_secs(120),
        }
    }
}

/// How a class's lease arrives at the pipeline.
#[derive(Clone, Copy, Debug)]
pub enum Carry {
    /// Fresh acquire.
    None,
    /// MIG-17: lease carried from the just-exited generation —
    /// `reaffirm` revalidates instead of `acquire`.
    Lease(PlacementEpoch),
    /// #1298: as `Lease`, and that generation exited cleanly (status 0
    /// after SIGTERM, never force-killed), so its dir may be kept
    /// without a full content scan.
    LeaseClean(PlacementEpoch),
    /// MIG-17: a carried lease whose renewal FAILED during the carry
    /// window — fail closed (no launch), exactly like an acquire
    /// failure; the entry was already fenced best-effort when voided.
    Lost,
}

/// One class's launch inputs — immutable across both phases.
#[derive(Debug)]
pub struct PipeIn {
    pub scope: PlacementScope,
    pub carry: Carry,
    /// DO1 handoff: source worker when the class is a
    /// `transferred_classes` target.
    pub transfer_src: Option<String>,
}

/// The stage a failure belongs to — the supervisor's `last_error`
/// maps 1:1 to the serial implementation's per-stage errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailStage {
    Acquire,
    Handoff,
    Restore,
    Claim,
    /// #439: another `run` already holds this scope — the whole run
    /// was refused before any work started.
    Busy,
    /// MIG-17-r2 (H3): skipped before an op because a sibling class
    /// already failed — never the `first_fail` winner when a real
    /// failure exists (it sorts last).
    Aborted,
}

#[derive(Debug)]
pub enum PipeFail {
    /// Placement acquire/reaffirm refused — carries the typed error
    /// for reason metrics and the actor's throttled fenced log.
    Acquire(PlacementError),
    /// `move_class_dir` handoff error (rendered — `HandoffError` is
    /// not `Clone`).
    Handoff(String),
    /// Restore / transfer-baseline gate / WAL replay / manifest read
    /// failure — all share the `do-restore-failed` last_error.
    Restore(String),
    /// `claim_writer` refusal.
    Claim(PlacementError),
    /// Per-op timeout or total-budget exhaustion (carries the op or
    /// `total`) — fail closed like an acquire failure.
    Budget(&'static str),
    /// MIG-17: the class's carried lease failed renewal inside the
    /// carry window — the consume must not launch on an unverifiable
    /// lease; maps to the acquire-failure path.
    CarryLost,
    /// MIG-17-r2 (H3): another class already failed — this op was
    /// never started (fail-fast: no new acquire/download after the
    /// first failure). Carries the skipped op name.
    Aborted(&'static str),
    /// #439: a concurrent `run` already holds this scope. The whole
    /// overlapping run fails with this before acquiring any lease or
    /// touching any class dir; the caller's normal retry (the
    /// supervisor's +5 s backoff) re-runs it once the holder finishes.
    ScopeBusy,
}

impl PipeFail {
    pub fn stage(&self) -> FailStage {
        match self {
            Self::Acquire(_) | Self::Budget(_) | Self::CarryLost => FailStage::Acquire,
            Self::Handoff(_) => FailStage::Handoff,
            Self::Restore(_) => FailStage::Restore,
            Self::Claim(_) => FailStage::Claim,
            Self::ScopeBusy => FailStage::Busy,
            Self::Aborted(_) => FailStage::Aborted,
        }
    }

    /// Stable error string for the supervisor's log line.
    pub fn detail(&self) -> String {
        match self {
            Self::Acquire(e) | Self::Claim(e) => e.to_string(),
            Self::Handoff(s) | Self::Restore(s) => s.clone(),
            Self::Budget(op) => format!("placement pipeline budget exceeded at {op}"),
            Self::CarryLost => "carried lease lost during switch window".into(),
            Self::Aborted(op) => format!("pipeline aborted by sibling failure before {op}"),
            Self::ScopeBusy => "concurrent switch pipeline run already holds this scope".into(),
        }
    }
}

/// Per-class pipeline output.
#[derive(Debug)]
pub struct PipeOk {
    /// WAL stream label (committed snapshot seq) for `wal.start`.
    /// 0 = genesis/no-snapshot. A failed label read is NOT tolerated:
    /// the class fails closed rather than starting a genesis stream.
    pub seq_label: u64,
}

pub struct PipeOutcome {
    pub scope: PlacementScope,
    /// The lease this class still holds after the pipeline,
    /// WHATEVER the outcome — the failure path releases exactly this
    /// set ("the partial set" of the serial code).
    pub acquired: Option<PlacementLease>,
    /// The lease was consumed via the carried-lease path.
    pub carried: bool,
    /// MIG-17c: reaffirm adopted a DIFFERENT epoch than the carried
    /// one — the retained WAL tail still belongs to THIS epoch.
    /// Surfaced for metrics/logging only: `wal.start` replaces the
    /// tail outright (old-epoch segments are unadoptable at the new
    /// epoch by namespacing; unparsed frames fold into the db on
    /// the next checkpoint and are captured by the new tail's
    /// immediate first baseline — no drain needed).
    pub stale_tail_epoch: Option<u64>,
    pub result: Result<PipeOk, PipeFail>,
}

/// Snapshot/restore/WAL view the pipeline borrows — the actor's
/// `DoSnapCtx` minus the fields the launch path never reads.
pub struct SnapView<'a> {
    pub store: &'a Arc<dyn ObjectStore>,
    pub placement: &'a ManifestDoPlacement,
    pub wal: Option<&'a DoWalReplicator>,
}

/// Shared read-only pipeline context (one launch attempt).
pub struct PipeDeps<'a> {
    pub tenant: &'a str,
    /// `do_spec.tenant_dir` — transfer handoff root.
    pub tenant_dir: &'a std::path::Path,
    pub placement: &'a dyn DoPlacement,
    /// `None` = no object-store surface (standalone LocalPlacement):
    /// record reads, restore and WAL all skip, identical to the
    /// serial path with `deps.do_snap == None`.
    pub snap: Option<SnapView<'a>>,
    pub cfg: PipeCfg,
    /// Wall anchor the total budget measures from — per launch
    /// ATTEMPT (the caller passes `Instant::now()` at pipeline
    /// start; the serialized switch measures exit→completion
    /// separately via `stage="placement"`, and a +5 s retry gets a
    /// fresh budget rather than a permanently-spent window).
    pub t0: Instant,
}

/// Time one placement/restore op and record
/// `of_host_do_placement_op_seconds{op}` — every store round trip in
/// the pipeline is observable per op type.
fn timed<R>(tenant: &str, op: &'static str, f: impl FnOnce() -> R) -> (R, Duration) {
    let t = Instant::now();
    let r = f();
    let e = t.elapsed();
    crate::metrics::registry().observe(
        "of_host_do_placement_op_seconds",
        &[("tenant", tenant), ("op", op)],
        e.as_secs_f64(),
    );
    (r, e)
}

/// Persist local-dir provenance before the writer claim. This marker
/// is a launch credential, not informational bookkeeping: when it is
/// absent or stale a later switch cannot tell a fenced stale dir from
/// newer data written after a failed marker update.
fn mark_epoch_before_launch(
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

/// Total-budget gate run BEFORE an op — past `total_budget` nothing
/// new starts (fail closed; the class never launches). Time spent in
/// restore units is excluded (see [`PipeCfg::total_budget`]).
fn budget_gate(deps: &PipeDeps<'_>, abort: &Abort, op: &'static str) -> Result<(), PipeFail> {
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
#[derive(Default)]
struct Abort {
    dead: AtomicBool,
    restore: Mutex<RestoreWall>,
}

/// Marks a restore unit in flight until dropped.
struct Restoring<'a>(&'a Abort);

impl Abort {
    fn new() -> Self {
        Self::default()
    }

    fn load(&self, order: Ordering) -> bool {
        self.dead.load(order)
    }

    fn store(&self, v: bool, order: Ordering) {
        self.dead.store(v, order)
    }

    fn restoring(&self) -> Restoring<'_> {
        let mut w = self.restore.lock().unwrap_or_else(|e| e.into_inner());
        if w.active == 0 {
            w.since = Some(Instant::now());
        }
        w.active += 1;
        Restoring(self)
    }

    fn restore_wall(&self) -> Duration {
        let w = self.restore.lock().unwrap_or_else(|e| e.into_inner());
        w.done
            + w.since
                .filter(|_| w.active > 0)
                .map_or(Duration::ZERO, |t| t.elapsed())
    }
}

impl Drop for Restoring<'_> {
    fn drop(&mut self) {
        let mut w = self.0.restore.lock().unwrap_or_else(|e| e.into_inner());
        w.active = w.active.saturating_sub(1);
        if w.active == 0 {
            if let Some(t) = w.since.take() {
                w.done += t.elapsed();
            }
        }
    }
}

/// Abort+budget gate run BEFORE an op — a dead attempt starts no new
/// work; a spent budget fails closed. Order: `Aborted` wins over
/// `Budget` (the report should name the real cause).
fn gate(deps: &PipeDeps<'_>, abort: &Abort, op: &'static str) -> Result<(), PipeFail> {
    if abort.load(Ordering::SeqCst) {
        return Err(PipeFail::Aborted(op));
    }
    budget_gate(deps, abort, op)
}

/// Uniform phase-1 failure: mark the attempt dead (siblings stop
/// starting work) and return the outcome — the lease taken so far is
/// preserved inside `out.acquired`.
fn fail_out(out: Phase1Out, abort: &Abort, f: PipeFail) -> Phase1Out {
    abort.store(true, Ordering::SeqCst);
    Phase1Out {
        result: Err(f),
        ..out
    }
}

/// Per-op soft bound — enforced on completion (a sync op cannot be
/// aborted; the lease it may have minted is still released via
/// `PipeOutcome::acquired`).
fn op_gate(deps: &PipeDeps<'_>, op: &'static str, elapsed: Duration) -> Result<(), PipeFail> {
    if elapsed > deps.cfg.op_timeout {
        tracing::error!(
            tenant = %deps.tenant,
            %op,
            elapsed_ms = elapsed.as_millis() as u64,
            "do placement op exceeded soft timeout; failing class (fail closed)"
        );
        return Err(PipeFail::Budget(op));
    }
    Ok(())
}

/// `acquire`/`reaffirm` error → the serial reason label for
/// `of_host_do_placement_failures_total`.
fn acquire_reason(e: &PlacementError) -> &'static str {
    match e {
        PlacementError::Fenced { .. } => "fenced",
        PlacementError::Reserved { .. } => "reserved",
        PlacementError::Precondition(_) => "precondition",
        PlacementError::Store(_) => "store",
    }
}

struct Phase1Out {
    /// Lease taken this phase (released by the caller on ANY failure
    /// in the launch — see `PipeOutcome::acquired`).
    acquired: Option<PlacementLease>,
    /// `reaffirm` kept the carried epoch.
    carried: bool,
    /// See `PipeOutcome::stale_tail_epoch`.
    stale_tail_epoch: Option<u64>,
    /// #417: the record's `writer_epoch` as read BEFORE phase 2 —
    /// the value a refused claim set must be rolled back to. `None`
    /// when no record was read (nothing to restore).
    writer_epoch_before_claim: Option<u64>,
    result: Result<(), PipeFail>,
}

impl Phase1Out {
    fn fail(f: PipeFail) -> Self {
        Self {
            acquired: None,
            carried: false,
            stale_tail_epoch: None,
            writer_epoch_before_claim: None,
            result: Err(f),
        }
    }
}

/// Bounded fan-out: `k` scoped OS threads pull work items off a
/// shared atomic cursor. `f` must never panic (the phase wrappers
/// catch their own panics into typed failures).
fn fan_out<T: Send>(n: usize, k: usize, f: impl Fn(usize) -> T + Sync) -> Vec<T> {
    let next = AtomicUsize::new(0);
    let out: Mutex<Vec<Option<T>>> = Mutex::new((0..n).map(|_| None).collect());
    std::thread::scope(|s| {
        for _ in 0..k {
            s.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                if i >= n {
                    return;
                }
                out.lock().unwrap()[i] = Some(f(i));
            });
        }
    });
    out.into_inner()
        .unwrap()
        .into_iter()
        .map(|o| o.expect("fan_out slot"))
        .collect()
}

fn wall_now_ms() -> u64 {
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
fn refresh_due_leases(
    deps: &PipeDeps<'_>,
    inputs: &[PipeIn],
    p1: &mut [Phase1Out],
    k: usize,
    abort: &Abort,
) {
    let margin = deps.placement.renew_margin_ms();
    let now = wall_now_ms();
    let due: Vec<usize> = p1
        .iter()
        .enumerate()
        .filter_map(|(i, o)| {
            let l = o.acquired.as_ref()?;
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
            Err(e) => {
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

/// Consume the one-shot clean-exit proof, logging and stringing a
/// failure for the caller's typed restore failure. Extraction keeps the
/// advisory-acquire escape on exactly the same fail-closed rule as the
/// normal post-handoff path.
fn consume_clean_exit_proof(
    scope: &crate::do_placement::PlacementScope,
    tenant: &str,
) -> Result<Option<crate::do_clean_exit::CleanExitProof>, String> {
    crate::do_clean_exit::consume_clean_exit(scope).map_err(|e| {
        tracing::error!(
            tenant = %tenant,
            class = %scope.class_key,
            %e,
            "do clean-exit marker consume failed; refusing to launch (fail closed)"
        );
        format!("clean-exit marker consume: {e}")
    })
}

/// Phase 1 for one class: acquire (or carried reaffirm) → record
/// read → transfer handoff → clean-exit consumption → snapshot/WAL
/// restore. Never panics.
///
/// B2: `lease_slot` is a guard-external escape hatch — the moment a
/// lease is taken it is ALSO dropped into the slot, so a panic later
/// in the phase still surfaces it to `phase_one_guard` for the
/// release set (otherwise the lease would vanish with the poisoned
/// stack frame — and a carried lease taken from `carried_map` would
/// live in NO list at all).
fn phase_one(
    deps: &PipeDeps<'_>,
    input: &PipeIn,
    abort: &Abort,
    lease_slot: &Mutex<Option<PlacementLease>>,
) -> Phase1Out {
    let scope = &input.scope;
    let tenant = deps.tenant;
    // A voided carry must NOT touch the store at all — the entry was
    // already fenced when `service_do_leases` voided it; this attempt
    // fails closed and the +5 s retry's plain acquire decides cleanly.
    if let Carry::Lost = input.carry {
        abort.store(true, Ordering::SeqCst);
        return Phase1Out::fail(PipeFail::CarryLost);
    }
    if let Err(f) = gate(deps, abort, "acquire") {
        abort.store(true, Ordering::SeqCst);
        return Phase1Out::fail(f);
    }
    // ---- acquire — carried leases reaffirm (one read; a renew CAS
    // only when already due) instead of release + re-acquire ----
    let (acq, acq_elapsed) = timed(tenant, "acquire", || match input.carry {
        Carry::Lease(epoch) | Carry::LeaseClean(epoch) => deps.placement.reaffirm(scope, epoch),
        _ => deps.placement.acquire(scope),
    });
    let mut out = Phase1Out {
        acquired: None,
        carried: false,
        stale_tail_epoch: None,
        writer_epoch_before_claim: None,
        result: Ok(()),
    };
    match acq {
        Ok(lease) => {
            crate::metrics::registry().inc(
                "of_host_do_lease_acquired_total",
                &[("tenant", tenant), ("worker", scope.worker.as_str())],
                1.0,
            );
            crate::metrics::registry().set(
                "of_host_do_placement_epoch",
                &[("tenant", tenant), ("worker", scope.worker.as_str())],
                lease.epoch.0 as f64,
            );
            if let Carry::Lease(expected) | Carry::LeaseClean(expected) = input.carry {
                if lease.epoch != expected {
                    // MIG-17c: the record advanced under the same
                    // holder — `reaffirm` adopted the newer epoch,
                    // which is a legit lease but NOT the carried
                    // one: the retained tail is still bound to
                    // `expected`. Flagged for observability; the
                    // fresh-epoch tail's immediate first baseline
                    // covers the remnant frames.
                    out.stale_tail_epoch = Some(expected.0);
                    tracing::warn!(
                        tenant = %tenant,
                        class = %scope.class_key,
                        carried_epoch = expected.0,
                        adopted_epoch = lease.epoch.0,
                        "do reaffirm adopted a different epoch — carried tail will be drained before wal.start"
                    );
                }
            }
            if input.carry.matches_lease(&lease) {
                out.carried = true;
                crate::metrics::registry().inc(
                    "of_host_do_lease_carried_total",
                    &[("tenant", tenant), ("worker", scope.worker.as_str())],
                    1.0,
                );
            }
            // B2: mirror into the panic slot BEFORE any further work —
            // a panic below must still surface this lease for release.
            *lease_slot.lock().unwrap() = Some(lease.clone());
            out.acquired = Some(lease);
            if let Err(f) = op_gate(deps, "acquire", acq_elapsed) {
                return fail_out(out, abort, f);
            }
        }
        Err(e) => {
            crate::metrics::registry().inc(
                "of_host_do_placement_failures_total",
                &[("tenant", tenant), ("reason", acquire_reason(&e))],
                1.0,
            );
            if matches!(e, PlacementError::Fenced { .. }) {
                crate::metrics::registry().inc(
                    "of_host_do_placement_fenced_total",
                    &[("tenant", tenant), ("worker", scope.worker.as_str())],
                    1.0,
                );
            }
            if deps.placement.authoritative() {
                // Logged on the actor through the fenced throttle —
                // the pipeline returns the typed error untouched.
                return fail_out(out, abort, PipeFail::Acquire(e));
            }
            tracing::warn!(
                tenant = %tenant,
                worker = %scope.worker,
                %e,
                "do placement acquire failed (advisory)"
            );
            // Advisory impls keep the serial warn-and-continue: no
            // lease, and the class skips every later stage exactly
            // like a lease that never entered `leases`. The launch
            // still proceeds, so consume the one-shot proof now -
            // this is the last pipeline point before workerd can
            // open the dir.
            if let Err(msg) = consume_clean_exit_proof(scope, tenant) {
                return fail_out(out, abort, PipeFail::Restore(msg));
            }
            return out;
        }
    }
    let epoch = out.acquired.as_ref().map(|l| l.epoch.0).unwrap_or(0);
    // ---- record read — ONE GET folds the serial path's
    // `snapshot_ref` + gate `record` + WAL `writer_epoch` reads
    // (the snapshot/accepted_baseline/writer_epoch fields cannot
    // change mid-pipeline: only our epoch commits them) ----
    let mut rec_snapshot = None;
    let mut rec_accepted = None;
    let mut rec_writer_epoch = 0u64;
    if let Some(snap) = &deps.snap {
        if let Err(f) = gate(deps, abort, "record_read") {
            return fail_out(out, abort, f);
        }
        let (rec, el) = timed(tenant, "record_read", || snap.placement.record(scope));
        if let Err(f) = op_gate(deps, "record_read", el) {
            return fail_out(out, abort, f);
        }
        match rec {
            Ok(rec) => {
                if let Some(rec) = rec {
                    rec_snapshot = rec.snapshot;
                    rec_accepted = rec.accepted_baseline;
                    rec_writer_epoch = rec.writer_epoch;
                    // #417: remember the pre-claim value so a later
                    // refused claim set can be restored exactly.
                    out.writer_epoch_before_claim = Some(rec_writer_epoch);
                }
            }
            Err(e) => {
                tracing::error!(
                    tenant = %tenant,
                    class = %scope.class_key,
                    %e,
                    "do snapshot manifest read failed (fail closed)"
                );
                return fail_out(out, abort, PipeFail::Restore(e.to_string()));
            }
        }
    }
    // ---- DO1 `transferred_classes` handoff — under the freshly held
    // lease (the acquire fenced the old owner; the serialized gate
    // proved its writer dead), before workerd opens the dir ----
    let mut transfer_pending = false;
    if let Some(src_worker) = &input.transfer_src {
        if let Err(f) = gate(deps, abort, "handoff") {
            return fail_out(out, abort, f);
        }
        match crate::do_transfer::move_class_dir(
            deps.tenant_dir,
            src_worker,
            &scope.class_key,
            &scope.class_dir,
        ) {
            Ok(crate::do_transfer::HandoffMove::Moved) => {
                crate::metrics::registry().inc(
                    "of_host_do_transfer_total",
                    &[("tenant", tenant), ("outcome", "moved")],
                    1.0,
                );
                tracing::info!(
                    tenant = %tenant,
                    worker = %scope.worker,
                    from_worker = %src_worker,
                    class = %scope.class_key,
                    "do transfer: source dir moved into destination segment"
                );
            }
            Ok(crate::do_transfer::HandoffMove::Quarantined) => {
                crate::metrics::registry().inc(
                    "of_host_do_transfer_total",
                    &[("tenant", tenant), ("outcome", "quarantined-src")],
                    1.0,
                );
                tracing::error!(
                    tenant = %tenant,
                    worker = %scope.worker,
                    from_worker = %src_worker,
                    class = %scope.class_key,
                    "do transfer: dst already populated — fenced source dir quarantined"
                );
            }
            Ok(crate::do_transfer::HandoffMove::NoLocalSource) => {
                if !crate::do_transfer::dir_nonempty(&scope.class_dir) {
                    transfer_pending = true;
                }
            }
            Err(e) => {
                crate::metrics::registry().inc(
                    "of_host_do_transfer_total",
                    &[("tenant", tenant), ("outcome", "failed")],
                    1.0,
                );
                tracing::error!(
                    tenant = %tenant,
                    worker = %scope.worker,
                    from_worker = %src_worker,
                    class = %scope.class_key,
                    %e,
                    "do transfer handoff failed; refusing to launch (fail closed)"
                );
                return fail_out(out, abort, PipeFail::Handoff(e.to_string()));
            }
        }
    }
    // A durable clean-exit proof is one-shot: handoff renames data without
    // changing it, but the proof must be consumed before restore, replay or
    // workerd can mutate the dir. If it cannot be removed, the launch fails
    // closed - otherwise a crash after those writes could leave behind proof
    // that still names the old writer.
    let clean_exit = match consume_clean_exit_proof(scope, tenant) {
        Ok(proof) => proof,
        Err(msg) => return fail_out(out, abort, PipeFail::Restore(msg)),
    };
    // ---- restore committed snapshots into empty class dirs BEFORE
    // workerd opens them — a non-empty local dir wins (written under
    // a held lease, ≥ any snapshot) ----
    let Some(snap) = &deps.snap else {
        return out;
    };
    match rec_snapshot {
        Some(r) => {
            if transfer_pending
                && !crate::do_transfer::transfer_baseline_ok(
                    &r,
                    rec_accepted,
                    epoch,
                    rec_writer_epoch,
                )
            {
                crate::metrics::registry().inc(
                    "of_host_do_transfer_total",
                    &[("tenant", tenant), ("outcome", "awaiting-final-snapshot")],
                    1.0,
                );
                tracing::error!(
                    tenant = %tenant,
                    class = %scope.class_key,
                    snapshot_epoch = r.epoch,
                    "do transfer: only a periodic snapshot exists; refusing to launch (fail closed — awaiting Final baseline or admin accept)"
                );
                return fail_out(
                    out,
                    abort,
                    PipeFail::Restore("transfer baseline not provable".into()),
                );
            }
            // Stale-dir guard: a dir whose marker is OLDER than the
            // committed snapshot's epoch — or older than the record's
            // last claimed writer epoch — has suspicious provenance.
            // The writer comparison covers lineage X->Y->X (issue
            // #441) that the snapshot comparison alone misses: X
            // committed the snapshot, Y claimed `writer_epoch` and
            // wrote without ever committing a snapshot, and X's dir
            // returns stamped with X's epoch (equal to the snapshot
            // epoch, older than Y). Its healthy divergent bytes
            // predate Y's commits, so serving them as "local wins"
            // would silently roll back to a pre-Y state — and WAL
            // replay cannot rescue them, because I1 vetoes every
            // chain when snapshot epoch != writer epoch. Pass the
            // suspicion only as a hint — restore still classifies
            // the bytes and never bypasses that classification:
            // healthy divergent data (Newer/Live) fails closed as
            // ambiguous rather than being served or destroyed,
            // while Intact/Corrupt dirs take the restore path. A dir
            // stamped AT `writer_epoch` (written by the last writer
            // on this disk) is trusted and kept, unchanged.
            let local_epoch = crate::do_snapshot::local_dir_epoch(scope);
            let allow_replace = local_epoch.is_some_and(|e| e < r.epoch || e < rec_writer_epoch);
            // MIG-17-r2 (B1): restore + epoch mark + WAL replay are
            // ONE atomic preparation step — no budget/op verdict may
            // split them (a timeout between restore and replay used
            // to leave an Intact dir that skipped replay forever → a
            // silent baseline-only launch dropping committed writes).
            // The unit is gated BEFORE it and judged AFTER it, and it
            // owns a WIDER bound (`restore_timeout`) than the per-op
            // timeout — snapshot pulls legitimately outlive placement
            // round trips. `replay_pending` is the durable "tail not
            // applied" flag beside the dir: written as soon as the
            // dir is a restore product, cleared only on replay
            // success — every retry re-runs the tail.
            if let Err(f) = gate(deps, abort, "restore_read") {
                return fail_out(out, abort, f);
            }
            let pending_ctx = crate::do_snapshot::replay_pending(scope);
            let want_ctx = crate::do_snapshot::ReplayPending {
                snap_epoch: r.epoch,
                snap_seq: r.seq,
                writer_epoch: rec_writer_epoch,
            };
            // MIG-17-r3 (B1a): the marker is armed INSIDE
            // `restore_snapshot` via `pre_place` — only when the dir
            // is actually about to become a restore product. A Live
            // or Intact dir NEVER gets one here: a transient manifest
            // failure or a pre-clear crash can no longer leave a
            // marker bound to newer-than-baseline live state.
            let mark = move || {
                crate::do_snapshot::mark_replay_pending(scope, want_ctx).map_err(|e| {
                    crate::metrics::registry().inc(
                        "of_host_do_wal_replay_marker_failures_total",
                        &[("tenant", tenant)],
                        1.0,
                    );
                    tracing::error!(
                        tenant = %tenant,
                        class = %scope.class_key,
                        %e,
                        "do wal replay-pending marker write failed; fail closed"
                    );
                    e
                })
            };
            // #436: on a carried (same-epoch) switch the replace
            // below must not strand the carried tail's unshipped
            // frames (last-tick-window commits + queued backlog —
            // the replay adopts only chains already uploaded; only
            // the departing-Final path flushed first). `pre_place`
            // runs inside `restore_snapshot` only when a replace is
            // actually imminent, so a Live/Newer dir that wins pays
            // no flush. Flush BEFORE the marker: an undrainable tail
            // fails the restore closed with the dir untouched, and
            // a marker failure after a successful flush leaves the
            // shipped segments harmlessly adoptable on the retry.
            let carried = out.carried;
            let wal = snap.wal;
            let pre_place = move || -> std::io::Result<()> {
                if carried {
                    if let Some(wal) = wal {
                        if !wal.flush_before_replace(scope) {
                            crate::metrics::registry().inc(
                                "of_host_do_wal_carried_flush_incomplete_total",
                                &[("tenant", tenant)],
                                1.0,
                            );
                            tracing::error!(
                                tenant = %tenant,
                                class = %scope.class_key,
                                "do carried wal tail flush incomplete before dir replace; \
                                 refusing to replace (fail closed)"
                            );
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "carried wal tail flush incomplete before replace",
                            ));
                        }
                    }
                }
                mark()
            };
            // #1298/#1330: the lease holder that just exited cleanly was
            // also the last writer of this dir, and no replay is owed on
            // it. An unreadable pending marker counts as owed.
            let no_replay_pending = matches!(
                crate::do_snapshot::sibling_replay_pending_file(scope).try_exists(),
                Ok(false)
            );
            let clean_handoff = no_replay_pending
                && ((carried
                    && matches!(input.carry, Carry::LeaseClean(_))
                    && local_epoch == Some(epoch)
                    && rec_writer_epoch == epoch)
                    || (matches!(input.carry, Carry::None)
                        && clean_exit.is_some_and(|proof| {
                            crate::do_clean_exit::matches_restart(
                                proof,
                                epoch,
                                rec_writer_epoch,
                                local_epoch,
                            )
                        })));
            let _restoring = abort.restoring();
            let unit_t0 = Instant::now();
            // Total deadline for the download stage: `restore_timeout`
            // bounds the whole unit, and the snapshot download is the
            // part that can trickle indefinitely — thread the same
            // bound into it so the abort lands between files instead
            // of only being judged after a completed download (the
            // post-unit verdict below still covers replay). A local
            // dir that wins outright never reaches the download, so
            // this cannot reintroduce the #448 local-wins loop.
            let restore_deadline = unit_t0.checked_add(deps.cfg.restore_timeout);
            let (res, _el) = timed(tenant, "restore_read", || {
                crate::do_snapshot::restore_snapshot_with_deadline(
                    snap.store,
                    &r,
                    scope,
                    allow_replace,
                    clean_handoff,
                    snap.wal
                        .is_some()
                        .then_some(&pre_place as &dyn Fn() -> std::io::Result<()>),
                    restore_deadline,
                )
            });
            match res {
                Ok(restored) => {
                    // #413-r4 (B3): the dir is a restore product NOW —
                    // record the current lease epoch beside it BEFORE
                    // the replay mutates it. The late marker write at
                    // the end of the unit is not enough on its own: if
                    // it fails (or the process dies between placement
                    // and the write), the marker stays at E-1 beside a
                    // dir that already holds the replayed baseline, and
                    // every retry sees `allow_replace` on healthy but
                    // Newer-than-snapshot data → `AmbiguousLocal` → the
                    // class could never launch again without an
                    // operator. With the marker written here, a retry
                    // sees the current epoch (dir `Intact` → replay via
                    // the pending marker) and converges by itself.
                    if restored {
                        if let Err(f) = mark_epoch_before_launch(tenant, scope, epoch) {
                            return fail_out(out, abort, f);
                        }
                    }
                    // Replay due iff this attempt restored the dir, or
                    // an interrupted attempt's marker binds the dir to
                    // THIS baseline + writer epoch.
                    // B1a guard: a residual marker (e.g. written by an
                    // older build) on a dir holding live `*-wal`/`-shm`
                    // journal files is STALE — live commits are newer
                    // than the baseline; replaying would regress them.
                    let marker_match = pending_ctx == Some(want_ctx);
                    let live_dir = if marker_match && !restored {
                        match crate::do_snapshot::has_live_wal_frames(&scope.class_dir) {
                            Ok(live) => live,
                            Err(e) => {
                                // Fail closed: a `-wal` we cannot read
                                // is neither proof of a live dir (that
                                // would drop the owed replay, #437)
                                // nor proof of an inert one (replay
                                // could fold live commits). The marker
                                // stays for the retry.
                                tracing::error!(
                                    tenant = %tenant,
                                    class = %scope.class_key,
                                    %e,
                                    "do -wal beside the class dir is unreadable; refusing to launch (fail closed)"
                                );
                                return fail_out(
                                    out,
                                    abort,
                                    PipeFail::Restore(format!("wal frame probe: {e}")),
                                );
                            }
                        }
                    } else {
                        false
                    };
                    let needs_replay =
                        snap.wal.is_some() && (restored || (marker_match && !live_dir));
                    if live_dir {
                        crate::metrics::registry().inc(
                            "of_host_do_wal_replay_marker_stale_total",
                            &[("tenant", tenant)],
                            1.0,
                        );
                        tracing::warn!(
                            tenant = %tenant,
                            class = %scope.class_key,
                            "do wal replay-pending marker on a live dir — dropped, no replay"
                        );
                    }
                    if needs_replay {
                        // B1(b): the marker must be durably written —
                        // a failed write is a typed retryable error,
                        // never a silent proceed.
                        if let Err(e) = mark() {
                            return fail_out(
                                out,
                                abort,
                                PipeFail::Restore(format!("replay marker write: {e}")),
                            );
                        }
                        let wal = snap.wal.unwrap();
                        // WAL1: extend the baseline with the last
                        // writer's uploaded chain — only when the
                        // dir actually came FROM the snapshot (or is
                        // a marker-proven unreplayed product of it).
                        let (rep, _el2) = timed(tenant, "restore_read", || {
                            crate::do_wal::replay_for_restore(
                                snap.store,
                                &scope.class_key,
                                &scope.class_dir,
                                Some(&r),
                                rec_writer_epoch,
                                wal.replay_max_bytes(),
                                tenant,
                            )
                        });
                        match rep {
                            Ok(rep) if rep.stems_rejected > 0 => {
                                // MIG-17c: stems whose chain was
                                // selected but then failed
                                // fold/apply/integrity — those frames
                                // SHOULD have been adopted. Refuse to
                                // launch: the marker stays so a retry
                                // re-runs replay after repair.
                                crate::metrics::registry().inc(
                                    "of_host_do_wal_replay_total",
                                    &[("tenant", tenant), ("outcome", "rejected")],
                                    1.0,
                                );
                                tracing::error!(
                                    tenant = %tenant,
                                    class = %scope.class_key,
                                    stems_rejected = rep.stems_rejected,
                                    stems_applied = rep.stems_applied,
                                    "do wal replay rejected selected stems; refusing to launch (fail closed — marker kept for retry)"
                                );
                                return fail_out(
                                    out,
                                    abort,
                                    PipeFail::Restore(format!(
                                        "wal replay rejected {} stem(s)",
                                        rep.stems_rejected
                                    )),
                                );
                            }
                            Ok(rep) => {
                                crate::do_snapshot::clear_replay_pending(scope);
                                crate::metrics::registry().inc(
                                    "of_host_do_wal_replay_total",
                                    &[("tenant", tenant), ("outcome", "ok")],
                                    1.0,
                                );
                                tracing::info!(
                                    tenant = %tenant,
                                    class = %scope.class_key,
                                    segs = rep.segs_applied,
                                    frames = rep.frames_applied,
                                    last_commit_frame = rep.last_commit_frame,
                                    segs_skipped = rep.segs_skipped,
                                    truncated = rep.truncated,
                                    epoch_mismatch = rep.epoch_mismatch,
                                    "do wal replay applied post-baseline chain"
                                );
                            }
                            Err(e) => {
                                crate::metrics::registry().inc(
                                    "of_host_do_wal_replay_total",
                                    &[("tenant", tenant), ("outcome", "failed")],
                                    1.0,
                                );
                                tracing::error!(
                                    tenant = %tenant,
                                    class = %scope.class_key,
                                    %e,
                                    "do wal replay failed; refusing to launch (fail closed — baseline alone would drop committed writes)"
                                );
                                // Marker stays → retry re-runs replay.
                                return fail_out(out, abort, PipeFail::Restore(e.to_string()));
                            }
                        }
                    } else {
                        // No replay needed — clear either our own
                        // pre-mark (Intact dir, no prior marker) or a
                        // stale marker for a superseded baseline /
                        // dead writer epoch.
                        crate::do_snapshot::clear_replay_pending(scope);
                    }
                    // An undeploy that purged the worker dir while this
                    // unit restored or replayed leaves no restore product
                    // to launch: a replay over the purged prefix finds no
                    // segments and reports success. Fail closed as a typed
                    // restore failure, and do not write the lease-epoch
                    // marker, which would recreate the purged worker dir
                    // as a stray leftover.
                    if (restored || needs_replay) && !scope.class_dir.is_dir() {
                        tracing::error!(
                            tenant = %tenant,
                            class = %scope.class_key,
                            "do restored class dir vanished before launch; refusing to launch (fail closed)"
                        );
                        return fail_out(
                            out,
                            abort,
                            PipeFail::Restore("restored class dir vanished before launch".into()),
                        );
                    }
                    if let Err(f) = mark_epoch_before_launch(tenant, scope, epoch) {
                        return fail_out(out, abort, f);
                    }
                    // The ONE verdict for the whole unit, judged only
                    // now. When a restore or replay ran, an overrun still
                    // fails the attempt; the retry skips the completed
                    // unit rather than splitting it. When local data won
                    // and no replay is owed, there is no restore unit to
                    // bound: the scan has already finished, so failing
                    // cannot shorten the hold and every retry would repeat
                    // the same integrity checks without making progress
                    // (#448).
                    if (restored || needs_replay) && unit_t0.elapsed() > deps.cfg.restore_timeout {
                        tracing::error!(
                            tenant = %tenant,
                            class = %scope.class_key,
                            elapsed_ms = unit_t0.elapsed().as_millis() as u64,
                            "do restore+replay unit exceeded restore timeout; failing class (fail closed)"
                        );
                        return fail_out(out, abort, PipeFail::Budget("restore_read"));
                    }
                    crate::metrics::registry().inc(
                        "of_host_do_restore_total",
                        &[
                            ("tenant", tenant),
                            (
                                "outcome",
                                if restored {
                                    "restored"
                                } else {
                                    "skipped-local"
                                },
                            ),
                        ],
                        1.0,
                    );
                }
                Err(e) => {
                    // Restore left the dir untouched (atomic place).
                    // Our pre-mark survives → the retry re-runs the
                    // whole unit (restore again, then replay).
                    crate::metrics::registry().inc(
                        "of_host_do_restore_total",
                        &[("tenant", tenant), ("outcome", "failed")],
                        1.0,
                    );
                    tracing::error!(
                        tenant = %tenant,
                        class = %scope.class_key,
                        %e,
                        "do snapshot restore failed; refusing to launch (fail closed)"
                    );
                    // A deadline abort is the restore budget verdict,
                    // not a restore defect — same `Budget` the post-unit
                    // judgment returns when the replay portion overruns.
                    let fail = if matches!(e, crate::do_snapshot::DoSnapOp::Timeout) {
                        PipeFail::Budget("restore_read")
                    } else {
                        PipeFail::Restore(e.to_string())
                    };
                    return fail_out(out, abort, fail);
                }
            }
        }
        None => {
            if transfer_pending {
                crate::metrics::registry().inc(
                    "of_host_do_transfer_total",
                    &[("tenant", tenant), ("outcome", "awaiting-snapshot")],
                    1.0,
                );
                tracing::error!(
                    tenant = %tenant,
                    class = %scope.class_key,
                    "do transfer: no local source dir and no committed snapshot; refusing to launch (fail closed)"
                );
                return fail_out(
                    out,
                    abort,
                    PipeFail::Restore("transfer source missing and no baseline".into()),
                );
            }
            // WAL1: genesis rebuild — no baseline but the writer
            // epoch's genesis segments may reconstruct the db. Same
            // B1 atomicity: a genesis replay interrupted mid-way can
            // leave a partially-applied dir that `dir_nonempty` would
            // otherwise gate OUT of the retry's replay — the pending
            // marker (ctx 0,0 + writer epoch) forces it back in.
            if let Some(wal) = snap.wal {
                let pending_ctx = crate::do_snapshot::replay_pending(scope);
                let pending_match = pending_ctx.is_some_and(|p| {
                    p.snap_epoch == 0 && p.snap_seq == 0 && p.writer_epoch == rec_writer_epoch
                });
                // B1a parity: a genesis marker on a dir holding live
                // journal files is stale — never replay genesis frames
                // over live commits.
                let live_dir = if pending_match {
                    match crate::do_snapshot::has_live_wal_frames(&scope.class_dir) {
                        Ok(live) => live,
                        Err(e) => {
                            // Same fail-closed contract as the baseline
                            // arm: an unreadable `-wal` proves neither
                            // liveness nor inertness, so keep the
                            // marker and retry.
                            tracing::error!(
                                tenant = %tenant,
                                class = %scope.class_key,
                                %e,
                                "do -wal beside the genesis dir is unreadable; refusing to launch (fail closed)"
                            );
                            return fail_out(
                                out,
                                abort,
                                PipeFail::Restore(format!("wal frame probe: {e}")),
                            );
                        }
                    }
                } else {
                    false
                };
                if !crate::do_transfer::dir_nonempty(&scope.class_dir)
                    || (pending_match && !live_dir)
                {
                    if let Err(f) = gate(deps, abort, "restore_read") {
                        return fail_out(out, abort, f);
                    }
                    // B1(b): fail closed on the marker write — same
                    // contract as the baseline arm.
                    if let Err(e) = crate::do_snapshot::mark_replay_pending(
                        scope,
                        crate::do_snapshot::ReplayPending {
                            snap_epoch: 0,
                            snap_seq: 0,
                            writer_epoch: rec_writer_epoch,
                        },
                    ) {
                        crate::metrics::registry().inc(
                            "of_host_do_wal_replay_marker_failures_total",
                            &[("tenant", tenant)],
                            1.0,
                        );
                        tracing::error!(
                            tenant = %tenant,
                            class = %scope.class_key,
                            %e,
                            "do wal replay marker write failed — refusing genesis replay (fail closed)"
                        );
                        return fail_out(
                            out,
                            abort,
                            PipeFail::Restore(format!("replay marker write: {e}")),
                        );
                    }
                    let _restoring = abort.restoring();
                    let unit_t0 = Instant::now();
                    let (rep, _el) = timed(tenant, "restore_read", || {
                        crate::do_wal::replay_for_restore(
                            snap.store,
                            &scope.class_key,
                            &scope.class_dir,
                            None,
                            rec_writer_epoch,
                            wal.replay_max_bytes(),
                            tenant,
                        )
                    });
                    match rep {
                        // `stems_rejected` is unreachable in genesis
                        // mode: `replay_for_restore` skips every stem
                        // pre-selection (P0-C genesis `continue`), so
                        // no rejected arm is needed here.
                        Ok(_) => crate::do_snapshot::clear_replay_pending(scope),
                        Err(e) => {
                            crate::metrics::registry().inc(
                                "of_host_do_wal_replay_total",
                                &[("tenant", tenant), ("outcome", "genesis-failed")],
                                1.0,
                            );
                            tracing::error!(
                                tenant = %tenant,
                                class = %scope.class_key,
                                %e,
                                "do wal genesis replay failed; refusing to launch (fail closed)"
                            );
                            // Marker stays → retry re-runs replay.
                            return fail_out(out, abort, PipeFail::Restore(e.to_string()));
                        }
                    }
                    if unit_t0.elapsed() > deps.cfg.restore_timeout {
                        return fail_out(out, abort, PipeFail::Budget("restore_read"));
                    }
                } else if pending_ctx.is_some() {
                    // Stale genesis marker for a dead writer epoch.
                    crate::do_snapshot::clear_replay_pending(scope);
                }
            }
            if let Err(f) = mark_epoch_before_launch(tenant, scope, epoch) {
                return fail_out(out, abort, f);
            }
        }
    }
    out
}

/// Phase-2 result for one class.
///
/// `claimed` is tracked separately from `result` on purpose (#417): a
/// claim can land and a LATER step of the same class — the WAL label
/// read, its op bound, a sibling's abort — can still fail, so the
/// caller must know the stamp needs rolling back even though this
/// class reports an error.
struct Phase2Out {
    claimed: bool,
    result: Result<u64, PipeFail>,
}

impl Phase2Out {
    fn plain(seq_label: u64) -> Self {
        Self {
            claimed: false,
            result: Ok(seq_label),
        }
    }

    fn fail(f: PipeFail) -> Self {
        Self {
            claimed: false,
            result: Err(f),
        }
    }
}

/// Phase 2 for one class: writer-epoch claim → WAL seq-label read.
/// Runs only once EVERY class's phase 1 succeeded (WAL1 invariant).
fn phase_two(deps: &PipeDeps<'_>, input: &PipeIn, p1: &Phase1Out, abort: &Abort) -> Phase2Out {
    let Some(lease) = &p1.acquired else {
        return Phase2Out::plain(0);
    };
    if let Err(f) = gate(deps, abort, "claim") {
        return Phase2Out::fail(f);
    }
    let mut claimed = false;
    if deps.placement.authoritative() {
        let (res, el) = timed(deps.tenant, "claim", || {
            deps.placement.claim_writer(&input.scope, lease.epoch)
        });
        match res {
            Ok(()) => {
                // #417: the stamp LANDED — from here on any failure
                // of this class must roll it back before the launch
                // attempt is released.
                claimed = true;
                if let Err(f) = op_gate(deps, "claim", el) {
                    abort.store(true, Ordering::SeqCst);
                    return Phase2Out {
                        claimed,
                        result: Err(f),
                    };
                }
            }
            Err(e) => {
                crate::metrics::registry().inc(
                    "of_host_do_writer_claim_total",
                    &[("tenant", deps.tenant), ("outcome", "failed")],
                    1.0,
                );
                tracing::error!(
                    tenant = %deps.tenant,
                    worker = %input.scope.worker,
                    class = %input.scope.class_key,
                    %e,
                    "do writer-epoch claim failed; refusing to launch (fail closed)"
                );
                abort.store(true, Ordering::SeqCst);
                return Phase2Out::fail(PipeFail::Claim(e));
            }
        }
    }
    // WAL stream label — the committed snapshot seq AFTER the claim.
    // A read failure MUST fail closed: silently degrading to label 0
    // would start a genesis stream that can never adopt the class's
    // committed chain (its anchor lives at the real seq), turning a
    // transient store error into a permanent RPO regression. A slow
    // read still hits the op bound.
    if let Some(snap) = &deps.snap {
        if snap.wal.is_some() {
            if let Err(f) = gate(deps, abort, "record_read") {
                return Phase2Out {
                    claimed,
                    result: Err(f),
                };
            }
            let (rec, el) = timed(deps.tenant, "record_read", || {
                snap.placement.record(&input.scope)
            });
            if let Err(f) = op_gate(deps, "record_read", el) {
                return Phase2Out {
                    claimed,
                    result: Err(f),
                };
            }
            let rec = match rec {
                Ok(rec) => rec,
                Err(e) => {
                    crate::metrics::registry().inc(
                        "of_host_do_wal_label_read_failures_total",
                        &[("tenant", deps.tenant)],
                        1.0,
                    );
                    tracing::error!(
                        tenant = %deps.tenant,
                        class = %input.scope.class_key,
                        %e,
                        "do wal seq-label read failed; refusing to launch (fail closed — label 0 would be genesis)"
                    );
                    abort.store(true, Ordering::SeqCst);
                    return Phase2Out {
                        claimed,
                        result: Err(PipeFail::Restore(e.to_string())),
                    };
                }
            };
            return Phase2Out {
                claimed,
                result: Ok(rec.and_then(|x| x.snapshot).map(|x| x.seq).unwrap_or(0)),
            };
        }
    }
    Phase2Out {
        claimed,
        result: Ok(0),
    }
}

fn phase_one_guard(deps: &PipeDeps<'_>, input: &PipeIn, abort: &Abort) -> Phase1Out {
    // B2: the lease slot lives OUTSIDE the unwind boundary — the
    // moment `phase_one` takes a lease it drops a copy here, so a
    // panic mid-phase cannot strand it (the poisoned stack frame
    // dies, the slot survives, `release_all` still fences it).
    let slot: Mutex<Option<PlacementLease>> = Mutex::new(None);
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        phase_one(deps, input, abort, &slot)
    })) {
        Ok(mut o) => {
            // Belt & braces: if a store path ever set the slot without
            // `out.acquired` (a future edit), prefer the slot — a
            // reported lease is always releasable.
            if o.acquired.is_none() {
                o.acquired = slot.lock().unwrap_or_else(|e| e.into_inner()).take();
            }
            o
        }
        Err(_) => {
            abort.store(true, Ordering::SeqCst);
            let acquired = slot.lock().unwrap_or_else(|e| e.into_inner()).take();
            let carried = acquired
                .as_ref()
                .is_some_and(|l| input.carry.matches_lease(l));
            let stale_tail_epoch = match (&input.carry, &acquired) {
                (Carry::Lease(expected) | Carry::LeaseClean(expected), Some(l))
                    if l.epoch != *expected =>
                {
                    Some(expected.0)
                }
                _ => None,
            };
            Phase1Out {
                acquired,
                carried,
                stale_tail_epoch,
                writer_epoch_before_claim: None,
                result: Err(PipeFail::Restore("pipeline panic".into())),
            }
        }
    }
}

fn phase_two_guard(
    deps: &PipeDeps<'_>,
    input: &PipeIn,
    p1: &Phase1Out,
    abort: &Abort,
) -> Phase2Out {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        phase_two(deps, input, p1, abort)
    })) {
        Ok(r) => r,
        Err(_) => {
            abort.store(true, Ordering::SeqCst);
            // The panic may have hit before, inside or after the
            // claim CAS, so the stamp is unknown. Reporting it as
            // claimed is safe: the rollback CAS only touches a
            // record whose `writer_epoch` still equals this epoch.
            Phase2Out {
                claimed: true,
                result: Err(PipeFail::Restore("pipeline panic".into())),
            }
        }
    }
}

impl Carry {
    /// The lease a reaffirm produced still IS the carried epoch (a
    /// reaffirm that fell back to `acquire` — lapsed record, epoch
    /// drift — returns a different epoch and does not count as a
    /// carried lease).
    fn matches_lease(&self, lease: &PlacementLease) -> bool {
        matches!(self, Carry::Lease(e) | Carry::LeaseClean(e) if *e == lease.epoch)
    }
}

/// Identity of the physical resource a scope guard serializes: the
/// placement identity (tenant, worker, class key) AND the class dir
/// the restore writes. A transferred class also guards its source
/// dir — the handoff renames it — keyed the same way under the
/// source worker.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ScopeKey {
    tenant: String,
    worker: String,
    class_key: String,
    class_dir: std::path::PathBuf,
}

/// Process-wide per-scope locks (#439). The supervisor's actor turn
/// serializes its own switches, but nothing in the type of `run`
/// stopped a second caller (an abort racing a retry) from restoring
/// the same class dir concurrently — the guard lives here so the
/// invariant holds for every caller. Values are `Weak` so the map
/// does not grow without bound: an entry is pruned once no in-flight
/// run holds the `Arc`, and a later run for that scope mints a fresh
/// lock. Pruning only ever drops dead weaks, so two runs that both
/// cloned the same `Arc` keep excluding each other.
static SCOPE_LOCKS: Mutex<BTreeMap<ScopeKey, Weak<Mutex<()>>>> = Mutex::new(BTreeMap::new());

fn scope_keys(deps: &PipeDeps<'_>, inputs: &[PipeIn]) -> Vec<ScopeKey> {
    let mut keys = Vec::with_capacity(inputs.len());
    for input in inputs {
        let s = &input.scope;
        keys.push(ScopeKey {
            tenant: s.tenant.clone(),
            worker: s.worker.clone(),
            class_key: s.class_key.clone(),
            class_dir: s.class_dir.clone(),
        });
        if let Some(src) = &input.transfer_src {
            keys.push(ScopeKey {
                tenant: s.tenant.clone(),
                worker: src.clone(),
                class_key: s.class_key.clone(),
                class_dir: deps.tenant_dir.join(src).join(&s.class_key),
            });
        }
    }
    // Sorted + deduped: deterministic lock order (and busy report),
    // and a run whose inputs repeat a scope takes its lock once.
    keys.sort();
    keys.dedup();
    keys
}

/// The lock `Arc` for each key, minting fresh ones under the registry
/// lock. The registry lock is released before any scope lock is
/// taken, so the only lock order is registry → (dropped) and then
/// scope locks in sorted key order — no cycle is possible.
fn scope_lock_arcs(keys: &[ScopeKey]) -> Vec<Arc<Mutex<()>>> {
    let mut registry = SCOPE_LOCKS.lock().unwrap_or_else(|e| e.into_inner());
    registry.retain(|_, weak| weak.upgrade().is_some());
    keys.iter()
        .map(|key| {
            let weak = registry.entry(key.clone()).or_default();
            // A holder on another thread may drop the last `Arc`
            // (killing the weak) after the prune above but before
            // this upgrade — mint a fresh lock and repoint the entry.
            match weak.upgrade() {
                Some(arc) => arc,
                None => {
                    let arc = Arc::new(Mutex::new(()));
                    *weak = Arc::downgrade(&arc);
                    arc
                }
            }
        })
        .collect()
}

/// #417: undo the writer-epoch stamps of a phase-2 set that will not
/// launch. Called only after the claim fan-out joined and only when
/// at least one claim failed; every class whose stamp landed is
/// restored to the `writer_epoch` its phase 1 read. A rollback error
/// cannot be repaired here — it is counted and logged so the stale
/// stamp is at least observable; the record still fails closed for
/// the next attempt.
fn rollback_partial_claims(
    deps: &PipeDeps<'_>,
    inputs: &[PipeIn],
    p1: &[Phase1Out],
    p2: &[Phase2Out],
) {
    for ((input, o1), o2) in inputs.iter().zip(p1).zip(p2) {
        if !o2.claimed {
            continue;
        }
        let (Some(lease), Some(previous)) = (o1.acquired.as_ref(), o1.writer_epoch_before_claim)
        else {
            continue;
        };
        let (res, _el) = timed(deps.tenant, "claim_rollback", || {
            deps.placement
                .rollback_writer_claim(&input.scope, lease.epoch, previous)
        });
        match res {
            Ok(()) if lease.epoch.0 > previous => {
                crate::metrics::registry().inc(
                    "of_host_do_writer_claim_total",
                    &[("tenant", deps.tenant), ("outcome", "rolled-back")],
                    1.0,
                );
                tracing::info!(
                    tenant = %deps.tenant,
                    worker = %input.scope.worker,
                    class = %input.scope.class_key,
                    epoch = lease.epoch.0,
                    previous,
                    "do writer-epoch claim rolled back after a sibling claim failure"
                );
            }
            // Idempotent claim (`previous == epoch`) — no change.
            Ok(()) => {}
            Err(e) => {
                crate::metrics::registry().inc(
                    "of_host_do_writer_claim_total",
                    &[("tenant", deps.tenant), ("outcome", "rollback-failed")],
                    1.0,
                );
                tracing::error!(
                    tenant = %deps.tenant,
                    worker = %input.scope.worker,
                    class = %input.scope.class_key,
                    epoch = lease.epoch.0,
                    previous,
                    %e,
                    "do writer-epoch claim rollback failed; the stamp may name an epoch that never launched"
                );
            }
        }
    }
}

/// Run the per-class pipeline: phase 1 (acquire → record → handoff →
/// restore) for every class under `cfg.concurrency` fan-out; then —
/// only when every phase-1 result is `Ok` — phase 2 (claim →
/// seq-label) under the same bound. Outcomes arrive in input order.
///
/// #439 scope guard: before any work, the run try-locks every scope
/// it touches (sorted, deduped) and holds them until it returns. If
/// any scope is already held by a concurrent run, the whole run is
/// refused — every outcome is `PipeFail::ScopeBusy`, no lease is
/// taken and no class dir is touched — mirroring the pipeline's
/// all-or-nothing launch semantics (the supervisor releases the
/// partial set, which is empty here, and retries after its backoff).
/// Try-lock (never blocking) keeps a re-entrant or racing call from
/// deadlocking or extending the switch hold behind another run.
pub fn run(deps: &PipeDeps<'_>, inputs: &[PipeIn]) -> Vec<PipeOutcome> {
    let n = inputs.len();
    if n == 0 {
        return Vec::new();
    }
    let keys = scope_keys(deps, inputs);
    let lock_arcs = scope_lock_arcs(&keys);
    let mut held: Vec<MutexGuard<'_, ()>> = Vec::with_capacity(lock_arcs.len());
    let mut busy: Option<&ScopeKey> = None;
    for (key, arc) in keys.iter().zip(&lock_arcs) {
        match arc.try_lock() {
            Ok(guard) => held.push(guard),
            // A holder panicked while holding: the mutex is free and
            // recovering it preserves exclusivity — the panic is
            // already surfaced as that run's typed failure.
            Err(TryLockError::Poisoned(poisoned)) => held.push(poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => {
                busy = Some(key);
                break;
            }
        }
    }
    if let Some(key) = &busy {
        crate::metrics::registry().inc(
            "of_host_do_switch_scope_busy_total",
            &[("tenant", deps.tenant)],
            1.0,
        );
        tracing::error!(
            tenant = %deps.tenant,
            worker = %key.worker,
            class = %key.class_key,
            class_dir = %key.class_dir.display(),
            "do switch pipeline run refused: a concurrent run already holds this scope (fail closed, retry after the holder finishes)"
        );
        // `held` drops here, releasing the partial lock set; no
        // placement or restore work has run in this call.
        return inputs
            .iter()
            .map(|input| PipeOutcome {
                scope: input.scope.clone(),
                acquired: None,
                carried: false,
                stale_tail_epoch: None,
                result: Err(PipeFail::ScopeBusy),
            })
            .collect();
    }
    // `held` stays in scope until this function returns, covering
    // both phases (phase 2's claim is already CAS-fenced by the
    // lease, but the dir/seq-label reads share the same run).
    let k = deps.cfg.concurrency.clamp(1, MAX_CONCURRENCY).min(n);
    // MIG-17-r2 (H3): one failure kills the attempt — siblings check
    // the flag before every op and skip instead of starting new
    // acquire/download work (fail-fast, never a partial launch).
    let abort = Abort::new();
    let mut p1: Vec<Phase1Out> = fan_out(n, k, |i| phase_one_guard(deps, &inputs[i], &abort));
    // A long restore unit can outlive the leases taken before it; the
    // claim and the launch must not run on a lease already due.
    if p1.iter().all(|o| o.result.is_ok()) {
        refresh_due_leases(deps, inputs, &mut p1, k, &abort);
    }
    let all_ok = p1.iter().all(|o| o.result.is_ok());
    // WAL1 invariant: no writer-epoch claim until EVERY class's
    // acquire+handoff+restore succeeded — a failed launch never
    // advances `writer_epoch`. Phase 2 is skipped wholesale on any
    // phase-1 failure.
    let p2: Vec<Phase2Out> = if all_ok {
        fan_out(n, k, |i| phase_two_guard(deps, &inputs[i], &p1[i], &abort))
    } else {
        Vec::new()
    };
    // #417: the claim fan-out is not atomic across classes — a class
    // whose claim landed can sit beside a sibling whose claim was
    // refused, and this launch attempt is then thrown away wholesale.
    // Restore every landed stamp so `writer_epoch` keeps naming the
    // last epoch that actually opened a writer (the
    // `transfer_baseline_ok` identity `snap.epoch == writer_epoch`).
    // The rollback runs after the fan-out joins, so no claim of this
    // attempt is still in flight, and it must complete BEFORE the
    // caller fences the leases (it CASes on `holder == self`).
    if p2.iter().any(|o| o.result.is_err()) {
        rollback_partial_claims(deps, inputs, &p1, &p2);
    }
    let mut p2 = p2.into_iter();
    inputs
        .iter()
        .zip(p1)
        .map(|(input, o1)| {
            let result = match (o1.result, all_ok) {
                (Err(e), _) => Err(e),
                (Ok(()), true) => match p2.next().expect("phase2 slot").result {
                    Ok(seq_label) => Ok(PipeOk { seq_label }),
                    Err(e) => Err(e),
                },
                // Phase 2 skipped wholesale — this class's phase-1
                // lease is still reported via `acquired` so the
                // partial set releases exactly like the serial path.
                (Ok(()), false) => Ok(PipeOk { seq_label: 0 }),
            };
            PipeOutcome {
                scope: input.scope.clone(),
                acquired: o1.acquired,
                carried: o1.carried,
                stale_tail_epoch: o1.stale_tail_epoch,
                result,
            }
        })
        .collect()
}

/// Bounded-parallel fence for the launch-failure release — same
/// "release the partial set" semantics as `release_leases`, ~ceil(N/K)
/// round trips instead of N. Errors log-and-continue per class (the
/// remainder still lapses by TTL — crash semantics unchanged).
pub(crate) fn release_all(
    placement: &dyn DoPlacement,
    tenant: &str,
    leases: &[DoLeaseEntry],
    concurrency: usize,
) {
    if leases.is_empty() {
        return;
    }
    let k = concurrency.clamp(1, MAX_CONCURRENCY).min(leases.len());
    fan_out(leases.len(), k, |i| {
        let l = &leases[i];
        let (_r, _e) = timed(tenant, "release", || placement.fence(&l.scope, l.epoch));
        if let Err(e) = _r {
            tracing::warn!(
                class = %l.scope.class_key,
                %e,
                "do lease release (fence) failed; lease lapses by TTL"
            );
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    mod redeploy;

    use crate::do_placement::PlacementScope;
    use std::sync::atomic::Ordering as AOrd;
    use std::time::Duration;

    fn scope(worker: &str, key: &str) -> PlacementScope {
        // Unique placeholder dir per call: `run` locks by class_dir
        // (#439), and these tests run in parallel in one process, so
        // a shared placeholder would make unrelated tests refuse
        // each other. A test that means "same scope" clones one
        // scope (see the concurrent-run tests at the end).
        static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT_DIR.fetch_add(1, AOrd::SeqCst);
        PlacementScope {
            tenant: "t".into(),
            worker: worker.into(),
            class_key: key.into(),
            class_dir: std::path::PathBuf::from(format!("/x-{n}")),
        }
    }

    /// Injected-delay + outcome fake: `sleep` per acquire/reaffirm,
    /// per-class_key failure injection, concurrency watermark and
    /// per-op call counters.
    struct SpyPlacement {
        sleep: Duration,
        acquires: AtomicUsize,
        reaffirms: AtomicUsize,
        claims: AtomicUsize,
        fences: AtomicUsize,
        renews: AtomicUsize,
        inflight: AtomicUsize,
        max_inflight: AtomicUsize,
        fail: Mutex<std::collections::BTreeMap<String, &'static str>>,
    }

    impl SpyPlacement {
        fn new(sleep: Duration) -> Self {
            Self {
                sleep,
                acquires: AtomicUsize::new(0),
                reaffirms: AtomicUsize::new(0),
                claims: AtomicUsize::new(0),
                fences: AtomicUsize::new(0),
                renews: AtomicUsize::new(0),
                inflight: AtomicUsize::new(0),
                max_inflight: AtomicUsize::new(0),
                fail: Mutex::new(Default::default()),
            }
        }

        fn gate(&self, s: &PlacementScope) -> Result<(), PlacementError> {
            let n = self.inflight.fetch_add(1, AOrd::SeqCst) + 1;
            self.max_inflight.fetch_max(n, AOrd::SeqCst);
            std::thread::sleep(self.sleep);
            self.inflight.fetch_sub(1, AOrd::SeqCst);
            match self.fail.lock().unwrap().get(&s.class_key) {
                Some(&"fenced") => Err(PlacementError::Fenced {
                    current: 9,
                    until_ms: 0,
                }),
                Some(&"reserved") => Err(PlacementError::Reserved { until_ms: 0 }),
                Some(&"store") => Err(PlacementError::Store(std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    "store down",
                ))),
                _ => Ok(()),
            }
        }

        fn fail_on(&self, class_key: &str, kind: &'static str) {
            self.fail
                .lock()
                .unwrap()
                .insert(class_key.to_string(), kind);
        }
    }

    impl DoPlacement for SpyPlacement {
        fn authoritative(&self) -> bool {
            true
        }
        fn acquire(&self, s: &PlacementScope) -> Result<PlacementLease, PlacementError> {
            self.acquires.fetch_add(1, AOrd::SeqCst);
            self.gate(s)?;
            Ok(PlacementLease {
                epoch: PlacementEpoch(3),
                expires_at_ms: u64::MAX / 2,
            })
        }
        fn reaffirm(
            &self,
            s: &PlacementScope,
            expected: PlacementEpoch,
        ) -> Result<PlacementLease, PlacementError> {
            self.reaffirms.fetch_add(1, AOrd::SeqCst);
            self.gate(s)?;
            Ok(PlacementLease {
                epoch: expected,
                expires_at_ms: u64::MAX / 2,
            })
        }
        fn renew(&self, _s: &PlacementScope, _e: PlacementEpoch) -> Result<u64, PlacementError> {
            self.renews.fetch_add(1, AOrd::SeqCst);
            Ok(u64::MAX / 2)
        }
        fn fence(&self, _s: &PlacementScope, _e: PlacementEpoch) -> Result<(), PlacementError> {
            std::thread::sleep(self.sleep);
            self.fences.fetch_add(1, AOrd::SeqCst);
            Ok(())
        }
        fn claim_writer(
            &self,
            _s: &PlacementScope,
            _e: PlacementEpoch,
        ) -> Result<(), PlacementError> {
            self.claims.fetch_add(1, AOrd::SeqCst);
            Ok(())
        }
    }

    fn mk_deps<'a>(
        placement: &'a SpyPlacement,
        tenant_dir: &'a std::path::Path,
        cfg: PipeCfg,
    ) -> PipeDeps<'a> {
        PipeDeps {
            tenant: "t",
            tenant_dir,
            placement,
            snap: None,
            cfg,
            t0: Instant::now(),
        }
    }

    fn pipe_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("of-pipe-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn inputs(n: usize, carry: Carry) -> Vec<PipeIn> {
        (0..n)
            .map(|i| PipeIn {
                scope: scope("w", &format!("ck{i:02}")),
                carry,
                transfer_src: None,
            })
            .collect()
    }

    fn cfg(k: usize) -> PipeCfg {
        PipeCfg {
            concurrency: k,
            op_timeout: Duration::from_secs(30),
            total_budget: Duration::from_secs(30),
            restore_timeout: Duration::from_secs(120),
        }
    }

    /// THE MIG-17 bound: N classes at concurrency K cost
    /// ~ceil(N/K) single-class times — not N×. 9 classes × 80 ms at
    /// K=4 ≈ 3 rounds ≈ 240 ms wall, nowhere near the serial 720 ms.
    #[test]
    fn pipeline_bounded_wall_time_scales_with_ceil_n_over_k() {
        let p = SpyPlacement::new(Duration::from_millis(80));
        let dir = pipe_dir("t4");
        let deps = mk_deps(&p, &dir, cfg(4));
        let ins = inputs(9, Carry::None);
        let t0 = Instant::now();
        let outcomes = run(&deps, &ins);
        let el = t0.elapsed();
        assert!(outcomes.iter().all(|o| o.result.is_ok()), "all classes ok");
        assert_eq!(p.acquires.load(AOrd::SeqCst), 9);
        assert_eq!(p.claims.load(AOrd::SeqCst), 9, "phase 2 ran for all");
        assert!(
            p.max_inflight.load(AOrd::SeqCst) <= 4,
            "fan-out bound respected"
        );
        assert!(
            el < Duration::from_millis(450),
            "wall {el:?} must be ~3×80ms not 9×80ms"
        );
        assert!(el >= Duration::from_millis(160), "work actually ran");
    }

    /// Concurrency 1 keeps the serial shape — proves the bound is the
    /// fan-out, not the work.
    #[test]
    fn pipeline_concurrency_one_is_serial() {
        let p = SpyPlacement::new(Duration::from_millis(40));
        let dir = pipe_dir("t1");
        let deps = mk_deps(&p, &dir, cfg(1));
        let ins = inputs(3, Carry::None);
        let t0 = Instant::now();
        run(&deps, &ins);
        assert_eq!(p.max_inflight.load(AOrd::SeqCst), 1);
        assert!(t0.elapsed() >= Duration::from_millis(120));
    }

    /// Carried leases go through `reaffirm` — zero acquire calls —
    /// and keep their carried epoch.
    #[test]
    fn carried_leases_reaffirm_not_acquire() {
        let p = SpyPlacement::new(Duration::ZERO);
        let dir = pipe_dir("t8");
        let deps = mk_deps(&p, &dir, cfg(8));
        let ins = inputs(4, Carry::Lease(PlacementEpoch(7)));
        let outcomes = run(&deps, &ins);
        assert_eq!(p.reaffirms.load(AOrd::SeqCst), 4);
        assert_eq!(p.acquires.load(AOrd::SeqCst), 0, "no acquire writes");
        for o in &outcomes {
            assert!(o.carried, "carried flag set");
            assert_eq!(o.acquired.as_ref().unwrap().epoch.0, 7, "epoch kept");
        }
    }

    /// A reaffirm that lands a DIFFERENT epoch (the fallback path)
    /// doesn't count as carried.
    #[test]
    fn reaffirm_epoch_drift_is_not_carried() {
        struct Drift;
        impl DoPlacement for Drift {
            fn authoritative(&self) -> bool {
                true
            }
            fn acquire(&self, _s: &PlacementScope) -> Result<PlacementLease, PlacementError> {
                unreachable!()
            }
            fn reaffirm(
                &self,
                _s: &PlacementScope,
                _e: PlacementEpoch,
            ) -> Result<PlacementLease, PlacementError> {
                Ok(PlacementLease {
                    epoch: PlacementEpoch(9), // record moved: +1 path
                    expires_at_ms: u64::MAX / 2,
                })
            }
            fn fence(&self, _s: &PlacementScope, _e: PlacementEpoch) -> Result<(), PlacementError> {
                Ok(())
            }
        }
        let p = Drift;
        let dir = std::env::temp_dir().join(format!("of-pipe-drift-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let deps = PipeDeps {
            tenant: "t",
            tenant_dir: &dir,
            placement: &p,
            snap: None,
            cfg: cfg(4),
            t0: Instant::now(),
        };
        let ins = inputs(2, Carry::Lease(PlacementEpoch(7)));
        let outcomes = run(&deps, &ins);
        assert!(outcomes.iter().all(|o| o.result.is_ok() && !o.carried));
        // MIG-17c: the drift is flagged so the consumer drains the
        // still-bound-old-epoch tail before `wal.start` replaces it.
        assert!(
            outcomes
                .iter()
                .all(|o| o.stale_tail_epoch == Some(7) && o.acquired.as_ref().unwrap().epoch.0 == 9),
            "carried=7 adopted=9 → stale tail flagged: {:?}",
            outcomes.iter().map(|o| o.stale_tail_epoch).collect::<Vec<_>>()
        );
    }

    /// Fail closed on a mid-set acquire failure: the partial set is
    /// released (every acquired lease still reachable via
    /// `outcome.acquired` → `release_all`), phase-2 claims never ran
    /// (WAL1), and per-class errors keep their typed shape.
    #[test]
    fn acquire_failure_keeps_partial_set_releasable_and_skips_claims() {
        let p = SpyPlacement::new(Duration::ZERO);
        p.fail_on("ck04", "fenced");
        p.fail_on("ck07", "store");
        let dir = pipe_dir("t8");
        let deps = mk_deps(&p, &dir, cfg(8));
        let ins = inputs(9, Carry::None);
        let outcomes = run(&deps, &ins);
        assert_eq!(
            p.claims.load(AOrd::SeqCst),
            0,
            "WAL1: no claims on a failed launch"
        );
        // r2 fail-fast: the two real failures keep their typed shape;
        // classes that hadn't passed the acquire gate when the abort
        // fired report `Aborted` — both are valid skip forms.
        // Whichever injected failure fired first aborts the other
        // before its own gate — so only ONE typed failure is
        // guaranteed to survive; that one owns `last_error`.
        assert!(
            outcomes.iter().any(|o| matches!(
                o.result,
                Err(PipeFail::Acquire(PlacementError::Fenced { .. }))
                    | Err(PipeFail::Acquire(PlacementError::Store(_)))
            )),
            "at least one injected failure kept its typed shape"
        );
        for o in outcomes
            .iter()
            .filter(|o| o.scope.class_key == "ck04" || o.scope.class_key == "ck07")
        {
            assert!(o.result.is_err(), "injected class never succeeds");
            assert!(o.acquired.is_none(), "injected class never holds a lease");
        }
        assert!(
            outcomes
                .iter()
                .all(|o| o.result.is_err() || o.acquired.is_some()),
            "no class may be both Ok and unreleased"
        );
        // The partial set: every lease taken before the abort fired
        // is releasable — however many that was.
        let mut rel: Vec<DoLeaseEntry> = Vec::new();
        for o in &outcomes {
            if let Some(lease) = &o.acquired {
                rel.push(DoLeaseEntry {
                    scope: o.scope.clone(),
                    epoch: lease.epoch,
                    expires_at_ms: lease.expires_at_ms,
                });
            }
        }
        // 0..=7 — if a failing class runs first it aborts every
        // sibling before acquire; if it runs last all seven slip in.
        assert!(rel.len() <= 7);
        release_all(&p, "t", &rel, 8);
        assert_eq!(
            p.fences.load(AOrd::SeqCst) as usize,
            rel.len(),
            "partial set fully fenced"
        );
    }

    /// #417: production `ManifestDoPlacement` behind a per-class claim
    /// refusal. Every other op delegates, so the records under test are
    /// the real CAS-backed ones.
    struct ClaimFailPlacement {
        inner: ManifestDoPlacement,
        fail_claim: Mutex<std::collections::BTreeSet<String>>,
        rollbacks: AtomicUsize,
    }

    impl ClaimFailPlacement {
        fn new(store: Arc<dyn ObjectStore>) -> Self {
            Self {
                inner: ManifestDoPlacement::new(store, "cell-a", 10_000, 1_000),
                fail_claim: Mutex::new(Default::default()),
                rollbacks: AtomicUsize::new(0),
            }
        }

        fn fail_claim(&self, class_key: &str) {
            self.fail_claim
                .lock()
                .unwrap()
                .insert(class_key.to_string());
        }

        fn allow_claims(&self) {
            self.fail_claim.lock().unwrap().clear();
        }

        /// `(record epoch, writer_epoch)` for one class key.
        fn epochs(&self, class_key: &str) -> (u64, u64) {
            let rec = self
                .inner
                .record(&scope("w", class_key))
                .unwrap()
                .expect("placement record");
            (rec.epoch, rec.writer_epoch)
        }
    }

    impl DoPlacement for ClaimFailPlacement {
        fn authoritative(&self) -> bool {
            true
        }
        fn acquire(&self, s: &PlacementScope) -> Result<PlacementLease, PlacementError> {
            self.inner.acquire(s)
        }
        fn reaffirm(
            &self,
            s: &PlacementScope,
            expected: PlacementEpoch,
        ) -> Result<PlacementLease, PlacementError> {
            self.inner.reaffirm(s, expected)
        }
        fn renew(&self, s: &PlacementScope, e: PlacementEpoch) -> Result<u64, PlacementError> {
            self.inner.renew(s, e)
        }
        fn fence(&self, s: &PlacementScope, e: PlacementEpoch) -> Result<(), PlacementError> {
            self.inner.fence(s, e)
        }
        fn claim_writer(
            &self,
            s: &PlacementScope,
            e: PlacementEpoch,
        ) -> Result<(), PlacementError> {
            if self.fail_claim.lock().unwrap().contains(&s.class_key) {
                return Err(PlacementError::Store(std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    "injected claim failure",
                )));
            }
            self.inner.claim_writer(s, e)
        }
        fn rollback_writer_claim(
            &self,
            s: &PlacementScope,
            e: PlacementEpoch,
            previous: u64,
        ) -> Result<(), PlacementError> {
            self.rollbacks.fetch_add(1, AOrd::SeqCst);
            self.inner.rollback_writer_claim(s, e, previous)
        }
    }

    /// Two real classes on temp dirs, both freshly acquired at epoch 1
    /// with `writer_epoch == 0` (no writer has launched yet).
    fn claim_fail_fixture(
        tag: &str,
    ) -> (
        std::path::PathBuf,
        Vec<PipeIn>,
        Arc<dyn ObjectStore>,
        ClaimFailPlacement,
    ) {
        let dir = pipe_dir(tag);
        let tenant_dir = dir.join("do-t");
        let store: Arc<dyn ObjectStore> = Arc::new(of_objstore::MemoryStore::new());
        let placement = ClaimFailPlacement::new(store.clone());
        let ins: Vec<PipeIn> = ["ck00", "ck01"]
            .into_iter()
            .map(|key| {
                let sc = PlacementScope {
                    tenant: "t".into(),
                    worker: "w".into(),
                    class_key: key.into(),
                    class_dir: tenant_dir.join("w").join(key),
                };
                PipeIn {
                    scope: sc,
                    carry: Carry::None,
                    transfer_src: None,
                }
            })
            .collect();
        (tenant_dir, ins, store, placement)
    }

    /// #417 THE regression: phase-2 claims run per class, so a claim
    /// refusal on the second class used to leave the first class's
    /// `writer_epoch` advanced to an epoch that never opened a writer.
    /// Concurrency 1 makes the order deterministic: ck00 claims, then
    /// ck01 refuses. The landed stamp must be rolled back, so a later
    /// retry still matches the last REAL writer's Final baseline.
    #[test]
    fn claim_failure_on_second_class_rolls_back_first_writer_epoch() {
        let (tenant_dir, ins, store, placement) = claim_fail_fixture("claim-rb");
        // ck00's last REAL writer was epoch 1: claim it, then fence so
        // this attempt acquires epoch 2. ck01 has no writer yet.
        let source = placement
            .inner
            .acquire(&scope("w", "ck00"))
            .expect("source lease");
        placement
            .inner
            .claim_writer(&scope("w", "ck00"), source.epoch)
            .expect("source writer claim");
        placement
            .inner
            .fence(&scope("w", "ck00"), source.epoch)
            .expect("source fence");
        placement.fail_claim("ck01");
        let deps = PipeDeps {
            tenant: "t",
            tenant_dir: &tenant_dir,
            placement: &placement,
            snap: Some(SnapView {
                store: &store,
                placement: &placement.inner,
                wal: None,
            }),
            cfg: cfg(1),
            t0: Instant::now(),
        };
        let outcomes = run(&deps, &ins);
        assert!(
            matches!(outcomes[0].result, Ok(PipeOk { seq_label: 0 })),
            "first class's own claim landed: {:?}",
            outcomes[0].result
        );
        assert!(
            matches!(outcomes[1].result, Err(PipeFail::Claim(_))),
            "second class refused: {:?}",
            outcomes[1].result
        );
        assert_eq!(
            placement.rollbacks.load(AOrd::SeqCst),
            1,
            "exactly the landed claim is undone"
        );
        assert_eq!(
            placement.epochs("ck00"),
            (2, 1),
            "ck00: the epoch-2 stamp is rolled back to the real writer (1)"
        );
        assert_eq!(
            placement.epochs("ck01"),
            (1, 0),
            "ck01: the refused claim never stamped anything"
        );
        // The rollback is what keeps the transfer gate live: a Final
        // committed by the source at epoch 1 still satisfies a retry
        // that acquires a later epoch. Had the unlaunched epoch-2
        // stamp stayed, `snap.epoch == writer_epoch` would be false
        // (1 != 2) and the class would be stranded without operator
        // acceptance.
        let fin = crate::do_placement_store::SnapRef {
            manifest_key: crate::do_placement_store::snap_manifest_key("ck00", 1, 7),
            epoch: 1,
            seq: 7,
            files: 1,
            bytes: 1,
            at_ms: 0,
            kind: crate::do_placement_store::SnapKind::Final,
        };
        let (_, writer) = placement.epochs("ck00");
        assert!(
            crate::do_transfer::transfer_baseline_ok(&fin, None, 3, writer),
            "retry at epoch 3 accepts the last real writer's Final"
        );
    }

    /// #417 follow-up: after the rollback, the supervisor fences the
    /// released set and retries; the retry acquires epoch 2, claims it
    /// for both classes, and no stale epoch survives.
    #[test]
    fn claim_failure_retry_converges_to_fresh_writer_epochs() {
        let (tenant_dir, ins, store, placement) = claim_fail_fixture("claim-retry");
        placement.fail_claim("ck01");
        let deps = PipeDeps {
            tenant: "t",
            tenant_dir: &tenant_dir,
            placement: &placement,
            snap: Some(SnapView {
                store: &store,
                placement: &placement.inner,
                wal: None,
            }),
            cfg: cfg(1),
            t0: Instant::now(),
        };
        let out1 = run(&deps, &ins);
        assert!(out1[1].result.is_err());
        for o in &out1 {
            let lease = o.acquired.as_ref().expect("phase-1 lease");
            placement.fence(&o.scope, lease.epoch).unwrap();
        }
        placement.allow_claims();
        let out2 = run(&deps, &ins);
        assert!(
            out2.iter().all(|o| o.result.is_ok()),
            "retry launches every class: {:?}",
            out2.iter().map(|o| &o.result).collect::<Vec<_>>()
        );
        for key in ["ck00", "ck01"] {
            let (epoch, writer) = placement.epochs(key);
            assert_eq!(epoch, 2, "{key}: retry took the next epoch");
            assert_eq!(writer, 2, "{key}: the retry's writer epoch is stamped");
        }
    }

    /// A carried lease voided during the carry window must NOT
    /// launch — the consume fails at the acquire stage exactly like
    /// a fenced acquire.
    #[test]
    fn carry_lost_fails_closed_at_acquire_stage() {
        let p = SpyPlacement::new(Duration::ZERO);
        let dir = pipe_dir("t8");
        let deps = mk_deps(&p, &dir, cfg(8));
        let ins = inputs(3, Carry::Lost);
        let outcomes = run(&deps, &ins);
        assert!(
            outcomes
                .iter()
                .all(|o| matches!(o.result, Err(PipeFail::CarryLost))
                    && o.result.as_ref().err().unwrap().stage() == FailStage::Acquire
                    && o.acquired.is_none()),
            "every lost carry fails closed, nothing acquired"
        );
        assert_eq!(p.acquires.load(AOrd::SeqCst), 0);
        assert_eq!(p.reaffirms.load(AOrd::SeqCst), 0);
    }

    /// Whole-pipeline budget: once spent, unstarted ops refuse —
    /// every class fails `Budget` instead of pinning the hold open.
    #[test]
    fn total_budget_gates_unstarted_ops() {
        let p = SpyPlacement::new(Duration::ZERO);
        let dir = pipe_dir("tb");
        let deps = mk_deps(
            &p,
            &dir,
            PipeCfg {
                total_budget: Duration::ZERO,
                ..cfg(8)
            },
        );
        let ins = inputs(4, Carry::None);
        let outcomes = run(&deps, &ins);
        assert!(
            outcomes.iter().all(|o| matches!(
                o.result,
                Err(PipeFail::Budget("acquire")) | Err(PipeFail::Aborted("acquire"))
            )),
            "budget exhaustion fails every class closed (Budget or sibling-Aborted)"
        );
        assert!(
            outcomes
                .iter()
                .any(|o| matches!(o.result, Err(PipeFail::Budget(_)))),
            "at least the first gate reports the real Budget cause"
        );
        assert_eq!(p.acquires.load(AOrd::SeqCst), 0, "no op ran past budget");
    }

    /// opencounter outage (2026-12-23): a cold local scan of a large
    /// class outlived the 30 s total budget and the claim gate refused
    /// the whole tenant. Restore-unit wall time is not charged to the
    /// budget; everything else still is.
    #[test]
    fn total_budget_excludes_restore_unit_wall_time() {
        let p = SpyPlacement::new(Duration::ZERO);
        let dir = pipe_dir("tb-restore");
        let deps = mk_deps(
            &p,
            &dir,
            PipeCfg {
                total_budget: Duration::from_millis(100),
                ..cfg(8)
            },
        );
        let abort = Abort::new();
        {
            // Two overlapping restore units: their union is charged
            // once, not twice.
            let _a = abort.restoring();
            std::thread::sleep(Duration::from_millis(150));
            let _b = abort.restoring();
            std::thread::sleep(Duration::from_millis(150));
            assert!(
                gate(&deps, &abort, "claim").is_ok(),
                "in-flight restore time is excluded"
            );
        }
        let excluded = abort.restore_wall();
        assert!(excluded >= Duration::from_millis(300), "{excluded:?}");
        assert!(
            excluded < deps.t0.elapsed() + Duration::from_millis(1),
            "overlapping units are not double counted: {excluded:?}"
        );
        assert!(
            gate(&deps, &abort, "claim").is_ok(),
            "a 300 ms restore does not spend a 100 ms budget"
        );
        std::thread::sleep(Duration::from_millis(150));
        assert!(
            matches!(gate(&deps, &abort, "claim"), Err(PipeFail::Budget("claim"))),
            "time outside restore units still spends the budget"
        );
    }

    /// A lease that fell inside the renew margin during phase 1 (a long
    /// restore) is renewed before the claim; a renew refusal fails the
    /// launch closed instead of launching on a lapsing lease.
    #[test]
    fn due_lease_is_renewed_before_claim_or_fails_closed() {
        let store = std::sync::Arc::new(of_objstore::MemoryStore::new());
        let now = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(1_000_000));
        let clock = {
            let now = now.clone();
            std::sync::Arc::new(move || now.load(AOrd::SeqCst))
        };
        let placement = crate::do_placement_store::ManifestDoPlacement::new(
            store.clone(),
            "cell-a",
            10_000,
            1_000,
        )
        .with_clock(clock);
        let sc = scope("w", "renew-cls");
        let lease = placement.acquire(&sc).unwrap();
        let ins = vec![PipeIn {
            scope: sc.clone(),
            carry: Carry::None,
            transfer_src: None,
        }];
        let dir = pipe_dir("renew-due");
        let deps = PipeDeps {
            tenant: "t",
            tenant_dir: &dir,
            placement: &placement,
            snap: None,
            cfg: cfg(1),
            t0: Instant::now(),
        };
        // Lease already past its renew margin by wall clock.
        let stale = PlacementLease {
            epoch: lease.epoch,
            expires_at_ms: wall_now_ms().saturating_sub(1),
        };
        let mk = || {
            vec![Phase1Out {
                acquired: Some(stale.clone()),
                carried: false,
                stale_tail_epoch: None,
                writer_epoch_before_claim: None,
                result: Ok(()),
            }]
        };
        let abort = Abort::new();
        let mut p1 = mk();
        refresh_due_leases(&deps, &ins, &mut p1, 1, &abort);
        assert!(p1[0].result.is_ok(), "same holder renews");
        assert_eq!(
            p1[0].acquired.as_ref().unwrap().expires_at_ms,
            now.load(AOrd::SeqCst) + 10_000,
            "renewed expiry is carried to the launch"
        );
        assert!(!abort.load(AOrd::SeqCst));

        // Another holder took the class while we were restoring.
        now.fetch_add(20_000, AOrd::SeqCst);
        let other =
            crate::do_placement_store::ManifestDoPlacement::new(store, "cell-b", 10_000, 1_000)
                .with_clock({
                    let now = now.clone();
                    std::sync::Arc::new(move || now.load(AOrd::SeqCst))
                });
        other.acquire(&sc).unwrap();
        let abort = Abort::new();
        let mut p1 = mk();
        refresh_due_leases(&deps, &ins, &mut p1, 1, &abort);
        assert!(
            matches!(p1[0].result, Err(PipeFail::Acquire(_))),
            "a lost lease fails the class closed"
        );
        assert!(abort.load(AOrd::SeqCst), "and aborts the run");
    }

    /// Bounded-parallel release: 6 leases × 40 ms fences at K=6 ≈
    /// 40 ms wall — the same "partial set" release, parallel.
    #[test]
    fn release_all_is_bounded_parallel() {
        let p = SpyPlacement::new(Duration::from_millis(40));
        let rel: Vec<DoLeaseEntry> = (0..6)
            .map(|i| DoLeaseEntry {
                scope: scope("w", &format!("ck{i:02}")),
                epoch: PlacementEpoch(1),
                expires_at_ms: 0,
            })
            .collect();
        let t0 = Instant::now();
        release_all(&p, "t", &rel, 6);
        assert!(
            t0.elapsed() < Duration::from_millis(200),
            "parallel release ~1×40ms not 6×"
        );
        assert_eq!(p.fences.load(AOrd::SeqCst), 6);
    }

    /// End-to-end with the REAL manifest placement + memory store:
    /// proves `of_objstore::block_on_store` works inside the
    /// pipeline's scoped threads (the actor thread is a Tokio task,
    /// but the pipeline's workers are plain OS threads — the store
    /// future must drive on the shared objstore runtime) and that a
    /// same-holder carry reaffirms the epoch with no CAS churn.
    #[test]
    fn real_manifest_placement_carries_inside_scoped_threads() {
        let store = std::sync::Arc::new(of_objstore::MemoryStore::new());
        let placement = crate::do_placement_store::ManifestDoPlacement::new(
            store.clone(),
            "cell-a",
            10_000,
            1_000,
        );
        let classes: Vec<String> = (0..4).map(|i| format!("cls{i}")).collect();
        // Pre-acquire every class — the old generation's held set.
        let inputs: Vec<PipeIn> = classes
            .iter()
            .map(|k| {
                let sc = scope("w", k);
                let l = placement.acquire(&sc).unwrap();
                PipeIn {
                    scope: sc,
                    carry: Carry::Lease(l.epoch),
                    transfer_src: None,
                }
            })
            .collect();
        let puts = store.put_calls();
        let dir = std::env::temp_dir().join("pipe-real-manifest");
        let deps = PipeDeps {
            tenant: "t",
            tenant_dir: &dir,
            placement: &placement,
            snap: None,
            cfg: PipeCfg {
                concurrency: 4,
                op_timeout: Duration::from_secs(30),
                total_budget: Duration::from_secs(60),
                restore_timeout: Duration::from_secs(120),
            },
            t0: Instant::now(),
        };
        let outcomes = run(&deps, &inputs);
        assert!(outcomes.iter().all(|o| o.result.is_ok()));
        assert!(outcomes.iter().all(|o| o.carried));
        for (o, inp) in outcomes.iter().zip(&inputs) {
            let Carry::Lease(e) = inp.carry else {
                unreachable!()
            };
            assert_eq!(o.acquired.as_ref().unwrap().epoch, e, "epoch kept");
        }
        // Exactly ONE write per class — the writer-epoch claim. A
        // reaffirm outside the renew window costs zero CAS (the
        // serial path paid fence + re-acquire = two).
        assert_eq!(
            store.put_calls(),
            puts + inputs.len(),
            "carry adds zero CAS on top of the per-class claim"
        );
    }

    // ==================== MIG-17-r2 adversarial-review tests ====================

    fn wal_cfg() -> crate::do_wal::WalCfg {
        crate::do_wal::WalCfg {
            enabled: true,
            tick_ms: 0,
            max_dbs: 8,
            max_pending_bytes: 256 << 20,
            max_segment_bytes: 1 << 20,
            upload_attempts: 2,
            tick_upload_budget_ms: 500,
            idle_stop_ms: u64::MAX,
            flush_max_ms: 5_000,
            gc_max_per_tick: 64,
            replay_max_bytes: 1 << 30,
            rebaseline_chain_bytes: 1 << 29,
            baseline_backoff_max_ms: 300_000,
        }
    }

    fn mk_db(dir: &std::path::Path, stem: &str) -> rusqlite::Connection {
        let c = rusqlite::Connection::open(dir.join(format!("{stem}.sqlite"))).unwrap();
        c.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;")
            .unwrap();
        c.execute_batch("CREATE TABLE IF NOT EXISTS t(k TEXT PRIMARY KEY, v TEXT)")
            .unwrap();
        c
    }
    fn put(c: &rusqlite::Connection, k: &str, v: &str) {
        c.execute("INSERT OR REPLACE INTO t VALUES (?1,?2)", [k, v])
            .unwrap();
    }
    fn get_val(db: &std::path::Path, k: &str) -> Option<String> {
        let c = rusqlite::Connection::open(db).unwrap();
        c.query_row("SELECT v FROM t WHERE k=?1", [k], |r| r.get(0))
            .ok()
    }

    /// A syntactically valid 32-byte SQLite WAL header plus one stray
    /// byte: 33 bytes total, not even a whole frame header, so the
    /// file holds no frame at all (an "inert" `-wal`).
    fn write_inert_wal(path: &std::path::Path) {
        let mut h = [0u8; 32];
        h[0..4].copy_from_slice(&0x377f_0682u32.to_be_bytes()); // magic (LE cksum)
        h[4..8].copy_from_slice(&3007000u32.to_be_bytes()); // WAL format version
        h[8..12].copy_from_slice(&4096u32.to_be_bytes()); // page size
        h[12..16].copy_from_slice(&1u32.to_be_bytes()); // checkpoint seq
        h[16..20].copy_from_slice(&7u32.to_be_bytes()); // salt 1
        h[20..24].copy_from_slice(&9u32.to_be_bytes()); // salt 2
        let (c1, c2) = of_sql::wal::wal_cksum(false, (0, 0), &h[..24]);
        h[24..28].copy_from_slice(&c1.to_be_bytes());
        h[28..32].copy_from_slice(&c2.to_be_bytes());
        let mut body = h.to_vec();
        body.push(0);
        std::fs::write(path, body).unwrap();
    }

    /// A real `ManifestDoPlacement` + `MemoryStore` + committed
    /// snapshot (seq 42, baseline row 'a') + ONE post-baseline WAL
    /// segment chain (row 'b') under `{E}/42` — the exact shape a
    /// serialized switch must restore + replay.
    struct B1Fx {
        tenant_dir: std::path::PathBuf,
        scope: PlacementScope,
        epoch: PlacementEpoch,
        store: std::sync::Arc<of_objstore::MemoryStore>,
        dyn_store: std::sync::Arc<dyn ObjectStore>,
        placement: crate::do_placement_store::ManifestDoPlacement,
        wal: crate::do_wal::DoWalReplicator,
    }

    fn b1_fixture(tag: &str) -> B1Fx {
        b1_fixture_mode(tag, B1End::Gone)
    }

    /// How the writer's class dir is left after the fixture's commits.
    #[derive(Clone, Copy, PartialEq)]
    enum B1End {
        /// Dir removed — a fresh cell that must restore + replay.
        Gone,
        /// Writer conn leaked — `-wal` with frames stays (Live).
        Live,
        /// One more commit ('c') the WAL chain never saw, then a
        /// CLEAN close: SQLite checkpoints and deletes `-wal`/`-shm`,
        /// so the dir has exactly the manifest's file set with newer
        /// bytes — the shape a redeploy switch sees after workerd
        /// stopped cleanly.
        ClosedNewer,
    }

    /// `B1End::Live`: the dir stays LIVE — writer conn leaked so
    /// `obj1.sqlite-wal` persists, one post-baseline commit ('b')
    /// plus one never-uploaded live commit ('live') sit in it.
    fn b1_fixture_mode(tag: &str, end: B1End) -> B1Fx {
        b1_fixture_mode_extra_dbs(tag, end, 0, 0, 0)
    }

    /// `b1_fixture_mode` plus `extra_dbs` additional manifest databases
    /// that grow once after the snapshot (and after the WAL tail stops).
    /// The snapshot and the WAL chain stay small; only the cleanly closed
    /// local files carry the extra pages the health scan has to read.
    fn b1_fixture_mode_extra_dbs(
        tag: &str,
        end: B1End,
        extra_dbs: usize,
        extra_rows: usize,
        extra_row_bytes: usize,
    ) -> B1Fx {
        let dir = pipe_dir(tag);
        let tenant_dir = dir.join("do-t");
        let ck = "f".repeat(64);
        let class_dir = tenant_dir.join("w").join(&ck);
        std::fs::create_dir_all(&class_dir).unwrap();
        let conn = mk_db(&class_dir, "obj1");
        put(&conn, "a", "1");
        let mut extra_conns = Vec::new();
        for i in 0..extra_dbs {
            let c = mk_db(&class_dir, &format!("extra{i}"));
            put(&c, "a", "1");
            extra_conns.push(c);
        }
        let store = std::sync::Arc::new(of_objstore::MemoryStore::new());
        let dyn_store: std::sync::Arc<dyn ObjectStore> = store.clone();
        let placement = crate::do_placement_store::ManifestDoPlacement::new(
            dyn_store.clone(),
            "cell-a",
            60_000,
            1_000,
        );
        let wal = crate::do_wal::DoWalReplicator::new(
            wal_cfg(),
            dyn_store.clone(),
            dir.join("wtmp"),
            std::sync::Arc::new(|| 1_000_000u64),
        );
        let scope = PlacementScope {
            tenant: "t".into(),
            worker: "w".into(),
            class_key: ck.clone(),
            class_dir: class_dir.clone(),
        };
        let epoch = placement.acquire(&scope).unwrap().epoch;
        wal.start(&scope, epoch.0, 0);
        // First tick: the tail discovers obj1 under the PRE-begin
        // label (0) — pins + anchors + re-parses 'a'. Matching the
        // live sequence (and the do_wal tests): `on_snapshot_begin`
        // seals the label a tail was DISCOVERED under — a tail first
        // seen inside begin(42) would seal 42 itself and can_emit
        // could never pass.
        wal.tick(&ck);
        wal.on_snapshot_begin(&ck, 42);
        crate::do_snapshot::upload_snapshot(
            &dyn_store,
            &placement,
            &scope,
            epoch,
            42,
            &dir.join("snap-tmp"),
            crate::do_placement_store::SnapKind::Periodic,
            Some(&|| wal.on_snapshot_image_taken(&ck, 42)),
        )
        .unwrap();
        wal.on_snapshot_committed(&ck, 42);
        put(&conn, "b", "2");
        wal.tick(&ck);
        wal.tick(&ck);
        placement.claim_writer(&scope, epoch).unwrap();
        assert!(
            extra_dbs == 0 || end == B1End::ClosedNewer,
            "post-snapshot extra-db growth is modelled only for a clean close"
        );
        match end {
            B1End::Live => {
                // A live commit the chain NEVER saw — replaying over this
                // dir would fold it away (the B1a regression shape).
                put(&conn, "live", "3");
                std::mem::forget(conn); // keep -wal/-shm alive — dir stays Live
            }
            B1End::Gone => {
                conn.close().ok();
                // The "new cell" starts empty — the pipeline restores the
                // baseline and must replay the committed tail on top of it.
                std::fs::remove_dir_all(&class_dir).unwrap();
            }
            B1End::ClosedNewer => {
                // The old generation commits one more row, then exits
                // cleanly: its tail is dropped (releasing the reader
                // pin) so the last close checkpoints and removes -wal.
                put(&conn, "c", "3");
                wal.stop(&ck);
                conn.close().ok();
                for mut c in extra_conns {
                    put(&c, "c", "3");
                    if extra_rows > 0 {
                        // One transaction per database: these rows exist only
                        // to give integrity_check pages to scan, not to model
                        // a write workload, so per-row commits would needlessly
                        // slow the test.
                        let tx = c.transaction().unwrap();
                        for row in 0..extra_rows {
                            tx.execute(
                                "INSERT OR REPLACE INTO t VALUES (?1, zeroblob(?2))",
                                (format!("bulk{row}"), extra_row_bytes as i64),
                            )
                            .unwrap();
                        }
                        tx.commit().unwrap();
                    }
                    c.close().ok();
                }
            }
        }
        B1Fx {
            tenant_dir,
            scope,
            epoch,
            store,
            dyn_store,
            placement,
            wal,
        }
    }

    fn b1_deps(fx: &B1Fx, cfg: PipeCfg) -> PipeDeps<'_> {
        PipeDeps {
            tenant: "t",
            tenant_dir: &fx.tenant_dir,
            placement: &fx.placement,
            snap: Some(SnapView {
                store: &fx.dyn_store,
                placement: &fx.placement,
                wal: Some(&fx.wal),
            }),
            cfg,
            t0: Instant::now(),
        }
    }

    /// B1: a mid-unit replay failure must NOT strand a restored dir
    /// that suppresses the retry's replay. Attempt 1 fails the replay
    /// (injected list error); the `wal-replay-pending` marker survives
    /// beside the Intact baseline; attempt 2 re-runs the replay even
    /// though `restore_snapshot` returns Ok(false) — the post-baseline
    /// committed write lands.
    #[test]
    fn mig17r2_replay_failure_marker_forces_replay_on_retry() {
        let fx = b1_fixture("b1-fail");
        let ins = vec![PipeIn {
            scope: fx.scope.clone(),
            carry: Carry::Lease(fx.epoch),
            transfer_src: None,
        }];
        // Fail the replay's first store op (its chain listing).
        fx.store
            .inject_list_failures(vec![of_objstore::StoreError::unavailable(true, "injected")]);
        let out1 = run(&b1_deps(&fx, cfg(4)), &ins);
        assert!(
            matches!(out1[0].result, Err(PipeFail::Restore(_))),
            "attempt 1 fails at the replay: {:?}",
            out1[0].result
        );
        assert!(
            crate::do_snapshot::sibling_replay_pending_file(&fx.scope).exists(),
            "pending marker survives the failed unit"
        );
        let db = fx.scope.class_dir.join("obj1.sqlite");
        assert_eq!(get_val(&db, "a").as_deref(), Some("1"), "baseline restored");
        assert_eq!(get_val(&db, "b"), None, "the bug's silent-loss state");

        // Retry: dir verifies Intact — the PRE-r2 shape skipped the
        // replay here. The marker forces it back in.
        let out2 = run(&b1_deps(&fx, cfg(4)), &ins);
        assert!(out2[0].result.is_ok(), "retry: {:?}", out2[0].result);
        assert!(
            !crate::do_snapshot::sibling_replay_pending_file(&fx.scope).exists(),
            "marker cleared after the successful replay"
        );
        assert_eq!(
            get_val(&db, "b").as_deref(),
            Some("2"),
            "committed tail applied on the retry — no silent loss"
        );
    }

    /// #890 + B1: a zero-width `restore_timeout` now aborts the
    /// DOWNLOAD at the deadline (between files, before place)
    /// instead of completing the unit and judging afterwards. The
    /// verdict is the same `Budget` the post-unit judgment returns,
    /// nothing is placed (`pre_place` never runs, so no replay
    /// marker), and the retry re-runs the whole unit cleanly.
    #[test]
    fn mig17r2_restore_deadline_aborts_download_before_place() {
        let fx = b1_fixture("b1-slow");
        let ins = vec![PipeIn {
            scope: fx.scope.clone(),
            carry: Carry::Lease(fx.epoch),
            transfer_src: None,
        }];
        let slow = PipeCfg {
            restore_timeout: Duration::ZERO,
            ..cfg(4)
        };
        let out1 = run(&b1_deps(&fx, slow), &ins);
        assert!(
            matches!(out1[0].result, Err(PipeFail::Budget("restore_read"))),
            "deadline verdict: {:?}",
            out1[0].result
        );
        assert!(
            !fx.scope.class_dir.exists(),
            "aborted download placed nothing — local dir untouched"
        );
        assert!(
            !crate::do_snapshot::sibling_replay_pending_file(&fx.scope).exists(),
            "pre_place never ran — no replay marker beside the untouched dir"
        );
        // The retry downloads, replays, and converges.
        let out2 = run(&b1_deps(&fx, cfg(4)), &ins);
        assert!(out2[0].result.is_ok(), "converged: {:?}", out2[0].result);
        let db = fx.scope.class_dir.join("obj1.sqlite");
        assert_eq!(get_val(&db, "a").as_deref(), Some("1"));
        assert_eq!(get_val(&db, "b").as_deref(), Some("2"));
    }

    /// B1: when no download is owed (the baseline dir is already
    /// Intact, only the replay is), the unit is still judged only
    /// AS A WHOLE — even a zero-width `restore_timeout` verdict
    /// lands AFTER the replay completed (marker already cleared),
    /// and the retry converges immediately (Intact, no marker).
    #[test]
    fn mig17r2_restore_unit_bound_judged_only_after_completion() {
        let fx = b1_fixture("b1-slow2");
        let ins = vec![PipeIn {
            scope: fx.scope.clone(),
            carry: Carry::Lease(fx.epoch),
            transfer_src: None,
        }];
        // Attempt 1 (normal budget): the replay's first store op
        // fails, leaving the Intact baseline + pending marker.
        fx.store
            .inject_list_failures(vec![of_objstore::StoreError::unavailable(true, "injected")]);
        let out1 = run(&b1_deps(&fx, cfg(4)), &ins);
        assert!(
            matches!(out1[0].result, Err(PipeFail::Restore(_))),
            "attempt 1 fails at the replay: {:?}",
            out1[0].result
        );
        assert!(
            crate::do_snapshot::sibling_replay_pending_file(&fx.scope).exists(),
            "pending marker survives the failed replay"
        );
        // Attempt 2 (zero-width budget): restore skips (Intact), so
        // no download exists for the deadline to abort — the replay
        // completes first and only then is the bound judged.
        let slow = PipeCfg {
            restore_timeout: Duration::ZERO,
            ..cfg(4)
        };
        let out2 = run(&b1_deps(&fx, slow), &ins);
        assert!(
            matches!(out2[0].result, Err(PipeFail::Budget("restore_read"))),
            "post-unit verdict: {:?}",
            out2[0].result
        );
        assert!(
            !crate::do_snapshot::sibling_replay_pending_file(&fx.scope).exists(),
            "replay completed before the verdict — marker cleared"
        );
        let db = fx.scope.class_dir.join("obj1.sqlite");
        assert_eq!(
            get_val(&db, "b").as_deref(),
            Some("2"),
            "the replay fully completed before its bound was judged"
        );
        // A normal retry skips restore AND replay — the dir is Intact
        // and provably replayed.
        let out3 = run(&b1_deps(&fx, cfg(4)), &ins);
        assert!(out3[0].result.is_ok(), "converged: {:?}", out3[0].result);
    }

    /// MIG-17c: a segment that decodes + applies but leaves a corrupt
    /// image is a HARD rejection (`stems_rejected`), never a skip —
    /// the stem was selected for the current epoch's chain, so its
    /// frames are committed state the baseline alone would drop.
    /// Restore fails closed, the pending marker survives, and after
    /// the segment is repaired the retry adopts complete data.
    #[test]
    fn mig17c_rejected_stem_fails_closed_until_repaired() {
        let fx = b1_fixture("17c-rej");
        let ins = vec![PipeIn {
            scope: fx.scope.clone(),
            carry: Carry::Lease(fx.epoch),
            transfer_src: None,
        }];
        // Corrupt the 'b' chain segment: mangle every frame's page
        // image then RE-encode — the seg-level sha256 passes, the
        // post-apply integrity_check is what rejects it.
        // The 'b' chain lives under seq label 42 (0x2a) — a seq-0
        // pre-anchor seg would be a legitimate POLICY skip, not a
        // rejection.
        let seg_key = fx
            .store
            .keys()
            .into_iter()
            .find(|k| {
                k.contains("/wal/obj1/") && k.contains("/000000000000002a/") && k.ends_with(".seg")
            })
            .expect("fixture emitted one seg");
        let orig = of_objstore::block_on_store(fx.store.get(&seg_key))
            .unwrap()
            .unwrap()
            .body;
        let mut seg = of_sql::seg::decode(&orig).unwrap();
        assert!(!seg.frames.is_empty());
        for f in &mut seg.frames {
            for b in f.data.iter_mut().take(64) {
                *b = 0xAA;
            }
        }
        fx.store.corrupt(&seg_key, of_sql::seg::encode(&seg));

        let out1 = run(&b1_deps(&fx, cfg(4)), &ins);
        assert!(
            matches!(out1[0].result, Err(PipeFail::Restore(_))),
            "rejected stem ⇒ restore failure, not a clean restore: {:?}",
            out1[0].result
        );
        assert!(
            crate::do_snapshot::sibling_replay_pending_file(&fx.scope).exists(),
            "marker kept — a retry must re-run replay after repair"
        );

        // Repair the segment (restore the original bytes) and retry:
        // complete data, marker cleared.
        fx.store.corrupt(&seg_key, orig);
        let out2 = run(&b1_deps(&fx, cfg(4)), &ins);
        assert!(out2[0].result.is_ok(), "retry: {:?}", out2[0].result);
        assert!(
            !crate::do_snapshot::sibling_replay_pending_file(&fx.scope).exists(),
            "marker cleared on the successful retry"
        );
        let db = fx.scope.class_dir.join("obj1.sqlite");
        assert_eq!(get_val(&db, "a").as_deref(), Some("1"));
        assert_eq!(
            get_val(&db, "b").as_deref(),
            Some("2"),
            "repaired segment adopted — complete data, nothing skipped"
        );
    }

    /// MIG-17-r3 (B1a): a residual marker that happens to MATCH the
    /// current baseline+writer context on a LIVE dir is stale by
    /// definition — replaying genesis/baseline segments would fold
    /// the live `-wal` away and regress commits. The pipeline must
    /// drop it, clear the marker, and never replay. Then a MISMATCHED
    /// marker (older writer epoch, e.g. a departed same-name class's
    /// leftover) is cleared without replay either.
    #[test]
    fn mig17r3_residual_marker_on_live_dir_never_replays() {
        let fx = b1_fixture_mode("b1-live", B1End::Live);
        let want = crate::do_snapshot::ReplayPending {
            snap_epoch: fx.epoch.0,
            snap_seq: 42,
            writer_epoch: fx.epoch.0,
        };
        crate::do_snapshot::mark_replay_pending(&fx.scope, want).unwrap();
        let marker = crate::do_snapshot::sibling_replay_pending_file(&fx.scope);
        assert!(marker.exists(), "residual marker planted");
        assert!(
            crate::do_snapshot::has_live_wal_frames(&fx.scope.class_dir).unwrap(),
            "fixture must be live — -wal present"
        );
        let ins = vec![PipeIn {
            scope: fx.scope.clone(),
            carry: Carry::Lease(fx.epoch),
            transfer_src: None,
        }];
        let out = run(&b1_deps(&fx, cfg(4)), &ins);
        assert!(out[0].result.is_ok(), "live dir: {:?}", out[0].result);
        let db = fx.scope.class_dir.join("obj1.sqlite");
        assert_eq!(get_val(&db, "b").as_deref(), Some("2"), "chain commit kept");
        assert_eq!(
            get_val(&db, "live").as_deref(),
            Some("3"),
            "unpublished live commit survived — no replay folded it away"
        );
        assert!(!marker.exists(), "stale marker cleared");

        // Mismatched ctx (same key, older writer epoch — e.g. a
        // departed same-name class): also cleared, still no replay.
        crate::do_snapshot::mark_replay_pending(
            &fx.scope,
            crate::do_snapshot::ReplayPending {
                snap_epoch: fx.epoch.0,
                snap_seq: 42,
                writer_epoch: fx.epoch.0 - 1,
            },
        )
        .unwrap();
        let out2 = run(&b1_deps(&fx, cfg(4)), &ins);
        assert!(out2[0].result.is_ok(), "retry: {:?}", out2[0].result);
        assert_eq!(get_val(&db, "live").as_deref(), Some("3"));
        assert!(
            !marker.exists(),
            "mismatched marker cleared — no extra replay"
        );
    }

    /// #437: a `-wal` with no complete frame is NOT a live dir. The
    /// old length test (`> 32 bytes`) counted a 33-byte header+stray-
    /// byte file as live, so a matching replay-pending marker on an
    /// otherwise unrestored baseline was dropped and the owed replay
    /// silently lost. The probe must parse the frame area instead:
    /// the marker survives the failed attempt and is cleared only by
    /// a successful replay.
    #[test]
    fn inert_wal_beside_matching_marker_still_replays() {
        let fx = b1_fixture("b1-inert-wal");
        let ins = vec![PipeIn {
            scope: fx.scope.clone(),
            carry: Carry::Lease(fx.epoch),
            transfer_src: None,
        }];
        let marker = crate::do_snapshot::sibling_replay_pending_file(&fx.scope);
        let db = fx.scope.class_dir.join("obj1.sqlite");

        // Attempt 1: fail the replay after the restore placed the
        // baseline — the exact interrupted-restore shape (Intact dir
        // + matching marker, nothing replayed yet).
        fx.store
            .inject_list_failures(vec![of_objstore::StoreError::unavailable(true, "injected")]);
        let out1 = run(&b1_deps(&fx, cfg(4)), &ins);
        assert!(
            matches!(out1[0].result, Err(PipeFail::Restore(_))),
            "attempt 1 fails at the replay: {:?}",
            out1[0].result
        );
        assert!(marker.exists(), "marker survives the failed unit");
        assert_eq!(get_val(&db, "a").as_deref(), Some("1"), "baseline restored");
        assert_eq!(get_val(&db, "b"), None, "the owed replay is pending");

        // An inert 33-byte `-wal`: a valid header plus one byte, no
        // frame. It materializes beside any WAL-mode database.
        let wal = fx.scope.class_dir.join("obj1.sqlite-wal");
        write_inert_wal(&wal);
        assert_eq!(std::fs::metadata(&wal).unwrap().len(), 33);
        assert!(
            !crate::do_snapshot::has_live_wal_frames(&fx.scope.class_dir).unwrap(),
            "33-byte header+byte `-wal` holds no frame"
        );

        // Retry: no restore (the dir is intact), but the matching
        // marker still owes the replay — the inert `-wal` must not
        // make the pipeline treat the dir as live.
        let out2 = run(&b1_deps(&fx, cfg(4)), &ins);
        assert!(out2[0].result.is_ok(), "retry: {:?}", out2[0].result);
        assert_eq!(
            get_val(&db, "b").as_deref(),
            Some("2"),
            "replay ran over the inert `-wal` — owed commit not lost"
        );
        assert!(
            !marker.exists(),
            "marker cleared only after the successful replay"
        );
    }

    /// #437: an unreadable `-wal` is explicitly "cannot tell", not
    /// "live". Treating it live would drop the matching marker and
    /// lose the owed replay, so the pipeline must fail closed and
    /// keep the marker for a retry.
    #[test]
    fn unreadable_wal_beside_matching_marker_fails_closed() {
        let fx = b1_fixture_mode("b1-unreadable-wal", B1End::ClosedNewer);
        let ins = vec![PipeIn {
            scope: fx.scope.clone(),
            carry: Carry::Lease(fx.epoch),
            transfer_src: None,
        }];
        let marker = crate::do_snapshot::sibling_replay_pending_file(&fx.scope);
        crate::do_snapshot::mark_replay_pending(
            &fx.scope,
            crate::do_snapshot::ReplayPending {
                snap_epoch: fx.epoch.0,
                snap_seq: 42,
                writer_epoch: fx.epoch.0,
            },
        )
        .unwrap();
        // A dangling symlink named `*-wal`: opening it fails, so the
        // frame probe cannot decide whether the dir is live.
        std::os::unix::fs::symlink(
            fx.scope.class_dir.join("missing-wal-target"),
            fx.scope.class_dir.join("obj1.sqlite-wal"),
        )
        .unwrap();

        let out = run(&b1_deps(&fx, cfg(4)), &ins);
        match &out[0].result {
            Err(PipeFail::Restore(detail)) => assert!(
                detail.contains("wal frame probe"),
                "must fail at the frame probe, not elsewhere: {detail}"
            ),
            other => panic!("unreadable -wal must fail closed: {other:?}"),
        }
        assert!(marker.exists(), "marker kept for the retry");
    }

    /// MIG-17-r3 (B1b): a marker that cannot be durably written is a
    /// typed fail-closed error — the restore must NOT proceed into a
    /// product dir. The marker path pre-created as a DIRECTORY makes
    /// `atomic_write`'s rename fail (file → dir), exercising exactly
    /// the write-failure arm inside `restore_snapshot`'s `pre_place`.
    #[test]
    fn mig17r3_marker_write_failure_fails_closed() {
        let fx = b1_fixture("b1-markfail");
        let marker = crate::do_snapshot::sibling_replay_pending_file(&fx.scope);
        std::fs::create_dir(&marker).unwrap(); // rename-over-dir → io error
        let ins = vec![PipeIn {
            scope: fx.scope.clone(),
            carry: Carry::Lease(fx.epoch),
            transfer_src: None,
        }];
        let out = run(&b1_deps(&fx, cfg(4)), &ins);
        assert!(
            matches!(out[0].result, Err(PipeFail::Restore(_))),
            "marker write failure = typed retryable failure: {:?}",
            out[0].result
        );
        assert!(
            !fx.scope.class_dir.join("obj1.sqlite").exists(),
            "fail closed: no restore product without a durable marker"
        );
        // Retry after the fs fault heals converges normally.
        std::fs::remove_dir(&marker).unwrap();
        let out2 = run(&b1_deps(&fx, cfg(4)), &ins);
        assert!(
            out2[0].result.is_ok(),
            "retry converges: {:?}",
            out2[0].result
        );
        let db = fx.scope.class_dir.join("obj1.sqlite");
        assert_eq!(get_val(&db, "b").as_deref(), Some("2"));
    }

    /// Two-stem variant of [`b1_fixture`]: the baseline image (seq 42)
    /// holds row 'a' for `obj1` and `obj2`, and the post-baseline tail
    /// holds row 'b' for each. The stems replay in `obj1`, `obj2`
    /// order, so a failure on `obj2` leaves `obj1` already applied.
    fn b1_two_stem_fixture(tag: &str) -> B1Fx {
        let dir = pipe_dir(tag);
        let tenant_dir = dir.join("do-t");
        let ck = "f".repeat(64);
        let class_dir = tenant_dir.join("w").join(&ck);
        std::fs::create_dir_all(&class_dir).unwrap();
        let conn1 = mk_db(&class_dir, "obj1");
        put(&conn1, "a", "1");
        let conn2 = mk_db(&class_dir, "obj2");
        put(&conn2, "a", "1");
        let store = std::sync::Arc::new(of_objstore::MemoryStore::new());
        let dyn_store: std::sync::Arc<dyn ObjectStore> = store.clone();
        let placement = crate::do_placement_store::ManifestDoPlacement::new(
            dyn_store.clone(),
            "cell-a",
            60_000,
            1_000,
        );
        let wal = crate::do_wal::DoWalReplicator::new(
            wal_cfg(),
            dyn_store.clone(),
            dir.join("wtmp"),
            std::sync::Arc::new(|| 1_000_000u64),
        );
        let scope = PlacementScope {
            tenant: "t".into(),
            worker: "w".into(),
            class_key: ck.clone(),
            class_dir: class_dir.clone(),
        };
        let epoch = placement.acquire(&scope).unwrap().epoch;
        wal.start(&scope, epoch.0, 0);
        wal.tick(&ck);
        wal.on_snapshot_begin(&ck, 42);
        crate::do_snapshot::upload_snapshot(
            &dyn_store,
            &placement,
            &scope,
            epoch,
            42,
            &dir.join("snap-tmp"),
            crate::do_placement_store::SnapKind::Periodic,
            Some(&|| wal.on_snapshot_image_taken(&ck, 42)),
        )
        .unwrap();
        wal.on_snapshot_committed(&ck, 42);
        put(&conn1, "b", "2");
        put(&conn2, "b", "2");
        wal.tick(&ck);
        wal.tick(&ck);
        placement.claim_writer(&scope, epoch).unwrap();
        conn1.close().ok();
        conn2.close().ok();
        // The "new cell" starts empty — the pipeline restores the
        // baseline and must replay BOTH committed tails on top of it.
        std::fs::remove_dir_all(&class_dir).unwrap();
        B1Fx {
            tenant_dir,
            scope,
            epoch,
            store,
            dyn_store,
            placement,
            wal,
        }
    }

    /// Multi-stem replay is applied stem by stem. A failure on the
    /// SECOND stem (a corrupt chain) must leave the replay-pending
    /// marker in place after the first stem has already been applied,
    /// and the retry must converge to the complete state: every row
    /// exactly once, every db `integrity_check`-clean, marker cleared.
    #[test]
    fn mig17_two_stem_replay_failure_keeps_marker_and_retry_converges() {
        let fx = b1_two_stem_fixture("b1-two-stem");
        let ins = vec![PipeIn {
            scope: fx.scope.clone(),
            carry: Carry::Lease(fx.epoch),
            transfer_src: None,
        }];
        // Corrupt ONLY obj2's post-baseline chain: obj1 replays first
        // and lands, object2's frame pages fail the post-apply check.
        let seg_key = fx
            .store
            .keys()
            .into_iter()
            .find(|k| {
                k.contains("/wal/obj2/") && k.contains("/000000000000002a/") && k.ends_with(".seg")
            })
            .expect("fixture emitted an obj2 chain seg");
        let orig = of_objstore::block_on_store(fx.store.get(&seg_key))
            .unwrap()
            .unwrap()
            .body;
        let mut seg = of_sql::seg::decode(&orig).unwrap();
        assert!(!seg.frames.is_empty());
        for f in &mut seg.frames {
            for b in f.data.iter_mut().take(64) {
                *b = 0xAA;
            }
        }
        fx.store.corrupt(&seg_key, of_sql::seg::encode(&seg));

        let out1 = run(&b1_deps(&fx, cfg(4)), &ins);
        assert!(
            matches!(out1[0].result, Err(PipeFail::Restore(_))),
            "rejected stem ⇒ restore failure, not a clean restore: {:?}",
            out1[0].result
        );
        assert!(
            crate::do_snapshot::sibling_replay_pending_file(&fx.scope).exists(),
            "marker kept: the retry must replay the full multi-stem set"
        );
        let db1 = fx.scope.class_dir.join("obj1.sqlite");
        let db2 = fx.scope.class_dir.join("obj2.sqlite");
        // obj1 was applied before obj2 failed (stems replay in name
        // order); obj2's rejected chain is never partially installed.
        assert_eq!(get_val(&db1, "a").as_deref(), Some("1"));
        assert_eq!(
            get_val(&db1, "b").as_deref(),
            Some("2"),
            "the first stem's chain landed before the second failed"
        );
        assert_eq!(get_val(&db2, "a").as_deref(), Some("1"));
        assert_eq!(
            get_val(&db2, "b"),
            None,
            "the rejected stem is served from the baseline only"
        );

        // Repair the chain and retry: the marker forces replay over
        // the partially-replayed dir, and re-applying obj1's frames
        // must be idempotent (no duplicate rows) with healthy pages.
        fx.store.corrupt(&seg_key, orig);
        let out2 = run(&b1_deps(&fx, cfg(4)), &ins);
        assert!(out2[0].result.is_ok(), "retry: {:?}", out2[0].result);
        assert!(
            !crate::do_snapshot::sibling_replay_pending_file(&fx.scope).exists(),
            "marker cleared after the successful multi-stem replay"
        );
        for db in [&db1, &db2] {
            assert_eq!(get_val(db, "a").as_deref(), Some("1"), "{}", db.display());
            assert_eq!(
                get_val(db, "b").as_deref(),
                Some("2"),
                "{}: repaired chain adopted",
                db.display()
            );
            let c = rusqlite::Connection::open(db).unwrap();
            let rows: i64 = c
                .query_row("SELECT COUNT(*) FROM t", [], |r| r.get(0))
                .unwrap();
            assert_eq!(
                rows,
                2,
                "{}: no duplicate rows after replay retry",
                db.display()
            );
            assert_eq!(
                c.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))
                    .unwrap(),
                "ok",
                "{}: integrity_check after replay retry",
                db.display()
            );
        }
    }

    /// #450: interrupt a replay halfway — the first stem's frames are
    /// already installed, the second stem's chain is rejected — and
    /// retry. The partially replayed dir now classifies `Newer`
    /// against the baseline (healthy bytes, same file set), the
    /// replay-pending marker that survived the failed attempt still
    /// matches this baseline + writer epoch, and no live `-wal`
    /// frames sit beside it. The retry must therefore run the replay
    /// again over frames `obj1` has already applied, not restore over
    /// them. Full-page frame writes must make that re-apply
    /// idempotent: every DB passes `integrity_check` with each
    /// committed row present exactly once — nothing duplicated,
    /// nothing lost.
    #[test]
    fn newer_dir_with_matching_marker_replays_applied_frames_idempotently() {
        let fx = b1_two_stem_fixture("b1-newer-marker");
        let ins = vec![PipeIn {
            scope: fx.scope.clone(),
            carry: Carry::Lease(fx.epoch),
            transfer_src: None,
        }];
        // Interrupt the replay after obj1: corrupt only obj2's
        // post-baseline chain (the same injection as the two-stem
        // partial-failure test above).
        let seg_key = fx
            .store
            .keys()
            .into_iter()
            .find(|k| {
                k.contains("/wal/obj2/") && k.contains("/000000000000002a/") && k.ends_with(".seg")
            })
            .expect("fixture emitted an obj2 chain seg");
        let orig = of_objstore::block_on_store(fx.store.get(&seg_key))
            .unwrap()
            .unwrap()
            .body;
        let mut seg = of_sql::seg::decode(&orig).unwrap();
        assert!(!seg.frames.is_empty());
        for f in &mut seg.frames {
            for b in f.data.iter_mut().take(64) {
                *b = 0xAA;
            }
        }
        fx.store.corrupt(&seg_key, of_sql::seg::encode(&seg));

        let out1 = run(&b1_deps(&fx, cfg(4)), &ins);
        assert!(
            matches!(out1[0].result, Err(PipeFail::Restore(_))),
            "rejected stem => restore failure, not a clean restore: {:?}",
            out1[0].result
        );
        let db1 = fx.scope.class_dir.join("obj1.sqlite");
        let db2 = fx.scope.class_dir.join("obj2.sqlite");
        assert_eq!(
            get_val(&db1, "b").as_deref(),
            Some("2"),
            "halfway state: obj1's frames already applied"
        );
        assert_eq!(get_val(&db2, "b"), None, "halfway state: obj2 not applied");

        // Pin the #450 preconditions for the retry: a `Newer` verdict
        // against the seq-42 baseline, a still-matching
        // replay-pending marker, and no live WAL frames.
        assert!(
            !crate::do_snapshot::has_live_wal_frames(&fx.scope.class_dir).unwrap(),
            "no live WAL frames beside the partially replayed dir"
        );
        let want = crate::do_snapshot::ReplayPending {
            snap_epoch: fx.epoch.0,
            snap_seq: 42,
            writer_epoch: fx.epoch.0,
        };
        assert_eq!(
            crate::do_snapshot::replay_pending(&fx.scope),
            Some(want),
            "replay-pending marker survived and still matches this baseline + writer epoch"
        );
        let manifest_key =
            crate::do_placement_store::snap_manifest_key(&fx.scope.class_key, fx.epoch.0, 42);
        let manifest = of_objstore::block_on_store(fx.store.get(&manifest_key))
            .unwrap()
            .expect("baseline manifest");
        let meta: of_sql::do_snap::SnapshotMeta = serde_json::from_slice(&manifest.body).unwrap();
        assert_eq!(
            crate::do_snapshot::local_restore_state(&fx.scope.class_dir, &meta),
            crate::do_snapshot::LocalDirState::Newer(vec!["obj1.sqlite".to_string()]),
            "already-applied obj1 frames make the dir Newer, not Intact/Corrupt/Live"
        );

        // Repair obj2's chain and retry: replay re-applies obj1's
        // frames over the already-applied pages, then adopts obj2's.
        fx.store.corrupt(&seg_key, orig);
        let out2 = run(&b1_deps(&fx, cfg(4)), &ins);
        assert!(out2[0].result.is_ok(), "retry: {:?}", out2[0].result);
        assert!(
            !crate::do_snapshot::sibling_replay_pending_file(&fx.scope).exists(),
            "marker cleared after the successful retry replay"
        );
        for db in [&db1, &db2] {
            assert_eq!(get_val(db, "a").as_deref(), Some("1"), "{}", db.display());
            assert_eq!(
                get_val(db, "b").as_deref(),
                Some("2"),
                "{}: committed tail present, not lost",
                db.display()
            );
            let c = rusqlite::Connection::open(db).unwrap();
            let rows: i64 = c
                .query_row("SELECT COUNT(*) FROM t", [], |r| r.get(0))
                .unwrap();
            assert_eq!(
                rows,
                2,
                "{}: exactly the two committed rows, no duplicates",
                db.display()
            );
            assert_eq!(
                c.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))
                    .unwrap(),
                "ok",
                "{}: integrity_check passes after re-apply",
                db.display()
            );
        }
    }

    /// Store wrapper: forwards to `MemoryStore`; `get` panics once the
    /// per-key call count reaches `panic_at` — used to fault the
    /// record read AFTER acquire/reaffirm (B2 panic-leak path).
    struct PanicStore {
        inner: of_objstore::MemoryStore,
        panic_key: String,
        panic_at: usize,
        gets: Mutex<std::collections::BTreeMap<String, usize>>,
    }

    impl PanicStore {
        fn new(panic_key: String, panic_at: usize) -> Self {
            Self {
                inner: of_objstore::MemoryStore::new(),
                panic_key,
                panic_at,
                gets: Mutex::new(Default::default()),
            }
        }
    }

    #[async_trait::async_trait]
    impl ObjectStore for PanicStore {
        async fn get(
            &self,
            k: &str,
        ) -> Result<Option<of_objstore::StoredObject>, of_objstore::StoreError> {
            let n = {
                let mut g = self.gets.lock().unwrap();
                let e = g.entry(k.to_string()).or_default();
                *e += 1;
                *e
            };
            if k == self.panic_key && n == self.panic_at {
                panic!("injected panic on get({k})");
            }
            self.inner.get(k).await
        }
        async fn head(
            &self,
            k: &str,
        ) -> Result<Option<of_objstore::ObjectMeta>, of_objstore::StoreError> {
            self.inner.head(k).await
        }
        async fn put_if_none_match(
            &self,
            k: &str,
            b: &[u8],
        ) -> Result<String, of_objstore::StoreError> {
            self.inner.put_if_none_match(k, b).await
        }
        async fn put_if_match(
            &self,
            k: &str,
            e: &str,
            b: &[u8],
        ) -> Result<String, of_objstore::StoreError> {
            self.inner.put_if_match(k, e, b).await
        }
        async fn put(&self, k: &str, b: &[u8]) -> Result<String, of_objstore::StoreError> {
            self.inner.put(k, b).await
        }
        async fn list(&self, p: &str) -> Result<of_objstore::ListPage, of_objstore::StoreError> {
            self.inner.list(p).await
        }
        async fn delete(&self, k: &str) -> Result<(), of_objstore::StoreError> {
            self.inner.delete(k).await
        }
    }

    /// B2: a panic AFTER the lease was taken (here: the phase-1 record
    /// read) must still surface the lease for the release set — for a
    /// plain acquire and a carried reaffirm alike. Proven against the
    /// REAL manifest placement: after `release_all`, the record is a
    /// dead marker (holder empty, expiry zeroed).
    #[test]
    fn mig17r2_panic_after_acquire_still_releases_the_lease() {
        for carry in [Carry::None, Carry::Lost] {
            let _ = carry; // (carried variant covered below)
        }
        let dir = pipe_dir("b2-acq");
        let tenant_dir = dir.join("do-t");
        let ck = "a".repeat(64);
        // Panic on the SECOND placement-record read: get#1 = acquire,
        // get#2 = phase-1 record read.
        let store = std::sync::Arc::new(PanicStore::new(
            crate::do_placement_store::placement_key(&ck),
            2,
        ));
        let dyn_store: std::sync::Arc<dyn ObjectStore> = store.clone();
        let placement = crate::do_placement_store::ManifestDoPlacement::new(
            dyn_store.clone(),
            "cell-a",
            60_000,
            1_000,
        );
        let sc = PlacementScope {
            tenant: "t".into(),
            worker: "w".into(),
            class_key: ck.clone(),
            class_dir: tenant_dir.join("w").join(&ck),
        };
        std::fs::create_dir_all(&sc.class_dir).unwrap();
        let deps = PipeDeps {
            tenant: "t",
            tenant_dir: &tenant_dir,
            placement: &placement,
            snap: Some(SnapView {
                store: &dyn_store,
                placement: &placement,
                wal: None,
            }),
            cfg: cfg(4),
            t0: Instant::now(),
        };
        let ins = vec![PipeIn {
            scope: sc.clone(),
            carry: Carry::None,
            transfer_src: None,
        }];
        let outcomes = run(&deps, &ins);
        assert!(
            outcomes[0].result.is_err(),
            "panic surfaces as a typed failure"
        );
        let lease = outcomes[0]
            .acquired
            .clone()
            .expect("B2: the panicked phase still surfaces its lease");
        release_all(
            &placement,
            "t",
            &[DoLeaseEntry {
                scope: outcomes[0].scope.clone(),
                epoch: lease.epoch,
                expires_at_ms: lease.expires_at_ms,
            }],
            4,
        );
        let rec = placement.record(&sc).unwrap().unwrap();
        assert!(
            rec.holder.is_empty() && rec.expires_at_ms == 0,
            "lease fenced — not left live past a panicked attempt"
        );
    }

    /// B2: same guarantee on the CARRIED path — a panic after
    /// reaffirm must not strand the carried lease (it was already
    /// `take`n out of `carried_map` — no list owned it anymore).
    #[test]
    fn mig17r2_panic_after_reaffirm_still_releases_carried_lease() {
        let dir = pipe_dir("b2-carry");
        let tenant_dir = dir.join("do-t");
        let ck = "b".repeat(64);
        // get#1 = the fixture's old-gen acquire, get#2 = reaffirm,
        // get#3 = the phase-1 record read (the panic lands AFTER the
        // carried lease was reaffirmed into the slot).
        let store = std::sync::Arc::new(PanicStore::new(
            crate::do_placement_store::placement_key(&ck),
            3,
        ));
        let dyn_store: std::sync::Arc<dyn ObjectStore> = store.clone();
        let placement = crate::do_placement_store::ManifestDoPlacement::new(
            dyn_store.clone(),
            "cell-a",
            60_000,
            1_000,
        );
        let sc = PlacementScope {
            tenant: "t".into(),
            worker: "w".into(),
            class_key: ck.clone(),
            class_dir: tenant_dir.join("w").join(&ck),
        };
        std::fs::create_dir_all(&sc.class_dir).unwrap();
        let epoch = placement.acquire(&sc).unwrap().epoch; // old gen's lease
        let deps = PipeDeps {
            tenant: "t",
            tenant_dir: &tenant_dir,
            placement: &placement,
            snap: Some(SnapView {
                store: &dyn_store,
                placement: &placement,
                wal: None,
            }),
            cfg: cfg(4),
            t0: Instant::now(),
        };
        let ins = vec![PipeIn {
            scope: sc.clone(),
            carry: Carry::Lease(epoch),
            transfer_src: None,
        }];
        let outcomes = run(&deps, &ins);
        assert!(outcomes[0].result.is_err());
        let lease = outcomes[0]
            .acquired
            .clone()
            .expect("B2: carried lease recovered from the panic slot");
        assert_eq!(lease.epoch, epoch, "carried epoch surfaced intact");
        assert!(outcomes[0].carried, "carried flag recomputed on panic");
        release_all(
            &placement,
            "t",
            &[DoLeaseEntry {
                scope: outcomes[0].scope.clone(),
                epoch: lease.epoch,
                expires_at_ms: lease.expires_at_ms,
            }],
            4,
        );
        let rec = placement.record(&sc).unwrap().unwrap();
        assert!(rec.holder.is_empty() && rec.expires_at_ms == 0);
    }

    /// H3: once one class fails, siblings skip every further op —
    /// proven by counting placement-record GETs on the real store: an
    /// aborted class's acquire GET ran (lease taken → released) but
    /// its record-read GET never did. Uses a gating placement that
    /// fails ck00 instantly while ck01+ sleep inside acquire — the
    /// abort flag is necessarily set before they reach record_read.
    #[test]
    fn mig17r2_fail_fast_siblings_never_start_the_record_read() {
        /// Delegating placement: per-key acquire delay + failure —
        /// everything else forwards to the real manifest impl.
        struct GatePl {
            inner: crate::do_placement_store::ManifestDoPlacement,
            fail_key: String,
            sleep: Duration,
        }
        impl DoPlacement for GatePl {
            fn authoritative(&self) -> bool {
                true
            }
            fn acquire(&self, s: &PlacementScope) -> Result<PlacementLease, PlacementError> {
                if s.class_key == self.fail_key {
                    return Err(PlacementError::Store(std::io::Error::new(
                        std::io::ErrorKind::ConnectionRefused,
                        "store down",
                    )));
                }
                std::thread::sleep(self.sleep);
                self.inner.acquire(s)
            }
            fn reaffirm(
                &self,
                s: &PlacementScope,
                e: PlacementEpoch,
            ) -> Result<PlacementLease, PlacementError> {
                self.inner.reaffirm(s, e)
            }
            fn renew(&self, s: &PlacementScope, e: PlacementEpoch) -> Result<u64, PlacementError> {
                self.inner.renew(s, e)
            }
            fn fence(&self, s: &PlacementScope, e: PlacementEpoch) -> Result<(), PlacementError> {
                self.inner.fence(s, e)
            }
            fn claim_writer(
                &self,
                s: &PlacementScope,
                e: PlacementEpoch,
            ) -> Result<(), PlacementError> {
                self.inner.claim_writer(s, e)
            }
        }

        /// Counting store — placement-record GETs per key.
        struct CountStore {
            inner: of_objstore::MemoryStore,
            gets: Mutex<std::collections::BTreeMap<String, usize>>,
        }
        #[async_trait::async_trait]
        impl ObjectStore for CountStore {
            async fn get(
                &self,
                k: &str,
            ) -> Result<Option<of_objstore::StoredObject>, of_objstore::StoreError> {
                *self.gets.lock().unwrap().entry(k.to_string()).or_default() += 1;
                self.inner.get(k).await
            }
            async fn head(
                &self,
                k: &str,
            ) -> Result<Option<of_objstore::ObjectMeta>, of_objstore::StoreError> {
                self.inner.head(k).await
            }
            async fn put_if_none_match(
                &self,
                k: &str,
                b: &[u8],
            ) -> Result<String, of_objstore::StoreError> {
                self.inner.put_if_none_match(k, b).await
            }
            async fn put_if_match(
                &self,
                k: &str,
                e: &str,
                b: &[u8],
            ) -> Result<String, of_objstore::StoreError> {
                self.inner.put_if_match(k, e, b).await
            }
            async fn put(&self, k: &str, b: &[u8]) -> Result<String, of_objstore::StoreError> {
                self.inner.put(k, b).await
            }
            async fn list(
                &self,
                p: &str,
            ) -> Result<of_objstore::ListPage, of_objstore::StoreError> {
                self.inner.list(p).await
            }
            async fn delete(&self, k: &str) -> Result<(), of_objstore::StoreError> {
                self.inner.delete(k).await
            }
        }

        let store = std::sync::Arc::new(CountStore {
            inner: of_objstore::MemoryStore::new(),
            gets: Mutex::new(Default::default()),
        });
        let dyn_store: std::sync::Arc<dyn ObjectStore> = store.clone();
        let manifest = crate::do_placement_store::ManifestDoPlacement::new(
            dyn_store.clone(),
            "cell-a",
            60_000,
            1_000,
        );
        let dir = pipe_dir("h3-ff");
        let tenant_dir = dir.join("do-t");
        let fail_ck = "0".repeat(64);
        let gate = GatePl {
            inner: crate::do_placement_store::ManifestDoPlacement::new(
                dyn_store.clone(),
                "cell-a",
                60_000,
                1_000,
            ),
            fail_key: fail_ck.clone(),
            sleep: Duration::from_millis(150),
        };
        let mut ins = vec![PipeIn {
            scope: PlacementScope {
                tenant: "t".into(),
                worker: "w".into(),
                class_key: fail_ck.clone(),
                class_dir: tenant_dir.join("w").join(&fail_ck),
            },
            carry: Carry::None,
            transfer_src: None,
        }];
        let mut others = Vec::new();
        for i in 1..=3 {
            let ck = format!("{:0>64}", i);
            let sc = PlacementScope {
                tenant: "t".into(),
                worker: "w".into(),
                class_key: ck.clone(),
                class_dir: tenant_dir.join("w").join(&ck),
            };
            std::fs::create_dir_all(&sc.class_dir).unwrap();
            others.push(ck);
            ins.push(PipeIn {
                scope: sc,
                carry: Carry::None,
                transfer_src: None,
            });
        }
        let deps = PipeDeps {
            tenant: "t",
            tenant_dir: &tenant_dir,
            placement: &gate,
            snap: Some(SnapView {
                store: &dyn_store,
                placement: &manifest,
                wal: None,
            }),
            cfg: cfg(4),
            t0: Instant::now(),
        };
        let outcomes = run(&deps, &ins);
        assert!(
            matches!(
                outcomes[0].result,
                Err(PipeFail::Acquire(PlacementError::Store(_)))
            ),
            "the failing class keeps its typed error: {:?}",
            outcomes[0].result
        );
        for (o, ck) in outcomes[1..].iter().zip(&others) {
            assert!(
                matches!(o.result, Err(PipeFail::Aborted(_))),
                "{ck}: skipped with typed failure, got {:?}",
                o.result
            );
            // If a lease was taken before the abort fired it must
            // surface for the unified release; either way the
            // record_read GET (placement-key get #2) never ran.
            let gets = store
                .gets
                .lock()
                .unwrap()
                .get(&crate::do_placement_store::placement_key(ck))
                .copied()
                .unwrap_or(0);
            assert!(
                gets <= 1,
                "{ck}: record_read GET skipped (gets={gets}, acquired={})",
                o.acquired.is_some()
            );
        }
    }

    /// Carried + plain classes mixed when one fails: the carried
    /// lease still lands in the release set (reaffirmed, then fenced
    /// with the rest) — never left held by a dead attempt.
    #[test]
    fn mig17r2_mixed_carry_and_failure_releases_carried_lease() {
        let p = SpyPlacement::new(Duration::ZERO);
        p.fail_on("ck02", "fenced");
        let dir = pipe_dir("h3-mix");
        // Serial on purpose: the scenario under test is "carry reaffirmed,
        // THEN a sibling fails" — under parallel fan-out ck02's failure can
        // set the abort flag before ck00 even reaches the acquire gate, and
        // the reaffirm legitimately never runs (that ordering is safe by
        // design — the never-touched carry keeps its pre-attempt state and
        // self-heals by lease expiry — but it is not what this test means
        // to pin). Input order is deterministic at k=1: ck00 reaffirms
        // first, ck02 fails third, ck03 aborts.
        let deps = mk_deps(&p, &dir, cfg(1));
        let mut ins = inputs(4, Carry::None);
        ins[0].carry = Carry::Lease(PlacementEpoch(7));
        let outcomes = run(&deps, &ins);
        let rel: Vec<DoLeaseEntry> = outcomes
            .iter()
            .filter_map(|o| {
                o.acquired.as_ref().map(|l| DoLeaseEntry {
                    scope: o.scope.clone(),
                    epoch: l.epoch,
                    expires_at_ms: l.expires_at_ms,
                })
            })
            .collect();
        assert_eq!(p.reaffirms.load(AOrd::SeqCst), 1);
        release_all(&p, "t", &rel, 4);
        // Carried lease + the other two successful acquires fenced.
        assert!(rel.iter().any(|l| l.epoch.0 == 7));
        assert_eq!(p.fences.load(AOrd::SeqCst), rel.len());
    }

    /// Transfer handoff: a class whose key moved to a different
    /// worker gets its source dir moved into the destination under
    /// the fresh lease — before any restore work.
    #[test]
    fn mig17r2_transfer_handoff_moves_source_dir() {
        let p = SpyPlacement::new(Duration::ZERO);
        let dir = pipe_dir("xfer");
        let tenant_dir = dir.join("do-t");
        let ck = "c".repeat(64);
        // Source cell dir under the OLD worker — the handoff moves it.
        let src_dir = tenant_dir.join("w-old").join(&ck);
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::write(src_dir.join("obj1.sqlite"), b"live-data").unwrap();
        let deps = PipeDeps {
            tenant: "t",
            tenant_dir: &tenant_dir,
            placement: &p,
            snap: None,
            cfg: cfg(4),
            t0: Instant::now(),
        };
        let ins = vec![PipeIn {
            scope: PlacementScope {
                tenant: "t".into(),
                worker: "w-new".into(),
                class_key: ck.clone(),
                class_dir: tenant_dir.join("w-new").join(&ck),
            },
            carry: Carry::None,
            transfer_src: Some("w-old".into()),
        }];
        let outcomes = run(&deps, &ins);
        assert!(outcomes[0].result.is_ok(), "{:?}", outcomes[0].result);
        assert_eq!(
            std::fs::read(outcomes[0].scope.class_dir.join("obj1.sqlite")).unwrap(),
            b"live-data",
            "source dir moved into the destination segment"
        );
        assert!(!src_dir.join("obj1.sqlite").exists(), "source vacated");
    }

    /// Phase-2 seq-label read with a REAL committed snapshot: the
    /// outcome carries the committed seq for `wal.start`.
    #[test]
    fn mig17r2_phase2_seq_label_from_committed_snapshot() {
        let fx = b1_fixture("p2-label");
        let ins = vec![PipeIn {
            scope: fx.scope.clone(),
            carry: Carry::Lease(fx.epoch),
            transfer_src: None,
        }];
        let outcomes = run(&b1_deps(&fx, cfg(4)), &ins);
        assert!(outcomes[0].result.is_ok());
        assert_eq!(
            outcomes[0].result.as_ref().unwrap().seq_label,
            42,
            "wal.start gets the committed snapshot seq"
        );
        // And the baseline+tail both landed on disk.
        let db = fx.scope.class_dir.join("obj1.sqlite");
        assert_eq!(get_val(&db, "b").as_deref(), Some("2"));
    }

    /// #447: the phase-2 seq-label read is not decoration — label 0
    /// means "genesis", whose segments are never adoptable. A failed
    /// read must fail the class closed (rolling the claim back) rather
    /// than silently starting a genesis stream that loses the class's
    /// committed chain.
    #[test]
    fn issue447_phase2_label_read_failure_fails_closed() {
        let dir = pipe_dir("p2-label-fail");
        let tenant_dir = dir.join("do-t");
        let class_key = "a".repeat(64);
        let class_dir = tenant_dir.join("w").join(&class_key);
        std::fs::create_dir_all(&class_dir).unwrap();
        let base: std::sync::Arc<dyn ObjectStore> =
            std::sync::Arc::new(of_objstore::MemoryStore::new());
        let placement = ManifestDoPlacement::new(base.clone(), "cell-a", 60_000, 1_000);
        let scope = PlacementScope {
            tenant: "t".into(),
            worker: "w".into(),
            class_key: class_key.clone(),
            class_dir,
        };
        let epoch = placement.acquire(&scope).unwrap().epoch;
        let store: std::sync::Arc<dyn ObjectStore> = std::sync::Arc::new(FailingGetStore {
            inner: base,
            needle: crate::do_placement_store::placement_key(&class_key),
        });
        let snap_placement = ManifestDoPlacement::new(store.clone(), "cell-a", 60_000, 1_000);
        let wal = DoWalReplicator::new(
            wal_cfg(),
            store.clone(),
            dir.join("wtmp"),
            std::sync::Arc::new(|| 1_000_000u64),
        );
        let deps = PipeDeps {
            tenant: "t",
            tenant_dir: &tenant_dir,
            placement: &placement,
            snap: Some(SnapView {
                store: &store,
                placement: &snap_placement,
                wal: Some(&wal),
            }),
            cfg: cfg(1),
            t0: Instant::now(),
        };
        let p1 = Phase1Out {
            acquired: Some(PlacementLease {
                epoch,
                expires_at_ms: u64::MAX / 2,
            }),
            carried: false,
            stale_tail_epoch: None,
            writer_epoch_before_claim: None,
            result: Ok(()),
        };
        let abort = Abort::new();
        let input = PipeIn {
            scope,
            carry: Carry::None,
            transfer_src: None,
        };
        let out = phase_two(&deps, &input, &p1, &abort);
        assert!(out.claimed, "the claim landed before the label read");
        assert!(
            matches!(out.result, Err(PipeFail::Restore(_))),
            "label read failure must fail closed, not report label 0: {:?}",
            out.result
        );
        assert!(
            abort.load(AOrd::SeqCst),
            "sibling classes must stop starting work"
        );
    }

    /// No-WAL deps over the same fixture — the shape of a host that
    /// runs periodic snapshots only.
    fn b1_deps_no_wal(fx: &B1Fx, cfg: PipeCfg) -> PipeDeps<'_> {
        PipeDeps {
            snap: Some(SnapView {
                store: &fx.dyn_store,
                placement: &fx.placement,
                wal: None,
            }),
            ..b1_deps(fx, cfg)
        }
    }

    fn sib(fx: &B1Fx, suffix: &str) -> std::path::PathBuf {
        fx.scope
            .class_dir
            .with_extension(suffix.trim_start_matches('.'))
    }

    fn backup_dirs(fx: &B1Fx) -> Vec<std::path::PathBuf> {
        let base = format!(
            "{}{}",
            fx.scope.class_key,
            crate::do_placement::REPLACED_BAK_SUFFIX
        );
        let mut out: Vec<std::path::PathBuf> =
            std::fs::read_dir(fx.scope.class_dir.parent().unwrap())
                .unwrap()
                .map(|e| e.unwrap().path())
                .filter(|p| {
                    let name = p.file_name().unwrap().to_string_lossy();
                    name == base || name.starts_with(&format!("{base}."))
                })
                .collect();
        out.sort();
        out
    }

    /// A lease-epoch marker that cannot be durably written is a
    /// retryable launch failure, not a silent best-effort miss. The
    /// marker path pre-created as a DIRECTORY makes `atomic_write`'s
    /// rename fail; the live newer dir must remain byte-for-byte
    /// untouched, and removing the obstacle must let the retry write
    /// the provenance marker before launch.
    #[test]
    fn lease_epoch_marker_write_failure_fails_closed_and_retry_converges() {
        let fx = b1_fixture_mode("epoch-markfail", B1End::ClosedNewer);
        let db = fx.scope.class_dir.join("obj1.sqlite");
        let before = std::fs::read(&db).unwrap();
        let marker = crate::do_snapshot::sibling_epoch_file(&fx.scope);
        std::fs::create_dir(&marker).unwrap(); // rename-over-dir → io error
        let ins = vec![PipeIn {
            scope: fx.scope.clone(),
            carry: Carry::Lease(fx.epoch),
            transfer_src: None,
        }];

        let out = run(&b1_deps(&fx, cfg(4)), &ins);
        assert!(
            matches!(out[0].result, Err(PipeFail::Restore(_))),
            "lease epoch marker write failure = typed retryable failure: {:?}",
            out[0].result
        );
        assert_eq!(
            std::fs::read(&db).unwrap(),
            before,
            "class dir modified even though the switch failed closed"
        );
        assert!(marker.is_dir(), "the injected obstacle remains");

        std::fs::remove_dir(&marker).unwrap();
        let retry = run(&b1_deps(&fx, cfg(4)), &ins);
        assert!(retry[0].result.is_ok(), "retry: {:?}", retry[0].result);
        assert_eq!(
            crate::do_snapshot::local_dir_epoch(&fx.scope),
            Some(fx.epoch.0),
            "retry writes the current lease-epoch marker"
        );
        assert_eq!(std::fs::read(&db).unwrap(), before);
    }

    /// A stale marker is only a hint, never proof that divergent local
    /// data may be destroyed. Here the marker says epoch E-1 while the
    /// committed snapshot is at E, but the dir also holds clean
    /// post-snapshot writes — exactly the shape left by a marker-write
    /// failure. The switch must refuse ambiguous provenance and leave
    /// every byte in place rather than replacing it with the baseline.
    #[test]
    fn stale_epoch_marker_with_newer_dir_fails_closed_without_replacing() {
        let fx = b1_fixture_mode("stale-marker", B1End::ClosedNewer);
        let db = fx.scope.class_dir.join("obj1.sqlite");
        let before = std::fs::read(&db).unwrap();
        crate::do_snapshot::mark_local_dir_epoch(&fx.scope, fx.epoch.0 - 1).unwrap();
        assert_eq!(
            crate::do_snapshot::local_dir_epoch(&fx.scope),
            Some(fx.epoch.0 - 1),
            "precondition: stale provenance marker"
        );
        let ins = vec![PipeIn {
            scope: fx.scope.clone(),
            carry: Carry::Lease(fx.epoch),
            transfer_src: None,
        }];

        let out = run(&b1_deps(&fx, cfg(4)), &ins);
        assert!(
            matches!(out[0].result, Err(PipeFail::Restore(_))),
            "ambiguous stale-epoch/newer-data state must fail closed: {:?}",
            out[0].result
        );
        assert_eq!(
            std::fs::read(&db).unwrap(),
            before,
            "stale marker must never destroy newer local data"
        );
        assert!(
            !fx.scope
                .class_dir
                .parent()
                .unwrap()
                .read_dir()
                .unwrap()
                .any(|e| e
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .contains(".replaced-bak")),
            "no replace happened, so no backup was created"
        );
    }

    /// Issue #441 lineage builder: writer X (epoch 1) commits the
    /// snapshot (seq 42) and keeps post-snapshot commits ('b', 'c') in
    /// its cleanly-closed local dir, stamped epoch 1. Writer Y then
    /// takes epoch 2, claims `writer_epoch`, restores the X snapshot
    /// into its own dir and commits 'y' there — but NEVER commits a
    /// snapshot of its own, then releases. The record is left at
    /// snapshot `{epoch: 1, seq: 42}` with `writer_epoch: 2`; the
    /// fixture's scope is X's returning local dir.
    fn xyx_lineage_fixture(tag: &str) -> B1Fx {
        let fx = b1_fixture_mode(tag, B1End::ClosedNewer);
        assert_eq!(fx.epoch.0, 1, "precondition: X is epoch 1");
        crate::do_snapshot::mark_local_dir_epoch(&fx.scope, 1).unwrap();
        let rec = fx.placement.record(&fx.scope).unwrap().unwrap();
        let snap = rec.snapshot.clone().expect("X baseline");
        assert_eq!((snap.epoch, snap.seq), (1, 42));
        assert_eq!(rec.writer_epoch, 1);

        // X releases; Y acquires epoch 2 and claims the writer role.
        fx.placement.fence(&fx.scope, fx.epoch).unwrap();
        let dir_b = fx.tenant_dir.join("w-b").join(&fx.scope.class_key);
        let scope_b = PlacementScope {
            tenant: "t".into(),
            worker: "w".into(),
            class_key: fx.scope.class_key.clone(),
            class_dir: dir_b.clone(),
        };
        let lease_b = fx.placement.acquire(&scope_b).unwrap();
        assert_eq!(lease_b.epoch.0, 2);
        fx.placement.claim_writer(&scope_b, lease_b.epoch).unwrap();
        assert!(
            crate::do_snapshot::restore_snapshot(&fx.dyn_store, &snap, &scope_b, false, None)
                .unwrap(),
            "Y restores the X baseline into its own dir"
        );
        let conn_b = mk_db(&dir_b, "obj1");
        put(&conn_b, "y", "99");
        conn_b.close().ok();
        crate::do_snapshot::mark_local_dir_epoch(&scope_b, 2).unwrap();
        // Y releases WITHOUT committing a snapshot: the record still
        // names X's baseline, but `writer_epoch` is now Y.
        fx.placement.fence(&scope_b, lease_b.epoch).unwrap();
        let rec = fx.placement.record(&fx.scope).unwrap().unwrap();
        assert_eq!(rec.writer_epoch, 2, "precondition: Y is the last writer");
        assert_eq!(
            (
                rec.snapshot.as_ref().unwrap().epoch,
                rec.snapshot.as_ref().unwrap().seq
            ),
            (1, 42),
            "precondition: Y never committed a snapshot"
        );
        fx
    }

    /// Issue #441: X->Y->X. Holder X returns with its cleanly-closed
    /// dir, which is NEWER than the X snapshot (post-snapshot commits
    /// 'b'/'c') but stamped epoch 1, while the record's last writer is
    /// Y (epoch 2). The `local_epoch < snapshot_epoch` hint alone
    /// misses this (1 == 1), so pre-fix the switch kept X's divergent
    /// dir as "local wins" and silently served a pre-Y state — Y's
    /// acknowledged commit is absent and nothing says so. The switch
    /// must instead fail closed on the ambiguous provenance (healthy
    /// divergent bytes stamped before the last writer cannot be
    /// proven to include that writer's commits), leaving every byte
    /// and the writer stamp untouched for operator recovery. Note
    /// the dir is NOT replaced by the snapshot either: that would
    /// destroy X's post-snapshot commits and still drop Y (I1).
    #[test]
    fn writer_lineage_x_y_x_newer_returning_dir_fails_closed() {
        let fx = xyx_lineage_fixture("xyx-returning");
        let db = fx.scope.class_dir.join("obj1.sqlite");
        let before = std::fs::read(&db).unwrap();
        assert_eq!(
            crate::do_snapshot::local_dir_epoch(&fx.scope),
            Some(1),
            "precondition: returning dir is stamped X (epoch 1), before writer Y (epoch 2)"
        );
        assert_eq!(
            get_val(&db, "c").as_deref(),
            Some("3"),
            "X-era dir is Newer"
        );

        let ins = vec![PipeIn {
            scope: fx.scope.clone(),
            carry: Carry::None,
            transfer_src: None,
        }];
        let out = run(&b1_deps(&fx, cfg(4)), &ins);
        match &out[0].result {
            Err(PipeFail::Restore(detail)) => assert!(
                detail.contains("ambiguous local data"),
                "must fail closed as ambiguous local data, not launch: {detail}"
            ),
            other => panic!("X->Y->X returning Newer dir must fail closed: {other:?}"),
        }
        assert_eq!(
            std::fs::read(&db).unwrap(),
            before,
            "ambiguous dir is never replaced or served-modified"
        );
        assert_eq!(get_val(&db, "a").as_deref(), Some("1"));
        assert_eq!(get_val(&db, "b").as_deref(), Some("2"));
        assert_eq!(get_val(&db, "c").as_deref(), Some("3"));
        assert_eq!(get_val(&db, "y"), None, "Y's commit is not in X's dir");
        assert_eq!(
            crate::do_snapshot::local_dir_epoch(&fx.scope),
            Some(1),
            "failed attempt does not restamp provenance"
        );
        let rec = fx.placement.record(&fx.scope).unwrap().unwrap();
        assert_eq!(
            rec.writer_epoch, 2,
            "phase 2 never claims on a failed launch"
        );
        assert!(backup_dirs(&fx).is_empty(), "nothing was replaced");
        assert!(
            !crate::do_snapshot::sibling_replay_pending_file(&fx.scope).exists(),
            "no replay marker beside ambiguous data"
        );
    }

    /// Issue #441 pinned outcome for a FRESH dir (the documented I1
    /// drop): with no local dir, the takeover restores X's snapshot
    /// and `replay_for_restore` vetoes every chain because the
    /// snapshot epoch (1) != `writer_epoch` (2) — even though X's own
    /// post-snapshot segment for 'b' sits in the store. Y's commits
    /// (never anchored by a Y baseline) and that X tail are both
    /// absent from the served snapshot; this loss is the snapshot
    /// RPO of an unsnapshotted writer epoch (see
    /// docs/bindings/durable-objects.md), distinct from the
    /// returning-divergent-dir case above, which fails closed.
    #[test]
    fn writer_lineage_x_y_x_fresh_restore_serves_snapshot_only() {
        let fx = xyx_lineage_fixture("xyx-fresh");
        assert!(
            fx.store.keys().iter().any(|k| {
                k.contains("/wal/obj1/0000000000000001/000000000000002a/") && k.ends_with(".seg")
            }),
            "precondition: X's post-snapshot WAL segment exists in the store"
        );
        let dir_c = fx.tenant_dir.join("w-fresh").join(&fx.scope.class_key);
        std::fs::create_dir_all(dir_c.parent().unwrap()).unwrap();
        let scope_c = PlacementScope {
            tenant: "t".into(),
            worker: "w".into(),
            class_key: fx.scope.class_key.clone(),
            class_dir: dir_c,
        };
        let ins = vec![PipeIn {
            scope: scope_c.clone(),
            carry: Carry::None,
            transfer_src: None,
        }];
        let out = run(&b1_deps(&fx, cfg(4)), &ins);
        assert!(
            out[0].result.is_ok(),
            "fresh restore launches: {:?}",
            out[0].result
        );
        let db = scope_c.class_dir.join("obj1.sqlite");
        assert_eq!(
            get_val(&db, "a").as_deref(),
            Some("1"),
            "X snapshot row served"
        );
        assert_eq!(
            get_val(&db, "b"),
            None,
            "I1 veto (snap epoch 1 != writer epoch 2) drops the X WAL tail too"
        );
        assert_eq!(
            get_val(&db, "c"),
            None,
            "X-era local-only commit not in snapshot"
        );
        assert_eq!(
            get_val(&db, "y"),
            None,
            "unsnapshotted Y commit dropped (documented)"
        );
    }

    /// #413-r4 (B3): the lease-epoch marker write can fail — or the
    /// process can die — AFTER the snapshot was placed but BEFORE the
    /// new marker lands. The pre-fix ordering (replay, clear the
    /// pending marker, then write the epoch marker) left a stale marker
    /// (E-1) beside a dir that already holds the replayed baseline:
    /// every retry classified it `AmbiguousLocal` and the class could
    /// never launch again, even once the write failure disappeared.
    /// The marker must name the restore product BEFORE the replay
    /// mutates it, so the retry converges by itself.
    #[test]
    fn blocked_epoch_marker_after_restore_recovers_on_retry_with_replayed_tail() {
        let fx = b1_fixture_mode("stale-mark-block", B1End::ClosedNewer);
        let db = fx.scope.class_dir.join("obj1.sqlite");
        let len = std::fs::metadata(&db).unwrap().len() as usize;
        std::fs::write(&db, vec![0xa5u8; len]).unwrap(); // damaged dir
        crate::do_snapshot::mark_local_dir_epoch(&fx.scope, fx.epoch.0 - 1).unwrap();
        assert_eq!(
            crate::do_snapshot::local_dir_epoch(&fx.scope),
            Some(fx.epoch.0 - 1),
            "precondition: stale provenance marker"
        );
        let ins = vec![PipeIn {
            scope: fx.scope.clone(),
            carry: Carry::Lease(fx.epoch),
            transfer_src: None,
        }];

        let guard = crate::do_snapshot::epoch_marker_faults::block(
            &crate::do_snapshot::sibling_epoch_file(&fx.scope),
        );
        let out = run(&b1_deps(&fx, cfg(4)), &ins);
        assert!(
            matches!(out[0].result, Err(PipeFail::Restore(_))),
            "blocked marker write is a typed retryable failure: {:?}",
            out[0].result
        );
        drop(guard);

        let retry = run(&b1_deps(&fx, cfg(4)), &ins);
        assert!(
            retry[0].result.is_ok(),
            "retry after the blocked write must launch: {:?}",
            retry[0].result
        );
        assert_eq!(get_val(&db, "a").as_deref(), Some("1"), "baseline restored");
        assert_eq!(
            get_val(&db, "b").as_deref(),
            Some("2"),
            "shipped WAL tail replayed on the retry"
        );
        assert_eq!(
            crate::do_snapshot::local_dir_epoch(&fx.scope),
            Some(fx.epoch.0),
            "retry records the current lease epoch"
        );
    }

    /// #436 fixture: baseline 'a' (seq 42) + shipped tail 'b', then a
    /// last commit 'c' whose segment is CUT but never uploaded — store
    /// puts are held back for that tick, so the segment sits in the
    /// carried tail's queue (the only surviving copy once the writer
    /// exits). The writer then exits cleanly (the `-wal` is folded
    /// away) and the main db file is damaged, so the switch's restore
    /// classifies the dir Corrupt and replaces it from the baseline.
    fn b1_fixture_backlog(tag: &str) -> B1Fx {
        let dir = pipe_dir(tag);
        let tenant_dir = dir.join("do-t");
        let ck = "f".repeat(64);
        let class_dir = tenant_dir.join("w").join(&ck);
        std::fs::create_dir_all(&class_dir).unwrap();
        let conn = mk_db(&class_dir, "obj1");
        put(&conn, "a", "1");
        let store = std::sync::Arc::new(of_objstore::MemoryStore::new());
        let dyn_store: std::sync::Arc<dyn ObjectStore> = store.clone();
        let placement = crate::do_placement_store::ManifestDoPlacement::new(
            dyn_store.clone(),
            "cell-a",
            60_000,
            1_000,
        );
        let wal = crate::do_wal::DoWalReplicator::new(
            wal_cfg(),
            dyn_store.clone(),
            dir.join("wtmp"),
            std::sync::Arc::new(|| 1_000_000u64),
        );
        let scope = PlacementScope {
            tenant: "t".into(),
            worker: "w".into(),
            class_key: ck.clone(),
            class_dir: class_dir.clone(),
        };
        let epoch = placement.acquire(&scope).unwrap().epoch;
        wal.start(&scope, epoch.0, 0);
        wal.tick(&ck);
        wal.on_snapshot_begin(&ck, 42);
        crate::do_snapshot::upload_snapshot(
            &dyn_store,
            &placement,
            &scope,
            epoch,
            42,
            &dir.join("snap-tmp"),
            crate::do_placement_store::SnapKind::Periodic,
            Some(&|| wal.on_snapshot_image_taken(&ck, 42)),
        )
        .unwrap();
        wal.on_snapshot_committed(&ck, 42);
        put(&conn, "b", "2");
        wal.tick(&ck);
        wal.tick(&ck);
        placement.claim_writer(&scope, epoch).unwrap();
        // Hold store puts back: the 'c' commit is parsed and cut by
        // the tick, but its segment upload fails and stays queued in
        // the carried tail.
        store.inject_put_failures(
            (0..8)
                .map(|_| of_objstore::StoreError::unavailable(true, "held"))
                .collect(),
        );
        put(&conn, "c", "3");
        wal.tick(&ck);
        // Writer exits: clean close folds the `-wal` away (the
        // surviving copy of 'c' is the tail queue), then the main db
        // is damaged — the Corrupt verdict the switch must survive.
        conn.close().ok();
        let _ = std::fs::remove_file(class_dir.join("obj1.sqlite-wal"));
        let _ = std::fs::remove_file(class_dir.join("obj1.sqlite-shm"));
        let db = class_dir.join("obj1.sqlite");
        let len = std::fs::metadata(&db).unwrap().len() as usize;
        std::fs::write(&db, vec![0xa5u8; len]).unwrap();
        B1Fx {
            tenant_dir,
            scope,
            epoch,
            store,
            dyn_store,
            placement,
            wal,
        }
    }

    fn shipped_segs(fx: &B1Fx) -> usize {
        // Segments under the seq-42 label only (a seq-0 pre-anchor
        // segment also exists and is never adoptable).
        fx.store
            .keys()
            .into_iter()
            .filter(|k| {
                k.contains("/wal/obj1/") && k.contains("/000000000000002a/") && k.ends_with(".seg")
            })
            .count()
    }

    /// #436: on a carried (same-epoch) switch, replacing a Corrupt dir
    /// must not strand the carried tail's queued backlog — the tail
    /// flushes (bounded) BEFORE the replace, so the replay adopts the
    /// last committed row. Pre-fix: the replace + replay shipped
    /// chains only, and 'c' was silently lost.
    #[test]
    fn carried_switch_flushes_queued_tail_before_corrupt_replace() {
        let fx = b1_fixture_backlog("436-flush");
        assert_eq!(
            shipped_segs(&fx),
            1,
            "precondition: only 'b' shipped; 'c' is queued in the tail"
        );
        // The store recovers before the switch runs.
        fx.store.inject_put_failures(vec![]);
        let ins = vec![PipeIn {
            scope: fx.scope.clone(),
            carry: Carry::Lease(fx.epoch),
            transfer_src: None,
        }];
        let out = run(&b1_deps(&fx, cfg(4)), &ins);
        assert!(out[0].result.is_ok(), "carried switch: {:?}", out[0].result);
        let db = fx.scope.class_dir.join("obj1.sqlite");
        assert_eq!(get_val(&db, "a").as_deref(), Some("1"), "baseline restored");
        assert_eq!(
            get_val(&db, "b").as_deref(),
            Some("2"),
            "shipped tail replayed"
        );
        assert_eq!(
            get_val(&db, "c").as_deref(),
            Some("3"),
            "queued tail flushed before the replace — last committed row present"
        );
        assert_eq!(backup_dirs(&fx).len(), 1, "the Corrupt replace happened");
    }

    /// #436 fail-closed arm: if the carried tail cannot drain before
    /// the replace (puts still held), the switch must refuse BEFORE
    /// touching the dir — never replace-then-lose. Once the store
    /// recovers, the retry flushes and converges with 'c' present.
    #[test]
    fn carried_switch_fails_closed_when_queued_tail_cannot_drain() {
        let fx = b1_fixture_backlog("436-held");
        let db = fx.scope.class_dir.join("obj1.sqlite");
        let damaged = std::fs::read(&db).unwrap();
        // Keep the puts held through the switch attempt.
        fx.store.inject_put_failures(
            (0..16)
                .map(|_| of_objstore::StoreError::unavailable(true, "held"))
                .collect(),
        );
        let ins = vec![PipeIn {
            scope: fx.scope.clone(),
            carry: Carry::Lease(fx.epoch),
            transfer_src: None,
        }];
        let out1 = run(&b1_deps(&fx, cfg(4)), &ins);
        assert!(
            matches!(out1[0].result, Err(PipeFail::Restore(_))),
            "undrainable carried tail must fail the replace closed: {:?}",
            out1[0].result
        );
        assert_eq!(
            std::fs::read(&db).unwrap(),
            damaged,
            "fail closed: the local dir is untouched (no replace)"
        );
        assert!(backup_dirs(&fx).is_empty(), "no replace happened");
        assert!(!sib(&fx, ".restore-tmp").exists(), "stage cleaned");

        fx.store.inject_put_failures(vec![]);
        let out2 = run(&b1_deps(&fx, cfg(4)), &ins);
        assert!(out2[0].result.is_ok(), "retry: {:?}", out2[0].result);
        assert_eq!(
            get_val(&db, "c").as_deref(),
            Some("3"),
            "retry flushes the queue and replays it — no silent loss"
        );
    }

    // ============ issue #454: undeploy during the switch pipeline ============

    #[derive(Default)]
    struct GateState {
        armed: bool,
        hit: bool,
        released: bool,
    }

    /// `ObjectStore` decorator that fails any `get` whose key contains
    /// `needle` — injects one stage's read failure without touching
    /// the rest of the store surface.
    struct FailingGetStore {
        inner: std::sync::Arc<dyn ObjectStore>,
        needle: String,
    }

    #[async_trait::async_trait]
    impl ObjectStore for FailingGetStore {
        async fn get(
            &self,
            key: &str,
        ) -> Result<Option<of_objstore::StoredObject>, of_objstore::StoreError> {
            if key.contains(&self.needle) {
                return Err(of_objstore::StoreError::unavailable(
                    true,
                    "injected get failure",
                ));
            }
            self.inner.get(key).await
        }
        async fn head(
            &self,
            key: &str,
        ) -> Result<Option<of_objstore::ObjectMeta>, of_objstore::StoreError> {
            self.inner.head(key).await
        }
        async fn put_if_none_match(
            &self,
            key: &str,
            body: &[u8],
        ) -> Result<String, of_objstore::StoreError> {
            self.inner.put_if_none_match(key, body).await
        }
        async fn put_if_match(
            &self,
            key: &str,
            expected: &str,
            body: &[u8],
        ) -> Result<String, of_objstore::StoreError> {
            self.inner.put_if_match(key, expected, body).await
        }
        async fn put(&self, key: &str, body: &[u8]) -> Result<String, of_objstore::StoreError> {
            self.inner.put(key, body).await
        }
        async fn list(
            &self,
            prefix: &str,
        ) -> Result<of_objstore::ListPage, of_objstore::StoreError> {
            self.inner.list(prefix).await
        }
        async fn delete(&self, key: &str) -> Result<(), of_objstore::StoreError> {
            self.inner.delete(key).await
        }
    }

    /// `ObjectStore` decorator that pauses ONE read whose key contains
    /// `needle`, so a test can land an undeploy (worker/tenant dir +
    /// object-prefix delete) at that exact pipeline stage. The gate
    /// fires BEFORE the read is delegated: the stage's next store
    /// round trip is the first to observe the purge, the interleaving
    /// an external delete produces while a stage is running.
    struct GateStore {
        inner: std::sync::Arc<dyn ObjectStore>,
        needle: &'static str,
        state: Mutex<GateState>,
        cvar: std::sync::Condvar,
    }

    impl GateStore {
        fn new(inner: std::sync::Arc<dyn ObjectStore>, needle: &'static str) -> Self {
            Self {
                inner,
                needle,
                state: Mutex::new(GateState {
                    armed: true,
                    ..Default::default()
                }),
                cvar: std::sync::Condvar::new(),
            }
        }

        fn gate(&self, key: &str) {
            if !key.contains(self.needle) {
                return;
            }
            let mut st = self.state.lock().unwrap();
            if !st.armed {
                return;
            }
            st.armed = false;
            st.hit = true;
            self.cvar.notify_all();
            while !st.released {
                st = self.cvar.wait(st).unwrap();
            }
        }

        fn wait_hit(&self) {
            let mut st = self.state.lock().unwrap();
            while !st.hit {
                st = self.cvar.wait(st).unwrap();
            }
        }

        fn release(&self) {
            self.state.lock().unwrap().released = true;
            self.cvar.notify_all();
        }
    }

    #[async_trait::async_trait]
    impl ObjectStore for GateStore {
        async fn get(
            &self,
            key: &str,
        ) -> Result<Option<of_objstore::StoredObject>, of_objstore::StoreError> {
            self.gate(key);
            self.inner.get(key).await
        }
        async fn head(
            &self,
            key: &str,
        ) -> Result<Option<of_objstore::ObjectMeta>, of_objstore::StoreError> {
            self.inner.head(key).await
        }
        async fn put_if_none_match(
            &self,
            key: &str,
            body: &[u8],
        ) -> Result<String, of_objstore::StoreError> {
            self.inner.put_if_none_match(key, body).await
        }
        async fn put_if_match(
            &self,
            key: &str,
            expected: &str,
            body: &[u8],
        ) -> Result<String, of_objstore::StoreError> {
            self.inner.put_if_match(key, expected, body).await
        }
        async fn put(&self, key: &str, body: &[u8]) -> Result<String, of_objstore::StoreError> {
            self.inner.put(key, body).await
        }
        async fn list(
            &self,
            prefix: &str,
        ) -> Result<of_objstore::ListPage, of_objstore::StoreError> {
            self.inner.list(prefix).await
        }
        async fn delete(&self, key: &str) -> Result<(), of_objstore::StoreError> {
            self.inner.delete(key).await
        }
    }

    /// A whole-worker undeploy as the host/actor cleanup performs it:
    /// the worker's DO dir (class dirs + stage/backup/replay/lease
    /// siblings) is purged, and every object under the class prefix is
    /// deleted. The placement record lives under that same prefix, so
    /// the purge removes it too — exactly what `cleanup_class_objects`
    /// (behind the ledger's foreign/reserved-holder guard) does.
    fn simulate_worker_undeploy(fx: &B1Fx) {
        let worker_dir = fx.tenant_dir.join(fx.scope.worker.as_str());
        let _ = std::fs::remove_dir_all(&worker_dir);
        crate::do_snapshot::cleanup_class_objects(&fx.dyn_store, &fx.scope.class_key, 10_000)
            .expect("object purge");
        assert!(
            fx.store
                .keys()
                .iter()
                .all(|k| !k.starts_with(&format!("do/{}/", fx.scope.class_key))),
            "object prefix fully purged"
        );
    }

    /// Placement delegate that counts fences — the lease-ordering
    /// observation port ("the purge never fences; the caller releases
    /// the partial set only after the pipeline returned").
    struct CountingPlacement<'a> {
        inner: &'a crate::do_placement_store::ManifestDoPlacement,
        fences: AtomicUsize,
    }

    impl DoPlacement for CountingPlacement<'_> {
        fn authoritative(&self) -> bool {
            true
        }
        fn acquire(&self, s: &PlacementScope) -> Result<PlacementLease, PlacementError> {
            self.inner.acquire(s)
        }
        fn reaffirm(
            &self,
            s: &PlacementScope,
            expected: PlacementEpoch,
        ) -> Result<PlacementLease, PlacementError> {
            self.inner.reaffirm(s, expected)
        }
        fn renew(&self, s: &PlacementScope, e: PlacementEpoch) -> Result<u64, PlacementError> {
            self.inner.renew(s, e)
        }
        fn fence(&self, s: &PlacementScope, e: PlacementEpoch) -> Result<(), PlacementError> {
            self.fences.fetch_add(1, Ordering::SeqCst);
            self.inner.fence(s, e)
        }
        fn claim_writer(
            &self,
            s: &PlacementScope,
            e: PlacementEpoch,
        ) -> Result<(), PlacementError> {
            self.inner.claim_writer(s, e)
        }
    }

    fn lease_entries(outcomes: &[PipeOutcome]) -> Vec<DoLeaseEntry> {
        outcomes
            .iter()
            .filter_map(|o| {
                o.acquired.as_ref().map(|l| DoLeaseEntry {
                    scope: o.scope.clone(),
                    epoch: l.epoch,
                    expires_at_ms: l.expires_at_ms,
                })
            })
            .collect()
    }

    /// Undeploy landing in the RESTORE stage: the worker dir and every
    /// snapshot object disappear while the pipeline is downloading the
    /// baseline. The class fails closed with a typed restore error,
    /// never placing a dir after the purge, and leaves no stage,
    /// backup, epoch or replay-marker sibling behind. The placement
    /// record is purged with the class objects; the pipeline still
    /// reports the lease it took, so the caller's partial release set
    /// stays complete and fences only after the pipeline returned.
    #[test]
    fn undeploy_during_restore_aborts_without_recreating_the_dir() {
        let fx = b1_fixture("ud-restore");
        assert!(!fx.scope.class_dir.exists(), "new-cell shape: dir gone");
        let gate = std::sync::Arc::new(GateStore::new(fx.dyn_store.clone(), "/files/"));
        let gate_store: std::sync::Arc<dyn ObjectStore> = gate.clone();
        let tenant_dir = &fx.tenant_dir;
        let placement = CountingPlacement {
            inner: &fx.placement,
            fences: AtomicUsize::new(0),
        };
        let wal = &fx.wal;
        let ins = vec![PipeIn {
            scope: fx.scope.clone(),
            carry: Carry::Lease(fx.epoch),
            transfer_src: None,
        }];
        let outcomes = std::thread::scope(|s| {
            let pipeline = s.spawn(|| {
                let deps = PipeDeps {
                    tenant: "t",
                    tenant_dir,
                    placement: &placement,
                    snap: Some(SnapView {
                        store: &gate_store,
                        placement: &fx.placement,
                        wal: Some(wal),
                    }),
                    cfg: cfg(4),
                    t0: Instant::now(),
                };
                run(&deps, &ins)
            });
            gate.wait_hit();
            // Undeploy arrives while the restore stage is downloading
            // the baseline: dirs and objects are purged under it.
            simulate_worker_undeploy(&fx);
            gate.release();
            pipeline.join().expect("pipeline must not panic")
        });
        let err = outcomes[0].result.as_ref().expect_err("fail closed");
        assert_eq!(err.stage(), FailStage::Restore, "typed restore failure");
        // No restore product was placed into the purged dir, and none
        // of the stage/backup/epoch/replay-marker siblings survived.
        let worker_dir = fx.tenant_dir.join(fx.scope.worker.as_str());
        assert!(
            !fx.scope.class_dir.exists(),
            "restore must not recreate a purged class dir"
        );
        assert!(
            !worker_dir.exists(),
            "no worker-dir leftovers: {worker_dir:?}"
        );
        assert!(!sib(&fx, ".restore-tmp").exists());
        assert!(!sib(&fx, ".replaced-bak").exists());
        assert!(!sib(&fx, ".epoch").exists());
        assert!(!crate::do_snapshot::sibling_replay_pending_file(&fx.scope).exists());
        // The purge never fences a lease: the release stays with the
        // caller and lands only AFTER the pipeline (the "process")
        // returned.
        assert_eq!(
            placement.fences.load(Ordering::SeqCst),
            0,
            "undeploy itself never fences the lease"
        );
        release_all(
            &placement,
            "t",
            &lease_entries(&outcomes),
            cfg(4).concurrency,
        );
        assert_eq!(
            placement.fences.load(Ordering::SeqCst),
            1,
            "caller fences the partial set after the pipeline ends"
        );
        let _ = std::fs::remove_dir_all(fx.tenant_dir.parent().unwrap());
    }

    /// Undeploy landing in the REPLAY stage: the baseline already
    /// restored, the WAL tail is being fetched when the worker dir and
    /// every object are purged. The replay fails closed (typed restore
    /// error), the restored dir is NOT written back into a purged
    /// worker, and no stage/backup/epoch/replay-marker sibling is left.
    #[test]
    fn undeploy_during_replay_aborts_without_leftovers() {
        let fx = b1_fixture("ud-replay");
        assert!(!fx.scope.class_dir.exists(), "new-cell shape: dir gone");
        let gate = std::sync::Arc::new(GateStore::new(fx.dyn_store.clone(), "/wal/"));
        let gate_store: std::sync::Arc<dyn ObjectStore> = gate.clone();
        let tenant_dir = &fx.tenant_dir;
        let placement = CountingPlacement {
            inner: &fx.placement,
            fences: AtomicUsize::new(0),
        };
        let wal = &fx.wal;
        let ins = vec![PipeIn {
            scope: fx.scope.clone(),
            carry: Carry::Lease(fx.epoch),
            transfer_src: None,
        }];
        let outcomes = std::thread::scope(|s| {
            let pipeline = s.spawn(|| {
                let deps = PipeDeps {
                    tenant: "t",
                    tenant_dir,
                    placement: &placement,
                    snap: Some(SnapView {
                        store: &gate_store,
                        placement: &fx.placement,
                        wal: Some(wal),
                    }),
                    cfg: cfg(4),
                    t0: Instant::now(),
                };
                run(&deps, &ins)
            });
            gate.wait_hit();
            simulate_worker_undeploy(&fx);
            gate.release();
            pipeline.join().expect("pipeline must not panic")
        });
        let err = outcomes[0].result.as_ref().expect_err("fail closed");
        assert_eq!(err.stage(), FailStage::Restore, "typed restore failure");
        let worker_dir = fx.tenant_dir.join(fx.scope.worker.as_str());
        assert!(
            !fx.scope.class_dir.exists(),
            "replay must not recreate a purged class dir"
        );
        assert!(
            !worker_dir.exists(),
            "no worker-dir leftovers: {worker_dir:?}"
        );
        assert!(
            !crate::do_snapshot::sibling_replay_pending_file(&fx.scope).exists(),
            "no replay-pending marker left behind"
        );
        assert!(!sib(&fx, ".restore-tmp").exists());
        assert!(!sib(&fx, ".replaced-bak").exists());
        assert!(!sib(&fx, ".epoch").exists());
        // Same lease ordering as the restore case: the purge never
        // fences; the caller releases after the pipeline returned.
        assert_eq!(
            placement.fences.load(Ordering::SeqCst),
            0,
            "undeploy itself never fences the lease"
        );
        release_all(
            &placement,
            "t",
            &lease_entries(&outcomes),
            cfg(4).concurrency,
        );
        assert_eq!(
            placement.fences.load(Ordering::SeqCst),
            1,
            "caller fences the partial set after the pipeline ends"
        );
        let _ = std::fs::remove_dir_all(fx.tenant_dir.parent().unwrap());
    }

    /// #439: two concurrent `run`s on the SAME scope must not both
    /// restore the same class dir. The first run is pinned inside its
    /// (sleeping) reaffirm; the second run starts while the first is
    /// still in flight and must be refused without touching placement
    /// or the dir. The first run then completes the restore+replay
    /// exactly once, and a sequential retry after it finishes succeeds
    /// (the guard is released, not leaked).
    #[test]
    fn concurrent_run_on_same_scope_is_refused_and_dir_stays_consistent() {
        let fx = b1_fixture("439-same");
        let spy = SpyPlacement::new(Duration::from_millis(500));
        let ins = vec![PipeIn {
            scope: fx.scope.clone(),
            carry: Carry::Lease(fx.epoch),
            transfer_src: None,
        }];
        let ins2 = vec![PipeIn {
            scope: fx.scope.clone(),
            carry: Carry::Lease(fx.epoch),
            transfer_src: None,
        }];
        let deps1 = PipeDeps {
            tenant: "t",
            tenant_dir: &fx.tenant_dir,
            placement: &spy,
            snap: Some(SnapView {
                store: &fx.dyn_store,
                placement: &fx.placement,
                wal: Some(&fx.wal),
            }),
            cfg: cfg(1),
            t0: Instant::now(),
        };
        let deps2 = PipeDeps {
            tenant: "t",
            tenant_dir: &fx.tenant_dir,
            placement: &spy,
            snap: Some(SnapView {
                store: &fx.dyn_store,
                placement: &fx.placement,
                wal: Some(&fx.wal),
            }),
            cfg: cfg(1),
            t0: Instant::now(),
        };
        let (out1, out2) = std::thread::scope(|s| {
            let first = s.spawn(|| run(&deps1, &ins));
            // Pin the first run inside its reaffirm before starting
            // the second — the overlap is then certain, not timed.
            let deadline = Instant::now() + Duration::from_secs(10);
            while spy.inflight.load(AOrd::SeqCst) == 0 {
                assert!(
                    Instant::now() < deadline,
                    "first run never entered reaffirm"
                );
                std::thread::sleep(Duration::from_millis(1));
            }
            let second = run(&deps2, &ins2);
            let first = first.join().unwrap();
            (first, second)
        });
        assert!(
            out1[0].result.is_ok(),
            "first run completes: {:?}",
            out1[0].result
        );
        assert!(
            matches!(out2[0].result, Err(PipeFail::ScopeBusy))
                && out2[0]
                    .result
                    .as_ref()
                    .err()
                    .unwrap()
                    .stage()
                    == FailStage::Busy
                && out2[0].acquired.is_none(),
            "second concurrent run on the same scope must be refused as ScopeBusy, got {:?} acquired={:?}",
            out2[0].result,
            out2[0].acquired
        );
        assert_eq!(
            spy.reaffirms.load(AOrd::SeqCst),
            1,
            "refused run never touched placement"
        );
        assert_eq!(
            spy.claims.load(AOrd::SeqCst),
            1,
            "only the first run claimed"
        );
        let db = fx.scope.class_dir.join("obj1.sqlite");
        assert_eq!(
            get_val(&db, "a").as_deref(),
            Some("1"),
            "baseline restored once"
        );
        assert_eq!(
            get_val(&db, "b").as_deref(),
            Some("2"),
            "post-baseline tail replayed exactly once"
        );
        assert!(
            !crate::do_snapshot::sibling_replay_pending_file(&fx.scope).exists(),
            "no replay marker left behind"
        );
        assert!(!sib(&fx, ".restore-tmp").exists(), "no restore stage left");
        // The guard is released when the first run ends: a sequential
        // retry (the supervisor's +5 s retry shape) succeeds.
        let retry = run(&deps2, &ins2);
        assert!(retry[0].result.is_ok(), "retry: {:?}", retry[0].result);
        assert_eq!(spy.reaffirms.load(AOrd::SeqCst), 2);
    }

    /// #439: the guard is per-scope, not global — a concurrent run on
    /// a DISJOINT scope proceeds in parallel and succeeds.
    #[test]
    fn concurrent_run_on_disjoint_scope_is_not_refused() {
        let spy = SpyPlacement::new(Duration::from_millis(300));
        let dir = pipe_dir("439-disjoint");
        let deps_a = mk_deps(&spy, &dir, cfg(1));
        let deps_b = mk_deps(&spy, &dir, cfg(1));
        let ins_a = inputs(1, Carry::None);
        let mut ins_b = inputs(1, Carry::None);
        ins_b[0].scope = scope("w", "ck99");
        let (out_a, out_b) = std::thread::scope(|s| {
            let first = s.spawn(|| run(&deps_a, &ins_a));
            let deadline = Instant::now() + Duration::from_secs(10);
            while spy.inflight.load(AOrd::SeqCst) == 0 {
                assert!(Instant::now() < deadline, "first run never entered acquire");
                std::thread::sleep(Duration::from_millis(1));
            }
            let second = run(&deps_b, &ins_b);
            let first = first.join().unwrap();
            (first, second)
        });
        assert!(out_a[0].result.is_ok(), "run A: {:?}", out_a[0].result);
        assert!(
            out_b[0].result.is_ok(),
            "disjoint run B must not be refused: {:?}",
            out_b[0].result
        );
        assert_eq!(spy.acquires.load(AOrd::SeqCst), 2);
        assert_eq!(
            spy.max_inflight.load(AOrd::SeqCst),
            2,
            "the two runs really overlapped"
        );
    }

    /// #439: refusal is whole-run — a second run that overlaps the
    /// holder on ONE scope and adds a disjoint scope still refuses
    /// every class, and the disjoint class is never acquired. This
    /// mirrors the pipeline's all-or-nothing launch semantics (any
    /// class failure already fails the whole switch and retries it).
    #[test]
    fn concurrent_run_with_partial_overlap_is_refused_wholly() {
        let spy = SpyPlacement::new(Duration::from_millis(400));
        let dir = pipe_dir("439-partial");
        let deps_a = mk_deps(&spy, &dir, cfg(2));
        let deps_b = mk_deps(&spy, &dir, cfg(2));
        let held_scope = scope("w", "ck50");
        let ins_a = vec![PipeIn {
            scope: held_scope.clone(),
            carry: Carry::None,
            transfer_src: None,
        }];
        let ins_b = vec![
            PipeIn {
                scope: held_scope,
                carry: Carry::None,
                transfer_src: None,
            },
            PipeIn {
                scope: scope("w", "ck51"),
                carry: Carry::None,
                transfer_src: None,
            },
        ];
        let (out_a, out_b) = std::thread::scope(|s| {
            let first = s.spawn(|| run(&deps_a, &ins_a));
            let deadline = Instant::now() + Duration::from_secs(10);
            while spy.inflight.load(AOrd::SeqCst) == 0 {
                assert!(Instant::now() < deadline, "first run never entered acquire");
                std::thread::sleep(Duration::from_millis(1));
            }
            let second = run(&deps_b, &ins_b);
            // Still inside the first run's acquire sleep (400 ms vs
            // the refused run's immediate return): the disjoint
            // second class of run B must not have been acquired.
            assert_eq!(
                spy.acquires.load(AOrd::SeqCst),
                1,
                "refused run acquired nothing, disjoint class included"
            );
            let first = first.join().unwrap();
            (first, second)
        });
        assert!(out_a[0].result.is_ok(), "holder run: {:?}", out_a[0].result);
        assert!(
            out_b
                .iter()
                .all(|o| matches!(o.result, Err(PipeFail::ScopeBusy)) && o.acquired.is_none()),
            "every refused-run outcome is ScopeBusy with no lease: {:?}",
            out_b.iter().map(|o| &o.result).collect::<Vec<_>>()
        );
        assert_eq!(spy.acquires.load(AOrd::SeqCst), 1);
    }

    /// #439: a transfer handoff touches TWO dirs — the destination
    /// class dir and the source worker's dir it renames from — so
    /// both are guard keys (a plain run for the same class under the
    /// source worker overlaps the transfer run and is refused).
    #[test]
    fn scope_keys_include_transfer_source_dir() {
        let p = SpyPlacement::new(Duration::ZERO);
        let dir = pipe_dir("439-xfer");
        let deps = mk_deps(&p, &dir, cfg(4));
        let ins = vec![PipeIn {
            scope: PlacementScope {
                tenant: "t".into(),
                worker: "w-new".into(),
                class_key: "ckx".into(),
                class_dir: dir.join("w-new").join("ckx"),
            },
            carry: Carry::None,
            transfer_src: Some("w-old".into()),
        }];
        let keys = scope_keys(&deps, &ins);
        assert!(
            keys.iter().any(|k| k.worker == "w-new"
                && k.class_key == "ckx"
                && k.class_dir == dir.join("w-new").join("ckx")),
            "destination key present: {keys:?}"
        );
        assert!(
            keys.iter().any(|k| k.worker == "w-old"
                && k.class_key == "ckx"
                && k.class_dir == dir.join("w-old").join("ckx")),
            "transfer source key present: {keys:?}"
        );
    }
}
