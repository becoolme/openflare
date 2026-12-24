//! Per-tenant supervisor actor.
//!
//! One actor task owns the tenant lifecycle (see [`crate::state`]):
//! launching generations, watching exits, bounded restarts with a
//! failure-window circuit breaker, resource-limit graceful restarts,
//! version switching without a service gap, and SIGTERM-driven drains.
//!
//! Communication is one-way: `SupervisorCmd` into the actor plus shared
//! read state for the ingress fast path ([`TenantRuntime`]) — `state`
//! (atomic), `routing` (`ArcSwap<BTreeMap>` worker→slot, swapped
//! atomically on generation install), per-slot in-flight counters, and
//! `drain_notify` so drain completions wake the actor without polling.

use crate::backoff::{FailureWindow, RestartBackoff};
use crate::control::{ControlEventParser, JsonLineControlParser};
use crate::endpoint::WorkerEndpoint;
use crate::launch::{signal_process_group, terminate_child, LaunchError, WorkerdLauncher};
use crate::monitor::ResourceSampler;
use crate::ready::{launch_until_ready, ReadyError};
use crate::spec::TenantLaunchSpec;
use crate::state::{TenantState, Transition};
use arc_swap::ArcSwap;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, Notify};
use tokio::task::JoinHandle;

mod actor;
mod generation;
mod host;
mod memory;
mod params;
mod pre_deploy;
mod reaper;
mod runtime;
mod slot;
mod snapshot;
mod spawn;
mod standby;

use self::{actor::*, generation::*, reaper::*, snapshot::*, spawn::*};
pub(crate) use generation::DoLeaseEntry;
pub use host::{ConvergeOutcome, DoStorageView, SupervisorHost, TenantAssembler, TenantRegistry};
pub use params::{DoLiveness, DoSnapCtx, PrewarmAdmission, SupervisorDeps, SupervisorParams};
pub use reaper::reap_orphaned_children;
pub use runtime::{InstallSwapHook, TenantRuntime, TenantStats};
pub use slot::{EndpointSlot, HoldPermit, InFlightGuard, UpgradedCloseSignal};
pub use snapshot::FINAL_PENDING_SUFFIX;
pub use spawn::{clear_declared_sockets, SpawnFailure};

// W4-r2 / #1268: request-hold gate and params live in `switch_hold`;
// re-exported here so existing `crate::supervisor::*` paths stay stable.
pub use crate::switch_hold::{
    HoldExtend, SwitchGate, SwitchHoldParams, SwitchHoldReject, SwitchResolve, SwitchWindowSummary,
};

/// RV-R53: one signed deletion tombstone scoped to this actor's
/// tenant (worker/class level — tenant-level tombstones are handled
/// host-side as `Undeploy`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DoDeletion {
    /// Worker whose DO dirs may be destroyed.
    pub worker_id: String,
    /// `Some` → exactly that class; `None` → the whole worker dir.
    pub class_key: Option<String>,
    /// The `compute.desired` revision in which the control plane
    /// confirmed the deletion (issue #415). A tombstone whose
    /// revision is at or before the last revision at which the
    /// scoped worker/class was observed in desired state was
    /// superseded by a re-created worker and must not purge.
    pub revision: u64,
}

/// Commands into the supervisor actor.
pub enum SupervisorCmd {
    /// New launch spec (config/version/param change).
    Apply(Box<TenantLaunchSpec>),
    /// Drain everything, terminate, end the actor (host shutdown OR
    /// plain absence from desired — data-plane state such as DO
    /// storage MUST survive it; only a signed tombstone authorizes
    /// destruction).
    Stop,
    /// P3c-1: tenant removal CONFIRMED by a signed deletion tombstone —
    /// same drain path as [`Stop`], but the actor then runs the
    /// `delete` lifecycle: the tenant's DO storage dir is removed
    /// (idempotent, bounded, never another tenant's data). Host
    /// shutdown and tombstone-free absence use `Stop` — DO storage
    /// always survives them.
    Undeploy,
    /// RV-R53: the cell's currently-signed worker/class tombstones for
    /// this tenant. The actor destroys ONLY dirs named here; a worker
    /// or class that merely left the spec is retained.
    Deletions(Vec<DoDeletion>),
}

/// Owning handle of a running supervisor.
pub struct SupervisorHandle {
    runtime: Arc<TenantRuntime>,
    cmd: mpsc::Sender<SupervisorCmd>,
    task: JoinHandle<()>,
}

impl SupervisorHandle {
    /// Shared runtime (for the registry/ingress).
    pub fn runtime(&self) -> Arc<TenantRuntime> {
        self.runtime.clone()
    }

    /// Send a command; a dead actor swallows it.
    pub async fn send(&self, cmd: SupervisorCmd) {
        let _ = self.cmd.send(cmd).await;
    }

    /// Non-blocking command send — `Err` returns the command (full
    /// channel or dead actor) so the caller can retry next tick.
    /// T13/M4: the failure was previously swallowed while the tenant
    /// was still recorded as applied.
    pub fn try_send(
        &self,
        cmd: SupervisorCmd,
    ) -> Result<(), mpsc::error::TrySendError<SupervisorCmd>> {
        self.cmd.try_send(cmd)
    }

    /// Whether the actor task finished.
    pub fn is_finished(&self) -> bool {
        self.task.is_finished()
    }

    /// Await actor completion.
    pub async fn join(mut self) {
        let _ = (&mut self.task).await;
    }
}

enum Ev {
    Launched {
        seq: u64,
        result: Result<PendingGen, SpawnFailure>,
    },
    Exited {
        id: u64,
        /// The process ended with status 0.
        success: bool,
    },
    /// PT1-r2: heartbeat probe completed off-actor. `seq` disambiguates
    /// a late result from a re-issued probe for the same generation.
    ProbeResult { gen: u64, seq: u64, ok: bool },
    /// DO failover stage 4a: private-socket liveness probe landed.
    LiveProbeResult { gen: u64, seq: u64, ok: bool },
    /// MIG-12: an aggregate waitUntil probe landed off-actor. `seq`
    /// binds the result to the in-flight `wu_probe` slot — a stale
    /// seq (probe re-issued, or the generation already reaped) is
    /// dropped. #464: `usage` is the same probe round's bundled
    /// `/of/do-usage` snapshot (`None` when the fetch was skipped or
    /// failed — last-known totals stand).
    WuProbeResult {
        gen: u64,
        seq: u64,
        verdict: WuVerdict,
        usage: Option<crate::do_usage::DoUsageSnapshot>,
    },
    /// #464: a DO-usage probe landed off-actor. `final_probe` marks
    /// the pre-SIGTERM fold of a draining generation (bound to its
    /// `usage_final_probe` slot); otherwise it is the periodic poll
    /// of the active generation (bound to `do_usage_poll_in_flight`).
    DoUsageResult {
        gen: u64,
        seq: u64,
        snapshot: Option<crate::do_usage::DoUsageSnapshot>,
        final_probe: bool,
    },
    /// MIG-9: the bounded `workerd test` preflight finished OFF the
    /// actor thread (spawn_blocking). `seq` binds the verdict to the
    /// registered [`PreflightCtx`] — a stale seq (superseded/cancelled
    /// ctx) drops the result without touching launch state.
    PreflightDone {
        seq: u64,
        result: Result<(), of_config::check::CheckFailure>,
        elapsed_ms: u64,
    },
    /// MIG-13: the prewarmed generation's spawn+ready verdict landed
    /// off-actor (twin config: scratch DO dirs, no marker socket,
    /// `--watch`). `seq` binds it to the registered `PrewarmCtx`.
    PrewarmDone {
        seq: u64,
        result: Result<PendingGen, SpawnFailure>,
    },
    /// Issue #1307: pre-deploy snapshots finished off-actor.
    PreDeploySnapDone {
        seq: u64,
        results: Vec<crate::do_pre_deploy::PreDeployClassResult>,
    },
    /// The background probe of the classes a degraded launch left out
    /// finished off-actor. `seq` binds it to the probe that started it.
    DegradeProbeDone {
        seq: u64,
        outcomes: Vec<crate::do_switch_pipeline::ProbeOutcome>,
    },
    /// Scale-to-zero: the pre-commit aggregate waitUntil probe of the
    /// serving generation landed off-actor. `seq` binds it to the
    /// current `HibAttempt` — a stale result is dropped. #464:
    /// `usage` is the bundled DO-usage snapshot from the same round.
    HibProbeResult {
        gen: u64,
        seq: u64,
        verdict: WuVerdict,
        usage: Option<crate::do_usage::DoUsageSnapshot>,
    },
    /// Issue #422: a periodic DO snapshot finished OFF the actor
    /// (`spawn_blocking` around `upload_snapshot`). `seq` binds the
    /// result to the in-flight flight — a stale seq (flight already
    /// expired) is dropped without touching WAL labels twice. The
    /// error is stringified at the flight boundary: the actor only
    /// needs it for the failure metric/log and the WAL rollback.
    DoSnapDone {
        seq: u64,
        class_key: String,
        result: Result<crate::do_placement_store::SnapRef, crate::do_snapshot::DoSnapOp>,
    },
    /// Departing-class `Final` snapshot finished OFF the actor
    /// (`spawn_blocking` around the upload/commit). `seq` binds the
    /// result to the in-flight departing flight; `pair` is the
    /// pending entry's `(worker, class_key)`. `Ok(bytes)` carries
    /// the committed snapshot size for the success log/metric. The
    /// fold releases the held lease + marker exactly as the old
    /// inline path did.
    DepartingSnapDone {
        seq: u64,
        pair: (String, String),
        result: Result<u64, String>,
    },
}

/// Spawn the per-tenant actor. `spec` is launched immediately.
pub fn spawn_supervisor(
    runtime: Arc<TenantRuntime>,
    spec: TenantLaunchSpec,
    deps: SupervisorDeps,
    params: SupervisorParams,
) -> SupervisorHandle {
    let (cmd_tx, cmd_rx) = mpsc::channel(8);
    let (ev_tx, ev_rx) = mpsc::channel(32);
    // First-boot spec may already declare DO — capture the tenant dir
    // so the undeploy/sweep lifecycle can locate it.
    let do_tenant_dir = spec.do_storage.as_ref().map(|d| d.tenant_dir.clone());
    // First-boot DO declaration is part of the trusted admin view too.
    runtime.set_do_storage_view(spec.do_storage.as_ref().map(|d| DoStorageView {
        tenant_dir: d.tenant_dir.clone(),
        worker_classes: d.worker_classes.clone(),
    }));
    // Issue #415: seed the last-observed-presence revisions from the
    // first-boot spec so a stale tombstone replayed to this fresh
    // actor can still be recognised as superseded.
    let mut do_presence_rev = std::collections::BTreeMap::new();
    Actor::record_presence(&mut do_presence_rev, &spec);
    let actor = Actor {
        tenant_id: runtime.tenant_id.clone(),
        runtime: runtime.clone(),
        cmd_rx,
        ev_tx: ev_tx.clone(),
        ev_rx,
        deps,
        ready_timeout: params.ready_timeout,
        probe_timeout: params.probe_timeout,
        kill_grace: params.kill_grace,
        fail_threshold: params.fail_threshold,
        circuit_cooldown: params.circuit_cooldown,
        drain_timeout: params.drain_timeout,
        monitor_interval: params.monitor_interval,
        max_switch_failures: params.max_switch_failures,
        preflight_timeout: params.preflight_timeout,
        backoff: RestartBackoff::new(params.backoff.0, params.backoff.1),
        window: FailureWindow::new(params.fail_window, params.fail_threshold),
        state: TenantState::Starting,
        desired_spec: Some(Box::new(spec)),
        active: None,
        draining: Vec::new(),
        pending: None,
        dying_pending: Vec::new(),
        launch_deferred: false,
        seq: 0,
        cooldown_until: None,
        half_open: false,
        retry_at: None,
        switch_fail_streak: 0,
        latched_digest: None,
        attributed: std::collections::BTreeSet::new(),
        excluded: std::collections::BTreeSet::new(),
        degraded_do: std::collections::BTreeSet::new(),
        attempted_once: false,
        next_monitor: Instant::now() + params.monitor_interval,
        seg_dir: None,
        do_wait_since: None,
        do_switch_exit_at: None,
        preflight_ok_digest: None,
        preflight: None,
        pre_deploy: None,
        pre_deploy_seq: 0,
        pre_deploy_done: None,
        prewarm: None,
        prewarm_ttl: params.prewarm_ttl,
        do_standby: params.do_standby,
        prewarm_burned: false,
        spent_dir: None,
        burst_gen: None,
        preflight_seq: 0,
        pending_do_leases: Vec::new(),
        do_lease_wake: None,
        do_liveness: params.do_liveness.map(|l| l.max_stall),
        live_probe: None,
        live_seq: 0,
        live_ok: None,
        live_no_signal_warned: false,
        do_class_keys: std::collections::BTreeSet::new(),
        do_deletions: std::collections::BTreeMap::new(),
        do_presence_rev,
        departing_snap_pending: std::collections::BTreeMap::new(),
        held_departing: Vec::new(),
        carried_leases: Vec::new(),
        carried_lost: Default::default(),
        carried_clean: Default::default(),
        degrade_probe: Default::default(),
        degrade_probe_deferred_launch: false,
        degrade_fallback: None,
        probed: Vec::new(),
        probed_integrity: Default::default(),
        do_pipeline: params.do_pipeline,
        do_snap_due: std::collections::BTreeMap::new(),
        do_snap_ok_at: std::collections::BTreeMap::new(),
        do_snap_damaged: std::collections::BTreeSet::new(),
        do_snap_in_flight: None,
        do_snap_seq: 0,
        departing_snap_in_flight: None,
        departing_snap_seq: 0,
        do_tenant_dir,
        undeploy: false,
        cache_listener: None,
        ae_listener: None,
        runaway: None,
        runaway_kill: None,
        probe_in_flight: None,
        probe_seq: 0,
        wait_until_grace: params.wait_until_grace,
        do_switch_wait_until_grace: params.do_switch_wait_until_grace,
        switch_hold_budget: params.switch_hold_budget,
        switch_hold_hard_budget: params.switch_hold_hard_budget,
        wu_probe_seq: 0,
        do_usage_poll_interval: params.do_usage_poll_interval,
        next_do_usage_poll: Instant::now() + params.do_usage_poll_interval,
        do_usage_seq: 0,
        do_usage_poll_in_flight: None,
        runaway_window: FailureWindow::new(params.fail_window, params.fail_threshold),
        runaway_breaker_pending: false,
        fenced_log: (None, Duration::from_secs(5)),
        s2z: params.scale_to_zero.clone(),
        launch_coordinator: params.launch_coordinator.clone(),
        launch_permit: None,
        launch_waiting: false,
        prepared_launch: None,
        launch_notify: Arc::new(Notify::new()),
        ready_since: Instant::now(),
        hib_next_eval: Instant::now(),
        hib_backoff: Default::default(),
        hib: None,
        wake_run: None,
        hib_probe_seq: 0,
        auto_state: params
            .scale_to_zero
            .as_ref()
            .and_then(|s| s.auto)
            .map(crate::hibernate::AutoState::new),
        sleep_until: None,
    };
    // Issue #1373: a persisted purge ledger entry for a class the
    // first-boot spec declares again must be cancelled before any
    // drain can act on it.
    actor.cancel_declared_purges();
    // Unlimited until an auto policy says otherwise.
    actor
        .runtime
        .stats
        .s2z_budget_remaining
        .store(u64::MAX, Ordering::Relaxed);
    if let Some(cfg) = &params.scale_to_zero {
        actor.runtime.set_wake_params(
            cfg.wake_deadline + Duration::from_secs(1),
            WAKE_FAIL_COOLDOWN,
        );
        actor.runtime.set_alarm_wake_grace(cfg.alarm_wake_grace);
    }
    let task = tokio::spawn(actor.run());
    SupervisorHandle {
        runtime,
        cmd: cmd_tx,
        task,
    }
}

#[cfg(test)]
mod tests;
