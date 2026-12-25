//! The per-tenant actor: its state, main loop, command and event dispatch.

use super::*;

mod apply;
pub(in crate::supervisor) mod degrade;
mod degrade_probe;
mod do_dirs;
mod do_lease;
mod do_snapshot;
mod drain;
mod hibernate;
mod launch;
mod launch_pipeline;
mod preflight;
mod prewarm;
mod tick;

/// MIG-12: min interval between aggregate waitUntil probes on one
/// draining generation — bounds probe cost on a busy isolate while
/// staying well under the grace (never a busy-wait: `next_wake`
/// schedules off this).
const WU_PROBE_INTERVAL: Duration = Duration::from_millis(500);
/// MIG-13-r2/H2: the parked warm generation is death-polled on actor
/// ticks (no exit watcher owns its child — the swap needs it) — this
/// bounds how long early-flip routes can point at a dead socket.
const WARM_WATCH_INTERVAL: Duration = Duration::from_millis(200);
/// Scale-to-zero: after a failed wake, new waiters fail fast for this
/// long instead of each starting another launch (bounds relaunch
/// storms against a tenant that cannot start).
pub(super) const WAKE_FAIL_COOLDOWN: Duration = Duration::from_secs(5);
/// Issue #401: bounded re-check cadence for a launch queued behind
/// the host-wide launch cap (backstop to the coordinator notify).
const LAUNCH_ADMISSION_POLL: Duration = Duration::from_millis(100);
/// Issue #422: an off-actor periodic snapshot flight older than
/// this is reported as stuck (`outcome="stuck"` metric + warning).
/// It is not reaped: the blocking upload cannot be cancelled and
/// may still commit, so only its own result frees the slot.
/// Generous vs. the snapshot deadlines in `of_sql::do_snap` (a 5s
/// per-file backup budget and a 5-minute total snapshot budget): a
/// legitimate multi-GB snapshot plus object upload can take minutes,
/// a wedged one must not take forever.
pub(super) const DO_SNAP_FLIGHT_TIMEOUT: Duration = Duration::from_secs(600);

pub(super) struct Actor {
    pub(super) tenant_id: String,
    pub(super) runtime: Arc<TenantRuntime>,
    pub(super) cmd_rx: mpsc::Receiver<SupervisorCmd>,
    pub(super) ev_tx: mpsc::Sender<Ev>,
    pub(super) ev_rx: mpsc::Receiver<Ev>,
    pub(super) deps: SupervisorDeps,
    pub(super) ready_timeout: Duration,
    pub(super) probe_timeout: Duration,
    pub(super) kill_grace: Duration,
    pub(super) fail_threshold: usize,
    pub(super) circuit_cooldown: Duration,
    pub(super) drain_timeout: Duration,
    pub(super) monitor_interval: Duration,
    pub(super) backoff: RestartBackoff,
    pub(super) window: FailureWindow,
    pub(super) state: TenantState,
    pub(super) desired_spec: Option<Box<TenantLaunchSpec>>,
    pub(super) active: Option<LiveGen>,
    pub(super) draining: Vec<DrainingGen>,
    pub(super) pending: Option<PendingLaunch>,
    /// #409: aborted attempts whose children are not yet reaped.
    /// Their leases stay held (unfenced) and every launch waits
    /// (see `launch_deferred`) until `service_dying_pending` proves
    /// each child dead — releasing earlier allowed two writers.
    pub(super) dying_pending: Vec<DyingPending>,
    /// #409: a launch was requested while `dying_pending` was
    /// non-empty and deferred; the reap service re-drives it once
    /// the last dying child is reaped.
    pub(super) launch_deferred: bool,
    /// Issue #401: host-wide launch admission (shared across actors
    /// on one host). `None` = uncapped.
    pub(super) launch_coordinator: Option<Arc<crate::hibernate::LaunchCoordinator>>,
    /// Permit for the in-flight launch attempt, held from admission
    /// (`start_pending_launch`) through preflight and spawn until the
    /// attempt resolves (install, launch failure, or abort). Released
    /// around DO placement/restore (#1356) and re-acquired before the
    /// spawn (`finish_launch_after_placement`).
    pub(super) launch_permit: Option<crate::hibernate::LaunchPermit>,
    /// The attempt is queued behind the host launch cap; `on_tick`
    /// (poll cadence in `next_wake`) and `launch_notify` re-drive it.
    pub(super) launch_waiting: bool,
    /// Issue #1356: a launch that finished DO placement/restore after
    /// releasing its launch permit, waiting for a fresh permit before
    /// spawning. `None` otherwise.
    pub(super) prepared_launch: Option<PreparedLaunch>,
    /// Per-actor notify registered with the launch coordinator queue.
    pub(super) launch_notify: Arc<Notify>,
    pub(super) seq: u64,
    pub(super) cooldown_until: Option<Instant>,
    pub(super) half_open: bool,
    pub(super) retry_at: Option<Instant>,
    pub(super) next_monitor: Instant,
    pub(super) seg_dir: Option<PathBuf>,

    /// Whether at least one launch attempt already ran — the FIRST
    /// attempt uses the converge-assembled spec (its dir is already
    /// unique); only retries reassemble (T13/H2) so converge specs
    /// never orphan.
    pub(super) attempted_once: bool,
    /// Consecutive switch-launch failures with an
    /// active generation — capped by `max_switch_failures`
    /// (T13/M4); reset on install or a new Apply.
    pub(super) switch_fail_streak: u32,
    /// MIG-1: the desired config_digest whose switch retry budget was
    /// exhausted. `SwitchFailed` latches PER CONTENT, not per spec version:
    /// an Apply whose desired digest still equals this value keeps the
    /// latch (no infinite retries); an Apply carrying ANY different digest
    /// — including deleting the bad worker or reverting to known-good code
    /// — re-arms the switch. Cleared on successful install and when the
    /// desired digest reverts to the currently serving one.
    pub(super) latched_digest: Option<String>,
    /// Retry cap from `SupervisorParams` (T13/M4).
    pub(super) max_switch_failures: u32,
    /// MIG-4: workers the current desired's config-load failures were
    /// attributed to (`service worker-<id>` ∩ desired workers).
    /// Reporting only — never authorizes touching other workers.
    pub(super) attributed: std::collections::BTreeSet<String>,
    /// MIG-4: workers excluded from the launch attempt by the
    /// exclusion plan (bounded per desired). Empty ⇒ full generation.
    /// Cleared when the desired digest changes.
    pub(super) excluded: std::collections::BTreeSet<String>,
    /// DO classes (unique keys) the current generation launches
    /// without: their placement or restore failed, so their bindings
    /// are stand-ins that reject every call as retryable. Empty ⇒
    /// every class launched. Applied on every rebuild like `excluded`
    /// and cleared when the desired digest changes.
    pub(super) degraded_do: std::collections::BTreeSet<String>,
    /// PT1: runaway watchdog state for the ACTIVE generation —
    /// reset whenever a new generation installs (cpu_seconds and the
    /// consecutive-failure counter are per-pid).
    pub(super) runaway: Option<crate::runaway::RunawayDetector>,
    /// PT1: set when the watchdog SIGKILLed the active group — the
    /// crash path turns the next relaunch into an immediate retry
    /// instead of backoff so a fresh generation takes over fast.
    /// PT1-r2: bookkeeping for a watchdog-ordered kill — enough
    /// identity to safely retry the SIGKILL (never signal a recycled
    /// pid) and a deadline after which detection resumes rather than
    /// stalling the tenant's watchdog forever.
    pub(super) runaway_kill: Option<RunawayKillMark>,
    /// PT1-r2: (gen, seq, since) of the in-flight off-actor probe.
    /// One at a time — never stacks probes.
    pub(super) probe_in_flight: Option<(u64, u64, Instant)>,
    pub(super) probe_seq: u64,
    /// MIG-12: post-idle waitUntil grace, from
    /// `SupervisorParams::wait_until_grace`.
    pub(super) wait_until_grace: Duration,
    /// MIG-12-r2: do-switch-bounded waitUntil grace, from
    /// `SupervisorParams::do_switch_wait_until_grace`.
    pub(super) do_switch_wait_until_grace: Duration,
    /// #410: switch-hold budget bounding do_switch drain deadlines,
    /// from `SupervisorParams::switch_hold_budget` (`None` = off).
    pub(super) switch_hold_budget: Option<Duration>,
    /// #1268: separate hard ceiling on how long the gate may hold a
    /// request, recorded on `SwitchGate` when the switch opens.
    pub(super) switch_hold_hard_budget: Option<Duration>,
    /// MIG-12: monotonically increasing waitUntil-probe id —
    /// separates a stale `Ev::WuProbeResult` from the in-flight probe
    /// registered on the draining generation.
    pub(super) wu_probe_seq: u64,
    /// #464: DO-usage polling cadence + scheduling state (see
    /// `SupervisorParams::do_usage_poll_interval`). The in-flight
    /// slot binds one periodic poll of the ACTIVE generation; final
    /// pre-SIGTERM probes bind per-draining-generation slots and
    /// share the seq counter.
    pub(super) do_usage_poll_interval: Duration,
    pub(super) next_do_usage_poll: Instant,
    pub(super) do_usage_seq: u64,
    pub(super) do_usage_poll_in_flight: Option<(u64, u64, Instant)>,
    /// PT1: runaway-kill streak in `fail_window` — a SECOND window,
    /// because `window` resets on every successful Ready and a
    /// kill→reinstall→serve cycle would otherwise never trip the
    /// breaker. Events here only prune by time, so N runaway kills
    /// inside the window open the circuit.
    pub(super) runaway_window: crate::backoff::FailureWindow,
    /// PT1: the NEXT exit trips the breaker — set when the kill-side
    /// runaway_window reached `fail_threshold`.
    pub(super) runaway_breaker_pending: bool,
    /// MIG-8: bound on one preflight subprocess (admission queue +
    /// run), from `SupervisorParams::preflight_timeout`.
    pub(super) preflight_timeout: Duration,
    /// P3c-1: serialized DO switch — when `Some`, a launch is waiting
    /// for every DO-capable generation to fully exit (bounded by
    /// drain_timeout + kill_grace); elapsed lands in
    /// `of_host_do_switch_wait_seconds` on install.
    pub(super) do_wait_since: Option<Instant>,
    /// MIG-11: Instant the last serialized-switch generation exited —
    /// the `exit → ready` stage anchor, consumed by `install_gen`.
    pub(super) do_switch_exit_at: Option<Instant>,
    /// W1-r2: config digest already proven loadable by the pre-launch
    /// `workerd test` preflight — serialized re-entry and retry
    /// re-assembly skip the subprocess (same desired ⇒ identical
    /// rendered bytes ⇒ same verdict).
    pub(super) preflight_ok_digest: Option<String>,
    /// MIG-9: the in-flight off-actor preflight, if any. While `Some`
    /// the actor still services cmds/evs; `abort_pending` flips
    /// `ctx.cancel` → the check group-kills and reaps the child.
    pub(super) preflight: Option<PreflightCtx>,
    /// Issue #1307: pre-deploy snapshot step before the serialized switch.
    pub(super) pre_deploy: Option<pre_deploy::PreDeployCtx>,
    pub(super) pre_deploy_seq: u64,
    pub(super) pre_deploy_done: Option<pre_deploy::PreDeployDoneKey>,
    /// MIG-13: the serialized-switch prewarm — a spawned-but-
    /// uninstalled generation warming on scratch DO dirs while the
    /// old generation still serves (see `start_prewarm`).
    pub(super) prewarm: Option<PrewarmCtx>,
    /// MIG-13-r2/L2: warm-generation lifetime cap, from
    /// `SupervisorParams::prewarm_ttl`.
    pub(super) prewarm_ttl: Duration,
    /// `SupervisorParams::do_standby`.
    pub(super) do_standby: bool,
    /// MIG-13-r2/L2: prewarm already ran (or expired) for the CURRENT
    /// desired — further attempts for the same desired take the
    /// serialized path instead of parking a second warm process.
    /// Reset when an Apply carries different desired content.
    pub(super) prewarm_burned: bool,
    /// Last desired work dir handed to a launch; not reusable.
    pub(super) spent_dir: Option<PathBuf>,
    /// Generation last seen above the soft RSS limit (log once).
    pub(super) burst_gen: Option<u64>,
    /// MIG-9: monotonically increasing preflight id — separates a stale
    /// `Ev::PreflightDone` from the currently-registered ctx.
    pub(super) preflight_seq: u64,
    /// P3c-1: tenant DO storage root — remembered across applies so a
    /// DO→none switch or tenant undeploy can still locate the dir for
    /// the `delete` lifecycle (sweep / removal).
    pub(super) do_tenant_dir: Option<PathBuf>,
    /// P3c-1: `Undeploy` was received — the Stopped cleanup removes
    /// `do_tenant_dir` (delete lifecycle) instead of only gen dirs.
    pub(super) undeploy: bool,
    /// P3c-2: leases acquired by `start_pending_launch`, moved into
    /// the `PendingLaunch`/`PendingGen`/`LiveGen` chain at spawn and
    /// released at every abandonment path.
    pub(super) pending_do_leases: Vec<DoLeaseEntry>,
    /// P3c-2: next wall-clock deadline at which lease renewal/loss
    /// must be evaluated (fed into `next_wake`).
    pub(super) do_lease_wake: Option<Instant>,
    /// Stage 4a: stall bound (`None` = watchdog off).
    pub(super) do_liveness: Option<Duration>,
    /// Stage 4a: in-flight liveness probe `(gen, seq, sent)`.
    pub(super) live_probe: Option<(u64, u64, Instant)>,
    pub(super) live_seq: u64,
    /// Stage 4a: last proof of life for the active generation
    /// `(gen, at)`; seeded at first observation of a generation.
    pub(super) live_ok: Option<(u64, Instant)>,
    /// One-shot guard for the "watchdog has no signal" warning.
    pub(super) live_no_signal_warned: bool,
    /// P3c-2: every class key this actor has ever acquired — drives
    /// object-store cleanup on undeploy (leases themselves may be
    /// gone by then; the key list is the lifecycle record).
    pub(super) do_class_keys: std::collections::BTreeSet<String>,
    /// RV-R53: signed deletion intents delivered by the host —
    /// `worker_id → class keys`, where the empty key `""` marks the
    /// WHOLE worker dir. The sweep destroys only tombstoned entries;
    /// everything else is retained (exclusion/eviction ≠ deletion).
    pub(super) do_deletions: std::collections::BTreeMap<String, std::collections::BTreeSet<String>>,
    /// Issue #415: `(worker_id, class_key_or_empty)` → the highest
    /// desired revision at which that scope was last observed
    /// declared (empty key = the worker itself declared). Lets the
    /// actor recognise a deletion tombstone confirmed at or before
    /// that revision as superseded by a re-created worker — the
    /// plane keeps re-sending the `(worker, "")` tombstone until its
    /// cutoff, long after the new incarnation is serving.
    pub(super) do_presence_rev: std::collections::BTreeMap<(String, String), u64>,
    /// DO1: departing-class final snapshots that FAILED after the
    /// writer exited — retried with exponential backoff until the
    /// baseline commits; the sweep keeps those dirs so the source
    /// copy survives a store outage.
    pub(super) departing_snap_pending:
        std::collections::BTreeMap<(String, String), DepartingPending>,
    /// DO1-r2 P0-2a: leases of TRANSFERRED classes whose `Final`
    /// snapshot has not committed yet. The writer is dead — these
    /// are renewed like normal leases (no writer runs on them) and
    /// released ONLY when the baseline lands; an unreleased hold is
    /// what keeps the target cell from fencing into a stale restore.
    pub(super) held_departing: Vec<DoLeaseEntry>,
    /// MIG-17: leases CARRIED across a serialized DO switch — the
    /// class is still desired under the SAME worker, so the
    /// just-exited generation's lease was never released. Renewed
    /// like `held_departing` (no writer runs on them) until the
    /// pending launch's placement pipeline consumes them; leftovers
    /// take the normal departing path.
    pub(super) carried_leases: Vec<DoLeaseEntry>,
    /// MIG-17: `(worker, class_key)` whose carried lease failed
    /// renewal inside the carry window — the pending launch must not
    /// open the class on an unverifiable lease (fail closed); the
    /// pipeline sees `Carry::Lost` and takes the acquire-failure
    /// path.
    pub(super) carried_lost: std::collections::BTreeSet<(String, String)>,
    /// #1298: `(worker, class_key)` whose carried lease comes from a
    /// generation that exited cleanly (`Carry::LeaseClean`).
    pub(super) carried_clean: std::collections::BTreeSet<(String, String)>,
    /// Background probe for the classes in `degraded_do`.
    pub(super) degrade_probe: degrade_probe::DegradeProbe,
    /// A launch was deferred because a probe still held the scope
    /// locks; re-drive it when the probe's result lands.
    pub(super) degrade_probe_deferred_launch: bool,
    /// Last good degraded class set while a probe-recovered full
    /// generation launches; a spawn/ready failure falls back to it.
    pub(super) degrade_fallback: Option<degrade::DegradeFallback>,
    /// Leases a passing probe holds for classes about to rejoin.
    /// Renewed like `carried_leases` (no writer runs on them) until
    /// the next launch's pipeline consumes them as `Carry::Probed`;
    /// a renewal failure voids the entry into `carried_lost`.
    pub(super) probed: Vec<(DoLeaseEntry, crate::do_switch_pipeline::ProbeProof)>,
    /// #1355: unfinished local-database re-check lists that arrived
    /// with a passing degraded probe, keyed by `(worker, class_key)`
    /// and attached to the next launch that carries those probed
    /// leases. Cleared with `probed`.
    pub(super) probed_integrity: std::collections::BTreeMap<(String, String), Vec<String>>,
    /// MIG-17: bounded per-class placement pipeline tuning, from
    /// `SupervisorParams::do_pipeline`.
    pub(super) do_pipeline: crate::do_switch_pipeline::PipeCfg,
    /// P3c-2: `class_key → next snapshot due (unix ms)`.
    pub(super) do_snap_due: std::collections::BTreeMap<String, u64>,
    /// P3c-2: `class_key → last successful snapshot (unix ms)` — the
    /// age gauge's numerator.
    pub(super) do_snap_ok_at: std::collections::BTreeMap<String, u64>,
    /// Classes whose last periodic snapshot found a damaged database.
    pub(super) do_snap_damaged: std::collections::BTreeSet<String>,
    /// Issue #422: the periodic snapshot currently running off the
    /// actor (`None` = idle). Lease renewal and every other actor
    /// duty keep ticking while it runs.
    pub(super) do_snap_in_flight: Option<DoSnapFlight>,
    /// Issue #422: monotone flight id binding `Ev::DoSnapDone`.
    pub(super) do_snap_seq: u64,
    /// Issue #1019: the departing-class `Final` snapshot currently
    /// running off the actor (`None` = idle). Held departing leases
    /// keep renewing while it runs.
    pub(super) departing_snap_in_flight: Option<DepartingSnapFlight>,
    /// Issue #1019: monotone flight id binding `Ev::DepartingSnapDone`.
    pub(super) departing_snap_seq: u64,
    /// C1: this tenant's Cache API unix listener — bound once per
    /// ACTOR (data and socket survive generation switches; the cache
    /// is keyed by listener scope, so identity cannot leak). Dropped
    /// with the actor → socket unlinked + tenant key space purged.
    pub(super) cache_listener: Option<crate::cache::CacheListener>,
    /// AE: same once-per-actor rule as `cache_listener` — bound on the
    /// first AE-carrying generation, kept afterwards (an AE-less
    /// generation emits no `external` service, so the socket is simply
    /// unreachable — nothing to tear down eagerly). Dropped with the
    /// actor → socket unlinked.
    pub(super) ae_listener: Option<crate::ae::AeListener>,
    /// MIG-10: throttled fenced-acquire ERROR logging — the first
    /// event logs at once; repeats emit only when `next` passes, with
    /// the interval doubling to a 60 s cap (a held foreign lease used
    /// to spam one ERROR per 5 s retry for the whole TTL — ~70 s of
    /// noise on the real cluster). `(next_log_at, next_interval)`;
    /// reset when an acquire succeeds.
    pub(super) fenced_log: (Option<Instant>, Duration),
    /// Scale-to-zero configuration (`None` = OFF: every hook below is
    /// inert and the actor behaves exactly as before).
    pub(super) s2z: Option<crate::hibernate::ScaleToZero>,
    /// When the active generation was installed (residency anchor for
    /// the idle policy).
    pub(super) ready_since: Instant,
    /// Earliest instant of the next idle evaluation.
    pub(super) hib_next_eval: Instant,
    /// Backoff for consecutive non-traffic hibernation aborts.
    pub(super) hib_backoff: crate::hibernate::HibernateRetryBackoff,
    /// The in-progress hibernation attempt, if any.
    pub(super) hib: Option<HibAttempt>,
    /// The wake this actor is currently serving, if any.
    pub(super) wake_run: Option<WakeRun>,
    /// Monotone id of waitUntil pre-commit probes.
    pub(super) hib_probe_seq: u64,
    /// Stage-4 auto-policy state (adaptive window + wake budget).
    /// Lazily built from `s2z.auto` at the first idle evaluation so a
    /// config landing after boot still takes effect.
    pub(super) auto_state: Option<crate::hibernate::AutoState>,
    /// Max-sleep deadline for the current hibernation (`s2z.max_sleep`
    /// armed at commit); the tick fires a `MaxSleep` self-wake at it.
    pub(super) sleep_until: Option<Instant>,
}

/// Where the waitUntil pre-commit probe stands.
#[derive(Clone, Copy, Debug)]
enum HibWu {
    /// The generation has no accounting endpoint (same semantics as
    /// the existing drain — SIGTERM at HTTP idle).
    NotNeeded,
    /// Not yet fired.
    NotStarted,
    /// Fired; `seq` binds the result.
    InFlight { seq: u64 },
    /// Landed.
    Done(WuVerdict),
}

/// One hibernation attempt (slots closed, waiting to prove quiescence).
pub(super) struct HibAttempt {
    /// Hard bound — past it the attempt is abandoned (never force-kills).
    deadline: Instant,
    /// `TenantRuntime::activity_seq` when the attempt began: any change
    /// proves a request arrived and aborts the attempt.
    activity_seq: u64,
    /// The generation under attempt.
    gen_id: u64,
    wu: HibWu,
}

/// One wake being served by the actor.
pub(super) struct WakeRun {
    /// Flight id (idempotency key).
    pub(super) flight: u64,
    /// Trigger kind (bounds the launch retry budget).
    pub(super) source: crate::hibernate::WakeSourceKind,
    /// Flight start — anchors the deadline.
    pub(super) started: Instant,
    pub(super) deadline: Instant,
    /// Launch attempts made so far (bounded by the source's budget).
    pub(super) attempt: u32,
    /// Coordinator slot, held for the whole launch.
    pub(super) permit: Option<crate::hibernate::WakePermit>,
}

/// T34f2/R2: the exit watchers own the `GroupChild` kill guards and
/// the pending launch task owns the in-flight child — but dropping a
/// `JoinHandle` DETACHES its task. An actor dropped via task abort
/// (shutdown deadline) must abort them explicitly, or the children
/// outlive the guard until runtime teardown. Aborting a completed
/// task is a no-op, so this also runs harmlessly on the normal path.
impl Drop for Actor {
    fn drop(&mut self) {
        // MIG-11-r2: an actor dropped mid-switch-window (task abort
        // past the shutdown deadline) would otherwise pin the gate
        // `active` on a runtime the registry still hands out — held
        // waiters would burn their whole budget, and a post-window
        // miss would read as the false "not declared" 404. `end` is
        // idempotent; `serving=false` is the same not-ready marker
        // every other teardown path writes. One runtime belongs to
        // exactly one live actor — `reap_finished`/`shutdown_all`
        // remove the registry entry, so no successor can be clobbered.
        self.runtime.set_serving(false);
        self.runtime.switch_gate.end();
        // Stop probe tasks from enqueueing into the event channel; the
        // messages already buffered are drained into the lease release
        // below, and a send after close fails and releases its own.
        self.ev_rx.close();
        // Scale-to-zero: waiters on a wake flight must not hang on a
        // vanished actor (never a fake success), and a queued wake slot
        // is withdrawn. The permit (if any) frees with the field.
        if let Some(s) = &self.s2z {
            s.coordinator.cancel(&self.tenant_id);
            self.runtime
                .wake
                .complete_current(Err(crate::hibernate::WakeError::Failed("tenant-gone")));
        }
        // Issue #401: withdraw a queued launch-admission slot (the
        // held permit, if any, frees with the field drop below).
        if let Some(c) = &self.launch_coordinator {
            c.cancel(&self.tenant_id);
        }
        if let Some(ctx) = &self.preflight {
            ctx.cancel.store(true, Ordering::SeqCst);
        }
        self.cancel_pre_deploy();
        if let Some(p) = &self.pending {
            p.task.abort();
        }
        if let Some(p) = &self.prewarm {
            if let Some(t) = &p.task {
                t.abort();
            }
        }
        // Issue #422: abort the flight's wrapper with the actor. The
        // blocking upload itself cannot be cancelled: it runs to its
        // own end (epoch-fenced commit) and its result is dropped
        // with the closed event channel.
        if let Some(f) = &self.do_snap_in_flight {
            if let Some(t) = &f.task {
                t.abort();
            }
        }
        // Issue #1019: same for a departing flight — abort the
        // wrapper; the blocking upload runs to its own end and its
        // result drops with the closed channel. The on-disk marker
        // re-seeds the retry if the tenant returns.
        if let Some(f) = &self.departing_snap_in_flight {
            if let Some(t) = &f.task {
                t.abort();
            }
        }
        // #409: dying entries' tasks were already aborted when the
        // entry was parked; abort again as a belt-and-braces (the
        // actor itself is going away, so the bounded fence below
        // is the shutdown path — TTL semantics for the rest).
        for d in &self.dying_pending {
            if let Some(t) = &d.task {
                t.abort();
            }
        }
        if let Some(live) = &self.active {
            live.watcher.abort();
        }
        for g in &self.draining {
            g.watcher.abort();
        }
        // MIG-10: ALL still-held leases release in ONE bounded pass —
        // before, each generation's fences serialized behind its own
        // CAS retries, so a slow/unreachable store could pin the drop
        // past the pod's SIGKILL grace and leave every lease to wait
        // out the TTL anyway (the real-cluster ~70 s fence). Fencing
        // here is safe: the writers' GroupChild guards die with this
        // drop, so nothing can still dual-write; whatever the 10 s
        // budget cannot reach simply lapses by TTL — crash semantics
        // are never shortened.
        let mut leases: Vec<DoLeaseEntry> = Vec::new();
        if let Some(p) = &self.pending {
            leases.extend(p.leases.iter().cloned());
        }
        if let Some(g) = &self.active {
            leases.extend(g.leases.iter().cloned());
        }
        for g in &self.draining {
            leases.extend(g.leases.iter().cloned());
        }
        leases.extend(self.pending_do_leases.iter().cloned());
        for d in &self.dying_pending {
            leases.extend(d.leases.iter().cloned());
        }
        // DO1-r2: a held departing lease becomes a dead-marker here —
        // the on-disk `.final-snap-pending` marker re-seeds the retry
        // on the next host, which then commits via the fenced path.
        leases.extend(self.held_departing.iter().cloned());
        // MIG-17: a dropped mid-carry lease likewise — never leave it
        // to TTL when the holder can fence it now.
        leases.extend(self.carried_leases.iter().cloned());
        leases.extend(self.probed.iter().map(|(l, _)| l.clone()));
        // A probe result that landed just before the actor stopped may
        // still sit in the event queue: its leases are not in any actor
        // list yet, so take them here instead of dropping them.
        while let Ok(ev) = self.ev_rx.try_recv() {
            if let Ev::DegradeProbeDone { outcomes, .. } = ev {
                leases.extend(degrade_probe::outcome_leases(outcomes));
            }
        }
        Self::release_leases_bounded(
            &*self.deps.placement,
            &self.tenant_id,
            &leases,
            Some(Duration::from_secs(10)),
        );
        // C1: listener drop unlinks the socket and aborts the accept
        // loop; purging the tenant key space keeps the shared byte
        // cap honest — cache semantics permit loss on stop/undeploy.
        drop(self.cache_listener.take());
        if let Some(svc) = &self.deps.cache {
            svc.remove_tenant(&self.tenant_id);
        }
        // AE: unlink the ingest socket — a tombstoned tenant must not
        // keep accepting datapoints.
        drop(self.ae_listener.take());
    }
}

impl Actor {
    pub(super) async fn run(mut self) {
        self.set_state(TenantState::Starting);
        self.start_pending_launch(true);
        loop {
            let wake = self.next_wake();
            tokio::select! {
                cmd = self.cmd_rx.recv() => {
                    match cmd {
                        Some(cmd) => self.on_cmd(cmd),
                        None => self.on_cmd(SupervisorCmd::Stop),
                    }
                }
                ev = self.ev_rx.recv() => {
                    if let Some(ev) = ev { self.on_ev(ev); }
                }
                _ = self.runtime.drain_notify.notified() => {
                    self.service_draining(Instant::now());
                    self.service_hibernate(Instant::now());
                    self.check_stopped();
                }
                _ = self.runtime.gate_notify.notified() => {
                    self.hib_next_eval = Instant::now();
                    self.service_hibernate(Instant::now());
                }
                _ = self.runtime.wake.notify.notified() => {
                    self.service_wake();
                }
                // Issue #401: a launch slot may have freed — re-drive
                // a queued launch (the tick poll in `next_wake` is the
                // backstop if this notification races the select).
                _ = self.launch_notify.notified() => {
                    self.drive_queued_launch();
                }
                _ = self.runtime.do_freeze_notify.notified() => {
                    self.service_do_freeze();
                }
                _ = tokio::time::sleep_until(tokio::time::Instant::from_std(wake)) => {
                    self.on_tick();
                }
            }
            if self.state == TenantState::Stopped {
                break;
            }
        }
        self.runtime.set_active_pid(0);
        self.runtime.set_serving(false);
        self.runtime.set_state(TenantState::Stopped);
        if let Some(dir) = self.seg_dir.take() {
            let _ = std::fs::remove_dir_all(&dir);
        }
        // P3c-1: `delete` lifecycle — only for UNDEPLOY (desired
        // removal / zero-worker desired), never for host shutdown
        // (`Stop`): storage must survive restarts. The tenant's own
        // dir is removed wholesale — workerd is dead by now (the
        // drain above only completes when every generation exited),
        // idempotent, and the tenant_id-segmented path cannot reach
        // another tenant's data.
        if self.undeploy {
            // P3c-2: object-store lifecycle cleanup — every class this
            // tenant ever acquired OR was tombstoned for,
            // `do/{uniqueKey}/` prefix only (per-class boundary;
            // idempotent + bounded). RV-R53: undeploy is only ever
            // reached after a signed tenant tombstone, so the union is
            // scoped to confirmed-deleted data.
            let mut cleanup_keys = self.do_class_keys.clone();
            for set in self.do_deletions.values() {
                for k in set {
                    if !k.is_empty() {
                        cleanup_keys.insert(k.clone());
                    }
                }
            }
            // RV-R53.4: route through the durable purge ledger when
            // configured — partial/truncated cleanups stay queued and
            // resume across restarts instead of being lost with the
            // in-memory actor.
            if let Some(purge) = &self.deps.purge {
                for key in &cleanup_keys {
                    purge.queue(&self.tenant_id, "", key);
                }
                let d = purge.drain(
                    crate::do_purge::DRAIN_MAX_ENTRIES,
                    crate::do_purge::DRAIN_MAX_KEYS,
                );
                crate::metrics::registry().set("of_host_do_purge_pending", &[], d.pending as f64);
            }
            if self.deps.purge.is_none() {
                if let Some(snap) = &self.deps.do_snap {
                    for key in &cleanup_keys {
                        // P3c-2-r1: a migrated-away or mid-migration class
                        // is NOT ours to delete — a live foreign holder
                        // still reads its placement record + snapshots,
                        // and a reserved dead-marker means a coordinator
                        // owns the handoff. Deleting either splits the
                        // class's fencing/restore state across cells.
                        match snap.placement.record_for_class(key) {
                            Ok(Some(rec))
                                if (!rec.holder.is_empty()
                                    && rec.holder != snap.placement.holder())
                                    || rec.reserved_for.is_some() =>
                            {
                                tracing::warn!(
                                    tenant = %self.tenant_id,
                                    class = %key,
                                    holder = %rec.holder,
                                    "skipping object cleanup — class owned elsewhere or mid-migration"
                                );
                                crate::metrics::registry().inc(
                                    "of_host_do_cleanup_skipped_total",
                                    &[("tenant", &self.tenant_id)],
                                    1.0,
                                );
                                continue;
                            }
                            Err(e) => {
                                // Fail closed: an unreadable record must
                                // never let us delete possibly-live data.
                                tracing::warn!(
                                    tenant = %self.tenant_id,
                                    class = %key,
                                    %e,
                                    "placement record unreadable; skipping cleanup"
                                );
                                crate::metrics::registry().inc(
                                    "of_host_do_cleanup_skipped_total",
                                    &[("tenant", &self.tenant_id)],
                                    1.0,
                                );
                                continue;
                            }
                            _ => {}
                        }
                        match crate::do_snapshot::cleanup_class_objects(&snap.store, key, 10_000) {
                            Ok(o) => {
                                crate::metrics::registry().inc(
                                    "of_host_do_snap_objects_deleted_total",
                                    &[("tenant", &self.tenant_id)],
                                    o.deleted as f64,
                                );
                                if !o.complete {
                                    crate::metrics::registry().inc(
                                        "of_host_do_cleanup_failures_total",
                                        &[("tenant", &self.tenant_id)],
                                        1.0,
                                    );
                                    tracing::warn!(
                                        tenant = %self.tenant_id,
                                        class = %key,
                                        "do object cleanup partial — no purge ledger configured; retried on next undeploy"
                                    );
                                }
                            }
                            Err(e) => {
                                crate::metrics::registry().inc(
                                    "of_host_do_cleanup_failures_total",
                                    &[("tenant", &self.tenant_id)],
                                    1.0,
                                );
                                tracing::warn!(
                                    tenant = %self.tenant_id,
                                    class = %key,
                                    %e,
                                    "do object cleanup incomplete; retried on next undeploy/host restart"
                                );
                            }
                        }
                    }
                }
            }
            if let Some(dir) = self.do_tenant_dir.take() {
                if dir.exists() {
                    match std::fs::remove_dir_all(&dir) {
                        Ok(()) => {
                            crate::metrics::registry().inc(
                                "of_host_do_dir_deletes_total",
                                &[("kind", "tenant")],
                                1.0,
                            );
                            tracing::info!(
                                tenant = %self.tenant_id,
                                "do storage tenant dir removed on undeploy"
                            );
                        }
                        Err(e) => {
                            crate::metrics::registry().inc(
                                "of_host_do_sweep_failures_total",
                                &[],
                                1.0,
                            );
                            tracing::warn!(
                                tenant = %self.tenant_id,
                                %e,
                                "do storage tenant dir removal failed"
                            );
                        }
                    }
                }
            }
            // #446: workflow delete tombstones are this tenant's
            // local state under `wf-del/<tenant>` — undeploy is the
            // terminal delete lifecycle, so they go with the tenant
            // (a plain `Stop` above keeps them for restart reclaim).
            // If the DO dir removal failed, the host-level signed
            // tenant purge retries it on a later converge.
            crate::wf_delete::remove_tenant_tombstones(&self.deps.wf_tomb_dir, &self.tenant_id);
        }
        tracing::info!(tenant = %self.tenant_id, "tenant supervisor stopped");
    }

    // ---- state helpers ----

    fn set_state(&mut self, state: TenantState) {
        if self.state != state {
            self.state = state;
            self.runtime.set_state(state);
            tracing::info!(tenant = %self.tenant_id, ?state, "tenant state changed");
        }
    }

    /// Arm or clear the retry timer and publish its due instant, so a
    /// cold-start hold can tell a retry due before its deadline from
    /// one due after it.
    pub(super) fn set_retry_at(&mut self, retry_at: Option<Instant>) {
        self.retry_at = retry_at;
        self.runtime.set_retry_at(retry_at);
    }

    fn transit(&mut self, event: Transition) {
        match self.state.transition(event) {
            Ok(next) => self.set_state(next),
            Err(error) => {
                tracing::warn!(tenant = %self.tenant_id, %error, "ignored illegal tenant transition");
            }
        }
    }

    /// Issue #401: next restart delay with FULL jitter proportional
    /// to the current ceiling — the draw bound is this attempt's
    /// ceiling (`[0, min(max, base * 2^n)]` ms), not a fixed 1 s
    /// additive window. The injected source answers `0..=max`.
    pub(super) fn next_backoff_delay(&mut self) -> Duration {
        let ceiling_ms = self.backoff.ceiling().as_millis().min(u64::MAX as u128) as u64;
        let draw = (self.deps.jitter)(ceiling_ms);
        self.backoff.next_delay(draw)
    }

    /// Issue #401: host-wide launch admission. `true` = the caller
    /// may proceed with the launch attempt (permit held in
    /// `launch_permit`, or already admitted via a wake permit, or no
    /// coordinator configured). `false` = queued behind the cap; the
    /// attempt retries from `on_tick`/`launch_notify`.
    pub(super) fn admit_launch(&mut self) -> bool {
        use crate::hibernate::LaunchAdmission;
        if self.launch_permit.is_some()
            || self.wake_run.as_ref().is_some_and(|w| w.permit.is_some())
        {
            self.launch_waiting = false;
            return true;
        }
        let Some(coord) = self.launch_coordinator.clone() else {
            return true;
        };
        match coord.request(&self.tenant_id, &self.launch_notify) {
            LaunchAdmission::Granted(permit) => {
                self.launch_permit = Some(permit);
                self.launch_waiting = false;
                crate::metrics::registry().inc(
                    "of_host_launch_admission_total",
                    &[("outcome", "granted")],
                    1.0,
                );
                true
            }
            // Rejected (finite queue full) waits exactly like Queued:
            // a launch has no caller deadline to fail — only wakes do.
            LaunchAdmission::Queued | LaunchAdmission::Rejected => {
                if !self.launch_waiting {
                    crate::metrics::registry().inc(
                        "of_host_launch_admission_total",
                        &[("outcome", "queued")],
                        1.0,
                    );
                    tracing::info!(
                        tenant = %self.tenant_id,
                        active = coord.active(),
                        queued = coord.queued(),
                        "launch queued behind host-wide launch cap"
                    );
                }
                self.launch_waiting = true;
                false
            }
        }
    }

    /// Release the launch permit (attempt resolved: installed,
    /// failed, or aborted). Dropping notifies the queue head.
    fn release_launch_permit(&mut self) {
        self.launch_permit = None;
    }

    /// Issue #401: re-drive a launch queued behind the host cap ONLY
    /// from states that own a launch, and only once no backoff retry
    /// is still counting down (a crash while a switch was queued
    /// arms `retry_at`; the tick retry branch owns that relaunch).
    /// `CircuitOpen` keeps its queue slot for the cooldown-end
    /// driver; asleep/draining states abandon it — their owning
    /// drivers (wake, drain) never launch from this path.
    pub(super) fn drive_queued_launch(&mut self) {
        if !self.launch_waiting {
            return;
        }
        match self.state {
            TenantState::Starting
            | TenantState::Ready
            | TenantState::SwitchFailed
            | TenantState::Waking => {
                let now = Instant::now();
                if self.retry_at.is_none_or(|t| now >= t) {
                    self.start_pending_launch(false);
                }
            }
            TenantState::CircuitOpen | TenantState::Crashed => {}
            TenantState::Hibernating
            | TenantState::Hibernated
            | TenantState::Draining
            | TenantState::Stopped => {
                self.launch_waiting = false;
                if let Some(c) = &self.launch_coordinator {
                    c.cancel(&self.tenant_id);
                }
            }
        }
    }

    // ---- commands ----

    pub(super) fn on_cmd(&mut self, cmd: SupervisorCmd) {
        match cmd {
            SupervisorCmd::Apply(spec) => self.on_apply(*spec),
            SupervisorCmd::Stop => self.begin_drain(false),
            SupervisorCmd::Undeploy => self.begin_drain(true),
            SupervisorCmd::Deletions(list) => self.on_deletions(list),
        }
    }

    // ---- events ----

    pub(super) fn on_ev(&mut self, ev: Ev) {
        match ev {
            Ev::Launched { seq, result } => self.on_launched(seq, result),
            Ev::Exited { id, success } => self.on_exited(id, success),
            Ev::ProbeResult { gen, seq, ok } => self.on_probe_result(gen, seq, ok),
            Ev::LiveProbeResult { gen, seq, ok } => self.on_live_probe_result(gen, seq, ok),
            Ev::WuProbeResult {
                gen,
                seq,
                verdict,
                usage,
            } => self.on_wu_probe_result(gen, seq, verdict, usage),
            Ev::DoUsageResult {
                gen,
                seq,
                snapshot,
                final_probe,
            } => self.on_do_usage_result(gen, seq, snapshot, final_probe),
            Ev::PreflightDone {
                seq,
                result,
                elapsed_ms,
            } => self.on_preflight_done(seq, result, elapsed_ms),
            Ev::PrewarmDone { seq, result } => self.on_prewarm_done(seq, result),
            Ev::PreDeploySnapDone { seq, results } => self.on_pre_deploy_snap_done(seq, results),
            Ev::DegradeProbeDone { seq, outcomes } => self.on_degrade_probe_done(seq, outcomes),
            Ev::HibProbeResult {
                gen,
                seq,
                verdict,
                usage,
            } => self.on_hib_probe_result(gen, seq, verdict, usage),
            Ev::DoSnapDone {
                seq,
                class_key,
                result,
            } => self.on_do_snap_done(seq, &class_key, result),
            Ev::DepartingSnapDone { seq, pair, result } => {
                self.on_departing_snap_done(seq, &pair, result);
                // Chain: the next due departing entry dispatches
                // immediately instead of waiting for the next tick.
                self.service_departing_snapshots();
            }
        }
        self.check_stopped();
    }
}
