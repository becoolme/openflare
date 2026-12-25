//! Generation lifecycle state owned by the actor (pending, warm, live, draining, departing).

use super::*;

// ---- internal actor structures ----

pub(super) struct PendingLaunch {
    pub(super) seq: u64,
    pub(super) task: JoinHandle<()>,
    /// The attempt's own work dir — removal guards check this so an
    /// exiting generation can never delete an in-flight launch's files.
    pub(super) work_dir: std::path::PathBuf,
    /// `desired_spec.config_digest` AT LAUNCH TIME — install requires
    /// the current desired to still match it (T13/H2: the launched
    /// spec's own digest may differ when the assembler re-stamps it).
    pub(super) desired_digest: String,
    /// P3c-2: leases acquired for the in-flight launch.
    pub(super) leases: Vec<DoLeaseEntry>,
    /// MIG-13-r3: this pending IS a warm generation's swap — a failure
    /// counts `prewarm_total{outcome="failed"}` and retires the spent
    /// gen dir; a success installs the warm process itself.
    pub(super) prewarm_swap: bool,
    /// Workers this generation launched without a warm generation,
    /// judged when the launch started. Carried to install so a warm
    /// generation drained in the meantime does not turn the launch cold.
    pub(super) cold_workers: BTreeSet<String>,
    /// #409: pid of the child this attempt spawned, once known (`0`
    /// before spawn). `launch_one` stores it right after spawn; the
    /// swap path presets the warm generation's pid. `abort_pending`
    /// hands the sink to the dying entry so the leases release only
    /// after the pid is actually reaped — merely aborting the task
    /// only *schedules* the kill.
    pub(super) child_pid: Arc<AtomicU32>,
    /// #1355: local databases this attempt kept on `quick_check` alone
    /// because `integrity_check` ran out of budget. Started only once
    /// the generation installs, so the background re-check never
    /// competes with startup or a launch that might still fail.
    pub(super) integrity_rechecks: Vec<(crate::do_placement::PlacementScope, Vec<String>)>,
}

/// #409: an aborted pending/prewarm attempt whose child may still be
/// alive. Its DO leases stay held — and no later launch may acquire —
/// until the child is reaped: fencing early let the next generation
/// acquire and restore/replace the class dirs under the still-writing
/// aborted child (two writers).
pub(super) struct DyingPending {
    /// Aborted launch/prewarm task, when the child lives inside one.
    pub(super) task: Option<JoinHandle<()>>,
    /// Known child pid (parked warm generation), when it never
    /// lived inside a task.
    pub(super) pid: Option<u32>,
    /// Pid sink shared with the launch task (see
    /// `PendingLaunch::child_pid`) when the pid is not yet known.
    pub(super) child_pid: Option<Arc<AtomicU32>>,
    /// Leases held for the aborted attempt — fenced only at reap.
    pub(super) leases: Vec<DoLeaseEntry>,
    /// The attempt's work dir — kept referenced (never swept under
    /// the dying child) and retired at reap when `retire_dir`.
    pub(super) work_dir: PathBuf,
    /// Retire `work_dir` through the prewarm teardown at reap.
    pub(super) retire_dir: bool,
    /// When the abort landed — anchors the bounded reap wait.
    pub(super) aborted_at: Instant,
}

/// Issue #1356: a launch attempt that finished its DO placement and
/// restore work after releasing the host-wide launch permit, and is
/// waiting for a fresh permit before spawning the process. Keeping
/// the post-placement spec here means the restore is never repeated
/// while queued, and the held DO leases stay in `pending_do_leases`.
pub(super) struct PreparedLaunch {
    /// The attempt spec (post-exclusion / pre-degradation).
    pub(super) desired: Box<TenantLaunchSpec>,
    /// Rebuilt generation when DO classes were left out of this launch.
    pub(super) degraded_spec: Option<Box<TenantLaunchSpec>>,
    /// #1355: quick_check-only databases to re-check in the background
    /// once this attempt installs.
    pub(super) integrity_rechecks: Vec<(crate::do_placement::PlacementScope, Vec<String>)>,
}

/// MIG-9: an off-actor `workerd test` preflight in flight. `attempt`
/// is the spec actually checked (possibly an exclusion-reduced
/// rebuild); `desired` is the FULL desired spec — both stay parked on
/// the actor while the check runs on a blocking-pool thread, then
/// travel to the verdict handler so the launch proceeds on exactly
/// the checked bytes. `cancel` group-kills + reaps the child when the
/// actor abandons the check (stop/supersede/drain).
pub(super) struct PreflightCtx {
    pub(super) seq: u64,
    pub(super) attempt: Box<TenantLaunchSpec>,
    pub(super) desired: Box<TenantLaunchSpec>,
    pub(super) cancel: Arc<AtomicBool>,
}

/// MIG-13: a generation spawned against the prewarm twin config while
/// the OLD generation still serves — `Ev::PrewarmDone` lands the
/// spawn/ready verdict; `warm` then holds the live process until the
/// post-exit config swap. The twin repoints every `disk` service at
/// scratch dirs and strips the `of-switch` marker socket, so the
/// warm process can never open the shared class dirs (or fire their
/// alarms) while the old writer lives.
pub(super) struct PrewarmCtx {
    /// Launch seq binding `Ev::PrewarmDone` to this ctx.
    pub(super) seq: u64,
    /// The attempt spec (post-exclusion) and the full desired —
    /// launch re-entry inputs once the warm generation proves ready.
    pub(super) attempt: Box<TenantLaunchSpec>,
    pub(super) desired: Box<TenantLaunchSpec>,
    /// In-flight spawn task; `None` once `Ev::PrewarmDone` landed.
    pub(super) task: Option<JoinHandle<()>>,
    /// The warm generation once it proved ready.
    pub(super) warm: Option<WarmGen>,
    /// Workers the warm generation launched without a warm generation,
    /// judged before the old generation started draining.
    pub(super) cold_workers: BTreeSet<String>,
    /// The warm process runs the final config under `--do-standby`
    /// and takes the storage over on activation, without a reload.
    pub(super) standby: bool,
    /// Compiled-config file set for this prewarm episode (unused in
    /// standby).
    pub(super) files: crate::prewarm::PrewarmFiles,
    /// The attempt's own work dir — `dir_referenced` covers it.
    pub(super) work_dir: PathBuf,
    /// #409: pid sink for the in-flight spawn task (see
    /// `PendingLaunch::child_pid`) — `abort_pending` moves it to the
    /// dying entry when the episode is abandoned mid-spawn.
    pub(super) child_pid: Arc<AtomicU32>,
    /// Prewarm start — `of_host_prewarm_seconds` anchor.
    pub(super) started_at: Instant,
    /// MIG-13-r2/L2: end of the episode's lifetime — the swap must
    /// finish (or be abandoned) by this instant; `on_tick` kills the
    /// warm process and falls back to the serialized switch. MIG-13-r3:
    /// inert while the switch gate is open (early-flip routes live).
    pub(super) expires_at: Instant,
}

/// A ready-but-uninstalled prewarmed generation.
pub(super) struct WarmGen {
    /// Spawned process (spec/pid/child/control/endpoints).
    pub(super) gen: PendingGen,
    /// `true` = the final config differs (real DO dirs) — the compiled
    /// final artifact is activated post-exit and the `--watch` reload
    /// reopens real storage in-process. `false` = the new spec has no
    /// DO storage; the warm process is already final.
    pub(super) swap_needed: bool,
    /// With `swap_needed`: activate the process over its control
    /// channel instead of rewriting the live file.
    pub(super) standby: bool,
    /// Early-flip routes for workers that cannot reach DO storage
    /// through the binding graph — they serve from the warm
    /// generation during the drain window instead of holding.
    pub(super) early: EarlyFlip,
    /// When the warm generation proved ready.
    pub(super) warmed_at: Instant,
}

/// Route sets for the early-flipped (non-DO-reachable) workers.
#[derive(Default)]
pub(super) struct EarlyFlip {
    pub(super) routing: Arc<BTreeMap<String, Arc<EndpointSlot>>>,
    pub(super) qconsumer: Arc<BTreeMap<String, Arc<EndpointSlot>>>,
    pub(super) wfops: Arc<BTreeMap<String, Arc<EndpointSlot>>>,
    pub(super) cron: Arc<BTreeMap<String, Arc<EndpointSlot>>>,
    /// `wfop_token_routing` subset for the flipped workers.
    pub(super) wfop_tokens: BTreeMap<String, BTreeMap<String, String>>,
}

pub(super) struct PendingGen {
    pub(super) spec: Box<TenantLaunchSpec>,
    pub(super) pid: u32,
    pub(super) child: crate::launch::GroupChild,
    pub(super) control: tokio::net::UnixStream,
    pub(super) endpoints: BTreeMap<String, WorkerEndpoint>,
    /// T37b: `workerId → sock-qconsumer-<id>` resolved endpoints.
    pub(super) qconsumer_endpoints: BTreeMap<String, WorkerEndpoint>,
    /// W3: `workerId → sock-wfops-<id>` resolved endpoints.
    pub(super) wfops_endpoints: BTreeMap<String, WorkerEndpoint>,
    /// CR1: `workerId → sock-cron-<id>` resolved endpoints.
    pub(super) cron_endpoints: BTreeMap<String, WorkerEndpoint>,
    /// P3c-2: leases acquired pre-spawn for this attempt; released if
    /// the launch never installs.
    pub(super) leases: Vec<DoLeaseEntry>,
    /// #464: this (pending) generation's DO-usage fold baseline —
    /// rides the PendingGen -> LiveGen chain (including the prewarm
    /// swap) so counts accrued before install (early-flip traffic)
    /// fold exactly once after install.
    pub(super) do_usage: crate::do_usage::DoUsageTracker,
}

pub(super) struct LiveGen {
    pub(super) id: u64,
    pub(super) pid: u32,
    pub(super) spec: Box<TenantLaunchSpec>,
    pub(super) slots: Arc<BTreeMap<String, Arc<EndpointSlot>>>,
    /// T37b qconsumer dispatch slots (empty for non-consumer workers).
    pub(super) qconsumer_slots: Arc<BTreeMap<String, Arc<EndpointSlot>>>,
    /// W3 wfops facade slots (empty for workflow-less workers).
    pub(super) wfops_slots: Arc<BTreeMap<String, Arc<EndpointSlot>>>,
    /// CR1 cron dispatcher slots (one per active worker in new generations).
    pub(super) cron_slots: Arc<BTreeMap<String, Arc<EndpointSlot>>>,
    pub(super) watcher: JoinHandle<()>,
    /// Control channel kept open for the generation's lifetime — whether
    /// real workerd reacts to control-fd EOF is unverified.
    pub(super) _control: tokio::net::UnixStream,
    pub(super) work_dir: PathBuf,
    /// P3c-2: this generation's held DO placement leases.
    pub(super) leases: Vec<DoLeaseEntry>,
    /// #464: last DO-usage snapshot folded from THIS process —
    /// moves with the generation into draining so the final
    /// pre-SIGTERM fold continues the same delta chain.
    pub(super) do_usage: crate::do_usage::DoUsageTracker,
}

/// MIG-12: verdict of one aggregate `of-wu-probe` request — the
/// isolate-side pending `ctx.waitUntil` count, or a failed channel
/// (probe error / unreachable entrypoint / unwrapped worker).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum WuVerdict {
    /// Sum of `ctx.waitUntil` promises still unsettled.
    Pending(u64),
    /// The probe failed — the count is unknown and must not be
    /// trusted (a half-dead generation SIGTERMs immediately, fail
    /// closed, never a drain hang).
    Failed,
}

pub(super) struct DrainingGen {
    pub(super) id: u64,
    pub(super) pid: u32,
    pub(super) slots: Arc<BTreeMap<String, Arc<EndpointSlot>>>,
    /// #407: the non-HTTP slot maps ride along into draining so the
    /// drain waits for in-flight cron / queue / workflow work before
    /// SIGTERM, exactly as it already did for HTTP requests. Dropping
    /// them here made that work invisible to the idle check.
    pub(super) qconsumer_slots: Arc<BTreeMap<String, Arc<EndpointSlot>>>,
    pub(super) wfops_slots: Arc<BTreeMap<String, Arc<EndpointSlot>>>,
    pub(super) cron_slots: Arc<BTreeMap<String, Arc<EndpointSlot>>>,
    /// MIG-11: when the generation entered draining — the
    /// `drain → SIGTERM` stage anchor for the switch histogram.
    pub(super) entered_at: Instant,
    pub(super) deadline: Instant,
    pub(super) sigterm_at: Option<Instant>,
    pub(super) killed: bool,
    pub(super) watcher: JoinHandle<()>,
    pub(super) work_dir: PathBuf,
    /// P3c-1: this generation's spec carried DO storage — it may still
    /// be writing class dirs until it exits (serialized-switch gate
    /// and delete-sweep both key on this).
    pub(super) had_do_storage: bool,
    /// MIG-11: drained as part of a serialized DO switch wait — the
    /// per-stage histogram (`of_host_do_switch_stage_seconds`) only
    /// observes generations carrying this flag; tenant drains and
    /// plain (post-install) switches don't belong to that series.
    pub(super) do_switch: bool,
    /// P3c-2: held leases — fenced at exit so a successor can acquire
    /// without waiting out the lease TTL.
    pub(super) leases: Vec<DoLeaseEntry>,
    /// MIG-12: this generation's `of-wu-probe` endpoint (from its
    /// launch spec) — `None` = no waitUntil accounting, the drain
    /// SIGTERMs at all-slot idle exactly as before.
    pub(super) waituntil: Option<WorkerEndpoint>,
    /// First tick all-slot idle was observed — anchors `wait_until_grace`
    /// (cleared if the gen goes busy again, though slots stay closed
    /// so this can only flap through in-flight stragglers).
    pub(super) wu_idle_since: Option<Instant>,
    /// In-flight aggregate probe `(seq, sent_at)` — bounded by
    /// `probe_timeout`; an expired probe resolves to
    /// `WuVerdict::Failed` rather than stalling the drain.
    pub(super) wu_probe: Option<(u64, Instant)>,
    /// Last probe verdict — `Pending(0)` SIGTERMs clean,
    /// `Pending(n>0)` keeps waiting, `Failed` SIGTERMs dropped.
    pub(super) wu_last: Option<WuVerdict>,
    /// Earliest next probe time — bounds probe rate so the drain
    /// never busy-polls a busy worker.
    pub(super) wu_next_at: Instant,
    /// #464: this generation's DO-usage fold baseline (moved from
    /// the LiveGen at drain entry).
    pub(super) do_usage: crate::do_usage::DoUsageTracker,
    /// #464: the final pre-SIGTERM usage fold has landed (or was
    /// attempted and failed — last-known totals stand). Seeded
    /// `true` for generations with no DO storage (nothing to fold);
    /// the waitUntil probe bundles a usage fetch, so drain waits
    /// mark this on every verdict.
    pub(super) usage_final_done: bool,
    /// #464: in-flight standalone final usage probe `(seq, sent)` —
    /// used only on paths that SIGTERM without a waitUntil wait
    /// (grace disabled). SIGTERM defers until it lands or times out.
    pub(super) usage_final_probe: Option<(u64, Instant)>,
}

/// P3c-2: one held DO placement lease, owned by the generation that
/// acquired it. Released (fenced) only after that generation's
/// process is confirmed dead — never while it can still write.
#[derive(Debug)]
/// DO1-r2: a departing class whose post-exit `Final` snapshot has
/// not committed. Bounded exponential backoff; `first_failed_ms`
/// arms the escalation ceiling; `exhausted` latches the error log
/// emission so it fires once, not per retry.
#[derive(Clone)]
pub(super) struct DepartingPending {
    pub(super) scope: crate::do_placement::PlacementScope,
    /// Lease epoch the commit must reference (held or fenced).
    pub(super) epoch: u64,
    pub(super) first_failed_ms: u64,
    pub(super) next_retry_at: Instant,
    pub(super) attempts: u32,
    pub(super) exhausted: bool,
    /// True when the class reappears under a DIFFERENT worker in
    /// desired (transfer) — those hold the lease until committed.
    /// False = delete (best-effort backup; lease already released).
    pub(super) is_transfer: bool,
    /// RV-R24: the pending source dir VANISHED before its `Final`
    /// committed. Latches the one-shot error log/metric — the entry
    /// stays (lease held, fail closed) so a restored dir can still
    /// resume the normal retry path.
    pub(super) dir_missing: bool,
    /// The initial departing attempt found the class dir missing or
    /// empty with NO committed baseline to clobber, so the intended
    /// `Final` is the honest 0-file commit from a staged empty dir.
    /// Such entries skip the vanished-dir fail-closed latch (there
    /// never was data to lose).
    pub(super) empty_ok: bool,
}

#[derive(Clone)]
pub(crate) struct DoLeaseEntry {
    pub(crate) scope: crate::do_placement::PlacementScope,
    pub(crate) epoch: crate::do_placement::PlacementEpoch,
    /// Wall-clock expiry (unix ms) as returned by acquire/renew.
    pub(crate) expires_at_ms: u64,
}

pub(super) fn wall_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// PT1-r2: bookkeeping for a watchdog-ordered kill. Carries enough
/// identity to retry the SIGKILL safely — never signal a pid the
/// kernel may have recycled for someone else — plus a deadline after
/// which detection resumes rather than stalling the watchdog forever.
#[derive(Clone, Copy, Debug)]
pub(super) struct RunawayKillMark {
    /// Generation the kill was ordered on.
    pub(super) gen: u64,
    /// Pid (== process-group leader) signalled.
    pub(super) pid: u32,
    /// When the last SIGKILL was sent.
    pub(super) since: Instant,
    /// SIGKILL re-sends issued so far (the initial kill isn't counted).
    pub(super) resends: u32,
}

/// PT1-r2: bounded SIGKILL re-sends for an unconverged runaway kill —
/// a live process cannot refuse SIGKILL, so non-convergence means a
/// lost/late exit event or an unkillable D-state; past the cap the
/// marker is released and normal detection resumes (the breaker
/// streak is already recorded).
pub(super) const RUNAWAY_KILL_MAX_RESENDS: u32 = 3;

/// MIG-12: cap on the bytes the waitUntil probe will buffer. The
/// framed-request plumbing itself lives in `crate::do_usage`
/// (`probe_http_get`), shared with the #464 DO-usage probe (which
/// carries the larger `DO_USAGE_MAX_BYTES` cap).
const WU_PROBE_MAX_BYTES: usize = 16384;

/// MIG-12: one bounded HTTP GET on the generation's private
/// `of-wu` socket → `of-wu-probe` aggregate `pending`.
/// `None` = probe failed (any io/status/parse problem); `Some(n)` =
/// the isolate's pending `ctx.waitUntil` count. Runs blocking under
/// `spawn_blocking` — the per-call socket timeouts keep it inside
/// `timeout`.
pub(super) fn wu_pending_probe(endpoint: &WorkerEndpoint, timeout: Duration) -> Option<u64> {
    let body = crate::do_usage::probe_http_get(
        endpoint,
        of_config::waituntil::PROBE_PATH,
        timeout,
        WU_PROBE_MAX_BYTES,
    )?;
    #[derive(serde::Deserialize)]
    struct WuReply {
        pending: u64,
        #[serde(default)]
        alarms: u64,
        #[serde(default)]
        failed: u64,
    }
    let reply: WuReply = serde_json::from_str(body.trim()).ok()?;
    if reply.failed > 0 {
        return None;
    }
    Some(reply.pending.saturating_add(reply.alarms))
}
