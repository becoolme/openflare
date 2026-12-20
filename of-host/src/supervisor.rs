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
use crate::monitor::{over_limit, ResourceSampler};
use crate::ready::{launch_until_ready, ReadyError};
use crate::spec::TenantLaunchSpec;
use crate::state::{TenantState, Transition};
use arc_swap::ArcSwap;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, Notify};
use tokio::task::JoinHandle;

/// Tunables for the supervisor actor.
#[derive(Clone, Debug)]
pub struct SupervisorParams {
    /// Deadline for a generation to report all worker sockets (default 10 s).
    pub ready_timeout: Duration,
    /// Per-socket connect-probe slice of the ready deadline (default 2 s).
    pub probe_timeout: Duration,
    /// SIGTERM→SIGKILL escalation grace (default 5 s).
    pub kill_grace: Duration,
    /// Restart backoff bounds `(base, max)` (default 100 ms–30 s);
    /// delays are full-jitter draws in `[0, min(max, base * 2^n)]`.
    pub backoff: (Duration, Duration),
    /// Rolling failure window (default 240 s, sized so
    /// `fail_threshold * (ready_timeout + backoff_max)` fits inside).
    pub fail_window: Duration,
    /// Failures inside the window that open the circuit (default 5).
    pub fail_threshold: usize,
    /// Circuit cooldown before the half-open attempt (default 30 s).
    pub circuit_cooldown: Duration,
    /// In-flight drain cap per generation (default 30 s).
    pub drain_timeout: Duration,
    /// MIG-12: bound on the post-idle waitUntil wait — once a draining
    /// generation's HTTP in-flight reaches zero, SIGTERM is deferred
    /// while its aggregate probe reports pending `ctx.waitUntil`
    /// work, up to this grace (default 30 s, the CF ceiling). `0`
    /// disables the wait entirely.
    pub wait_until_grace: Duration,
    /// MIG-12-r2: the same bound for generations draining on the
    /// serialized-DO-switch path — their waitUntil wait extends the
    /// switch-hold window directly (the new generation cannot launch
    /// until the old one exits), so it is capped separately and
    /// smaller (default 2 s, validated `< ingress.switchHoldMs`).
    /// Effective grace for a do_switch generation is
    /// `min(wait_until_grace, do_switch_wait_until_grace)`; `0`
    /// disables the wait there (idle → same-turn SIGTERM).
    pub do_switch_wait_until_grace: Duration,
    /// #410: switch-hold drain budget (`ingress.switchHoldMs`,
    /// wired in the binary; `None` = holding disabled, so do_switch
    /// drains keep the plain `drain_timeout`). A do_switch drain's
    /// deadline is capped at `budget - effective do-switch grace`
    /// (and at `drain_timeout`): an old generation still busy when
    /// its capped deadline passes is force-killed inside the switch
    /// window instead of stretching the gate by the full drain
    /// timeout. Upgraded (WebSocket) guards never count toward this
    /// idle wait on the do_switch path at all — they are force-closed
    /// with 1001 by the slot.
    pub switch_hold_budget: Option<Duration>,
    /// #1268: hard ceiling for a request held through a serialized DO
    /// switch (`ingress.switchHoldMaxMs`, wired in the binary;
    /// `None` = no separate ceiling). The gate records the absolute
    /// deadline when the serialized switch opens; held requests wait
    /// for the switch to finish (including placement and the warm
    /// swap/reload after the old generation drains) until this
    /// deadline, instead of timing out at the old per-wait budget
    /// while the switch is still progressing normally. On expiry the
    /// request still returns `SwitchHoldReject::Timeout` and ingress
    /// reports `worker_unavailable` with the reject reason.
    pub switch_hold_hard_budget: Option<Duration>,
    /// Resource sampling interval (default 5 s).
    pub monitor_interval: Duration,
    /// T13/M4: consecutive switch-launch failures allowed before the
    /// tenant latches `SwitchFailed` and retries STOP (default 5). The
    /// old generation keeps serving; a new Apply re-arms.
    pub max_switch_failures: u32,
    /// MIG-8: bound on ONE `workerd test` config preflight — covers
    /// global-admission queueing AND the child itself (default 15 s,
    /// matching the shared classifier's historical constant).
    pub preflight_timeout: Duration,
    /// MIG-13-r2: cap on the WHOLE prewarm episode — a warm
    /// generation (or an in-flight prewarm spawn) that never reaches
    /// install past this bound is killed and the switch falls back to
    /// the classic serialized path (`prewarm_total{outcome="expired"}`).
    /// MIG-13-r3: sized `max(2 * ingress.switchHoldMs, drain_timeout +
    /// do_switch_wait_until_grace + kill_grace + 5 s margin)` — the
    /// floor lives in `SupervisorConfig::params()`, the hold-based
    /// raise in `bin/of-host.rs` — and `on_tick` never fires it while
    /// the switch gate is open (the armed warm generation is
    /// load-bearing there; the drain/swap bounds own the episode).
    pub prewarm_ttl: Duration,
    /// MIG-17: bounded per-class DO placement pipeline (acquire →
    /// handoff → restore → claim → record fan-out + per-op/total
    /// budgets). See [`crate::do_switch_pipeline::PipeCfg`].
    pub do_pipeline: crate::do_switch_pipeline::PipeCfg,
    /// Tenant-level scale-to-zero (host-local, NOT part of the signed
    /// snapshot / desired spec). `None` (default) = feature OFF — the
    /// supervisor behaves byte-for-byte as before.
    pub scale_to_zero: Option<crate::hibernate::ScaleToZero>,
    /// Issue #401: host-wide cap on concurrent generation LAUNCHES
    /// (initial boots, crash restarts, generation switches), shared
    /// by every tenant actor on the host. `None` (default) = uncapped
    /// (tests/embedders); the production binary always builds one
    /// from `supervisor.maxConcurrentLaunches`. Scale-to-zero wakes
    /// keep their own `scale_to_zero.coordinator` cap and are exempt
    /// here (already admitted there).
    pub launch_coordinator: Option<Arc<crate::hibernate::LaunchCoordinator>>,
    /// DO failover stage 4a: liveness watchdog for placement leases.
    /// `None` (default) = OFF, the renew path is unchanged. See
    /// [`DoLiveness`].
    pub do_liveness: Option<DoLiveness>,
    /// #464: interval for polling the active generation's
    /// `/of/do-usage` aggregate probe and folding the deltas into
    /// the tenant's cumulative counters (default 30 s). `0` disables
    /// periodic polling (the final pre-SIGTERM fold still runs).
    pub do_usage_poll_interval: Duration,
}

/// DO failover stage 4a (docs/do-failover.md): stop renewing the ACTIVE
/// generation's placement leases while the host cannot prove it is
/// serving, so a wedged Pod gives its leases up (through the existing
/// renew-failure kill path at `kill_due`) instead of holding them
/// while not serving.
///
/// Two stall signals, either one withholds renewal:
/// - workerd: no successful private-socket probe (the runaway
///   heartbeat endpoint when rendered, else the waitUntil probe
///   endpoint) for `max_stall`;
/// - actor loop: the lease service ran more than `max_stall` after the
///   wake it had armed (the loop was blocked).
///
/// Withholding is a synthetic transient renew failure, never a
/// release: the lease is still safe to lapse (no other pod acquires
/// before `expires + margin`), and recovery renews normally if the
/// signal clears before `kill_due`. Draining generations are not
/// withheld (they are leaving anyway).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DoLiveness {
    /// Stall bound. Must exceed a few monitor intervals (config
    /// validation enforces `>= 3 * monitorIntervalMs`).
    pub max_stall: Duration,
}

impl Default for SupervisorParams {
    fn default() -> Self {
        Self {
            ready_timeout: Duration::from_secs(10),
            probe_timeout: Duration::from_secs(2),
            kill_grace: Duration::from_secs(5),
            backoff: (Duration::from_millis(100), Duration::from_secs(30)),
            fail_window: Duration::from_secs(240),
            fail_threshold: 5,
            circuit_cooldown: Duration::from_secs(30),
            drain_timeout: Duration::from_secs(30),
            wait_until_grace: Duration::from_secs(30),
            do_switch_wait_until_grace: Duration::from_secs(2),
            switch_hold_budget: Some(Duration::from_secs(10)),
            switch_hold_hard_budget: Some(Duration::from_secs(30)),
            monitor_interval: Duration::from_secs(5),
            max_switch_failures: 5,
            preflight_timeout: Duration::from_secs(15),
            prewarm_ttl: Duration::from_secs(20),
            do_pipeline: crate::do_switch_pipeline::PipeCfg::default(),
            scale_to_zero: None,
            launch_coordinator: None,
            do_liveness: None,
            do_usage_poll_interval: Duration::from_secs(30),
        }
    }
}

/// #410: latched force-close signal for upgraded (WebSocket)
/// sessions on one slot. Set once, by the serialized-DO-switch drain
/// only; ingress tunnels waiting on it close the client side with
/// WebSocket 1001 ("going away") so clients reconnect to the new
/// generation instead of pinning the old one for their whole life.
/// The latch (not just `notify_waiters`, which stores no permit)
/// makes a tunnel that starts pumping after the signal still close.
pub struct UpgradedCloseSignal {
    closed: AtomicBool,
    notify: Notify,
}

impl UpgradedCloseSignal {
    fn new() -> Self {
        Self {
            closed: AtomicBool::new(false),
            notify: Notify::new(),
        }
    }

    /// Whether the force-close has fired.
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Latch the signal; `true` only on the first call.
    fn close(&self) -> bool {
        let first = !self.closed.swap(true, Ordering::AcqRel);
        self.notify.notify_waiters();
        first
    }

    /// Wait until the signal fires. The wake is registered+enabled
    /// before the latch is re-checked, so a close racing this wait
    /// can never be lost.
    pub async fn wait_closed(&self) {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_closed() {
                return;
            }
            notified.await;
        }
    }
}

/// One worker's routable slot inside a generation. Requests hold an
/// [`InFlightGuard`] so a draining generation knows when its last request
/// finished. `closed` is set when the generation starts draining so new
/// acquisitions fail fast instead of landing on a dying process.
///
/// #410: in-flight work splits in two — ordinary requests
/// (`regular_in_flight`) and upgraded WebSocket sessions
/// (`upgraded_in_flight`, via [`InFlightGuard::mark_upgraded`]). A
/// serialized-DO-switch drain does not wait for upgraded sessions:
/// it force-closes them (1001, see [`Self::force_close_upgraded`])
/// and judges idleness on regular work alone. Every other drain
/// (plain switch, undeploy, hibernate) still counts both.
pub struct EndpointSlot {
    endpoint: WorkerEndpoint,
    regular_in_flight: AtomicUsize,
    upgraded_in_flight: AtomicUsize,
    upgraded_close: Arc<UpgradedCloseSignal>,
    closed: AtomicBool,
    drain_notify: Arc<Notify>,
}

impl EndpointSlot {
    /// The endpoint this slot connects to.
    pub fn endpoint(&self) -> &WorkerEndpoint {
        &self.endpoint
    }

    /// Acquire an in-flight slot; `None` once the generation is draining.
    /// Released on guard drop (also on client disconnect — the response
    /// body owns the guard).
    pub fn acquire(self: &Arc<Self>) -> Option<InFlightGuard> {
        if self.closed.load(Ordering::Acquire) {
            return None;
        }
        self.regular_in_flight.fetch_add(1, Ordering::SeqCst);
        if self.closed.load(Ordering::Acquire) {
            self.release(false);
            return None;
        }
        Some(InFlightGuard {
            slot: self.clone(),
            upgraded: false,
        })
    }

    fn release(&self, upgraded: bool) {
        if upgraded {
            self.upgraded_in_flight.fetch_sub(1, Ordering::SeqCst);
            // Wake the drain service when no regular work remains
            // (a do_switch drain is idle then) — covers the
            // all-work-gone transition for plain drains too.
            if self.regular_in_flight.load(Ordering::SeqCst) == 0 {
                self.drain_notify.notify_waiters();
            }
        } else if self.regular_in_flight.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.drain_notify.notify_waiters();
        }
    }

    /// #410: reclassify this guard's hold as an upgraded session.
    /// Increment-first so the combined count never dips through
    /// zero mid-promotion (a plain drain must not see a false idle).
    fn promote_upgraded(&self) {
        self.upgraded_in_flight.fetch_add(1, Ordering::SeqCst);
        self.regular_in_flight.fetch_sub(1, Ordering::SeqCst);
    }

    /// #410: force-close every upgraded session on this slot.
    /// Latches the shared signal (ingress tunnels answer with a
    /// 1001 close frame) and counts the sessions caught by this
    /// first signal in `of_host_ws_force_closed_total`. Returns how
    /// many upgraded guards were live at signal time.
    pub fn force_close_upgraded(&self) -> usize {
        if !self.upgraded_close.close() {
            return 0;
        }
        let n = self.upgraded_in_flight.load(Ordering::SeqCst);
        if n > 0 {
            crate::metrics::registry().inc("of_host_ws_force_closed_total", &[], n as f64);
        }
        n
    }

    /// The slot's upgraded-session force-close signal (ingress
    /// tunnels await it for their whole session).
    pub fn upgraded_close_signal(&self) -> Arc<UpgradedCloseSignal> {
        self.upgraded_close.clone()
    }

    /// Whether upgraded sessions on this slot were force-closed.
    pub fn upgraded_force_closed(&self) -> bool {
        self.upgraded_close.is_closed()
    }

    /// Whether the slot still accepts new requests (T14 readyz).
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Stop new acquisitions (drain begins).
    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
    }

    /// Scale-to-zero only: undo a `close()` when a hibernation attempt
    /// is abandoned before commit (the generation is still alive and
    /// its routes were never withdrawn). Never used for a slot of a
    /// generation that entered draining.
    pub(crate) fn reopen(&self) {
        self.closed.store(false, Ordering::Release);
    }

    /// Ordinary (non-upgraded) requests currently holding this slot.
    pub(crate) fn regular_in_flight(&self) -> usize {
        self.regular_in_flight.load(Ordering::SeqCst)
    }

    /// Upgraded (WebSocket) sessions currently holding this slot.
    pub(crate) fn upgraded_in_flight(&self) -> usize {
        self.upgraded_in_flight.load(Ordering::SeqCst)
    }

    /// All work currently holding this slot, upgraded included.
    pub(crate) fn total_in_flight(&self) -> usize {
        self.regular_in_flight() + self.upgraded_in_flight()
    }
}

/// W4-r2: ingress request-hold gate for the serialized DO switch
/// window. `supervisor` empties `routing` while the old generation
/// drains — without a gate every request in that (~seconds) window
/// 503s, INCLUDING workers with no DO at all. While `active`, the
/// ingress holds requests under a bounded count/bytes/budget and
/// forwards them once `end_switch_hold` lands the new routes.
/// Cleared on install AND on every path that abandons the switch —
/// a stuck-true gate would hold requests until their own budget
/// instead of failing fast.
#[derive(Default)]
pub struct SwitchGate {
    active: AtomicBool,
    notify: Notify,
    /// In-flight held requests — per-tenant bound enforced by ingress.
    held_reqs: AtomicUsize,
    /// Sum of declared Content-Length across held requests.
    held_bytes: AtomicUsize,
    /// #1268: absolute hard deadline for the CURRENT switch window
    /// (set by the supervisor actor from `switchHoldMaxMs`). While
    /// present and the gate is active, held waiters extend past their
    /// old per-request budget up to this ceiling so a normally
    /// completing switch is not cut off in its post-drain stages.
    hard_deadline: std::sync::Mutex<Option<Instant>>,
    /// #1268: per-window accounting for the one-line switch summary
    /// log. Counters reset on `begin`/`begin_switch`; snapshotted when
    /// the actor closes the window.
    window_held: AtomicU64,
    window_rejected_timeout: AtomicU64,
    window_rejected_capacity: AtomicU64,
    /// #1268: stage timings for the current switch window.
    report: std::sync::Mutex<Option<SwitchReport>>,
    /// Test seam (`#[doc(hidden)]`, MIG-11): fires inside the shared
    /// hold loop AFTER the gate was found active and the permit
    /// acquired, but BEFORE the notified wait — the exact slice where
    /// a lost `end()` used to cost the whole budget. Lives on the
    /// gate (not IngressState) so every held entry point — ingress,
    /// cron trigger, queue dispatch, wfops — exercises the same wake
    /// ordering. Never set outside tests.
    #[doc(hidden)]
    pub pre_wait_hook: std::sync::Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

/// #1268: stage timings recorded during one serialized DO switch
/// window. Populated from the same observations that feed
/// `of_host_do_switch_stage_seconds`, then emitted once in the
/// structured summary line when the window closes.
struct SwitchReport {
    started_at: Instant,
    stages: BTreeMap<&'static str, Duration>,
    swap_started_at: Option<Instant>,
}

impl Default for SwitchReport {
    fn default() -> Self {
        Self {
            started_at: Instant::now(),
            stages: BTreeMap::new(),
            swap_started_at: None,
        }
    }
}

/// #1268: snapshot of one closed switch window's timing and hold
/// accounting.
#[derive(Debug, Clone, Default)]
pub struct SwitchWindowSummary {
    pub total: Duration,
    pub stages: BTreeMap<&'static str, Duration>,
    pub held: u64,
    pub rejected_timeout: u64,
    pub rejected_capacity: u64,
}

impl SwitchGate {
    /// Whether the serialized-switch window is open.
    pub fn active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }
    /// Wake reservation for the window closing (install or abandon).
    /// W4-r3: `notify_waiters` stores NO permit — the caller MUST
    /// `enable()` the returned [`Notified`], THEN re-check `active()`,
    /// and only then await it. Enabling first makes an `end()` that
    /// lands between the `endpoint_slot` miss and the wait reachable
    /// to us — otherwise the request would sleep out its whole budget.
    pub fn cleared(&self) -> tokio::sync::futures::Notified<'_> {
        self.notify.notified()
    }
    /// Try to account one held request; `false` when a bound is hit.
    /// The caller MUST release with [`Self::unhold`] — normally via
    /// [`HoldPermit`]'s Drop so a cancelled request future cannot
    /// leak the slot (W4-r3 P0-1). Both ceilings CAS — a
    /// load-then-add pair can overshoot under concurrent holds
    /// (W4-r3 P0-3).
    pub fn try_hold(&self, bytes: usize, max_reqs: usize, max_bytes: usize) -> bool {
        if self
            .held_reqs
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                (n < max_reqs).then_some(n + 1)
            })
            .is_err()
        {
            return false;
        }
        if self
            .held_bytes
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |b| {
                b.checked_add(bytes).filter(|v| *v <= max_bytes)
            })
            .is_err()
        {
            self.held_reqs.fetch_sub(1, Ordering::SeqCst);
            return false;
        }
        true
    }
    /// Release a held-request accounting slot.
    fn unhold(&self, bytes: usize) {
        self.held_reqs.fetch_sub(1, Ordering::SeqCst);
        self.held_bytes.fetch_sub(bytes, Ordering::SeqCst);
    }
    /// Held-request count (metrics gauge).
    pub fn held(&self) -> usize {
        self.held_reqs.load(Ordering::Acquire)
    }
    /// Sum of declared Content-Length across held requests.
    pub fn held_bytes(&self) -> usize {
        self.held_bytes.load(Ordering::Acquire)
    }
    #[doc(hidden)] // tests drive the window without a full supervisor
    pub fn begin(&self) {
        self.begin_switch(None);
    }
    /// #1268: open the switch window with an optional absolute hard
    /// ceiling for held waiters (from `SupervisorParams::
    /// switch_hold_hard_budget`). Resets the per-window accounting and
    /// stage report.
    pub(crate) fn begin_switch(&self, hard: Option<Duration>) {
        let now = Instant::now();
        self.window_held.store(0, Ordering::Release);
        self.window_rejected_timeout.store(0, Ordering::Release);
        self.window_rejected_capacity.store(0, Ordering::Release);
        *self.hard_deadline.lock().unwrap_or_else(|e| e.into_inner()) = hard.map(|d| now + d);
        *self.report.lock().unwrap_or_else(|e| e.into_inner()) = Some(SwitchReport {
            started_at: now,
            stages: BTreeMap::new(),
            swap_started_at: None,
        });
        self.active.store(true, Ordering::Release);
    }
    /// Hard deadline for the active switch window, when configured.
    fn hard_deadline(&self) -> Option<Instant> {
        *self.hard_deadline.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn record_hold(&self) {
        self.window_held.fetch_add(1, Ordering::Relaxed);
    }
    fn record_reject(&self, reason: SwitchHoldReject) {
        match reason {
            SwitchHoldReject::Timeout => {
                self.window_rejected_timeout.fetch_add(1, Ordering::Relaxed);
            }
            SwitchHoldReject::Capacity => {
                self.window_rejected_capacity
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    /// Record one stage duration for the current switch window.
    pub(crate) fn record_stage(&self, stage: &'static str, elapsed: Duration) {
        if let Some(r) = self
            .report
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_mut()
        {
            r.stages.insert(stage, elapsed);
        }
    }
    /// Mark the start of a warm-generation swap task (`swap` stage).
    pub(crate) fn mark_swap_started(&self, now: Instant) {
        if let Some(r) = self
            .report
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_mut()
        {
            r.swap_started_at = Some(now);
        }
    }
    /// Close the `swap` stage (called when its `Launched` verdict lands).
    pub(crate) fn finish_swap_stage(&self, now: Instant) {
        let mut guard = self.report.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(r) = guard.as_mut() {
            if let Some(start) = r.swap_started_at.take() {
                r.stages
                    .insert("swap", now.saturating_duration_since(start));
            }
        }
    }
    /// Take the summary for the window that just closed (`None` when no
    /// switch window was opened or it was already summarized).
    pub(crate) fn take_summary(&self) -> Option<SwitchWindowSummary> {
        let report = self
            .report
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()?;
        Some(SwitchWindowSummary {
            total: report.started_at.elapsed(),
            stages: report.stages,
            held: self.window_held.load(Ordering::Relaxed),
            rejected_timeout: self.window_rejected_timeout.load(Ordering::Relaxed),
            rejected_capacity: self.window_rejected_capacity.load(Ordering::Relaxed),
        })
    }
    /// Current per-window hold/reject counters (tests/diagnostics).
    #[cfg(test)]
    fn window_counts(&self) -> (u64, u64, u64) {
        (
            self.window_held.load(Ordering::Relaxed),
            self.window_rejected_timeout.load(Ordering::Relaxed),
            self.window_rejected_capacity.load(Ordering::Relaxed),
        )
    }
    #[doc(hidden)]
    pub fn end(&self) {
        // #1268: close the gate before dropping the hard deadline so a
        // waiter racing the close sees `active == false` (and re-checks
        // its route map) instead of treating the cleared deadline as
        // an immediate timeout.
        let was_active = self.active.swap(false, Ordering::AcqRel);
        *self.hard_deadline.lock().unwrap_or_else(|e| e.into_inner()) = None;
        if was_active {
            self.notify.notify_waiters();
        }
    }
}

/// MIG-11: why a bounded serialized-switch hold did NOT wait out the
/// window — the routed entry points map each variant onto a typed
/// 503 (ingress `worker_unavailable`; control-plane `*_SWITCHING`
/// + Retry-After).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchHoldReject {
    /// Per-tenant hold ceilings (count/bytes) were exhausted.
    Capacity,
    /// The wait budget expired with the switch window still open.
    Timeout,
}

impl SwitchHoldReject {
    /// Stable label used by metrics, logs and diagnostics.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Capacity => "capacity",
            Self::Timeout => "timeout",
        }
    }
}

/// MIG-11-r2: outcome of [`TenantRuntime::resolve_through_switch`]
/// once the switch window is over — the typed split between "the
/// target genuinely does not exist on the serving generation" (404)
/// and "the tenant is deployed but no generation is serving right
/// now" (retryable 503). Review found the pre-fix `Ok(None)` folded
/// both into the caller's 404 path: after a failed serialized-switch
/// launch (gate `end()` + empty route map + state still `Ready`)
/// every cron trigger answered `OF_CRON_UNKNOWN_WORKER`, which the
/// controller treats as non-retryable — silently losing that
/// minute's trigger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchResolve<T> {
    /// Route lookup hit — a live slot (or one landed during the wait).
    Hit(T),
    /// A generation IS serving but its route map does not declare the
    /// target — genuine absence, the caller's normal 404 path.
    NotDeclared,
    /// The tenant is deployed but NO generation is serving right now
    /// (launch failed / crashed / serialized-switch gap / drain) —
    /// retryable not-ready, NEVER a 404.
    NoServing,
}

/// MIG-11: bounded serialized-switch hold ceilings shared by every
/// routed entry point — mirrors `[ingress]` `switchHold*` config so
/// the control-plane dispatches (cron/queue/wfops) wait under the
/// same per-tenant bounds as ingress requests.
#[derive(Clone, Copy, Debug)]
pub struct SwitchHoldParams {
    /// Per-waiter fallback hold budget (default 10 s — the measured
    /// drain+launch+ready gap with margin). While the actor has
    /// opened a serialized switch with a hard ceiling, the gate's
    /// `switchHoldMaxMs` deadline replaces this per-request budget.
    pub budget: Duration,
    /// Per-tenant bound on simultaneously held waiters.
    pub max_reqs: usize,
    /// Per-tenant bound on declared bytes held.
    pub max_bytes: usize,
}

impl Default for SwitchHoldParams {
    fn default() -> Self {
        Self {
            budget: Duration::from_secs(10),
            max_reqs: 256,
            max_bytes: 32 * 1024 * 1024,
        }
    }
}

/// W4-r3 P0-1: RAII lease on one held-request accounting slot. A
/// request future can be dropped at ANY await point (client
/// disconnect, hyper task abort, caller timeout) — manual `unhold`
/// branches at each exit inevitably leak on the cancellation paths
/// nobody wrote. `Drop` returns the slot and refreshes the tenant
/// gauge unconditionally; the only way to leak is `mem::forget`
/// (never used).
pub struct HoldPermit {
    runtime: Arc<TenantRuntime>,
    /// Bytes this permit charged against `held_bytes` (declared
    /// Content-Length — chunked bodies count 0; the request body is
    /// never read while held so memory does not grow with the body —
    /// TCP backpressure bounds the socket buffer).
    bytes: usize,
}

impl Drop for HoldPermit {
    fn drop(&mut self) {
        self.runtime.switch_gate.unhold(self.bytes);
        crate::metrics::registry().set(
            "of_host_switch_held_inflight",
            &[("tenant", self.runtime.tenant_id())],
            self.runtime.switch_gate.held() as f64,
        );
    }
}

/// RAII in-flight counter; notifies the supervisor when a generation's
/// count reaches zero.
pub struct InFlightGuard {
    slot: Arc<EndpointSlot>,
    upgraded: bool,
}

impl InFlightGuard {
    /// #410: the request behind this guard completed a WebSocket
    /// upgrade (ingress 101) — reclassify the hold so a serialized
    /// DO-switch drain force-closes the session (1001) instead of
    /// waiting for it. Idempotent.
    pub fn mark_upgraded(&mut self) {
        if !self.upgraded {
            self.upgraded = true;
            self.slot.promote_upgraded();
        }
    }

    /// Whether this guard has been promoted to an upgraded session.
    pub fn is_upgraded(&self) -> bool {
        self.upgraded
    }

    /// The slot's upgraded-session force-close signal.
    pub fn upgraded_close_signal(&self) -> Arc<UpgradedCloseSignal> {
        self.slot.upgraded_close_signal()
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.slot.release(self.upgraded);
    }
}

/// Per-tenant counters published for diagnostics and tests.
#[derive(Debug, Default)]
pub struct TenantStats {
    /// Successful ready installs.
    pub readies: AtomicU64,
    /// Launch/ready failures.
    pub launch_fails: AtomicU64,
    /// Ready-deadline failures specifically.
    pub ready_timeouts: AtomicU64,
    /// Unexpected exits of the serving generation.
    pub crashes: AtomicU64,
    /// Circuit trips.
    pub circuit_opens: AtomicU64,
    /// Half-open attempts started.
    pub half_open_attempts: AtomicU64,
    /// Successful version switches.
    pub switch_ok: AtomicU64,
    /// Failed version switches (old generation kept serving).
    pub switch_fail: AtomicU64,
    /// Switches that exhausted the retry cap and latched
    /// `SwitchFailed` (T13/M4).
    pub switch_latched: AtomicU64,
    /// Forced kills after drain deadline (`drain_forced_total`).
    pub drain_forced: AtomicU64,
    /// Restarts triggered by resource-limit violations.
    pub over_limit_restarts: AtomicU64,
    /// Last sampled RSS (bytes), 0 when unknown.
    pub last_rss_bytes: AtomicU64,
    /// Last sampled fd count, 0 when unknown.
    pub last_fds: AtomicU64,
    /// PT1: process groups SIGKILLed by the runaway watchdog.
    pub runaway_kills: AtomicU64,
    /// PT1-r2: heartbeat probes actually spawned (CPU-gated — a cold
    /// tenant costs zero probes).
    pub runaway_probes: AtomicU64,
    /// PT1-r2: watchdog kills that did not converge (no exit event)
    /// past the stuck deadline — each re-evaluation counts once.
    pub runaway_kill_stuck: AtomicU64,
    /// PT1: heartbeat probe failures observed by the watchdog.
    pub runaway_heartbeat_failures: AtomicU64,
    /// PT1: monitor ticks where `cpu_seconds` was unreadable —
    /// signal 1 unprovable, never counted as zero.
    pub runaway_cpu_unavailable: AtomicU64,
    /// PT1: last verdict code (`RunawayVerdict::code`).
    pub runaway_last_verdict: AtomicU64,
    /// Scale-to-zero: hibernations committed (generation drained).
    pub hibernations: AtomicU64,
    /// Scale-to-zero: attempts abandoned before commit (traffic,
    /// timeout, pending waitUntil, blocker).
    pub hibernate_aborts: AtomicU64,
    /// Scale-to-zero: idle evaluations a blocker refused.
    pub hibernate_blocked: AtomicU64,
    /// Scale-to-zero: wakes that installed a generation.
    pub wakes: AtomicU64,
    /// Scale-to-zero: wakes that failed (launch, timeout, capacity,
    /// circuit).
    pub wake_failures: AtomicU64,
    /// Scale-to-zero: duration of the last successful wake (ms).
    pub last_wake_ms: AtomicU64,
    /// Scale-to-zero: unix ms the tenant went to sleep (0 = awake).
    pub hibernated_at_ms: AtomicU64,
    /// Stage-4 auto policy: the tenant's currently adapted idle window
    /// (0 = auto policy off).
    pub s2z_idle_window_ms: AtomicU64,
    /// Stage-4 auto policy: counted wakes remaining before the budget
    /// keeps the tenant resident (u64::MAX = unlimited).
    pub s2z_budget_remaining: AtomicU64,
}

impl std::fmt::Debug for TenantRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TenantRuntime")
            .field("tenant_id", &self.tenant_id)
            .field("state", &self.state())
            .finish_non_exhaustive()
    }
}

/// #433 test seam: callback invoked by `install_gen` between publishing
/// the new routes and draining the old generation.
pub type InstallSwapHook = dyn Fn(&TenantRuntime) + Send + Sync;

/// Shared read-side tenant state for the ingress and the converger.
pub struct TenantRuntime {
    tenant_id: String,
    state: AtomicU8,
    routing: ArcSwap<BTreeMap<String, Arc<EndpointSlot>>>,
    /// T37b: `workerId → sock-qconsumer-<id>` slot map (empty for
    /// workers without `queueConsumers`).
    qconsumer_routing: ArcSwap<BTreeMap<String, Arc<EndpointSlot>>>,
    /// W3: `workerId → sock-wfops-<id>` slots (mirrors qconsumer_routing).
    wfops_routing: ArcSwap<BTreeMap<String, Arc<EndpointSlot>>>,
    /// W3-r2: `workerId → workflowName → facade token` of the serving
    /// generation — arc-swapped with `wfops_routing` on install.
    wfop_token_routing: ArcSwap<BTreeMap<String, BTreeMap<String, String>>>,
    /// CR1: `workerId → sock-cron-<id>` slots (mirrors qconsumer_routing).
    cron_routing: ArcSwap<BTreeMap<String, Arc<EndpointSlot>>>,
    drain_notify: Arc<Notify>,
    stats: TenantStats,
    /// `config_digest` of the spec most recently enqueued by the
    /// converger — what this tenant is EXPECTED to serve under the
    /// adopted desired (T15/R2). `None` until the first Apply.
    expected_digest: arc_swap::ArcSwapOption<String>,
    /// `config_digest` of the generation currently installed/active —
    /// what this tenant is actually serving (T15/R2).
    serving_digest: arc_swap::ArcSwapOption<String>,
    /// MIG-8: this tenant INSTALLED at least one generation since the
    /// runtime was built — "has served" vs "is serving now". Pod
    /// readiness gates only on tenants that never served: a served
    /// tenant mid-switch/drain is a tenant-level gap (its own
    /// requests 503 `worker_unavailable`), never a pod-level one.
    ever_served: AtomicBool,
    /// B12: pid of the currently serving generation's leader process
    /// (0 = none) — scrape-time cpu/rss sampling joins here.
    active_pid: AtomicU64,
    /// MIG-11-r2: a generation's routes are LIVE and serving — the
    /// typed criterion `resolve_through_switch` uses to split a route
    /// miss into `NotDeclared` (a generation serves but never declared
    /// this target) vs `NoServing` (tenant deployed but NOTHING is
    /// serving right now: launch failed / crashed / serialized-switch
    /// window ended without an install). Written ONLY by the actor at
    /// the route-map swap points: `true` AFTER the new map is stored
    /// on install, `false` BEFORE the map is emptied on exit /
    /// serialized drain / lease-kill / stop / drop — so
    /// `serving == true && lookup miss` can never observe a torn
    /// half-state and falsely report "not declared".
    serving: AtomicBool,
    /// Typed reason of the last assembly failure for the CURRENT
    /// expected spec (`bundle-unavailable` etc.) — surfaced on readyz
    /// so a pod can never look ready for a revision it cannot build.
    assemble_error: arc_swap::ArcSwapOption<String>,
    /// T25/L16: bounded sanitized tail of the last failed launch's
    /// stderr — diagnostic text (already secret-redacted at capture),
    /// surfaced on readyz as `detail` for not-ready workers.
    last_error: arc_swap::ArcSwapOption<String>,
    /// P3c-2-r1: the tenant's CURRENT desired DO storage declaration
    /// (`do_storage.tenant_dir` + `workerId → uniqueKeys`), published
    /// by the actor on every Apply — the ONLY trusted source admin
    /// endpoints may resolve class dirs from (requests are lookup
    /// keys, never path segments).
    do_storage_view: arc_swap::ArcSwapOption<DoStorageView>,
    /// #464: host-lifetime cumulative DO usage per `{worker, class}`,
    /// folded from per-generation probe snapshots by the actor
    /// (deltas only — monotonic within this process; a host restart
    /// builds a fresh runtime and resets to zero, which consumers
    /// detect via `DoUsageView::process_started_at_ms`). Survives
    /// generation switches and hibernation; keyed by worker x class
    /// name only, never per instance.
    do_usage: std::sync::Mutex<BTreeMap<(String, String), crate::do_usage::DoUsageCounters>>,
    /// P3c-2-r1: freeze requests from the local migration admin path —
    /// the actor services them on the next loop turn and kills the
    /// writer immediately (a fence without an immediate stop is the
    /// P0-2 dual-write window).
    do_freeze_requests: std::sync::Mutex<Vec<String>>,
    /// Wakes the actor when a freeze request lands (notify_one — a
    /// stored permit survives ordering vs `notified()` registration).
    do_freeze_notify: Notify,
    /// W4-r2: serialized-switch request-hold gate (see SwitchGate).
    pub switch_gate: SwitchGate,
    /// IMG1 (#1127): per-tenant `/cdn-cgi/image/` transform permits.
    /// Kept on the tenant runtime so fairness state follows the tenant
    /// lifecycle without a host-wide map to clean up.
    image_transform_permits: tokio::sync::Semaphore,
    /// MIG-4: worker ids the last launch failure was attributed to
    /// (`service worker-<id>` in sanitized stderr, validated against
    /// the desired worker set). Drives precise `workerIds` on tenant
    /// failures; empty ⇒ tenant-wide reporting.
    attributed_workers: arc_swap::ArcSwap<Vec<String>>,
    /// MIG-4: worker ids the serving generation deliberately EXCLUDES
    /// (config-load attribution + exclusion plan). They serve nothing
    /// on this generation — surfaced as `config-load` tenant failures
    /// so the control plane marks exactly them.
    excluded_workers: arc_swap::ArcSwap<Vec<String>>,
    /// Scale-to-zero: runtime construction instant — the anchor of
    /// `last_activity_ms`.
    born: Instant,
    /// Scale-to-zero: monotone count of request arrivals
    /// ([`Self::touch`]) — the quiesce uses it to prove no request
    /// arrived between "idle" and "commit".
    activity_seq: AtomicU64,
    /// Scale-to-zero: ms since `born` of the latest arrival.
    last_activity_ms: AtomicU64,
    /// Scale-to-zero: single-flight wake cell (ingress joins, the actor
    /// resolves). Inert when the feature is off.
    pub wake: crate::hibernate::WakeFlight,
    /// Scale-to-zero: how long a waiter holds for one wake (ms).
    wake_wait_ms: AtomicU64,
    /// Cell alarm-index verdict for this tenant: `(safe, expires_at)`.
    /// Missing/expired = unsafe (fail closed).
    alarm_gate: std::sync::Mutex<Option<(bool, Instant)>>,
    /// How long an alarm wake holds the gate unsafe (ms).
    alarm_wake_grace_ms: AtomicU64,
    /// Wakes the actor when the gate changes so a structural backoff does
    /// not delay the re-evaluation.
    pub gate_notify: Notify,
    /// #433 test seam: fires inside `install_gen` at the handoff
    /// between publishing a new generation's routes and closing the
    /// draining generation's slots. A resolver running here must find
    /// a live slot (the new generation) or hold through an active
    /// switch gate — never a `Hit` on a closed old slot. Never set
    /// outside tests.
    #[doc(hidden)]
    pub install_swap_hook: std::sync::Mutex<Option<Arc<InstallSwapHook>>>,
    /// Issue #411: converge-loop wake for hostname-route publication.
    /// The actor fires it once a generation installs, so routes held
    /// back while the switch was in flight publish at readiness
    /// instead of on the next reload tick. Unset in unit tests / any
    /// host that does not publish routes.
    route_wake: std::sync::OnceLock<Arc<Notify>>,
}

impl TenantRuntime {
    /// Fresh runtime in `Starting`.
    pub fn new(tenant_id: impl Into<String>) -> Arc<Self> {
        Arc::new(Self {
            tenant_id: tenant_id.into(),
            state: AtomicU8::new(TenantState::Starting.as_u8()),
            routing: ArcSwap::from_pointee(BTreeMap::new()),
            qconsumer_routing: ArcSwap::from_pointee(BTreeMap::new()),
            wfops_routing: ArcSwap::from_pointee(BTreeMap::new()),
            wfop_token_routing: ArcSwap::from_pointee(BTreeMap::new()),
            cron_routing: ArcSwap::from_pointee(BTreeMap::new()),
            drain_notify: Arc::new(Notify::new()),
            stats: TenantStats::default(),
            expected_digest: arc_swap::ArcSwapOption::from(None),
            serving_digest: arc_swap::ArcSwapOption::from(None),
            ever_served: AtomicBool::new(false),
            assemble_error: arc_swap::ArcSwapOption::from(None),
            active_pid: AtomicU64::new(0),
            serving: AtomicBool::new(false),
            last_error: arc_swap::ArcSwapOption::from(None),
            do_storage_view: arc_swap::ArcSwapOption::from(None),
            do_usage: std::sync::Mutex::new(BTreeMap::new()),
            do_freeze_requests: std::sync::Mutex::new(Vec::new()),
            do_freeze_notify: Notify::new(),
            switch_gate: SwitchGate::default(),
            image_transform_permits: tokio::sync::Semaphore::new(
                crate::cdn_cgi::MAX_CONCURRENT_TRANSFORMS_PER_TENANT,
            ),
            attributed_workers: arc_swap::ArcSwap::from_pointee(Vec::new()),
            excluded_workers: arc_swap::ArcSwap::from_pointee(Vec::new()),
            born: Instant::now(),
            activity_seq: AtomicU64::new(0),
            last_activity_ms: AtomicU64::new(0),
            wake: crate::hibernate::WakeFlight::new(Duration::from_secs(5)),
            wake_wait_ms: AtomicU64::new(30_000),
            alarm_gate: std::sync::Mutex::new(None),
            alarm_wake_grace_ms: AtomicU64::new(60_000),
            gate_notify: Notify::new(),
            install_swap_hook: std::sync::Mutex::new(None),
            route_wake: std::sync::OnceLock::new(),
        })
    }

    /// Issue #411: register the converge loop's route-republish wake.
    /// Set once; later registrations are ignored.
    pub fn set_route_wake(&self, wake: Arc<Notify>) {
        let _ = self.route_wake.set(wake);
    }

    /// Actor write side: a generation install may have made routes the
    /// converger held back publishable.
    pub(crate) fn notify_route_wake(&self) {
        if let Some(wake) = self.route_wake.get() {
            wake.notify_one();
        }
    }

    /// Scale-to-zero: record a request arrival (ingress, before slot
    /// acquisition). Two relaxed-cost atomics — free when the feature
    /// is off.
    pub fn touch(&self) {
        self.activity_seq.fetch_add(1, Ordering::SeqCst);
        self.last_activity_ms.store(
            self.born.elapsed().as_millis().min(u64::MAX as u128) as u64,
            Ordering::Relaxed,
        );
    }

    /// Scale-to-zero: arrivals seen so far.
    pub fn activity_seq(&self) -> u64 {
        self.activity_seq.load(Ordering::SeqCst)
    }

    /// Scale-to-zero: instant of the latest arrival (`born` if none).
    pub fn last_activity(&self) -> Instant {
        self.born + Duration::from_millis(self.last_activity_ms.load(Ordering::Relaxed))
    }

    /// Scale-to-zero: publish the host wake parameters (actor spawn).
    pub fn set_wake_params(&self, wait: Duration, cooldown: Duration) {
        self.wake_wait_ms.store(
            wait.as_millis().min(u64::MAX as u128) as u64,
            Ordering::Relaxed,
        );
        self.wake.set_cooldown(cooldown);
    }

    /// Scale-to-zero: the longest a request waits for one wake.
    pub fn wake_wait(&self) -> Duration {
        Duration::from_millis(self.wake_wait_ms.load(Ordering::Relaxed))
    }

    /// Store the cell alarm-index verdict. `ttl` bounds how long the host
    /// trusts it; an expired gate is unsafe.
    pub fn set_alarm_gate(&self, safe: bool, ttl: Duration) {
        let expires = Instant::now() + ttl;
        let mut gate = self.alarm_gate.lock().unwrap_or_else(|e| e.into_inner());
        *gate = Some((safe, expires));
        drop(gate);
        self.gate_notify.notify_one();
    }

    /// Configure how long an alarm wake holds the gate unsafe.
    pub fn set_alarm_wake_grace(&self, grace: Duration) {
        self.alarm_wake_grace_ms.store(
            grace.as_millis().min(u64::MAX as u128) as u64,
            Ordering::Relaxed,
        );
    }

    /// Drop the gate (a new generation must be re-scanned).
    pub fn clear_alarm_gate(&self) {
        let mut gate = self.alarm_gate.lock().unwrap_or_else(|e| e.into_inner());
        *gate = None;
        drop(gate);
        self.gate_notify.notify_one();
    }

    /// Whether DO sleep is currently permitted by the alarm gate.
    pub fn alarm_safe(&self) -> bool {
        let gate = self.alarm_gate.lock().unwrap_or_else(|e| e.into_inner());
        matches!(*gate, Some((true, expires)) if Instant::now() < expires)
    }

    /// Scale-to-zero: hold ONE request until the tenant is awake. The
    /// waiter is accounted against the SAME per-tenant held-request
    /// ceilings as the serialized-switch hold (256 / 32 MiB by default)
    /// through a cancel-safe [`HoldPermit`]; the wake itself is owned by
    /// the actor, so a disconnecting client never strands the others.
    /// Never reports success without the actor's verdict.
    pub async fn await_wake(
        self: &Arc<Self>,
        declared_bytes: usize,
        max_reqs: usize,
        max_bytes: usize,
        source: crate::hibernate::WakeSourceKind,
    ) -> Result<(), crate::hibernate::WakeError> {
        use crate::hibernate::{WakeError, WakeJoin};
        let _permit = self
            .try_switch_hold(declared_bytes, max_reqs, max_bytes)
            .ok_or(WakeError::Capacity)?;
        crate::metrics::registry().set(
            "of_host_switch_held_inflight",
            &[("tenant", self.tenant_id())],
            self.switch_gate.held() as f64,
        );
        match self.wake.join(source) {
            WakeJoin::Ticket(t) => {
                t.wait(source.max_wait(self.wake_wait())).await?;
                if source == crate::hibernate::WakeSourceKind::Alarm {
                    // The alarm is in workerd's persisted scheduler. Keep the
                    // tenant awake for a grace window so the restarted
                    // generation can deliver it before the idle policy puts
                    // it back to sleep.
                    self.set_alarm_gate(
                        false,
                        Duration::from_millis(self.alarm_wake_grace_ms.load(Ordering::Relaxed)),
                    );
                    self.touch();
                }
                Ok(())
            }
            WakeJoin::CoolingDown(e) => Err(e),
        }
    }

    /// Tenant id.
    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    /// IMG1 (#1127): per-tenant `/cdn-cgi/image/` transform permits.
    pub fn image_transform_permits(&self) -> &tokio::sync::Semaphore {
        &self.image_transform_permits
    }

    /// Current lifecycle state.
    pub fn state(&self) -> TenantState {
        TenantState::from_u8(self.state.load(Ordering::SeqCst))
    }

    /// MIG-4: worker ids the current launch failures were attributed
    /// to (validated stderr `service worker-<id>` ∩ desired workers).
    pub fn attributed_workers(&self) -> Vec<String> {
        self.attributed_workers.load().as_ref().clone()
    }

    /// Publish the attribution set for the current desired.
    pub fn set_attributed_workers(&self, ids: Vec<String>) {
        self.attributed_workers.store(Arc::new(ids));
    }

    /// MIG-4: worker ids excluded from the serving generation
    /// (`config-load` exclusion plan) — they serve nothing here.
    pub fn excluded_workers(&self) -> Vec<String> {
        self.excluded_workers.load().as_ref().clone()
    }

    /// Publish the exclusion set installed with the latest generation.
    pub fn set_excluded_workers(&self, ids: Vec<String>) {
        self.excluded_workers.store(Arc::new(ids));
    }

    /// MIG-4: union of attributed + excluded ids — the "named" set a
    /// tenant failure may list; empty ⇒ the failure is tenant-wide
    /// (`workerIds` omitted on the wire).
    pub fn named_failure_workers(&self) -> std::collections::BTreeSet<String> {
        let mut out: std::collections::BTreeSet<String> =
            self.attributed_workers.load().iter().cloned().collect();
        out.extend(self.excluded_workers.load().iter().cloned());
        out
    }

    /// Atomic snapshot lookup of one worker's slot.
    pub fn endpoint_slot(&self, worker_id: &str) -> Option<Arc<EndpointSlot>> {
        self.routing.load().get(worker_id).cloned()
    }

    /// W4-r3: account one held request against the switch gate's
    /// ceilings; the returned [`HoldPermit`] frees the slot on Drop —
    /// cancel-safe by construction.
    pub fn try_switch_hold(
        self: &Arc<Self>,
        bytes: usize,
        max_reqs: usize,
        max_bytes: usize,
    ) -> Option<HoldPermit> {
        self.switch_gate
            .try_hold(bytes, max_reqs, max_bytes)
            .then(|| HoldPermit {
                runtime: self.clone(),
                bytes,
            })
    }

    /// MIG-11: resolve `lookup` to a slot, holding through the
    /// serialized-switch window while the gate is active — bounded by
    /// `budget` and the shared per-tenant hold ceilings. This is the
    /// ONE implementation of the gate wait every routed entry point
    /// uses (ingress, cron trigger, queue dispatch, wfops).
    ///
    /// - `Ok(Hit(_))` — resolved (immediately, or after the window
    ///   closed and routes landed);
    /// - `Ok(NotDeclared)` — a generation IS serving (`serving`) yet
    ///   `lookup` misses: the target was never declared — the
    ///   caller's normal 404 path;
    /// - `Ok(NoServing)` — the gate is NOT active and nothing serves
    ///   (`serving == false`): the tenant has no live generation —
    ///   retryable not-ready, never a 404;
    /// - `Err(Capacity|Timeout)` — the window was open but the wait
    ///   could not complete within bounds.
    ///
    /// The wake is registered+enabled BEFORE `active()` is re-checked
    /// (`notify_waiters` keeps no permit), so an `end()` landing
    /// between the lookup miss and the wait can never be lost. The
    /// [`HoldPermit`] drops with the call — the waiter slot frees
    /// before the caller dispatches.
    pub async fn resolve_through_switch<T>(
        self: &Arc<Self>,
        declared_bytes: usize,
        budget: Duration,
        max_reqs: usize,
        max_bytes: usize,
        lookup: impl Fn(&TenantRuntime) -> Option<T>,
    ) -> Result<SwitchResolve<T>, SwitchHoldReject> {
        let request_deadline = tokio::time::Instant::now() + budget;
        let mut permit: Option<HoldPermit> = None;
        loop {
            if let Some(t) = lookup(self) {
                return Ok(SwitchResolve::Hit(t));
            }
            let notified = self.switch_gate.cleared();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if !self.switch_gate.active() {
                // `end()` may have landed routes just before our miss
                // — one last lookup before the genuine-absence answer.
                // `serving` is the typed split between "declared
                // nowhere" (404) and "nothing serving" (retryable
                // 503): the actor writes it `false` BEFORE emptying
                // the maps and `true` only AFTER a live install, so
                // `true` here proves a full generation's routes stand
                // behind the miss.
                return Ok(match lookup(self) {
                    Some(t) => SwitchResolve::Hit(t),
                    None if self.serving() => SwitchResolve::NotDeclared,
                    None => SwitchResolve::NoServing,
                });
            }
            if permit.is_none() {
                match self.try_switch_hold(declared_bytes, max_reqs, max_bytes) {
                    Some(p) => permit = Some(p),
                    None => {
                        self.switch_gate.record_reject(SwitchHoldReject::Capacity);
                        return Err(SwitchHoldReject::Capacity);
                    }
                }
                self.switch_gate.record_hold();
                let r = crate::metrics::registry();
                r.inc(
                    "of_host_switch_held_requests_total",
                    &[("tenant", self.tenant_id())],
                    1.0,
                );
                r.set(
                    "of_host_switch_held_inflight",
                    &[("tenant", self.tenant_id())],
                    self.switch_gate.held() as f64,
                );
            }
            if let Some(hook) = self
                .switch_gate
                .pre_wait_hook
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
            {
                hook();
            }
            // #1268: while the serialized switch is actually in
            // progress, let the hold last until the switch closes the
            // gate, bounded by the separate hard ceiling the actor
            // recorded at switch start. The per-request budget is
            // still the deadline for a gate without a hard ceiling
            // (synthetic/test windows) and for holding disabled
            // (the actor records no hard deadline when holding is off,
            // so a zero budget expires immediately as documented).
            let effective_deadline = self
                .switch_gate
                .hard_deadline()
                .map(tokio::time::Instant::from_std)
                .unwrap_or(request_deadline);
            let remaining =
                effective_deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                // Re-check before turning a close race into a 503: if
                // the gate just ended, fall through to the lookup.
                if !self.switch_gate.active() {
                    continue;
                }
                self.switch_gate.record_reject(SwitchHoldReject::Timeout);
                return Err(SwitchHoldReject::Timeout);
            }
            let _ = tokio::time::timeout(remaining, notified).await;
        }
    }

    /// T37b: dispatch-endpoint slot of a consumer worker
    /// (`sock-qconsumer-<id>`); `None` for non-consumer workers.
    pub fn qconsumer_endpoint_slot(&self, worker_id: &str) -> Option<Arc<EndpointSlot>> {
        self.qconsumer_routing.load().get(worker_id).cloned()
    }

    /// W3: wfops facade endpoint slot of a workflow worker
    /// (`sock-wfops-<id>`); `None` when the worker declares no workflows.
    pub fn wfops_endpoint_slot(&self, worker_id: &str) -> Option<Arc<EndpointSlot>> {
        self.wfops_routing.load().get(worker_id).cloned()
    }

    /// CR1/MANUAL-RUN: cron dispatcher endpoint slot of a worker
    /// (`sock-cron-<id>`); `None` only for old/malformed generations —
    /// new assembly materializes it for every active worker.
    pub fn cron_endpoint_slot(&self, worker_id: &str) -> Option<Arc<EndpointSlot>> {
        self.cron_routing.load().get(worker_id).cloned()
    }

    /// W3-r2: facade token for `(workerId, workflowName)` of the
    /// serving generation. `None` ⇒ the workflow is not declared on
    /// the installed spec — the signed-desired authority check.
    pub fn wfop_token(&self, worker_id: &str, wf_name: &str) -> Option<String> {
        self.wfop_token_routing
            .load()
            .get(worker_id)
            .and_then(|m| m.get(wf_name))
            .cloned()
    }

    /// Spec fingerprint the converger last enqueued — `None` before
    /// the first Apply.
    pub fn expected_digest(&self) -> Option<String> {
        self.expected_digest
            .load()
            .as_deref()
            .map(|s| s.to_string())
    }

    /// Spec fingerprint of the installed (serving) generation.
    pub fn serving_digest(&self) -> Option<String> {
        self.serving_digest.load().as_deref().map(|s| s.to_string())
    }

    /// MIG-8: whether this tenant ever installed a generation — the
    /// distinction between initial convergence (gates pod readiness)
    /// and a generation switch on a previously-serving tenant (never
    /// pod-gating).
    pub fn ever_served(&self) -> bool {
        self.ever_served.load(Ordering::Acquire)
    }

    /// Actor write side — set inside `install_gen` when a generation
    /// goes live (crate-visible so status tests can stage the flag).
    pub(crate) fn mark_served(&self) {
        self.ever_served.store(true, Ordering::Release);
    }

    /// Publish the expected fingerprint (converger write side).
    pub fn set_expected_digest(&self, digest: String) {
        self.expected_digest
            .store(Some(std::sync::Arc::new(digest)));
    }

    /// Typed reason of the last assemble failure against the expected
    /// spec, if any (whitelist code — `bundle-unavailable`,
    /// `workers-not-ready`).
    pub fn assemble_error(&self) -> Option<String> {
        self.assemble_error.load().as_deref().map(|s| s.to_string())
    }

    /// Record/clear the assemble-failure reason (converger write side).
    pub fn set_assemble_error(&self, reason: Option<String>) {
        self.assemble_error.store(reason.map(std::sync::Arc::new));
    }

    /// Sanitized stderr tail of the last launch failure, if any
    /// (T25/L16 — diagnostic detail, never a reason code).
    pub fn last_error(&self) -> Option<String> {
        self.last_error.load().as_deref().map(|s| s.to_string())
    }

    /// Record/clear the launch-failure diagnostic (actor write side).
    /// Input is ALREADY sanitized + secret-redacted at capture.
    pub fn set_last_error(&self, detail: Option<String>) {
        self.last_error.store(detail.map(std::sync::Arc::new));
    }

    /// Publish the serving fingerprint (actor write side, on install).
    fn set_serving_digest(&self, digest: String) {
        self.serving_digest.store(Some(std::sync::Arc::new(digest)));
    }

    /// Worker ids currently routable.
    pub fn worker_ids(&self) -> Vec<String> {
        self.routing.load().keys().cloned().collect()
    }

    /// Stats for diagnostics/tests.
    pub fn stats(&self) -> &TenantStats {
        &self.stats
    }

    /// Pid of the serving generation's leader (0 = none) — B12 scrape
    /// sampling.
    pub fn active_pid(&self) -> u32 {
        self.active_pid.load(Ordering::Relaxed) as u32
    }

    /// Actor-side: publish the serving pid (0 clears).
    pub fn set_active_pid(&self, pid: u32) {
        self.active_pid.store(pid as u64, Ordering::Relaxed);
    }

    /// MIG-11-r2: is a generation's route map LIVE and serving? The
    /// typed split between a retryable "tenant has no serving
    /// generation" and a genuine "this generation never declared the
    /// target" at resolve time — see the `serving` field.
    pub fn serving(&self) -> bool {
        self.serving.load(Ordering::Acquire)
    }

    /// Actor-side writer for [`serving`](Self::serving) — every call
    /// site pairs it with a route-map swap (see the field docs for the
    /// ordering contract).
    pub(crate) fn set_serving(&self, serving: bool) {
        self.serving.store(serving, Ordering::Release);
    }

    /// P3c-2-r1: publish the tenant's desired DO storage view
    /// (`None` when the applied spec declares no DO classes).
    /// Actor write side.
    pub fn set_do_storage_view(&self, view: Option<DoStorageView>) {
        self.do_storage_view.store(view.map(std::sync::Arc::new));
    }

    /// Read side — admin endpoints resolve class dirs through this
    /// (desired-derived, never request-constructed).
    pub fn do_storage_view(&self) -> Option<std::sync::Arc<DoStorageView>> {
        self.do_storage_view.load().clone()
    }

    /// #464 actor write side: add folded per-generation deltas to
    /// this tenant's cumulative DO usage and publish the matching
    /// Prometheus increments. Deltas come from the acting
    /// generation's [`crate::do_usage::DoUsageTracker`], so every
    /// counted row/request is added exactly once per process.
    pub fn record_do_usage_deltas(
        &self,
        deltas: &BTreeMap<(String, String), crate::do_usage::DoUsageCounters>,
    ) {
        if deltas.is_empty() {
            return;
        }
        let complete: Vec<((String, String), bool)> = {
            let mut cumulative = self.do_usage.lock().unwrap_or_else(|e| e.into_inner());
            let mut complete = Vec::with_capacity(deltas.len());
            for (key, delta) in deltas {
                let entry = cumulative.entry(key.clone()).or_default();
                entry.add(delta);
                complete.push((key.clone(), entry.complete));
            }
            complete
        };
        crate::do_usage::publish_deltas(&self.tenant_id, deltas);
        for (key, complete) in complete {
            crate::do_usage::publish_complete(&self.tenant_id, &key, complete);
        }
    }

    /// #464 read side: cumulative counters for one worker, keyed by
    /// DO class name (the introspect `usage` view). Empty when the
    /// worker has not been metered in this process.
    pub fn do_usage_view(&self, worker_id: &str) -> crate::do_usage::DoUsageView {
        let cumulative = self.do_usage.lock().unwrap_or_else(|e| e.into_inner());
        let mut workers: BTreeMap<String, BTreeMap<String, crate::do_usage::DoUsageCounters>> =
            BTreeMap::new();
        for ((worker, class), counters) in cumulative.iter() {
            if worker == worker_id {
                workers
                    .entry(worker.clone())
                    .or_default()
                    .insert(class.clone(), *counters);
            }
        }
        crate::do_usage::DoUsageView {
            process_started_at_ms: crate::do_usage::process_started_at_ms(),
            workers,
        }
    }

    /// #464: cumulative counters for one `{worker, class}` (`None`
    /// when never metered in this process).
    pub fn do_usage_counters(
        &self,
        worker_id: &str,
        class_name: &str,
    ) -> Option<crate::do_usage::DoUsageCounters> {
        let cumulative = self.do_usage.lock().unwrap_or_else(|e| e.into_inner());
        cumulative
            .get(&(worker_id.to_string(), class_name.to_string()))
            .copied()
    }

    /// P3c-2-r1: request an immediate writer freeze for `class_key`
    /// (local migration path — the fence is already CAS-committed;
    /// this makes the local writer die NOW instead of at next renew).
    pub fn request_do_freeze(&self, class_key: String) {
        self.do_freeze_requests
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(class_key);
        self.do_freeze_notify.notify_one();
    }

    /// Actor write side — drain queued freeze class keys.
    fn take_do_freeze_requests(&self) -> Vec<String> {
        std::mem::take(
            &mut *self
                .do_freeze_requests
                .lock()
                .unwrap_or_else(|e| e.into_inner()),
        )
    }

    /// Test hook: install worker endpoints and mark Ready without a
    /// child process — ingress tests use it for dead-endpoint and
    /// state-matrix cases.
    #[doc(hidden)]
    pub fn test_install(&self, endpoints: BTreeMap<String, WorkerEndpoint>) {
        let slots: BTreeMap<String, Arc<EndpointSlot>> = endpoints
            .into_iter()
            .map(|(worker, endpoint)| {
                (
                    worker,
                    Arc::new(EndpointSlot {
                        endpoint,
                        regular_in_flight: AtomicUsize::new(0),
                        upgraded_in_flight: AtomicUsize::new(0),
                        upgraded_close: Arc::new(UpgradedCloseSignal::new()),
                        closed: AtomicBool::new(false),
                        drain_notify: self.drain_notify.clone(),
                    }),
                )
            })
            .collect();
        self.routing.store(Arc::new(slots));
        self.mark_served();
        self.set_serving(true);
        self.set_state(TenantState::Ready);
    }

    /// Test hook: install a qconsumer slot map directly (mirrors
    /// `test_install` for `sock-qconsumer-<id>` routing; T37b-r5).
    #[doc(hidden)]
    pub fn test_install_qconsumer(&self, endpoints: BTreeMap<String, WorkerEndpoint>) {
        let slots: BTreeMap<String, Arc<EndpointSlot>> = endpoints
            .into_iter()
            .map(|(worker, endpoint)| {
                (
                    worker,
                    Arc::new(EndpointSlot {
                        endpoint,
                        regular_in_flight: AtomicUsize::new(0),
                        upgraded_in_flight: AtomicUsize::new(0),
                        upgraded_close: Arc::new(UpgradedCloseSignal::new()),
                        closed: AtomicBool::new(false),
                        drain_notify: self.drain_notify.clone(),
                    }),
                )
            })
            .collect();
        self.qconsumer_routing.store(Arc::new(slots));
        self.wfops_routing.store(Arc::new(BTreeMap::new()));
        self.wfop_token_routing.store(Arc::new(BTreeMap::new()));
        self.cron_routing.store(Arc::new(BTreeMap::new()));
        self.mark_served();
        self.set_serving(true);
        self.set_state(TenantState::Ready);
    }

    /// Test hook: install a wfops slot map directly (mirrors
    /// `test_install_qconsumer` for `sock-wfops-<id>` routing; W3).
    /// `tokens` seeds the generation's `wfop_tokens` map (W3-r2 hop
    /// injection source).
    #[doc(hidden)]
    pub fn test_install_wfops(
        &self,
        endpoints: BTreeMap<String, WorkerEndpoint>,
        tokens: BTreeMap<String, BTreeMap<String, String>>,
    ) {
        let slots: BTreeMap<String, Arc<EndpointSlot>> = endpoints
            .into_iter()
            .map(|(worker, endpoint)| {
                (
                    worker,
                    Arc::new(EndpointSlot {
                        endpoint,
                        regular_in_flight: AtomicUsize::new(0),
                        upgraded_in_flight: AtomicUsize::new(0),
                        upgraded_close: Arc::new(UpgradedCloseSignal::new()),
                        closed: AtomicBool::new(false),
                        drain_notify: self.drain_notify.clone(),
                    }),
                )
            })
            .collect();
        self.wfops_routing.store(Arc::new(slots));
        self.wfop_token_routing.store(Arc::new(tokens));
        self.cron_routing.store(Arc::new(BTreeMap::new()));
        self.mark_served();
        self.set_serving(true);
        self.set_state(TenantState::Ready);
    }

    /// Test hook: install a cron slot map directly (mirrors
    /// `test_install_qconsumer` for `sock-cron-<id>` routing; CR1).
    #[doc(hidden)]
    pub fn test_install_cron(&self, endpoints: BTreeMap<String, WorkerEndpoint>) {
        let slots: BTreeMap<String, Arc<EndpointSlot>> = endpoints
            .into_iter()
            .map(|(worker, endpoint)| {
                (
                    worker,
                    Arc::new(EndpointSlot {
                        endpoint,
                        regular_in_flight: AtomicUsize::new(0),
                        upgraded_in_flight: AtomicUsize::new(0),
                        upgraded_close: Arc::new(UpgradedCloseSignal::new()),
                        closed: AtomicBool::new(false),
                        drain_notify: self.drain_notify.clone(),
                    }),
                )
            })
            .collect();
        self.cron_routing.store(Arc::new(slots));
        self.mark_served();
        self.set_serving(true);
        self.set_state(TenantState::Ready);
    }

    /// Test hook: force a lifecycle state without a supervisor.
    #[doc(hidden)]
    pub fn test_set_state(&self, state: TenantState) {
        self.set_state(state);
    }

    /// Hibernation commit: empty every route map (the actor already
    /// dropped `serving`). Actor write side.
    pub(crate) fn clear_routes(&self) {
        self.routing.store(Arc::new(BTreeMap::new()));
        self.qconsumer_routing.store(Arc::new(BTreeMap::new()));
        self.wfops_routing.store(Arc::new(BTreeMap::new()));
        self.wfop_token_routing.store(Arc::new(BTreeMap::new()));
        self.cron_routing.store(Arc::new(BTreeMap::new()));
    }

    /// Test hook (MIG-11-r2): model "deployed but NOTHING serving" —
    /// every route map empties and the serving marker drops, exactly
    /// the state a failed serialized-switch launch / crash leaves
    /// behind. `resolve_through_switch` must answer `NoServing`,
    /// never `NotDeclared`.
    #[doc(hidden)]
    pub fn test_uninstall(&self) {
        self.set_serving(false);
        self.routing.store(Arc::new(BTreeMap::new()));
        self.qconsumer_routing.store(Arc::new(BTreeMap::new()));
        self.wfops_routing.store(Arc::new(BTreeMap::new()));
        self.wfop_token_routing.store(Arc::new(BTreeMap::new()));
        self.cron_routing.store(Arc::new(BTreeMap::new()));
    }

    /// Total in-flight requests across current slots, upgraded
    /// (WebSocket) sessions included (diagnostics).
    pub fn in_flight(&self) -> usize {
        self.routing
            .load()
            .values()
            .map(|s| s.total_in_flight())
            .sum()
    }

    fn set_state(&self, state: TenantState) {
        self.state.store(state.as_u8(), Ordering::SeqCst);
    }
}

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

/// Why a launch attempt failed — a stable reason token for metrics.
#[derive(Debug)]
pub struct SpawnFailure {
    /// `launch`, `timeout`, `exited`, `control`, `unexpected_socket`,
    /// `endpoint_mismatch`, `io`, `swap-io`, `swap-preclear`,
    /// `swap-child-exit`, `warm-exited`, `assemble`, `spawn`,
    /// `ready-timeout`, `config-load`, `unexpected_port`.
    pub reason: &'static str,
    /// T25/L16: bounded sanitized tail of the child's stderr (already
    /// secret-redacted at capture — safe for logs + status surface).
    pub detail: Option<String>,
}

impl SpawnFailure {
    fn launch(_: &LaunchError) -> Self {
        Self {
            reason: "launch",
            detail: None,
        }
    }

    fn ready(e: &ReadyError) -> Self {
        Self {
            reason: e.reason(),
            detail: None,
        }
    }

    /// Attach the bounded sanitized stderr tail.
    fn with_detail(mut self, detail: Option<String>) -> Self {
        self.detail = detail.filter(|d| !d.is_empty());
        self
    }
}

// ---- internal actor structures ----

struct PendingLaunch {
    seq: u64,
    task: JoinHandle<()>,
    /// The attempt's own work dir — removal guards check this so an
    /// exiting generation can never delete an in-flight launch's files.
    work_dir: std::path::PathBuf,
    /// `desired_spec.config_digest` AT LAUNCH TIME — install requires
    /// the current desired to still match it (T13/H2: the launched
    /// spec's own digest may differ when the assembler re-stamps it).
    desired_digest: String,
    /// P3c-2: leases acquired for the in-flight launch.
    leases: Vec<DoLeaseEntry>,
    /// MIG-13-r3: this pending IS a warm generation's swap — a failure
    /// counts `prewarm_total{outcome="failed"}` and retires the spent
    /// gen dir; a success installs the warm process itself.
    prewarm_swap: bool,
    /// #409: pid of the child this attempt spawned, once known (`0`
    /// before spawn). `launch_one` stores it right after spawn; the
    /// swap path presets the warm generation's pid. `abort_pending`
    /// hands the sink to the dying entry so the leases release only
    /// after the pid is actually reaped — merely aborting the task
    /// only *schedules* the kill.
    child_pid: Arc<AtomicU32>,
}

/// #409: an aborted pending/prewarm attempt whose child may still be
/// alive. Its DO leases stay held — and no later launch may acquire —
/// until the child is reaped: fencing early let the next generation
/// acquire and restore/replace the class dirs under the still-writing
/// aborted child (two writers).
struct DyingPending {
    /// Aborted launch/prewarm task, when the child lives inside one.
    task: Option<JoinHandle<()>>,
    /// Known child pid (parked warm generation), when it never
    /// lived inside a task.
    pid: Option<u32>,
    /// Pid sink shared with the launch task (see
    /// `PendingLaunch::child_pid`) when the pid is not yet known.
    child_pid: Option<Arc<AtomicU32>>,
    /// Leases held for the aborted attempt — fenced only at reap.
    leases: Vec<DoLeaseEntry>,
    /// The attempt's work dir — kept referenced (never swept under
    /// the dying child) and retired at reap when `retire_dir`.
    work_dir: PathBuf,
    /// Retire `work_dir` through the prewarm teardown at reap.
    retire_dir: bool,
    /// When the abort landed — anchors the bounded reap wait.
    aborted_at: Instant,
}

/// MIG-9: an off-actor `workerd test` preflight in flight. `attempt`
/// is the spec actually checked (possibly an exclusion-reduced
/// rebuild); `desired` is the FULL desired spec — both stay parked on
/// the actor while the check runs on a blocking-pool thread, then
/// travel to the verdict handler so the launch proceeds on exactly
/// the checked bytes. `cancel` group-kills + reaps the child when the
/// actor abandons the check (stop/supersede/drain).
struct PreflightCtx {
    seq: u64,
    attempt: Box<TenantLaunchSpec>,
    desired: Box<TenantLaunchSpec>,
    cancel: Arc<AtomicBool>,
}

/// MIG-13: a generation spawned against the prewarm twin config while
/// the OLD generation still serves — `Ev::PrewarmDone` lands the
/// spawn/ready verdict; `warm` then holds the live process until the
/// post-exit config swap. The twin repoints every `disk` service at
/// scratch dirs and strips the `of-switch` marker socket, so the
/// warm process can never open the shared class dirs (or fire their
/// alarms) while the old writer lives.
struct PrewarmCtx {
    /// Launch seq binding `Ev::PrewarmDone` to this ctx.
    seq: u64,
    /// The attempt spec (post-exclusion) and the full desired —
    /// launch re-entry inputs once the warm generation proves ready.
    attempt: Box<TenantLaunchSpec>,
    desired: Box<TenantLaunchSpec>,
    /// In-flight spawn task; `None` once `Ev::PrewarmDone` landed.
    task: Option<JoinHandle<()>>,
    /// The warm generation once it proved ready.
    warm: Option<WarmGen>,
    /// `<work_dir>/config.live.capnp` — the watched live file.
    live_config: PathBuf,
    /// The attempt's own work dir — `dir_referenced` covers it.
    work_dir: PathBuf,
    /// #409: pid sink for the in-flight spawn task (see
    /// `PendingLaunch::child_pid`) — `abort_pending` moves it to the
    /// dying entry when the episode is abandoned mid-spawn.
    child_pid: Arc<AtomicU32>,
    /// Prewarm start — `of_host_prewarm_seconds` anchor.
    started_at: Instant,
    /// MIG-13-r2/L2: end of the episode's lifetime — the swap must
    /// finish (or be abandoned) by this instant; `on_tick` kills the
    /// warm process and falls back to the serialized switch. MIG-13-r3:
    /// inert while the switch gate is open (early-flip routes live).
    expires_at: Instant,
}

/// A ready-but-uninstalled prewarmed generation.
struct WarmGen {
    /// Spawned process (spec/pid/child/control/endpoints).
    gen: PendingGen,
    /// `true` = the final config differs (real DO dirs) — the live
    /// file must be rewritten post-exit and the `--watch` reload
    /// reopens real storage in-process. `false` = the new spec has no
    /// DO storage; the warm process is already final.
    swap_needed: bool,
    /// Early-flip routes for workers that cannot reach DO storage
    /// through the binding graph — they serve from the warm
    /// generation during the drain window instead of holding.
    early: EarlyFlip,
    /// When the warm generation proved ready.
    warmed_at: Instant,
}

/// Route sets for the early-flipped (non-DO-reachable) workers.
#[derive(Default)]
struct EarlyFlip {
    routing: Arc<BTreeMap<String, Arc<EndpointSlot>>>,
    qconsumer: Arc<BTreeMap<String, Arc<EndpointSlot>>>,
    wfops: Arc<BTreeMap<String, Arc<EndpointSlot>>>,
    cron: Arc<BTreeMap<String, Arc<EndpointSlot>>>,
    /// `wfop_token_routing` subset for the flipped workers.
    wfop_tokens: BTreeMap<String, BTreeMap<String, String>>,
}

struct PendingGen {
    spec: Box<TenantLaunchSpec>,
    pid: u32,
    child: crate::launch::GroupChild,
    control: tokio::net::UnixStream,
    endpoints: BTreeMap<String, WorkerEndpoint>,
    /// T37b: `workerId → sock-qconsumer-<id>` resolved endpoints.
    qconsumer_endpoints: BTreeMap<String, WorkerEndpoint>,
    /// W3: `workerId → sock-wfops-<id>` resolved endpoints.
    wfops_endpoints: BTreeMap<String, WorkerEndpoint>,
    /// CR1: `workerId → sock-cron-<id>` resolved endpoints.
    cron_endpoints: BTreeMap<String, WorkerEndpoint>,
    /// P3c-2: leases acquired pre-spawn for this attempt; released if
    /// the launch never installs.
    leases: Vec<DoLeaseEntry>,
    /// #464: this (pending) generation's DO-usage fold baseline —
    /// rides the PendingGen -> LiveGen chain (including the prewarm
    /// swap) so counts accrued before install (early-flip traffic)
    /// fold exactly once after install.
    do_usage: crate::do_usage::DoUsageTracker,
}

struct LiveGen {
    id: u64,
    pid: u32,
    spec: Box<TenantLaunchSpec>,
    slots: Arc<BTreeMap<String, Arc<EndpointSlot>>>,
    /// T37b qconsumer dispatch slots (empty for non-consumer workers).
    qconsumer_slots: Arc<BTreeMap<String, Arc<EndpointSlot>>>,
    /// W3 wfops facade slots (empty for workflow-less workers).
    wfops_slots: Arc<BTreeMap<String, Arc<EndpointSlot>>>,
    /// CR1 cron dispatcher slots (one per active worker in new generations).
    cron_slots: Arc<BTreeMap<String, Arc<EndpointSlot>>>,
    watcher: JoinHandle<()>,
    /// Control channel kept open for the generation's lifetime — whether
    /// real workerd reacts to control-fd EOF is unverified.
    _control: tokio::net::UnixStream,
    work_dir: PathBuf,
    /// P3c-2: this generation's held DO placement leases.
    leases: Vec<DoLeaseEntry>,
    /// #464: last DO-usage snapshot folded from THIS process —
    /// moves with the generation into draining so the final
    /// pre-SIGTERM fold continues the same delta chain.
    do_usage: crate::do_usage::DoUsageTracker,
}

/// MIG-12: verdict of one aggregate `of-wu-probe` request — the
/// isolate-side pending `ctx.waitUntil` count, or a failed channel
/// (probe error / unreachable entrypoint / unwrapped worker).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WuVerdict {
    /// Sum of `ctx.waitUntil` promises still unsettled.
    Pending(u64),
    /// The probe failed — the count is unknown and must not be
    /// trusted (a half-dead generation SIGTERMs immediately, fail
    /// closed, never a drain hang).
    Failed,
}

struct DrainingGen {
    id: u64,
    pid: u32,
    slots: Arc<BTreeMap<String, Arc<EndpointSlot>>>,
    /// #407: the non-HTTP slot maps ride along into draining so the
    /// drain waits for in-flight cron / queue / workflow work before
    /// SIGTERM, exactly as it already did for HTTP requests. Dropping
    /// them here made that work invisible to the idle check.
    qconsumer_slots: Arc<BTreeMap<String, Arc<EndpointSlot>>>,
    wfops_slots: Arc<BTreeMap<String, Arc<EndpointSlot>>>,
    cron_slots: Arc<BTreeMap<String, Arc<EndpointSlot>>>,
    /// MIG-11: when the generation entered draining — the
    /// `drain → SIGTERM` stage anchor for the switch histogram.
    entered_at: Instant,
    deadline: Instant,
    sigterm_at: Option<Instant>,
    killed: bool,
    watcher: JoinHandle<()>,
    work_dir: PathBuf,
    /// P3c-1: this generation's spec carried DO storage — it may still
    /// be writing class dirs until it exits (serialized-switch gate
    /// and delete-sweep both key on this).
    had_do_storage: bool,
    /// MIG-11: drained as part of a serialized DO switch wait — the
    /// per-stage histogram (`of_host_do_switch_stage_seconds`) only
    /// observes generations carrying this flag; tenant drains and
    /// plain (post-install) switches don't belong to that series.
    do_switch: bool,
    /// P3c-2: held leases — fenced at exit so a successor can acquire
    /// without waiting out the lease TTL.
    leases: Vec<DoLeaseEntry>,
    /// MIG-12: this generation's `of-wu-probe` endpoint (from its
    /// launch spec) — `None` = no waitUntil accounting, the drain
    /// SIGTERMs at all-slot idle exactly as before.
    waituntil: Option<WorkerEndpoint>,
    /// First tick all-slot idle was observed — anchors `wait_until_grace`
    /// (cleared if the gen goes busy again, though slots stay closed
    /// so this can only flap through in-flight stragglers).
    wu_idle_since: Option<Instant>,
    /// In-flight aggregate probe `(seq, sent_at)` — bounded by
    /// `probe_timeout`; an expired probe resolves to
    /// `WuVerdict::Failed` rather than stalling the drain.
    wu_probe: Option<(u64, Instant)>,
    /// Last probe verdict — `Pending(0)` SIGTERMs clean,
    /// `Pending(n>0)` keeps waiting, `Failed` SIGTERMs dropped.
    wu_last: Option<WuVerdict>,
    /// Earliest next probe time — bounds probe rate so the drain
    /// never busy-polls a busy worker.
    wu_next_at: Instant,
    /// #464: this generation's DO-usage fold baseline (moved from
    /// the LiveGen at drain entry).
    do_usage: crate::do_usage::DoUsageTracker,
    /// #464: the final pre-SIGTERM usage fold has landed (or was
    /// attempted and failed — last-known totals stand). Seeded
    /// `true` for generations with no DO storage (nothing to fold);
    /// the waitUntil probe bundles a usage fetch, so drain waits
    /// mark this on every verdict.
    usage_final_done: bool,
    /// #464: in-flight standalone final usage probe `(seq, sent)` —
    /// used only on paths that SIGTERM without a waitUntil wait
    /// (grace disabled). SIGTERM defers until it lands or times out.
    usage_final_probe: Option<(u64, Instant)>,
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
struct DepartingPending {
    scope: crate::do_placement::PlacementScope,
    /// Lease epoch the commit must reference (held or fenced).
    epoch: u64,
    first_failed_ms: u64,
    next_retry_at: Instant,
    attempts: u32,
    exhausted: bool,
    /// True when the class reappears under a DIFFERENT worker in
    /// desired (transfer) — those hold the lease until committed.
    /// False = delete (best-effort backup; lease already released).
    is_transfer: bool,
    /// RV-R24: the pending source dir VANISHED before its `Final`
    /// committed. Latches the one-shot error log/metric — the entry
    /// stays (lease held, fail closed) so a restored dir can still
    /// resume the normal retry path.
    dir_missing: bool,
    /// The initial departing attempt found the class dir missing or
    /// empty with NO committed baseline to clobber, so the intended
    /// `Final` is the honest 0-file commit from a staged empty dir.
    /// Such entries skip the vanished-dir fail-closed latch (there
    /// never was data to lose).
    empty_ok: bool,
}

#[derive(Clone)]
pub(crate) struct DoLeaseEntry {
    pub(crate) scope: crate::do_placement::PlacementScope,
    pub(crate) epoch: crate::do_placement::PlacementEpoch,
    /// Wall-clock expiry (unix ms) as returned by acquire/renew.
    pub(crate) expires_at_ms: u64,
}

fn wall_now_ms() -> u64 {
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
struct RunawayKillMark {
    /// Generation the kill was ordered on.
    gen: u64,
    /// Pid (== process-group leader) signalled.
    pid: u32,
    /// When the last SIGKILL was sent.
    since: Instant,
    /// SIGKILL re-sends issued so far (the initial kill isn't counted).
    resends: u32,
}

/// PT1-r2: bounded SIGKILL re-sends for an unconverged runaway kill —
/// a live process cannot refuse SIGKILL, so non-convergence means a
/// lost/late exit event or an unkillable D-state; past the cap the
/// marker is released and normal detection resumes (the breaker
/// streak is already recorded).
const RUNAWAY_KILL_MAX_RESENDS: u32 = 3;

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
const WAKE_FAIL_COOLDOWN: Duration = Duration::from_secs(5);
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
const DO_SNAP_FLIGHT_TIMEOUT: Duration = Duration::from_secs(600);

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
fn wu_pending_probe(endpoint: &WorkerEndpoint, timeout: Duration) -> Option<u64> {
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
fn departing_final_upload(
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

enum Ev {
    Launched {
        seq: u64,
        result: Result<PendingGen, SpawnFailure>,
    },
    Exited {
        id: u64,
    },
    /// PT1-r2: heartbeat probe completed off-actor. `seq` disambiguates
    /// a late result from a re-issued probe for the same generation.
    ProbeResult {
        gen: u64,
        seq: u64,
        ok: bool,
    },
    /// DO failover stage 4a: private-socket liveness probe landed.
    LiveProbeResult {
        gen: u64,
        seq: u64,
        ok: bool,
    },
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
        result: Result<crate::do_placement_store::SnapRef, String>,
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

/// Issue #422: one periodic snapshot running off the actor. At
/// most one flight per actor (like the probe slots): additional
/// due classes stay due and dispatch when the flight lands.
struct DoSnapFlight {
    seq: u64,
    class_key: String,
    started_at: Instant,
    task: Option<tokio::task::JoinHandle<()>>,
    /// Set once the flight outlived `DO_SNAP_FLIGHT_TIMEOUT` and the
    /// stuck warning was emitted (warn once, not every tick).
    stuck_warned: bool,
}

/// Issue #1019: one departing-class `Final` snapshot running off
/// the actor. At most one flight per actor: other due departing
/// entries wait (their leases stay held + renewed) and dispatch
/// when the flight lands. The upload itself (full scratch copy +
/// object puts + manifest commit) previously ran synchronously on
/// the actor, stalling lease renewals and drain deadlines.
struct DepartingSnapFlight {
    seq: u64,
    pair: (String, String),
    /// Epoch of the pending entry this flight uploads for: the fold
    /// applies a result only to that same entry.
    epoch: u64,
    started_at: Instant,
    task: Option<tokio::task::JoinHandle<()>>,
    stuck_warned: bool,
}

/// Injectable dependencies (tests provide fakes).
pub struct SupervisorDeps {
    /// Process launcher.
    pub launcher: Arc<dyn WorkerdLauncher>,
    /// Control-event parser factory — a fresh parser per launch attempt.
    pub probe_factory: Arc<dyn Fn() -> Box<dyn ControlEventParser> + Send + Sync>,
    /// Resource sampler.
    pub sampler: Arc<dyn ResourceSampler>,
    /// Restart jitter source in milliseconds (`0..=max`).
    pub jitter: Arc<dyn Fn(u64) -> u64 + Send + Sync>,
    /// T13/H2: re-assembler for RETRY launches — every attempt gets its
    /// own generation directory so an exiting predecessor can never
    /// delete files the new generation needs. `None` (unit tests)
    /// falls back to identical-spec reuse.
    pub assembler: Option<Arc<dyn TenantAssembler>>,
    /// Shared monotone generation counter — host converge and actor
    /// retries draw from it so `gen-<n>` dirs never collide.
    pub gen_counter: Arc<std::sync::atomic::AtomicU64>,
    /// P3c-2 seam: DO placement lease — `acquire` runs before a
    /// generation opens class dirs. P3c-1 ships [`LocalPlacement`]
    /// (durable epoch file, advisory); K8s swaps in a shared-store
    /// impl for cross-cell fencing.
    pub placement: Arc<dyn crate::do_placement::DoPlacement>,
    /// P3c-2: DO snapshot/restore surface — `Some` only when the
    /// placement backend is object-store-authoritative (local-only
    /// standalone keeps no remote snapshots: the local dir IS the
    /// data). Restore runs right after `acquire`, before workerd
    /// opens the dir.
    pub do_snap: Option<Arc<DoSnapCtx>>,
    /// W6-r2: workflow-instance delete tombstone root
    /// (`<work_dir>/wf-del`). Empty → reclaim is a no-op (unit tests
    /// and hosts without the wf-delete endpoint). Independent of
    /// `do_snap`: tombstones must exist on standalone hosts too,
    /// where `wal`/`do_snap` are `None`.
    pub wf_tomb_dir: std::path::PathBuf,
    /// C1: shared Cache API service — `Some` iff the host config has
    /// `[cache]` (the SAME condition under which assemble emits
    /// `cacheApiOutbound`). `None` ⇒ workers get no cache binding and
    /// `caches.*` throws `No Cache was configured` — explicit, never
    /// a fake store.
    pub cache: Option<Arc<crate::cache::CacheService>>,
    /// AE (the SAME condition under which assemble emits
    /// `analyticsEngine` externals): `None` ⇒ AE-carrying renders
    /// fail closed (`aeAddr`) instead of dropping datapoints on the
    /// floor.
    pub ae: Option<Arc<crate::ae::AeService>>,
    /// PT1: bounded event-loop liveness probe for the runaway
    /// watchdog. Injected so unit tests never touch sockets; the
    /// production impl requires a response byte, not just a connect.
    pub heartbeat: Arc<dyn crate::runaway::HeartbeatProbe>,
    /// RV-R53: DO storage root — the host needs it to purge dirs for
    /// tombstoned tenants/workers that have no live actor. `None`
    /// (standalone without DO storage) makes host-level purges a no-op.
    pub do_storage_root: Option<PathBuf>,
    /// RV-R53.4: durable object-store purge ledger — tombstone-named
    /// class prefixes are deleted through it (persisted, bounded,
    /// restart-resumable). `None` when no object store is configured.
    pub purge: Option<Arc<crate::do_purge::DoPurge>>,
    /// MIG-13-r2/L3: OPTIONAL admission hook for the dual-generation
    /// window — a prewarm runs two workerd processes for one tenant
    /// while it warms. The host has no memory/admission budget for
    /// generation spawns today (`ResourceLimits` are sampled
    /// post-launch, never pre-admission), so this is the typed
    /// extension point rather than an invented budget: `Some` ⇒
    /// `admit_prewarm` may refuse the extra process (the switch then
    /// falls back to the serialized path, `prewarm_total{skipped}`);
    /// `None` ⇒ prewarm is never admission-gated.
    pub prewarm_admission: Option<Arc<dyn PrewarmAdmission>>,
    /// Issue #400: shared worker-log hub — the host unregisters a
    /// tenant's workers from it once their supervisor actor has
    /// been reaped (Stop/Undeploy drain complete), so per-worker
    /// log state (ring + retained redaction values) does not live
    /// for the life of the process. `None` ⇒ no log collection
    /// (the assembler is likewise hub-less then).
    pub log_hub: Option<Arc<crate::logs::LogHub>>,
}

/// MIG-13-r2/L3: see [`SupervisorDeps::prewarm_admission`].
pub trait PrewarmAdmission: Send + Sync {
    /// `true` ⇒ the second (warm) process may spawn for this spec.
    /// Must be non-blocking — it runs on the actor's launch path.
    fn admit_prewarm(&self, spec: &TenantLaunchSpec) -> bool;
}

/// P3c-2: object-store surface for DO snapshot upload/restore and
/// lifecycle cleanup. `placement` is the CONCRETE impl so snapshot
/// commits can CAS-check the epoch (the `DoPlacement` trait object
/// alone can't see the manifest).
pub struct DoSnapCtx {
    pub store: Arc<dyn of_objstore::ObjectStore>,
    pub placement: Arc<crate::do_placement_store::ManifestDoPlacement>,
    /// Staging root for snapshot materialization (per-attempt dirs
    /// under it; bounded by `of_sql::do_snap` caps).
    pub tmp_root: std::path::PathBuf,
    /// Periodic snapshot interval (ms) + jitter bound (ms).
    pub interval_ms: u64,
    pub jitter_ms: u64,
    /// DO1-r2 P0-2a: max wall-clock time a departing transfer's
    /// final-snapshot retry may run while still holding its lease
    /// before the failure escalates to error-level observability.
    /// The lease is HELD past this bound regardless — the bound
    /// only changes log level/metric, never releases data unsafely.
    /// Clamped to [60s, 24h].
    pub departing_max_ms: u64,
    /// DO1-r2 P1-1: quarantined transfer-source dirs are kept this
    /// long for operator recovery before the stale sweep reclaims
    /// them. Clamped to [1h, 30d].
    pub xfer_quarantine_ms: u64,
    /// DO1-r2 P1-2: departing-final-snapshot retry backoff — base
    /// delay doubles per attempt, capped at `departing_retry_cap_ms`.
    pub departing_retry_base_ms: u64,
    pub departing_retry_cap_ms: u64,
    /// WAL1: continuous WAL replication — `None` (feature off or no
    /// object store) leaves the snapshot-only path byte-identical.
    pub wal: Option<Arc<crate::do_wal::DoWalReplicator>>,
}

impl Default for SupervisorDeps {
    fn default() -> Self {
        Self {
            launcher: Arc::new(crate::launch::ProcessWorkerdLauncher::default()),
            probe_factory: Arc::new(|| Box::new(JsonLineControlParser::new())),
            sampler: Arc::new(crate::monitor::OsSampler),
            assembler: None,
            gen_counter: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            placement: Arc::new(crate::do_placement::LocalPlacement),
            do_snap: None,
            // Kernel RNG (`/dev/urandom` + decorrelated fallback, see
            // `backoff::random_below`) — the previous clock-derived
            // source correlated tenants retrying in the same instant.
            jitter: Arc::new(crate::backoff::random_below),
            wf_tomb_dir: std::path::PathBuf::new(),
            cache: None,
            ae: None,
            heartbeat: Arc::new(crate::runaway::OsHeartbeatProbe),
            do_storage_root: None,
            purge: None,
            prewarm_admission: None,
            log_hub: None,
        }
    }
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
        attempted_once: false,
        next_monitor: Instant::now() + params.monitor_interval,
        seg_dir: None,
        do_wait_since: None,
        do_switch_exit_at: None,
        preflight_ok_digest: None,
        preflight: None,
        prewarm: None,
        prewarm_ttl: params.prewarm_ttl,
        prewarm_burned: false,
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
        do_pipeline: params.do_pipeline,
        do_snap_due: std::collections::BTreeMap::new(),
        do_snap_ok_at: std::collections::BTreeMap::new(),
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

struct Actor {
    tenant_id: String,
    runtime: Arc<TenantRuntime>,
    cmd_rx: mpsc::Receiver<SupervisorCmd>,
    ev_tx: mpsc::Sender<Ev>,
    ev_rx: mpsc::Receiver<Ev>,
    deps: SupervisorDeps,
    ready_timeout: Duration,
    probe_timeout: Duration,
    kill_grace: Duration,
    fail_threshold: usize,
    circuit_cooldown: Duration,
    drain_timeout: Duration,
    monitor_interval: Duration,
    backoff: RestartBackoff,
    window: FailureWindow,
    state: TenantState,
    desired_spec: Option<Box<TenantLaunchSpec>>,
    active: Option<LiveGen>,
    draining: Vec<DrainingGen>,
    pending: Option<PendingLaunch>,
    /// #409: aborted attempts whose children are not yet reaped.
    /// Their leases stay held (unfenced) and every launch waits
    /// (see `launch_deferred`) until `service_dying_pending` proves
    /// each child dead — releasing earlier allowed two writers.
    dying_pending: Vec<DyingPending>,
    /// #409: a launch was requested while `dying_pending` was
    /// non-empty and deferred; the reap service re-drives it once
    /// the last dying child is reaped.
    launch_deferred: bool,
    /// Issue #401: host-wide launch admission (shared across actors
    /// on one host). `None` = uncapped.
    launch_coordinator: Option<Arc<crate::hibernate::LaunchCoordinator>>,
    /// Permit for the in-flight launch attempt, held from admission
    /// (`start_pending_launch`) until the attempt resolves (install,
    /// launch failure, or abort) — released in exactly those three
    /// places (`install_gen`, `on_launch_failed`, `abort_pending`).
    launch_permit: Option<crate::hibernate::LaunchPermit>,
    /// The attempt is queued behind the host launch cap; `on_tick`
    /// (poll cadence in `next_wake`) and `launch_notify` re-drive it.
    launch_waiting: bool,
    /// Per-actor notify registered with the launch coordinator queue.
    launch_notify: Arc<Notify>,
    seq: u64,
    cooldown_until: Option<Instant>,
    half_open: bool,
    retry_at: Option<Instant>,
    next_monitor: Instant,
    seg_dir: Option<PathBuf>,

    /// Whether at least one launch attempt already ran — the FIRST
    /// attempt uses the converge-assembled spec (its dir is already
    /// unique); only retries reassemble (T13/H2) so converge specs
    /// never orphan.
    attempted_once: bool,
    /// Consecutive switch-launch failures with an
    /// active generation — capped by `max_switch_failures`
    /// (T13/M4); reset on install or a new Apply.
    switch_fail_streak: u32,
    /// MIG-1: the desired config_digest whose switch retry budget was
    /// exhausted. `SwitchFailed` latches PER CONTENT, not per spec version:
    /// an Apply whose desired digest still equals this value keeps the
    /// latch (no infinite retries); an Apply carrying ANY different digest
    /// — including deleting the bad worker or reverting to known-good code
    /// — re-arms the switch. Cleared on successful install and when the
    /// desired digest reverts to the currently serving one.
    latched_digest: Option<String>,
    /// Retry cap from `SupervisorParams` (T13/M4).
    max_switch_failures: u32,
    /// MIG-4: workers the current desired's config-load failures were
    /// attributed to (`service worker-<id>` ∩ desired workers).
    /// Reporting only — never authorizes touching other workers.
    attributed: std::collections::BTreeSet<String>,
    /// MIG-4: workers excluded from the launch attempt by the
    /// exclusion plan (bounded per desired). Empty ⇒ full generation.
    /// Cleared when the desired digest changes.
    excluded: std::collections::BTreeSet<String>,
    /// PT1: runaway watchdog state for the ACTIVE generation —
    /// reset whenever a new generation installs (cpu_seconds and the
    /// consecutive-failure counter are per-pid).
    runaway: Option<crate::runaway::RunawayDetector>,
    /// PT1: set when the watchdog SIGKILLed the active group — the
    /// crash path turns the next relaunch into an immediate retry
    /// instead of backoff so a fresh generation takes over fast.
    /// PT1-r2: bookkeeping for a watchdog-ordered kill — enough
    /// identity to safely retry the SIGKILL (never signal a recycled
    /// pid) and a deadline after which detection resumes rather than
    /// stalling the tenant's watchdog forever.
    runaway_kill: Option<RunawayKillMark>,
    /// PT1-r2: (gen, seq, since) of the in-flight off-actor probe.
    /// One at a time — never stacks probes.
    probe_in_flight: Option<(u64, u64, Instant)>,
    probe_seq: u64,
    /// MIG-12: post-idle waitUntil grace, from
    /// `SupervisorParams::wait_until_grace`.
    wait_until_grace: Duration,
    /// MIG-12-r2: do-switch-bounded waitUntil grace, from
    /// `SupervisorParams::do_switch_wait_until_grace`.
    do_switch_wait_until_grace: Duration,
    /// #410: switch-hold budget bounding do_switch drain deadlines,
    /// from `SupervisorParams::switch_hold_budget` (`None` = off).
    switch_hold_budget: Option<Duration>,
    /// #1268: separate hard ceiling on how long the gate may hold a
    /// request, recorded on `SwitchGate` when the switch opens.
    switch_hold_hard_budget: Option<Duration>,
    /// MIG-12: monotonically increasing waitUntil-probe id —
    /// separates a stale `Ev::WuProbeResult` from the in-flight probe
    /// registered on the draining generation.
    wu_probe_seq: u64,
    /// #464: DO-usage polling cadence + scheduling state (see
    /// `SupervisorParams::do_usage_poll_interval`). The in-flight
    /// slot binds one periodic poll of the ACTIVE generation; final
    /// pre-SIGTERM probes bind per-draining-generation slots and
    /// share the seq counter.
    do_usage_poll_interval: Duration,
    next_do_usage_poll: Instant,
    do_usage_seq: u64,
    do_usage_poll_in_flight: Option<(u64, u64, Instant)>,
    /// PT1: runaway-kill streak in `fail_window` — a SECOND window,
    /// because `window` resets on every successful Ready and a
    /// kill→reinstall→serve cycle would otherwise never trip the
    /// breaker. Events here only prune by time, so N runaway kills
    /// inside the window open the circuit.
    runaway_window: crate::backoff::FailureWindow,
    /// PT1: the NEXT exit trips the breaker — set when the kill-side
    /// runaway_window reached `fail_threshold`.
    runaway_breaker_pending: bool,
    /// MIG-8: bound on one preflight subprocess (admission queue +
    /// run), from `SupervisorParams::preflight_timeout`.
    preflight_timeout: Duration,
    /// P3c-1: serialized DO switch — when `Some`, a launch is waiting
    /// for every DO-capable generation to fully exit (bounded by
    /// drain_timeout + kill_grace); elapsed lands in
    /// `of_host_do_switch_wait_seconds` on install.
    do_wait_since: Option<Instant>,
    /// MIG-11: Instant the last serialized-switch generation exited —
    /// the `exit → ready` stage anchor, consumed by `install_gen`.
    do_switch_exit_at: Option<Instant>,
    /// W1-r2: config digest already proven loadable by the pre-launch
    /// `workerd test` preflight — serialized re-entry and retry
    /// re-assembly skip the subprocess (same desired ⇒ identical
    /// rendered bytes ⇒ same verdict).
    preflight_ok_digest: Option<String>,
    /// MIG-9: the in-flight off-actor preflight, if any. While `Some`
    /// the actor still services cmds/evs; `abort_pending` flips
    /// `ctx.cancel` → the check group-kills and reaps the child.
    preflight: Option<PreflightCtx>,
    /// MIG-13: the serialized-switch prewarm — a spawned-but-
    /// uninstalled generation warming on scratch DO dirs while the
    /// old generation still serves (see `start_prewarm`).
    prewarm: Option<PrewarmCtx>,
    /// MIG-13-r2/L2: warm-generation lifetime cap, from
    /// `SupervisorParams::prewarm_ttl`.
    prewarm_ttl: Duration,
    /// MIG-13-r2/L2: prewarm already ran (or expired) for the CURRENT
    /// desired — further attempts for the same desired take the
    /// serialized path instead of parking a second warm process.
    /// Reset when an Apply carries different desired content.
    prewarm_burned: bool,
    /// MIG-9: monotonically increasing preflight id — separates a stale
    /// `Ev::PreflightDone` from the currently-registered ctx.
    preflight_seq: u64,
    /// P3c-1: tenant DO storage root — remembered across applies so a
    /// DO→none switch or tenant undeploy can still locate the dir for
    /// the `delete` lifecycle (sweep / removal).
    do_tenant_dir: Option<PathBuf>,
    /// P3c-1: `Undeploy` was received — the Stopped cleanup removes
    /// `do_tenant_dir` (delete lifecycle) instead of only gen dirs.
    undeploy: bool,
    /// P3c-2: leases acquired by `start_pending_launch`, moved into
    /// the `PendingLaunch`/`PendingGen`/`LiveGen` chain at spawn and
    /// released at every abandonment path.
    pending_do_leases: Vec<DoLeaseEntry>,
    /// P3c-2: next wall-clock deadline at which lease renewal/loss
    /// must be evaluated (fed into `next_wake`).
    do_lease_wake: Option<Instant>,
    /// Stage 4a: stall bound (`None` = watchdog off).
    do_liveness: Option<Duration>,
    /// Stage 4a: in-flight liveness probe `(gen, seq, sent)`.
    live_probe: Option<(u64, u64, Instant)>,
    live_seq: u64,
    /// Stage 4a: last proof of life for the active generation
    /// `(gen, at)`; seeded at first observation of a generation.
    live_ok: Option<(u64, Instant)>,
    /// One-shot guard for the "watchdog has no signal" warning.
    live_no_signal_warned: bool,
    /// P3c-2: every class key this actor has ever acquired — drives
    /// object-store cleanup on undeploy (leases themselves may be
    /// gone by then; the key list is the lifecycle record).
    do_class_keys: std::collections::BTreeSet<String>,
    /// RV-R53: signed deletion intents delivered by the host —
    /// `worker_id → class keys`, where the empty key `""` marks the
    /// WHOLE worker dir. The sweep destroys only tombstoned entries;
    /// everything else is retained (exclusion/eviction ≠ deletion).
    do_deletions: std::collections::BTreeMap<String, std::collections::BTreeSet<String>>,
    /// Issue #415: `(worker_id, class_key_or_empty)` → the highest
    /// desired revision at which that scope was last observed
    /// declared (empty key = the worker itself declared). Lets the
    /// actor recognise a deletion tombstone confirmed at or before
    /// that revision as superseded by a re-created worker — the
    /// plane keeps re-sending the `(worker, "")` tombstone until its
    /// cutoff, long after the new incarnation is serving.
    do_presence_rev: std::collections::BTreeMap<(String, String), u64>,
    /// DO1: departing-class final snapshots that FAILED after the
    /// writer exited — retried with exponential backoff until the
    /// baseline commits; the sweep keeps those dirs so the source
    /// copy survives a store outage.
    departing_snap_pending: std::collections::BTreeMap<(String, String), DepartingPending>,
    /// DO1-r2 P0-2a: leases of TRANSFERRED classes whose `Final`
    /// snapshot has not committed yet. The writer is dead — these
    /// are renewed like normal leases (no writer runs on them) and
    /// released ONLY when the baseline lands; an unreleased hold is
    /// what keeps the target cell from fencing into a stale restore.
    held_departing: Vec<DoLeaseEntry>,
    /// MIG-17: leases CARRIED across a serialized DO switch — the
    /// class is still desired under the SAME worker, so the
    /// just-exited generation's lease was never released. Renewed
    /// like `held_departing` (no writer runs on them) until the
    /// pending launch's placement pipeline consumes them; leftovers
    /// take the normal departing path.
    carried_leases: Vec<DoLeaseEntry>,
    /// MIG-17: `(worker, class_key)` whose carried lease failed
    /// renewal inside the carry window — the pending launch must not
    /// open the class on an unverifiable lease (fail closed); the
    /// pipeline sees `Carry::Lost` and takes the acquire-failure
    /// path.
    carried_lost: std::collections::BTreeSet<(String, String)>,
    /// MIG-17: bounded per-class placement pipeline tuning, from
    /// `SupervisorParams::do_pipeline`.
    do_pipeline: crate::do_switch_pipeline::PipeCfg,
    /// P3c-2: `class_key → next snapshot due (unix ms)`.
    do_snap_due: std::collections::BTreeMap<String, u64>,
    /// P3c-2: `class_key → last successful snapshot (unix ms)` — the
    /// age gauge's numerator.
    do_snap_ok_at: std::collections::BTreeMap<String, u64>,
    /// Issue #422: the periodic snapshot currently running off the
    /// actor (`None` = idle). Lease renewal and every other actor
    /// duty keep ticking while it runs.
    do_snap_in_flight: Option<DoSnapFlight>,
    /// Issue #422: monotone flight id binding `Ev::DoSnapDone`.
    do_snap_seq: u64,
    /// Issue #1019: the departing-class `Final` snapshot currently
    /// running off the actor (`None` = idle). Held departing leases
    /// keep renewing while it runs.
    departing_snap_in_flight: Option<DepartingSnapFlight>,
    /// Issue #1019: monotone flight id binding `Ev::DepartingSnapDone`.
    departing_snap_seq: u64,
    /// C1: this tenant's Cache API unix listener — bound once per
    /// ACTOR (data and socket survive generation switches; the cache
    /// is keyed by listener scope, so identity cannot leak). Dropped
    /// with the actor → socket unlinked + tenant key space purged.
    cache_listener: Option<crate::cache::CacheListener>,
    /// AE: same once-per-actor rule as `cache_listener` — bound on the
    /// first AE-carrying generation, kept afterwards (an AE-less
    /// generation emits no `external` service, so the socket is simply
    /// unreachable — nothing to tear down eagerly). Dropped with the
    /// actor → socket unlinked.
    ae_listener: Option<crate::ae::AeListener>,
    /// MIG-10: throttled fenced-acquire ERROR logging — the first
    /// event logs at once; repeats emit only when `next` passes, with
    /// the interval doubling to a 60 s cap (a held foreign lease used
    /// to spam one ERROR per 5 s retry for the whole TTL — ~70 s of
    /// noise on the real cluster). `(next_log_at, next_interval)`;
    /// reset when an acquire succeeds.
    fenced_log: (Option<Instant>, Duration),
    /// Scale-to-zero configuration (`None` = OFF: every hook below is
    /// inert and the actor behaves exactly as before).
    s2z: Option<crate::hibernate::ScaleToZero>,
    /// When the active generation was installed (residency anchor for
    /// the idle policy).
    ready_since: Instant,
    /// Earliest instant of the next idle evaluation.
    hib_next_eval: Instant,
    /// Backoff for consecutive non-traffic hibernation aborts.
    hib_backoff: crate::hibernate::HibernateRetryBackoff,
    /// The in-progress hibernation attempt, if any.
    hib: Option<HibAttempt>,
    /// The wake this actor is currently serving, if any.
    wake_run: Option<WakeRun>,
    /// Monotone id of waitUntil pre-commit probes.
    hib_probe_seq: u64,
    /// Stage-4 auto-policy state (adaptive window + wake budget).
    /// Lazily built from `s2z.auto` at the first idle evaluation so a
    /// config landing after boot still takes effect.
    auto_state: Option<crate::hibernate::AutoState>,
    /// Max-sleep deadline for the current hibernation (`s2z.max_sleep`
    /// armed at commit); the tick fires a `MaxSleep` self-wake at it.
    sleep_until: Option<Instant>,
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
struct HibAttempt {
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
struct WakeRun {
    /// Flight id (idempotency key).
    flight: u64,
    /// Trigger kind (bounds the launch retry budget).
    source: crate::hibernate::WakeSourceKind,
    /// Flight start — anchors the deadline.
    started: Instant,
    deadline: Instant,
    /// Launch attempts made so far (bounded by the source's budget).
    attempt: u32,
    /// Coordinator slot, held for the whole launch.
    permit: Option<crate::hibernate::WakePermit>,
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
    async fn run(mut self) {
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
    fn next_backoff_delay(&mut self) -> Duration {
        let ceiling_ms = self.backoff.ceiling().as_millis().min(u64::MAX as u128) as u64;
        let draw = (self.deps.jitter)(ceiling_ms);
        self.backoff.next_delay(draw)
    }

    /// Issue #401: host-wide launch admission. `true` = the caller
    /// may proceed with the launch attempt (permit held in
    /// `launch_permit`, or already admitted via a wake permit, or no
    /// coordinator configured). `false` = queued behind the cap; the
    /// attempt retries from `on_tick`/`launch_notify`.
    fn admit_launch(&mut self) -> bool {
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
    fn drive_queued_launch(&mut self) {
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

    fn on_cmd(&mut self, cmd: SupervisorCmd) {
        match cmd {
            SupervisorCmd::Apply(spec) => self.on_apply(*spec),
            SupervisorCmd::Stop => self.begin_drain(false),
            SupervisorCmd::Undeploy => self.begin_drain(true),
            SupervisorCmd::Deletions(list) => self.on_deletions(list),
        }
    }

    // ---- issue #415: re-created-worker tombstone guard ----

    /// Whether `spec` declares `worker_id` (an endpoint, or a DO
    /// worker-classes entry — test specs may carry either alone).
    fn spec_declares_worker(spec: &TenantLaunchSpec, worker_id: &str) -> bool {
        spec.worker_endpoints.contains_key(worker_id)
            || spec
                .do_storage
                .as_ref()
                .is_some_and(|d| d.worker_classes.contains_key(worker_id))
    }

    /// Whether `spec` declares class `key` for `worker_id`.
    fn spec_declares_class(spec: &TenantLaunchSpec, worker_id: &str, key: &str) -> bool {
        spec.do_storage
            .as_ref()
            .and_then(|d| d.worker_classes.get(worker_id))
            .is_some_and(|keys| keys.iter().any(|k| k == key))
    }

    /// The desired and serving specs, in that order — the union is
    /// the keep set a tombstone must never purge: desired alone
    /// would orphan a class a failed switch still serves from, and
    /// serving alone would purge a class the pending generation has
    /// just declared (its dirs are assembled before it installs).
    fn keep_specs(&self) -> [Option<&TenantLaunchSpec>; 2] {
        [
            self.desired_spec.as_deref(),
            self.active.as_ref().map(|g| g.spec.as_ref()),
        ]
    }

    fn worker_declared(&self, worker_id: &str) -> bool {
        self.keep_specs()
            .into_iter()
            .flatten()
            .any(|s| Self::spec_declares_worker(s, worker_id))
    }

    fn class_declared(&self, worker_id: &str, key: &str) -> bool {
        self.keep_specs()
            .into_iter()
            .flatten()
            .any(|s| Self::spec_declares_class(s, worker_id, key))
    }

    fn declared_classes(&self, worker_id: &str) -> std::collections::BTreeSet<String> {
        let mut out = std::collections::BTreeSet::new();
        for spec in self.keep_specs().into_iter().flatten() {
            if let Some(keys) = spec
                .do_storage
                .as_ref()
                .and_then(|d| d.worker_classes.get(worker_id))
            {
                out.extend(keys.iter().cloned());
            }
        }
        out
    }

    /// Record the highest observed desired revision per declared
    /// scope from `spec` (its relaunch context carries the revision;
    /// specs without one — direct test fixtures — simply do not
    /// extend the map, and the keep-set checks still apply).
    fn record_presence(
        map: &mut std::collections::BTreeMap<(String, String), u64>,
        spec: &TenantLaunchSpec,
    ) {
        let Some(revision) = spec.relaunch.as_ref().map(|r| r.revision) else {
            return;
        };
        if revision == 0 {
            return;
        }
        let bump = |map: &mut std::collections::BTreeMap<(String, String), u64>,
                    key: (String, String)| {
            let entry = map.entry(key).or_insert(0);
            *entry = (*entry).max(revision);
        };
        let mut workers: std::collections::BTreeSet<&str> =
            spec.worker_endpoints.keys().map(|s| s.as_str()).collect();
        if let Some(d) = &spec.do_storage {
            workers.extend(d.worker_classes.keys().map(|s| s.as_str()));
            for (worker, keys) in &d.worker_classes {
                for key in keys {
                    bump(map, (worker.clone(), key.clone()));
                }
            }
        }
        for worker in workers {
            bump(map, (worker.to_string(), String::new()));
        }
    }

    /// A tombstone confirmed at or before the last revision at
    /// which its scope was observed declared predates the current
    /// incarnation of that worker/class — superseded.
    fn deletion_superseded(&self, worker_id: &str, key: &str, revision: u64) -> bool {
        self.do_presence_rev
            .get(&(worker_id.to_string(), key.to_string()))
            .is_some_and(|present| revision <= *present)
    }

    /// Prune recorded tombstones a re-declared worker/class has
    /// superseded: the blanket `""` licence for any currently
    /// declared worker, and any class key currently declared. A
    /// worker that merely left the spec keeps its recorded
    /// entries — pruning must never resurrect a genuine deletion
    /// recorded while the worker was absent.
    fn prune_superseded_deletions(&mut self) {
        if self.do_deletions.is_empty() {
            return;
        }
        let mut workers = std::collections::BTreeSet::new();
        for spec in self.keep_specs().into_iter().flatten() {
            workers.extend(spec.worker_endpoints.keys().cloned());
            if let Some(d) = &spec.do_storage {
                workers.extend(d.worker_classes.keys().cloned());
            }
        }
        for worker in &workers {
            let keep = self.declared_classes(worker);
            if let Some(set) = self.do_deletions.get_mut(worker) {
                set.remove("");
                for key in &keep {
                    set.remove(key);
                }
            }
        }
        self.do_deletions.retain(|_, set| !set.is_empty());
    }

    /// Every 64-hex class-dir name currently under the worker's
    /// DO dir (empty when the tenant dir is unknown or unreadable).
    fn worker_class_dirs(&self, worker_id: &str) -> Vec<String> {
        if !crate::wf_delete::is_single_component(worker_id) {
            tracing::warn!(
                worker = worker_id,
                "refusing class scan for a non-component worker id"
            );
            return Vec::new();
        }
        let Some(dir) = &self.do_tenant_dir else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if let Ok(entries) = std::fs::read_dir(dir.join(worker_id)) {
            for e in entries.flatten() {
                let n = e.file_name();
                if let Some(k) = n.to_str() {
                    if k.len() == 64 && k.bytes().all(|b| b.is_ascii_hexdigit()) {
                        out.push(k.to_string());
                    }
                }
            }
        }
        out
    }

    /// RV-R53 + issue #415: merge the signed tombstone set and
    /// queue object-store purges — except for scopes a re-created
    /// worker has superseded. `workerId` is `team:name`, reused
    /// when a worker is deleted and created again, and the plane
    /// keeps re-sending the `(worker, "")` tombstone until its
    /// cutoff; without the keep-set/revision guard the new
    /// incarnation's class would lose its snapshots, WAL and
    /// placement record to the durable purge. Tombstones for
    /// scopes NOT currently declared keep the RV-R53 union
    /// semantics (a later revision dropping an entry must not
    /// resurrect already-confirmed-deleted state).
    fn on_deletions(&mut self, list: Vec<DoDeletion>) {
        for d in list {
            match &d.class_key {
                Some(key) => {
                    if self.class_declared(&d.worker_id, key)
                        || self.deletion_superseded(&d.worker_id, key, d.revision)
                    {
                        tracing::info!(
                            tenant = %self.tenant_id,
                            worker = %d.worker_id,
                            class = %key,
                            revision = d.revision,
                            "ignoring superseded class tombstone — scope declared again"
                        );
                        if let Some(set) = self.do_deletions.get_mut(&d.worker_id) {
                            set.remove(key);
                        }
                        if self
                            .do_deletions
                            .get(&d.worker_id)
                            .is_some_and(|s| s.is_empty())
                        {
                            self.do_deletions.remove(&d.worker_id);
                        }
                        continue;
                    }
                    self.do_deletions
                        .entry(d.worker_id.clone())
                        .or_default()
                        .insert(key.clone());
                    if let Some(purge) = &self.deps.purge {
                        purge.queue(&self.tenant_id, &d.worker_id, key);
                    }
                }
                None => {
                    if self.worker_declared(&d.worker_id) {
                        // Stale whole-worker tombstone for the
                        // re-created worker: expand it to the
                        // concrete class dirs present NOW, minus
                        // the keep set — the previous incarnation's
                        // classes are still purged, the current
                        // ones never are, and no blanket `""`
                        // licence is retained for a later spec drop
                        // to (mis)use.
                        tracing::info!(
                            tenant = %self.tenant_id,
                            worker = %d.worker_id,
                            revision = d.revision,
                            "whole-worker tombstone for a declared worker — purging only non-declared class dirs"
                        );
                        for k in self.worker_class_dirs(&d.worker_id) {
                            if self.class_declared(&d.worker_id, &k) {
                                continue;
                            }
                            self.do_deletions
                                .entry(d.worker_id.clone())
                                .or_default()
                                .insert(k.clone());
                            if let Some(purge) = &self.deps.purge {
                                purge.queue(&self.tenant_id, &d.worker_id, &k);
                            }
                        }
                        self.prune_superseded_deletions();
                    } else if self.deletion_superseded(&d.worker_id, "", d.revision) {
                        tracing::info!(
                            tenant = %self.tenant_id,
                            worker = %d.worker_id,
                            revision = d.revision,
                            "ignoring superseded whole-worker tombstone — worker declared again after it"
                        );
                    } else {
                        // Genuine whole-worker deletion: retain the
                        // blanket licence and queue object cleanup
                        // for every class dir present now.
                        self.do_deletions
                            .entry(d.worker_id.clone())
                            .or_default()
                            .insert(String::new());
                        if let Some(purge) = &self.deps.purge {
                            for k in self.worker_class_dirs(&d.worker_id) {
                                purge.queue(&self.tenant_id, &d.worker_id, &k);
                            }
                        }
                    }
                }
            }
        }
        self.maybe_sweep_do_dirs();
    }

    fn on_apply(&mut self, spec: TenantLaunchSpec) {
        if matches!(self.state, TenantState::Draining | TenantState::Stopped) {
            tracing::warn!(tenant = %self.tenant_id, "ignoring apply while draining/stopped");
            return;
        }
        // A new generation must be re-scanned before DO sleep is allowed.
        self.runtime.clear_alarm_gate();
        let digest = spec.config_digest.clone();
        // MIG-4: exclusions + stderr attributions are keyed to ONE
        // desired content — a different digest (fix, revert, worker
        // deletion) re-derives them from scratch.
        if self
            .desired_spec
            .as_ref()
            .is_some_and(|s| s.config_digest != digest)
        {
            self.excluded.clear();
            self.attributed.clear();
            self.runtime.set_excluded_workers(Vec::new());
            self.runtime.set_attributed_workers(Vec::new());
            // L2: a new desired earns a fresh prewarm attempt — the
            // burn flag only suppresses repeats of the SAME content.
            self.prewarm_burned = false;
        }
        // P3c-1: remember the tenant DO dir across applies — a later
        // DO→none spec or tenant undeploy still needs it for the
        // delete lifecycle.
        // P3c-2-r1: the desired DO declaration is the admin path's
        // trusted lookup source — publish BEFORE the launch attempt
        // so a resolve can't observe a stale view.
        self.runtime
            .set_do_storage_view(spec.do_storage.as_ref().map(|d| DoStorageView {
                tenant_dir: d.tenant_dir.clone(),
                worker_classes: d.worker_classes.clone(),
            }));
        if let Some(d) = &spec.do_storage {
            self.do_tenant_dir = Some(d.tenant_dir.clone());
        }
        // Issue #415: note this desired revision's declared scopes
        // BEFORE the switch, then prune tombstones the new desired
        // supersedes — a worker/class declared again after its
        // deletion was confirmed is a new incarnation, and the old
        // tombstone must not authorise purging it later.
        Self::record_presence(&mut self.do_presence_rev, &spec);
        self.desired_spec = Some(Box::new(spec));
        self.prune_superseded_deletions();
        // Scale-to-zero: a redeploy cancels a hibernation in progress
        // (the Ready logic below then switches normally) and re-arms
        // the idle evaluation — structural blocks are per-content.
        if self.state == TenantState::Hibernating {
            self.abort_hibernate("apply");
        }
        self.hib_next_eval = Instant::now();
        self.hib_backoff.reset();
        match self.state {
            TenantState::Hibernated => {
                // Lazy: no process runs, so nothing to switch — the
                // next wake launches the newest desired. The Apply's
                // freshly assembled dir is unspent again.
                self.attempted_once = false;
            }
            TenantState::Waking => {
                // Restart the in-flight wake launch against the newest
                // desired (same shape as the Starting arm).
                self.abort_pending();
                self.attempted_once = false;
                self.start_pending_launch(false);
            }
            TenantState::Hibernating => {
                // abort_hibernate always leaves Ready; defensive only.
            }
            TenantState::Ready | TenantState::SwitchFailed => {
                if self
                    .active
                    .as_ref()
                    .is_some_and(|g| g.spec.config_digest == digest)
                {
                    // Already serving this exact config — drop any stale
                    // switch in flight.
                    self.abort_pending();
                    if self.state == TenantState::SwitchFailed {
                        // MIG-1: desired reverted to the serving spec —
                        // release the latch; no switch is needed at all.
                        self.switch_fail_streak = 0;
                        self.latched_digest = None;
                        self.transit(Transition::Ready);
                    }
                    return;
                }
                self.abort_pending();
                if self.state == TenantState::SwitchFailed
                    && self.latched_digest.as_deref() == Some(digest.as_str())
                {
                    // MIG-1: the desired content is the exact digest that
                    // already exhausted the switch retry budget — keep the
                    // latch; do not burn a workerd spawn per re-publish of
                    // identical bytes.
                    self.switch_fail_streak = 0;
                    return;
                }
                // A new Apply carrying DIFFERENT desired content re-arms a
                // SwitchFailed tenant — the retry budget is per-content,
                // not per-tenant-lifetime.
                self.switch_fail_streak = 0;
                self.start_pending_launch(false);
            }
            TenantState::Starting => {
                self.abort_pending();
                self.start_pending_launch(true);
            }
            TenantState::Crashed | TenantState::CircuitOpen => {
                // The scheduled retry / half-open attempt picks up the
                // newest spec.
            }
            TenantState::Draining | TenantState::Stopped => {}
        }
    }

    // ---- events ----

    fn on_ev(&mut self, ev: Ev) {
        match ev {
            Ev::Launched { seq, result } => self.on_launched(seq, result),
            Ev::Exited { id } => self.on_exited(id),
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

    fn on_launched(&mut self, seq: u64, result: Result<PendingGen, SpawnFailure>) {
        let pending = if self.pending.as_ref().is_some_and(|p| p.seq == seq) {
            self.pending.take()
        } else {
            None
        };
        let launched_for = pending
            .as_ref()
            .map(|p| p.desired_digest.clone())
            .unwrap_or_default();
        if pending.as_ref().is_some_and(|p| p.prewarm_swap) {
            self.runtime.switch_gate.finish_swap_stage(Instant::now());
        }
        match result {
            Ok(mut gen) => {
                let Some(p) = pending else {
                    // Superseded attempt that still completed — kill.
                    self.kill_uninstalled(gen);
                    return;
                };
                // P3c-2/W1-r4: the pre-spawn leases ride the pending
                // launch — hand them to the generation so renew/kill
                // -on-loss and the drain-exit release see them. They
                // used to be dropped here with `p`, leaving every
                // LiveGen leaseless: no renewals → the object record
                // expired at TTL under a still-writing gen (dual-write
                // window), and restarts fenced the full leaseMs.
                gen.leases = p.leases;
                self.install_gen(gen, &launched_for);
            }
            Err(failure) => {
                let Some(p) = pending else {
                    return; // stale failure, ignored
                };
                // The attempt is dead — release its leases now rather
                // than letting the retry's acquire fence on the TTL.
                Self::release_leases(&*self.deps.placement, &self.tenant_id, &p.leases);
                if p.prewarm_swap {
                    // MIG-13-r3: a failed swap IS the prewarm
                    // episode's failure — count it and retire the
                    // spent gen dir (`prewarm_burned` was set when the
                    // warm generation was consumed, so the retry is
                    // already on the serialized path).
                    crate::metrics::registry().inc(
                        "of_host_prewarm_total",
                        &[("tenant", &self.tenant_id), ("outcome", "failed")],
                        1.0,
                    );
                    self.retire_prewarm_dir(&p.work_dir);
                }
                self.on_launch_failed(failure);
            }
        }
    }

    /// MIG-13: spawn the incoming generation NOW — on the prewarm
    /// twin config (every `disk` service at scratch, `of-switch`
    /// marker stripped) under `--watch` — while the old generation
    /// keeps serving. `Ev::PrewarmDone` re-drives the launch. Any
    /// prep failure degrades to the classic serialized launch:
    /// prewarm is an optimization, never a correctness dependency.
    fn start_prewarm(
        &mut self,
        attempt: &TenantLaunchSpec,
        desired: &TenantLaunchSpec,
    ) -> Result<(), String> {
        if attempt.config_path.file_name().and_then(|n| n.to_str()) != Some("config.capnp") {
            return Err("non-assembled spec".into());
        }
        // L3: the optional admission hook may refuse the second
        // process — prewarm is an optimization, never a dependency.
        if let Some(adm) = &self.deps.prewarm_admission {
            if !adm.admit_prewarm(attempt) {
                return Err("prewarm admission refused".into());
            }
        }
        let text = std::fs::read_to_string(&attempt.config_path)
            .map_err(|e| format!("config read: {e}"))?;
        let scratch = attempt.work_dir.join("prewarm-disks");
        let (variant, marker) = of_config::check::prewarm_variant(&text, &scratch)
            .map_err(|e| format!("prewarm variant: {e}"))?;
        if attempt.do_storage.is_some() && !marker {
            // A render without the waitUntil probe socket carries no
            // marker (MIG-13-r2) — the swap can never prove reload
            // completion, so the serialized path owns the switch.
            return Err("config lacks the of-switch marker".into());
        }
        // H1: the warm process runs as the tenant uid under isolation
        // — the scratch disk dirs and the live config must be
        // reachable by it (same ownership/mode logic as an assembled
        // generation dir), and the secret-bearing config lands 0600
        // via the shared atomic writer, tmp-in-dir + rename.
        crate::assemble::chown_gen_dir(&scratch, attempt.isolation)
            .map_err(|e| format!("prewarm scratch: {e}"))?;
        if let Ok(entries) = std::fs::read_dir(&scratch) {
            for e in entries.flatten() {
                if e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                    crate::assemble::chown_gen_dir(&e.path(), attempt.isolation)
                        .map_err(|e| format!("prewarm scratch: {e}"))?;
                }
            }
        }
        let live_config = attempt.work_dir.join("config.live.capnp");
        of_securefs::atomic_write(&live_config, variant.as_bytes(), 0o600)
            .map_err(|e| format!("live config write: {e}"))?;
        crate::assemble::chown_isolated(&live_config, attempt.isolation)
            .map_err(|e| format!("live config chown: {e}"))?;
        let mut spec = attempt.clone();
        spec.config_path = live_config.clone();
        spec.extra_args.push("--watch".to_string());
        self.seq += 1;
        let seq = self.seq;
        let ev_tx = self.ev_tx.clone();
        let launcher = self.deps.launcher.clone();
        let probe = (self.deps.probe_factory)();
        let ready_timeout = self.ready_timeout;
        let probe_timeout = self.probe_timeout;
        let kill_grace = self.kill_grace;
        let work_dir = spec.work_dir.clone();
        let child_pid = Arc::new(AtomicU32::new(0));
        let task_pid = child_pid.clone();
        let task = tokio::spawn(async move {
            let result = launch_one(
                seq,
                Box::new(spec),
                launcher,
                probe,
                ready_timeout,
                probe_timeout,
                kill_grace,
                task_pid,
            )
            .await;
            let _ = ev_tx.send(Ev::PrewarmDone { seq, result }).await;
        });
        self.prewarm = Some(PrewarmCtx {
            seq,
            attempt: Box::new(attempt.clone()),
            desired: Box::new(desired.clone()),
            task: Some(task),
            warm: None,
            live_config,
            work_dir,
            child_pid,
            started_at: Instant::now(),
            expires_at: Instant::now() + self.prewarm_ttl,
        });
        Ok(())
    }

    /// MIG-13: the prewarmed generation's spawn+ready verdict landed.
    /// Success arms the warm generation and re-drives the serialized
    /// switch — the gate/drain begins only now. Failure aborts the
    /// switch WITHOUT touching the old generation: requests were
    /// never held and the old writer still serves — strictly safer
    /// than the classic path, which learned the same verdict only
    /// after the old generation was dead.
    fn on_prewarm_done(&mut self, seq: u64, result: Result<PendingGen, SpawnFailure>) {
        if !self.prewarm.as_ref().is_some_and(|c| c.seq == seq) {
            // Stale/superseded attempt — a late Ok gen dies on its
            // own kill-on-drop guard; a live newer ctx is untouched.
            return;
        }
        let mut ctx = self.prewarm.take().expect("seq checked above");
        ctx.task = None;
        let elapsed = ctx.started_at.elapsed().as_secs_f64();
        crate::metrics::registry().observe(
            "of_host_prewarm_seconds",
            &[("tenant", &self.tenant_id)],
            elapsed,
        );
        match result {
            Ok(gen) => {
                crate::metrics::registry().inc(
                    "of_host_prewarm_total",
                    &[("tenant", &self.tenant_id), ("outcome", "ok")],
                    1.0,
                );
                // Module-warm fan-out: one aggregate waitUntil probe
                // compiles every wrapped worker's module graph inside
                // the warm process — DO classes included — without
                // running tenant fetch handlers or touching storage.
                // Best effort: a miss only moves compile cost back
                // onto the first real request.
                if let Some(endpoint) = gen.spec.waituntil_endpoint.clone() {
                    let tenant = self.tenant_id.clone();
                    let budget = self.probe_timeout;
                    tokio::spawn(async move {
                        let hit = tokio::task::spawn_blocking(move || {
                            wu_pending_probe(&endpoint, budget)
                        })
                        .await
                        .ok()
                        .flatten();
                        crate::metrics::registry().inc(
                            "of_host_prewarm_warmup_total",
                            &[
                                ("tenant", &tenant),
                                ("outcome", if hit.is_some() { "ok" } else { "failed" }),
                            ],
                            1.0,
                        );
                    });
                }
                let early = self.prewarm_early_maps(&gen);
                let swap_needed = ctx.attempt.do_storage.is_some();
                let attempt = ctx.attempt.clone();
                let desired = ctx.desired.clone();
                ctx.warm = Some(WarmGen {
                    swap_needed,
                    gen,
                    early,
                    warmed_at: Instant::now(),
                });
                self.prewarm = Some(ctx);
                self.launch_after_preflight(attempt, &desired);
            }
            Err(failure) => {
                crate::metrics::registry().inc(
                    "of_host_prewarm_total",
                    &[("tenant", &self.tenant_id), ("outcome", "failed")],
                    1.0,
                );
                tracing::warn!(
                    tenant = %self.tenant_id,
                    reason = failure.reason,
                    detail = ?failure.detail,
                    "do switch prewarm failed; old generation keeps serving"
                );
                // MIG-13-r3: a failed prewarm episode burns the flag —
                // the same desired's retries take the serialized path
                // end-to-end instead of re-warming every attempt — and
                // its spent gen dir is retired deterministically.
                self.prewarm_burned = true;
                self.retire_prewarm_dir(&ctx.work_dir);
                // M1-r2: ONE failure path — the classic switch-failure
                // handler owns attribution, the worker-exclusion step,
                // the switch-fail streak/latch, and the active=None
                // circuit accounting. A bespoke path here skipped
                // exclusion of a bad worker and reported inconsistent
                // state when the active generation had already exited.
                self.on_launch_failed(failure);
            }
        }
    }

    /// MIG-13: route sets for workers that cannot reach DO storage
    /// through the binding graph. They flip to the warm generation at
    /// gate-begin — the old writer still drains — and join the hold
    /// set only for the reload itself, which tears in-flight service
    /// instances down.
    fn prewarm_early_maps(&self, gen: &PendingGen) -> EarlyFlip {
        let Some(relaunch) = gen.spec.relaunch.as_ref() else {
            return EarlyFlip::default();
        };
        let tainted = do_tainted_workers(&relaunch.tenant);
        let notify = self.runtime.drain_notify.clone();
        let mk = |eps: &BTreeMap<String, WorkerEndpoint>| {
            Arc::new(
                eps.iter()
                    .filter(|(id, _)| !tainted.contains(id.as_str()))
                    .map(|(id, ep)| {
                        (
                            id.clone(),
                            Arc::new(EndpointSlot {
                                endpoint: ep.clone(),
                                regular_in_flight: AtomicUsize::new(0),
                                upgraded_in_flight: AtomicUsize::new(0),
                                upgraded_close: Arc::new(UpgradedCloseSignal::new()),
                                closed: AtomicBool::new(false),
                                drain_notify: notify.clone(),
                            }),
                        )
                    })
                    .collect::<BTreeMap<_, _>>(),
            )
        };
        EarlyFlip {
            routing: mk(&gen.endpoints),
            qconsumer: mk(&gen.qconsumer_endpoints),
            wfops: mk(&gen.wfops_endpoints),
            cron: mk(&gen.cron_endpoints),
            wfop_tokens: gen
                .spec
                .wfop_tokens
                .iter()
                .filter(|(id, _)| !tainted.contains(id.as_str()))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        }
    }

    /// #1268: close the serialized-switch gate and emit ONE structured
    /// summary line for the window: total gap, per-stage durations,
    /// and held/rejected request counts. Calling it when no window was
    /// opened is just an idempotent `gate.end()`.
    fn end_switch_window(&mut self, outcome: &'static str) {
        self.runtime.switch_gate.end();
        let Some(summary) = self.runtime.switch_gate.take_summary() else {
            return;
        };
        let stage_ms = |stage: &'static str| -> u64 {
            summary
                .stages
                .get(stage)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0)
        };
        tracing::info!(
            tenant = %self.tenant_id,
            outcome,
            total_ms = summary.total.as_millis() as u64,
            drain_ms = stage_ms("drain_to_sigterm"),
            waituntil_ms = stage_ms("waituntil_wait"),
            sigterm_to_exit_ms = stage_ms("sigterm_to_exit"),
            placement_ms = stage_ms("placement"),
            swap_ms = stage_ms("swap"),
            exit_to_ready_ms = stage_ms("exit_to_ready"),
            held_requests = summary.held,
            rejected_timeout = summary.rejected_timeout,
            rejected_capacity = summary.rejected_capacity,
            "serialized DO switch summary"
        );
    }

    fn install_gen(&mut self, gen: PendingGen, launched_for: &str) {
        // Issue #401: the attempt resolved (installed below, or
        // killed as unwanted) — free its launch slot either way.
        self.release_launch_permit();
        // Wanted iff the CURRENT desired still equals the desired this
        // attempt was launched for — a retry's reassembled spec may
        // carry a different stamp than `desired_spec` (T13/H2).
        let wanted = !matches!(self.state, TenantState::Draining | TenantState::Stopped)
            && self
                .desired_spec
                .as_ref()
                .is_some_and(|s| s.config_digest == launched_for);
        if !wanted {
            self.kill_uninstalled(gen);
            return;
        }
        let notify = self.runtime.drain_notify.clone();
        let mk_slots =
            |eps: &BTreeMap<String, WorkerEndpoint>| -> BTreeMap<String, Arc<EndpointSlot>> {
                eps.iter()
                    .map(|(worker, endpoint)| {
                        (
                            worker.clone(),
                            Arc::new(EndpointSlot {
                                endpoint: endpoint.clone(),
                                regular_in_flight: AtomicUsize::new(0),
                                upgraded_in_flight: AtomicUsize::new(0),
                                upgraded_close: Arc::new(UpgradedCloseSignal::new()),
                                closed: AtomicBool::new(false),
                                drain_notify: notify.clone(),
                            }),
                        )
                    })
                    .collect()
            };
        let qconsumer_slots = Arc::new(mk_slots(&gen.qconsumer_endpoints));
        let wfops_slots = Arc::new(mk_slots(&gen.wfops_endpoints));
        let cron_slots = Arc::new(mk_slots(&gen.cron_endpoints));
        let slots: BTreeMap<String, Arc<EndpointSlot>> = mk_slots(&gen.endpoints);
        let slots = Arc::new(slots);
        let watcher = spawn_exit_watcher(self.seq, gen.child, self.ev_tx.clone());
        let work_dir = gen.spec.work_dir.clone();
        let live = LiveGen {
            id: self.seq,
            pid: gen.pid,
            spec: gen.spec,
            slots,
            qconsumer_slots,
            wfops_slots,
            cron_slots,
            watcher,
            _control: gen.control,
            work_dir,
            leases: gen.leases,
            do_usage: gen.do_usage,
        };
        let had_old = self.active.is_some();
        // #433: publish the new routes BEFORE the old generation's slots
        // close. The pre-fix order drained first, leaving a window where
        // ingest resolved the still-published old map to a closed slot
        // (`Hit(closed)`) and answered 503 after two attempts.
        let old = self.active.take();
        // Atomic route swap AFTER the new generation proved ready — no
        // gap where requests hit a dead process.
        self.runtime.routing.store(live.slots.clone());
        self.runtime
            .qconsumer_routing
            .store(live.qconsumer_slots.clone());
        self.runtime.wfops_routing.store(live.wfops_slots.clone());
        self.runtime
            .wfop_token_routing
            .store(std::sync::Arc::new(live.spec.wfop_tokens.clone()));
        self.runtime.cron_routing.store(live.cron_slots.clone());
        if self.seg_dir.is_none() {
            self.seg_dir = live.work_dir.parent().map(|p| p.to_path_buf());
        }
        // MIG-11-r2: the serving marker goes up only AFTER the full
        // route map is published — a resolver that misses between the
        // store and this flag still sees `serving == false` and
        // reports not-ready rather than a false "not declared" 404.
        self.runtime.set_serving(true);
        // #1268: record the exit→ready stage before the summary line.
        if let Some(t) = self.do_switch_exit_at {
            self.runtime
                .switch_gate
                .record_stage("exit_to_ready", t.elapsed());
        }
        // W4-r2: routes are live — release held requests now, not at
        // the end of install bookkeeping.
        self.end_switch_window("ok");
        self.runtime
            .set_serving_digest(live.spec.config_digest.clone());
        self.runtime.mark_served();
        self.runtime.set_active_pid(live.pid);
        // MIG-4: publish which desired workers this generation does
        // NOT serve (empty for a full generation) — readyz reports
        // them as `config-load` tenant failures. Attribution clears:
        // the exclusions carry the reporting from here.
        self.runtime
            .set_excluded_workers(self.excluded.iter().cloned().collect());
        self.attributed.clear();
        self.runtime.set_attributed_workers(Vec::new());
        // #433 test seam: the new maps are live and the gate is closed,
        // but the old generation has not drained yet. A resolver here
        // must hit the new generation, never a closed old slot.
        if let Some(hook) = self
            .runtime
            .install_swap_hook
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            hook(&self.runtime);
        }
        if let Some(old) = old {
            self.enter_draining(old, Instant::now(), false);
        }
        self.active = Some(live);
        // PT1: new process, new detector — cpu_prev and failure
        // streaks never carry across generation switches. PT1-r2: a
        // stale in-flight probe must not carry either (its result is
        // gen-tagged and ignored, but the flag must not block probes
        // for the new generation).
        self.runaway = None;
        self.runaway_kill = None;
        self.probe_in_flight = None;
        self.runtime.stats.readies.fetch_add(1, Ordering::Relaxed);
        // B12 instance metrics.
        let r = crate::metrics::registry();
        r.inc(
            "of_host_launches_total",
            &[("outcome", "ready"), ("reason", "none")],
            1.0,
        );
        if had_old {
            self.runtime.stats.switch_ok.fetch_add(1, Ordering::Relaxed);
            r.inc(
                "of_host_generation_switches_total",
                &[("outcome", "ok")],
                1.0,
            );
        }
        // P3c-1: serialized DO switch completed — account the bounded
        // wait + bump the switch counter (`had_old` is false here
        // because the old generation was drained pre-launch).
        if let Some(since) = self.do_wait_since.take() {
            self.runtime.stats.switch_ok.fetch_add(1, Ordering::Relaxed);
            r.inc(
                "of_host_generation_switches_total",
                &[("outcome", "ok")],
                1.0,
            );
            let waited = since.elapsed().as_secs_f64();
            r.observe(
                "of_host_do_switch_wait_seconds",
                &[("tenant", &self.tenant_id)],
                waited,
            );
            // MIG-11: last serialized-switch stage — old writer's exit
            // → new generation installed-and-serving.
            if let Some(t) = self.do_switch_exit_at.take() {
                r.observe(
                    "of_host_do_switch_stage_seconds",
                    &[("tenant", &self.tenant_id), ("stage", "exit_to_ready")],
                    t.elapsed().as_secs_f64(),
                );
            }
        }
        self.maybe_sweep_do_dirs();
        self.window.reset();
        self.backoff.reset();
        self.switch_fail_streak = 0;
        self.latched_digest = None;
        self.half_open = false;
        self.cooldown_until = None;
        self.retry_at = None;
        self.runtime.set_last_error(None);
        self.sweep_gen_dirs();
        if self.state != TenantState::Ready {
            self.transit(Transition::Ready);
        }
        // Issue #411: a generation that was switching is now the serving
        // one — let the converge loop publish the routes it held back.
        // Only after the Ready transition: `routes_ready` requires
        // `Ready`, and a wake consumed while the state is still `Starting`
        // would leave a cold-start tenant's routes withheld until the
        // next reload tick.
        self.runtime.notify_route_wake();
        // Scale-to-zero: residency anchor for the idle policy, and the
        // wake (if this install ended one) resolves only now — routes
        // are published and the state is Ready, so a waiter that
        // resumes resolves a serving generation.
        self.ready_since = Instant::now();
        self.hib_next_eval = Instant::now();
        self.hib_backoff.reset();
        // #464: fold this generation's probe counters on the next
        // tick (the tracker baseline is zero, so counts accrued
        // pre-install — early-flip warm traffic — fold in full),
        // then on the periodic poll cadence.
        if self
            .active
            .as_ref()
            .is_some_and(|g| g.spec.waituntil_endpoint.is_some() && g.spec.do_storage.is_some())
        {
            self.next_do_usage_poll = Instant::now();
        }
        self.finish_wake_ok();
        tracing::info!(
            tenant = %self.tenant_id,
            gen = self.seq,
            pid = self.active.as_ref().map(|g| g.pid).unwrap_or(0),
            "generation installed"
        );
    }

    /// Terminate a generation that never got installed (stale apply or
    /// drain during launch).
    fn kill_uninstalled(&mut self, mut gen: PendingGen) {
        // #409: the leases this gen acquired fence only AFTER the
        // terminate below reaps the child (`terminate_child` waits
        // the SIGKILL reaping) — fencing up front let a successor
        // acquire the class dirs while this writer was still dying
        // through its SIGTERM grace (two writers).
        let leases = std::mem::take(&mut gen.leases);
        let placement = self.deps.placement.clone();
        let tenant = self.tenant_id.clone();
        let pid = gen.pid;
        let work_dir = gen.spec.work_dir.clone();
        let kill_grace = self.kill_grace;
        tokio::spawn(async move {
            terminate_child(&mut gen.child.inner, pid, kill_grace).await;
            Self::release_leases(&*placement, &tenant, &leases);
            let _ = std::fs::remove_dir_all(&work_dir);
        });
    }

    /// T13/H2: is `dir` still needed by anything live or about to
    /// launch? Generation dirs are per-attempt, so cleanup must never
    /// remove a directory a surviving generation or in-flight launch
    /// still references (e.g. the no-assembler identical-spec retry).
    fn dir_referenced(&self, dir: &std::path::Path) -> bool {
        let desired_reuses = self.deps.assembler.is_none()
            && self
                .desired_spec
                .as_ref()
                .is_some_and(|s| s.work_dir == dir);
        desired_reuses
            || self.active.as_ref().is_some_and(|g| g.work_dir == dir)
            || self.pending.as_ref().is_some_and(|p| p.work_dir == dir)
            || self.prewarm.as_ref().is_some_and(|p| p.work_dir == dir)
            // #409: an aborted-but-unreaped child's dir stays put
            // until the reap service retires it.
            || self.dying_pending.iter().any(|d| d.work_dir == dir)
            || self.draining.iter().any(|g| g.work_dir == dir)
    }

    /// MIG-13-r3: the ONE teardown for every path that abandons a
    /// prewarmed generation — ttl expiry, parked-warm death,
    /// `abort_pending`, a failed swap and a failed `!swap_needed`
    /// install all land here instead of re-implementing the route
    /// cleanup. Semantics mirror `warm_dead`/the old `abort_pending`
    /// inline block: with a live generation the published maps belong
    /// to it and stay (the old generation keeps serving); with none,
    /// the only maps that can be live are early-flip slots (or a dead
    /// generation's stale map), so
    ///   - `serving` drops FIRST — no resolver may observe
    ///     "serving + empty map" (the false-404 window),
    ///   - every published slot is CLOSED — a resolver that already
    ///     holds its `Arc` can no longer acquire, so nothing new lands
    ///     on a killed socket,
    ///   - the maps empty and the gate releases held requests into the
    ///     typed `NoServing` surface (fail closed: with the switch
    ///     aborted there is nothing left to hold for — the serialized
    ///     fallback still runs, but worst-case drain+relaunch far
    ///     exceeds a request's hold budget, so requests get the
    ///     retryable 503 now instead of burning it).
    fn revoke_early_routes(&mut self, outcome: &'static str) {
        if self.active.is_some() {
            return;
        }
        self.runtime.set_serving(false);
        for map in [
            &self.runtime.routing,
            &self.runtime.qconsumer_routing,
            &self.runtime.wfops_routing,
            &self.runtime.cron_routing,
        ] {
            for slot in map.load().values() {
                slot.close();
            }
            map.store(Arc::new(BTreeMap::new()));
        }
        self.runtime
            .wfop_token_routing
            .store(Arc::new(BTreeMap::new()));
        self.end_switch_window(outcome);
    }

    /// MIG-13-r3: deterministic cleanup for an abandoned prewarm
    /// episode's gen dir — called AFTER the warm process is dead or
    /// SIGKILLed. An unreferenced dir is removed outright (the retry
    /// reassembles a FRESH `gen-<n>` dir rather than reusing the warm
    /// one's leftover sockets/scratch — the r2 reuse could hit stale
    /// `*.sock` files and EADDRINUSE, or lose the dir to
    /// `sweep_gen_dirs` mid-respawn). A dir the no-assembler retry
    /// will reuse keeps its spec files — only the episode's own
    /// artifacts (twin/live/preflight configs, scratch disks, stale
    /// socket files) are stripped so the next spawn binds clean.
    fn retire_prewarm_dir(&self, dir: &std::path::Path) {
        if !self.dir_referenced(dir) {
            let _ = std::fs::remove_dir_all(dir);
            return;
        }
        let _ = std::fs::remove_dir_all(dir.join("prewarm-disks"));
        let _ = std::fs::remove_dir_all(dir.join("preflight-disks"));
        let _ = std::fs::remove_file(dir.join("config.live.capnp"));
        let _ = std::fs::remove_file(dir.join("config.preflight.capnp"));
        if let Ok(entries) = std::fs::read_dir(dir.join("sock")) {
            for e in entries.flatten() {
                if e.file_name().to_str().is_some_and(|n| n.ends_with(".sock")) {
                    let _ = std::fs::remove_file(e.path());
                }
            }
        }
    }

    fn on_launch_failed(&mut self, failure: SpawnFailure) {
        // Issue #401: the attempt resolved — free its launch slot
        // before any retry/cooldown wait so backing-off tenants do
        // not hog the host launch cap.
        self.release_launch_permit();
        let now = Instant::now();
        self.runtime
            .stats
            .launch_fails
            .fetch_add(1, Ordering::Relaxed);
        crate::metrics::registry().inc(
            "of_host_launches_total",
            &[("outcome", "failed"), ("reason", failure.reason)],
            1.0,
        );
        // MIG-11-r2: when the old generation was already drained
        // (`active` taken by the serialized-switch path) this failure
        // leaves NOTHING serving — the marker drops BEFORE the gate
        // releases waiters so their misses resolve `NoServing` (typed
        // 503), never the false "not declared" 404 that used to lose
        // cron triggers outright.
        if self.active.is_none() {
            // MIG-13-r3: with nothing installed, any published map can
            // only be a prewarmed generation's early-flip set — a
            // failed `!swap_needed` install left them routable to the
            // just-killed warm process. The one helper clears them
            // (serving=false first, slots closed, gate released).
            self.revoke_early_routes("failed");
        }
        // W4-r2: a failed switch launch leaves NO serving generation
        // (the old one was already drained) — release held requests
        // so they 503 now instead of burning their full budget.
        self.end_switch_window("failed");
        // MIG-11: a failed switch has no "ready" — drop the
        // exit→ready anchor so a later unrelated install cannot
        // record a bogus multi-day stage.
        self.do_switch_exit_at = None;
        // T25/M2: EVERY launch/ready failure gets a structured warn —
        // a silent workerd (real workerd exits quietly on config
        // rejection) must still leave the typed reason. The sanitized
        // stderr tail rides along when present.
        match &failure.detail {
            Some(detail) => tracing::warn!(
                tenant = %self.tenant_id,
                reason = failure.reason,
                detail = %detail,
                "launch failed; workerd stderr tail"
            ),
            None => tracing::warn!(
                tenant = %self.tenant_id,
                reason = failure.reason,
                "launch failed"
            ),
        }
        // M2: last_error carries the reason even without a stderr
        // tail — `of status` must never read a bare None.
        self.runtime.set_last_error(Some(match &failure.detail {
            Some(d) => format!("{}: {}", failure.reason, d),
            None => failure.reason.to_string(),
        }));
        // MIG-4: mine the diagnostic for `service worker-<id>`
        // attribution — reporting only; a forged name can never move
        // workers outside this tenant's desired set.
        if let Some(detail) = &failure.detail {
            self.record_attribution(detail);
        }
        if failure.reason == "timeout" {
            self.runtime
                .stats
                .ready_timeouts
                .fetch_add(1, Ordering::Relaxed);
        }
        if self.state == TenantState::Waking {
            // Scale-to-zero: a failed WAKE launch never trips into the
            // crash/backoff machinery silently — bounded retry, then a
            // typed failure to the waiters (see `on_wake_launch_failed`).
            self.on_wake_launch_failed(failure.reason, now);
            return;
        }
        if self.half_open {
            // The single half-open attempt failed — reopen the circuit.
            self.half_open = false;
            self.window.reset();
            self.cooldown_until = Some(now + self.circuit_cooldown);
            self.set_state(TenantState::CircuitOpen);
            tracing::warn!(
                tenant = %self.tenant_id,
                reason = failure.reason,
                "half-open attempt failed; circuit reopened"
            );
            return;
        }
        let count = self.window.record(now);
        let tripped = count >= self.fail_threshold;
        if self.active.is_some() {
            // A failed switch never trips the circuit: the old generation
            // keeps serving and we retry with backoff — but BOUNDED
            // (T13/M4): after `max_switch_failures` consecutive failures
            // the tenant latches `SwitchFailed`, retries stop, and a new
            // Apply re-arms. Previously this retried forever silently.
            self.runtime
                .stats
                .switch_fail
                .fetch_add(1, Ordering::Relaxed);
            crate::metrics::registry().inc(
                "of_host_generation_switches_total",
                &[("outcome", "failed")],
                1.0,
            );
            self.switch_fail_streak += 1;
            if self.switch_fail_streak >= self.max_switch_failures {
                self.retry_at = None;
                self.runtime
                    .stats
                    .switch_latched
                    .fetch_add(1, Ordering::Relaxed);
                // MIG-1: key the latch by the desired content digest — an
                // Apply of the same bytes stays latched, any other digest
                // (fix, revert, deletion) re-arms.
                self.latched_digest = self.desired_spec.as_ref().map(|s| s.config_digest.clone());
                self.transit(Transition::SwitchFailed);
                // MIG-7: the sanitized stderr tail rides along — the
                // 2026-11-16 incident needed pod-shell access only
                // because this line dropped `failure.detail` (the same
                // bounded tail `last_error` already carries).
                match &failure.detail {
                    Some(detail) => tracing::warn!(
                        tenant = %self.tenant_id,
                        reason = failure.reason,
                        streak = self.switch_fail_streak,
                        detail = %detail,
                        "switch retry budget exhausted; latched SwitchFailed, old generation keeps serving; workerd stderr tail"
                    ),
                    None => tracing::warn!(
                        tenant = %self.tenant_id,
                        reason = failure.reason,
                        streak = self.switch_fail_streak,
                        "switch retry budget exhausted; latched SwitchFailed, old generation keeps serving"
                    ),
                }
                return;
            }
            self.retry_at = Some(now + self.next_backoff_delay());
            self.transit(Transition::LaunchFailed);
            match &failure.detail {
                Some(detail) => tracing::warn!(
                    tenant = %self.tenant_id,
                    reason = failure.reason,
                    streak = self.switch_fail_streak,
                    count,
                    detail = %detail,
                    "generation switch failed; old generation keeps serving; workerd stderr tail"
                ),
                None => tracing::warn!(
                    tenant = %self.tenant_id,
                    reason = failure.reason,
                    streak = self.switch_fail_streak,
                    count,
                    "generation switch failed; old generation keeps serving"
                ),
            }
            return;
        }
        self.sweep_gen_dirs();
        if tripped {
            self.cooldown_until = Some(now + self.circuit_cooldown);
            self.runtime
                .stats
                .circuit_opens
                .fetch_add(1, Ordering::Relaxed);
            // Ready/SwitchFailed with no active generation means
            // the old generation is already gone (post-drain
            // switch) — pass through Crashed, the same
            // Crash -> CircuitTrip sequence `on_exited` uses, so a
            // latched SwitchFailed opens the circuit instead of
            // ignoring the trip and stranding the tenant.
            if matches!(self.state, TenantState::Ready | TenantState::SwitchFailed) {
                self.transit(Transition::Crash);
            }
            self.transit(Transition::CircuitTrip);
            tracing::warn!(
                tenant = %self.tenant_id,
                count,
                reason = failure.reason,
                "failure threshold reached; circuit open"
            );
        } else if matches!(self.state, TenantState::Ready | TenantState::SwitchFailed) {
            // Post-drain failure: the old generation was already
            // drained for this switch, so nothing is serving.
            // Staying Ready would report a serving tenant with no
            // generation (and SwitchFailed never retries at all) —
            // land in Crashed with the same backoff retry, which
            // `on_tick` relaunches from.
            self.transit(Transition::Crash);
            self.retry_at = Some(now + self.next_backoff_delay());
        } else {
            self.transit(Transition::LaunchFailed);
            self.retry_at = Some(now + self.next_backoff_delay());
        }
    }

    fn on_exited(&mut self, id: u64) {
        if self.active.as_ref().is_some_and(|g| g.id == id) {
            // Scale-to-zero: the serving generation died while a
            // hibernation was quiescing — that is a REAL crash (the
            // expected-exit path goes through the draining branch), so
            // return to Ready first and let the crash accounting below
            // run unchanged.
            if self.state == TenantState::Hibernating {
                self.hib = None;
                self.transit(Transition::HibernateAbort);
            }
            let gen = self.active.take().expect("checked above");
            gen.watcher.abort();
            // #431: the exit watcher reports `Ev::Exited` only after
            // `wait()` reaped the crashed child, so the writer is
            // provably dead by now. Fence its DO leases here — leaving
            // them to lapse made every crash restart wait out the
            // lease TTL before the relaunch could acquire. Crash /
            // restart keeps the classic release-everything order (no
            // switch carry: `do_wait_since` is not open).
            Self::release_leases(&*self.deps.placement, &self.tenant_id, &gen.leases);
            let now = Instant::now();
            // PT1: per-process detector state dies with the gen; a
            // watchdog-ordered exit takes the immediate retry (its
            // replacement starts while the kill is still reaping).
            self.runaway = None;
            self.probe_in_flight = None;
            let runaway_exit = self.runaway_kill.take().is_some();
            self.runtime.stats.crashes.fetch_add(1, Ordering::Relaxed);
            // MIG-11-r2: `serving` drops BEFORE the gate releases
            // waiters and BEFORE the maps empty — a resolver can then
            // never observe "serving + empty routes" and answer the
            // false "not declared" 404; the overlap window resolves
            // `NoServing` instead.
            self.runtime.set_serving(false);
            // W4-r2: a mid-switch crash abandons the window — release.
            self.end_switch_window("crashed");
            // MIG-11: the abandoned window's stage anchor must not
            // leak into a later install's exit→ready observation.
            self.do_switch_exit_at = None;
            self.runtime.routing.store(Arc::new(BTreeMap::new()));
            self.runtime
                .qconsumer_routing
                .store(Arc::new(BTreeMap::new()));
            self.runtime.wfops_routing.store(Arc::new(BTreeMap::new()));
            self.runtime
                .wfop_token_routing
                .store(Arc::new(BTreeMap::new()));
            self.runtime.cron_routing.store(Arc::new(BTreeMap::new()));
            let count = self.window.record(now);
            // The runaway streak fuses the same breaker: `window`
            // resets on Ready, `runaway_window` does not.
            if count >= self.fail_threshold || std::mem::take(&mut self.runaway_breaker_pending) {
                self.cooldown_until = Some(now + self.circuit_cooldown);
                self.runtime
                    .stats
                    .circuit_opens
                    .fetch_add(1, Ordering::Relaxed);
                self.transit(Transition::Crash);
                self.transit(Transition::CircuitTrip);
                tracing::warn!(
                    tenant = %self.tenant_id,
                    count,
                    "crash threshold reached; circuit open"
                );
            } else {
                self.transit(Transition::Crash);
                // PT1: watchdog-ordered exits skip backoff — a spin
                // tenant's replacement must take over immediately.
                self.retry_at = Some(if runaway_exit {
                    now
                } else {
                    now + self.next_backoff_delay()
                });
                tracing::warn!(tenant = %self.tenant_id, gen = id, runaway = runaway_exit, "serving generation crashed");
            }
            for slot in gen.slots.values() {
                slot.close();
            }
            // The work dir is removed only when nothing references it:
            // per-attempt reassembly gives retries a fresh dir, but the
            // no-assembler fallback reuses this one.
            if !self.dir_referenced(&gen.work_dir) {
                let _ = std::fs::remove_dir_all(&gen.work_dir);
            }
            self.sweep_gen_dirs();
            return;
        }
        if let Some(pos) = self.draining.iter().position(|g| g.id == id) {
            let gen = self.draining.remove(pos);
            // MIG-11: `SIGTERM → exit` stage + `exit → ready` anchor
            // (consumed by install_gen).
            if gen.do_switch {
                if let Some(t) = gen.sigterm_at {
                    let elapsed = t.elapsed();
                    crate::metrics::registry().observe(
                        "of_host_do_switch_stage_seconds",
                        &[("tenant", &self.tenant_id), ("stage", "sigterm_to_exit")],
                        elapsed.as_secs_f64(),
                    );
                    self.runtime
                        .switch_gate
                        .record_stage("sigterm_to_exit", elapsed);
                }
                self.do_switch_exit_at = Some(Instant::now());
            }
            gen.watcher.abort();
            // P3c-2/W1-r4: the exit watcher proved this writer DEAD —
            // its leases can never dual-write again. DO1-r2 P0-1/P0-2:
            // departing classes get their `Final` snapshot NOW (post-
            // exit ⇒ alarm/in-flight writes are included); a class the
            // desired spec TRANSFERS away keeps its lease until the
            // commit lands — released early, the target could fence in
            // and restore a stale periodic baseline over newer data.
            // Ordering is strict: writer dead → Final commit → fence,
            // then `start_pending_launch` sees the markers immediately.
            let held = self.final_snapshot_departing(&gen.leases);
            // MIG-17: serialized-switch lease carry. A class the
            // desired spec still wants under the SAME worker keeps
            // its lease across the switch — the placement record
            // still names this holder, so releasing + re-acquiring
            // would burn two CAS writes (plus fencing the epoch the
            // carry could have kept) for zero fencing benefit. The
            // carry is restricted to `gen.do_switch` (a serialized
            // switch where the old writer provably died before the
            // pending launch opens dirs) — crash/restart paths keep
            // the classic release-everything order. Carried leases
            // renew via `service_do_leases` until the launch consumes
            // them; EVERYTHING else (held-departing, transfer,
            // delete) takes the original path untouched.
            let mut carried: Vec<DoLeaseEntry> = Vec::new();
            let release: Vec<DoLeaseEntry> = gen
                .leases
                .into_iter()
                .filter(|l| {
                    if held.iter().any(|h| {
                        h.scope.worker == l.scope.worker && h.scope.class_key == l.scope.class_key
                    }) {
                        return false;
                    }
                    if gen.do_switch
                        && self.do_wait_since.is_some()
                        && self.desired_still_wants(&l.scope)
                    {
                        carried.push(l.clone());
                        return false;
                    }
                    true
                })
                .collect();
            Self::release_leases(&*self.deps.placement, &self.tenant_id, &release);
            self.held_departing.extend(held);
            self.carried_leases.extend(carried);
            if !self.dir_referenced(&gen.work_dir) {
                let _ = std::fs::remove_dir_all(&gen.work_dir);
            }
            // P3c-1: serialized DO switch — old generation is fully
            // dead; the pending launch may now open the class dirs.
            if self.draining.is_empty() && self.do_wait_since.is_some() {
                self.start_pending_launch(false);
            }
        }
        self.sweep_gen_dirs();
        // Scale-to-zero: a wake waits for the hibernated generation to
        // be fully reaped (same work dir / sockets) — resume it now.
        if self.draining.is_empty() && self.wake_run.is_some() {
            self.service_wake();
        }
        // Otherwise a stale/killed generation's exit — already accounted.
    }

    // ---- timers ----

    fn on_tick(&mut self) {
        let now = Instant::now();
        // #409: aborted attempts release their leases (and any
        // deferred launch resumes) only once the reap proof lands.
        self.service_dying_pending();
        // Issue #401: re-drive a launch queued behind the host cap
        // (poll cadence from `next_wake`; `launch_notify` usually
        // wins the race, this is the backstop).
        self.drive_queued_launch();
        // #464: periodic DO-usage poll of the active generation.
        self.drive_do_usage_poll(now);
        // Scale-to-zero hooks (all inert while `s2z` is None).
        if self.hib.is_some() {
            self.service_hibernate(now);
        }
        if self.wake_run.as_ref().is_some_and(|w| now >= w.deadline) {
            self.on_wake_deadline();
        }
        self.evaluate_idle(now);
        // Stage 4: a hibernated tenant past its max-sleep bound wakes
        // itself — the wake goes through the normal flight/coordinator
        // path (source `max-sleep`), just with nobody waiting on it.
        if self.state == TenantState::Hibernated && self.sleep_until.is_some_and(|t| now >= t) {
            self.sleep_until = None;
            self.runtime
                .wake
                .join(crate::hibernate::WakeSourceKind::MaxSleep);
            self.service_wake();
        }
        if self.state == TenantState::Ready && now >= self.next_monitor {
            self.next_monitor = now + self.monitor_interval;
            self.sample_active(now);
        }
        if matches!(
            self.state,
            TenantState::Crashed | TenantState::Starting | TenantState::Ready
        ) && self.pending.is_none()
            && self.retry_at.is_some_and(|t| now >= t)
        {
            self.retry_at = None;
            self.transit(Transition::RetryBegin);
            self.start_pending_launch(true);
        }
        if self.state == TenantState::CircuitOpen && self.cooldown_until.is_some_and(|t| now >= t) {
            self.cooldown_until = None;
            self.half_open = true;
            self.runtime
                .stats
                .half_open_attempts
                .fetch_add(1, Ordering::Relaxed);
            self.transit(Transition::CooldownEnd);
            self.start_pending_launch(true);
        }
        // MIG-13-r2/H2: the parked warm generation has no exit
        // watcher — its child lives inside `prewarm` so the swap can
        // still terminate it — so this tick poll IS its death
        // detection. A dead warm process must never keep serving
        // early-flip routes.
        let warm_dead = self
            .prewarm
            .as_mut()
            .and_then(|ctx| ctx.warm.as_mut())
            .and_then(|w| w.gen.child.inner.try_wait().ok().flatten())
            .is_some();
        if warm_dead {
            tracing::warn!(
                tenant = %self.tenant_id,
                "prewarmed generation exited while parked"
            );
            // Drop the ctx — the kill-on-drop guard is a no-op on an
            // already-dead group; the gen dir is retired below once
            // unreferenced.
            let ctx = self.prewarm.take();
            // MIG-13-r3: a parked-then-dead warm generation is a
            // FAILED prewarm episode — count it, burn the flag so the
            // same desired retries on the serialized path, and revoke
            // every early-flip route BEFORE a held request can resolve
            // to the dead socket (fail closed — see `revoke_early_routes`).
            self.prewarm_burned = true;
            crate::metrics::registry().inc(
                "of_host_prewarm_total",
                &[("tenant", &self.tenant_id), ("outcome", "failed")],
                1.0,
            );
            self.revoke_early_routes("failed");
            if let Some(ctx) = ctx {
                self.retire_prewarm_dir(&ctx.work_dir);
            }
            // H2-r2: the SAME failure handling as a launch failure —
            // a still-serving old generation keeps its routes and the
            // bounded streak/latch applies; with none live this is
            // the fail-closed circuit path.
            self.on_launch_failed(SpawnFailure {
                reason: "warm-exited",
                detail: None,
            });
        }
        // MIG-13-r2/L2: the whole prewarm episode is capped — a warm
        // process (or in-flight spawn) older than `prewarm_ttl` is
        // killed and the switch continues on the serialized path.
        // MIG-13-r3: NEVER inside the switch-hold window — once the
        // gate is open the armed warm generation is load-bearing (its
        // early-flip routes are live); killing it mid-drain pointed
        // those routes at a dead socket (the r2 502). The episode is
        // still bounded: `drain_timeout` caps the gate window and the
        // swap's own deadlines bound it after consume.
        if self
            .prewarm
            .as_ref()
            .is_some_and(|ctx| now >= ctx.expires_at)
            && !self.runtime.switch_gate.active()
        {
            let mut ctx = self.prewarm.take().expect("expires checked");
            if let Some(t) = ctx.task.take() {
                t.abort();
            }
            let work_dir = ctx.work_dir.clone();
            // `ctx.warm` drops here — the GroupChild guard SIGKILLs
            // the parked process group.
            drop(ctx);
            self.prewarm_burned = true;
            crate::metrics::registry().inc(
                "of_host_prewarm_total",
                &[("tenant", &self.tenant_id), ("outcome", "expired")],
                1.0,
            );
            // MIG-13-r3: early-flip routes may already be live —
            // revoke them (fail closed) and retire the spent gen dir
            // deterministically, same as every other abandon path.
            self.revoke_early_routes("aborted");
            self.retire_prewarm_dir(&work_dir);
            tracing::warn!(
                tenant = %self.tenant_id,
                ttl_ms = self.prewarm_ttl.as_millis() as u64,
                "prewarm expired; falling back to serialized switch"
            );
            // Same-turn retry — the serialized path owns the switch.
            self.retry_at = Some(now);
        }
        self.service_do_leases(now);
        self.service_do_snapshots();
        self.service_do_wal();
        self.service_departing_snapshots();
        self.service_draining(now);
        self.check_stopped();
    }

    fn sample_active(&mut self, now: Instant) {
        let Some(active) = &self.active else { return };
        let active_pid = active.pid;
        let active_gen_id = active.id;
        let limits = active.spec.limits;
        let rw_cfg = limits.runaway;
        let hb_ep = active.spec.heartbeat_endpoint.clone();
        let usage = self.deps.sampler.sample(active_pid);
        if let Some(rss) = usage.rss_bytes {
            self.runtime
                .stats
                .last_rss_bytes
                .store(rss, Ordering::Relaxed);
        }
        if let Some(fds) = usage.fds {
            self.runtime.stats.last_fds.store(fds, Ordering::Relaxed);
        }
        let over_limit = over_limit(&usage, &limits);
        // P3c-1: bounded DO storage stats + lifecycle sweep on the
        // monitor cadence (idempotent; stat entries capped).
        if self
            .active
            .as_ref()
            .is_some_and(|g| g.spec.do_storage.is_some())
            || self.do_tenant_dir.is_some()
        {
            self.stat_do_dirs();
            self.maybe_sweep_do_dirs();
        }
        if over_limit && self.pending.is_none() {
            self.runtime
                .stats
                .over_limit_restarts
                .fetch_add(1, Ordering::Relaxed);
            tracing::warn!(
                tenant = %self.tenant_id,
                gen = active_gen_id,
                "resource limit exceeded; starting graceful restart"
            );
            self.start_pending_launch(false);
        }

        // PT1/PT1-r2 runaway watchdog — dual-signal kill. Only
        // evaluated while Ready (monitor tick); single-signal states
        // are metrics, never kills. SIGKILL the whole group: a
        // spinning event loop cannot drain, and the crash path owns
        // the reap + breaker accounting + immediate replacement.
        // Probes run OFF the actor (spawn_blocking + total-budget
        // timeout, result as Ev::ProbeResult) so a slow wedge never
        // stalls this tenant's commands — or, with many runaway
        // tenants, the runtime's worker threads.
        if self.runaway_kill.is_some() {
            self.check_runaway_kill_stuck(now);
        } else if rw_cfg.is_some() && hb_ep.is_some() {
            let rw_cfg = rw_cfg.unwrap();
            let hb_ep = hb_ep.unwrap();
            let verdict = self
                .runaway
                .get_or_insert_with(|| crate::runaway::RunawayDetector::new(rw_cfg))
                .observe_cpu(now, usage.cpu_seconds);
            self.runtime
                .stats
                .runaway_last_verdict
                .store(verdict.code(), Ordering::Relaxed);
            if matches!(verdict, crate::runaway::RunawayVerdict::CpuUnavailable) {
                self.runtime
                    .stats
                    .runaway_cpu_unavailable
                    .fetch_add(1, Ordering::Relaxed);
            }
            if verdict == crate::runaway::RunawayVerdict::Runaway {
                self.runtime
                    .stats
                    .runaway_kills
                    .fetch_add(1, Ordering::Relaxed);
                // Repeated runaways inside fail_window must fuse the
                // breaker — the crash window alone resets on every
                // successful reinstall, so the streak lives in its
                // own window.
                if self.runaway_window.record(now) >= self.fail_threshold {
                    self.runaway_breaker_pending = true;
                }
                tracing::warn!(
                    tenant = %self.tenant_id,
                    gen = active_gen_id,
                    pid = active_pid,
                    "runaway tenant: sustained CPU saturation + dead event loop; SIGKILL process group"
                );
                crate::launch::signal_process_group(active_pid, libc::SIGKILL);
                self.runaway_kill = Some(RunawayKillMark {
                    gen: active_gen_id,
                    pid: active_pid,
                    since: now,
                    resends: 0,
                });
                // No pending launch here: the SIGKILLed generation's
                // exit event drives the normal crash path — the kill
                // marker makes its retry immediate rather than
                // backoff-paced.
            } else {
                // PT1-r2: an in-flight probe whose result never lands
                // (task lost, channel full, join error) must not gate
                // detection forever — expiry counts as a failed probe
                // (fail closed) and frees the slot.
                if let Some((gen, seq, since)) = self.probe_in_flight {
                    if gen == active_gen_id
                        && now.duration_since(since) >= rw_cfg.heartbeat_timeout * 2
                    {
                        self.probe_in_flight = None;
                        let _ = seq;
                        if let Some(det) = &mut self.runaway {
                            det.note_probe(false);
                        }
                        self.runtime
                            .stats
                            .runaway_heartbeat_failures
                            .fetch_add(1, Ordering::Relaxed);
                    }
                }
                // CPU gate: probe only when the detector already has a
                // saturation candidate (or an open failure streak).
                let should = self.runaway.as_ref().is_some_and(|d| d.should_probe());
                if should
                    && self.probe_in_flight.is_none()
                    && tokio::runtime::Handle::try_current().is_ok()
                {
                    self.probe_seq += 1;
                    let seq = self.probe_seq;
                    self.probe_in_flight = Some((active_gen_id, seq, now));
                    self.runtime
                        .stats
                        .runaway_probes
                        .fetch_add(1, Ordering::Relaxed);
                    let probe = self.deps.heartbeat.clone();
                    let tx = self.ev_tx.clone();
                    let budget = rw_cfg.heartbeat_timeout;
                    tokio::spawn(async move {
                        let ok = match tokio::time::timeout(
                            budget,
                            tokio::task::spawn_blocking(move || probe.probe(&hb_ep, budget)),
                        )
                        .await
                        {
                            // Join error or probe panic — fail closed.
                            Ok(r) => r.unwrap_or(false),
                            Err(_) => false,
                        };
                        let _ = tx.try_send(Ev::ProbeResult {
                            gen: active_gen_id,
                            seq,
                            ok,
                        });
                    });
                }
            }
        }
        self.drive_do_liveness(now);
    }

    /// Stage 4a: keep proof-of-life fresh for the active generation.
    /// Probes run OFF the actor (same shape as the runaway heartbeat) so
    /// a wedged workerd never blocks this tenant's commands.
    fn drive_do_liveness(&mut self, now: Instant) {
        let Some(max_stall) = self.do_liveness else {
            return;
        };
        let Some(active) = &self.active else { return };
        let gen = active.id;
        if active.leases.is_empty() {
            return; // no placement lease to protect
        }
        let Some(ep) = active
            .spec
            .heartbeat_endpoint
            .clone()
            .or_else(|| active.spec.waituntil_endpoint.clone())
        else {
            if !self.live_no_signal_warned {
                self.live_no_signal_warned = true;
                tracing::warn!(
                    tenant = %self.tenant_id,
                    "do liveness watchdog enabled but the active generation renders neither a heartbeat nor a waituntil endpoint; watchdog is inert (renewals never withheld)"
                );
            }
            return;
        };
        if !matches!(self.live_ok, Some((g, _)) if g == gen) {
            self.live_ok = Some((gen, now)); // seed: counted from first sight
        }
        let budget = (max_stall / 4).clamp(Duration::from_millis(100), Duration::from_secs(2));
        if let Some((g, _, sent)) = self.live_probe {
            if g != gen || now.duration_since(sent) >= budget * 2 {
                self.live_probe = None; // lost/stale: a miss, never proof
            }
        }
        if self.live_probe.is_none() && tokio::runtime::Handle::try_current().is_ok() {
            self.live_seq += 1;
            let seq = self.live_seq;
            self.live_probe = Some((gen, seq, now));
            let probe = self.deps.heartbeat.clone();
            let tx = self.ev_tx.clone();
            tokio::spawn(async move {
                let ok = match tokio::time::timeout(
                    budget,
                    tokio::task::spawn_blocking(move || probe.probe(&ep, budget)),
                )
                .await
                {
                    Ok(r) => r.unwrap_or(false),
                    Err(_) => false,
                };
                let _ = tx.try_send(Ev::LiveProbeResult { gen, seq, ok });
            });
        }
    }

    fn on_live_probe_result(&mut self, gen: u64, seq: u64, ok: bool) {
        if matches!(self.live_probe, Some((g, s, _)) if g == gen && s == seq) {
            self.live_probe = None;
        }
        if ok && self.active.as_ref().is_some_and(|g| g.id == gen) {
            self.live_ok = Some((gen, Instant::now()));
        }
    }

    /// Stage 4a: true while the ACTIVE generation has produced no proof
    /// of life for `max_stall` (never true while the watchdog is off or
    /// before the first observation of the generation).
    fn do_workerd_stalled(&self, now: Instant) -> bool {
        let (Some(max_stall), Some(active)) = (self.do_liveness, &self.active) else {
            return false;
        };
        matches!(self.live_ok, Some((g, at))
            if g == active.id && now.saturating_duration_since(at) >= max_stall)
    }

    /// PT1-r2: the probe landed — clear the in-flight slot for THIS
    /// probe and fold the result into the streak, but only for the
    /// generation it actually probed: a stale result must never
    /// poison the fresh detector of a replacement generation.
    fn on_probe_result(&mut self, gen: u64, seq: u64, ok: bool) {
        if matches!(self.probe_in_flight, Some((g, s, _)) if g == gen && s == seq) {
            self.probe_in_flight = None;
        }
        if self.active.as_ref().is_some_and(|g| g.id == gen) {
            if !ok {
                self.runtime
                    .stats
                    .runaway_heartbeat_failures
                    .fetch_add(1, Ordering::Relaxed);
            }
            if let Some(det) = &mut self.runaway {
                det.note_probe(ok);
            }
        }
    }

    /// PT1-r2: a watchdog-ordered kill must converge (the exit event
    /// owns the crash path). If it doesn't — lost event, recycled
    /// pid, unkillable D-state — re-SIGKILL a bounded number of times,
    /// then release the marker so detection resumes. The breaker
    /// streak was already recorded at the first kill.
    fn check_runaway_kill_stuck(&mut self, now: Instant) {
        let Some(mark) = self.runaway_kill else {
            return;
        };
        // Bounded by 2 monitor ticks — long enough for a real exit
        // event to beat it by a wide margin; 10s floor keeps tiny
        // test intervals honest.
        let limit = (self.monitor_interval * 2).max(Duration::from_secs(10));
        if now.duration_since(mark.since) < limit {
            return;
        }
        // Never signal a pid the kernel may have recycled: resend
        // only while the ACTIVE generation is still the exact (gen,
        // pid) the kill was ordered on.
        let same = self
            .active
            .as_ref()
            .is_some_and(|g| g.id == mark.gen && g.pid == mark.pid);
        self.runtime
            .stats
            .runaway_kill_stuck
            .fetch_add(1, Ordering::Relaxed);
        if !same || mark.resends >= RUNAWAY_KILL_MAX_RESENDS {
            tracing::error!(
                tenant = %self.tenant_id,
                gen = mark.gen,
                pid = mark.pid,
                resends = mark.resends,
                same,
                "runaway kill not converged; releasing watchdog marker, detection resumes"
            );
            self.runaway_kill = None;
            return;
        }
        tracing::error!(
            tenant = %self.tenant_id,
            gen = mark.gen,
            pid = mark.pid,
            resends = mark.resends,
            "runaway generation still live after SIGKILL; resending"
        );
        crate::launch::signal_process_group(mark.pid, libc::SIGKILL);
        if let Some(m) = &mut self.runaway_kill {
            m.resends += 1;
            m.since = now;
        }
    }

    /// P3c-1 `delete` stage: sweep stale entries under the tenant DO
    /// dir — class dirs no live spec declares (deleted_classes or
    /// DO→none) and worker dirs of workers no longer in the spec.
    /// Invariants: never runs while a DO-capable generation is still
    /// draining (its sqlite files would be deleted under it); keep-set
    /// is the SERVING spec's declared uniqueKeys — never desired's, so
    /// a failed switch never orphans the live classes' data. Entries
    /// named `<uniqueKey>.epoch` are the P3c-2 placement leases —
    /// kept iff their class survives. Idempotent; failures are
    /// metric'd and retried every monitor tick. Issue #415: on top
    /// of the serving keep-set, a tombstone NEVER destroys a worker
    /// or class the desired spec currently declares — the plane
    /// re-sends the old incarnation's tombstone after re-creation,
    /// and superseded entries are pruned before sweeping.
    fn maybe_sweep_do_dirs(&mut self) {
        if self.state != TenantState::Ready || self.draining.iter().any(|g| g.had_do_storage) {
            return;
        }
        self.prune_superseded_deletions();
        let Some(dir) = self.do_tenant_dir.clone() else {
            return;
        };
        // #432: snapshot the sweep's keep sets up front — the marker
        // cleanup below needs `&mut self`, which cannot coexist with a
        // borrow of `self.active` across the read_dir loop.
        let Some(active) = &self.active else {
            return;
        };
        let live_workers: std::collections::BTreeSet<String> =
            active.spec.worker_endpoints.keys().cloned().collect();
        let keep: std::collections::BTreeMap<String, Vec<String>> = active
            .spec
            .do_storage
            .as_ref()
            .map(|d| d.worker_classes.clone())
            .unwrap_or_default();
        let Ok(workers) = std::fs::read_dir(&dir) else {
            return;
        };
        for entry in workers.flatten() {
            let worker_dir = entry.path();
            let name = entry.file_name();
            let Some(worker_id) = name.to_str() else {
                continue;
            };
            if !entry.file_type().is_ok_and(|t| t.is_dir()) {
                continue;
            }
            if !live_workers.contains(worker_id) {
                // Issue #415: a worker the DESIRED spec declares is
                // a re-created incarnation (the serving generation
                // may not have caught up yet) — a stale whole-worker
                // tombstone must never wipe its dir. (Pruning above
                // already dropped its `""` licence; this is the
                // explicit fail-closed form of the same rule.)
                if self.worker_declared(worker_id) {
                    // #432: the worker is declared again (a re-created
                    // incarnation) — stale Stop-episode Final markers
                    // for classes it still declares are not departures;
                    // clear them instead of leaving a retry behind.
                    self.clear_stale_final_pending_markers(worker_id, &worker_dir);
                    crate::metrics::registry().inc(
                        "of_host_do_sweep_retained_total",
                        &[("kind", "worker")],
                        1.0,
                    );
                    continue;
                }
                // RV-R53: a worker that left the spec is destroyed ONLY
                // when the control plane signed a tombstone for it —
                // capacity eviction, exclusion, poisoning and stale
                // specs all RETAIN the dir (undeploy ≠ not-serving).
                let tombstoned = self
                    .do_deletions
                    .get(worker_id)
                    .is_some_and(|s| s.contains(""));
                if !tombstoned {
                    crate::metrics::registry().inc(
                        "of_host_do_sweep_retained_total",
                        &[("kind", "worker")],
                        1.0,
                    );
                    continue;
                }
                // Worker removed from the spec — its DO data is the
                // `delete` lifecycle: remove the whole worker dir
                // (idempotent; the worker's own segment prevents
                // touching another worker).
                // RV-R24: EXCEPT while a departing `Final` snapshot is
                // still pending — that class dir is the ONLY remaining
                // copy of the data. Bulk-deleting it here would strand
                // the transfer target on a stale or missing baseline
                // and let `service_departing_snapshots` release the
                // held lease into a fence-in. An in-memory pending
                // entry OR the on-disk `.final-snap-pending` marker
                // both count (read_dir order/restart windows), and
                // markers also re-seed the retry set — same contract
                // as the live-worker branch below. Skipping the WHOLE
                // worker dir is deliberate fail-closed: the pending
                // entry bounds the retention (the dir leaves once the
                // Final commits), while partial deletion could orphan
                // lease siblings or marker evidence.
                let mut has_pending = self
                    .departing_snap_pending
                    .keys()
                    .any(|(w, _)| w == worker_id);
                let now_ms = wall_now_ms();
                if let Ok(entries) = std::fs::read_dir(&worker_dir) {
                    for e in entries.flatten() {
                        let n = e.file_name();
                        let Some(cname) = n.to_str() else {
                            continue;
                        };
                        if let Some(key) = cname.strip_suffix(FINAL_PENDING_SUFFIX) {
                            has_pending = true;
                            Self::reseed_final_pending(
                                &mut self.departing_snap_pending,
                                &self.tenant_id,
                                &worker_dir,
                                worker_id,
                                key,
                                &e.path(),
                                now_ms,
                            );
                        }
                    }
                }
                if has_pending {
                    crate::metrics::registry().inc(
                        "of_host_do_sweep_skipped_total",
                        &[("kind", "skipped_pending")],
                        1.0,
                    );
                    tracing::warn!(
                        tenant = %self.tenant_id,
                        worker = worker_id,
                        "do storage worker dir kept — departing final snapshot still pending"
                    );
                    continue;
                }
                // #446: remember the class dirs so their workflow
                // tombstone dirs are removed with the worker dir.
                let mut wf_keys: Vec<String> = Vec::new();
                if let Ok(entries) = std::fs::read_dir(&worker_dir) {
                    for e in entries.flatten() {
                        if !e.file_type().is_ok_and(|t| t.is_dir()) {
                            continue;
                        }
                        if let Some(k) = e.file_name().to_str() {
                            if k.len() == 64 && k.bytes().all(|b| b.is_ascii_hexdigit()) {
                                wf_keys.push(k.to_string());
                            }
                        }
                    }
                }
                match std::fs::remove_dir_all(&worker_dir) {
                    Ok(()) => {
                        crate::metrics::registry().inc(
                            "of_host_do_dir_deletes_total",
                            &[("kind", "worker")],
                            1.0,
                        );
                        tracing::info!(
                            tenant = %self.tenant_id,
                            worker = worker_id,
                            "do storage worker dir removed (worker undeployed)"
                        );
                        for k in &wf_keys {
                            crate::wf_delete::remove_class_tombstones(
                                &self.deps.wf_tomb_dir,
                                &self.tenant_id,
                                k,
                            );
                        }
                    }
                    Err(e) => {
                        crate::metrics::registry().inc("of_host_do_sweep_failures_total", &[], 1.0);
                        tracing::warn!(
                            tenant = %self.tenant_id,
                            worker = worker_id,
                            %e,
                            "do storage worker dir removal failed"
                        );
                    }
                }
                continue;
            }
            let keep_keys: &[String] = keep.get(worker_id).map(|v| v.as_slice()).unwrap_or(&[]);
            let Ok(classes) = std::fs::read_dir(&worker_dir) else {
                continue;
            };
            for class_entry in classes.flatten() {
                let cname = class_entry.file_name();
                let Some(cname) = cname.to_str() else {
                    continue;
                };
                let now_ms = wall_now_ms();
                // DO1-r2 P1-1: quarantined transfer sources carry a
                // `.since` retention marker — the dir stays until the
                // configured window lapses (operator recovery), and a
                // missing/corrupt marker RESTARTS the window rather
                // than deleting evidence early. #444: a later
                // quarantine of the same key is a separate generation
                // `<key>.xfer-quarantine.<n>` with its own marker, so
                // each copy expires on its own clock.
                if crate::do_transfer::is_quarantine_dir_name(cname) {
                    let retention = self
                        .deps
                        .do_snap
                        .as_ref()
                        .map(|s| s.xfer_quarantine_ms)
                        .unwrap_or(7 * 24 * 3600 * 1000);
                    let age = crate::do_transfer::quarantine_age_ms(&worker_dir, cname, now_ms);
                    match age {
                        Some(a) if a >= retention => {
                            match crate::do_transfer::expire_quarantine(&worker_dir, cname) {
                                Ok(()) => {
                                    crate::metrics::registry().inc(
                                        "of_host_do_dir_deletes_total",
                                        &[("kind", "quarantine-expired")],
                                        1.0,
                                    );
                                    tracing::warn!(
                                        tenant = %self.tenant_id,
                                        worker = worker_id,
                                        entry = cname,
                                        "do quarantine retention expired; fenced source removed"
                                    );
                                }
                                Err(e) => {
                                    // The parent and its marker are
                                    // retained (siblings are removed
                                    // first), so the next pass retries
                                    // instead of skipping forever.
                                    crate::metrics::registry().inc(
                                        "of_host_do_sweep_failures_total",
                                        &[],
                                        1.0,
                                    );
                                    tracing::warn!(
                                        tenant = %self.tenant_id,
                                        worker = worker_id,
                                        entry = cname,
                                        %e,
                                        "do quarantine expiry failed; retained for retry"
                                    );
                                }
                            }
                        }
                        Some(_) => {}
                        None => {
                            crate::do_transfer::mark_quarantine(&worker_dir, cname);
                        }
                    }
                    continue;
                }
                if cname.contains(crate::do_transfer::QUARANTINE_SUFFIX) {
                    // `.since` marker / `-sib-*` siblings — their life
                    // is decided with the parent quarantine entry.
                    continue;
                }
                // DO1-r2: `.final-snap-pending` markers re-seed the
                // retry set after a restart AND keep themselves — the
                // marker is cleared only when the baseline commits.
                // #432: EXCEPT when the class is still desired under
                // this worker (a stale Stop-episode marker): stand the
                // retry down at the sweep, before any service pass can
                // upload `Final` from the live dir.
                if let Some(key) = cname.strip_suffix(FINAL_PENDING_SUFFIX) {
                    let scope = crate::do_placement::PlacementScope {
                        tenant: self.tenant_id.clone(),
                        worker: worker_id.to_string(),
                        class_key: key.to_string(),
                        class_dir: worker_dir.join(key),
                    };
                    if self.stand_down_still_desired(&scope) {
                        continue;
                    }
                    Self::reseed_final_pending(
                        &mut self.departing_snap_pending,
                        &self.tenant_id,
                        &worker_dir,
                        worker_id,
                        key,
                        &class_entry.path(),
                        now_ms,
                    );
                    continue;
                }
                // `<uniqueKey>` dirs and their sibling lease files
                // (`<key>.epoch`, `<key>.lease-epoch`) survive iff the
                // class is still declared — the suffix table is the
                // single source shared with both writers.
                let key = crate::do_placement::lease_entry_class_key(cname);
                // Serving keep-set first (a failed switch never
                // orphans live classes), then issue #415: a class
                // the desired spec declares is never tombstone-
                // purged either (re-created worker whose switch
                // has not installed yet).
                if keep_keys.iter().any(|k| k == key) || self.class_declared(worker_id, key) {
                    continue;
                }
                // DO1: a departing class whose final snapshot is still
                // pending is NOT garbage — it is the only remaining
                // copy until a baseline lands. The on-disk marker is
                // checked too: read_dir order is arbitrary, so the
                // class dir may be visited BEFORE the marker that
                // would seed the pending entry.
                if self
                    .departing_snap_pending
                    .contains_key(&(worker_id.to_string(), key.to_string()))
                    || worker_dir
                        .join(format!("{key}{FINAL_PENDING_SUFFIX}"))
                        .exists()
                {
                    continue;
                }
                // RV-R53: only a signed tombstone authorizes destroying
                // a class entry — anything else that left the spec
                // (excluded worker, stale snapshot) is retained.
                let tombstoned = self
                    .do_deletions
                    .get(worker_id)
                    .is_some_and(|s| s.contains("") || s.contains(key));
                if !tombstoned {
                    // MIG-17c: count the CLASS entry once — sibling
                    // lease/epoch/replay-marker files (`cname != key`
                    // after suffix mapping) follow the class's fate
                    // and are not classes themselves.
                    if cname == key {
                        crate::metrics::registry().inc(
                            "of_host_do_sweep_retained_total",
                            &[("kind", "class")],
                            1.0,
                        );
                    }
                    continue;
                }
                let path = class_entry.path();
                let removed = if path.is_dir() {
                    std::fs::remove_dir_all(&path)
                } else {
                    std::fs::remove_file(&path)
                };
                match removed {
                    Ok(()) => {
                        crate::metrics::registry().inc(
                            "of_host_do_dir_deletes_total",
                            &[("kind", "class")],
                            1.0,
                        );
                        tracing::info!(
                            tenant = %self.tenant_id,
                            worker = worker_id,
                            entry = cname,
                            "do storage stale class entry removed"
                        );
                        // #446: the class dir itself (not a sibling
                        // marker) takes its workflow tombstone dir
                        // with it.
                        if cname == key {
                            crate::wf_delete::remove_class_tombstones(
                                &self.deps.wf_tomb_dir,
                                &self.tenant_id,
                                key,
                            );
                        }
                    }
                    Err(e) => {
                        crate::metrics::registry().inc("of_host_do_sweep_failures_total", &[], 1.0);
                        tracing::warn!(
                            tenant = %self.tenant_id,
                            worker = worker_id,
                            %e,
                            "do storage stale class entry removal failed"
                        );
                    }
                }
            }
        }
    }

    /// DO1-r2/RV-R24: seed the bounded retry entry for a
    /// `<key>.final-snap-pending` marker found by the sweep — shared
    /// by the live-worker and removed-worker branches. The marker is
    /// cleared only when the baseline commits; a missing class dir
    /// does NOT seed an entry (there is no data left to upload —
    /// `service_departing_snapshots` owns the vanished-dir
    /// escalation for entries already pending).
    fn reseed_final_pending(
        pending: &mut std::collections::BTreeMap<(String, String), DepartingPending>,
        tenant_id: &str,
        worker_dir: &Path,
        worker_id: &str,
        key: &str,
        marker_path: &Path,
        now_ms: u64,
    ) {
        let pair = (worker_id.to_string(), key.to_string());
        let dir = worker_dir.join(key);
        if pending.contains_key(&pair) || !dir.is_dir() {
            return;
        }
        let body = std::fs::read_to_string(marker_path).unwrap_or_default();
        let mut it = body.split_whitespace();
        let epoch = it.next().and_then(|v| v.parse().ok()).unwrap_or(0);
        let is_transfer = it.next() == Some("transfer");
        pending.insert(
            pair,
            DepartingPending {
                scope: crate::do_placement::PlacementScope {
                    tenant: tenant_id.to_string(),
                    worker: worker_id.to_string(),
                    class_key: key.to_string(),
                    class_dir: dir,
                },
                epoch,
                first_failed_ms: now_ms,
                next_retry_at: Instant::now(),
                attempts: 0,
                exhausted: false,
                is_transfer,
                dir_missing: false,
                empty_ok: false,
            },
        );
    }

    /// P3c-1: per-worker DO storage stats — bounded recursive stat of
    /// `<workerDir>/<uniqueKey>` (capped entry count so a pathological
    /// namespace can't stall the monitor loop).
    fn stat_do_dirs(&mut self) {
        const MAX_STAT_ENTRIES: usize = 100_000;
        let Some(active) = &self.active else {
            return;
        };
        let Some(do_spec) = &active.spec.do_storage else {
            return;
        };
        let r = crate::metrics::registry();
        for (worker_id, keys) in &do_spec.worker_classes {
            let mut bytes: u64 = 0;
            let mut objects: u64 = 0;
            let mut entries_seen: usize = 0;
            'outer: for key in keys {
                let class_dir = do_spec.tenant_dir.join(worker_id).join(key);
                let mut stack = vec![class_dir];
                while let Some(d) = stack.pop() {
                    let Ok(rd) = std::fs::read_dir(&d) else {
                        continue;
                    };
                    for e in rd.flatten() {
                        entries_seen += 1;
                        if entries_seen > MAX_STAT_ENTRIES {
                            break 'outer;
                        }
                        let Ok(meta) = e.metadata() else {
                            continue;
                        };
                        if meta.is_dir() {
                            stack.push(e.path());
                        } else {
                            bytes += meta.len();
                            if e.file_name().to_string_lossy().ends_with(".sqlite") {
                                objects += 1;
                            }
                        }
                    }
                }
            }
            r.set(
                "of_host_do_storage_bytes",
                &[("tenant", &self.tenant_id), ("worker", worker_id.as_str())],
                bytes as f64,
            );
            r.set(
                "of_host_do_objects",
                &[("tenant", &self.tenant_id), ("worker", worker_id.as_str())],
                objects as f64,
            );
        }
    }

    fn service_draining(&mut self, now: Instant) {
        // Probes to fire after the loop — `spawn_wu_probe` borrows
        // `self`, which the `&mut self.draining` iteration forbids.
        let mut probes: Vec<(u64, u64, WorkerEndpoint, bool)> = Vec::new();
        // #464: standalone final usage probes (paths that SIGTERM
        // without a waitUntil wait), fired after the loop likewise.
        let mut usage_final_probes: Vec<(u64, u64, WorkerEndpoint)> = Vec::new();
        // MIG-12-r2: hoisted out of the loop — a do_switch
        // generation's waitUntil wait is capped at the smaller
        // do-switch budget (see `effective_wu_grace`); `self` can't be
        // borrowed inside the `&mut self.draining` iteration.
        let wu_grace_do = self.wait_until_grace.min(self.do_switch_wait_until_grace);
        for gen in &mut self.draining {
            if gen.killed {
                continue;
            }
            if gen.sigterm_at.is_none() {
                // #407: idle means EVERY slot map is quiet — a busy
                // cron / qconsumer / wfops slot holds the drain open
                // (until the deadline SIGKILLs) just like HTTP does.
                let idle = Self::draining_idle(gen);
                if !idle {
                    gen.wu_idle_since = None;
                    if now >= gen.deadline {
                        self.runtime
                            .stats
                            .drain_forced
                            .fetch_add(1, Ordering::Relaxed);
                        tracing::warn!(
                            tenant = %self.tenant_id,
                            gen = gen.id,
                            "drain deadline exceeded; SIGKILL"
                        );
                        // MIG-12: any waitUntil work still armed dies
                        // with the process — counted as dropped.
                        Self::note_waituntil_dropped(&self.tenant_id, gen, "drain_deadline");
                        signal_process_group(gen.pid, libc::SIGKILL);
                        gen.killed = true;
                    }
                    continue;
                }
                // All-slot idle. Without a probe surface (or with the
                // grace disabled) the generation SIGTERMs exactly as
                // before — same-turn, zero added latency (MIG-11).
                // MIG-12-r2: a serialized-DO-switch generation's wait
                // is bounded by the smaller do-switch budget — its
                // drain sits inside the switch-hold window, so a full
                // `wait_until_grace` stall would blow the hold into
                // 503s. `0` on EITHER bound disables the wait here.
                let wu_grace = if gen.do_switch {
                    wu_grace_do
                } else {
                    self.wait_until_grace
                };
                if gen.waituntil.is_none() || wu_grace.is_zero() {
                    // #464: with the waitUntil wait disabled there is
                    // no bundled usage fetch — fold the final counts
                    // with one standalone probe before SIGTERM
                    // (bounded by `probe_timeout`; a failed/timed-out
                    // probe keeps last-known totals and SIGTERMs).
                    // Generations without DO storage seeded
                    // `usage_final_done`, and generations without a
                    // probe endpoint have nothing to fold — both keep
                    // the same-turn SIGTERM exactly as before.
                    if !gen.usage_final_done && gen.waituntil.is_some() {
                        if let Some((_, sent)) = gen.usage_final_probe {
                            if now.duration_since(sent) >= self.probe_timeout {
                                gen.usage_final_done = true;
                                gen.usage_final_probe = None;
                            } else {
                                continue;
                            }
                        }
                        if !gen.usage_final_done {
                            self.do_usage_seq += 1;
                            let seq = self.do_usage_seq;
                            gen.usage_final_probe = Some((seq, now));
                            usage_final_probes.push((
                                gen.id,
                                seq,
                                gen.waituntil
                                    .clone()
                                    .expect("waituntil checked non-empty above"),
                            ));
                            continue;
                        }
                    }
                    signal_process_group(gen.pid, libc::SIGTERM);
                    if gen.do_switch {
                        let elapsed = now.duration_since(gen.entered_at);
                        crate::metrics::registry().observe(
                            "of_host_do_switch_stage_seconds",
                            &[("tenant", &self.tenant_id), ("stage", "drain_to_sigterm")],
                            elapsed.as_secs_f64(),
                        );
                        self.runtime
                            .switch_gate
                            .record_stage("drain_to_sigterm", elapsed);
                    }
                    gen.sigterm_at = Some(now);
                    continue;
                }
                // MIG-12: defer SIGTERM while THIS generation's own
                // pending ctx.waitUntil work is unsettled — bounded by
                // `wu_grace` (the do-switch budget for do_switch
                // generations) from the first idle observation.
                let idle_since = *gen.wu_idle_since.get_or_insert(now);
                // `drain_timeout` is the TOTAL cap — the waitUntil wait
                // can never extend past it (spec: SIGKILL at deadline).
                if now >= gen.deadline {
                    self.runtime
                        .stats
                        .drain_forced
                        .fetch_add(1, Ordering::Relaxed);
                    Self::note_waituntil_dropped(&self.tenant_id, gen, "drain_deadline");
                    signal_process_group(gen.pid, libc::SIGKILL);
                    gen.killed = true;
                    continue;
                }
                // An in-flight probe that outlived its timeout is a
                // failure, not a stall — resolve it now (fail closed).
                if let Some((_, sent)) = gen.wu_probe {
                    if now.duration_since(sent) >= self.probe_timeout {
                        gen.wu_probe = None;
                        gen.wu_last = Some(WuVerdict::Failed);
                    }
                }
                let sigterm_clean = matches!(gen.wu_last, Some(WuVerdict::Pending(0)));
                let probe_failed = matches!(gen.wu_last, Some(WuVerdict::Failed));
                // The grace clock is capped at the drain deadline — a
                // generation that went idle just before it gets no
                // extra runway.
                let grace_deadline = (idle_since + wu_grace).min(gen.deadline);
                let grace_expired = now >= grace_deadline;
                if sigterm_clean || probe_failed || grace_expired {
                    // #464: the verdict that brought us here normally
                    // carries the bundled final fold
                    // (`on_wu_probe_result` set `usage_final_done`).
                    // The exceptions — grace expiring before the
                    // first verdict lands, or a locally-expired probe
                    // — SIGTERM through one standalone final probe
                    // (bounded by `probe_timeout`; the drain deadline
                    // above still hard-caps the wait).
                    if !gen.usage_final_done {
                        if let Some((_, sent)) = gen.usage_final_probe {
                            if now.duration_since(sent) >= self.probe_timeout {
                                gen.usage_final_done = true;
                                gen.usage_final_probe = None;
                            } else {
                                continue;
                            }
                        }
                        if !gen.usage_final_done {
                            self.do_usage_seq += 1;
                            let seq = self.do_usage_seq;
                            gen.usage_final_probe = Some((seq, now));
                            usage_final_probes.push((
                                gen.id,
                                seq,
                                gen.waituntil
                                    .clone()
                                    .expect("waituntil checked non-empty above"),
                            ));
                            continue;
                        }
                    }
                    if probe_failed {
                        Self::note_waituntil_dropped(&self.tenant_id, gen, "probe_failed");
                    } else if grace_expired && !sigterm_clean {
                        // MIG-12-r2: name the bound that fired — on a
                        // do_switch generation the smaller do-switch
                        // budget is what truncates the wait.
                        let reason = if gen.do_switch
                            && self.do_switch_wait_until_grace <= self.wait_until_grace
                        {
                            "do_switch_grace_expired"
                        } else {
                            "grace_expired"
                        };
                        Self::note_waituntil_dropped(&self.tenant_id, gen, reason);
                    }
                    signal_process_group(gen.pid, libc::SIGTERM);
                    if gen.do_switch {
                        let elapsed = now.duration_since(gen.entered_at);
                        crate::metrics::registry().observe(
                            "of_host_do_switch_stage_seconds",
                            &[("tenant", &self.tenant_id), ("stage", "drain_to_sigterm")],
                            elapsed.as_secs_f64(),
                        );
                        self.runtime
                            .switch_gate
                            .record_stage("drain_to_sigterm", elapsed);
                        // MIG-12-r2: sub-stage — the post-idle
                        // waitUntil wait INSIDE drain_to_sigterm.
                        // Only observed when the generation actually
                        // entered the wait (wu_idle_since armed).
                        if let Some(idle_since) = gen.wu_idle_since {
                            let waituntil = now.duration_since(idle_since);
                            crate::metrics::registry().observe(
                                "of_host_do_switch_stage_seconds",
                                &[("tenant", &self.tenant_id), ("stage", "waituntil_wait")],
                                waituntil.as_secs_f64(),
                            );
                            self.runtime
                                .switch_gate
                                .record_stage("waituntil_wait", waituntil);
                        }
                    }
                    gen.sigterm_at = Some(now);
                } else if gen.wu_probe.is_none() && now >= gen.wu_next_at {
                    self.wu_probe_seq += 1;
                    let seq = self.wu_probe_seq;
                    gen.wu_probe = Some((seq, now));
                    gen.wu_next_at = now + WU_PROBE_INTERVAL;
                    probes.push((
                        gen.id,
                        seq,
                        gen.waituntil
                            .clone()
                            .expect("waituntil checked non-empty above"),
                        gen.had_do_storage,
                    ));
                }
            } else if now >= gen.sigterm_at.expect("checked") + self.kill_grace
                // #410: a do_switch generation that ignored SIGTERM
                // is force-killed at its hold-capped deadline too,
                // not one kill-grace past it — the deadline already
                // reserves the launch remainder inside the hold.
                || (gen.do_switch && now >= gen.deadline)
            {
                signal_process_group(gen.pid, libc::SIGKILL);
                gen.killed = true;
            }
        }
        for (gen, seq, endpoint, fetch_usage) in probes {
            self.spawn_wu_probe(gen, seq, endpoint, fetch_usage);
        }
        for (gen, seq, endpoint) in usage_final_probes {
            self.spawn_do_usage_probe(gen, seq, endpoint, true);
        }
    }

    /// MIG-12-r2: the waitUntil grace that binds THIS draining
    /// generation — a serialized-DO-switch generation is capped at
    /// the smaller do-switch budget because its drain extends the
    /// switch-hold window; every other generation uses the global
    /// `wait_until_grace`. `0` on the applicable bound disables the
    /// wait (idle → same-turn SIGTERM).
    fn effective_wu_grace(&self, gen: &DrainingGen) -> Duration {
        if gen.do_switch {
            self.wait_until_grace.min(self.do_switch_wait_until_grace)
        } else {
            self.wait_until_grace
        }
    }

    /// #410: the drain deadline budget for a generation entering
    /// draining. Non-switch drains keep the full `drain_timeout`.
    /// A do_switch drain sits inside the switch-hold window (held
    /// requests 503 at `switch_hold_budget`), so its total idle
    /// wait is capped at `budget - effective do-switch grace` —
    /// leaving the grace-sized remainder for the new generation's
    /// launch before held requests time out — and never above
    /// `drain_timeout`. `None`/zero budget (holding disabled)
    /// leaves the deadline unbounded by the hold.
    fn effective_drain_timeout(&self, do_switch: bool) -> Duration {
        if !do_switch {
            return self.drain_timeout;
        }
        match self.switch_hold_budget {
            Some(budget) if !budget.is_zero() => {
                let grace = self.wait_until_grace.min(self.do_switch_wait_until_grace);
                self.drain_timeout.min(budget.saturating_sub(grace))
            }
            _ => self.drain_timeout,
        }
    }

    /// MIG-12: count the drop + one structured WARN. `pending` is the
    /// last observed count — `pending_known=false` when none was ever
    /// established (never probed; last probe Failed), so an unknown
    /// count is never emitted as a real number. Never tenant payload.
    fn note_waituntil_dropped(tenant: &str, gen: &DrainingGen, reason: &'static str) {
        if gen.waituntil.is_none() {
            return;
        }
        crate::metrics::registry().inc(
            "of_host_waituntil_dropped_total",
            &[("reason", reason)],
            1.0,
        );
        let (pending, pending_known) = match gen.wu_last {
            Some(WuVerdict::Pending(n)) => (n, true),
            _ => (0, false),
        };
        tracing::warn!(
            tenant = %tenant,
            gen = gen.id,
            pending,
            pending_known,
            reason,
            "waitUntil work dropped: generation signalled with pending or unknown waitUntil"
        );
    }

    /// MIG-12: fire the bounded aggregate probe off-actor (same model
    /// as the heartbeat probe — spawn_blocking on a fixed timeout,
    /// result through `Ev::WuProbeResult`). #464: when `fetch_usage`
    /// is set (the draining generation declares DO storage), the same
    /// blocking round also fetches `/of/do-usage`, so the verdict
    /// that SIGTERMs the generation carries the final counters —
    /// folding them needs no extra drain latency beyond this probe.
    fn spawn_wu_probe(&mut self, gen: u64, seq: u64, endpoint: WorkerEndpoint, fetch_usage: bool) {
        let tx = self.ev_tx.clone();
        let budget = self.probe_timeout;
        tokio::spawn(async move {
            let (verdict, usage) = match tokio::time::timeout(
                budget,
                tokio::task::spawn_blocking(move || {
                    let pending = wu_pending_probe(&endpoint, budget);
                    let usage = if fetch_usage {
                        crate::do_usage::do_usage_probe(&endpoint, budget)
                    } else {
                        None
                    };
                    (pending, usage)
                }),
            )
            .await
            {
                Ok(Ok((Some(pending), usage))) => (WuVerdict::Pending(pending), usage),
                Ok(Ok((None, usage))) => (WuVerdict::Failed, usage),
                // Join error, probe panic, IO error, bad reply —
                // everything non-Pending is a failed probe (fail
                // closed, never a hang).
                _ => (WuVerdict::Failed, None),
            };
            let _ = tx.try_send(Ev::WuProbeResult {
                gen,
                seq,
                verdict,
                usage,
            });
        });
    }

    /// MIG-12: the probe landed — only the registered (gen, seq)
    /// accepts it; a stale result never moves a newer generation.
    /// Then re-service draining so `Pending(0)` SIGTERMs in the same
    /// turn rather than waiting out `WU_PROBE_INTERVAL`.
    /// #464: the bundled usage snapshot folds into this generation's
    /// tracker BEFORE the drain re-services, so a SIGTERM decided
    /// off this verdict already carries the final counts; failed
    /// usage fetches keep the last-known totals.
    fn on_wu_probe_result(
        &mut self,
        gen: u64,
        seq: u64,
        verdict: WuVerdict,
        usage: Option<crate::do_usage::DoUsageSnapshot>,
    ) {
        let now = Instant::now();
        let found = self
            .draining
            .iter_mut()
            .any(|g| g.id == gen && matches!(g.wu_probe, Some((s, _)) if s == seq));
        if !found {
            return;
        }
        let mut deltas: Option<BTreeMap<(String, String), crate::do_usage::DoUsageCounters>> = None;
        if let Some(g) = self.draining.iter_mut().find(|g| g.id == gen) {
            g.wu_probe = None;
            g.wu_last = Some(verdict);
            g.wu_next_at = now + WU_PROBE_INTERVAL;
            if g.had_do_storage {
                // Every wu probe round attempts the bundled usage
                // fetch (see `spawn_wu_probe`), success or failure —
                // the final pre-SIGTERM fold has landed either way.
                g.usage_final_done = true;
                if let Some(snapshot) = &usage {
                    deltas = Some(g.do_usage.fold(snapshot));
                }
            }
        }
        if let Some(deltas) = deltas {
            self.runtime.record_do_usage_deltas(&deltas);
        }
        self.service_draining(now);
    }

    /// #464: fire one bounded DO-usage probe off-actor (same model
    /// as `spawn_wu_probe` — `spawn_blocking` on a fixed timeout,
    /// result through `Ev::DoUsageResult`). `final_probe` marks the
    /// pre-SIGTERM fold of a draining generation.
    fn spawn_do_usage_probe(
        &mut self,
        gen: u64,
        seq: u64,
        endpoint: WorkerEndpoint,
        final_probe: bool,
    ) {
        let tx = self.ev_tx.clone();
        let budget = self.probe_timeout;
        tokio::spawn(async move {
            let snapshot = match tokio::time::timeout(
                budget,
                tokio::task::spawn_blocking(move || {
                    crate::do_usage::do_usage_probe(&endpoint, budget)
                }),
            )
            .await
            {
                Ok(Ok(snapshot)) => snapshot,
                _ => None,
            };
            let _ = tx.try_send(Ev::DoUsageResult {
                gen,
                seq,
                snapshot,
                final_probe,
            });
        });
    }

    /// #464: a usage probe landed. Final probes fold into their
    /// draining generation and re-service draining so a deferred
    /// SIGTERM fires in the same turn; periodic polls fold into the
    /// active generation (or its draining successor — the tracker
    /// moved with it). A failed probe (`snapshot: None`) keeps
    /// last-known totals and is counted, never panicked on.
    fn on_do_usage_result(
        &mut self,
        gen: u64,
        seq: u64,
        snapshot: Option<crate::do_usage::DoUsageSnapshot>,
        final_probe: bool,
    ) {
        if final_probe {
            let mut deltas: Option<BTreeMap<(String, String), crate::do_usage::DoUsageCounters>> =
                None;
            let found = self.draining.iter_mut().any(|g| {
                if g.id == gen && matches!(g.usage_final_probe, Some((s, _)) if s == seq) {
                    g.usage_final_probe = None;
                    g.usage_final_done = true;
                    if let Some(snapshot) = &snapshot {
                        deltas = Some(g.do_usage.fold(snapshot));
                    }
                    true
                } else {
                    false
                }
            });
            if snapshot.is_none() && found {
                crate::metrics::registry().inc(
                    "of_host_do_usage_probe_failures_total",
                    &[("tenant", &self.tenant_id), ("kind", "final")],
                    1.0,
                );
            }
            if let Some(deltas) = deltas {
                self.runtime.record_do_usage_deltas(&deltas);
            }
            self.service_draining(Instant::now());
            return;
        }
        let bound = matches!(
            self.do_usage_poll_in_flight,
            Some((g, s, _)) if g == gen && s == seq
        );
        if !bound {
            return; // stale poll (superseded or expired) — dropped
        }
        self.do_usage_poll_in_flight = None;
        let Some(snapshot) = &snapshot else {
            crate::metrics::registry().inc(
                "of_host_do_usage_probe_failures_total",
                &[("tenant", &self.tenant_id), ("kind", "poll")],
                1.0,
            );
            return;
        };
        let mut deltas: Option<BTreeMap<(String, String), crate::do_usage::DoUsageCounters>> = None;
        if let Some(active) = self.active.as_mut().filter(|g| g.id == gen) {
            deltas = Some(active.do_usage.fold(snapshot));
        } else if let Some(g) = self.draining.iter_mut().find(|g| g.id == gen) {
            // The generation entered draining while the poll was in
            // flight; its tracker moved with it, so the fold is the
            // same delta chain (the final fold will refetch anyway).
            deltas = Some(g.do_usage.fold(snapshot));
        }
        if let Some(deltas) = deltas {
            self.runtime.record_do_usage_deltas(&deltas);
        }
    }

    /// #464: periodic DO-usage poll of the ACTIVE generation —
    /// driven from `on_tick`, gated on the poll interval, one probe
    /// in flight at a time (an expired slot frees without a result:
    /// the stale result is dropped by seq). Generations without DO
    /// storage have no counters and are never polled.
    fn drive_do_usage_poll(&mut self, now: Instant) {
        if self.do_usage_poll_interval.is_zero() {
            return;
        }
        if let Some((_, _, sent)) = self.do_usage_poll_in_flight {
            // The spawn wrapper always answers within `probe_timeout`
            // unless its `try_send` was dropped on a full channel;
            // expire the slot so polling never wedges shut.
            let expiry = self.probe_timeout * 2 + Duration::from_secs(1);
            if now.duration_since(sent) >= expiry {
                self.do_usage_poll_in_flight = None;
            }
        }
        if self.do_usage_poll_in_flight.is_some() || now < self.next_do_usage_poll {
            return;
        }
        let Some(active) = &self.active else { return };
        if active.spec.do_storage.is_none() {
            return;
        }
        let Some(endpoint) = active.spec.waituntil_endpoint.clone() else {
            return;
        };
        let gen = active.id;
        self.do_usage_seq += 1;
        let seq = self.do_usage_seq;
        self.do_usage_poll_in_flight = Some((gen, seq, now));
        self.next_do_usage_poll = now + self.do_usage_poll_interval;
        self.spawn_do_usage_probe(gen, seq, endpoint, false);
    }

    fn check_stopped(&mut self) {
        if self.state == TenantState::Draining
            && self.active.is_none()
            && self.draining.is_empty()
            && self.pending.is_none()
            // #409: the actor stays alive until an aborted child is
            // reaped and its leases fenced by the reap service —
            // Stopped would drop the actor (and fence from Drop)
            // while the child may still write.
            && self.dying_pending.is_empty()
            && self.preflight.is_none()
            && self.prewarm.is_none()
        {
            self.transit(Transition::Drained);
        }
    }

    fn next_wake(&self) -> Instant {
        let mut wake = Instant::now() + Duration::from_secs(3600);
        let mut consider = |t: Instant| {
            if t < wake {
                wake = t;
            }
        };
        consider(self.next_monitor);
        // Issue #401: while queued behind the host launch cap, poll
        // admission at a bounded cadence (the coordinator notify is
        // the fast path; this guarantees progress if it races).
        if self.launch_waiting {
            consider(Instant::now() + LAUNCH_ADMISSION_POLL);
        }
        // #464: the periodic DO-usage poll must wake the actor on
        // its own cadence (the monitor interval can be larger);
        // an in-flight poll's expiry wake frees a wedged slot.
        if !self.do_usage_poll_interval.is_zero()
            && self
                .active
                .as_ref()
                .is_some_and(|g| g.spec.waituntil_endpoint.is_some() && g.spec.do_storage.is_some())
        {
            consider(self.next_do_usage_poll);
        }
        if let Some((_, _, sent)) = self.do_usage_poll_in_flight {
            consider(sent + self.probe_timeout * 2 + Duration::from_secs(1));
        }
        // #409: poll the reap proof at the warm-watch cadence while
        // an aborted child is still dying (bounded by the reap
        // service's own timeout, so this never spins forever).
        if !self.dying_pending.is_empty() {
            consider(Instant::now() + WARM_WATCH_INTERVAL);
        }
        if let Some(cfg) = &self.s2z {
            if self.state == TenantState::Ready && self.hib.is_none() {
                consider(self.hib_next_eval);
            }
            if let Some(h) = &self.hib {
                consider(h.deadline);
                consider(Instant::now() + cfg.quiesce_poll);
            }
            if let Some(w) = &self.wake_run {
                consider(w.deadline);
            }
        }
        if let Some(t) = self.do_lease_wake {
            consider(t);
        }
        // Issue #422: wake at the snapshot flight's timeout so a
        // stuck flight is reported on time even when no other actor
        // deadline lands first (once — it is not reaped).
        if let Some(f) = self.do_snap_in_flight.as_ref().filter(|f| !f.stuck_warned) {
            consider(f.started_at + DO_SNAP_FLIGHT_TIMEOUT);
        }
        // Issue #1019: a due departing entry dispatches on the next
        // tick even when nothing else wakes the actor (fresh entries
        // from `final_snapshot_departing` are due NOW, so on_exited
        // is followed by an immediate service pass); a running
        // flight gets its stuck-report wake. Entries whose source
        // dir vanished (fail-closed latch) are excluded — waking
        // for them would busy-spin until an operator restores the
        // dir; the monitor tick still re-checks them.
        if let Some(f) = self
            .departing_snap_in_flight
            .as_ref()
            .filter(|f| !f.stuck_warned)
        {
            consider(f.started_at + DO_SNAP_FLIGHT_TIMEOUT);
        } else if self.departing_snap_in_flight.is_none() {
            let due = self
                .departing_snap_pending
                .values()
                .filter(|e| e.empty_ok || e.scope.class_dir.is_dir())
                .map(|e| e.next_retry_at)
                .min();
            if let Some(t) = due {
                consider(t);
            }
        }
        if let Some(t) = self.retry_at {
            consider(t);
        }
        if let Some(t) = self.cooldown_until {
            consider(t);
        }
        if let Some(ctx) = &self.prewarm {
            // L2: the episode's own deadline.
            consider(ctx.expires_at);
            // H2-r2: the parked warm generation is death-polled on
            // ticks — keep the period short so early-flip routes
            // never outlive the process for long.
            if ctx.warm.is_some() {
                consider(Instant::now() + WARM_WATCH_INTERVAL);
            }
        }
        for gen in &self.draining {
            // A SIGKILLed gen has nothing left to time: service_draining
            // skips it and only the exit watcher's event reaps it. Its
            // deadline / sigterm+grace are already in the past, so
            // considering them would busy-spin the actor until reap.
            if gen.killed {
                continue;
            }
            consider(gen.deadline);
            // #464: a deferred SIGTERM waits on the final usage
            // probe — wake at its timeout so the drain resolves to
            // SIGTERM (last-known totals) instead of hanging.
            if let Some((_, sent)) = gen.usage_final_probe {
                consider(sent + self.probe_timeout);
            }
            match gen.sigterm_at {
                Some(t) => consider(t + self.kill_grace),
                None => {
                    // #407: same all-slot idle accounting as
                    // `service_draining` — a cron/queue/workflow-busy
                    // gen must not spin this wake immediate.
                    let idle = Self::draining_idle(gen);
                    if !idle {
                        continue;
                    }
                    // MIG-12-r2: the bound that applies to THIS
                    // generation — do_switch drains use the smaller
                    // do-switch budget (`0` disables → immediate wake).
                    let wu_grace = self.effective_wu_grace(gen);
                    if gen.waituntil.is_none() || wu_grace.is_zero() {
                        // MIG-11: an idle unsignalled draining
                        // generation must not wait for the monitor
                        // tick — `enter_draining` signals it in the
                        // same turn, and this wake is the backstop for
                        // any path that reaches service_draining late
                        // (e.g. a slot's last guard released without a
                        // 1→0 transition observed).
                        consider(Instant::now());
                    } else {
                        // MIG-12: the waitUntil wait is bounded — wake
                        // for the next scheduled probe, the in-flight
                        // probe's timeout, and the grace deadline. An
                        // immediate `now` here would busy-spin until a
                        // verdict lands.
                        let idle_since = gen.wu_idle_since.unwrap_or_else(Instant::now);
                        consider(idle_since + wu_grace);
                        consider(gen.wu_next_at);
                        if let Some((_, sent)) = gen.wu_probe {
                            consider(sent + self.probe_timeout);
                        }
                    }
                }
            }
        }
        wake
    }

    // ---- drain ----

    fn begin_drain(&mut self, undeploy: bool) {
        if self.state == TenantState::Stopped {
            return;
        }
        self.undeploy |= undeploy;
        self.transit(Transition::BeginDrain);
        // Scale-to-zero: waiters get a typed failure (never a hang or a
        // fake success), the queue slot is withdrawn, and a quiescing
        // attempt is simply folded into the drain below.
        self.hib = None;
        if let Some(s) = &self.s2z {
            s.coordinator.cancel(&self.tenant_id);
        }
        // Issue #401: a draining tenant never launches again — leave
        // the admission queue (the held permit frees via abort below).
        self.launch_waiting = false;
        if let Some(c) = &self.launch_coordinator {
            c.cancel(&self.tenant_id);
        }
        self.finish_wake_err(crate::hibernate::WakeError::Failed("tenant-draining"));
        self.desired_spec = None;
        self.retry_at = None;
        self.cooldown_until = None;
        self.half_open = false;
        self.do_wait_since = None;
        self.do_switch_exit_at = None;
        // MIG-11-r2: drain means nothing keeps serving — held
        // waiters must resolve `NoServing`, not the false-404 branch.
        self.runtime.set_serving(false);
        // W4-r2: tenant drain abandons any open switch window —
        // held requests release into the honest not-ready surface.
        self.end_switch_window("aborted");
        self.abort_pending();
        let now = Instant::now();
        if let Some(active) = self.active.take() {
            self.enter_draining(active, now, false);
        }
        self.check_stopped();
    }

    fn abort_pending(&mut self) {
        // Issue #401: the aborted attempt frees its launch slot now;
        // a superseding launch re-admits through `admit_launch`.
        self.release_launch_permit();
        // MIG-9: an in-flight preflight is NOT a JoinHandle abort —
        // spawn_blocking ignores it once running. Flip the cancel flag
        // instead: the check's wait loop group-kills + reaps the child
        // inside one tick, then reports `Cancelled` (stale seq → the
        // late verdict is dropped when it lands).
        if let Some(ctx) = self.preflight.take() {
            ctx.cancel.store(true, Ordering::SeqCst);
        }
        if let Some(pending) = self.pending.take() {
            pending.task.abort();
            // #409: `abort()` only SCHEDULES cancellation — the
            // future (and its kill-on-drop child guard) drops when
            // the task next runs, and the orphan collector reaps
            // after that. Fencing the leases now let generation C
            // acquire and restore/replace the class dirs while B
            // was still writing them. Park the attempt in
            // `dying_pending` instead: `service_dying_pending`
            // fences strictly after the child is reaped, and every
            // launch in between is deferred.
            self.dying_pending.push(DyingPending {
                task: Some(pending.task),
                pid: None,
                child_pid: Some(pending.child_pid),
                leases: pending.leases,
                work_dir: pending.work_dir.clone(),
                // MIG-13-r3: an aborted swap leaves the warm gen's
                // dir spent — retired at reap, not under the child.
                retire_dir: pending.prewarm_swap,
                aborted_at: Instant::now(),
            });
        }
        if let Some(mut ctx) = self.prewarm.take() {
            let task = ctx.task.take();
            if let Some(t) = &task {
                t.abort();
            }
            let (pid, leases) = match &ctx.warm {
                Some(w) => (Some(w.gen.pid), w.gen.leases.clone()),
                None => (None, Vec::new()),
            };
            // Parked warm: the pid is known. Spawn in flight: the
            // pid arrives through the sink `launch_one` publishes.
            let child_pid = if pid.is_some() {
                None
            } else {
                Some(ctx.child_pid.clone())
            };
            let work_dir = ctx.work_dir.clone();
            // A spawned warm generation dies on its own kill-on-drop
            // guard when the ctx drops — it was never installed or
            // routed. The dir retire waits for the reap (#409),
            // like the pending path above.
            drop(ctx);
            self.dying_pending.push(DyingPending {
                task,
                pid,
                child_pid,
                leases,
                work_dir,
                retire_dir: true,
                aborted_at: Instant::now(),
            });
        }
        // MIG-13: with NO live generation, any still-published route
        // map can only be early-flip slots of a prewarmed generation
        // whose process just died (or a dead gen's stale map) —
        // revoked through the one helper so held requests never
        // resolve to a killed socket. When `active` is alive the maps
        // belong to it and stay untouched.
        self.revoke_early_routes("aborted");
        // Pre-spawn leases only: no child exists for this set yet
        // (the spawn task that would own it is the dying entry
        // above, already holding its own moved leases), so fencing
        // now cannot race a writer.
        if !self.pending_do_leases.is_empty() {
            Self::release_leases(
                &*self.deps.placement,
                &self.tenant_id,
                &self.pending_do_leases,
            );
            self.pending_do_leases.clear();
        }
        // MIG-17-r2 (H2): an aborted pending also retires the
        // serialized-switch carry — same departing/release path as
        // every other carry exit (no lease survives the attempt it
        // belonged to).
        self.drain_carried();
    }

    /// #409: reap service for aborted attempts. An entry completes
    /// only when its task has finished (the future — and its
    /// kill-on-drop child guard — actually dropped) AND its child
    /// pid is gone (reaped by tokio's orphan collector, not merely
    /// signalled). Only then are its leases fenced and its spent
    /// gen dir retired — the same writer-dead proof the draining
    /// exit path (`on_exited`) waits for. The pid proof is bounded:
    /// past `kill_grace` + 10 s with the task finished (SIGKILL was
    /// delivered at the drop; the remaining state can only be an
    /// unreaped zombie) the entry completes with a warning instead
    /// of gating the tenant forever. A task that has NOT finished
    /// never completes — its child is still owned by live code.
    /// Polled from `on_tick` (woken every `WARM_WATCH_INTERVAL`
    /// while dying entries exist, like the parked-warm death poll).
    fn service_dying_pending(&mut self) {
        if self.dying_pending.is_empty() {
            return;
        }
        let bound = self.kill_grace + Duration::from_secs(10);
        let mut completed_any = false;
        let mut i = 0;
        while i < self.dying_pending.len() {
            let (reaped, timed_out) = {
                let d = &self.dying_pending[i];
                let task_done = d.task.as_ref().is_none_or(|t| t.is_finished());
                let pid = d.pid.or_else(|| {
                    d.child_pid.as_ref().and_then(|s| {
                        let v = s.load(Ordering::SeqCst);
                        (v != 0).then_some(v)
                    })
                });
                let pid_dead = pid.is_none_or(|p| !crate::launch::pid_alive(p));
                let timed_out = task_done && d.aborted_at.elapsed() > bound;
                (task_done && (pid_dead || timed_out), timed_out && !pid_dead)
            };
            if !reaped {
                i += 1;
                continue;
            }
            let d = self.dying_pending.remove(i);
            if timed_out {
                tracing::warn!(
                    tenant = %self.tenant_id,
                    classes = d.leases.len(),
                    "aborted pending child not reaped within bound after task drop (SIGKILL already delivered at the drop, so the pid cannot run); releasing leases anyway"
                );
            }
            Self::release_leases(&*self.deps.placement, &self.tenant_id, &d.leases);
            if d.retire_dir {
                self.retire_prewarm_dir(&d.work_dir);
            }
            completed_any = true;
        }
        if completed_any {
            self.check_stopped();
            if self.dying_pending.is_empty() && self.launch_deferred {
                self.launch_deferred = false;
                // Only states whose launch drives were already
                // admitted resume here — a hibernating/hibernated or
                // draining tenant must not be launched by a reap.
                if matches!(
                    self.state,
                    TenantState::Starting
                        | TenantState::Ready
                        | TenantState::SwitchFailed
                        | TenantState::Waking
                ) {
                    self.start_pending_launch(false);
                }
            }
        }
    }

    /// Start a launch attempt for `desired_spec`.
    ///
    /// MIG-9: this is now only the attempt prelude — pick the full
    /// desired or the exclusion-reduced re-assembly, then hand off to
    /// `preflight_or_launch`. The `workerd test` gate (when needed)
    /// runs on a blocking-pool thread and reports back via
    /// `Ev::PreflightDone`; everything after it lives in
    /// `launch_after_preflight`. A config workerd cannot load still
    /// never reaches the serialized DO switch below, and the bounded
    /// switch-retry budget still applies — only the actor thread is
    /// no longer pinned while the check runs.
    fn start_pending_launch(&mut self, _boot: bool) {
        // #409: never launch over an aborted-but-unreaped child —
        // its leases are still held, and this attempt's pipeline
        // could re-acquire and open the class dirs while the dying
        // child still writes them. Defer; the reap service
        // re-drives the launch when the last dying child lands.
        if !self.dying_pending.is_empty() {
            self.launch_deferred = true;
            return;
        }
        if self.pending.is_some()
            || self.preflight.is_some()
            // MIG-13-r2/M3: a prewarm SPAWN in flight is already a
            // launch attempt for this desired — re-entering could
            // stack a third workerd on top of (old gen + warm spawn).
            // Once `warm` arms this call is exactly how the post-drain
            // consume runs, so it must pass then.
            || self.prewarm.as_ref().is_some_and(|p| p.warm.is_none())
        {
            return;
        }
        let Some(desired_spec) = self.desired_spec.clone() else {
            return;
        };
        // Issue #401: every launch cause (initial boot, crash
        // restart, switch, half-open retry) passes the host-wide
        // launch cap here — before preflight, DO placement and spawn.
        // Queued attempts re-drive from `on_tick`/`launch_notify`.
        // Wake launches already hold a wake-coordinator permit and
        // are exempt inside `admit_launch`.
        if !self.admit_launch() {
            return;
        }
        // MIG-4/MIG-9: initial attempt = the full desired, or the
        // reduced re-assembly when exclusions are already recorded
        // (identical to the old launch_attempt_spec prelude).
        let attempt: Box<TenantLaunchSpec> = if self.excluded.is_empty() {
            Box::new((*desired_spec).clone())
        } else {
            match self.assemble_excluded(&desired_spec) {
                Ok(spec) => spec,
                Err(why) => {
                    self.on_launch_failed(SpawnFailure {
                        reason: "assemble",
                        detail: Some(why),
                    });
                    return;
                }
            }
        };
        self.preflight_or_launch(attempt, desired_spec);
    }

    /// W1-r2: whether `attempt` still needs the `workerd test` gate —
    /// only serialized capnp configs, and only once per content digest
    /// (a passing digest never re-runs: serialized re-entry and retry
    /// re-assembly render identical bytes ⇒ identical verdict).
    fn preflight_needed(&self, spec: &TenantLaunchSpec) -> bool {
        if spec.config_path.file_name().and_then(|n| n.to_str()) != Some("config.capnp") {
            return false;
        }
        self.preflight_ok_digest.as_deref() != Some(spec.config_digest.as_str())
    }

    /// Build the loopback-addressed twin config the check actually
    /// runs — `workerd test` BINDS declared sockets, so the probe uses
    /// the isolated variant (same dir ⇒ same embeds) and never
    /// collides with the live generation's `unix:` sockets.
    ///
    /// The check child runs as the tenant uid under isolation (same as
    /// the live launch), so the scratch disk dirs and the twin config
    /// get the same ownership handoff as the assembled generation dir
    /// (already chowned by assemble, before this runs); the
    /// secret-bearing twin lands 0600 via the shared atomic writer.
    fn preflight_prep(spec: &TenantLaunchSpec) -> Result<PathBuf, String> {
        let text =
            std::fs::read_to_string(&spec.config_path).map_err(|e| format!("config read: {e}"))?;
        let scratch = spec.work_dir.join("preflight-disks");
        std::fs::create_dir_all(&scratch).map_err(|e| format!("preflight dir: {e}"))?;
        let twin = spec.work_dir.join("config.preflight.capnp");
        let isolated = of_config::check::isolated_variant(&text, &scratch)
            .map_err(|e| format!("preflight config: {e}"))?;
        crate::assemble::chown_gen_dir(&scratch, spec.isolation)
            .map_err(|e| format!("preflight dir: {e}"))?;
        if let Ok(entries) = std::fs::read_dir(&scratch) {
            for e in entries.flatten() {
                if e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                    crate::assemble::chown_gen_dir(&e.path(), spec.isolation)
                        .map_err(|e| format!("preflight dir: {e}"))?;
                }
            }
        }
        of_securefs::atomic_write_ephemeral(&twin, isolated.as_bytes(), 0o600)
            .map_err(|e| format!("preflight config: {e}"))?;
        crate::assemble::chown_isolated(&twin, spec.isolation)
            .map_err(|e| format!("preflight config: {e}"))?;
        Ok(twin)
    }

    /// Whether the host runs with per-tenant isolation (the
    /// assembler's policy) — the preflight fails closed when it does
    /// and a spec carries no tenant identity.
    fn isolation_required(&self) -> bool {
        self.deps
            .assembler
            .as_ref()
            .is_some_and(|a| a.isolation_required())
    }

    /// MIG-9: run the bounded config preflight OFF the actor thread
    /// when the digest needs it, else proceed straight to launch. The
    /// verdict arrives as [`Ev::PreflightDone`] — while it is in flight
    /// the actor still services cmds/evs, so Apply/Stop/Undeploy and
    /// sibling tenants are never pinned behind one `workerd test`.
    ///
    /// Failure handling is identical to the old synchronous loop:
    /// attribute the detail, try one bounded exclusion step, and either
    /// recurse on the reduced attempt or take the classic failure path.
    fn preflight_or_launch(
        &mut self,
        attempt: Box<TenantLaunchSpec>,
        desired: Box<TenantLaunchSpec>,
    ) {
        if !self.preflight_needed(&attempt) {
            self.launch_after_preflight(attempt, &desired);
            return;
        }
        match Self::preflight_prep(&attempt) {
            Ok(twin) => self.spawn_preflight(attempt, desired, twin),
            Err(detail) => {
                self.record_attribution(&detail);
                match self.exclusion_step(&desired, &detail) {
                    Ok(next) => self.preflight_or_launch(next, desired),
                    Err(failure) => self.on_launch_failed(failure),
                }
            }
        }
    }

    /// MIG-9: dispatch the check onto the blocking pool and forward the
    /// typed verdict through `ev_tx`. The inner check owns admission +
    /// exec deadlines AND the child's process-group kill/reap; the
    /// outer `tokio::time::timeout` only guards a wedged blocking task
    /// (pool starvation, unkillable sleep), flipping `cancel` so even
    /// that path kills the group instead of detaching it.
    fn spawn_preflight(
        &mut self,
        attempt: Box<TenantLaunchSpec>,
        desired: Box<TenantLaunchSpec>,
        twin: PathBuf,
    ) {
        self.preflight_seq += 1;
        let seq = self.preflight_seq;
        let cancel = Arc::new(AtomicBool::new(false));
        let binary = attempt.binary.clone();
        let external_addrs = attempt.external_addrs.clone();
        let extra_args = attempt.extra_args.clone();
        let needles: Vec<String> = attempt
            .env
            .values()
            .map(|v| v.expose().to_string())
            .chain(attempt.base_env.values().cloned())
            .collect();
        let isolation = preflight_isolation(&attempt, self.isolation_required());
        let timeout = self.preflight_timeout;
        self.preflight = Some(PreflightCtx {
            seq,
            attempt,
            desired,
            cancel: cancel.clone(),
        });
        let ev_tx = self.ev_tx.clone();
        let r = crate::metrics::registry();
        r.add("of_host_preflight_checks_in_flight", &[], 1.0);
        tokio::spawn(async move {
            let t0 = Instant::now();
            let cancel_in_check = cancel.clone();
            let join = tokio::task::spawn_blocking(move || {
                preflight_workerd_cancellable(
                    &binary,
                    &twin,
                    &external_addrs,
                    &extra_args,
                    needles.into_iter(),
                    &isolation,
                    timeout,
                    cancel_in_check,
                )
            });
            // Outer bound = inner budget + slack — the inner check owns
            // the admission + exec deadlines, so a timeout here means
            // the blocking task itself is wedged. spawn_blocking cannot
            // be aborted once running: flip `cancel` and let the check
            // kill + reap the group, then drop the (detached) handle.
            let result = match tokio::time::timeout(timeout + Duration::from_secs(10), join).await {
                Ok(Ok(res)) => res,
                Ok(Err(e)) => Err(of_config::check::CheckFailure {
                    kind: of_config::check::CheckKind::Rejected,
                    detail: format!("preflight task join: {e}"),
                }),
                Err(_) => {
                    cancel.store(true, Ordering::SeqCst);
                    Err(of_config::check::CheckFailure {
                        kind: of_config::check::CheckKind::Timeout,
                        detail: "preflight wedged past actor-side bound".into(),
                    })
                }
            };
            let elapsed = t0.elapsed();
            let r = crate::metrics::registry();
            r.add("of_host_preflight_checks_in_flight", &[], -1.0);
            r.observe(
                "of_host_preflight_check_seconds",
                &[],
                elapsed.as_secs_f64(),
            );
            let outcome = match &result {
                Ok(()) => "ok",
                Err(f) => match f.kind {
                    of_config::check::CheckKind::Rejected => "rejected",
                    of_config::check::CheckKind::Timeout => "timeout",
                    of_config::check::CheckKind::AdmissionTimeout => "admission-timeout",
                    of_config::check::CheckKind::Cancelled => "cancelled",
                },
            };
            r.inc(
                "of_host_preflight_checks_total",
                &[("outcome", outcome)],
                1.0,
            );
            let _ = ev_tx
                .send(Ev::PreflightDone {
                    seq,
                    result,
                    elapsed_ms: elapsed.as_millis() as u64,
                })
                .await;
        });
    }

    /// MIG-9: land the off-actor verdict. `seq` must match the
    /// registered ctx — a superseded or actor-cancelled check is
    /// abandoned without touching launch state. The desired that
    /// produced `ctx.attempt` must still BE the desired (the
    /// Crashed/CircuitOpen Apply path can swap `desired_spec` without
    /// aborting an in-flight preflight; a stale verdict restarts
    /// against the current desired instead of launching old bytes).
    fn on_preflight_done(
        &mut self,
        seq: u64,
        result: Result<(), of_config::check::CheckFailure>,
        elapsed_ms: u64,
    ) {
        match self.preflight.as_ref() {
            Some(c) if c.seq == seq => {}
            _ => return,
        }
        let ctx = self.preflight.take().expect("ctx checked above");
        if !self
            .desired_spec
            .as_ref()
            .is_some_and(|d| d.config_digest == ctx.desired.config_digest)
        {
            self.start_pending_launch(false);
            return;
        }
        match result {
            Ok(()) => {
                tracing::info!(
                    tenant = %self.tenant_id,
                    digest = %ctx.attempt.config_digest,
                    elapsed_ms,
                    "preflight: config loads"
                );
                self.preflight_ok_digest = Some(ctx.attempt.config_digest.clone());
                self.launch_after_preflight(ctx.attempt, &ctx.desired);
            }
            Err(f) if f.kind == of_config::check::CheckKind::Cancelled => {
                // Actor-side abort (stop/supersede): the process group
                // is already dead — restart cleanly against the current
                // desired; never report a config verdict.
                self.start_pending_launch(false);
            }
            Err(f) => {
                tracing::warn!(
                    tenant = %self.tenant_id,
                    digest = %ctx.attempt.config_digest,
                    detail = %f.detail,
                    elapsed_ms,
                    "preflight: config rejected (old generation keeps serving, no drain)"
                );
                self.record_attribution(&f.detail);
                match self.exclusion_step(&ctx.desired, &f.detail) {
                    Ok(next) => self.preflight_or_launch(next, ctx.desired),
                    Err(failure) => self.on_launch_failed(failure),
                }
            }
        }
    }

    /// MIG-4: stderr `service worker-<id>` attribution for the
    /// current desired — validated ids only (charset + membership in
    /// the desired tenant). Stored on the runtime so readyz can name
    /// the blamed workers in `tenant_failures`. Parse result is
    /// untrusted input: it only ever labels THIS tenant's own workers.
    fn record_attribution(&mut self, detail: &str) {
        let Some(tenant) = self
            .desired_spec
            .as_ref()
            .and_then(|s| s.relaunch.as_ref().map(|rl| &rl.tenant))
        else {
            return;
        };
        let mut added = false;
        for id in crate::exclusion::parse_failed_services(detail) {
            if tenant.workers.iter().any(|w| w.worker_id == id) && self.attributed.insert(id) {
                added = true;
            }
        }
        if added {
            self.runtime
                .set_attributed_workers(self.attributed.iter().cloned().collect());
        }
    }

    /// One exclusion iteration: attribute the failure, gate the
    /// candidate(s) on [`crate::exclusion::exclusion_verdict`], and
    /// reassemble the reduced spec. `Err(SpawnFailure)` = give up —
    /// the caller records the launch failure normally.
    fn exclusion_step(
        &mut self,
        desired: &TenantLaunchSpec,
        detail: &str,
    ) -> Result<Box<TenantLaunchSpec>, SpawnFailure> {
        let give_up = |reason: &'static str| -> SpawnFailure {
            SpawnFailure {
                reason,
                detail: Some(detail.to_string()),
            }
        };
        let Some(rl) = desired.relaunch.clone() else {
            // No reassembly context (hand-built spec / unit tests) —
            // exclusion is impossible; classic failure path.
            return Err(give_up("config-load"));
        };
        if self.deps.assembler.is_none() {
            return Err(give_up("config-load"));
        }
        let mut added = false;
        for id in crate::exclusion::parse_failed_services(detail) {
            if self.excluded.contains(&id) {
                continue;
            }
            match crate::exclusion::exclusion_verdict(&rl.tenant, &id, &self.excluded) {
                Ok(()) => {
                    crate::metrics::registry().inc(
                        "of_host_generation_exclusions_total",
                        &[("tenant", &self.tenant_id)],
                        1.0,
                    );
                    tracing::warn!(
                        tenant = %self.tenant_id,
                        worker = %id,
                        "config-load attributed to worker; rebuilding generation without it (MIG-4)"
                    );
                    self.excluded.insert(id);
                    added = true;
                }
                Err(why) => {
                    crate::metrics::registry().inc(
                        "of_host_generation_exclusion_ineligible_total",
                        &[("tenant", &self.tenant_id), ("reason", why.code())],
                        1.0,
                    );
                    tracing::warn!(
                        tenant = %self.tenant_id,
                        worker = %id,
                        reason = why.code(),
                        "worker not excludable; keeping whole-tenant failure path"
                    );
                }
            }
        }
        if !added {
            return Err(give_up("config-load"));
        }
        self.assemble_excluded(desired).map_err(|why| SpawnFailure {
            reason: "assemble",
            detail: Some(format!("{why}; original config-load stderr: {detail}")),
        })
    }

    /// Reassemble `desired` minus `self.excluded` — the reduced spec
    /// keeps the FULL `relaunch` context (`self.excluded` is the
    /// single filter applied at every rebuild) and gets the desired
    /// `config_digest` stamped AFTER a successful preflight.
    /// `Err` carries the operator-facing reason the reduced generation
    /// could not be built — it surfaces as the tenant failure detail,
    /// where a bare `assemble` token tells nobody anything.
    fn assemble_excluded(
        &mut self,
        desired: &TenantLaunchSpec,
    ) -> Result<Box<TenantLaunchSpec>, String> {
        let Some(asm) = self.deps.assembler.clone() else {
            return Err("no assembler configured".to_string());
        };
        let Some(rl) = desired.relaunch.clone() else {
            return Err("launch spec carries no relaunch context".to_string());
        };
        let Some(tenant) = crate::exclusion::filtered_tenant(&rl.tenant, &self.excluded) else {
            return Err("every worker was excluded as a config-load failure".to_string());
        };
        let gen = self.deps.gen_counter.fetch_add(1, Ordering::Relaxed) + 1;
        match asm.assemble(&tenant, rl.revision, gen) {
            Ok(mut spec) => {
                spec.relaunch = desired.relaunch.clone();
                Ok(Box::new(spec))
            }
            Err(error) => {
                tracing::warn!(
                    tenant = %self.tenant_id,
                    %error,
                    "exclusion reassembly failed"
                );
                Err(error.to_string())
            }
        }
    }

    /// MIG-9: everything `start_pending_launch` used to do AFTER the
    /// synchronous preflight — serialized DO switching (P3c-1 P0),
    /// lease acquisition, transfer handoff, snapshot/WAL restore,
    /// retry re-assembly, spawn. Runs inline when no preflight is
    /// needed, or from `on_preflight_done` once the check passes.
    ///
    /// P3c-1 P0 — serialized DO switching. A spec may only launch
    /// while NO live generation carries `do_storage` (a draining one
    /// may still be writing the shared class dirs). The ordering:
    ///   1. old generation → draining (SIGTERM → SIGKILL bound)
    ///   2. `draining` empty ⇒ old is DEAD (exit watchers fired)
    ///   3. only then the new generation launches and opens the dirs
    /// The wait is bounded (drain_timeout + kill_grace) and
    /// observable: `of_host_do_switch_waits_total` counts waiters and
    /// `of_host_do_switch_wait_seconds` records the wall-clock gap on
    /// install — during it, routing is empty (requests see the same
    /// not-ready surface as a crashed tenant).
    fn launch_after_preflight(
        &mut self,
        mut desired: Box<TenantLaunchSpec>,
        full_desired: &TenantLaunchSpec,
    ) {
        // #409: same gate as `start_pending_launch` — a preflight
        // verdict that lands while an aborted child is still dying
        // must not reach the placement pipeline (it would acquire
        // and open the class dirs under the dying writer). The
        // reap service re-drives from the desired spec.
        if !self.dying_pending.is_empty() {
            self.launch_deferred = true;
            return;
        }
        if !self.excluded.is_empty() {
            // The reduced generation serves the SAME desired — stamp
            // the full fingerprint so `expected == serving` holds for
            // the workers it does run (the excluded ones report
            // `config-load` via `excluded_workers`).
            desired.config_digest = full_desired.config_digest.clone();
            crate::metrics::registry().inc(
                "of_host_generation_excluded_workers",
                &[("tenant", &self.tenant_id)],
                self.excluded.len() as f64,
            );
        }
        // C1: bind this tenant's Cache API unix listener ONCE per
        // actor — data and socket survive generation switches (CF
        // per-zone semantics scoped to the tenant). A bind failure
        // DEGRADES instead of blocking the launch: the emitted
        // `cacheApiOutbound` then points at a missing socket and
        // workerd's `caches.*` ops throw explicitly (verified
        // upstream: connect failure → typed exception, never a fake
        // hit/store). Observable via metric + last_error.
        if self.cache_listener.is_none() {
            if let Some(svc) = &self.deps.cache {
                match svc.serve_tenant(&self.tenant_id, desired.isolation.map(|i| (i.uid, i.gid))) {
                    Ok(l) => self.cache_listener = Some(l),
                    Err(e) => {
                        crate::metrics::registry().inc(
                            "of_host_cache_listener_errors_total",
                            &[("tenant", self.tenant_id.as_str()), ("stage", "bind")],
                            1.0,
                        );
                        tracing::error!(
                            tenant = %self.tenant_id,
                            %e,
                            "cache listener bind failed; launching degraded (caches.* fails explicitly)"
                        );
                        self.runtime
                            .set_last_error(Some(format!("cache-bind: {e}")));
                    }
                }
            }
        }
        // AE: bind this tenant's ingest socket once per actor — ONLY
        // when this generation actually emits dataset externals at it
        // (the rendered `external_addrs` is the single source of
        // truth). A bind failure DEGRADES like the cache path: the
        // emitted designator then points at a missing socket and
        // `writeDataPoint()` fails inside workerd instead of faking
        // ingest. Observable via metric + last_error.
        if self.ae_listener.is_none() {
            if let Some(svc) = &self.deps.ae {
                let needs = svc
                    .tenant_addr(&self.tenant_id)
                    .ok()
                    .map(|addr| desired.external_addrs.iter().any(|e| e.address == addr))
                    .unwrap_or(false);
                if needs {
                    match svc
                        .serve_tenant(&self.tenant_id, desired.isolation.map(|i| (i.uid, i.gid)))
                    {
                        Ok(l) => self.ae_listener = Some(l),
                        Err(e) => {
                            crate::metrics::registry().inc(
                                "of_host_ae_listener_errors_total",
                                &[("tenant", self.tenant_id.as_str()), ("stage", "bind")],
                                1.0,
                            );
                            tracing::error!(
                                tenant = %self.tenant_id,
                                %e,
                                "ae listener bind failed; launching degraded (writeDataPoint fails explicitly)"
                            );
                            self.runtime.set_last_error(Some(format!("ae-bind: {e}")));
                        }
                    }
                }
            }
        }
        {
            let new_has_do = desired.do_storage.is_some();
            let old_has_do = self
                .active
                .as_ref()
                .is_some_and(|g| g.spec.do_storage.is_some())
                || self.draining.iter().any(|g| g.had_do_storage);
            if new_has_do || old_has_do {
                // Serialized: a live generation must be fully dead
                // before the new one opens the shared class dirs —
                // even when only ONE side carries DO (a non-DO old gen
                // never writes the dirs, but the delete-sweep needs the
                // same "nothing old alive" precondition; one ordering
                // rule, bounded gap, observable).
                //
                // MIG-13: prewarm the incoming generation while the
                // old one still serves — spawn, capnp load, socket
                // bind, readiness and module compile all complete
                // before the request hold begins; only the config
                // swap that opens real DO storage stays serialized.
                if self.prewarm.is_none() && !self.prewarm_burned && self.active.is_some() {
                    match self.start_prewarm(&desired, full_desired) {
                        Ok(()) => return,
                        Err(why) => {
                            // Prewarm is an optimization — degrade to
                            // the classic serialized launch, never a
                            // correctness dependency.
                            crate::metrics::registry().inc(
                                "of_host_prewarm_total",
                                &[("tenant", &self.tenant_id), ("outcome", "skipped")],
                                1.0,
                            );
                            tracing::info!(
                                tenant = %self.tenant_id,
                                %why,
                                "do switch: prewarm unavailable; classic serialized launch"
                            );
                        }
                    }
                }
                // A warm generation must exist before the gate opens —
                // otherwise the hold would re-expose the full cold
                // start this design removes.
                if self.prewarm.as_ref().is_some_and(|p| p.warm.is_none()) {
                    return;
                }
                if let Some(old) = self.active.take() {
                    // MIG-11: gate FIRST — a route-map miss between
                    // the clear and `begin()` would otherwise reach a
                    // caller as a genuine-absence 404. With the gate
                    // already active, every entry point sees either a
                    // live slot or a held window, never a false 404.
                    // Holding disabled (`switchHoldMs = 0`) also
                    // disables the separate hard ceiling.
                    let hold_enabled = self.switch_hold_budget.is_some_and(|b| !b.is_zero());
                    let hard = if hold_enabled {
                        self.switch_hold_hard_budget
                    } else {
                        None
                    };
                    self.runtime.switch_gate.begin_switch(hard);
                    self.enter_draining(old, Instant::now(), true);
                    // MIG-11-r2: `serving` drops BEFORE the maps
                    // empty — inside the gate every waiter holds, but
                    // a resolve started between `begin` and here must
                    // never read "serving + empty map".
                    self.runtime.set_serving(false);
                    // MIG-13: workers that cannot reach DO storage
                    // through the binding graph already serve from the
                    // warm generation — they never hold through the
                    // drain window. DO-reachable workers stay off-map
                    // and hold through the swap.
                    let empty = EarlyFlip::default();
                    let early = self
                        .prewarm
                        .as_ref()
                        .and_then(|p| p.warm.as_ref())
                        .map(|w| &w.early)
                        .unwrap_or(&empty);
                    self.runtime.routing.store(early.routing.clone());
                    self.runtime
                        .qconsumer_routing
                        .store(early.qconsumer.clone());
                    self.runtime.wfops_routing.store(early.wfops.clone());
                    self.runtime
                        .wfop_token_routing
                        .store(Arc::new(early.wfop_tokens.clone()));
                    self.runtime.cron_routing.store(early.cron.clone());
                    self.runtime.set_active_pid(0);
                    tracing::info!(
                        tenant = %self.tenant_id,
                        "do serialized switch: old generation draining before new launch"
                    );
                }
                if !self.draining.is_empty() {
                    if self.do_wait_since.is_none() {
                        self.do_wait_since = Some(Instant::now());
                        crate::metrics::registry().inc("of_host_do_switch_waits_total", &[], 1.0);
                        tracing::info!(
                            tenant = %self.tenant_id,
                            "do serialized switch: waiting for old generation to exit"
                        );
                    }
                    return;
                }
            }
            // P3c-2: placement lease `acquire` for every class the
            // new generation will open, BEFORE launch. Authoritative
            // impls (object-store CAS) fail CLOSED — no lease, no
            // workerd (a held lease elsewhere means another cell owns
            // the class; launching would dual-write). Advisory impls
            // (LocalPlacement, standalone) keep the P3c-1 warn-and-
            // continue behavior: the serialized gate above is their
            // mutual exclusion.
            //
            // MIG-17: the per-class `acquire → record → handoff →
            // restore → claim → seq-label` chain runs through
            // `do_switch_pipeline::run` at bounded concurrency — N
            // classes cost ~ceil(N/K) serial store round trips
            // instead of N×~8 inside the switch hold. Classes the
            // just-exited generation still held under the SAME worker
            // arrive carried (`on_exited` never released them):
            // `reaffirm` revalidates the same epoch for one read —
            // plus a renew only when already due — instead of a
            // fence + re-acquire CAS pair. Semantics are unchanged:
            // any failure releases the partial set, `retry_at` +5 s,
            // never a partial launch; phase 2 (writer claims) runs
            // only once every phase-1 result is Ok (WAL1), and
            // `wal.start` still follows all claims.
            // MIG-17: a spec with no do_storage can never consume the
            // serialized-switch carry — the whole set takes the
            // normal departing path now (same handling the do_spec
            // block gives leftover entries below).
            if desired.do_storage.is_none() {
                self.drain_carried();
            }
            if let Some(do_spec) = &desired.do_storage {
                // A departing `Final` upload for a class this
                // generation re-declares is still reading its class
                // dir off-actor. Launching now would let the new
                // writer mutate the dir mid-upload and the upload
                // commit a `Final` of a live dir (which then refuses
                // the writer's WAL on restore). Hold the launch until
                // the flight's fold settles it.
                if let Some(pair) = self.departing_flight_blocks_launch(do_spec) {
                    tracing::info!(
                        tenant = %self.tenant_id,
                        worker = %pair.0,
                        class = %pair.1,
                        "do launch deferred: departing final snapshot still uploading from this class dir"
                    );
                    self.retry_at = Some(Instant::now() + Duration::from_secs(1));
                    return;
                }
                // Consume the serialized-switch carry — a leftover
                // here means the desired moved on mid-switch (or the
                // attempt is an exclusion-reduced re-assembly), so
                // the lease takes the normal departing path now.
                let mut carried_map: std::collections::BTreeMap<(String, String), DoLeaseEntry> =
                    std::mem::take(&mut self.carried_leases)
                        .into_iter()
                        .map(|l| ((l.scope.worker.clone(), l.scope.class_key.clone()), l))
                        .collect();
                let carried_lost = std::mem::take(&mut self.carried_lost);
                let mut forced_release: Vec<DoLeaseEntry> = Vec::new();
                let mut inputs: Vec<crate::do_switch_pipeline::PipeIn> = Vec::new();
                for (worker_id, keys) in &do_spec.worker_classes {
                    for class_key in keys {
                        let scope = crate::do_placement::PlacementScope {
                            tenant: self.tenant_id.clone(),
                            worker: worker_id.clone(),
                            class_key: class_key.clone(),
                            class_dir: do_spec.tenant_dir.join(worker_id).join(class_key),
                        };
                        let pair = (worker_id.clone(), class_key.clone());
                        let transfer_src = do_spec.transfer_sources.get(&pair).cloned();
                        // MIG-17: a TRANSFERRED class is never
                        // carried — the lease must cycle (fence +
                        // re-acquire + handoff) exactly like the
                        // serial path so the Final-baseline gate
                        // still orders against a fresh epoch. A
                        // carried entry here (desired re-declared
                        // `from_worker_id` on the same worker mid-
                        // switch) is released now — the pipeline's
                        // plain acquire mints a fresh epoch.
                        let carry = match (transfer_src.is_some(), carried_map.remove(&pair)) {
                            (false, Some(l)) => crate::do_switch_pipeline::Carry::Lease(l.epoch),
                            (true, Some(l)) => {
                                forced_release.push(l);
                                crate::do_switch_pipeline::Carry::None
                            }
                            _ if transfer_src.is_none() && carried_lost.contains(&pair) => {
                                crate::do_switch_pipeline::Carry::Lost
                            }
                            _ => crate::do_switch_pipeline::Carry::None,
                        };
                        inputs.push(crate::do_switch_pipeline::PipeIn {
                            scope,
                            carry,
                            transfer_src,
                        });
                    }
                }
                if !forced_release.is_empty() {
                    Self::release_leases(&*self.deps.placement, &self.tenant_id, &forced_release);
                }
                if !carried_map.is_empty() {
                    self.carried_leases = carried_map.into_values().collect();
                    self.drain_carried();
                }
                let pipe_t0 = Instant::now();
                let pipe_cfg = self.do_pipeline;
                let outcomes = {
                    let deps = crate::do_switch_pipeline::PipeDeps {
                        tenant: &self.tenant_id,
                        tenant_dir: &do_spec.tenant_dir,
                        placement: &*self.deps.placement,
                        snap: self.deps.do_snap.as_deref().map(|s| {
                            crate::do_switch_pipeline::SnapView {
                                store: &s.store,
                                placement: &s.placement,
                                wal: s.wal.as_deref(),
                            }
                        }),
                        cfg: pipe_cfg,
                        t0: pipe_t0,
                    };
                    crate::do_switch_pipeline::run(&deps, &inputs)
                };
                // Fold outcomes back into the serial shape: `leases`
                // is the held set — the partial set on failure — and
                // `first_fail` reproduces the serial pass's verdict
                // (it evaluated every acquire before any handoff,
                // every restore before any claim, so the reported
                // failure is the earliest STAGE, first in spec
                // order).
                let mut leases: Vec<DoLeaseEntry> = Vec::new();
                let mut carried_n = 0usize;
                for o in &outcomes {
                    if let Some(lease) = &o.acquired {
                        leases.push(DoLeaseEntry {
                            scope: o.scope.clone(),
                            epoch: lease.epoch,
                            expires_at_ms: lease.expires_at_ms,
                        });
                        self.do_class_keys.insert(o.scope.class_key.clone());
                    }
                    if o.carried {
                        carried_n += 1;
                    }
                }
                let mut first_fail: Option<(usize, crate::do_switch_pipeline::FailStage)> = None;
                for want in [
                    crate::do_switch_pipeline::FailStage::Acquire,
                    crate::do_switch_pipeline::FailStage::Handoff,
                    crate::do_switch_pipeline::FailStage::Restore,
                    crate::do_switch_pipeline::FailStage::Claim,
                    // #439: a concurrent run holds a scope — every
                    // outcome of the refused run carries this stage.
                    crate::do_switch_pipeline::FailStage::Busy,
                    // H3: sibling-skipped classes sort LAST — a real
                    // failure always exists beside an `Aborted` and
                    // must own `last_error`.
                    crate::do_switch_pipeline::FailStage::Aborted,
                ] {
                    if let Some(pos) = outcomes
                        .iter()
                        .position(|o| o.result.as_ref().err().is_some_and(|f| f.stage() == want))
                    {
                        first_fail = Some((pos, want));
                        break;
                    }
                }
                // MIG-17: placement-pipeline wall time inside the
                // switch hold — the serial path had no equivalent
                // stage (it WAS the whole gap).
                if let Some(t) = self.do_switch_exit_at {
                    let elapsed = t.elapsed();
                    crate::metrics::registry().observe(
                        "of_host_do_switch_stage_seconds",
                        &[("tenant", &self.tenant_id), ("stage", "placement")],
                        elapsed.as_secs_f64(),
                    );
                    self.runtime.switch_gate.record_stage("placement", elapsed);
                }
                tracing::info!(
                    tenant = %self.tenant_id,
                    classes = inputs.len(),
                    concurrency = pipe_cfg
                        .concurrency
                        .clamp(1, crate::do_switch_pipeline::MAX_CONCURRENCY)
                        .min(inputs.len().max(1)),
                    carried = carried_n,
                    elapsed_ms = pipe_t0.elapsed().as_millis() as u64,
                    ok = first_fail.is_none(),
                    "do placement pipeline complete"
                );
                if let Some((pos, stage)) = first_fail {
                    let o = &outcomes[pos];
                    let err = o.result.as_ref().err().unwrap();
                    match stage {
                        crate::do_switch_pipeline::FailStage::Acquire => {
                            // Identical to the serial acquire failure —
                            // throttled fenced log, release partial
                            // set, retry +5 s, never a partial launch.
                            let now = Instant::now();
                            if self.fenced_log.0.is_none_or(|t| now >= t) {
                                let remaining_ttl_secs = match err {
                                    crate::do_switch_pipeline::PipeFail::Acquire(
                                        crate::do_placement::PlacementError::Fenced {
                                            until_ms,
                                            ..
                                        },
                                    )
                                    | crate::do_switch_pipeline::PipeFail::Acquire(
                                        crate::do_placement::PlacementError::Reserved { until_ms },
                                    ) if *until_ms > 0 => {
                                        Some(until_ms.saturating_sub(wall_now_ms()) / 1000)
                                    }
                                    _ => None,
                                };
                                tracing::error!(
                                    tenant = %self.tenant_id,
                                    worker = %o.scope.worker,
                                    class = %o.scope.class_key,
                                    remaining_ttl_secs,
                                    err = %err.detail(),
                                    "do placement acquire failed; refusing to launch (fail closed)"
                                );
                                let next = self.fenced_log.1.min(Duration::from_secs(60));
                                self.fenced_log.0 = Some(now + next);
                                self.fenced_log.1 = (next * 2).min(Duration::from_secs(60));
                            }
                            self.runtime
                                .set_last_error(Some("do-placement-unavailable".into()));
                        }
                        crate::do_switch_pipeline::FailStage::Handoff => {
                            self.runtime
                                .set_last_error(Some("do-transfer-handoff".into()));
                        }
                        crate::do_switch_pipeline::FailStage::Restore => {
                            self.runtime
                                .set_last_error(Some("do-restore-failed".into()));
                        }
                        crate::do_switch_pipeline::FailStage::Claim => {
                            self.runtime.set_last_error(Some("do-writer-claim".into()));
                        }
                        // #439: the pipeline run was refused whole
                        // because a concurrent run holds a scope —
                        // it took no leases and touched no class
                        // dir, so the partial-set release below is
                        // empty and the +5 s retry re-runs the whole
                        // switch once the holder finishes. Same
                        // waiting-for-lease label as an acquire
                        // refusal: the next attempt simply retries.
                        crate::do_switch_pipeline::FailStage::Busy => {
                            self.runtime
                                .set_last_error(Some("do-placement-unavailable".into()));
                        }
                        // Unreachable in practice — a real failure
                        // always precedes an Aborted in the want
                        // order — but keep a sane label if it ever
                        // wins alone.
                        crate::do_switch_pipeline::FailStage::Aborted => {
                            self.runtime
                                .set_last_error(Some("do-placement-unavailable".into()));
                        }
                    }
                    // Release the partial set, stay not-launched, retry
                    // via the restart backoff — the OLD generation is
                    // already gone (serialized gate), so the class is
                    // down but NEVER dual-writing.
                    crate::do_switch_pipeline::release_all(
                        &*self.deps.placement,
                        &self.tenant_id,
                        &leases,
                        pipe_cfg.concurrency,
                    );
                    self.retry_at = Some(Instant::now() + Duration::from_secs(5));
                    return;
                }
                // All leases held — next fenced episode logs fresh.
                self.fenced_log = (None, Duration::from_secs(5));
                // WAL1: start tailing only AFTER claims succeed —
                // segments are epoch-namespaced; a class whose claim
                // failed never produces a stream.
                if let Some(snap) = &self.deps.do_snap {
                    if let Some(wal) = &snap.wal {
                        for o in &outcomes {
                            let Some(lease) = &o.acquired else {
                                continue;
                            };
                            // MIG-17c: reaffirm adopted a NEWER
                            // epoch than the carried one — the
                            // retained tail is still bound to the
                            // carried epoch. `wal.start` replaces it
                            // outright (old-epoch segments are
                            // unadoptable at the new epoch; unparsed
                            // frames fold into the db and land in
                            // the fresh tail's immediate first
                            // baseline — see `PipeOutcome::
                            // stale_tail_epoch`).
                            if let Some(stale) = o.stale_tail_epoch {
                                crate::metrics::registry().inc(
                                    "of_host_do_reaffirm_epoch_drift_total",
                                    &[("tenant", &self.tenant_id)],
                                    1.0,
                                );
                                tracing::warn!(
                                    tenant = %self.tenant_id,
                                    class = %o.scope.class_key,
                                    carried_epoch = stale,
                                    adopted_epoch = lease.epoch.0,
                                    "do reaffirm epoch drift — outgoing tail drains under its own labels"
                                );
                            }
                            let seq_label = o.result.as_ref().map(|r| r.seq_label).unwrap_or(0);
                            wal.start(&o.scope, lease.epoch.0, seq_label);
                        }
                    }
                }
                // W6-r3: workflow-instance delete tombstone reclaim —
                // moved AFTER lease acquire + transfer handoff +
                // snapshot/WAL restore + writer-epoch claim, and still
                // BEFORE spawn:
                //  - lease: only classes this host owns may lose files
                //    (an authoritative acquire failure returned early —
                //    reclaim is never reached for unowned classes);
                //  - restore: a resurrected pre-delete file lands
                //    BEFORE this pass so the `_cf_KV.INSTANCE_METADATA`
                //    gate sees the post-restore truth, not pre-restore
                //    absence;
                //  - wal.start: `retire_db` lands on a registered
                //    ClassTail (class-level mark survives discovery);
                //  - safe point: `active.is_none() && draining.is_empty()`
                //    still holds — the serialized gate above ran in the
                //    same synchronous pass; `retire_db` inside reclaim
                //    drops the WalPin before each unlink.
                // Unleased classes are never unlinked — only their
                // already-gone tombstones drop (#446); a spec without
                // do_storage reclaims nothing.
                if self.active.is_none() && self.draining.is_empty() {
                    let leased: std::collections::BTreeSet<String> =
                        leases.iter().map(|l| l.scope.class_key.clone()).collect();
                    crate::wf_delete::reclaim_tenant(
                        &self.tenant_id,
                        &self.deps.wf_tomb_dir,
                        &self.deps.do_snap.as_ref().and_then(|d| d.wal.clone()),
                        Some(&leased),
                    );
                }
                self.pending_do_leases = leases;
            }
        }
        // MIG-13: a warm generation swaps its live config instead of
        // spawning a fresh process — and no retry reassembly either:
        // the warm process IS this attempt (own work dir/sockets).
        // M3-r2: consume BEFORE the retry reassembly — a reassembled
        // spec would allocate a fresh gen-<n> dir the warm process
        // never uses (a leaked dir per retry).
        if let Some(ctx) = self.prewarm.take() {
            // MIG-13-r3: once the episode produces its launch attempt
            // it is spent — a failed swap's retry takes the serialized
            // path end-to-end instead of warming a second process for
            // the same desired.
            self.prewarm_burned = true;
            if let Some(warm) = ctx.warm {
                let work_dir = warm.gen.spec.work_dir.clone();
                let isolation = warm.gen.spec.isolation;
                let desired_digest = self
                    .desired_spec
                    .as_ref()
                    .map(|s| s.config_digest.clone())
                    .unwrap_or_default();
                self.seq += 1;
                let seq = self.seq;
                let ev_tx = self.ev_tx.clone();
                let ready_timeout = self.ready_timeout;
                let probe_timeout = self.probe_timeout;
                let kill_grace = self.kill_grace;
                let tenant = self.tenant_id.clone();
                let live_config = ctx.live_config.clone();
                let final_config = ctx.attempt.config_path.clone();
                let swap_needed = warm.swap_needed;
                // M2-r2: the pre-reload waitUntil bound — same cap the
                // do-switch drain applies to the OLD generation.
                let wu_grace = self.wait_until_grace.min(self.do_switch_wait_until_grace);
                crate::metrics::registry().observe(
                    "of_host_do_switch_stage_seconds",
                    &[("tenant", &self.tenant_id), ("stage", "warm_idle")],
                    warm.warmed_at.elapsed().as_secs_f64(),
                );
                let early_slots: Vec<Arc<EndpointSlot>> = warm
                    .early
                    .routing
                    .values()
                    .chain(warm.early.qconsumer.values())
                    .chain(warm.early.wfops.values())
                    .chain(warm.early.cron.values())
                    .cloned()
                    .collect();
                if swap_needed {
                    // MIG-13-r3: close the early slots BEFORE the maps
                    // empty — a resolver that already grabbed a slot
                    // `Arc` can then never acquire after the settle
                    // saw in_flight==0, so `swap_finalize`'s settle is
                    // a real quiesce (the r2 race could land a request
                    // on the reloading process).
                    for slot in &early_slots {
                        slot.close();
                    }
                    // The reload tears live listeners down — every
                    // early-flipped worker joins the hold set until
                    // install re-maps its route.
                    self.runtime.routing.store(Arc::new(BTreeMap::new()));
                    self.runtime
                        .qconsumer_routing
                        .store(Arc::new(BTreeMap::new()));
                    self.runtime.wfops_routing.store(Arc::new(BTreeMap::new()));
                    self.runtime
                        .wfop_token_routing
                        .store(Arc::new(BTreeMap::new()));
                    self.runtime.cron_routing.store(Arc::new(BTreeMap::new()));
                }
                // #409: preset the warm pid so an aborted swap's
                // leases release only after that pid is reaped.
                let child_pid = Arc::new(AtomicU32::new(warm.gen.pid));
                self.runtime.switch_gate.mark_swap_started(Instant::now());
                let task = tokio::spawn(async move {
                    let result = swap_finalize(
                        warm,
                        live_config,
                        final_config,
                        early_slots,
                        ready_timeout,
                        probe_timeout,
                        kill_grace,
                        wu_grace,
                        isolation,
                        tenant,
                    )
                    .await;
                    let _ = ev_tx.send(Ev::Launched { seq, result }).await;
                });
                self.pending = Some(PendingLaunch {
                    seq,
                    task,
                    work_dir,
                    desired_digest,
                    leases: std::mem::take(&mut self.pending_do_leases),
                    prewarm_swap: true,
                    child_pid,
                });
                return;
            }
            if let Some(t) = ctx.task {
                t.abort();
            }
            // MIG-13-r3: an in-flight prewarm spawn superseded by the
            // drain completing leaves its gen dir spent — retire it
            // before the serialized launch below picks a dir.
            self.retire_prewarm_dir(&ctx.work_dir);
        }
        // T13/H2: REASSEMBLE every RETRY with a fresh generation so
        // the launch gets its own work dir and socket namespace — an
        // exiting predecessor's dir cleanup can then never touch them.
        // The first attempt reuses the converge-assembled spec (already
        // a unique gen dir); reassembling it too would orphan that dir.
        // MIG-13-r3: a burned prewarm makes this a retry regardless of
        // `attempted_once` — the desired's own dir was spent by the
        // warm episode (stale `*.sock`, `prewarm-disks`, the twin/live
        // configs), so the serialized retry MUST assemble into a fresh
        // `gen-<n>` dir; the spent one is retired by the abandon path.
        let assembler = if self.attempted_once || self.prewarm_burned {
            self.deps.assembler.clone()
        } else {
            None
        };
        self.attempted_once = true;
        let spec = match (assembler, desired.relaunch.clone()) {
            (Some(asm), Some(rl)) => {
                let gen = self.deps.gen_counter.fetch_add(1, Ordering::Relaxed) + 1;
                // MIG-4: `rl.tenant` is always the FULL desired tenant
                // — `self.excluded` filters it on every rebuild so a
                // reduced generation stays reduced across retries.
                let tenant = crate::exclusion::filtered_tenant(&rl.tenant, &self.excluded)
                    .unwrap_or_else(|| rl.tenant.clone());
                match asm.assemble(&tenant, rl.revision, gen) {
                    Ok(mut s) => {
                        if !self.excluded.is_empty() {
                            s.config_digest = desired.config_digest.clone();
                            s.relaunch = desired.relaunch.clone();
                        }
                        Box::new(s)
                    }
                    Err(error) => {
                        tracing::warn!(
                            tenant = %self.tenant_id,
                            %error,
                            "retry reassembly failed"
                        );
                        self.on_launch_failed(SpawnFailure {
                            reason: "assemble",
                            detail: Some(error.to_string()),
                        });
                        return;
                    }
                }
            }
            _ => desired.clone(),
        };
        let work_dir = spec.work_dir.clone();
        let desired_digest = self
            .desired_spec
            .as_ref()
            .map(|s| s.config_digest.clone())
            .unwrap_or_default();
        self.seq += 1;
        let seq = self.seq;
        let ev_tx = self.ev_tx.clone();
        let launcher = self.deps.launcher.clone();
        let probe = (self.deps.probe_factory)();
        let ready_timeout = self.ready_timeout;
        let probe_timeout = self.probe_timeout;
        let kill_grace = self.kill_grace;
        let child_pid = Arc::new(AtomicU32::new(0));
        let task_pid = child_pid.clone();
        let task = tokio::spawn(async move {
            let result = launch_one(
                seq,
                spec,
                launcher,
                probe,
                ready_timeout,
                probe_timeout,
                kill_grace,
                task_pid,
            )
            .await;
            let _ = ev_tx.send(Ev::Launched { seq, result }).await;
        });
        self.pending = Some(PendingLaunch {
            seq,
            task,
            work_dir,
            desired_digest,
            leases: std::mem::take(&mut self.pending_do_leases),
            prewarm_swap: false,
            child_pid,
        });
    }

    /// T25/L17: bound generation-dir accumulation under `seg_dir` —
    /// keep every dir still referenced (active / pending / draining /
    /// no-assembler desired reuse) plus the NEWEST unreferenced one
    /// (diagnostics for the most recent failure); remove the rest.
    /// Dirs are removed only when no live process references them —
    /// `dir_referenced` covers the no-assembler retry-dir reuse too.
    fn sweep_gen_dirs(&mut self) {
        let Some(seg) = &self.seg_dir else { return };
        let Ok(entries) = std::fs::read_dir(seg) else {
            return;
        };
        let mut unreferenced: Vec<PathBuf> = Vec::new();
        for e in entries.flatten() {
            let path = e.path();
            let is_gen = e
                .file_name()
                .to_str()
                .is_some_and(|n| n.starts_with("gen-"));
            if !is_gen || self.dir_referenced(&path) {
                continue;
            }
            unreferenced.push(path);
        }
        // Keep the newest unreferenced dir (sort by mtime desc, then
        // name) — the failed generation's config/sockets stay around
        // for post-mortem; older ones are removed.
        for dir in select_sweep_dirs(unreferenced) {
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// P3c-2: release held leases by fencing them — the holder is
    /// dead or dying, so the manifest gets a dead-marker at its
    /// epoch and the next acquirer takes `epoch+1` immediately
    /// instead of waiting out the lease TTL. Fencing a dead writer
    /// is safe by construction: writers at `<= epoch` are stale.
    fn release_leases(
        placement: &dyn crate::do_placement::DoPlacement,
        tenant: &str,
        leases: &[DoLeaseEntry],
    ) {
        Self::release_leases_bounded(placement, tenant, leases, None);
    }

    /// MIG-10: bounded variant for the shutdown/abort path — stops
    /// fencing once `budget` is spent; whatever remains lapses by TTL
    /// (the unchanged crash semantic — TTL is never shortened to
    /// "optimize" recovery). Release failures are logged and never
    /// block exit.
    fn release_leases_bounded(
        placement: &dyn crate::do_placement::DoPlacement,
        tenant: &str,
        leases: &[DoLeaseEntry],
        budget: Option<Duration>,
    ) {
        let t0 = Instant::now();
        for (i, l) in leases.iter().enumerate() {
            if budget.is_some_and(|b| t0.elapsed() >= b) {
                tracing::warn!(
                    class = %l.scope.class_key,
                    remaining = leases.len() - i,
                    "do lease release budget spent; remainder lapses by TTL"
                );
                break;
            }
            let t = Instant::now();
            if let Err(e) = placement.fence(&l.scope, l.epoch) {
                tracing::warn!(
                    class = %l.scope.class_key,
                    %e,
                    "do lease release (fence) failed; lease lapses by TTL"
                );
            }
            crate::metrics::registry().observe(
                "of_host_do_placement_op_seconds",
                &[("tenant", tenant), ("op", "release")],
                t.elapsed().as_secs_f64(),
            );
        }
    }

    /// P3c-2: renew every held lease due within `renew_margin_ms`;
    /// a renewal still failing inside `kill_margin_ms` of expiry
    /// forces the writer down BEFORE the lease lapses — never run a
    /// DO writer without a verified lease. Every lease outcome arms
    /// `do_lease_wake` at that lease's next decision boundary
    /// (renew_due / kill_due) so the kill guarantee does NOT depend on
    /// `monitor_interval` being smaller than the margin.
    fn service_do_leases(&mut self, now: Instant) {
        let now_ms = wall_now_ms();
        let renew_margin = self.deps.placement.renew_margin_ms();
        let kill_margin = self.deps.placement.kill_margin_ms();
        let mut wake_at: Option<Instant> = None;
        let mut min_remaining_ms = u64::MAX;
        let mut lost_active = false;
        let mut lost_draining: Vec<usize> = Vec::new();
        // Stage 4a: withhold the ACTIVE generation's renewals while the
        // host cannot prove it is serving (workerd silent past the
        // bound, or this loop itself ran late). The withheld renew is
        // reported as a transient failure into the existing path below.
        let actor_late = match (self.do_liveness, self.do_lease_wake) {
            (Some(m), Some(w)) => now.saturating_duration_since(w) > m,
            _ => false,
        };
        let withhold_active = actor_late || self.do_workerd_stalled(now);
        let withhold_signal = if actor_late { "actor" } else { "workerd" };
        // Renew active + draining (draining gens still write until exit).
        let mut renew_set = |leases: &mut Vec<DoLeaseEntry>,
                             is_active: bool,
                             withhold: bool,
                             gen_idx: usize,
                             tenant: &str,
                             placement: &dyn crate::do_placement::DoPlacement,
                             lost_draining: &mut Vec<usize>| {
            for l in leases.iter_mut() {
                if l.expires_at_ms >= u64::MAX / 4 {
                    continue; // non-expiring (LocalPlacement)
                }
                let renew_due = l.expires_at_ms.saturating_sub(renew_margin);
                let kill_due = l.expires_at_ms.saturating_sub(kill_margin);
                min_remaining_ms = min_remaining_ms.min(l.expires_at_ms.saturating_sub(now_ms));
                let mut wake_in = |ms: u64| {
                    let cand = now + Duration::from_millis(ms.min(60_000));
                    wake_at = Some(wake_at.map_or(cand, |w: Instant| w.min(cand)));
                };
                if now_ms < renew_due {
                    wake_in(renew_due - now_ms);
                    continue;
                }
                let t_renew = Instant::now();
                let renew_res = if withhold {
                    // Count/log only renewals actually withheld (inside
                    // the renew window), not every stalled tick.
                    crate::metrics::registry().inc(
                        "of_host_do_liveness_withheld_total",
                        &[("tenant", tenant), ("signal", withhold_signal)],
                        1.0,
                    );
                    tracing::warn!(
                        tenant = %tenant,
                        signal = withhold_signal,
                        "do liveness stall: withholding placement lease renewal"
                    );
                    Err(crate::do_placement::PlacementError::Store(
                        std::io::Error::other("do-liveness-stalled"),
                    ))
                } else {
                    placement.renew(&l.scope, l.epoch)
                };
                crate::metrics::registry().observe(
                    "of_host_do_placement_op_seconds",
                    &[("tenant", tenant), ("op", "renew")],
                    t_renew.elapsed().as_secs_f64(),
                );
                match renew_res {
                    Ok(new_expiry) => {
                        l.expires_at_ms = new_expiry;
                        crate::metrics::registry().inc(
                            "of_host_do_lease_renewed_total",
                            &[("tenant", tenant)],
                            1.0,
                        );
                        // Re-arm at the next renewal boundary — the
                        // deadline never rides on monitor cadence.
                        wake_in(
                            new_expiry
                                .saturating_sub(renew_margin)
                                .saturating_sub(now_ms),
                        );
                    }
                    Err(
                        e @ (crate::do_placement::PlacementError::Fenced { .. }
                        | crate::do_placement::PlacementError::Precondition(_)),
                    ) => {
                        // P3c-2-r1: Fenced is a TERMINAL verdict — the
                        // epoch/holder provably moved on, nothing to
                        // retry. Every fenced writer dies NOW (not at
                        // kill_due): a migration fence must bound the
                        // stop-write window by the notify/renew cadence,
                        // never by expiry-minus-margin.
                        tracing::error!(
                            tenant = %tenant,
                            class = %l.scope.class_key,
                            %e,
                            "do lease fenced; stopping writer immediately"
                        );
                        if is_active {
                            lost_active = true;
                        } else {
                            lost_draining.push(gen_idx);
                        }
                    }
                    Err(e) => {
                        tracing::warn!(
                            tenant = %tenant,
                            class = %l.scope.class_key,
                            %e,
                            "do lease renew failed"
                        );
                        if now_ms >= kill_due {
                            if is_active {
                                lost_active = true;
                            } else {
                                // A DRAINING writer is still a writer —
                                // past the kill margin it goes down too
                                // (unavailable over dual-write).
                                lost_draining.push(gen_idx);
                            }
                        } else {
                            // Deterministic re-check at the kill
                            // boundary; the ≤60s cap keeps a bounded
                            // retry cadence in between.
                            wake_in(kill_due - now_ms);
                        }
                    }
                }
            }
        };
        if let Some(g) = &mut self.active {
            renew_set(
                &mut g.leases,
                true,
                withhold_active,
                usize::MAX,
                &self.tenant_id,
                &*self.deps.placement,
                &mut lost_draining,
            );
        }
        for (i, g) in self.draining.iter_mut().enumerate() {
            renew_set(
                &mut g.leases,
                false,
                false,
                i,
                &self.tenant_id,
                &*self.deps.placement,
                &mut lost_draining,
            );
        }
        // DO1-r2 P0-2a: HELD departing leases — dead writers awaiting
        // their `Final` commit. Renewed like normal leases (a lapse
        // would let the target fence into a stale restore); a Fenced/
        // Precondition verdict means the epoch provably moved on —
        // the entry drops, the pending retry takes the fenced-commit
        // path instead. No kill-margin: there is no writer to stop.
        let mut i = 0;
        while i < self.held_departing.len() {
            let l = &mut self.held_departing[i];
            if l.expires_at_ms >= u64::MAX / 4
                || now_ms < l.expires_at_ms.saturating_sub(renew_margin)
            {
                i += 1;
                continue;
            }
            let t_renew = Instant::now();
            let renew_res = self.deps.placement.renew(&l.scope, l.epoch);
            crate::metrics::registry().observe(
                "of_host_do_placement_op_seconds",
                &[("tenant", &self.tenant_id), ("op", "renew")],
                t_renew.elapsed().as_secs_f64(),
            );
            match renew_res {
                Ok(new_expiry) => {
                    l.expires_at_ms = new_expiry;
                    crate::metrics::registry().inc(
                        "of_host_do_lease_renewed_total",
                        &[("tenant", &self.tenant_id), ("kind", "held-departing")],
                        1.0,
                    );
                    i += 1;
                }
                Err(
                    e @ (crate::do_placement::PlacementError::Fenced { .. }
                    | crate::do_placement::PlacementError::Precondition(_)),
                ) => {
                    tracing::error!(
                        tenant = %self.tenant_id,
                        class = %l.scope.class_key,
                        %e,
                        "held departing lease fenced; dropping hold (pending retry takes fenced-commit path)"
                    );
                    self.held_departing.remove(i);
                }
                Err(e) => {
                    tracing::warn!(
                        tenant = %self.tenant_id,
                        class = %l.scope.class_key,
                        %e,
                        "held departing lease renew failed"
                    );
                    i += 1;
                }
            }
        }
        // MIG-17: carried switch leases — same shape as
        // held_departing (dead writer, no kill-margin) but ANY
        // renewal failure voids the carry: the pending launch must
        // never open the class on an unverifiable lease (fail
        // closed). The entry drops into `carried_lost`, is fenced
        // best-effort, and the launch's pipeline consume takes the
        // classic acquire-failure path (release partial set, retry
        // +5 s); the retry's normal acquire then decides cleanly.
        let mut i = 0;
        while i < self.carried_leases.len() {
            let l = &mut self.carried_leases[i];
            if l.expires_at_ms >= u64::MAX / 4
                || now_ms < l.expires_at_ms.saturating_sub(renew_margin)
            {
                i += 1;
                continue;
            }
            let t_renew = Instant::now();
            let renew_res = self.deps.placement.renew(&l.scope, l.epoch);
            crate::metrics::registry().observe(
                "of_host_do_placement_op_seconds",
                &[("tenant", &self.tenant_id), ("op", "renew")],
                t_renew.elapsed().as_secs_f64(),
            );
            match renew_res {
                Ok(new_expiry) => {
                    l.expires_at_ms = new_expiry;
                    crate::metrics::registry().inc(
                        "of_host_do_lease_renewed_total",
                        &[("tenant", &self.tenant_id), ("kind", "carried")],
                        1.0,
                    );
                    i += 1;
                }
                Err(e) => {
                    let terminal = matches!(
                        e,
                        crate::do_placement::PlacementError::Fenced { .. }
                            | crate::do_placement::PlacementError::Precondition(_)
                    );
                    if terminal {
                        tracing::error!(
                            tenant = %self.tenant_id,
                            class = %l.scope.class_key,
                            %e,
                            "carried do lease fenced; voiding carry (launch fails closed)"
                        );
                    } else {
                        tracing::warn!(
                            tenant = %self.tenant_id,
                            class = %l.scope.class_key,
                            %e,
                            "carried do lease renew failed; voiding carry (launch fails closed)"
                        );
                    }
                    let l = self.carried_leases.remove(i);
                    self.carried_lost
                        .insert((l.scope.worker.clone(), l.scope.class_key.clone()));
                    crate::metrics::registry().inc(
                        "of_host_do_lease_lost_total",
                        &[("tenant", &self.tenant_id), ("gen", "carried")],
                        1.0,
                    );
                    Self::release_leases(&*self.deps.placement, &self.tenant_id, &[l]);
                }
            }
        }
        if min_remaining_ms != u64::MAX {
            crate::metrics::registry().set(
                "of_host_do_lease_remaining_seconds",
                &[("tenant", &self.tenant_id)],
                min_remaining_ms as f64 / 1000.0,
            );
        }
        self.do_lease_wake = wake_at;
        if lost_active {
            crate::metrics::registry().inc(
                "of_host_do_lease_lost_total",
                &[("tenant", &self.tenant_id)],
                1.0,
            );
            self.lease_lost_kill_active();
        }
        for idx in lost_draining.into_iter().rev() {
            crate::metrics::registry().inc(
                "of_host_do_lease_lost_total",
                &[("tenant", &self.tenant_id), ("gen", "draining")],
                1.0,
            );
            self.lease_lost_kill_draining(idx);
        }
    }

    /// P3c-2: a draining generation whose lease renewal is still
    /// failing at `kill_due` is force-killed — same kill-on-drop
    /// guard as the active path; its slots are already closed, so the
    /// only loss is in-flight requests (chosen over unfenced writes).
    fn lease_lost_kill_draining(&mut self, idx: usize) {
        if idx >= self.draining.len() {
            return;
        }
        let g = self.draining.remove(idx);
        tracing::error!(
            tenant = %self.tenant_id,
            pid = g.pid,
            "do lease lost inside kill margin; killing draining writer before expiry"
        );
        // Same rationale as `lease_lost_kill_active`: the failure was
        // observational — no fence; the TTL already bounds the lease.
        g.watcher.abort();
    }

    /// P3c-2: periodic epoch-fenced snapshot per active class lease.
    /// Upload + manifest commit are CAS-gated on the CURRENT epoch —
    /// a fenced/stale writer's upload can never be referenced (it
    /// becomes GC-eligible orphans). Interval + jitter come from
    /// `DoSnapCtx`; failures are metric'd and retried next tick.
    ///
    /// Issue #422: the snapshot itself (online backup of possibly
    /// tens of MB from a hot writer, plus the object upload) runs
    /// OFF the actor on `spawn_blocking` — previously it ran
    /// synchronously in this tick, so a backup that restarted on
    /// every writer commit blocked lease renewal until the lease
    /// lapsed and the DO lost its placement. At most one flight
    /// runs at a time; other due classes stay due and dispatch
    /// when it lands. The outcome returns as `Ev::DoSnapDone` and
    /// `on_do_snap_done` folds it into WAL labels / metrics /
    /// `do_snap_ok_at` exactly as the inline path used to. A flight
    /// older than `DO_SNAP_FLIGHT_TIMEOUT` is reported as stuck
    /// but kept (see `warn_stuck_do_snap_flight`). With no Tokio runtime current
    /// (synchronous unit-test contexts only) the upload runs inline
    /// through the same completion handling.
    fn service_do_snapshots(&mut self) {
        let Some(snap) = self.deps.do_snap.clone() else {
            return;
        };
        self.warn_stuck_do_snap_flight();
        let now_ms = wall_now_ms();
        let Some(active) = &mut self.active else {
            return;
        };
        // Inline-fallback completions, folded after the lease loop
        // (the `active` borrow is live during the loop).
        let mut inline_done: Vec<(
            String,
            Result<crate::do_placement_store::SnapRef, String>,
            Instant,
        )> = Vec::new();
        for l in active.leases.iter_mut() {
            if l.expires_at_ms >= u64::MAX / 4 {
                continue;
            }
            // WAL1: a broken stream (cap breach / lost frames) asks
            // for a new baseline NOW — the forced snapshot re-anchors
            // the chain; covered by snapshot bounds, not a hot loop.
            if let Some(wal) = &snap.wal {
                if wal.take_needs_baseline(&l.scope.class_key) {
                    self.do_snap_due.insert(l.scope.class_key.clone(), 0);
                }
            }
            // A class seen for the first time (fresh lease, or any
            // lease after a host/supervisor restart — the map starts
            // empty) is scheduled one regular jittered interval from
            // now. Without this seed the class would never be due
            // unless WAL asked for a baseline, and the last committed
            // snapshot could stay arbitrarily old. Not "due now": that
            // would stampede the store on every host restart and
            // immediately supersede a just-restored/Final baseline.
            let due = *self
                .do_snap_due
                .entry(l.scope.class_key.clone())
                .or_insert_with(|| {
                    now_ms + snap.interval_ms + (self.deps.jitter)(snap.jitter_ms.max(1))
                });
            if now_ms < due {
                continue;
            }
            // One flight at a time: the class stays due (its due
            // time is NOT advanced) and dispatches on a later tick
            // once the in-flight snapshot lands.
            if self.do_snap_in_flight.is_some() {
                continue;
            }
            // Next due BEFORE the work — a slow/failed upload can't
            // hot-loop; jitter decoheres tenants sharing the store.
            let jitter = (self.deps.jitter)(snap.jitter_ms.max(1));
            self.do_snap_due.insert(
                l.scope.class_key.clone(),
                now_ms + snap.interval_ms + jitter,
            );
            let t0 = Instant::now();
            let seq = now_ms;
            // WAL1: re-label BEFORE the backup starts — frames past
            // image-start land under this baseline's seq.
            if let Some(wal) = &snap.wal {
                wal.on_snapshot_begin(&l.scope.class_key, seq);
            }
            // WAL1-r3 P0-B: {B,E} anchor recorded at image-taken —
            // after the backup's read txn closed, before commit.
            // Owned (`Arc`) so the blocking closure can carry it.
            let wal_img_hook: Option<Arc<dyn Fn() + Send + Sync>> = snap.wal.as_ref().map(|w| {
                let k = l.scope.class_key.clone();
                let w = w.clone();
                Arc::new(move || w.on_snapshot_image_taken(&k, seq)) as Arc<dyn Fn() + Send + Sync>
            });
            let scope = l.scope.clone();
            let epoch = l.epoch;
            let class_key = l.scope.class_key.clone();
            self.do_snap_seq += 1;
            let flight_seq = self.do_snap_seq;
            if tokio::runtime::Handle::try_current().is_ok() {
                let store = snap.store.clone();
                let placement = snap.placement.clone();
                let tmp_root = snap.tmp_root.clone();
                let hook = wal_img_hook.clone();
                let tx = self.ev_tx.clone();
                let ck = class_key.clone();
                let task = tokio::spawn(async move {
                    let joined = tokio::task::spawn_blocking(move || {
                        crate::do_snapshot::upload_snapshot(
                            &store,
                            &placement,
                            &scope,
                            epoch,
                            seq,
                            &tmp_root,
                            crate::do_placement_store::SnapKind::Periodic,
                            hook.as_deref(),
                        )
                    })
                    .await;
                    let result = match joined {
                        Ok(Ok(r)) => Ok(r),
                        Ok(Err(e)) => Err(e.to_string()),
                        Err(e) => Err(format!("snapshot task failed: {e}")),
                    };
                    // `send().await`, never `try_send`: dropping this
                    // event on a full channel would leave a committed
                    // snapshot unacknowledged and its WAL label in
                    // limbo. The send only fails once the actor is
                    // gone, and then nothing is left to update.
                    let _ = tx
                        .send(Ev::DoSnapDone {
                            seq: flight_seq,
                            class_key: ck,
                            result,
                        })
                        .await;
                });
                self.do_snap_in_flight = Some(DoSnapFlight {
                    seq: flight_seq,
                    class_key,
                    started_at: t0,
                    task: Some(task),
                    stuck_warned: false,
                });
            } else {
                // No runtime to offload to (synchronous test
                // context): run inline, fold the completion below.
                let result = crate::do_snapshot::upload_snapshot(
                    &snap.store,
                    &snap.placement,
                    &scope,
                    epoch,
                    seq,
                    &snap.tmp_root,
                    crate::do_placement_store::SnapKind::Periodic,
                    wal_img_hook
                        .as_ref()
                        .map(|f| f.as_ref() as &(dyn Fn() + Send + Sync)),
                )
                .map_err(|e| e.to_string());
                inline_done.push((class_key, result, t0));
            }
        }
        for (class_key, result, t0) in inline_done {
            self.finish_do_snap(&snap, &class_key, result, t0);
        }
        self.update_do_snap_age_gauge(now_ms);
    }

    /// Issue #422: report a snapshot flight that has run longer than
    /// `DO_SNAP_FLIGHT_TIMEOUT`. The slot is deliberately NOT freed
    /// and the WAL label NOT rolled back: the blocking upload cannot
    /// be cancelled and may still commit its manifest at this seq,
    /// so treating it as failed would roll the label back under a
    /// committed baseline (frames emitted after that would never be
    /// adopted on replay) and could start a second, overlapping
    /// upload for the class. The flight is folded only by its own
    /// `Ev::DoSnapDone`, which is delivered losslessly.
    fn warn_stuck_do_snap_flight(&mut self) {
        let Some(f) = self.do_snap_in_flight.as_mut() else {
            return;
        };
        if f.stuck_warned || f.started_at.elapsed() < DO_SNAP_FLIGHT_TIMEOUT {
            return;
        }
        f.stuck_warned = true;
        crate::metrics::registry().inc(
            "of_host_do_snapshots_total",
            &[("tenant", &self.tenant_id), ("outcome", "stuck")],
            1.0,
        );
        tracing::warn!(
            tenant = %self.tenant_id,
            class = %f.class_key,
            elapsed_s = f.started_at.elapsed().as_secs(),
            "do periodic snapshot flight still running past its timeout; waiting for its result"
        );
    }

    /// Issue #422: fold one periodic-snapshot outcome into WAL
    /// labels, metrics and the ok-at schedule — the shared tail of
    /// the off-actor (`Ev::DoSnapDone`), inline-fallback and
    /// flight-expiry paths.
    fn finish_do_snap(
        &mut self,
        snap: &DoSnapCtx,
        class_key: &str,
        result: Result<crate::do_placement_store::SnapRef, String>,
        started_at: Instant,
    ) {
        match result {
            Ok(r) => {
                // WAL1: confirm baseline + bounded GC of covered
                // segments (seq < committed) and stale epochs.
                if let Some(wal) = &snap.wal {
                    wal.on_snapshot_committed(class_key, r.seq);
                    // RV-R24: GC deletes objects — run it only
                    // while THIS host still provably holds the
                    // lease at this epoch. The just-committed
                    // manifest is CAS-checked, but the window
                    // between commit and delete is exactly where a
                    // fence could land; a stale holder must never
                    // garbage-collect a successor's stream. The
                    // scope is rebuilt from the live leases: the
                    // flight's own scope is gone by landing time.
                    let placement = snap.placement.clone();
                    let epoch = r.epoch;
                    let scope = self
                        .active
                        .as_ref()
                        .and_then(|a| a.leases.iter().find(|l| l.scope.class_key == class_key))
                        .map(|l| l.scope.clone());
                    if let Some(scope) = scope {
                        wal.gc_segments(class_key, epoch, r.seq, move || {
                            matches!(
                                placement.record(&scope),
                                Ok(Some(rec))
                                    if rec.epoch == epoch
                                        && rec.holder == placement.holder()
                            )
                        });
                    }
                }
                self.do_snap_ok_at
                    .insert(class_key.to_string(), wall_now_ms());
                let r_m = crate::metrics::registry();
                r_m.inc(
                    "of_host_do_snapshots_total",
                    &[("tenant", &self.tenant_id), ("outcome", "ok")],
                    1.0,
                );
                r_m.observe(
                    "of_host_do_snapshot_bytes",
                    &[("tenant", &self.tenant_id)],
                    r.bytes as f64,
                );
                r_m.observe(
                    "of_host_do_snapshot_seconds",
                    &[("tenant", &self.tenant_id)],
                    started_at.elapsed().as_secs_f64(),
                );
            }
            Err(e) => {
                // WAL1-r2 P1-1: roll seg labels back to the still-
                // committed baseline — frames emitted under the
                // orphan label are never adopted, and a fresh
                // baseline is requested immediately.
                if let Some(wal) = &snap.wal {
                    wal.on_snapshot_failed(class_key);
                }
                crate::metrics::registry().inc(
                    "of_host_do_snapshots_total",
                    &[("tenant", &self.tenant_id), ("outcome", "failed")],
                    1.0,
                );
                tracing::warn!(
                    tenant = %self.tenant_id,
                    class = %class_key,
                    %e,
                    "do periodic snapshot failed"
                );
            }
        }
    }

    /// Issue #422: land an off-actor snapshot result. A result
    /// whose seq does not match the registered flight (from a
    /// superseded dispatch) is dropped.
    fn on_do_snap_done(
        &mut self,
        seq: u64,
        _class_key: &str,
        result: Result<crate::do_placement_store::SnapRef, String>,
    ) {
        if !self
            .do_snap_in_flight
            .as_ref()
            .is_some_and(|f| f.seq == seq)
        {
            return;
        }
        let flight = self.do_snap_in_flight.take().expect("seq matched");
        let Some(snap) = self.deps.do_snap.clone() else {
            return;
        };
        self.finish_do_snap(&snap, &flight.class_key, result, flight.started_at);
    }

    /// Snapshot-age gauge (min across classes → worst-case
    /// staleness), refreshed on every snapshot service tick.
    fn update_do_snap_age_gauge(&self, now_ms: u64) {
        let mut worst = u64::MAX;
        for (k, ok_at) in &self.do_snap_ok_at {
            if self
                .active
                .as_ref()
                .is_some_and(|a| a.leases.iter().any(|l| &l.scope.class_key == k))
            {
                worst = worst.min(now_ms.saturating_sub(*ok_at));
            }
        }
        if worst != u64::MAX {
            crate::metrics::registry().set(
                "of_host_do_snapshot_age_seconds",
                &[("tenant", &self.tenant_id)],
                worst as f64 / 1000.0,
            );
        }
    }

    /// DO1-r2 P0-2a/P1-2 + issue #1019: bounded retry for
    /// departing-class `Final` snapshots, performed OFF the actor.
    /// Each entry waits out its own exponential backoff
    /// (`base * 2^attempts`, capped); failures warn, a crossing of
    /// `departing_max_ms` escalates to error ONCE (`final-exhausted`
    /// metric) but the entry — and for transfers the HELD lease —
    /// stays until the baseline lands or an operator intervenes.
    /// A fenced epoch (someone else provably owns the class) is
    /// terminal: the entry leaves the retry set, the source dir is
    /// QUARANTINED (P1-1 retention — fenced provenance is evidence,
    /// not garbage), and the marker clears. Success releases the
    /// held lease: commit ⇒ fence is now safe, the target's gate
    /// sees `kind=Final`.
    ///
    /// Issue #1019: the upload/commit itself runs on
    /// `spawn_blocking` (one flight per actor, like periodic
    /// snapshots) and lands as `Ev::DepartingSnapDone`; while a
    /// flight runs, lease renewals and every other actor duty keep
    /// ticking instead of stalling behind a sequential upload set.
    /// With no Tokio runtime current (synchronous unit-test
    /// contexts only) the upload runs inline through the same
    /// completion fold.
    fn service_departing_snapshots(&mut self) {
        if self.departing_snap_pending.is_empty() && self.departing_snap_in_flight.is_none() {
            return;
        }
        let Some(snap) = self.deps.do_snap.clone() else {
            self.departing_snap_pending.clear();
            return;
        };
        self.warn_stuck_departing_snap_flight();
        let now = Instant::now();
        let now_ms = wall_now_ms();
        let pending: Vec<(String, String)> = self.departing_snap_pending.keys().cloned().collect();
        for pair in pending {
            let Some(entry) = self.departing_snap_pending.get(&pair).cloned() else {
                continue;
            };
            // #409/#432: departing is computed from the CURRENT
            // desired spec, not from the Stop episode that created the
            // marker. A class still desired under the SAME worker (or
            // under a live same-worker generation) is home again:
            // uploading `Final` now would snapshot the live writer's
            // dir mid-write, and releasing the held lease would fence
            // the live generation. Stand down — drop the entry, the
            // marker, and the held copy WITHOUT fencing (the live
            // lease stays exactly as acquired). This also covers an
            // entry whose flight is already running: the fold finds
            // no pending entry and drops the result.
            if self.stand_down_still_desired(&entry.scope) {
                continue;
            }
            if now < entry.next_retry_at {
                continue;
            }
            // One flight at a time per actor; the in-flight entry
            // itself is folded by its own `Ev::DepartingSnapDone`.
            if self.departing_snap_in_flight.is_some() {
                continue;
            }
            let mut entry = entry;
            if !entry.scope.class_dir.is_dir() && !entry.empty_ok {
                // RV-R24: the pending source dir VANISHED before its
                // `Final` committed — the only copy is gone, so this
                // is NOT a completed lifecycle. Releasing the held
                // lease would let an acquirer fence into a missing or
                // stale baseline. Fail closed: keep the lease AND the
                // pending entry, escalate ONCE (metric + error), and
                // wait for the operator — a restored dir resumes the
                // normal retry path below.
                if !entry.dir_missing {
                    if let Some(stored) = self.departing_snap_pending.get_mut(&pair) {
                        stored.dir_missing = true;
                    }
                    crate::metrics::registry().inc(
                        "of_host_do_snapshots_total",
                        &[
                            ("tenant", &self.tenant_id),
                            ("outcome", "final-dir-missing"),
                        ],
                        1.0,
                    );
                    tracing::error!(
                        tenant = %self.tenant_id,
                        worker = %entry.scope.worker,
                        class = %entry.scope.class_key,
                        transfer = entry.is_transfer,
                        "do departing-class source dir VANISHED with final snapshot still pending; held lease kept — operator action required (fail closed)"
                    );
                }
                continue;
            }
            // Escalation ceiling: error-level once, keep retrying —
            // the held lease must NOT ride on an operator's latency.
            // (A dir that reappeared after a vanish clears the flag
            // when the entry is written back or removed below.)
            entry.dir_missing = false;
            if !entry.exhausted
                && now_ms.saturating_sub(entry.first_failed_ms) > snap.departing_max_ms
            {
                entry.exhausted = true;
                crate::metrics::registry().inc(
                    "of_host_do_snapshots_total",
                    &[("tenant", &self.tenant_id), ("outcome", "final-exhausted")],
                    1.0,
                );
                tracing::error!(
                    tenant = %self.tenant_id,
                    worker = %entry.scope.worker,
                    class = %entry.scope.class_key,
                    transfer = entry.is_transfer,
                    held_ms = now_ms.saturating_sub(entry.first_failed_ms),
                    "do departing-class final snapshot retries EXHAUSTED the configured window; lease still held — operator action required (data preserved)"
                );
            }
            // Persist the dir_missing/exhausted latches before the
            // flight: the fold writes attempts/backoff back onto the
            // STORED entry, so an unlatched re-escalation would log
            // the once-only error on every retry.
            if let Some(stored) = self.departing_snap_pending.get_mut(&pair) {
                stored.dir_missing = entry.dir_missing;
                stored.exhausted = entry.exhausted;
            }
            self.dispatch_departing_snap(&snap, &pair, &entry);
        }
    }

    /// Issue #1019: report a departing flight that has run longer
    /// than `DO_SNAP_FLIGHT_TIMEOUT` (warn once). The slot is NOT
    /// freed: the blocking upload cannot be cancelled and may still
    /// commit, so only its own `Ev::DepartingSnapDone` folds it —
    /// same contract as the periodic flight.
    fn warn_stuck_departing_snap_flight(&mut self) {
        let Some(f) = self.departing_snap_in_flight.as_mut() else {
            return;
        };
        if f.stuck_warned || f.started_at.elapsed() < DO_SNAP_FLIGHT_TIMEOUT {
            return;
        }
        f.stuck_warned = true;
        crate::metrics::registry().inc(
            "of_host_do_snapshots_total",
            &[("tenant", &self.tenant_id), ("outcome", "final-stuck")],
            1.0,
        );
        tracing::warn!(
            tenant = %self.tenant_id,
            worker = %f.pair.0,
            class = %f.pair.1,
            elapsed_s = f.started_at.elapsed().as_secs(),
            "do departing-class final snapshot flight still running past its timeout; waiting for its result"
        );
    }

    /// Issue #1019: dispatch ONE due departing entry off-actor.
    /// The pending entry stays in `departing_snap_pending` (with
    /// its marker + held lease) until the flight folds; a stale
    /// fold (entry stood down / removed meanwhile) is dropped.
    fn dispatch_departing_snap(
        &mut self,
        snap: &Arc<DoSnapCtx>,
        pair: &(String, String),
        entry: &DepartingPending,
    ) {
        debug_assert!(self.departing_snap_in_flight.is_none());
        let seq = wall_now_ms();
        let held = matches!(
            snap.placement.record(&entry.scope),
            Ok(Some(rec)) if rec.holder == snap.placement.holder()
        );
        self.departing_snap_seq += 1;
        let flight_seq = self.departing_snap_seq;
        let scope = entry.scope.clone();
        let epoch = entry.epoch;
        if tokio::runtime::Handle::try_current().is_ok() {
            let snap = snap.clone();
            let tx = self.ev_tx.clone();
            let pair = pair.clone();
            let flight_pair = pair.clone();
            let task = tokio::spawn(async move {
                let joined = tokio::task::spawn_blocking(move || {
                    departing_final_upload(&snap, &scope, epoch, seq, held)
                })
                .await;
                let result = match joined {
                    Ok(r) => r,
                    Err(e) => Err(format!("departing snapshot task failed: {e}")),
                };
                // `send().await`, never `try_send` (same rationale
                // as the periodic flight): dropping this event would
                // strand the pending entry + held lease forever.
                let _ = tx
                    .send(Ev::DepartingSnapDone {
                        seq: flight_seq,
                        pair,
                        result,
                    })
                    .await;
            });
            self.departing_snap_in_flight = Some(DepartingSnapFlight {
                seq: flight_seq,
                pair: flight_pair,
                epoch,
                started_at: Instant::now(),
                task: Some(task),
                stuck_warned: false,
            });
        } else {
            // No runtime to offload to (synchronous test context):
            // run inline, fold through the same completion path.
            self.departing_snap_in_flight = Some(DepartingSnapFlight {
                seq: flight_seq,
                pair: pair.clone(),
                epoch,
                started_at: Instant::now(),
                task: None,
                stuck_warned: false,
            });
            let result = departing_final_upload(snap, &scope, epoch, seq, held);
            self.on_departing_snap_done(flight_seq, pair, result);
        }
    }

    /// Issue #1019: fold one departing-flight outcome. Success
    /// removes the pending entry, clears the marker and releases
    /// the held lease; failure arms the bounded backoff retry (or
    /// the terminal-fenced quarantine path). First-attempt
    /// outcomes keep their original `final` / `final-failed`
    /// metric + log identity; later attempts are the retry ones.
    fn on_departing_snap_done(
        &mut self,
        seq: u64,
        pair: &(String, String),
        result: Result<u64, String>,
    ) {
        let flight_epoch = match self.departing_snap_in_flight.as_ref() {
            Some(f) if f.seq == seq && &f.pair == pair => f.epoch,
            _ => return, // stale flight (superseded dispatch)
        };
        self.departing_snap_in_flight.take();
        let Some(entry) = self.departing_snap_pending.get(pair).cloned() else {
            return; // stood down while the flight ran
        };
        // A result belongs only to the entry it was dispatched for: an
        // entry re-registered at another epoch while this flight ran
        // keeps its own pending state and retries on its own.
        if entry.epoch != flight_epoch {
            return;
        }
        // A committed `Final` completes the lifecycle even when the
        // class was re-declared while the upload ran: the launch gate
        // held the new generation off this class dir for the whole
        // flight (see `departing_flight_blocks_launch`), so the image
        // is of a quiescent dir, and releasing the held lease now
        // makes the gated launch acquire a fresh epoch on top of it —
        // the same order as the old synchronous upload. Only a failed
        // attempt stands down for a still-desired class.
        if result.is_err() && self.stand_down_still_desired(&entry.scope) {
            return;
        }
        let Some(snap) = self.deps.do_snap.clone() else {
            return;
        };
        match result {
            Ok(bytes) => {
                self.departing_snap_pending.remove(pair);
                clear_final_pending(&entry.scope);
                self.release_held_departing(pair);
                if entry.attempts == 0 {
                    crate::metrics::registry().inc(
                        "of_host_do_snapshots_total",
                        &[("tenant", &self.tenant_id), ("outcome", "final")],
                        1.0,
                    );
                    tracing::info!(
                        tenant = %self.tenant_id,
                        worker = %entry.scope.worker,
                        class = %entry.scope.class_key,
                        transfer = entry.is_transfer,
                        bytes = bytes,
                        empty = entry.empty_ok,
                        "do departing-class final snapshot committed"
                    );
                } else {
                    crate::metrics::registry().inc(
                        "of_host_do_snapshots_total",
                        &[("tenant", &self.tenant_id), ("outcome", "final-retried-ok")],
                        1.0,
                    );
                    tracing::info!(
                        tenant = %self.tenant_id,
                        class = %entry.scope.class_key,
                        attempts = entry.attempts,
                        "do departing-class final snapshot committed on retry"
                    );
                }
            }
            Err(e) => {
                // Terminal-fenced check: the epoch moved past us or
                // a DIFFERENT live holder owns it — no commit can
                // ever land on this entry's epoch again.
                let fenced_terminal = match snap.placement.record(&entry.scope) {
                    // The placement object itself is gone — this
                    // epoch can never commit again; keep the data
                    // in quarantine instead of retrying forever.
                    Ok(None) => true,
                    Ok(Some(rec)) => {
                        rec.epoch > entry.epoch
                            || (rec.epoch == entry.epoch
                                && !rec.holder.is_empty()
                                && rec.holder != snap.placement.holder())
                    }
                    Err(_) => false,
                };
                if fenced_terminal {
                    self.departing_snap_pending.remove(pair);
                    clear_final_pending(&entry.scope);
                    self.release_held_departing(pair);
                    crate::metrics::registry().inc(
                        "of_host_do_snapshots_total",
                        &[("tenant", &self.tenant_id), ("outcome", "final-fenced")],
                        1.0,
                    );
                    tracing::error!(
                        tenant = %self.tenant_id,
                        worker = %entry.scope.worker,
                        class = %entry.scope.class_key,
                        transfer = entry.is_transfer,
                        %e,
                        "do departing-class final snapshot fenced terminally; source dir quarantined for operator recovery"
                    );
                    // DO1-r3: quarantine ONLY when no live local
                    // generation re-owns this key. A delete→re-
                    // declare leaves a stale pending entry whose
                    // class_dir now IS the new writer's live dir —
                    // moving it would yank a live database out
                    // from under workerd. The reowned check is the
                    // same as `release_held_departing`'s.
                    if !self.do_class_key_reowned(&entry.scope.class_key) {
                        let worker_dir = entry.scope.class_dir.parent().map(|p| p.to_path_buf());
                        if let Some(wd) = worker_dir {
                            let tenant_dir = wd.parent().map(|p| p.to_path_buf());
                            if let Some(td) = tenant_dir {
                                let _ = crate::do_transfer::quarantine_src(
                                    &td,
                                    &entry.scope.worker,
                                    &entry.scope.class_key,
                                );
                            }
                        }
                    }
                    return;
                }
                let first_attempt = entry.attempts == 0;
                let mut entry = entry;
                entry.attempts += 1;
                let backoff = snap
                    .departing_retry_base_ms
                    .saturating_mul(1u64 << entry.attempts.min(20))
                    .min(snap.departing_retry_cap_ms);
                entry.next_retry_at = Instant::now() + Duration::from_millis(backoff);
                if first_attempt {
                    // Failure preservation: the pending entry + marker
                    // (written at classification) keep the source dir
                    // and the retry alive; the lease stays held.
                    crate::metrics::registry().inc(
                        "of_host_do_snapshots_total",
                        &[("tenant", &self.tenant_id), ("outcome", "final-failed")],
                        1.0,
                    );
                    tracing::error!(
                        tenant = %self.tenant_id,
                        worker = %entry.scope.worker,
                        class = %entry.scope.class_key,
                        transfer = entry.is_transfer,
                        %e,
                        "do departing-class final snapshot failed; pending retry (source dir kept, lease held for transfers)"
                    );
                } else {
                    crate::metrics::registry().inc(
                        "of_host_do_snapshots_total",
                        &[
                            ("tenant", &self.tenant_id),
                            ("outcome", "final-retry-failed"),
                        ],
                        1.0,
                    );
                    // P1-2: retry failures are warn (escalating to the
                    // once-only error at the exhaustion ceiling above).
                    tracing::warn!(
                        tenant = %self.tenant_id,
                        class = %entry.scope.class_key,
                        attempts = entry.attempts,
                        backoff_ms = backoff,
                        %e,
                        "do departing-class snapshot retry failed (still pending)"
                    );
                }
                self.departing_snap_pending.insert(pair.clone(), entry);
            }
        }
    }

    /// True when ANY live local generation (active, launching,
    /// awaiting DO leases, or still draining) holds a lease entry
    /// for `class_key` — i.e. the dir at that scope is (or will be)
    /// a live writer's storage and must never be fenced/quarantined.
    fn do_class_key_reowned(&self, class_key: &str) -> bool {
        self.active
            .as_ref()
            .is_some_and(|g| g.leases.iter().any(|x| x.scope.class_key == class_key))
            || self
                .pending
                .as_ref()
                .is_some_and(|p| p.leases.iter().any(|x| x.scope.class_key == class_key))
            || self
                .pending_do_leases
                .iter()
                .any(|x| x.scope.class_key == class_key)
            || self
                .draining
                .iter()
                .any(|g| g.leases.iter().any(|x| x.scope.class_key == class_key))
            // #409: an aborted-but-unreaped attempt still owns its
            // dirs until the reap service fences it.
            || self
                .dying_pending
                .iter()
                .any(|d| d.leases.iter().any(|x| x.scope.class_key == class_key))
    }

    /// #409: true when a live local generation (active, launching,
    /// pre-spawn leases, draining, or dying-unreaped) holds the
    /// class under the SAME worker — the dir at `scope` is that
    /// writer's live storage, so a stale departing-Final retry must
    /// stand down instead of snapshotting/releasing under it. The
    /// same-worker pin matters: a transfer destination under a
    /// DIFFERENT worker keeps the normal departing-Final retry.
    fn do_class_same_worker_live(&self, scope: &crate::do_placement::PlacementScope) -> bool {
        let hit = |l: &DoLeaseEntry| {
            l.scope.worker == scope.worker && l.scope.class_key == scope.class_key
        };
        self.active
            .as_ref()
            .is_some_and(|g| g.leases.iter().any(hit))
            || self
                .pending
                .as_ref()
                .is_some_and(|p| p.leases.iter().any(hit))
            || self.pending_do_leases.iter().any(hit)
            || self.draining.iter().any(|g| g.leases.iter().any(hit))
            || self.dying_pending.iter().any(|d| d.leases.iter().any(hit))
    }

    /// Release a held departing lease after its `Final` baseline
    /// committed (or the entry went terminal). Fences ONLY when no
    /// live/pending/draining generation re-owns the key: a same-
    /// holder `acquire` reaffirms the SAME epoch for a same-cell
    /// destination worker, and fencing then would kill that live
    /// generation. When nothing local owns it (cross-cell handoff),
    /// the prompt dead-marker lets the target acquire epoch+1 over
    /// the guaranteed `kind=Final` baseline instead of waiting out
    /// the TTL.
    fn release_held_departing(&mut self, pair: &(String, String)) {
        if let Some(pos) = self
            .held_departing
            .iter()
            .position(|l| l.scope.worker == pair.0 && l.scope.class_key == pair.1)
        {
            let l = self.held_departing.remove(pos);
            if !self.do_class_key_reowned(&pair.1) {
                Self::release_leases(&*self.deps.placement, &self.tenant_id, &[l]);
            }
        }
    }

    /// P3c-2-r1: local-migration freeze — the admin path already
    /// CAS-committed the fence; this drains the request queue and
    /// kills the writer NOW instead of waiting for the next renew
    /// failure (the P0-2 dual-write window). Collateral: one workerd
    /// hosts the tenant's whole worker set — freezing one class downs
    /// the generation, which is the bounded stop-write window frozen
    /// migration promises. The post-kill retry loop re-acquires only
    /// when the reservation releases it.
    /// WAL1: drive per-class tailers each service pass. The
    /// replicator self-throttles (`tick_ms`) and self-cleans tails
    /// whose leases are gone (`retain`).
    fn service_do_wal(&mut self) {
        let Some(snap) = self.deps.do_snap.clone() else {
            return;
        };
        let Some(wal) = snap.wal.clone() else {
            return;
        };
        let mut active = std::collections::HashSet::new();
        if let Some(a) = &self.active {
            for l in &a.leases {
                active.insert(l.scope.class_key.clone());
            }
        }
        // Departing classes keep their tails until `flush` runs
        // inside the final-snapshot path; pending-launch classes
        // were `start`ed right after the writer claim.
        for l in &self.held_departing {
            active.insert(l.scope.class_key.clone());
        }
        for l in &self.pending_do_leases {
            active.insert(l.scope.class_key.clone());
        }
        // MIG-17-r2 (H1): a CARRIED class keeps its tail across the
        // switch window — same epoch, same dir ⇒ the same-epoch
        // `(seq_label, lsn)` stream continues verbatim (no re-parse,
        // no coverage gap, no key collision). Dropping it here would
        // re-anchor a fresh tail that cannot emit under old labels
        // anyway (anchor gate), but keeping it preserves continuity.
        // A `carried_lost` entry stays OUT — its lease is voided.
        for l in &self.carried_leases {
            active.insert(l.scope.class_key.clone());
        }
        wal.retain(&active);
        for k in active {
            wal.tick(&k);
        }
    }

    fn service_do_freeze(&mut self) {
        let keys = self.runtime.take_do_freeze_requests();
        if keys.is_empty() {
            return;
        }
        let mut kill_active = false;
        let mut kill_draining: Vec<usize> = Vec::new();
        let mut kill_pending = false;
        for key in &keys {
            if self
                .active
                .as_ref()
                .is_some_and(|g| g.leases.iter().any(|l| &l.scope.class_key == key))
            {
                kill_active = true;
            }
            for (i, g) in self.draining.iter().enumerate() {
                if g.leases.iter().any(|l| &l.scope.class_key == key) {
                    kill_draining.push(i);
                }
            }
            // In-flight/pre-spawn writers hold the (now fenced) lease
            // and would open the class dir at launch-complete — the
            // freeze must abort them too, or the fenced writer comes
            // RIGHT BACK (a real dual-write window).
            // MIG-17-r2 (H2): carried + voided-carry pairs count too —
            // the pending launch would re-acquire (or fail closed on
            // `Carry::Lost`) a frozen class; aborting the attempt is
            // the enforced stop.
            if self
                .pending
                .as_ref()
                .is_some_and(|p| p.leases.iter().any(|l| &l.scope.class_key == key))
                || self
                    .pending_do_leases
                    .iter()
                    .any(|l| &l.scope.class_key == key)
                || self
                    .carried_leases
                    .iter()
                    .any(|l| &l.scope.class_key == key)
                || self.carried_lost.iter().any(|(_, k)| k == key)
            {
                kill_pending = true;
            }
        }
        if kill_pending {
            crate::metrics::registry().inc(
                "of_host_do_lease_lost_total",
                &[("tenant", &self.tenant_id), ("reason", "freeze")],
                1.0,
            );
            self.abort_pending();
            // Pre-spawn lease entries belong to the same aborted
            // attempt — release them so the reserved lease is not
            // held by a generation that will never exist.
            Self::release_leases(
                &*self.deps.placement,
                &self.tenant_id,
                &self.pending_do_leases,
            );
            self.pending_do_leases.clear();
        }
        if kill_active {
            crate::metrics::registry().inc(
                "of_host_do_lease_lost_total",
                &[("tenant", &self.tenant_id), ("reason", "freeze")],
                1.0,
            );
            self.lease_lost_kill_active();
        }
        for idx in kill_draining.into_iter().rev() {
            self.lease_lost_kill_draining(idx);
        }
    }

    /// P3c-2: lease lost — stop the writer NOW (bounded by the kill
    /// margin remaining before expiry). Routing is cleared so the
    /// class stops accepting requests immediately; the retry path
    /// re-acquires (epoch+1) when the store recovers. We do NOT fence:
    /// the renew failure was observational — we may still be the
    /// legitimate holder, and fencing now would only race the expiry
    /// that already bounds the old writer's lifetime.
    fn lease_lost_kill_active(&mut self) {
        tracing::error!(
            tenant = %self.tenant_id,
            "do lease lost inside kill margin; stopping writer before expiry"
        );
        if let Some(gen) = self.active.take() {
            // Aborting the exit watcher drops the GroupChild — its
            // kill-on-drop guard SIGKILLs the process group.
            gen.watcher.abort();
            // MIG-11-r2: `serving` drops BEFORE the maps empty — the
            // fenced-kill overlap must resolve `NoServing`, never a
            // false "not declared" 404.
            self.runtime.set_serving(false);
            self.runtime.routing.store(Arc::new(BTreeMap::new()));
            self.runtime
                .qconsumer_routing
                .store(Arc::new(BTreeMap::new()));
            self.runtime.wfops_routing.store(Arc::new(BTreeMap::new()));
            self.runtime
                .wfop_token_routing
                .store(Arc::new(BTreeMap::new()));
            self.runtime.cron_routing.store(Arc::new(BTreeMap::new()));
            self.runtime.set_active_pid(0);
            self.runtime.stats.crashes.fetch_add(1, Ordering::Relaxed);
            self.transit(Transition::Crash);
            self.retry_at = Some(Instant::now() + Duration::from_secs(5));
        }
    }

    /// MIG-17: is this class still desired under the SAME worker in
    /// the pending spec — the carry condition (same host, same
    /// worker, same class_key).
    fn desired_still_wants(&self, scope: &crate::do_placement::PlacementScope) -> bool {
        self.desired_spec
            .as_ref()
            .and_then(|s| s.do_storage.as_ref())
            .and_then(|d| d.worker_classes.get(&scope.worker))
            .is_some_and(|keys| keys.iter().any(|k| k == &scope.class_key))
    }

    /// #432: stand a stale departing-Final retry (entry, on-disk
    /// `.final-snap-pending` marker, and held lease copy) down when
    /// the class is STILL desired under the same worker — a Stop
    /// episode that treated every class as departing left it behind,
    /// and a restart re-seeds it. Uploading `Final` from the live
    /// class dir would fence that writer's later WAL adoption, and
    /// releasing the held lease would fence the live generation, so
    /// the held copy is dropped WITHOUT fencing. Returns true when a
    /// retry was stood down.
    /// The in-flight departing upload's `(worker, class_key)` when
    /// `do_spec` would open or move that class dir — the class is
    /// declared under the same worker again, or a transfer names that
    /// worker as its source (the handoff renames the source dir). A
    /// launch must wait for the flight to settle.
    fn departing_flight_blocks_launch(
        &self,
        do_spec: &crate::spec::DoStorageSpec,
    ) -> Option<(String, String)> {
        let f = self.departing_snap_in_flight.as_ref()?;
        let (worker, class_key) = &f.pair;
        let redeclared = do_spec
            .worker_classes
            .get(worker)
            .is_some_and(|keys| keys.iter().any(|k| k == class_key));
        let transfer_source = do_spec
            .transfer_sources
            .iter()
            .any(|((_, key), src)| key == class_key && src == worker);
        (redeclared || transfer_source).then(|| f.pair.clone())
    }

    fn stand_down_still_desired(&mut self, scope: &crate::do_placement::PlacementScope) -> bool {
        if !self.desired_still_wants(scope) && !self.do_class_same_worker_live(scope) {
            return false;
        }
        let pair = (scope.worker.clone(), scope.class_key.clone());
        // The upload for this class is running off-actor: leave the
        // entry, marker and held lease for its fold to settle (the
        // launch gate keeps the new generation off the dir until
        // then). Callers treat `true` as "skip this entry".
        if self
            .departing_snap_in_flight
            .as_ref()
            .is_some_and(|f| f.pair == pair)
        {
            return true;
        }
        self.departing_snap_pending.remove(&pair);
        clear_final_pending(scope);
        self.held_departing
            .retain(|l| !(l.scope.worker == pair.0 && l.scope.class_key == pair.1));
        crate::metrics::registry().inc(
            "of_host_do_snapshots_total",
            &[("tenant", &self.tenant_id), ("outcome", "final-superseded")],
            1.0,
        );
        tracing::info!(
            tenant = %self.tenant_id,
            worker = %scope.worker,
            class = %scope.class_key,
            "do departing-class final snapshot stood down — class still desired under this worker"
        );
        true
    }

    /// #432: clear stale `.final-snap-pending` markers in `worker_dir`
    /// whose class the current desired spec still declares under
    /// `worker_id` (see [`Self::stand_down_still_desired`]); markers
    /// for classes that really left the spec are left to re-seed.
    fn clear_stale_final_pending_markers(&mut self, worker_id: &str, worker_dir: &Path) {
        let Ok(entries) = std::fs::read_dir(worker_dir) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            let Some(key) = name.strip_suffix(FINAL_PENDING_SUFFIX) else {
                continue;
            };
            let scope = crate::do_placement::PlacementScope {
                tenant: self.tenant_id.clone(),
                worker: worker_id.to_string(),
                class_key: key.to_string(),
                class_dir: worker_dir.join(key),
            };
            let _ = self.stand_down_still_desired(&scope);
        }
    }

    /// MIG-17-r2 (H2): drain the serialized-switch carry through the
    /// normal departing path — a `Final` snapshot attempt for classes
    /// that leave ownership, release for every entry not held back
    /// for a pending commit, `held_departing` for the rest. The
    /// `carried_lost` set only clears (its leases were already fenced
    /// when voided). Used by abort/freeze/do_storage-None paths —
    /// every exit from the carry leaves no lease dangling.
    fn drain_carried(&mut self) {
        if self.carried_leases.is_empty() && self.carried_lost.is_empty() {
            return;
        }
        let leftover = std::mem::take(&mut self.carried_leases);
        self.carried_lost.clear();
        let held = self.final_snapshot_departing(&leftover);
        let release: Vec<DoLeaseEntry> = leftover
            .into_iter()
            .filter(|l| {
                !held.iter().any(|h| {
                    h.scope.worker == l.scope.worker && h.scope.class_key == l.scope.class_key
                })
            })
            .collect();
        Self::release_leases(&*self.deps.placement, &self.tenant_id, &release);
        self.held_departing.extend(held);
    }

    /// DO1-r2: final epoch-fenced snapshot for leases that LEAVE this
    /// cell's ownership under the pending desired — a transferred
    /// class's key re-appears under a DIFFERENT worker (dst), and a
    /// deleted class disappears entirely. Runs from `on_exited`'s
    /// reap — AFTER the exit watcher proved the writer dead — so the
    /// snapshot includes every in-flight/alarm write, and commits
    /// while the generation still holds the lease (CAS-valid) so a
    /// target cell can never observe "released + no baseline".
    ///
    /// Returns the leases that must stay HELD (P0-2a): every
    /// departing class keeps its lease (renewed, never fencing)
    /// until its `Final` baseline lands — fencing early would let
    /// the target restore a periodic snapshot older than the data
    /// still sitting un-uploaded in the source dir. Issue #1019:
    /// this classification no longer uploads inline — each
    /// departing lease becomes a due pending entry whose first
    /// attempt dispatches off-actor on the next actor turn, and
    /// the returned hold covers that first flight too.
    ///
    /// A missing/empty class dir still commits a 0-file `Final`
    /// manifest when no baseline exists (honest "source had no data"
    /// — unblocks the target's fail-closed gate); an existing baseline
    /// is never clobbered by an empty commit.
    fn final_snapshot_departing(&mut self, leases: &[DoLeaseEntry]) -> Vec<DoLeaseEntry> {
        let mut hold = Vec::new();
        let Some(snap) = self.deps.do_snap.clone() else {
            return hold;
        };
        let desired_workers: std::collections::BTreeMap<String, Vec<String>> = self
            .desired_spec
            .as_ref()
            .and_then(|s| s.do_storage.as_ref())
            .map(|d| d.worker_classes.clone())
            .unwrap_or_default();
        for l in leases {
            // Still owned here under the SAME worker — not departing.
            if desired_workers
                .get(&l.scope.worker)
                .is_some_and(|keys| keys.iter().any(|k| k == &l.scope.class_key))
            {
                continue;
            }
            // MIG-17-r3 (marker cleanup): this class leaves the cell
            // — drop any `wal-replay-pending` sibling bound to an OLD
            // writer epoch so a later same-name class on this worker
            // never sees a stale bind. Best-effort, before the
            // snapshot staging below (uses l.scope, whose class_dir
            // still points at the real cell dir).
            crate::do_snapshot::clear_replay_pending(&l.scope);
            // Transfer = the KEY survives under a different worker;
            // delete = the key is gone entirely.
            let is_transfer = desired_workers.iter().any(|(w, keys)| {
                w != &l.scope.worker && keys.iter().any(|k| k == &l.scope.class_key)
            });
            let empty_dir = !crate::do_transfer::dir_nonempty(&l.scope.class_dir);
            if empty_dir {
                match snap.placement.snapshot_ref(&l.scope) {
                    Ok(Some(_)) => continue, // never clobber a real baseline with an empty commit
                    Ok(None) => {}
                    Err(e) => {
                        tracing::warn!(
                            tenant = %self.tenant_id,
                            class = %l.scope.class_key,
                            %e,
                            "do final snapshot: placement read failed"
                        );
                        continue;
                    }
                }
            }
            // Issue #1019: register the departing `Final` as a due
            // pending entry instead of uploading inline on the
            // actor. The entry (attempts=0, due now) dispatches
            // off-actor via `service_departing_snapshots` on the
            // next actor turn (`next_wake` considers its retry
            // instant, so `on_exited` returns immediately); the
            // marker is written NOW so a crash mid-flight re-seeds
            // the retry after a restart, and the sweep keeps the
            // source dir while the entry is pending. The WAL tail
            // flush and empty-dir staging moved into the off-actor
            // upload (`departing_final_upload`).
            let now_ms = wall_now_ms();
            self.departing_snap_pending.insert(
                (l.scope.worker.clone(), l.scope.class_key.clone()),
                DepartingPending {
                    scope: l.scope.clone(),
                    epoch: l.epoch.0,
                    first_failed_ms: now_ms,
                    next_retry_at: Instant::now(),
                    attempts: 0,
                    exhausted: false,
                    is_transfer,
                    dir_missing: false,
                    empty_ok: empty_dir,
                },
            );
            mark_final_pending(&l.scope, l.epoch.0, is_transfer);
            // P0-2a: HOLD the lease — for EVERY departing class, not
            // only visible transfers. At drain time this cell cannot
            // distinguish "moved to another worker/tenant/cell" from
            // a plain delete (a cross-tenant transfer is invisible
            // in our desired map); holding is the safe default: the
            // record stays a live epoch owned by this cell (renewed
            // while the flight runs) until the `Final` baseline
            // lands, so no acquirer can fence in and serve a stale
            // or missing snapshot. A deleted class simply holds a
            // dead lease — bounded retry + TTL-bound lapse.
            hold.push(l.clone());
        }
        hold
    }

    fn push_draining(&mut self, gen: LiveGen, now: Instant, do_switch: bool) {
        // #407: close EVERY slot map (cron / qconsumer / wfops too) so
        // no new scheduled work lands on the dying generation, and
        // keep the maps in the DrainingGen so `service_draining` can
        // wait for that in-flight work to finish.
        for m in Self::gen_slot_maps(&gen) {
            for slot in m.values() {
                slot.close();
            }
        }
        // #410: on the serialized-DO-switch path, upgraded sessions
        // must not hold the drain: force-close them now (ingress
        // tunnels answer 1001 "going away"; clients reconnect to the
        // new generation). Other drains keep counting them (below).
        if do_switch {
            for m in Self::gen_slot_maps(&gen) {
                for slot in m.values() {
                    slot.force_close_upgraded();
                }
            }
        }
        // DO1-r2 P0-1: NO final snapshot here — closing the slots only
        // stops NEW requests; in-flight handlers and workerd's alarm
        // scheduler can still write until the process actually exits.
        // The departing snapshot moved to `on_exited`'s reap so the
        // ordering is strictly: writer dead → Final commit → release.
        self.draining.push(DrainingGen {
            id: gen.id,
            pid: gen.pid,
            slots: gen.slots,
            qconsumer_slots: gen.qconsumer_slots,
            wfops_slots: gen.wfops_slots,
            cron_slots: gen.cron_slots,
            entered_at: now,
            deadline: now + self.effective_drain_timeout(do_switch),
            sigterm_at: None,
            killed: false,
            watcher: gen.watcher,
            work_dir: gen.work_dir,
            had_do_storage: gen.spec.do_storage.is_some(),
            do_switch,
            leases: gen.leases,
            waituntil: gen.spec.waituntil_endpoint.clone(),
            wu_idle_since: None,
            wu_probe: None,
            wu_last: None,
            wu_next_at: now,
            do_usage: gen.do_usage,
            usage_final_done: gen.spec.do_storage.is_none(),
            usage_final_probe: None,
        });
    }

    /// MIG-11: the ONLY way a generation enters draining — push +
    /// immediate drain service in one call, so an idle generation is
    /// SIGTERMed in the same actor turn. The serialized DO switch and
    /// install paths used to push and then wait for `drain_notify`
    /// (never fires when in-flight is already 0) or the next monitor
    /// tick before signalling — that latency WAS most of the measured
    /// switch window.
    fn enter_draining(&mut self, gen: LiveGen, now: Instant, do_switch: bool) {
        self.push_draining(gen, now, do_switch);
        self.service_draining(now);
    }
}

// ======================= scale to zero (actor side) =======================
//
// The actor only ORCHESTRATES the fixed lifecycle stages; every
// decision is delegated to the typed mechanisms in `crate::hibernate`
// (`IdlePolicy`, `BlockerChain`, `WakeFlight`, `WakeCoordinator`).
impl Actor {
    fn gen_total_in_flight(gen: &LiveGen) -> usize {
        [
            &gen.slots,
            &gen.qconsumer_slots,
            &gen.wfops_slots,
            &gen.cron_slots,
        ]
        .iter()
        .flat_map(|m| m.values())
        // #410: hibernate/idle accounting still counts upgraded
        // sessions — only the do_switch drain ignores them.
        .map(|s| s.total_in_flight())
        .sum()
    }

    fn gen_slot_maps(gen: &LiveGen) -> [&Arc<BTreeMap<String, Arc<EndpointSlot>>>; 4] {
        [
            &gen.slots,
            &gen.qconsumer_slots,
            &gen.wfops_slots,
            &gen.cron_slots,
        ]
    }

    /// #407: the draining counterpart of `gen_slot_maps` — the drain
    /// is only idle when HTTP, cron, queue-consumer and workflow-op
    /// slots are ALL quiet.
    fn draining_slot_maps(gen: &DrainingGen) -> [&Arc<BTreeMap<String, Arc<EndpointSlot>>>; 4] {
        [
            &gen.slots,
            &gen.qconsumer_slots,
            &gen.wfops_slots,
            &gen.cron_slots,
        ]
    }

    /// #410: a do_switch drain judges idleness on regular work only
    /// — upgraded (WebSocket) sessions were force-closed at
    /// `push_draining` and must not stretch the switch-hold window
    /// toward `drain_timeout`. Every other drain counts them.
    fn draining_idle(gen: &DrainingGen) -> bool {
        Self::draining_slot_maps(gen)
            .iter()
            .flat_map(|m| m.values())
            .all(|s| {
                if gen.do_switch {
                    s.regular_in_flight() == 0
                } else {
                    s.total_in_flight() == 0
                }
            })
    }

    fn structural_facts(&self, gen: &LiveGen) -> crate::hibernate::StructuralFacts {
        crate::hibernate::StructuralFacts {
            durable_objects: gen.spec.do_storage.is_some(),
            cron: !gen.spec.cron_endpoints.is_empty(),
            queue_consumers: !gen.spec.qconsumer_endpoints.is_empty(),
            workflows: !gen.spec.wfops_endpoints.is_empty(),
            alarm_safe: self.runtime.alarm_safe(),
        }
    }

    /// Monitor-tick idle evaluation (stage 1 + 2 of the lifecycle).
    fn evaluate_idle(&mut self, now: Instant) {
        use crate::hibernate::{BlockContext, BlockPhase, IdleInputs, IdleVerdict, WaitUntilFact};
        let Some(s2z) = self.s2z.clone() else {
            return;
        };
        if now < self.hib_next_eval {
            return;
        }
        let eligible = self.state == TenantState::Ready
            && self.active.is_some()
            && self.hib.is_none()
            && self.wake_run.is_none()
            && self.pending.is_none()
            && self.preflight.is_none()
            && self.prewarm.is_none()
            && self.draining.is_empty()
            && self.retry_at.is_none()
            && !self.runtime.switch_gate.active()
            && self.do_wait_since.is_none();
        if !eligible {
            self.hib_next_eval = now + s2z.blocked_recheck;
            return;
        }
        // A Ready tenant holding an unconsumed sleep marker reached
        // Ready without a wake flight (relaunch/apply path) — the
        // marker is stale, not a sleep to adapt from.
        if let Some(s) = self.auto_state.as_mut() {
            s.clear_sleep();
        }
        let Some(gen) = self.active.as_ref() else {
            return;
        };
        let in_flight = Self::gen_total_in_flight(gen);
        if in_flight > 0 {
            // In-flight work IS activity (approximation: completion
            // time is not tracked, so every evaluation touches).
            self.runtime.touch();
        }
        // Stage-4 auto policy: lazily adopt the params the config
        // carries (an `s2z` swap after boot still takes effect), feed
        // the per-tenant facts, and count budget-denied evaluations.
        if self.auto_state.is_none() {
            self.auto_state = s2z.auto.map(crate::hibernate::AutoState::new);
        }
        let auto_facts = self.auto_state.as_mut().map(|s| s.facts(now));
        if let Some(f) = auto_facts {
            self.runtime.stats.s2z_idle_window_ms.store(
                f.window.as_millis().min(u64::MAX as u128) as u64,
                Ordering::Relaxed,
            );
            self.runtime.stats.s2z_budget_remaining.store(
                self.auto_state
                    .as_mut()
                    .map(|s| s.budget_remaining(now))
                    .unwrap_or(0) as u64,
                Ordering::Relaxed,
            );
            if f.budget_refill_at.is_some() {
                crate::metrics::registry().inc(
                    "of_host_s2z_budget_deferred_total",
                    &[("tenant_id", &self.tenant_id)],
                    1.0,
                );
            }
        }
        let inputs = IdleInputs {
            now,
            last_activity: self.runtime.last_activity(),
            ready_since: self.ready_since,
            auto: auto_facts,
        };
        match s2z.policy.evaluate(&inputs) {
            IdleVerdict::Keep => {
                self.hib_next_eval = now + Duration::from_secs(3600);
            }
            IdleVerdict::DeferUntil(t) => {
                self.hib_next_eval = t.max(now + Duration::from_millis(50));
            }
            IdleVerdict::Hibernate => {
                let ctx = BlockContext {
                    in_flight,
                    structural: self.structural_facts(gen),
                    wait_until: WaitUntilFact::NotProbed,
                };
                if let Some(reason) = s2z.blockers.first_block(BlockPhase::Admission, &ctx) {
                    self.record_hibernate_blocked(reason);
                    self.hib_next_eval = now
                        + if reason.is_structural() {
                            Duration::from_secs(3600)
                        } else {
                            s2z.blocked_recheck
                        };
                } else {
                    self.begin_hibernate(now);
                }
            }
        }
    }

    fn record_hibernate_blocked(&self, reason: crate::hibernate::BlockReason) {
        self.runtime
            .stats
            .hibernate_blocked
            .fetch_add(1, Ordering::Relaxed);
        crate::metrics::registry().inc(
            "of_host_hibernate_blocked_total",
            &[("reason", reason.label())],
            1.0,
        );
    }

    /// Stage 3: close every slot, then wait for quiescence.
    fn begin_hibernate(&mut self, now: Instant) {
        let Some(s2z) = self.s2z.clone() else {
            return;
        };
        // Read BEFORE closing: a request that touches after this read
        // is observed by `service_hibernate` as an activity change.
        let activity_seq = self.runtime.activity_seq();
        let Some(gen) = self.active.as_ref() else {
            return;
        };
        for m in Self::gen_slot_maps(gen) {
            for s in m.values() {
                s.close();
            }
        }
        let wu = if gen.spec.waituntil_endpoint.is_some() {
            HibWu::NotStarted
        } else {
            HibWu::NotNeeded
        };
        self.hib = Some(HibAttempt {
            deadline: now + s2z.drain_timeout,
            activity_seq,
            gen_id: gen.id,
            wu,
        });
        self.transit(Transition::HibernateBegin);
        self.service_hibernate(now);
    }

    /// Drive the in-progress attempt as far as it goes right now.
    fn service_hibernate(&mut self, now: Instant) {
        use crate::hibernate::WaitUntilFact;
        if self.s2z.is_none() || self.state != TenantState::Hibernating {
            self.hib = None;
            return;
        }
        let Some(att) = self.hib.as_ref() else {
            self.abort_hibernate("orphan");
            return;
        };
        let (deadline, seq0, gen_id, wu) = (att.deadline, att.activity_seq, att.gen_id, att.wu);
        let Some(gen) = self.active.as_ref().filter(|g| g.id == gen_id) else {
            self.abort_hibernate("gen_changed");
            return;
        };
        if self.runtime.wake.current().is_some() || self.runtime.activity_seq() != seq0 {
            self.abort_hibernate("traffic");
            return;
        }
        if Self::gen_total_in_flight(gen) > 0 {
            if now >= deadline {
                self.abort_hibernate("drain_timeout");
            }
            return;
        }
        match wu {
            HibWu::NotNeeded => self.try_commit(now, WaitUntilFact::NoAccounting),
            HibWu::NotStarted => {
                let Some(endpoint) = gen.spec.waituntil_endpoint.clone() else {
                    self.try_commit(now, WaitUntilFact::NoAccounting);
                    return;
                };
                self.hib_probe_seq += 1;
                let seq = self.hib_probe_seq;
                if let Some(a) = self.hib.as_mut() {
                    a.wu = HibWu::InFlight { seq };
                }
                let fetch_usage = gen.spec.do_storage.is_some();
                self.spawn_hib_probe(gen_id, seq, endpoint, fetch_usage);
            }
            HibWu::InFlight { .. } => {
                if now >= deadline {
                    self.abort_hibernate("probe_timeout");
                }
            }
            HibWu::Done(v) => {
                let fact = match v {
                    WuVerdict::Pending(0) => WaitUntilFact::Idle,
                    WuVerdict::Pending(n) => WaitUntilFact::Pending(n),
                    WuVerdict::Failed => WaitUntilFact::Unknown,
                };
                self.try_commit(now, fact);
            }
        }
    }

    /// Stage 4: commit-phase blockers, then release.
    fn try_commit(&mut self, now: Instant, wait_until: crate::hibernate::WaitUntilFact) {
        use crate::hibernate::{BlockContext, BlockPhase};
        let Some(s2z) = self.s2z.clone() else {
            return;
        };
        let Some(gen) = self.active.as_ref() else {
            self.abort_hibernate("gen_changed");
            return;
        };
        let ctx = BlockContext {
            in_flight: Self::gen_total_in_flight(gen),
            structural: self.structural_facts(gen),
            wait_until,
        };
        if let Some(reason) = s2z.blockers.first_block(BlockPhase::Commit, &ctx) {
            self.record_hibernate_blocked(reason);
            self.abort_hibernate(reason.label());
            return;
        }
        self.commit_hibernate(now);
    }

    fn abort_hibernate(&mut self, reason: &'static str) {
        let now = Instant::now();
        self.hib = None;
        if let Some(gen) = self.active.as_ref() {
            for m in Self::gen_slot_maps(gen) {
                for s in m.values() {
                    s.reopen();
                }
            }
        }
        self.transit(Transition::HibernateAbort);
        self.runtime
            .stats
            .hibernate_aborts
            .fetch_add(1, Ordering::Relaxed);
        crate::metrics::registry().inc("of_host_hibernate_total", &[("outcome", "aborted")], 1.0);
        let recheck = self
            .s2z
            .as_ref()
            .map(|s| s.blocked_recheck)
            .unwrap_or(Duration::from_secs(30));
        // Traffic = the tenant is active (the idle policy defers it
        // naturally): re-evaluate now and forget the backoff. Any other
        // abort (commit-phase block, probe/drain timeout) backs off
        // exponentially — each attempt closes admission.
        let next = if reason == "traffic" {
            self.hib_backoff.reset();
            Duration::ZERO
        } else {
            self.hib_backoff.on_blocked_abort(recheck)
        };
        self.hib_next_eval = now + next;
        tracing::info!(
            tenant = %self.tenant_id,
            reason,
            consecutive = self.hib_backoff.consecutive(),
            next_retry_ms = next.as_millis() as u64,
            "hibernation aborted; tenant stays Ready"
        );
    }

    /// Release the generation. Its exit goes through the DRAINING
    /// branch of `on_exited` — an expected exit, never a crash.
    fn commit_hibernate(&mut self, now: Instant) {
        self.hib = None;
        self.hib_backoff.reset();
        let Some(gen) = self.active.take() else {
            return;
        };
        self.runtime.set_serving(false);
        self.runtime.clear_routes();
        self.end_switch_window("aborted");
        self.runaway = None;
        self.runaway_kill = None;
        self.probe_in_flight = None;
        self.runtime.set_active_pid(0);
        // The next launch reassembles (fresh work dir) instead of
        // reusing the hibernated generation's.
        self.attempted_once = true;
        self.transit(Transition::Hibernated);
        self.runtime
            .stats
            .hibernations
            .fetch_add(1, Ordering::Relaxed);
        self.runtime
            .stats
            .hibernated_at_ms
            .store(wall_now_ms(), Ordering::Relaxed);
        crate::metrics::registry().inc("of_host_hibernate_total", &[("outcome", "committed")], 1.0);
        // Stage 4: the committed sleep feeds the adaptive window and
        // arms the optional max-sleep deadline (a `MaxSleep` self-wake
        // refreshes a tenant that slept too long).
        if let Some(s) = self.auto_state.as_mut() {
            s.record_sleep_commit(now);
        }
        self.sleep_until = self.s2z.as_ref().and_then(|s| s.max_sleep).map(|d| now + d);
        tracing::info!(tenant = %self.tenant_id, gen = gen.id, "tenant hibernated");
        self.enter_draining(gen, now, false);
        // A wake that raced the commit is picked up here.
        if self.runtime.wake.pending().is_some() {
            self.service_wake();
        }
    }

    fn spawn_hib_probe(&mut self, gen: u64, seq: u64, endpoint: WorkerEndpoint, fetch_usage: bool) {
        let tx = self.ev_tx.clone();
        let budget = self.probe_timeout;
        tokio::spawn(async move {
            let (verdict, usage) = match tokio::time::timeout(
                budget,
                tokio::task::spawn_blocking(move || {
                    let pending = wu_pending_probe(&endpoint, budget);
                    let usage = if fetch_usage {
                        crate::do_usage::do_usage_probe(&endpoint, budget)
                    } else {
                        None
                    };
                    (pending, usage)
                }),
            )
            .await
            {
                Ok(Ok((Some(pending), usage))) => (WuVerdict::Pending(pending), usage),
                Ok(Ok((None, usage))) => (WuVerdict::Failed, usage),
                _ => (WuVerdict::Failed, None),
            };
            let _ = tx.try_send(Ev::HibProbeResult {
                gen,
                seq,
                verdict,
                usage,
            });
        });
    }

    fn on_hib_probe_result(
        &mut self,
        gen: u64,
        seq: u64,
        verdict: WuVerdict,
        usage: Option<crate::do_usage::DoUsageSnapshot>,
    ) {
        let ok = matches!(
            &self.hib,
            Some(a) if a.gen_id == gen && matches!(a.wu, HibWu::InFlight { seq: s } if s == seq)
        );
        if !ok {
            return;
        }
        // #464: fold the bundled snapshot into the serving
        // generation's tracker before the attempt advances — the
        // commit path SIGTERMs through `enter_draining`, whose own
        // probe rounds continue the same delta chain.
        let mut deltas: Option<BTreeMap<(String, String), crate::do_usage::DoUsageCounters>> = None;
        if let Some(snapshot) = &usage {
            if let Some(active) = self.active.as_mut().filter(|g| g.id == gen) {
                deltas = Some(active.do_usage.fold(snapshot));
            }
        }
        if let Some(deltas) = deltas {
            self.runtime.record_do_usage_deltas(&deltas);
        }
        if let Some(a) = self.hib.as_mut() {
            a.wu = HibWu::Done(verdict);
        }
        self.service_hibernate(Instant::now());
    }

    // ---- wake ----

    /// Adopt the pending flight (if any) and drive it.
    fn service_wake(&mut self) {
        use crate::hibernate::{WakeAdmission, WakeError};
        let Some(s2z) = self.s2z.clone() else {
            return;
        };
        if self.wake_run.is_none() {
            let Some(req) = self.runtime.wake.pending() else {
                return;
            };
            self.runtime.wake.claim(req.key.flight);
            self.wake_run = Some(WakeRun {
                flight: req.key.flight,
                source: req.key.source,
                started: req.started,
                deadline: req.started + s2z.wake_deadline,
                attempt: 0,
                permit: None,
            });
            match self.state {
                TenantState::Ready => {
                    self.finish_wake_ok();
                    return;
                }
                TenantState::Hibernating => {
                    self.abort_hibernate("traffic");
                    self.finish_wake_ok();
                    return;
                }
                TenantState::Hibernated | TenantState::Waking => {}
                TenantState::CircuitOpen => {
                    self.finish_wake_err(WakeError::CircuitOpen);
                    return;
                }
                TenantState::Draining | TenantState::Stopped => {
                    self.finish_wake_err(WakeError::Failed("tenant-draining"));
                    return;
                }
                _ => {
                    self.finish_wake_err(WakeError::Failed("not-asleep"));
                    return;
                }
            }
        }
        if self.state != TenantState::Hibernated {
            return;
        }
        // Wait for the hibernated generation to be fully reaped
        // (`on_exited` re-enters here).
        if !self.draining.is_empty() {
            return;
        }
        if self.desired_spec.is_none() {
            self.finish_wake_err(WakeError::Failed("no-spec"));
            return;
        }
        match s2z
            .coordinator
            .request(&self.tenant_id, &self.runtime.wake.notify)
        {
            WakeAdmission::Granted(permit) => {
                if let Some(w) = self.wake_run.as_mut() {
                    w.permit = Some(permit);
                    w.attempt = 1;
                }
                self.transit(Transition::WakeBegin);
                self.start_pending_launch(false);
            }
            WakeAdmission::Queued => {}
            WakeAdmission::Rejected => self.finish_wake_err(WakeError::Capacity),
        }
    }

    /// The launch installed — the wake succeeded.
    fn finish_wake_ok(&mut self) {
        let Some(run) = self.wake_run.take() else {
            return;
        };
        let stats = &self.runtime.stats;
        stats.wakes.fetch_add(1, Ordering::Relaxed);
        let elapsed = run.started.elapsed();
        stats.last_wake_ms.store(
            elapsed.as_millis().min(u64::MAX as u128) as u64,
            Ordering::Relaxed,
        );
        stats.hibernated_at_ms.store(0, Ordering::Relaxed);
        self.sleep_until = None;
        // Stage 4: the wake adapts the idle window and spends budget.
        if let Some(s) = self.auto_state.as_mut() {
            s.record_wake(Instant::now());
        }
        let r = crate::metrics::registry();
        r.inc(
            "of_host_wake_total",
            &[("source", run.source.label()), ("outcome", "ok")],
            1.0,
        );
        r.observe(
            "of_host_wake_seconds",
            &[("source", run.source.label())],
            elapsed.as_secs_f64(),
        );
        self.runtime.wake.complete(run.flight, Ok(()));
        drop(run.permit);
    }

    /// The wake failed — typed error to every waiter, never fake success.
    fn finish_wake_err(&mut self, err: crate::hibernate::WakeError) {
        let run = self.wake_run.take();
        if let Some(s2z) = self.s2z.as_ref() {
            s2z.coordinator.cancel(&self.tenant_id);
        }
        let (completed, source) = match run {
            Some(run) => {
                let ok = self.runtime.wake.complete(run.flight, Err(err));
                let src = run.source.label();
                drop(run.permit);
                (ok, src)
            }
            None => (
                self.runtime.wake.complete_current(Err(err)).is_some(),
                crate::hibernate::WakeSourceKind::Http.label(),
            ),
        };
        if completed {
            self.runtime
                .stats
                .wake_failures
                .fetch_add(1, Ordering::Relaxed);
            crate::metrics::registry().inc(
                "of_host_wake_total",
                &[("source", source), ("outcome", err.label())],
                1.0,
            );
            tracing::warn!(tenant = %self.tenant_id, ?err, "tenant wake failed");
        }
    }

    /// A launch during `Waking` failed: bounded retry, then fail.
    fn on_wake_launch_failed(&mut self, reason: &'static str, now: Instant) {
        use crate::hibernate::WakeError;
        let count = self.window.record(now);
        let tripped = count >= self.fail_threshold;
        self.sweep_gen_dirs();
        let (attempt, deadline, max) = match self.wake_run.as_ref() {
            Some(w) => (w.attempt, w.deadline, w.source.max_attempts()),
            None => (u32::MAX, now, 0),
        };
        if !tripped && attempt < max && now < deadline {
            if let Some(w) = self.wake_run.as_mut() {
                w.attempt += 1;
            }
            self.transit(Transition::RetryBegin);
            self.start_pending_launch(false);
            return;
        }
        if tripped {
            self.cooldown_until = Some(now + self.circuit_cooldown);
            self.runtime
                .stats
                .circuit_opens
                .fetch_add(1, Ordering::Relaxed);
            self.transit(Transition::CircuitTrip);
            self.finish_wake_err(WakeError::CircuitOpen);
        } else {
            self.transit(Transition::LaunchFailed);
            self.finish_wake_err(WakeError::Failed(reason));
        }
    }

    /// The wake deadline passed.
    fn on_wake_deadline(&mut self) {
        self.abort_pending();
        if self.state == TenantState::Waking {
            self.transit(Transition::LaunchFailed);
        }
        self.finish_wake_err(crate::hibernate::WakeError::Timeout);
    }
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

fn mark_final_pending(scope: &crate::do_placement::PlacementScope, epoch: u64, is_transfer: bool) {
    let body = format!(
        "{epoch} {}",
        if is_transfer { "transfer" } else { "delete" }
    );
    let _ = std::fs::write(final_pending_path(scope), body);
}

fn clear_final_pending(scope: &crate::do_placement::PlacementScope) {
    let _ = std::fs::remove_file(final_pending_path(scope));
}

/// Wait for a child exit and report it — one task per installed
/// generation. `kill_on_drop` on the child means aborting this watcher
/// still SIGKILLs and reaps via the orphan collector.
fn spawn_exit_watcher(
    id: u64,
    mut child: crate::launch::GroupChild,
    ev_tx: mpsc::Sender<Ev>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let _ = child.inner.wait().await;
        let _ = ev_tx.send(Ev::Exited { id }).await;
    })
}

/// One launch attempt: spawn, wait ready, return the pending generation
/// or terminate the child and report the failure.
/// W1-r2/P0-2: bounded `workerd test <config>` load check — the
/// verdict lives in [`of_config::check`] (ONE classifier shared with
/// of-local's deploy-time check); this shell supplies the spec's
/// argv shape and secret needles.
/// Non-cancellable wrapper kept for unit tests — the launch path
/// uses `preflight_workerd_cancellable` (MIG-9).
#[allow(dead_code)]
fn preflight_workerd<I: Iterator<Item = String>>(
    binary: &Path,
    config: &Path,
    external_addrs: &[of_config::ExternalAddr],
    extra_args: &[String],
    needles: I,
    timeout: Duration,
) -> Result<(), of_config::check::CheckFailure> {
    of_config::check::check_workerd_loads_bounded(
        binary,
        config,
        external_addrs,
        extra_args,
        &needles.collect::<Vec<_>>(),
        &of_config::check::CheckIsolation::default(),
        timeout,
    )
}

/// MIG-9: cancellable variant used by [`Actor::spawn_preflight`]'s
/// spawn_blocking task — identical check, plus the actor's cancel
/// flag. When it flips (stop/supersede), the check group-kills and
/// reaps the child inside one wait tick; `CheckKind::Cancelled` is
/// never a config verdict. `isolation` carries the live launch's
/// tenant identity + environment allowlist.
#[allow(clippy::too_many_arguments)]
fn preflight_workerd_cancellable<I: Iterator<Item = String>>(
    binary: &Path,
    config: &Path,
    external_addrs: &[of_config::ExternalAddr],
    extra_args: &[String],
    needles: I,
    isolation: &of_config::check::CheckIsolation,
    timeout: Duration,
    cancel: Arc<AtomicBool>,
) -> Result<(), of_config::check::CheckFailure> {
    of_config::check::check_workerd_loads_cancellable(
        binary,
        config,
        external_addrs,
        extra_args,
        &needles.collect::<Vec<_>>(),
        isolation,
        timeout,
        cancel,
    )
}

/// The check child's isolation for `spec` — exactly what the live
/// launcher applies: the spec's tenant identity and its environment
/// allowlist (`base_env` + `env`). `required` is the host's isolation
/// policy: with it on, a spec without an identity fails the check
/// closed instead of running it with host credentials.
fn preflight_isolation(
    spec: &TenantLaunchSpec,
    required: bool,
) -> of_config::check::CheckIsolation {
    of_config::check::CheckIsolation {
        required,
        identity: spec.isolation,
        rlimits: spec.limits.rlimits,
        env: Some(
            spec.base_env
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .chain(
                    spec.env
                        .iter()
                        .map(|(k, v)| (k.clone(), v.expose().to_string())),
                )
                .collect(),
        ),
    }
}

async fn launch_one(
    _seq: u64,
    spec: Box<TenantLaunchSpec>,
    launcher: Arc<dyn WorkerdLauncher>,
    mut probe: Box<dyn ControlEventParser>,
    ready_timeout: Duration,
    probe_timeout: Duration,
    kill_grace: Duration,
    child_pid: Arc<AtomicU32>,
) -> Result<PendingGen, SpawnFailure> {
    // T34f2/R1: NO orphan reaping here — at launch time a live
    // previous generation has the exact orphan shape (pidfile +
    // alive + cmdline match) and MUST keep serving through a
    // switch. Reaping runs once at of-host startup instead, when
    // this process provably owns no children.
    // T25/L15: drop stale sockets left by a crashed predecessor
    // BEFORE spawning — a socket file at our bind path makes the new
    // workerd fail with EADDRINUSE. Only socket files inside this
    // generation's own sock dir are touched; symlinks are never
    // followed and foreign file types are left alone.
    clean_stale_sockets(&spec.work_dir.join("sock"));
    let mut live = launcher
        .launch(&spec)
        .await
        .map_err(|e| SpawnFailure::launch(&e))?;
    // #409: publish the pid before the first await after spawn, so
    // an aborted attempt's dying entry can prove the reap by pid
    // (abort delivery can only land at an await point — never
    // between the spawn returning and this store).
    child_pid.store(live.pid, Ordering::SeqCst);
    let endpoints = match launch_until_ready(
        &mut live,
        &spec,
        &mut *probe,
        ready_timeout,
        probe_timeout,
        kill_grace,
    )
    .await
    {
        Ok(endpoints) => endpoints,
        Err(error) => {
            // T25/L16: surface the sanitized stderr tail — the only
            // place a real workerd's "why" is recorded.
            let detail = live
                .log_stats
                .stderr_tail
                .as_ref()
                .map(|t| t.tail_lines(crate::launch::LOG_TAIL_LINES));
            return Err(SpawnFailure::ready(&error).with_detail(detail));
        }
    };
    Ok(PendingGen {
        spec,
        pid: live.pid,
        child: crate::launch::GroupChild::wrap(live.child, live.pid),
        control: live.control,
        endpoints: endpoints.ingress,
        qconsumer_endpoints: endpoints.qconsumer,
        wfops_endpoints: endpoints.wfops,
        cron_endpoints: endpoints.cron,
        leases: Vec::new(),
        do_usage: Default::default(),
    })
}

/// MIG-13: finish a prewarmed generation — rewrite the watched live
/// config to the final bytes, wait for the `of-switch` marker
/// listen event (the reload's applied signal), then re-probe every
/// endpoint before handing the generation to install. Fail-closed:
/// a reload that never applies (crash, control EOF, deadline) is a
/// launch failure — the gate releases held requests into
/// `NoServing`, the retry path respawns, and the warm process dies
/// on its own kill guard.
async fn swap_finalize(
    warm: WarmGen,
    live_config: PathBuf,
    final_config: PathBuf,
    early_slots: Vec<Arc<EndpointSlot>>,
    ready_timeout: Duration,
    probe_timeout: Duration,
    kill_grace: Duration,
    wu_grace: Duration,
    isolation: Option<crate::spec::TenantIsolation>,
    tenant: String,
) -> Result<PendingGen, SpawnFailure> {
    use tokio::io::AsyncReadExt;
    let WarmGen {
        mut gen,
        swap_needed,
        ..
    } = warm;
    if !swap_needed {
        // No DO storage in the new spec — the warm process already
        // runs the final config. H2-r2: it may have died while parked
        // (no exit watcher covers the parked window — the actor's
        // tick poll is the backstop, not the proof), so install only
        // after every endpoint re-probes; a dead warm process fails
        // closed exactly like a fresh spawn that never readied.
        for map in [
            &gen.endpoints,
            &gen.qconsumer_endpoints,
            &gen.wfops_endpoints,
            &gen.cron_endpoints,
        ] {
            if let Err(e) = crate::ready::probe_all(map, probe_timeout).await {
                let _ = terminate_child(&mut gen.child.inner, gen.pid, kill_grace).await;
                return Err(SpawnFailure::ready(&e));
            }
        }
        return Ok(gen);
    }
    let t_swap = Instant::now();
    // Bounded settle for early-flipped in-flight requests — the
    // reload tears workerd service instances down, so a request that
    // started on the warm generation would be aborted. Already off
    // the route maps → only drains, never grows; the cap reuses the
    // do-switch waitUntil bound so the whole reload window stays
    // inside the ingress hold budget.
    let settle_cap = wu_grace.min(Duration::from_millis(300));
    let settle_end = Instant::now() + settle_cap;
    while early_slots.iter().any(|s| s.total_in_flight() > 0) && Instant::now() < settle_end {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // M2-r2: bounded waitUntil drain on the warm generation — the
    // reload rebuilds service instances, so its pending
    // `ctx.waitUntil` work is truncated exactly like the old
    // generation's at a serialized switch. Wait, bounded by the SAME
    // do-switch grace; whatever is still pending at the cap (or a
    // probe that never answered) is dropped and COUNTED, never
    // silently. Declared limitation: streaming/WebSocket sessions on
    // early-flipped workers are cut at this reload — no re-handshake.
    if let Some(endpoint) = gen.spec.waituntil_endpoint.clone() {
        let mut cut = !wu_grace.is_zero();
        if cut {
            let deadline = Instant::now() + wu_grace;
            let mut last: Option<u64>;
            loop {
                last = tokio::task::spawn_blocking({
                    let ep = endpoint.clone();
                    let t = probe_timeout;
                    move || wu_pending_probe(&ep, t)
                })
                .await
                .ok()
                .flatten();
                match last {
                    Some(0) => {
                        cut = false;
                        break;
                    }
                    Some(_) => {
                        if Instant::now() >= deadline {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                    // Probe failed — the count is unknown; the marker
                    // wait below decides the process's real fate.
                    None => break,
                }
            }
        }
        if cut {
            crate::metrics::registry().inc(
                "of_host_waituntil_dropped_total",
                &[("reason", "swap_reload")],
                1.0,
            );
            tracing::warn!(
                tenant = %tenant,
                "waitUntil work dropped: prewarm reload cut pending or unknown waitUntil"
            );
        }
    }
    let final_text = match std::fs::read_to_string(&final_config) {
        Ok(t) => t,
        Err(e) => {
            // L1-r2: EVERY swap early-return terminates the warm
            // child — no orphan workerd survives a failed swap.
            let _ = terminate_child(&mut gen.child.inner, gen.pid, kill_grace).await;
            return Err(SpawnFailure {
                reason: "swap-io",
                detail: Some(format!("{e}")),
            });
        }
    };
    // MIG-13-r5: `workerd --watch` reloads by execve (see
    // `clear_declared_sockets`) — the exec'd image binds every unix
    // socket the final config declares while the twin's socket FILES
    // still exist → EADDRINUSE → kj fatal → the marker never comes
    // (e2e24). Clear exactly the declared paths inside this
    // generation's own sock dir BEFORE the watched write; a refusal
    // fails the swap closed — never unlink anything unproven.
    let sock_dir = gen.spec.work_dir.join("sock");
    if let Err(e) = clear_declared_sockets(&final_text, &sock_dir) {
        let _ = terminate_child(&mut gen.child.inner, gen.pid, kill_grace).await;
        return Err(SpawnFailure {
            reason: "swap-preclear",
            detail: Some(format!("{e}")),
        });
    }
    // H1-r2: the secret-bearing live config lands via the shared
    // atomic writer — tmp-in-same-dir + rename (0600, dir fsync), the
    // same materialization the assembled configs get — then re-chown
    // to the tenant uid so the isolated child can re-read it.
    if let Err(e) =
        of_securefs::atomic_write(&live_config, final_text.as_bytes(), 0o600).and_then(|()| {
            crate::assemble::chown_isolated(&live_config, isolation).map_err(|e2| match e2 {
                crate::assemble::AssembleError::Io(io) => io,
                other => std::io::Error::new(std::io::ErrorKind::Other, format!("{other}")),
            })
        })
    {
        let _ = terminate_child(&mut gen.child.inner, gen.pid, kill_grace).await;
        return Err(SpawnFailure {
            reason: "swap-io",
            detail: Some(format!("{e}")),
        });
    }
    // Marker wait — workerd re-emits every socket's listen event on
    // reload, but ONLY the final config carries `of-switch`, so the
    // marker can never arrive from a same-content reload of the
    // twin. Raw substring scan on the control stream — immune to a
    // partial line the warm spawn's parser may have buffered.
    const NEEDLE: &[u8] = b"\"socket\":\"of-switch\"";
    let deadline = Instant::now() + ready_timeout;
    let mut buf = [0u8; 4096];
    let mut carry: Vec<u8> = Vec::new();
    let mut total = 0usize;
    let mut child_died = false;
    let marker_seen = loop {
        if Instant::now() >= deadline {
            break false;
        }
        match gen.child.inner.try_wait() {
            // MIG-13-r5: a dead warm child can never emit the marker.
            // workerd OF #4 (`e699fea`) made environmental bind
            // failures fatal again even under `--watch`, so a stale
            // unix socket shows up here as a fast child exit
            // (`swap-child-exit`) exactly like the pre-1.20261120
            // binaries. The poll still covers every other reload crash
            // and any build that only reports the error: either way
            // the swap fails closed.
            Ok(Some(_)) | Err(_) => {
                child_died = true;
                break false;
            }
            Ok(None) => {}
        }
        let remain = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(
            remain.min(Duration::from_millis(100)),
            gen.control.read(&mut buf),
        )
        .await
        {
            Ok(Ok(0)) => break false,
            Ok(Ok(n)) => {
                total += n;
                if total > 256 * 1024 {
                    break false;
                }
                carry.extend_from_slice(&buf[..n]);
                if find_subslice(&carry, NEEDLE) {
                    break true;
                }
                if carry.len() > 8192 {
                    carry = carry.split_off(carry.len() - 4096);
                }
            }
            Ok(Err(_)) => break false,
            Err(_) => {}
        }
    };
    if !marker_seen {
        // The EOF/oversized/timeout breaks can still mean a dead
        // child — the exit may have landed between the last poll and
        // the read that broke the loop. One final poll BEFORE
        // terminate keeps the reason honest.
        if !child_died {
            child_died = gen
                .child
                .inner
                .try_wait()
                .map(|s| s.is_some())
                .unwrap_or(true);
        }
        let _ = terminate_child(&mut gen.child.inner, gen.pid, kill_grace).await;
        if child_died {
            tracing::warn!(
                tenant = %tenant,
                pid = gen.pid,
                "warm generation exited during swap reload; failing fast"
            );
            return Err(SpawnFailure {
                reason: "swap-child-exit",
                detail: None,
            });
        }
        return Err(SpawnFailure::ready(&ReadyError::Timeout));
    }
    crate::metrics::registry().observe(
        "of_host_do_switch_stage_seconds",
        &[("tenant", &tenant), ("stage", "swap")],
        t_swap.elapsed().as_secs_f64(),
    );
    // Re-probe every endpoint — a reload rebuilds listeners whose
    // config changed; a torn socket must fail closed here, never at
    // the first held request.
    for map in [
        &gen.endpoints,
        &gen.qconsumer_endpoints,
        &gen.wfops_endpoints,
        &gen.cron_endpoints,
    ] {
        if let Err(e) = crate::ready::probe_all(map, probe_timeout).await {
            let _ = terminate_child(&mut gen.child.inner, gen.pid, kill_grace).await;
            return Err(SpawnFailure::ready(&e));
        }
    }
    Ok(gen)
}

/// MIG-13-r5: unlink every unix socket path the final config will
/// re-bind at reload — BEFORE the watched live-config rewrite.
///
/// `workerd serve --watch` reloads by `execve()` of the same
/// binary+argv (workerd.c++ `CliMain::reloadFromConfigChange`,
/// v1.20260916.1): the pid survives but the process image does not —
/// the exec'd image re-binds every `unix:` socket the config
/// declares, and kj's `SocketAddress::bind` never unlinks a stale
/// pathname first (verified: `kj/async-io-unix.c++` has no unlink;
/// the EADDRINUSE at line 941 is the e2e24 crash site). The twin
/// config bound exactly these paths, so every re-bind collides with
/// its own stale file.
///
/// Scope is fail-closed, two proofs per path:
/// 1. the path must appear as a `unix:` bind inside the final
///    config's own `sockets` block (`unix_socket_bind_paths` — never
///    a disk path, external address, or prose `unix:` literal), AND
/// 2. its lexical parent must be exactly `sock_dir` — this
///    generation's own `sock/`. Anything else (relative path, `..`
///    escape, another generation's dir, an absolute path elsewhere)
///    aborts the swap instead of unlinking an unproven file. Lexical
///    equality is deliberate: no canonicalize, so a symlinked sock
///    dir or a missing entry can never widen the scope.
/// `remove_stale_socket` then re-checks the inode type WITHOUT
/// following links — a planted regular file or any symlink errors
/// out and survives (a dangling link would still block the bind),
/// and `NotFound` (the `of-sw.sock` marker the twin never bound)
/// is fine.
///
/// Isolation: the pass runs with host credentials — root under
/// `[isolation]` (the `sock/` dir itself is always host-created
/// 0700) or the shared tenant uid otherwise; unlink needs only the
/// parent dir's write bit, never the socket file's ownership, so no
/// `chown_isolated` is needed here.
///
/// A partial failure still fails closed: earlier paths are unlinked,
/// the warm child is terminated by the caller, the gen dir is
/// retired with its stale sockets, and the burned-prewarm retry
/// assembles a FRESH `gen-<n>` — no shared state leaks forward.
pub fn clear_declared_sockets(final_text: &str, sock_dir: &std::path::Path) -> std::io::Result<()> {
    for path in of_config::check::unix_socket_bind_paths(final_text) {
        if path.parent() != Some(sock_dir) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "declared socket {} outside generation sock dir {}",
                    path.display(),
                    sock_dir.display()
                ),
            ));
        }
        of_securefs::remove_stale_socket(&path)?;
    }
    Ok(())
}

/// MIG-13: workers that can reach DO storage through the binding
/// graph — DO/workflow declarers and their storage hosts, DO-binding
/// callers, and every worker that service-binds (transitively) into
/// that set. A worker outside the set has no in-process path to an
/// actor namespace, so routing it to the warm generation can never
/// touch scratch storage.
fn do_tainted_workers(
    tenant: &snapshot_protocol::compute_desired::TenantDesired,
) -> std::collections::BTreeSet<String> {
    use snapshot_protocol::compute_desired::BindingDesired;
    let mut tainted: std::collections::BTreeSet<String> = Default::default();
    let mut callers: std::collections::BTreeMap<&str, Vec<&str>> = Default::default();
    for w in &tenant.workers {
        if !w.durable_object_classes.is_empty() || !w.workflows.is_empty() {
            tainted.insert(w.worker_id.clone());
        }
        for wf in &w.workflows {
            if let Some(t) = &wf.service_worker_id {
                tainted.insert(t.clone());
            }
        }
        for b in &w.bindings {
            match b {
                BindingDesired::DurableObject(d) => {
                    tainted.insert(w.worker_id.clone());
                    if let Some(t) = &d.service_worker_id {
                        tainted.insert(t.clone());
                    }
                }
                BindingDesired::Service(svc) => {
                    callers
                        .entry(svc.worker_id.as_str())
                        .or_default()
                        .push(w.worker_id.as_str());
                }
                // A workerLoader holder can pull a Durable Object class
                // out of dynamically-loaded code (`getDurableObjectClass`)
                // — an in-process path to an actor namespace that the
                // static binding graph cannot see. Taint it like a DO
                // declarer; service-binding callers taint transitively
                // below (a WorkerStub can cross RPC).
                BindingDesired::WorkerLoader(_) => {
                    tainted.insert(w.worker_id.clone());
                }
                _ => {}
            }
        }
    }
    // Reverse-propagate: a worker service-binding a tainted worker
    // reaches its namespace in-process — transitively tainted.
    let mut stack: Vec<String> = tainted.iter().cloned().collect();
    while let Some(t) = stack.pop() {
        if let Some(cs) = callers.get(t.as_str()) {
            for c in cs {
                if tainted.insert((*c).to_string()) {
                    stack.push((*c).to_string());
                }
            }
        }
    }
    tainted
}

/// Byte-slice `contains` — the control-stream marker scan.
fn find_subslice(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && hay.len() >= needle.len()
        && hay.windows(needle.len()).any(|w| w == needle)
}

/// T25/L17: from the unreferenced gen dirs under a tenant's seg dir,
/// return the ones safe to delete — everything except the NEWEST
/// (kept for post-mortem diagnostics). Sort key: mtime desc, then
/// name desc so a same-mtime pair still keeps the highest gen number.
fn select_sweep_dirs(mut unreferenced: Vec<PathBuf>) -> Vec<PathBuf> {
    unreferenced.sort_by(|a, b| {
        let key = |p: &PathBuf| {
            std::fs::metadata(p)
                .and_then(|m| m.modified())
                .unwrap_or(std::time::UNIX_EPOCH)
        };
        key(b).cmp(&key(a)).then_with(|| b.cmp(a))
    });
    unreferenced.into_iter().skip(1).collect()
}

/// T34f2/R1: startup-only orphan sweep — call ONCE at of-host boot
/// (`of-host` bin, before any tenant launch), never mid-process.
/// Rationale: a live previous generation has the exact orphan shape
/// (pidfile + alive + cmdline match) and must keep serving through
/// blue/green switches — at startup this process provably owns no
/// children, so only the dead-owner rule below is needed to keep
/// foreign instances safe.
///
/// Per `<work>/<tenant>/gen-*/workerd.pid` (`"<w_pid> <h_pid>"`):
/// `h_pid` alive → a LIVE host instance owns that workerd — never
/// touch it (covers shared roots AND would have spared gen-1 in the
/// R1 bug even if the sweep ran mid-process). `h_pid` dead → the
/// workerd's parent is gone → orphan: verify the live cmdline
/// contains the gen dir (recycled pids are never killed), then
/// SIGKILL the whole group. Unverifiable entries are left alone —
/// an orphan is safer than a wrong kill.
pub fn reap_orphaned_children(work_root: &Path) {
    let Ok(entries) = std::fs::read_dir(work_root) else {
        return;
    };
    for e in entries.flatten() {
        let seg = e.path();
        if !seg.is_dir() {
            continue;
        }
        reap_seg_dir(&seg);
    }
}

fn reap_seg_dir(seg_dir: &Path) {
    let Ok(entries) = std::fs::read_dir(seg_dir) else {
        return;
    };
    for e in entries.flatten() {
        let dir = e.path();
        let is_gen = dir
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("gen-"));
        if !is_gen {
            continue;
        }
        let pidfile = dir.join("workerd.pid");
        let Ok(raw) = std::fs::read_to_string(&pidfile) else {
            continue;
        };
        match classify_pidfile(&raw, std::process::id(), crate::launch::pid_alive) {
            ReapVerdict::Clean => {
                let _ = std::fs::remove_file(&pidfile);
            }
            ReapVerdict::Spare => {}
            ReapVerdict::Verify(worker_pid) => {
                if !cmdline_contains(worker_pid, &dir) {
                    continue;
                }
                tracing::warn!(
                    pid = worker_pid,
                    gen_dir = %dir.display(),
                    "reaping orphaned workerd from dead predecessor"
                );
                crate::launch::signal_process_group(worker_pid, libc::SIGKILL);
                let _ = std::fs::remove_file(&pidfile);
            }
        }
    }
}

/// What the startup sweep may do with a `workerd.pid` file.
#[derive(Debug, PartialEq, Eq)]
enum ReapVerdict {
    /// pidfile is stale garbage or its worker is already dead — delete.
    Clean,
    /// Leave it: unparsable, or the owning host pid is still alive
    /// (a live instance's generations are NEVER orphans).
    Spare,
    /// Owner host is dead but the worker lives — verify the cmdline
    /// against the gen dir before killing.
    Verify(u32),
}

/// Pure pidfile verdict — no ps/proc in the decision itself, so the
/// ownership rule is unit-testable end-to-end (R1: the ONLY killable
/// entry is dead-owner + live-worker).
fn classify_pidfile(raw: &str, self_pid: u32, alive: impl Fn(u32) -> bool) -> ReapVerdict {
    let mut it = raw.split_whitespace();
    let (Some(w), Some(h)) = (it.next(), it.next()) else {
        return ReapVerdict::Spare; // old/garbled format — never guess
    };
    if it.next().is_some() {
        return ReapVerdict::Spare; // extra fields — never guess
    }
    let (Ok(worker), Ok(host)) = (w.parse::<u32>(), h.parse::<u32>()) else {
        return ReapVerdict::Spare;
    };
    if host == self_pid || alive(host) {
        return ReapVerdict::Spare; // ours or a live instance's — not an orphan
    }
    if !alive(worker) {
        return ReapVerdict::Clean;
    }
    ReapVerdict::Verify(worker)
}

/// True when process `pid`'s cmdline references `dir` — the pidfile
/// ownership check. Linux reads `/proc/<pid>/cmdline`; elsewhere
/// `ps -o command=` (macOS has no /proc). Any lookup failure returns
/// false so the reaper never kills an unverified pid.
fn cmdline_contains(pid: u32, dir: &Path) -> bool {
    let Some(needle) = dir.as_os_str().to_str() else {
        return false;
    };
    if needle.is_empty() {
        return false;
    }
    #[cfg(target_os = "linux")]
    if let Ok(raw) = std::fs::read(format!("/proc/{pid}/cmdline")) {
        return raw
            .split(|&b| b == 0)
            .any(|a| a == needle.as_bytes() || a.starts_with(needle.as_bytes()));
    }
    let Ok(out) = std::process::Command::new("ps")
        .args(["-p", &pid.to_string(), "-o", "command="])
        .output()
    else {
        return false;
    };
    out.status.success() && String::from_utf8_lossy(&out.stdout).contains(needle)
}

/// T25/L15: remove stale unix socket FILES directly under `dir`.
/// Regular files/dirs/symlinks are untouched, nothing recurses —
/// a crashed predecessor only leaves socket inodes here.
fn clean_stale_sockets(dir: &std::path::Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return; // missing/unreadable — spawn decides
    };
    use std::os::unix::fs::FileTypeExt;
    for e in entries.flatten() {
        // `symlink_metadata`-equivalent: DirEntry::metadata does NOT
        // follow symlinks — a symlinked socket is left alone.
        let Ok(meta) = e.metadata() else { continue };
        if meta.file_type().is_socket() {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

// ---- registry & convergence ----

/// Shared tenant table read by the ingress: `tenantId -> runtime`.
/// P3c-2-r1: trusted snapshot of a tenant's desired DO storage —
/// `do_storage.tenant_dir` + `workerId → declared uniqueKeys`,
/// published per Apply. Admin endpoints resolve `class_dir` ONLY
/// through this view so request fields can never construct paths.
#[derive(Debug, Clone)]
pub struct DoStorageView {
    pub tenant_dir: PathBuf,
    /// `workerId → uniqueKey[]` as declared by desired.
    pub worker_classes: std::collections::BTreeMap<String, Vec<String>>,
}

impl DoStorageView {
    /// Trusted resolution: `(worker_id, unique_key)` must be declared
    /// in desired — else `None` (admin maps it to 404). The returned
    /// dir is always `tenant_dir/worker_id/unique_key` — the exact
    /// layout `prepare_do_storage` creates (assemble.rs).
    pub fn class_dir(&self, worker_id: &str, unique_key: &str) -> Option<PathBuf> {
        let keys = self.worker_classes.get(worker_id)?;
        if !keys.iter().any(|k| k == unique_key) {
            return None;
        }
        Some(self.tenant_dir.join(worker_id).join(unique_key))
    }
}

#[derive(Debug, Default)]
pub struct TenantRegistry {
    tenants: std::sync::RwLock<std::collections::HashMap<String, Arc<TenantRuntime>>>,
}

impl TenantRegistry {
    /// Shared empty registry.
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Lookup a tenant's runtime.
    pub fn get(&self, tenant_id: &str) -> Option<Arc<TenantRuntime>> {
        self.tenants
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(tenant_id)
            .cloned()
    }

    /// Tenant ids present (diagnostics).
    pub fn tenant_ids(&self) -> Vec<String> {
        self.tenants
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .cloned()
            .collect()
    }

    /// Return the tenant's runtime, creating a `Starting` one when
    /// absent — converger needs it before launch to publish the
    /// expected fingerprint (T15/R2).
    pub fn get_or_create(&self, tenant_id: &str) -> Arc<TenantRuntime> {
        if let Some(rt) = self.get(tenant_id) {
            return rt;
        }
        let mut map = self.tenants.write().unwrap_or_else(|e| e.into_inner());
        map.entry(tenant_id.to_string())
            .or_insert_with(|| TenantRuntime::new(tenant_id))
            .clone()
    }

    /// Register a runtime (tests + `SupervisorHost`).
    #[doc(hidden)]
    pub fn insert(&self, tenant_id: String, runtime: Arc<TenantRuntime>) {
        self.tenants
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(tenant_id, runtime);
    }

    fn remove(&self, tenant_id: &str) {
        self.tenants
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(tenant_id);
    }
}

/// Per-tenant assembly abstraction — turns a desired tenant fragment into
/// a launch spec (the concrete implementation is [`crate::assemble`]).
pub trait TenantAssembler: Send + Sync {
    /// Allocate the isolation uid of every desired tenant (see
    /// `of_securefs::UidRegistry`). Called once per converge BEFORE any
    /// tenant assembly — default no-op so non-isolating assemblers
    /// need no state.
    fn sync_desired_tenants(&self, _tenant_ids: &[String]) {}

    /// Whether this assembler runs tenants under per-tenant uid/gid
    /// isolation. The launch preflight fails closed when it does and a
    /// spec carries no identity. Default: no isolation policy.
    fn isolation_required(&self) -> bool {
        false
    }

    /// Render + materialize one generation for `tenant`.
    fn assemble(
        &self,
        tenant: &snapshot_protocol::compute_desired::TenantDesired,
        revision: u64,
        generation: u64,
    ) -> Result<TenantLaunchSpec, crate::assemble::AssembleError>;

    /// Fingerprint of generation-independent render params (vars/secrets
    /// fingerprints, system refs) — the converge dedup key includes it so
    /// a params-only change still re-assembles tenants.
    /// T17/F1: may fail when render inputs are unloadable — converge
    /// treats that as `render-inputs-unavailable` for every tenant.
    fn params_fingerprint(&self) -> Result<String, crate::assemble::AssembleError>;

    /// Render parameters affecting this tenant's generation.
    /// Assemblers without tenant-specific inputs may share one fingerprint.
    fn tenant_params_fingerprint(
        &self,
        _tenant_id: &str,
    ) -> Result<String, crate::assemble::AssembleError> {
        self.params_fingerprint()
    }

    /// Load the hot render inputs ONCE per converge. `Ok(None)` means
    /// this assembler has no per-tick inputs (test/stub assemblers) and
    /// converge keeps using the per-tenant methods below.
    fn load_render_inputs(
        &self,
    ) -> Result<Option<crate::render_inputs::RenderInputs>, crate::assemble::AssembleError> {
        Ok(None)
    }

    /// Fingerprint this tenant against the inputs already loaded for
    /// this converge. The default re-reads (no snapshot to use).
    fn tenant_params_fingerprint_with(
        &self,
        tenant_id: &str,
        _inputs: &crate::render_inputs::RenderInputs,
    ) -> Result<String, crate::assemble::AssembleError> {
        self.tenant_params_fingerprint(tenant_id)
    }

    /// Render + materialize one generation against the converge's
    /// loaded inputs. The default re-reads (no snapshot to use).
    fn assemble_with_inputs(
        &self,
        tenant: &snapshot_protocol::compute_desired::TenantDesired,
        revision: u64,
        generation: u64,
        _inputs: &crate::render_inputs::RenderInputs,
    ) -> Result<TenantLaunchSpec, crate::assemble::AssembleError> {
        self.assemble(tenant, revision, generation)
    }

    /// RV-R53.5: bounded asset-store mark-and-sweep. `keep` maps
    /// tenant → manifest digests still referenced by desired state.
    /// Default no-op (None) for assemblers without an asset store.
    fn sweep_assets(
        &self,
        _keep: &std::collections::BTreeMap<String, std::collections::BTreeSet<String>>,
    ) -> Option<of_provider::assets::AssetGcReport> {
        None
    }
}

/// Owns the supervisor set and applies `compute.desired` convergence:
/// tenants in the snapshot get a spec assembled + applied; removed
/// tenants are drained and reaped.
pub struct SupervisorHost {
    deps: SupervisorDeps,
    params: SupervisorParams,
    registry: Arc<TenantRegistry>,
    supervisors: std::collections::HashMap<String, SupervisorHandle>,
    applied: std::collections::HashMap<
        String,
        (snapshot_protocol::compute_desired::TenantDesired, String),
    >,
    /// Issue #415: `(tenant_id, worker_id, class_key_or_empty)` →
    /// the highest snapshot revision at which that scope was last
    /// observed in desired state (empty worker = the tenant itself;
    /// empty class = the worker itself). A tombstone confirmed at
    /// or before that revision predates the current incarnation
    /// (the workerId `team:name` is reused on re-creation, and the
    /// plane re-sends the tombstone until its cutoff) and must not
    /// purge. Updated from every snapshot seen by
    /// `process_deletions`.
    deletion_presence_rev: std::collections::BTreeMap<(String, String, String), u64>,
    /// Issue #400: worker ids whose log-hub state must be dropped
    /// when their tenant's actor is reaped — queued when converge
    /// sends Stop/Undeploy (the actor's drain keeps collecting
    /// late logs in the meantime; dropping at reap preserves that
    /// drain window). Bounded by tenants removed-but-not-yet-
    /// reaped; a tenant that reappears cancels its ids that are
    /// desired again (see `converge`).
    log_cleanup_pending: std::collections::HashMap<String, Vec<String>>,
    /// Issue #411: route-republish wake handed to every runtime as
    /// converge creates it (see [`Self::set_route_wake`]).
    route_wake: Option<Arc<tokio::sync::Notify>>,
}

/// Outcome of one converge pass.
#[derive(Debug, Default)]
pub struct ConvergeOutcome {
    /// Tenants whose spec was (re)applied.
    pub applied: Vec<String>,
    /// Tenants skipped because their desired fragment did not change.
    pub unchanged: Vec<String>,
    /// Tenants whose assembly failed (old generation keeps serving).
    pub failed: Vec<String>,
    /// Tenants drained because they left the snapshot.
    pub removed: Vec<String>,
    /// RV-R53.4: object-store purge-ledger entries still pending after
    /// this converge's bounded drain — surfaced to status/metrics.
    pub purges_pending: usize,
}

impl SupervisorHost {
    /// New host over an empty registry.
    pub fn new(
        registry: Arc<TenantRegistry>,
        deps: SupervisorDeps,
        params: SupervisorParams,
    ) -> Self {
        Self {
            deps,
            params,
            registry,
            supervisors: std::collections::HashMap::new(),
            applied: std::collections::HashMap::new(),
            deletion_presence_rev: std::collections::BTreeMap::new(),
            log_cleanup_pending: std::collections::HashMap::new(),
            route_wake: None,
        }
    }

    /// Issue #411: register the converge loop's route-republish wake.
    /// Every runtime existing now gets it, and so does every runtime a
    /// later converge creates — attached BEFORE its first launch is
    /// enqueued, so a cold start that turns Ready inside the converge
    /// pass that created it cannot miss the wake (the loop would
    /// otherwise publish its routes only on the next reload tick).
    pub fn set_route_wake(&mut self, wake: Arc<tokio::sync::Notify>) {
        self.attach_route_wake(wake.clone());
        self.route_wake = Some(wake);
    }

    /// Registry lookup that also wires the route wake into a runtime
    /// this call creates.
    fn runtime_for(&self, tenant_id: &str) -> Arc<TenantRuntime> {
        let runtime = self.registry.get_or_create(tenant_id);
        if let Some(wake) = &self.route_wake {
            runtime.set_route_wake(wake.clone());
        }
        runtime
    }

    /// Issue #400: queue `worker_ids` for log-hub unregister when
    /// `tenant_id`'s actor is reaped. Duplicates are dropped so
    /// repeated converge ticks idempotently re-queue one entry.
    fn queue_log_cleanup(&mut self, tenant_id: &str, worker_ids: &[String]) {
        if worker_ids.is_empty() {
            return;
        }
        let pending = self
            .log_cleanup_pending
            .entry(tenant_id.to_string())
            .or_default();
        for id in worker_ids {
            if !pending.contains(id) {
                pending.push(id.clone());
            }
        }
    }

    /// Drop `tenant_id`'s queued log-hub state now (actor reaped,
    /// or no actor ever owned it). No-op without a configured hub.
    fn flush_log_cleanup(&mut self, tenant_id: &str) {
        if let Some(ids) = self.log_cleanup_pending.remove(tenant_id) {
            self.unregister_log_workers_now(&ids);
        }
    }

    /// Unregister `worker_ids` from the log hub immediately.
    fn unregister_log_workers_now(&self, worker_ids: &[String]) {
        if let Some(hub) = &self.deps.log_hub {
            hub.unregister_workers(worker_ids);
        }
    }

    /// A tenant that is desired again cancels its queued cleanup
    /// for the workers it still declares (assembly re-registered
    /// them); ids it no longer declares stay queued until the old
    /// actor reaps.
    fn cancel_log_cleanup_for_present(&mut self, tenant_id: &str, present: &[String]) {
        let drained = match self.log_cleanup_pending.get_mut(tenant_id) {
            Some(pending) => {
                pending.retain(|id| !present.contains(id));
                pending.is_empty()
            }
            None => return,
        };
        if drained {
            self.log_cleanup_pending.remove(tenant_id);
        }
    }

    /// Issue #411: may this tenant's routes for the CURRENT expected
    /// spec go live? True only once the generation serving it is live:
    ///
    /// - `Ready` with a live generation whose serving digest equals the
    ///   digest the converger last enqueued. During a switch the state
    ///   stays `Ready` (the old generation keeps serving), so the
    ///   digest comparison is what holds new routes back; a latched
    ///   `SwitchFailed` never matches either.
    /// - `Hibernated`/`Waking` have no old generation to misroute to:
    ///   the wake path launches the newest desired, and withholding the
    ///   routes would make the tenant unreachable (nothing would ever
    ///   wake it).
    ///
    /// Every other state (starting, crashed, circuit open, draining)
    /// answers `false` — the previous route table stays published.
    pub fn routes_ready(&self, tenant_id: &str) -> bool {
        let Some(runtime) = self.registry.get(tenant_id) else {
            return false;
        };
        match runtime.state() {
            TenantState::Hibernated | TenantState::Waking => true,
            TenantState::Ready => {
                runtime.serving()
                    && matches!(
                        (runtime.serving_digest(), runtime.expected_digest()),
                        (Some(serving), Some(expected)) if serving == expected
                    )
            }
            _ => false,
        }
    }

    /// Issue #411: attach the converge loop's route-republish wake to
    /// every tenant runtime that exists now. Called after each converge
    /// so runtimes created by that converge are covered too.
    pub fn attach_route_wake(&self, wake: Arc<tokio::sync::Notify>) {
        for tenant_id in self.registry.tenant_ids() {
            if let Some(runtime) = self.registry.get(&tenant_id) {
                runtime.set_route_wake(wake.clone());
            }
        }
    }

    /// Apply a verified `compute.desired`: assemble changed tenants,
    /// drain removed ones. Per-tenant assembly failures are isolated —
    /// a bad tenant never blocks or kills another tenant's service.
    pub fn converge(
        &mut self,
        desired: &snapshot_protocol::compute_desired::ComputeDesired,
        assembler: &Arc<dyn TenantAssembler>,
    ) -> ConvergeOutcome {
        let mut outcome = ConvergeOutcome::default();
        let mut seen = std::collections::HashSet::new();
        // RV-R53: signed deletion intents. Absence from `tenants` is
        // NEVER deletion — only these tombstones authorize destroying
        // durable data. `tomb_tenants` covers whole-tenant purges;
        // worker/class tombstones are routed to live actors or the
        // host-level purge below.
        let tomb_tenants: std::collections::HashSet<&str> = desired
            .deletions
            .iter()
            .filter(|d| d.worker_id.is_none())
            .map(|d| d.tenant_id.as_str())
            .collect();
        // Wire the shared assembler so actor retry-reassembly uses the
        // SAME assembler as converge (T13/H2) — set once, never swapped.
        if self.deps.assembler.is_none() {
            self.deps.assembler = Some(assembler.clone());
        }
        // T17/F1: a failed inputs load must NEVER fall back to the
        // previous fingerprint — that would keep `serving == expected`
        // while secrets are broken (a second "received ≠ loaded" lie).
        // Instead every tenant's expected spec is bound to a sentinel
        // it can never match, with the typed reason surfaced.
        // Register every desired tenant's isolation uid before any
        // assembly, so new tenants are in the registry the provider
        // and container agent read before they are launched.
        assembler.sync_desired_tenants(
            &desired
                .tenants
                .iter()
                .map(|t| t.tenant_id.clone())
                .collect::<Vec<_>>(),
        );
        // T17/F1: load the hot render inputs ONCE for the whole tick.
        // Both the per-tenant fingerprint and any assembly below reuse
        // this snapshot, so a tick costs one file read instead of one
        // read per tenant (issue #396).
        let loaded_inputs = assembler.load_render_inputs();
        if loaded_inputs.is_err() {
            crate::metrics::registry().inc("of_host_render_inputs_unavailable", &[], 1.0);
        }
        for tenant in &desired.tenants {
            let fingerprint = match &loaded_inputs {
                Ok(Some(inputs)) => {
                    Some(assembler.tenant_params_fingerprint_with(&tenant.tenant_id, inputs))
                }
                Ok(None) => Some(assembler.tenant_params_fingerprint(&tenant.tenant_id)),
                Err(_) => None,
            };
            let params_fp = match &fingerprint {
                Some(Ok(fp)) => fp.clone(),
                _ => "render-inputs-unavailable".to_string(),
            };
            seen.insert(tenant.tenant_id.clone());
            // T15/R2: the expected fingerprint derives from the adopted
            // desired itself — computable WITHOUT a successful
            // assemble, so a failed build still leaves
            // `expected != serving` and readyz never lies.
            let runtime = self.runtime_for(&tenant.tenant_id);
            runtime.set_expected_digest(crate::assemble::spec_fingerprint(tenant, &params_fp));
            if fingerprint.as_ref().is_none_or(|fp| fp.is_err()) {
                // Fresh vars/secrets could not be loaded — no tenant
                // may assemble against unknown inputs. Old generations
                // keep serving; readyz reports the typed reason.
                runtime.set_assemble_error(Some("render-inputs-unavailable".to_string()));
                outcome.failed.push(tenant.tenant_id.clone());
                continue;
            }
            // T25/L9: a tenant with ZERO workers is an explicit empty
            // state — the provider still binds its listener (bindings
            // only), host launches nothing. Not an assemble error.
            if tenant.workers.is_empty() {
                // Issue #400: the previously applied workers' log
                // state is queued for unregister at reap (when the
                // drained actor exits — the handle stays in the map
                // until then, exactly like the removed-tenant path,
                // so a reappearing tenant can cancel the cleanup).
                // With no live actor there is no drain window to
                // preserve: unregister immediately.
                let previous_ids: Vec<String> = self
                    .applied
                    .get(&tenant.tenant_id)
                    .map(|(old, _)| old.workers.iter().map(|w| w.worker_id.clone()).collect())
                    .unwrap_or_default();
                // Already-applied zero-worker desired: a later tick
                // stays quiet. Anything else (previous workers in
                // `applied`, or no applied entry at all beside a
                // live handle) sends Stop/Undeploy exactly once.
                let already_zero = self
                    .applied
                    .get(&tenant.tenant_id)
                    .is_some_and(|(old, _)| old.workers.is_empty());
                let stopped = if let Some(handle) = self.supervisors.get(&tenant.tenant_id) {
                    if !already_zero {
                        // RV-R53: an empty worker list is "not serving",
                        // NOT "deleted" — only a signed tenant tombstone
                        // authorizes the destructive Undeploy lifecycle;
                        // otherwise Stop (drain, retain all DO data).
                        if tomb_tenants.contains(tenant.tenant_id.as_str()) {
                            let _ = handle.try_send(SupervisorCmd::Undeploy);
                        } else {
                            let _ = handle.try_send(SupervisorCmd::Stop);
                        }
                        self.queue_log_cleanup(&tenant.tenant_id, &previous_ids);
                        true
                    } else {
                        false
                    }
                } else {
                    if !previous_ids.is_empty() {
                        self.unregister_log_workers_now(&previous_ids);
                    }
                    false
                };
                runtime.set_assemble_error(None);
                // Only report the empty state when it actually changed:
                // re-reporting it every tick logged `converged` forever
                // and drowned out real convergence events (issue #396).
                let unchanged = !stopped
                    && self
                        .applied
                        .get(&tenant.tenant_id)
                        .is_some_and(|(old, fp)| old == tenant && *fp == params_fp);
                self.applied.insert(
                    tenant.tenant_id.clone(),
                    (tenant.clone(), params_fp.clone()),
                );
                if unchanged {
                    outcome.unchanged.push(tenant.tenant_id.clone());
                } else {
                    outcome.applied.push(tenant.tenant_id.clone());
                }
                continue;
            }
            if self
                .applied
                .get(&tenant.tenant_id)
                .is_some_and(|(old, fp)| old == tenant && *fp == params_fp)
                && self.supervisors.contains_key(&tenant.tenant_id)
            {
                outcome.unchanged.push(tenant.tenant_id.clone());
                continue;
            }
            let gen = self.next_gen(&tenant.tenant_id);
            let assembled = match &loaded_inputs {
                Ok(Some(inputs)) => {
                    assembler.assemble_with_inputs(tenant, desired.revision, gen, inputs)
                }
                _ => assembler.assemble(tenant, desired.revision, gen),
            };
            match assembled {
                Ok(spec) => {
                    let mut spec = spec;
                    // T13/H2: the actor re-assembles retries from this —
                    // a fresh generation dir per attempt.
                    spec.relaunch = Some(crate::spec::RelaunchCtx {
                        tenant: tenant.clone(),
                        revision: desired.revision,
                    });
                    let enqueued = match self.supervisors.get(&tenant.tenant_id) {
                        Some(handle) => {
                            match handle.try_send(SupervisorCmd::Apply(Box::new(spec))) {
                                Ok(()) => true,
                                Err(e) => {
                                    // T13/M4: never reached the actor — do
                                    // NOT mark applied; next converge retries.
                                    tracing::warn!(
                                        tenant = %tenant.tenant_id,
                                        %e,
                                        "Apply not delivered (channel full or actor dead); will retry next converge"
                                    );
                                    outcome.failed.push(tenant.tenant_id.clone());
                                    false
                                }
                            }
                        }
                        None => {
                            let runtime = self.runtime_for(&tenant.tenant_id);
                            let handle = spawn_supervisor(
                                runtime,
                                spec,
                                SupervisorDeps {
                                    launcher: self.deps.launcher.clone(),
                                    probe_factory: self.deps.probe_factory.clone(),
                                    sampler: self.deps.sampler.clone(),
                                    jitter: self.deps.jitter.clone(),
                                    assembler: self.deps.assembler.clone(),
                                    gen_counter: self.deps.gen_counter.clone(),
                                    placement: self.deps.placement.clone(),
                                    do_snap: self.deps.do_snap.clone(),
                                    wf_tomb_dir: self.deps.wf_tomb_dir.clone(),
                                    cache: self.deps.cache.clone(),
                                    ae: self.deps.ae.clone(),
                                    heartbeat: self.deps.heartbeat.clone(),
                                    do_storage_root: self.deps.do_storage_root.clone(),
                                    purge: self.deps.purge.clone(),
                                    prewarm_admission: self.deps.prewarm_admission.clone(),
                                    log_hub: self.deps.log_hub.clone(),
                                },
                                self.params.clone(),
                            );
                            self.supervisors.insert(tenant.tenant_id.clone(), handle);
                            true
                        }
                    };
                    if enqueued {
                        runtime.set_assemble_error(None);
                        // Issue #400: the tenant is serving again —
                        // assembly re-registered its workers in the
                        // log hub, so cancel any cleanup queued by
                        // an earlier Stop/Undeploy for the workers
                        // it still declares. Workers it dropped
                        // stay queued and flush when the old actor
                        // reaps (bounded by this tenant's lifetime).
                        let present: Vec<String> =
                            tenant.workers.iter().map(|w| w.worker_id.clone()).collect();
                        self.cancel_log_cleanup_for_present(&tenant.tenant_id, &present);
                        self.applied.insert(
                            tenant.tenant_id.clone(),
                            (tenant.clone(), params_fp.clone()),
                        );
                        outcome.applied.push(tenant.tenant_id.clone());
                    }
                }
                Err(error) => {
                    tracing::warn!(
                        tenant = %tenant.tenant_id,
                        %error,
                        "tenant assembly failed; previous generation keeps serving"
                    );
                    // T15: typed readyz reason — bundle fetches report
                    // `bundle-unavailable`, everything else stays
                    // `workers-not-ready` (whitelist-stable).
                    let reason = match &error {
                        crate::assemble::AssembleError::Artifact(_) => "bundle-unavailable",
                        crate::assemble::AssembleError::Isolation(_) => "isolation-uid-collision",
                        crate::assemble::AssembleError::Inputs(_) => "render-inputs-unavailable",
                        crate::assemble::AssembleError::Render(
                            of_config::ConfigError::UnresolvedReference("secretRef"),
                        )
                        | crate::assemble::AssembleError::Render(
                            of_config::ConfigError::UnresolvedReference("varRef"),
                        ) => "render-inputs-unavailable",
                        _ => "workers-not-ready",
                    };
                    runtime.set_assemble_error(Some(reason.to_string()));
                    // The typed reason is whitelist-stable for status
                    // consumers; the assemble error itself is the detail
                    // that tells the operator WHAT failed (unresolved
                    // ref, missing artifact bytes, quota shape) — same
                    // diagnostic slot the launch path uses, cleared on
                    // the next successful install.
                    runtime.set_last_error(Some(error.to_string()));
                    outcome.failed.push(tenant.tenant_id.clone());
                }
            }
        }
        let removed: Vec<String> = self
            .supervisors
            .keys()
            .filter(|t| !seen.contains(*t))
            .cloned()
            .collect();
        for tenant_id in removed {
            if let Some(handle) = self.supervisors.get(&tenant_id) {
                // RV-R53: desired-set removal is "not serving" — a
                // signed tenant tombstone upgrades it to Undeploy
                // (destruction); without one, `Stop` drains and keeps
                // every byte of local + object-store DO data.
                if tomb_tenants.contains(tenant_id.as_str()) {
                    let _ = handle.try_send(SupervisorCmd::Undeploy);
                } else {
                    crate::metrics::registry().inc("of_host_tenant_stop_retained_total", &[], 1.0);
                    tracing::info!(
                        tenant = %tenant_id,
                        "tenant absent from desired — stopping, DO data retained (no deletion tombstone)"
                    );
                    let _ = handle.try_send(SupervisorCmd::Stop);
                }
            }
            // Issue #400: queue the previously applied workers for
            // log-hub unregister at reap (the Stop/Undeploy drain
            // above keeps collecting late logs until the actor
            // exits). `applied` held the last desired workers.
            if let Some((old, _)) = self.applied.get(&tenant_id) {
                let ids: Vec<String> = old.workers.iter().map(|w| w.worker_id.clone()).collect();
                self.queue_log_cleanup(&tenant_id, &ids);
            }
            self.applied.remove(&tenant_id);
            outcome.removed.push(tenant_id);
        }
        // RV-R53.1/4: route worker/class tombstones to live actors and
        // host-level purge for absent tenants; drain the durable
        // object-store purge ledger (bounded per converge).
        self.process_deletions(desired, &seen);
        if let Some(purge) = &self.deps.purge {
            let d = purge.drain(
                crate::do_purge::DRAIN_MAX_ENTRIES,
                crate::do_purge::DRAIN_MAX_KEYS,
            );
            crate::metrics::registry().set("of_host_do_purge_pending", &[], d.pending as f64);
            outcome.purges_pending = d.pending;
        }
        // RV-R53.5: mark-and-sweep cell asset storage. Keep-set =
        // manifest digests referenced by this desired snapshot;
        // tenants absent from desired contribute no digests — their
        // unreferenced objects age out past the rollback-grace window.
        // Deleting assets is NOT tenant data destruction: manifests
        // remain re-uploadable from the control plane.
        {
            let mut keep: std::collections::BTreeMap<String, std::collections::BTreeSet<String>> =
                std::collections::BTreeMap::new();
            for tenant in &desired.tenants {
                let set = keep.entry(tenant.tenant_id.clone()).or_default();
                for w in &tenant.workers {
                    for b in &w.bindings {
                        if let snapshot_protocol::compute_desired::BindingDesired::Assets(a) = b {
                            set.insert(a.manifest_digest.clone());
                        }
                    }
                }
            }
            if let Some(rep) = assembler.sweep_assets(&keep) {
                crate::metrics::registry().set(
                    "of_host_assets_gc_deleted",
                    &[],
                    (rep.manifests_deleted + rep.objects_deleted) as f64,
                );
                if rep.manifests_deleted + rep.objects_deleted + rep.failures > 0 {
                    tracing::info!(
                        scanned = rep.scanned,
                        manifests_deleted = rep.manifests_deleted,
                        objects_deleted = rep.objects_deleted,
                        grace_kept = rep.grace_kept,
                        failures = rep.failures,
                        "asset store mark-and-sweep round"
                    );
                }
            }
        }
        self.reap_finished();
        outcome
    }

    /// RV-R53: apply signed deletion tombstones. Tenant-scope entries
    /// were already handled in `converge` (Undeploy/Stop); this routes
    /// worker/class entries to the live actor of their tenant, or to
    /// the host-level purge when no actor owns the tenant (tenant
    /// absent or actor already stopped).
    ///
    /// Issue #415: a tombstone is SUPERSEDED — and must purge
    /// nothing — when its scope is declared by the current snapshot
    /// (the workerId `team:name` was re-created) or was declared at
    /// any revision at or after the tombstone's own revision
    /// (`DeletionDesired.revision` was previously ignored here; the
    /// plane re-sends the tombstone until its cutoff, so a stale
    /// copy arriving after the worker later drops out must not
    /// purge either). A live actor still receives whole-worker
    /// tombstones for a declared worker so it can expand them to
    /// the previous incarnation's non-declared class dirs only;
    /// the host-level purge (no actor) fails closed and retains.
    fn process_deletions(
        &mut self,
        desired: &snapshot_protocol::compute_desired::ComputeDesired,
        seen: &std::collections::HashSet<String>,
    ) {
        // Refresh last-observed-presence from THIS snapshot first.
        if desired.revision > 0 {
            for tenant in &desired.tenants {
                let bump = |map: &mut std::collections::BTreeMap<(String, String, String), u64>,
                            tenant_id: &str,
                            worker_id: &str,
                            class_key: &str,
                            revision: u64| {
                    let entry = map
                        .entry((
                            tenant_id.to_string(),
                            worker_id.to_string(),
                            class_key.to_string(),
                        ))
                        .or_insert(0);
                    *entry = (*entry).max(revision);
                };
                bump(
                    &mut self.deletion_presence_rev,
                    &tenant.tenant_id,
                    "",
                    "",
                    desired.revision,
                );
                for worker in &tenant.workers {
                    bump(
                        &mut self.deletion_presence_rev,
                        &tenant.tenant_id,
                        &worker.worker_id,
                        "",
                        desired.revision,
                    );
                }
                // Issue #452: class presence is keyed by the STORAGE
                // (defining) worker — a cross-worker workflow's ukey
                // is present under its defining worker, matching the
                // dir tombstones purge and the spec keep-set.
                for (wid, keys) in crate::assemble::tenant_worker_classes(tenant) {
                    for key in &keys {
                        bump(
                            &mut self.deletion_presence_rev,
                            &tenant.tenant_id,
                            &wid,
                            key,
                            desired.revision,
                        );
                    }
                }
            }
        }
        fn superseded(
            map: &std::collections::BTreeMap<(String, String, String), u64>,
            tenant_id: &str,
            worker_id: &str,
            class_key: &str,
            revision: u64,
        ) -> bool {
            map.get(&(
                tenant_id.to_string(),
                worker_id.to_string(),
                class_key.to_string(),
            ))
            .is_some_and(|present| revision <= *present)
        }
        // Current-snapshot keep set: `(tenant, worker)` declared,
        // and `(tenant, worker, class)` declared.
        let mut workers_present: std::collections::BTreeSet<(String, String)> =
            std::collections::BTreeSet::new();
        let mut classes_present: std::collections::BTreeSet<(String, String, String)> =
            std::collections::BTreeSet::new();
        for tenant in &desired.tenants {
            for worker in &tenant.workers {
                workers_present.insert((tenant.tenant_id.clone(), worker.worker_id.clone()));
            }
            // Issue #452: keep-set classes keyed by storage
            // (defining) worker, as in the presence bump above.
            for (wid, keys) in crate::assemble::tenant_worker_classes(tenant) {
                for key in keys {
                    classes_present.insert((tenant.tenant_id.clone(), wid.clone(), key));
                }
            }
        }
        let mut per_tenant: std::collections::BTreeMap<String, Vec<DoDeletion>> =
            std::collections::BTreeMap::new();
        for d in &desired.deletions {
            match &d.worker_id {
                None => {
                    // Tenant-scope tombstone — actionable only while the
                    // tenant is absent and no actor owns it (an active
                    // actor gets `Undeploy` in the removed-tenants path),
                    // and never when a re-created tenant superseded it.
                    if !seen.contains(&d.tenant_id)
                        && !self.supervisors.contains_key(&d.tenant_id)
                        && !superseded(
                            &self.deletion_presence_rev,
                            &d.tenant_id,
                            "",
                            "",
                            d.revision,
                        )
                    {
                        self.purge_absent_tenant(&d.tenant_id);
                    }
                }
                Some(wid) => {
                    let class_scope = d.class_key.as_deref().unwrap_or("");
                    let class_declared = d.class_key.as_ref().is_some_and(|key| {
                        classes_present.contains(&(d.tenant_id.clone(), wid.clone(), key.clone()))
                    });
                    let worker_declared =
                        workers_present.contains(&(d.tenant_id.clone(), wid.clone()));
                    if class_declared {
                        tracing::info!(
                            tenant = %d.tenant_id,
                            worker = %wid,
                            class = class_scope,
                            revision = d.revision,
                            "ignoring tombstone for a class declared in desired — superseded by re-creation"
                        );
                        continue;
                    }
                    let has_actor = self.supervisors.contains_key(&d.tenant_id);
                    if d.class_key.is_none() && worker_declared {
                        // Forward to the live actor for per-class
                        // expansion; with no actor, fail closed
                        // (retain) rather than purge_absent_worker
                        // wiping the re-created worker's classes.
                        if has_actor {
                            per_tenant
                                .entry(d.tenant_id.clone())
                                .or_default()
                                .push(DoDeletion {
                                    worker_id: wid.clone(),
                                    class_key: None,
                                    revision: d.revision,
                                });
                        } else {
                            tracing::info!(
                                tenant = %d.tenant_id,
                                worker = %wid,
                                revision = d.revision,
                                "retaining declared worker dir — stale whole-worker tombstone superseded"
                            );
                        }
                        continue;
                    }
                    if superseded(
                        &self.deletion_presence_rev,
                        &d.tenant_id,
                        wid,
                        class_scope,
                        d.revision,
                    ) {
                        tracing::info!(
                            tenant = %d.tenant_id,
                            worker = %wid,
                            class = class_scope,
                            revision = d.revision,
                            "ignoring superseded tombstone — scope declared again after it"
                        );
                        continue;
                    }
                    if has_actor {
                        per_tenant
                            .entry(d.tenant_id.clone())
                            .or_default()
                            .push(DoDeletion {
                                worker_id: wid.clone(),
                                class_key: d.class_key.clone(),
                                revision: d.revision,
                            });
                    } else {
                        match &d.class_key {
                            Some(key) => self.purge_absent_class(&d.tenant_id, wid, key),
                            None => self.purge_absent_worker(&d.tenant_id, wid),
                        }
                    }
                }
            }
        }
        for (tenant_id, list) in per_tenant {
            if let Some(handle) = self.supervisors.get(&tenant_id) {
                let _ = handle.try_send(SupervisorCmd::Deletions(list));
            }
        }
    }

    /// DO storage root for `tenant_id` (`<root>/<segment(tenant)>` —
    /// same derivation the assembler uses).
    fn do_tenant_dir(&self, tenant_id: &str) -> Option<PathBuf> {
        self.deps
            .do_storage_root
            .as_ref()
            .map(|r| r.join(of_securefs::segment_encode(tenant_id)))
    }

    /// Queue every 64-hex class dir under `worker_dir` for object-store
    /// cleanup. Returns the class keys found (tests inspect it).
    fn queue_class_dirs(&self, tenant_id: &str, worker_id: &str, worker_dir: &Path) -> usize {
        let Some(purge) = &self.deps.purge else {
            return 0;
        };
        let mut n = 0usize;
        if let Ok(entries) = std::fs::read_dir(worker_dir) {
            for e in entries.flatten() {
                if !e.file_type().is_ok_and(|t| t.is_dir()) {
                    continue;
                }
                let name = e.file_name();
                if let Some(k) = name.to_str() {
                    if k.len() == 64 && k.bytes().all(|b| b.is_ascii_hexdigit()) {
                        purge.queue(tenant_id, worker_id, k);
                        n += 1;
                    }
                }
            }
        }
        n
    }

    /// Host-level purge: whole tenant dir + every class prefix.
    /// Tombstone-authorized only — call sites verify `deletions` first.
    fn purge_absent_tenant(&mut self, tenant_id: &str) {
        let Some(dir) = self.do_tenant_dir(tenant_id) else {
            // #446: no DO storage root to purge, but the tenant's
            // workflow tombstones are independent local state.
            crate::wf_delete::remove_tenant_tombstones(&self.deps.wf_tomb_dir, tenant_id);
            return;
        };
        let mut worker_ids: Vec<String> = Vec::new();
        if let Ok(workers) = std::fs::read_dir(&dir) {
            for w in workers.flatten() {
                if !w.file_type().is_ok_and(|t| t.is_dir()) {
                    continue;
                }
                let name = w.file_name();
                if let Some(wid) = name.to_str() {
                    worker_ids.push(wid.to_string());
                    self.queue_class_dirs(tenant_id, wid, &w.path());
                }
            }
        }
        // Issue #400: no actor owns this tenant (call-site guard),
        // so its workers' log state drops with the tombstone purge
        // — best-effort by DO-dir names (workers without a DO dir
        // were queued at reap when their actor last exited).
        self.unregister_log_workers_now(&worker_ids);
        self.flush_log_cleanup(tenant_id);
        if dir.exists() {
            match std::fs::remove_dir_all(&dir) {
                Ok(()) => {
                    crate::metrics::registry().inc(
                        "of_host_do_dir_deletes_total",
                        &[("kind", "tenant")],
                        1.0,
                    );
                    crate::metrics::forget_tenant(tenant_id);
                    tracing::info!(tenant = %tenant_id, "do storage tenant dir removed (deletion tombstone)");
                }
                Err(e) => {
                    crate::metrics::registry().inc("of_host_do_sweep_failures_total", &[], 1.0);
                    tracing::warn!(tenant = %tenant_id, %e, "do storage tenant dir removal failed");
                }
            }
        }
        // #446: only once the DO tenant dir is actually gone (a
        // failed removal retries on the next converge and keeps its
        // tombstone evidence with the data).
        if !dir.exists() {
            crate::wf_delete::remove_tenant_tombstones(&self.deps.wf_tomb_dir, tenant_id);
        }
    }

    /// Host-level purge of one worker's DO dir (tombstone-authorized).
    fn purge_absent_worker(&mut self, tenant_id: &str, worker_id: &str) {
        // A tombstone is signed but its worker id is still untrusted input:
        // joining `.`/`..` or a multi-segment id into the tenant dir would
        // delete outside the worker it names.
        if !crate::wf_delete::is_single_component(worker_id) {
            tracing::warn!(
                tenant = %tenant_id,
                worker = worker_id,
                "refusing worker purge for a non-component worker id"
            );
            return;
        }
        // Issue #400: no actor owns this worker (call-site guard) —
        // its log state drops with the tombstone, even when no DO
        // storage root is configured to purge.
        self.unregister_log_workers_now(&[worker_id.to_string()]);
        let Some(tdir) = self.do_tenant_dir(tenant_id) else {
            return;
        };
        let wdir = tdir.join(worker_id);
        self.queue_class_dirs(tenant_id, worker_id, &wdir);
        // #446: class keys whose workflow tombstone dirs go with the
        // worker dir (collected before removal; the gone-check below
        // decides).
        let mut wf_keys: Vec<String> = Vec::new();
        if let Ok(entries) = std::fs::read_dir(&wdir) {
            for e in entries.flatten() {
                if !e.file_type().is_ok_and(|t| t.is_dir()) {
                    continue;
                }
                if let Some(k) = e.file_name().to_str() {
                    if k.len() == 64 && k.bytes().all(|b| b.is_ascii_hexdigit()) {
                        wf_keys.push(k.to_string());
                    }
                }
            }
        }
        if wdir.exists() {
            match std::fs::remove_dir_all(&wdir) {
                Ok(()) => {
                    crate::metrics::registry().inc(
                        "of_host_do_dir_deletes_total",
                        &[("kind", "worker")],
                        1.0,
                    );
                    crate::metrics::forget_worker(worker_id);
                    tracing::info!(
                        tenant = %tenant_id,
                        worker = worker_id,
                        "do storage worker dir removed (deletion tombstone)"
                    );
                }
                Err(e) => {
                    crate::metrics::registry().inc("of_host_do_sweep_failures_total", &[], 1.0);
                    tracing::warn!(tenant = %tenant_id, worker = worker_id, %e, "do storage worker dir removal failed");
                }
            }
        }
        if !wdir.exists() {
            for k in &wf_keys {
                crate::wf_delete::remove_class_tombstones(&self.deps.wf_tomb_dir, tenant_id, k);
            }
        }
    }

    /// Host-level purge of one class — object prefix via the ledger,
    /// then the local dir + every sibling marker/lease file naming
    /// that key (`.epoch`, `.lease-epoch`, `.final-snap-pending`,
    /// `.xfer-quarantine[.<generation>][.since]`, `-sib-*`).
    fn purge_absent_class(&mut self, tenant_id: &str, worker_id: &str, class_key: &str) {
        if !crate::wf_delete::is_single_component(worker_id) {
            tracing::warn!(
                tenant = %tenant_id,
                worker = worker_id,
                class = class_key,
                "refusing class purge for a non-component worker id"
            );
            return;
        }
        if let Some(purge) = &self.deps.purge {
            purge.queue(tenant_id, worker_id, class_key);
        }
        let Some(tdir) = self.do_tenant_dir(tenant_id) else {
            crate::wf_delete::remove_class_tombstones(&self.deps.wf_tomb_dir, tenant_id, class_key);
            return;
        };
        let wdir = tdir.join(worker_id);
        if let Ok(entries) = std::fs::read_dir(&wdir) {
            for e in entries.flatten() {
                let name = e.file_name();
                let Some(name) = name.to_str() else {
                    continue;
                };
                let base = name
                    .strip_suffix(crate::do_transfer::QUARANTINE_SINCE_SUFFIX)
                    .unwrap_or(name)
                    .strip_suffix(crate::do_transfer::QUARANTINE_SUFFIX)
                    .unwrap_or(name)
                    .strip_suffix(FINAL_PENDING_SUFFIX)
                    .unwrap_or(name);
                let owned = crate::do_transfer::quarantine_entry_class_key(name)
                    .is_some_and(|k| k == class_key)
                    || crate::do_placement::lease_entry_class_key(base) == class_key
                    || name.starts_with(&format!("{class_key}-sib-"));
                if !owned {
                    continue;
                }
                let path = e.path();
                let removed = if path.is_dir() {
                    std::fs::remove_dir_all(&path)
                } else {
                    std::fs::remove_file(&path)
                };
                match removed {
                    Ok(()) => {
                        crate::metrics::registry().inc(
                            "of_host_do_dir_deletes_total",
                            &[("kind", "class")],
                            1.0,
                        );
                        tracing::info!(
                            tenant = %tenant_id,
                            worker = worker_id,
                            entry = name,
                            "do storage class entry removed (deletion tombstone)"
                        );
                    }
                    Err(e) => {
                        crate::metrics::registry().inc("of_host_do_sweep_failures_total", &[], 1.0);
                        tracing::warn!(tenant = %tenant_id, worker = worker_id, %e, "do storage class entry removal failed");
                    }
                }
            }
        }
        // #446: once the local class dir is actually gone, its
        // workflow tombstone dir goes too.
        if !wdir.join(class_key).exists() {
            crate::wf_delete::remove_class_tombstones(&self.deps.wf_tomb_dir, tenant_id, class_key);
        }
    }

    /// Remove finished (Stopped) supervisors from the registry and join
    /// their tasks.
    pub fn reap_finished(&mut self) {
        let finished: Vec<String> = self
            .supervisors
            .iter()
            .filter(|(_, h)| h.is_finished())
            .map(|(t, _)| t.clone())
            .collect();
        for tenant_id in finished {
            if let Some(handle) = self.supervisors.remove(&tenant_id) {
                self.registry.remove(&tenant_id);
                // Issue #400: the actor exited (Stop/Undeploy drain
                // complete) — its workers' log state drops now.
                self.flush_log_cleanup(&tenant_id);
                tokio::spawn(handle.join());
            }
        }
    }

    /// Number of live tenant supervisors. Callers sizing an outer
    /// teardown timeout around [`Self::shutdown_all`] need this: each
    /// wedged tenant adds up to a 500 ms abort-and-join tail AFTER
    /// the shared `deadline` has passed, so the tail grows with the
    /// tenant count, not with any fixed margin.
    pub fn supervisor_count(&self) -> usize {
        self.supervisors.len()
    }

    /// Stop every tenant and join all actors; each tenant's own drain cap
    /// applies, bounded globally by `deadline` (excess tenants are
    /// force-killed by their drain deadlines — the bound is structural).
    pub async fn shutdown_all(&mut self, deadline: Duration) {
        for handle in self.supervisors.values() {
            let _ = handle.try_send(SupervisorCmd::Stop);
        }
        let end = Instant::now() + deadline;
        let handles: Vec<(String, SupervisorHandle)> = self.supervisors.drain().collect();
        for (tenant_id, mut handle) in handles {
            let remain = end.saturating_duration_since(Instant::now());
            if tokio::time::timeout(remain.max(Duration::from_millis(1)), &mut handle.task)
                .await
                .is_err()
            {
                // T34f2/R2: abort the wedged actor — dropping its task
                // drops the Actor's generations and their GroupChild
                // guards, which SIGKILL the process groups — children
                // die on OUR deadline instead of lingering to the
                // runtime teardown (or surviving it entirely).
                tracing::warn!(
                    tenant = %tenant_id,
                    "tenant supervisor did not stop within the shutdown deadline; aborting"
                );
                handle.task.abort();
                // Await the abort completing — the task's drop runs
                // GroupChild guards which SIGKILL the process groups;
                // returning before that drop could let the process
                // exit with children mid-flight.
                let _ = tokio::time::timeout(Duration::from_millis(500), &mut handle.task).await;
            }
            self.registry.remove(&tenant_id);
            self.flush_log_cleanup(&tenant_id);
        }
        self.applied.clear();
    }

    /// Next generation from the SHARED monotone counter — actor retry
    /// reassembly draws from the same space so `gen-<n>` dirs can never
    /// collide across converge and retry paths (T13/H2).
    fn next_gen(&mut self, _tenant_id: &str) -> u64 {
        self.deps.gen_counter.fetch_add(1, Ordering::Relaxed) + 1
    }

    /// Registry accessor.
    pub fn registry(&self) -> Arc<TenantRegistry> {
        self.registry.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::do_placement::{DoPlacement, PlacementEpoch, PlacementError};
    use of_objstore::ObjectStore as _;

    mod write_executable {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../test-support/write_executable.rs"
        ));
    }
    use write_executable::write_executable_script;

    fn tmpdir(tag: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "of-host-sup-{}-{tag}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    // ---- T34f: orphan reaper ----

    /// Spawn a stand-in "orphaned workerd": own process group (like
    /// the real launcher's process_group(0)), alive, cmdline
    /// containing `arg`. `tail -f` keeps argv literal — `sh -c` would
    /// exec away the marker.
    fn fake_orphan(arg: &Path) -> std::process::Child {
        use std::os::unix::process::CommandExt;
        let mut c = std::process::Command::new("tail");
        c.arg("-f").arg(arg).stdin(std::process::Stdio::null());
        c.stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        c.process_group(0);
        c.spawn().unwrap()
    }

    /// `ps -p` readable? (sandboxed runs deny process queries → the
    /// reaper's cmdline check can never verify → Verify entries are
    /// all spared and the kill assertions would be unexercisable.)
    fn ps_probe() -> bool {
        std::process::Command::new("ps")
            .args(["-p", &std::process::id().to_string(), "-o", "command="])
            .output()
            .is_ok_and(|o| o.status.success())
    }

    /// A pid guaranteed dead: spawn, exit, reap — its pid cannot be
    /// ours and is overwhelmingly unlikely to be recycled mid-test.
    fn dead_pid() -> u32 {
        let mut c = std::process::Command::new("true").spawn().unwrap();
        c.wait().unwrap();
        c.id()
    }

    /// Poll until `pid`'s cmdline references `dir` - i.e. until the
    /// just-spawned stand-in has exec'd. `spawn` returns at fork, and
    /// until exec the child still shows the test binary's cmdline, so
    /// the reaper's single-shot cmdline check can spuriously spare a
    /// valid orphan on a loaded runner (#519). A visible cmdline also
    /// proves the pre-exec `setpgid` ran, so the child's process
    /// group exists by the time the reaper signals it.
    fn wait_cmdline_visible(pid: u32, dir: &Path) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !cmdline_contains(pid, dir) {
            assert!(
                std::time::Instant::now() < deadline,
                "fake orphan pid {pid} cmdline never became visible in {}",
                dir.display()
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    /// Kill the spawned stand-ins and remove the test root when the
    /// scope exits - including on assert unwind, where the explicit
    /// cleanup at the end of a test never runs and a leaked
    /// `tail -f` would outlive the test run.
    struct OrphanCleanup {
        root: PathBuf,
        pids: Vec<u32>,
    }
    impl Drop for OrphanCleanup {
        fn drop(&mut self) {
            for pid in &self.pids {
                crate::launch::signal_process_group(*pid, libc::SIGKILL);
            }
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    /// R1 pure-function coverage — the kill decision without ps/proc.
    #[test]
    fn classify_pidfile_only_verifies_dead_owner_live_worker() {
        let me = std::process::id();
        let alive = |p: u32| p == me || p == 4242;
        // Live owner host → always spare, worker state irrelevant.
        assert_eq!(
            classify_pidfile("4242 9999", me, |p| p == 9999),
            ReapVerdict::Spare
        );
        // Owner = self → spare (live instance's own generations).
        assert_eq!(
            classify_pidfile(format!("4242 {me}").as_str(), me, alive),
            ReapVerdict::Spare
        );
        // Dead owner + live worker → Verify (cmdline still gates kill).
        assert_eq!(
            classify_pidfile("4242 7777", me, alive),
            ReapVerdict::Verify(4242)
        );
        // Dead owner + dead worker → clean the stale file.
        assert_eq!(classify_pidfile("8888 7777", me, alive), ReapVerdict::Clean);
        // Old single-field or garbage → never guess.
        for bad in ["4242", "abc def", "", "1 2 3", "-1 2"] {
            assert_eq!(
                classify_pidfile(bad, me, alive),
                ReapVerdict::Spare,
                "{bad}"
            );
        }
    }

    /// R1 regression — NO ps involved: a workerd whose pidfile owner
    /// is THIS (live) process is never reaped, even though the file
    /// and the live cmdline both match the orphan shape. This is the
    /// "gen-1 survives while gen-2 launches" invariant.
    #[test]
    fn startup_reaper_spares_processes_owned_by_live_host() {
        let root = std::env::temp_dir().join(format!("of-reap-own-{}", std::process::id()));
        let seg = root.join("t1");
        let gen = seg.join("gen-1");
        std::fs::create_dir_all(&gen).unwrap();
        let keep = gen.join("keep");
        std::fs::write(&keep, "x").unwrap();
        let mut own = fake_orphan(&keep);
        // pidfile claims owner = US (a live host) — the R1 case.
        std::fs::write(
            gen.join("workerd.pid"),
            format!("{} {}\n", own.id(), std::process::id()),
        )
        .unwrap();
        reap_orphaned_children(&root);
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(
            own.try_wait().unwrap().is_none(),
            "live-host-owned process was killed — the R1 bug"
        );
        assert!(gen.join("workerd.pid").exists());
        let _ = own.kill();
        let _ = own.wait();
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Startup sweep kills a verified workerd whose owning host is
    /// dead; spares anything unverifiable. ps-dependent (cmdline
    /// check) — pure logic coverage lives in the classify test.
    #[test]
    fn startup_reaper_kills_dead_owner_verified_orphan() {
        if !ps_probe() {
            eprintln!("SKIP: ps unavailable — sandboxed run");
            return;
        }
        let root = tmpdir("reap");
        let seg = root.join("t1");
        let gen_own = seg.join("gen-1");
        let gen_foreign = seg.join("gen-2");
        let other = seg.join("other");
        for d in [&gen_own, &gen_foreign, &other] {
            std::fs::create_dir_all(d).unwrap();
        }
        // Spawn both stand-ins first, then wait for exec: the reaper
        // verifies the cmdline exactly once (#519). The verified
        // orphan runs from gen_own; the foreign one from `other`, so
        // its cmdline lacks the gen_foreign dir in its pidfile.
        let keep = gen_own.join("keep");
        std::fs::write(&keep, "x").unwrap();
        let mut own = fake_orphan(&keep);
        let keep2 = other.join("keep");
        std::fs::write(&keep2, "x").unwrap();
        let mut foreign = fake_orphan(&keep2);
        let _cleanup = OrphanCleanup {
            root: root.clone(),
            pids: vec![own.id(), foreign.id()],
        };
        wait_cmdline_visible(own.id(), &gen_own);
        wait_cmdline_visible(foreign.id(), &other);
        // Dead owners are minted just-in-time so the window in which
        // the pid could be recycled (full pid wraparound) before the
        // reaper's liveness check is as small as possible.
        let dead_owner = dead_pid();
        let dead_owner_foreign = dead_pid();
        assert!(!crate::launch::pid_alive(dead_owner));
        assert!(!crate::launch::pid_alive(dead_owner_foreign));
        std::fs::write(
            gen_own.join("workerd.pid"),
            format!("{} {}\n", own.id(), dead_owner),
        )
        .unwrap();
        std::fs::write(
            gen_foreign.join("workerd.pid"),
            format!("{} {}\n", foreign.id(), dead_owner_foreign),
        )
        .unwrap();
        // Dead-worker pidfile → cleaned. Garbage → skipped. Non-gen
        // dir pidfile → untouched.
        let gen_dead = seg.join("gen-3");
        std::fs::create_dir_all(&gen_dead).unwrap();
        std::fs::write(
            gen_dead.join("workerd.pid"),
            format!("{} {}\n", dead_pid(), dead_pid()),
        )
        .unwrap();
        let gen_garbage = seg.join("gen-4");
        std::fs::create_dir_all(&gen_garbage).unwrap();
        std::fs::write(gen_garbage.join("workerd.pid"), "not-a-pid").unwrap();
        std::fs::write(
            other.join("workerd.pid"),
            format!("{} 1\n", std::process::id()),
        )
        .unwrap();

        reap_orphaned_children(&root);

        // SIGKILL is delivered synchronously by the reaper above; the
        // generous deadline only absorbs scheduling latency on a
        // loaded runner (the poll exits as soon as the child dies).
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let exited = loop {
            match own.try_wait() {
                Ok(Some(_)) => break true,
                _ if std::time::Instant::now() > deadline => break false,
                _ => std::thread::sleep(std::time::Duration::from_millis(20)),
            }
        };
        assert!(exited, "dead-owner verified orphan not killed");
        assert!(!gen_own.join("workerd.pid").exists());
        assert!(
            foreign.try_wait().unwrap().is_none(),
            "cmdline-mismatch killed!"
        );
        assert!(gen_foreign.join("workerd.pid").exists());
        assert!(!gen_dead.join("workerd.pid").exists());
        assert!(gen_garbage.join("workerd.pid").exists());
        assert!(other.join("workerd.pid").exists());
        let _ = foreign.kill();
        let _ = foreign.wait();
        // `_cleanup` removes the root on scope exit (also on unwind).
    }

    // ---- L15: stale-socket cleanup ----

    #[test]
    fn stale_socket_cleanup_leaves_foreign_types_alone() {
        // Regular files, dirs, symlinks inside the sock dir must never
        // be removed — only socket inodes are eligible.
        let dir = tmpdir("sock");
        let sock_dir = dir.join("sock");
        std::fs::create_dir_all(&sock_dir).unwrap();
        let file = sock_dir.join("stray.txt");
        std::fs::write(&file, b"keep").unwrap();
        let nested = sock_dir.join("nested");
        std::fs::create_dir(&nested).unwrap();
        let link = sock_dir.join("link");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        clean_stale_sockets(&sock_dir);
        assert!(file.exists(), "regular file kept");
        assert!(nested.exists(), "dir kept");
        assert!(
            link.exists() || link.symlink_metadata().is_ok(),
            "symlink kept"
        );
    }

    #[test]
    fn stale_socket_cleanup_removes_real_socket() {
        // unix bind() is denied in the dev sandbox — gate exactly like
        // the unix-listener tests do.
        if std::env::var("OF_HOST_UNIX_TESTS").ok().as_deref() != Some("1") {
            eprintln!("skip: set OF_HOST_UNIX_TESTS=1");
            return;
        }
        let dir = tmpdir("sock-real");
        let sock_dir = dir.join("sock");
        std::fs::create_dir_all(&sock_dir).unwrap();
        let path = sock_dir.join("w1.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        drop(_listener);
        assert!(path.exists());
        clean_stale_sockets(&sock_dir);
        assert!(!path.exists(), "stale socket removed");
    }

    // ---- L17: gen-dir sweep ----

    #[test]
    fn sweep_keeps_newest_unreferenced_removes_rest() {
        let dir = tmpdir("sweep");
        let mut gens = Vec::new();
        for i in 1..=5 {
            let g = dir.join(format!("gen-{i}"));
            std::fs::create_dir(&g).unwrap();
            gens.push(g);
        }
        // Same-mtime fallback sorts by name desc — gen-5 is newest.
        let doomed = select_sweep_dirs(gens.clone());
        assert_eq!(doomed.len(), 4);
        assert!(!doomed.contains(&gens[4]), "newest kept for diagnostics");
        assert!(gens[1..4].iter().all(|g| doomed.contains(g)));
    }

    #[test]
    fn sweep_single_unreferenced_is_kept() {
        let dir = tmpdir("sweep-one");
        let g = dir.join("gen-1");
        std::fs::create_dir(&g).unwrap();
        assert!(select_sweep_dirs(vec![g.clone()]).is_empty());
    }

    // ---- P3c-2-r1: fenced lease stops the writer NOW (P0-2) ----

    /// `renew` always answers the injected verdict — `Fenced` is a
    /// terminal verdict (epoch/holder provably moved on), `Store` is
    /// transient unreachability.
    struct StubPlacement(PlacementError);
    impl DoPlacement for StubPlacement {
        fn authoritative(&self) -> bool {
            true
        }
        // renew_due = expiry - 120s < kill_due = expiry - 60s — with
        // expiry = now+120s the lease is DUE NOW but the kill boundary
        // is still a minute out: exactly the window where the old code
        // kept a fenced writer alive.
        fn renew_margin_ms(&self) -> u64 {
            120_000
        }
        fn kill_margin_ms(&self) -> u64 {
            60_000
        }
        fn acquire(
            &self,
            _s: &crate::do_placement::PlacementScope,
        ) -> Result<crate::do_placement::PlacementLease, PlacementError> {
            Ok(crate::do_placement::PlacementLease {
                epoch: PlacementEpoch(1),
                expires_at_ms: wall_now_ms() + 120_000,
            })
        }
        fn renew(
            &self,
            _s: &crate::do_placement::PlacementScope,
            _e: PlacementEpoch,
        ) -> Result<u64, PlacementError> {
            Err(match &self.0 {
                PlacementError::Fenced { current, until_ms } => PlacementError::Fenced {
                    current: *current,
                    until_ms: *until_ms,
                },
                PlacementError::Reserved { until_ms } => PlacementError::Reserved {
                    until_ms: *until_ms,
                },
                PlacementError::Precondition(s) => PlacementError::Precondition(s.clone()),
                PlacementError::Store(_) => PlacementError::Store(std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    "store down",
                )),
            })
        }
        fn fence(
            &self,
            _s: &crate::do_placement::PlacementScope,
            _e: PlacementEpoch,
        ) -> Result<(), PlacementError> {
            Ok(())
        }
    }

    /// MIG-10: bounded lease release — a slow/wedged store must not
    /// pin the shutdown drop past its budget; remaining leases simply
    /// lapse by TTL (crash semantics preserved).
    struct SlowFencePlacement {
        calls: std::sync::Mutex<u32>,
        sleep: Duration,
    }
    impl DoPlacement for SlowFencePlacement {
        fn authoritative(&self) -> bool {
            true
        }
        fn acquire(
            &self,
            _s: &crate::do_placement::PlacementScope,
        ) -> Result<crate::do_placement::PlacementLease, PlacementError> {
            Ok(crate::do_placement::PlacementLease {
                epoch: PlacementEpoch(1),
                expires_at_ms: wall_now_ms() + 60_000,
            })
        }
        fn fence(
            &self,
            _s: &crate::do_placement::PlacementScope,
            _e: PlacementEpoch,
        ) -> Result<(), PlacementError> {
            *self.calls.lock().unwrap() += 1;
            std::thread::sleep(self.sleep);
            Ok(())
        }
    }

    #[test]
    fn release_leases_bounded_stops_at_budget() {
        let placement = SlowFencePlacement {
            calls: std::sync::Mutex::new(0),
            sleep: Duration::from_millis(30),
        };
        let dir = tmpdir("bounded-release");
        let leases: Vec<DoLeaseEntry> = (0..5)
            .map(|_| DoLeaseEntry {
                scope: lease_scope(&dir),
                epoch: PlacementEpoch(1),
                expires_at_ms: wall_now_ms() + 60_000,
            })
            .collect();
        let t0 = Instant::now();
        Actor::release_leases_bounded(&placement, "t", &leases, Some(Duration::from_millis(65)));
        let calls = *placement.calls.lock().unwrap();
        // Each fence costs >=30 ms; the 65 ms budget admits at most a
        // few of the 5 — never the whole set — and the pass returns
        // inside budget + one fence, nowhere near an unbounded wait.
        assert!(calls < 5, "budget must cut the pass early (calls={calls})");
        assert!(t0.elapsed() < Duration::from_secs(10));
        // A zero budget releases nothing at all.
        Actor::release_leases_bounded(&placement, "t", &leases, Some(Duration::ZERO));
        assert_eq!(*placement.calls.lock().unwrap(), calls);
    }

    fn lease_scope(dir: &Path) -> crate::do_placement::PlacementScope {
        crate::do_placement::PlacementScope {
            tenant: "t".into(),
            worker: "w".into(),
            class_key: "a".repeat(64),
            class_dir: dir.to_path_buf(),
        }
    }

    fn test_spec(dir: &Path) -> TenantLaunchSpec {
        TenantLaunchSpec {
            tenant_id: "t".into(),
            binary: PathBuf::from("/nonexistent"),
            config_path: dir.join("config.capnp"),
            config_digest: "d".into(),
            work_dir: dir.to_path_buf(),
            external_addrs: vec![],
            env: Default::default(),
            base_env: Default::default(),
            images_endpoints: Default::default(),
            worker_endpoints: Default::default(),
            qconsumer_endpoints: Default::default(),
            wfops_endpoints: Default::default(),
            cron_endpoints: Default::default(),
            wfop_tokens: Default::default(),
            limits: crate::spec::ResourceLimits::default(),
            heartbeat_endpoint: None,
            waituntil_endpoint: None,
            extra_args: vec![],
            generation: 1,
            isolation: None,
            relaunch: None,
            do_storage: None,
        }
    }

    fn test_actor(deps: SupervisorDeps) -> Actor {
        let params = SupervisorParams::default();
        let (cmd_tx, cmd_rx) = mpsc::channel(8);
        let (ev_tx, ev_rx) = mpsc::channel(32);
        drop(cmd_tx);
        let dir = tmpdir("actor");
        Actor {
            tenant_id: "t".into(),
            runtime: TenantRuntime::new("t"),
            cmd_rx,
            ev_tx,
            ev_rx,
            deps,
            ready_timeout: params.ready_timeout,
            probe_timeout: params.probe_timeout,
            kill_grace: params.kill_grace,
            fail_threshold: params.fail_threshold,
            circuit_cooldown: params.circuit_cooldown,
            drain_timeout: params.drain_timeout,
            monitor_interval: params.monitor_interval,
            backoff: RestartBackoff::new(params.backoff.0, params.backoff.1),
            window: FailureWindow::new(params.fail_window, params.fail_threshold),
            state: TenantState::Ready,
            desired_spec: Some(Box::new(test_spec(&dir))),
            active: None,
            draining: Vec::new(),
            pending: None,
            dying_pending: Vec::new(),
            launch_deferred: false,
            seq: 0,
            cooldown_until: None,
            half_open: false,
            retry_at: None,
            next_monitor: Instant::now(),
            seg_dir: None,
            attempted_once: false,
            switch_fail_streak: 0,
            latched_digest: None,
            attributed: std::collections::BTreeSet::new(),
            excluded: std::collections::BTreeSet::new(),
            max_switch_failures: params.max_switch_failures,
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
            next_do_usage_poll: Instant::now(),
            do_usage_seq: 0,
            do_usage_poll_in_flight: None,
            runaway_window: FailureWindow::new(params.fail_window, params.fail_threshold),
            runaway_breaker_pending: false,
            do_wait_since: None,
            do_switch_exit_at: None,
            preflight_timeout: params.preflight_timeout,
            preflight_ok_digest: None,
            preflight: None,
            prewarm: None,
            prewarm_ttl: params.prewarm_ttl,
            prewarm_burned: false,
            preflight_seq: 0,
            do_tenant_dir: None,
            undeploy: false,
            pending_do_leases: Vec::new(),
            do_lease_wake: None,
            do_liveness: params.do_liveness.map(|l| l.max_stall),
            live_probe: None,
            live_seq: 0,
            live_ok: None,
            live_no_signal_warned: false,
            do_class_keys: Default::default(),
            do_deletions: Default::default(),
            do_presence_rev: Default::default(),
            departing_snap_pending: Default::default(),
            held_departing: Vec::new(),
            carried_leases: Vec::new(),
            carried_lost: Default::default(),
            do_pipeline: params.do_pipeline,
            do_snap_due: Default::default(),
            do_snap_ok_at: Default::default(),
            do_snap_in_flight: None,
            do_snap_seq: 0,
            departing_snap_in_flight: None,
            departing_snap_seq: 0,
            cache_listener: None,
            ae_listener: None,
            fenced_log: (None, Duration::from_secs(5)),
            s2z: None,
            launch_coordinator: params.launch_coordinator.clone(),
            launch_permit: None,
            launch_waiting: false,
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
        }
    }

    /// Issue #401: the crash/initial launch path is bounded
    /// host-wide — with a cap of 1, the first tenant's attempt holds
    /// the only slot, the second tenant queues without spawning, and
    /// releasing the first attempt (launch failure) admits it. The
    /// abort path frees the slot the same way.
    #[tokio::test]
    async fn launch_admission_caps_concurrent_launches_host_wide() {
        use crate::hibernate::LaunchCoordinator;
        let coord = LaunchCoordinator::new(1, usize::MAX);
        let mk = |tag: &str| {
            let mut actor = test_actor(SupervisorDeps::default());
            actor.tenant_id = tag.to_string();
            actor.launch_coordinator = Some(coord.clone());
            // Non-capnp config path: no preflight gate, the spawn is
            // dispatched synchronously into `pending`.
            let work_dir = actor.desired_spec.as_ref().unwrap().work_dir.clone();
            actor.desired_spec.as_mut().unwrap().config_path = work_dir.join("config.txt");
            actor
        };
        let mut a = mk("adm-a");
        let mut b = mk("adm-b");

        a.start_pending_launch(false);
        assert!(a.launch_permit.is_some(), "first launch admitted");
        assert!(a.pending.is_some(), "first launch spawned its attempt");
        assert_eq!(coord.active(), 1);

        b.start_pending_launch(false);
        assert!(b.launch_permit.is_none(), "second launch not admitted");
        assert!(b.launch_waiting, "second launch queued behind the cap");
        assert!(b.pending.is_none(), "queued launch must not spawn");
        assert_eq!(coord.queued(), 1);

        // The first attempt resolves as failed: slot frees, the
        // queued tenant is admitted on its next drive.
        a.on_launch_failed(SpawnFailure {
            reason: "test",
            detail: None,
        });
        assert!(a.launch_permit.is_none(), "failure releases the slot");
        assert_eq!(coord.active(), 0);
        b.start_pending_launch(false);
        assert!(!b.launch_waiting, "queued launch admitted after release");
        assert!(b.launch_permit.is_some());
        assert!(b.pending.is_some(), "admitted launch spawned its attempt");
        assert_eq!(coord.active(), 1);

        // Abort releases the same slot.
        b.abort_pending();
        assert!(b.launch_permit.is_none(), "abort releases the slot");
        assert_eq!(coord.active(), 0);
    }

    /// Issue #401: a queued launch must not re-drive once the
    /// tenant's state has moved on — a crash arming a backoff retry
    /// or an opened circuit owns the next launch, and an asleep
    /// tenant abandons its queue slot instead of polling forever.
    #[tokio::test]
    async fn queued_launch_redrive_respects_state_and_retry() {
        use crate::hibernate::LaunchCoordinator;
        let coord = LaunchCoordinator::new(1, usize::MAX);
        // Saturate the cap so admission genuinely queues.
        let _holder = coord.request("other", &Arc::new(Notify::new()));
        let mut actor = test_actor(SupervisorDeps::default());
        actor.launch_coordinator = Some(coord.clone());
        let work_dir = actor.desired_spec.as_ref().unwrap().work_dir.clone();
        actor.desired_spec.as_mut().unwrap().config_path = work_dir.join("config.txt");
        actor.start_pending_launch(false);
        assert!(actor.launch_waiting, "queued behind the cap");
        assert_eq!(coord.queued(), 1);

        // Backoff retry armed (crash while queued): no early launch.
        actor.state = TenantState::Crashed;
        actor.retry_at = Some(Instant::now() + Duration::from_secs(30));
        actor.drive_queued_launch();
        assert!(actor.pending.is_none(), "retry countdown must be honored");
        assert!(actor.launch_waiting, "still queued for the retry driver");

        // Circuit open: slot retained for the cooldown-end driver,
        // still no launch.
        actor.state = TenantState::CircuitOpen;
        actor.retry_at = None;
        actor.cooldown_until = Some(Instant::now() + Duration::from_secs(30));
        actor.drive_queued_launch();
        assert!(
            actor.pending.is_none(),
            "circuit-open tenant must not launch"
        );
        assert!(actor.launch_waiting, "slot retained across the cooldown");

        // Asleep: abandon the slot (the wake driver re-admits later).
        actor.state = TenantState::Hibernated;
        actor.drive_queued_launch();
        assert!(!actor.launch_waiting, "asleep tenant leaves the queue");
        assert_eq!(coord.queued(), 0);
        assert!(actor.pending.is_none());
    }

    /// Issue #401: a wake launch already admitted by the wake
    /// coordinator is exempt from the launch coordinator (counted
    /// there, never double-queued).
    #[tokio::test]
    async fn wake_permitted_launch_skips_launch_admission() {
        use crate::hibernate::{LaunchCoordinator, WakeCoordinator};
        let coord = LaunchCoordinator::new(1, usize::MAX);
        let wakes = WakeCoordinator::new(1, 4);
        let mut actor = test_actor(SupervisorDeps::default());
        actor.launch_coordinator = Some(coord.clone());
        // Saturate the launch cap with a foreign permit.
        let foreign = coord.request("other", &Arc::new(Notify::new()));
        assert!(matches!(
            foreign,
            crate::hibernate::LaunchAdmission::Granted(_)
        ));
        let wake_permit = match wakes.request("t", &actor.runtime.wake.notify) {
            crate::hibernate::WakeAdmission::Granted(p) => p,
            other => panic!(
                "wake must be granted: {}",
                match other {
                    crate::hibernate::WakeAdmission::Queued => "queued",
                    crate::hibernate::WakeAdmission::Rejected => "rejected",
                    crate::hibernate::WakeAdmission::Granted(_) => "granted",
                }
            ),
        };
        actor.wake_run = Some(WakeRun {
            flight: 1,
            source: crate::hibernate::WakeSourceKind::Http,
            started: Instant::now(),
            deadline: Instant::now() + Duration::from_secs(30),
            attempt: 1,
            permit: Some(wake_permit),
        });
        assert!(actor.admit_launch(), "wake-admitted launch proceeds");
        assert!(actor.launch_permit.is_none(), "no second permit taken");
        assert_eq!(coord.active(), 1, "only the foreign permit counts");
    }

    /// Issue #401: the jitter draw bound is the CURRENT backoff
    /// ceiling (full jitter), not a fixed 1 s window.
    #[test]
    fn next_backoff_delay_draws_against_the_current_ceiling() {
        let seen: Arc<std::sync::Mutex<Vec<u64>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen2 = seen.clone();
        let deps = SupervisorDeps {
            jitter: Arc::new(move |max| {
                seen2.lock().unwrap().push(max);
                max / 2
            }),
            ..Default::default()
        };
        let mut actor = test_actor(deps);
        actor.backoff = RestartBackoff::new(Duration::from_millis(100), Duration::from_secs(30));
        assert_eq!(actor.next_backoff_delay(), Duration::from_millis(50));
        assert_eq!(actor.next_backoff_delay(), Duration::from_millis(100));
        assert_eq!(actor.next_backoff_delay(), Duration::from_millis(200));
        assert_eq!(*seen.lock().unwrap(), vec![100, 200, 400]);
    }

    async fn fake_live_gen(dir: &Path, lease_expiry_ms: u64) -> LiveGen {
        let (_a, b) = tokio::net::UnixStream::pair().unwrap();
        LiveGen {
            id: 1,
            pid: std::process::id(),
            spec: Box::new(test_spec(dir)),
            slots: Arc::new(BTreeMap::new()),
            qconsumer_slots: Arc::new(BTreeMap::new()),
            wfops_slots: Arc::new(BTreeMap::new()),
            cron_slots: Arc::new(BTreeMap::new()),
            watcher: tokio::spawn(std::future::pending::<()>()),
            _control: b,
            work_dir: dir.to_path_buf(),
            leases: vec![DoLeaseEntry {
                scope: lease_scope(dir),
                epoch: PlacementEpoch(1),
                expires_at_ms: lease_expiry_ms,
            }],
            do_usage: Default::default(),
        }
    }

    /// P0-2 regression: `Fenced` at renew must stop the writer NOW —
    /// the pre-fix code only re-armed at kill_due and kept serving
    /// writes for up to `lease - 2*margin` after the fence.
    // ---- PT1: runaway watchdog wiring (sample_active) ----

    /// Scripted cpu_seconds source — each monitor tick pops one
    /// sample; `None` models a sampler failure.
    struct ScriptSampler(std::sync::Mutex<std::collections::VecDeque<Option<f64>>>);
    impl crate::monitor::ResourceSampler for ScriptSampler {
        fn sample(&self, _pid: u32) -> crate::monitor::ResourceUsage {
            crate::monitor::ResourceUsage {
                cpu_seconds: self.0.lock().unwrap().pop_front().flatten(),
                rss_bytes: None,
                fds: None,
            }
        }
    }

    struct FixedProbe(bool);
    impl crate::runaway::HeartbeatProbe for FixedProbe {
        fn probe(&self, _ep: &crate::endpoint::WorkerEndpoint, _t: Duration) -> bool {
            self.0
        }
    }

    /// A pid whose process GROUP provably does not exist (macOS/Linux
    /// pids stay far below 4e9) — `kill(-pgid)` returns ESRCH, so the
    /// kill path is exercised without signalling anything real.
    const DEAD_PID: u32 = 4_000_000_000;

    fn runaway_spec(dir: &Path) -> TenantLaunchSpec {
        let mut spec = test_spec(dir);
        spec.limits.runaway = Some(crate::runaway::RunawaySpec {
            window: Duration::from_millis(100),
            min_cpu_ratio: 0.5,
            heartbeat_timeout: Duration::from_millis(50),
            heartbeat_failures: 2,
        });
        spec.heartbeat_endpoint = Some(crate::endpoint::WorkerEndpoint::Tcp(
            "127.0.0.1:9".parse().unwrap(),
        ));
        spec
    }

    async fn runaway_actor(dir: &Path, cpus: Vec<Option<f64>>, hb_ok: bool) -> Actor {
        let deps = SupervisorDeps {
            sampler: Arc::new(ScriptSampler(std::sync::Mutex::new(cpus.into()))),
            heartbeat: Arc::new(FixedProbe(hb_ok)),
            ..Default::default()
        };
        let mut actor = test_actor(deps);
        let mut gen = fake_live_gen(dir, wall_now_ms() + 120_000).await;
        gen.pid = DEAD_PID;
        gen.spec = Box::new(runaway_spec(dir));
        actor.active = Some(gen);
        actor.runtime.test_set_state(TenantState::Ready);
        actor
    }

    /// Drive spawned probe tasks to completion and deliver their
    /// `Ev::ProbeResult` into the actor (the actor loop would do this
    /// in production; unit tests drive it explicitly).
    async fn flush_probe_events(a: &mut Actor) {
        tokio::time::sleep(Duration::from_millis(10)).await;
        while let Ok(ev) = a.ev_rx.try_recv() {
            a.on_ev(ev);
        }
    }

    /// Probe that sleeps in the blocking pool — proves the actor
    /// never waits on it (PT1-r2).
    struct SlowProbe(Duration);
    impl crate::runaway::HeartbeatProbe for SlowProbe {
        fn probe(&self, _ep: &crate::endpoint::WorkerEndpoint, _t: Duration) -> bool {
            std::thread::sleep(self.0);
            false
        }
    }

    /// Both signals held across the window → kill mark + kill
    /// counted; only one signal → no kill, metrics only.
    #[tokio::test]
    async fn runaway_kills_only_on_dual_signal() {
        let dir = tmpdir("rw-dual");
        let base = Instant::now();
        // cpu_seconds climbing 1.0/s (ratio 1.0 ≥ 0.5) every 50ms —
        // saturated since t=50ms; probes are CPU-gated so the failure
        // streak starts at t=50, completing at t=100; window 100ms
        // earns signal1 at t=150.
        let cpus: Vec<Option<f64>> = (0..=10).map(|i| Some(i as f64 * 0.05)).collect();
        let mut a = runaway_actor(&dir, cpus, false).await;
        for i in 0..5 {
            a.sample_active(base + Duration::from_millis(i * 50));
            flush_probe_events(&mut a).await;
        }
        assert!(a.runaway_kill.is_some(), "dual signal held must kill");
        // Deduped: one verdict cycle per generation counts exactly
        // one kill (production's gen exits right after the SIGKILL;
        // without the kill marker each extra tick would re-count).
        assert_eq!(a.runtime.stats.runaway_kills.load(Ordering::Relaxed), 1);
        assert!(
            a.runtime
                .stats
                .runaway_heartbeat_failures
                .load(Ordering::Relaxed)
                >= 2
        );
        assert!(a.runtime.stats.runaway_probes.load(Ordering::Relaxed) >= 2);
    }

    #[tokio::test]
    async fn runaway_no_kill_when_heartbeat_answers() {
        let dir = tmpdir("rw-hbok");
        let base = Instant::now();
        let cpus: Vec<Option<f64>> = (0..=10).map(|i| Some(i as f64)).collect();
        let mut a = runaway_actor(&dir, cpus, true).await;
        for i in 0..5 {
            a.sample_active(base + Duration::from_millis(i * 50));
            flush_probe_events(&mut a).await;
        }
        assert!(a.runaway_kill.is_none(), "live heartbeat must block kill");
        assert_eq!(a.runtime.stats.runaway_kills.load(Ordering::Relaxed), 0);
        // Signal1 alone is still a typed verdict, metric only.
        assert_eq!(
            a.runtime.stats.runaway_last_verdict.load(Ordering::Relaxed),
            crate::runaway::RunawayVerdict::CpuOnly.code()
        );
    }

    /// PT1-r2: missing CPU ⇒ never a candidate ⇒ no probes ever
    /// spawn; the verdict stays CpuUnavailable (signal 1 unprovable,
    /// never counted as zero).
    #[tokio::test]
    async fn runaway_no_kill_on_missing_cpu_sample() {
        let dir = tmpdir("rw-nocpu");
        let base = Instant::now();
        let cpus: Vec<Option<f64>> = vec![None, None, None];
        let mut a = runaway_actor(&dir, cpus, false).await;
        for i in 0..3 {
            a.sample_active(base + Duration::from_millis(i * 50));
            flush_probe_events(&mut a).await;
        }
        assert!(a.runaway_kill.is_none(), "unreadable cpu must not kill");
        assert_eq!(
            a.runtime.stats.runaway_probes.load(Ordering::Relaxed),
            0,
            "cold CPU must never spawn a probe"
        );
        assert_eq!(
            a.runtime
                .stats
                .runaway_cpu_unavailable
                .load(Ordering::Relaxed),
            3
        );
        assert_eq!(
            a.runtime.stats.runaway_last_verdict.load(Ordering::Relaxed),
            crate::runaway::RunawayVerdict::CpuUnavailable.code()
        );
    }

    /// fail_threshold=5 (SupervisorParams::default) → five kills
    /// inside the window fuse the breaker pending flag.
    #[tokio::test]
    async fn runaway_streak_sets_breaker_pending() {
        let dir = tmpdir("rw-breaker");
        let base = Instant::now();
        let cpus: Vec<Option<f64>> = (0..=40).map(|i| Some(i as f64)).collect();
        let mut a = runaway_actor(&dir, cpus, false).await;
        // Each kill cycle re-seeds the detector like an exit+install
        // does; five kills ~600ms apart arm the breaker at #5.
        for kill in 1..=5 {
            a.runaway = None;
            a.runaway_kill = None;
            a.probe_in_flight = None;
            for i in 0..5 {
                a.sample_active(base + Duration::from_millis(i * 50 + kill * 600));
                flush_probe_events(&mut a).await;
            }
            assert!(a.runaway_kill.is_some(), "kill {kill} should fire");
            let want_pending = kill >= 5;
            assert_eq!(
                a.runaway_breaker_pending, want_pending,
                "breaker pending must arm only at kill #{kill}=5"
            );
        }
    }

    /// PT1-r2: probes are CPU-gated — a cold tenant costs zero probes
    /// and never blocks on anything.
    #[tokio::test]
    async fn runaway_probe_gated_by_cpu() {
        let dir = tmpdir("rw-gate");
        let base = Instant::now();
        // ratio 0.2 < 0.5 — never a saturation candidate.
        let cpus: Vec<Option<f64>> = (0..=8).map(|i| Some(i as f64 * 0.01)).collect();
        let mut a = runaway_actor(&dir, cpus, false).await;
        for i in 0..6 {
            a.sample_active(base + Duration::from_millis(i * 50));
            flush_probe_events(&mut a).await;
        }
        assert_eq!(a.runtime.stats.runaway_probes.load(Ordering::Relaxed), 0);
        assert!(a.probe_in_flight.is_none());
        assert!(a.runaway_kill.is_none());
        assert_eq!(
            a.runtime.stats.runaway_last_verdict.load(Ordering::Relaxed),
            crate::runaway::RunawayVerdict::Healthy.code()
        );
    }

    /// PT1-r2: a slow probe cannot stall the actor — the tick returns
    /// immediately, never stacks a second probe, and the result lands
    /// asynchronously (timeout → fail closed).
    #[tokio::test(flavor = "current_thread")]
    async fn runaway_probe_off_actor_slow_probe() {
        let dir = tmpdir("rw-slow");
        let base = Instant::now();
        let cpus: Vec<Option<f64>> = (0..=20).map(|i| Some(i as f64)).collect();
        let deps = SupervisorDeps {
            sampler: Arc::new(ScriptSampler(std::sync::Mutex::new(cpus.into()))),
            heartbeat: Arc::new(SlowProbe(Duration::from_millis(300))),
            ..Default::default()
        };
        let mut a = test_actor(deps);
        let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
        gen.pid = DEAD_PID;
        gen.spec = Box::new(runaway_spec(&dir));
        a.active = Some(gen);
        a.runtime.test_set_state(TenantState::Ready);

        a.sample_active(base); // seed
        let t0 = Instant::now();
        a.sample_active(base + Duration::from_millis(50)); // sat → probe
        let elapsed = t0.elapsed();
        assert!(
            elapsed < Duration::from_millis(50),
            "tick must not wait on the 300ms probe ({elapsed:?})"
        );
        assert!(a.probe_in_flight.is_some());
        assert_eq!(a.runtime.stats.runaway_probes.load(Ordering::Relaxed), 1);
        // Actor keeps working while the probe is in flight — the next
        // tick does NOT stack a second probe.
        a.sample_active(base + Duration::from_millis(100));
        assert_eq!(a.runtime.stats.runaway_probes.load(Ordering::Relaxed), 1);
        // Probe budget 50ms < sleep 300ms → timeout → fail closed.
        tokio::time::sleep(Duration::from_millis(150)).await;
        while let Ok(ev) = a.ev_rx.try_recv() {
            a.on_ev(ev);
        }
        assert_eq!(
            a.runtime
                .stats
                .runaway_heartbeat_failures
                .load(Ordering::Relaxed),
            1
        );
        assert!(a.probe_in_flight.is_none());
    }

    /// PT1-r2: a probe result is only meaningful for the generation
    /// it probed — a stale result must not poison the replacement
    /// generation's streak; a seq-mismatched result must not free the
    /// live probe slot.
    #[tokio::test]
    async fn runaway_probe_result_stale_gen_ignored() {
        let dir = tmpdir("rw-stale");
        let base = Instant::now();
        let cpus: Vec<Option<f64>> = (0..=10).map(|i| Some(i as f64)).collect();
        let mut a = runaway_actor(&dir, cpus, false).await;
        a.sample_active(base);
        a.sample_active(base + Duration::from_millis(50)); // sat → probe (gen 1)
        let (g, seq, _) = a.probe_in_flight.expect("probe should be in flight");
        assert_eq!(g, 1);
        // Gen-2 installs before the result lands.
        a.active.as_mut().unwrap().id = 2;
        a.runaway = None;
        a.on_ev(Ev::ProbeResult {
            gen: 1,
            seq,
            ok: false,
        });
        assert!(a.probe_in_flight.is_none(), "slot freed by its own result");
        assert_eq!(
            a.runtime
                .stats
                .runaway_heartbeat_failures
                .load(Ordering::Relaxed),
            0,
            "stale-generation result must not count"
        );
        // A seq-mismatched result for the CURRENT gen folds into the
        // streak (it is real liveness data) but must not free the live
        // probe slot.
        a.probe_in_flight = Some((2, 7, Instant::now()));
        a.on_ev(Ev::ProbeResult {
            gen: 2,
            seq: 8,
            ok: false,
        });
        assert!(a.probe_in_flight.is_some(), "seq mismatch keeps the slot");
        assert_eq!(
            a.runtime
                .stats
                .runaway_heartbeat_failures
                .load(Ordering::Relaxed),
            1
        );
    }

    /// PT1-r2: an unconverged kill re-sends SIGKILL (for real — the
    /// target here is a live `sleep`) a bounded number of times, then
    /// releases the marker so detection resumes; never signals a pid
    /// the kernel could have recycled.
    #[tokio::test]
    async fn runaway_kill_stuck_resends_then_resumes() {
        let dir = tmpdir("rw-stuck");
        let base = Instant::now();
        let cpus: Vec<Option<f64>> = (0..=80).map(|i| Some(i as f64)).collect();
        let mut a = runaway_actor(&dir, cpus, false).await;
        for i in 0..4 {
            a.sample_active(base + Duration::from_millis(i * 50));
            flush_probe_events(&mut a).await;
        }
        assert!(a.runaway_kill.is_some());
        // Aim the mark at a REAL live process (same gen identity) so
        // resends prove signal efficacy rather than ESRCH noise.
        // Own process group — mirrors workerd's `process_group(0)`
        // spawn; kill(-pgid) otherwise hits ESRCH.
        let mut child = {
            use std::os::unix::process::CommandExt;
            std::process::Command::new("sleep")
                .arg("60")
                .process_group(0)
                .spawn()
                .unwrap()
        };
        let live_pid = child.id();
        a.runaway_kill.as_mut().unwrap().pid = live_pid;
        a.active.as_mut().unwrap().pid = live_pid;
        // Stuck limit = max(2×5s, 10s) = 10s — each eval past it resends.
        for r in 1..=3u32 {
            a.sample_active(base + Duration::from_secs(11 + 11 * (r - 1) as u64));
            let m = a.runaway_kill.expect("mark should persist during resends");
            assert_eq!(m.resends, r, "resend #{r} should be counted");
        }
        // SIGKILL is asynchronous — waitpid can observe "still
        // running" for a few ms after the signal lands.
        let mut dead = false;
        for _ in 0..50 {
            if child.try_wait().unwrap().is_some() {
                dead = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(4));
        }
        assert!(
            dead,
            "the first resend must SIGKILL the live process for real"
        );
        // A pid the kernel could recycle is never signalled: mismatch
        // on either (gen, pid) releases the marker without resending.
        a.runaway_kill = Some(RunawayKillMark {
            gen: 1,
            pid: live_pid,
            since: base,
            resends: 0,
        });
        a.active.as_mut().unwrap().pid = DEAD_PID; // gen same, pid changed
        a.sample_active(base + Duration::from_secs(50));
        assert!(a.runaway_kill.is_none(), "pid mismatch releases marker");
        // Past the resend cap the marker is released and detection
        // resumes — the next saturated ticks produce a NEW kill.
        a.runaway_kill = Some(RunawayKillMark {
            gen: 1,
            pid: DEAD_PID,
            since: base,
            resends: RUNAWAY_KILL_MAX_RESENDS,
        });
        a.active.as_mut().unwrap().pid = DEAD_PID;
        a.sample_active(base + Duration::from_secs(60));
        assert!(a.runaway_kill.is_none(), "cap reached releases marker");
        assert!(a.runtime.stats.runaway_kill_stuck.load(Ordering::Relaxed) >= 5);
        // Detection resumes: cpu still saturating 1.0/s, streak still
        // open → fresh kill after re-seed + window.
        for s in 61..=63u64 {
            a.sample_active(base + Duration::from_secs(s));
            flush_probe_events(&mut a).await;
        }
        assert_eq!(a.runtime.stats.runaway_kills.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn fenced_renew_kills_active_immediately() {
        let deps = SupervisorDeps {
            placement: Arc::new(StubPlacement(PlacementError::Fenced {
                current: 2,
                until_ms: 0,
            })),
            ..Default::default()
        };
        let mut actor = test_actor(deps);
        let dir = tmpdir("fenced");
        // Far-future expiry: now is LONG before kill_due — under the
        // old code the writer survived; now it must die.
        let expiry = wall_now_ms() + 120_000;
        actor.active = Some(fake_live_gen(&dir, expiry).await);
        actor.runtime.test_set_state(TenantState::Ready);
        actor.service_do_leases(Instant::now());
        assert!(actor.active.is_none(), "fenced writer must die now");
        assert!(
            !matches!(actor.runtime.state(), TenantState::Ready),
            "state must leave Ready, got {:?}",
            actor.runtime.state()
        );
        assert!(actor.retry_at.is_some());
    }

    /// Same verdict on a DRAINING writer — still a writer, same
    /// immediate stop.
    #[tokio::test]
    async fn fenced_renew_kills_draining_immediately() {
        let deps = SupervisorDeps {
            placement: Arc::new(StubPlacement(PlacementError::Fenced {
                current: 2,
                until_ms: 0,
            })),
            ..Default::default()
        };
        let mut actor = test_actor(deps);
        let dir = tmpdir("fenced-drain");
        let expiry = wall_now_ms() + 120_000;
        let live = fake_live_gen(&dir, expiry).await;
        actor.draining.push(DrainingGen {
            id: live.id,
            pid: live.pid,
            slots: live.slots.clone(),
            qconsumer_slots: live.qconsumer_slots.clone(),
            wfops_slots: live.wfops_slots.clone(),
            cron_slots: live.cron_slots.clone(),
            entered_at: Instant::now(),
            deadline: Instant::now() + Duration::from_secs(60),
            sigterm_at: None,
            killed: false,
            watcher: live.watcher,
            work_dir: live.work_dir.clone(),
            had_do_storage: true,
            do_switch: false,
            leases: live.leases,
            waituntil: None,
            wu_idle_since: None,
            wu_last: None,
            wu_probe: None,
            wu_next_at: Instant::now(),
            do_usage: Default::default(),
            usage_final_done: false,
            usage_final_probe: None,
        });
        actor.service_do_leases(Instant::now());
        assert!(
            actor.draining.is_empty(),
            "fenced draining writer must die now"
        );
    }

    /// Transient `Store` failure is NOT terminal: writer survives
    /// inside the kill margin and a deterministic re-check is armed
    /// AT kill_due (never riding on monitor cadence).
    #[tokio::test]
    async fn store_error_survives_until_kill_due() {
        let deps = SupervisorDeps {
            placement: Arc::new(StubPlacement(PlacementError::Store(std::io::Error::new(
                std::io::ErrorKind::Other,
                "x",
            )))),
            ..Default::default()
        };
        let mut actor = test_actor(deps);
        let dir = tmpdir("store-err");
        let expiry = wall_now_ms() + 120_000;
        actor.active = Some(fake_live_gen(&dir, expiry).await);
        actor.service_do_leases(Instant::now());
        assert!(
            actor.active.is_some(),
            "transient store failure must not stop writes early"
        );
        assert!(
            actor.do_lease_wake.is_some(),
            "re-check at kill_due must be armed"
        );
    }

    /// …but past kill_due the same transient failure stops the
    /// writer (bounded shutdown before expiry).
    #[tokio::test]
    async fn store_error_past_kill_due_kills() {
        let deps = SupervisorDeps {
            placement: Arc::new(StubPlacement(PlacementError::Store(std::io::Error::new(
                std::io::ErrorKind::Other,
                "x",
            )))),
            ..Default::default()
        };
        let mut actor = test_actor(deps);
        let dir = tmpdir("store-kill");
        // Expiry inside the kill margin → now >= kill_due.
        let expiry = wall_now_ms() + 1_000;
        actor.active = Some(fake_live_gen(&dir, expiry).await);
        actor.service_do_leases(Instant::now());
        assert!(actor.active.is_none());
    }

    /// Local-migration freeze request → queued key kills the holding
    /// generation on the next service turn (admin path, P0-2).
    #[tokio::test]
    async fn freeze_request_kills_holding_generation() {
        let deps = SupervisorDeps {
            placement: Arc::new(StubPlacement(PlacementError::Fenced {
                current: 2,
                until_ms: 0,
            })),
            ..Default::default()
        };
        let mut actor = test_actor(deps);
        let dir = tmpdir("freeze");
        let expiry = wall_now_ms() + 120_000;
        actor.active = Some(fake_live_gen(&dir, expiry).await);
        actor.runtime.request_do_freeze("a".repeat(64));
        actor.service_do_freeze();
        assert!(actor.active.is_none(), "freeze must kill the holder now");
    }

    /// An in-flight launch holding the frozen class's lease must be
    /// aborted — it would open the class dir at launch-complete and
    /// become a fenced writer that just came back.
    #[tokio::test]
    async fn freeze_request_aborts_pending_launch() {
        let deps = SupervisorDeps::default();
        let mut actor = test_actor(deps);
        let dir = tmpdir("freeze-pending");
        let expiry = wall_now_ms() + 120_000;
        actor.pending = Some(PendingLaunch {
            seq: 1,
            task: tokio::spawn(std::future::pending::<()>()),
            work_dir: dir.clone(),
            desired_digest: "d".into(),
            prewarm_swap: false,
            leases: vec![DoLeaseEntry {
                scope: lease_scope(&dir),
                epoch: PlacementEpoch(1),
                expires_at_ms: expiry,
            }],
            child_pid: Arc::new(AtomicU32::new(0)),
        });
        actor.runtime.request_do_freeze("a".repeat(64));
        actor.service_do_freeze();
        assert!(actor.pending.is_none(), "frozen pending launch must abort");
    }

    /// Freeze for a key this actor doesn't hold is a no-op (an
    /// unrelated class's migration must not kill this tenant).
    #[tokio::test]
    async fn freeze_request_ignores_unheld_key() {
        let deps = SupervisorDeps::default();
        let mut actor = test_actor(deps);
        let dir = tmpdir("freeze-noop");
        actor.active = Some(fake_live_gen(&dir, wall_now_ms() + 120_000).await);
        actor.runtime.request_do_freeze("b".repeat(64));
        actor.service_do_freeze();
        assert!(actor.active.is_some());
    }

    // ---- W1-r2/P0-2: pre-launch config preflight ----

    /// Bounded wait for the preflight unit tests — fast, but long
    /// enough for a `sh` child to print and exit.
    const PREFLIGHT_TEST_TIMEOUT: Duration = Duration::from_secs(10);

    /// A stand-in `workerd`: argv-compatible, prints `script` on
    /// stderr, exits `code`.
    fn fake_workerd(dir: &Path, script: &str, code: i32) -> PathBuf {
        let bin = dir.join("workerd");
        write_executable_script(
            &bin,
            &format!("#!/bin/sh\ncat <<'EOF' >&2\n{script}\nEOF\nexit {code}\n"),
            0o755,
        );
        bin
    }

    #[test]
    fn preflight_passes_on_sentinel_only_stderr() {
        let dir = tmpdir("pf-ok");
        let cfg = dir.join("config.capnp");
        std::fs::write(&cfg, b"(services = [])").unwrap();
        let bin = fake_workerd(
            &dir,
            "workerd/server/server.c++:7475: error: No tests found!\nTests failed!",
            1,
        );
        preflight_workerd(
            &bin,
            &cfg,
            &[],
            &[],
            std::iter::empty(),
            PREFLIGHT_TEST_TIMEOUT,
        )
        .expect("sentinel-only stderr = loadable");
    }

    #[test]
    fn preflight_rejects_load_errors() {
        let dir = tmpdir("pf-bad");
        let cfg = dir.join("config.capnp");
        std::fs::write(&cfg, b"(services = [])").unwrap();
        let bin = fake_workerd(
            &dir,
            "service w: Uncaught Error: No such module \"miniflare:zod\".\n  imported from \"workflows.mjs\"",
            1,
        );
        let err = preflight_workerd(
            &bin,
            &cfg,
            &[],
            &[],
            std::iter::empty(),
            PREFLIGHT_TEST_TIMEOUT,
        )
        .expect_err("load-error stderr must reject");
        assert_eq!(err.kind, of_config::check::CheckKind::Rejected, "{err:?}");
        assert!(
            err.detail.contains("miniflare:zod"),
            "tail carries the cause: {err:?}"
        );
    }

    #[test]
    fn preflight_rejects_unexplained_exit() {
        let dir = tmpdir("pf-empty");
        let cfg = dir.join("config.capnp");
        std::fs::write(&cfg, b"(services = [])").unwrap();
        let bin = fake_workerd(&dir, "", 1);
        preflight_workerd(
            &bin,
            &cfg,
            &[],
            &[],
            std::iter::empty(),
            PREFLIGHT_TEST_TIMEOUT,
        )
        .expect_err("silent non-zero exit must not pass as 'no tests'");
    }

    /// The preflight child gets the live launch's identity and
    /// environment allowlist (`base_env` + `env`), nothing else.
    #[test]
    fn preflight_isolation_mirrors_the_launch_spec() {
        let dir = tmpdir("pf-iso-spec");
        let mut spec = test_spec(&dir);
        spec.base_env.insert("PATH".into(), "/usr/bin:/bin".into());
        spec.env.insert(
            "OF_SECRET_X".into(),
            of_config::SecretValue::new("sv".to_string()),
        );
        spec.isolation = Some(crate::spec::TenantIsolation {
            uid: 4242,
            gid: 4242,
        });
        let iso = preflight_isolation(&spec, true);
        assert!(iso.required);
        assert_eq!(iso.identity, spec.isolation);
        let env = iso.env.expect("env is always an explicit allowlist");
        assert!(env.contains(&("PATH".into(), "/usr/bin:/bin".into())));
        assert!(env.contains(&("OF_SECRET_X".into(), "sv".into())));
        assert_eq!(env.len(), 2, "{env:?}");
    }

    /// Fail closed: a host running with isolation whose spec carries no
    /// tenant identity never runs the check with host credentials.
    #[test]
    fn preflight_fails_closed_when_isolation_lacks_identity() {
        let dir = tmpdir("pf-iso-closed");
        let cfg = dir.join("config.capnp");
        std::fs::write(&cfg, b"(services = [])").unwrap();
        let bin = fake_workerd(&dir, "No tests found!", 1);
        let mut spec = test_spec(&dir);
        spec.base_env.insert("PATH".into(), "/usr/bin:/bin".into());
        assert!(spec.isolation.is_none());
        let err = preflight_workerd_cancellable(
            &bin,
            &cfg,
            &[],
            &[],
            std::iter::empty(),
            &preflight_isolation(&spec, true),
            PREFLIGHT_TEST_TIMEOUT,
            Arc::new(AtomicBool::new(false)),
        )
        .expect_err("isolation required without identity must reject");
        assert_eq!(err.kind, of_config::check::CheckKind::Rejected, "{err:?}");
        assert!(err.detail.contains("no tenant identity"), "{err:?}");
        // Same spec on a non-isolating host: the check runs and passes.
        preflight_workerd_cancellable(
            &bin,
            &cfg,
            &[],
            &[],
            std::iter::empty(),
            &preflight_isolation(&spec, false),
            PREFLIGHT_TEST_TIMEOUT,
            Arc::new(AtomicBool::new(false)),
        )
        .expect("no isolation policy: the check runs");
    }

    #[test]
    fn preflight_redacts_env_values_from_tail() {
        let dir = tmpdir("pf-secret");
        let cfg = dir.join("config.capnp");
        std::fs::write(&cfg, b"(services = [])").unwrap();
        let bin = fake_workerd(
            &dir,
            "service w: Uncaught Error: leaked hunter2-value in diagnostics",
            1,
        );
        let err = preflight_workerd(
            &bin,
            &cfg,
            &[],
            &[],
            std::iter::once("hunter2-value".to_string()),
            PREFLIGHT_TEST_TIMEOUT,
        )
        .expect_err("must reject");
        assert!(
            !err.detail.contains("hunter2-value"),
            "needle leaked: {err:?}"
        );
        assert!(
            err.detail.contains("***"),
            "redaction marker expected: {err:?}"
        );
    }

    /// MIG-9: await the off-actor preflight verdict and feed it back
    /// through `on_ev` — the async equivalent of the old synchronous
    /// `start_pending_launch` return. Bounded so a wedged check fails
    /// the test instead of hanging it.
    async fn drive_preflight(a: &mut Actor) {
        let ev = tokio::time::timeout(Duration::from_secs(30), a.ev_rx.recv())
            .await
            .expect("preflight verdict timed out")
            .expect("ev channel closed");
        a.on_ev(ev);
    }

    /// MIG-8: a config workerd refuses to load must NEVER reach the
    /// serialized DO drain — preflight runs before `active` is moved,
    /// the serving generation survives untouched, and the tenant takes
    /// the bounded switch-failure path (latching `SwitchFailed` here
    /// with `max_switch_failures = 1`). Regression for the
    /// 2026-11-17 incident: an unvalidated config drained the old
    /// generation first, blanking the whole tenant for ~30 s.
    #[tokio::test]
    async fn mig8_preflight_reject_never_drains_old_generation() {
        let dir = tmpdir("mig8-pf-reject");
        let tenant_dir = dir.join("do-t");
        let tomb_dir = dir.join("wf-del");
        let leased = "e5f6".repeat(16);
        let (mut actor, _wal) = launch_actor(
            Arc::new(StubPlacement(PlacementError::Store(std::io::Error::new(
                std::io::ErrorKind::Other,
                "unused",
            )))),
            &dir,
            &tenant_dir,
            &tomb_dir,
            &leased,
        );
        // Serving generation + an unproven digest → preflight must run.
        actor.active = Some(fake_live_gen(&dir, 60_000).await);
        actor.runtime.mark_served();
        actor.preflight_ok_digest = None;
        actor.max_switch_failures = 1;
        let spec_dir = actor.desired_spec.as_ref().unwrap().work_dir.clone();
        std::fs::write(spec_dir.join("config.capnp"), b"(services = [])").unwrap();
        actor.desired_spec.as_mut().unwrap().binary =
            fake_workerd(&dir, "service w: Uncaught Error: top-level boom", 1);
        actor.start_pending_launch(false);
        // MIG-9: the verdict now lands asynchronously via
        // `Ev::PreflightDone` — the call above only DISPATCHED the
        // check (actor not pinned); drive the verdict to see the
        // failure path.
        assert!(
            actor.active.is_some() && actor.draining.is_empty(),
            "dispatch alone must not drain"
        );
        drive_preflight(&mut actor).await;
        assert!(
            actor.active.is_some(),
            "rejected preflight must keep the old generation serving"
        );
        assert!(
            actor.draining.is_empty(),
            "rejected preflight must never drain"
        );
        assert_eq!(actor.runtime.state(), TenantState::SwitchFailed);
        let err = actor.runtime.last_error().unwrap_or_default();
        assert!(err.contains("config-load"), "typed reason: {err}");
        assert!(
            actor.preflight_ok_digest.is_none(),
            "a refused digest must never be cached as proven"
        );
    }

    /// MIG-8: a PASSING preflight reaches the serialized switch —
    /// the live DO generation moves to draining and the digest is
    /// cached as proven (so a retry of the same desired skips the
    /// subprocess entirely).
    #[tokio::test]
    async fn mig8_preflight_pass_then_serialized_drain() {
        let dir = tmpdir("mig8-pf-pass");
        let tenant_dir = dir.join("do-t");
        let tomb_dir = dir.join("wf-del");
        let leased = "e5f7".repeat(16);
        let (mut actor, _wal) = launch_actor(
            Arc::new(StubPlacement(PlacementError::Store(std::io::Error::new(
                std::io::ErrorKind::Other,
                "unused",
            )))),
            &dir,
            &tenant_dir,
            &tomb_dir,
            &leased,
        );
        actor.active = Some(fake_live_gen(&dir, 60_000).await);
        actor.runtime.mark_served();
        actor.preflight_ok_digest = None;
        let spec_dir = actor.desired_spec.as_ref().unwrap().work_dir.clone();
        std::fs::write(spec_dir.join("config.capnp"), b"(services = [])").unwrap();
        actor.desired_spec.as_mut().unwrap().binary = fake_workerd(
            &dir,
            "workerd/server/server.c++:7475: error: No tests found!\nTests failed!",
            1,
        );
        actor.start_pending_launch(false);
        assert!(
            actor.active.is_some(),
            "pre-verdict: old generation still serving"
        );
        drive_preflight(&mut actor).await;
        assert!(
            actor.active.is_none(),
            "passed preflight → old generation moves to draining"
        );
        assert_eq!(actor.draining.len(), 1, "serialized switch drains first");
        assert!(
            actor.do_wait_since.is_some(),
            "serialized switch waits for the drain"
        );
        assert_eq!(
            actor.preflight_ok_digest.as_deref(),
            Some("d"),
            "proven digest cached"
        );
    }

    /// MIG-8: a wedged `workerd test` must fail closed on the caller's
    /// bound — killed inside `preflight_timeout`, the old generation
    /// never drained, and the typed failure recorded. Covers the
    /// "preflight timeout" branch end-to-end (the kill/reap mechanics
    /// themselves are proven in of-config's check tests).
    #[tokio::test]
    async fn mig8_preflight_timeout_fails_closed_without_drain() {
        let dir = tmpdir("mig8-pf-timeout");
        let tenant_dir = dir.join("do-t");
        let tomb_dir = dir.join("wf-del");
        let leased = "e5f8".repeat(16);
        let (mut actor, _wal) = launch_actor(
            Arc::new(StubPlacement(PlacementError::Store(std::io::Error::new(
                std::io::ErrorKind::Other,
                "unused",
            )))),
            &dir,
            &tenant_dir,
            &tomb_dir,
            &leased,
        );
        actor.active = Some(fake_live_gen(&dir, 60_000).await);
        actor.runtime.mark_served();
        actor.preflight_ok_digest = None;
        actor.max_switch_failures = 1;
        actor.preflight_timeout = Duration::from_millis(300);
        let spec_dir = actor.desired_spec.as_ref().unwrap().work_dir.clone();
        std::fs::write(spec_dir.join("config.capnp"), b"(services = [])").unwrap();
        // A `workerd test` that never returns.
        let bin = dir.join("wedged-workerd");
        write_executable_script(&bin, "#!/bin/sh\nsleep 30\n", 0o755);
        actor.desired_spec.as_mut().unwrap().binary = bin;
        let t0 = Instant::now();
        actor.start_pending_launch(false);
        assert!(
            actor.preflight.is_some(),
            "MIG-9: wedged check runs off-actor — dispatch returns instantly"
        );
        drive_preflight(&mut actor).await;
        assert!(
            t0.elapsed() < Duration::from_secs(10),
            "wedged child killed, not awaited to natural exit"
        );
        assert!(actor.active.is_some(), "timeout must not drain");
        assert!(actor.draining.is_empty());
        assert_eq!(actor.runtime.state(), TenantState::SwitchFailed);
        let err = actor.runtime.last_error().unwrap_or_default();
        assert!(err.contains("timeout"), "typed timeout reason: {err}");
    }

    /// MIG-9: the check must never pin the actor task — on a
    /// single-threaded runtime the OLD synchronous call would have
    /// frozen the ONLY worker thread for the whole timeout budget.
    /// Now `start_pending_launch` returns instantly and a peer task
    /// still completes.
    #[tokio::test(flavor = "current_thread")]
    async fn mig9_preflight_does_not_pin_the_actor_task() {
        let dir = tmpdir("mig9-pf-pin");
        let tenant_dir = dir.join("do-t");
        let tomb_dir = dir.join("wf-del");
        let leased = "e5fa".repeat(16);
        let (mut actor, _wal) = launch_actor(
            Arc::new(StubPlacement(PlacementError::Store(std::io::Error::new(
                std::io::ErrorKind::Other,
                "unused",
            )))),
            &dir,
            &tenant_dir,
            &tomb_dir,
            &leased,
        );
        actor.preflight_ok_digest = None;
        actor.preflight_timeout = Duration::from_secs(5);
        let spec_dir = actor.desired_spec.as_ref().unwrap().work_dir.clone();
        std::fs::write(spec_dir.join("config.capnp"), b"(services = [])").unwrap();
        let bin = dir.join("wedged-workerd");
        write_executable_script(&bin, "#!/bin/sh\nsleep 10\n", 0o755);
        actor.desired_spec.as_mut().unwrap().binary = bin;
        let t0 = Instant::now();
        actor.start_pending_launch(false);
        assert!(
            t0.elapsed() < Duration::from_secs(1),
            "dispatch must return instantly on a 1-thread runtime: {:?}",
            t0.elapsed()
        );
        assert!(actor.preflight.is_some(), "preflight ctx registered");
        // A peer task on the same single-threaded runtime still runs —
        // the old synchronous check would have starved it for 10 s.
        let probe = tokio::spawn(async { 42 });
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), probe)
                .await
                .unwrap()
                .unwrap(),
            42,
            "peer task starved — check is still on the actor thread"
        );
        // Cancel so the 10 s child dies now, not at deadline.
        actor.abort_pending();
        drive_preflight(&mut actor).await; // drains the Cancelled ev
    }

    /// MIG-9: stop mid-preflight — `abort_pending` flips the cancel
    /// flag, the check group-kills + reaps the child inside one tick,
    /// and the late `PreflightDone` verdict lands stale (ctx already
    /// taken) without reviving the launch. Proves both the prompt
    /// return and a dead grandchild pid.
    #[tokio::test]
    async fn mig9_stop_during_preflight_reaps_child_group() {
        let dir = tmpdir("mig9-pf-stop");
        let tenant_dir = dir.join("do-t");
        let tomb_dir = dir.join("wf-del");
        let leased = "e5fb".repeat(16);
        let (mut actor, _wal) = launch_actor(
            Arc::new(StubPlacement(PlacementError::Store(std::io::Error::new(
                std::io::ErrorKind::Other,
                "unused",
            )))),
            &dir,
            &tenant_dir,
            &tomb_dir,
            &leased,
        );
        actor.active = Some(fake_live_gen(&dir, 60_000).await);
        actor.runtime.mark_served();
        actor.preflight_ok_digest = None;
        actor.preflight_timeout = Duration::from_secs(30);
        let spec_dir = actor.desired_spec.as_ref().unwrap().work_dir.clone();
        std::fs::write(spec_dir.join("config.capnp"), b"(services = [])").unwrap();
        // Same grandchild-holds-pipes shape as the check tests: the
        // group must die, not just the leader.
        let pidfile = dir.join("child.pid");
        let bin = dir.join("wedged-workerd");
        write_executable_script(
            &bin,
            &format!(
                "#!/bin/sh\nsleep 30 & echo $! > {}; wait\n",
                pidfile.display()
            ),
            0o755,
        );
        actor.desired_spec.as_mut().unwrap().binary = bin;
        actor.start_pending_launch(false);
        assert!(actor.preflight.is_some());
        // Wait for the grandchild to actually spawn.
        let deadline = Instant::now() + Duration::from_secs(10);
        while !pidfile.exists() {
            assert!(Instant::now() < deadline, "child never started");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let t0 = Instant::now();
        actor.begin_drain(false); // the Stop path
        let _ = tokio::time::timeout(Duration::from_secs(10), actor.ev_rx.recv())
            .await
            .expect("cancelled check must still report its verdict");
        assert!(
            t0.elapsed() < Duration::from_secs(10),
            "cancelled check must return promptly, not at the 30 s deadline"
        );
        // The late verdict is stale — ctx already taken by abort_pending.
        assert!(actor.preflight.is_none());
        let pid: i32 = std::fs::read_to_string(&pidfile)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let gone = {
            let mut dead = false;
            for _ in 0..50 {
                let up = std::process::Command::new("kill")
                    .args(["-0", &pid.to_string()])
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                if !up {
                    dead = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            dead
        };
        assert!(gone, "cancelled preflight child pid {pid} must be dead");
        // The stale verdict must not have revived a launch.
        assert!(actor.pending.is_none());
    }

    /// MIG-9: two tenants' slow preflights run CONCURRENTLY on the
    /// blocking pool — both dispatches return before either verdict,
    /// and both verdicts land inside one deadline (serialized would
    /// take 2×).
    #[tokio::test]
    async fn mig9_concurrent_preflights_run_in_parallel() {
        let mk = |tag: &str| {
            let dir = tmpdir(tag);
            let tenant_dir = dir.join("do-t");
            let tomb_dir = dir.join("wf-del");
            let leased = "e5fc".repeat(16);
            let (mut actor, wal) = launch_actor(
                Arc::new(StubPlacement(PlacementError::Store(std::io::Error::new(
                    std::io::ErrorKind::Other,
                    "unused",
                )))),
                &dir,
                &tenant_dir,
                &tomb_dir,
                &leased,
            );
            actor.active = None;
            actor.runtime.mark_served();
            actor.preflight_ok_digest = None;
            actor.max_switch_failures = 1;
            actor.preflight_timeout = Duration::from_secs(2);
            let spec_dir = actor.desired_spec.as_ref().unwrap().work_dir.clone();
            std::fs::write(spec_dir.join("config.capnp"), b"(services = [])").unwrap();
            let bin = dir.join("wedged-workerd");
            write_executable_script(&bin, "#!/bin/sh\nsleep 10\n", 0o755);
            actor.desired_spec.as_mut().unwrap().binary = bin;
            (actor, wal)
        };
        let (mut a, _wa) = mk("mig9-pf-conc-a");
        let (mut b, _wb) = mk("mig9-pf-conc-b");
        let t0 = Instant::now();
        a.start_pending_launch(false);
        b.start_pending_launch(false);
        assert!(a.preflight.is_some() && b.preflight.is_some());
        drive_preflight(&mut a).await;
        drive_preflight(&mut b).await;
        assert!(
            t0.elapsed() < Duration::from_secs(3),
            "2 s + 2 s checks must overlap on the blocking pool: {:?}",
            t0.elapsed()
        );
        let ea = a.runtime.last_error().unwrap_or_default();
        let eb = b.runtime.last_error().unwrap_or_default();
        assert!(
            ea.contains("timeout") && eb.contains("timeout"),
            "{ea} / {eb}"
        );
    }

    #[tokio::test]
    async fn switch_gate_try_hold_cas_never_exceeds_caps() {
        // W4-r3 P0-3: 64 racing holds against a 32-slot ceiling —
        // fetch_update CAS must cap successes at exactly 32 (a
        // load-then-add pair would overshoot).
        let gate = std::sync::Arc::new(SwitchGate::default());
        let mut joins = Vec::new();
        for _ in 0..64 {
            let g = gate.clone();
            joins.push(tokio::spawn(
                async move { g.try_hold(1 << 20, 32, 32 << 20) },
            ));
        }
        let mut ok = 0usize;
        for j in joins {
            ok += j.await.unwrap() as usize;
        }
        assert_eq!(ok, 32, "req ceiling overshot under concurrency");
        assert_eq!(gate.held(), 32);
        // Byte ceiling CAS: 33rd req only fits until bytes run out —
        // bytes=1MiB against a 2MiB cap with 3 racers → exactly 2.
        let gate = SwitchGate::default();
        assert!(gate.try_hold(1 << 20, 8, 2 << 20));
        assert!(gate.try_hold(1 << 20, 8, 2 << 20));
        assert!(!gate.try_hold(1, 8, 2 << 20), "byte ceiling overshot");
        assert_eq!(gate.held(), 2);
        // Releasing one MiB admits a small hold again — but not one
        // that would push bytes back over the cap.
        gate.unhold(1 << 20);
        assert!(gate.try_hold(1, 8, 2 << 20));
        assert!(!gate.try_hold(1 << 20, 8, 2 << 20));
    }

    #[tokio::test]
    async fn switch_gate_clear_reaches_waiters_registered_before_end() {
        // W4-r3 P0-2: `notify_waiters` stores no permit — a waiter
        // must `enable()` its Notified BEFORE checking `active()`.
        // `end()` landing between registration and await MUST still
        // wake it (this is the lost-wake window).
        let gate = SwitchGate::default();
        gate.begin();
        let n = gate.cleared();
        tokio::pin!(n);
        n.as_mut().enable();
        gate.end(); // end AFTER registration but BEFORE the await
        tokio::time::timeout(std::time::Duration::from_millis(200), n)
            .await
            .expect("registered waiter missed the clear");
        // `end()` before the check: `active()` reads false — the
        // caller skips the wait entirely (no stale registration).
        gate.begin();
        gate.end();
        let n2 = gate.cleared();
        tokio::pin!(n2);
        n2.as_mut().enable();
        assert!(!gate.active(), "ended gate must read inactive");
    }

    // ---- MIG-11: same-tenant switch window ----

    /// A spec carrying DO storage → the serialized switch branch.
    fn do_spec(dir: &Path) -> TenantLaunchSpec {
        let mut spec = test_spec(dir);
        spec.do_storage = Some(crate::spec::DoStorageSpec {
            tenant_dir: dir.join("do-t"),
            worker_classes: Default::default(),
            transfer_sources: Default::default(),
        });
        spec
    }

    fn busy_slot(runtime: &TenantRuntime) -> Arc<EndpointSlot> {
        Arc::new(EndpointSlot {
            endpoint: crate::endpoint::WorkerEndpoint::Tcp("127.0.0.1:1".parse().unwrap()),
            regular_in_flight: AtomicUsize::new(0),
            upgraded_in_flight: AtomicUsize::new(0),
            upgraded_close: Arc::new(UpgradedCloseSignal::new()),
            closed: AtomicBool::new(false),
            drain_notify: runtime.drain_notify.clone(),
        })
    }

    /// MIG-11: an IDLE old generation must be SIGTERMed inside
    /// `enter_draining` itself — never deferred to a monitor tick or a
    /// drain_notify that cannot fire (in-flight is already 0). pid is
    /// DEAD_PID: kill(-pgid) → ESRCH, the path is exercised but nothing
    /// real is signalled.
    #[tokio::test]
    async fn enter_draining_sigterms_idle_generation_in_same_turn() {
        let dir = tmpdir("mig11-idle");
        let mut actor = test_actor(SupervisorDeps::default());
        let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
        gen.pid = DEAD_PID;
        let now = Instant::now();
        actor.enter_draining(gen, now, true);
        let g = &actor.draining[0];
        assert!(
            g.sigterm_at.is_some(),
            "idle gen must be SIGTERMed inside enter_draining — not on a monitor tick"
        );
        assert!(g.do_switch, "serialized-switch flag carried");
        assert!(
            g.sigterm_at.unwrap().duration_since(g.entered_at) < Duration::from_secs(1),
            "drain→sigterm must be sub-second"
        );
    }

    /// MIG-11: a BUSY old generation still waits for in-flight → 0
    /// before SIGTERM (drain semantics unchanged).
    #[tokio::test]
    async fn enter_draining_busy_generation_waits_for_idle() {
        let dir = tmpdir("mig11-busy-wait");
        let mut actor = test_actor(SupervisorDeps::default());
        let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
        gen.pid = DEAD_PID;
        let slot = busy_slot(&actor.runtime);
        let guard = slot.acquire().unwrap();
        gen.slots = Arc::new(BTreeMap::from([("w1".to_string(), slot.clone())]));
        actor.enter_draining(gen, Instant::now(), false);
        assert!(
            actor.draining[0].sigterm_at.is_none(),
            "busy gen must NOT be SIGTERMed while in-flight"
        );
        // In-flight 1→0 — the actor's drain_notify wake services the
        // queue; the next service turn signals.
        drop(guard);
        actor.service_draining(Instant::now());
        assert!(
            actor.draining[0].sigterm_at.is_some(),
            "idle-again gen gets SIGTERM on service"
        );
    }

    /// #407: a busy cron slot must hold the drain open exactly like a
    /// busy HTTP slot — closing only `slots` would SIGTERM the old
    /// generation mid-cron-tick (the minute's dedupe key is already
    /// spent, so the work is lost, not retried).
    #[tokio::test]
    async fn enter_draining_busy_cron_generation_waits_for_idle() {
        let dir = tmpdir("mig11-busy-cron-wait");
        let mut actor = test_actor(SupervisorDeps::default());
        // Push the monitor wake out so the wake assertion measures the
        // draining generation alone.
        actor.next_monitor = Instant::now() + Duration::from_secs(3600);
        let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
        gen.pid = DEAD_PID;
        let slot = busy_slot(&actor.runtime);
        let guard = slot.acquire().unwrap();
        gen.cron_slots = Arc::new(BTreeMap::from([("w1".to_string(), slot.clone())]));
        actor.enter_draining(gen, Instant::now(), false);
        assert!(slot.is_closed(), "draining must refuse new cron work");
        assert!(
            slot.acquire().is_none(),
            "closed cron slot must not acquire"
        );
        assert!(
            actor.draining[0].sigterm_at.is_none(),
            "busy cron gen must NOT be SIGTERMed while in-flight"
        );
        assert!(
            actor.next_wake().duration_since(Instant::now()) >= Duration::from_secs(1),
            "busy cron gen must not spin the actor wake"
        );
        drop(guard);
        actor.service_draining(Instant::now());
        assert!(
            actor.draining[0].sigterm_at.is_some(),
            "idle-again gen gets SIGTERM on service"
        );
    }

    /// #407: a busy qconsumer slot must hold the drain open — batches
    /// in flight on the old generation must finish (or hit the drain
    /// deadline) instead of being SIGTERMed mid-batch.
    #[tokio::test]
    async fn enter_draining_busy_qconsumer_generation_waits_for_idle() {
        let dir = tmpdir("mig11-busy-qconsumer-wait");
        let mut actor = test_actor(SupervisorDeps::default());
        actor.next_monitor = Instant::now() + Duration::from_secs(3600);
        let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
        gen.pid = DEAD_PID;
        let slot = busy_slot(&actor.runtime);
        let guard = slot.acquire().unwrap();
        gen.qconsumer_slots = Arc::new(BTreeMap::from([("w1".to_string(), slot.clone())]));
        actor.enter_draining(gen, Instant::now(), false);
        assert!(slot.is_closed(), "draining must refuse new queue work");
        assert!(
            slot.acquire().is_none(),
            "closed qconsumer slot must not acquire"
        );
        assert!(
            actor.draining[0].sigterm_at.is_none(),
            "busy qconsumer gen must NOT be SIGTERMed while in-flight"
        );
        assert!(
            actor.next_wake().duration_since(Instant::now()) >= Duration::from_secs(1),
            "busy qconsumer gen must not spin the actor wake"
        );
        drop(guard);
        actor.service_draining(Instant::now());
        assert!(
            actor.draining[0].sigterm_at.is_some(),
            "idle-again gen gets SIGTERM on service"
        );
    }

    /// #407: a busy wfops slot must hold the drain open — workflow
    /// steps in flight on the old generation must not be interrupted
    /// by a SIGTERM that only looked at HTTP slots.
    #[tokio::test]
    async fn enter_draining_busy_wfops_generation_waits_for_idle() {
        let dir = tmpdir("mig11-busy-wfops-wait");
        let mut actor = test_actor(SupervisorDeps::default());
        actor.next_monitor = Instant::now() + Duration::from_secs(3600);
        let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
        gen.pid = DEAD_PID;
        let slot = busy_slot(&actor.runtime);
        let guard = slot.acquire().unwrap();
        gen.wfops_slots = Arc::new(BTreeMap::from([("w1".to_string(), slot.clone())]));
        actor.enter_draining(gen, Instant::now(), false);
        assert!(slot.is_closed(), "draining must refuse new workflow work");
        assert!(
            slot.acquire().is_none(),
            "closed wfops slot must not acquire"
        );
        assert!(
            actor.draining[0].sigterm_at.is_none(),
            "busy wfops gen must NOT be SIGTERMed while in-flight"
        );
        assert!(
            actor.next_wake().duration_since(Instant::now()) >= Duration::from_secs(1),
            "busy wfops gen must not spin the actor wake"
        );
        drop(guard);
        actor.service_draining(Instant::now());
        assert!(
            actor.draining[0].sigterm_at.is_some(),
            "idle-again gen gets SIGTERM on service"
        );
    }

    /// MIG-11: deadline breach on a still-busy draining generation
    /// escalates to SIGKILL (unchanged drain semantics).
    #[tokio::test]
    async fn draining_deadline_still_escalates_to_sigkill() {
        let dir = tmpdir("mig11-deadline");
        let mut actor = test_actor(SupervisorDeps::default());
        let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
        gen.pid = DEAD_PID;
        let slot = busy_slot(&actor.runtime);
        let _guard = slot.acquire().unwrap();
        gen.slots = Arc::new(BTreeMap::from([("w1".to_string(), slot)]));
        let now = Instant::now();
        actor.enter_draining(gen, now, false);
        assert!(actor.draining[0].sigterm_at.is_none());
        actor.service_draining(now + actor.drain_timeout + Duration::from_secs(1));
        assert!(actor.draining[0].killed, "still-busy at deadline → SIGKILL");
    }

    /// #410: an open WebSocket (upgraded guard) on the old generation
    /// must NOT stretch a serialized DO-switch drain toward
    /// `drain_timeout` (30 s) while held requests 503 at the 10 s
    /// switch hold. The drain force-closes the upgraded session,
    /// SIGTERMs in the same turn, caps its deadline at
    /// `switchHoldMs - doSwitchWaitUntilGraceMs`, and a request held
    /// through the switch resolves to the NEW generation's slot.
    #[tokio::test]
    async fn do_switch_force_closes_upgraded_and_serves_held_request() {
        let dir = tmpdir("410-ws-switch");
        let mut actor = test_actor(SupervisorDeps::default());
        actor.switch_hold_budget = Some(Duration::from_secs(10));
        actor.do_switch_wait_until_grace = Duration::from_secs(2);
        actor.wait_until_grace = Duration::from_secs(30);
        actor.drain_timeout = Duration::from_secs(30);
        let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
        gen.pid = DEAD_PID;
        let slot = busy_slot(&actor.runtime);
        let mut ws_guard = slot.acquire().unwrap();
        ws_guard.mark_upgraded();
        assert!(ws_guard.is_upgraded());
        assert_eq!(slot.regular_in_flight(), 0);
        assert_eq!(slot.upgraded_in_flight(), 1);
        assert_eq!(slot.total_in_flight(), 1);
        gen.slots = Arc::new(BTreeMap::from([("w1".to_string(), slot.clone())]));

        // Serialized switch: gate opens first, a request arriving
        // mid-switch is HELD (not 503'd), then the old gen drains.
        actor.runtime.switch_gate.begin();
        let rt = actor.runtime.clone();
        let held = tokio::spawn(async move {
            rt.resolve_through_switch(0, Duration::from_secs(10), 256, 1 << 20, |rt| {
                rt.endpoint_slot("w1")
            })
            .await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!held.is_finished(), "held request must wait out the switch");

        let now = Instant::now();
        actor.enter_draining(gen, now, true);
        assert!(
            slot.upgraded_force_closed(),
            "do_switch drain must force-close upgraded sessions (1001)"
        );
        let g = &actor.draining[0];
        assert!(g.do_switch);
        assert_eq!(
            g.deadline.duration_since(g.entered_at),
            Duration::from_secs(10) - Duration::from_secs(2),
            "do_switch deadline caps at switchHoldMs - doSwitchWaitUntilGraceMs"
        );
        assert!(
            g.sigterm_at.is_some(),
            "upgraded-only gen must SIGTERM same-turn, not wait out drain_timeout"
        );
        let rendered = crate::metrics::registry().render();
        assert!(
            rendered.contains("of_host_ws_force_closed_total"),
            "force-closed sockets must be counted: {rendered}"
        );

        // New generation installs → gate clears → the held request
        // is served by the new slot, never a 503 timeout.
        actor.runtime.test_install(BTreeMap::from([(
            "w1".to_string(),
            crate::endpoint::WorkerEndpoint::Tcp("127.0.0.1:1".parse().unwrap()),
        )]));
        actor.runtime.switch_gate.end();
        let resolved = tokio::time::timeout(Duration::from_secs(5), held)
            .await
            .expect("held request never resolved")
            .unwrap()
            .expect("held request must not time out into a 503");
        let new_slot = match resolved {
            SwitchResolve::Hit(s) => s,
            SwitchResolve::NotDeclared => panic!("held request must hit, not NotDeclared"),
            SwitchResolve::NoServing => panic!("held request must hit, not NoServing"),
        };
        assert!(
            new_slot.acquire().is_some(),
            "new generation must accept the held request"
        );
    }

    /// #410: the deadline cap is not WebSocket-only — a regular
    /// long-running request on a do_switch generation is
    /// force-killed at `switchHoldMs - doSwitchWaitUntilGraceMs`,
    /// well inside the plain 30 s drain timeout (which a
    /// non-do_switch drain keeps).
    #[tokio::test]
    async fn do_switch_busy_regular_force_killed_at_hold_bound() {
        let dir = tmpdir("410-busy-bound");
        let mut actor = test_actor(SupervisorDeps::default());
        actor.switch_hold_budget = Some(Duration::from_secs(10));
        actor.do_switch_wait_until_grace = Duration::from_secs(2);
        actor.wait_until_grace = Duration::from_secs(30);
        actor.drain_timeout = Duration::from_secs(30);
        let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
        gen.pid = DEAD_PID;
        let slot = busy_slot(&actor.runtime);
        let _guard = slot.acquire().unwrap();
        gen.slots = Arc::new(BTreeMap::from([("w1".to_string(), slot)]));
        let now = Instant::now();
        actor.enter_draining(gen, now, true);
        let g = &actor.draining[0];
        assert_eq!(
            g.deadline.duration_since(g.entered_at),
            Duration::from_secs(8),
            "busy do_switch drain caps at hold - grace, not drain_timeout"
        );
        assert!(g.sigterm_at.is_none(), "regular work still blocks SIGTERM");
        actor.service_draining(now + Duration::from_secs(7));
        assert!(
            !actor.draining[0].killed,
            "inside the bound: still draining"
        );
        actor.service_draining(now + Duration::from_secs(8));
        assert!(
            actor.draining[0].killed,
            "at the bound: force-killed inside the hold window"
        );
    }

    /// #1268: a serialized DO switch whose drain finishes inside its
    /// cap but whose later placement/swap stages push the total past
    /// `switchHoldMs` must still serve a request held from the start of
    /// the window: the gate extends the wait to the separate hard
    /// ceiling (`switchHoldMaxMs`) and install releases it to the NEW
    /// generation instead of timing out into a 503.
    #[tokio::test]
    async fn do_switch_hold_survives_past_switch_hold_budget() {
        let dir = tmpdir("1268-hold-past-budget");
        let mut actor = test_actor(SupervisorDeps::default());
        actor.switch_hold_budget = Some(Duration::from_millis(100));
        actor.switch_hold_hard_budget = Some(Duration::from_secs(5));
        actor.do_switch_wait_until_grace = Duration::ZERO;
        actor.wait_until_grace = Duration::from_secs(30);
        actor.drain_timeout = Duration::from_secs(30);
        let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
        gen.pid = DEAD_PID;
        actor.active = Some(gen);
        actor.runtime.test_install(BTreeMap::from([(
            "w1".to_string(),
            crate::endpoint::WorkerEndpoint::Tcp("127.0.0.1:1".parse().unwrap()),
        )]));

        let spec = Box::new(do_spec(&dir));
        actor.launch_after_preflight(spec.clone(), &spec);
        assert!(
            actor.runtime.switch_gate.active(),
            "serialized switch opens gate"
        );
        let g = &actor.draining[0];
        assert!(
            g.sigterm_at.is_some(),
            "idle old generation drains immediately"
        );
        assert_eq!(
            g.deadline.duration_since(g.entered_at),
            Duration::from_millis(100),
            "drain finishes within its switchHoldMs cap"
        );

        // A request arrives just as the gate closes on the old routes.
        let rt = actor.runtime.clone();
        let held = tokio::spawn(async move {
            rt.resolve_through_switch(0, Duration::from_millis(100), 256, 1 << 20, |rt| {
                rt.endpoint_slot("w1")
            })
            .await
        });

        // Drain completes promptly (inside the cap). Later stages
        // (placement + warm swap/reload) take past switchHoldMs.
        actor.do_wait_since = None;
        actor.on_exited(1);
        assert!(actor.draining.is_empty(), "old generation exited");
        tokio::time::sleep(Duration::from_millis(160)).await;
        assert!(
            !held.is_finished(),
            "held request must wait for the switch past switchHoldMs, not 503"
        );
        let (held_n, rejected_timeout, rejected_capacity) =
            actor.runtime.switch_gate.window_counts();
        assert_eq!(held_n, 1, "request was counted as held");
        assert_eq!(rejected_timeout, 0, "no timeout while switch progresses");
        assert_eq!(rejected_capacity, 0, "no capacity rejection");

        // The new generation installs and releases the held request to
        // its slot (not the closed old generation, not a 503).
        let new_dir = tmpdir("1268-hold-past-budget-new");
        let mut pending = fake_pending_gen(&new_dir).await;
        let new_ep = crate::endpoint::WorkerEndpoint::Tcp("127.0.0.1:1".parse().unwrap());
        pending.endpoints.insert("w1".to_string(), new_ep.clone());
        actor.install_gen(pending, "d");
        assert!(!actor.runtime.switch_gate.active(), "install clears gate");

        let resolved = tokio::time::timeout(Duration::from_secs(2), held)
            .await
            .expect("held request never resolved")
            .unwrap()
            .expect("held request must not time out into a 503");
        let new_slot = match resolved {
            SwitchResolve::Hit(s) => s,
            SwitchResolve::NotDeclared => panic!("held request must hit, not NotDeclared"),
            SwitchResolve::NoServing => panic!("held request must hit, not NoServing"),
        };
        assert_eq!(new_slot.endpoint(), &new_ep, "served by the new generation");
        assert!(new_slot.acquire().is_some());
    }

    /// #1268: the separate hard ceiling bounds a wedged switch — once
    /// it passes, a held waiter returns `Timeout` and the window's
    /// accounting records the rejection rather than holding forever.
    #[tokio::test]
    async fn switch_hold_hard_deadline_times_out_and_counts_reject() {
        let rt = TenantRuntime::new("t");
        rt.switch_gate.begin_switch(Some(Duration::from_millis(60)));
        let t0 = tokio::time::Instant::now();
        let res = rt
            .resolve_through_switch(0, Duration::from_millis(500), 8, 1 << 20, |rt| {
                rt.endpoint_slot("w1")
            })
            .await;
        assert!(
            matches!(res, Err(SwitchHoldReject::Timeout)),
            "hard ceiling expiry must return Timeout"
        );
        assert!(
            t0.elapsed() >= Duration::from_millis(40),
            "waiter must hold to the hard ceiling, not return immediately"
        );
        assert!(
            t0.elapsed() < Duration::from_millis(450),
            "waiter must time out at the gate hard ceiling, not its 500ms request budget"
        );
        let (held, timeout, capacity) = rt.switch_gate.window_counts();
        assert_eq!(held, 1);
        assert_eq!(timeout, 1);
        assert_eq!(capacity, 0);
        rt.switch_gate.end();
    }

    /// #1268: per-window summary captures the same stage durations the
    /// metrics observe plus held/rejected counts for the one-line log.
    #[tokio::test]
    async fn switch_gate_window_summary_records_stages_and_counts() {
        let gate = SwitchGate::default();
        gate.begin_switch(Some(Duration::from_secs(1)));
        assert!(gate.try_hold(0, 8, 1 << 20));
        gate.record_hold();
        gate.record_stage("placement", Duration::from_millis(12));
        let swap_start = Instant::now();
        gate.mark_swap_started(swap_start);
        gate.finish_swap_stage(swap_start + Duration::from_millis(7));
        let summary = gate.take_summary().expect("window summary present");
        assert_eq!(summary.held, 1);
        assert_eq!(summary.rejected_timeout, 0);
        assert_eq!(summary.rejected_capacity, 0);
        assert_eq!(
            summary.stages.get("placement").copied(),
            Some(Duration::from_millis(12))
        );
        assert_eq!(
            summary.stages.get("swap").copied(),
            Some(Duration::from_millis(7))
        );
        assert!(gate.take_summary().is_none(), "summary taken once");
        gate.end();
    }

    /// #410 scope guard: a NON-do_switch drain still waits for an
    /// upgraded session (and never force-closes it) — only the
    /// serialized-switch path trades the socket for the hold budget.
    #[tokio::test]
    async fn non_do_switch_drain_still_waits_for_upgraded() {
        let dir = tmpdir("410-nondo-ws");
        let mut actor = test_actor(SupervisorDeps::default());
        actor.switch_hold_budget = Some(Duration::from_secs(10));
        let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
        gen.pid = DEAD_PID;
        let slot = busy_slot(&actor.runtime);
        let mut ws_guard = slot.acquire().unwrap();
        ws_guard.mark_upgraded();
        gen.slots = Arc::new(BTreeMap::from([("w1".to_string(), slot.clone())]));
        let now = Instant::now();
        actor.enter_draining(gen, now, false);
        assert!(
            !slot.upgraded_force_closed(),
            "plain drains must not force-close upgraded sessions"
        );
        let g = &actor.draining[0];
        assert_eq!(
            g.deadline.duration_since(g.entered_at),
            actor.drain_timeout,
            "plain drains keep the full drain timeout"
        );
        assert!(
            g.sigterm_at.is_none(),
            "plain drain still waits for the upgraded session"
        );
        drop(ws_guard);
        actor.service_draining(Instant::now());
        assert!(
            actor.draining[0].sigterm_at.is_some(),
            "session end idles the plain drain → SIGTERM"
        );
    }

    /// MIG-11: `next_wake` must not leave an idle unsignalled draining
    /// generation asleep until the monitor tick — the backstop wake is
    /// immediate even if a future path skips `enter_draining`'s service.
    #[tokio::test]
    async fn next_wake_immediate_for_idle_unsignalled_draining() {
        let dir = tmpdir("mig11-wake");
        let mut actor = test_actor(SupervisorDeps::default());
        // test_actor starts with next_monitor = now; push it out so the
        // assertion measures the draining wake alone.
        actor.next_monitor = Instant::now() + Duration::from_secs(3600);
        let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
        gen.pid = DEAD_PID;
        // Bypass enter_draining on purpose: push only, no service —
        // models any path that reaches the queue late.
        actor.push_draining(gen, Instant::now(), false);
        let wake = actor.next_wake();
        assert!(
            wake.duration_since(Instant::now()) < Duration::from_secs(1),
            "idle draining gen must wake the actor now, not at the 5s monitor"
        );
    }

    /// Regression: a deadline-SIGKILLed gen has `killed == true` but
    /// `sigterm_at == None`. service_draining skips killed gens, so the
    /// immediate-wake backstop must not fire for it (busy loop).
    #[tokio::test]
    async fn next_wake_not_hot_for_killed_unsignalled_draining() {
        let dir = tmpdir("mig11-wake-killed");
        let mut actor = test_actor(SupervisorDeps::default());
        // test_actor starts with next_monitor = now; push it out so the
        // assertion measures the draining wake alone.
        actor.next_monitor = Instant::now() + Duration::from_secs(3600);
        let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
        gen.pid = DEAD_PID;
        actor.push_draining(gen, Instant::now(), false);
        for d in actor.draining.iter_mut() {
            d.killed = true;
            assert!(d.sigterm_at.is_none());
            // deadline-SIGKILL happens only once the deadline passed
            d.deadline = Instant::now() - Duration::from_secs(1);
        }
        let wake = actor.next_wake();
        assert!(
            wake.duration_since(Instant::now()) >= Duration::from_secs(1),
            "killed draining gen must not cause an immediate wake"
        );
    }

    /// MIG-11: the serialized DO switch path drains through
    /// `enter_draining` — idle old gen SIGTERMed in the same actor turn
    /// — and holds the gate BEFORE the routing maps empty, so a lookup
    /// miss while the gate is active is always "switching", never
    /// "absent" (the invariant the control-plane SWITCHING mapping
    /// relies on).
    #[tokio::test]
    async fn serialized_switch_sigterms_idle_gen_and_gates_routing() {
        let dir = tmpdir("mig11-serial");
        let mut actor = test_actor(SupervisorDeps::default());
        let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
        gen.pid = DEAD_PID;
        actor.active = Some(gen);
        actor.runtime.test_install(BTreeMap::from([(
            "w1".to_string(),
            crate::endpoint::WorkerEndpoint::Tcp("127.0.0.1:1".parse().unwrap()),
        )]));
        let spec = Box::new(do_spec(&dir));
        actor.launch_after_preflight(spec.clone(), &spec);
        assert!(
            actor.runtime.switch_gate.active(),
            "serialized switch must hold the gate"
        );
        assert!(
            actor.runtime.endpoint_slot("w1").is_none(),
            "gate active ⇒ routing empty (SWITCHING invariant)"
        );
        let g = &actor.draining[0];
        assert!(g.do_switch);
        assert!(
            g.sigterm_at.is_some(),
            "idle old gen SIGTERMed in the same turn — not on a monitor tick"
        );
        assert!(actor.do_wait_since.is_some(), "switch wait armed");
    }

    /// #433: a generation switch must publish the new routes BEFORE the
    /// old slot map is closed. The hook runs at that handoff; with the
    /// pre-fix order it resolved against the old (already closed) map —
    /// exactly the `Hit(closed)` that ingress answers with a 503 after
    /// two attempts.
    #[tokio::test]
    async fn install_swaps_routes_before_closing_old_slots() {
        let dir = tmpdir("433-swap");
        let mut actor = test_actor(SupervisorDeps::default());
        let old_ep = crate::endpoint::WorkerEndpoint::Unix(dir.join("old.sock"));
        let new_ep = crate::endpoint::WorkerEndpoint::Unix(dir.join("new.sock"));
        let old_slot = Arc::new(EndpointSlot {
            endpoint: old_ep,
            regular_in_flight: AtomicUsize::new(0),
            upgraded_in_flight: AtomicUsize::new(0),
            upgraded_close: Arc::new(UpgradedCloseSignal::new()),
            closed: AtomicBool::new(false),
            drain_notify: actor.runtime.drain_notify.clone(),
        });
        let old_slots = Arc::new(BTreeMap::from([("w1".to_string(), old_slot.clone())]));
        let mut old = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
        old.pid = DEAD_PID;
        old.slots = old_slots.clone();
        actor.active = Some(old);
        actor.runtime.routing.store(old_slots);
        actor.runtime.set_serving(true);
        actor.runtime.test_set_state(TenantState::Ready);

        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_hook = seen.clone();
        *actor
            .runtime
            .install_swap_hook
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(move |rt: &TenantRuntime| {
            // The ingress hit path at the switch handoff: resolve the
            // route, then acquire the slot. A closed slot here becomes
            // a 503 after the second failed attempt.
            let hit = rt.endpoint_slot("w1").and_then(|slot| {
                slot.acquire().map(|guard| {
                    let ep = slot.endpoint().clone();
                    drop(guard);
                    ep
                })
            });
            seen_hook.lock().unwrap().push(hit);
        }));

        let mut pending = fake_pending_gen(&dir).await;
        pending.endpoints = BTreeMap::from([("w1".to_string(), new_ep.clone())]);
        actor.install_gen(pending, "d");

        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1, "hook runs once at the switch handoff");
        assert_eq!(
            seen[0].as_ref(),
            Some(&new_ep),
            "request at the handoff must be served by the new generation, not a closed old slot"
        );
        assert!(old_slot.is_closed(), "old slots close after the route swap");
        assert_eq!(
            actor
                .runtime
                .endpoint_slot("w1")
                .map(|s| s.endpoint().clone()),
            Some(new_ep),
            "published routing is the new generation"
        );
        assert!(
            actor
                .active
                .as_ref()
                .is_some_and(|g| g.pid == actor.runtime.active_pid()),
            "new generation is active"
        );
    }

    /// MIG-11: a failed serialized-switch launch MUST release the
    /// gate — held waiters resolve into the not-ready surface, never
    /// hang for their full budget.
    #[tokio::test]
    async fn serialized_switch_launch_failure_releases_gate() {
        let dir = tmpdir("mig11-fail");
        let mut actor = test_actor(SupervisorDeps::default());
        let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
        gen.pid = DEAD_PID;
        actor.active = Some(gen);
        actor.runtime.test_install(BTreeMap::from([(
            "w1".to_string(),
            crate::endpoint::WorkerEndpoint::Tcp("127.0.0.1:1".parse().unwrap()),
        )]));
        let spec = Box::new(do_spec(&dir));
        actor.launch_after_preflight(spec.clone(), &spec);
        assert!(actor.runtime.switch_gate.active());
        actor.on_launch_failed(SpawnFailure {
            reason: "ready-timeout",
            detail: None,
        });
        assert!(
            !actor.runtime.switch_gate.active(),
            "launch failure must release the switch gate"
        );
    }

    // ---- #408: the supervisor must never stick in a dead state ----

    /// Register a pending launch the test completes by feeding its
    /// `Ev::Launched` verdict back — the shape of a launch dispatched
    /// before a crash whose result lands after it.
    fn register_pending_launch(actor: &mut Actor, dir: &Path) {
        actor.seq = 41;
        actor.pending = Some(PendingLaunch {
            seq: 41,
            task: tokio::spawn(std::future::pending::<()>()),
            work_dir: dir.to_path_buf(),
            desired_digest: "d".into(),
            leases: vec![],
            prewarm_swap: false,
            child_pid: Arc::new(AtomicU32::new(0)),
        });
    }

    fn drop_pending_task(actor: &mut Actor) {
        if let Some(p) = actor.pending.take() {
            p.task.abort();
        }
    }

    /// Drive an actor with a serving generation into SwitchFailed
    /// through the real bounded switch-failure path (budget 1).
    async fn switch_failed_actor(tag: &str) -> Actor {
        let dir = tmpdir(tag);
        let mut actor = test_actor(SupervisorDeps::default());
        actor.runtime.test_set_state(TenantState::Ready);
        actor.active = Some(fake_live_gen(&dir, wall_now_ms() + 120_000).await);
        actor.max_switch_failures = 1;
        actor.preflight_ok_digest = Some("d".into());
        actor.on_launch_failed(SpawnFailure {
            reason: "ready-timeout",
            detail: None,
        });
        assert_eq!(actor.state, TenantState::SwitchFailed);
        actor
    }

    /// #408: an active-generation crash while latched SwitchFailed
    /// must move the tenant to Crashed so `on_tick` relaunches it —
    /// SwitchFailed alone never retries, so the tenant stayed down.
    #[tokio::test]
    async fn switch_failed_crash_relaunches_on_tick() {
        let mut actor = switch_failed_actor("408-sf-crash").await;
        actor.on_exited(1);
        assert_eq!(
            actor.state,
            TenantState::Crashed,
            "active crash must leave SwitchFailed"
        );
        assert_eq!(actor.runtime.state(), TenantState::Crashed);
        assert!(actor.active.is_none());
        actor.retry_at = Some(Instant::now() - Duration::from_millis(1));
        actor.on_tick();
        assert_eq!(
            actor.state,
            TenantState::Starting,
            "tick must begin the retry"
        );
        assert!(actor.pending.is_some(), "tick must dispatch the relaunch");
        drop_pending_task(&mut actor);
    }

    /// #408: the lease-loss kill of the active generation has the
    /// same SwitchFailed gap as the crash path — it must land in
    /// Crashed with the retry armed, never latched SwitchFailed.
    #[tokio::test]
    async fn switch_failed_lease_loss_relaunches_on_tick() {
        let mut actor = switch_failed_actor("408-sf-lease").await;
        actor.lease_lost_kill_active();
        assert_eq!(
            actor.state,
            TenantState::Crashed,
            "lease-loss kill must leave SwitchFailed"
        );
        assert_eq!(actor.runtime.state(), TenantState::Crashed);
        assert!(actor.active.is_none());
        assert!(actor.retry_at.is_some(), "retry armed");
        actor.retry_at = Some(Instant::now() - Duration::from_millis(1));
        actor.on_tick();
        assert!(actor.pending.is_some(), "tick must dispatch the relaunch");
        drop_pending_task(&mut actor);
    }

    /// A tenant latched SwitchFailed that is then removed (Stop /
    /// Undeploy) must drain to Stopped: `BeginDrain` is legal from
    /// SwitchFailed, the serving generation is reaped, and
    /// `check_stopped` completes the lifecycle (pre-fix the
    /// transition was rejected and the actor looped forever).
    #[tokio::test]
    async fn switch_failed_tenant_drains_to_stopped() {
        let mut actor = switch_failed_actor("sf-drain-stop").await;
        actor.active.as_mut().unwrap().pid = DEAD_PID;
        actor.begin_drain(true);
        assert!(actor.undeploy, "Undeploy intent recorded");
        assert_eq!(
            actor.state,
            TenantState::Draining,
            "SwitchFailed + BeginDrain must enter Draining"
        );
        actor.on_exited(1);
        actor.on_tick();
        assert_eq!(actor.state, TenantState::Stopped);
    }

    /// Serving gen (id 1) + a pending launch in flight; the active
    /// generation then crashes (plain, or tripping the circuit) and
    /// the pending launch completes afterwards. Returns the actor
    /// after the install.
    async fn install_after_active_loss(tag: &str, circuit: bool) -> Actor {
        let old_dir = tmpdir(tag);
        let new_dir = tmpdir(tag);
        let mut actor = test_actor(SupervisorDeps::default());
        actor.runtime.test_set_state(TenantState::Ready);
        actor.active = Some(fake_live_gen(&old_dir, wall_now_ms() + 120_000).await);
        actor.hib_next_eval = Instant::now() + Duration::from_secs(3600);
        register_pending_launch(&mut actor, &new_dir);
        if circuit {
            actor.fail_threshold = 1;
        }
        actor.on_exited(1);
        if circuit {
            assert_eq!(actor.state, TenantState::CircuitOpen);
            assert!(
                actor.cooldown_until.is_some(),
                "circuit trip arms the cooldown"
            );
        } else {
            assert_eq!(actor.state, TenantState::Crashed);
        }
        actor.on_ev(Ev::Launched {
            seq: 41,
            result: Ok(fake_pending_gen(&new_dir).await),
        });
        actor
    }

    fn assert_installed_ready(actor: &Actor) {
        assert_eq!(actor.state, TenantState::Ready);
        assert_eq!(actor.runtime.state(), TenantState::Ready);
        assert!(actor.active.is_some(), "new generation serving");
        assert!(actor.runtime.serving());
        assert!(actor.retry_at.is_none(), "install clears the crash retry");
        assert!(
            actor.cooldown_until.is_none(),
            "install clears the circuit cooldown"
        );
        assert!(
            actor.hib_next_eval <= Instant::now(),
            "install re-arms hibernation evaluation"
        );
    }

    /// A later Apply with new content must dispatch a switch launch
    /// (in Crashed/CircuitOpen an Apply is only recorded).
    fn assert_apply_dispatches(actor: &mut Actor, tag: &str) {
        let dir = tmpdir(tag);
        let mut spec = test_spec(&dir);
        spec.config_digest = "d2".into();
        actor.preflight_ok_digest = Some("d2".into());
        actor.on_apply(spec);
        assert!(
            actor.pending.is_some(),
            "later Apply must dispatch a launch"
        );
        drop_pending_task(actor);
    }

    /// #408: a pending launch completing after the active generation
    /// crashed installs a serving generation — the state must land
    /// Ready (watchdog, hibernation and later Applies all gate on
    /// it), not stay Crashed forever.
    #[tokio::test]
    async fn install_after_crash_lands_ready() {
        let mut actor = install_after_active_loss("408-install-crashed", false).await;
        assert_installed_ready(&actor);
        assert_apply_dispatches(&mut actor, "408-install-crashed-apply");
    }

    /// #408: the CircuitOpen variant — install cleared
    /// `cooldown_until` before the (illegal) Ready transit, so the
    /// tenant stuck in CircuitOpen with no cooldown ever firing.
    /// The install must land Ready instead.
    #[tokio::test]
    async fn install_after_circuit_open_lands_ready() {
        let mut actor = install_after_active_loss("408-install-circuit", true).await;
        assert_installed_ready(&actor);
        assert_apply_dispatches(&mut actor, "408-install-circuit-apply");
    }

    /// #408: a serialized DO switch whose new generation fails
    /// readiness after the old one drained must not report Ready
    /// with nothing serving — it lands in Crashed, which `on_tick`
    /// retries with the same backoff.
    #[tokio::test]
    async fn post_drain_do_switch_failure_reports_crashed_not_ready() {
        let dir = tmpdir("408-postdrain");
        let mut actor = test_actor(SupervisorDeps::default());
        let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
        gen.pid = DEAD_PID;
        actor.active = Some(gen);
        actor.runtime.test_install(BTreeMap::from([(
            "w1".to_string(),
            crate::endpoint::WorkerEndpoint::Tcp("127.0.0.1:1".parse().unwrap()),
        )]));
        let spec = Box::new(do_spec(&dir));
        actor.launch_after_preflight(spec.clone(), &spec);
        assert_eq!(actor.draining.len(), 1, "old generation draining");
        assert!(actor.active.is_none());
        assert_eq!(actor.state, TenantState::Ready);
        // Drain completes; the post-drain launch is now in flight.
        // (`do_wait_since` cleared so `on_exited` does not dispatch
        // that launch itself — the test feeds its verdict directly.)
        actor.do_wait_since = None;
        actor.on_exited(1);
        assert!(actor.draining.is_empty());
        actor.on_launch_failed(SpawnFailure {
            reason: "ready-timeout",
            detail: None,
        });
        assert_eq!(
            actor.state,
            TenantState::Crashed,
            "post-drain failure must not stay Ready with nothing serving"
        );
        assert_eq!(actor.runtime.state(), TenantState::Crashed);
        assert!(actor.active.is_none());
        assert!(actor.retry_at.is_some(), "backoff retry armed");
        assert!(
            !actor.runtime.switch_gate.active(),
            "gate released on failure"
        );
        // The tick retries the launch from Crashed.
        actor.preflight_ok_digest = Some("d".into());
        actor.retry_at = Some(Instant::now() - Duration::from_millis(1));
        actor.on_tick();
        assert!(
            actor.pending.is_some(),
            "on_tick must relaunch after a post-drain failure"
        );
        drop_pending_task(&mut actor);
    }

    /// MIG-11: bounded wait semantics — with an empty map + active
    /// gate the waiter resolves once the gate clears with routes
    /// installed (install lands routes BEFORE ending the gate).
    #[tokio::test]
    async fn resolve_through_switch_waits_and_resolves_after_gate() {
        let rt = TenantRuntime::new("t");
        rt.switch_gate.begin();
        let rt2 = rt.clone();
        let waiter = tokio::spawn(async move {
            rt2.resolve_through_switch(0, Duration::from_secs(5), 8, 1 << 20, |rt| {
                rt.endpoint_slot("w1")
            })
            .await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        rt.test_install(BTreeMap::from([(
            "w1".to_string(),
            crate::endpoint::WorkerEndpoint::Tcp("127.0.0.1:1".parse().unwrap()),
        )]));
        rt.switch_gate.end();
        let res = tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .expect("waiter hung past gate clear")
            .unwrap();
        assert!(
            matches!(res, Ok(SwitchResolve::Hit(_))),
            "resolved to the new slot"
        );
        assert_eq!(rt.switch_gate.held(), 0, "permit released on resolve");
    }

    /// MIG-11: waiters are bounded by `max_reqs` — an excess resolves
    /// `Capacity` immediately (bounded task accumulation, never an
    /// unbounded queue of held futures).
    #[tokio::test]
    async fn resolve_through_switch_caps_waiters() {
        let rt = TenantRuntime::new("t");
        rt.switch_gate.begin();
        let rt2 = rt.clone();
        let held = tokio::spawn(async move {
            rt2.resolve_through_switch(0, Duration::from_secs(5), 1, 1 << 20, |rt| {
                rt.endpoint_slot("w1")
            })
            .await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        let res = rt
            .resolve_through_switch(0, Duration::from_secs(5), 1, 1 << 20, |rt| {
                rt.endpoint_slot("w1")
            })
            .await;
        assert!(
            matches!(res, Err(SwitchHoldReject::Capacity)),
            "second waiter exceeds the 1-permit ceiling"
        );
        rt.switch_gate.end();
        // Gate cleared + still no route AND nothing serving →
        // `NoServing`: the waiter's hold was released and the miss is
        // a retryable not-ready, never a 404.
        let res = held.await.unwrap();
        assert!(matches!(res, Ok(SwitchResolve::NoServing)));
        assert_eq!(rt.switch_gate.held(), 0);
    }

    /// MIG-11: budget expiry resolves `Timeout` — never a hang; and a
    /// miss with the gate INACTIVE returns `Ok(None)` immediately (the
    /// genuine-absence → 404 path).
    #[tokio::test]
    async fn resolve_through_switch_timeout_and_inactive_miss() {
        let rt = TenantRuntime::new("t");
        rt.switch_gate.begin();
        let res = rt
            .resolve_through_switch(0, Duration::from_millis(30), 1, 1 << 20, |rt| {
                rt.endpoint_slot("w1")
            })
            .await;
        assert!(matches!(res, Err(SwitchHoldReject::Timeout)));
        rt.switch_gate.end();
        let res = rt
            .resolve_through_switch(0, Duration::from_secs(5), 1, 1 << 20, |rt| {
                rt.endpoint_slot("w1")
            })
            .await;
        assert!(
            matches!(res, Ok(SwitchResolve::NoServing)),
            "inactive gate + miss + nothing serving → NoServing"
        );
    }

    /// MIG-11-r2: the typed split at the abstraction boundary —
    /// `serving` separates a genuine "never declared" 404
    /// (`NotDeclared`) from a retryable "no generation serving"
    /// (`NoServing`). Before the split both read as `Ok(None)` and
    /// the entry points answered 404 — silently losing cron minutes
    /// on a crashed/launch-failed tenant.
    #[tokio::test]
    async fn resolve_through_switch_no_serving_vs_not_declared() {
        let rt = TenantRuntime::new("t");
        // Deployed tenant, nothing ever installed → NoServing.
        let res = rt
            .resolve_through_switch(0, Duration::from_secs(1), 8, 1 << 20, |rt| {
                rt.endpoint_slot("w1")
            })
            .await;
        assert!(matches!(res, Ok(SwitchResolve::NoServing)));
        // A serving generation that never declared `w2` → NotDeclared.
        rt.test_install(BTreeMap::from([(
            "w1".to_string(),
            crate::endpoint::WorkerEndpoint::Tcp("127.0.0.1:1".parse().unwrap()),
        )]));
        let res = rt
            .resolve_through_switch(0, Duration::from_secs(1), 8, 1 << 20, |rt| {
                rt.endpoint_slot("w2")
            })
            .await;
        assert!(matches!(res, Ok(SwitchResolve::NotDeclared)));
        // Declared worker still hits.
        let res = rt
            .resolve_through_switch(0, Duration::from_secs(1), 8, 1 << 20, |rt| {
                rt.endpoint_slot("w1")
            })
            .await;
        assert!(matches!(res, Ok(SwitchResolve::Hit(_))));
        // And after the serving generation is gone (crash / failed
        // switch) the SAME miss flips back to NoServing — the
        // launch-failure regression this enum exists to catch.
        rt.test_uninstall();
        let res = rt
            .resolve_through_switch(0, Duration::from_secs(1), 8, 1 << 20, |rt| {
                rt.endpoint_slot("w1")
            })
            .await;
        assert!(matches!(res, Ok(SwitchResolve::NoServing)));
    }

    /// MIG-11-r2: a resolved future dropped mid-wait (client
    /// disconnect / task abort) must release its hold slot — the
    /// `HoldPermit` Drop is the only unhold path and it is
    /// cancellation-safe by construction.
    #[tokio::test]
    async fn resolve_through_switch_cancel_releases_hold() {
        let rt = TenantRuntime::new("t");
        rt.switch_gate.begin();
        let rt2 = rt.clone();
        let waiter = tokio::spawn(async move {
            rt2.resolve_through_switch(0, Duration::from_secs(60), 8, 1 << 20, |rt| {
                rt.endpoint_slot("w1")
            })
            .await
        });
        for _ in 0..50 {
            if rt.switch_gate.held() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(rt.switch_gate.held(), 1, "waiter took a hold slot");
        waiter.abort();
        let _ = waiter.await;
        assert_eq!(
            rt.switch_gate.held(),
            0,
            "dropped future must release its hold"
        );
        rt.switch_gate.end();
    }

    /// MIG-11-r2: `Actor::drop` ends the switch gate and clears
    /// `serving` — an abort past the shutdown deadline cannot leave a
    /// permanently-active gate on a runtime the registry may still
    /// hand out.
    #[tokio::test]
    async fn actor_drop_ends_switch_gate_and_clears_serving() {
        let dir = tmpdir("mig11-drop");
        let actor = test_actor(SupervisorDeps::default());
        actor.runtime.test_install(BTreeMap::from([(
            "w1".to_string(),
            crate::endpoint::WorkerEndpoint::Tcp("127.0.0.1:1".parse().unwrap()),
        )]));
        actor.runtime.switch_gate.begin();
        let rt = actor.runtime.clone();
        assert!(rt.switch_gate.active() && rt.serving());
        drop(actor);
        let _ = dir;
        assert!(
            !rt.switch_gate.active(),
            "dropped actor must end the switch gate"
        );
        assert!(!rt.serving(), "dropped actor must clear the serving marker");
    }

    /// MIG-11-r2: `on_launch_failed` writes `serving=false` ONLY when
    /// no generation survives — a failed serialized switch (active
    /// taken at drain) reports no-serving; a failed normal switch
    /// keeps the old generation's marker so misses still split
    /// `NotDeclared` correctly.
    #[tokio::test]
    async fn launch_failed_marks_no_serving_only_without_active() {
        let dir = tmpdir("mig11-noserving");
        let mut actor = test_actor(SupervisorDeps::default());
        // No generation at all (first-launch failure / post-drain
        // serialized switch): the marker drops.
        actor.on_launch_failed(SpawnFailure {
            reason: "ready-timeout",
            detail: None,
        });
        assert!(
            !actor.runtime.serving(),
            "launch failure with no active generation clears serving"
        );
        // A serving generation + failed NORMAL switch: marker stays.
        let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
        gen.pid = DEAD_PID;
        actor.active = Some(gen);
        actor.runtime.test_install(BTreeMap::from([(
            "w1".to_string(),
            crate::endpoint::WorkerEndpoint::Tcp("127.0.0.1:1".parse().unwrap()),
        )]));
        actor.on_launch_failed(SpawnFailure {
            reason: "config-load",
            detail: None,
        });
        assert!(
            actor.runtime.serving(),
            "failed switch keeps the surviving generation's marker"
        );
    }

    // ---- W6-r3 P1: tombstone reclaim waits for lease + restore ----

    /// Authoritative placement that always refuses `acquire` — models
    /// "another cell owns this class". Reclaim must never be reached:
    /// nothing unlinked, tombstones survive, `retire_db` never fires.
    struct FailAcquire;
    impl DoPlacement for FailAcquire {
        fn authoritative(&self) -> bool {
            true
        }
        fn acquire(
            &self,
            _s: &crate::do_placement::PlacementScope,
        ) -> Result<crate::do_placement::PlacementLease, PlacementError> {
            Err(PlacementError::Reserved { until_ms: u64::MAX })
        }
        fn fence(
            &self,
            _s: &crate::do_placement::PlacementScope,
            _e: PlacementEpoch,
        ) -> Result<(), PlacementError> {
            Ok(())
        }
    }

    /// Stage an emptied actor db (`_cf_KV` present, no
    /// `INSTANCE_METADATA` → the reclaim empty-gate passes) plus its
    /// tombstone under `tomb_dir/t/<classKey>/`.
    fn stage_tombstoned(
        tenant_dir: &Path,
        tomb_dir: &Path,
        class_key: &str,
        hex: &str,
    ) -> (PathBuf, PathBuf) {
        let class_dir = tenant_dir.join("w").join(class_key);
        std::fs::create_dir_all(&class_dir).unwrap();
        let db = class_dir.join(format!("{hex}.sqlite"));
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute(
            "CREATE TABLE _cf_KV (key TEXT PRIMARY KEY, value BLOB) WITHOUT ROWID",
            [],
        )
        .unwrap();
        drop(conn);
        let tdir = tomb_dir.join("t").join(class_key);
        std::fs::create_dir_all(&tdir).unwrap();
        let tomb = tdir.join(format!("{hex}.json"));
        std::fs::write(
            &tomb,
            serde_json::json!({
                "tenant": "t",
                "class_key": class_key,
                "hex_id": hex,
                "class_dir": class_dir,
            })
            .to_string(),
        )
        .unwrap();
        (db, tomb)
    }

    /// `retire_db` calls scoped to THIS test's class key — the
    /// global registry is shared across parallel tests, so each test
    /// asserts on ITS OWN unique label (F1: two tests sharing one
    /// class key pollute each other's delta).
    fn retired_total(ck: &str) -> f64 {
        crate::metrics::registry()
            .render()
            .lines()
            .filter(|l| {
                l.starts_with("of_host_do_wal_retired_total")
                    && l.contains(&format!("class=\"{ck}\""))
            })
            .map(|l| l.rsplit(' ').next().unwrap().parse::<f64>().unwrap())
            .sum()
    }

    /// Launch-path ordering: acquire → (restore pass) → wal.start →
    /// RECLAIM → spawn. `start_pending_launch` is driven on a real
    /// Actor with a DO spec; the binary is `/nonexistent`, so spawn
    /// fails AFTER the assertions' window — the filesystem state is
    /// the evidence.
    fn launch_actor(
        placement: Arc<dyn DoPlacement>,
        dir: &Path,
        tenant_dir: &Path,
        tomb_dir: &Path,
        leased_ck: &str,
    ) -> (Actor, Arc<crate::do_wal::DoWalReplicator>) {
        let store: Arc<dyn of_objstore::ObjectStore> = Arc::new(of_objstore::MemoryStore::new());
        let wal = Arc::new(crate::do_wal::DoWalReplicator::new(
            crate::do_wal::WalCfg {
                enabled: true,
                tick_ms: 0,
                max_dbs: 8,
                max_pending_bytes: 1 << 20,
                max_segment_bytes: 1 << 20,
                upload_attempts: 1,
                tick_upload_budget_ms: 500,
                idle_stop_ms: u64::MAX,
                flush_max_ms: 1_000,
                gc_max_per_tick: 64,
                replay_max_bytes: 1 << 30,
                rebaseline_chain_bytes: 1 << 29,
                baseline_backoff_max_ms: 300_000,
            },
            store.clone(),
            dir.join("wal-tmp"),
            Arc::new(|| 0),
        ));
        let deps = SupervisorDeps {
            placement,
            wf_tomb_dir: tomb_dir.to_path_buf(),
            do_snap: Some(Arc::new(DoSnapCtx {
                store,
                placement: Arc::new(crate::do_placement_store::ManifestDoPlacement::new(
                    Arc::new(of_objstore::MemoryStore::new()),
                    "cell-test",
                    60_000,
                    30_000,
                )),
                tmp_root: dir.join("snap-tmp"),
                interval_ms: 60_000,
                jitter_ms: 0,
                departing_max_ms: 60_000,
                xfer_quarantine_ms: 3_600_000,
                departing_retry_base_ms: 1_000,
                departing_retry_cap_ms: 60_000,
                wal: Some(wal.clone()),
            })),
            ..Default::default()
        };
        let mut actor = test_actor(deps);
        let mut spec = *actor.desired_spec.take().unwrap();
        spec.do_storage = Some(crate::spec::DoStorageSpec {
            tenant_dir: tenant_dir.to_path_buf(),
            worker_classes: [("w".to_string(), vec![leased_ck.to_string()])]
                .into_iter()
                .collect(),
            transfer_sources: Default::default(),
        });
        // Skip the `workerd test` subprocess — the digest is marked
        // proven so the launch reaches the DO block deterministically.
        actor.preflight_ok_digest = Some(spec.config_digest.clone());
        actor.desired_spec = Some(Box::new(spec));
        (actor, wal)
    }

    /// Authoritative acquire failure → launch aborts BEFORE reclaim:
    /// the deleted instance's file AND tombstone survive (they belong
    /// to a class another cell owns — unlinking would be cross-cell
    /// destruction), and `retire_db` never fires.
    #[tokio::test]
    async fn w6r3_reclaim_skipped_when_lease_refused() {
        let dir = tmpdir("w6r3-lease-fail");
        let tenant_dir = dir.join("do-t");
        let tomb_dir = dir.join("wf-del");
        // F1: unique class key per test — the metric is global and a
        // sibling test retires under ITS key concurrently.
        let leased = "f1a1".repeat(16);
        let (db, tomb) = stage_tombstoned(&tenant_dir, &tomb_dir, &leased, &"c".repeat(64));
        let pre = retired_total(&leased);
        let (mut actor, _wal) =
            launch_actor(Arc::new(FailAcquire), &dir, &tenant_dir, &tomb_dir, &leased);
        actor.start_pending_launch(false);
        assert!(db.exists(), "unleased class file must survive");
        assert!(tomb.exists(), "unleased class tombstone must survive");
        assert_eq!(
            retired_total(&leased) - pre,
            0.0,
            "retire_db must not fire for unleased classes"
        );
        assert!(actor.pending_do_leases.is_empty());
        assert_eq!(
            actor.runtime.last_error().as_deref(),
            Some("do-placement-unavailable")
        );
    }

    /// Placement stub that grants every acquire and counts them.
    struct GrantAllPlacement(AtomicUsize);
    impl DoPlacement for GrantAllPlacement {
        fn authoritative(&self) -> bool {
            true
        }
        fn acquire(
            &self,
            _s: &crate::do_placement::PlacementScope,
        ) -> Result<crate::do_placement::PlacementLease, PlacementError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(crate::do_placement::PlacementLease {
                epoch: PlacementEpoch(4),
                expires_at_ms: u64::MAX / 2,
            })
        }
        fn fence(
            &self,
            _s: &crate::do_placement::PlacementScope,
            _e: PlacementEpoch,
        ) -> Result<(), PlacementError> {
            Ok(())
        }
        fn claim_writer(
            &self,
            _s: &crate::do_placement::PlacementScope,
            _e: PlacementEpoch,
        ) -> Result<(), PlacementError> {
            Ok(())
        }
    }

    fn departing_flight(pair: (String, String), epoch: u64) -> DepartingSnapFlight {
        DepartingSnapFlight {
            seq: 1,
            pair,
            epoch,
            started_at: Instant::now(),
            task: None,
            stuck_warned: false,
        }
    }

    fn departing_entry(tenant_dir: &Path, worker: &str, key: &str, epoch: u64) -> DepartingPending {
        DepartingPending {
            scope: crate::do_placement::PlacementScope {
                tenant: "t".into(),
                worker: worker.into(),
                class_key: key.into(),
                class_dir: tenant_dir.join(worker).join(key),
            },
            epoch,
            first_failed_ms: wall_now_ms(),
            next_retry_at: Instant::now(),
            attempts: 0,
            exhausted: false,
            is_transfer: false,
            dir_missing: false,
            empty_ok: false,
        }
    }

    /// A class re-declared while its departing `Final` upload is still
    /// running off-actor must not launch: the new writer would mutate
    /// the class dir mid-upload. The launch is held (no acquire, retry
    /// armed) until the flight settles, then proceeds normally.
    #[tokio::test]
    async fn launch_waits_for_departing_flight_on_same_class() {
        let dir = tmpdir("do-departing-flight-gate");
        let tenant_dir = dir.join("do-t");
        let tomb_dir = dir.join("wf-del");
        let leased = "d0f1".repeat(16);
        let placement = Arc::new(GrantAllPlacement(AtomicUsize::new(0)));
        let (mut actor, _wal) =
            launch_actor(placement.clone(), &dir, &tenant_dir, &tomb_dir, &leased);
        actor.departing_snap_in_flight =
            Some(departing_flight(("w".to_string(), leased.clone()), 3));
        actor.start_pending_launch(false);
        assert_eq!(
            placement.0.load(Ordering::SeqCst),
            0,
            "no acquire while the departing upload reads the class dir"
        );
        assert!(actor.pending.is_none(), "launch held");
        assert!(actor.retry_at.is_some(), "retry armed");
        // Flight settled: the next due retry launches.
        actor.departing_snap_in_flight = None;
        actor.retry_at = Some(Instant::now() - Duration::from_millis(1));
        actor.on_tick();
        assert_eq!(placement.0.load(Ordering::SeqCst), 1, "launch proceeds");
    }

    /// The same hold applies when the new spec transfers the class
    /// out of the departing worker's dir (the handoff renames it).
    #[test]
    fn departing_flight_blocks_transfer_from_its_dir() {
        let actor_dir = tmpdir("do-departing-flight-xfer");
        let mut actor = test_actor(SupervisorDeps::default());
        let key = "d0f2".repeat(16);
        actor.departing_snap_in_flight = Some(departing_flight(("w".to_string(), key.clone()), 3));
        let mut spec = crate::spec::DoStorageSpec {
            tenant_dir: actor_dir.clone(),
            worker_classes: [("w2".to_string(), vec![key.clone()])]
                .into_iter()
                .collect(),
            transfer_sources: Default::default(),
        };
        assert_eq!(actor.departing_flight_blocks_launch(&spec), None);
        spec.transfer_sources
            .insert(("w2".to_string(), key.clone()), "w".to_string());
        assert_eq!(
            actor.departing_flight_blocks_launch(&spec),
            Some(("w".to_string(), key))
        );
    }

    /// The flight fold applies a result only to the entry it was
    /// dispatched for, and a stand-down for a re-declared class
    /// defers to the running flight instead of dropping its entry.
    #[tokio::test]
    async fn departing_flight_fold_is_bound_to_its_entry() {
        let dir = tmpdir("do-departing-flight-fold");
        let tenant_dir = dir.join("do-t");
        let tomb_dir = dir.join("wf-del");
        let leased = "d0f3".repeat(16);
        let placement = Arc::new(GrantAllPlacement(AtomicUsize::new(0)));
        // `launch_actor` declares the class under worker "w": it is
        // still desired (re-declared) for the whole test.
        let (mut actor, _wal) = launch_actor(placement, &dir, &tenant_dir, &tomb_dir, &leased);
        let pair = ("w".to_string(), leased.clone());
        actor
            .departing_snap_pending
            .insert(pair.clone(), departing_entry(&tenant_dir, "w", &leased, 7));
        // Stand-down while the flight runs: deferred, entry kept.
        actor.departing_snap_in_flight = Some(departing_flight(pair.clone(), 7));
        let scope = actor.departing_snap_pending[&pair].scope.clone();
        assert!(actor.stand_down_still_desired(&scope));
        assert!(
            actor.departing_snap_pending.contains_key(&pair),
            "entry must survive a stand-down while its flight runs"
        );
        // A result for another epoch never completes this entry.
        actor.departing_snap_in_flight = Some(departing_flight(pair.clone(), 6));
        actor.on_departing_snap_done(1, &pair, Ok(10));
        assert!(actor.departing_snap_in_flight.is_none());
        assert!(
            actor.departing_snap_pending.contains_key(&pair),
            "a stale-epoch result must not complete the current entry"
        );
        // Its own committed result completes the lifecycle even
        // though the class was re-declared meanwhile.
        actor.departing_snap_in_flight = Some(departing_flight(pair.clone(), 7));
        actor.on_departing_snap_done(1, &pair, Ok(10));
        assert!(!actor.departing_snap_pending.contains_key(&pair));
    }

    /// DO failover stage 1: an acquire refused because the lease is
    /// still held by another pod (`Fenced{until_ms}` — the store's
    /// "held by other" verdict) fails the launch CLOSED (no pending
    /// launch, no leases kept) and arms the +5 s retry; once the
    /// retry fires on a later tick the acquire is attempted again
    /// until it succeeds. No circuit-breaker / launch-fail counting.
    #[tokio::test]
    async fn do_failover_held_lease_is_retried_on_later_ticks() {
        struct HeldThenFree(AtomicUsize);
        impl DoPlacement for HeldThenFree {
            fn authoritative(&self) -> bool {
                true
            }
            fn acquire(
                &self,
                _s: &crate::do_placement::PlacementScope,
            ) -> Result<crate::do_placement::PlacementLease, PlacementError> {
                if self.0.fetch_add(1, Ordering::SeqCst) < 2 {
                    return Err(PlacementError::Fenced {
                        current: 3,
                        until_ms: wall_now_ms() + 30_000,
                    });
                }
                Ok(crate::do_placement::PlacementLease {
                    epoch: PlacementEpoch(4),
                    expires_at_ms: u64::MAX / 2,
                })
            }
            fn fence(
                &self,
                _s: &crate::do_placement::PlacementScope,
                _e: PlacementEpoch,
            ) -> Result<(), PlacementError> {
                Ok(())
            }
            fn claim_writer(
                &self,
                _s: &crate::do_placement::PlacementScope,
                _e: PlacementEpoch,
            ) -> Result<(), PlacementError> {
                Ok(())
            }
        }
        let dir = tmpdir("do-failover-held");
        let tenant_dir = dir.join("do-t");
        let tomb_dir = dir.join("wf-del");
        let leased = "e7a1".repeat(16);
        let placement = Arc::new(HeldThenFree(AtomicUsize::new(0)));
        let (mut actor, _wal) =
            launch_actor(placement.clone(), &dir, &tenant_dir, &tomb_dir, &leased);
        actor.start_pending_launch(false);
        assert_eq!(placement.0.load(Ordering::SeqCst), 1);
        assert!(
            actor.pending.is_none(),
            "no launch while held (fail closed)"
        );
        assert!(actor.pending_do_leases.is_empty());
        assert!(actor.retry_at.is_some(), "+5 s retry armed");
        assert!(
            matches!(
                actor.state,
                TenantState::Crashed | TenantState::Starting | TenantState::Ready
            ),
            "state {:?} must be one the tick retries from",
            actor.state
        );
        // Retry not due yet: a tick must not re-acquire.
        actor.on_tick();
        assert_eq!(placement.0.load(Ordering::SeqCst), 1);
        // Due: second attempt, still held, re-armed.
        actor.retry_at = Some(Instant::now() - Duration::from_millis(1));
        actor.on_tick();
        assert_eq!(placement.0.load(Ordering::SeqCst), 2);
        assert!(actor.retry_at.is_some(), "re-armed after second refusal");
        // Due again: the lease is free now, the acquire succeeds.
        actor.retry_at = Some(Instant::now() - Duration::from_millis(1));
        actor.on_tick();
        assert_eq!(placement.0.load(Ordering::SeqCst), 3);
    }

    /// Lease held (authoritative stub acquires) → the launch's
    /// reclaim pass unlinks the emptied instance of the LEASED class
    /// and counts its `retire_db` — while an equal tombstone on a
    /// class the spec does not declare stays fully untouched.
    #[tokio::test]
    async fn w6r3_reclaim_after_lease_restore() {
        let dir = tmpdir("w6r3-lease-ok");
        let tenant_dir = dir.join("do-t");
        let tomb_dir = dir.join("wf-del");
        let leased = "f1b2".repeat(16); // F1: unique per test (global metric)
        let other = "f1c3".repeat(16); // tombstoned but NOT in the spec
        let (db, tomb) = stage_tombstoned(&tenant_dir, &tomb_dir, &leased, &"c".repeat(64));
        let (db2, tomb2) = stage_tombstoned(&tenant_dir, &tomb_dir, &other, &"d".repeat(64));
        let pre = retired_total(&leased);
        let (mut actor, _wal) = launch_actor(
            Arc::new(StubPlacement(PlacementError::Store(std::io::Error::new(
                std::io::ErrorKind::Other,
                "unused",
            )))),
            &dir,
            &tenant_dir,
            &tomb_dir,
            &leased,
        );
        actor.start_pending_launch(false);
        assert!(!db.exists(), "leased emptied instance must be unlinked");
        assert!(!tomb.exists(), "leased tombstone consumed");
        assert!(
            db2.exists() && tomb2.exists(),
            "unleased class tombstone+file must stay untouched"
        );
        assert_eq!(
            retired_total(&leased) - pre,
            1.0,
            "exactly one retire for the reclaimed leased instance"
        );
    }

    // ---- RV-R24: departing-Final GC safety ----

    fn snap_deps(
        dir: &Path,
        store: Arc<dyn of_objstore::ObjectStore>,
        plc: Arc<crate::do_placement_store::ManifestDoPlacement>,
    ) -> SupervisorDeps {
        snap_deps_with_wal(dir, store, plc, None)
    }

    /// `snap_deps` with WAL replication enabled — the snapshot
    /// service drives the replicator's baseline requests, so a
    /// takeover test needs both halves wired exactly as production.
    fn snap_deps_with_wal(
        dir: &Path,
        store: Arc<dyn of_objstore::ObjectStore>,
        plc: Arc<crate::do_placement_store::ManifestDoPlacement>,
        wal: Option<Arc<crate::do_wal::DoWalReplicator>>,
    ) -> SupervisorDeps {
        let mut deps = SupervisorDeps::default();
        deps.placement = plc.clone();
        deps.do_snap = Some(Arc::new(DoSnapCtx {
            store,
            placement: plc,
            tmp_root: dir.join("snap-tmp"),
            interval_ms: 3_600_000,
            jitter_ms: 0,
            departing_max_ms: 60_000,
            xfer_quarantine_ms: 3_600_000,
            departing_retry_base_ms: 10,
            departing_retry_cap_ms: 100,
            wal,
        }));
        deps
    }

    /// Drive one off-actor snapshot flight to landing: await its
    /// `Ev::DoSnapDone` (bounded) and fold it into the actor, the
    /// way the actor loop would. Other events are fed through too.
    async fn flush_do_snap_done(a: &mut Actor) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        loop {
            let ev = tokio::time::timeout_at(deadline, a.ev_rx.recv())
                .await
                .expect("snapshot flight must land within the bound")
                .expect("ev channel open");
            let landing = matches!(ev, Ev::DoSnapDone { .. });
            a.on_ev(ev);
            if landing {
                return;
            }
        }
    }

    /// Drive off-actor departing-`Final` flights to landing: await
    /// each `Ev::DepartingSnapDone` (bounded) and fold it into the
    /// actor, the way the actor loop would. Chained flights (fold
    /// dispatches the next due entry) are driven too.
    async fn flush_departing_snap_done(a: &mut Actor) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        while a.departing_snap_in_flight.is_some() {
            let ev = tokio::time::timeout_at(deadline, a.ev_rx.recv())
                .await
                .expect("departing snapshot flight must land within the bound")
                .expect("ev channel open");
            a.on_ev(ev);
        }
    }

    fn snap_outcome(outcome: &str) -> f64 {
        crate::metrics::registry()
            .render()
            .lines()
            .filter(|l| {
                l.starts_with("of_host_do_snapshots_total")
                    && l.contains(&format!("outcome=\"{outcome}\""))
            })
            .map(|l| l.rsplit(' ').next().unwrap().parse::<f64>().unwrap())
            .sum()
    }

    /// Periodic snapshots must run for a class the scheduler has never
    /// seen — the state of EVERY class right after a host/supervisor
    /// restart (`do_snap_due` starts empty) when WAL replication is off
    /// and so never asks for a baseline. Pre-fix the missing entry read
    /// as "due at u64::MAX": no snapshot was ever taken again, the last
    /// committed one aged for hours, and a later restore rolled the
    /// class back to it.
    #[tokio::test]
    async fn periodic_snapshot_scheduled_for_unseen_class_after_restart() {
        let dir = tmpdir("snap-unseen-class");
        let class_dir = dir.join("do-t").join("w").join("ab".repeat(32));
        std::fs::create_dir_all(&class_dir).unwrap();
        {
            let c = rusqlite::Connection::open(class_dir.join("o1.sqlite")).unwrap();
            c.execute_batch(
                "PRAGMA journal_mode=WAL; CREATE TABLE t(v); INSERT INTO t VALUES (1);",
            )
            .unwrap();
        }
        let store: Arc<dyn of_objstore::ObjectStore> = Arc::new(of_objstore::MemoryStore::new());
        let plc = Arc::new(crate::do_placement_store::ManifestDoPlacement::new(
            store.clone(),
            "cell-test",
            60_000,
            30_000,
        ));
        let scope = crate::do_placement::PlacementScope {
            tenant: "t".into(),
            worker: "w".into(),
            class_key: "ab".repeat(32),
            class_dir: class_dir.clone(),
        };
        let lease = plc.acquire(&scope).unwrap();
        let mut actor = test_actor(snap_deps(&dir, store, plc.clone()));
        assert!(
            actor.do_snap_due.is_empty(),
            "fresh supervisor: empty schedule"
        );
        let mut gen = fake_live_gen(&dir, u64::MAX / 8).await;
        gen.leases = vec![DoLeaseEntry {
            scope: scope.clone(),
            epoch: lease.epoch,
            expires_at_ms: wall_now_ms() + 60_000,
        }];
        actor.active = Some(gen);

        // First tick after "restart": the class is seeded one regular
        // interval out — scheduled, but no stampede of uploads.
        assert!(plc.snapshot_ref(&scope).unwrap().is_none());
        actor.service_do_snapshots();
        let due = *actor
            .do_snap_due
            .get(&scope.class_key)
            .expect("unseen class must be scheduled on its first tick");
        assert!(
            due >= wall_now_ms() + 3_000_000,
            "first due ≈ now + interval"
        );
        assert!(plc.snapshot_ref(&scope).unwrap().is_none());

        // Once the beat arrives, the periodic snapshot is taken under
        // the held epoch (pre-fix: never — the class was not in the
        // map, so it was treated as due at u64::MAX forever).
        actor.do_snap_due.insert(scope.class_key.clone(), 0);
        actor.service_do_snapshots();
        // Issue #422: the snapshot runs off-actor; land its result.
        flush_do_snap_done(&mut actor).await;
        assert!(
            actor.do_snap_in_flight.is_none(),
            "flight slot freed by its own result"
        );
        let first = plc
            .snapshot_ref(&scope)
            .unwrap()
            .expect("periodic snapshot after the first interval");
        assert_eq!(first.epoch, lease.epoch.0);

        // Next beat one interval out — an immediate tick must not
        // hot-loop another upload.
        let due = *actor.do_snap_due.get(&scope.class_key).unwrap();
        assert!(due >= wall_now_ms() + 3_000_000);
        actor.service_do_snapshots();
        assert_eq!(plc.snapshot_ref(&scope).unwrap().unwrap().seq, first.seq);

        actor.do_snap_due.insert(scope.class_key.clone(), 0);
        std::thread::sleep(Duration::from_millis(2));
        actor.service_do_snapshots();
        flush_do_snap_done(&mut actor).await;
        assert!(plc.snapshot_ref(&scope).unwrap().unwrap().seq > first.seq);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Issue #451: a new-epoch DO takeover must commit its first
    /// baseline within one replicator tick. The old epoch's
    /// unsnapshotted WAL chain is unadoptable at the new epoch by
    /// design (I1), so the only bound on the loss window is how fast
    /// the new epoch commits a baseline of its own. `wal.start` sets
    /// the immediate baseline request; the very next snapshot tick
    /// must therefore act on it instead of waiting out the periodic
    /// interval.
    #[test]
    fn new_epoch_takeover_commits_first_baseline_within_one_tick() {
        let dir = tmpdir("wal-new-epoch-one-tick");
        let class_dir = dir.join("do-t").join("w").join("a7".repeat(32));
        std::fs::create_dir_all(&class_dir).unwrap();
        {
            let c = rusqlite::Connection::open(class_dir.join("o1.sqlite")).unwrap();
            c.execute_batch(
                "PRAGMA journal_mode=WAL; CREATE TABLE t(v); INSERT INTO t VALUES (1);",
            )
            .unwrap();
        }
        let store: Arc<dyn of_objstore::ObjectStore> = Arc::new(of_objstore::MemoryStore::new());
        let plc = Arc::new(crate::do_placement_store::ManifestDoPlacement::new(
            store.clone(),
            "cell-test",
            60_000,
            30_000,
        ));
        let wal = Arc::new(crate::do_wal::DoWalReplicator::new(
            crate::do_wal::WalCfg {
                enabled: true,
                tick_ms: 0,
                max_dbs: 8,
                max_pending_bytes: 1 << 20,
                max_segment_bytes: 1 << 20,
                upload_attempts: 1,
                tick_upload_budget_ms: 500,
                idle_stop_ms: u64::MAX,
                flush_max_ms: 1_000,
                gc_max_per_tick: 64,
                replay_max_bytes: 1 << 30,
                rebaseline_chain_bytes: 1 << 29,
                baseline_backoff_max_ms: 300_000,
            },
            store.clone(),
            dir.join("wal-tmp"),
            Arc::new(|| 0),
        ));
        let mut actor = test_actor(snap_deps_with_wal(
            &dir,
            store,
            plc.clone(),
            Some(wal.clone()),
        ));
        let scope = crate::do_placement::PlacementScope {
            tenant: "t".into(),
            worker: "w".into(),
            class_key: "a7".repeat(32),
            class_dir: class_dir.clone(),
        };
        let lease1 = plc.acquire(&scope).unwrap();
        assert_eq!(lease1.epoch.0, 1);
        // Mirror the launch path: acquire, then `wal.start` for the
        // acquired epoch. The generation harness is async-only, but
        // this test stays synchronous so the snapshot service takes
        // its inline fallback: ONE tick must also COMMIT the baseline,
        // not merely dispatch it off-actor.
        wal.start(&scope, lease1.epoch.0, 0);
        let mut gen = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(fake_live_gen(&dir, u64::MAX / 8));
        gen.leases = vec![DoLeaseEntry {
            scope: scope.clone(),
            epoch: lease1.epoch,
            expires_at_ms: wall_now_ms() + 60_000,
        }];
        actor.active = Some(gen);

        // The first epoch commits its own baseline (not the assertion
        // under test — it provides the committed label a takeover
        // restores from).
        actor.service_do_snapshots();
        let base1 = plc
            .snapshot_ref(&scope)
            .unwrap()
            .expect("epoch-1 baseline committed");
        assert_eq!(base1.epoch, 1);
        assert!(
            !wal.take_needs_baseline(&scope.class_key),
            "epoch-1 baseline covers every tracked db"
        );
        // The periodic beat is one interval out; only a takeover
        // request can force the next baseline sooner.
        let periodic_due = *actor.do_snap_due.get(&scope.class_key).unwrap();
        assert!(periodic_due >= wall_now_ms() + 3_000_000);

        // New-epoch takeover: fence the old lease, acquire N+1, and
        // hand the class to the new epoch's tail the way the launch
        // path does. The old epoch's uncommitted tail is never
        // adoptable at the new epoch.
        plc.fence(&scope, lease1.epoch).unwrap();
        let lease2 = plc.acquire(&scope).unwrap();
        assert_eq!(lease2.epoch.0, 2, "takeover must mint a new epoch");
        wal.start(&scope, lease2.epoch.0, base1.seq);
        actor
            .active
            .as_mut()
            .unwrap()
            .leases
            .first_mut()
            .unwrap()
            .epoch = lease2.epoch;

        // ONE replicator tick after the takeover. The immediate
        // request must force this tick to commit a fresh baseline
        // under the new epoch; a regression would leave the periodic
        // beat an hour out and no baseline would be committed here.
        actor.service_do_snapshots();
        assert!(
            actor.do_snap_in_flight.is_none(),
            "synchronous test context commits inline"
        );
        let base2 = plc
            .snapshot_ref(&scope)
            .unwrap()
            .expect("takeover baseline committed within one tick");
        assert_eq!(base2.epoch, 2, "baseline belongs to the new epoch");
        assert!(
            base2.seq >= base1.seq,
            "new baseline must not regress the committed label"
        );
        assert!(
            !wal.take_needs_baseline(&scope.class_key),
            "the takeover baseline covers the new epoch's tail"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Issue #422 regression: a periodic snapshot of a hot ~20 MB
    /// database must not block the supervisor actor. Pre-fix the
    /// backup ran synchronously inside the tick (and, on a writer
    /// committing every 2 ms, effectively forever), stalling lease
    /// renewal past expiry. Now dispatch returns immediately, the
    /// flight runs on `spawn_blocking`, and a lease renewal forced
    /// due right after dispatch still lands while the flight is in
    /// the air; the snapshot then completes via `Ev::DoSnapDone`
    /// (deadline + single-step fallback in `of_sql::do_snap`).
    #[tokio::test]
    async fn periodic_snapshot_hot_writer_does_not_block_actor() {
        let dir = tmpdir("snap-hot-writer");
        let class_dir = dir.join("do-t").join("w").join("cd".repeat(32));
        std::fs::create_dir_all(&class_dir).unwrap();
        let db_path = class_dir.join("o1.sqlite");
        {
            let c = rusqlite::Connection::open(&db_path).unwrap();
            c.busy_timeout(Duration::from_secs(10)).unwrap();
            c.execute_batch(
                "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; \
                 CREATE TABLE t(id INTEGER PRIMARY KEY, v INTEGER, payload BLOB);",
            )
            .unwrap();
            let blob = vec![0x5au8; 4096];
            let tx = c.unchecked_transaction().unwrap();
            for i in 1..=5120 {
                tx.execute("INSERT INTO t VALUES (?, 0, ?)", rusqlite::params![i, blob])
                    .unwrap();
            }
            tx.commit().unwrap();
        }
        // Hot writer on a separate connection, every 2 ms.
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_w = stop.clone();
        let db_w = db_path.clone();
        let writer = std::thread::spawn(move || {
            let c = rusqlite::Connection::open(&db_w).unwrap();
            c.busy_timeout(Duration::from_secs(10)).unwrap();
            let _ = c.execute_batch("PRAGMA synchronous=NORMAL");
            while !stop_w.load(Ordering::Relaxed) {
                let _ = c.execute("UPDATE t SET v = v + 1 WHERE id = 1", []);
                std::thread::sleep(Duration::from_millis(2));
            }
        });
        std::thread::sleep(Duration::from_millis(50));

        let store: Arc<dyn of_objstore::ObjectStore> = Arc::new(of_objstore::MemoryStore::new());
        let plc = Arc::new(crate::do_placement_store::ManifestDoPlacement::new(
            store.clone(),
            "cell-test",
            60_000,
            30_000,
        ));
        let scope = crate::do_placement::PlacementScope {
            tenant: "t".into(),
            worker: "w".into(),
            class_key: "cd".repeat(32),
            class_dir: class_dir.clone(),
        };
        let lease = plc.acquire(&scope).unwrap();
        let mut actor = test_actor(snap_deps(&dir, store, plc.clone()));
        let mut gen = fake_live_gen(&dir, u64::MAX / 8).await;
        let expiry_before = wall_now_ms() + 1_000;
        gen.leases = vec![DoLeaseEntry {
            scope: scope.clone(),
            epoch: lease.epoch,
            expires_at_ms: expiry_before,
        }];
        actor.active = Some(gen);
        actor.do_snap_due.insert(scope.class_key.clone(), 0);

        // Dispatch: returns at once even though the backup cannot
        // finish for seconds (hot writer + backup deadline).
        let t0 = Instant::now();
        actor.service_do_snapshots();
        let dispatch_elapsed = t0.elapsed();
        let flight_in_air = actor.do_snap_in_flight.is_some();

        // Renewal forced due (expiry inside the renew margin)
        // lands while the flight is still running.
        actor.service_do_leases(Instant::now());
        let expiry_after = actor
            .active
            .as_ref()
            .and_then(|g| g.leases.first())
            .map(|l| l.expires_at_ms)
            .unwrap_or(0);

        // Land the flight, then stop the writer before asserting.
        let landed = {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
            let mut ok = false;
            while let Ok(Some(ev)) = tokio::time::timeout_at(deadline, actor.ev_rx.recv()).await {
                let done = matches!(ev, Ev::DoSnapDone { .. });
                actor.on_ev(ev);
                if done {
                    ok = true;
                    break;
                }
            }
            ok
        };
        stop.store(true, Ordering::Relaxed);
        let _ = writer.join();

        assert!(
            dispatch_elapsed < Duration::from_secs(2),
            "snapshot dispatch must not block the actor, took {dispatch_elapsed:?}"
        );
        assert!(flight_in_air, "snapshot must be in flight off-actor");
        assert!(
            expiry_after > expiry_before,
            "lease renewal must happen while the snapshot runs ({expiry_before} -> {expiry_after})"
        );
        assert!(landed, "snapshot flight must land via Ev::DoSnapDone");
        assert!(actor.do_snap_in_flight.is_none());
        let snap = plc
            .snapshot_ref(&scope)
            .unwrap()
            .expect("hot-writer snapshot must commit within its deadline");
        assert_eq!(snap.epoch, lease.epoch.0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Issue #422: a flight running past `DO_SNAP_FLIGHT_TIMEOUT` is
    /// reported once but never reaped. The blocking upload cannot be
    /// cancelled and may still commit, so freeing the slot (and
    /// rolling the WAL label back) on a timer would desync the label
    /// from a committed baseline. Only the flight's own result frees
    /// the slot.
    #[tokio::test]
    async fn stuck_do_snap_flight_is_reported_not_reaped() {
        let mut actor = test_actor(SupervisorDeps::default());
        let Some(started_at) =
            Instant::now().checked_sub(DO_SNAP_FLIGHT_TIMEOUT + Duration::from_secs(1))
        else {
            return; // monotonic clock too young to backdate
        };
        actor.do_snap_seq = 7;
        actor.do_snap_in_flight = Some(DoSnapFlight {
            seq: 7,
            class_key: "k".into(),
            started_at,
            task: None,
            stuck_warned: false,
        });
        let stuck_pre = snap_outcome("stuck");
        actor.warn_stuck_do_snap_flight();
        actor.warn_stuck_do_snap_flight();
        let f = actor
            .do_snap_in_flight
            .as_ref()
            .expect("a stuck flight keeps its slot");
        assert!(f.stuck_warned, "stuck flight is flagged");
        assert_eq!(
            snap_outcome("stuck"),
            stuck_pre + 1.0,
            "stuck flight is reported exactly once"
        );
        // A result for another flight does not free the slot.
        actor.on_do_snap_done(6, "k", Err("superseded".into()));
        assert!(actor.do_snap_in_flight.is_some());
        // The flight's own (late) result does.
        actor.on_do_snap_done(7, "k", Err("late failure".into()));
        assert!(actor.do_snap_in_flight.is_none());
    }

    /// A worker removed from the spec whose class still has a pending
    /// `Final` must keep its WHOLE storage dir — the source is the
    /// only remaining copy until the baseline lands. Covers both
    /// detection paths (in-memory pending entry; on-disk marker
    /// re-seed) and the post-commit reap.
    #[tokio::test]
    async fn sweep_keeps_removed_worker_dir_while_final_pending() {
        let dir = tmpdir("sweep-pending-final");
        let tenant_dir = dir.join("do-t");
        let key = "e7".repeat(32);
        let wdir = tenant_dir.join("w1");
        let class_dir = wdir.join(&key);
        std::fs::create_dir_all(&class_dir).unwrap();
        std::fs::write(class_dir.join("payload.bin"), b"sqlite-payload").unwrap();
        // A stale sibling class dir sharing the worker dir — the
        // pending class pins the whole dir (fail closed); it is
        // reclaimed together once nothing is pending.
        let decoy = wdir.join("f8".repeat(32));
        std::fs::create_dir_all(&decoy).unwrap();
        std::fs::write(decoy.join("stale.bin"), b"stale").unwrap();

        let store: Arc<dyn of_objstore::ObjectStore> = Arc::new(of_objstore::MemoryStore::new());
        let plc = Arc::new(crate::do_placement_store::ManifestDoPlacement::new(
            store.clone(),
            "cell-test",
            60_000,
            30_000,
        ));
        let mut actor = test_actor(snap_deps(&dir, store, plc.clone()));
        // Live gen has NO worker endpoints — w1 reads as "removed".
        actor.active = Some(fake_live_gen(&dir, u64::MAX / 2).await);
        actor.do_tenant_dir = Some(tenant_dir.clone());
        // RV-R53: the sweep's destructive path is tombstone-gated —
        // grant the worker tombstone so the pending-Final protection
        // (not the retention gate) is what each assertion exercises.
        actor
            .do_deletions
            .entry("w1".to_string())
            .or_default()
            .insert(String::new());

        let scope = crate::do_placement::PlacementScope {
            tenant: "t".into(),
            worker: "w1".into(),
            class_key: key.clone(),
            class_dir: class_dir.clone(),
        };
        let pair = ("w1".to_string(), key.clone());
        // Real held lease at epoch 1 — the retry path commits on it.
        let lease = plc.acquire(&scope).unwrap();
        assert_eq!(lease.epoch.0, 1);

        // (a) in-memory pending only — no marker yet (pre-marker-crash
        // window): the map alone must already protect the dir.
        actor.departing_snap_pending.insert(
            pair.clone(),
            DepartingPending {
                scope: scope.clone(),
                epoch: 1,
                first_failed_ms: wall_now_ms(),
                next_retry_at: Instant::now(),
                attempts: 0,
                exhausted: false,
                is_transfer: true,
                dir_missing: false,
                empty_ok: false,
            },
        );
        actor.held_departing.push(DoLeaseEntry {
            scope: scope.clone(),
            epoch: PlacementEpoch(1),
            expires_at_ms: u64::MAX / 2,
        });
        actor.maybe_sweep_do_dirs();
        assert!(
            class_dir.join("payload.bin").exists(),
            "RV-R24: pending-final class dir must survive worker removal"
        );
        assert!(decoy.join("stale.bin").exists(), "whole worker dir kept");
        assert!(actor.departing_snap_pending.contains_key(&pair));

        // (b) marker-file path: drop the in-memory entry, write the
        // marker — the sweep must re-seed the retry AND still keep
        // the dir (restart recovery contract).
        actor.departing_snap_pending.clear();
        let marker = wdir.join(format!("{key}{FINAL_PENDING_SUFFIX}"));
        std::fs::write(&marker, "1 transfer").unwrap();
        actor.maybe_sweep_do_dirs();
        assert!(
            actor.departing_snap_pending.contains_key(&pair),
            "marker on a removed worker must re-seed the pending retry"
        );
        assert!(class_dir.join("payload.bin").exists());
        assert!(marker.exists());

        // Final commits → pending clears → the NEXT sweep reaps the
        // whole worker dir (the delete lifecycle resumes) — but only
        // once a signed tombstone exists (RV-R53: undeploy ≠ removed
        // from spec). Without it the dir is retained.
        actor.service_departing_snapshots();
        flush_departing_snap_done(&mut actor).await;
        assert!(!actor.departing_snap_pending.contains_key(&pair));
        assert!(!marker.exists(), "marker cleared on commit");
        assert!(actor.held_departing.is_empty(), "held lease released");
        let rec = plc.record(&scope).unwrap().unwrap();
        assert_eq!(
            rec.snapshot.as_ref().map(|s| s.kind),
            Some(crate::do_placement_store::SnapKind::Final)
        );
        assert!(rec.holder.is_empty(), "lease fenced after commit");
        actor.maybe_sweep_do_dirs();
        assert!(
            !wdir.exists(),
            "worker dir reaped once nothing is pending (tombstoned)"
        );
    }

    /// A pending `Final` whose source dir VANISHED is a data-loss
    /// event, not a completed lifecycle — the entry and the HELD
    /// lease stay (fail closed) so no acquirer can fence into a
    /// missing baseline; a restored dir resumes the retry path.
    #[tokio::test]
    async fn departing_final_missing_dir_holds_lease_fail_closed() {
        let dir = tmpdir("departing-dir-missing");
        let tenant_dir = dir.join("do-t");
        let key = "a9".repeat(32);
        let wdir = tenant_dir.join("w1");
        let class_dir = wdir.join(&key);
        // class_dir intentionally absent.

        let store: Arc<dyn of_objstore::ObjectStore> = Arc::new(of_objstore::MemoryStore::new());
        let plc = Arc::new(crate::do_placement_store::ManifestDoPlacement::new(
            store.clone(),
            "cell-test",
            60_000,
            30_000,
        ));
        let mut actor = test_actor(snap_deps(&dir, store, plc.clone()));
        actor.active = Some(fake_live_gen(&dir, u64::MAX / 2).await);
        actor.do_tenant_dir = Some(tenant_dir.clone());

        let scope = crate::do_placement::PlacementScope {
            tenant: "t".into(),
            worker: "w1".into(),
            class_key: key.clone(),
            class_dir: class_dir.clone(),
        };
        let pair = ("w1".to_string(), key.clone());
        plc.acquire(&scope).unwrap();
        actor.departing_snap_pending.insert(
            pair.clone(),
            DepartingPending {
                scope: scope.clone(),
                epoch: 1,
                first_failed_ms: wall_now_ms(),
                next_retry_at: Instant::now(),
                attempts: 0,
                exhausted: false,
                is_transfer: true,
                dir_missing: false,
                empty_ok: false,
            },
        );
        actor.held_departing.push(DoLeaseEntry {
            scope: scope.clone(),
            epoch: PlacementEpoch(1),
            expires_at_ms: u64::MAX / 2,
        });
        let missing_pre = snap_outcome("final-dir-missing");

        actor.service_departing_snapshots();
        // Fail closed: NOTHING released — pending kept, lease kept.
        assert!(actor.departing_snap_pending.contains_key(&pair));
        assert!(actor.departing_snap_pending[&pair].dir_missing);
        assert_eq!(actor.held_departing.len(), 1);
        let rec = plc.record(&scope).unwrap().unwrap();
        assert_eq!(
            rec.holder, "cell-test",
            "held lease must NOT be released on missing dir"
        );
        assert!(snap_outcome("final-dir-missing") > missing_pre);

        // Repeat pass: still held — the latch logs once and nothing
        // creeps toward release.
        actor.service_departing_snapshots();
        assert!(actor.departing_snap_pending.contains_key(&pair));
        assert_eq!(actor.held_departing.len(), 1);

        // Operator restores the dir → the normal retry resumes and
        // commits; pending and the held lease leave together.
        std::fs::create_dir_all(&class_dir).unwrap();
        std::fs::write(class_dir.join("payload.bin"), b"restored").unwrap();
        actor.service_departing_snapshots();
        flush_departing_snap_done(&mut actor).await;
        assert!(!actor.departing_snap_pending.contains_key(&pair));
        assert!(actor.held_departing.is_empty());
        let rec = plc.record(&scope).unwrap().unwrap();
        assert_eq!(
            rec.snapshot.as_ref().map(|s| s.kind),
            Some(crate::do_placement_store::SnapKind::Final)
        );
    }

    /// Issue #1019: `final_snapshot_departing` must NOT upload
    /// inline on the actor. It registers a due pending entry,
    /// writes the marker, and holds the lease; the upload lands
    /// off-actor and the fold (pending removal, marker clear,
    /// lease release) happens only when the flight result is
    /// folded back — never during the classification call itself.
    #[tokio::test]
    async fn departing_final_runs_off_actor_and_folds_on_result() {
        let dir = tmpdir("departing-off-actor");
        let tenant_dir = dir.join("do-t");
        let key = "c3".repeat(32);
        let wdir = tenant_dir.join("w1");
        let class_dir = wdir.join(&key);
        std::fs::create_dir_all(&class_dir).unwrap();
        std::fs::write(class_dir.join("payload.bin"), b"sqlite-payload").unwrap();

        let store: Arc<dyn of_objstore::ObjectStore> = Arc::new(of_objstore::MemoryStore::new());
        let plc = Arc::new(crate::do_placement_store::ManifestDoPlacement::new(
            store.clone(),
            "cell-test",
            60_000,
            30_000,
        ));
        let scope = crate::do_placement::PlacementScope {
            tenant: "t".into(),
            worker: "w1".into(),
            class_key: key.clone(),
            class_dir: class_dir.clone(),
        };
        let lease = plc.acquire(&scope).unwrap();
        let entry = DoLeaseEntry {
            scope: scope.clone(),
            epoch: lease.epoch,
            expires_at_ms: wall_now_ms() + 60_000,
        };
        let mut actor = test_actor(snap_deps(&dir, store, plc.clone()));
        // Desired spec declares no DO classes: w1's class departs.
        let pair = ("w1".to_string(), key.clone());
        let marker = wdir.join(format!("{key}{FINAL_PENDING_SUFFIX}"));

        let hold = actor.final_snapshot_departing(&[entry]);
        assert_eq!(hold.len(), 1, "departing lease stays held");
        actor.held_departing.extend(hold);
        assert!(
            actor.departing_snap_pending.contains_key(&pair),
            "classification registers the pending entry instead of uploading"
        );
        assert!(marker.exists(), "marker written at classification");
        assert!(
            actor.departing_snap_in_flight.is_none(),
            "no flight before the service pass"
        );

        actor.service_departing_snapshots();
        assert!(
            actor.departing_snap_in_flight.is_some(),
            "service pass dispatches the off-actor flight"
        );
        // The fold has not happened: pending + held lease intact.
        assert!(actor.departing_snap_pending.contains_key(&pair));
        assert_eq!(actor.held_departing.len(), 1);

        flush_departing_snap_done(&mut actor).await;
        assert!(!actor.departing_snap_pending.contains_key(&pair));
        assert!(!marker.exists(), "marker cleared by the fold");
        assert!(
            actor.held_departing.is_empty(),
            "held lease released by the fold"
        );
        let rec = plc.record(&scope).unwrap().unwrap();
        assert_eq!(
            rec.snapshot.as_ref().map(|s| s.kind),
            Some(crate::do_placement_store::SnapKind::Final)
        );
        assert!(rec.holder.is_empty(), "lease fenced after commit");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Issue #1019: a departing class whose dir never existed (no
    /// baseline to clobber) still commits the honest 0-file
    /// `Final` — via the staged-empty off-actor upload — instead
    /// of latching the vanished-dir fail-closed state.
    #[tokio::test]
    async fn departing_final_empty_dir_commits_empty_final_off_actor() {
        let dir = tmpdir("departing-off-actor-empty");
        let tenant_dir = dir.join("do-t");
        let key = "d4".repeat(32);
        let class_dir = tenant_dir.join("w1").join(&key);
        // class_dir intentionally absent.

        let store: Arc<dyn of_objstore::ObjectStore> = Arc::new(of_objstore::MemoryStore::new());
        let plc = Arc::new(crate::do_placement_store::ManifestDoPlacement::new(
            store.clone(),
            "cell-test",
            60_000,
            30_000,
        ));
        let scope = crate::do_placement::PlacementScope {
            tenant: "t".into(),
            worker: "w1".into(),
            class_key: key.clone(),
            class_dir: class_dir.clone(),
        };
        let lease = plc.acquire(&scope).unwrap();
        let entry = DoLeaseEntry {
            scope: scope.clone(),
            epoch: lease.epoch,
            expires_at_ms: wall_now_ms() + 60_000,
        };
        let mut actor = test_actor(snap_deps(&dir, store, plc.clone()));

        let hold = actor.final_snapshot_departing(&[entry]);
        assert_eq!(hold.len(), 1);
        actor.held_departing.extend(hold);
        actor.service_departing_snapshots();
        flush_departing_snap_done(&mut actor).await;

        let rec = plc.record(&scope).unwrap().unwrap();
        assert_eq!(
            rec.snapshot.as_ref().map(|s| s.kind),
            Some(crate::do_placement_store::SnapKind::Final),
            "missing dir with no baseline commits an empty Final"
        );
        assert!(actor.held_departing.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #409/#432: a `.final-snap-pending` marker left by a Stop
    /// episode must stand down after a restart when the class is STILL
    /// in the desired spec (same worker): no `Final` upload from the
    /// now-live class dir, and no lease release for the still-desired
    /// class. Sequence per the issue: sweep, then `install_gen`, then
    /// `service_departing_snapshots`.
    #[tokio::test]
    async fn departing_final_stands_down_for_still_desired_class_after_restart() {
        let dir = tmpdir("departing-still-desired");
        let tenant_dir = dir.join("do-t");
        let key = "b7".repeat(32);
        let wdir = tenant_dir.join("w1");
        let class_dir = wdir.join(&key);
        std::fs::create_dir_all(&class_dir).unwrap();
        std::fs::write(class_dir.join("payload.bin"), b"sqlite-payload").unwrap();
        let marker = wdir.join(format!("{key}{FINAL_PENDING_SUFFIX}"));
        std::fs::write(&marker, "1 transfer").unwrap();

        let store: Arc<dyn of_objstore::ObjectStore> = Arc::new(of_objstore::MemoryStore::new());
        let plc = Arc::new(crate::do_placement_store::ManifestDoPlacement::new(
            store.clone(),
            "cell-test",
            60_000,
            30_000,
        ));
        let scope = crate::do_placement::PlacementScope {
            tenant: "t".into(),
            worker: "w1".into(),
            class_key: key.clone(),
            class_dir: class_dir.clone(),
        };
        let lease = plc.acquire(&scope).unwrap();
        assert_eq!(lease.epoch.0, 1);
        let entry = DoLeaseEntry {
            scope: scope.clone(),
            epoch: lease.epoch,
            expires_at_ms: wall_now_ms() + 60_000,
        };

        let mut actor = test_actor(snap_deps(&dir, store, plc.clone()));
        actor.do_tenant_dir = Some(tenant_dir.clone());
        // The post-restart desired still declares the class under the
        // SAME worker.
        let mut desired = test_spec(&dir);
        desired.do_storage = Some(crate::spec::DoStorageSpec {
            tenant_dir: tenant_dir.clone(),
            worker_classes: BTreeMap::from([("w1".to_string(), vec![key.clone()])]),
            transfer_sources: Default::default(),
        });
        actor.desired_spec = Some(Box::new(desired.clone()));
        actor.held_departing.push(entry.clone());
        // A prior serving generation so the sweep's live-worker
        // branch sees the marker at all.
        let mut old = fake_live_gen(&dir, wall_now_ms() + 60_000).await;
        old.pid = DEAD_PID;
        old.spec.worker_endpoints.insert(
            "w1".to_string(),
            crate::endpoint::WorkerEndpoint::Tcp("127.0.0.1:1".parse().unwrap()),
        );
        actor.active = Some(old);
        actor.maybe_sweep_do_dirs();
        let pair = ("w1".to_string(), key.clone());
        assert!(
            !actor.departing_snap_pending.contains_key(&pair),
            "the sweep must not seed a departing-Final retry for a still-desired class"
        );
        assert!(!marker.exists(), "the sweep clears the stale marker");
        assert!(
            plc.snapshot_ref(&scope).unwrap().is_none(),
            "no Final upload may happen before the restart finishes"
        );

        // The new generation installs, still owning the class.
        let mut gen = fake_pending_gen(&dir).await;
        gen.leases = vec![entry];
        gen.spec = Box::new(desired);
        actor.install_gen(gen, "d");
        assert!(actor.active.is_some(), "new generation installed");

        actor.service_departing_snapshots();
        assert!(
            !actor.departing_snap_pending.contains_key(&pair),
            "stale departing entry must stand down for a still-desired class"
        );
        assert!(!marker.exists(), "the stale marker stays cleared");
        // The scope-level absence is the witness that no retry landed.
        // `of_host_do_snapshots_total` is process-global and other tests
        // in this binary commit departing retries for the same tenant,
        // so a before/after counter delta here races them.
        assert!(
            plc.snapshot_ref(&scope).unwrap().is_none(),
            "no Final snapshot may be uploaded for a still-desired class"
        );
        assert!(
            actor.held_departing.is_empty(),
            "held copy dropped without fencing the live lease"
        );
        let rec = plc.record(&scope).unwrap().unwrap();
        assert_eq!(rec.holder, "cell-test", "lease must not be released");
        assert_eq!(rec.epoch, 1, "lease epoch must be untouched");
        if let Some(g) = actor.active.take() {
            g.watcher.abort();
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #432: a retry entry that was already re-seeded (the marker was
    /// seen before the restarted desired spec landed) must stand down
    /// on the service pass itself — not only in the sweep. No `Final`
    /// from the live class dir, no lease release, no held copy.
    #[tokio::test]
    async fn departing_service_stands_down_for_still_desired_class() {
        let dir = tmpdir("departing-service-still-desired");
        let tenant_dir = dir.join("do-t");
        let key = "e4".repeat(32);
        let wdir = tenant_dir.join("w1");
        let class_dir = wdir.join(&key);
        std::fs::create_dir_all(&class_dir).unwrap();
        std::fs::write(class_dir.join("payload.bin"), b"sqlite-payload").unwrap();
        let marker = wdir.join(format!("{key}{FINAL_PENDING_SUFFIX}"));
        std::fs::write(&marker, "1 transfer").unwrap();

        let store: Arc<dyn of_objstore::ObjectStore> = Arc::new(of_objstore::MemoryStore::new());
        let plc = Arc::new(crate::do_placement_store::ManifestDoPlacement::new(
            store.clone(),
            "cell-test",
            60_000,
            30_000,
        ));
        let scope = crate::do_placement::PlacementScope {
            tenant: "t".into(),
            worker: "w1".into(),
            class_key: key.clone(),
            class_dir: class_dir.clone(),
        };
        let lease = plc.acquire(&scope).unwrap();

        let mut actor = test_actor(snap_deps(&dir, store, plc.clone()));
        actor.do_tenant_dir = Some(tenant_dir.clone());
        let mut desired = test_spec(&dir);
        desired.do_storage = Some(crate::spec::DoStorageSpec {
            tenant_dir: tenant_dir.clone(),
            worker_classes: BTreeMap::from([("w1".to_string(), vec![key.clone()])]),
            transfer_sources: Default::default(),
        });
        actor.desired_spec = Some(Box::new(desired));
        let pair = ("w1".to_string(), key.clone());
        actor.departing_snap_pending.insert(
            pair.clone(),
            DepartingPending {
                scope: scope.clone(),
                epoch: lease.epoch.0,
                first_failed_ms: wall_now_ms(),
                next_retry_at: Instant::now(),
                attempts: 0,
                exhausted: false,
                is_transfer: true,
                dir_missing: false,
                empty_ok: false,
            },
        );
        actor.held_departing.push(DoLeaseEntry {
            scope: scope.clone(),
            epoch: lease.epoch,
            expires_at_ms: wall_now_ms() + 60_000,
        });

        let superseded_pre = snap_outcome("final-superseded");
        actor.service_departing_snapshots();
        assert!(
            !actor.departing_snap_pending.contains_key(&pair),
            "still-desired class must stand down on the service pass"
        );
        assert!(!marker.exists(), "stand-down clears the stale marker");
        assert!(actor.held_departing.is_empty(), "held copy dropped");
        assert!(
            snap_outcome("final-superseded") > superseded_pre,
            "a final-superseded outcome must be recorded"
        );
        assert!(
            plc.snapshot_ref(&scope).unwrap().is_none(),
            "no Final snapshot may be uploaded for a still-desired class"
        );
        let rec = plc.record(&scope).unwrap().unwrap();
        assert_eq!(rec.holder, "cell-test", "live lease must not be released");
        assert_eq!(rec.epoch, lease.epoch.0, "lease epoch must be untouched");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #432: the SWEEP itself must clear `.final-snap-pending` markers
    /// for classes the current desired spec still declares under the
    /// same worker — they are stale Stop-episode leftovers, not a
    /// departing lifecycle. No retry entry may be seeded for them, so
    /// a `Final` can never be uploaded from the live class dir (which
    /// would fence later WAL adoption) and a marker whose source dir
    /// is already gone cannot linger across restarts forever. A marker
    /// for a class that really left the spec still re-seeds its retry.
    #[tokio::test]
    async fn sweep_clears_stale_final_pending_for_still_desired_class() {
        let dir = tmpdir("sweep-stale-marker-desired");
        let tenant_dir = dir.join("do-t");
        let wdir = tenant_dir.join("w1");
        let desired_key = "d1".repeat(32);
        let desired_no_dir_key = "d2".repeat(32);
        let departing_key = "d3".repeat(32);
        let desired_dir = wdir.join(&desired_key);
        let departing_dir = wdir.join(&departing_key);
        std::fs::create_dir_all(&desired_dir).unwrap();
        std::fs::write(desired_dir.join("payload.bin"), b"sqlite-payload").unwrap();
        std::fs::create_dir_all(&departing_dir).unwrap();
        std::fs::write(departing_dir.join("payload.bin"), b"sqlite-payload").unwrap();
        let desired_marker = wdir.join(format!("{desired_key}{FINAL_PENDING_SUFFIX}"));
        let no_dir_marker = wdir.join(format!("{desired_no_dir_key}{FINAL_PENDING_SUFFIX}"));
        let departing_marker = wdir.join(format!("{departing_key}{FINAL_PENDING_SUFFIX}"));
        std::fs::write(&desired_marker, "1 transfer").unwrap();
        std::fs::write(&no_dir_marker, "1 transfer").unwrap();
        std::fs::write(&departing_marker, "1 delete").unwrap();

        let store: Arc<dyn of_objstore::ObjectStore> = Arc::new(of_objstore::MemoryStore::new());
        let plc = Arc::new(crate::do_placement_store::ManifestDoPlacement::new(
            store.clone(),
            "cell-test",
            60_000,
            30_000,
        ));
        let desired_scope = crate::do_placement::PlacementScope {
            tenant: "t".into(),
            worker: "w1".into(),
            class_key: desired_key.clone(),
            class_dir: desired_dir.clone(),
        };
        let departing_scope = crate::do_placement::PlacementScope {
            tenant: "t".into(),
            worker: "w1".into(),
            class_key: departing_key.clone(),
            class_dir: departing_dir.clone(),
        };
        let lease = plc.acquire(&desired_scope).unwrap();
        assert_eq!(lease.epoch.0, 1);
        // The genuinely departing class still holds its lease (the
        // Stop episode's marker records that epoch).
        plc.acquire(&departing_scope).unwrap();
        let live_entry = DoLeaseEntry {
            scope: desired_scope.clone(),
            epoch: lease.epoch,
            expires_at_ms: wall_now_ms() + 60_000,
        };

        let mut actor = test_actor(snap_deps(&dir, store, plc.clone()));
        actor.do_tenant_dir = Some(tenant_dir.clone());
        let mut desired = test_spec(&dir);
        desired.do_storage = Some(crate::spec::DoStorageSpec {
            tenant_dir: tenant_dir.clone(),
            worker_classes: BTreeMap::from([(
                "w1".to_string(),
                vec![desired_key.clone(), desired_no_dir_key.clone()],
            )]),
            transfer_sources: Default::default(),
        });
        actor.desired_spec = Some(Box::new(desired));
        // The restarted generation is live and holds the class again.
        let mut old = fake_live_gen(&dir, wall_now_ms() + 60_000).await;
        old.pid = DEAD_PID;
        old.leases = vec![live_entry];
        old.spec.worker_endpoints.insert(
            "w1".to_string(),
            crate::endpoint::WorkerEndpoint::Tcp("127.0.0.1:1".parse().unwrap()),
        );
        actor.active = Some(old);

        actor.maybe_sweep_do_dirs();
        for (key, label) in [
            (&desired_key, "still-desired class"),
            (&desired_no_dir_key, "still-desired class whose dir is gone"),
        ] {
            let pair = ("w1".to_string(), key.clone());
            assert!(
                !actor.departing_snap_pending.contains_key(&pair),
                "sweep must not seed a departing-Final retry for a {label}"
            );
        }
        assert!(
            !desired_marker.exists(),
            "stale marker cleared by the sweep"
        );
        assert!(
            !no_dir_marker.exists(),
            "stale marker cleared without a dir"
        );
        let departing_pair = ("w1".to_string(), departing_key.clone());
        assert!(
            actor.departing_snap_pending.contains_key(&departing_pair),
            "a marker for a class that left the spec still reseeds its retry"
        );
        assert!(departing_marker.exists());

        // Even if the retry service runs before another install, the
        // desired class must never upload from its live dir.
        actor.service_departing_snapshots();
        flush_departing_snap_done(&mut actor).await;
        assert!(
            plc.snapshot_ref(&desired_scope).unwrap().is_none(),
            "no Final snapshot may be uploaded for a still-desired class"
        );
        let rec = plc.record(&desired_scope).unwrap().unwrap();
        assert_eq!(rec.holder, "cell-test", "live lease must not be released");
        assert_eq!(rec.epoch, 1, "live lease epoch must be untouched");
        // The genuinely departing class still completes its Final.
        assert!(!departing_marker.exists());
        assert!(plc.snapshot_ref(&departing_scope).unwrap().is_some());
        if let Some(g) = actor.active.take() {
            g.watcher.abort();
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- RV-R53.1/4: tombstone-gated destruction ----

    /// Stub assembler — never actually called in these tests (they
    /// converge only `tenants: []` + deletions), but required by
    /// `converge`'s signature.
    struct NullAssembler;
    impl TenantAssembler for NullAssembler {
        fn assemble(
            &self,
            _tenant: &snapshot_protocol::compute_desired::TenantDesired,
            _revision: u64,
            _generation: u64,
        ) -> Result<TenantLaunchSpec, crate::assemble::AssembleError> {
            panic!("no tenants in these tests");
        }
        fn params_fingerprint(&self) -> Result<String, crate::assemble::AssembleError> {
            Ok("null".into())
        }
    }

    fn tombstone(
        tenant: &str,
        worker: Option<&str>,
        class_key: Option<&str>,
    ) -> snapshot_protocol::compute_desired::DeletionDesired {
        snapshot_protocol::compute_desired::DeletionDesired {
            tenant_id: tenant.into(),
            worker_id: worker.map(|s| s.into()),
            class_key: class_key.map(|s| s.into()),
            revision: 1,
        }
    }

    fn purge_host(dir: &Path) -> (SupervisorHost, Arc<of_objstore::MemoryStore>) {
        let store = Arc::new(of_objstore::MemoryStore::new());
        let plc = Arc::new(crate::do_placement_store::ManifestDoPlacement::new(
            store.clone(),
            "cell-test",
            60_000,
            30_000,
        ));
        let mut deps = SupervisorDeps::default();
        deps.do_storage_root = Some(dir.to_path_buf());
        deps.placement = plc.clone();
        deps.purge = Some(Arc::new(crate::do_purge::DoPurge::open(
            dir,
            store.clone(),
            plc,
        )));
        let host = SupervisorHost::new(TenantRegistry::new(), deps, SupervisorParams::default());
        (host, store)
    }

    /// Empty desired + no tombstones = "nothing serves here" — local
    /// DO dirs and object prefixes MUST be retained verbatim. This is
    /// the fail-closed contract behind capacity eviction, exclusion,
    /// poisoning and dependency-cycle removal.
    #[test]
    fn converge_empty_desired_retains_all_do_data() {
        let dir = tmpdir("r53-empty");
        let key = "ab".repeat(32);
        let class_dir = dir.join("t").join("w1").join(&key);
        std::fs::create_dir_all(&class_dir).unwrap();
        std::fs::write(class_dir.join("sqlite.db"), b"data").unwrap();
        let (mut host, store) = purge_host(&dir);
        of_objstore::block_on_store(store.put(&format!("do/{key}/manifest"), b"m")).unwrap();
        let desired = snapshot_protocol::compute_desired::ComputeDesired {
            container_deletions: Vec::new(),
            schema_version: 1,
            cell_id: "cell".into(),
            revision: 1,
            tenants: vec![],
            deletions: vec![],
        };
        let asm: Arc<dyn TenantAssembler> = Arc::new(NullAssembler);
        let outcome = host.converge(&desired, &asm);
        assert!(outcome.removed.is_empty());
        assert!(class_dir.join("sqlite.db").exists());
        assert_eq!(store.len(), 1, "no tombstone → objects retained");
    }

    /// A worker-scope tombstone for a tenant with no live actor
    /// destroys the worker dir AND queues the class prefix for
    /// object-store deletion — drained inside the same converge.
    #[test]
    fn converge_worker_tombstone_purges_local_and_objects() {
        let dir = tmpdir("r53-worker");
        let key = "cd".repeat(32);
        let keep = "ef".repeat(32);
        // w1 is the deleted worker; w2 is a different worker of the
        // same tenant — a worker tombstone must never reach across.
        let wdir = dir.join("t").join("w1");
        std::fs::create_dir_all(wdir.join(&key)).unwrap();
        std::fs::create_dir_all(dir.join("t").join("w2").join(&keep)).unwrap();
        std::fs::write(wdir.join(&key).join("sqlite.db"), b"data").unwrap();
        // #446: the deleted worker's class wf tombstones go with it;
        // the sibling worker's stay.
        for k in [&key, &keep] {
            let wf_dir = dir.join("wf-del").join("t").join(k);
            std::fs::create_dir_all(&wf_dir).unwrap();
            std::fs::write(wf_dir.join(format!("{}.json", "c".repeat(64))), b"{}").unwrap();
        }
        let (mut host, store) = purge_host(&dir);
        host.deps.wf_tomb_dir = dir.join("wf-del");
        for k in [&key, &keep] {
            of_objstore::block_on_store(store.put(&format!("do/{k}/obj"), b"x")).unwrap();
        }
        let desired = snapshot_protocol::compute_desired::ComputeDesired {
            container_deletions: Vec::new(),
            schema_version: 1,
            cell_id: "cell".into(),
            revision: 1,
            tenants: vec![],
            deletions: vec![tombstone("t", Some("w1"), None)],
        };
        let asm: Arc<dyn TenantAssembler> = Arc::new(NullAssembler);
        host.converge(&desired, &asm);
        assert!(!wdir.exists(), "worker tombstone removes the worker dir");
        assert!(
            !dir.join("wf-del").join("t").join(&key).exists(),
            "deleted worker's class wf dir removed (#446)"
        );
        assert!(
            dir.join("wf-del").join("t").join(&keep).exists(),
            "sibling worker's class wf dir retained"
        );
        // The tombstoned class prefix is drained; the other worker's
        // (not-tombstoned) class is untouched.
        assert_eq!(store.len(), 1);
        assert!(dir.join("t").join("w2").join(&keep).exists());
        assert!(
            of_objstore::block_on_store(store.get(&format!("do/{keep}/obj")))
                .unwrap()
                .is_some()
        );
    }

    /// A signed tombstone is still untrusted input: a worker id of
    /// `..` must not be joined into the tenant dir and delete it.
    #[test]
    fn worker_tombstone_with_path_component_worker_id_is_ignored() {
        let dir = tmpdir("r53-dotdot");
        let key = "cd".repeat(32);
        let root = dir.join("t");
        std::fs::create_dir_all(root.join("w1").join(&key)).unwrap();
        std::fs::write(root.join("w1").join(&key).join("sqlite.db"), b"data").unwrap();
        let (mut host, _store) = purge_host(&dir);
        let desired = snapshot_protocol::compute_desired::ComputeDesired {
            container_deletions: Vec::new(),
            schema_version: 1,
            cell_id: "cell".into(),
            revision: 1,
            tenants: vec![],
            deletions: vec![tombstone("t", Some(".."), None)],
        };
        let asm: Arc<dyn TenantAssembler> = Arc::new(NullAssembler);
        host.converge(&desired, &asm);
        assert!(
            root.exists(),
            "the tenant dir survives a `..` worker tombstone"
        );
        assert!(
            root.join("w1").join(&key).join("sqlite.db").exists(),
            "the worker data survives a `..` worker tombstone"
        );
    }

    /// Issue #400: a worker tombstone for an absent worker also
    /// drops its log-hub state (ring + redaction), while sibling
    /// workers of the same tenant keep theirs.
    #[test]
    fn converge_worker_tombstone_unregisters_worker_logs() {
        let dir = tmpdir("r53-worker-logs");
        let key = "cd".repeat(32);
        let wdir = dir.join("t").join("w1");
        std::fs::create_dir_all(wdir.join(&key)).unwrap();
        std::fs::create_dir_all(dir.join("t").join("w2")).unwrap();
        let (mut host, _store) = purge_host(&dir);
        let hub = crate::logs::LogHub::with_pepper(crate::logs::HubLimits::default(), "pep");
        hub.register_tenant(&["w1".into(), "w2".into()], &["s3cr3t-value".into()]);
        host.deps.log_hub = Some(hub.clone());
        let desired = snapshot_protocol::compute_desired::ComputeDesired {
            container_deletions: Vec::new(),
            schema_version: 1,
            cell_id: "cell".into(),
            revision: 1,
            tenants: vec![],
            deletions: vec![tombstone("t", Some("w1"), None)],
        };
        let asm: Arc<dyn TenantAssembler> = Arc::new(NullAssembler);
        host.converge(&desired, &asm);
        assert!(!wdir.exists(), "worker tombstone removes the worker dir");
        assert!(
            hub.tail("w1", None, 0, 10).is_none(),
            "w1 log state dropped"
        );
        assert!(hub.tail("w2", None, 0, 10).is_some(), "w2 untouched");
        let tok = of_config::log_token("pep", "w1");
        assert_eq!(
            hub.ingest("w1", &tok, br#"{"records":[{"message":"x"}]}"#),
            Err(crate::logs::IngestError::UnknownWorker)
        );
    }

    /// Issue #400: queued log cleanup survives until reap-flush,
    /// and a tenant that reappears cancels cleanup only for the
    /// workers it still declares.
    #[test]
    fn log_cleanup_pending_flush_and_cancel() {
        let hub = crate::logs::LogHub::with_pepper(crate::logs::HubLimits::default(), "pep");
        hub.register_tenant(&["w1".into(), "w2".into(), "w3".into()], &[]);
        let mut deps = SupervisorDeps::default();
        deps.log_hub = Some(hub.clone());
        let mut host =
            SupervisorHost::new(TenantRegistry::new(), deps, SupervisorParams::default());
        // Stop queues; nothing drops while the actor drains.
        host.queue_log_cleanup("t", &["w1".into(), "w2".into()]);
        host.queue_log_cleanup("t", &["w2".into(), "w3".into()]);
        assert!(hub.tail("w1", None, 0, 10).is_some());
        // Tenant reappears declaring w2 + w3 (w1 dropped): w2/w3
        // cancel, w1 stays queued.
        host.cancel_log_cleanup_for_present("t", &["w2".into(), "w3".into()]);
        assert_eq!(
            host.log_cleanup_pending.get("t").map(|v| v.len()),
            Some(1),
            "only the dropped worker stays queued"
        );
        // Reap flushes exactly the queued remainder.
        host.flush_log_cleanup("t");
        assert!(hub.tail("w1", None, 0, 10).is_none());
        assert!(hub.tail("w2", None, 0, 10).is_some());
        assert!(hub.tail("w3", None, 0, 10).is_some());
        assert!(host.log_cleanup_pending.is_empty());
        // Flushing again is a no-op.
        host.flush_log_cleanup("t");
        assert!(hub.tail("w2", None, 0, 10).is_some());
    }

    /// A class-scope tombstone removes exactly that class dir + prefix;
    /// sibling classes and the worker shell stay.
    #[test]
    fn converge_class_tombstone_purges_only_that_class() {
        let dir = tmpdir("r53-class");
        let key = "12".repeat(32);
        let keep = "34".repeat(32);
        let wdir = dir.join("t").join("w1");
        std::fs::create_dir_all(wdir.join(&key)).unwrap();
        std::fs::create_dir_all(wdir.join(&keep)).unwrap();
        std::fs::write(wdir.join(&key).join("sqlite.db"), b"data").unwrap();
        // Lease + quarantine siblings naming the class are removed too,
        // including a rotated recovery-backup generation and a later
        // transfer-quarantine generation with its marker and sibling.
        std::fs::write(wdir.join(format!("{key}.lease-epoch")), b"1").unwrap();
        std::fs::create_dir_all(wdir.join(format!("{key}.replaced-bak.1-1700000000000"))).unwrap();
        // #446: the tombstoned class's wf dir goes with the class;
        // the sibling's stays.
        for k in [&key, &keep] {
            let wf_dir = dir.join("wf-del").join("t").join(k);
            std::fs::create_dir_all(&wf_dir).unwrap();
            std::fs::write(wf_dir.join(format!("{}.json", "c".repeat(64))), b"{}").unwrap();
        }
        let qgen = wdir.join(format!("{key}.xfer-quarantine.1"));
        std::fs::create_dir_all(&qgen).unwrap();
        std::fs::write(qgen.join("sqlite.db"), b"fenced").unwrap();
        std::fs::write(wdir.join(format!("{key}.xfer-quarantine.1.since")), b"1").unwrap();
        std::fs::write(
            wdir.join(format!("{key}.xfer-quarantine.1-sib-{key}.lease-epoch")),
            b"1",
        )
        .unwrap();
        let (mut host, store) = purge_host(&dir);
        host.deps.wf_tomb_dir = dir.join("wf-del");
        for k in [&key, &keep] {
            of_objstore::block_on_store(store.put(&format!("do/{k}/obj"), b"x")).unwrap();
        }
        let desired = snapshot_protocol::compute_desired::ComputeDesired {
            container_deletions: Vec::new(),
            schema_version: 1,
            cell_id: "cell".into(),
            revision: 1,
            tenants: vec![],
            deletions: vec![tombstone("t", Some("w1"), Some(&key))],
        };
        let asm: Arc<dyn TenantAssembler> = Arc::new(NullAssembler);
        host.converge(&desired, &asm);
        assert!(!wdir.join(&key).exists(), "class dir removed");
        assert!(!wdir.join(format!("{key}.lease-epoch")).exists());
        assert!(
            !wdir
                .join(format!("{key}.replaced-bak.1-1700000000000"))
                .exists(),
            "rotated recovery backup purges with its class"
        );
        assert!(
            !qgen.exists()
                && !wdir.join(format!("{key}.xfer-quarantine.1.since")).exists()
                && !wdir
                    .join(format!("{key}.xfer-quarantine.1-sib-{key}.lease-epoch"))
                    .exists(),
            "every transfer-quarantine generation purges with its class"
        );
        assert!(wdir.join(&keep).exists(), "sibling class retained");
        assert!(
            !dir.join("wf-del").join("t").join(&key).exists(),
            "tombstoned class wf dir removed (#446)"
        );
        assert!(
            dir.join("wf-del").join("t").join(&keep).exists(),
            "sibling class wf dir retained"
        );
        assert_eq!(store.len(), 1);
    }

    /// A tenant-scope tombstone for an absent tenant removes the
    /// whole tenant dir + every class prefix it held.
    #[test]
    fn converge_tenant_tombstone_purges_whole_dir() {
        let dir = tmpdir("r53-tenant");
        let k1 = "aa".repeat(32);
        let k2 = "bb".repeat(32);
        std::fs::create_dir_all(dir.join("t").join("w1").join(&k1)).unwrap();
        std::fs::create_dir_all(dir.join("t").join("w2").join(&k2)).unwrap();
        // #446: the tenant's whole wf tombstone tree goes with it.
        let wf_dir = dir.join("wf-del").join("t").join(&k1);
        std::fs::create_dir_all(&wf_dir).unwrap();
        std::fs::write(wf_dir.join(format!("{}.json", "c".repeat(64))), b"{}").unwrap();
        let (mut host, store) = purge_host(&dir);
        host.deps.wf_tomb_dir = dir.join("wf-del");
        for k in [&k1, &k2] {
            of_objstore::block_on_store(store.put(&format!("do/{k}/obj"), b"x")).unwrap();
        }
        let desired = snapshot_protocol::compute_desired::ComputeDesired {
            container_deletions: Vec::new(),
            schema_version: 1,
            cell_id: "cell".into(),
            revision: 1,
            tenants: vec![],
            deletions: vec![tombstone("t", None, None)],
        };
        let asm: Arc<dyn TenantAssembler> = Arc::new(NullAssembler);
        host.converge(&desired, &asm);
        assert!(!dir.join("t").exists(), "tenant dir removed");
        assert!(
            !dir.join("wf-del").join("t").exists(),
            "tenant wf tombstone tree removed (#446)"
        );
        assert_eq!(store.len(), 0, "all class prefixes drained");
    }

    /// #446: when the sweep reaps a tombstoned class (or a whole
    /// tombstoned worker), the class's workflow tombstone dir
    /// `wf-del/<tenant>/<key>` is removed with it — otherwise the
    /// unleased reclaim gate skips it forever. A retained class's
    /// tombstone dir stays.
    #[tokio::test]
    async fn sweep_removes_wf_tombstones_with_tombstoned_class_and_worker() {
        let dir = tmpdir("446-sweep-wf");
        let tenant_dir = dir.join("do-t");
        let tomb_root = dir.join("wf-del");
        let keep_key = "56".repeat(32);
        let dead_key = "78".repeat(32);
        let gone_key = "9a".repeat(32);
        std::fs::create_dir_all(tenant_dir.join("w-live").join(&keep_key)).unwrap();
        std::fs::create_dir_all(tenant_dir.join("w-live").join(&dead_key)).unwrap();
        std::fs::create_dir_all(tenant_dir.join("w-gone").join(&gone_key)).unwrap();
        for k in [&keep_key, &dead_key, &gone_key] {
            let wf_dir = tomb_root.join("t").join(k);
            std::fs::create_dir_all(&wf_dir).unwrap();
            std::fs::write(wf_dir.join(format!("{}.json", "c".repeat(64))), b"{}").unwrap();
        }

        let mut deps = SupervisorDeps::default();
        deps.wf_tomb_dir = tomb_root.clone();
        let mut actor = test_actor(deps);
        let mut live = fake_live_gen(&dir, u64::MAX / 2).await;
        live.spec.worker_endpoints.insert(
            "w-live".to_string(),
            crate::endpoint::WorkerEndpoint::Tcp("127.0.0.1:1".parse().unwrap()),
        );
        live.spec.do_storage = Some(crate::spec::DoStorageSpec {
            tenant_dir: tenant_dir.clone(),
            worker_classes: std::collections::BTreeMap::from([(
                "w-live".to_string(),
                vec![keep_key.clone()],
            )]),
            transfer_sources: Default::default(),
        });
        actor.active = Some(live);
        actor.do_tenant_dir = Some(tenant_dir.clone());
        actor
            .do_deletions
            .entry("w-live".to_string())
            .or_default()
            .insert(dead_key.clone());
        actor
            .do_deletions
            .entry("w-gone".to_string())
            .or_default()
            .insert(String::new());

        actor.maybe_sweep_do_dirs();

        assert!(!tenant_dir.join("w-live").join(&dead_key).exists());
        assert!(!tenant_dir.join("w-gone").exists());
        assert!(
            !tomb_root.join("t").join(&dead_key).exists(),
            "tombstoned class wf dir removed with the class (#446)"
        );
        assert!(
            !tomb_root.join("t").join(&gone_key).exists(),
            "removed worker's class wf dir removed with the worker (#446)"
        );
        assert!(
            tomb_root.join("t").join(&keep_key).exists(),
            "retained class wf dir untouched"
        );
        assert!(tenant_dir.join("w-live").join(&keep_key).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Actor sweep: worker gone from the serving spec is retained
    /// without a tombstone; with one, it is reaped. A dropped class on
    /// a live worker follows the same rule at class scope.
    #[tokio::test]
    async fn sweep_requires_tombstone_for_removed_worker_and_class() {
        let dir = tmpdir("r53-sweep");
        let tenant_dir = dir.join("do-t");
        let key = "56".repeat(32);
        let stale_key = "78".repeat(32);
        // w-gone: whole removed worker; w-live keeps one class, drops
        // the other.
        std::fs::create_dir_all(tenant_dir.join("w-gone").join(&key)).unwrap();
        std::fs::create_dir_all(tenant_dir.join("w-live").join(&key)).unwrap();
        std::fs::create_dir_all(tenant_dir.join("w-live").join(&stale_key)).unwrap();

        let mut actor = test_actor(SupervisorDeps::default());
        let mut live = fake_live_gen(&dir, u64::MAX / 2).await;
        live.spec.worker_endpoints.insert(
            "w-live".to_string(),
            crate::endpoint::WorkerEndpoint::Tcp("127.0.0.1:1".parse().unwrap()),
        );
        live.spec.do_storage = Some(crate::spec::DoStorageSpec {
            tenant_dir: tenant_dir.clone(),
            worker_classes: std::collections::BTreeMap::from([(
                "w-live".to_string(),
                vec![key.clone()],
            )]),
            transfer_sources: Default::default(),
        });
        actor.active = Some(live);
        actor.do_tenant_dir = Some(tenant_dir.clone());

        // No tombstones: EVERYTHING is retained — this is the
        // eviction/exclusion/empty-desired failure mode.
        actor.maybe_sweep_do_dirs();
        assert!(tenant_dir.join("w-gone").join(&key).exists());
        assert!(tenant_dir.join("w-live").join(&stale_key).exists());

        // A class-scope tombstone hits only the named class — even
        // under a live worker; a worker-scope tombstone reaps the
        // removed worker.
        actor
            .do_deletions
            .entry("w-live".to_string())
            .or_default()
            .insert(stale_key.clone());
        actor.maybe_sweep_do_dirs();
        assert!(!tenant_dir.join("w-live").join(&stale_key).exists());
        assert!(tenant_dir.join("w-live").join(&key).exists());
        assert!(
            tenant_dir.join("w-gone").exists(),
            "still no worker tombstone"
        );

        actor
            .do_deletions
            .entry("w-gone".to_string())
            .or_default()
            .insert(String::new());
        actor.maybe_sweep_do_dirs();
        assert!(!tenant_dir.join("w-gone").exists());
    }

    /// Quarantine expiry must reclaim EVERY sibling `quarantine_src`
    /// moved aside, including directory siblings: `<key>.replaced-bak`
    /// is a swapped-out class dir, not a file. Before this guard the
    /// sweep used `remove_file`, the directory survived, and the entry
    /// then matched the "decided with the parent" skip forever.
    #[tokio::test]
    async fn quarantine_expiry_removes_directory_siblings() {
        let dir = tmpdir("q-expiry-sib-dir");
        let tenant_dir = dir.join("do-t");
        let key = "ab".repeat(32);
        let wdir = tenant_dir.join("w1");
        let class_dir = wdir.join(&key);
        std::fs::create_dir_all(&class_dir).unwrap();
        std::fs::write(class_dir.join("o1.sqlite"), b"live").unwrap();
        // A restore swapped this dir out and KEPT it for recovery — a
        // non-empty DIRECTORY sibling of the class.
        let bak = wdir.join(format!("{key}.replaced-bak"));
        std::fs::create_dir_all(&bak).unwrap();
        std::fs::write(bak.join("o1.sqlite"), b"damaged").unwrap();
        std::fs::write(wdir.join(format!("{key}.lease-epoch")), b"1").unwrap();

        crate::do_transfer::quarantine_src(&tenant_dir, "w1", &key).unwrap();
        let qname = format!("{key}{}", crate::do_transfer::QUARANTINE_SUFFIX);
        assert!(wdir.join(&qname).is_dir(), "class dir quarantined");
        assert!(
            wdir.join(format!("{qname}-sib-{key}.replaced-bak"))
                .is_dir(),
            "directory sibling follows the quarantine rename"
        );

        // #444: an earlier quarantine of the same key may already
        // exist; each generation must expire on its own marker.
        let qgen = format!("{qname}.1");
        let gen_dir = wdir.join(&qgen);
        std::fs::create_dir_all(&gen_dir).unwrap();
        std::fs::write(gen_dir.join("o1.sqlite"), b"older").unwrap();

        // Backdate the retention markers past the configured window.
        for name in [&qname, &qgen] {
            std::fs::write(
                wdir.join(format!(
                    "{name}{}",
                    crate::do_transfer::QUARANTINE_SINCE_SUFFIX
                )),
                (wall_now_ms() - 60_000).to_string(),
            )
            .unwrap();
        }

        let store: Arc<dyn of_objstore::ObjectStore> = Arc::new(of_objstore::MemoryStore::new());
        let plc = Arc::new(crate::do_placement_store::ManifestDoPlacement::new(
            store.clone(),
            "cell-test",
            60_000,
            30_000,
        ));
        let mut deps = snap_deps(&dir, store, plc);
        Arc::get_mut(deps.do_snap.as_mut().unwrap())
            .unwrap()
            .xfer_quarantine_ms = 1_000;
        let mut actor = test_actor(deps);
        let mut live = fake_live_gen(&dir, u64::MAX / 2).await;
        live.spec.worker_endpoints.insert(
            "w1".to_string(),
            crate::endpoint::WorkerEndpoint::Tcp("127.0.0.1:1".parse().unwrap()),
        );
        live.spec.do_storage = Some(crate::spec::DoStorageSpec {
            tenant_dir: tenant_dir.clone(),
            worker_classes: Default::default(),
            transfer_sources: Default::default(),
        });
        actor.active = Some(live);
        actor.do_tenant_dir = Some(tenant_dir.clone());

        actor.maybe_sweep_do_dirs();

        assert!(!wdir.join(&qname).exists(), "expired quarantine removed");
        assert!(!wdir.join(&qgen).exists(), "expired generation removed");
        let leftovers: Vec<String> = std::fs::read_dir(&wdir)
            .unwrap()
            .flatten()
            .filter_map(|e| e.file_name().to_str().map(str::to_owned))
            .filter(|n| n.contains("-sib-"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "quarantine siblings left behind: {leftovers:?}"
        );
    }

    /// MIG-17c: `<uniqueKey>.wal-replay-pending` maps back to its
    /// class via `lease_entry_class_key` — a DECLARED class's marker
    /// is retained with the class (and never counts as a retained
    /// stale entry), while a TOMBSTONED class's marker is swept with
    /// it. Before the suffix joined `LEASE_FILE_SUFFIXES` the marker
    /// was an unnamed foreign entry: retained classes inflated
    /// `of_host_do_sweep_retained_total{kind="class"}` and removed
    /// classes orphaned their markers.
    #[tokio::test]
    async fn sweep_maps_replay_pending_marker_to_its_class() {
        let dir = tmpdir("17c-sweep-marker");
        let tenant_dir = dir.join("do-t");
        let keep_key = "56".repeat(32);
        let dead_key = "78".repeat(32);
        let w = tenant_dir.join("w-live");
        std::fs::create_dir_all(w.join(&keep_key)).unwrap();
        std::fs::create_dir_all(w.join(&dead_key)).unwrap();
        // Markers sit as sibling FILES next to the class dirs.
        std::fs::write(w.join(format!("{keep_key}.wal-replay-pending")), b"{}").unwrap();
        std::fs::write(w.join(format!("{dead_key}.wal-replay-pending")), b"{}").unwrap();
        // The registry is global across parallel tests — measure
        // per-SWEEP deltas instead of one before/after pair: our
        // fixture contributes EXACTLY 1 (the dead class dir; its
        // marker never counts) and concurrent tests can only ADD, so
        // the first delta==1 observation is provably unpolluted.
        let retained_class = || -> f64 {
            crate::metrics::registry()
                .render()
                .lines()
                .filter(|l| l.starts_with("of_host_do_sweep_retained_total") && l.contains("class"))
                .map(|l| l.rsplit(' ').next().unwrap().parse::<f64>().unwrap())
                .sum()
        };

        let mut actor = test_actor(SupervisorDeps::default());
        let mut live = fake_live_gen(&dir, u64::MAX / 2).await;
        live.spec.worker_endpoints.insert(
            "w-live".to_string(),
            crate::endpoint::WorkerEndpoint::Tcp("127.0.0.1:1".parse().unwrap()),
        );
        live.spec.do_storage = Some(crate::spec::DoStorageSpec {
            tenant_dir: tenant_dir.clone(),
            worker_classes: std::collections::BTreeMap::from([(
                "w-live".to_string(),
                vec![keep_key.clone()],
            )]),
            transfer_sources: Default::default(),
        });
        actor.active = Some(live);
        actor.do_tenant_dir = Some(tenant_dir.clone());

        // No tombstone for the undeclared class: dir AND its marker
        // are retained — and the marker must NOT inflate the
        // retained-class metric (it isn't a class).
        let mut measured = false;
        for _ in 0..50 {
            let before = retained_class();
            actor.maybe_sweep_do_dirs();
            if retained_class() - before == 1.0 {
                measured = true;
                break;
            }
        }
        assert!(
            measured,
            "exactly the dead class dir counts as a retained class — its marker does not"
        );
        assert!(w.join(&dead_key).exists());
        assert!(
            w.join(format!("{dead_key}.wal-replay-pending")).exists(),
            "untombstoned marker is retained with its class"
        );
        // The declared class's marker is retained silently too.
        assert!(w.join(format!("{keep_key}.wal-replay-pending")).exists());

        // Tombstone the undeclared class: dir and marker sweep away
        // together.
        actor
            .do_deletions
            .entry("w-live".to_string())
            .or_default()
            .insert(dead_key.clone());
        actor.maybe_sweep_do_dirs();
        assert!(!w.join(&dead_key).exists());
        assert!(
            !w.join(format!("{dead_key}.wal-replay-pending")).exists(),
            "tombstoned class's marker sweeps with it"
        );
        assert!(w.join(&keep_key).exists());
        assert!(w.join(format!("{keep_key}.wal-replay-pending")).exists());
    }

    /// #418: the wal-replay staging dir (`<key>.wal-replay-tmp`, and
    /// the legacy per-stem `<key>.wal-replay-{stem}-tmp` shape) is
    /// class bookkeeping — retained with a declared class, swept with
    /// a tombstoned one. Before the stage name joined the placement
    /// name contract it was an unnamed foreign entry the sweep kept
    /// forever.
    #[tokio::test]
    async fn sweep_removes_wal_replay_stage_dir_with_tombstoned_class() {
        let dir = tmpdir("418-sweep-wal-stage");
        let tenant_dir = dir.join("do-t");
        let keep_key = "34".repeat(32);
        let dead_key = "56".repeat(32);
        let w = tenant_dir.join("w-live");
        for key in [&keep_key, &dead_key] {
            std::fs::create_dir_all(w.join(key)).unwrap();
            for stage in [
                format!("{key}.wal-replay-tmp"),
                format!("{key}.wal-replay-obj1-tmp"),
            ] {
                std::fs::create_dir_all(w.join(&stage)).unwrap();
                std::fs::write(w.join(&stage).join("obj1.sqlite"), b"staged").unwrap();
            }
        }

        let mut actor = test_actor(SupervisorDeps::default());
        let mut live = fake_live_gen(&dir, u64::MAX / 2).await;
        live.spec.worker_endpoints.insert(
            "w-live".to_string(),
            crate::endpoint::WorkerEndpoint::Tcp("127.0.0.1:1".parse().unwrap()),
        );
        live.spec.do_storage = Some(crate::spec::DoStorageSpec {
            tenant_dir: tenant_dir.clone(),
            worker_classes: std::collections::BTreeMap::from([(
                "w-live".to_string(),
                vec![keep_key.clone()],
            )]),
            transfer_sources: Default::default(),
        });
        actor.active = Some(live);
        actor.do_tenant_dir = Some(tenant_dir.clone());

        // No tombstone for the undeclared class: its stage dirs are
        // retained WITH the class dir, as is the declared class's.
        actor.maybe_sweep_do_dirs();
        assert!(w.join(format!("{dead_key}.wal-replay-tmp")).exists());
        assert!(
            w.join(format!("{dead_key}.wal-replay-obj1-tmp")).exists(),
            "untombstoned legacy stage is retained with its class"
        );

        // Tombstone the undeclared class: class dir and both stage
        // shapes sweep away together; the declared class's stages stay.
        actor
            .do_deletions
            .entry("w-live".to_string())
            .or_default()
            .insert(dead_key.clone());
        actor.maybe_sweep_do_dirs();
        assert!(!w.join(&dead_key).exists());
        assert!(
            !w.join(format!("{dead_key}.wal-replay-tmp")).exists(),
            "tombstoned class's wal-replay stage dir sweeps with it"
        );
        assert!(
            !w.join(format!("{dead_key}.wal-replay-obj1-tmp")).exists(),
            "tombstoned class's legacy per-stem stage dir sweeps with it"
        );
        assert!(w.join(&keep_key).exists());
        assert!(w.join(format!("{keep_key}.wal-replay-tmp")).exists());
        assert!(w.join(format!("{keep_key}.wal-replay-obj1-tmp")).exists());
    }

    /// `on_deletions` merges the tombstone set AND queues the object
    /// prefix into the durable ledger — the tombstone drives BOTH the
    /// local sweep and the object-store purge.
    #[test]
    fn on_deletions_merges_and_queues_purge() {
        let dir = tmpdir("r53-ondel");
        let key = "9a".repeat(32);
        let store = Arc::new(of_objstore::MemoryStore::new());
        let plc = Arc::new(crate::do_placement_store::ManifestDoPlacement::new(
            store.clone(),
            "cell-test",
            60_000,
            30_000,
        ));
        let mut deps = SupervisorDeps::default();
        deps.placement = plc.clone();
        deps.purge = Some(Arc::new(crate::do_purge::DoPurge::open(
            &dir.join("ledger"),
            store.clone(),
            plc,
        )));
        std::fs::create_dir_all(dir.join("ledger")).unwrap();
        let mut actor = test_actor(deps);
        actor.on_deletions(vec![super::DoDeletion {
            worker_id: "w1".into(),
            class_key: Some(key.clone()),
            revision: 1,
        }]);
        assert!(actor
            .do_deletions
            .get("w1")
            .is_some_and(|s| s.contains(&key)));
        assert_eq!(actor.deps.purge.as_ref().unwrap().pending(), 1);
    }

    /// Issue #415 fixture: an actor whose desired AND serving specs
    /// both declare worker `w` with the single class `keep_key`
    /// (the re-created worker), plus a purge ledger.
    async fn recreated_worker_actor(dir: &Path, tenant_dir: &Path, keep_key: &str) -> Actor {
        let store = Arc::new(of_objstore::MemoryStore::new());
        let plc = Arc::new(crate::do_placement_store::ManifestDoPlacement::new(
            store.clone(),
            "cell-test",
            60_000,
            30_000,
        ));
        let mut deps = SupervisorDeps::default();
        deps.placement = plc.clone();
        deps.purge = Some(Arc::new(crate::do_purge::DoPurge::open(
            &dir.join("ledger"),
            store,
            plc,
        )));
        std::fs::create_dir_all(dir.join("ledger")).unwrap();
        let mut actor = test_actor(deps);
        let mut gen = fake_live_gen(dir, u64::MAX / 2).await;
        gen.spec.worker_endpoints.insert(
            "w".to_string(),
            crate::endpoint::WorkerEndpoint::Tcp("127.0.0.1:1".parse().unwrap()),
        );
        gen.spec.do_storage = Some(crate::spec::DoStorageSpec {
            tenant_dir: tenant_dir.to_path_buf(),
            worker_classes: std::collections::BTreeMap::from([(
                "w".to_string(),
                vec![keep_key.to_string()],
            )]),
            transfer_sources: Default::default(),
        });
        actor.desired_spec = Some(gen.spec.clone());
        actor.active = Some(gen);
        actor.do_tenant_dir = Some(tenant_dir.to_path_buf());
        actor
    }

    /// Issue #415: a stale whole-worker `(w, "")` tombstone arriving
    /// after `w` was re-created (same `team:name`, class K2 in the
    /// desired spec) must not queue a purge for K2 — and must not be
    /// retained as a blanket licence. A class dir from the PREVIOUS
    /// incarnation (not in the keep set) is still purged.
    #[tokio::test]
    async fn stale_whole_worker_tombstone_does_not_purge_recreated_class() {
        let dir = tmpdir("415-stale-whole");
        let tenant_dir = dir.join("do-t");
        let k2 = "c2".repeat(32);
        let k_old = "01".repeat(32);
        for k in [&k2, &k_old] {
            let class_dir = tenant_dir.join("w").join(k);
            std::fs::create_dir_all(&class_dir).unwrap();
            std::fs::write(class_dir.join("payload.bin"), b"live").unwrap();
        }
        let mut actor = recreated_worker_actor(&dir, &tenant_dir, &k2).await;
        actor.on_deletions(vec![super::DoDeletion {
            worker_id: "w".into(),
            class_key: None,
            revision: 1,
        }]);
        assert_eq!(
            actor.deps.purge.as_ref().unwrap().pending(),
            1,
            "only the previous incarnation's class is queued — never K2"
        );
        let recorded = actor.do_deletions.get("w").cloned().unwrap_or_default();
        assert!(!recorded.contains(""), "no blanket whole-worker licence");
        assert!(!recorded.contains(&k2), "K2 tombstone pruned as superseded");
        assert!(recorded.contains(&k_old));
        actor.maybe_sweep_do_dirs();
        assert!(
            tenant_dir.join("w").join(&k2).join("payload.bin").exists(),
            "K2 dir survives the sweep"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Issue #415 variant: dropping `w` from the spec later must not
    /// let the earlier stale tombstone wipe the re-created worker's
    /// dir — absence alone is never deletion authority.
    #[tokio::test]
    async fn stale_tombstone_alone_does_not_wipe_worker_after_spec_drop() {
        let dir = tmpdir("415-stale-drop");
        let tenant_dir = dir.join("do-t");
        let k2 = "c2".repeat(32);
        let class_dir = tenant_dir.join("w").join(&k2);
        std::fs::create_dir_all(&class_dir).unwrap();
        std::fs::write(class_dir.join("payload.bin"), b"live").unwrap();
        let mut actor = recreated_worker_actor(&dir, &tenant_dir, &k2).await;
        actor.on_deletions(vec![super::DoDeletion {
            worker_id: "w".into(),
            class_key: None,
            revision: 1,
        }]);
        actor.maybe_sweep_do_dirs();
        assert!(class_dir.join("payload.bin").exists());
        // w leaves the spec (eviction, not a new deletion).
        actor.active = Some(fake_live_gen(&dir, u64::MAX / 2).await);
        actor.desired_spec = Some(Box::new(test_spec(&dir)));
        actor.maybe_sweep_do_dirs();
        assert!(
            class_dir.join("payload.bin").exists(),
            "the earlier stale tombstone alone must not authorise the wipe"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Issue #415 at host level: `process_deletions` with no live
    /// actor must skip the host purge for a worker/class that the
    /// SAME snapshot declares (re-created worker) — and still skip a
    /// re-sent stale tombstone after the worker drops out, while a
    /// genuinely NEW tombstone (revision past the last observed
    /// presence) purges exactly its scope.
    #[test]
    fn process_deletions_stale_tombstone_skips_recreated_worker() {
        let dir = tmpdir("415-host-stale");
        let k2 = "d4".repeat(32);
        let wdir = dir.join("t").join("w");
        let class_dir = wdir.join(&k2);
        std::fs::create_dir_all(&class_dir).unwrap();
        std::fs::write(class_dir.join("sqlite.db"), b"live").unwrap();
        let (mut host, store) = purge_host(&dir);
        of_objstore::block_on_store(store.put(&format!("do/{k2}/obj"), b"x")).unwrap();
        let mut worker = taint_worker("w", vec![], true);
        worker.durable_object_classes[0].unique_key = k2.clone();
        let tenant = snapshot_protocol::compute_desired::TenantDesired {
            networks: Vec::new(),
            edge_security: None,
            standalone_containers: Vec::new(),
            tenant_id: "t".into(),
            workers: vec![worker],
            flagship_apps: vec![],
        };
        let pending = |h: &SupervisorHost| h.deps.purge.as_ref().unwrap().pending();
        // Snapshot rev 5: w/K2 declared again; stale tombstone rev 1.
        let desired = snapshot_protocol::compute_desired::ComputeDesired {
            container_deletions: Vec::new(),
            schema_version: 1,
            cell_id: "cell".into(),
            revision: 5,
            tenants: vec![tenant],
            deletions: vec![tombstone("t", Some("w"), None)],
        };
        let seen: std::collections::HashSet<String> = ["t".to_string()].into_iter().collect();
        host.process_deletions(&desired, &seen);
        assert!(
            class_dir.join("sqlite.db").exists(),
            "re-created class kept"
        );
        assert_eq!(pending(&host), 0, "no purge queued for the live class");
        // Snapshot rev 6: w dropped (eviction); the SAME stale
        // tombstone (rev 1) is re-sent — still not authority.
        let dropped = snapshot_protocol::compute_desired::ComputeDesired {
            container_deletions: Vec::new(),
            schema_version: 1,
            cell_id: "cell".into(),
            revision: 6,
            tenants: vec![],
            deletions: vec![tombstone("t", Some("w"), None)],
        };
        let unseen: std::collections::HashSet<String> = std::collections::HashSet::new();
        host.process_deletions(&dropped, &unseen);
        assert!(class_dir.join("sqlite.db").exists(), "stale re-send kept");
        assert_eq!(pending(&host), 0);
        // A NEW class tombstone (rev 9, past the last presence at
        // rev 5) is genuine: exactly that class is purged.
        let genuine = snapshot_protocol::compute_desired::ComputeDesired {
            container_deletions: Vec::new(),
            schema_version: 1,
            cell_id: "cell".into(),
            revision: 9,
            tenants: vec![],
            deletions: vec![snapshot_protocol::compute_desired::DeletionDesired {
                tenant_id: "t".into(),
                worker_id: Some("w".into()),
                class_key: Some(k2.clone()),
                revision: 9,
            }],
        };
        host.process_deletions(&genuine, &unseen);
        assert!(!class_dir.exists(), "genuine tombstone purges the class");
        assert_eq!(pending(&host), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Issue #452 at host level: a workflow declared on `wdecl` with
    /// `service_worker_id = wdef` stores under `wdef` (of-config
    /// renders the Engine on the defining worker's localDisk), so a
    /// stale class tombstone scoped to `(wdef, ukey)` while the same
    /// snapshot still declares that workflow must be recognised as
    /// superseded — the presence/keep sets are keyed by the defining
    /// worker, not the declarer. A genuine new tombstone past the
    /// last presence still purges exactly that defining scope.
    #[test]
    fn process_deletions_cross_worker_workflow_tombstone_skips_defining_class() {
        let dir = tmpdir("452-host-cross-wf");
        let ukey = "c9".repeat(32);
        let class_dir = dir.join("t").join("wdef").join(&ukey);
        std::fs::create_dir_all(&class_dir).unwrap();
        std::fs::write(class_dir.join("sqlite.db"), b"live").unwrap();
        let (mut host, store) = purge_host(&dir);
        of_objstore::block_on_store(store.put(&format!("do/{ukey}/obj"), b"x")).unwrap();
        let mut declarer = taint_worker("wdecl", vec![], false);
        declarer.workflows = vec![serde_json::from_value(serde_json::json!({
            "serviceWorkerId": "wdef",
            "name": "pipe",
            "binding": "PIPE",
            "className": "Pipe",
            "uniqueKey": ukey,
            "limitsSteps": 0
        }))
        .unwrap()];
        let defining = taint_worker("wdef", vec![], false);
        let tenant = snapshot_protocol::compute_desired::TenantDesired {
            networks: Vec::new(),
            edge_security: None,
            standalone_containers: Vec::new(),
            tenant_id: "t".into(),
            workers: vec![declarer, defining],
            flagship_apps: vec![],
        };
        let pending = |h: &SupervisorHost| h.deps.purge.as_ref().unwrap().pending();
        // Snapshot rev 5 declares the workflow (via wdecl, defining
        // on wdef); the (wdef, ukey) tombstone is stale at rev 1.
        let desired = snapshot_protocol::compute_desired::ComputeDesired {
            container_deletions: Vec::new(),
            schema_version: 1,
            cell_id: "cell".into(),
            revision: 5,
            tenants: vec![tenant],
            deletions: vec![tombstone("t", Some("wdef"), Some(&ukey))],
        };
        let seen: std::collections::HashSet<String> = ["t".to_string()].into_iter().collect();
        host.process_deletions(&desired, &seen);
        assert!(
            class_dir.join("sqlite.db").exists(),
            "stale cross-worker tombstone must not purge the defining worker's class"
        );
        assert_eq!(pending(&host), 0, "no purge queued for the live class");
        // A NEW class tombstone (rev 9, past presence at rev 5) is
        // genuine and purges exactly the defining scope.
        let genuine = snapshot_protocol::compute_desired::ComputeDesired {
            container_deletions: Vec::new(),
            schema_version: 1,
            cell_id: "cell".into(),
            revision: 9,
            tenants: vec![],
            deletions: vec![snapshot_protocol::compute_desired::DeletionDesired {
                tenant_id: "t".into(),
                worker_id: Some("wdef".into()),
                class_key: Some(ukey.clone()),
                revision: 9,
            }],
        };
        let unseen: std::collections::HashSet<String> = std::collections::HashSet::new();
        host.process_deletions(&genuine, &unseen);
        assert!(!class_dir.exists(), "genuine tombstone purges the class");
        assert_eq!(pending(&host), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
    // ---------- MIG-12: waitUntil drain ----------

    /// TCP aggregate-probe stub: one canned 200 reply per connection.
    async fn wu_tcp_stub(body: &'static str) -> std::net::SocketAddr {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });
        addr
    }

    fn wu_spec(dir: &Path, ep: crate::endpoint::WorkerEndpoint) -> TenantLaunchSpec {
        let mut spec = test_spec(dir);
        spec.waituntil_endpoint = Some(ep);
        spec
    }

    /// Pull the next WuProbeResult the spawned probe delivers (bounded).
    async fn next_wu_ev(actor: &mut Actor) -> Ev {
        match tokio::time::timeout(Duration::from_secs(5), actor.ev_rx.recv())
            .await
            .expect("probe event must land")
            .expect("ev channel open")
        {
            ev @ Ev::WuProbeResult { .. } => ev,
            _ => panic!("expected WuProbeResult"),
        }
    }

    // ---------- #464: DO usage collection ----------

    /// Path-aware aggregate-probe stub: `/of/do-usage` answers the
    /// mutable usage body, every other path the pending-0 reply.
    async fn do_usage_tcp_stub(usage_body: Arc<std::sync::Mutex<String>>) -> std::net::SocketAddr {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let mut buf = [0u8; 8192];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let body = if req.contains(of_config::waituntil::DO_USAGE_PATH) {
                    usage_body.lock().unwrap().clone()
                } else {
                    "{\"pending\":0,\"failed\":0}".to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });
        addr
    }

    /// A spec with a probe endpoint AND declared DO storage (the
    /// #464 polling gate), for worker `w1`.
    fn do_usage_spec(dir: &Path, ep: crate::endpoint::WorkerEndpoint) -> TenantLaunchSpec {
        let mut spec = wu_spec(dir, ep);
        spec.do_storage = Some(crate::spec::DoStorageSpec {
            tenant_dir: dir.to_path_buf(),
            worker_classes: BTreeMap::from([("w1".to_string(), vec!["a".repeat(64)])]),
            transfer_sources: BTreeMap::new(),
        });
        spec
    }

    /// One `{w1: {class: counters}}` probe body.
    #[allow(clippy::too_many_arguments)]
    fn do_usage_body(
        class: &str,
        sql_read: u64,
        sql_written: u64,
        kv_read: u64,
        kv_written: u64,
        delete_all: u64,
        alarm_rows: u64,
        http: u64,
        rpc: u64,
        alarm: u64,
        ws_upgrade: u64,
        ws_messages: u64,
    ) -> String {
        format!(
            "{{\"w1\":{{\"{class}\":{{\"sqlRowsRead\":{sql_read},\"sqlRowsWritten\":{sql_written},\"kvRowsReadEstimated\":{kv_read},\"kvRowsWrittenEstimated\":{kv_written},\"deleteAllCalls\":{delete_all},\"alarmRowsWritten\":{alarm_rows},\"requests\":{{\"http\":{http},\"rpc\":{rpc},\"alarm\":{alarm},\"wsUpgrade\":{ws_upgrade},\"wsMessagesIn\":{ws_messages}}}}}}}}}"
        )
    }

    /// Pull the next DoUsageResult the spawned probe delivers (bounded).
    async fn next_do_usage_ev(actor: &mut Actor) -> Ev {
        match tokio::time::timeout(Duration::from_secs(5), actor.ev_rx.recv())
            .await
            .expect("usage probe event must land")
            .expect("ev channel open")
        {
            ev @ Ev::DoUsageResult { .. } => ev,
            _ => panic!("expected DoUsageResult"),
        }
    }

    fn metered(actor: &Actor, class: &str) -> crate::do_usage::DoUsageCounters {
        actor
            .runtime
            .do_usage_counters("w1", class)
            .expect("class must be metered")
    }

    /// End to end at the actor: periodic polls fold deltas, the
    /// bundled fetch on the SIGTERM-deciding waitUntil verdict folds
    /// the old generation's final tail, and the new generation folds
    /// from its own zero baseline — cumulative equals gen1-final +
    /// gen2, with Prometheus rows following billing composition.
    #[tokio::test]
    async fn do_usage_poll_switch_and_final_fold_without_double_count() {
        let dir = tmpdir("do-usage-poll");
        let body = Arc::new(std::sync::Mutex::new(do_usage_body(
            "PollCounter",
            5,
            3,
            4,
            2,
            1,
            1,
            1,
            2,
            0,
            1,
            2,
        )));
        let addr = do_usage_tcp_stub(body.clone()).await;
        let mut actor = test_actor(SupervisorDeps::default());
        let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
        gen.pid = DEAD_PID;
        gen.spec = Box::new(do_usage_spec(
            &dir,
            crate::endpoint::WorkerEndpoint::Tcp(addr),
        ));
        actor.active = Some(gen);

        // Poll 1: first snapshot of the generation folds in full.
        actor.next_do_usage_poll = Instant::now();
        actor.on_tick();
        let ev = next_do_usage_ev(&mut actor).await;
        actor.on_ev(ev);
        let c = metered(&actor, "PollCounter");
        assert_eq!((c.sql_rows_read, c.sql_rows_written), (5, 3), "{c:?}");

        // Poll 2: only the delta folds (read 5→9, written 3→6).
        *body.lock().unwrap() = do_usage_body("PollCounter", 9, 6, 4, 5, 1, 1, 3, 2, 1, 1, 2);
        actor.next_do_usage_poll = Instant::now();
        actor.on_tick();
        let ev = next_do_usage_ev(&mut actor).await;
        actor.on_ev(ev);
        let c = metered(&actor, "PollCounter");
        assert_eq!(
            (
                c.sql_rows_read,
                c.kv_rows_written_estimated,
                c.requests.http
            ),
            (9, 5, 3),
            "delta fold, not a second full add: {c:?}"
        );

        // Drain: the waitUntil verdict that SIGTERMs carries the
        // final tail (read 9→12 …) folded in the same round.
        *body.lock().unwrap() = do_usage_body("PollCounter", 12, 7, 6, 5, 1, 2, 4, 4, 1, 2, 3);
        let gen = actor.active.take().expect("gen1 live");
        actor.enter_draining(gen, Instant::now(), false);
        assert!(
            actor.draining[0].sigterm_at.is_none(),
            "unprobed gen must not SIGTERM yet"
        );
        let ev = next_wu_ev(&mut actor).await;
        actor.on_ev(ev);
        assert!(
            actor.draining[0].sigterm_at.is_some(),
            "pending-0 verdict SIGTERMs"
        );
        let c = metered(&actor, "PollCounter");
        assert_eq!(
            (c.sql_rows_read, c.sql_rows_written, c.alarm_rows_written),
            (12, 7, 2),
            "old generation's final counts survive the drain: {c:?}"
        );

        // Generation 2 (fresh process counters from zero) folds its
        // own snapshot on top — no reset, no double count.
        *body.lock().unwrap() = do_usage_body("PollCounter", 2, 1, 1, 1, 0, 0, 1, 0, 0, 0, 0);
        let mut gen2 = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
        gen2.id = 2;
        gen2.pid = DEAD_PID;
        gen2.spec = Box::new(do_usage_spec(
            &dir,
            crate::endpoint::WorkerEndpoint::Tcp(addr),
        ));
        actor.active = Some(gen2);
        actor.next_do_usage_poll = Instant::now();
        actor.on_tick();
        let ev = next_do_usage_ev(&mut actor).await;
        actor.on_ev(ev);
        let c = metered(&actor, "PollCounter");
        assert_eq!(
            (
                c.sql_rows_read,
                c.sql_rows_written,
                c.kv_rows_read_estimated,
                c.kv_rows_written_estimated,
                c.delete_all_calls,
                c.alarm_rows_written,
                c.requests.http,
                c.requests.rpc,
                c.requests.alarm,
                c.requests.ws_upgrade,
                c.requests.ws_messages_in,
            ),
            (14, 8, 7, 6, 1, 2, 5, 4, 1, 2, 3),
            "cumulative = gen1 final + gen2: {c:?}"
        );

        // Prometheus rows follow billing composition over the whole
        // sequence: read = (12+6) + (2+1) = 21;
        // written = (7+5+2) + (1+1+0) = 16.
        let needle = "class=\"PollCounter\"";
        assert_eq!(rendered_counter("of_host_do_rows_read_total", needle), 21.0);
        assert_eq!(
            rendered_counter("of_host_do_rows_written_total", needle),
            16.0
        );
        assert_eq!(
            rendered_counter("of_host_do_requests_total", needle),
            5.0 + 4.0 + 1.0 + 2.0 + 3.0,
            "request kinds sum into the one counter family"
        );
    }

    /// `activeSeconds` folds as a delta and `complete=false` is
    /// sticky on both the cumulative view and its gauge; a later
    /// complete snapshot cannot restore it.
    #[tokio::test]
    async fn do_usage_active_seconds_and_complete_are_folded() {
        let dir = tmpdir("do-usage-active");
        let body = Arc::new(std::sync::Mutex::new(
            "{\"w1\":{\"ActiveCounter\":{\"activeSeconds\":1.5,\"complete\":true}}}".to_string(),
        ));
        let addr = do_usage_tcp_stub(body.clone()).await;
        let mut actor = test_actor(SupervisorDeps::default());
        let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
        gen.pid = DEAD_PID;
        gen.spec = Box::new(do_usage_spec(
            &dir,
            crate::endpoint::WorkerEndpoint::Tcp(addr),
        ));
        actor.active = Some(gen);

        actor.next_do_usage_poll = Instant::now();
        actor.on_tick();
        let ev = next_do_usage_ev(&mut actor).await;
        actor.on_ev(ev);
        let c = metered(&actor, "ActiveCounter");
        assert_eq!(c.active_seconds, 1.5, "{c:?}");
        assert!(c.complete, "{c:?}");
        let needle = "class=\"ActiveCounter\"";
        assert_eq!(
            rendered_counter("of_host_do_active_seconds_total", needle),
            1.5,
            "first snapshot folds the whole duration"
        );
        assert_eq!(rendered_counter("of_host_do_usage_complete", needle), 1.0);

        // Second snapshot adds only the 0.5 s growth and overflows
        // the busy-instance cap.
        *body.lock().unwrap() =
            "{\"w1\":{\"ActiveCounter\":{\"activeSeconds\":2.0,\"complete\":false}}}".to_string();
        actor.next_do_usage_poll = Instant::now();
        actor.on_tick();
        let ev = next_do_usage_ev(&mut actor).await;
        actor.on_ev(ev);
        let c = metered(&actor, "ActiveCounter");
        assert_eq!(c.active_seconds, 2.0, "delta only, not the total twice");
        assert!(!c.complete, "{c:?}");
        assert_eq!(
            rendered_counter("of_host_do_active_seconds_total", needle),
            2.0
        );
        assert_eq!(
            rendered_counter("of_host_do_usage_complete", needle),
            0.0,
            "overflowed class is reported partial"
        );

        // A later complete snapshot (or generation) cannot undo it.
        *body.lock().unwrap() =
            "{\"w1\":{\"ActiveCounter\":{\"activeSeconds\":3.0,\"complete\":true}}}".to_string();
        actor.next_do_usage_poll = Instant::now();
        actor.on_tick();
        let ev = next_do_usage_ev(&mut actor).await;
        actor.on_ev(ev);
        let c = metered(&actor, "ActiveCounter");
        assert_eq!(c.active_seconds, 3.0, "{c:?}");
        assert!(!c.complete, "complete=false is sticky: {c:?}");
        assert_eq!(
            rendered_counter("of_host_do_active_seconds_total", needle),
            3.0
        );
        assert_eq!(
            rendered_counter("of_host_do_usage_complete", needle),
            0.0,
            "a complete flag cannot restore a partial class"
        );
    }

    /// With the waitUntil grace disabled there is no bundled fetch,
    /// so SIGTERM defers for one standalone final probe — and only
    /// for generations that declare DO storage.
    #[tokio::test]
    async fn do_usage_final_probe_defers_sigterm_when_grace_zero() {
        let dir = tmpdir("do-usage-final");
        let body = Arc::new(std::sync::Mutex::new(do_usage_body(
            "FinalCounter",
            5,
            3,
            0,
            0,
            0,
            0,
            1,
            0,
            0,
            0,
            0,
        )));
        let addr = do_usage_tcp_stub(body.clone()).await;
        let mut actor = test_actor(SupervisorDeps::default());
        actor.wait_until_grace = Duration::ZERO;
        let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
        gen.pid = DEAD_PID;
        gen.spec = Box::new(do_usage_spec(
            &dir,
            crate::endpoint::WorkerEndpoint::Tcp(addr),
        ));
        actor.enter_draining(gen, Instant::now(), false);
        assert!(
            actor.draining[0].sigterm_at.is_none(),
            "SIGTERM must wait for the final usage fold"
        );
        let ev = next_do_usage_ev(&mut actor).await;
        assert!(
            matches!(
                ev,
                Ev::DoUsageResult {
                    final_probe: true,
                    ..
                }
            ),
            "expected the final probe result"
        );
        actor.on_ev(ev);
        assert!(
            actor.draining[0].sigterm_at.is_some(),
            "SIGTERM follows the final fold in the same turn"
        );
        let c = metered(&actor, "FinalCounter");
        assert_eq!((c.sql_rows_read, c.sql_rows_written), (5, 3), "{c:?}");
    }

    /// A generation with DO storage but NO probe endpoint has no
    /// usage surface to fold — the grace-zero drain SIGTERMs in the
    /// same turn (regression: the final-fold guard must not fire
    /// without an endpoint).
    #[tokio::test]
    async fn do_usage_final_probe_skipped_without_endpoint() {
        let dir = tmpdir("do-usage-noendpoint");
        let mut actor = test_actor(SupervisorDeps::default());
        actor.wait_until_grace = Duration::ZERO;
        let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
        gen.pid = DEAD_PID;
        let mut spec = test_spec(&dir);
        spec.do_storage = Some(crate::spec::DoStorageSpec {
            tenant_dir: dir.to_path_buf(),
            worker_classes: BTreeMap::from([("w1".to_string(), vec!["a".repeat(64)])]),
            transfer_sources: BTreeMap::new(),
        });
        gen.spec = Box::new(spec);
        actor.enter_draining(gen, Instant::now(), false);
        assert!(
            actor.draining[0].sigterm_at.is_some(),
            "no endpoint → same-turn SIGTERM, no final probe"
        );
        assert!(
            actor.draining[0].usage_final_probe.is_none(),
            "no final probe may be armed without an endpoint"
        );
    }

    /// Probe failure at poll time and at final-fold time keeps the
    /// last-known totals, counts the failure, and never stalls the
    /// drain.
    #[tokio::test]
    async fn do_usage_probe_failure_keeps_last_known_totals() {
        let dir = tmpdir("do-usage-fail");
        let body = Arc::new(std::sync::Mutex::new(do_usage_body(
            "FailCounter",
            5,
            3,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        )));
        let addr = do_usage_tcp_stub(body.clone()).await;
        let mut actor = test_actor(SupervisorDeps::default());
        let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
        gen.pid = DEAD_PID;
        gen.spec = Box::new(do_usage_spec(
            &dir,
            crate::endpoint::WorkerEndpoint::Tcp(addr),
        ));
        actor.active = Some(gen);
        actor.next_do_usage_poll = Instant::now();
        actor.on_tick();
        let ev = next_do_usage_ev(&mut actor).await;
        actor.on_ev(ev);
        assert_eq!(metered(&actor, "FailCounter").sql_rows_read, 5);

        // Poll failure: garbage body → totals unchanged.
        *body.lock().unwrap() = "not json".to_string();
        actor.next_do_usage_poll = Instant::now();
        actor.on_tick();
        let ev = next_do_usage_ev(&mut actor).await;
        actor.on_ev(ev);
        let c = metered(&actor, "FailCounter");
        assert_eq!(
            (c.sql_rows_read, c.sql_rows_written),
            (5, 3),
            "failed poll keeps last-known totals: {c:?}"
        );
        assert!(
            crate::metrics::registry()
                .render()
                .contains("of_host_do_usage_probe_failures_total{kind=\"poll\""),
            "poll failure must be counted"
        );

        // Final-fold failure on the grace-zero path: SIGTERM still
        // follows the failed probe, totals unchanged.
        actor.wait_until_grace = Duration::ZERO;
        let gen = actor.active.take().expect("gen live");
        actor.enter_draining(gen, Instant::now(), false);
        assert!(actor.draining[0].sigterm_at.is_none());
        let ev = next_do_usage_ev(&mut actor).await;
        assert!(
            matches!(
                ev,
                Ev::DoUsageResult {
                    final_probe: true,
                    ..
                }
            ),
            "expected the final probe result"
        );
        actor.on_ev(ev);
        assert!(
            actor.draining[0].sigterm_at.is_some(),
            "failed final probe SIGTERMs, never stalls"
        );
        let c = metered(&actor, "FailCounter");
        assert_eq!((c.sql_rows_read, c.sql_rows_written), (5, 3), "{c:?}");
        assert!(
            crate::metrics::registry()
                .render()
                .contains("of_host_do_usage_probe_failures_total{kind=\"final\""),
            "final probe failure must be counted"
        );
    }

    /// A draining generation whose probe reports pending>0 must NOT be
    /// SIGTERMed — the SIGTERM waits for a Pending(0) verdict or grace.
    #[tokio::test]
    async fn waituntil_pending_defers_sigterm_until_zero() {
        let dir = tmpdir("mig12-pending");
        let addr = wu_tcp_stub("{\"pending\":2,\"failed\":0}").await;
        let mut actor = test_actor(SupervisorDeps::default());
        let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
        gen.pid = DEAD_PID;
        gen.spec = Box::new(wu_spec(&dir, crate::endpoint::WorkerEndpoint::Tcp(addr)));
        let now = Instant::now();
        actor.enter_draining(gen, now, false);
        assert!(
            actor.draining[0].sigterm_at.is_none(),
            "unprobed waitUntil gen must not be SIGTERMed in the same turn"
        );
        let ev = next_wu_ev(&mut actor).await;
        actor.on_ev(ev);
        assert!(
            actor.draining[0].sigterm_at.is_none(),
            "pending>0 verdict must keep deferring SIGTERM"
        );
    }

    /// Pending(0) is a clean verdict — SIGTERM without waiting out grace.
    #[tokio::test]
    async fn waituntil_pending_zero_sigterms() {
        let dir = tmpdir("mig12-zero");
        let addr = wu_tcp_stub("{\"pending\":0,\"failed\":0}").await;
        let mut actor = test_actor(SupervisorDeps::default());
        let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
        gen.pid = DEAD_PID;
        gen.spec = Box::new(wu_spec(&dir, crate::endpoint::WorkerEndpoint::Tcp(addr)));
        let now = Instant::now();
        actor.enter_draining(gen, now, false);
        let ev = next_wu_ev(&mut actor).await;
        actor.on_ev(ev);
        assert!(
            actor.draining[0].sigterm_at.is_some(),
            "pending=0 verdict must SIGTERM immediately"
        );
    }

    /// Probe channel failure is a failed probe, never a drain stall:
    /// SIGTERM follows the Failed verdict and the drop is counted.
    #[tokio::test]
    async fn waituntil_probe_failure_sigterms_and_counts_drop() {
        let dir = tmpdir("mig12-probe-fail");
        // Nothing listens → connect refused → verdict Failed.
        let ep = crate::endpoint::WorkerEndpoint::Tcp("127.0.0.1:9".parse().unwrap());
        let mut actor = test_actor(SupervisorDeps::default());
        actor.tenant_id = "t-wu-fail".into();
        let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
        gen.pid = DEAD_PID;
        gen.spec = Box::new(wu_spec(&dir, ep));
        let now = Instant::now();
        actor.enter_draining(gen, now, false);
        let ev = next_wu_ev(&mut actor).await;
        actor.on_ev(ev);
        assert!(
            actor.draining[0].sigterm_at.is_some(),
            "failed probe must SIGTERM, never stall the drain"
        );
        let rendered = crate::metrics::registry().render();
        assert!(
            rendered.contains("of_host_waituntil_dropped_total{reason=\"probe_failed\"}"),
            "probe_failed drop must be counted: {rendered}"
        );
    }

    /// Grace expiry while pending>0: SIGTERM + dropped metric with
    /// reason grace_expired (never a hang past wait_until_grace).
    #[tokio::test]
    async fn waituntil_grace_expiry_sigterms_and_counts_drop() {
        let dir = tmpdir("mig12-grace");
        let addr = wu_tcp_stub("{\"pending\":3,\"failed\":0}").await;
        let mut actor = test_actor(SupervisorDeps::default());
        actor.tenant_id = "t-wu-grace".into();
        actor.wait_until_grace = Duration::from_millis(200);
        let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
        gen.pid = DEAD_PID;
        gen.spec = Box::new(wu_spec(&dir, crate::endpoint::WorkerEndpoint::Tcp(addr)));
        let now = Instant::now();
        actor.enter_draining(gen, now, false);
        let ev = next_wu_ev(&mut actor).await;
        actor.on_ev(ev); // Pending(3) recorded
        assert!(actor.draining[0].sigterm_at.is_none());
        actor.service_draining(now + Duration::from_millis(500));
        assert!(
            actor.draining[0].sigterm_at.is_some(),
            "grace expiry must SIGTERM"
        );
        let rendered = crate::metrics::registry().render();
        assert!(
            rendered.contains("of_host_waituntil_dropped_total{reason=\"grace_expired\"}"),
            "grace_expired drop must be counted: {rendered}"
        );
    }

    /// An in-flight probe past probe_timeout resolves to Failed — the
    /// generation is SIGTERMed rather than parked on a dead channel.
    #[tokio::test]
    async fn waituntil_probe_timeout_is_failure_not_stall() {
        let dir = tmpdir("mig12-timeout");
        // Accept and never answer — the socket-level timeout bounds it.
        use tokio::io::AsyncReadExt;
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let mut buf = [0u8; 256];
                let _ = s.read(&mut buf).await;
                tokio::time::sleep(Duration::from_secs(60)).await;
            }
        });
        let mut actor = test_actor(SupervisorDeps::default());
        actor.probe_timeout = Duration::from_millis(80);
        let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
        gen.pid = DEAD_PID;
        gen.spec = Box::new(wu_spec(&dir, crate::endpoint::WorkerEndpoint::Tcp(addr)));
        let now = Instant::now();
        actor.enter_draining(gen, now, false);
        assert!(actor.draining[0].sigterm_at.is_none());
        actor.service_draining(now + Duration::from_millis(200));
        assert!(
            actor.draining[0].sigterm_at.is_some(),
            "expired probe resolves Failed → SIGTERM, not a hang"
        );
    }

    /// drain_timeout is the TOTAL cap — a generation still waiting on
    /// waitUntil at the deadline is SIGKILLed, never allowed past it.
    #[tokio::test]
    async fn waituntil_drain_deadline_still_sigkills() {
        let dir = tmpdir("mig12-deadline");
        let ep = crate::endpoint::WorkerEndpoint::Tcp("127.0.0.1:9".parse().unwrap());
        let mut actor = test_actor(SupervisorDeps::default());
        actor.tenant_id = "t-wu-deadline".into();
        actor.wait_until_grace = Duration::from_secs(300); // grace > drain
        let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
        gen.pid = DEAD_PID;
        gen.spec = Box::new(wu_spec(&dir, ep));
        let now = Instant::now();
        actor.enter_draining(gen, now, false);
        actor.service_draining(now + actor.drain_timeout + Duration::from_secs(1));
        let g = &actor.draining[0];
        assert!(g.killed, "still-waiting gen at drain deadline → SIGKILL");
        assert!(g.sigterm_at.is_none(), "deadline kill skips SIGTERM");
        let rendered = crate::metrics::registry().render();
        assert!(
            rendered.contains("of_host_waituntil_dropped_total{reason=\"drain_deadline\"}"),
            "drain_deadline drop must be counted: {rendered}"
        );
    }

    /// next_wake stays bounded while a generation waits on waitUntil:
    /// probe retry / probe timeout / grace — never the 5 s monitor tick.
    #[tokio::test]
    async fn next_wake_bounded_during_waituntil_wait() {
        let dir = tmpdir("mig12-wake");
        let addr = wu_tcp_stub("{\"pending\":1,\"failed\":0}").await;
        let mut actor = test_actor(SupervisorDeps::default());
        actor.next_monitor = Instant::now() + Duration::from_secs(3600);
        let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
        gen.pid = DEAD_PID;
        gen.spec = Box::new(wu_spec(&dir, crate::endpoint::WorkerEndpoint::Tcp(addr)));
        let now = Instant::now();
        actor.enter_draining(gen, now, false);
        let wake = actor.next_wake();
        assert!(
            wake <= now + actor.probe_timeout + Duration::from_millis(100),
            "waiting gen must wake at probe timeout at latest, got {wake:?}"
        );
    }

    /// wu_pending_probe: parse contract — pending counted, `failed`
    /// and malformed/closed channels all fail closed to None.
    #[tokio::test]
    async fn wu_pending_probe_parse_contract() {
        let addr = wu_tcp_stub("{\"pending\":4,\"failed\":0}").await;
        let ep = crate::endpoint::WorkerEndpoint::Tcp(addr);
        let n = tokio::task::spawn_blocking(move || wu_pending_probe(&ep, Duration::from_secs(2)))
            .await
            .unwrap();
        assert_eq!(n, Some(4));

        // `failed` fan-out counts as a failed probe — never trusted.
        let addr = wu_tcp_stub("{\"pending\":4,\"failed\":1}").await;
        let ep = crate::endpoint::WorkerEndpoint::Tcp(addr);
        let n = tokio::task::spawn_blocking(move || wu_pending_probe(&ep, Duration::from_secs(2)))
            .await
            .unwrap();
        assert_eq!(n, None);

        // Malformed body → None. Connection refused → None.
        let addr = wu_tcp_stub("not json").await;
        let ep = crate::endpoint::WorkerEndpoint::Tcp(addr);
        let n = tokio::task::spawn_blocking(move || wu_pending_probe(&ep, Duration::from_secs(2)))
            .await
            .unwrap();
        assert_eq!(n, None);
        let ep = crate::endpoint::WorkerEndpoint::Tcp("127.0.0.1:9".parse().unwrap());
        let n =
            tokio::task::spawn_blocking(move || wu_pending_probe(&ep, Duration::from_millis(500)))
                .await
                .unwrap();
        assert_eq!(n, None);
    }

    /// Fake workerd on a unix socket: one connection, reads the request,
    /// writes `response`, then holds the connection open for `hold`
    /// (closes immediately when `hold` is zero).
    fn wu_unix_stub(
        name: &str,
        response: &'static str,
        hold: Duration,
    ) -> (tempfile::TempDir, std::path::PathBuf) {
        use std::io::{Read, Write};
        let dir = tempfile::Builder::new()
            .prefix("wu")
            .tempdir_in("/tmp")
            .unwrap();
        let path = dir.path().join(format!("{name}.sock"));
        let l = std::os::unix::net::UnixListener::bind(&path).unwrap();
        std::thread::spawn(move || {
            if let Ok((mut st, _)) = l.accept() {
                let mut req = [0u8; 1024];
                let _ = st.read(&mut req);
                let _ = st.write_all(response.as_bytes());
                let _ = st.flush();
                if !hold.is_zero() {
                    std::thread::sleep(hold);
                }
            }
        });
        (dir, path)
    }

    async fn wu_probe_unix(path: std::path::PathBuf, timeout: Duration) -> (Option<u64>, Duration) {
        let ep = crate::endpoint::WorkerEndpoint::Unix(path);
        let t0 = Instant::now();
        let n = tokio::task::spawn_blocking(move || wu_pending_probe(&ep, timeout))
            .await
            .unwrap();
        (n, t0.elapsed())
    }

    /// Real workerd keeps the connection open after a Content-Length
    /// response: the probe must return on the body, not the 2 s timeout.
    #[tokio::test]
    async fn wu_probe_content_length_returns_without_eof() {
        let (_d, path) = wu_unix_stub(
            "cl",
            "HTTP/1.1 200 OK\r\nContent-Length: 24\r\n\r\n{\"pending\":3,\"failed\":0}",
            Duration::from_secs(5),
        );
        let (n, took) = wu_probe_unix(path, Duration::from_secs(2)).await;
        assert_eq!(n, Some(3));
        assert!(took < Duration::from_millis(500), "took {took:?}");
    }

    /// Header name matching is case-insensitive.
    #[tokio::test]
    async fn wu_probe_content_length_case_insensitive() {
        let (_d, path) = wu_unix_stub(
            "cli",
            "HTTP/1.1 200 OK\r\ncontent-length: 24\r\n\r\n{\"pending\":0,\"failed\":0}",
            Duration::from_secs(5),
        );
        let (n, took) = wu_probe_unix(path, Duration::from_secs(2)).await;
        assert_eq!(n, Some(0));
        assert!(took < Duration::from_millis(500), "took {took:?}");
    }

    #[tokio::test]
    async fn wu_probe_oversized_content_length_fails_closed() {
        let (_d, path) = wu_unix_stub(
            "big",
            "HTTP/1.1 200 OK\r\nContent-Length: 99999\r\n\r\n{\"pending\":0}",
            Duration::from_secs(5),
        );
        let (n, took) = wu_probe_unix(path, Duration::from_secs(2)).await;
        assert_eq!(n, None);
        assert!(took < Duration::from_millis(500), "took {took:?}");
    }

    #[tokio::test]
    async fn wu_probe_chunked_fails_closed() {
        let (_d, path) = wu_unix_stub(
            "chk",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n18\r\n{\"pending\":0,\"failed\":0}\r\n0\r\n\r\n",
            Duration::from_secs(5),
        );
        let (n, took) = wu_probe_unix(path, Duration::from_secs(2)).await;
        assert_eq!(n, None);
        assert!(took < Duration::from_millis(500), "took {took:?}");
    }

    #[tokio::test]
    async fn wu_probe_invalid_content_length_fails_closed() {
        let (_d, path) = wu_unix_stub(
            "bad",
            "HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\n{\"pending\":0}",
            Duration::from_secs(5),
        );
        let (n, took) = wu_probe_unix(path, Duration::from_secs(2)).await;
        assert_eq!(n, None);
        assert!(took < Duration::from_millis(500), "took {took:?}");
    }

    /// No Content-Length + peer closes: EOF still delimits (old behaviour).
    #[tokio::test]
    async fn wu_probe_no_content_length_reads_to_eof() {
        let (_d, path) = wu_unix_stub(
            "eof",
            "HTTP/1.1 200 OK\r\n\r\n{\"pending\":7,\"failed\":0}",
            Duration::ZERO,
        );
        let (n, _) = wu_probe_unix(path, Duration::from_secs(2)).await;
        assert_eq!(n, Some(7));
    }

    // The probe-response framing itself is unit-tested in
    // `crate::do_usage::tests::response_progress_framing` (the logic
    // moved there with the shared `probe_http_get`).

    /// No waitUntil endpoint on the spec (legacy launch) → the drain is
    /// byte-identical to before: idle → SIGTERM in the same turn.
    #[tokio::test]
    async fn waituntil_absent_endpoint_sigterms_immediately() {
        let dir = tmpdir("mig12-absent");
        let mut actor = test_actor(SupervisorDeps::default());
        let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
        gen.pid = DEAD_PID;
        let now = Instant::now();
        actor.enter_draining(gen, now, false);
        assert!(
            actor.draining[0].sigterm_at.is_some(),
            "gen without waituntil endpoint keeps the MIG-11 same-turn SIGTERM"
        );
    }

    // ---------- MIG-12-r2: do_switch-bounded waitUntil grace ----------

    /// A do_switch draining generation's waitUntil wait ends at the
    /// do-switch grace — NOT the global `wait_until_grace`: its drain
    /// sits inside the switch-hold window, so the SIGTERM lands at the
    /// shorter bound, the drop is `do_switch_grace_expired`, and the
    /// `waituntil_wait` stage records the idle→SIGTERM span.
    #[tokio::test]
    async fn waituntil_do_switch_grace_truncates_sigterm() {
        let dir = tmpdir("mig12r2-do-grace");
        let addr = wu_tcp_stub("{\"pending\":3,\"failed\":0}").await;
        let mut actor = test_actor(SupervisorDeps::default());
        actor.tenant_id = "t-wu-do".into();
        actor.wait_until_grace = Duration::from_secs(30);
        actor.do_switch_wait_until_grace = Duration::from_millis(200);
        let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
        gen.pid = DEAD_PID;
        gen.spec = Box::new(wu_spec(&dir, crate::endpoint::WorkerEndpoint::Tcp(addr)));
        let now = Instant::now();
        actor.enter_draining(gen, now, true);
        assert!(actor.draining[0].do_switch);
        assert!(actor.draining[0].sigterm_at.is_none());
        let ev = next_wu_ev(&mut actor).await;
        actor.on_ev(ev); // Pending(3) recorded
        assert!(
            actor.draining[0].sigterm_at.is_none(),
            "pending>0 inside the do-switch grace must still defer"
        );
        // Past the 200 ms do-switch bound but far inside the global
        // 30 s one — only the do-switch bound can explain a SIGTERM.
        actor.service_draining(now + Duration::from_millis(500));
        assert!(
            actor.draining[0].sigterm_at.is_some(),
            "do_switch gen must SIGTERM at the do-switch grace"
        );
        let rendered = crate::metrics::registry().render();
        assert!(
            rendered
                .contains("of_host_waituntil_dropped_total{reason=\"do_switch_grace_expired\"}"),
            "do_switch_grace_expired drop must be counted: {rendered}"
        );
        assert!(
            rendered.contains("stage=\"waituntil_wait\""),
            "waituntil_wait stage must be observed for do_switch gens: {rendered}"
        );
    }

    /// A NON-do_switch draining generation ignores the do-switch bound
    /// entirely — it still waits out the global `wait_until_grace`.
    #[tokio::test]
    async fn waituntil_non_do_switch_keeps_global_grace() {
        let dir = tmpdir("mig12r2-nondo");
        let addr = wu_tcp_stub("{\"pending\":1,\"failed\":0}").await;
        let mut actor = test_actor(SupervisorDeps::default());
        actor.wait_until_grace = Duration::from_millis(600);
        actor.do_switch_wait_until_grace = Duration::from_millis(100);
        let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
        gen.pid = DEAD_PID;
        gen.spec = Box::new(wu_spec(&dir, crate::endpoint::WorkerEndpoint::Tcp(addr)));
        let now = Instant::now();
        actor.enter_draining(gen, now, false);
        let ev = next_wu_ev(&mut actor).await;
        actor.on_ev(ev); // Pending(1)
                         // Past the 100 ms do-switch bound — irrelevant here; inside
                         // the 600 ms global grace, the gen must still be waiting.
        actor.service_draining(now + Duration::from_millis(300));
        assert!(
            actor.draining[0].sigterm_at.is_none(),
            "non-do_switch gen must wait out the global grace, not the do-switch one"
        );
        actor.service_draining(now + Duration::from_millis(700));
        assert!(
            actor.draining[0].sigterm_at.is_some(),
            "global grace expiry still SIGTERMs"
        );
    }

    /// `do_switch_wait_until_grace = 0` disables the wait for do_switch
    /// generations only — an idle one SIGTERMs in the same turn (the
    /// MIG-11 zero-added-latency path), probe never consulted.
    #[tokio::test]
    async fn waituntil_do_switch_grace_zero_sigterms_same_turn() {
        let dir = tmpdir("mig12r2-do-zero");
        let addr = wu_tcp_stub("{\"pending\":9,\"failed\":0}").await;
        let mut actor = test_actor(SupervisorDeps::default());
        actor.wait_until_grace = Duration::from_secs(30);
        actor.do_switch_wait_until_grace = Duration::ZERO;
        let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
        gen.pid = DEAD_PID;
        gen.spec = Box::new(wu_spec(&dir, crate::endpoint::WorkerEndpoint::Tcp(addr)));
        actor.enter_draining(gen, Instant::now(), true);
        assert!(
            actor.draining[0].sigterm_at.is_some(),
            "do-switch grace = 0 → same-turn SIGTERM (no waitUntil wait)"
        );
        assert!(
            actor.draining[0].wu_probe.is_none(),
            "disabled wait must not spawn a probe"
        );
    }

    // ---- MIG-13: DO-reachability taint for early-flip ----

    fn taint_worker(
        worker_id: &str,
        bindings: Vec<snapshot_protocol::compute_desired::BindingDesired>,
        has_do: bool,
    ) -> snapshot_protocol::compute_desired::WorkerDesired {
        use snapshot_protocol::compute_desired::{
            DoClassDesired, RouteDesired, VersionDesired, WorkerDesired, WorkerQuotas,
        };
        WorkerDesired {
            network_id: None,
            cache: None,
            containers: vec![],
            worker_id: worker_id.into(),
            name: worker_id.into(),
            active_version: VersionDesired {
                version_id: "v1".into(),
                artifact_digest: "0".repeat(64),
                compatibility_date: "2024-01-01".into(),
                compatibility_flags: vec![],
                tag: String::new(),
                created_at: String::new(),
            },
            bindings,
            routes: vec![RouteDesired {
                hostname: format!("{worker_id}.test"),
            }],
            crons: vec![],
            queue_consumers: vec![],
            observability: None,
            durable_object_classes: if has_do {
                vec![DoClassDesired {
                    class_name: "C".into(),
                    unique_key: "a".repeat(64),
                    enable_sql: true,
                    from_worker_id: None,
                }]
            } else {
                vec![]
            },
            workflows: vec![],
            tail_consumers: vec![],
            streaming_tail_consumers: vec![],
            preview: None,
            quotas: WorkerQuotas {
                cpu_ms: 50,
                memory_mb: 128,
                subrequests: 0,
                outbound_connections: 0,
            },
            traffic_split: Vec::new(),
        }
    }
    fn taint_tenant(
        workers: Vec<snapshot_protocol::compute_desired::WorkerDesired>,
    ) -> std::collections::BTreeSet<String> {
        do_tainted_workers(&snapshot_protocol::compute_desired::TenantDesired {
            networks: Vec::new(),
            edge_security: None,
            standalone_containers: Vec::new(),
            tenant_id: "t".into(),
            workers,
            flagship_apps: Vec::new(),
        })
    }

    #[test]
    fn taint_marks_do_declarers_and_do_binding_callers() {
        use snapshot_protocol::compute_desired::{BindingDesired, DoBindingDesired};
        // w0 declares a DO class; w1 binds it cross-worker; w2 plain.
        let tainted = taint_tenant(vec![
            taint_worker("w0", vec![], true),
            taint_worker(
                "w1",
                vec![BindingDesired::DurableObject(DoBindingDesired {
                    name: "D".into(),
                    class_name: "C".into(),
                    service_worker_id: Some("w0".into()),
                })],
                false,
            ),
            taint_worker("w2", vec![], false),
        ]);
        assert!(tainted.contains("w0"), "declarer tainted");
        assert!(tainted.contains("w1"), "cross-worker DO caller tainted");
        assert!(!tainted.contains("w2"), "unrelated worker flips early");
    }

    #[test]
    fn taint_propagates_through_service_bindings() {
        use snapshot_protocol::compute_desired::{BindingDesired, ServiceBinding};
        // w0 DO declarer <- w1 service-binds w0 <- w2 service-binds w1.
        let tainted = taint_tenant(vec![
            taint_worker("w0", vec![], true),
            taint_worker(
                "w1",
                vec![BindingDesired::Service(ServiceBinding {
                    name: "S".into(),
                    worker_id: "w0".into(),
                    entrypoint: None,
                    props: None,
                })],
                false,
            ),
            taint_worker(
                "w2",
                vec![BindingDesired::Service(ServiceBinding {
                    name: "S".into(),
                    worker_id: "w1".into(),
                    entrypoint: None,
                    props: None,
                })],
                false,
            ),
        ]);
        assert_eq!(
            tainted,
            ["w0", "w1", "w2"].into_iter().map(String::from).collect(),
            "transitive service-binding callers reach the namespace"
        );
    }

    /// MIG-13: aborting a switch with NO live generation must clear
    /// every published route map — otherwise early-flip slots of a
    /// killed warm generation stay routable and held requests resolve
    /// to dead sockets.
    #[tokio::test]
    async fn abort_pending_clears_early_maps_without_active() {
        let mut actor = test_actor(SupervisorDeps::default());
        actor.runtime.test_install(BTreeMap::from([(
            "w0".to_string(),
            crate::endpoint::WorkerEndpoint::Unix(PathBuf::from("/nonexistent/w0.sock")),
        )]));
        assert!(!actor.runtime.routing.load().is_empty());
        actor.abort_pending();
        assert!(
            actor.runtime.routing.load().is_empty(),
            "no live generation -> early-flip routes must not survive the abort"
        );
        assert!(actor.runtime.qconsumer_routing.load().is_empty());
        assert!(actor.runtime.cron_routing.load().is_empty());
    }

    #[test]
    fn taint_empty_when_no_do() {
        let tainted = taint_tenant(vec![
            taint_worker("w0", vec![], false),
            taint_worker("w1", vec![], false),
        ]);
        assert!(tainted.is_empty());
    }

    #[test]
    fn taint_marks_worker_loader_holders() {
        use snapshot_protocol::compute_desired::{BindingDesired, WorkerLoaderBinding};
        // A loader holder can fetch DO classes out of dynamic code —
        // an actor-namespace path the static graph cannot see.
        let tainted = taint_tenant(vec![
            taint_worker(
                "w0",
                vec![BindingDesired::WorkerLoader(WorkerLoaderBinding {
                    name: "LOADER".into(),
                })],
                false,
            ),
            taint_worker("w1", vec![], false),
        ]);
        assert!(tainted.contains("w0"), "loader holder tainted");
        assert!(!tainted.contains("w1"), "unrelated worker untainted");
    }

    // ---- MIG-13-r2: prewarm hardening ----

    fn prewarm_ctx(dir: &Path, seq: u64, warm: Option<WarmGen>) -> PrewarmCtx {
        PrewarmCtx {
            seq,
            attempt: Box::new(test_spec(dir)),
            desired: Box::new(test_spec(dir)),
            task: None,
            warm,
            live_config: dir.join("config.live.capnp"),
            work_dir: dir.to_path_buf(),
            child_pid: Arc::new(AtomicU32::new(0)),
            started_at: Instant::now(),
            expires_at: Instant::now() + Duration::from_secs(60),
        }
    }

    /// A parked warm generation: a real `sleep` stands in for workerd
    /// (own process group, like the launcher arranges) so exit polls
    /// and group kills exercise real process state.
    async fn fake_warm_gen(dir: &Path, swap_needed: bool) -> WarmGen {
        let (_a, b) = tokio::net::UnixStream::pair().unwrap();
        let child = {
            let mut cmd = tokio::process::Command::new("sleep");
            cmd.arg("60").process_group(0);
            cmd.spawn().unwrap()
        };
        let pid = child.id().expect("fresh spawn has pid");
        WarmGen {
            swap_needed,
            gen: PendingGen {
                spec: Box::new(test_spec(dir)),
                pid,
                child: crate::launch::GroupChild::wrap(child, pid),
                control: b,
                endpoints: Default::default(),
                qconsumer_endpoints: Default::default(),
                wfops_endpoints: Default::default(),
                cron_endpoints: Default::default(),
                leases: vec![],
                do_usage: Default::default(),
            },
            early: EarlyFlip::default(),
            warmed_at: Instant::now(),
        }
    }

    /// H1: `start_prewarm` materializes the watched live config via
    /// the shared atomic writer — 0600 (the twin can carry
    /// secret-bearing text), tmp-in-dir + rename — strips the marker,
    /// and repoints every disk path at owned scratch dirs (chowned to
    /// the tenant uid when the host is root; the launcher's
    /// spawn-side ownership check is the hard fail otherwise).
    #[tokio::test]
    async fn start_prewarm_writes_live_config_secure() {
        let dir = tmpdir("prewarm-secure");
        let text = concat!(
            "using Workerd = import \"/workerd/workerd.capnp\";\n",
            "const config :Workerd.Config = (\n",
            "  services = [ (name = \"do-storage-w0\", disk = (path = \"/real/do/w0\", writable = true)) ],\n",
            "  sockets = [\n",
            "    (name = \"sock-w0\", address = \"unix:/x/sock-w0.sock\", http = (), service = \"worker-w0\"),\n",
            "    (name = \"of-wu\", address = \"unix:/x/of-wu.sock\", http = (), service = \"of-wu-probe\"),\n",
            "    (name = \"of-switch\", address = \"unix:/x/of-sw.sock\", http = (), service = \"of-wu-probe\"),\n",
            "  ],\n",
            ");\n",
        );
        let config_path = dir.join("config.capnp");
        std::fs::write(&config_path, text).unwrap();
        let mut spec = test_spec(&dir);
        spec.config_path = config_path;
        spec.isolation = Some(crate::spec::TenantIsolation {
            uid: 4242,
            gid: 4242,
        });
        spec.do_storage = Some(crate::spec::DoStorageSpec {
            tenant_dir: dir.join("do"),
            worker_classes: Default::default(),
            transfer_sources: Default::default(),
        });
        let mut actor = test_actor(SupervisorDeps::default());
        actor.start_prewarm(&spec, &spec).expect("prewarm starts");
        let ctx = actor.prewarm.take().expect("ctx parked");
        assert!(ctx.task.is_some(), "spawn task dispatched");
        if let Some(t) = ctx.task {
            t.abort();
        }
        let live = dir.join("config.live.capnp");
        let meta = std::fs::metadata(&live).unwrap();
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        let twin = std::fs::read_to_string(&live).unwrap();
        assert!(!twin.contains("of-switch"), "marker stripped: {twin}");
        let scratch = dir.join("prewarm-disks").canonicalize().unwrap();
        assert!(scratch.join("disk-0").is_dir(), "scratch disk created");
        assert!(twin.contains(&scratch.join("disk-0").to_string_lossy().to_string()));
        assert!(!twin.contains("/real/do"), "no live path leaked: {twin}");
        assert!(!std::path::Path::new("/real/do").exists());
    }

    /// H0: a DO spec whose render carries no `of-switch` marker
    /// cannot prove reload completion — `start_prewarm` refuses and
    /// the serialized path owns the switch (never a false success).
    #[tokio::test]
    async fn prewarm_refused_without_marker() {
        let dir = tmpdir("prewarm-nomarker");
        let text = concat!(
            "const config :Workerd.Config = (\n",
            "  services = [ (name = \"do-storage-w0\", disk = (path = \"/real/do/w0\", writable = true)) ],\n",
            "  sockets = [\n",
            "    (name = \"sock-w0\", address = \"unix:/x/sock-w0.sock\", http = (), service = \"worker-w0\"),\n",
            "  ],\n",
            ");\n",
        );
        let config_path = dir.join("config.capnp");
        std::fs::write(&config_path, text).unwrap();
        let mut spec = test_spec(&dir);
        spec.config_path = config_path;
        spec.do_storage = Some(crate::spec::DoStorageSpec {
            tenant_dir: dir.join("do"),
            worker_classes: Default::default(),
            transfer_sources: Default::default(),
        });
        let mut actor = test_actor(SupervisorDeps::default());
        let err = actor.start_prewarm(&spec, &spec);
        assert!(err.is_err(), "no marker -> no prewarm");
        assert!(actor.prewarm.is_none());
    }

    /// M1: a prewarm failure lands on the SAME handler as a classic
    /// launch failure — attribution, active=None circuit accounting
    /// and the bounded retry are the shared semantics the bespoke
    /// branch skipped.
    #[tokio::test]
    async fn prewarm_failure_routes_through_launch_failed() {
        let dir = tmpdir("prewarm-m1");
        let mut actor = test_actor(SupervisorDeps::default());
        actor.runtime.test_set_state(TenantState::Ready);
        actor.prewarm = Some(prewarm_ctx(&dir, 7, None));
        actor.on_ev(Ev::PrewarmDone {
            seq: 7,
            result: Err(SpawnFailure {
                reason: "ready-timeout",
                detail: Some("worker-w0 blew up".into()),
            }),
        });
        assert!(actor.prewarm.is_none(), "ctx consumed");
        assert!(!actor.runtime.serving(), "no live gen -> not serving");
        assert!(actor.runtime.last_error().is_some());
        assert!(actor.retry_at.is_some(), "bounded retry armed");
        assert_eq!(actor.runtime.stats.launch_fails.load(Ordering::Relaxed), 1);
    }

    /// M3: a prewarm SPAWN in flight is a launch attempt — a stray
    /// `start_pending_launch` (retry tick, monitor restart) must not
    /// stack a third workerd on (old gen + warm spawn).
    #[tokio::test]
    async fn prewarm_in_flight_blocks_extra_launch() {
        let dir = tmpdir("prewarm-m3-guard");
        let mut actor = test_actor(SupervisorDeps::default());
        actor.runtime.test_set_state(TenantState::Ready);
        let mut ctx = prewarm_ctx(&dir, 3, None);
        ctx.task = Some(tokio::spawn(std::future::pending::<()>()));
        actor.prewarm = Some(ctx);
        actor.start_pending_launch(false);
        assert!(actor.pending.is_none() && actor.preflight.is_none());
    }

    /// M3: the armed warm generation is consumed BEFORE retry
    /// reassembly — a reassembled spec would allocate a fresh gen-<n>
    /// dir the already-running process never uses (the leak).
    #[tokio::test]
    async fn warm_consumed_before_retry_reassembly() {
        let dir = tmpdir("prewarm-m3-order");
        let calls = Arc::new(AtomicUsize::new(0));
        struct CountAsm(Arc<AtomicUsize>);
        impl TenantAssembler for CountAsm {
            fn assemble(
                &self,
                _t: &snapshot_protocol::compute_desired::TenantDesired,
                _r: u64,
                _g: u64,
            ) -> Result<TenantLaunchSpec, crate::assemble::AssembleError> {
                self.0.fetch_add(1, Ordering::Relaxed);
                Err(crate::assemble::AssembleError::Io(std::io::Error::new(
                    std::io::ErrorKind::Other,
                    "must not assemble",
                )))
            }
            fn params_fingerprint(&self) -> Result<String, crate::assemble::AssembleError> {
                Ok("fp".into())
            }
        }
        let mut actor = test_actor(SupervisorDeps {
            assembler: Some(Arc::new(CountAsm(calls.clone()))),
            ..Default::default()
        });
        actor.attempted_once = true;
        actor.runtime.test_set_state(TenantState::Ready);
        let warm = fake_warm_gen(&dir, false).await;
        actor.prewarm = Some(prewarm_ctx(&dir, 1, Some(warm)));
        let mut desired = test_spec(&dir);
        desired.do_storage = Some(crate::spec::DoStorageSpec {
            tenant_dir: dir.join("do"),
            worker_classes: Default::default(),
            transfer_sources: Default::default(),
        });
        desired.relaunch = Some(crate::spec::RelaunchCtx {
            tenant: snapshot_protocol::compute_desired::TenantDesired {
                networks: Vec::new(),
                edge_security: None,
                standalone_containers: Vec::new(),
                tenant_id: "t".into(),
                workers: vec![taint_worker("w0", vec![], true)],
                flagship_apps: vec![],
            },
            revision: 9,
        });
        actor.desired_spec = Some(Box::new(desired.clone()));
        actor.launch_after_preflight(Box::new(desired.clone()), &desired);
        assert_eq!(
            calls.load(Ordering::Relaxed),
            0,
            "no reassembly (no fresh gen dir) while a warm gen exists"
        );
        assert!(actor.pending.is_some(), "swap consume registered");
        if let Some(p) = actor.pending.take() {
            p.task.abort();
        }
    }

    /// H2: the parked warm gen is death-polled on ticks — a dead warm
    /// process loses its early-flip routes in the same tick and the
    /// failure lands on the shared launch-failure path.
    #[tokio::test]
    async fn warm_death_clears_early_routes() {
        let dir = tmpdir("warm-dead");
        let mut actor = test_actor(SupervisorDeps::default());
        actor.runtime.test_set_state(TenantState::Ready);
        // Gate-window state: active taken, early maps published.
        actor.runtime.switch_gate.begin();
        actor.runtime.routing.store(Arc::new(BTreeMap::from([(
            "w0".to_string(),
            Arc::new(EndpointSlot {
                endpoint: WorkerEndpoint::Unix(PathBuf::from("/nonexistent/w0.sock")),
                regular_in_flight: AtomicUsize::new(0),
                upgraded_in_flight: AtomicUsize::new(0),
                upgraded_close: Arc::new(UpgradedCloseSignal::new()),
                closed: AtomicBool::new(false),
                drain_notify: actor.runtime.drain_notify.clone(),
            }),
        )])));
        let warm = fake_warm_gen(&dir, false).await;
        signal_process_group(warm.gen.pid, libc::SIGKILL);
        tokio::time::sleep(Duration::from_millis(60)).await;
        actor.prewarm = Some(prewarm_ctx(&dir, 5, Some(warm)));
        actor.on_tick();
        assert!(actor.prewarm.is_none(), "dead warm gen dropped");
        assert!(
            actor.runtime.routing.load().is_empty(),
            "early routes cleared"
        );
        assert!(!actor.runtime.serving());
        assert!(actor.retry_at.is_some(), "fail-closed retry armed");
        assert_eq!(actor.runtime.stats.launch_fails.load(Ordering::Relaxed), 1);
    }

    /// L2: a warm generation parked past `prewarm_ttl` is killed and
    /// the same desired falls back to the serialized switch —
    /// `outcome="expired"` is counted and no second warm is spawned.
    #[tokio::test]
    async fn prewarm_expiry_kills_warm_and_falls_back() {
        let dir = tmpdir("prewarm-expire");
        let mut actor = test_actor(SupervisorDeps::default());
        actor.runtime.test_set_state(TenantState::Ready);
        let warm = fake_warm_gen(&dir, false).await;
        let mut ctx = prewarm_ctx(&dir, 9, Some(warm));
        ctx.expires_at = Instant::now() - Duration::from_millis(1);
        actor.prewarm = Some(ctx);
        actor.on_tick();
        assert!(actor.prewarm.is_none());
        assert!(actor.prewarm_burned, "same desired cannot re-prewarm");
        assert!(actor.retry_at.is_some(), "serialized retry armed");
    }

    /// L2: an in-flight prewarm spawn past TTL aborts identically —
    /// the cap binds the whole episode, not just the parked window.
    #[tokio::test]
    async fn prewarm_expiry_aborts_in_flight_spawn() {
        let dir = tmpdir("prewarm-expire2");
        let mut actor = test_actor(SupervisorDeps::default());
        let mut ctx = prewarm_ctx(&dir, 11, None);
        ctx.task = Some(tokio::spawn(std::future::pending::<()>()));
        ctx.expires_at = Instant::now() - Duration::from_millis(1);
        actor.prewarm = Some(ctx);
        actor.on_tick();
        assert!(actor.prewarm.is_none());
        assert!(actor.prewarm_burned);
        assert!(actor.retry_at.is_some());
    }

    /// M2+H1+L1: the swap drains pending waitUntil work only up to
    /// the do-switch bound (counting the cut), rewrites the live
    /// config via the atomic writer (0600), waits the marker, and
    /// re-probes before handing back a LIVE process.
    #[tokio::test]
    async fn swap_finalize_drains_then_swaps() {
        let dir = tmpdir("swap-final");
        let live_config = dir.join("config.live.capnp");
        std::fs::write(&live_config, "TWIN").unwrap();
        let final_config = dir.join("config.capnp");
        std::fs::write(&final_config, "FINAL").unwrap();
        // Probe endpoint that always reports pending work — the drain
        // must bound at wu_grace and count the truncation. TCP stub:
        // the sandbox forbids unix binds and the probe path is
        // address-family agnostic.
        let wu_addr = wu_tcp_stub("{\"pending\":3,\"failed\":0}").await;
        let mut warm = fake_warm_gen(&dir, true).await;
        warm.gen.spec.waituntil_endpoint = Some(WorkerEndpoint::Tcp(wu_addr));
        let (mut a, b) = tokio::net::UnixStream::pair().unwrap();
        warm.gen.control = b;
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(120)).await;
            use tokio::io::AsyncWriteExt;
            let _ = a
                .write_all(
                    b"{\"event\":\"listen\",\"socket\":\"of-switch\",\"address\":\"unix:/x\"}\n",
                )
                .await;
        });
        let gen = swap_finalize(
            warm,
            live_config.clone(),
            final_config,
            vec![],
            Duration::from_secs(5),
            Duration::from_millis(80),
            Duration::from_millis(120),
            Duration::from_millis(150),
            None,
            "t".into(),
        )
        .await
        .expect("swap completes");
        assert_eq!(std::fs::read_to_string(&live_config).unwrap(), "FINAL");
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&live_config)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        let mut gen = gen;
        let _ = terminate_child(&mut gen.child.inner, gen.pid, Duration::from_millis(100)).await;
    }

    /// H2-r2: `!swap_needed` installs only after a re-probe — an
    /// already-dead warm process fails closed instead of installing.
    #[tokio::test]
    async fn swap_finalize_no_swap_fails_closed_on_dead_warm() {
        let dir = tmpdir("swap-dead");
        let mut warm = fake_warm_gen(&dir, false).await;
        warm.gen
            .endpoints
            .insert("w0".into(), WorkerEndpoint::Unix(dir.join("nope.sock")));
        signal_process_group(warm.gen.pid, libc::SIGKILL);
        tokio::time::sleep(Duration::from_millis(50)).await;
        let res = swap_finalize(
            warm,
            dir.join("live.capnp"),
            dir.join("config.capnp"),
            vec![],
            Duration::from_secs(1),
            Duration::from_millis(60),
            Duration::from_millis(100),
            Duration::from_millis(50),
            None,
            "t".into(),
        )
        .await;
        assert!(res.is_err(), "dead warm process must not install");
    }

    // ---- MIG-13-r3: abandon-path hardening ----

    /// A live `sleep` standing in for an installed generation's
    /// workerd (same stand-in as `fake_warm_gen`, returned as the
    /// `PendingGen` `Ev::Launched` carries).
    async fn fake_pending_gen(dir: &Path) -> PendingGen {
        let (_a, b) = tokio::net::UnixStream::pair().unwrap();
        let child = {
            let mut cmd = tokio::process::Command::new("sleep");
            cmd.arg("60").process_group(0);
            cmd.spawn().unwrap()
        };
        let pid = child.id().expect("fresh spawn has pid");
        PendingGen {
            spec: Box::new(test_spec(dir)),
            pid,
            child: crate::launch::GroupChild::wrap(child, pid),
            control: b,
            endpoints: Default::default(),
            qconsumer_endpoints: Default::default(),
            wfops_endpoints: Default::default(),
            cron_endpoints: Default::default(),
            leases: vec![],
            do_usage: Default::default(),
        }
    }

    /// Read one counter out of the shared registry's text exposition —
    /// `needle` pins the series (unique per-test tenant labels keep
    /// parallel tests out of each other's counts).
    fn rendered_counter(metric: &str, needle: &str) -> f64 {
        crate::metrics::registry()
            .render()
            .lines()
            .filter(|l| l.starts_with(metric) && l.contains(needle))
            .filter_map(|l| l.rsplit(' ').next()?.parse::<f64>().ok())
            .sum()
    }

    /// L2-r3: the warm-generation TTL must NEVER fire inside the
    /// switch gate — the armed process is load-bearing there (the r2
    /// expiry killed it mid-drain and left early-flip routes pointed
    /// at a dead socket). Once the window closes the cap fires on the
    /// next tick: kill, burn, revoke, retire, serialized retry armed.
    #[tokio::test]
    async fn prewarm_expiry_suppressed_inside_gate_then_fires() {
        let dir = tmpdir("expire-gate");
        let mut actor = test_actor(SupervisorDeps::default());
        actor.tenant_id = "t-expire-gate".into();
        actor.runtime.test_set_state(TenantState::Ready);
        actor.runtime.switch_gate.begin();
        let slot = Arc::new(EndpointSlot {
            endpoint: WorkerEndpoint::Unix(dir.join("w0.sock")),
            regular_in_flight: AtomicUsize::new(0),
            upgraded_in_flight: AtomicUsize::new(0),
            upgraded_close: Arc::new(UpgradedCloseSignal::new()),
            closed: AtomicBool::new(false),
            drain_notify: actor.runtime.drain_notify.clone(),
        });
        actor
            .runtime
            .routing
            .store(Arc::new(BTreeMap::from([("w0".to_string(), slot.clone())])));
        let warm = fake_warm_gen(&dir, true).await;
        let warm_pid = warm.gen.pid;
        let mut ctx = prewarm_ctx(&dir, 9, Some(warm));
        ctx.expires_at = Instant::now() - Duration::from_millis(1);
        actor.prewarm = Some(ctx);
        actor.on_tick();
        assert!(
            actor.prewarm.is_some(),
            "ttl must not fire inside the gate window — the warm generation is load-bearing"
        );
        assert!(
            !actor.runtime.routing.load().is_empty(),
            "early routes stay live"
        );
        assert!(
            crate::launch::pid_alive(warm_pid),
            "warm process still serving"
        );
        assert!(!actor.prewarm_burned);
        // The window closed (abandon or install elsewhere) — the cap
        // is the first thing the next tick enforces.
        actor.runtime.switch_gate.end();
        actor.on_tick();
        assert!(actor.prewarm.is_none(), "expired ctx dropped");
        assert!(actor.prewarm_burned, "same desired cannot re-prewarm");
        assert!(
            actor.runtime.routing.load().is_empty(),
            "revoke cleared the early-flip routes"
        );
        assert!(actor.runtime.qconsumer_routing.load().is_empty());
        assert!(actor.runtime.wfops_routing.load().is_empty());
        assert!(actor.runtime.wfop_token_routing.load().is_empty());
        assert!(actor.runtime.cron_routing.load().is_empty());
        assert!(slot.is_closed(), "revoked slot refuses new acquisitions");
        assert!(slot.acquire().is_none());
        assert!(!actor.runtime.switch_gate.active(), "gate stays ended");
        assert!(!actor.runtime.serving());
        assert!(actor.retry_at.is_some(), "serialized retry armed");
        let deadline = Instant::now() + Duration::from_secs(3);
        while crate::launch::pid_alive(warm_pid) && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            !crate::launch::pid_alive(warm_pid),
            "expiry SIGKILLs the parked process group"
        );
        assert!(!dir.exists(), "spent warm gen dir retired");
    }

    /// r3: a parked warm generation dying mid-window is a FAILED
    /// prewarm episode — counted `outcome="failed"`, the flag burned
    /// so the same desired retries on the serialized path, the spent
    /// gen dir removed, and the serving old generation's routes never
    /// touched.
    #[tokio::test]
    async fn warm_death_burns_prewarm_and_retires_dir() {
        let dir = tmpdir("warm-dead-r3");
        std::fs::create_dir_all(dir.join("prewarm-disks")).unwrap();
        let mut actor = test_actor(SupervisorDeps::default());
        actor.tenant_id = "t-warm-dead-r3".into();
        actor.runtime.test_set_state(TenantState::Ready);
        let old_dir = tmpdir("warm-dead-old");
        actor.active = Some(fake_live_gen(&old_dir, wall_now_ms() + 120_000).await);
        actor.runtime.set_serving(true);
        let warm = fake_warm_gen(&dir, false).await;
        let warm_pid = warm.gen.pid;
        signal_process_group(warm_pid, libc::SIGKILL);
        tokio::time::sleep(Duration::from_millis(60)).await;
        actor.prewarm = Some(prewarm_ctx(&dir, 5, Some(warm)));
        actor.on_tick();
        assert!(actor.prewarm.is_none(), "dead warm gen dropped");
        assert!(
            actor.prewarm_burned,
            "dead warm episode burns same-desired prewarm"
        );
        assert!(!dir.exists(), "spent warm gen dir removed");
        assert_eq!(actor.switch_fail_streak, 1, "same bounded switch path");
        assert!(actor.retry_at.is_some());
        assert!(actor.active.is_some(), "old generation keeps serving");
        assert!(actor.runtime.serving());
        assert_ne!(actor.runtime.state(), TenantState::SwitchFailed);
        let failed = rendered_counter(
            "of_host_prewarm_total",
            "outcome=\"failed\",tenant=\"t-warm-dead-r3\"",
        );
        assert!(
            failed >= 1.0,
            "warm death counted as a failed prewarm episode"
        );
    }

    /// r3: a `!swap_needed` install that fails its re-probe leaves
    /// nothing serving — the early-flip routes the warm generation
    /// published must be revoked (`on_launch_failed` used to only
    /// `set_serving(false)` + `gate.end()`, leaving routable slots at
    /// a killed process).
    #[tokio::test]
    async fn swap_failure_no_swap_needed_revokes_early_routes() {
        let dir = tmpdir("swapfail-noswap");
        let mut actor = test_actor(SupervisorDeps::default());
        actor.tenant_id = "t-swapfail-ns".into();
        actor.runtime.test_set_state(TenantState::Ready);
        actor.probe_timeout = Duration::from_millis(60);
        actor.preflight_ok_digest = Some("d".into());
        let old_dir = tmpdir("swapfail-old");
        actor.active = Some(fake_live_gen(&old_dir, wall_now_ms() + 120_000).await);
        let mut warm = fake_warm_gen(&dir, false).await;
        // A reachable early route AND a dead install endpoint — the
        // re-probe inside swap_finalize must fail closed.
        let slot = Arc::new(EndpointSlot {
            endpoint: WorkerEndpoint::Unix(dir.join("early.sock")),
            regular_in_flight: AtomicUsize::new(0),
            upgraded_in_flight: AtomicUsize::new(0),
            upgraded_close: Arc::new(UpgradedCloseSignal::new()),
            closed: AtomicBool::new(false),
            drain_notify: actor.runtime.drain_notify.clone(),
        });
        warm.early.routing = Arc::new(BTreeMap::from([("w0".to_string(), slot.clone())]));
        warm.gen
            .endpoints
            .insert("w0".into(), WorkerEndpoint::Unix(dir.join("nope.sock")));
        actor.prewarm = Some(prewarm_ctx(&dir, 4, Some(warm)));
        let desired_dir = tmpdir("swapfail-desired");
        let mut desired = test_spec(&desired_dir);
        desired.do_storage = Some(crate::spec::DoStorageSpec {
            tenant_dir: desired_dir.join("do"),
            worker_classes: Default::default(),
            transfer_sources: Default::default(),
        });
        actor.desired_spec = Some(Box::new(desired.clone()));
        actor.launch_after_preflight(Box::new(desired.clone()), &desired);
        assert!(actor.runtime.switch_gate.active(), "serialized window open");
        assert_eq!(actor.draining.len(), 1, "old generation draining");
        assert!(
            actor.runtime.routing.load().contains_key("w0"),
            "early-flip route published"
        );
        actor.on_exited(1);
        let p = actor.pending.as_ref().expect("install consume dispatched");
        assert!(p.prewarm_swap, "pending marks the warm consume");
        let seq = p.seq;
        let ev = tokio::time::timeout(Duration::from_secs(10), actor.ev_rx.recv())
            .await
            .expect("swap task finishes")
            .expect("event received");
        let Ev::Launched {
            seq: ev_seq,
            result,
        } = ev
        else {
            panic!("expected Ev::Launched");
        };
        assert_eq!(ev_seq, seq);
        assert!(result.is_err(), "dead endpoint must fail the install");
        actor.on_ev(Ev::Launched {
            seq,
            result: result.map(|_| unreachable!()),
        });
        assert!(actor.pending.is_none());
        assert!(actor.prewarm.is_none());
        assert!(actor.prewarm_burned);
        assert!(
            actor.runtime.routing.load().is_empty(),
            "early routes revoked on install failure"
        );
        assert!(actor.runtime.qconsumer_routing.load().is_empty());
        assert!(actor.runtime.cron_routing.load().is_empty());
        assert!(slot.is_closed(), "revoked slot refuses new acquisitions");
        assert!(!actor.runtime.switch_gate.active(), "gate ended");
        assert!(!actor.runtime.serving(), "nothing serves — typed NoServing");
        assert!(actor.retry_at.is_some(), "bounded relaunch armed");
        assert!(!dir.exists(), "spent warm gen dir retired");
        let failed = rendered_counter(
            "of_host_prewarm_total",
            "outcome=\"failed\",tenant=\"t-swapfail-ns\"",
        );
        assert!(
            failed >= 1.0,
            "failed install counted as a failed prewarm episode"
        );
    }

    /// r3: the `swap_needed` consume closes every early-flip slot
    /// BEFORE the maps empty — a resolver holding a stale `Arc` can
    /// never acquire after the settle observed `in_flight == 0` (the
    /// r2 settle race could land a request on the reloading process).
    /// A swap failure then burns the flag, retires the dir and
    /// releases the gate.
    #[tokio::test]
    async fn swap_consume_closes_early_slots_before_clear() {
        let dir = tmpdir("swap-slots");
        let mut actor = test_actor(SupervisorDeps::default());
        actor.runtime.test_set_state(TenantState::Ready);
        actor.preflight_ok_digest = Some("d".into());
        let old_dir = tmpdir("swap-slots-old");
        actor.active = Some(fake_live_gen(&old_dir, wall_now_ms() + 120_000).await);
        let mut warm = fake_warm_gen(&dir, true).await;
        let slot = Arc::new(EndpointSlot {
            endpoint: WorkerEndpoint::Unix(dir.join("early.sock")),
            regular_in_flight: AtomicUsize::new(0),
            upgraded_in_flight: AtomicUsize::new(0),
            upgraded_close: Arc::new(UpgradedCloseSignal::new()),
            closed: AtomicBool::new(false),
            drain_notify: actor.runtime.drain_notify.clone(),
        });
        warm.early.routing = Arc::new(BTreeMap::from([("w0".to_string(), slot.clone())]));
        let mut ctx = prewarm_ctx(&dir, 6, Some(warm));
        // A missing final config fails the swap fast — after the
        // consume-time close/clear, deterministic enough to await.
        ctx.attempt.config_path = dir.join("missing.capnp");
        actor.prewarm = Some(ctx);
        let desired_dir = tmpdir("swap-slots-desired");
        let mut desired = test_spec(&desired_dir);
        desired.do_storage = Some(crate::spec::DoStorageSpec {
            tenant_dir: desired_dir.join("do"),
            worker_classes: Default::default(),
            transfer_sources: Default::default(),
        });
        actor.desired_spec = Some(Box::new(desired.clone()));
        actor.launch_after_preflight(Box::new(desired.clone()), &desired);
        // A request holds the slot across the consume — the settle
        // sees it, but no NEW acquisition is possible once closed.
        let guard = slot.acquire().expect("slot live before consume");
        actor.on_exited(1);
        assert!(slot.is_closed(), "early slot closed at consume");
        assert!(slot.acquire().is_none(), "no new acquisition after close");
        assert!(
            actor.runtime.routing.load().is_empty(),
            "early routes lifted for the reload"
        );
        assert!(
            actor.pending.as_ref().is_some_and(|p| p.prewarm_swap),
            "swap dispatched"
        );
        let seq = actor.pending.as_ref().unwrap().seq;
        drop(guard);
        let ev = tokio::time::timeout(Duration::from_secs(10), actor.ev_rx.recv())
            .await
            .expect("swap task finishes")
            .expect("event received");
        let Ev::Launched { result, .. } = ev else {
            panic!("expected Ev::Launched");
        };
        assert!(result.is_err(), "missing final config fails the swap");
        actor.on_ev(Ev::Launched {
            seq,
            result: result.map(|_| unreachable!()),
        });
        assert!(actor.pending.is_none());
        assert!(
            actor.prewarm_burned,
            "failed swap burns same-desired prewarm"
        );
        assert!(!actor.runtime.switch_gate.active(), "gate ended");
        assert!(!actor.runtime.serving());
        assert!(!dir.exists(), "spent warm gen dir retired");
    }

    /// r3: a burned prewarm makes the retry a CLASSIC serialized
    /// launch — the assembler runs again into a FRESH `gen-<n>` dir
    /// (the spent dir is gone), no second process is warmed, and the
    /// successful install resets the streak (no SwitchFailed from a
    /// prewarm-only failure).
    #[tokio::test]
    async fn burned_prewarm_retry_reassembles_fresh_dir() {
        let fresh_root = tmpdir("classic-fresh");
        let calls = Arc::new(AtomicUsize::new(0));
        struct FreshAsm {
            calls: Arc<AtomicUsize>,
            root: PathBuf,
        }
        impl TenantAssembler for FreshAsm {
            fn assemble(
                &self,
                _t: &snapshot_protocol::compute_desired::TenantDesired,
                _r: u64,
                g: u64,
            ) -> Result<TenantLaunchSpec, crate::assemble::AssembleError> {
                self.calls.fetch_add(1, Ordering::Relaxed);
                Ok(test_spec(&self.root.join(format!("gen-{g}"))))
            }
            fn params_fingerprint(&self) -> Result<String, crate::assemble::AssembleError> {
                Ok("fp".into())
            }
        }
        let mut actor = test_actor(SupervisorDeps {
            assembler: Some(Arc::new(FreshAsm {
                calls: calls.clone(),
                root: fresh_root.clone(),
            })),
            ..Default::default()
        });
        actor.runtime.test_set_state(TenantState::Ready);
        actor.preflight_ok_digest = Some("d".into());
        let old_dir = tmpdir("classic-old");
        actor.active = Some(fake_live_gen(&old_dir, wall_now_ms() + 120_000).await);
        let desired_dir = tmpdir("classic-desired");
        let mut desired = test_spec(&desired_dir);
        desired.do_storage = Some(crate::spec::DoStorageSpec {
            tenant_dir: desired_dir.join("do"),
            worker_classes: Default::default(),
            transfer_sources: Default::default(),
        });
        desired.relaunch = Some(crate::spec::RelaunchCtx {
            tenant: snapshot_protocol::compute_desired::TenantDesired {
                networks: Vec::new(),
                edge_security: None,
                standalone_containers: Vec::new(),
                tenant_id: "t".into(),
                workers: vec![taint_worker("w0", vec![], true)],
                flagship_apps: vec![],
            },
            revision: 9,
        });
        actor.desired_spec = Some(Box::new(desired.clone()));
        // The prewarm episode's spawn verdict fails — the attempt is
        // burned before the gate ever opened.
        actor.prewarm = Some(prewarm_ctx(&desired_dir, 7, None));
        actor.on_ev(Ev::PrewarmDone {
            seq: 7,
            result: Err(SpawnFailure {
                reason: "spawn",
                detail: None,
            }),
        });
        assert!(actor.prewarm.is_none());
        assert!(actor.prewarm_burned, "failed episode burns the flag");
        assert!(!desired_dir.exists(), "spent prewarm dir retired");
        assert_eq!(actor.switch_fail_streak, 1);
        assert_ne!(actor.runtime.state(), TenantState::SwitchFailed);
        assert!(actor.active.is_some(), "old generation still serving");
        // The retry: classic serialized path end-to-end.
        actor.retry_at = Some(Instant::now() - Duration::from_millis(1));
        actor.on_tick();
        assert!(
            actor.prewarm.is_none(),
            "no second prewarm for the same desired"
        );
        assert_eq!(actor.draining.len(), 1, "old generation draining");
        assert!(actor.runtime.switch_gate.active());
        actor.on_exited(1);
        assert_eq!(
            calls.load(Ordering::Relaxed),
            1,
            "retry reassembled exactly once"
        );
        let p = actor.pending.as_ref().expect("classic launch dispatched");
        assert!(!p.prewarm_swap, "classic retry is not a warm consume");
        assert_ne!(p.work_dir, desired_dir, "fresh gen dir, not the spent one");
        assert!(p.work_dir.starts_with(&fresh_root));
        p.task.abort(); // the fake binary would fail — feed the verdict directly
        let seq = p.seq;
        actor.on_ev(Ev::Launched {
            seq,
            result: Ok(fake_pending_gen(&fresh_root.join("gen-1")).await),
        });
        assert!(actor.active.is_some(), "classic retry installed");
        assert_eq!(
            actor.switch_fail_streak, 0,
            "a successful classic fallback resets the streak — no SwitchFailed"
        );
        assert_eq!(actor.runtime.state(), TenantState::Ready);
        assert!(actor.runtime.serving());
    }

    /// r3: the single-writer invariant — the warm generation can be
    /// armed and its early routes live, but `swap_finalize` MUST NOT
    /// run while the old generation still holds the class dirs. The
    /// consume only fires once `draining` is empty.
    #[tokio::test]
    async fn warm_never_swaps_while_old_gen_drains() {
        let dir = tmpdir("no-swap-drain");
        let mut actor = test_actor(SupervisorDeps::default());
        actor.runtime.test_set_state(TenantState::Ready);
        actor.preflight_ok_digest = Some("d".into());
        let old_dir = tmpdir("no-swap-old");
        actor.active = Some(fake_live_gen(&old_dir, wall_now_ms() + 120_000).await);
        let warm = fake_warm_gen(&dir, true).await;
        actor.prewarm = Some(prewarm_ctx(&dir, 2, Some(warm)));
        let desired_dir = tmpdir("no-swap-desired");
        let mut desired = test_spec(&desired_dir);
        desired.do_storage = Some(crate::spec::DoStorageSpec {
            tenant_dir: desired_dir.join("do"),
            worker_classes: Default::default(),
            transfer_sources: Default::default(),
        });
        actor.desired_spec = Some(Box::new(desired.clone()));
        actor.launch_after_preflight(Box::new(desired.clone()), &desired);
        assert_eq!(actor.draining.len(), 1, "old generation entered drain");
        assert!(actor.prewarm.is_some(), "warm parked — NOT consumed");
        assert!(
            actor.pending.is_none(),
            "swap_finalize must not run while the old generation drains"
        );
        assert!(actor.runtime.switch_gate.active());
        actor.on_exited(1);
        assert!(actor.draining.is_empty());
        assert!(
            actor.prewarm.is_none(),
            "warm consumed once the old gen is dead"
        );
        let p = actor.pending.as_ref().expect("swap dispatched after drain");
        assert!(p.prewarm_swap);
        p.task.abort();
    }

    /// r3: abandoning an in-flight swap kills the warm process
    /// (kill-on-drop inside the aborted task's future) and retires
    /// the spent gen dir — no orphan workerd, no stale dir.
    #[tokio::test]
    async fn abort_pending_kills_in_flight_swap_and_retires_dir() {
        let dir = tmpdir("abort-swap");
        std::fs::write(dir.join("config.live.capnp"), "TWIN").unwrap();
        std::fs::write(dir.join("config.capnp"), "FINAL").unwrap();
        let mut actor = test_actor(SupervisorDeps::default());
        actor.runtime.test_set_state(TenantState::Ready);
        // Hold the marker peer open — the swap task parks on the
        // `of-switch` listen line like a real workerd that never
        // reloads.
        let (_a, b) = tokio::net::UnixStream::pair().unwrap();
        let mut warm = fake_warm_gen(&dir, true).await;
        warm.gen.control = b;
        let warm_pid = warm.gen.pid;
        let task_dir = dir.clone();
        let task = tokio::spawn(async move {
            let _ = swap_finalize(
                warm,
                task_dir.join("config.live.capnp"),
                task_dir.join("config.capnp"),
                vec![],
                Duration::from_secs(60),
                Duration::from_millis(50),
                Duration::from_secs(5),
                Duration::from_millis(50),
                None,
                "t".into(),
            )
            .await;
        });
        actor.pending = Some(PendingLaunch {
            seq: 3,
            task,
            work_dir: dir.clone(),
            desired_digest: "d".into(),
            leases: vec![],
            prewarm_swap: true,
            child_pid: Arc::new(AtomicU32::new(warm_pid)),
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        actor.abort_pending();
        assert!(actor.pending.is_none());
        let deadline = Instant::now() + Duration::from_secs(3);
        while crate::launch::pid_alive(warm_pid) && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            !crate::launch::pid_alive(warm_pid),
            "aborted swap must SIGKILL the warm process"
        );
        // #409: the dir retire now lands with the reap service, not
        // in the abort turn.
        actor.on_tick();
        assert!(!dir.exists(), "aborted swap retires the spent warm dir");
    }

    /// #409: aborting a pending launch must NOT fence its DO leases
    /// while the pending child is still alive — generation C could
    /// then acquire the fenced leases and restore/replace the class
    /// dirs under generation B, which is still writing them (two
    /// writers). The leases release only after the child is reaped,
    /// and a relaunch attempted in between is deferred until then.
    #[tokio::test]
    async fn abort_pending_releases_leases_only_after_child_reaped() {
        let dir = tmpdir("abort-lease-reap");
        let key = "cd".repeat(32);
        let class_dir = dir.join("do-t").join("w1").join(&key);
        std::fs::create_dir_all(&class_dir).unwrap();
        let store: Arc<dyn of_objstore::ObjectStore> = Arc::new(of_objstore::MemoryStore::new());
        let plc = Arc::new(crate::do_placement_store::ManifestDoPlacement::new(
            store,
            "cell-test",
            60_000,
            30_000,
        ));
        let scope = crate::do_placement::PlacementScope {
            tenant: "t".into(),
            worker: "w1".into(),
            class_key: key.clone(),
            class_dir: class_dir.clone(),
        };
        let lease = plc.acquire(&scope).unwrap();
        let entry = DoLeaseEntry {
            scope: scope.clone(),
            epoch: lease.epoch,
            expires_at_ms: wall_now_ms() + 60_000,
        };
        let mut deps = SupervisorDeps::default();
        deps.placement = plc.clone();
        let mut actor = test_actor(deps);
        actor.preflight_ok_digest = Some("d".into());
        // A fake pending generation: a real `sleep` child (exits only
        // on signal) owned by the pending launch task, like a workerd
        // parked in its readiness wait.
        let mut gen = fake_pending_gen(&dir).await;
        let pid = gen.pid;
        gen.leases = vec![entry.clone()];
        let task = tokio::spawn(async move {
            let _gen = gen;
            std::future::pending::<()>().await;
        });
        actor.pending = Some(PendingLaunch {
            seq: 1,
            task,
            work_dir: dir.clone(),
            desired_digest: "d".into(),
            leases: vec![entry],
            prewarm_swap: false,
            child_pid: Arc::new(AtomicU32::new(pid)),
        });
        actor.abort_pending();
        // Same actor turn: the abort is only scheduled — the child
        // has not exited, so the lease must still be held.
        assert!(
            crate::launch::pid_alive(pid),
            "pending child exits only on signal; abort must not have run yet"
        );
        let rec = plc.record(&scope).unwrap().unwrap();
        assert_eq!(
            rec.holder, "cell-test",
            "lease must not be fenced before the pending child is reaped"
        );
        assert_eq!(rec.epoch, lease.epoch.0);
        // A relaunch attempted now (generation C) must be deferred —
        // it would re-acquire/replace the class dirs under B.
        actor.start_pending_launch(false);
        assert!(
            actor.pending.is_none(),
            "relaunch must wait for the aborted child to be reaped"
        );
        // Drive ticks until the lease flips to fenced; at the moment
        // it flips, the child must already be reaped.
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            tokio::time::sleep(Duration::from_millis(20)).await;
            actor.on_tick();
            let rec = plc.record(&scope).unwrap().unwrap();
            if rec.holder.is_empty() {
                assert!(
                    !crate::launch::pid_alive(pid),
                    "lease released while the pending child was still alive"
                );
                break;
            }
            assert!(
                Instant::now() < deadline,
                "lease never released after the pending child died"
            );
        }
        // The deferred relaunch resumes once the reap lands.
        let pending = actor.pending.take().expect("deferred relaunch dispatched");
        pending.task.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #409: the same ordering on the kill-uninstalled path — a
    /// superseded generation that completed its launch is terminated
    /// asynchronously, so its leases must fence only after the
    /// terminate-and-reap completes, never up front.
    #[tokio::test]
    async fn kill_uninstalled_releases_leases_only_after_child_reaped() {
        let dir = tmpdir("kill-uninstalled-lease");
        let key = "d9".repeat(32);
        let class_dir = dir.join("do-t").join("w1").join(&key);
        std::fs::create_dir_all(&class_dir).unwrap();
        let store: Arc<dyn of_objstore::ObjectStore> = Arc::new(of_objstore::MemoryStore::new());
        let plc = Arc::new(crate::do_placement_store::ManifestDoPlacement::new(
            store,
            "cell-test",
            60_000,
            30_000,
        ));
        let scope = crate::do_placement::PlacementScope {
            tenant: "t".into(),
            worker: "w1".into(),
            class_key: key.clone(),
            class_dir: class_dir.clone(),
        };
        let lease = plc.acquire(&scope).unwrap();
        let mut deps = SupervisorDeps::default();
        deps.placement = plc.clone();
        let mut actor = test_actor(deps);
        let mut gen = fake_pending_gen(&dir).await;
        let pid = gen.pid;
        gen.leases = vec![DoLeaseEntry {
            scope: scope.clone(),
            epoch: lease.epoch,
            expires_at_ms: wall_now_ms() + 60_000,
        }];
        actor.kill_uninstalled(gen);
        let rec = plc.record(&scope).unwrap().unwrap();
        assert_eq!(
            rec.holder, "cell-test",
            "lease must not be fenced before the killed child is reaped"
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            tokio::time::sleep(Duration::from_millis(20)).await;
            let rec = plc.record(&scope).unwrap().unwrap();
            if rec.holder.is_empty() {
                assert!(
                    !crate::launch::pid_alive(pid),
                    "lease released while the killed child was still alive"
                );
                break;
            }
            assert!(
                Instant::now() < deadline,
                "lease never released after the killed child died"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #431: a serving generation's crash must fence its DO leases
    /// once the exit watcher has reaped it. The watcher only reports
    /// `Ev::Exited` after `wait()` returned, so the writer is
    /// provably dead; releasing at that point lets the relaunch
    /// acquire immediately instead of waiting out the lease TTL.
    #[tokio::test]
    async fn active_crash_releases_leases_after_reap() {
        let dir = tmpdir("active-crash-lease");
        let key = "e4".repeat(32);
        let class_dir = dir.join("do-t").join("w1").join(&key);
        std::fs::create_dir_all(&class_dir).unwrap();
        let store: Arc<dyn of_objstore::ObjectStore> = Arc::new(of_objstore::MemoryStore::new());
        let plc = Arc::new(crate::do_placement_store::ManifestDoPlacement::new(
            store,
            "cell-test",
            60_000,
            30_000,
        ));
        let scope = crate::do_placement::PlacementScope {
            tenant: "t".into(),
            worker: "w1".into(),
            class_key: key.clone(),
            class_dir: class_dir.clone(),
        };
        let lease = plc.acquire(&scope).unwrap();
        let mut deps = SupervisorDeps::default();
        deps.placement = plc.clone();
        let mut actor = test_actor(deps);
        actor.runtime.test_set_state(TenantState::Ready);
        // A real child that exits at once, like workerd crashing with
        // DO classes open. Its exit watcher reaps it before reporting.
        let child = {
            let mut cmd = tokio::process::Command::new("sh");
            cmd.args(["-c", "exit 1"]).process_group(0);
            cmd.spawn().unwrap()
        };
        let pid = child.id().expect("fresh spawn has pid");
        let (_a, control) = tokio::net::UnixStream::pair().unwrap();
        let watcher = spawn_exit_watcher(
            1,
            crate::launch::GroupChild::wrap(child, pid),
            actor.ev_tx.clone(),
        );
        actor.active = Some(LiveGen {
            id: 1,
            pid,
            spec: Box::new(test_spec(&dir)),
            slots: Arc::new(BTreeMap::new()),
            qconsumer_slots: Arc::new(BTreeMap::new()),
            wfops_slots: Arc::new(BTreeMap::new()),
            cron_slots: Arc::new(BTreeMap::new()),
            watcher,
            _control: control,
            work_dir: dir.clone(),
            leases: vec![DoLeaseEntry {
                scope: scope.clone(),
                epoch: lease.epoch,
                expires_at_ms: wall_now_ms() + 60_000,
            }],
            do_usage: Default::default(),
        });
        // The watcher reports the exit only after the child was
        // reaped; until that report the lease stays held by the
        // crashed generation.
        let ev = tokio::time::timeout(Duration::from_secs(10), actor.ev_rx.recv())
            .await
            .expect("exit watcher reports the crash")
            .expect("event received");
        assert!(
            !crate::launch::pid_alive(pid),
            "the exit report must follow the reap"
        );
        assert_eq!(
            plc.record(&scope).unwrap().unwrap().holder,
            "cell-test",
            "the exit report alone must not release before on_ev runs"
        );
        actor.on_ev(ev);
        assert!(actor.active.is_none(), "the crashed generation is gone");
        assert_eq!(actor.state, TenantState::Crashed);
        let rec = plc.record(&scope).unwrap().unwrap();
        assert!(
            rec.holder.is_empty(),
            "the crashed generation's leases must be fenced at the exit reap"
        );
        // #431: the next launch must not sit out the 60 s lease TTL —
        // a fresh acquire takes epoch+1 right away, and the armed
        // retry is the normal crash backoff.
        let next = plc
            .acquire(&scope)
            .expect("a released crash lease is acquirable immediately");
        assert_eq!(next.epoch, PlacementEpoch(lease.epoch.0 + 1));
        let retry = actor.retry_at.expect("crash arms the relaunch");
        let wait = retry.saturating_duration_since(Instant::now());
        assert!(
            wait < Duration::from_secs(10),
            "relaunch must wait for backoff, not the lease TTL (wait={wait:?})"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// r3: `abort_pending` also tears down a parked prewarm episode —
    /// warm process killed, early routes revoked through the shared
    /// helper (slot closed, gate released), gen dir removed.
    #[tokio::test]
    async fn abort_pending_retires_prewarm_episode() {
        let dir = tmpdir("abort-prewarm");
        std::fs::create_dir_all(dir.join("prewarm-disks")).unwrap();
        std::fs::write(dir.join("config.live.capnp"), "x").unwrap();
        let mut actor = test_actor(SupervisorDeps::default());
        actor.runtime.test_set_state(TenantState::Ready);
        actor.runtime.switch_gate.begin();
        let slot = Arc::new(EndpointSlot {
            endpoint: WorkerEndpoint::Unix(dir.join("w0.sock")),
            regular_in_flight: AtomicUsize::new(0),
            upgraded_in_flight: AtomicUsize::new(0),
            upgraded_close: Arc::new(UpgradedCloseSignal::new()),
            closed: AtomicBool::new(false),
            drain_notify: actor.runtime.drain_notify.clone(),
        });
        actor
            .runtime
            .routing
            .store(Arc::new(BTreeMap::from([("w0".to_string(), slot.clone())])));
        let warm = fake_warm_gen(&dir, false).await;
        let warm_pid = warm.gen.pid;
        actor.prewarm = Some(prewarm_ctx(&dir, 4, Some(warm)));
        actor.abort_pending();
        assert!(actor.prewarm.is_none());
        assert!(actor.runtime.routing.load().is_empty());
        assert!(slot.is_closed());
        assert!(!actor.runtime.switch_gate.active());
        assert!(!actor.runtime.serving());
        let deadline = Instant::now() + Duration::from_secs(3);
        while crate::launch::pid_alive(warm_pid) && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            !crate::launch::pid_alive(warm_pid),
            "aborted episode SIGKILLs the parked process group"
        );
        // #409: the dir retire now lands with the reap service, not
        // in the abort turn.
        actor.on_tick();
        assert!(!dir.exists(), "aborted episode retires the warm dir");
    }

    // ---- MIG-13-r5: swap socket pre-clear + fast child-exit ----

    /// r5: the pre-clear's scope is exactly "declared by the final
    /// config's sockets block AND directly inside the generation's
    /// own sock dir" — out-of-dir paths, `..` escapes and undeclared
    /// entries are refused or ignored, never unlinked.
    #[test]
    fn swap_preclear_scope_is_declared_in_dir_only() {
        let dir = tmpdir("preclear-scope");
        let sock_dir = dir.join("sock");
        std::fs::create_dir_all(&sock_dir).unwrap();
        // Undeclared file inside the dir — never touched.
        let stray = sock_dir.join("stray.sock");
        std::fs::write(&stray, b"keep").unwrap();
        // A sibling generation's socket path, still on disk.
        let other_gen = dir.join("gen-9").join("sock");
        std::fs::create_dir_all(&other_gen).unwrap();
        let foreign = other_gen.join("w0.sock");
        std::fs::write(&foreign, b"keep").unwrap();
        // Declared only the (absent) in-dir path — succeeds and
        // touches nothing else.
        let text = format!(
            "  sockets = [\n    (name = \"w0\", address = \"unix:{}\", http = (), service = \"w0\"),\n  ],\n",
            sock_dir.join("w0.sock").display()
        );
        clear_declared_sockets(&text, &sock_dir).unwrap();
        assert!(stray.exists(), "undeclared entry in sock dir kept");
        assert!(foreign.exists(), "other generation's file kept");

        // Same call but the declared bind is the OTHER generation's
        // socket — the helper must REFUSE, never unlink it.
        let bad = format!(
            "  sockets = [\n    (name = \"w0\", address = \"unix:{}\", http = (), service = \"w0\"),\n  ],\n",
            foreign.display()
        );
        let e = clear_declared_sockets(&bad, &sock_dir).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied, "{e}");
        assert!(foreign.exists(), "out-of-dir declared path survives");

        // `..` escapes — the lexical parent can never equal sock_dir.
        let trav = format!(
            "  sockets = [\n    (name = \"w0\", address = \"unix:{}/../w0.sock\", http = (), service = \"w0\"),\n  ],\n",
            sock_dir.display()
        );
        let e = clear_declared_sockets(&trav, &sock_dir).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied, "{e}");

        // Relative declared path — same refusal.
        let e = clear_declared_sockets(
            "  sockets = [\n    (name = \"w0\", address = \"unix:sock/w0.sock\", http = (), service = \"w0\"),\n  ],\n",
            &sock_dir,
        )
        .unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied, "{e}");
    }

    /// r5: a declared path that exists but is NOT a socket fails the
    /// pre-clear closed (remove_stale_socket's type check) — and a
    /// PARTIAL pass leaves already-cleared paths unlinked while the
    /// offending entry survives; the caller aborts the swap before
    /// the watched write.
    #[test]
    fn swap_preclear_non_socket_fails_closed_partial() {
        let dir = tmpdir("preclear-nonsock");
        let sock_dir = dir.join("sock");
        std::fs::create_dir_all(&sock_dir).unwrap();
        let planted = sock_dir.join("w1.sock");
        std::fs::write(&planted, b"i am not a socket").unwrap();
        // w0 (absent) is processed first and "cleared", then the
        // planted regular file aborts the pass.
        let text = format!(
            "  sockets = [\n    (name = \"w0\", address = \"unix:{}\", http = (), service = \"w0\"),\n    (name = \"w1\", address = \"unix:{}\", http = (), service = \"w1\"),\n    (name = \"w2\", address = \"unix:{}\", http = (), service = \"w2\"),\n  ],\n",
            sock_dir.join("w0.sock").display(),
            planted.display(),
            sock_dir.join("w2.sock").display()
        );
        let e = clear_declared_sockets(&text, &sock_dir).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::AlreadyExists, "{e}");
        assert!(
            planted.exists(),
            "planted regular file must never be unlinked"
        );
        // A directory entry is equally non-socket — same refusal.
        let subdir = sock_dir.join("w3.sock");
        std::fs::create_dir(&subdir).unwrap();
        let text = format!(
            "  sockets = [\n    (name = \"w3\", address = \"unix:{}\", http = (), service = \"w3\"),\n  ],\n",
            subdir.display()
        );
        assert!(clear_declared_sockets(&text, &sock_dir).is_err());
        assert!(subdir.exists());
        // A symlink — even a DANGLING one — is a non-socket dirent:
        // it would still block the exec'd image's bind, so it must
        // fail closed here, and neither it nor any target is touched.
        let link = sock_dir.join("w4.sock");
        std::os::unix::fs::symlink(sock_dir.join("ghost.sock"), &link).unwrap();
        let text = format!(
            "  sockets = [\n    (name = \"w4\", address = \"unix:{}\", http = (), service = \"w4\"),\n  ],\n",
            link.display()
        );
        assert!(clear_declared_sockets(&text, &sock_dir).is_err());
        assert!(link.symlink_metadata().is_ok(), "dangling symlink kept");
    }

    /// r5: REAL socket inodes — declared in-dir sockets are unlinked
    /// while an undeclared socket in the same dir and a declared
    /// out-of-dir path are never touched. unix `bind()` is denied in
    /// the dev sandbox — gate exactly like `stale_socket_cleanup_*`.
    #[test]
    fn clear_declared_sockets_removes_declared_sockets_only() {
        if std::env::var("OF_HOST_UNIX_TESTS").ok().as_deref() != Some("1") {
            eprintln!("skip: set OF_HOST_UNIX_TESTS=1");
            return;
        }
        let dir = tmpdir("preclear-unix");
        let sock_dir = dir.join("sock");
        std::fs::create_dir_all(&sock_dir).unwrap();
        let declared = sock_dir.join("w0.sock");
        let undeclared = sock_dir.join("w9.sock");
        let _l0 = std::os::unix::net::UnixListener::bind(&declared).unwrap();
        let _l9 = std::os::unix::net::UnixListener::bind(&undeclared).unwrap();
        // Listeners stay open — unlink must still remove the pathnames
        // (that is precisely what makes the reload's re-bind succeed).
        let text = format!(
            "  sockets = [\n    (name = \"w0\", address = \"unix:{}\", http = (), service = \"w0\"),\n    (name = \"of-switch\", address = \"unix:{}\", http = (), service = \"of-wu-probe\"),\n  ],\n",
            declared.display(),
            sock_dir.join("of-sw.sock").display()
        );
        clear_declared_sockets(&text, &sock_dir).unwrap();
        assert!(!declared.exists(), "declared socket path unlinked");
        assert!(undeclared.exists(), "undeclared socket in same dir kept");
    }

    /// r5: the warm child dies INSIDE the marker wait — the swap must
    /// return `swap-child-exit` in well under `ready_timeout` instead
    /// of draining the whole bound on a corpse.
    #[tokio::test]
    async fn swap_marker_wait_fails_fast_on_child_exit() {
        let dir = tmpdir("swap-child-exit");
        let sock_dir = dir.join("sock");
        std::fs::create_dir_all(&sock_dir).unwrap();
        let live_config = dir.join("config.live.capnp");
        std::fs::write(&live_config, "TWIN").unwrap();
        let final_config = dir.join("config.capnp");
        std::fs::write(
            &final_config,
            format!(
                "  sockets = [\n    (name = \"w0\", address = \"unix:{}\", http = (), service = \"w0\"),\n    (name = \"of-switch\", address = \"unix:{}\", http = (), service = \"of-wu-probe\"),\n  ],\n",
                sock_dir.join("w0.sock").display(),
                sock_dir.join("of-sw.sock").display()
            ),
        )
        .unwrap();
        // A short-lived child stands in for the execve'd image that
        // fatals on reload — it exits ~200 ms into the marker wait.
        let (keep, b) = tokio::net::UnixStream::pair().unwrap();
        let child = {
            let mut cmd = tokio::process::Command::new("sleep");
            cmd.arg("0.2").process_group(0);
            cmd.spawn().unwrap()
        };
        let pid = child.id().expect("pid");
        let warm = WarmGen {
            swap_needed: true,
            gen: PendingGen {
                spec: Box::new(test_spec(&dir)),
                pid,
                child: crate::launch::GroupChild::wrap(child, pid),
                control: b,
                endpoints: Default::default(),
                qconsumer_endpoints: Default::default(),
                wfops_endpoints: Default::default(),
                cron_endpoints: Default::default(),
                leases: vec![],
                do_usage: Default::default(),
            },
            early: EarlyFlip::default(),
            warmed_at: Instant::now(),
        };
        let t0 = Instant::now();
        let res = swap_finalize(
            warm,
            live_config.clone(),
            final_config,
            vec![],
            Duration::from_secs(60),
            Duration::from_millis(50),
            Duration::from_millis(200),
            Duration::ZERO,
            None,
            "t".into(),
        )
        .await;
        let err = res.err().expect("dead child must fail the swap");
        assert_eq!(err.reason, "swap-child-exit", "{err:?}");
        assert!(
            t0.elapsed() < Duration::from_secs(10),
            "must not drain ready_timeout on a dead child: {:?}",
            t0.elapsed()
        );
        // The watched write DID land — the failure is the reload's
        // child death, not the pre-clear or the write.
        assert!(
            std::fs::read_to_string(&live_config)
                .unwrap()
                .contains("of-switch"),
            "final bytes were written before the marker wait"
        );
        drop(keep);
    }

    /// r5: a pre-clear refusal aborts the swap BEFORE the watched
    /// live config is rewritten — the twin bytes survive and the warm
    /// child is terminated (never a reload against an unclearable
    /// bind).
    #[tokio::test]
    async fn swap_preclear_refusal_aborts_before_write() {
        let dir = tmpdir("swap-preclear-abort");
        let sock_dir = dir.join("sock");
        std::fs::create_dir_all(&sock_dir).unwrap();
        // A declared bind that is a planted regular file — the
        // pre-clear refuses rather than unlink it.
        let planted = sock_dir.join("w0.sock");
        std::fs::write(&planted, b"not a socket").unwrap();
        let live_config = dir.join("config.live.capnp");
        std::fs::write(&live_config, "TWIN").unwrap();
        let final_config = dir.join("config.capnp");
        std::fs::write(
            &final_config,
            format!(
                "  sockets = [\n    (name = \"w0\", address = \"unix:{}\", http = (), service = \"w0\"),\n  ],\n",
                planted.display()
            ),
        )
        .unwrap();
        let warm = fake_warm_gen(&dir, true).await;
        let warm_pid = warm.gen.pid;
        let res = swap_finalize(
            warm,
            live_config.clone(),
            final_config,
            vec![],
            Duration::from_secs(5),
            Duration::from_millis(50),
            Duration::from_millis(200),
            Duration::ZERO,
            None,
            "t".into(),
        )
        .await;
        let err = res.err().expect("unclearable bind must fail the swap");
        assert_eq!(err.reason, "swap-preclear", "{err:?}");
        assert_eq!(
            std::fs::read_to_string(&live_config).unwrap(),
            "TWIN",
            "watched config never rewritten on a refused pre-clear"
        );
        assert!(planted.exists(), "planted file survives");
        let deadline = Instant::now() + Duration::from_secs(3);
        while crate::launch::pid_alive(warm_pid) && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(!crate::launch::pid_alive(warm_pid), "warm child terminated");
    }

    /// r5: the consume path — a warm child that dies during the swap
    /// fails fast AND revokes every early-flip route through the
    /// shared helper (slot closed, maps empty, gate released), then
    /// burns the prewarm episode for a fresh-gen serialized retry.
    #[tokio::test]
    async fn swap_child_exit_revokes_early_routes() {
        let dir = tmpdir("swapkill-early");
        let sock_dir = dir.join("sock");
        std::fs::create_dir_all(&sock_dir).unwrap();
        std::fs::write(dir.join("config.live.capnp"), "TWIN").unwrap();
        std::fs::write(
            dir.join("config.capnp"),
            format!(
                "  sockets = [\n    (name = \"w0\", address = \"unix:{}\", http = (), service = \"w0\"),\n    (name = \"of-switch\", address = \"unix:{}\", http = (), service = \"of-wu-probe\"),\n  ],\n",
                sock_dir.join("w0.sock").display(),
                sock_dir.join("of-sw.sock").display()
            ),
        )
        .unwrap();
        let mut actor = test_actor(SupervisorDeps::default());
        actor.tenant_id = "t-swapkill".into();
        actor.runtime.test_set_state(TenantState::Ready);
        actor.preflight_ok_digest = Some("d".into());
        let old_dir = tmpdir("swapkill-old");
        actor.active = Some(fake_live_gen(&old_dir, wall_now_ms() + 120_000).await);
        let mut warm = fake_warm_gen(&dir, true).await;
        let slot = Arc::new(EndpointSlot {
            endpoint: WorkerEndpoint::Unix(sock_dir.join("early.sock")),
            regular_in_flight: AtomicUsize::new(0),
            upgraded_in_flight: AtomicUsize::new(0),
            upgraded_close: Arc::new(UpgradedCloseSignal::new()),
            closed: AtomicBool::new(false),
            drain_notify: actor.runtime.drain_notify.clone(),
        });
        warm.early.routing = Arc::new(BTreeMap::from([("w0".to_string(), slot.clone())]));
        // The execve'd image fatals on reload — same shape, cheaper:
        // SIGKILL the warm child so the marker wait observes the exit.
        signal_process_group(warm.gen.pid, libc::SIGKILL);
        tokio::time::sleep(Duration::from_millis(60)).await;
        actor.prewarm = Some(prewarm_ctx(&dir, 4, Some(warm)));
        let desired_dir = tmpdir("swapkill-desired");
        let mut desired = test_spec(&desired_dir);
        desired.do_storage = Some(crate::spec::DoStorageSpec {
            tenant_dir: desired_dir.join("do"),
            worker_classes: Default::default(),
            transfer_sources: Default::default(),
        });
        actor.desired_spec = Some(Box::new(desired.clone()));
        actor.launch_after_preflight(Box::new(desired.clone()), &desired);
        assert!(actor.runtime.routing.load().contains_key("w0"));
        actor.on_exited(1);
        let p = actor.pending.as_ref().expect("swap dispatched");
        assert!(p.prewarm_swap);
        let seq = p.seq;
        let ev = tokio::time::timeout(Duration::from_secs(10), actor.ev_rx.recv())
            .await
            .expect("swap task finishes fast on the dead child")
            .expect("event received");
        let Ev::Launched {
            seq: ev_seq,
            result,
        } = ev
        else {
            panic!("expected Ev::Launched");
        };
        assert_eq!(ev_seq, seq);
        let err = result.err().expect("dead child fails the swap");
        assert_eq!(err.reason, "swap-child-exit", "{err:?}");
        actor.on_ev(Ev::Launched {
            seq,
            result: Err(err),
        });
        assert!(actor.pending.is_none());
        assert!(actor.prewarm.is_none());
        assert!(actor.prewarm_burned);
        assert!(
            actor.runtime.routing.load().is_empty(),
            "early routes revoked on the child-exit swap failure"
        );
        assert!(slot.is_closed(), "revoked slot refuses new acquisitions");
        assert!(!actor.runtime.switch_gate.active(), "gate ended");
        assert!(!actor.runtime.serving());
        assert!(actor.retry_at.is_some(), "bounded relaunch armed");
        assert!(!dir.exists(), "spent warm gen dir retired");
        assert!(
            actor
                .runtime
                .last_error()
                .unwrap_or_default()
                .contains("swap-child-exit"),
            "typed reason reaches last_error"
        );
    }

    // ---- MIG-17: serialized-switch lease carry + bounded pipeline ----

    /// Counting placement — the carry tests assert `reaffirm` (not
    /// `acquire`) consumed the lease and the exit path never fenced.
    #[derive(Default)]
    struct PipeSpy {
        acquires: AtomicUsize,
        reaffirms: AtomicUsize,
        claims: AtomicUsize,
        fences: AtomicUsize,
        renew_err: std::sync::Mutex<Option<&'static str>>,
    }
    impl DoPlacement for PipeSpy {
        fn authoritative(&self) -> bool {
            true
        }
        fn renew_margin_ms(&self) -> u64 {
            60_000
        }
        fn acquire(
            &self,
            _s: &crate::do_placement::PlacementScope,
        ) -> Result<crate::do_placement::PlacementLease, PlacementError> {
            self.acquires.fetch_add(1, Ordering::SeqCst);
            Ok(crate::do_placement::PlacementLease {
                epoch: PlacementEpoch(9),
                expires_at_ms: u64::MAX / 2,
            })
        }
        fn reaffirm(
            &self,
            _s: &crate::do_placement::PlacementScope,
            expected: PlacementEpoch,
        ) -> Result<crate::do_placement::PlacementLease, PlacementError> {
            self.reaffirms.fetch_add(1, Ordering::SeqCst);
            Ok(crate::do_placement::PlacementLease {
                epoch: expected,
                expires_at_ms: u64::MAX / 2,
            })
        }
        fn renew(
            &self,
            _s: &crate::do_placement::PlacementScope,
            _e: PlacementEpoch,
        ) -> Result<u64, PlacementError> {
            match *self.renew_err.lock().unwrap() {
                Some("fenced") => Err(PlacementError::Fenced {
                    current: 9,
                    until_ms: 0,
                }),
                Some("store") => Err(PlacementError::Store(std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    "store down",
                ))),
                _ => Ok(u64::MAX / 2),
            }
        }
        fn fence(
            &self,
            _s: &crate::do_placement::PlacementScope,
            _e: PlacementEpoch,
        ) -> Result<(), PlacementError> {
            self.fences.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        fn claim_writer(
            &self,
            _s: &crate::do_placement::PlacementScope,
            _e: PlacementEpoch,
        ) -> Result<(), PlacementError> {
            self.claims.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    fn mig17_scope(
        tenant_dir: &Path,
        worker: &str,
        class_key: &str,
    ) -> crate::do_placement::PlacementScope {
        crate::do_placement::PlacementScope {
            tenant: "t".into(),
            worker: worker.into(),
            class_key: class_key.into(),
            class_dir: tenant_dir.join(worker).join(class_key),
        }
    }

    fn mig17_push_drain(
        actor: &mut Actor,
        live: LiveGen,
        do_switch: bool,
        leases: Vec<DoLeaseEntry>,
    ) {
        actor.draining.push(DrainingGen {
            id: live.id,
            pid: live.pid,
            slots: live.slots.clone(),
            qconsumer_slots: live.qconsumer_slots.clone(),
            wfops_slots: live.wfops_slots.clone(),
            cron_slots: live.cron_slots.clone(),
            entered_at: Instant::now(),
            deadline: Instant::now() + Duration::from_secs(60),
            sigterm_at: Some(Instant::now()),
            killed: false,
            watcher: live.watcher,
            work_dir: live.work_dir.clone(),
            had_do_storage: true,
            do_switch,
            leases,
            waituntil: None,
            wu_idle_since: None,
            wu_last: None,
            wu_probe: None,
            wu_next_at: Instant::now(),
            do_usage: Default::default(),
            usage_final_done: false,
            usage_final_probe: None,
        });
    }

    /// Serialized switch: the exiting gen's lease for a class still
    /// desired under the SAME worker is carried — never fenced at
    /// exit, `reaffirm`ed (not re-acquired) at consume, epoch kept.
    #[tokio::test]
    async fn mig17_switch_carry_reaffirms_same_worker_lease() {
        let dir = tmpdir("mig17-carry");
        let tenant_dir = dir.join("do-t");
        let tomb_dir = dir.join("wf-del");
        let leased = "a1b2".repeat(16);
        // A non-empty class dir so the genesis WAL arm skips replay —
        // the carry test only exercises acquire/claim paths.
        let class_dir = tenant_dir.join("w").join(&leased);
        std::fs::create_dir_all(&class_dir).unwrap();
        std::fs::write(class_dir.join("data.sqlite"), b"x").unwrap();
        let spy = Arc::new(PipeSpy::default());
        let (mut actor, _wal) = launch_actor(spy.clone(), &dir, &tenant_dir, &tomb_dir, &leased);
        let expiry = wall_now_ms() + 60_000;
        let live = fake_live_gen(&dir, expiry).await;
        let gen_id = live.id;
        mig17_push_drain(
            &mut actor,
            live,
            true,
            vec![DoLeaseEntry {
                scope: mig17_scope(&tenant_dir, "w", &leased),
                epoch: PlacementEpoch(7),
                expires_at_ms: expiry,
            }],
        );
        actor.do_wait_since = Some(Instant::now());
        actor.on_exited(gen_id);
        assert!(
            actor.carried_leases.is_empty(),
            "carry consumed by the pending launch"
        );
        assert_eq!(spy.fences.load(Ordering::SeqCst), 0, "never fenced at exit");
        assert_eq!(spy.reaffirms.load(Ordering::SeqCst), 1);
        assert_eq!(spy.acquires.load(Ordering::SeqCst), 0, "no re-acquire");
        assert_eq!(spy.claims.load(Ordering::SeqCst), 1, "claim still ran");
        let pending = actor.pending.as_ref().expect("launch attempted");
        assert_eq!(pending.leases.len(), 1);
        assert_eq!(pending.leases[0].epoch.0, 7, "carried epoch kept");
        assert!(actor.retry_at.is_none(), "clean consume — no retry");
    }

    /// A carried lease whose renew fails inside the carry window is
    /// VOIDED (fenced best-effort + `carried_lost`); the launch then
    /// fails closed at the acquire stage — no launch, +5 s retry.
    #[tokio::test]
    async fn mig17_carried_renew_failure_voids_carry_fails_closed() {
        let dir = tmpdir("mig17-carry-void");
        let tenant_dir = dir.join("do-t");
        let tomb_dir = dir.join("wf-del");
        let leased = "c4d5".repeat(16);
        let class_dir = tenant_dir.join("w").join(&leased);
        std::fs::create_dir_all(&class_dir).unwrap();
        std::fs::write(class_dir.join("data.sqlite"), b"x").unwrap();
        let spy = Arc::new(PipeSpy::default());
        *spy.renew_err.lock().unwrap() = Some("store");
        let (mut actor, _wal) = launch_actor(spy.clone(), &dir, &tenant_dir, &tomb_dir, &leased);
        actor.carried_leases.push(DoLeaseEntry {
            scope: mig17_scope(&tenant_dir, "w", &leased),
            epoch: PlacementEpoch(7),
            // Inside the spy's 60 s renew margin → due NOW.
            expires_at_ms: wall_now_ms() + 1_000,
        });
        actor.service_do_leases(Instant::now());
        assert!(actor.carried_leases.is_empty(), "carry voided");
        assert!(
            actor
                .carried_lost
                .contains(&("w".to_string(), leased.clone())),
            "lost pair recorded for the consume"
        );
        assert_eq!(spy.fences.load(Ordering::SeqCst), 1, "voided carry fenced");
        actor.start_pending_launch(false);
        assert!(actor.pending.is_none(), "no launch on a lost carry");
        assert!(actor.pending_do_leases.is_empty());
        assert_eq!(
            actor.runtime.last_error().as_deref(),
            Some("do-placement-unavailable")
        );
        assert!(actor.retry_at.is_some(), "+5 s retry armed");
        assert_eq!(
            spy.acquires.load(Ordering::SeqCst),
            0,
            "lost carry never re-acquired"
        );
    }

    /// Regression: a non-switch draining exit still releases every
    /// lease — the carry gate requires `do_switch` AND the switch wait.
    #[tokio::test]
    async fn mig17_non_switch_exit_releases_everything() {
        let dir = tmpdir("mig17-nonswitch");
        let tenant_dir = dir.join("do-t");
        let tomb_dir = dir.join("wf-del");
        let leased = "e6f7".repeat(16);
        let spy = Arc::new(PipeSpy::default());
        let (mut actor, _wal) = launch_actor(spy.clone(), &dir, &tenant_dir, &tomb_dir, &leased);
        let live = fake_live_gen(&dir, wall_now_ms() + 60_000).await;
        let gen_id = live.id;
        mig17_push_drain(
            &mut actor,
            live,
            false,
            vec![DoLeaseEntry {
                scope: mig17_scope(&tenant_dir, "w", &leased),
                epoch: PlacementEpoch(3),
                expires_at_ms: wall_now_ms() + 60_000,
            }],
        );
        actor.on_exited(gen_id);
        assert_eq!(spy.fences.load(Ordering::SeqCst), 1, "classic release");
        assert!(actor.carried_leases.is_empty());
    }

    /// A carry the desired moved away from before the launch consumes
    /// it takes the normal departing path — never a stale reaffirm.
    #[tokio::test]
    async fn mig17_carry_leftover_departing_when_desired_moved_on() {
        let dir = tmpdir("mig17-leftover");
        let tenant_dir = dir.join("do-t");
        let tomb_dir = dir.join("wf-del");
        let leased = "aabb".repeat(16);
        let spy = Arc::new(PipeSpy::default());
        let (mut actor, _wal) = launch_actor(spy.clone(), &dir, &tenant_dir, &tomb_dir, &leased);
        actor.carried_leases.push(DoLeaseEntry {
            scope: mig17_scope(&tenant_dir, "w", &leased),
            epoch: PlacementEpoch(4),
            expires_at_ms: wall_now_ms() + 60_000,
        });
        // Desired drops the class entirely before the launch runs.
        actor
            .desired_spec
            .as_mut()
            .unwrap()
            .do_storage
            .as_mut()
            .unwrap()
            .worker_classes
            .clear();
        actor.start_pending_launch(false);
        assert!(actor.carried_leases.is_empty(), "no stale carry survives");
        assert!(actor.carried_lost.is_empty());
        assert_eq!(
            spy.reaffirms.load(Ordering::SeqCst),
            0,
            "dropped class never reaffirmed"
        );
    }

    /// A transferred class (same key under a DIFFERENT worker) is not
    /// carried — it stays on the departing path exactly as before.
    #[tokio::test]
    async fn mig17_transferred_class_not_carried() {
        let dir = tmpdir("mig17-xfer");
        let tenant_dir = dir.join("do-t");
        let tomb_dir = dir.join("wf-del");
        let leased = "bbcc".repeat(16);
        let spy = Arc::new(PipeSpy::default());
        let (mut actor, _wal) = launch_actor(spy.clone(), &dir, &tenant_dir, &tomb_dir, &leased);
        // Desired wants the key under "w2"; the draining gen held "w".
        actor
            .desired_spec
            .as_mut()
            .unwrap()
            .do_storage
            .as_mut()
            .unwrap()
            .worker_classes = [("w2".to_string(), vec![leased.clone()])]
            .into_iter()
            .collect();
        let live = fake_live_gen(&dir, wall_now_ms() + 60_000).await;
        let gen_id = live.id;
        mig17_push_drain(
            &mut actor,
            live,
            true,
            vec![DoLeaseEntry {
                scope: mig17_scope(&tenant_dir, "w", &leased),
                epoch: PlacementEpoch(5),
                expires_at_ms: wall_now_ms() + 60_000,
            }],
        );
        actor.do_wait_since = Some(Instant::now());
        actor.on_exited(gen_id);
        assert!(
            actor.carried_leases.is_empty(),
            "a transferred class departs, never carries"
        );
    }

    /// MIG-17-r2 (H2): a freeze request landing INSIDE the carry
    /// window must not leave the carried lease held — the frozen
    /// class's pending launch aborts and the carry drains through
    /// the normal release path.
    #[tokio::test]
    async fn mig17r2_freeze_during_carry_releases_carried_lease() {
        let dir = tmpdir("mig17-freeze");
        let tenant_dir = dir.join("do-t");
        let tomb_dir = dir.join("wf-del");
        let leased = "dd01".repeat(16);
        let spy = Arc::new(PipeSpy::default());
        let (mut actor, _wal) = launch_actor(spy.clone(), &dir, &tenant_dir, &tomb_dir, &leased);
        actor.carried_leases.push(DoLeaseEntry {
            scope: mig17_scope(&tenant_dir, "w", &leased),
            epoch: PlacementEpoch(7),
            expires_at_ms: wall_now_ms() + 60_000,
        });
        actor
            .carried_lost
            .insert(("w2".to_string(), "ef23".repeat(16)));
        actor.runtime.request_do_freeze(leased.clone());
        actor.service_do_freeze();
        assert!(actor.carried_leases.is_empty(), "carry drained on freeze");
        assert!(
            actor.carried_lost.is_empty(),
            "voided-carry bookkeeping cleared with it"
        );
        assert_eq!(
            spy.fences.load(Ordering::SeqCst),
            1,
            "carried lease fenced — the freeze semantics reach it"
        );
    }

    /// MIG-17-r2 (H2): `abort_pending` also retires the carry — a
    /// lease parked for the aborted attempt never survives it.
    #[tokio::test]
    async fn mig17r2_abort_pending_releases_carried_lease() {
        let dir = tmpdir("mig17-abort");
        let tenant_dir = dir.join("do-t");
        let tomb_dir = dir.join("wf-del");
        let leased = "ee02".repeat(16);
        let spy = Arc::new(PipeSpy::default());
        let (mut actor, _wal) = launch_actor(spy.clone(), &dir, &tenant_dir, &tomb_dir, &leased);
        actor.carried_leases.push(DoLeaseEntry {
            scope: mig17_scope(&tenant_dir, "w", &leased),
            epoch: PlacementEpoch(9),
            expires_at_ms: wall_now_ms() + 60_000,
        });
        actor
            .carried_lost
            .insert(("w3".to_string(), "ab12".repeat(16)));
        actor.abort_pending();
        assert!(actor.carried_leases.is_empty());
        assert!(actor.carried_lost.is_empty());
        assert_eq!(spy.fences.load(Ordering::SeqCst), 1);
    }

    /// MIG-17-r3 (marker cleanup): a class departing this cell drops
    /// its `wal-replay-pending` sibling — a stale marker must never
    /// bind a later same-name class on this worker into a replay it
    /// doesn't need. Cleared at the departure decision, before any
    /// final-snapshot work (so it lands even on the held-for-retry
    /// path).
    #[tokio::test]
    async fn mig17r3_departing_clears_replay_pending_marker() {
        let dir = tmpdir("mig17-marker-clean");
        let tenant_dir = dir.join("do-t");
        let tomb_dir = dir.join("wf-del");
        let leased = "ab03".repeat(16);
        let class_dir = tenant_dir.join("w").join(&leased);
        std::fs::create_dir_all(&class_dir).unwrap();
        std::fs::write(class_dir.join("data.sqlite"), b"x").unwrap();
        let spy = Arc::new(PipeSpy::default());
        let (mut actor, _wal) = launch_actor(spy.clone(), &dir, &tenant_dir, &tomb_dir, &leased);
        let sc = mig17_scope(&tenant_dir, "w", &leased);
        crate::do_snapshot::mark_replay_pending(
            &sc,
            crate::do_snapshot::ReplayPending {
                snap_epoch: 1,
                snap_seq: 2,
                writer_epoch: 7,
            },
        )
        .unwrap();
        let marker = crate::do_snapshot::sibling_replay_pending_file(&sc);
        assert!(marker.exists(), "marker planted");
        // Desired drops the class → it departs this cell.
        let mut spec = *actor.desired_spec.take().unwrap();
        spec.do_storage.as_mut().unwrap().worker_classes = Default::default();
        actor.desired_spec = Some(Box::new(spec));
        let _hold = actor.final_snapshot_departing(&[DoLeaseEntry {
            scope: sc.clone(),
            epoch: PlacementEpoch(7),
            expires_at_ms: wall_now_ms() + 60_000,
        }]);
        assert!(
            !marker.exists(),
            "departure cleared the replay-pending marker"
        );
    }
    // ---- Stage 4a: DO liveness watchdog ----

    /// Counts `renew` calls and always succeeds with a fresh expiry.
    struct CountingPlacement(Arc<std::sync::atomic::AtomicU32>);
    impl DoPlacement for CountingPlacement {
        fn authoritative(&self) -> bool {
            true
        }
        fn renew_margin_ms(&self) -> u64 {
            120_000
        }
        fn kill_margin_ms(&self) -> u64 {
            60_000
        }
        fn acquire(
            &self,
            _s: &crate::do_placement::PlacementScope,
        ) -> Result<crate::do_placement::PlacementLease, PlacementError> {
            Ok(crate::do_placement::PlacementLease {
                epoch: PlacementEpoch(1),
                expires_at_ms: wall_now_ms() + 300_000,
            })
        }
        fn renew(
            &self,
            _s: &crate::do_placement::PlacementScope,
            _e: PlacementEpoch,
        ) -> Result<u64, PlacementError> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(wall_now_ms() + 300_000)
        }
        fn fence(
            &self,
            _s: &crate::do_placement::PlacementScope,
            _e: PlacementEpoch,
        ) -> Result<(), PlacementError> {
            Ok(())
        }
    }

    fn live_actor(
        name: &str,
        liveness: Option<Duration>,
    ) -> (Actor, Arc<std::sync::atomic::AtomicU32>, std::path::PathBuf) {
        let n = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let deps = SupervisorDeps {
            placement: Arc::new(CountingPlacement(n.clone())),
            ..Default::default()
        };
        let mut a = test_actor(deps);
        a.do_liveness = liveness;
        (a, n, tmpdir(name))
    }

    fn renews(n: &Arc<std::sync::atomic::AtomicU32>) -> u32 {
        n.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn ago(secs: u64) -> Instant {
        Instant::now() - Duration::from_secs(secs)
    }

    /// Watchdog OFF (default): renewal is exactly as before, even if a
    /// stale `live_ok` were present.
    #[tokio::test]
    async fn do_liveness_off_renews_as_before() {
        let (mut a, n, dir) = live_actor("live-off", None);
        a.active = Some(fake_live_gen(&dir, wall_now_ms() + 120_000).await);
        a.live_ok = Some((1, ago(3600)));
        a.service_do_leases(Instant::now());
        assert_eq!(renews(&n), 1);
        assert!(a.active.is_some());
    }

    /// Healthy proof of life: renewal proceeds.
    #[tokio::test]
    async fn do_liveness_healthy_renews() {
        let (mut a, n, dir) = live_actor("live-ok", Some(Duration::from_secs(5)));
        a.active = Some(fake_live_gen(&dir, wall_now_ms() + 120_000).await);
        a.live_ok = Some((1, Instant::now()));
        a.service_do_leases(Instant::now());
        assert_eq!(renews(&n), 1);
    }

    /// workerd stall: renewal is withheld, the writer survives while
    /// still before kill_due, and a re-check is armed.
    #[tokio::test]
    async fn do_liveness_stall_withholds_renewal_and_writer_survives() {
        let (mut a, n, dir) = live_actor("live-stall", Some(Duration::from_secs(5)));
        a.active = Some(fake_live_gen(&dir, wall_now_ms() + 120_000).await);
        a.live_ok = Some((1, ago(30)));
        a.service_do_leases(Instant::now());
        assert_eq!(renews(&n), 0, "stalled host must not renew");
        assert!(a.active.is_some(), "kill_due is a minute out");
        assert!(a.do_lease_wake.is_some(), "re-check armed");
    }

    /// A late proof (recovery) before kill_due resumes renewal.
    #[tokio::test]
    async fn do_liveness_recovery_resumes_renewal() {
        let (mut a, n, dir) = live_actor("live-recover", Some(Duration::from_secs(5)));
        a.active = Some(fake_live_gen(&dir, wall_now_ms() + 120_000).await);
        a.live_ok = Some((1, ago(30)));
        a.service_do_leases(Instant::now());
        assert_eq!(renews(&n), 0);
        a.live_probe = Some((1, 7, Instant::now()));
        a.on_live_probe_result(1, 7, true);
        assert!(a.live_probe.is_none());
        a.service_do_leases(Instant::now());
        assert_eq!(renews(&n), 1);
    }

    /// A failed probe never counts as proof.
    #[tokio::test]
    async fn do_liveness_failed_probe_is_not_proof() {
        let (mut a, _n, dir) = live_actor("live-fail", Some(Duration::from_secs(5)));
        a.active = Some(fake_live_gen(&dir, wall_now_ms() + 120_000).await);
        let old = ago(30);
        a.live_ok = Some((1, old));
        a.on_live_probe_result(1, 1, false);
        assert_eq!(a.live_ok, Some((1, old)));
        assert!(a.do_workerd_stalled(Instant::now()));
    }

    /// Stall inside the kill margin: the existing renew-fail path
    /// stops the writer before the lease can be relied on.
    #[tokio::test]
    async fn do_liveness_stall_inside_kill_margin_kills_writer() {
        let (mut a, n, dir) = live_actor("live-kill", Some(Duration::from_secs(5)));
        a.active = Some(fake_live_gen(&dir, wall_now_ms() + 1_000).await);
        a.live_ok = Some((1, ago(30)));
        a.service_do_leases(Instant::now());
        assert_eq!(renews(&n), 0);
        assert!(a.active.is_none(), "writer stopped by the kill path");
    }

    /// Actor-loop lateness: the lease wake fired far later than armed.
    #[tokio::test]
    async fn do_liveness_actor_lateness_withholds_renewal() {
        let (mut a, n, dir) = live_actor("live-late", Some(Duration::from_secs(5)));
        a.active = Some(fake_live_gen(&dir, wall_now_ms() + 120_000).await);
        a.live_ok = Some((1, Instant::now()));
        a.do_lease_wake = Some(ago(30));
        a.service_do_leases(Instant::now());
        assert_eq!(renews(&n), 0);
        assert!(a.active.is_some());
    }

    /// A proof for another generation neither vouches for nor stalls
    /// the active one (the first sight of a generation is re-seeded).
    #[tokio::test]
    async fn do_liveness_proof_is_per_generation() {
        let (mut a, _n, dir) = live_actor("live-gen", Some(Duration::from_secs(5)));
        a.active = Some(fake_live_gen(&dir, wall_now_ms() + 120_000).await);
        a.live_ok = Some((99, ago(30)));
        assert!(!a.do_workerd_stalled(Instant::now()));
        a.on_live_probe_result(99, 1, true);
        assert_eq!(
            a.live_ok.map(|(g, _)| g),
            Some(99),
            "other gen result ignored"
        );
    }

    /// The withheld counter counts actual withheld renewals: a stalled
    /// host whose lease is not yet inside the renew window withholds
    /// nothing; inside it, exactly one per attempt.
    #[tokio::test]
    async fn do_liveness_withheld_metric_counts_only_withheld_renewals() {
        let (mut a, n, dir) = live_actor("live-metric", Some(Duration::from_secs(5)));
        a.tenant_id = "withheld-metric-tenant".into();
        let line = |a: &Actor| {
            crate::metrics::registry()
                .render()
                .lines()
                .filter(|l| {
                    l.starts_with("of_host_do_liveness_withheld_total")
                        && l.contains(a.tenant_id.as_str())
                })
                .count()
        };
        a.active = Some(fake_live_gen(&dir, wall_now_ms() + 36_000_000).await);
        a.live_ok = Some((1, ago(30)));
        a.service_do_leases(Instant::now());
        assert_eq!(line(&a), 0, "outside the renew window nothing is withheld");
        a.active = Some(fake_live_gen(&dir, wall_now_ms() + 120_000).await);
        a.live_ok = Some((1, ago(30)));
        a.service_do_leases(Instant::now());
        assert_eq!(renews(&n), 0);
        assert_eq!(line(&a), 1);
    }

    /// No heartbeat/waituntil endpoint: the watchdog is inert (renews as
    /// before) and says so once.
    #[tokio::test]
    async fn do_liveness_without_signal_endpoint_warns_once_and_stays_inert() {
        let (mut a, n, dir) = live_actor("live-nosig", Some(Duration::from_secs(5)));
        let mut g = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
        g.spec.heartbeat_endpoint = None;
        g.spec.waituntil_endpoint = None;
        a.active = Some(g);
        assert!(!a.live_no_signal_warned);
        a.drive_do_liveness(Instant::now());
        assert!(a.live_no_signal_warned);
        a.service_do_leases(Instant::now());
        assert_eq!(renews(&n), 1, "inert watchdog never withholds");
    }

    // ---- issue #454: undeploy / worker delete / stop during a DO switch ----

    /// A real purge ledger over a memory store plus one class object,
    /// wired into `deps.purge` — the durable path an undeploy uses.
    fn purge_fixture(
        dir: &Path,
        class_key: &str,
    ) -> (
        Arc<crate::do_purge::DoPurge>,
        Arc<dyn of_objstore::ObjectStore>,
    ) {
        let store: Arc<dyn of_objstore::ObjectStore> = Arc::new(of_objstore::MemoryStore::new());
        of_objstore::block_on_store(store.put(&format!("do/{class_key}/wal/seg"), b"x"))
            .expect("seed object");
        let placement = Arc::new(crate::do_placement_store::ManifestDoPlacement::new(
            store.clone(),
            "cell-test",
            60_000,
            30_000,
        ));
        let purge = Arc::new(crate::do_purge::DoPurge::open(
            dir,
            store.clone(),
            placement,
        ));
        (purge, store)
    }

    fn object_keys(store: &Arc<dyn of_objstore::ObjectStore>, class_key: &str) -> Vec<String> {
        of_objstore::block_on_store(store.list(&format!("do/{class_key}/")))
            .expect("list class prefix")
            .entries
            .into_iter()
            .map(|e| e.key)
            .collect()
    }

    /// No stage, temp, backup or replay-marker sibling is left beside
    /// a class dir (lease/epoch markers are live bookkeeping, not
    /// leftovers).
    fn assert_no_switch_artifacts(tenant_dir: &Path, worker: &str, class_key: &str) {
        let worker_dir = tenant_dir.join(worker);
        for suffix in [
            ".restore-tmp",
            ".replaced-bak",
            ".final-snap-pending",
            ".wal-replay-pending",
        ] {
            let p = worker_dir.join(format!("{class_key}{suffix}"));
            assert!(!p.exists(), "switch artifact left behind: {p:?}");
        }
    }

    /// Undeploy arriving while the serialized switch WAITS for the old
    /// generation to exit — the window before the placement pipeline
    /// (restore/replay) starts. The pipeline is abandoned wholesale:
    /// nothing acquires, restores or claims; the class dir is NOT
    /// touched while the old writer may still be alive; the lease
    /// fences only at the exit event; the delete lifecycle then purges
    /// the tenant dir and every class object, leaving no stage, temp,
    /// backup or marker dir.
    #[tokio::test]
    async fn undeploy_during_switch_wait_skips_pipeline_and_purges_after_exit() {
        let dir = tmpdir("ud-switch-wait");
        let tenant_dir = dir.join("do-t");
        let key = "6b".repeat(32);
        let class_dir = tenant_dir.join("w").join(&key);
        std::fs::create_dir_all(&class_dir).unwrap();
        std::fs::write(class_dir.join("obj1.sqlite"), b"committed").unwrap();
        let store: Arc<dyn of_objstore::ObjectStore> = Arc::new(of_objstore::MemoryStore::new());
        let plc = Arc::new(crate::do_placement_store::ManifestDoPlacement::new(
            store.clone(),
            "cell-test",
            60_000,
            30_000,
        ));
        let scope = mig17_scope(&tenant_dir, "w", &key);
        let lease = plc.acquire(&scope).unwrap();
        let (purge, purge_store) = purge_fixture(&dir, &key);
        let deps = SupervisorDeps {
            placement: plc.clone(),
            purge: Some(purge.clone()),
            ..Default::default()
        };
        let mut actor = test_actor(deps);
        let mut spec = *actor.desired_spec.take().unwrap();
        spec.do_storage = Some(crate::spec::DoStorageSpec {
            tenant_dir: tenant_dir.clone(),
            worker_classes: [("w".to_string(), vec![key.clone()])].into_iter().collect(),
            transfer_sources: Default::default(),
        });
        actor.desired_spec = Some(Box::new(spec));
        actor.do_tenant_dir = Some(tenant_dir.clone());
        actor.do_class_keys.insert(key.clone());
        // Old generation still alive, switch waiting for its exit.
        let live = fake_live_gen(&dir, wall_now_ms() + 60_000).await;
        let gen_id = live.id;
        mig17_push_drain(
            &mut actor,
            live,
            true,
            vec![DoLeaseEntry {
                scope: scope.clone(),
                epoch: lease.epoch,
                expires_at_ms: wall_now_ms() + 60_000,
            }],
        );
        actor.do_wait_since = Some(Instant::now());
        // Undeploy lands BEFORE the pipeline turn.
        actor.on_cmd(SupervisorCmd::Undeploy);
        assert!(actor.desired_spec.is_none(), "drain drops the desired");
        assert!(actor.do_wait_since.is_none(), "switch wait abandoned");
        assert_eq!(
            plc.record(&scope).unwrap().unwrap().holder,
            "cell-test",
            "lease stays held while the old writer may still be alive"
        );
        assert!(
            class_dir.join("obj1.sqlite").exists(),
            "no restore/purge may touch the dir under a live generation"
        );
        assert!(
            !tenant_dir.join("w").join(format!("{key}.epoch")).exists(),
            "the abandoned pipeline never marked the dir as a restore product"
        );
        assert_no_switch_artifacts(&tenant_dir, "w", &key);
        // The old generation exits (reaped) — only NOW does the lease
        // fence.
        actor.on_ev(Ev::Exited { id: gen_id });
        assert_eq!(
            plc.record(&scope).unwrap().unwrap().holder,
            "",
            "lease fences at the exit, after the process is gone"
        );
        assert_eq!(actor.state, TenantState::Stopped);
        // The actor epilogue runs the delete lifecycle: objects first
        // (purge ledger), then the whole tenant dir.
        tokio::time::timeout(Duration::from_secs(10), actor.run())
            .await
            .expect("undeploy finishes without a live generation");
        assert!(!tenant_dir.exists(), "tenant DO dir purged");
        assert!(
            object_keys(&purge_store, &key).is_empty(),
            "class object prefix purged"
        );
        assert_eq!(purge.pending(), 0, "purge ledger drained");
        assert!(
            !tenant_dir.join("w").exists(),
            "no worker dir resurrected by the purge"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Undeploy (and the `Stop` variant) arriving during the LAUNCH
    /// stage: the pipeline already completed, leases live in the
    /// pending launch, workerd is parked in its readiness wait. The
    /// aborted launch must not fence anything while the child is alive;
    /// the reap service releases the leases only after the process is
    /// gone, and only then does the undeploy delete lifecycle purge.
    /// A tenant stop keeps the storage but follows the same fence-after-
    /// reap order.
    async fn switch_launch_then_command(tag: &str, undeploy: bool) {
        let dir = tmpdir(tag);
        let tenant_dir = dir.join("do-t");
        let tomb_dir = dir.join("wf-del");
        let key = "7c".repeat(32);
        let class_dir = tenant_dir.join("w").join(&key);
        std::fs::create_dir_all(&class_dir).unwrap();
        std::fs::write(class_dir.join("obj1.sqlite"), b"committed").unwrap();
        // #446: workflow tombstones for this tenant (one leased class,
        // one other) — undeploy must remove `wf-del/<tenant>`
        // wholesale; a plain stop must retain it.
        for k in [&key, &"9e".repeat(32)] {
            let wf_dir = tomb_dir.join("t").join(k);
            std::fs::create_dir_all(&wf_dir).unwrap();
            std::fs::write(wf_dir.join(format!("{}.json", "c".repeat(64))), b"{}").unwrap();
        }
        let spy = Arc::new(PipeSpy::default());
        let (mut actor, _wal) = launch_actor(spy.clone(), &dir, &tenant_dir, &tomb_dir, &key);
        actor.do_tenant_dir = Some(tenant_dir.clone());
        actor.do_class_keys.insert(key.clone());
        let (purge, purge_store) = purge_fixture(&dir, &key);
        actor.deps.purge = Some(purge.clone());
        // Pipeline runs: acquire → record → restore → claim, and the
        // held leases move into the pending launch.
        actor.start_pending_launch(false);
        let pending = actor.pending.take().expect("pipeline reached spawn");
        assert_eq!(pending.leases.len(), 1, "one class leased by the switch");
        let leases = pending.leases.clone();
        pending.task.abort();
        // Swap the (instantly failing) real launcher for a live child
        // parked in the readiness wait — the process the ordering
        // assertions need.
        let mut gen = fake_pending_gen(&dir).await;
        let pid = gen.pid;
        gen.leases = leases.clone();
        let task = tokio::spawn(async move {
            let _g = gen;
            std::future::pending::<()>().await;
        });
        actor.pending = Some(PendingLaunch {
            seq: 99,
            task,
            work_dir: dir.clone(),
            desired_digest: "d".into(),
            leases: leases.clone(),
            prewarm_swap: false,
            child_pid: Arc::new(AtomicU32::new(pid)),
        });
        // The undeploy / tenant stop lands in the launch window.
        actor.on_cmd(if undeploy {
            SupervisorCmd::Undeploy
        } else {
            SupervisorCmd::Stop
        });
        assert!(crate::launch::pid_alive(pid), "child is still running");
        assert!(
            actor.pending.is_none(),
            "aborted launch left the pending slot"
        );
        assert_eq!(actor.dying_pending.len(), 1, "parked until the reap");
        assert_eq!(
            spy.fences.load(Ordering::SeqCst),
            0,
            "no lease may fence while the launch child is alive"
        );
        assert!(
            class_dir.join("obj1.sqlite").exists(),
            "purge/restore must not touch the dir under the live child"
        );
        assert_eq!(purge.pending(), 0, "no object cleanup before the reap");
        assert_no_switch_artifacts(&tenant_dir, "w", &key);
        // Drive the actor: reap proof → fence → Stopped → delete
        // lifecycle (only for undeploy).
        tokio::time::timeout(Duration::from_secs(15), actor.run())
            .await
            .expect("actor reaches Stopped after the reap");
        assert!(!crate::launch::pid_alive(pid), "aborted child reaped");
        assert_eq!(
            spy.fences.load(Ordering::SeqCst),
            1,
            "the switch's partial lease set fences exactly once, after the reap"
        );
        if undeploy {
            assert!(!tenant_dir.exists(), "undeploy purges the tenant DO dir");
            assert!(
                object_keys(&purge_store, &key).is_empty(),
                "undeploy purges the class object prefix"
            );
            assert_eq!(purge.pending(), 0, "purge ledger drained");
            assert!(
                !tomb_dir.join("t").exists(),
                "undeploy removes wf-del/<tenant> (#446)"
            );
        } else {
            assert!(
                tomb_dir.join("t").exists(),
                "tenant stop retains wf tombstones (#446)"
            );
            assert!(
                class_dir.join("obj1.sqlite").exists(),
                "tenant stop retains DO storage"
            );
            assert!(
                !object_keys(&purge_store, &key).is_empty(),
                "tenant stop retains class objects"
            );
        }
        assert!(!tenant_dir
            .join("w")
            .join(format!("{key}.restore-tmp"))
            .exists());
        assert!(!tenant_dir
            .join("w")
            .join(format!("{key}.replaced-bak"))
            .exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn undeploy_during_switch_launch_releases_leases_after_reap_and_purges() {
        switch_launch_then_command("ud-switch-launch", true).await;
    }

    #[tokio::test]
    async fn stop_during_switch_launch_releases_leases_after_reap_and_keeps_storage() {
        switch_launch_then_command("stop-switch-launch", false).await;
    }

    /// Whole-worker tombstone arriving MID-SWITCH: the local sweep must
    /// not run while the old generation is still draining. The live
    /// (declared) class is never purged (#415 keep set); a stale class
    /// dir from the previous incarnation is queued for the object purge
    /// and destroyed only AFTER the new generation installs — no
    /// restore target is removed under the switch.
    #[tokio::test]
    async fn worker_tombstone_during_switch_defers_local_purge_until_install() {
        let dir = tmpdir("tomb-switch");
        let tenant_dir = dir.join("do-t");
        let tomb_dir = dir.join("wf-del");
        let live_key = "8d".repeat(32);
        let stale_key = "9e".repeat(32);
        let live_dir = tenant_dir.join("w").join(&live_key);
        let stale_dir = tenant_dir.join("w").join(&stale_key);
        for (d, name) in [(&live_dir, "live"), (&stale_dir, "stale")] {
            std::fs::create_dir_all(d).unwrap();
            std::fs::write(d.join("data"), name).unwrap();
        }
        // A stale class's sibling marker must go with it, never alone.
        std::fs::write(
            tenant_dir.join("w").join(format!("{stale_key}.epoch")),
            b"{}",
        )
        .unwrap();
        let spy = Arc::new(PipeSpy::default());
        let (mut actor, _wal) = launch_actor(spy, &dir, &tenant_dir, &tomb_dir, &live_key);
        let (purge, purge_store) = purge_fixture(&dir, &stale_key);
        of_objstore::block_on_store(purge_store.put(&format!("do/{live_key}/wal/seg"), b"live"))
            .unwrap();
        actor.deps.purge = Some(purge.clone());
        actor.do_tenant_dir = Some(tenant_dir.clone());
        // Switch in progress: the old generation is still draining.
        let live = fake_live_gen(&dir, wall_now_ms() + 60_000).await;
        mig17_push_drain(&mut actor, live, true, vec![]);
        actor.do_wait_since = Some(Instant::now());
        actor.state = TenantState::Ready;
        // Whole-worker tombstone lands during the switch.
        actor.on_deletions(vec![DoDeletion {
            worker_id: "w".into(),
            class_key: None,
            revision: 9,
        }]);
        assert!(
            live_dir.join("data").exists(),
            "declared class retained (#415) — never purged under the switch"
        );
        assert!(
            stale_dir.join("data").exists(),
            "local sweep deferred while a DO generation drains"
        );
        assert!(
            tenant_dir
                .join("w")
                .join(format!("{stale_key}.epoch"))
                .exists(),
            "class siblings are decided with their class, not mid-switch"
        );
        // The object purge is queued durably but not applied to the
        // live class.
        assert_eq!(purge.pending(), 1, "stale class queued for object cleanup");
        assert!(
            !object_keys(&purge_store, &stale_key).is_empty(),
            "objects untouched before the switch ends"
        );
        let drained = purge.drain(32, 10_000);
        assert_eq!(drained.completed, 1);
        assert!(
            object_keys(&purge_store, &stale_key).is_empty(),
            "queued object prefix purged"
        );
        assert!(
            !object_keys(&purge_store, &live_key).is_empty(),
            "declared class objects never queued"
        );
        // The switch ends and the new generation installs.
        actor.draining.clear();
        let mut gen = fake_live_gen(&dir, wall_now_ms() + 60_000).await;
        let mut spec = *gen.spec.clone();
        spec.do_storage = Some(crate::spec::DoStorageSpec {
            tenant_dir: tenant_dir.clone(),
            worker_classes: [("w".to_string(), vec![live_key.clone()])]
                .into_iter()
                .collect(),
            transfer_sources: Default::default(),
        });
        spec.worker_endpoints.insert(
            "w".to_string(),
            crate::endpoint::WorkerEndpoint::Unix(dir.join("w.sock")),
        );
        gen.spec = Box::new(spec);
        actor.active = Some(gen);
        actor.state = TenantState::Ready;
        actor.maybe_sweep_do_dirs();
        assert!(
            live_dir.join("data").exists(),
            "the live class survives the deferred sweep"
        );
        assert!(!stale_dir.exists(), "stale class purged after the switch");
        assert!(
            !tenant_dir
                .join("w")
                .join(format!("{stale_key}.epoch"))
                .exists(),
            "stale class sibling removed with its class"
        );
        assert!(!tenant_dir
            .join("w")
            .join(format!("{live_key}.epoch"))
            .exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
