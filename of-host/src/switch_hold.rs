//! W4-r2 / #1268: request-hold gate for the serialized DO switch window.
//!
//! The supervisor actor opens the gate while the old generation drains and
//! empties routing; ingress and the control-plane dispatch entry points hold
//! route misses through [`SwitchGate`] instead of answering an immediate
//! 503. The gate carries the separate hard wait ceiling (`switchHoldMaxMs`),
//! per-window hold/reject accounting, and the stage timings emitted in the
//! one-line switch summary.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Notify;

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
    pub(crate) total: Duration,
    pub(crate) stages: BTreeMap<&'static str, Duration>,
    pub(crate) held: u64,
    pub(crate) rejected_timeout: u64,
    pub(crate) rejected_capacity: u64,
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
    pub(crate) fn unhold(&self, bytes: usize) {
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
    pub(crate) fn hard_deadline(&self) -> Option<Instant> {
        *self.hard_deadline.lock().unwrap_or_else(|e| e.into_inner())
    }
    pub(crate) fn record_hold(&self) {
        self.window_held.fetch_add(1, Ordering::Relaxed);
    }
    pub(crate) fn record_reject(&self, reason: SwitchHoldReject) {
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
    pub(crate) fn window_counts(&self) -> (u64, u64, u64) {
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
