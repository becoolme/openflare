//! Shared per-tenant read state for the ingress fast path (`TenantRuntime`, `TenantStats`).

use super::*;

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
    pub(super) tenant_id: String,
    state: AtomicU8,
    /// Instant the actor's armed launch retry is due (`None` while a
    /// launch is in flight or no retry is scheduled). Cold-start holds
    /// compare it with their deadline.
    retry_at: arc_swap::ArcSwapOption<Instant>,
    pub(super) routing: ArcSwap<BTreeMap<String, Arc<EndpointSlot>>>,
    /// T37b: `workerId → sock-qconsumer-<id>` slot map (empty for
    /// workers without `queueConsumers`).
    pub(super) qconsumer_routing: ArcSwap<BTreeMap<String, Arc<EndpointSlot>>>,
    /// W3: `workerId → sock-wfops-<id>` slots (mirrors qconsumer_routing).
    pub(super) wfops_routing: ArcSwap<BTreeMap<String, Arc<EndpointSlot>>>,
    /// W3-r2: `workerId → workflowName → facade token` of the serving
    /// generation — arc-swapped with `wfops_routing` on install.
    pub(super) wfop_token_routing: ArcSwap<BTreeMap<String, BTreeMap<String, String>>>,
    /// CR1: `workerId → sock-cron-<id>` slots (mirrors qconsumer_routing).
    pub(super) cron_routing: ArcSwap<BTreeMap<String, Arc<EndpointSlot>>>,
    pub(super) drain_notify: Arc<Notify>,
    pub(super) stats: TenantStats,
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
    pub(super) do_freeze_notify: Notify,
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
    /// DO class keys the serving generation left out because their
    /// launch failed (degraded launch). Their workers serve, but every
    /// request to those classes fails until the recovery switch lands.
    degraded_do_classes: arc_swap::ArcSwap<Vec<String>>,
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
    /// Cold-start holds watch this to wake when the tenant's launch
    /// state or failure diagnostics change, so a request held during a
    /// healthy launch fails fast if that launch starts failing.
    state_changed: Notify,
}

impl TenantRuntime {
    /// Fresh runtime in `Starting`.
    pub fn new(tenant_id: impl Into<String>) -> Arc<Self> {
        Arc::new(Self {
            tenant_id: tenant_id.into(),
            state: AtomicU8::new(TenantState::Starting.as_u8()),
            retry_at: arc_swap::ArcSwapOption::from(None),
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
            degraded_do_classes: arc_swap::ArcSwap::from_pointee(Vec::new()),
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
            state_changed: Notify::new(),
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

    /// DO class keys left out of the serving generation.
    pub fn degraded_do_classes(&self) -> Vec<String> {
        self.degraded_do_classes.load().as_ref().clone()
    }

    /// Publish the left-out DO class set of the latest generation.
    pub fn set_degraded_do_classes(&self, keys: Vec<String>) {
        self.degraded_do_classes.store(Arc::new(keys));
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
        let prev = self
            .assemble_error
            .swap(reason.clone().map(std::sync::Arc::new));
        if prev.as_deref().map(String::as_str) != reason.as_deref() {
            self.notify_state_changed();
        }
    }

    /// Sanitized stderr tail of the last launch failure, if any
    /// (T25/L16 — diagnostic detail, never a reason code).
    pub fn last_error(&self) -> Option<String> {
        self.last_error.load().as_deref().map(|s| s.to_string())
    }

    /// Record/clear the launch-failure diagnostic (actor write side).
    /// Input is ALREADY sanitized + secret-redacted at capture.
    pub fn set_last_error(&self, detail: Option<String>) {
        let prev = self
            .last_error
            .swap(detail.clone().map(std::sync::Arc::new));
        if prev.as_deref().map(String::as_str) != detail.as_deref() {
            self.notify_state_changed();
        }
    }

    /// Whether a cold-start request for this tenant should fail fast
    /// instead of waiting in the ingress hold until `hold_deadline`.
    ///
    /// True only when the tenant cannot plausibly serve before the
    /// deadline: it is down for good or for a cooldown (`CircuitOpen`,
    /// `Draining`, `Stopped`), or, while `Starting`/`Crashed`, an
    /// assembly failure or a non-retryable launch failure is recorded,
    /// or the armed retry is due after the deadline. A launch waiting
    /// out a DO lease or handoff (`do-placement-unavailable`,
    /// `do-transfer-handoff`), a degraded listener bind, or a crash
    /// with a retry due before the deadline is still progressing: the
    /// request keeps holding and the retry's state change wakes it.
    pub fn cold_start_failing(&self, hold_deadline: Instant) -> bool {
        match self.state() {
            TenantState::CircuitOpen | TenantState::Draining | TenantState::Stopped => true,
            TenantState::Starting | TenantState::Crashed => {
                if self.assemble_error.load().is_some() {
                    return true;
                }
                if self
                    .last_error
                    .load()
                    .as_deref()
                    .is_some_and(|detail| launch_error_is_fatal(detail.as_str()))
                {
                    return true;
                }
                self.retry_at
                    .load()
                    .as_deref()
                    .is_some_and(|due| *due > hold_deadline)
            }
            _ => false,
        }
    }

    /// Wake cold-start holds re-evaluating this tenant's state.
    pub(crate) fn notify_state_changed(&self) {
        self.state_changed.notify_waiters();
    }

    /// Register a cold-start-hold wake for this tenant's state changes.
    /// As with `switch_gate.cleared`, the caller MUST enable the future
    /// before re-checking [`Self::cold_start_failing`].
    pub(crate) fn state_changed_notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.state_changed.notified()
    }

    /// Publish the serving fingerprint (actor write side, on install).
    pub(super) fn set_serving_digest(&self, digest: String) {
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
    pub(super) fn take_do_freeze_requests(&self) -> Vec<String> {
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

    /// Test hook: stage the actor's armed launch-retry instant.
    #[doc(hidden)]
    pub fn test_set_retry_at(&self, retry_at: Option<Instant>) {
        self.set_retry_at(retry_at);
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

    pub(super) fn set_state(&self, state: TenantState) {
        let prev = TenantState::from_u8(self.state.swap(state.as_u8(), Ordering::SeqCst));
        if prev != state {
            self.notify_state_changed();
        }
    }

    /// Actor-side: publish when the armed launch retry is due
    /// (`None`: no retry armed).
    pub(crate) fn set_retry_at(&self, retry_at: Option<Instant>) {
        let prev = self.retry_at.swap(retry_at.map(Arc::new));
        if prev.as_deref().copied() != retry_at {
            self.notify_state_changed();
        }
    }
}

/// `last_error` labels of a launch waiting out a DO lease or handoff
/// (the previous process's lease TTL, or a concurrent pipeline run
/// holding the scope). The pipeline arms a short retry that normally
/// succeeds within seconds, so a cold-start hold keeps waiting.
const RETRYABLE_LAUNCH_ERRORS: [&str; 2] = ["do-placement-unavailable", "do-transfer-handoff"];

/// Whether a recorded launch failure means the tenant will not reach
/// `Ready` without outside help (a cold-start hold should fail fast).
fn launch_error_is_fatal(detail: &str) -> bool {
    // Listener bind failures degrade the launch but do not stop it
    // from reaching Ready.
    if detail.starts_with("cache-bind:") || detail.starts_with("ae-bind:") {
        return false;
    }
    !RETRYABLE_LAUNCH_ERRORS.contains(&detail)
}
