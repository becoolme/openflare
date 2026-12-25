//! Supervisor tunables (`SupervisorParams`) and injectable dependencies (`SupervisorDeps`).

use super::*;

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
    /// Warm a DO generation in standby (`workerd serve --do-standby`)
    /// on its final config and activate it once the old generation is
    /// gone, instead of reloading a twin config. Needs a workerd that
    /// knows the flag (checked by the binary). Default `false`.
    pub do_standby: bool,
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
            switch_hold_hard_budget: Some(Duration::from_millis(
                crate::config::DEFAULT_SWITCH_HOLD_MAX_MS,
            )),
            monitor_interval: Duration::from_secs(5),
            max_switch_failures: 5,
            preflight_timeout: Duration::from_secs(15),
            prewarm_ttl: Duration::from_secs(20),
            do_standby: false,
            do_pipeline: crate::do_switch_pipeline::PipeCfg::default(),
            scale_to_zero: None,
            launch_coordinator: None,
            do_liveness: None,
            do_usage_poll_interval: Duration::from_secs(30),
        }
    }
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
    /// Issue #1307: time limit for the pre-deploy snapshot step (ms).
    pub pre_deploy_timeout_ms: u64,
    /// Issue #1307: stop the deploy and keep the old generation serving
    /// when a pre-deploy snapshot fails or times out.
    pub pre_deploy_strict: bool,
    /// Issue #1307: per-class pre-deploy snapshot pins kept.
    pub pre_deploy_keep: usize,
    /// Issue #1307: lifetime of each pre-deploy pin (ms).
    pub pre_deploy_retention_ms: u64,
    /// Issue #1307: reuse a committed snapshot younger than this (ms).
    pub pre_deploy_reuse_ms: u64,
    /// Issue #1391: free bytes required on the staging volume before a
    /// fresh pre-deploy copy starts (0 disables the floor).
    pub pre_deploy_free_floor_bytes: u64,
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
