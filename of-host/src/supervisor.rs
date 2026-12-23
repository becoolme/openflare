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

#[cfg(test)]
mod tests {
    use super::*;

    mod clean_exit_carry;
    mod cold_start;
    mod damaged_snapshot;
    mod launch_admission_401;
    mod pre_deploy;
    mod standby;
    mod switch_hold_1268;
    use crate::do_placement::{DoPlacement, PlacementEpoch, PlacementError};
    use of_objstore::ObjectStore as _;

    mod write_executable {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../test-support/write_executable.rs"
        ));
    }
    use write_executable::write_executable_script;
    mod memory_restart;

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
            carried_clean: Default::default(),
            do_pipeline: params.do_pipeline,
            do_snap_due: Default::default(),
            do_snap_ok_at: Default::default(),
            do_snap_damaged: Default::default(),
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
            cold_workers: Default::default(),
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
            rt.resolve_through_switch(
                0,
                Duration::from_secs(10),
                256,
                1 << 20,
                HoldExtend::Never,
                |rt| rt.endpoint_slot("w1"),
            )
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
        actor.install_gen(pending, "d", &BTreeSet::new());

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
            cold_workers: Default::default(),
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
        actor.on_exited(1, true);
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
        actor.on_exited(1, true);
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
        actor.on_exited(1, true);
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
        actor.on_exited(1, true);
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
            rt2.resolve_through_switch(
                0,
                Duration::from_secs(5),
                8,
                1 << 20,
                HoldExtend::Never,
                |rt| rt.endpoint_slot("w1"),
            )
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
            rt2.resolve_through_switch(
                0,
                Duration::from_secs(5),
                1,
                1 << 20,
                HoldExtend::Never,
                |rt| rt.endpoint_slot("w1"),
            )
            .await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        let res = rt
            .resolve_through_switch(
                0,
                Duration::from_secs(5),
                1,
                1 << 20,
                HoldExtend::Never,
                |rt| rt.endpoint_slot("w1"),
            )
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
            .resolve_through_switch(
                0,
                Duration::from_millis(30),
                1,
                1 << 20,
                HoldExtend::Never,
                |rt| rt.endpoint_slot("w1"),
            )
            .await;
        assert!(matches!(res, Err(SwitchHoldReject::Timeout)));
        rt.switch_gate.end();
        let res = rt
            .resolve_through_switch(
                0,
                Duration::from_secs(5),
                1,
                1 << 20,
                HoldExtend::Never,
                |rt| rt.endpoint_slot("w1"),
            )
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
            .resolve_through_switch(
                0,
                Duration::from_secs(1),
                8,
                1 << 20,
                HoldExtend::Never,
                |rt| rt.endpoint_slot("w1"),
            )
            .await;
        assert!(matches!(res, Ok(SwitchResolve::NoServing)));
        // A serving generation that never declared `w2` → NotDeclared.
        rt.test_install(BTreeMap::from([(
            "w1".to_string(),
            crate::endpoint::WorkerEndpoint::Tcp("127.0.0.1:1".parse().unwrap()),
        )]));
        let res = rt
            .resolve_through_switch(
                0,
                Duration::from_secs(1),
                8,
                1 << 20,
                HoldExtend::Never,
                |rt| rt.endpoint_slot("w2"),
            )
            .await;
        assert!(matches!(res, Ok(SwitchResolve::NotDeclared)));
        // Declared worker still hits.
        let res = rt
            .resolve_through_switch(
                0,
                Duration::from_secs(1),
                8,
                1 << 20,
                HoldExtend::Never,
                |rt| rt.endpoint_slot("w1"),
            )
            .await;
        assert!(matches!(res, Ok(SwitchResolve::Hit(_))));
        // And after the serving generation is gone (crash / failed
        // switch) the SAME miss flips back to NoServing — the
        // launch-failure regression this enum exists to catch.
        rt.test_uninstall();
        let res = rt
            .resolve_through_switch(
                0,
                Duration::from_secs(1),
                8,
                1 << 20,
                HoldExtend::Never,
                |rt| rt.endpoint_slot("w1"),
            )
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
            rt2.resolve_through_switch(
                0,
                Duration::from_secs(60),
                8,
                1 << 20,
                HoldExtend::Never,
                |rt| rt.endpoint_slot("w1"),
            )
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
                pre_deploy_timeout_ms: 60_000,
                pre_deploy_strict: false,
                pre_deploy_keep: 3,
                pre_deploy_retention_ms: 24 * 3600 * 1000,
                pre_deploy_reuse_ms: 60_000,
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
            pre_deploy_timeout_ms: 60_000,
            pre_deploy_strict: false,
            pre_deploy_keep: 3,
            pre_deploy_retention_ms: 24 * 3600 * 1000,
            pre_deploy_reuse_ms: 60_000,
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
        actor.on_do_snap_done(
            6,
            "k",
            Err(crate::do_snapshot::DoSnapOp::Store("superseded".into())),
        );
        assert!(actor.do_snap_in_flight.is_some());
        // The flight's own (late) result does.
        actor.on_do_snap_done(
            7,
            "k",
            Err(crate::do_snapshot::DoSnapOp::Store("late failure".into())),
        );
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
        actor.install_gen(gen, "d", &BTreeSet::new());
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
            cold_workers: Default::default(),
            standby: false,
            files: crate::prewarm::PrewarmFiles::new(dir),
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
            standby: false,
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

    /// H1: `start_prewarm` materializes the twin compiler input via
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
        spec.binary = crate::prewarm::recording_compile_workerd(&dir);
        spec.do_storage = Some(crate::spec::DoStorageSpec {
            tenant_dir: dir.join("do"),
            worker_classes: Default::default(),
            transfer_sources: Default::default(),
        });
        spec.worker_endpoints.insert(
            "w-existing".to_string(),
            crate::endpoint::WorkerEndpoint::Unix(dir.join("existing.sock")),
        );
        spec.worker_endpoints.insert(
            "w-added".to_string(),
            crate::endpoint::WorkerEndpoint::Unix(dir.join("added.sock")),
        );
        let mut actor = test_actor(SupervisorDeps::default());
        let mut old = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
        old.spec.worker_endpoints.insert(
            "w-existing".to_string(),
            crate::endpoint::WorkerEndpoint::Unix(dir.join("old.sock")),
        );
        actor.active = Some(old);
        actor.start_prewarm(&spec, &spec).expect("prewarm starts");
        let ctx = actor.prewarm.take().expect("ctx parked");
        assert_eq!(
            ctx.cold_workers,
            BTreeSet::from(["w-added".to_string()]),
            "prewarm judges cold workers before the old generation drains"
        );
        assert!(ctx.task.is_some(), "spawn task dispatched");
        drop(ctx.task);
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

        let ev = tokio::time::timeout(Duration::from_secs(5), actor.ev_rx.recv())
            .await
            .expect("prewarm launch verdict timed out")
            .expect("event channel open");
        assert!(matches!(ev, Ev::PrewarmDone { .. }), "prewarm verdict");
        let argv = std::fs::read_to_string(dir.join("serve-argv")).unwrap();
        let files = crate::prewarm::PrewarmFiles::new(&dir);
        let serve = format!("serve\n{}", files.live_binary.display());
        assert!(argv.contains(&serve), "{argv}");
        assert!(argv.contains("--watch"), "{argv}");
        assert!(argv.contains("--binary"), "{argv}");
        assert!(argv.contains(&files.env_file_arg()), "{argv}");
        assert!(files.live_binary.metadata().unwrap().len() > 0);
        assert!(files.final_binary.metadata().unwrap().len() > 0);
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

    /// Compiler failure falls back without a switch failure, and the
    /// fallback's own generation dir survives the episode scrub.
    #[tokio::test]
    async fn prewarm_compile_failure_falls_back_serialized() {
        let dir = tmpdir("prewarm-compile-fallback");
        std::fs::write(dir.join("config.capnp"), "final").unwrap();
        std::fs::write(dir.join("config.live.capnp"), "twin").unwrap();
        let mut actor = test_actor(SupervisorDeps::default());
        actor.prewarm = Some(prewarm_ctx(&dir, 8, None));
        actor.on_ev(Ev::PrewarmDone {
            seq: 8,
            result: Err(SpawnFailure {
                reason: "prewarm-compile",
                detail: None,
            }),
        });
        assert!(actor.prewarm_burned);
        assert!(actor.pending.is_some(), "serialized fallback launched");
        assert!(actor.runtime.stats.launch_fails.load(Ordering::Relaxed) == 0);
        assert!(dir.join("config.capnp").exists(), "fallback dir survives");
        assert!(!dir.join("config.live.capnp").exists(), "episode scrubbed");
        if let Some(p) = actor.pending.take() {
            p.task.abort();
        }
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
        let mut ctx = prewarm_ctx(&dir, 1, Some(warm));
        ctx.cold_workers = BTreeSet::from(["w-added".to_string()]);
        actor.prewarm = Some(ctx);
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
        assert_eq!(
            actor.pending.as_ref().map(|p| &p.cold_workers),
            Some(&BTreeSet::from(["w-added".to_string()])),
            "the warm generation's launch-time cold verdict rides the swap"
        );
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
    /// the do-switch bound (counting the cut), activates the compiled
    /// final artifact (0600), waits the marker, and
    /// re-probes before handing back a LIVE process.
    #[tokio::test]
    async fn swap_finalize_drains_then_swaps() {
        let dir = tmpdir("swap-final");
        let files = crate::prewarm::compiled_swap_files_for_test(&dir, "FINAL");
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
            files.clone(),
            vec![],
            Duration::from_secs(5),
            Duration::from_millis(80),
            Duration::from_millis(120),
            Duration::from_millis(150),
            "t".into(),
        )
        .await
        .expect("swap completes");
        let live = std::fs::read_to_string(&files.live_binary).unwrap();
        assert_eq!(live, "FINAL");
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&files.live_binary)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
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
            crate::prewarm::PrewarmFiles::new(&dir),
            vec![],
            Duration::from_secs(1),
            Duration::from_millis(60),
            Duration::from_millis(100),
            Duration::from_millis(50),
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
        actor.on_exited(1, true);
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
        actor.on_exited(1, true);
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
        actor.on_exited(1, true);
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
        actor.on_exited(1, true);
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
        let files = crate::prewarm::compiled_swap_files_for_test(&dir, "FINAL");
        let mut actor = test_actor(SupervisorDeps::default());
        actor.runtime.test_set_state(TenantState::Ready);
        // Hold the marker peer open — the swap task parks on the
        // `of-switch` listen line like a real workerd that never
        // reloads.
        let (_a, b) = tokio::net::UnixStream::pair().unwrap();
        let mut warm = fake_warm_gen(&dir, true).await;
        warm.gen.control = b;
        let warm_pid = warm.gen.pid;
        let task_files = files.clone();
        let task = tokio::spawn(async move {
            let _ = swap_finalize(
                warm,
                task_files,
                vec![],
                Duration::from_secs(60),
                Duration::from_millis(50),
                Duration::from_secs(5),
                Duration::from_millis(50),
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
            cold_workers: Default::default(),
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
            cold_workers: Default::default(),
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
    /// activation.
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
        let final_text = format!(
            "  sockets = [\n    (name = \"w0\", address = \"unix:{}\", http = (), service = \"w0\"),\n    (name = \"of-switch\", address = \"unix:{}\", http = (), service = \"of-wu-probe\"),\n  ],\n",
            sock_dir.join("w0.sock").display(),
            sock_dir.join("of-sw.sock").display()
        );
        let files = crate::prewarm::compiled_swap_files_for_test(&dir, &final_text);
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
            standby: false,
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
            files.clone(),
            vec![],
            Duration::from_secs(60),
            Duration::from_millis(50),
            Duration::from_millis(200),
            Duration::ZERO,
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
        // The compiled final artifact DID land — the failure is the
        // reload's child death, not the pre-clear or the activation.
        assert!(
            std::fs::read_to_string(&files.live_binary)
                .unwrap()
                .contains("of-switch"),
            "final artifact was installed before the marker wait"
        );
        assert!(
            std::fs::read_to_string(&files.reload_trigger)
                .unwrap()
                .contains("generation 1"),
            "reload trigger fired before the marker wait"
        );
        drop(keep);
    }

    /// r5: a pre-clear refusal aborts the swap BEFORE the compiled
    /// final is activated — the twin bytes survive and the warm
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
        let final_text = format!(
            "  sockets = [\n    (name = \"w0\", address = \"unix:{}\", http = (), service = \"w0\"),\n  ],\n",
            planted.display()
        );
        let files = crate::prewarm::compiled_swap_files_for_test(&dir, &final_text);
        let warm = fake_warm_gen(&dir, true).await;
        let warm_pid = warm.gen.pid;
        let res = swap_finalize(
            warm,
            files.clone(),
            vec![],
            Duration::from_secs(5),
            Duration::from_millis(50),
            Duration::from_millis(200),
            Duration::ZERO,
            "t".into(),
        )
        .await;
        let err = res.err().expect("unclearable bind must fail the swap");
        assert_eq!(err.reason, "swap-preclear", "{err:?}");
        assert_eq!(
            std::fs::read_to_string(&files.live_binary).unwrap(),
            "TWIN",
            "compiled config never activated on a refused pre-clear"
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
        let final_text = format!(
            "  sockets = [\n    (name = \"w0\", address = \"unix:{}\", http = (), service = \"w0\"),\n    (name = \"of-switch\", address = \"unix:{}\", http = (), service = \"of-wu-probe\"),\n  ],\n",
            sock_dir.join("w0.sock").display(),
            sock_dir.join("of-sw.sock").display()
        );
        let _files = crate::prewarm::compiled_swap_files_for_test(&dir, &final_text);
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
        actor.on_exited(1, true);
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
        actor.on_exited(gen_id, true);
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
        actor.on_exited(gen_id, true);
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
        actor.on_exited(gen_id, true);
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
        actor.on_ev(Ev::Exited {
            id: gen_id,
            success: true,
        });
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
            cold_workers: Default::default(),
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
