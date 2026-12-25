//! Abandon-path hardening tests (MIG-13-r3): warm death, swap failure, and lease release after reap.

use super::*;

// ---- MIG-13-r3: abandon-path hardening ----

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
        integrity_rechecks: Vec::new(),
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
        integrity_rechecks: Vec::new(),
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
