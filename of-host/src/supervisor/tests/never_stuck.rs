//! The supervisor never sticks in a dead state (#408): switch failures, installs after loss, resolve-through-switch.

use super::*;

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
        integrity_rechecks: Vec::new(),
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
