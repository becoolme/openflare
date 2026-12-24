//! Same-tenant switch window tests (MIG-11): drain timing, held requests, serialized switches.

use super::*;

// ---- MIG-11: same-tenant switch window ----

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
    actor.install_gen(pending, "d", &BTreeSet::new(), &[]);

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
