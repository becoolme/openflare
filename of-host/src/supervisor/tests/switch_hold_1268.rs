//! #1268: serialized DO switch hold-budget tests.

use super::*;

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
        rt.resolve_through_switch(
            0,
            Duration::from_millis(100),
            256,
            1 << 20,
            HoldExtend::UntilSwitchCeiling,
            |rt| rt.endpoint_slot("w1"),
        )
        .await
    });

    // Drain completes promptly (inside the cap). Later stages
    // (placement + warm swap/reload) take past switchHoldMs.
    actor.do_wait_since = None;
    actor.on_exited(1, true);
    assert!(actor.draining.is_empty(), "old generation exited");
    tokio::time::sleep(Duration::from_millis(160)).await;
    assert!(
        !held.is_finished(),
        "held request must wait for the switch past switchHoldMs, not 503"
    );
    let (held_n, rejected_timeout, rejected_capacity) = actor.runtime.switch_gate.window_counts();
    assert_eq!(held_n, 1, "request was counted as held");
    assert_eq!(rejected_timeout, 0, "no timeout while switch progresses");
    assert_eq!(rejected_capacity, 0, "no capacity rejection");

    // The new generation installs and releases the held request to
    // its slot (not the closed old generation, not a 503).
    let new_dir = tmpdir("1268-hold-past-budget-new");
    let mut pending = fake_pending_gen(&new_dir).await;
    let new_ep = crate::endpoint::WorkerEndpoint::Tcp("127.0.0.1:1".parse().unwrap());
    pending.endpoints.insert("w1".to_string(), new_ep.clone());
    actor.install_gen(pending, "d", &std::collections::BTreeSet::new(), &[]);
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
        .resolve_through_switch(
            0,
            Duration::from_millis(5),
            8,
            1 << 20,
            HoldExtend::UntilSwitchCeiling,
            |rt| rt.endpoint_slot("w1"),
        )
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
        t0.elapsed() < Duration::from_secs(5),
        "waiter must time out at the gate hard ceiling, not wait for the switch"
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

/// #1268: the ceiling only ever lengthens an ingress hold (a request that
/// arrives after it still gets its own budget), and control-plane dispatches
/// keep their own budget while the ceiling is far away.
#[tokio::test]
async fn switch_hold_ceiling_only_extends_ingress_waits() {
    for (ceiling, extend) in [
        (Duration::ZERO, HoldExtend::UntilSwitchCeiling),
        (Duration::from_secs(60), HoldExtend::Never),
    ] {
        let rt = TenantRuntime::new("t");
        rt.switch_gate.begin_switch(Some(ceiling));
        let t0 = tokio::time::Instant::now();
        let res = rt
            .resolve_through_switch(0, Duration::from_millis(60), 8, 1 << 20, extend, |rt| {
                rt.endpoint_slot("w1")
            })
            .await;
        assert!(matches!(res, Err(SwitchHoldReject::Timeout)), "{extend:?}");
        let waited = t0.elapsed();
        assert!(
            waited >= Duration::from_millis(40) && waited < Duration::from_secs(30),
            "{extend:?} must wait out its own budget, waited {waited:?}"
        );
        rt.switch_gate.end();
    }
}
