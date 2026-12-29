use super::*;

#[test]
fn retry_backoff_doubles_caps_and_resets() {
    let base = Duration::from_secs(60);
    let mut b = HibernateRetryBackoff::default();
    let seq: Vec<u64> = (0..7).map(|_| b.on_blocked_abort(base).as_secs()).collect();
    assert_eq!(seq, vec![60, 120, 240, 480, 960, 1800, 1800]);
    assert_eq!(b.consecutive(), 7);
    b.reset();
    assert_eq!(b.consecutive(), 0);
    assert_eq!(b.on_blocked_abort(base), base);
}

#[test]
fn retry_backoff_survives_overflow_and_large_base() {
    let base = Duration::from_secs(60);
    let mut b = HibernateRetryBackoff {
        consecutive: u32::MAX - 1,
    };
    assert_eq!(b.on_blocked_abort(base), BACKOFF_CAP_FLOOR);
    assert_eq!(b.on_blocked_abort(base), BACKOFF_CAP_FLOOR);
    assert_eq!(b.consecutive(), u32::MAX);
    // base above the floor is its own ceiling.
    let big = Duration::from_secs(3 * 3600);
    let mut b = HibernateRetryBackoff::default();
    for _ in 0..5 {
        assert_eq!(b.on_blocked_abort(big), big);
    }
    // Huge base saturates instead of panicking.
    let mut b = HibernateRetryBackoff { consecutive: 40 };
    assert_eq!(b.on_blocked_abort(Duration::MAX), Duration::MAX);
}

fn at(base: Instant, s: u64) -> Instant {
    base + Duration::from_secs(s)
}

#[test]
fn fixed_window_policy_idle_and_residency() {
    let p = FixedWindowPolicy {
        idle_window: Duration::from_secs(600),
        min_residency: Duration::from_secs(120),
    };
    let t0 = Instant::now();
    let mk = |now, last, ready| IdleInputs {
        now,
        last_activity: last,
        ready_since: ready,
        auto: None,
    };
    // Idle long enough and resident long enough.
    assert_eq!(p.evaluate(&mk(at(t0, 700), t0, t0)), IdleVerdict::Hibernate);
    // Recent activity defers to last_activity + window.
    assert_eq!(
        p.evaluate(&mk(at(t0, 700), at(t0, 400), t0)),
        IdleVerdict::DeferUntil(at(t0, 1000))
    );
    // Idle but freshly woken: min_residency wins.
    let long_idle = FixedWindowPolicy {
        idle_window: Duration::from_secs(10),
        min_residency: Duration::from_secs(120),
    };
    assert_eq!(
        long_idle.evaluate(&mk(at(t0, 50), t0, t0)),
        IdleVerdict::DeferUntil(at(t0, 120))
    );
    assert_eq!(
        long_idle.evaluate(&mk(at(t0, 120), t0, t0)),
        IdleVerdict::Hibernate
    );
    // Zero window = disabled.
    let off = FixedWindowPolicy {
        idle_window: Duration::ZERO,
        min_residency: Duration::ZERO,
    };
    assert_eq!(off.evaluate(&mk(at(t0, 9999), t0, t0)), IdleVerdict::Keep);
}

fn auto_params() -> AutoParams {
    AutoParams {
        floor: Duration::from_secs(600),
        ceiling: Duration::from_secs(3_600),
        premature_wake: Duration::from_secs(120),
        sound_sleep: Duration::from_secs(3_600),
        wake_budget: 0,
        wake_budget_window: Duration::from_secs(3_600),
    }
}

#[test]
fn auto_state_adapts_window_on_wake() {
    let t0 = Instant::now();
    let mut s = AutoState::new(auto_params());
    assert_eq!(s.window(), Duration::from_secs(600));
    // A premature wake (slept < 2min) doubles the window.
    s.record_sleep_commit(t0);
    s.record_wake(at(t0, 60));
    assert_eq!(s.window(), Duration::from_secs(1_200));
    // Neutral sleep: between premature and sound — unchanged.
    s.record_sleep_commit(at(t0, 100));
    s.record_wake(at(t0, 1_300));
    assert_eq!(s.window(), Duration::from_secs(1_200));
    // A sound sleep halves it toward the floor.
    s.record_sleep_commit(at(t0, 1_400));
    s.record_wake(at(t0, 1_400 + 3_700));
    assert_eq!(s.window(), Duration::from_secs(600));
    // Ceiling cap: repeated premature wakes stop at ceiling.
    for i in 0..5 {
        let base = at(t0, 10_000 + i * 300);
        s.record_sleep_commit(base);
        s.record_wake(base + Duration::from_secs(10));
    }
    assert_eq!(s.window(), Duration::from_secs(3_600));
    // Floor cap: sound sleeps cannot push below the configured
    // idle window.
    for i in 0..5 {
        let base = at(t0, 20_000 + i * 4_000);
        s.record_sleep_commit(base);
        s.record_wake(base + Duration::from_secs(3_900));
    }
    assert_eq!(s.window(), Duration::from_secs(600));
}

#[test]
fn auto_state_clear_sleep_ignores_uncommitted_wake() {
    let t0 = Instant::now();
    let mut s = AutoState::new(auto_params());
    s.record_sleep_commit(t0);
    s.clear_sleep();
    // Wake without a committed sleep: no adaptation (slept_at was
    // consumed), but the wake still counts toward the budget.
    s.record_wake(at(t0, 60));
    assert_eq!(s.window(), Duration::from_secs(600));
}

#[test]
fn auto_state_wake_budget_gates_facts() {
    let t0 = Instant::now();
    let mut p = auto_params();
    p.wake_budget = 2;
    let mut s = AutoState::new(p);
    assert_eq!(s.facts(t0).budget_refill_at, None);
    assert_eq!(s.budget_remaining(t0), 2);
    s.record_wake(at(t0, 10));
    s.record_wake(at(t0, 20));
    // Exhausted: refill when the OLDEST counted wake ages out.
    let f = s.facts(at(t0, 30));
    assert_eq!(f.budget_refill_at, Some(at(t0, 10 + 3_600)));
    assert_eq!(s.budget_remaining(at(t0, 30)), 0);
    // Over-budget (3 wakes): refill when len-budget+1 = 2 wakes
    // age out — i.e. the wake at index len-budget = 1 (t=20).
    s.record_wake(at(t0, 25));
    let f = s.facts(at(t0, 30));
    assert_eq!(f.budget_refill_at, Some(at(t0, 20 + 3_600)));
    // After the first wake ages out, still exhausted (2 remain).
    let f = s.facts(at(t0, 3_611));
    assert_eq!(f.budget_refill_at, Some(at(t0, 20 + 3_600)));
    // After two age out: budget refilled.
    let f = s.facts(at(t0, 3_621));
    assert_eq!(f.budget_refill_at, None);
    assert_eq!(s.budget_remaining(at(t0, 3_621)), 1);
}

#[test]
fn auto_policy_evaluates_facts() {
    let p = AutoPolicy {
        params: auto_params(),
        min_residency: Duration::from_secs(120),
    };
    let t0 = Instant::now();
    let facts = |window, refill| {
        Some(AutoFacts {
            window,
            budget_refill_at: refill,
        })
    };
    let mk = |now, last, ready, auto| IdleInputs {
        now,
        last_activity: last,
        ready_since: ready,
        auto,
    };
    // No facts = keep (policy cannot decide without state).
    assert_eq!(
        p.evaluate(&mk(at(t0, 9999), t0, t0, None)),
        IdleVerdict::Keep
    );
    // Idle past the adapted window hibernates.
    assert_eq!(
        p.evaluate(&mk(
            at(t0, 700),
            t0,
            t0,
            facts(Duration::from_secs(600), None)
        )),
        IdleVerdict::Hibernate
    );
    // A longer adapted window defers further out.
    assert_eq!(
        p.evaluate(&mk(
            at(t0, 700),
            t0,
            t0,
            facts(Duration::from_secs(1_200), None)
        )),
        IdleVerdict::DeferUntil(at(t0, 1_200))
    );
    // Exhausted budget defers to the refill instant — not Keep.
    assert_eq!(
        p.evaluate(&mk(
            at(t0, 700),
            t0,
            t0,
            facts(Duration::from_secs(600), Some(at(t0, 5_000)))
        )),
        IdleVerdict::DeferUntil(at(t0, 5_000))
    );
    // Residency floor still applies under the adapted window.
    assert_eq!(
        p.evaluate(&mk(
            at(t0, 50),
            t0,
            t0,
            facts(Duration::from_secs(10), None)
        )),
        IdleVerdict::DeferUntil(at(t0, 120))
    );
}

#[test]
fn max_sleep_wake_source_is_bounded() {
    assert_eq!(WakeSourceKind::MaxSleep.label(), "max-sleep");
    assert_eq!(WakeSourceKind::Tcp.label(), "tcp");
    assert_eq!(WakeSourceKind::MaxSleep.max_attempts(), 2);
    let d = Duration::from_secs(30);
    assert_eq!(WakeSourceKind::MaxSleep.max_wait(d), d);
}

fn ctx(in_flight: usize, s: StructuralFacts, wu: WaitUntilFact) -> BlockContext {
    BlockContext {
        in_flight,
        structural: s,
        wait_until: wu,
    }
}

#[test]
fn structural_blocker_denies_each_binding() {
    let chain = BlockerChain::p0();
    let none = StructuralFacts::default();
    assert_eq!(
        chain.first_block(
            BlockPhase::Admission,
            &ctx(0, none, WaitUntilFact::NotProbed)
        ),
        None
    );
    for (facts, want) in [
        (
            StructuralFacts {
                durable_objects: true,
                ..none
            },
            BlockReason::StructuralDurableObject,
        ),
        (
            StructuralFacts {
                cron: true,
                durable_objects: true,
                ..none
            },
            BlockReason::StructuralDurableObject,
        ),
        (
            StructuralFacts {
                queue_consumers: true,
                durable_objects: true,
                ..none
            },
            BlockReason::StructuralDurableObject,
        ),
        (
            StructuralFacts {
                workflows: true,
                ..none
            },
            BlockReason::StructuralWorkflow,
        ),
    ] {
        assert_eq!(
            chain.first_block(
                BlockPhase::Admission,
                &ctx(0, facts, WaitUntilFact::NotProbed)
            ),
            Some(want)
        );
        assert!(want.is_structural());
    }
    // Cron / queue consumers alone never block: their triggers wake
    // the tenant.
    for facts in [
        StructuralFacts { cron: true, ..none },
        StructuralFacts {
            queue_consumers: true,
            ..none
        },
    ] {
        assert_eq!(
            chain.first_block(
                BlockPhase::Admission,
                &ctx(0, facts, WaitUntilFact::NotProbed)
            ),
            None
        );
    }
    // A safe DO alarm gate releases the structural block.
    let safe_do = StructuralFacts {
        durable_objects: true,
        alarm_safe: true,
        ..none
    };
    assert_eq!(
        chain.first_block(
            BlockPhase::Admission,
            &ctx(0, safe_do, WaitUntilFact::NotProbed)
        ),
        None
    );
}

#[test]
fn in_flight_blocks_both_phases() {
    let chain = BlockerChain::p0();
    let none = StructuralFacts::default();
    assert_eq!(
        chain.first_block(
            BlockPhase::Admission,
            &ctx(1, none, WaitUntilFact::NotProbed)
        ),
        Some(BlockReason::InFlight)
    );
    assert_eq!(
        chain.first_block(BlockPhase::Commit, &ctx(1, none, WaitUntilFact::Idle)),
        Some(BlockReason::InFlight)
    );
    assert!(!BlockReason::InFlight.is_structural());
}

#[test]
fn waituntil_blocker_fails_closed() {
    let chain = BlockerChain::p0();
    let none = StructuralFacts::default();
    let commit = |wu| chain.first_block(BlockPhase::Commit, &ctx(0, none, wu));
    assert_eq!(commit(WaitUntilFact::Idle), None);
    assert_eq!(commit(WaitUntilFact::NoAccounting), None);
    assert_eq!(
        commit(WaitUntilFact::Pending(3)),
        Some(BlockReason::WaitUntilPending)
    );
    assert_eq!(
        commit(WaitUntilFact::Unknown),
        Some(BlockReason::WaitUntilUnknown)
    );
    // A commit check without a verdict is also a denial.
    assert_eq!(
        commit(WaitUntilFact::NotProbed),
        Some(BlockReason::WaitUntilUnknown)
    );
}

#[test]
fn empty_chain_denies() {
    let chain = BlockerChain::new(vec![]);
    let none = StructuralFacts::default();
    for phase in [BlockPhase::Admission, BlockPhase::Commit] {
        assert_eq!(
            chain.first_block(phase, &ctx(0, none, WaitUntilFact::Idle)),
            Some(BlockReason::NoBlockerConfigured)
        );
    }
    assert!(chain.is_empty());
}

#[test]
fn block_reason_labels_are_unique() {
    let all = [
        BlockReason::InFlight,
        BlockReason::WaitUntilPending,
        BlockReason::WaitUntilUnknown,
        BlockReason::StructuralDurableObject,
        BlockReason::StructuralCron,
        BlockReason::StructuralQueueConsumer,
        BlockReason::StructuralWorkflow,
        BlockReason::NoBlockerConfigured,
    ];
    let set: std::collections::BTreeSet<_> = all.iter().map(|r| r.label()).collect();
    assert_eq!(set.len(), all.len());
}

fn ticket(j: WakeJoin) -> WakeTicket {
    match j {
        WakeJoin::Ticket(t) => t,
        WakeJoin::CoolingDown(e) => panic!("unexpected cooldown {e:?}"),
    }
}

#[tokio::test]
async fn wake_flight_is_single_flight() {
    let f = WakeFlight::new(Duration::from_secs(1));
    let a = ticket(f.join(WakeSourceKind::Http));
    let b = ticket(f.join(WakeSourceKind::Http));
    let c = ticket(f.join(WakeSourceKind::Http));
    assert!(a.leader && !b.leader && !c.leader);
    assert_eq!(a.flight, b.flight);
    assert_eq!(f.flights_started(), 1);
    let req = f.pending().expect("unclaimed flight");
    assert_eq!(req.key.flight, a.flight);
    f.claim(req.key.flight);
    assert!(f.pending().is_none(), "claimed flight is not re-delivered");
    assert!(f.complete(req.key.flight, Ok(())));
    assert_eq!(a.wait(Duration::from_secs(1)).await, Ok(()));
    assert_eq!(b.wait(Duration::from_secs(1)).await, Ok(()));
    assert_eq!(c.wait(Duration::from_secs(1)).await, Ok(()));
    // Completed: the next join is a NEW flight.
    let d = ticket(f.join(WakeSourceKind::Http));
    assert!(d.leader);
    assert_eq!(f.flights_started(), 2);
}

#[tokio::test]
async fn wake_flight_stale_completion_is_ignored() {
    let f = WakeFlight::new(Duration::ZERO);
    let a = ticket(f.join(WakeSourceKind::Http));
    assert!(!f.complete(a.flight + 99, Ok(())));
    assert!(f.current().is_some());
    assert!(f.complete(a.flight, Err(WakeError::Timeout)));
    assert!(!f.complete(a.flight, Ok(())), "double completion ignored");
    assert_eq!(
        a.wait(Duration::from_secs(1)).await,
        Err(WakeError::Timeout)
    );
}

#[tokio::test]
async fn wake_flight_failure_cools_down_then_rearms() {
    let f = WakeFlight::new(Duration::from_millis(80));
    let a = ticket(f.join(WakeSourceKind::Http));
    f.complete(a.flight, Err(WakeError::Failed("spawn")));
    match f.join(WakeSourceKind::Http) {
        WakeJoin::CoolingDown(WakeError::Failed("spawn")) => {}
        _ => panic!("expected cooldown"),
    }
    assert_eq!(f.flights_started(), 1, "cooldown must not start a flight");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(ticket(f.join(WakeSourceKind::Http)).leader);
}

#[tokio::test]
async fn wake_ticket_times_out_and_leader_drop_does_not_strand_followers() {
    let f = WakeFlight::new(Duration::ZERO);
    let leader = ticket(f.join(WakeSourceKind::Http));
    let follower = ticket(f.join(WakeSourceKind::Http));
    let id = leader.flight;
    // Leader's client disconnects: its wait future is dropped.
    let h = tokio::spawn(leader.wait(Duration::from_secs(5)));
    h.abort();
    let _ = h.await;
    f.complete(id, Ok(()));
    assert_eq!(follower.wait(Duration::from_secs(1)).await, Ok(()));
    let slow = ticket(f.join(WakeSourceKind::Http));
    assert_eq!(
        slow.wait(Duration::from_millis(30)).await,
        Err(WakeError::Timeout)
    );
}

#[tokio::test]
async fn wake_ticket_sender_drop_is_failure_not_success() {
    let f = WakeFlight::new(Duration::ZERO);
    let t = ticket(f.join(WakeSourceKind::Http));
    drop(f);
    assert_eq!(
        t.wait(Duration::from_secs(1)).await,
        Err(WakeError::Failed("tenant-gone"))
    );
}

#[test]
fn coordinator_caps_concurrency_and_queues_fairly() {
    let c = WakeCoordinator::new(2, 4);
    let n = |_: &str| Arc::new(Notify::new());
    let (na, nb, nc, nd) = (n("a"), n("b"), n("c"), n("d"));
    let pa = match c.request("a", &na) {
        WakeAdmission::Granted(p) => p,
        _ => panic!("a granted"),
    };
    let _pb = match c.request("b", &nb) {
        WakeAdmission::Granted(p) => p,
        _ => panic!("b granted"),
    };
    assert_eq!(c.active(), 2);
    assert!(matches!(c.request("c", &nc), WakeAdmission::Queued));
    assert!(matches!(c.request("d", &nd), WakeAdmission::Queued));
    // Re-asking while queued does not double-queue.
    assert!(matches!(c.request("c", &nc), WakeAdmission::Queued));
    assert_eq!(c.queued(), 2);
    // d cannot jump c.
    assert!(matches!(c.request("d", &nd), WakeAdmission::Queued));
    drop(pa);
    assert_eq!(c.active(), 1);
    assert!(matches!(c.request("d", &nd), WakeAdmission::Queued));
    let pc = match c.request("c", &nc) {
        WakeAdmission::Granted(p) => p,
        _ => panic!("c is head and gets the free slot"),
    };
    assert_eq!(c.active(), 2);
    assert_eq!(c.queued(), 1);
    drop(pc);
    assert!(matches!(c.request("d", &nd), WakeAdmission::Granted(_)));
}

#[tokio::test]
async fn coordinator_permit_drop_notifies_head() {
    let c = WakeCoordinator::new(1, 2);
    let nb = Arc::new(Notify::new());
    let pa = match c.request("a", &Arc::new(Notify::new())) {
        WakeAdmission::Granted(p) => p,
        _ => panic!(),
    };
    assert!(matches!(c.request("b", &nb), WakeAdmission::Queued));
    drop(pa);
    tokio::time::timeout(Duration::from_secs(1), nb.notified())
        .await
        .expect("queue head must be notified when a permit frees");
}

#[test]
fn coordinator_rejects_when_queue_full_and_cancel_frees() {
    let c = WakeCoordinator::new(1, 1);
    let n = Arc::new(Notify::new());
    let _p = match c.request("a", &n) {
        WakeAdmission::Granted(p) => p,
        _ => panic!(),
    };
    assert!(matches!(c.request("b", &n), WakeAdmission::Queued));
    assert!(matches!(c.request("c", &n), WakeAdmission::Rejected));
    c.cancel("b");
    assert_eq!(c.queued(), 0);
    assert!(matches!(c.request("c", &n), WakeAdmission::Queued));
}

#[test]
fn wake_source_retry_is_bounded() {
    assert!(WakeSourceKind::Http.max_attempts() >= 1);
    assert!(WakeSourceKind::Http.max_attempts() <= 3);
    assert_eq!(WakeError::Capacity.label(), "capacity");
    assert_eq!(WakeSourceKind::Cron.label(), "cron");
    assert_eq!(WakeSourceKind::Cron.max_attempts(), 2);
    assert_eq!(WakeSourceKind::Queue.label(), "queue");
    assert_eq!(WakeSourceKind::Queue.max_attempts(), 2);
    let d = Duration::from_secs(30);
    assert_eq!(WakeSourceKind::Http.max_wait(d), d);
    assert_eq!(WakeSourceKind::Cron.max_wait(d), d);
    assert_eq!(WakeSourceKind::Queue.max_wait(d), Duration::from_secs(20));
    assert_eq!(WakeSourceKind::Workflow.label(), "workflow");
    assert_eq!(WakeSourceKind::Workflow.max_attempts(), 2);
    assert_eq!(WakeSourceKind::Workflow.max_wait(d), Duration::from_secs(8));
    assert_eq!(
        WakeSourceKind::Workflow.max_wait(Duration::from_secs(3)),
        Duration::from_secs(3)
    );
    // A shorter host default is never lengthened.
    assert_eq!(
        WakeSourceKind::Queue.max_wait(Duration::from_secs(5)),
        Duration::from_secs(5)
    );
}
