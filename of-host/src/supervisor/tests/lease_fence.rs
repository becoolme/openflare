//! Fenced-lease tests: a fenced renew stops the writer now, bounded lease release, and freeze requests.

use super::*;

// ---- P3c-2-r1: fenced lease stops the writer NOW (P0-2) ----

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
        integrity_rechecks: Vec::new(),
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
