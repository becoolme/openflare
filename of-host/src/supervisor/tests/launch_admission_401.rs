//! Issue #401 launch admission and retry-driver tests.

use super::*;

/// Issue #401: the crash/initial launch path is bounded
/// host-wide — with a cap of 1, the first tenant's attempt holds
/// the only slot, the second tenant queues without spawning, and
/// releasing the first attempt (launch failure) admits it. The
/// abort path frees the slot the same way.
#[tokio::test]
async fn launch_admission_caps_concurrent_launches_host_wide() {
    use crate::hibernate::LaunchCoordinator;
    let coord = LaunchCoordinator::new(1, usize::MAX);
    let mk = |tag: &str| {
        let mut actor = test_actor(SupervisorDeps::default());
        actor.tenant_id = tag.to_string();
        actor.launch_coordinator = Some(coord.clone());
        // Non-capnp config path: no preflight gate, the spawn is
        // dispatched synchronously into `pending`.
        let work_dir = actor.desired_spec.as_ref().unwrap().work_dir.clone();
        actor.desired_spec.as_mut().unwrap().config_path = work_dir.join("config.txt");
        actor
    };
    let mut a = mk("adm-a");
    let mut b = mk("adm-b");

    a.start_pending_launch(false);
    assert!(a.launch_permit.is_some(), "first launch admitted");
    assert!(a.pending.is_some(), "first launch spawned its attempt");
    assert_eq!(coord.active(), 1);

    b.start_pending_launch(false);
    assert!(b.launch_permit.is_none(), "second launch not admitted");
    assert!(b.launch_waiting, "second launch queued behind the cap");
    assert!(b.pending.is_none(), "queued launch must not spawn");
    assert_eq!(coord.queued(), 1);

    // The first attempt resolves as failed: slot frees, the
    // queued tenant is admitted on its next drive.
    a.on_launch_failed(SpawnFailure {
        reason: "test",
        detail: None,
    });
    assert!(a.launch_permit.is_none(), "failure releases the slot");
    assert_eq!(coord.active(), 0);
    b.start_pending_launch(false);
    assert!(!b.launch_waiting, "queued launch admitted after release");
    assert!(b.launch_permit.is_some());
    assert!(b.pending.is_some(), "admitted launch spawned its attempt");
    assert_eq!(coord.active(), 1);

    // Abort releases the same slot.
    b.abort_pending();
    assert!(b.launch_permit.is_none(), "abort releases the slot");
    assert_eq!(coord.active(), 0);
}

/// Issue #401: a queued launch must not re-drive once the
/// tenant's state has moved on — a crash arming a backoff retry
/// or an opened circuit owns the next launch, and an asleep
/// tenant abandons its queue slot instead of polling forever.
#[tokio::test]
async fn queued_launch_redrive_respects_state_and_retry() {
    use crate::hibernate::LaunchCoordinator;
    let coord = LaunchCoordinator::new(1, usize::MAX);
    // Saturate the cap so admission genuinely queues.
    let _holder = coord.request("other", &Arc::new(Notify::new()));
    let mut actor = test_actor(SupervisorDeps::default());
    actor.launch_coordinator = Some(coord.clone());
    let work_dir = actor.desired_spec.as_ref().unwrap().work_dir.clone();
    actor.desired_spec.as_mut().unwrap().config_path = work_dir.join("config.txt");
    actor.start_pending_launch(false);
    assert!(actor.launch_waiting, "queued behind the cap");
    assert_eq!(coord.queued(), 1);

    // Backoff retry armed (crash while queued): no early launch.
    actor.state = TenantState::Crashed;
    actor.retry_at = Some(Instant::now() + Duration::from_secs(30));
    actor.drive_queued_launch();
    assert!(actor.pending.is_none(), "retry countdown must be honored");
    assert!(actor.launch_waiting, "still queued for the retry driver");

    // Circuit open: slot retained for the cooldown-end driver,
    // still no launch.
    actor.state = TenantState::CircuitOpen;
    actor.retry_at = None;
    actor.cooldown_until = Some(Instant::now() + Duration::from_secs(30));
    actor.drive_queued_launch();
    assert!(
        actor.pending.is_none(),
        "circuit-open tenant must not launch"
    );
    assert!(actor.launch_waiting, "slot retained across the cooldown");

    // Asleep: abandon the slot (the wake driver re-admits later).
    actor.state = TenantState::Hibernated;
    actor.drive_queued_launch();
    assert!(!actor.launch_waiting, "asleep tenant leaves the queue");
    assert_eq!(coord.queued(), 0);
    assert!(actor.pending.is_none());
}

/// Issue #401: a wake launch already admitted by the wake
/// coordinator is exempt from the launch coordinator (counted
/// there, never double-queued).
#[tokio::test]
async fn wake_permitted_launch_skips_launch_admission() {
    use crate::hibernate::{LaunchCoordinator, WakeCoordinator};
    let coord = LaunchCoordinator::new(1, usize::MAX);
    let wakes = WakeCoordinator::new(1, 4);
    let mut actor = test_actor(SupervisorDeps::default());
    actor.launch_coordinator = Some(coord.clone());
    // Saturate the launch cap with a foreign permit.
    let foreign = coord.request("other", &Arc::new(Notify::new()));
    assert!(matches!(
        foreign,
        crate::hibernate::LaunchAdmission::Granted(_)
    ));
    let wake_permit = match wakes.request("t", &actor.runtime.wake.notify) {
        crate::hibernate::WakeAdmission::Granted(p) => p,
        other => panic!(
            "wake must be granted: {}",
            match other {
                crate::hibernate::WakeAdmission::Queued => "queued",
                crate::hibernate::WakeAdmission::Rejected => "rejected",
                crate::hibernate::WakeAdmission::Granted(_) => "granted",
            }
        ),
    };
    actor.wake_run = Some(WakeRun {
        flight: 1,
        source: crate::hibernate::WakeSourceKind::Http,
        started: Instant::now(),
        deadline: Instant::now() + Duration::from_secs(30),
        attempt: 1,
        permit: Some(wake_permit),
    });
    assert!(actor.admit_launch(), "wake-admitted launch proceeds");
    assert!(actor.launch_permit.is_none(), "no second permit taken");
    assert_eq!(coord.active(), 1, "only the foreign permit counts");
}

/// Issue #1356: placement probe that records the coordinator's active
/// count while the DO restore runs. With `steal_slot`, it takes the
/// freed launch slot for another tenant so the restoring actor has to
/// queue again after its restore finishes.
struct RestorePermitProbe {
    coord: Arc<crate::hibernate::LaunchCoordinator>,
    seen_active: Arc<std::sync::Mutex<Vec<usize>>>,
    hold_foreign: Arc<std::sync::Mutex<Option<crate::hibernate::LaunchPermit>>>,
    steal_slot: bool,
    fences: Arc<AtomicUsize>,
    renews: Arc<AtomicUsize>,
    expiry_ms: u64,
    renew_fails: bool,
}

impl RestorePermitProbe {
    fn new(
        coord: Arc<crate::hibernate::LaunchCoordinator>,
        seen_active: Arc<std::sync::Mutex<Vec<usize>>>,
        hold_foreign: Arc<std::sync::Mutex<Option<crate::hibernate::LaunchPermit>>>,
        steal_slot: bool,
        expiry_ms: u64,
        renew_fails: bool,
    ) -> Self {
        Self {
            coord,
            seen_active,
            hold_foreign,
            steal_slot,
            fences: Arc::new(AtomicUsize::new(0)),
            renews: Arc::new(AtomicUsize::new(0)),
            expiry_ms,
            renew_fails,
        }
    }

    fn with_tracking(
        coord: Arc<crate::hibernate::LaunchCoordinator>,
        seen_active: Arc<std::sync::Mutex<Vec<usize>>>,
        hold_foreign: Arc<std::sync::Mutex<Option<crate::hibernate::LaunchPermit>>>,
        steal_slot: bool,
        expiry_ms: u64,
        renew_fails: bool,
    ) -> Arc<Self> {
        Arc::new(Self::new(
            coord,
            seen_active,
            hold_foreign,
            steal_slot,
            expiry_ms,
            renew_fails,
        ))
    }
}

impl DoPlacement for RestorePermitProbe {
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
        let active = self.coord.active();
        self.seen_active.lock().unwrap().push(active);
        if self.steal_slot && active == 0 {
            let notify = Arc::new(Notify::new());
            let permit = match self.coord.request("other", &notify) {
                crate::hibernate::LaunchAdmission::Granted(p) => p,
                _ => panic!("the released launch slot was not free"),
            };
            *self.hold_foreign.lock().unwrap() = Some(permit);
        }
        Ok(crate::do_placement::PlacementLease {
            epoch: PlacementEpoch(1),
            expires_at_ms: self.expiry_ms,
        })
    }
    fn renew(
        &self,
        _s: &crate::do_placement::PlacementScope,
        _e: PlacementEpoch,
    ) -> Result<u64, PlacementError> {
        self.renews.fetch_add(1, Ordering::SeqCst);
        if self.renew_fails {
            return Err(PlacementError::Fenced {
                current: 2,
                until_ms: 0,
            });
        }
        Ok(wall_now_ms() + 500_000)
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
        self.seen_active.lock().unwrap().push(self.coord.active());
        Ok(())
    }
}

fn do_launch_actor(
    tag: &str,
    placement: Arc<dyn DoPlacement>,
    coord: Arc<crate::hibernate::LaunchCoordinator>,
) -> Actor {
    let dir = tmpdir(tag);
    let mut actor = test_actor(SupervisorDeps {
        placement,
        ..Default::default()
    });
    actor.tenant_id = tag.to_string();
    actor.state = TenantState::Starting;
    actor.launch_coordinator = Some(coord);
    let do_storage = crate::spec::DoStorageSpec {
        tenant_dir: dir.join("do"),
        worker_classes: [("w".to_string(), vec!["k".repeat(32)])]
            .into_iter()
            .collect(),
        transfer_sources: Default::default(),
    };
    let mut spec = test_spec(&dir);
    spec.config_path = dir.join("config.txt");
    spec.do_storage = Some(do_storage);
    actor.desired_spec = Some(Box::new(spec));
    actor
}

/// Issue #1356: the host-wide launch permit is released while DO
/// placement/restore runs, so another tenant can take the slot. The
/// restoring attempt re-admits after the restore and parks (without
/// repeating it) when the cap is busy, then spawns once a permit frees.
#[tokio::test]
async fn do_restore_releases_launch_permit_and_parks_until_readmitted() {
    use crate::hibernate::LaunchCoordinator;
    let coord = LaunchCoordinator::new(1, usize::MAX);
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let hold = Arc::new(std::sync::Mutex::new(None));
    let probe = RestorePermitProbe::with_tracking(
        coord.clone(),
        seen.clone(),
        hold.clone(),
        true,
        u64::MAX / 2,
        false,
    );
    let mut actor = do_launch_actor("restore-permit", probe.clone(), coord.clone());

    actor.start_pending_launch(false);
    assert_eq!(
        *seen.lock().unwrap(),
        vec![0, 1],
        "only the other tenant's slot is held at DO claim; the restoring permit stays released"
    );
    assert!(actor.pending.is_none(), "no spawn while the cap is busy");
    assert!(
        actor.prepared_launch.is_some(),
        "restored attempt is parked"
    );
    assert!(actor.launch_waiting, "parked attempt queues for a permit");
    assert_eq!(coord.active(), 1, "another tenant holds the only slot");
    assert!(actor.launch_permit.is_none());
    assert_eq!(
        actor.pending_do_leases.len(),
        1,
        "restored lease stays held while parked"
    );
    assert_eq!(probe.fences.load(Ordering::SeqCst), 0);
    assert_eq!(probe.renews.load(Ordering::SeqCst), 0);

    *hold.lock().unwrap() = None;
    assert_eq!(coord.active(), 0);
    actor.start_pending_launch(false);
    assert!(actor.prepared_launch.is_none(), "parked attempt resumed");
    assert!(!actor.launch_waiting, "admission queue cleared");
    assert!(actor.launch_permit.is_some(), "spawn permit acquired");
    assert!(
        actor.pending.is_some(),
        "spawned after the permit came back"
    );
    assert!(
        actor.pending_do_leases.is_empty(),
        "leases moved to pending"
    );
    assert_eq!(
        seen.lock().unwrap().len(),
        2,
        "DO placement/restore must not be repeated on re-admission"
    );
    actor.abort_pending();
}

/// Issue #1356: aborting a parked post-restore attempt releases its
/// leases and clears the parked state.
#[tokio::test]
async fn aborting_parked_restore_releases_leases() {
    use crate::hibernate::LaunchCoordinator;
    let coord = LaunchCoordinator::new(1, usize::MAX);
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let hold = Arc::new(std::sync::Mutex::new(None));
    let probe =
        RestorePermitProbe::with_tracking(coord.clone(), seen, hold, true, u64::MAX / 2, false);
    let mut actor = do_launch_actor("restore-abort", probe.clone(), coord.clone());
    actor.start_pending_launch(false);
    assert!(actor.prepared_launch.is_some());
    assert_eq!(actor.pending_do_leases.len(), 1);

    actor.abort_pending();
    assert!(actor.prepared_launch.is_none());
    assert!(actor.pending_do_leases.is_empty());
    assert!(actor.launch_permit.is_none());
    assert_eq!(
        probe.fences.load(Ordering::SeqCst),
        1,
        "restored lease is fenced on abort"
    );
}

/// Issue #1356: the restored lease held by a parked attempt is renewed
/// while it waits for a permit.
#[tokio::test]
async fn parked_restore_lease_is_renewed() {
    use crate::hibernate::LaunchCoordinator;
    let coord = LaunchCoordinator::new(1, usize::MAX);
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let hold = Arc::new(std::sync::Mutex::new(None));
    let probe = RestorePermitProbe::with_tracking(
        coord.clone(),
        seen.clone(),
        hold.clone(),
        true,
        u64::MAX / 2,
        false,
    );
    let mut actor = do_launch_actor("restore-renew", probe.clone(), coord.clone());
    actor.start_pending_launch(false);
    assert!(actor.prepared_launch.is_some());
    actor.pending_do_leases[0].expires_at_ms = wall_now_ms() + 10_000;
    let before = actor.pending_do_leases[0].expires_at_ms;

    actor.service_do_leases(Instant::now());
    assert_eq!(probe.renews.load(Ordering::SeqCst), 1);
    assert!(
        actor.pending_do_leases[0].expires_at_ms > before,
        "parked lease expiry is refreshed"
    );
    assert!(
        actor.prepared_launch.is_some(),
        "renewed attempt stays parked"
    );

    actor.abort_pending();
}

#[tokio::test]
async fn parked_restore_lease_loss_aborts_attempt() {
    use crate::hibernate::LaunchCoordinator;
    let coord = LaunchCoordinator::new(1, usize::MAX);
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let hold = Arc::new(std::sync::Mutex::new(None));
    let failing =
        RestorePermitProbe::with_tracking(coord.clone(), seen, hold, true, u64::MAX / 2, true);
    let mut lost = do_launch_actor("restore-lose", failing.clone(), coord.clone());
    lost.start_pending_launch(false);
    assert!(lost.prepared_launch.is_some());
    assert_eq!(lost.pending_do_leases.len(), 1);
    lost.pending_do_leases[0].expires_at_ms = wall_now_ms() + 10_000;

    lost.service_do_leases(Instant::now());
    assert!(
        lost.prepared_launch.is_none(),
        "lost lease aborts parked attempt"
    );
    assert!(lost.pending_do_leases.is_empty());
    assert!(
        failing.fences.load(Ordering::SeqCst) >= 1,
        "aborted attempt fences its leases"
    );
    assert_eq!(
        lost.runtime.last_error().as_deref(),
        Some("do-placement-unavailable")
    );
    assert!(lost.retry_at.is_some(), "a retry is armed after the abort");
}

/// Issue #401: the jitter draw bound is the CURRENT backoff
/// ceiling (full jitter), not a fixed 1 s window.
#[test]
fn next_backoff_delay_draws_against_the_current_ceiling() {
    let seen: Arc<std::sync::Mutex<Vec<u64>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen2 = seen.clone();
    let deps = SupervisorDeps {
        jitter: Arc::new(move |max| {
            seen2.lock().unwrap().push(max);
            max / 2
        }),
        ..Default::default()
    };
    let mut actor = test_actor(deps);
    actor.backoff = RestartBackoff::new(Duration::from_millis(100), Duration::from_secs(30));
    assert_eq!(actor.next_backoff_delay(), Duration::from_millis(50));
    assert_eq!(actor.next_backoff_delay(), Duration::from_millis(100));
    assert_eq!(actor.next_backoff_delay(), Duration::from_millis(200));
    assert_eq!(*seen.lock().unwrap(), vec![100, 200, 400]);
}
