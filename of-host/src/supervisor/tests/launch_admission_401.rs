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
