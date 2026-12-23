//! Serialized-switch lease carry and bounded pipeline tests (MIG-17).

use super::*;

// ---- MIG-17: serialized-switch lease carry + bounded pipeline ----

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
