//! Tombstone reclaim waits for lease and restore (W6-r3), and departing-flight ordering.

use super::*;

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
            l.starts_with("of_host_do_wal_retired_total") && l.contains(&format!("class=\"{ck}\""))
        })
        .map(|l| l.rsplit(' ').next().unwrap().parse::<f64>().unwrap())
        .sum()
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
    let (mut actor, _wal) = launch_actor(placement.clone(), &dir, &tenant_dir, &tomb_dir, &leased);
    actor.departing_snap_in_flight = Some(departing_flight(("w".to_string(), leased.clone()), 3));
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
    let (mut actor, _wal) = launch_actor(placement.clone(), &dir, &tenant_dir, &tomb_dir, &leased);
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
