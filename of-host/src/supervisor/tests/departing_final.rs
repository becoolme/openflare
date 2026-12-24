//! Departing-`Final` GC safety and periodic DO snapshot tests (RV-R24).

use super::*;

// ---- RV-R24: departing-Final GC safety ----

/// Drive off-actor departing-`Final` flights to landing: await
/// each `Ev::DepartingSnapDone` (bounded) and fold it into the
/// actor, the way the actor loop would. Chained flights (fold
/// dispatches the next due entry) are driven too.
async fn flush_departing_snap_done(a: &mut Actor) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while a.departing_snap_in_flight.is_some() {
        let ev = tokio::time::timeout_at(deadline, a.ev_rx.recv())
            .await
            .expect("departing snapshot flight must land within the bound")
            .expect("ev channel open");
        a.on_ev(ev);
    }
}

fn snap_outcome(outcome: &str) -> f64 {
    crate::metrics::registry()
        .render()
        .lines()
        .filter(|l| {
            l.starts_with("of_host_do_snapshots_total")
                && l.contains(&format!("outcome=\"{outcome}\""))
        })
        .map(|l| l.rsplit(' ').next().unwrap().parse::<f64>().unwrap())
        .sum()
}

/// Periodic snapshots must run for a class the scheduler has never
/// seen — the state of EVERY class right after a host/supervisor
/// restart (`do_snap_due` starts empty) when WAL replication is off
/// and so never asks for a baseline. Pre-fix the missing entry read
/// as "due at u64::MAX": no snapshot was ever taken again, the last
/// committed one aged for hours, and a later restore rolled the
/// class back to it.
#[tokio::test]
async fn periodic_snapshot_scheduled_for_unseen_class_after_restart() {
    let dir = tmpdir("snap-unseen-class");
    let class_dir = dir.join("do-t").join("w").join("ab".repeat(32));
    std::fs::create_dir_all(&class_dir).unwrap();
    {
        let c = rusqlite::Connection::open(class_dir.join("o1.sqlite")).unwrap();
        c.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE t(v); INSERT INTO t VALUES (1);")
            .unwrap();
    }
    let store: Arc<dyn of_objstore::ObjectStore> = Arc::new(of_objstore::MemoryStore::new());
    let plc = Arc::new(crate::do_placement_store::ManifestDoPlacement::new(
        store.clone(),
        "cell-test",
        60_000,
        30_000,
    ));
    let scope = crate::do_placement::PlacementScope {
        tenant: "t".into(),
        worker: "w".into(),
        class_key: "ab".repeat(32),
        class_dir: class_dir.clone(),
    };
    let lease = plc.acquire(&scope).unwrap();
    let mut actor = test_actor(snap_deps(&dir, store, plc.clone()));
    assert!(
        actor.do_snap_due.is_empty(),
        "fresh supervisor: empty schedule"
    );
    let mut gen = fake_live_gen(&dir, u64::MAX / 8).await;
    gen.leases = vec![DoLeaseEntry {
        scope: scope.clone(),
        epoch: lease.epoch,
        expires_at_ms: wall_now_ms() + 60_000,
    }];
    actor.active = Some(gen);

    // First tick after "restart": the class is seeded one regular
    // interval out — scheduled, but no stampede of uploads.
    assert!(plc.snapshot_ref(&scope).unwrap().is_none());
    actor.service_do_snapshots();
    let due = *actor
        .do_snap_due
        .get(&scope.class_key)
        .expect("unseen class must be scheduled on its first tick");
    assert!(
        due >= wall_now_ms() + 3_000_000,
        "first due ≈ now + interval"
    );
    assert!(plc.snapshot_ref(&scope).unwrap().is_none());

    // Once the beat arrives, the periodic snapshot is taken under
    // the held epoch (pre-fix: never — the class was not in the
    // map, so it was treated as due at u64::MAX forever).
    actor.do_snap_due.insert(scope.class_key.clone(), 0);
    actor.service_do_snapshots();
    // Issue #422: the snapshot runs off-actor; land its result.
    flush_do_snap_done(&mut actor).await;
    assert!(
        actor.do_snap_in_flight.is_none(),
        "flight slot freed by its own result"
    );
    let first = plc
        .snapshot_ref(&scope)
        .unwrap()
        .expect("periodic snapshot after the first interval");
    assert_eq!(first.epoch, lease.epoch.0);

    // Next beat one interval out — an immediate tick must not
    // hot-loop another upload.
    let due = *actor.do_snap_due.get(&scope.class_key).unwrap();
    assert!(due >= wall_now_ms() + 3_000_000);
    actor.service_do_snapshots();
    assert_eq!(plc.snapshot_ref(&scope).unwrap().unwrap().seq, first.seq);

    actor.do_snap_due.insert(scope.class_key.clone(), 0);
    std::thread::sleep(Duration::from_millis(2));
    actor.service_do_snapshots();
    flush_do_snap_done(&mut actor).await;
    assert!(plc.snapshot_ref(&scope).unwrap().unwrap().seq > first.seq);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Issue #451: a new-epoch DO takeover must commit its first
/// baseline within one replicator tick. The old epoch's
/// unsnapshotted WAL chain is unadoptable at the new epoch by
/// design (I1), so the only bound on the loss window is how fast
/// the new epoch commits a baseline of its own. `wal.start` sets
/// the immediate baseline request; the very next snapshot tick
/// must therefore act on it instead of waiting out the periodic
/// interval.
#[test]
fn new_epoch_takeover_commits_first_baseline_within_one_tick() {
    let dir = tmpdir("wal-new-epoch-one-tick");
    let class_dir = dir.join("do-t").join("w").join("a7".repeat(32));
    std::fs::create_dir_all(&class_dir).unwrap();
    {
        let c = rusqlite::Connection::open(class_dir.join("o1.sqlite")).unwrap();
        c.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE t(v); INSERT INTO t VALUES (1);")
            .unwrap();
    }
    let store: Arc<dyn of_objstore::ObjectStore> = Arc::new(of_objstore::MemoryStore::new());
    let plc = Arc::new(crate::do_placement_store::ManifestDoPlacement::new(
        store.clone(),
        "cell-test",
        60_000,
        30_000,
    ));
    let wal = Arc::new(crate::do_wal::DoWalReplicator::new(
        crate::do_wal::WalCfg {
            enabled: true,
            tick_ms: 0,
            max_dbs: 8,
            max_pending_bytes: 1 << 20,
            max_segment_bytes: 1 << 20,
            upload_attempts: 1,
            tick_upload_budget_ms: 500,
            idle_stop_ms: u64::MAX,
            flush_max_ms: 1_000,
            gc_max_per_tick: 64,
            replay_max_bytes: 1 << 30,
            rebaseline_chain_bytes: 1 << 29,
            baseline_backoff_max_ms: 300_000,
        },
        store.clone(),
        dir.join("wal-tmp"),
        Arc::new(|| 0),
    ));
    let mut actor = test_actor(snap_deps_with_wal(
        &dir,
        store,
        plc.clone(),
        Some(wal.clone()),
    ));
    let scope = crate::do_placement::PlacementScope {
        tenant: "t".into(),
        worker: "w".into(),
        class_key: "a7".repeat(32),
        class_dir: class_dir.clone(),
    };
    let lease1 = plc.acquire(&scope).unwrap();
    assert_eq!(lease1.epoch.0, 1);
    // Mirror the launch path: acquire, then `wal.start` for the
    // acquired epoch. The generation harness is async-only, but
    // this test stays synchronous so the snapshot service takes
    // its inline fallback: ONE tick must also COMMIT the baseline,
    // not merely dispatch it off-actor.
    wal.start(&scope, lease1.epoch.0, 0);
    let mut gen = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(fake_live_gen(&dir, u64::MAX / 8));
    gen.leases = vec![DoLeaseEntry {
        scope: scope.clone(),
        epoch: lease1.epoch,
        expires_at_ms: wall_now_ms() + 60_000,
    }];
    actor.active = Some(gen);

    // The first epoch commits its own baseline (not the assertion
    // under test — it provides the committed label a takeover
    // restores from).
    actor.service_do_snapshots();
    let base1 = plc
        .snapshot_ref(&scope)
        .unwrap()
        .expect("epoch-1 baseline committed");
    assert_eq!(base1.epoch, 1);
    assert!(
        !wal.take_needs_baseline(&scope.class_key),
        "epoch-1 baseline covers every tracked db"
    );
    // The periodic beat is one interval out; only a takeover
    // request can force the next baseline sooner.
    let periodic_due = *actor.do_snap_due.get(&scope.class_key).unwrap();
    assert!(periodic_due >= wall_now_ms() + 3_000_000);

    // New-epoch takeover: fence the old lease, acquire N+1, and
    // hand the class to the new epoch's tail the way the launch
    // path does. The old epoch's uncommitted tail is never
    // adoptable at the new epoch.
    plc.fence(&scope, lease1.epoch).unwrap();
    let lease2 = plc.acquire(&scope).unwrap();
    assert_eq!(lease2.epoch.0, 2, "takeover must mint a new epoch");
    wal.start(&scope, lease2.epoch.0, base1.seq);
    actor
        .active
        .as_mut()
        .unwrap()
        .leases
        .first_mut()
        .unwrap()
        .epoch = lease2.epoch;

    // ONE replicator tick after the takeover. The immediate
    // request must force this tick to commit a fresh baseline
    // under the new epoch; a regression would leave the periodic
    // beat an hour out and no baseline would be committed here.
    actor.service_do_snapshots();
    assert!(
        actor.do_snap_in_flight.is_none(),
        "synchronous test context commits inline"
    );
    let base2 = plc
        .snapshot_ref(&scope)
        .unwrap()
        .expect("takeover baseline committed within one tick");
    assert_eq!(base2.epoch, 2, "baseline belongs to the new epoch");
    assert!(
        base2.seq >= base1.seq,
        "new baseline must not regress the committed label"
    );
    assert!(
        !wal.take_needs_baseline(&scope.class_key),
        "the takeover baseline covers the new epoch's tail"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Issue #422 regression: a periodic snapshot of a hot ~20 MB
/// database must not block the supervisor actor. Pre-fix the
/// backup ran synchronously inside the tick (and, on a writer
/// committing every 2 ms, effectively forever), stalling lease
/// renewal past expiry. Now dispatch returns immediately, the
/// flight runs on `spawn_blocking`, and a lease renewal forced
/// due right after dispatch still lands while the flight is in
/// the air; the snapshot then completes via `Ev::DoSnapDone`
/// (deadline + single-step fallback in `of_sql::do_snap`).
#[tokio::test]
async fn periodic_snapshot_hot_writer_does_not_block_actor() {
    let dir = tmpdir("snap-hot-writer");
    let class_dir = dir.join("do-t").join("w").join("cd".repeat(32));
    std::fs::create_dir_all(&class_dir).unwrap();
    let db_path = class_dir.join("o1.sqlite");
    {
        let c = rusqlite::Connection::open(&db_path).unwrap();
        c.busy_timeout(Duration::from_secs(10)).unwrap();
        c.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; \
                 CREATE TABLE t(id INTEGER PRIMARY KEY, v INTEGER, payload BLOB);",
        )
        .unwrap();
        let blob = vec![0x5au8; 4096];
        let tx = c.unchecked_transaction().unwrap();
        for i in 1..=5120 {
            tx.execute("INSERT INTO t VALUES (?, 0, ?)", rusqlite::params![i, blob])
                .unwrap();
        }
        tx.commit().unwrap();
    }
    // Hot writer on a separate connection, every 2 ms.
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_w = stop.clone();
    let db_w = db_path.clone();
    let writer = std::thread::spawn(move || {
        let c = rusqlite::Connection::open(&db_w).unwrap();
        c.busy_timeout(Duration::from_secs(10)).unwrap();
        let _ = c.execute_batch("PRAGMA synchronous=NORMAL");
        while !stop_w.load(Ordering::Relaxed) {
            let _ = c.execute("UPDATE t SET v = v + 1 WHERE id = 1", []);
            std::thread::sleep(Duration::from_millis(2));
        }
    });
    std::thread::sleep(Duration::from_millis(50));

    let store: Arc<dyn of_objstore::ObjectStore> = Arc::new(of_objstore::MemoryStore::new());
    let plc = Arc::new(crate::do_placement_store::ManifestDoPlacement::new(
        store.clone(),
        "cell-test",
        60_000,
        30_000,
    ));
    let scope = crate::do_placement::PlacementScope {
        tenant: "t".into(),
        worker: "w".into(),
        class_key: "cd".repeat(32),
        class_dir: class_dir.clone(),
    };
    let lease = plc.acquire(&scope).unwrap();
    let mut actor = test_actor(snap_deps(&dir, store, plc.clone()));
    let mut gen = fake_live_gen(&dir, u64::MAX / 8).await;
    let expiry_before = wall_now_ms() + 1_000;
    gen.leases = vec![DoLeaseEntry {
        scope: scope.clone(),
        epoch: lease.epoch,
        expires_at_ms: expiry_before,
    }];
    actor.active = Some(gen);
    actor.do_snap_due.insert(scope.class_key.clone(), 0);

    // Dispatch: returns at once even though the backup cannot
    // finish for seconds (hot writer + backup deadline).
    let t0 = Instant::now();
    actor.service_do_snapshots();
    let dispatch_elapsed = t0.elapsed();
    let flight_in_air = actor.do_snap_in_flight.is_some();

    // Renewal forced due (expiry inside the renew margin)
    // lands while the flight is still running.
    actor.service_do_leases(Instant::now());
    let expiry_after = actor
        .active
        .as_ref()
        .and_then(|g| g.leases.first())
        .map(|l| l.expires_at_ms)
        .unwrap_or(0);

    // Land the flight, then stop the writer before asserting.
    let landed = {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        let mut ok = false;
        while let Ok(Some(ev)) = tokio::time::timeout_at(deadline, actor.ev_rx.recv()).await {
            let done = matches!(ev, Ev::DoSnapDone { .. });
            actor.on_ev(ev);
            if done {
                ok = true;
                break;
            }
        }
        ok
    };
    stop.store(true, Ordering::Relaxed);
    let _ = writer.join();

    assert!(
        dispatch_elapsed < Duration::from_secs(2),
        "snapshot dispatch must not block the actor, took {dispatch_elapsed:?}"
    );
    assert!(flight_in_air, "snapshot must be in flight off-actor");
    assert!(
        expiry_after > expiry_before,
        "lease renewal must happen while the snapshot runs ({expiry_before} -> {expiry_after})"
    );
    assert!(landed, "snapshot flight must land via Ev::DoSnapDone");
    assert!(actor.do_snap_in_flight.is_none());
    let snap = plc
        .snapshot_ref(&scope)
        .unwrap()
        .expect("hot-writer snapshot must commit within its deadline");
    assert_eq!(snap.epoch, lease.epoch.0);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Issue #422: a flight running past `DO_SNAP_FLIGHT_TIMEOUT` is
/// reported once but never reaped. The blocking upload cannot be
/// cancelled and may still commit, so freeing the slot (and
/// rolling the WAL label back) on a timer would desync the label
/// from a committed baseline. Only the flight's own result frees
/// the slot.
#[tokio::test]
async fn stuck_do_snap_flight_is_reported_not_reaped() {
    let mut actor = test_actor(SupervisorDeps::default());
    let Some(started_at) =
        Instant::now().checked_sub(DO_SNAP_FLIGHT_TIMEOUT + Duration::from_secs(1))
    else {
        return; // monotonic clock too young to backdate
    };
    actor.do_snap_seq = 7;
    actor.do_snap_in_flight = Some(DoSnapFlight {
        seq: 7,
        class_key: "k".into(),
        started_at,
        task: None,
        stuck_warned: false,
    });
    let stuck_pre = snap_outcome("stuck");
    actor.warn_stuck_do_snap_flight();
    actor.warn_stuck_do_snap_flight();
    let f = actor
        .do_snap_in_flight
        .as_ref()
        .expect("a stuck flight keeps its slot");
    assert!(f.stuck_warned, "stuck flight is flagged");
    assert_eq!(
        snap_outcome("stuck"),
        stuck_pre + 1.0,
        "stuck flight is reported exactly once"
    );
    // A result for another flight does not free the slot.
    actor.on_do_snap_done(
        6,
        "k",
        Err(crate::do_snapshot::DoSnapOp::Store("superseded".into())),
    );
    assert!(actor.do_snap_in_flight.is_some());
    // The flight's own (late) result does.
    actor.on_do_snap_done(
        7,
        "k",
        Err(crate::do_snapshot::DoSnapOp::Store("late failure".into())),
    );
    assert!(actor.do_snap_in_flight.is_none());
}

/// A worker removed from the spec whose class still has a pending
/// `Final` must keep its WHOLE storage dir — the source is the
/// only remaining copy until the baseline lands. Covers both
/// detection paths (in-memory pending entry; on-disk marker
/// re-seed) and the post-commit reap.
#[tokio::test]
async fn sweep_keeps_removed_worker_dir_while_final_pending() {
    let dir = tmpdir("sweep-pending-final");
    let tenant_dir = dir.join("do-t");
    let key = "e7".repeat(32);
    let wdir = tenant_dir.join("w1");
    let class_dir = wdir.join(&key);
    std::fs::create_dir_all(&class_dir).unwrap();
    std::fs::write(class_dir.join("payload.bin"), b"sqlite-payload").unwrap();
    // A stale sibling class dir sharing the worker dir — the
    // pending class pins the whole dir (fail closed); it is
    // reclaimed together once nothing is pending.
    let decoy = wdir.join("f8".repeat(32));
    std::fs::create_dir_all(&decoy).unwrap();
    std::fs::write(decoy.join("stale.bin"), b"stale").unwrap();

    let store: Arc<dyn of_objstore::ObjectStore> = Arc::new(of_objstore::MemoryStore::new());
    let plc = Arc::new(crate::do_placement_store::ManifestDoPlacement::new(
        store.clone(),
        "cell-test",
        60_000,
        30_000,
    ));
    let mut actor = test_actor(snap_deps(&dir, store, plc.clone()));
    // Live gen has NO worker endpoints — w1 reads as "removed".
    actor.active = Some(fake_live_gen(&dir, u64::MAX / 2).await);
    actor.do_tenant_dir = Some(tenant_dir.clone());
    // RV-R53: the sweep's destructive path is tombstone-gated —
    // grant the worker tombstone so the pending-Final protection
    // (not the retention gate) is what each assertion exercises.
    actor
        .do_deletions
        .entry("w1".to_string())
        .or_default()
        .insert(String::new());

    let scope = crate::do_placement::PlacementScope {
        tenant: "t".into(),
        worker: "w1".into(),
        class_key: key.clone(),
        class_dir: class_dir.clone(),
    };
    let pair = ("w1".to_string(), key.clone());
    // Real held lease at epoch 1 — the retry path commits on it.
    let lease = plc.acquire(&scope).unwrap();
    assert_eq!(lease.epoch.0, 1);

    // (a) in-memory pending only — no marker yet (pre-marker-crash
    // window): the map alone must already protect the dir.
    actor.departing_snap_pending.insert(
        pair.clone(),
        DepartingPending {
            scope: scope.clone(),
            epoch: 1,
            first_failed_ms: wall_now_ms(),
            next_retry_at: Instant::now(),
            attempts: 0,
            exhausted: false,
            is_transfer: true,
            dir_missing: false,
            empty_ok: false,
        },
    );
    actor.held_departing.push(DoLeaseEntry {
        scope: scope.clone(),
        epoch: PlacementEpoch(1),
        expires_at_ms: u64::MAX / 2,
    });
    actor.maybe_sweep_do_dirs();
    assert!(
        class_dir.join("payload.bin").exists(),
        "RV-R24: pending-final class dir must survive worker removal"
    );
    assert!(decoy.join("stale.bin").exists(), "whole worker dir kept");
    assert!(actor.departing_snap_pending.contains_key(&pair));

    // (b) marker-file path: drop the in-memory entry, write the
    // marker — the sweep must re-seed the retry AND still keep
    // the dir (restart recovery contract).
    actor.departing_snap_pending.clear();
    let marker = wdir.join(format!("{key}{FINAL_PENDING_SUFFIX}"));
    std::fs::write(&marker, "1 transfer").unwrap();
    actor.maybe_sweep_do_dirs();
    assert!(
        actor.departing_snap_pending.contains_key(&pair),
        "marker on a removed worker must re-seed the pending retry"
    );
    assert!(class_dir.join("payload.bin").exists());
    assert!(marker.exists());

    // Final commits → pending clears → the NEXT sweep reaps the
    // whole worker dir (the delete lifecycle resumes) — but only
    // once a signed tombstone exists (RV-R53: undeploy ≠ removed
    // from spec). Without it the dir is retained.
    actor.service_departing_snapshots();
    flush_departing_snap_done(&mut actor).await;
    assert!(!actor.departing_snap_pending.contains_key(&pair));
    assert!(!marker.exists(), "marker cleared on commit");
    assert!(actor.held_departing.is_empty(), "held lease released");
    let rec = plc.record(&scope).unwrap().unwrap();
    assert_eq!(
        rec.snapshot.as_ref().map(|s| s.kind),
        Some(crate::do_placement_store::SnapKind::Final)
    );
    assert!(rec.holder.is_empty(), "lease fenced after commit");
    actor.maybe_sweep_do_dirs();
    assert!(
        !wdir.exists(),
        "worker dir reaped once nothing is pending (tombstoned)"
    );
}

/// A pending `Final` whose source dir VANISHED is a data-loss
/// event, not a completed lifecycle — the entry and the HELD
/// lease stay (fail closed) so no acquirer can fence into a
/// missing baseline; a restored dir resumes the retry path.
#[tokio::test]
async fn departing_final_missing_dir_holds_lease_fail_closed() {
    let dir = tmpdir("departing-dir-missing");
    let tenant_dir = dir.join("do-t");
    let key = "a9".repeat(32);
    let wdir = tenant_dir.join("w1");
    let class_dir = wdir.join(&key);
    // class_dir intentionally absent.

    let store: Arc<dyn of_objstore::ObjectStore> = Arc::new(of_objstore::MemoryStore::new());
    let plc = Arc::new(crate::do_placement_store::ManifestDoPlacement::new(
        store.clone(),
        "cell-test",
        60_000,
        30_000,
    ));
    let mut actor = test_actor(snap_deps(&dir, store, plc.clone()));
    actor.active = Some(fake_live_gen(&dir, u64::MAX / 2).await);
    actor.do_tenant_dir = Some(tenant_dir.clone());

    let scope = crate::do_placement::PlacementScope {
        tenant: "t".into(),
        worker: "w1".into(),
        class_key: key.clone(),
        class_dir: class_dir.clone(),
    };
    let pair = ("w1".to_string(), key.clone());
    plc.acquire(&scope).unwrap();
    actor.departing_snap_pending.insert(
        pair.clone(),
        DepartingPending {
            scope: scope.clone(),
            epoch: 1,
            first_failed_ms: wall_now_ms(),
            next_retry_at: Instant::now(),
            attempts: 0,
            exhausted: false,
            is_transfer: true,
            dir_missing: false,
            empty_ok: false,
        },
    );
    actor.held_departing.push(DoLeaseEntry {
        scope: scope.clone(),
        epoch: PlacementEpoch(1),
        expires_at_ms: u64::MAX / 2,
    });
    let missing_pre = snap_outcome("final-dir-missing");

    actor.service_departing_snapshots();
    // Fail closed: NOTHING released — pending kept, lease kept.
    assert!(actor.departing_snap_pending.contains_key(&pair));
    assert!(actor.departing_snap_pending[&pair].dir_missing);
    assert_eq!(actor.held_departing.len(), 1);
    let rec = plc.record(&scope).unwrap().unwrap();
    assert_eq!(
        rec.holder, "cell-test",
        "held lease must NOT be released on missing dir"
    );
    assert!(snap_outcome("final-dir-missing") > missing_pre);

    // Repeat pass: still held — the latch logs once and nothing
    // creeps toward release.
    actor.service_departing_snapshots();
    assert!(actor.departing_snap_pending.contains_key(&pair));
    assert_eq!(actor.held_departing.len(), 1);

    // Operator restores the dir → the normal retry resumes and
    // commits; pending and the held lease leave together.
    std::fs::create_dir_all(&class_dir).unwrap();
    std::fs::write(class_dir.join("payload.bin"), b"restored").unwrap();
    actor.service_departing_snapshots();
    flush_departing_snap_done(&mut actor).await;
    assert!(!actor.departing_snap_pending.contains_key(&pair));
    assert!(actor.held_departing.is_empty());
    let rec = plc.record(&scope).unwrap().unwrap();
    assert_eq!(
        rec.snapshot.as_ref().map(|s| s.kind),
        Some(crate::do_placement_store::SnapKind::Final)
    );
}

/// Issue #1019: `final_snapshot_departing` must NOT upload
/// inline on the actor. It registers a due pending entry,
/// writes the marker, and holds the lease; the upload lands
/// off-actor and the fold (pending removal, marker clear,
/// lease release) happens only when the flight result is
/// folded back — never during the classification call itself.
#[tokio::test]
async fn departing_final_runs_off_actor_and_folds_on_result() {
    let dir = tmpdir("departing-off-actor");
    let tenant_dir = dir.join("do-t");
    let key = "c3".repeat(32);
    let wdir = tenant_dir.join("w1");
    let class_dir = wdir.join(&key);
    std::fs::create_dir_all(&class_dir).unwrap();
    std::fs::write(class_dir.join("payload.bin"), b"sqlite-payload").unwrap();

    let store: Arc<dyn of_objstore::ObjectStore> = Arc::new(of_objstore::MemoryStore::new());
    let plc = Arc::new(crate::do_placement_store::ManifestDoPlacement::new(
        store.clone(),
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
    let mut actor = test_actor(snap_deps(&dir, store, plc.clone()));
    // Desired spec declares no DO classes: w1's class departs.
    let pair = ("w1".to_string(), key.clone());
    let marker = wdir.join(format!("{key}{FINAL_PENDING_SUFFIX}"));

    let hold = actor.final_snapshot_departing(&[entry]);
    assert_eq!(hold.len(), 1, "departing lease stays held");
    actor.held_departing.extend(hold);
    assert!(
        actor.departing_snap_pending.contains_key(&pair),
        "classification registers the pending entry instead of uploading"
    );
    assert!(marker.exists(), "marker written at classification");
    assert!(
        actor.departing_snap_in_flight.is_none(),
        "no flight before the service pass"
    );

    actor.service_departing_snapshots();
    assert!(
        actor.departing_snap_in_flight.is_some(),
        "service pass dispatches the off-actor flight"
    );
    // The fold has not happened: pending + held lease intact.
    assert!(actor.departing_snap_pending.contains_key(&pair));
    assert_eq!(actor.held_departing.len(), 1);

    flush_departing_snap_done(&mut actor).await;
    assert!(!actor.departing_snap_pending.contains_key(&pair));
    assert!(!marker.exists(), "marker cleared by the fold");
    assert!(
        actor.held_departing.is_empty(),
        "held lease released by the fold"
    );
    let rec = plc.record(&scope).unwrap().unwrap();
    assert_eq!(
        rec.snapshot.as_ref().map(|s| s.kind),
        Some(crate::do_placement_store::SnapKind::Final)
    );
    assert!(rec.holder.is_empty(), "lease fenced after commit");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Issue #1019: a departing class whose dir never existed (no
/// baseline to clobber) still commits the honest 0-file
/// `Final` — via the staged-empty off-actor upload — instead
/// of latching the vanished-dir fail-closed state.
#[tokio::test]
async fn departing_final_empty_dir_commits_empty_final_off_actor() {
    let dir = tmpdir("departing-off-actor-empty");
    let tenant_dir = dir.join("do-t");
    let key = "d4".repeat(32);
    let class_dir = tenant_dir.join("w1").join(&key);
    // class_dir intentionally absent.

    let store: Arc<dyn of_objstore::ObjectStore> = Arc::new(of_objstore::MemoryStore::new());
    let plc = Arc::new(crate::do_placement_store::ManifestDoPlacement::new(
        store.clone(),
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
    let mut actor = test_actor(snap_deps(&dir, store, plc.clone()));

    let hold = actor.final_snapshot_departing(&[entry]);
    assert_eq!(hold.len(), 1);
    actor.held_departing.extend(hold);
    actor.service_departing_snapshots();
    flush_departing_snap_done(&mut actor).await;

    let rec = plc.record(&scope).unwrap().unwrap();
    assert_eq!(
        rec.snapshot.as_ref().map(|s| s.kind),
        Some(crate::do_placement_store::SnapKind::Final),
        "missing dir with no baseline commits an empty Final"
    );
    assert!(actor.held_departing.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

/// #409/#432: a `.final-snap-pending` marker left by a Stop
/// episode must stand down after a restart when the class is STILL
/// in the desired spec (same worker): no `Final` upload from the
/// now-live class dir, and no lease release for the still-desired
/// class. Sequence per the issue: sweep, then `install_gen`, then
/// `service_departing_snapshots`.
#[tokio::test]
async fn departing_final_stands_down_for_still_desired_class_after_restart() {
    let dir = tmpdir("departing-still-desired");
    let tenant_dir = dir.join("do-t");
    let key = "b7".repeat(32);
    let wdir = tenant_dir.join("w1");
    let class_dir = wdir.join(&key);
    std::fs::create_dir_all(&class_dir).unwrap();
    std::fs::write(class_dir.join("payload.bin"), b"sqlite-payload").unwrap();
    let marker = wdir.join(format!("{key}{FINAL_PENDING_SUFFIX}"));
    std::fs::write(&marker, "1 transfer").unwrap();

    let store: Arc<dyn of_objstore::ObjectStore> = Arc::new(of_objstore::MemoryStore::new());
    let plc = Arc::new(crate::do_placement_store::ManifestDoPlacement::new(
        store.clone(),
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
    assert_eq!(lease.epoch.0, 1);
    let entry = DoLeaseEntry {
        scope: scope.clone(),
        epoch: lease.epoch,
        expires_at_ms: wall_now_ms() + 60_000,
    };

    let mut actor = test_actor(snap_deps(&dir, store, plc.clone()));
    actor.do_tenant_dir = Some(tenant_dir.clone());
    // The post-restart desired still declares the class under the
    // SAME worker.
    let mut desired = test_spec(&dir);
    desired.do_storage = Some(crate::spec::DoStorageSpec {
        tenant_dir: tenant_dir.clone(),
        worker_classes: BTreeMap::from([("w1".to_string(), vec![key.clone()])]),
        transfer_sources: Default::default(),
    });
    actor.desired_spec = Some(Box::new(desired.clone()));
    actor.held_departing.push(entry.clone());
    // A prior serving generation so the sweep's live-worker
    // branch sees the marker at all.
    let mut old = fake_live_gen(&dir, wall_now_ms() + 60_000).await;
    old.pid = DEAD_PID;
    old.spec.worker_endpoints.insert(
        "w1".to_string(),
        crate::endpoint::WorkerEndpoint::Tcp("127.0.0.1:1".parse().unwrap()),
    );
    actor.active = Some(old);
    actor.maybe_sweep_do_dirs();
    let pair = ("w1".to_string(), key.clone());
    assert!(
        !actor.departing_snap_pending.contains_key(&pair),
        "the sweep must not seed a departing-Final retry for a still-desired class"
    );
    assert!(!marker.exists(), "the sweep clears the stale marker");
    assert!(
        plc.snapshot_ref(&scope).unwrap().is_none(),
        "no Final upload may happen before the restart finishes"
    );

    // The new generation installs, still owning the class.
    let mut gen = fake_pending_gen(&dir).await;
    gen.leases = vec![entry];
    gen.spec = Box::new(desired);
    actor.install_gen(gen, "d", &BTreeSet::new(), &[]);
    assert!(actor.active.is_some(), "new generation installed");

    actor.service_departing_snapshots();
    assert!(
        !actor.departing_snap_pending.contains_key(&pair),
        "stale departing entry must stand down for a still-desired class"
    );
    assert!(!marker.exists(), "the stale marker stays cleared");
    // The scope-level absence is the witness that no retry landed.
    // `of_host_do_snapshots_total` is process-global and other tests
    // in this binary commit departing retries for the same tenant,
    // so a before/after counter delta here races them.
    assert!(
        plc.snapshot_ref(&scope).unwrap().is_none(),
        "no Final snapshot may be uploaded for a still-desired class"
    );
    assert!(
        actor.held_departing.is_empty(),
        "held copy dropped without fencing the live lease"
    );
    let rec = plc.record(&scope).unwrap().unwrap();
    assert_eq!(rec.holder, "cell-test", "lease must not be released");
    assert_eq!(rec.epoch, 1, "lease epoch must be untouched");
    if let Some(g) = actor.active.take() {
        g.watcher.abort();
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// #432: a retry entry that was already re-seeded (the marker was
/// seen before the restarted desired spec landed) must stand down
/// on the service pass itself — not only in the sweep. No `Final`
/// from the live class dir, no lease release, no held copy.
#[tokio::test]
async fn departing_service_stands_down_for_still_desired_class() {
    let dir = tmpdir("departing-service-still-desired");
    let tenant_dir = dir.join("do-t");
    let key = "e4".repeat(32);
    let wdir = tenant_dir.join("w1");
    let class_dir = wdir.join(&key);
    std::fs::create_dir_all(&class_dir).unwrap();
    std::fs::write(class_dir.join("payload.bin"), b"sqlite-payload").unwrap();
    let marker = wdir.join(format!("{key}{FINAL_PENDING_SUFFIX}"));
    std::fs::write(&marker, "1 transfer").unwrap();

    let store: Arc<dyn of_objstore::ObjectStore> = Arc::new(of_objstore::MemoryStore::new());
    let plc = Arc::new(crate::do_placement_store::ManifestDoPlacement::new(
        store.clone(),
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

    let mut actor = test_actor(snap_deps(&dir, store, plc.clone()));
    actor.do_tenant_dir = Some(tenant_dir.clone());
    let mut desired = test_spec(&dir);
    desired.do_storage = Some(crate::spec::DoStorageSpec {
        tenant_dir: tenant_dir.clone(),
        worker_classes: BTreeMap::from([("w1".to_string(), vec![key.clone()])]),
        transfer_sources: Default::default(),
    });
    actor.desired_spec = Some(Box::new(desired));
    let pair = ("w1".to_string(), key.clone());
    actor.departing_snap_pending.insert(
        pair.clone(),
        DepartingPending {
            scope: scope.clone(),
            epoch: lease.epoch.0,
            first_failed_ms: wall_now_ms(),
            next_retry_at: Instant::now(),
            attempts: 0,
            exhausted: false,
            is_transfer: true,
            dir_missing: false,
            empty_ok: false,
        },
    );
    actor.held_departing.push(DoLeaseEntry {
        scope: scope.clone(),
        epoch: lease.epoch,
        expires_at_ms: wall_now_ms() + 60_000,
    });

    let superseded_pre = snap_outcome("final-superseded");
    actor.service_departing_snapshots();
    assert!(
        !actor.departing_snap_pending.contains_key(&pair),
        "still-desired class must stand down on the service pass"
    );
    assert!(!marker.exists(), "stand-down clears the stale marker");
    assert!(actor.held_departing.is_empty(), "held copy dropped");
    assert!(
        snap_outcome("final-superseded") > superseded_pre,
        "a final-superseded outcome must be recorded"
    );
    assert!(
        plc.snapshot_ref(&scope).unwrap().is_none(),
        "no Final snapshot may be uploaded for a still-desired class"
    );
    let rec = plc.record(&scope).unwrap().unwrap();
    assert_eq!(rec.holder, "cell-test", "live lease must not be released");
    assert_eq!(rec.epoch, lease.epoch.0, "lease epoch must be untouched");
    let _ = std::fs::remove_dir_all(&dir);
}

/// #432: the SWEEP itself must clear `.final-snap-pending` markers
/// for classes the current desired spec still declares under the
/// same worker — they are stale Stop-episode leftovers, not a
/// departing lifecycle. No retry entry may be seeded for them, so
/// a `Final` can never be uploaded from the live class dir (which
/// would fence later WAL adoption) and a marker whose source dir
/// is already gone cannot linger across restarts forever. A marker
/// for a class that really left the spec still re-seeds its retry.
#[tokio::test]
async fn sweep_clears_stale_final_pending_for_still_desired_class() {
    let dir = tmpdir("sweep-stale-marker-desired");
    let tenant_dir = dir.join("do-t");
    let wdir = tenant_dir.join("w1");
    let desired_key = "d1".repeat(32);
    let desired_no_dir_key = "d2".repeat(32);
    let departing_key = "d3".repeat(32);
    let desired_dir = wdir.join(&desired_key);
    let departing_dir = wdir.join(&departing_key);
    std::fs::create_dir_all(&desired_dir).unwrap();
    std::fs::write(desired_dir.join("payload.bin"), b"sqlite-payload").unwrap();
    std::fs::create_dir_all(&departing_dir).unwrap();
    std::fs::write(departing_dir.join("payload.bin"), b"sqlite-payload").unwrap();
    let desired_marker = wdir.join(format!("{desired_key}{FINAL_PENDING_SUFFIX}"));
    let no_dir_marker = wdir.join(format!("{desired_no_dir_key}{FINAL_PENDING_SUFFIX}"));
    let departing_marker = wdir.join(format!("{departing_key}{FINAL_PENDING_SUFFIX}"));
    std::fs::write(&desired_marker, "1 transfer").unwrap();
    std::fs::write(&no_dir_marker, "1 transfer").unwrap();
    std::fs::write(&departing_marker, "1 delete").unwrap();

    let store: Arc<dyn of_objstore::ObjectStore> = Arc::new(of_objstore::MemoryStore::new());
    let plc = Arc::new(crate::do_placement_store::ManifestDoPlacement::new(
        store.clone(),
        "cell-test",
        60_000,
        30_000,
    ));
    let desired_scope = crate::do_placement::PlacementScope {
        tenant: "t".into(),
        worker: "w1".into(),
        class_key: desired_key.clone(),
        class_dir: desired_dir.clone(),
    };
    let departing_scope = crate::do_placement::PlacementScope {
        tenant: "t".into(),
        worker: "w1".into(),
        class_key: departing_key.clone(),
        class_dir: departing_dir.clone(),
    };
    let lease = plc.acquire(&desired_scope).unwrap();
    assert_eq!(lease.epoch.0, 1);
    // The genuinely departing class still holds its lease (the
    // Stop episode's marker records that epoch).
    plc.acquire(&departing_scope).unwrap();
    let live_entry = DoLeaseEntry {
        scope: desired_scope.clone(),
        epoch: lease.epoch,
        expires_at_ms: wall_now_ms() + 60_000,
    };

    let mut actor = test_actor(snap_deps(&dir, store, plc.clone()));
    actor.do_tenant_dir = Some(tenant_dir.clone());
    let mut desired = test_spec(&dir);
    desired.do_storage = Some(crate::spec::DoStorageSpec {
        tenant_dir: tenant_dir.clone(),
        worker_classes: BTreeMap::from([(
            "w1".to_string(),
            vec![desired_key.clone(), desired_no_dir_key.clone()],
        )]),
        transfer_sources: Default::default(),
    });
    actor.desired_spec = Some(Box::new(desired));
    // The restarted generation is live and holds the class again.
    let mut old = fake_live_gen(&dir, wall_now_ms() + 60_000).await;
    old.pid = DEAD_PID;
    old.leases = vec![live_entry];
    old.spec.worker_endpoints.insert(
        "w1".to_string(),
        crate::endpoint::WorkerEndpoint::Tcp("127.0.0.1:1".parse().unwrap()),
    );
    actor.active = Some(old);

    actor.maybe_sweep_do_dirs();
    for (key, label) in [
        (&desired_key, "still-desired class"),
        (&desired_no_dir_key, "still-desired class whose dir is gone"),
    ] {
        let pair = ("w1".to_string(), key.clone());
        assert!(
            !actor.departing_snap_pending.contains_key(&pair),
            "sweep must not seed a departing-Final retry for a {label}"
        );
    }
    assert!(
        !desired_marker.exists(),
        "stale marker cleared by the sweep"
    );
    assert!(
        !no_dir_marker.exists(),
        "stale marker cleared without a dir"
    );
    let departing_pair = ("w1".to_string(), departing_key.clone());
    assert!(
        actor.departing_snap_pending.contains_key(&departing_pair),
        "a marker for a class that left the spec still reseeds its retry"
    );
    assert!(departing_marker.exists());

    // Even if the retry service runs before another install, the
    // desired class must never upload from its live dir.
    actor.service_departing_snapshots();
    flush_departing_snap_done(&mut actor).await;
    assert!(
        plc.snapshot_ref(&desired_scope).unwrap().is_none(),
        "no Final snapshot may be uploaded for a still-desired class"
    );
    let rec = plc.record(&desired_scope).unwrap().unwrap();
    assert_eq!(rec.holder, "cell-test", "live lease must not be released");
    assert_eq!(rec.epoch, 1, "live lease epoch must be untouched");
    // The genuinely departing class still completes its Final.
    assert!(!departing_marker.exists());
    assert!(plc.snapshot_ref(&departing_scope).unwrap().is_some());
    if let Some(g) = actor.active.take() {
        g.watcher.abort();
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
    let _ = std::fs::remove_dir_all(&dir);
}
