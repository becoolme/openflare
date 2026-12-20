//! Issue #1301: a damaged database must not replace good snapshots.

use super::*;
use crate::do_placement_store::{ManifestDoPlacement, SnapKind};

struct Fx {
    dir: PathBuf,
    db: PathBuf,
    plc: Arc<ManifestDoPlacement>,
    store: Arc<dyn of_objstore::ObjectStore>,
    scope: crate::do_placement::PlacementScope,
    epoch: crate::do_placement::PlacementEpoch,
}

fn fixture(name: &str) -> Fx {
    let dir = tmpdir(name);
    let key = "ab".repeat(32);
    let class_dir = dir.join("do-t").join("w").join(&key);
    std::fs::create_dir_all(&class_dir).unwrap();
    let db = class_dir.join("o1.sqlite");
    let mut c = rusqlite::Connection::open(&db).unwrap();
    c.execute_batch("CREATE TABLE t(id INTEGER PRIMARY KEY, v BLOB)")
        .unwrap();
    let tx = c.transaction().unwrap();
    for i in 0..200 {
        tx.execute("INSERT INTO t VALUES (?1, randomblob(1000))", [i])
            .unwrap();
    }
    tx.commit().unwrap();
    drop(c);
    let store: Arc<dyn of_objstore::ObjectStore> = Arc::new(of_objstore::MemoryStore::new());
    let plc = Arc::new(ManifestDoPlacement::new(
        store.clone(),
        "cell-test",
        60_000,
        30_000,
    ));
    let scope = crate::do_placement::PlacementScope {
        tenant: "t".into(),
        worker: "w".into(),
        class_key: key,
        class_dir,
    };
    let epoch = plc.acquire(&scope).unwrap().epoch;
    Fx {
        dir,
        db,
        plc,
        store,
        scope,
        epoch,
    }
}

/// Overwrite one page in the middle of the database.
fn damage(db: &Path) {
    let mut b = std::fs::read(db).unwrap();
    let at = b.len() / 4096 / 2 * 4096;
    b[at..at + 4096].fill(0xa5);
    std::fs::write(db, b).unwrap();
}

#[tokio::test]
async fn damaged_database_keeps_the_last_good_snapshot() {
    let fx = fixture("snap-damaged");
    let good = std::fs::read(&fx.db).unwrap();
    let key = fx.scope.class_key.clone();
    let clock = Arc::new(std::sync::atomic::AtomicU64::new(wall_now_ms()));
    let wal_clock = clock.clone();
    let wal = Arc::new(crate::do_wal::DoWalReplicator::new(
        crate::do_wal::WalCfg {
            enabled: true,
            ..crate::do_wal::WalCfg::disabled()
        },
        fx.store.clone(),
        fx.dir.join("wal-tmp"),
        Arc::new(move || wal_clock.load(std::sync::atomic::Ordering::SeqCst)),
    ));
    wal.start(&fx.scope, fx.epoch.0, 0);
    let mut actor = test_actor(snap_deps_with_wal(
        &fx.dir,
        fx.store.clone(),
        fx.plc.clone(),
        Some(wal),
    ));
    let mut gen = fake_live_gen(&fx.dir, u64::MAX / 8).await;
    gen.leases = vec![DoLeaseEntry {
        scope: fx.scope.clone(),
        epoch: fx.epoch,
        expires_at_ms: wall_now_ms() + 60_000,
    }];
    actor.active = Some(gen);

    actor.do_snap_due.insert(key.clone(), 0);
    actor.service_do_snapshots();
    flush_do_snap_done(&mut actor).await;
    let first = fx.plc.snapshot_ref(&fx.scope).unwrap().expect("baseline");

    // More attempts than the number of snapshots that are kept.
    damage(&fx.db);
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_millis(2)).await;
        actor.do_snap_due.insert(key.clone(), 0);
        actor.service_do_snapshots();
        flush_do_snap_done(&mut actor).await;
        assert!(actor.do_snap_damaged.contains(&key));
        // The failure leaves the WAL stream asking for a new baseline, and
        // its backoff is over by now. That must not repeat a full copy of a
        // damaged database.
        clock.fetch_add(3_600_000, std::sync::atomic::Ordering::SeqCst);
        actor.service_do_snapshots();
        assert!(actor.do_snap_in_flight.is_none(), "no forced retry");
    }
    let kept = fx.plc.snapshot_ref(&fx.scope).unwrap().unwrap();
    assert_eq!(kept.seq, first.seq, "damaged copies were not committed");
    let mut target = fx.scope.clone();
    target.class_dir = fx.dir.join("restored");
    assert!(
        crate::do_snapshot::restore_snapshot(&fx.store, &kept, &target, false, None).unwrap(),
        "the good snapshot still restores"
    );

    // A repaired database is snapshotted again.
    std::fs::write(&fx.db, good).unwrap();
    actor.do_snap_due.insert(key.clone(), 0);
    actor.service_do_snapshots();
    flush_do_snap_done(&mut actor).await;
    assert!(fx.plc.snapshot_ref(&fx.scope).unwrap().unwrap().seq > first.seq);
    assert!(!actor.do_snap_damaged.contains(&key));

    // The mark goes away with the lease.
    actor.do_snap_damaged.insert(key.clone());
    actor.active.as_mut().unwrap().leases.clear();
    actor.service_do_snapshots();
    assert!(actor.do_snap_damaged.is_empty());
    let _ = std::fs::remove_dir_all(&fx.dir);
}

/// The upload for a class that leaves this host takes the same check, with
/// and without a held lease, and leaves the source directory alone.
#[test]
fn damaged_final_snapshot_is_not_committed() {
    let fx = fixture("snap-damaged-final");
    let deps = snap_deps(&fx.dir, fx.store.clone(), fx.plc.clone());
    let snap = deps.do_snap.clone().unwrap();
    damage(&fx.db);
    for (seq, held) in [(1, true), (2, false)] {
        let err = departing_final_upload(&snap, &fx.scope, fx.epoch.0, seq, held).unwrap_err();
        assert!(err.contains("damaged"), "{err}");
    }
    assert!(fx.plc.snapshot_ref(&fx.scope).unwrap().is_none());
    assert!(fx.db.exists());
    // An undamaged class would have committed as `Final`.
    let sound = fixture("snap-sound-final");
    let deps = snap_deps(&sound.dir, sound.store.clone(), sound.plc.clone());
    let snap = deps.do_snap.clone().unwrap();
    departing_final_upload(&snap, &sound.scope, sound.epoch.0, 1, true).unwrap();
    let kept = sound.plc.snapshot_ref(&sound.scope).unwrap().unwrap();
    assert!(matches!(kept.kind, SnapKind::Final));
    let _ = std::fs::remove_dir_all(&fx.dir);
    let _ = std::fs::remove_dir_all(&sound.dir);
}
