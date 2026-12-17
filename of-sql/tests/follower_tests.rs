//! Read-only follower tests: bootstrap from the chain / snapshot, incremental tail, pinned
//! readers, GC-driven re-bootstrap, corruption fail-closed, writer takeover and generation pruning.

use of_objstore::{MemoryStore, ObjectStore};
use of_sql::clock::{Clock, TestClock};
use of_sql::engine::{EngineError, EngineRegistry, PersisterPair, ResultsFormat, SqlStmt, TxnCtx};
use of_sql::follower::{Follower, FollowerError, FollowerPhase};
use of_sql::paths::queue_root_for;
use of_sql::paths::ResourceKind::D1;
use of_sql::persist::{PersistConfig, Persister};
use of_sql::seg;
use rusqlite::Connection;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

const DB: &str = "abcdefghijklmnopqrstuvwxyz";

fn stmt(sql: &str) -> SqlStmt {
    SqlStmt {
        sql: sql.into(),
        params: None,
    }
}

fn ctx() -> TxnCtx {
    TxnCtx {
        epoch: 1,
        deadline: Instant::now() + Duration::from_secs(30),
        dedup: None,
        query_source: of_sql::qstats::QuerySource::Worker,
    }
}

fn write(e: &of_sql::engine::RusqliteEngine, sql: &str) -> Result<(), EngineError> {
    e.query_batch_sync(&[stmt(sql)], &ctx(), ResultsFormat::ArrayOfObjects)
        .map(|_| ())
}

fn writer(
    store: Arc<dyn ObjectStore>,
    clock: Arc<TestClock>,
    root: PathBuf,
    checkpoint_every_commits: u64,
) -> EngineRegistry {
    let d1 = Arc::new(Persister::new(
        store.clone(),
        PersistConfig {
            lease_ms: 10_000,
            clock_skew_margin_ms: 500,
            holder: "writer".into(),
            checkpoint_every_commits,
            retention_ms: 60_000,
            snapshot_max_bytes: 1 << 30,
        },
        clock,
        root.clone(),
        D1,
    ));
    let queue = Arc::new(Persister::new(
        d1.store().clone(),
        d1.config().clone(),
        d1.clock().clone(),
        queue_root_for(&root),
        of_sql::paths::ResourceKind::Queue,
    ));
    let k2 = Arc::new(Persister::new(
        d1.store().clone(),
        d1.config().clone(),
        d1.clock().clone(),
        of_sql::paths::k2_root_for(&root),
        of_sql::paths::ResourceKind::K2,
    ));
    EngineRegistry::new(root).with_persisters(PersisterPair { d1, queue, k2 })
}

fn follower(store: Arc<dyn ObjectStore>, clock: Arc<TestClock>, root: PathBuf) -> Follower {
    Follower::new(store, D1, DB, root, clock as Arc<dyn Clock>).unwrap()
}

fn count_conn(conn: &Connection) -> i64 {
    conn.query_row("SELECT count(*) FROM t", [], |r| r.get(0))
        .unwrap()
}

fn count(f: &Follower) -> i64 {
    count_conn(&f.open_readonly().unwrap())
}

#[test]
fn promotion_readiness_rejects_empty_follower() {
    let tmp = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let f = follower(store, clock, tmp.path().join("follower"));
    let readiness = f.promotion_readiness().unwrap();
    assert!(!readiness.ready);
    assert_eq!(readiness.reason, "no-state");
    assert!(!readiness.generation_exists);
}

#[test]
fn tails_segments_and_pins_a_commit_point() {
    let tmp = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let reg = writer(
        store.clone(),
        clock.clone(),
        tmp.path().join("writer"),
        0, // no snapshot: bootstrap replays the chain from an empty image
    );
    let e = reg.get(D1, DB).unwrap();
    write(&e, "CREATE TABLE t(v INTEGER)").unwrap();
    write(&e, "INSERT INTO t VALUES (1)").unwrap();

    let f = follower(store.clone(), clock.clone(), tmp.path().join("replica"));
    let r = f.sync_once().unwrap();
    assert!(r.bootstrapped);
    assert_eq!((r.from_lsn, r.to_lsn), (0, 2));
    assert_eq!(r.segments_applied, 2);
    assert!(r.caught_up());
    assert_eq!(count(&f), 1);
    assert_eq!(r.head_epoch, 1);
    let readiness = f.promotion_readiness().unwrap();
    assert!(readiness.ready, "{readiness:?}");
    assert_eq!(readiness.reason, "ready");
    assert!(readiness.generation_exists);
    let plan = f.promotion_plan().unwrap();
    assert_eq!(plan.expected_epoch, r.head_epoch);
    assert_eq!(plan.expected_lsn, r.head_lsn);
    assert_eq!(plan.next_epoch, r.head_epoch + 1);
    assert_eq!(plan.generation, readiness.generation.unwrap());

    // A reader holds one immutable generation: newer commits are invisible until it reopens.
    let pinned = f.open_readonly().unwrap();
    write(&e, "INSERT INTO t VALUES (2)").unwrap();
    let r = f.sync_once().unwrap();
    assert!(!r.bootstrapped);
    assert_eq!((r.from_lsn, r.to_lsn), (2, 3));
    assert_eq!(r.segments_applied, 1);
    assert_eq!(count_conn(&pinned), 1);
    drop(pinned);
    assert_eq!(count(&f), 2);

    // Steady state does not write a new generation.
    let before = f.state().unwrap().unwrap().generation;
    let r = f.sync_once().unwrap();
    assert!(!r.progressed());
    assert_eq!(r.phase, FollowerPhase::CaughtUp);
    assert_eq!(f.state().unwrap().unwrap().generation, before);
}

#[test]
fn bootstraps_from_the_latest_snapshot() {
    let tmp = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    // Snapshot after every commit: the follower can start from the baseline alone.
    let reg = writer(store.clone(), clock.clone(), tmp.path().join("writer"), 1);
    let e = reg.get(D1, DB).unwrap();
    write(&e, "CREATE TABLE t(v INTEGER)").unwrap();
    write(&e, "INSERT INTO t VALUES (1)").unwrap();

    let f = follower(store.clone(), clock.clone(), tmp.path().join("replica"));
    let r = f.sync_once().unwrap();
    assert!(r.bootstrapped);
    assert_eq!(r.segments_applied, 0);
    assert_eq!((r.from_lsn, r.to_lsn), (2, 2));
    assert_eq!(count(&f), 1);

    let state = f.state().unwrap().unwrap();
    assert_eq!(state.lsn, 2);
    assert_eq!(state.epoch, 1);
    assert_eq!(state.snapshot_lsn, 2);

    let status = f.status().unwrap();
    assert_eq!(status.phase, FollowerPhase::CaughtUp);
    assert_eq!(status.lag_commits(), 0);
    assert!(status.generation_bytes.unwrap() > 0);
}

#[test]
fn resumes_from_local_generation_after_restart() {
    let tmp = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let reg = writer(store.clone(), clock.clone(), tmp.path().join("writer"), 0);
    let e = reg.get(D1, DB).unwrap();
    write(&e, "CREATE TABLE t(v INTEGER)").unwrap();
    write(&e, "INSERT INTO t VALUES (1)").unwrap();

    let root = tmp.path().join("replica");
    {
        let f = follower(store.clone(), clock.clone(), root.clone());
        f.sync_once().unwrap();
        assert_eq!(count(&f), 1);
    }

    write(&e, "INSERT INTO t VALUES (2)").unwrap();
    let f = follower(store.clone(), clock.clone(), root);
    let r = f.sync_once().unwrap();
    assert!(!r.bootstrapped);
    assert_eq!(r.segments_applied, 1);
    assert_eq!(count(&f), 2);
}

#[test]
fn gc_past_the_watermark_rebootstraps_from_snapshot() {
    let tmp = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let reg = writer(store.clone(), clock.clone(), tmp.path().join("writer"), 1);
    let e = reg.get(D1, DB).unwrap();
    write(&e, "CREATE TABLE t(v INTEGER)").unwrap();
    write(&e, "INSERT INTO t VALUES (1)").unwrap();

    let f = follower(store.clone(), clock.clone(), tmp.path().join("replica"));
    f.sync_once().unwrap();
    assert_eq!(f.state().unwrap().unwrap().lsn, 2);

    // The writer checkpoints at lsn 3, then the follower's segment is reclaimed (as the writer's
    // GC may do once a snapshot covers it).
    write(&e, "INSERT INTO t VALUES (2)").unwrap();
    let key = seg::seg_key(D1, DB, 1, 3);
    of_objstore::block_on_store(store.delete(&key)).unwrap();

    let r = f.sync_once().unwrap();
    assert!(r.bootstrapped);
    assert_eq!(r.to_lsn, 3);
    assert_eq!(r.segments_applied, 0);
    assert_eq!(count(&f), 2);
}

#[test]
fn corrupt_segment_fails_closed_without_publishing() {
    let tmp = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let reg = writer(store.clone(), clock.clone(), tmp.path().join("writer"), 0);
    let e = reg.get(D1, DB).unwrap();
    write(&e, "CREATE TABLE t(v INTEGER)").unwrap();
    write(&e, "INSERT INTO t VALUES (1)").unwrap();

    let f = follower(store.clone(), clock.clone(), tmp.path().join("replica"));
    f.sync_once().unwrap();
    let before = f.state().unwrap().unwrap().generation.clone();

    write(&e, "INSERT INTO t VALUES (2)").unwrap();
    let key = seg::seg_key(D1, DB, 1, 3);
    let mut body = of_objstore::block_on_store(store.get(&key))
        .unwrap()
        .unwrap()
        .body;
    let last = body.len() - 1;
    body[last] ^= 0xff;
    of_objstore::block_on_store(store.put(&key, &body)).unwrap();

    let err = f.sync_once().unwrap_err();
    assert!(matches!(err, FollowerError::Corrupt(_)), "{err:?}");
    let state = f.state().unwrap().unwrap();
    assert_eq!(state.lsn, 2);
    assert_eq!(state.generation, before);
    assert_eq!(count(&f), 1);
    assert!(f.status().unwrap().last_error.is_some());
}

#[test]
fn follows_a_writer_takeover_across_epochs() {
    let tmp = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let writer_a = writer(store.clone(), clock.clone(), tmp.path().join("writer-a"), 0);
    let ea = writer_a.get(D1, DB).unwrap();
    write(&ea, "CREATE TABLE t(v INTEGER)").unwrap();
    write(&ea, "INSERT INTO t VALUES (1)").unwrap();

    let f = follower(store.clone(), clock.clone(), tmp.path().join("replica"));
    f.sync_once().unwrap();

    // A's lease expires; B takes over at epoch 2, restores the chain, and commits lsn 3.
    clock.advance(20_000);
    let writer_b = writer(store.clone(), clock.clone(), tmp.path().join("writer-b"), 0);
    let eb = writer_b.get(D1, DB).unwrap();
    assert_eq!(eb.lease_epoch(), 2);
    write(&eb, "INSERT INTO t VALUES (2)").unwrap();

    let r = f.sync_once().unwrap();
    assert!(!r.bootstrapped);
    assert_eq!((r.from_lsn, r.to_lsn), (2, 3));
    let state = f.state().unwrap().unwrap();
    assert_eq!(state.epoch, 2);
    assert_eq!(state.lsn, 3);
    assert_eq!(count(&f), 2);
}

#[test]
fn waits_for_an_empty_source_then_bootstraps() {
    let tmp = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let f = follower(store.clone(), clock.clone(), tmp.path().join("replica"));

    let r = f.sync_once().unwrap();
    assert_eq!(r.phase, FollowerPhase::Empty);
    assert_eq!(r.head_lsn, 0);
    assert!(matches!(f.open_readonly(), Err(FollowerError::NotReady)));

    let reg = writer(store.clone(), clock.clone(), tmp.path().join("writer"), 0);
    let e = reg.get(D1, DB).unwrap();
    write(&e, "CREATE TABLE t(v INTEGER)").unwrap();
    write(&e, "INSERT INTO t VALUES (1)").unwrap();

    let r = f.sync_once().unwrap();
    assert!(r.bootstrapped);
    assert_eq!(count(&f), 1);
}

#[test]
fn prunes_old_generations_and_keeps_the_previous_one() {
    let tmp = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let reg = writer(store.clone(), clock.clone(), tmp.path().join("writer"), 0);
    let e = reg.get(D1, DB).unwrap();
    write(&e, "CREATE TABLE t(v INTEGER)").unwrap();
    write(&e, "INSERT INTO t VALUES (1)").unwrap();

    let root = tmp.path().join("replica");
    let f = follower(store.clone(), clock.clone(), root.clone());
    f.sync_once().unwrap();
    let gen2 = f.state().unwrap().unwrap().generation;
    let path2 = root.join(&gen2);
    assert!(path2.exists());

    write(&e, "INSERT INTO t VALUES (2)").unwrap();
    f.sync_once().unwrap();
    let gen3 = f.state().unwrap().unwrap().generation;
    assert_ne!(gen3, gen2);
    assert!(
        path2.exists(),
        "previous generation is retained for in-flight readers"
    );

    write(&e, "INSERT INTO t VALUES (3)").unwrap();
    f.sync_once().unwrap();
    let gen4 = f.state().unwrap().unwrap().generation;
    assert!(root.join(&gen3).exists());
    assert!(root.join(&gen4).exists());
    assert!(
        !path2.exists(),
        "generation older than the retention window is pruned"
    );
}

#[test]
fn status_reports_lag_before_the_next_sync() {
    let tmp = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let reg = writer(store.clone(), clock.clone(), tmp.path().join("writer"), 0);
    let e = reg.get(D1, DB).unwrap();
    write(&e, "CREATE TABLE t(v INTEGER)").unwrap();
    write(&e, "INSERT INTO t VALUES (1)").unwrap();

    let f = follower(store.clone(), clock.clone(), tmp.path().join("replica"));
    f.sync_once().unwrap();
    write(&e, "INSERT INTO t VALUES (2)").unwrap();

    let status = f.status().unwrap();
    assert_eq!(status.phase, FollowerPhase::CatchingUp);
    assert_eq!(status.applied_lsn, 2);
    assert_eq!(status.head_lsn, 3);
    assert_eq!(status.lag_commits(), 1);
}

fn count_engine(e: &of_sql::engine::RusqliteEngine) -> i64 {
    let out = e
        .query_batch_sync(
            &[stmt("SELECT count(*) AS count FROM t")],
            &ctx(),
            ResultsFormat::ArrayOfObjects,
        )
        .unwrap();
    out[0].results[0]["count"].as_i64().unwrap()
}

fn promoter(
    store: Arc<dyn ObjectStore>,
    clock: Arc<TestClock>,
    root: PathBuf,
    holder: &str,
) -> Persister {
    Persister::new(
        store,
        PersistConfig {
            lease_ms: 10_000,
            clock_skew_margin_ms: 500,
            holder: holder.into(),
            checkpoint_every_commits: 0,
            retention_ms: 60_000,
            snapshot_max_bytes: 1 << 30,
        },
        clock,
        root,
        D1,
    )
}

#[test]
fn promote_cas_adopts_generation_and_fences_stale_writer() {
    let tmp = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let old_reg = writer(store.clone(), clock.clone(), tmp.path().join("old"), 0);
    let old = old_reg.get(D1, DB).unwrap();
    write(&old, "CREATE TABLE t(v INTEGER)").unwrap();
    write(&old, "INSERT INTO t VALUES (1)").unwrap();

    let f = follower(store.clone(), clock.clone(), tmp.path().join("replica"));
    f.sync_once().unwrap();
    let plan = f.promotion_plan().unwrap();

    let p = promoter(
        store.clone(),
        clock.clone(),
        tmp.path().join("promoted"),
        "promoter",
    );
    let out = f.promote(&p).unwrap();
    assert_eq!(
        (out.previous_epoch, out.previous_lsn, out.epoch, out.lsn),
        (
            plan.expected_epoch,
            plan.expected_lsn,
            plan.next_epoch,
            plan.expected_lsn
        )
    );
    assert!(!out.resumed);
    assert!(
        out.db_file.exists(),
        "writer image adopted from the generation"
    );
    assert_eq!(out.handle.epoch, out.epoch);
    assert_eq!(out.handle.lsn, out.lsn);

    // Hand the lease to the serving writer immediately.
    let mut handle = out.handle.clone();
    p.release(DB, &mut handle, clock.now_ms()).unwrap();

    // The old writer is fenced on its next commit.
    let err = write(&old, "INSERT INTO t VALUES (99)").unwrap_err();
    assert!(matches!(err, EngineError::Fenced(_)), "{err:?}");
    assert!(old.is_fenced());

    // A fresh writer claims the promoted local image without restoring.
    let new_reg = writer(store.clone(), clock.clone(), tmp.path().join("promoted"), 0);
    let new = new_reg.get(D1, DB).unwrap();
    assert_eq!(new.commit_lsn(), plan.expected_lsn);
    assert_eq!(count_engine(&new), 1);
    write(&new, "INSERT INTO t VALUES (2)").unwrap();
    assert_eq!(count_engine(&new), 2);

    // The follower can tail the promoted writer's next epoch.
    let r = f.sync_once().unwrap();
    assert_eq!(r.to_lsn, plan.expected_lsn + 1);
    assert_eq!(count(&f), 2);
}

#[test]
fn promote_rejects_a_follower_behind_the_head() {
    let tmp = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let reg = writer(store.clone(), clock.clone(), tmp.path().join("writer"), 0);
    let e = reg.get(D1, DB).unwrap();
    write(&e, "CREATE TABLE t(v INTEGER)").unwrap();
    write(&e, "INSERT INTO t VALUES (1)").unwrap();

    let f = follower(store.clone(), clock.clone(), tmp.path().join("replica"));
    f.sync_once().unwrap();
    write(&e, "INSERT INTO t VALUES (2)").unwrap();

    let p = promoter(store, clock, tmp.path().join("promoted"), "promoter");
    let err = f.promote(&p).unwrap_err();
    assert!(matches!(err, FollowerError::NotReady), "{err:?}");
}

#[test]
fn promote_cas_conflict_reports_manifest_change() {
    let tmp = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let reg = writer(store.clone(), clock.clone(), tmp.path().join("writer"), 0);
    let e = reg.get(D1, DB).unwrap();
    write(&e, "CREATE TABLE t(v INTEGER)").unwrap();
    write(&e, "INSERT INTO t VALUES (1)").unwrap();

    let f = follower(store.clone(), clock.clone(), tmp.path().join("replica"));
    f.sync_once().unwrap();
    let plan = f.promotion_plan().unwrap();
    let generation = f.root().join(&plan.generation);

    // The head advances between the plan and the CAS.
    write(&e, "INSERT INTO t VALUES (2)").unwrap();
    let p = promoter(store, clock, tmp.path().join("promoted"), "promoter");
    let err = p
        .promote_from_generation(DB, plan.expected_epoch, plan.expected_lsn, &generation)
        .unwrap_err();
    assert!(
        matches!(err, of_sql::persist::PersistError::ManifestChanged { .. }),
        "{err:?}"
    );
    // The CAS never ran: the old writer keeps its lease and can still commit.
    write(&e, "INSERT INTO t VALUES (3)").unwrap();
    assert!(!e.is_fenced());
}

#[test]
fn promote_resumes_local_adoption_after_a_crash_between_cas_and_install() {
    let tmp = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let old_reg = writer(store.clone(), clock.clone(), tmp.path().join("old"), 0);
    let old = old_reg.get(D1, DB).unwrap();
    write(&old, "CREATE TABLE t(v INTEGER)").unwrap();
    write(&old, "INSERT INTO t VALUES (1)").unwrap();

    let f = follower(store.clone(), clock.clone(), tmp.path().join("replica"));
    f.sync_once().unwrap();
    let plan = f.promotion_plan().unwrap();
    let generation = f.root().join(&plan.generation);
    let p = promoter(
        store.clone(),
        clock.clone(),
        tmp.path().join("promoted"),
        "promoter",
    );
    let first = p
        .promote_from_generation(DB, plan.expected_epoch, plan.expected_lsn, &generation)
        .unwrap();
    assert!(!first.resumed);

    // Simulate the crash window: CAS committed, local adoption vanished.
    std::fs::remove_file(&first.db_file).unwrap();
    let sidecar = first.db_file.parent().unwrap().join(".of-lsn");
    let _ = std::fs::remove_file(sidecar);

    let retry = p
        .promote_from_generation(DB, plan.expected_epoch, plan.expected_lsn, &generation)
        .unwrap();
    assert!(retry.resumed);
    assert_eq!(
        retry.epoch, first.epoch,
        "resume must not bump the epoch again"
    );
    assert!(retry.db_file.exists());
    assert_eq!(count(&f), 1);
}

#[test]
fn promote_reuses_an_identical_snapshot_already_uploaded() {
    let tmp = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let reg = writer(store.clone(), clock.clone(), tmp.path().join("writer"), 0);
    let e = reg.get(D1, DB).unwrap();
    write(&e, "CREATE TABLE t(v INTEGER)").unwrap();
    write(&e, "INSERT INTO t VALUES (1)").unwrap();

    let f = follower(store.clone(), clock.clone(), tmp.path().join("replica"));
    f.sync_once().unwrap();
    let plan = f.promotion_plan().unwrap();
    let generation = f.root().join(&plan.generation);

    // This is the object a previous promotion attempt had already uploaded
    // before losing the manifest CAS race. Re-uploading the same key must be
    // treated as an idempotent success after byte verification, not as fencing.
    let key = seg::snap_key(D1, DB, plan.next_epoch, plan.expected_lsn);
    of_objstore::block_on_store(store.put_file(&key, &generation, false)).unwrap();
    // Verification uses a temporary download beside the generation. A leftover
    // from a killed earlier attempt is swept before the retry adds a new one.
    let stale_verify = f.root().join(".snap-verify-killed.tmp");
    std::fs::write(&stale_verify, b"partial").unwrap();
    std::thread::sleep(Duration::from_millis(10));

    let p = promoter(store, clock, tmp.path().join("promoted"), "promoter");
    let out = f.promote(&p).unwrap();
    assert_eq!(out.epoch, plan.next_epoch);
    assert_eq!(out.lsn, plan.expected_lsn);
    assert!(!out.resumed);
    assert!(!stale_verify.exists(), "snapshot verification temp leaked");
}

#[test]
fn promote_checked_rejects_stale_expected_values() {
    let tmp = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let reg = writer(store.clone(), clock.clone(), tmp.path().join("writer"), 0);
    let e = reg.get(D1, DB).unwrap();
    write(&e, "CREATE TABLE t(v INTEGER)").unwrap();
    write(&e, "INSERT INTO t VALUES (1)").unwrap();

    let f = follower(store.clone(), clock.clone(), tmp.path().join("replica"));
    f.sync_once().unwrap();
    let plan = f.promotion_plan().unwrap();
    let p = promoter(store, clock, tmp.path().join("promoted"), "promoter");

    let err = f
        .promote_checked(
            &p,
            Some(plan.expected_epoch),
            Some(plan.expected_lsn + 1),
            None,
        )
        .unwrap_err();
    assert!(matches!(err, FollowerError::Corrupt(_)), "{err:?}");
    let err = f
        .promote_checked(&p, None, None, Some("gen-not-the-current-one"))
        .unwrap_err();
    assert!(matches!(err, FollowerError::Corrupt(_)), "{err:?}");
}

#[test]
fn sync_sweeps_temp_files_left_by_killed_attempts() {
    let tmp = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let reg = writer(store.clone(), clock.clone(), tmp.path().join("writer"), 0);
    let e = reg.get(D1, DB).unwrap();
    write(&e, "CREATE TABLE t(v INTEGER)").unwrap();
    write(&e, "INSERT INTO t VALUES (1)").unwrap();

    let root = tmp.path().join("replica");
    let f = follower(store, clock, root.clone());
    for name in [".bootstrap-killed", ".apply-killed", ".state-killed"] {
        std::fs::write(root.join(name), b"partial").unwrap();
    }
    let keep = root.join(".unrelated-temp");
    std::fs::write(&keep, b"keep").unwrap();
    // The sweep deliberately leaves files newer than the attempt start alone
    // as a conservative guard against a misconfigured second follower process.
    std::thread::sleep(Duration::from_millis(10));

    f.sync_once().unwrap();
    for name in [".bootstrap-killed", ".apply-killed", ".state-killed"] {
        assert!(!root.join(name).exists(), "{name} was not swept");
    }
    assert!(keep.exists());
}

#[test]
fn successful_promotion_prunes_backup_images() {
    let tmp = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let old_reg = writer(store.clone(), clock.clone(), tmp.path().join("old"), 0);
    let old = old_reg.get(D1, DB).unwrap();
    write(&old, "CREATE TABLE t(v INTEGER)").unwrap();
    write(&old, "INSERT INTO t VALUES (1)").unwrap();

    let f = follower(store.clone(), clock.clone(), tmp.path().join("replica"));
    f.sync_once().unwrap();

    // A previous untrusted writer image forces adoption through the backup
    // rename path; one older backup simulates a version killed before cleanup.
    let writer_root = tmp.path().join("promoted");
    let db_file = of_sql::paths::derive_db_file(&writer_root, DB).unwrap();
    let dir = db_file.parent().unwrap();
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(&db_file, b"untrusted previous image").unwrap();
    std::fs::write(dir.join("db.sqlite.promote-backup-old"), b"old backup").unwrap();

    let p = promoter(
        store.clone(),
        clock.clone(),
        writer_root.clone(),
        "promoter",
    );
    let out = f.promote(&p).unwrap();
    let backups: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|entry| entry.ok())
        .filter(|entry| {
            entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with("db.sqlite.promote-backup-"))
        })
        .collect();
    assert!(backups.is_empty(), "promotion backups leaked: {backups:?}");

    // If the process dies in the tiny window between the durable sidecar write
    // and adoption cleanup, the next trusted claim finishes the cleanup rather
    // than leaving a full database copy behind for the process lifetime.
    let mut handle = out.handle.clone();
    p.release(DB, &mut handle, clock.now_ms()).unwrap();
    std::fs::write(
        dir.join("db.sqlite.promote-backup-crash"),
        b"crash leftover",
    )
    .unwrap();
    let new_reg = writer(store, clock, writer_root, 0);
    let _new = new_reg.get(D1, DB).unwrap();
    assert!(
        !dir.join("db.sqlite.promote-backup-crash").exists(),
        "trusted claim did not finish crash-interrupted backup cleanup"
    );
}

#[tokio::test]
async fn promote_http_cas_requires_service_auth_and_promotes() {
    use std::sync::Arc as StdArc;
    use tower::ServiceExt;

    let tmp = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let reg = writer(store.clone(), clock.clone(), tmp.path().join("writer"), 0);
    let e = reg.get(D1, DB).unwrap();
    write(&e, "CREATE TABLE t(v INTEGER)").unwrap();
    write(&e, "INSERT INTO t VALUES (1)").unwrap();

    let f = StdArc::new(follower(
        store.clone(),
        clock.clone(),
        tmp.path().join("replica"),
    ));
    f.sync_once().unwrap();
    let p = StdArc::new(promoter(
        store,
        clock,
        tmp.path().join("promoted"),
        "promoter",
    ));
    let auth = of_sql::service::ServiceAuth::new(b"test-secret".to_vec());
    let app = of_sql::promote_http::router(f.clone(), p, auth.clone());
    let path = format!("/internal/dbs/{DB}/promote");
    let body = b"{}".to_vec();

    let req = axum::http::Request::builder()
        .method("POST")
        .uri(&path)
        .header("content-type", "application/json")
        .body(axum::body::Body::from(body.clone()))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), axum::http::StatusCode::UNAUTHORIZED);

    let sig = auth.sign("POST", &path, &body, None, None);
    let req = axum::http::Request::builder()
        .method("POST")
        .uri(&path)
        .header("content-type", "application/json")
        .header(of_sql::service::AUTH_HEADER, sig)
        .body(axum::body::Body::from(body))
        .unwrap();
    let res = app.oneshot(req).await.unwrap();
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    let bytes = http_body_util_body(res).await;
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["epoch"], 2);
    assert_eq!(body["lsn"], 2);
    assert_eq!(body["released"], true);
}

async fn http_body_util_body(res: axum::response::Response) -> Vec<u8> {
    axum::body::to_bytes(res.into_body(), 1 << 20)
        .await
        .unwrap()
        .to_vec()
}

/// A promote router over a synced follower, for the body-bound tests below.
fn promote_router(tmp: &tempfile::TempDir) -> (axum::Router, of_sql::service::ServiceAuth) {
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let reg = writer(store.clone(), clock.clone(), tmp.path().join("writer"), 0);
    let e = reg.get(D1, DB).unwrap();
    write(&e, "CREATE TABLE t(v INTEGER)").unwrap();
    write(&e, "INSERT INTO t VALUES (1)").unwrap();

    let f = Arc::new(follower(
        store.clone(),
        clock.clone(),
        tmp.path().join("replica"),
    ));
    f.sync_once().unwrap();
    let p = Arc::new(promoter(
        store,
        clock,
        tmp.path().join("promoted"),
        "promoter",
    ));
    let auth = of_sql::service::ServiceAuth::new(b"test-secret".to_vec());
    let app = of_sql::promote_http::router(f, p, auth.clone());
    (app, auth)
}

async fn promote_error_code(res: axum::response::Response) -> String {
    let bytes = http_body_util_body(res).await;
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    body["error"].as_str().unwrap_or("").to_string()
}

/// Issue #617: an oversized promote body must be refused before it is
/// buffered or authenticated, not after axum has collected it under the
/// default 2 MiB limit. A body of exactly MAX_BODY still reaches auth.
#[tokio::test]
async fn promote_http_oversized_body_is_refused_before_auth() {
    use tower::ServiceExt;

    let tmp = tempfile::tempdir().unwrap();
    let (app, auth) = promote_router(&tmp);
    let path = format!("/internal/dbs/{DB}/promote");
    let oversized = vec![b'x'; of_sql::promote_http::MAX_BODY + 1];

    let post = |body: axum::body::Body, content_length: Option<usize>, sig: Option<String>| {
        let mut b = axum::http::Request::builder()
            .method("POST")
            .uri(&path)
            .header("content-type", "application/json");
        if let Some(cl) = content_length {
            b = b.header("content-length", cl.to_string());
        }
        if let Some(sig) = sig {
            b = b.header(of_sql::service::AUTH_HEADER, sig);
        }
        b.body(body).unwrap()
    };

    // Declared oversize, no credentials: refused by the Content-Length
    // precheck, before the body is read or HMAC is spent.
    let res = app
        .clone()
        .oneshot(post(
            axum::body::Body::from(oversized.clone()),
            Some(oversized.len()),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), axum::http::StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(promote_error_code(res).await, "OF_PROMOTE_OVERSIZED");

    // Declared oversize with a valid signature over that body: still
    // refused; the bound is not bypassed by credentials.
    let sig = auth.sign("POST", &path, &oversized, None, None);
    let res = app
        .clone()
        .oneshot(post(
            axum::body::Body::from(oversized.clone()),
            Some(oversized.len()),
            Some(sig),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), axum::http::StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(promote_error_code(res).await, "OF_PROMOTE_OVERSIZED");

    // Oversize with no Content-Length (unknown-length stream, as a chunked
    // transfer arrives): refused by the bounded read as soon as the stream
    // exceeds MAX_BODY, without buffering the rest.
    let (mut tx, rx) = tokio::io::duplex(16 * 1024);
    {
        use tokio::io::AsyncWriteExt;
        tx.write_all(&oversized).await.unwrap();
    }
    drop(tx);
    let streamed = axum::body::Body::from_stream(tokio_util::io::ReaderStream::new(rx));
    let res = app
        .clone()
        .oneshot(post(streamed, None, None))
        .await
        .unwrap();
    assert_eq!(res.status(), axum::http::StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(promote_error_code(res).await, "OF_PROMOTE_OVERSIZED");

    // A declared oversize length on a small actual body is refused by the
    // precheck alone (previously this reached auth and returned 401).
    let res = app
        .clone()
        .oneshot(post(
            axum::body::Body::from(b"{}".to_vec()),
            Some(of_sql::promote_http::MAX_BODY + 1),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), axum::http::StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(promote_error_code(res).await, "OF_PROMOTE_OVERSIZED");

    // Exactly MAX_BODY passes the size bound and reaches authentication.
    let at_cap = vec![b'x'; of_sql::promote_http::MAX_BODY];
    let res = app
        .clone()
        .oneshot(post(axum::body::Body::from(at_cap), None, None))
        .await
        .unwrap();
    assert_eq!(res.status(), axum::http::StatusCode::UNAUTHORIZED);
    assert_eq!(promote_error_code(res).await, "OF_PROMOTE_UNAUTHORIZED");

    // None of the refused requests promoted anything: a valid signed
    // promote still succeeds.
    let body = b"{}".to_vec();
    let sig = auth.sign("POST", &path, &body, None, None);
    let res = app
        .oneshot(post(axum::body::Body::from(body), None, Some(sig)))
        .await
        .unwrap();
    assert_eq!(res.status(), axum::http::StatusCode::OK);
}

/// Issue #617: concurrent unauthenticated promote requests are bounded by
/// a permit taken before the body read, so stalled pre-auth bodies cannot
/// pile up buffering and HMAC work without limit. Excess requests are
/// refused promptly (429) instead of joining the stall.
#[tokio::test]
async fn promote_http_bounds_concurrent_pre_auth_bodies() {
    use tokio::io::AsyncWriteExt;
    use tower::ServiceExt;

    let tmp = tempfile::tempdir().unwrap();
    let (app, _auth) = promote_router(&tmp);
    let path = format!("/internal/dbs/{DB}/promote");

    // Bodies that deliver one byte and then stall (writer half open), each
    // admitted to the pre-auth read and holding a permit.
    let mut writers = Vec::new();
    let mut stalled = Vec::new();
    for _ in 0..of_sql::promote_http::MAX_CONCURRENT {
        let (mut tx, rx) = tokio::io::duplex(64);
        tx.write_all(b"{").await.unwrap();
        let body = axum::body::Body::from_stream(tokio_util::io::ReaderStream::new(rx));
        let req = axum::http::Request::builder()
            .method("POST")
            .uri(&path)
            .header("content-type", "application/json")
            .header("content-length", "64")
            .body(body)
            .unwrap();
        let app = app.clone();
        stalled.push(tokio::spawn(async move {
            app.oneshot(req).await.unwrap().status()
        }));
        writers.push(tx);
    }
    // Let every stalled handler take its permit and block on the read.
    tokio::time::sleep(Duration::from_millis(200)).await;

    // The next request is refused by the permit bound without waiting for
    // a stalled body to finish, a timeout, or authentication.
    let req = axum::http::Request::builder()
        .method("POST")
        .uri(&path)
        .header("content-type", "application/json")
        .body(axum::body::Body::from(b"{}".to_vec()))
        .unwrap();
    let res = tokio::time::timeout(Duration::from_secs(2), app.clone().oneshot(req))
        .await
        .expect("permit refusal was not prompt")
        .unwrap();
    assert_eq!(res.status(), axum::http::StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        promote_error_code(res).await,
        "OF_PROMOTE_TOO_MANY_REQUESTS"
    );

    // Ending the stalled bodies lets their handlers proceed to auth, which
    // refuses them (no signature), releasing every permit.
    drop(writers);
    for task in stalled {
        let status = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("stalled promote body was not bounded")
            .unwrap();
        assert_eq!(status, axum::http::StatusCode::UNAUTHORIZED);
    }
}
