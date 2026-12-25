//! Object-store writer takeover tests: no follower exists, so the new writer
//! reconstructs the newest committed image directly from snapshots/segments.

use of_objstore::{MemoryStore, ObjectStore};
use of_sql::clock::{Clock, TestClock};
use of_sql::engine::{EngineError, EngineRegistry, PersisterPair, ResultsFormat, SqlStmt, TxnCtx};
use of_sql::follower::FollowerError;
use of_sql::paths::queue_root_for;
use of_sql::paths::ResourceKind::D1;
use of_sql::persist::{EpochSpan, PersistConfig, PersistError, Persister};
use of_sql::seg;
use of_sql::takeover::{takeover_from_store, TakeoverError};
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

fn read_count(e: &of_sql::engine::RusqliteEngine) -> i64 {
    let out = e
        .query_batch_sync(
            &[stmt("SELECT count(*) AS count FROM t")],
            &ctx(),
            ResultsFormat::ArrayOfObjects,
        )
        .unwrap();
    out[0].results[0]["count"].as_i64().unwrap()
}

fn persister(
    store: Arc<dyn ObjectStore>,
    clock: Arc<TestClock>,
    root: PathBuf,
    holder: &str,
) -> Arc<Persister> {
    persister_with_checkpoint(store, clock, root, holder, 0)
}

fn persister_with_checkpoint(
    store: Arc<dyn ObjectStore>,
    clock: Arc<TestClock>,
    root: PathBuf,
    holder: &str,
    checkpoint_every_commits: u64,
) -> Arc<Persister> {
    Arc::new(Persister::new(
        store,
        PersistConfig {
            lease_ms: 10_000,
            clock_skew_margin_ms: 500,
            holder: holder.into(),
            checkpoint_every_commits,
            retention_ms: 60_000,
            snapshot_max_bytes: 1 << 30,
        },
        clock as Arc<dyn Clock>,
        root,
        D1,
    ))
}

fn persister_pair(
    store: Arc<dyn ObjectStore>,
    clock: Arc<TestClock>,
    root: PathBuf,
    holder: &str,
) -> PersisterPair {
    let d1 = persister(store, clock, root.clone(), holder);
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
    PersisterPair { d1, queue, k2 }
}

fn writer(
    store: Arc<dyn ObjectStore>,
    clock: Arc<TestClock>,
    root: PathBuf,
    holder: &str,
) -> EngineRegistry {
    let pair = persister_pair(store, clock, root.clone(), holder);
    EngineRegistry::new(root).with_persisters(pair)
}

#[test]
fn takeover_without_follower_preserves_commits_and_fences_the_old_writer() {
    let tmp = tempfile::tempdir().unwrap();
    let mem = Arc::new(MemoryStore::new());
    let store: Arc<dyn ObjectStore> = mem.clone();
    let clock = Arc::new(TestClock::new(1_000_000));
    let old_root = tmp.path().join("writer-a");
    let new_root = tmp.path().join("writer-b");
    let old_reg = writer(store.clone(), clock.clone(), old_root.clone(), "writer-a");
    let old = old_reg.get(D1, DB).unwrap();
    write(&old, "CREATE TABLE t(v INTEGER)").unwrap();
    write(&old, "INSERT INTO t VALUES (1)").unwrap();

    // No follower is ever constructed. The promotion persister materializes
    // the chain in a private temporary root and adopts it under writer B.
    let promoter = persister(store.clone(), clock.clone(), new_root.clone(), "takeover-b");
    let work = tmp.path().join("takeover-work");
    let out = takeover_from_store(&promoter, DB, 1, &work).unwrap();
    assert_eq!(
        (
            out.writer.previous_epoch,
            out.writer.previous_lsn,
            out.writer.epoch,
            out.writer.lsn
        ),
        (1, 2, 2, 2)
    );
    assert!(!out.writer.resumed);
    assert_eq!(out.segments_replayed, 2);
    assert!(out.writer.db_file.exists());
    if work.exists() {
        for scope in std::fs::read_dir(&work).unwrap().flatten() {
            assert!(scope.file_type().unwrap().is_dir());
            assert!(
                std::fs::read_dir(scope.path()).unwrap().next().is_none(),
                "temporary generation work directories are removed"
            );
        }
    }
    let mut handle = out.writer.handle.clone();
    promoter.release(DB, &mut handle, clock.now_ms()).unwrap();

    // The stopped writer's in-memory handle is fenced by the epoch CAS.
    let err = write(&old, "INSERT INTO t VALUES (99)").unwrap_err();
    assert!(matches!(err, EngineError::Fenced(_)), "{err:?}");
    drop(old);
    drop(old_reg);

    // Writer B claims the adopted image and accepts new writes.
    let new_reg = writer(store.clone(), clock.clone(), new_root.clone(), "writer-b");
    let new = new_reg.get(D1, DB).unwrap();
    assert_eq!(read_count(&new), 1);
    write(&new, "INSERT INTO t VALUES (2)").unwrap();
    assert_eq!(read_count(&new), 2);

    // Restarting A while B holds the live lease does not serve writes.
    let restarted_a = writer(store, clock, old_root, "writer-a");
    let err = match restarted_a.get(D1, DB) {
        Ok(_) => panic!("restart must fail closed instead of serving writes"),
        Err(err) => err,
    };
    assert!(
        matches!(err, EngineError::Unavailable(_)),
        "restart must fail closed instead of serving writes: {err:?}"
    );
}

#[test]
fn takeover_bootstraps_from_the_newest_snapshot_and_replays_its_tail() {
    let tmp = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    // Checkpoint every second commit: lsn 2 is a snapshot baseline and lsn 3
    // remains a segment tail the takeover must replay.
    let d1 = persister_with_checkpoint(
        store.clone(),
        clock.clone(),
        tmp.path().join("writer-a"),
        "writer-a",
        2,
    );
    let pair = PersisterPair {
        queue: Arc::new(Persister::new(
            d1.store().clone(),
            d1.config().clone(),
            d1.clock().clone(),
            queue_root_for(&tmp.path().join("writer-a")),
            of_sql::paths::ResourceKind::Queue,
        )),
        k2: Arc::new(Persister::new(
            d1.store().clone(),
            d1.config().clone(),
            d1.clock().clone(),
            of_sql::paths::k2_root_for(&tmp.path().join("writer-a")),
            of_sql::paths::ResourceKind::K2,
        )),
        d1,
    };
    let reg = EngineRegistry::new(tmp.path().join("writer-a")).with_persisters(pair);
    let e = reg.get(D1, DB).unwrap();
    write(&e, "CREATE TABLE t(v INTEGER)").unwrap();
    write(&e, "INSERT INTO t VALUES (1)").unwrap();
    write(&e, "INSERT INTO t VALUES (2)").unwrap();

    let promoter = persister(store, clock, tmp.path().join("writer-b"), "takeover-b");
    let out = takeover_from_store(&promoter, DB, 1, &tmp.path().join("work")).unwrap();
    assert!(out.bootstrapped);
    assert_eq!(out.segments_replayed, 1);
    assert_eq!((out.writer.epoch, out.writer.lsn), (2, 3));
    let conn = rusqlite::Connection::open(&out.writer.db_file).unwrap();
    let count: i64 = conn
        .query_row("SELECT count(*) FROM t", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 2);
}

#[test]
fn takeover_empty_database_advances_the_epoch_at_lsn_zero() {
    let tmp = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let old_reg = writer(
        store.clone(),
        clock.clone(),
        tmp.path().join("writer-a"),
        "writer-a",
    );
    let old = old_reg.get(D1, DB).unwrap();
    assert_eq!(old.lease_epoch(), 1);

    let new_root = tmp.path().join("writer-b");
    let promoter = persister(store.clone(), clock.clone(), new_root.clone(), "takeover-b");
    let out = takeover_from_store(&promoter, DB, 1, &tmp.path().join("work-empty")).unwrap();
    assert_eq!(
        (
            out.writer.previous_epoch,
            out.writer.previous_lsn,
            out.writer.epoch,
            out.writer.lsn
        ),
        (1, 0, 2, 0)
    );
    assert!(!out.writer.resumed);
    let mut handle = out.writer.handle.clone();
    promoter.release(DB, &mut handle, clock.now_ms()).unwrap();
    drop(old);
    drop(old_reg);

    let new_reg = writer(store, clock, new_root, "writer-b");
    let new = new_reg.get(D1, DB).unwrap();
    write(&new, "CREATE TABLE t(v INTEGER)").unwrap();
    write(&new, "INSERT INTO t VALUES (1)").unwrap();
    assert_eq!(read_count(&new), 1);
}

#[test]
fn takeover_empty_lsn_zero_baseline_restores_on_a_fresh_writer() {
    let tmp = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let old_reg = writer(
        store.clone(),
        clock.clone(),
        tmp.path().join("writer-a"),
        "writer-a",
    );
    let old = old_reg.get(D1, DB).unwrap();

    let promoter = persister(
        store.clone(),
        clock.clone(),
        tmp.path().join("writer-b"),
        "takeover-b",
    );
    let out =
        takeover_from_store(&promoter, DB, 1, &tmp.path().join("work-empty-restore")).unwrap();
    assert_eq!((out.writer.epoch, out.writer.lsn), (2, 0));
    assert_eq!(out.writer.snapshot.size, 0);
    let mut handle = out.writer.handle.clone();
    promoter.release(DB, &mut handle, clock.now_ms()).unwrap();
    drop(old);
    drop(old_reg);

    // A different replacement node has no adopted local image. It must be able
    // to restore even when the published lsn-0 baseline is the empty image.
    let fresh_reg = writer(store, clock, tmp.path().join("writer-c"), "writer-c");
    let fresh = fresh_reg.get(D1, DB).unwrap();
    write(&fresh, "CREATE TABLE t(v INTEGER)").unwrap();
    write(&fresh, "INSERT INTO t VALUES (1)").unwrap();
    assert_eq!(read_count(&fresh), 1);
}

#[test]
fn takeover_preserves_an_adopted_lsn_zero_baseline() {
    let tmp = tempfile::tempdir().unwrap();
    let old_root = tmp.path().join("writer-a");
    // Start with a pre-persistence local database, then attach persistence so
    // the existing content is adopted as the manifest's snapshot at lsn 0.
    {
        let plain = EngineRegistry::new(old_root.clone());
        let e = plain.get(D1, DB).unwrap();
        write(&e, "CREATE TABLE t(v INTEGER)").unwrap();
        write(&e, "INSERT INTO t VALUES (42)").unwrap();
    }
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let old_reg = writer(store.clone(), clock.clone(), old_root, "writer-a");
    let old = old_reg.get(D1, DB).unwrap();
    assert_eq!(old.lease_epoch(), 1);
    let manifest = old_reg
        .persister_for(D1)
        .unwrap()
        .read_manifest_doc(DB)
        .unwrap()
        .unwrap();
    assert_eq!(manifest.lsn, 0);
    assert!(manifest.snapshot.is_some());

    let new_root = tmp.path().join("writer-b");
    let promoter = persister(store.clone(), clock.clone(), new_root.clone(), "takeover-b");
    let out = takeover_from_store(&promoter, DB, 1, &tmp.path().join("work-adopted")).unwrap();
    assert_eq!((out.writer.epoch, out.writer.lsn), (2, 0));
    let mut handle = out.writer.handle.clone();
    promoter.release(DB, &mut handle, clock.now_ms()).unwrap();
    drop(old);
    drop(old_reg);

    let new_reg = writer(store, clock, new_root, "writer-b");
    let new = new_reg.get(D1, DB).unwrap();
    assert_eq!(read_count(&new), 1);
    write(&new, "INSERT INTO t VALUES (43)").unwrap();
    assert_eq!(read_count(&new), 2);
}

#[test]
fn takeover_rerun_reads_an_empty_lsn_zero_baseline() {
    let tmp = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let old_reg = writer(
        store.clone(),
        clock.clone(),
        tmp.path().join("writer-a"),
        "writer-a",
    );
    let _old = old_reg.get(D1, DB).unwrap();

    let promoter = persister(store, clock, tmp.path().join("writer-b"), "takeover-b");
    let first = takeover_from_store(&promoter, DB, 1, &tmp.path().join("work-first")).unwrap();
    assert!(!first.writer.resumed);
    assert_eq!(first.writer.snapshot.size, 0);

    // The post-CAS manifest now points at the zero-byte baseline. A crash
    // rerun must be able to materialize that baseline before the promotion
    // resume check; zero is a valid empty image, not a truncated SQLite header.
    let second = takeover_from_store(&promoter, DB, 1, &tmp.path().join("work-second")).unwrap();
    assert!(second.writer.resumed);
    assert_eq!((second.writer.epoch, second.writer.lsn), (2, 0));
}

#[test]
fn takeover_rejects_a_corrupt_lsn_zero_chain_owner() {
    let tmp = tempfile::tempdir().unwrap();
    let mem = Arc::new(MemoryStore::new());
    let store: Arc<dyn ObjectStore> = mem.clone();
    let clock = Arc::new(TestClock::new(1_000_000));
    let reg = writer(
        store.clone(),
        clock.clone(),
        tmp.path().join("writer-a"),
        "writer-a",
    );
    let _e = reg.get(D1, DB).unwrap();
    let mut manifest = reg
        .persister_for(D1)
        .unwrap()
        .read_manifest_doc(DB)
        .unwrap()
        .unwrap();
    // Corruption must fail closed even when an earlier valid span would match:
    // chain ownership is the newest span, never any matching historical span.
    manifest.chain.push(EpochSpan {
        epoch: 99,
        first_lsn: 1,
    });
    mem.corrupt(
        &seg::manifest_key(D1, DB),
        serde_json::to_vec(&manifest).unwrap(),
    );

    let promoter = persister(store, clock, tmp.path().join("writer-b"), "takeover-b");
    let err = takeover_from_store(&promoter, DB, 1, &tmp.path().join("work-corrupt-chain"))
        .expect_err("a future chain span must not certify epoch 1 as the lsn-0 owner");
    assert!(
        matches!(
            err,
            TakeoverError::Persist(PersistError::InvalidGeneration(_))
        ),
        "{err:?}"
    );
}

#[test]
fn takeover_rejects_an_unadvanceable_expected_epoch_before_touching_the_store() {
    let tmp = tempfile::tempdir().unwrap();
    let mem = Arc::new(MemoryStore::new());
    let store: Arc<dyn ObjectStore> = mem.clone();
    let clock = Arc::new(TestClock::new(1_000_000));
    let promoter = persister(store, clock, tmp.path().join("writer-b"), "takeover-b");
    let err = of_sql::takeover::preflight(&promoter, DB, u64::MAX).unwrap_err();
    assert!(matches!(err, TakeoverError::EpochExhausted), "{err:?}");
    assert!(mem.keys().is_empty());
}

#[test]
fn takeover_with_a_stale_expected_epoch_is_refused_without_changes() {
    let tmp = tempfile::tempdir().unwrap();
    let mem = Arc::new(MemoryStore::new());
    let store: Arc<dyn ObjectStore> = mem.clone();
    let clock = Arc::new(TestClock::new(1_000_000));
    let reg = writer(
        store.clone(),
        clock.clone(),
        tmp.path().join("writer"),
        "writer-a",
    );
    let e = reg.get(D1, DB).unwrap();
    write(&e, "CREATE TABLE t(v INTEGER)").unwrap();

    let manifest_key = seg::manifest_key(D1, DB);
    let before_manifest = of_objstore::block_on_store(store.get(&manifest_key))
        .unwrap()
        .unwrap()
        .body;
    let before_keys = mem.keys();
    let promoter = persister(store, clock, tmp.path().join("writer-b"), "takeover-b");
    let err = takeover_from_store(&promoter, DB, 0, &tmp.path().join("work")).unwrap_err();
    assert!(
        matches!(
            err,
            TakeoverError::UnexpectedEpoch {
                expected: 0,
                actual: 1
            }
        ),
        "{err:?}"
    );
    assert_eq!(mem.keys(), before_keys);
    let after_manifest = of_objstore::block_on_store(promoter.store().get(&manifest_key))
        .unwrap()
        .unwrap()
        .body;
    assert_eq!(after_manifest, before_manifest);
    assert!(!tmp.path().join("writer-b").exists());
}

#[test]
fn takeover_resumes_local_adoption_after_a_crash_between_cas_and_install() {
    let tmp = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let reg = writer(
        store.clone(),
        clock.clone(),
        tmp.path().join("writer-a"),
        "writer-a",
    );
    let e = reg.get(D1, DB).unwrap();
    write(&e, "CREATE TABLE t(v INTEGER)").unwrap();
    write(&e, "INSERT INTO t VALUES (1)").unwrap();

    let promoter = persister(
        store,
        clock.clone(),
        tmp.path().join("writer-b"),
        "takeover-b",
    );
    let first = takeover_from_store(&promoter, DB, 1, &tmp.path().join("work-a")).unwrap();
    assert!(!first.writer.resumed);

    // Simulate the small crash window after the promotion CAS but before the
    // local writer image/sidecar became durable. The manifest and baseline
    // still describe exactly this takeover.
    std::fs::remove_file(&first.writer.db_file).unwrap();
    std::fs::remove_file(first.writer.db_file.with_file_name(".of-lsn")).unwrap();

    let second = takeover_from_store(&promoter, DB, 1, &tmp.path().join("work-b")).unwrap();
    assert!(second.writer.resumed);
    assert_eq!((second.writer.epoch, second.writer.lsn), (2, 2));
    assert!(second.writer.db_file.exists());
    let conn = rusqlite::Connection::open(&second.writer.db_file).unwrap();
    let count: i64 = conn
        .query_row("SELECT count(*) FROM t", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 1);
}

#[test]
fn takeover_resume_on_a_different_holder_fails_manifest_changed() {
    let tmp = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let reg = writer(
        store.clone(),
        clock.clone(),
        tmp.path().join("writer-a"),
        "writer-a",
    );
    let e = reg.get(D1, DB).unwrap();
    write(&e, "CREATE TABLE t(v INTEGER)").unwrap();
    write(&e, "INSERT INTO t VALUES (1)").unwrap();

    let first_persister = persister(
        store.clone(),
        clock.clone(),
        tmp.path().join("writer-b"),
        "takeover-b",
    );
    let first = takeover_from_store(&first_persister, DB, 1, &tmp.path().join("work-a")).unwrap();
    assert!(!first.writer.resumed);
    assert_eq!((first.writer.epoch, first.writer.lsn), (2, 2));

    // The control plane retried the same operation on another node after the
    // first node's ack was lost. The identical image and promotion marker are
    // not enough: the lease in the manifest belongs to takeover-b, so this is
    // not takeover-c's crash resume.
    let retry_persister = persister(store, clock, tmp.path().join("writer-c"), "takeover-c");
    let err = takeover_from_store(&retry_persister, DB, 1, &tmp.path().join("work-b"))
        .expect_err("a different holder must not resume another writer's takeover");
    assert!(
        matches!(
            err,
            TakeoverError::Persist(PersistError::ManifestChanged {
                expected_epoch: 1,
                expected_lsn: 2,
            })
        ),
        "{err:?}"
    );
    assert!(
        !tmp.path().join("work-b").exists(),
        "a foreign promotion holder must be rejected before materialization"
    );
}

#[test]
fn takeover_of_an_empty_promoted_epoch_still_advances_the_epoch() {
    let tmp = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let reg = writer(
        store.clone(),
        clock.clone(),
        tmp.path().join("writer-a"),
        "writer-a",
    );
    let e = reg.get(D1, DB).unwrap();
    write(&e, "CREATE TABLE t(v INTEGER)").unwrap();
    write(&e, "INSERT INTO t VALUES (1)").unwrap();

    let promoter = persister(store, clock, tmp.path().join("writer-b"), "takeover-b");
    let first = takeover_from_store(&promoter, DB, 1, &tmp.path().join("work-a")).unwrap();
    assert_eq!((first.writer.epoch, first.writer.lsn), (2, 2));

    // Epoch 2 has not committed yet, but it is still the current writer epoch.
    // A fresh takeover that names it must fence it with epoch 3; it must not be
    // mistaken for a resume of the earlier takeover merely because the baseline
    // bytes are unchanged.
    let second = takeover_from_store(&promoter, DB, 2, &tmp.path().join("work-b")).unwrap();
    assert!(!second.writer.resumed);
    assert_eq!((second.writer.epoch, second.writer.lsn), (3, 2));
    let manifest = promoter.read_manifest_doc(DB).unwrap().unwrap();
    assert_eq!((manifest.epoch, manifest.lsn), (3, 2));
}

async fn response_json(res: axum::response::Response) -> serde_json::Value {
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[test]
fn takeover_refuses_to_replace_an_image_while_a_local_writer_has_it_open() {
    let tmp = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let old_reg = writer(
        store.clone(),
        clock.clone(),
        tmp.path().join("writer-a"),
        "writer-a",
    );
    let old = old_reg.get(D1, DB).unwrap();
    write(&old, "CREATE TABLE t(v INTEGER)").unwrap();

    let new_root = tmp.path().join("writer-b");
    let pair = persister_pair(store, clock, new_root.clone(), "writer-b");
    let db_file = pair.d1.db_file_path(DB);
    let live = of_sql::engine::RusqliteEngine::open_file(&db_file, DB).unwrap();
    let err = takeover_from_store(
        &pair.d1,
        DB,
        1,
        &of_sql::takeover::default_work_parent(&new_root),
    )
    .expect_err("a live local writer must hold the takeover lock");
    assert!(matches!(err, TakeoverError::LockBusy), "{err:?}");
    drop(live);
}

#[test]
fn takeover_refuses_a_corrupt_object_without_touching_the_writer_root() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let old_root = tmp.path().join("writer-a");
    let new_root = tmp.path().join("writer-b");
    let old_reg = writer(store.clone(), clock.clone(), old_root.clone(), "writer-a");
    let old = old_reg.get(D1, DB).unwrap();
    write(&old, "CREATE TABLE t(v INTEGER)").unwrap();
    write(&old, "INSERT INTO t VALUES (1)").unwrap();

    let segment_key = store
        .keys()
        .into_iter()
        .find(|k| k.starts_with(&format!("db/{DB}/")) && k.ends_with(".seg"))
        .expect("published segment");
    store.corrupt(&segment_key, b"corrupt segment".to_vec());

    let new_pair = persister_pair(store.clone(), clock.clone(), new_root.clone(), "writer-b");
    let before_keys = store.len();
    let err = takeover_from_store(
        &new_pair.d1,
        DB,
        1,
        &of_sql::takeover::default_work_parent(&new_root),
    )
    .expect_err("corrupt committed object must fail closed");
    assert!(
        matches!(err, TakeoverError::Materialize(FollowerError::Corrupt(_))),
        "{err:?}"
    );
    let db_file = of_sql::paths::derive_db_file(&new_root, DB).unwrap();
    assert!(!db_file.exists());
    assert!(!db_file.parent().unwrap().join(".of-lsn").exists());
    assert_eq!(store.len(), before_keys, "no partial objects published");
    let m = new_pair
        .d1
        .read_manifest_doc(DB)
        .unwrap()
        .expect("manifest");
    assert_eq!((m.epoch, m.lsn), (1, 2));
}

#[tokio::test]
async fn takeover_http_requires_auth_and_returns_epoch_lsn() {
    use tower::ServiceExt;

    let tmp = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let old_reg = writer(
        store.clone(),
        clock.clone(),
        tmp.path().join("writer-a"),
        "writer-a",
    );
    let old = old_reg.get(D1, DB).unwrap();
    write(&old, "CREATE TABLE t(v INTEGER)").unwrap();
    write(&old, "INSERT INTO t VALUES (1)").unwrap();

    let new_root = tmp.path().join("writer-b");
    let pair = persister_pair(store.clone(), clock.clone(), new_root.clone(), "takeover-b");
    let registry = Arc::new(EngineRegistry::new(new_root.clone()).with_persisters(pair));
    let mut app_state = of_sql::wire::AppState::new(new_root.clone(), [7u8; 32]);
    app_state.registry = registry.clone();
    let auth = of_sql::service::ServiceAuth::new(b"test-secret".to_vec());
    let app = of_sql::takeover_http::router(app_state, auth.clone(), new_root.clone(), None);
    let path = format!("/internal/dbs/{DB}/takeover");
    let body = br#"{"expectedEpoch":1}"#.to_vec();

    let req = axum::http::Request::builder()
        .method("POST")
        .uri(&path)
        .header("content-type", "application/json")
        .body(axum::body::Body::from(body.clone()))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), axum::http::StatusCode::UNAUTHORIZED);

    let sig = auth.sign("POST", &path, &body, Some(0), Some(0));
    let req = axum::http::Request::builder()
        .method("POST")
        .uri(&path)
        .header("content-type", "application/json")
        .header(of_sql::service::AUTH_HEADER, sig)
        .header(of_sql::wire::EPOCH_HEADER, "0")
        .header(of_sql::wire::SEQ_HEADER, "0")
        .body(axum::body::Body::from(body))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), axum::http::StatusCode::ACCEPTED);
    let accepted = response_json(res).await;
    let takeover_id = accepted["takeoverId"].as_str().unwrap();
    let poll_path = format!("{path}/{takeover_id}");

    let mut outcome = serde_json::Value::Null;
    for _ in 0..100 {
        let sig = auth.sign("GET", &poll_path, b"", Some(0), Some(0));
        let req = axum::http::Request::builder()
            .method("GET")
            .uri(&poll_path)
            .header(of_sql::service::AUTH_HEADER, sig)
            .header(of_sql::wire::EPOCH_HEADER, "0")
            .header(of_sql::wire::SEQ_HEADER, "0")
            .body(axum::body::Body::empty())
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), axum::http::StatusCode::OK);
        let status = response_json(res).await;
        if status["status"] == "done" {
            outcome = status["outcome"].clone();
            break;
        }
        if status["status"] == "failed" {
            panic!("takeover job failed: {status}");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(outcome["epoch"], 2, "job did not finish: {outcome}");
    assert_eq!(outcome["lsn"], 2);

    // The online takeover keeps the writer lease held by this service. A
    // restarted old writer therefore fails closed even before B's first open.
    drop(old);
    drop(old_reg);
    let restarted_a = writer(store, clock, tmp.path().join("writer-a"), "writer-a");
    let err = match restarted_a.get(D1, DB) {
        Ok(_) => panic!("restarted old writer must not serve"),
        Err(err) => err,
    };
    assert!(matches!(err, EngineError::Unavailable(_)), "{err:?}");

    let new = registry.get(D1, DB).unwrap();
    assert_eq!(new.lease_epoch(), 2);
    assert_eq!(read_count(&new), 1);
    write(&new, "INSERT INTO t VALUES (2)").unwrap();
    assert_eq!(read_count(&new), 2);
}

#[tokio::test]
async fn takeover_http_stale_epoch_is_refused_without_evicting_the_writer() {
    use tower::ServiceExt;

    let tmp = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let old_reg = writer(
        store.clone(),
        clock.clone(),
        tmp.path().join("writer-a"),
        "writer-a",
    );
    let old = old_reg.get(D1, DB).unwrap();
    write(&old, "CREATE TABLE t(v INTEGER)").unwrap();
    write(&old, "INSERT INTO t VALUES (1)").unwrap();
    drop(old);
    drop(old_reg);

    let new_root = tmp.path().join("writer-b");
    let pair = persister_pair(store, clock, new_root.clone(), "writer-b");
    let first = takeover_from_store(
        &pair.d1,
        DB,
        1,
        &of_sql::takeover::default_work_parent(&new_root),
    )
    .unwrap();
    assert_eq!(first.writer.epoch, 2);
    let registry = Arc::new(EngineRegistry::new(new_root.clone()).with_persisters(pair));
    let serving = registry.get(D1, DB).unwrap();
    assert_eq!(serving.lease_epoch(), 2);
    // A committed write moves the head beyond the pre-promotion lsn, so
    // expected epoch 1 is unambiguously stale rather than a takeover rerun.
    write(&serving, "INSERT INTO t VALUES (2)").unwrap();
    let original = Arc::downgrade(&serving);
    drop(serving);

    let mut app_state = of_sql::wire::AppState::new(new_root.clone(), [8u8; 32]);
    app_state.registry = registry.clone();
    let auth = of_sql::service::ServiceAuth::new(b"test-secret".to_vec());
    let app = of_sql::takeover_http::router(app_state, auth.clone(), new_root, None);
    let path = format!("/internal/dbs/{DB}/takeover");
    let body = br#"{"expectedEpoch":1}"#.to_vec();
    let sig = auth.sign("POST", &path, &body, Some(0), Some(0));
    let req = axum::http::Request::builder()
        .method("POST")
        .uri(&path)
        .header("content-type", "application/json")
        .header(of_sql::service::AUTH_HEADER, sig)
        .header(of_sql::wire::EPOCH_HEADER, "0")
        .header(of_sql::wire::SEQ_HEADER, "0")
        .body(axum::body::Body::from(body))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), axum::http::StatusCode::ACCEPTED);
    let accepted = response_json(res).await;
    let poll_path = format!("{path}/{}", accepted["takeoverId"].as_str().unwrap());

    let mut failed = serde_json::Value::Null;
    for _ in 0..100 {
        let sig = auth.sign("GET", &poll_path, b"", Some(0), Some(0));
        let req = axum::http::Request::builder()
            .method("GET")
            .uri(&poll_path)
            .header(of_sql::service::AUTH_HEADER, sig)
            .header(of_sql::wire::EPOCH_HEADER, "0")
            .header(of_sql::wire::SEQ_HEADER, "0")
            .body(axum::body::Body::empty())
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        let status = response_json(res).await;
        if status["status"] == "failed" {
            failed = status;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        failed["error"]
            .as_str()
            .is_some_and(|e| e.contains("expected epoch 1")),
        "stale takeover did not fail: {failed}"
    );

    // Preflight happens before the registry gate/eviction, so the already
    // serving writer is neither lease-released nor force-fenced by the bad op.
    let original = original.upgrade().expect("writer was evicted");
    let again = registry.get(D1, DB).unwrap();
    assert!(Arc::ptr_eq(&original, &again));
    write(&again, "INSERT INTO t VALUES (3)").unwrap();
    assert_eq!(read_count(&again), 3);
}

#[tokio::test]
async fn failed_online_takeover_keeps_the_database_serving() {
    use tower::ServiceExt;

    let tmp = tempfile::tempdir().unwrap();
    let mem = Arc::new(MemoryStore::new());
    let store: Arc<dyn ObjectStore> = mem.clone();
    let clock = Arc::new(TestClock::new(1_000_000));
    let root = tmp.path().join("writer");
    let pair = persister_pair(store, clock.clone(), root.clone(), "writer-a");
    let registry = Arc::new(EngineRegistry::new(root.clone()).with_persisters(pair));
    let serving = registry.get(D1, DB).unwrap();
    write(&serving, "CREATE TABLE t(v INTEGER)").unwrap();
    write(&serving, "INSERT INTO t VALUES (1)").unwrap();

    let segment_key = mem
        .keys()
        .into_iter()
        .find(|k| k.starts_with(&format!("db/{DB}/")) && k.ends_with(".seg"))
        .expect("published segment");
    mem.corrupt(&segment_key, b"corrupt segment".to_vec());
    // No request Arc remains, but the registry still holds the serving writer,
    // so the endpoint takes the online eviction path before materialization.
    drop(serving);

    let mut app_state = of_sql::wire::AppState::new(root.clone(), [9u8; 32]);
    app_state.registry = registry.clone();
    let auth = of_sql::service::ServiceAuth::new(b"test-secret".to_vec());
    let app = of_sql::takeover_http::router(app_state, auth.clone(), root, None);
    let path = format!("/internal/dbs/{DB}/takeover");
    let body = br#"{"expectedEpoch":1}"#.to_vec();
    let sig = auth.sign("POST", &path, &body, Some(0), Some(0));
    let req = axum::http::Request::builder()
        .method("POST")
        .uri(&path)
        .header("content-type", "application/json")
        .header(of_sql::service::AUTH_HEADER, sig)
        .header(of_sql::wire::EPOCH_HEADER, "0")
        .header(of_sql::wire::SEQ_HEADER, "0")
        .body(axum::body::Body::from(body))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), axum::http::StatusCode::ACCEPTED);
    let accepted = response_json(res).await;
    let poll_path = format!("{path}/{}", accepted["takeoverId"].as_str().unwrap());

    let mut failed = serde_json::Value::Null;
    for _ in 0..100 {
        let sig = auth.sign("GET", &poll_path, b"", Some(0), Some(0));
        let req = axum::http::Request::builder()
            .method("GET")
            .uri(&poll_path)
            .header(of_sql::service::AUTH_HEADER, sig)
            .header(of_sql::wire::EPOCH_HEADER, "0")
            .header(of_sql::wire::SEQ_HEADER, "0")
            .body(axum::body::Body::empty())
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        let status = response_json(res).await;
        if status["status"] == "failed" {
            failed = status;
            break;
        }
        if status["status"] == "done" {
            panic!("corrupt object must not promote: {status}");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        failed["error"]
            .as_str()
            .is_some_and(|e| e.contains("corrupt")),
        "corrupt object did not fail the job: {failed}"
    );

    // Materialization failed before the old lease release or promotion CAS.
    // Once the short job guard unwinds, the same writer root cold-opens and
    // accepts writes again.
    let reopened = {
        let mut opened = None;
        let mut last_error = None;
        for _ in 0..100 {
            match registry.get(D1, DB) {
                Ok(engine) => {
                    opened = Some(engine);
                    break;
                }
                Err(err) => {
                    last_error = Some(format!("{err:?}"));
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
        }
        opened.unwrap_or_else(|| {
            panic!("database did not serve again after failed takeover: {last_error:?}")
        })
    };
    assert_eq!(reopened.lease_epoch(), 1);
    assert_eq!(read_count(&reopened), 1);
    write(&reopened, "INSERT INTO t VALUES (2)").unwrap();
    assert_eq!(read_count(&reopened), 2);

    let manifest = registry
        .persister_for(D1)
        .unwrap()
        .read_manifest_doc(DB)
        .unwrap()
        .expect("manifest");
    assert_eq!((manifest.epoch, manifest.lsn), (1, 3));
    assert!(manifest.expires_at_ms > clock.now_ms());
}
