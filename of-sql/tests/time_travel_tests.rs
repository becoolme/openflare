//! Offline Time Travel: timeline indexing, restore by time/bookmark, dry run, writer lock and
//! retention-window GC.

use of_objstore::{MemoryStore, ObjectStore, StoreError};
use of_sql::bookmark::BookmarkSigner;
use of_sql::clock::{Clock, TestClock};
use of_sql::engine::{EngineRegistry, PersisterPair, ResultsFormat, SqlStmt, TxnCtx};
use of_sql::paths::queue_root_for;
use of_sql::paths::ResourceKind::D1;
use of_sql::persist::{
    epoch_for_lsn, EpochSpan, Manifest, PersistConfig, PersistError, Persister, SnapshotMeta,
};
use of_sql::seg;
use of_sql::time_travel::{restore, TimeTravelError};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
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

fn write(e: &of_sql::engine::RusqliteEngine, sql: &str) {
    e.query_batch_sync(&[stmt(sql)], &ctx(), ResultsFormat::ArrayOfObjects)
        .unwrap();
}

fn cfg(checkpoint_every_commits: u64) -> PersistConfig {
    PersistConfig {
        lease_ms: 10_000,
        clock_skew_margin_ms: 500,
        holder: "writer".into(),
        checkpoint_every_commits,
        retention_ms: 60_000,
        snapshot_max_bytes: 1 << 30,
    }
}

fn persister(
    store: Arc<dyn ObjectStore>,
    clock: Arc<TestClock>,
    root: PathBuf,
    checkpoint_every_commits: u64,
) -> Arc<Persister> {
    Arc::new(Persister::new(
        store,
        cfg(checkpoint_every_commits),
        clock,
        root,
        D1,
    ))
}

fn registry(root: PathBuf, p: Arc<Persister>) -> EngineRegistry {
    let queue = Arc::new(Persister::new(
        p.store().clone(),
        p.config().clone(),
        p.clock().clone(),
        queue_root_for(&root),
        of_sql::paths::ResourceKind::Queue,
    ));
    let k2 = Arc::new(Persister::new(
        p.store().clone(),
        p.config().clone(),
        p.clock().clone(),
        of_sql::paths::k2_root_for(&root),
        of_sql::paths::ResourceKind::K2,
    ));
    EngineRegistry::new(root).with_persisters(PersisterPair { d1: p, queue, k2 })
}

fn row_count(path: &std::path::Path) -> i64 {
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.query_row("SELECT count(*) FROM t", [], |r| r.get(0))
        .unwrap()
}



/// Object-store wrapper that fails timeline chunk uploads while `fail` is set
/// and counts every attempt. Segment and manifest writes use the real backend,
/// isolating the commit-ack tax described by the timeline retry regression.
struct TimelineFailStore {
    inner: Arc<MemoryStore>,
    fail: Arc<AtomicBool>,
    timeline_puts: Arc<AtomicUsize>,
    delay: Option<Duration>,
}

#[async_trait::async_trait]
impl ObjectStore for TimelineFailStore {
    async fn get(&self, key: &str) -> Result<Option<of_objstore::StoredObject>, StoreError> {
        self.inner.get(key).await
    }
    async fn head(&self, key: &str) -> Result<Option<of_objstore::ObjectMeta>, StoreError> {
        self.inner.head(key).await
    }
    async fn put_if_none_match(&self, key: &str, body: &[u8]) -> Result<String, StoreError> {
        self.inner.put_if_none_match(key, body).await
    }
    async fn put_if_match(
        &self,
        key: &str,
        expected: &str,
        body: &[u8],
    ) -> Result<String, StoreError> {
        self.inner.put_if_match(key, expected, body).await
    }
    async fn put(&self, key: &str, body: &[u8]) -> Result<String, StoreError> {
        if key.contains("/timeline/") {
            self.timeline_puts.fetch_add(1, Ordering::SeqCst);
            if let Some(delay) = self.delay {
                tokio::time::sleep(delay).await;
            }
            if self.fail.load(Ordering::SeqCst) {
                return Err(StoreError::unavailable(
                    true,
                    "injected timeline upload failure",
                ));
            }
        }
        self.inner.put(key, body).await
    }
    async fn list(&self, prefix: &str) -> Result<of_objstore::ListPage, StoreError> {
        self.inner.list(prefix).await
    }
    async fn delete(&self, key: &str) -> Result<(), StoreError> {
        self.inner.delete(key).await
    }
    async fn put_file(
        &self,
        key: &str,
        src: &std::path::Path,
        if_none_match: bool,
    ) -> Result<of_objstore::FilePutOutcome, StoreError> {
        self.inner.put_file(key, src, if_none_match).await
    }
}

#[test]
fn timeline_upload_respects_the_caller_deadline() {
    let tmp = tempfile::tempdir().unwrap();
    let mem = Arc::new(MemoryStore::new());
    let timeline_puts = Arc::new(AtomicUsize::new(0));
    let probe = Arc::new(TimelineFailStore {
        inner: mem,
        fail: Arc::new(AtomicBool::new(false)),
        timeline_puts,
        delay: Some(Duration::from_secs(5)),
    });
    let store: Arc<dyn ObjectStore> = probe;
    let clock = Arc::new(TestClock::new(1_000_000));
    let root = tmp.path().join("writer");
    let p = persister(store, clock, root, 0);
    let entries = vec![of_sql::timeline::TimelineEntry {
        lsn: 1,
        epoch: 1,
        committed_at_ms: 1_000_000,
    }];

    let started = Instant::now();
    let err = p
        .upload_timeline_until(
            DB,
            &entries,
            Some(started + Duration::from_millis(100)),
        )
        .unwrap_err();
    assert!(of_sql::persist::is_deadline(&err), "{err:?}");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "deadline did not cut the timeline upload"
    );
}

#[test]
fn failed_timeline_flush_backs_off_instead_of_taxing_every_commit() {
    let tmp = tempfile::tempdir().unwrap();
    let mem = Arc::new(MemoryStore::new());
    let fail = Arc::new(AtomicBool::new(true));
    let timeline_puts = Arc::new(AtomicUsize::new(0));
    let probe = Arc::new(TimelineFailStore {
        inner: mem,
        fail: fail.clone(),
        timeline_puts: timeline_puts.clone(),
        delay: None,
    });
    let store: Arc<dyn ObjectStore> = probe;
    let clock = Arc::new(TestClock::new(1_000_000));
    let root = tmp.path().join("writer");
    let p = persister(store, clock.clone(), root.clone(), 0);
    let reg = registry(root, p.clone());
    let e = reg.get(D1, DB).unwrap();

    write(&e, "CREATE TABLE t(v INTEGER)");
    for i in 0..15 {
        write(&e, &format!("INSERT INTO t VALUES ({i})"));
    }
    assert_eq!(e.commit_lsn(), 16);
    assert_eq!(
        timeline_puts.load(Ordering::SeqCst),
        1,
        "the threshold crossing should make exactly one flush attempt"
    );

    // First failure backs off for four commit lsn values: 17, 18 and 19 do
    // not retry; 20 does.
    for i in 15..18 {
        write(&e, &format!("INSERT INTO t VALUES ({i})"));
    }
    assert_eq!(e.commit_lsn(), 19);
    assert_eq!(timeline_puts.load(Ordering::SeqCst), 1);
    write(&e, "INSERT INTO t VALUES (18)");
    assert_eq!(e.commit_lsn(), 20);
    assert_eq!(timeline_puts.load(Ordering::SeqCst), 2);

    // The second failure backs off exponentially (eight commits). Once the
    // store recovers, that single scheduled retry uploads the retained entries.
    fail.store(false, Ordering::SeqCst);
    for i in 19..26 {
        write(&e, &format!("INSERT INTO t VALUES ({i})"));
    }
    assert_eq!(e.commit_lsn(), 27);
    assert_eq!(timeline_puts.load(Ordering::SeqCst), 2);
    write(&e, "INSERT INTO t VALUES (26)");
    assert_eq!(e.commit_lsn(), 28);
    assert_eq!(timeline_puts.load(Ordering::SeqCst), 3);
    let timeline = p.read_timeline(DB).unwrap();
    assert_eq!(timeline.latest().map(|entry| entry.lsn), Some(28));
}

#[test]
fn engine_eviction_flushes_the_buffered_timeline_tail() {
    let tmp = tempfile::tempdir().unwrap();
    let mem = Arc::new(MemoryStore::new());
    let fail = Arc::new(AtomicBool::new(false));
    let timeline_puts = Arc::new(AtomicUsize::new(0));
    let probe = Arc::new(TimelineFailStore {
        inner: mem,
        fail,
        timeline_puts: timeline_puts.clone(),
        delay: None,
    });
    let store: Arc<dyn ObjectStore> = probe;
    let clock = Arc::new(TestClock::new(1_000_000));
    let root = tmp.path().join("writer");
    let p = persister(store, clock.clone(), root.clone(), 0);
    let reg = registry(root, p).with_max_open_engines(1);
    let other_db = "bcdefghijklmnopqrstuvwxyza";

    // One commit is below the periodic sixteen-commit flush threshold. When
    // capacity pressure evicts the now-idle engine, the tail must still be
    // uploaded before the SQLite connection and lock fd are closed.
    let first = reg.get(D1, DB).unwrap();
    write(&first, "CREATE TABLE t(v INTEGER)");
    assert_eq!(timeline_puts.load(Ordering::SeqCst), 0);
    drop(first);

    let _second = reg.get(D1, other_db).unwrap();
    assert_eq!(
        timeline_puts.load(Ordering::SeqCst),
        1,
        "idle engine eviction must not silently drop the in-memory timeline tail"
    );
}

#[test]
fn lease_release_forces_one_final_timeline_flush_despite_backoff() {
    let tmp = tempfile::tempdir().unwrap();
    let mem = Arc::new(MemoryStore::new());
    let fail = Arc::new(AtomicBool::new(true));
    let timeline_puts = Arc::new(AtomicUsize::new(0));
    let probe = Arc::new(TimelineFailStore {
        inner: mem,
        fail,
        timeline_puts: timeline_puts.clone(),
        delay: None,
    });
    let store: Arc<dyn ObjectStore> = probe;
    let clock = Arc::new(TestClock::new(1_000_000));
    let root = tmp.path().join("writer");
    let p = persister(store, clock.clone(), root.clone(), 0);
    let reg = registry(root, p);
    let e = reg.get(D1, DB).unwrap();

    write(&e, "CREATE TABLE t(v INTEGER)");
    for i in 0..15 {
        write(&e, &format!("INSERT INTO t VALUES ({i})"));
    }
    assert_eq!(e.commit_lsn(), 16);
    assert_eq!(timeline_puts.load(Ordering::SeqCst), 1);

    // The failed threshold flush is backed off on the commit path, but lease
    // release is the last chance for the in-memory tail: it must still make
    // one bounded final attempt instead of silently discarding every entry.
    e.release_lease();
    assert_eq!(timeline_puts.load(Ordering::SeqCst), 2);
}

#[test]
fn timeline_is_flushed_every_sixteen_commits() {
    let tmp = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let root = tmp.path().join("writer");
    let p = persister(store.clone(), clock.clone(), root.clone(), 0);
    let reg = registry(root, p.clone());
    let e = reg.get(D1, DB).unwrap();
    write(&e, "CREATE TABLE t(v INTEGER)");
    for i in 0..16 {
        clock.advance(10);
        write(&e, &format!("INSERT INTO t VALUES ({i})"));
    }
    let timeline = p.read_timeline(DB).unwrap();
    assert!(
        timeline.len() >= 16,
        "timeline should be flushed independently of checkpoints, got {}",
        timeline.len()
    );
    let first = timeline.oldest().unwrap();
    let last = timeline.latest().unwrap();
    assert!(first.committed_at_ms <= last.committed_at_ms);
    // 17 commits were made; the 17th is still in the unflushed buffer.
    assert_eq!(last.lsn + 1, e.commit_lsn());
}

#[test]
fn restores_to_a_time_then_continues_with_a_new_lsn() {
    let tmp = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let root = tmp.path().join("writer");
    let p = persister(store.clone(), clock.clone(), root.clone(), 0);
    let reg = registry(root.clone(), p.clone());
    let e = reg.get(D1, DB).unwrap();
    clock.advance(10);
    write(&e, "CREATE TABLE t(v INTEGER)");
    clock.advance(10);
    write(&e, "INSERT INTO t VALUES (1)");
    clock.advance(10);
    write(&e, "INSERT INTO t VALUES (2)");
    let target = clock.now_ms();
    clock.advance(10);
    write(&e, "INSERT INTO t VALUES (3)");
    clock.advance(10);
    write(&e, "INSERT INTO t VALUES (4)");
    let head = e.commit_lsn();
    let old_epoch = e.lease_epoch();
    e.release_lease();
    drop(e);
    drop(reg);

    let signer = BookmarkSigner::new([5u8; 32]);
    let outcome = restore(&p, DB, Some(target), None, Some(&signer), false).unwrap();
    assert!(!outcome.lease_release_pending);
    assert_eq!(outcome.lease_release_expires_at_ms, None);
    assert_eq!(outcome.resolved_lsn, 3, "target resolves before INSERT 3");
    // The first publish writes the post-init empty image as snap-0, so replay starts there.
    assert_eq!(outcome.snapshot_lsn, Some(0));
    assert_eq!(outcome.segments_replayed, 3);
    assert_eq!(outcome.previous_lsn, head);
    assert_eq!(outcome.new_lsn, head + 1);
    assert_eq!(outcome.previous_epoch, old_epoch);
    assert_eq!(
        outcome.previous_bookmark.as_deref(),
        Some(signer.sign(DB, old_epoch, head).as_str())
    );

    let db_file = p.db_file_path(DB);
    assert_eq!(row_count(&db_file), 2, "restored image has INSERT 1 and 2");

    // The next writer claims the published epoch at new_lsn and commits at new_lsn + 1.
    let reg2 = registry(root, p.clone());
    let e2 = reg2.get(D1, DB).unwrap();
    assert_eq!(e2.commit_lsn(), head + 1);
    // Time Travel claimed epoch+1 (published there); restarting the writer takes epoch+2.
    assert_eq!(e2.lease_epoch(), old_epoch + 2);
    write(&e2, "INSERT INTO t VALUES (99)");
    assert_eq!(e2.commit_lsn(), head + 2);
    let conn = rusqlite::Connection::open(&db_file).unwrap();
    let n: i64 = conn
        .query_row("SELECT count(*) FROM t", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 3);
    drop(conn);

    // The restored point is a first-class bookmark: restoring it again selects the snapshot
    // published at new_lsn and does not roll anything back.
    e2.release_lease();
    drop(e2);
    drop(reg2);
    let new_bm = outcome.new_bookmark.expect("signer configured");
    let again = restore(&p, DB, None, Some(&new_bm), Some(&signer), false).unwrap();
    assert_eq!(again.resolved_lsn, head + 1);
    assert_eq!(again.new_lsn, head + 3); // head+1 restore, head+2 the later INSERT, +1 for this restore
    assert_eq!(row_count(&p.db_file_path(DB)), 2);
}

#[test]
fn restores_a_signed_bookmark() {
    let tmp = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let root = tmp.path().join("writer");
    let p = persister(store.clone(), clock.clone(), root.clone(), 0);
    let reg = registry(root, p.clone());
    let e = reg.get(D1, DB).unwrap();
    write(&e, "CREATE TABLE t(v INTEGER)");
    write(&e, "INSERT INTO t VALUES (1)");
    let epoch = e.lease_epoch();
    let lsn = e.commit_lsn();
    let signer = BookmarkSigner::new([6u8; 32]);
    let bm = signer.sign(DB, epoch, lsn);
    write(&e, "INSERT INTO t VALUES (2)");
    e.release_lease();
    drop(e);
    drop(reg);

    let outcome = restore(&p, DB, None, Some(&bm), Some(&signer), false).unwrap();
    assert_eq!(outcome.resolved_lsn, lsn);
    assert_eq!(outcome.resolved_epoch, epoch);
    assert_eq!(row_count(&p.db_file_path(DB)), 1);

    // A forged bookmark is rejected.
    let err = restore(&p, DB, None, Some("0-0-0"), Some(&signer), false).unwrap_err();
    assert!(matches!(err, TimeTravelError::Bookmark));
}

#[test]
fn dry_run_does_not_publish_or_rewrite() {
    let tmp = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let root = tmp.path().join("writer");
    let p = persister(store.clone(), clock.clone(), root.clone(), 0);
    let reg = registry(root, p.clone());
    let e = reg.get(D1, DB).unwrap();
    write(&e, "CREATE TABLE t(v INTEGER)");
    clock.advance(10);
    write(&e, "INSERT INTO t VALUES (1)");
    let target = clock.now_ms();
    clock.advance(10);
    write(&e, "INSERT INTO t VALUES (2)");
    let head = e.commit_lsn();
    e.release_lease();
    drop(e);
    drop(reg);

    let before = p.read_manifest_doc(DB).unwrap().unwrap();
    let outcome = restore(&p, DB, Some(target), None, None, true).unwrap();
    assert!(outcome.dry_run);
    assert_eq!(outcome.new_lsn, head);
    let after = p.read_manifest_doc(DB).unwrap().unwrap();
    assert_eq!(after.lsn, before.lsn);
    assert_eq!(after.epoch, before.epoch);
    assert_eq!(row_count(&p.db_file_path(DB)), 2);
}

#[test]
fn refuses_to_run_while_the_writer_lock_is_held() {
    let tmp = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let root = tmp.path().join("writer");
    let p = persister(store.clone(), clock.clone(), root.clone(), 0);
    let reg = registry(root, p.clone());
    let e = reg.get(D1, DB).unwrap();
    write(&e, "CREATE TABLE t(v INTEGER)");

    let err = restore(&p, DB, Some(clock.now_ms()), None, None, false).unwrap_err();
    assert!(matches!(err, TimeTravelError::LockBusy), "{err:?}");
}

#[test]
fn gc_keeps_the_time_travel_window_and_one_baseline() {
    let tmp = tempfile::tempdir().unwrap();
    let store: Arc<MemoryStore> = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let root = tmp.path().join("writer");
    let p = Arc::new(
        Persister::new(
            store.clone() as Arc<dyn ObjectStore>,
            cfg(1),
            clock.clone(),
            root.clone(),
            D1,
        )
        .with_time_travel_retention(500),
    );
    let reg = registry(root, p.clone());
    let e = reg.get(D1, DB).unwrap();
    write(&e, "CREATE TABLE t(v INTEGER)"); // lsn 1, snapshot 1 at t0
    clock.advance(200);
    write(&e, "INSERT INTO t VALUES (1)"); // lsn 2, snapshot 2 at t0+200
    clock.advance(600);
    write(&e, "INSERT INTO t VALUES (2)"); // lsn 3, snapshot 3 at t0+800
    let head = e.commit_lsn();
    e.release_lease();
    drop(e);
    drop(reg);

    let chain = p.read_manifest_doc(DB).unwrap().unwrap().chain;
    p.gc_orphans(DB, head, &chain, head);
    // Window = now-500: keeps snapshot 2 (baseline, older than cutoff) and snapshot 3; deletes 1.
    assert!(store_get(&store, &seg::snap_key(D1, DB, 1, 2)).is_some());
    assert!(store_get(&store, &seg::snap_key(D1, DB, 1, 3)).is_some());
    assert!(store_get(&store, &seg::snap_key(D1, DB, 1, 1)).is_none());
    // Segments above the baseline (lsn 2) remain available for replay.
    assert!(store_get(&store, &seg::seg_key(D1, DB, 1, 3)).is_some());
    assert!(store_get(&store, &seg::seg_key(D1, DB, 1, 2)).is_none());
}

fn store_get(store: &Arc<MemoryStore>, key: &str) -> Option<Vec<u8>> {
    of_objstore::block_on_store(store.get(key))
        .unwrap()
        .map(|o| o.body)
}

/// Online restore flow: the writer stays up, the registry gate quiesces the database, the
/// restore library rebuilds underneath, and the next `get` cold-opens at the restored epoch.
#[test]
fn online_restore_via_registry_gate() {
    let tmp = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let root = tmp.path().join("writer");
    let p = persister(store.clone(), clock.clone(), root.clone(), 0);
    let reg = registry(root, p.clone());
    let e = reg.get(D1, DB).unwrap();
    write(&e, "CREATE TABLE t(v INTEGER)");
    clock.advance(10);
    write(&e, "INSERT INTO t VALUES (1)");
    let t_after_first = clock.now_ms();
    clock.advance(10);
    write(&e, "INSERT INTO t VALUES (2)");

    // Begin: evicts the engine, gates the key.
    let evicted = reg
        .begin_time_travel(D1, DB)
        .unwrap()
        .expect("engine was open");
    // While gated, reads and writes fail closed as retryable.
    match reg.get(D1, DB) {
        Err(of_sql::engine::EngineError::Unavailable(m)) => {
            assert!(m.contains("time travel"), "unexpected message: {m}")
        }
        other => panic!(
            "gated get must fail closed, got {}",
            match other {
                Ok(_) => "Ok(engine)".to_string(),
                Err(e) => format!("Err({e})"),
            }
        ),
    }
    // A second begin fails (one restore at a time).
    assert!(reg.begin_time_travel(D1, DB).is_err());

    // Quiesce: flush tail, release the lease, fence; in-flight Arcs drain (the test's own
    // handle stands in for one) and the last drop closes the flock.
    evicted.release_lease();
    drop(e);
    drop(evicted);

    // Restore to just after the first insert, in-process like the endpoint does.
    let outcome = restore(&p, DB, Some(t_after_first), None, None, false).unwrap();
    assert!(outcome.new_lsn > outcome.previous_lsn || outcome.new_epoch > outcome.previous_epoch);
    reg.end_time_travel(D1, DB);

    // Reopen at the restored state: the second insert is gone, writes resume.
    let e = reg.get(D1, DB).unwrap();
    assert_eq!(
        row_count(&of_sql::persist::Persister::db_file_path(&p, DB)),
        1
    );
    write(&e, "INSERT INTO t VALUES (3)");
    assert_eq!(
        row_count(&of_sql::persist::Persister::db_file_path(&p, DB)),
        2
    );
}

/// Dry runs skip the flock: they resolve against a live writer without disturbing it.
#[test]
fn dry_run_does_not_need_writer_stopped() {
    let tmp = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let root = tmp.path().join("writer");
    let p = persister(store.clone(), clock.clone(), root.clone(), 0);
    let reg = registry(root, p.clone());
    let e = reg.get(D1, DB).unwrap();
    write(&e, "CREATE TABLE t(v INTEGER)");
    // Sixteen commits trigger the natural timeline flush while the writer stays live.
    for i in 0..16 {
        clock.advance(10);
        write(&e, &format!("INSERT INTO t VALUES ({i})"));
    }
    let target = clock.now_ms();
    // The engine is still open (flock held): a real restore would fail closed...
    assert!(matches!(
        restore(&p, DB, Some(target), None, None, false),
        Err(TimeTravelError::LockBusy) | Err(TimeTravelError::LeaseActive(_))
    ));
    // ...but a dry run resolves fine without touching the writer.
    let outcome = restore(&p, DB, Some(target), None, None, true).unwrap();
    assert!(outcome.dry_run);
    assert!(outcome.resolved_lsn > 0);
}

fn rows(path: &std::path::Path) -> Vec<i64> {
    let conn = rusqlite::Connection::open(path).unwrap();
    let mut st = conn.prepare("SELECT v FROM t ORDER BY v").unwrap();
    st.query_map([], |r| r.get::<_, i64>(0))
        .unwrap()
        .map(|r| r.unwrap())
        .collect()
}

/// A timeline with the shape issue #315 isolates:
///
/// ```text
/// lsn 1..6   original writes, checkpoints at 2/4/6
/// lsn 7      time-travel republish of lsn 3 (snapshot only; no segment 7)
/// lsn 8      post-republish write -- the restore target, before the next checkpoint
/// lsn 9      next checkpoint, so the manifest baseline is beyond the target
/// ```
///
/// Restoring lsn 8 after the lsn-9 checkpoint must therefore find the lsn-7
/// republish snapshot through its metadata sidecar and replay only segment 8.
struct RepublishWindowFixture {
    _tmp: tempfile::TempDir,
    store: Arc<MemoryStore>,
    persister: Arc<Persister>,
    signer: BookmarkSigner,
    republish_epoch: u64,
    republish_lsn: u64,
    target_epoch: u64,
    target_lsn: u64,
    target_bookmark: String,
    post_checkpoint_lsn: u64,
}

impl RepublishWindowFixture {
    fn republish_meta_key(&self) -> String {
        seg::snap_meta_key(D1, DB, self.republish_epoch, self.republish_lsn)
    }
}

fn republish_window_fixture() -> RepublishWindowFixture {
    let tmp = tempfile::tempdir().unwrap();
    let store: Arc<MemoryStore> = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let root = tmp.path().join("writer");
    let p = Arc::new(
        Persister::new(
            store.clone() as Arc<dyn ObjectStore>,
            cfg(2),
            clock,
            root.clone(),
            D1,
        )
        .with_time_travel_retention(7 * 24 * 60 * 60 * 1000),
    );
    let reg = registry(root.clone(), p.clone());
    let e = reg.get(D1, DB).unwrap();
    write(&e, "CREATE TABLE t(v INTEGER)"); // lsn 1
    write(&e, "INSERT INTO t VALUES (1)"); // lsn 2 (checkpoint)
    write(&e, "INSERT INTO t VALUES (2)"); // lsn 3 -- state A
    let a_lsn = e.commit_lsn();
    write(&e, "INSERT INTO t VALUES (3)"); // lsn 4 (checkpoint)
    write(&e, "INSERT INTO t VALUES (4)"); // lsn 5
    write(&e, "INSERT INTO t VALUES (5)"); // lsn 6 (checkpoint)
    let b_epoch = e.lease_epoch();
    assert_eq!((a_lsn, e.commit_lsn(), b_epoch), (3, 6, 1));
    e.release_lease();
    drop(e);
    drop(reg);

    // Republish state A as lsn 7. That point is a snapshot object, not a segment.
    let signer = BookmarkSigner::new([17u8; 32]);
    let bookmark_a = signer.sign(DB, b_epoch, a_lsn);
    let first = restore(&p, DB, None, Some(&bookmark_a), Some(&signer), false).unwrap();
    assert_eq!(first.resolved_lsn, a_lsn);
    assert_eq!(rows(&p.db_file_path(DB)), vec![1, 2]);
    let republish_epoch = first.new_epoch;
    let republish_lsn = first.new_lsn;
    assert_eq!(republish_lsn, 7);
    assert!(
        store_get(
            &store,
            &seg::seg_key(D1, DB, republish_epoch, republish_lsn),
        )
        .is_none(),
        "the republish point must not have a segment object"
    );
    assert!(
        store_get(
            &store,
            &seg::snap_meta_key(D1, DB, republish_epoch, republish_lsn)
        )
        .is_some(),
        "test setup requires the republish snapshot metadata sidecar"
    );

    // Restart the writer, write the target lsn 8 before any post-republish
    // checkpoint, then write lsn 9 which checkpoints beyond the target.
    let reg2 = registry(root.clone(), p.clone());
    let e2 = reg2.get(D1, DB).unwrap();
    assert_eq!(e2.commit_lsn(), republish_lsn);
    let target_epoch = e2.lease_epoch();
    write(&e2, "INSERT INTO t VALUES (10)"); // lsn 8 -- target
    let target_lsn = e2.commit_lsn();
    assert_eq!(target_lsn, republish_lsn + 1);
    assert_eq!(
        p.read_manifest_doc(DB)
            .unwrap()
            .unwrap()
            .snapshot
            .unwrap()
            .lsn,
        republish_lsn,
        "the target must sit before the next post-republish checkpoint"
    );
    let target_bookmark = signer.sign(DB, target_epoch, target_lsn);
    write(&e2, "INSERT INTO t VALUES (11)"); // lsn 9 -- checkpoint beyond the target
    let post_checkpoint_lsn = e2.commit_lsn();
    assert_eq!(post_checkpoint_lsn, target_lsn + 1);
    assert_eq!(
        p.read_manifest_doc(DB)
            .unwrap()
            .unwrap()
            .snapshot
            .unwrap()
            .lsn,
        post_checkpoint_lsn,
        "test setup requires a later checkpoint beyond the target"
    );
    assert_eq!(rows(&p.db_file_path(DB)), vec![1, 2, 10, 11]);
    e2.release_lease();
    drop(e2);
    drop(reg2);

    RepublishWindowFixture {
        _tmp: tmp,
        store,
        persister: p,
        signer,
        republish_epoch,
        republish_lsn,
        target_epoch,
        target_lsn,
        target_bookmark,
        post_checkpoint_lsn,
    }
}

/// Object-store wrapper that fails only snapshot-metadata writes while the
/// switch is on. Snapshot object uploads and manifest CAS operations still use
/// the real backend, isolating the republish durability ordering.
struct FailSnapMetaStore {
    inner: Arc<MemoryStore>,
    fail: Arc<AtomicBool>,
}

#[async_trait::async_trait]
impl ObjectStore for FailSnapMetaStore {
    async fn get(&self, key: &str) -> Result<Option<of_objstore::StoredObject>, StoreError> {
        self.inner.get(key).await
    }
    async fn head(&self, key: &str) -> Result<Option<of_objstore::ObjectMeta>, StoreError> {
        self.inner.head(key).await
    }
    async fn put_if_none_match(&self, key: &str, body: &[u8]) -> Result<String, StoreError> {
        self.inner.put_if_none_match(key, body).await
    }
    async fn put_if_match(
        &self,
        key: &str,
        expected: &str,
        body: &[u8],
    ) -> Result<String, StoreError> {
        self.inner.put_if_match(key, expected, body).await
    }
    async fn put(&self, key: &str, body: &[u8]) -> Result<String, StoreError> {
        if self.fail.load(Ordering::SeqCst) && key.contains("/snap-") && key.ends_with(".json") {
            return Err(StoreError::unavailable(
                true,
                "injected snapshot metadata failure",
            ));
        }
        self.inner.put(key, body).await
    }
    async fn list(&self, prefix: &str) -> Result<of_objstore::ListPage, StoreError> {
        self.inner.list(prefix).await
    }
    async fn delete(&self, key: &str) -> Result<(), StoreError> {
        self.inner.delete(key).await
    }
    async fn put_file(
        &self,
        key: &str,
        src: &std::path::Path,
        if_none_match: bool,
    ) -> Result<of_objstore::FilePutOutcome, StoreError> {
        self.inner.put_file(key, src, if_none_match).await
    }
}

/// Manifest-focused probe store used by the issue #336 regression tests. It
/// observes manifest CAS bodies, can fail the lease-release CAS, and can
/// simulate a remote writer advancing the manifest in the small window between
/// time travel's initial read and its claim.
struct ManifestProbeStore {
    inner: Arc<MemoryStore>,
    clock: Arc<TestClock>,
    fail_release: Arc<AtomicBool>,
    release_failures: Arc<AtomicUsize>,
    manifests: Arc<std::sync::Mutex<Vec<Manifest>>>,
    advance_after_second_get: Arc<AtomicBool>,
    manifest_gets: Arc<AtomicUsize>,
}

impl ManifestProbeStore {
    fn new(inner: Arc<MemoryStore>, clock: Arc<TestClock>) -> Self {
        Self {
            inner,
            clock,
            fail_release: Arc::new(AtomicBool::new(false)),
            release_failures: Arc::new(AtomicUsize::new(0)),
            manifests: Arc::new(std::sync::Mutex::new(Vec::new())),
            advance_after_second_get: Arc::new(AtomicBool::new(false)),
            manifest_gets: Arc::new(AtomicUsize::new(0)),
        }
    }
}

#[async_trait::async_trait]
impl ObjectStore for ManifestProbeStore {
    async fn get(&self, key: &str) -> Result<Option<of_objstore::StoredObject>, StoreError> {
        let out = self.inner.get(key).await?;
        if self.advance_after_second_get.load(Ordering::SeqCst) && key == seg::manifest_key(D1, DB)
        {
            let gets = self.manifest_gets.fetch_add(1, Ordering::SeqCst) + 1;
            if gets == 2 {
                let Some(obj) = &out else {
                    return Ok(out);
                };
                let mut m: Manifest = serde_json::from_slice(&obj.body)
                    .map_err(|e| StoreError::Corrupt(format!("probe manifest json: {e}")))?;
                // A remote writer takes over at the current head, commits one lsn, and
                // then lets its lease lapse. Only the manifest is needed here: the
                // restore must notice the changed head before it would replay anything.
                let remote_epoch = m.epoch + 1;
                let remote_lsn = m.lsn + 1;
                m.epoch = remote_epoch;
                m.lsn = remote_lsn;
                m.holder = "remote-writer".into();
                m.expires_at_ms = 0;
                m.chain.push(EpochSpan {
                    epoch: remote_epoch,
                    first_lsn: remote_lsn,
                });
                let body = serde_json::to_vec(&m)
                    .map_err(|e| StoreError::Corrupt(format!("probe manifest encode: {e}")))?;
                self.inner.put(key, &body).await?;
            }
        }
        Ok(out)
    }

    async fn head(&self, key: &str) -> Result<Option<of_objstore::ObjectMeta>, StoreError> {
        self.inner.head(key).await
    }

    async fn put_if_none_match(&self, key: &str, body: &[u8]) -> Result<String, StoreError> {
        self.inner.put_if_none_match(key, body).await
    }

    async fn put_if_match(
        &self,
        key: &str,
        expected: &str,
        body: &[u8],
    ) -> Result<String, StoreError> {
        if key == seg::manifest_key(D1, DB) {
            if let Ok(m) = serde_json::from_slice::<Manifest>(body) {
                self.manifests.lock().unwrap().push(m.clone());
                // `release` is the only manifest write that deliberately moves expiry
                // into the past; claims and publish CASes extend it into the future.
                if self.fail_release.load(Ordering::SeqCst) && m.expires_at_ms < self.clock.now_ms()
                {
                    self.release_failures.fetch_add(1, Ordering::SeqCst);
                    return Err(StoreError::unavailable(true, "injected release failure"));
                }
            }
        }
        self.inner.put_if_match(key, expected, body).await
    }

    async fn put(&self, key: &str, body: &[u8]) -> Result<String, StoreError> {
        self.inner.put(key, body).await
    }

    async fn list(&self, prefix: &str) -> Result<of_objstore::ListPage, StoreError> {
        self.inner.list(prefix).await
    }

    async fn delete(&self, key: &str) -> Result<(), StoreError> {
        self.inner.delete(key).await
    }

    async fn put_file(
        &self,
        key: &str,
        src: &std::path::Path,
        if_none_match: bool,
    ) -> Result<of_objstore::FilePutOutcome, StoreError> {
        self.inner.put_file(key, src, if_none_match).await
    }
}

fn assert_chain_prefix_preserved(before: &[EpochSpan], after: &[EpochSpan]) {
    assert!(
        after.len() >= before.len(),
        "published chain must not drop existing spans: before={before:?} after={after:?}"
    );
    for (idx, old) in before.iter().enumerate() {
        let new = &after[idx];
        assert_eq!(
            (new.epoch, new.first_lsn),
            (old.epoch, old.first_lsn),
            "span {idx} was rewritten"
        );
    }
}

struct SameHolderFixture {
    _tmp: tempfile::TempDir,
    store: Arc<ManifestProbeStore>,
    persister: Arc<Persister>,
    signer: BookmarkSigner,
    bookmark_a: String,
    before_chain: Vec<EpochSpan>,
    head: u64,
}

fn same_holder_fixture() -> SameHolderFixture {
    let tmp = tempfile::tempdir().unwrap();
    let mem = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let probe = Arc::new(ManifestProbeStore::new(mem, clock.clone()));
    let root = tmp.path().join("writer");
    let p = Arc::new(
        Persister::new(
            probe.clone() as Arc<dyn ObjectStore>,
            cfg(0),
            clock.clone(),
            root.clone(),
            D1,
        )
        .with_time_travel_retention(7 * 24 * 60 * 60 * 1000),
    );
    let reg = registry(root, p.clone());
    let e = reg.get(D1, DB).unwrap();
    write(&e, "CREATE TABLE t(v INTEGER)"); // lsn 1
    write(&e, "INSERT INTO t VALUES (1)"); // lsn 2 -- restore target
    let epoch = e.lease_epoch();
    let target_lsn = e.commit_lsn();
    let signer = BookmarkSigner::new([23u8; 32]);
    let bookmark_a = signer.sign(DB, epoch, target_lsn);
    write(&e, "INSERT INTO t VALUES (2)"); // lsn 3 -- head
    let head = e.commit_lsn();
    let before = p.read_manifest_doc(DB).unwrap().unwrap();
    assert!(
        before.expires_at_ms > clock.now_ms() + 500,
        "test setup requires the same-holder lease to still be usable"
    );
    // Deliberately do not release the lease. Dropping the engine closes the
    // local flock while leaving a still-valid same-holder lease in the store.
    drop(e);
    drop(reg);
    SameHolderFixture {
        _tmp: tmp,
        store: probe,
        persister: p,
        signer,
        bookmark_a,
        before_chain: before.chain,
        head,
    }
}

/// Issue #336: in a same-holder renewal the publish CAS must not rewrite the
/// existing epoch's first_lsn. The assertion reads the actual publish body
/// captured before the release CAS, so a successful release cannot mask it.
#[test]
fn same_holder_restore_publish_preserves_existing_epoch_spans() {
    let f = same_holder_fixture();
    f.store.manifests.lock().unwrap().clear();

    let outcome = restore(
        &f.persister,
        DB,
        None,
        Some(&f.bookmark_a),
        Some(&f.signer),
        false,
    )
    .unwrap();
    assert_eq!(outcome.previous_lsn, f.head);
    assert_eq!(outcome.new_lsn, f.head + 1);

    let published = {
        let recorded = f.store.manifests.lock().unwrap();
        recorded
            .iter()
            .find(|m| m.lsn == outcome.new_lsn)
            .cloned()
            .expect("publish manifest CAS was recorded")
    };
    assert_chain_prefix_preserved(&f.before_chain, &published.chain);
    for lsn in 1..=f.head {
        assert_eq!(
            epoch_for_lsn(&published.chain, lsn),
            epoch_for_lsn(&f.before_chain, lsn),
            "lsn {lsn} changed epoch ownership in the publish"
        );
    }

    let after = f.persister.read_manifest_doc(DB).unwrap().unwrap();
    assert_chain_prefix_preserved(&f.before_chain, &after.chain);
}

/// Issue #336: release is intentionally best-effort after publish. If that
/// release write fails, the already published manifest must still carry the
/// correct chain rather than the mutated copy that only existed in `next`.
#[test]
fn same_holder_restore_chain_survives_a_release_failure() {
    let f = same_holder_fixture();
    f.store.fail_release.store(true, Ordering::SeqCst);

    let outcome = restore(
        &f.persister,
        DB,
        None,
        Some(&f.bookmark_a),
        Some(&f.signer),
        false,
    )
    .unwrap();
    assert_eq!(
        f.store.release_failures.load(Ordering::SeqCst),
        2,
        "the release CAS is retried once, and both attempts were made to fail"
    );
    assert!(
        outcome.lease_release_pending,
        "a failed release must be reported on the outcome, not swallowed (issue #957)"
    );
    assert!(
        outcome.lease_release_expires_at_ms.is_some_and(|exp| exp > f.store.clock.now_ms()),
        "the pending expiry must name when the next writer can take over"
    );

    let after = f.persister.read_manifest_doc(DB).unwrap().unwrap();
    assert_eq!(after.lsn, outcome.new_lsn);
    assert!(
        after.expires_at_ms > f.store.clock.now_ms(),
        "the failed release must not wind the lease expiry back"
    );
    assert_chain_prefix_preserved(&f.before_chain, &after.chain);
    for lsn in 1..=f.head {
        assert_eq!(
            epoch_for_lsn(&after.chain, lsn),
            epoch_for_lsn(&f.before_chain, lsn),
            "lsn {lsn} changed epoch ownership after the failed release"
        );
    }
}

/// The republish snapshot is the only representation of its lsn (there is no
/// segment to replay through). Its metadata sidecar is therefore part of the
/// durable publish: if the sidecar write fails, the manifest must not publish
/// the republish point; a later retry after the transient failure must succeed.
#[test]
fn republish_sidecar_write_is_durable_before_manifest_publish() {
    let tmp = tempfile::tempdir().unwrap();
    let mem = Arc::new(MemoryStore::new());
    let fail = Arc::new(AtomicBool::new(false));
    let store = Arc::new(FailSnapMetaStore {
        inner: mem.clone(),
        fail: fail.clone(),
    });
    let clock = Arc::new(TestClock::new(1_000_000));
    let root = tmp.path().join("writer");
    let p = Arc::new(
        Persister::new(
            store.clone() as Arc<dyn ObjectStore>,
            cfg(0),
            clock,
            root.clone(),
            D1,
        )
        .with_time_travel_retention(7 * 24 * 60 * 60 * 1000),
    );
    let reg = registry(root.clone(), p.clone());
    let e = reg.get(D1, DB).unwrap();
    write(&e, "CREATE TABLE t(v INTEGER)"); // lsn 1
    write(&e, "INSERT INTO t VALUES (1)"); // lsn 2 -- state A
    let a_lsn = e.commit_lsn();
    write(&e, "INSERT INTO t VALUES (2)"); // lsn 3 -- head B
    let head = e.commit_lsn();
    let epoch = e.lease_epoch();
    assert_eq!((a_lsn, head, epoch), (2, 3, 1));
    e.release_lease();
    drop(e);
    drop(reg);

    let signer = BookmarkSigner::new([19u8; 32]);
    let bookmark_a = signer.sign(DB, epoch, a_lsn);
    fail.store(true, Ordering::SeqCst);
    let err = restore(&p, DB, None, Some(&bookmark_a), Some(&signer), false).unwrap_err();
    match err {
        TimeTravelError::Persist(PersistError::Store(StoreError::Unavailable {
            reason, ..
        })) => {
            assert!(
                reason.contains("injected snapshot metadata failure"),
                "unexpected store failure: {reason}"
            );
        }
        other => panic!("metadata write failure must be typed, got {other:?}"),
    }
    let manifest = p.read_manifest_doc(DB).unwrap().unwrap();
    assert_eq!(
        manifest.lsn, head,
        "the failed sidecar write must not publish the republish lsn"
    );
    assert_ne!(
        manifest.snapshot.as_ref().map(|s| s.lsn),
        Some(head + 1),
        "the manifest must not adopt the republish snapshot without metadata"
    );
    let failed_epoch = epoch + 1;
    assert!(
        store_get(&mem, &seg::snap_meta_key(D1, DB, failed_epoch, head + 1)).is_none(),
        "the injected failure really means no metadata sidecar"
    );

    fail.store(false, Ordering::SeqCst);
    let retried = restore(&p, DB, None, Some(&bookmark_a), Some(&signer), false).unwrap();
    assert_eq!(retried.new_lsn, head + 1);
    assert_eq!(rows(&p.db_file_path(DB)), vec![1]);
    assert!(
        store_get(
            &mem,
            &seg::snap_meta_key(D1, DB, retried.new_epoch, retried.new_lsn)
        )
        .is_some(),
        "the successful retry publishes the durable metadata sidecar"
    );
}

/// Issue #315 positive control: once the manifest baseline has advanced beyond
/// the target, restore_plan still resolves the republish snapshot through its
/// sidecar and replays only the post-republish segment tail.
#[test]
fn restore_plan_resolves_post_republish_target_after_later_checkpoint() {
    let f = republish_window_fixture();
    let before = f.persister.read_manifest_doc(DB).unwrap().unwrap();
    assert_eq!(
        before.snapshot.as_ref().map(|s| s.lsn),
        Some(f.post_checkpoint_lsn),
        "the manifest baseline must have advanced beyond the target"
    );
    let plan = f
        .persister
        .restore_plan(DB, f.target_lsn, &before.chain)
        .unwrap();
    assert_eq!(plan.snapshot.as_ref().map(|s| s.lsn), Some(f.republish_lsn));
    let expected_key = seg::snap_key(D1, DB, f.republish_epoch, f.republish_lsn);
    assert_eq!(
        plan.snapshot.as_ref().map(|s| s.key.as_str()),
        Some(expected_key.as_str())
    );

    let outcome = restore(
        &f.persister,
        DB,
        None,
        Some(&f.target_bookmark),
        Some(&f.signer),
        false,
    )
    .unwrap();
    assert_eq!(outcome.resolved_lsn, f.target_lsn);
    assert_eq!(outcome.resolved_epoch, f.target_epoch);
    assert_eq!(outcome.snapshot_lsn, Some(f.republish_lsn));
    assert_eq!(
        outcome.segments_replayed,
        f.target_lsn - f.republish_lsn,
        "only the post-republish segment tail is replayed"
    );
    assert_eq!(rows(&f.persister.db_file_path(DB)), vec![1, 2, 10]);
}

/// Issue #315 negative control: if the republish sidecar is absent, the restore
/// must fail typed -- it must not silently replay the pre-republish chain across
/// a snapshot-only republish point and produce the wrong database.
#[test]
fn missing_republish_sidecar_fails_closed_instead_of_replaying_across_it() {
    let f = republish_window_fixture();
    let meta_key = f.republish_meta_key();
    assert!(store_get(&f.store, &meta_key).is_some());
    of_objstore::block_on_store(f.store.delete(&meta_key)).unwrap();

    let err = restore(
        &f.persister,
        DB,
        None,
        Some(&f.target_bookmark),
        Some(&f.signer),
        false,
    )
    .unwrap_err();
    match err {
        TimeTravelError::Persist(PersistError::Corrupt(msg)) => {
            assert!(
                msg.contains("segment lsn") && msg.contains("missing"),
                "unexpected corruption message: {msg}"
            );
        }
        other => panic!("missing sidecar must fail typed, got {other:?}"),
    }
    assert_eq!(
        rows(&f.persister.db_file_path(DB)),
        vec![1, 2, 10, 11],
        "the failed restore must not replace the pre-restore image"
    );
}

/// Issue #315 negative control: an unreadable sidecar is corruption at plan
/// time, never a fallback that can resurrect the wrong pre-republish history.
#[test]
fn corrupt_republish_sidecar_fails_closed_at_plan_time() {
    let f = republish_window_fixture();
    f.store
        .corrupt(&f.republish_meta_key(), b"not-json".to_vec());

    let err = restore(
        &f.persister,
        DB,
        None,
        Some(&f.target_bookmark),
        Some(&f.signer),
        false,
    )
    .unwrap_err();
    match err {
        TimeTravelError::Persist(PersistError::Corrupt(msg)) => {
            assert!(
                msg.contains("snapshot meta json"),
                "unexpected corruption message: {msg}"
            );
        }
        other => panic!("corrupt sidecar must fail typed, got {other:?}"),
    }
    assert_eq!(
        rows(&f.persister.db_file_path(DB)),
        vec![1, 2, 10, 11],
        "the failed restore must not replace the pre-restore image"
    );
}

/// Issue #315 negative control: the sidecar lsn is part of the integrity
/// contract, not user-editable metadata. If it is advanced from the republish
/// lsn 7 to the target lsn 8, restore_plan must reject the key/body mismatch;
/// otherwise the lsn-7 image would be accepted as lsn 8 with zero replay and
/// the post-republish write would silently disappear.
#[test]
fn lsn_tampered_republish_sidecar_fails_closed_instead_of_shifting_the_baseline() {
    let f = republish_window_fixture();
    let meta_key = f.republish_meta_key();
    let raw = store_get(&f.store, &meta_key).unwrap();
    let mut meta: SnapshotMeta = serde_json::from_slice(&raw).unwrap();
    assert_eq!(meta.lsn, f.republish_lsn);
    meta.lsn = f.target_lsn;
    f.store
        .corrupt(&meta_key, serde_json::to_vec(&meta).unwrap());

    let err = restore(
        &f.persister,
        DB,
        None,
        Some(&f.target_bookmark),
        Some(&f.signer),
        false,
    )
    .unwrap_err();
    match err {
        TimeTravelError::Persist(PersistError::Corrupt(msg)) => {
            assert!(
                msg.contains("snapshot meta key mismatch"),
                "unexpected corruption message: {msg}"
            );
        }
        other => panic!("lsn-tampered sidecar must fail typed, got {other:?}"),
    }
    assert_eq!(
        rows(&f.persister.db_file_path(DB)),
        vec![1, 2, 10, 11],
        "the failed restore must not replace the pre-restore image"
    );
}

/// Issue #315 negative control: a syntactically valid sidecar whose hash no
/// longer matches the snapshot object must fail at restore verification. A
/// valid SQLite image from the wrong point in history must never be accepted
/// just because the sidecar itself parsed.
#[test]
fn tampered_republish_sidecar_hash_fails_closed_at_restore_verification() {
    let f = republish_window_fixture();
    let meta_key = f.republish_meta_key();
    let raw = store_get(&f.store, &meta_key).unwrap();
    let mut meta: SnapshotMeta = serde_json::from_slice(&raw).unwrap();
    meta.sha256 = "0".repeat(64);
    f.store
        .corrupt(&meta_key, serde_json::to_vec(&meta).unwrap());

    let err = restore(
        &f.persister,
        DB,
        None,
        Some(&f.target_bookmark),
        Some(&f.signer),
        false,
    )
    .unwrap_err();
    match err {
        TimeTravelError::Persist(PersistError::Corrupt(msg)) => {
            assert!(
                msg.contains("snapshot sha256 mismatch"),
                "unexpected corruption message: {msg}"
            );
        }
        other => panic!("tampered sidecar must fail typed, got {other:?}"),
    }
    assert_eq!(
        rows(&f.persister.db_file_path(DB)),
        vec![1, 2, 10, 11],
        "the failed restore must not replace the pre-restore image"
    );
}

/// Issue #311 regression: after a time-travel restore republishes the database image under a
/// fresh epoch, restoring the undo bookmark (`previousBookmark`, pointing at the pre-restore
/// head written under the earlier epoch) must reproduce the pre-restore state exactly. The
/// segments anchoring the undo chain are committed history inside the retention window --
/// the restore must not collect them as orphans, and replay must follow the epoch chain
/// across the boundary.
#[test]
fn undo_bookmark_restores_the_pre_restore_head_across_epochs() {
    let tmp = tempfile::tempdir().unwrap();
    let store: Arc<MemoryStore> = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let root = tmp.path().join("writer");
    // No checkpoints: every restore replays the raw segment chain, so segment retention
    // is strictly necessary for undo to work (the strongest form of the invariant).
    let p = Arc::new(
        Persister::new(
            store.clone() as Arc<dyn ObjectStore>,
            cfg(0),
            clock.clone(),
            root.clone(),
            D1,
        )
        .with_time_travel_retention(7 * 24 * 60 * 60 * 1000),
    );
    let reg = registry(root.clone(), p.clone());
    let e = reg.get(D1, DB).unwrap();
    write(&e, "CREATE TABLE t(v INTEGER)"); // lsn 1
    write(&e, "INSERT INTO t VALUES (1)"); // lsn 2
    write(&e, "INSERT INTO t VALUES (2)"); // lsn 3 -- state A
    let a_lsn = e.commit_lsn();
    write(&e, "INSERT INTO t VALUES (3)"); // lsn 4
    write(&e, "INSERT INTO t VALUES (4)"); // lsn 5
    write(&e, "INSERT INTO t VALUES (5)"); // lsn 6 -- state B
    let b_lsn = e.commit_lsn();
    let b_epoch = e.lease_epoch();
    assert_eq!((a_lsn, b_lsn, b_epoch), (3, 6, 1));
    e.release_lease();
    drop(e);
    drop(reg);

    // Restore to state A through the real chain.
    let signer = BookmarkSigner::new([9u8; 32]);
    let bookmark_a = signer.sign(DB, b_epoch, a_lsn);
    let first = restore(&p, DB, None, Some(&bookmark_a), Some(&signer), false).unwrap();
    assert_eq!(first.resolved_lsn, a_lsn);
    assert_eq!(rows(&p.db_file_path(DB)), vec![1, 2]);
    let undo = first.previous_bookmark.expect("signer configured");
    assert_eq!(undo, signer.sign(DB, b_epoch, b_lsn));

    // The undo chain is committed history: the segments behind the pre-restore head must
    // survive the restore inside the retention window.
    for lsn in (a_lsn + 1)..=b_lsn {
        assert!(
            store_get(&store, &seg::seg_key(D1, DB, b_epoch, lsn)).is_some(),
            "segment lsn {lsn} must survive the restore (undo chain)"
        );
    }

    // Post-restore write: state C = A + c1.
    let reg2 = registry(root.clone(), p.clone());
    let e2 = reg2.get(D1, DB).unwrap();
    write(&e2, "INSERT INTO t VALUES (99)");
    assert_eq!(rows(&p.db_file_path(DB)), vec![1, 2, 99]);
    let c_epoch = e2.lease_epoch();
    let c_lsn = e2.commit_lsn();
    e2.release_lease();
    drop(e2);
    drop(reg2);

    // The undo restore: exact pre-restore head B; the post-restore write disappears.
    let second = restore(&p, DB, None, Some(&undo), Some(&signer), false).unwrap();
    assert_eq!(second.resolved_lsn, b_lsn);
    assert_eq!(
        rows(&p.db_file_path(DB)),
        vec![1, 2, 3, 4, 5],
        "undo restores state B exactly"
    );

    // Writer-side cold open (the failure mode of issue #311): with the local image wiped,
    // the next writer claim must rebuild exactly state B from the object store alone and
    // resume writes on top of the undo-restored head.
    let db_dir = p.db_file_path(DB).parent().unwrap().to_path_buf();
    std::fs::remove_dir_all(&db_dir).unwrap();
    let reg3 = registry(root.clone(), p.clone());
    let e3 = reg3.get(D1, DB).unwrap();
    assert_eq!(
        rows(&p.db_file_path(DB)),
        vec![1, 2, 3, 4, 5],
        "writer cold-opens state B from the object store"
    );
    e3.release_lease();
    drop(e3);
    drop(reg3);

    // Undo-of-undo: the undo restore's own previous bookmark points at state C, whose
    // head segment was written under a later epoch than the undo target -- replay must
    // resolve epoch per lsn across multiple epoch boundaries.
    let redo = second.previous_bookmark.expect("signer configured");
    assert_eq!(redo, signer.sign(DB, c_epoch, c_lsn));
    let third = restore(&p, DB, None, Some(&redo), Some(&signer), false).unwrap();
    assert_eq!(third.resolved_lsn, c_lsn);
    assert_eq!(
        rows(&p.db_file_path(DB)),
        vec![1, 2, 99],
        "undo-of-undo restores state C exactly"
    );
}

/// Same undo chain with checkpoints enabled: the undo target is reached by a snapshot
/// baseline plus a segment tail that crosses the epoch boundary.
#[test]
fn undo_bookmark_with_checkpoint_baselines() {
    let tmp = tempfile::tempdir().unwrap();
    let store: Arc<MemoryStore> = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let root = tmp.path().join("writer");
    let p = Arc::new(
        Persister::new(
            store.clone() as Arc<dyn ObjectStore>,
            cfg(2),
            clock.clone(),
            root.clone(),
            D1,
        )
        .with_time_travel_retention(7 * 24 * 60 * 60 * 1000),
    );
    let reg = registry(root.clone(), p.clone());
    let e = reg.get(D1, DB).unwrap();
    write(&e, "CREATE TABLE t(v INTEGER)"); // lsn 1
    write(&e, "INSERT INTO t VALUES (1)"); // lsn 2 (checkpoint)
    write(&e, "INSERT INTO t VALUES (2)"); // lsn 3 -- state A
    let a_lsn = e.commit_lsn();
    write(&e, "INSERT INTO t VALUES (3)"); // lsn 4 (checkpoint)
    write(&e, "INSERT INTO t VALUES (4)"); // lsn 5
    write(&e, "INSERT INTO t VALUES (5)"); // lsn 6 (checkpoint)
    write(&e, "INSERT INTO t VALUES (6)"); // lsn 7 -- state B, needs the lsn-7 segment tail
    let b_lsn = e.commit_lsn();
    let b_epoch = e.lease_epoch();
    assert_eq!((a_lsn, b_lsn), (3, 7));
    e.release_lease();
    drop(e);
    drop(reg);

    let signer = BookmarkSigner::new([11u8; 32]);
    let bookmark_a = signer.sign(DB, b_epoch, a_lsn);
    let first = restore(&p, DB, None, Some(&bookmark_a), Some(&signer), false).unwrap();
    assert_eq!(rows(&p.db_file_path(DB)), vec![1, 2]);
    let undo = first.previous_bookmark.expect("signer configured");

    // Undo: baseline snapshot at lsn 6 plus the epoch-1 segment at lsn 7.
    let second = restore(&p, DB, None, Some(&undo), Some(&signer), false).unwrap();
    assert_eq!(second.resolved_lsn, b_lsn);
    assert_eq!(rows(&p.db_file_path(DB)), vec![1, 2, 3, 4, 5, 6]);
}

/// Replay must follow the epoch chain across a writer-takeover boundary inside one restore:
/// segments written under epoch 1 and epoch 2 with no snapshot in between are one contiguous
/// chain, and the undo bookmark of a restore to before the takeover resolves across it.
#[test]
fn undo_replays_a_chain_split_across_a_takeover_boundary() {
    let tmp = tempfile::tempdir().unwrap();
    let store: Arc<MemoryStore> = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let root = tmp.path().join("writer");
    let p = Arc::new(
        Persister::new(
            store.clone() as Arc<dyn ObjectStore>,
            cfg(0),
            clock.clone(),
            root.clone(),
            D1,
        )
        .with_time_travel_retention(7 * 24 * 60 * 60 * 1000),
    );
    let reg = registry(root.clone(), p.clone());
    let e = reg.get(D1, DB).unwrap();
    write(&e, "CREATE TABLE t(v INTEGER)"); // lsn 1, epoch 1
    write(&e, "INSERT INTO t VALUES (1)"); // lsn 2
    write(&e, "INSERT INTO t VALUES (2)"); // lsn 3 -- state A (epoch 1)
    let a_lsn = e.commit_lsn();
    write(&e, "INSERT INTO t VALUES (3)"); // lsn 4 -- last epoch-1 commit
    e.release_lease();
    drop(e);
    drop(reg);

    // Writer restart: takeover epoch 2, segments continue at lsn 5 under the new epoch.
    let reg2 = registry(root.clone(), p.clone());
    let e2 = reg2.get(D1, DB).unwrap();
    let epoch2 = e2.lease_epoch();
    assert_eq!(epoch2, 2);
    write(&e2, "INSERT INTO t VALUES (4)"); // lsn 5, epoch 2
    write(&e2, "INSERT INTO t VALUES (5)"); // lsn 6, epoch 2 -- state B
    let b_lsn = e2.commit_lsn();
    assert_eq!(b_lsn, 6);
    e2.release_lease();
    drop(e2);
    drop(reg2);

    // Restore to state A (before the takeover), then undo: replaying to B crosses the
    // epoch boundary mid-chain (segments 1-4 under epoch 1, 5-6 under epoch 2, no
    // snapshot in between).
    let signer = BookmarkSigner::new([13u8; 32]);
    let bookmark_a = signer.sign(DB, 1, a_lsn);
    let first = restore(&p, DB, None, Some(&bookmark_a), Some(&signer), false).unwrap();
    assert_eq!(rows(&p.db_file_path(DB)), vec![1, 2]);
    let undo = first.previous_bookmark.expect("signer configured");
    assert_eq!(undo, signer.sign(DB, epoch2, b_lsn));

    let second = restore(&p, DB, None, Some(&undo), Some(&signer), false).unwrap();
    assert_eq!(second.resolved_lsn, b_lsn);
    assert_eq!(second.resolved_epoch, epoch2);
    assert_eq!(
        rows(&p.db_file_path(DB)),
        vec![1, 2, 3, 4, 5],
        "cross-epoch chain replay restores state B exactly"
    );
}

/// Issue #336 TOCTOU regression: a remote writer can land a commit and lose
/// its lease between time travel's initial manifest read and its claim. The
/// restore must not publish an lsn derived from the stale first read.
#[test]
fn restore_aborts_when_manifest_head_advances_before_claim() {
    let tmp = tempfile::tempdir().unwrap();
    let mem = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let probe = Arc::new(ManifestProbeStore::new(mem, clock.clone()));
    let root = tmp.path().join("writer");
    let p = Arc::new(
        Persister::new(
            probe.clone() as Arc<dyn ObjectStore>,
            cfg(0),
            clock.clone(),
            root.clone(),
            D1,
        )
        .with_time_travel_retention(7 * 24 * 60 * 60 * 1000),
    );
    let reg = registry(root, p.clone());
    let e = reg.get(D1, DB).unwrap();
    write(&e, "CREATE TABLE t(v INTEGER)"); // lsn 1
    write(&e, "INSERT INTO t VALUES (1)"); // lsn 2 -- restore target
    let epoch = e.lease_epoch();
    let target_lsn = e.commit_lsn();
    let signer = BookmarkSigner::new([29u8; 32]);
    let bookmark_a = signer.sign(DB, epoch, target_lsn);
    write(&e, "INSERT INTO t VALUES (2)"); // lsn 3 -- head at the first read
    let head = e.commit_lsn();
    e.release_lease();
    drop(e);
    drop(reg);

    probe.manifest_gets.store(0, Ordering::SeqCst);
    probe.advance_after_second_get.store(true, Ordering::SeqCst);
    let err = restore(&p, DB, None, Some(&bookmark_a), Some(&signer), false).unwrap_err();
    assert!(
        matches!(
            err,
            TimeTravelError::HeadChanged {
                expected_lsn,
                actual_lsn,
            } if expected_lsn == head && actual_lsn == head + 1
        ),
        "unexpected head-change error: {err:?}"
    );
    assert!(
        probe.manifest_gets.load(Ordering::SeqCst) >= 2,
        "test setup requires the injection window to be reached"
    );

    // The injected remote commit remains the head. In particular, no snapshot
    // publish at a stale/restored lsn replaced it.
    let after = p.read_manifest_doc(DB).unwrap().unwrap();
    assert_eq!(after.lsn, head + 1);
    assert_eq!(rows(&p.db_file_path(DB)), vec![1, 2]);

    // The error is safe to retry: resolution now starts from the advanced
    // head, so the retry publishes strictly above it.
    let retry = restore(&p, DB, None, Some(&bookmark_a), Some(&signer), false).unwrap();
    assert_eq!(retry.previous_lsn, head + 1);
    assert_eq!(retry.new_lsn, head + 2);
    assert_eq!(rows(&p.db_file_path(DB)), vec![1]);
}

/// Issue #990: orphan GC collects timeline chunks at/below the protected
/// lsn, keeping the newest such chunk (the straddler) and everything above.
#[test]
fn gc_collects_old_timeline_chunks_keeping_the_straddler() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let root = tmp.path().join("writer");
    let p = persister(store.clone() as Arc<dyn ObjectStore>, clock, root, 0);
    // Two snapshots: newest two are kept, so protected_lsn = 10.
    for lsn in [10u64, 20] {
        of_objstore::block_on_store(store.put(&seg::snap_key(D1, DB, 1, lsn), b"snap"))
            .unwrap();
    }
    for last in [5u64, 10, 15, 20, 25] {
        let entry = of_sql::timeline::TimelineEntry {
            lsn: last,
            epoch: 1,
            committed_at_ms: last * 10,
        };
        let key = of_sql::timeline::chunk_key(D1, DB, last);
        of_objstore::block_on_store(store.put(
            &key,
            &of_sql::timeline::encode_chunk(DB, &[entry]),
        ))
        .unwrap();
    }
    let chain = vec![EpochSpan { epoch: 1, first_lsn: 1 }];
    let rep = p.gc_orphans(DB, 25, &chain, 20);
    assert!(rep.deleted >= 1, "expected the stale chunk to be collected");
    let chunk_present = |last: u64| {
        store_get(&store, &of_sql::timeline::chunk_key(D1, DB, last)).is_some()
    };
    assert!(!chunk_present(5), "chunk below the straddler must be collected");
    assert!(chunk_present(10), "the straddler chunk must be kept");
    assert!(chunk_present(15));
    assert!(chunk_present(20));
    assert!(chunk_present(25));
}

/// Object store that paginates listings two keys at a time and records the
/// prefixes it was asked for (issue #990 pagination control).
struct PagingStore {
    inner: Arc<MemoryStore>,
    prefixes: Arc<std::sync::Mutex<Vec<String>>>,
}

impl PagingStore {
    async fn page(
        &self,
        prefix: &str,
        start_after: Option<&str>,
    ) -> Result<of_objstore::ListPage, StoreError> {
        self.prefixes.lock().unwrap().push(prefix.to_string());
        let mut page = self.inner.list(prefix).await?;
        page.entries.sort_by(|a, b| a.key.cmp(&b.key));
        if let Some(after) = start_after {
            page.entries.retain(|e| e.key.as_str() > after);
        }
        let truncated = page.entries.len() > 2;
        page.entries.truncate(2);
        Ok(of_objstore::ListPage {
            entries: page.entries,
            truncated,
        })
    }
}

#[async_trait::async_trait]
impl ObjectStore for PagingStore {
    async fn get(&self, key: &str) -> Result<Option<of_objstore::StoredObject>, StoreError> {
        self.inner.get(key).await
    }
    async fn head(&self, key: &str) -> Result<Option<of_objstore::ObjectMeta>, StoreError> {
        self.inner.head(key).await
    }
    async fn put_if_none_match(&self, key: &str, body: &[u8]) -> Result<String, StoreError> {
        self.inner.put_if_none_match(key, body).await
    }
    async fn put_if_match(
        &self,
        key: &str,
        expected: &str,
        body: &[u8],
    ) -> Result<String, StoreError> {
        self.inner.put_if_match(key, expected, body).await
    }
    async fn put(&self, key: &str, body: &[u8]) -> Result<String, StoreError> {
        self.inner.put(key, body).await
    }
    async fn list(&self, prefix: &str) -> Result<of_objstore::ListPage, StoreError> {
        self.page(prefix, None).await
    }
    async fn list_after(
        &self,
        prefix: &str,
        start_after: Option<&str>,
    ) -> Result<of_objstore::ListPage, StoreError> {
        self.page(prefix, start_after).await
    }
    async fn delete(&self, key: &str) -> Result<(), StoreError> {
        self.inner.delete(key).await
    }
    async fn put_file(
        &self,
        key: &str,
        src: &std::path::Path,
        if_none_match: bool,
    ) -> Result<of_objstore::FilePutOutcome, StoreError> {
        self.inner.put_file(key, src, if_none_match).await
    }
}

/// Issue #990: `read_timeline` scopes its listing to the timeline prefix
/// and follows truncated pages instead of failing closed.
#[test]
fn read_timeline_paginates_within_the_timeline_prefix() {
    let tmp = tempfile::tempdir().unwrap();
    let mem = Arc::new(MemoryStore::new());
    for last in 1..=5u64 {
        let entry = of_sql::timeline::TimelineEntry {
            lsn: last,
            epoch: 1,
            committed_at_ms: last * 10,
        };
        of_objstore::block_on_store(mem.put(
            &of_sql::timeline::chunk_key(D1, DB, last),
            &of_sql::timeline::encode_chunk(DB, &[entry]),
        ))
        .unwrap();
    }
    let prefixes = Arc::new(std::sync::Mutex::new(Vec::new()));
    let store: Arc<dyn ObjectStore> = Arc::new(PagingStore {
        inner: mem,
        prefixes: prefixes.clone(),
    });
    let clock = Arc::new(TestClock::new(1_000_000));
    let p = persister(store, clock, tmp.path().join("writer"), 0);
    let idx = p.read_timeline(DB).unwrap();
    assert_eq!(idx.len(), 5, "all chunks across pages must merge");
    assert_eq!(idx.latest().unwrap().lsn, 5);
    let seen = prefixes.lock().unwrap();
    assert!(!seen.is_empty());
    assert!(
        seen.iter().all(|prefix| prefix.ends_with("/timeline/")),
        "listings must stay under the timeline prefix: {seen:?}"
    );
}
