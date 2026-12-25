//! DO failover stage 1 (docs/do-failover.md): unplanned takeover
//! after lease EXPIRY (no fence, no handoff). Real sqlite WAL dbs,
//! real snapshot upload/restore and WAL replay over `MemoryStore`
//! (same conditional-write semantics as the fs/s3 clients), with a
//! shared injectable clock so the `expires + margin` takeover barrier
//! is exercised at its exact boundary. No workerd needed.

use of_host::do_placement::{DoPlacement, PlacementEpoch, PlacementError, PlacementScope};
use of_host::do_placement_store::{ManifestDoPlacement, SnapKind};
use of_host::do_snapshot::{restore_snapshot, upload_snapshot, DoSnapOp};
use of_host::do_wal::{replay_for_restore, DoWalReplicator, WalCfg};
use of_objstore::{MemoryStore, ObjectStore, StoreError};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

const CK: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const T0: u64 = 1_000_000;
const LEASE_MS: u64 = 10_000;
const MARGIN_MS: u64 = 1_000;

fn tmpdir(tag: &str) -> PathBuf {
    let d = Path::new("target/tmp-do-failover").join(tag);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn scope(class_dir: PathBuf) -> PlacementScope {
    PlacementScope {
        tenant: "team".into(),
        worker: "w".into(),
        class_key: CK.into(),
        class_dir,
    }
}

type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

fn clock() -> (Arc<AtomicU64>, Clock) {
    let t = Arc::new(AtomicU64::new(T0));
    let t2 = t.clone();
    (t, Arc::new(move || t2.load(Ordering::SeqCst)))
}

fn wal_cfg() -> WalCfg {
    WalCfg {
        enabled: true,
        tick_ms: 0, // tests drive ticks explicitly
        max_dbs: 8,
        max_pending_bytes: 256 << 20,
        max_segment_bytes: 1 << 20,
        upload_attempts: 1,
        tick_upload_budget_ms: 500,
        idle_stop_ms: u64::MAX,
        flush_max_ms: 5_000,
        gc_max_per_tick: 64,
        replay_max_bytes: 1 << 30,
        rebaseline_chain_bytes: 1 << 29,
        baseline_backoff_max_ms: 1_800_000,
    }
}

fn mk_db(dir: &Path) -> rusqlite::Connection {
    let c = rusqlite::Connection::open(dir.join("obj1.sqlite")).unwrap();
    c.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;")
        .unwrap();
    c.execute_batch("CREATE TABLE IF NOT EXISTS t(k TEXT PRIMARY KEY, v TEXT)")
        .unwrap();
    c
}

fn put(c: &rusqlite::Connection, k: &str, v: &str) {
    c.execute("INSERT OR REPLACE INTO t VALUES (?1,?2)", [k, v])
        .unwrap();
}

fn get_val(dir: &Path, k: &str) -> Option<String> {
    let c = rusqlite::Connection::open(dir.join("obj1.sqlite")).unwrap();
    c.query_row("SELECT v FROM t WHERE k=?1", [k], |r| r.get(0))
        .ok()
}

fn seg_count(store: &Arc<dyn ObjectStore>) -> usize {
    let page = of_objstore::block_on_store(store.list(&format!("do/{CK}/wal/"))).unwrap();
    assert!(!page.truncated);
    page.entries
        .iter()
        .filter(|e| e.key.ends_with(".seg"))
        .count()
}

/// Store wrapper that can be cut off from the holder's side only
/// (a network partition between pod A and the bucket).
struct Partitionable {
    inner: Arc<dyn ObjectStore>,
    down: Arc<AtomicBool>,
}

impl Partitionable {
    fn check(&self) -> Result<(), StoreError> {
        if self.down.load(Ordering::SeqCst) {
            Err(StoreError::unavailable(true, "partitioned"))
        } else {
            Ok(())
        }
    }
}

#[async_trait::async_trait]
impl ObjectStore for Partitionable {
    async fn get(&self, k: &str) -> Result<Option<of_objstore::StoredObject>, StoreError> {
        self.check()?;
        self.inner.get(k).await
    }
    async fn head(&self, k: &str) -> Result<Option<of_objstore::ObjectMeta>, StoreError> {
        self.check()?;
        self.inner.head(k).await
    }
    async fn put_if_none_match(&self, k: &str, b: &[u8]) -> Result<String, StoreError> {
        self.check()?;
        self.inner.put_if_none_match(k, b).await
    }
    async fn put_if_match(&self, k: &str, e: &str, b: &[u8]) -> Result<String, StoreError> {
        self.check()?;
        self.inner.put_if_match(k, e, b).await
    }
    async fn put(&self, k: &str, b: &[u8]) -> Result<String, StoreError> {
        self.check()?;
        self.inner.put(k, b).await
    }
    async fn list(&self, p: &str) -> Result<of_objstore::ListPage, StoreError> {
        self.check()?;
        self.inner.list(p).await
    }
    async fn delete(&self, k: &str) -> Result<(), StoreError> {
        self.check()?;
        self.inner.delete(k).await
    }
}

/// Holder A's writer: acquire, claim, WAL tail, one baseline
/// snapshot (seq 42) and one post-baseline commit uploaded as a WAL
/// segment. Returns the live connection and the replicator.
fn run_holder(
    store: &Arc<dyn ObjectStore>,
    plc: &ManifestDoPlacement,
    sc: &PlacementScope,
    clk: &Clock,
    tmp: &Path,
) -> (rusqlite::Connection, DoWalReplicator, PlacementEpoch) {
    let lease = plc.acquire(sc).unwrap();
    assert_eq!(lease.epoch.0, 1);
    plc.claim_writer(sc, lease.epoch).unwrap();
    let conn = mk_db(&sc.class_dir);
    put(&conn, "a", "1");
    let rep = DoWalReplicator::new(wal_cfg(), store.clone(), tmp.join("walstage"), clk.clone());
    rep.start(sc, lease.epoch.0, 0);
    rep.tick(&sc.class_key);
    rep.on_snapshot_begin(&sc.class_key, 42);
    upload_snapshot(
        store,
        plc,
        sc,
        lease.epoch,
        42,
        &tmp.join("snapstage"),
        SnapKind::Periodic,
        Some(&|| rep.on_snapshot_image_taken(&sc.class_key, 42)),
    )
    .expect("baseline snapshot");
    rep.on_snapshot_committed(&sc.class_key, 42);
    put(&conn, "b", "2");
    rep.tick(&sc.class_key);
    assert!(seg_count(store) >= 1, "post-baseline commit uploaded");
    (conn, rep, lease.epoch)
}

/// Takeover pass B runs after a successful acquire: restore the
/// recorded snapshot into B's own dir, then replay the dead holder's
/// WAL chain keyed by the record's `writer_epoch` (as the supervisor
/// does). Returns the replay report.
fn takeover_restore(
    store: &Arc<dyn ObjectStore>,
    b: &ManifestDoPlacement,
    sc_b: &PlacementScope,
) -> of_host::do_wal::ReplayReport {
    let rec = b.record(sc_b).unwrap().expect("record");
    let snap = rec.snapshot.clone().expect("committed baseline");
    assert!(restore_snapshot(store, &snap, sc_b, false, None).unwrap());
    replay_for_restore(
        store,
        CK,
        &sc_b.class_dir,
        Some(&snap),
        rec.writer_epoch,
        1 << 30,
        "team",
    )
    .unwrap()
}

/// Store whose conditional write APPLIES and then reports failure —
/// the shape of a dropped response / timeout after the CAS landed.
/// `fail_put_if_match` gates the fault so earlier commits behave.
struct ApplyThenFail {
    inner: Arc<dyn ObjectStore>,
    fail_put_if_match: Arc<AtomicBool>,
}

#[async_trait::async_trait]
impl ObjectStore for ApplyThenFail {
    async fn get(&self, k: &str) -> Result<Option<of_objstore::StoredObject>, StoreError> {
        self.inner.get(k).await
    }
    async fn head(&self, k: &str) -> Result<Option<of_objstore::ObjectMeta>, StoreError> {
        self.inner.head(k).await
    }
    async fn put_if_none_match(&self, k: &str, b: &[u8]) -> Result<String, StoreError> {
        self.inner.put_if_none_match(k, b).await
    }
    async fn put_if_match(&self, k: &str, e: &str, b: &[u8]) -> Result<String, StoreError> {
        let applied = self.inner.put_if_match(k, e, b).await;
        if self.fail_put_if_match.load(Ordering::SeqCst) {
            return Err(StoreError::unavailable(true, "commit response lost"));
        }
        applied
    }
    async fn put(&self, k: &str, b: &[u8]) -> Result<String, StoreError> {
        self.inner.put(k, b).await
    }
    async fn list(&self, p: &str) -> Result<of_objstore::ListPage, StoreError> {
        self.inner.list(p).await
    }
    async fn delete(&self, k: &str) -> Result<(), StoreError> {
        self.inner.delete(k).await
    }
}

/// #423: a snapshot commit whose CAS APPLIED but whose response was
/// lost must not be treated as failed. The record already references
/// the new baseline, so `on_snapshot_failed` would roll the WAL
/// labels back and every later commit would land under a label the
/// committed baseline can never adopt — silent RPO loss until the
/// next baseline. The commit is confirmed from the record, the label
/// stays forward, and a restore from that record replays the later
/// frames.
#[test]
fn ambiguous_snapshot_commit_keeps_wal_labels_forward() {
    let tmp = tmpdir("ambiguous-commit");
    let (_now, clk) = clock();
    let raw: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let fail_put_if_match = Arc::new(AtomicBool::new(false));
    let store: Arc<dyn ObjectStore> = Arc::new(ApplyThenFail {
        inner: raw.clone(),
        fail_put_if_match: fail_put_if_match.clone(),
    });
    let a = ManifestDoPlacement::new(store.clone(), "pod-a", LEASE_MS, MARGIN_MS)
        .with_clock(clk.clone());
    let dir_a = tmp.join("a");
    std::fs::create_dir_all(&dir_a).unwrap();
    let sc_a = scope(dir_a);
    let lease = a.acquire(&sc_a).unwrap();
    a.claim_writer(&sc_a, lease.epoch).unwrap();
    let conn = mk_db(&sc_a.class_dir);
    put(&conn, "a", "1");
    let rep = DoWalReplicator::new(wal_cfg(), store.clone(), tmp.join("walstage"), clk.clone());
    rep.start(&sc_a, lease.epoch.0, 0);
    rep.tick(&sc_a.class_key);

    // Baseline 42 commits normally; b is a post-baseline commit and
    // will be inside the NEXT image.
    rep.on_snapshot_begin(&sc_a.class_key, 42);
    upload_snapshot(
        &store,
        &a,
        &sc_a,
        lease.epoch,
        42,
        &tmp.join("snapstage"),
        SnapKind::Periodic,
        Some(&|| rep.on_snapshot_image_taken(&sc_a.class_key, 42)),
    )
    .expect("baseline 42");
    rep.on_snapshot_committed(&sc_a.class_key, 42);
    put(&conn, "b", "2");
    rep.tick(&sc_a.class_key);

    // Baseline 100: the placement CAS lands, then the call fails.
    fail_put_if_match.store(true, Ordering::SeqCst);
    rep.on_snapshot_begin(&sc_a.class_key, 100);
    let committed = upload_snapshot(
        &store,
        &a,
        &sc_a,
        lease.epoch,
        100,
        &tmp.join("snapstage2"),
        SnapKind::Periodic,
        Some(&|| rep.on_snapshot_image_taken(&sc_a.class_key, 100)),
    );
    fail_put_if_match.store(false, Ordering::SeqCst);
    // Exactly the supervisor's branch on the upload result.
    match committed {
        Ok(r) => rep.on_snapshot_committed(&sc_a.class_key, r.seq),
        Err(_) => rep.on_snapshot_failed(&sc_a.class_key),
    }

    // c commits after the image and must remain covered by the
    // stream under the committed baseline's label.
    put(&conn, "c", "3");
    rep.tick(&sc_a.class_key);

    // Restore from the record exactly as a takeover would.
    let rec = a.record(&sc_a).unwrap().expect("record");
    let snap = rec.snapshot.clone().expect("committed baseline");
    assert_eq!(
        (snap.epoch, snap.seq),
        (lease.epoch.0, 100),
        "the applied commit is the recorded baseline"
    );
    let sc_b = scope(tmp.join("b"));
    assert!(restore_snapshot(&raw, &snap, &sc_b, false, None).unwrap());
    let report = replay_for_restore(
        &raw,
        CK,
        &sc_b.class_dir,
        Some(&snap),
        rec.writer_epoch,
        1 << 30,
        "team",
    )
    .unwrap();
    assert!(!report.epoch_mismatch && !report.truncated, "{report:?}");
    assert_eq!(get_val(&sc_b.class_dir, "a").as_deref(), Some("1"));
    assert_eq!(
        get_val(&sc_b.class_dir, "b").as_deref(),
        Some("2"),
        "pre-image commit is in the baseline"
    );
    assert_eq!(
        get_val(&sc_b.class_dir, "c").as_deref(),
        Some("3"),
        "post-image commit must replay under the committed baseline"
    );
    conn.close().ok();
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn expired_lease_takeover_restores_snapshot_plus_wal_chain() {
    let tmp = tmpdir("expired");
    let (now, clk) = clock();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let a = ManifestDoPlacement::new(store.clone(), "pod-a", LEASE_MS, MARGIN_MS)
        .with_clock(clk.clone());
    let b = ManifestDoPlacement::new(store.clone(), "pod-b", LEASE_MS, MARGIN_MS)
        .with_clock(clk.clone());
    let dir_a = tmp.join("a");
    std::fs::create_dir_all(&dir_a).unwrap();
    let sc_a = scope(dir_a);
    let (conn, rep, epoch_a) = run_holder(&store, &a, &sc_a, &clk, &tmp);

    // A commits once more but the commit is never ticked to the
    // store: this is the bounded RPO tail, expected to be lost.
    put(&conn, "c", "3");
    // A dies without fencing or releasing: no more renews, no more
    // ticks. Its lease record is left as-is.
    drop(rep);
    conn.close().ok();

    let expires = T0 + LEASE_MS;
    let sc_b = scope(tmp.join("b"));

    // Inside the lease and the margin window: refused, with the
    // holder's expiry surfaced for the retry log.
    for t in [
        T0 + 1,
        expires - MARGIN_MS,
        expires,
        expires + MARGIN_MS - 1,
    ] {
        now.store(t, Ordering::SeqCst);
        match b.acquire(&sc_b) {
            Err(PlacementError::Fenced { current, until_ms }) => {
                assert_eq!(current, epoch_a.0);
                assert_eq!(until_ms, expires);
            }
            other => panic!("t={t}: expected Fenced while held, got {other:?}"),
        }
    }

    // Exactly expires + margin: free. B takes epoch N+1.
    now.store(expires + MARGIN_MS, Ordering::SeqCst);
    let lease_b = b.acquire(&sc_b).unwrap();
    assert_eq!(lease_b.epoch.0, epoch_a.0 + 1);

    // Restore baseline + replay A's uploaded chain.
    let report = takeover_restore(&store, &b, &sc_b);
    assert!(!report.epoch_mismatch && !report.truncated, "{report:?}");
    assert!(report.segs_applied >= 1);
    let dir_b = &sc_b.class_dir;
    assert_eq!(get_val(dir_b, "a").as_deref(), Some("1"), "baseline row");
    assert_eq!(
        get_val(dir_b, "b").as_deref(),
        Some("2"),
        "uploaded WAL row"
    );
    assert_eq!(get_val(dir_b, "c"), None, "un-uploaded tail is the RPO");

    // B claims the writer role; A is fenced everywhere.
    b.claim_writer(&sc_b, lease_b.epoch).unwrap();
    assert!(matches!(
        a.renew(&sc_a, epoch_a),
        Err(PlacementError::Fenced { .. })
    ));
    let rec = b.record(&sc_b).unwrap().unwrap();
    assert_eq!((rec.epoch, rec.writer_epoch), (2, 2));
    assert_eq!(rec.holder, "pod-b");
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn partitioned_holder_stops_before_takeover_and_late_segments_unreferenced() {
    let tmp = tmpdir("partition");
    let (now, clk) = clock();
    let raw: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let down = Arc::new(AtomicBool::new(false));
    // A talks to the bucket through the partitionable wrapper; B and
    // the assertions see the bucket directly.
    let a_store: Arc<dyn ObjectStore> = Arc::new(Partitionable {
        inner: raw.clone(),
        down: down.clone(),
    });
    let a = ManifestDoPlacement::new(a_store.clone(), "pod-a", LEASE_MS, MARGIN_MS)
        .with_clock(clk.clone());
    let b =
        ManifestDoPlacement::new(raw.clone(), "pod-b", LEASE_MS, MARGIN_MS).with_clock(clk.clone());
    let dir_a = tmp.join("a");
    std::fs::create_dir_all(&dir_a).unwrap();
    let sc_a = scope(dir_a);
    let (conn, rep, epoch_a) = run_holder(&a_store, &a, &sc_a, &clk, &tmp);
    let segs_before = seg_count(&raw);
    let lease_expires = T0 + LEASE_MS;

    // The partition begins. A's renew window opens at expires - 2*margin
    // and every renew fails (transient store error, not Fenced).
    down.store(true, Ordering::SeqCst);
    now.store(lease_expires - a.renew_margin_ms(), Ordering::SeqCst);
    assert!(matches!(
        a.renew(&sc_a, epoch_a),
        Err(PlacementError::Store(_))
    ));
    // A keeps accepting writes locally, but nothing reaches the store.
    put(&conn, "c", "3");
    rep.tick(&sc_a.class_key);
    assert_eq!(seg_count(&raw), segs_before, "no upload while partitioned");

    // The supervisor's kill deadline for a still-failing renew is
    // expires - kill_margin. It lies strictly before the earliest
    // instant any other pod may acquire (expires + acquirer margin),
    // by 2*margin: that gap is the bound on kill latency + skew.
    let kill_at = lease_expires - a.kill_margin_ms();
    let takeover_at = lease_expires + b.margin_ms;
    assert_eq!(takeover_at - kill_at, 2 * MARGIN_MS);
    assert!(a.stop_write_bound_ms() >= LEASE_MS);

    // A is killed at kill_at (modelled: its workerd is gone and its
    // replicator no longer ticks for the rest of the window). B is
    // still refused right up to the barrier.
    let sc_b = scope(tmp.join("b"));
    now.store(takeover_at - 1, Ordering::SeqCst);
    assert!(matches!(
        b.acquire(&sc_b),
        Err(PlacementError::Fenced { .. })
    ));
    now.store(takeover_at, Ordering::SeqCst);
    let lease_b = b.acquire(&sc_b).unwrap();
    assert_eq!(lease_b.epoch.0, epoch_a.0 + 1);
    let report = takeover_restore(&raw, &b, &sc_b);
    assert!(!report.epoch_mismatch && !report.truncated, "{report:?}");
    assert_eq!(get_val(&sc_b.class_dir, "b").as_deref(), Some("2"));
    assert_eq!(
        get_val(&sc_b.class_dir, "c"),
        None,
        "partitioned write never served"
    );
    b.claim_writer(&sc_b, lease_b.epoch).unwrap();
    let snap_before = b.record(&sc_b).unwrap().unwrap().snapshot.unwrap();

    // The partition heals and a zombie A (kill failed / delayed)
    // flushes late: a WAL segment lands under epoch N, but every
    // placement operation it attempts is fenced.
    down.store(false, Ordering::SeqCst);
    put(&conn, "d", "4");
    rep.tick(&sc_a.class_key);
    assert!(
        seg_count(&raw) > segs_before,
        "late segment is physically written"
    );
    assert!(matches!(
        a.renew(&sc_a, epoch_a),
        Err(PlacementError::Fenced { .. })
    ));
    let late_snap = upload_snapshot(
        &a_store,
        &a,
        &sc_a,
        epoch_a,
        43,
        &tmp.join("snapstage2"),
        SnapKind::Periodic,
        None,
    );
    assert!(matches!(late_snap, Err(DoSnapOp::Fenced)));

    // The record still references only the pre-takeover baseline, and
    // a fresh restore never adopts A's late segments: the baseline
    // epoch (N) no longer matches the claimed writer epoch (N+1).
    let rec_after = b.record(&sc_b).unwrap().unwrap();
    assert_eq!(rec_after.epoch, 2);
    assert_eq!(rec_after.holder, "pod-b");
    let snap_after = rec_after.snapshot.clone().unwrap();
    assert_eq!(
        (snap_after.epoch, snap_after.seq),
        (snap_before.epoch, snap_before.seq)
    );
    let fresh = tmp.join("fresh");
    let sc_f = scope(fresh.clone());
    assert!(restore_snapshot(&raw, &snap_after, &sc_f, false, None).unwrap());
    let r = replay_for_restore(
        &raw,
        CK,
        &fresh,
        Some(&snap_after),
        rec_after.writer_epoch,
        1 << 30,
        "team",
    )
    .unwrap();
    assert!(r.epoch_mismatch, "late epoch-N segments vetoed");
    assert_eq!(r.segs_applied, 0);
    assert_eq!(get_val(&fresh, "d"), None);
    assert_eq!(get_val(&fresh, "c"), None);
    conn.close().ok();
    let _ = std::fs::remove_dir_all(&tmp);
}

/// Stage 2 (docs/do-failover.md): a pod that returns (readmitted after
/// an operator exclusion, or simply re-acquiring after a takeover by
/// another pod) with a local class dir stamped by an OLDER lease epoch
/// must not silently serve that data. When the bytes diverge from the
/// committed baseline but are healthy, the marker alone cannot prove
/// whether they are stale or newer than the baseline (the marker write
/// itself may have failed). The restore therefore fails closed and
/// leaves every byte untouched; only a byte-identical baseline-shaped
/// dir takes the replace/replay path.
#[test]
fn returning_pod_with_older_epoch_dir_fails_closed_without_touching_data() {
    use of_host::do_snapshot::{local_dir_epoch, mark_local_dir_epoch};
    let tmp = tmpdir("stale-dir");
    let (now, clk) = clock();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let a = ManifestDoPlacement::new(store.clone(), "pod-a", LEASE_MS, MARGIN_MS)
        .with_clock(clk.clone());
    let b = ManifestDoPlacement::new(store.clone(), "pod-b", LEASE_MS, MARGIN_MS)
        .with_clock(clk.clone());

    // Pod A holds epoch 1 and writes rows that will become stale.
    let dir_a = tmp.join("a").join("cls");
    std::fs::create_dir_all(&dir_a).unwrap();
    let sc_a = scope(dir_a.clone());
    let lease_a = a.acquire(&sc_a).unwrap();
    assert_eq!(lease_a.epoch.0, 1);
    a.claim_writer(&sc_a, lease_a.epoch).unwrap();
    let conn = mk_db(&dir_a);
    put(&conn, "k", "stale-from-a");
    put(&conn, "only-a", "x");
    conn.close().ok();
    mark_local_dir_epoch(&sc_a, lease_a.epoch.0).unwrap();
    assert_eq!(local_dir_epoch(&sc_a), Some(1));

    // A is excluded/dead; B takes over at epoch 2 and commits a newer
    // baseline that does not contain A's private row.
    now.store(T0 + LEASE_MS + MARGIN_MS, Ordering::SeqCst);
    let dir_b = tmp.join("b").join("cls");
    std::fs::create_dir_all(&dir_b).unwrap();
    let sc_b = scope(dir_b.clone());
    let lease_b = b.acquire(&sc_b).unwrap();
    assert_eq!(lease_b.epoch.0, 2);
    b.claim_writer(&sc_b, lease_b.epoch).unwrap();
    let conn_b = mk_db(&dir_b);
    put(&conn_b, "k", "fresh-from-b");
    conn_b.close().ok();
    upload_snapshot(
        &store,
        &b,
        &sc_b,
        lease_b.epoch,
        100,
        &tmp.join("snapstage"),
        SnapKind::Periodic,
        None,
    )
    .expect("B baseline");

    // A is readmitted and re-acquires after B's lease lapses (epoch 3).
    now.store(T0 + 2 * (LEASE_MS + MARGIN_MS) + 1, Ordering::SeqCst);
    let lease_a2 = a.acquire(&sc_a).unwrap();
    assert_eq!(lease_a2.epoch.0, 3);
    let rec = a.record(&sc_a).unwrap().unwrap();
    let snap = rec.snapshot.clone().expect("B's committed baseline");
    assert_eq!(snap.epoch, 2);

    // Same decision the supervisor makes (do_switch_pipeline).
    let allow_replace = local_dir_epoch(&sc_a).is_some_and(|e| e < snap.epoch);
    assert!(allow_replace, "older-epoch dir must be flagged stale");

    assert_eq!(get_val(&dir_a, "k").as_deref(), Some("stale-from-a"));
    let err = restore_snapshot(&store, &snap, &sc_a, allow_replace, None).unwrap_err();
    assert!(
        matches!(err, of_host::do_snapshot::DoSnapOp::AmbiguousLocal(_)),
        "healthy divergent data with a stale marker is ambiguous: {err}"
    );
    assert_eq!(
        get_val(&dir_a, "k").as_deref(),
        Some("stale-from-a"),
        "ambiguous local data is never replaced"
    );
    assert_eq!(get_val(&dir_a, "only-a").as_deref(), Some("x"));

    // If the returning dir is byte-identical to the committed baseline,
    // replacing it destroys nothing and preserves the restore-product
    // contract the WAL replay depends on. Seed it from the snapshot
    // payload object itself: SQLite's checkpointed source file is not
    // required to be byte-identical to the online-backup image.
    std::fs::remove_dir_all(&dir_a).unwrap();
    std::fs::create_dir_all(&dir_a).unwrap();
    let object_key = of_host::do_placement_store::snap_file_key(
        &sc_a.class_key,
        snap.epoch,
        snap.seq,
        "obj1.sqlite",
    );
    let object = of_objstore::block_on_store(store.get(&object_key))
        .unwrap()
        .expect("snapshot payload");
    std::fs::write(dir_a.join("obj1.sqlite"), object.body).unwrap();
    assert!(restore_snapshot(&store, &snap, &sc_a, allow_replace, None).unwrap());
    assert_eq!(get_val(&dir_a, "k").as_deref(), Some("fresh-from-b"));
    let _ = std::fs::remove_dir_all(&tmp);
}

// ---------- stage 5: manual cross-cell failover fence ----------

fn migrator(
    store: &Arc<dyn ObjectStore>,
    plc: ManifestDoPlacement,
    tmp: &Path,
) -> of_host::do_migration::Migrator {
    of_host::do_migration::Migrator {
        store: store.clone(),
        placement: Arc::new(plc),
        tmp_root: tmp.join("migstage"),
        stage_timeout: std::time::Duration::from_secs(5),
        reserve_ms: 60_000,
        poll: std::time::Duration::from_millis(5),
        wal_replay_max_bytes: 1 << 30,
    }
}

/// Lost cell A still holds an UNEXPIRED lease (and may be alive). The
/// operator fence stops A renewing and reserves N+1 for B, but B still
/// waits out A's old `expires + margin` so the two never write at once;
/// then B takes N+1, restores snapshot + A's uploaded WAL chain, and
/// nobody else (incl. A's respawn) can take the class meanwhile.
#[test]
fn failover_fence_reserves_target_and_waits_out_old_lease() {
    let tmp = tmpdir("fence");
    let (now, clk) = clock();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let a = ManifestDoPlacement::new(store.clone(), "pod-a", LEASE_MS, MARGIN_MS)
        .with_clock(clk.clone());
    let b = ManifestDoPlacement::new(store.clone(), "pod-b", LEASE_MS, MARGIN_MS)
        .with_clock(clk.clone());
    let c = ManifestDoPlacement::new(store.clone(), "pod-c", LEASE_MS, MARGIN_MS)
        .with_clock(clk.clone());
    let dir_a = tmp.join("a");
    std::fs::create_dir_all(&dir_a).unwrap();
    let sc_a = scope(dir_a);
    let (conn, rep, epoch_a) = run_holder(&store, &a, &sc_a, &clk, &tmp);
    drop(rep);
    conn.close().ok();

    // Mid-lease: B is refused (the A cell is "lost" but not yet expired).
    now.store(T0 + 1_000, Ordering::SeqCst);
    let sc_b = scope(tmp.join("b"));
    assert!(matches!(
        b.acquire(&sc_b),
        Err(PlacementError::Fenced { .. })
    ));

    // The operator fences from a surviving host (holder "ops-host").
    let ops = ManifestDoPlacement::new(store.clone(), "ops-host", LEASE_MS, MARGIN_MS)
        .with_clock(clk.clone());
    let mig = migrator(&store, ops, &tmp);

    // Wrong epoch view: refused, record untouched.
    assert!(mig.failover_fence(&sc_b, "pod-b", epoch_a.0 + 5).is_err());
    assert!(matches!(
        b.acquire(&sc_b),
        Err(PlacementError::Fenced { .. })
    ));

    let a_expires = b.record(&sc_b).unwrap().unwrap().expires_at_ms;
    let out = mig.failover_fence(&sc_b, "pod-b", epoch_a.0).unwrap();
    assert_eq!(out.fenced_epoch, Some(epoch_a.0));
    assert_eq!(out.previous_holder, "pod-a");
    assert!(!out.already_fenced);

    // Idempotent re-drive for the same target; a different target is refused.
    let again = mig.failover_fence(&sc_b, "pod-b", epoch_a.0).unwrap();
    assert!(again.already_fenced);
    assert!(mig.failover_fence(&sc_b, "pod-c", epoch_a.0).is_err());

    // A is fenced: its next renew fails terminally.
    assert!(matches!(
        a.renew(&sc_a, epoch_a),
        Err(PlacementError::Fenced { .. })
    ));
    // Another cell, and the fenced source's respawn, cannot take it
    // (inside the old lease they hit the expiry gate first).
    let sc_c = scope(tmp.join("c"));
    assert!(matches!(
        c.acquire(&sc_c),
        Err(PlacementError::Fenced { .. } | PlacementError::Reserved { .. })
    ));
    assert!(matches!(
        a.acquire(&sc_a),
        Err(PlacementError::Fenced { .. } | PlacementError::Reserved { .. })
    ));

    // Inside A's old lease even the reserved target is refused: A may
    // still be writing until `expires - margin`.
    assert!(matches!(
        b.acquire(&sc_b),
        Err(PlacementError::Fenced { .. })
    ));
    // Past `expires + margin`: still reserved for B against others.
    now.store(a_expires + MARGIN_MS + 1, Ordering::SeqCst);
    assert!(matches!(
        c.acquire(&sc_c),
        Err(PlacementError::Reserved { .. })
    ));
    let lease_b = b.acquire(&sc_b).unwrap();
    assert_eq!(lease_b.epoch.0, epoch_a.0 + 1);
    let report = takeover_restore(&store, &b, &sc_b);
    assert!(!report.epoch_mismatch && !report.truncated, "{report:?}");
    assert_eq!(get_val(&sc_b.class_dir, "a").as_deref(), Some("1"));
    assert_eq!(get_val(&sc_b.class_dir, "b").as_deref(), Some("2"));
    assert_eq!(get_val(&sc_b.class_dir, "c"), None, "un-uploaded tail lost");
}

/// Refusals: a class this host itself holds (use do-migrate), no
/// record, and a record that already moved on (live E+1 elsewhere).
#[test]
fn failover_fence_refuses_local_holder_missing_record_and_moved_on() {
    let tmp = tmpdir("fence-refuse");
    let (now, clk) = clock();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let a = ManifestDoPlacement::new(store.clone(), "pod-a", LEASE_MS, MARGIN_MS)
        .with_clock(clk.clone());
    let sc = scope(tmp.join("a"));
    std::fs::create_dir_all(&sc.class_dir).unwrap();

    let a2 = ManifestDoPlacement::new(store.clone(), "pod-a", LEASE_MS, MARGIN_MS)
        .with_clock(clk.clone());
    let mig_a = migrator(&store, a2, &tmp);
    assert!(mig_a.failover_fence(&sc, "pod-b", 1).is_err(), "no record");

    let lease = a.acquire(&sc).unwrap();
    let err = mig_a
        .failover_fence(&sc, "pod-b", lease.epoch.0)
        .unwrap_err();
    assert!(err.to_string().contains("held by this host"), "{err}");
    // The live lease is untouched.
    a.renew(&sc, lease.epoch).unwrap();

    // Record moved on to a live E+1 elsewhere: a stale view cannot fence it.
    let ops =
        ManifestDoPlacement::new(store.clone(), "ops", LEASE_MS, MARGIN_MS).with_clock(clk.clone());
    let mig_ops = migrator(&store, ops, &tmp);
    let a_expires = a.record(&sc).unwrap().unwrap().expires_at_ms;
    mig_ops.failover_fence(&sc, "pod-b", lease.epoch.0).unwrap();
    let b = ManifestDoPlacement::new(store.clone(), "pod-b", LEASE_MS, MARGIN_MS)
        .with_clock(clk.clone());
    now.store(a_expires + MARGIN_MS + 1, Ordering::SeqCst);
    let lb = b.acquire(&sc).unwrap();
    assert!(mig_ops.failover_fence(&sc, "pod-d", lease.epoch.0).is_err());
    b.renew(&sc, lb.epoch).unwrap();
}

/// Review r1: the kept failover expiry survives a planned
/// `fence_for_migration` over the dead-marker, and a lapsed
/// reservation for the same target is re-fenced (not a silent no-op).
#[test]
fn failover_marker_expiry_survives_replan_and_lapsed_reservation_refreshes() {
    let tmp = tmpdir("fence-keep");
    let (now, clk) = clock();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let a = ManifestDoPlacement::new(store.clone(), "pod-a", LEASE_MS, MARGIN_MS)
        .with_clock(clk.clone());
    let b = ManifestDoPlacement::new(store.clone(), "pod-b", LEASE_MS, MARGIN_MS)
        .with_clock(clk.clone());
    let sc = scope(tmp.join("a"));
    std::fs::create_dir_all(&sc.class_dir).unwrap();
    let lease = a.acquire(&sc).unwrap();
    let expires = a.record(&sc).unwrap().unwrap().expires_at_ms;
    let ops =
        ManifestDoPlacement::new(store.clone(), "ops", LEASE_MS, MARGIN_MS).with_clock(clk.clone());
    let mig = migrator(&store, ops, &tmp);
    mig.failover_fence(&sc, "pod-b", lease.epoch.0).unwrap();

    // A planned fence over the failover marker must not clear the expiry.
    let ops2 = ManifestDoPlacement::new(store.clone(), "ops2", LEASE_MS, MARGIN_MS)
        .with_clock(clk.clone());
    ops2.fence_for_migration(&sc, lease.epoch, "pod-b", 5_000)
        .unwrap();
    assert_eq!(b.record(&sc).unwrap().unwrap().expires_at_ms, expires);
    assert!(matches!(b.acquire(&sc), Err(PlacementError::Fenced { .. })));

    // Reservation lapses (target did not converge in time) before the
    // old lease is even past expiry+margin... then a re-drive must
    // re-reserve rather than report idempotent.
    now.store(expires + MARGIN_MS + 1_000_000, Ordering::SeqCst);
    let out = mig.failover_fence(&sc, "pod-b", lease.epoch.0).unwrap();
    assert!(out.already_fenced);
    let rec = b.record(&sc).unwrap().unwrap();
    assert!(
        rec.reserve_until_ms > now.load(Ordering::SeqCst),
        "re-reserved"
    );
    assert_eq!(rec.expires_at_ms, expires, "expiry still kept");
    let c = ManifestDoPlacement::new(store.clone(), "pod-c", LEASE_MS, MARGIN_MS)
        .with_clock(clk.clone());
    assert!(matches!(
        c.acquire(&sc),
        Err(PlacementError::Reserved { .. })
    ));
    b.acquire(&sc).unwrap();
}

/// `POST /v1/do/failover-fence` through the real admin router:
/// idempotency-key mismatch and bad `reservedFor` -> 400, stale epoch
/// -> 409, success -> 200 with the fence summary, replay ->
/// `alreadyFenced`. Router state is built over `MemoryStore` and the
/// shared injectable clock.
#[tokio::test]
async fn failover_fence_http_route_status_codes_and_idempotency() {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use of_host::do_migration::admin::{router, AdminState};
    use of_host::supervisor::{DoStorageView, TenantRegistry};
    use tower::ServiceExt;

    let tmp = tmpdir("fence-http");
    let (_now, clk) = clock();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let a = ManifestDoPlacement::new(store.clone(), "pod-a", LEASE_MS, MARGIN_MS)
        .with_clock(clk.clone());
    let sc = scope(tmp.join("a"));
    std::fs::create_dir_all(&sc.class_dir).unwrap();
    let lease = a.acquire(&sc).unwrap();
    let epoch = lease.epoch.0;

    let registry = TenantRegistry::new();
    registry
        .get_or_create("team")
        .set_do_storage_view(Some(DoStorageView {
            tenant_dir: tmp.clone(),
            worker_classes: std::collections::BTreeMap::from([("w".to_string(), vec![CK.into()])]),
        }));
    // class_dir resolves to tmp/w/CK.
    let ops =
        ManifestDoPlacement::new(store.clone(), "ops", LEASE_MS, MARGIN_MS).with_clock(clk.clone());
    let app = router(AdminState {
        migrator: Arc::new(migrator(&store, ops, &tmp)),
        registry,
        seen: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
    });

    let call = |key: String, expect: u64, reserved: &str| {
        let app = app.clone();
        let body = serde_json::json!({
            "tenantId": "team", "workerId": "w", "uniqueKey": CK,
            "expectEpoch": expect, "reservedFor": reserved,
        });
        async move {
            let resp = app
                .oneshot(
                    Request::post("/v1/do/failover-fence")
                        .header("content-type", "application/json")
                        .header("x-of-do-migrate-key", key)
                        .body(Body::from(body.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            let code = resp.status();
            let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
                .await
                .unwrap();
            let json: serde_json::Value =
                serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
            (code, json)
        }
    };
    let key = |e: u64| format!("team:w:{CK}:{e}");

    let (code, _) = call("wrong".into(), epoch, "pod-b").await;
    assert_eq!(code, StatusCode::BAD_REQUEST, "idempotency mismatch");
    let (code, _) = call(key(epoch), epoch, "pod/b").await;
    assert_eq!(code, StatusCode::BAD_REQUEST, "reservedFor shape");
    let (code, _) = call(key(epoch + 3), epoch + 3, "pod-b").await;
    assert_eq!(code, StatusCode::CONFLICT, "epoch mismatch");
    // None of the refusals fenced anything.
    assert_eq!(a.record(&sc).unwrap().unwrap().holder, "pod-a");

    let (code, j) = call(key(epoch), epoch, "pod-b").await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(j["ok"], true);
    assert_eq!(j["fencedEpoch"], epoch);
    assert_eq!(j["targetEpoch"], epoch + 1);
    assert_eq!(j["previousHolder"], "pod-a");
    assert_eq!(j["alreadyFenced"], false);
    assert_eq!(j["reservedFor"], "pod-b");

    let (code, j) = call(key(epoch), epoch, "pod-b").await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(j["alreadyFenced"], true);
    // A different target is refused while the reservation holds.
    let (code, _) = call(key(epoch), epoch, "pod-c").await;
    assert_eq!(code, StatusCode::CONFLICT);
}

// ---------- control-plane cell form ----------

fn cell_holder(cell: &str, nanos: u64) -> String {
    format!(
        "{cell}:host-{}:1:{nanos}",
        cell.strip_prefix("cell-").unwrap_or(cell)
    )
}

/// The controller form needs no epoch or target id: it fences whichever
/// epoch the lost cell currently owns and reserves the serving host's exact
/// placement holder. A live holder on any other cell is never fenced.
#[test]
fn failover_fence_for_cell_fences_current_epoch_and_refuses_other_cells() {
    let tmp = tmpdir("cell-form");
    let (_now, clk) = clock();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let lost = ManifestDoPlacement::new(
        store.clone(),
        &cell_holder("cell-a", 10),
        LEASE_MS,
        MARGIN_MS,
    )
    .with_clock(clk.clone());
    let target = ManifestDoPlacement::new(
        store.clone(),
        &cell_holder("cell-b", 20),
        LEASE_MS,
        MARGIN_MS,
    )
    .with_clock(clk.clone());
    let sc = scope(tmp.join("class"));
    std::fs::create_dir_all(&sc.class_dir).unwrap();
    let lease = lost.acquire(&sc).unwrap();
    let mig = migrator(&store, target, &tmp);

    let err = mig.failover_fence_for_cell(&sc, "cell-c").unwrap_err();
    assert!(err.to_string().contains("another cell"), "{err}");
    assert_eq!(
        lost.record(&sc).unwrap().unwrap().holder,
        cell_holder("cell-a", 10)
    );

    let out = mig.failover_fence_for_cell(&sc, "cell-a").unwrap();
    assert_eq!(out.fenced_epoch, Some(lease.epoch.0));
    assert_eq!(out.previous_holder, cell_holder("cell-a", 10));
    assert!(!out.already_fenced);
    assert!(!out.no_record);
    let rec = mig.placement.record(&sc).unwrap().unwrap();
    assert!(rec.holder.is_empty());
    assert_eq!(
        rec.reserved_for.as_deref(),
        Some(cell_holder("cell-b", 20).as_str())
    );
    assert_eq!(rec.epoch, lease.epoch.0);

    // The serving host never fences its own cell, even when the record is
    // already a dead-marker.
    let err = mig.failover_fence_for_cell(&sc, "cell-b").unwrap_err();
    assert!(err.to_string().contains("own cell"), "{err}");
}

/// No placement record means exactly that: success with `no_record` and no
/// object-store write. Inventing a record could resurrect a class the lost
/// cell never owned.
#[test]
fn failover_fence_for_cell_missing_record_writes_nothing() {
    let tmp = tmpdir("cell-form-no-record");
    let (_now, clk) = clock();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let target = ManifestDoPlacement::new(
        store.clone(),
        &cell_holder("cell-b", 20),
        LEASE_MS,
        MARGIN_MS,
    )
    .with_clock(clk);
    let sc = scope(tmp.join("missing"));
    let mig = migrator(&store, target, &tmp);

    let out = mig.failover_fence_for_cell(&sc, "cell-a").unwrap();
    assert_eq!(out.fenced_epoch, None);
    assert!(!out.already_fenced);
    assert!(out.no_record);
    assert!(mig.placement.record(&sc).unwrap().is_none());
}

/// A reservation written by an earlier process of the target cell is
/// re-driven to the current process identity. An unexpired reservation for
/// another cell is never stolen.
#[test]
fn failover_fence_for_cell_renews_same_cell_reservation_after_restart() {
    let tmp = tmpdir("cell-form-renew");
    let (now, clk) = clock();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let lost = ManifestDoPlacement::new(
        store.clone(),
        &cell_holder("cell-a", 10),
        LEASE_MS,
        MARGIN_MS,
    )
    .with_clock(clk.clone());
    let before_restart = ManifestDoPlacement::new(
        store.clone(),
        &cell_holder("cell-b", 20),
        LEASE_MS,
        MARGIN_MS,
    )
    .with_clock(clk.clone());
    let sc = scope(tmp.join("class"));
    std::fs::create_dir_all(&sc.class_dir).unwrap();
    let lease = lost.acquire(&sc).unwrap();
    let mig_old = migrator(&store, before_restart, &tmp);
    let first = mig_old.failover_fence_for_cell(&sc, "cell-a").unwrap();
    assert_eq!(first.fenced_epoch, Some(lease.epoch.0));
    assert_eq!(
        mig_old
            .placement
            .record(&sc)
            .unwrap()
            .unwrap()
            .reserved_for
            .as_deref(),
        Some(cell_holder("cell-b", 20).as_str())
    );

    // Simulate a host restart: same cell, new process/start nanos. Replaying
    // the same cell-scoped op must re-reserve for the live process.
    now.store(T0 + 2_000, Ordering::SeqCst);
    let after_restart = ManifestDoPlacement::new(
        store.clone(),
        &cell_holder("cell-b", 30),
        LEASE_MS,
        MARGIN_MS,
    )
    .with_clock(clk.clone());
    let mig_new = migrator(&store, after_restart, &tmp);
    let second = mig_new.failover_fence_for_cell(&sc, "cell-a").unwrap();
    assert!(second.already_fenced);
    assert_eq!(second.fenced_epoch, Some(lease.epoch.0));
    let rec = mig_new.placement.record(&sc).unwrap().unwrap();
    assert_eq!(
        rec.reserved_for.as_deref(),
        Some(cell_holder("cell-b", 30).as_str())
    );

    // The exact current holder remains idempotent.
    let third = mig_new.failover_fence_for_cell(&sc, "cell-a").unwrap();
    assert!(third.already_fenced);
    assert_eq!(
        mig_new
            .placement
            .record(&sc)
            .unwrap()
            .unwrap()
            .reserved_for
            .as_deref(),
        Some(cell_holder("cell-b", 30).as_str())
    );

    // A reservation for a different cell is still ownership while unexpired.
    // Let cell-b's reservation lapse first; even then the exact failover
    // primitive may replace it, but once cell-c wins the CAS cell-b must not
    // steal that newer live reservation.
    now.store(T0 + 80_000, Ordering::SeqCst);
    let other = ManifestDoPlacement::new(
        store.clone(),
        &cell_holder("cell-c", 40),
        LEASE_MS,
        MARGIN_MS,
    )
    .with_clock(clk.clone());
    other
        .fence_for_failover(
            &sc,
            PlacementEpoch(lease.epoch.0),
            &cell_holder("cell-c", 40),
            60_000,
        )
        .unwrap();
    let err = mig_new.failover_fence_for_cell(&sc, "cell-a").unwrap_err();
    assert!(err.to_string().contains("another cell"), "{err}");
    assert_eq!(
        mig_new
            .placement
            .record(&sc)
            .unwrap()
            .unwrap()
            .reserved_for
            .as_deref(),
        Some(cell_holder("cell-c", 40).as_str())
    );
}

/// The CAS primitive itself carries the no-steal rule on every retry, not
/// just in the migrator's first read: a live reservation for one cell is
/// never overwritten merely because the caller knows the epoch.
#[test]
fn failover_fence_primitive_never_steals_an_unexpired_reservation() {
    let tmp = tmpdir("fence-no-steal");
    let (_now, clk) = clock();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let lost = ManifestDoPlacement::new(
        store.clone(),
        &cell_holder("cell-a", 10),
        LEASE_MS,
        MARGIN_MS,
    )
    .with_clock(clk.clone());
    let sc = scope(tmp.join("class"));
    std::fs::create_dir_all(&sc.class_dir).unwrap();
    let lease = lost.acquire(&sc).unwrap();
    let winner = ManifestDoPlacement::new(
        store.clone(),
        &cell_holder("cell-c", 30),
        LEASE_MS,
        MARGIN_MS,
    )
    .with_clock(clk.clone());
    winner
        .fence_for_failover(&sc, lease.epoch, &cell_holder("cell-c", 30), 60_000)
        .unwrap();

    let loser = ManifestDoPlacement::new(
        store.clone(),
        &cell_holder("cell-b", 20),
        LEASE_MS,
        MARGIN_MS,
    )
    .with_clock(clk.clone());
    let err = loser
        .fence_for_failover(&sc, lease.epoch, &cell_holder("cell-b", 20), 60_000)
        .unwrap_err();
    assert!(err.to_string().contains("another target"), "{err}");
    assert_eq!(
        loser.record(&sc).unwrap().unwrap().reserved_for.as_deref(),
        Some(cell_holder("cell-c", 30).as_str())
    );

    // Exact re-drive by the winner remains idempotent.
    winner
        .fence_for_failover(&sc, lease.epoch, &cell_holder("cell-c", 30), 60_000)
        .unwrap();
}

/// `POST /v1/do/failover-fence` controller form: distinct idempotency key,
/// no epoch/target input, null epochs for a missing record, and host-local
/// previous-holder identity confined to the host response/log path.
#[tokio::test]
async fn failover_fence_http_controller_form_statuses_idempotency_and_no_record() {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use of_host::do_migration::admin::{router, AdminState};
    use of_host::supervisor::{DoStorageView, TenantRegistry};
    use tower::ServiceExt;

    let tmp = tmpdir("fence-http-cell");
    let (_now, clk) = clock();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let lost = ManifestDoPlacement::new(
        store.clone(),
        &cell_holder("cell-a", 10),
        LEASE_MS,
        MARGIN_MS,
    )
    .with_clock(clk.clone());
    let sc = scope(tmp.join("w").join(CK));
    std::fs::create_dir_all(&sc.class_dir).unwrap();
    let lease = lost.acquire(&sc).unwrap();
    let epoch = lease.epoch.0;
    let missing_key = "d".repeat(64);

    let registry = TenantRegistry::new();
    registry
        .get_or_create("team")
        .set_do_storage_view(Some(DoStorageView {
            tenant_dir: tmp.clone(),
            worker_classes: std::collections::BTreeMap::from([(
                "w".to_string(),
                vec![CK.into(), missing_key.clone()],
            )]),
        }));
    let serving_holder = cell_holder("cell-b", 20);
    let serving = ManifestDoPlacement::new(store.clone(), &serving_holder, LEASE_MS, MARGIN_MS)
        .with_clock(clk.clone());
    let app = router(AdminState {
        migrator: Arc::new(migrator(&store, serving, &tmp)),
        registry,
        seen: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
    });

    let call = |key: String, body: serde_json::Value| {
        let app = app.clone();
        async move {
            let resp = app
                .oneshot(
                    Request::post("/v1/do/failover-fence")
                        .header("content-type", "application/json")
                        .header("x-of-do-migrate-key", key)
                        .body(Body::from(body.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            let code = resp.status();
            let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
                .await
                .unwrap();
            let json: serde_json::Value =
                serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
            (code, json)
        }
    };
    let body = |class: &str, lost_cell: &str| {
        serde_json::json!({
            "tenantId": "team", "workerId": "w", "uniqueKey": class,
            "expectHolderCell": lost_cell, "reserveForSelf": true,
        })
    };
    let idem = |class: &str, lost_cell: &str| format!("team:w:{class}:cell:{lost_cell}");

    let (code, _) = call("wrong".into(), body(CK, "cell-a")).await;
    assert_eq!(
        code,
        StatusCode::BAD_REQUEST,
        "controller idempotency mismatch"
    );
    let (code, _) = call(idem(CK, "cell-a"), body(CK, "Cell-A")).await;
    assert_eq!(code, StatusCode::BAD_REQUEST, "cell shape");
    let mut mixed = body(CK, "cell-a");
    mixed["expectEpoch"] = serde_json::json!(epoch);
    mixed["reservedFor"] = serde_json::json!("pod-b");
    let (code, _) = call(idem(CK, "cell-a"), mixed).await;
    assert_eq!(code, StatusCode::BAD_REQUEST, "forms are exclusive");
    let (code, _) = call(idem(CK, "cell-b"), body(CK, "cell-b")).await;
    assert_eq!(
        code,
        StatusCode::CONFLICT,
        "serving cell is never the lost cell"
    );

    let (code, j) = call(idem(CK, "cell-a"), body(CK, "cell-a")).await;
    assert_eq!(code, StatusCode::OK, "{j}");
    assert_eq!(j["ok"], true);
    assert_eq!(j["fencedEpoch"], epoch);
    assert_eq!(j["targetEpoch"], epoch + 1);
    assert_eq!(j["alreadyFenced"], false);
    assert_eq!(j["noRecord"], false);
    assert_eq!(j["reservedFor"], serving_holder);
    assert_eq!(j["previousHolder"], cell_holder("cell-a", 10));

    let (code, j) = call(idem(CK, "cell-a"), body(CK, "cell-a")).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(j["alreadyFenced"], true);
    assert_eq!(j["noRecord"], false);

    let (code, j) = call(idem(&missing_key, "cell-a"), body(&missing_key, "cell-a")).await;
    assert_eq!(code, StatusCode::OK, "{j}");
    assert_eq!(j["fencedEpoch"], serde_json::Value::Null);
    assert_eq!(j["targetEpoch"], serde_json::Value::Null);
    assert_eq!(j["alreadyFenced"], false);
    assert_eq!(j["noRecord"], true);
}
