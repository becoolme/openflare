//! P3c-2: placement lease fencing, snapshot roundtrip through the
//! shared object store, migration state machine + rollback, and the
//! store-unreachable acquire failure that gates the supervisor's
//! `authoritative()` fail-closed launch refusal — all over
//! `MemoryStore`, which implements the SAME conditional-write
//! semantics as the production fs/s3 clients (etag-CAS, not a
//! weaker stub). The supervisor-side `authoritative()` branch itself
//! is covered by inspection + the trait-level assertions here (the
//! actor's launch path needs a spawned workerd — covered by the
//! standalone e2e `do-snapshot` block).

use of_host::do_placement::{DoPlacement, PlacementScope};
use of_host::do_placement_store::ManifestDoPlacement;
use of_host::do_snapshot::{cleanup_class_objects, restore_snapshot, upload_snapshot};
use of_objstore::{MemoryStore, ObjectStore};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

fn scope(dir: PathBuf) -> PlacementScope {
    PlacementScope {
        tenant: "t".into(),
        worker: "w".into(),
        class_key: "a".repeat(64),
        class_dir: dir,
    }
}

fn tmpdir(tag: &str) -> std::path::PathBuf {
    // Repository convention: `target/tmp-p3c2/` (not the system temp; task constraint).
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../target/tmp-p3c2")
        .join(format!("{}-{}", tag, std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::canonicalize(&dir).unwrap()
}

fn mk_sqlite(dir: &std::path::Path, val: i64) {
    std::fs::create_dir_all(dir).unwrap();
    let db = dir.join("o1.sqlite");
    let conn = rusqlite::Connection::open(&db).unwrap();
    conn.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE t(v INTEGER);")
        .unwrap();
    conn.execute("INSERT INTO t VALUES (?)", [val]).unwrap();
}

fn read_sqlite(dir: &std::path::Path) -> i64 {
    let conn = rusqlite::Connection::open(dir.join("o1.sqlite")).unwrap();
    conn.query_row("SELECT v FROM t", [], |r| r.get(0)).unwrap()
}

/// Issue #681: a probe that refuses any unconditional `put` body above
/// `max_put_body`. Snapshot uploads must stream staged payloads through
/// `put_file`; a path that reads a whole staged file and passes it to
/// `put` fails here instead of allocating the file in the host process.
/// `put_file` calls are recorded so the test can also prove every
/// payload actually took the streaming route.
struct PutBoundProbe {
    inner: Arc<MemoryStore>,
    max_put_body: usize,
    streamed: std::sync::Mutex<Vec<(String, u64)>>,
    max_put_seen: std::sync::atomic::AtomicUsize,
}

impl PutBoundProbe {
    fn new(inner: Arc<MemoryStore>, max_put_body: usize) -> Self {
        Self {
            inner,
            max_put_body,
            streamed: std::sync::Mutex::new(Vec::new()),
            max_put_seen: std::sync::atomic::AtomicUsize::new(0),
        }
    }
}

#[async_trait::async_trait]
impl ObjectStore for PutBoundProbe {
    async fn get(
        &self,
        key: &str,
    ) -> Result<Option<of_objstore::StoredObject>, of_objstore::StoreError> {
        self.inner.get(key).await
    }
    async fn head(
        &self,
        key: &str,
    ) -> Result<Option<of_objstore::ObjectMeta>, of_objstore::StoreError> {
        self.inner.head(key).await
    }
    async fn put_if_none_match(
        &self,
        key: &str,
        body: &[u8],
    ) -> Result<String, of_objstore::StoreError> {
        self.inner.put_if_none_match(key, body).await
    }
    async fn put_if_match(
        &self,
        key: &str,
        expected: &str,
        body: &[u8],
    ) -> Result<String, of_objstore::StoreError> {
        self.inner.put_if_match(key, expected, body).await
    }
    async fn put(&self, key: &str, body: &[u8]) -> Result<String, of_objstore::StoreError> {
        self.max_put_seen
            .fetch_max(body.len(), std::sync::atomic::Ordering::SeqCst);
        if body.len() > self.max_put_body {
            return Err(of_objstore::StoreError::unavailable(
                false,
                format!(
                    "unconditional put of {} bytes exceeds the {}-byte streaming bound",
                    body.len(),
                    self.max_put_body
                ),
            ));
        }
        self.inner.put(key, body).await
    }
    async fn put_file(
        &self,
        key: &str,
        src: &std::path::Path,
        if_none_match: bool,
    ) -> Result<of_objstore::FilePutOutcome, of_objstore::StoreError> {
        let len = std::fs::metadata(src)
            .map_err(|e| of_objstore::StoreError::unavailable(false, format!("probe stat: {e}")))?
            .len();
        self.streamed.lock().unwrap().push((key.to_string(), len));
        self.inner.put_file(key, src, if_none_match).await
    }
    async fn list(&self, prefix: &str) -> Result<of_objstore::ListPage, of_objstore::StoreError> {
        self.inner.list(prefix).await
    }
    async fn delete(&self, key: &str) -> Result<(), of_objstore::StoreError> {
        self.inner.delete(key).await
    }
}

fn assert_streamed(
    probe: &PutBoundProbe,
    class_key: &str,
    epoch: u64,
    seq: u64,
    rel: &str,
    expected_len: u64,
) {
    let key = of_host::do_placement_store::snap_file_key(class_key, epoch, seq, rel);
    let streamed = probe.streamed.lock().unwrap();
    assert!(
        streamed
            .iter()
            .any(|(k, len)| *k == key && *len == expected_len),
        "{rel} did not take the streaming put_file path: {streamed:?}"
    );
    assert!(
        probe.max_put_seen.load(std::sync::atomic::Ordering::SeqCst) <= probe.max_put_body,
        "a staged payload was handed whole to put"
    );
}

/// Snapshot → delete local dir → restore → same data, verified
/// integrity. The whole round trip only sees the store API.
#[test]
fn snapshot_upload_restore_roundtrip() {
    let tmp = tmpdir("rt");
    let class_dir = tmp.join("class");
    mk_sqlite(&class_dir, 42);

    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let plc = Arc::new(ManifestDoPlacement::new(
        store.clone(),
        "cell-a",
        60_000,
        5_000,
    ));
    let sc = scope(class_dir.clone());
    let lease = plc.acquire(&sc).unwrap();
    let snap = upload_snapshot(
        &store,
        &plc,
        &sc,
        lease.epoch,
        1,
        &tmp.join("stage"),
        of_host::do_placement_store::SnapKind::Periodic,
        None,
    )
    .expect("upload");
    assert!(snap.files >= 1);

    std::fs::remove_dir_all(&class_dir).unwrap();
    let r = plc.snapshot_ref(&sc).unwrap().expect("ref committed");
    assert!(restore_snapshot(&store, &r, &sc, false, None).unwrap());
    assert_eq!(read_sqlite(&class_dir), 42);

    // Local dir present → restore is a no-op (never clobbers live data).
    assert!(!restore_snapshot(&store, &r, &sc, false, None).unwrap());
    assert!(
        !tmp.join("class.restore-tmp").exists(),
        "stage removed after success"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

/// Issue #639: a manifest declaring a file over the per-file cap is
/// refused before any payload lookup or stage allocation. The payload
/// objects are deleted first, so a restore that fetched before
/// validating would report a missing object instead of `OverCap`.
#[test]
fn over_cap_manifest_is_refused_before_payload_lookup() {
    use of_host::do_placement_store::{snap_file_key, snap_manifest_key};
    use of_sql::do_snap::{SnapError, SnapshotMeta, SNAP_MAX_FILE_BYTES};

    let tmp = tmpdir("overcap");
    let class_dir = tmp.join("class");
    mk_sqlite(&class_dir, 3);

    let mem = Arc::new(MemoryStore::new());
    let store: Arc<dyn ObjectStore> = mem.clone();
    let plc = Arc::new(ManifestDoPlacement::new(store.clone(), "c", 60_000, 5_000));
    let sc = scope(class_dir.clone());
    let lease = plc.acquire(&sc).unwrap();
    let snap = upload_snapshot(
        &store,
        &plc,
        &sc,
        lease.epoch,
        1,
        &tmp.join("stage"),
        of_host::do_placement_store::SnapKind::Periodic,
        None,
    )
    .unwrap();

    let manifest_key = snap_manifest_key(&sc.class_key, snap.epoch, snap.seq);
    let body = of_objstore::block_on_store(store.get(&manifest_key))
        .unwrap()
        .unwrap()
        .body;
    let mut meta: SnapshotMeta = serde_json::from_slice(&body).unwrap();
    meta.files[0].size = SNAP_MAX_FILE_BYTES + 1;
    mem.corrupt(&manifest_key, serde_json::to_vec(&meta).unwrap());
    for f in &meta.files {
        let key = snap_file_key(&sc.class_key, snap.epoch, snap.seq, &f.path);
        of_objstore::block_on_store(store.delete(&key)).unwrap();
    }

    std::fs::remove_dir_all(&class_dir).unwrap();
    let err = restore_snapshot(&store, &snap, &sc, false, None).unwrap_err();
    match err {
        of_host::do_snapshot::DoSnapOp::Snap(SnapError::OverCap(_)) => {}
        other => panic!("expected OverCap before any payload lookup, got {other:?}"),
    }
    assert!(
        !tmp.join("class.restore-tmp").exists(),
        "an over-cap manifest must be refused before the restore stage is created"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

/// A failed upload must not leak the staged full copy of the class.
/// `seq` is `now_ms`, so every failed attempt stages under a fresh
/// `snap-{class}-{seq}` name — without unconditional cleanup each
/// failure leaves one more copy behind, fastest exactly when the disk
/// is already filling up.
#[test]
fn failed_upload_leaves_no_staged_copy() {
    let tmp = tmpdir("uploadfail");
    let class_dir = tmp.join("class");
    mk_sqlite(&class_dir, 11);
    let mem = Arc::new(MemoryStore::new());
    let store: Arc<dyn ObjectStore> = mem.clone();
    let plc = Arc::new(ManifestDoPlacement::new(store.clone(), "c", 60_000, 5_000));
    let sc = scope(class_dir.clone());
    let lease = plc.acquire(&sc).unwrap();
    let tmp_root = tmp.join("stage");
    std::fs::create_dir_all(&tmp_root).unwrap();

    for seq in 1..=2 {
        // The store's next put fails — the payload upload aborts before
        // the manifest/commit, mirroring a full or unreachable backend.
        mem.inject_put_failures(vec![of_objstore::StoreError::unavailable(
            false,
            "injected put failure",
        )]);
        let r = upload_snapshot(
            &store,
            &plc,
            &sc,
            lease.epoch,
            seq,
            &tmp_root,
            of_host::do_placement_store::SnapKind::Periodic,
            None,
        );
        assert!(r.is_err(), "injected put failure must surface (seq {seq})");
    }

    let left: Vec<String> = std::fs::read_dir(&tmp_root)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        left.is_empty(),
        "failed uploads leaked staged copies: {left:?}"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

/// Corrupted snapshot object → restore fails closed, local data
/// untouched (fail closed at integrity, never halfway).
#[test]
fn corrupted_snapshot_refuses_and_preserves() {
    let tmp = tmpdir("corr");
    let class_dir = tmp.join("class");
    mk_sqlite(&class_dir, 7);
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let plc = Arc::new(ManifestDoPlacement::new(store.clone(), "c", 60_000, 5_000));
    let sc = scope(class_dir.clone());
    let lease = plc.acquire(&sc).unwrap();
    let snap = upload_snapshot(
        &store,
        &plc,
        &sc,
        lease.epoch,
        1,
        &tmp.join("s"),
        of_host::do_placement_store::SnapKind::Periodic,
        None,
    )
    .unwrap();
    std::fs::remove_dir_all(&class_dir).unwrap();

    // Tamper: overwrite a payload object — sha256 must catch it.
    let key = of_host::do_placement_store::snap_file_key(
        &sc.class_key,
        snap.epoch,
        snap.seq,
        "o1.sqlite",
    );
    of_objstore::block_on_store(store.put(&key, b"tampered")).unwrap();
    let r = plc.snapshot_ref(&sc).unwrap().unwrap();
    assert!(restore_snapshot(&store, &r, &sc, false, None).is_err());
    assert!(!class_dir.join("o1.sqlite").exists());
    let _ = std::fs::remove_dir_all(&tmp);
}

/// RV-R31 #4: the local `o1.sqlite` was truncated to 0 bytes by a power loss (meta's
/// size/sha mismatch) -- even `allow_replace=false` must go through restore,
/// and an empty store must never be passed to serve directly. The accompanying -wal/-shm are cleared too:
/// having files outside the snapshot would be judged as "live directory local-wins", which is a different
/// protection path (post-snapshot commits are never lost).
#[test]
fn zero_byte_local_sqlite_triggers_restore() {
    let tmp = tmpdir("zb");
    let class_dir = tmp.join("class");
    mk_sqlite(&class_dir, 42);
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let plc = Arc::new(ManifestDoPlacement::new(store.clone(), "c", 60_000, 5_000));
    let sc = scope(class_dir.clone());
    let lease = plc.acquire(&sc).unwrap();
    upload_snapshot(
        &store,
        &plc,
        &sc,
        lease.epoch,
        1,
        &tmp.join("s"),
        of_host::do_placement_store::SnapKind::Periodic,
        None,
    )
    .unwrap();

    // Power-loss ghost: the directory is still there, the main file truncated to 0 bytes.
    for e in std::fs::read_dir(&class_dir).unwrap() {
        std::fs::remove_file(e.unwrap().path()).unwrap();
    }
    std::fs::write(class_dir.join("o1.sqlite"), b"").unwrap();

    let r = plc.snapshot_ref(&sc).unwrap().unwrap();
    assert!(
        restore_snapshot(&store, &r, &sc, false, None).unwrap(),
        "0-byte local sqlite must trigger restore, not serve empty"
    );
    assert_eq!(read_sqlite(&class_dir), 42);
    assert!(
        only_backup(&class_dir).join("o1.sqlite").exists(),
        "the zero-byte dir is kept for recovery"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

/// A fenced epoch's snapshot commit is rejected — old-epoch uploads
/// become unreachable orphans; the new holder's restore sees only
/// the committed ref.
#[test]
fn stale_epoch_commit_rejected() {
    let tmp = tmpdir("fence");
    let class_dir = tmp.join("class");
    mk_sqlite(&class_dir, 1);
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let a = Arc::new(ManifestDoPlacement::new(store.clone(), "cell-a", 1, 0));
    // Takeover barrier is expires + ACQUIRER margin (P0-1): with
    // margin=0 the acquirer treats the dead 1ms lease as free at
    // expiry — the production margin lives on the HOLDER side.
    let b = Arc::new(ManifestDoPlacement::new(store.clone(), "cell-b", 60_000, 0));
    let sc = scope(class_dir.clone());
    let lease_a = a.acquire(&sc).unwrap();
    // a's 1ms lease expires → b takes epoch 2.
    std::thread::sleep(Duration::from_millis(5));
    let lease_b = b.acquire(&sc).unwrap();
    assert_eq!(lease_b.epoch.0, lease_a.epoch.0 + 1);
    // Old-epoch commit → fenced.
    let r = upload_snapshot(
        &store,
        &a,
        &sc,
        lease_a.epoch,
        9,
        &tmp.join("s"),
        of_host::do_placement_store::SnapKind::Periodic,
        None,
    );
    assert!(matches!(r, Err(of_host::do_snapshot::DoSnapOp::Fenced)));
    let _ = std::fs::remove_dir_all(&tmp);
}

/// Migration: fence → writer dead → snapshot → fenced-commit →
/// target acquires epoch+1 and restores the committed ref; the
/// source's rollback path re-acquires cleanly. Stage failures map
/// to typed errors.
#[test]
fn migration_state_machine_and_rollback() {
    let tmp = tmpdir("mig");
    let class_dir = tmp.join("class");
    mk_sqlite(&class_dir, 99);
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let src = Arc::new(ManifestDoPlacement::new(
        store.clone(),
        "cell-src",
        60_000,
        5_000,
    ));
    let dst = Arc::new(ManifestDoPlacement::new(
        store.clone(),
        "cell-dst",
        60_000,
        5_000,
    ));
    let sc = scope(class_dir.clone());
    src.acquire(&sc).unwrap();

    let mig = of_host::do_migration::Migrator {
        store: store.clone(),
        placement: src.clone(),
        tmp_root: tmp.join("mig"),
        stage_timeout: Duration::from_secs(5),
        reserve_ms: 60_000,
        poll: Duration::from_millis(5),
    };
    // target_epoch = fenced(1)+1; reservation names the target cell.
    let out = mig
        .migrate(&sc, || false, 2, "cell-dst", || {})
        .expect("migrate");
    assert!(out.snapshot.is_some());

    // Target: epoch+1, manifest carries the ref, restore works.
    let l2 = dst.acquire(&sc).unwrap();
    assert_eq!(l2.epoch.0, out.fenced_epoch + 1);
    std::fs::remove_dir_all(&class_dir).unwrap();
    let r = dst.snapshot_ref(&sc).unwrap().unwrap();
    assert!(restore_snapshot(&store, &r, &sc, false, None).unwrap());
    assert_eq!(read_sqlite(&class_dir), 99);

    // Writer-dead timeout — a live writer blocks the freeze.
    let class_dir2 = tmp.join("c2");
    mk_sqlite(&class_dir2, 5);
    let sc2 = PlacementScope {
        class_key: "b".repeat(64),
        class_dir: class_dir2,
        ..scope(tmp.join("x"))
    };
    src.acquire(&sc2).unwrap();
    let mig2 = of_host::do_migration::Migrator {
        store: store.clone(),
        placement: src.clone(),
        tmp_root: tmp.join("mig2"),
        stage_timeout: Duration::from_millis(50),
        reserve_ms: 60_000,
        poll: Duration::from_millis(5),
    };
    let err = mig2
        .migrate(&sc2, || true, 2, "cell-dst", || {})
        .expect_err("live writer must time out");
    assert!(matches!(err, of_host::do_migration::MigError::Timeout(_)));
    // Issue #886: migrate already rolled the fence back itself —
    // the source re-acquired epoch+1 before returning the error, so
    // no manual rollback is needed to unwedge the class.
    let rec = src.record(&sc2).unwrap().expect("placement record");
    assert_eq!(rec.epoch, 2);
    assert_eq!(rec.holder, "cell-src");
    assert!(rec.reserved_for.is_none());
    // A manual rollback afterwards stays idempotent.
    assert!(mig2.rollback_source(&sc2, 1, "cell-dst").is_ok());
    let _ = std::fs::remove_dir_all(&tmp);
}

/// Issue #681: the deploy/manual snapshot upload path must stream each
/// staged payload file instead of reading it whole. The probe rejects
/// any unconditional `put` above 4 KiB, so a whole-file read plus
/// `put` cannot pass, while the 256 KiB payload is still uploaded.
#[test]
fn snapshot_upload_streams_staged_payloads() {
    let tmp = tmpdir("stream-upload");
    let class_dir = tmp.join("class");
    mk_sqlite(&class_dir, 5);
    let payload = vec![0x5au8; 256 * 1024];
    std::fs::write(class_dir.join("payload.bin"), &payload).unwrap();

    let mem = Arc::new(MemoryStore::new());
    let probe = Arc::new(PutBoundProbe::new(mem, 4096));
    let store: Arc<dyn ObjectStore> = probe.clone();
    let plc = Arc::new(ManifestDoPlacement::new(store.clone(), "c", 60_000, 5_000));
    let sc = scope(class_dir.clone());
    let lease = plc.acquire(&sc).unwrap();
    let snap = upload_snapshot(
        &store,
        &plc,
        &sc,
        lease.epoch,
        1,
        &tmp.join("stage"),
        of_host::do_placement_store::SnapKind::Periodic,
        None,
    )
    .expect("snapshot upload must stream staged files");
    assert!(snap.bytes >= payload.len() as u64);

    assert_streamed(
        &probe,
        &sc.class_key,
        snap.epoch,
        snap.seq,
        "payload.bin",
        payload.len() as u64,
    );
    assert_eq!(
        probe.streamed.lock().unwrap().len() as u32,
        snap.files,
        "every payload file must take the streaming path"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

/// Issue #681: the migration snapshot path had the same whole-file
/// `fs::read` + `put` upload. It must stream too, and remove its staged
/// copy afterwards.
#[test]
fn migration_snapshot_commit_streams_staged_payloads() {
    let tmp = tmpdir("stream-mig");
    let class_dir = tmp.join("class");
    mk_sqlite(&class_dir, 9);
    let payload = vec![0x5au8; 256 * 1024];
    std::fs::write(class_dir.join("payload.bin"), &payload).unwrap();

    let mem = Arc::new(MemoryStore::new());
    let probe = Arc::new(PutBoundProbe::new(mem, 4096));
    let store: Arc<dyn ObjectStore> = probe.clone();
    let src = Arc::new(ManifestDoPlacement::new(
        store.clone(),
        "cell-src",
        60_000,
        5_000,
    ));
    let sc = scope(class_dir.clone());
    src.acquire(&sc).unwrap();
    let mig = of_host::do_migration::Migrator {
        store: store.clone(),
        placement: src.clone(),
        tmp_root: tmp.join("mig"),
        stage_timeout: Duration::from_secs(5),
        reserve_ms: 60_000,
        poll: Duration::from_millis(5),
    };
    let fenced = mig.fence(&sc, "cell-dst").unwrap();
    let seq = 77;
    let snap = mig
        .snapshot_commit(
            &sc,
            fenced,
            seq,
            of_host::do_placement_store::SnapKind::Final,
        )
        .expect("migration snapshot must stream staged files");
    assert!(snap.bytes >= payload.len() as u64);

    assert_streamed(
        &probe,
        &sc.class_key,
        snap.epoch,
        snap.seq,
        "payload.bin",
        payload.len() as u64,
    );
    let stage = tmp.join("mig").join(format!("mig-{}-{seq}", sc.class_key));
    assert!(
        !stage.exists(),
        "a completed migration snapshot must remove its staged copy"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

/// Issue #681: a failed migration snapshot upload must not leak the
/// staged full copy of the class either -- retries mint a new stage each
/// time, so a leak grows fastest when the disk is already full.
#[test]
fn failed_migration_snapshot_leaves_no_staged_copy() {
    let tmp = tmpdir("stream-mig-fail");
    let class_dir = tmp.join("class");
    mk_sqlite(&class_dir, 13);
    let mem = Arc::new(MemoryStore::new());
    let store: Arc<dyn ObjectStore> = mem.clone();
    let src = Arc::new(ManifestDoPlacement::new(
        store.clone(),
        "cell-src",
        60_000,
        5_000,
    ));
    let sc = scope(class_dir.clone());
    src.acquire(&sc).unwrap();
    let mig = of_host::do_migration::Migrator {
        store: store.clone(),
        placement: src.clone(),
        tmp_root: tmp.join("mig"),
        stage_timeout: Duration::from_secs(5),
        reserve_ms: 60_000,
        poll: Duration::from_millis(5),
    };
    let fenced = mig.fence(&sc, "cell-dst").unwrap();
    let seq = 88;
    mem.inject_put_failures(vec![of_objstore::StoreError::unavailable(
        false,
        "injected put failure",
    )]);
    let r = mig.snapshot_commit(
        &sc,
        fenced,
        seq,
        of_host::do_placement_store::SnapKind::Final,
    );
    assert!(r.is_err(), "injected store failure must surface");

    let stage = tmp.join("mig").join(format!("mig-{}-{seq}", sc.class_key));
    assert!(
        !stage.exists(),
        "a failed migration snapshot leaked its staged copy"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

/// Cleanup removes only the class's own prefix — a neighbouring
/// uniqueKey's objects are unreachable but never touched.
#[test]
fn cleanup_is_scoped_to_class_prefix() {
    let tmp = tmpdir("cl");
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let plc = Arc::new(ManifestDoPlacement::new(store.clone(), "c", 60_000, 5_000));
    let d1 = tmp.join("a");
    mk_sqlite(&d1, 1);
    let sc1 = scope(d1);
    let sc2 = PlacementScope {
        class_key: "f".repeat(64),
        class_dir: tmp.join("b"),
        ..sc1.clone()
    };
    let l1 = plc.acquire(&sc1).unwrap();
    upload_snapshot(
        &store,
        &plc,
        &sc1,
        l1.epoch,
        1,
        &tmp.join("s"),
        of_host::do_placement_store::SnapKind::Periodic,
        None,
    )
    .unwrap();
    mk_sqlite(&sc2.class_dir, 2);
    let l2 = plc.acquire(&sc2).unwrap();
    upload_snapshot(
        &store,
        &plc,
        &sc2,
        l2.epoch,
        1,
        &tmp.join("s"),
        of_host::do_placement_store::SnapKind::Periodic,
        None,
    )
    .unwrap();

    let n = cleanup_class_objects(&store, &sc1.class_key, 10_000).unwrap();
    assert!(n.deleted >= 3); // placement + manifest + ≥1 file
    assert!(n.complete);
    // sc2's placement record still exists.
    assert!(plc.record(&sc2).unwrap().is_some());
    // Malformed keys are refused (never a bare `do/` sweep).
    assert!(cleanup_class_objects(&store, "nope", 10).is_err());
    let _ = std::fs::remove_dir_all(&tmp);
}

/// Issue #421: snapshot keys under `do/{key}/` for one class.
fn snap_keys(store: &Arc<dyn ObjectStore>, class_key: &str) -> Vec<String> {
    let page = of_objstore::block_on_store(store.list(&format!("do/{class_key}/"))).unwrap();
    let mut keys: Vec<String> = page
        .entries
        .into_iter()
        .map(|e| e.key)
        .filter(|k| k.contains("/snap-"))
        .collect();
    keys.sort();
    keys
}

/// Issue #421: after successful commits, snapshot objects older than
/// the retained set (latest committed + previous committed) are
/// deleted — at the same epoch and on prior epochs.
#[test]
fn snapshot_gc_after_commit_keeps_latest_and_previous_only() {
    let tmp = tmpdir("snapgc");
    let class_dir = tmp.join("class");
    mk_sqlite(&class_dir, 1);
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let a = Arc::new(ManifestDoPlacement::new(
        store.clone(),
        "cell-a",
        60_000,
        5_000,
    ));
    let sc = scope(class_dir.clone());
    let lease = a.acquire(&sc).unwrap();
    for seq in [101u64, 102, 103] {
        upload_snapshot(
            &store,
            &a,
            &sc,
            lease.epoch,
            seq,
            &tmp.join("s"),
            of_host::do_placement_store::SnapKind::Periodic,
            None,
        )
        .unwrap();
    }
    let keys = snap_keys(&store, &sc.class_key);
    assert!(
        keys.iter().all(|k| !k.contains("snap-101")),
        "oldest snapshot must be GC'd after the third commit: {keys:?}"
    );
    assert!(
        keys.iter()
            .any(|k| k.ends_with("snap-102.json") && k.contains("/1/")),
        "previous committed snapshot retained: {keys:?}"
    );
    assert!(
        keys.iter()
            .any(|k| k.ends_with("snap-103.json") && k.contains("/1/")),
        "latest committed snapshot retained: {keys:?}"
    );
    // The retained latest snapshot still restores.
    std::fs::remove_dir_all(&class_dir).unwrap();
    let r = a.snapshot_ref(&sc).unwrap().unwrap();
    assert!(restore_snapshot(&store, &r, &sc, false, None).unwrap());
    assert_eq!(read_sqlite(&class_dir), 1);

    // Prior-epoch GC: fence epoch 1, epoch 2 commits its first
    // snapshot — the epoch-1 snapshot before the previous committed
    // one (102) is deleted, 103 (previous) and 104 (latest) remain.
    let b = Arc::new(ManifestDoPlacement::new(
        store.clone(),
        "cell-b",
        60_000,
        5_000,
    ));
    a.fence(&sc, lease.epoch).unwrap();
    let lease2 = b.acquire(&sc).unwrap();
    assert_eq!(lease2.epoch.0, 2);
    upload_snapshot(
        &store,
        &b,
        &sc,
        lease2.epoch,
        104,
        &tmp.join("s"),
        of_host::do_placement_store::SnapKind::Periodic,
        None,
    )
    .unwrap();
    let keys = snap_keys(&store, &sc.class_key);
    assert!(
        keys.iter().all(|k| !k.contains("snap-102")),
        "prior-epoch snapshot older than previous must be GC'd: {keys:?}"
    );
    assert!(
        keys.iter()
            .any(|k| k.ends_with("snap-103.json") && k.contains("/1/")),
        "previous committed snapshot (prior epoch) retained: {keys:?}"
    );
    assert!(
        keys.iter()
            .any(|k| k.ends_with("snap-104.json") && k.contains("/2/")),
        "latest committed snapshot (new epoch) retained: {keys:?}"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

/// Issue #421: an upload whose commit failed (fenced uploader) lands
/// orphan objects; the next successful commit removes them.
#[test]
fn snapshot_gc_removes_failed_upload_orphans_on_next_commit() {
    let tmp = tmpdir("snapgc-orphan");
    let class_dir = tmp.join("class");
    mk_sqlite(&class_dir, 7);
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let a = Arc::new(ManifestDoPlacement::new(
        store.clone(),
        "cell-a",
        60_000,
        5_000,
    ));
    let b = Arc::new(ManifestDoPlacement::new(
        store.clone(),
        "cell-b",
        60_000,
        5_000,
    ));
    let sc = scope(class_dir.clone());
    let lease = a.acquire(&sc).unwrap();
    upload_snapshot(
        &store,
        &a,
        &sc,
        lease.epoch,
        201,
        &tmp.join("s"),
        of_host::do_placement_store::SnapKind::Periodic,
        None,
    )
    .unwrap();
    // Failed upload: b is not the holder, so the commit is fenced —
    // but payload + manifest objects have already landed.
    let r = upload_snapshot(
        &store,
        &b,
        &sc,
        lease.epoch,
        202,
        &tmp.join("s"),
        of_host::do_placement_store::SnapKind::Periodic,
        None,
    );
    assert!(matches!(r, Err(of_host::do_snapshot::DoSnapOp::Fenced)));
    let keys = snap_keys(&store, &sc.class_key);
    assert!(
        keys.iter().any(|k| k.contains("snap-202")),
        "precondition: failed upload left orphan objects: {keys:?}"
    );
    // Next successful commit by the holder.
    upload_snapshot(
        &store,
        &a,
        &sc,
        lease.epoch,
        203,
        &tmp.join("s"),
        of_host::do_placement_store::SnapKind::Periodic,
        None,
    )
    .unwrap();
    let keys = snap_keys(&store, &sc.class_key);
    assert!(
        keys.iter().all(|k| !k.contains("snap-202")),
        "failed-upload orphans must be removed on next commit: {keys:?}"
    );
    assert!(
        keys.iter().any(|k| k.ends_with("snap-201.json")),
        "previous committed snapshot retained: {keys:?}"
    );
    assert!(
        keys.iter().any(|k| k.ends_with("snap-203.json")),
        "latest committed snapshot retained: {keys:?}"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

/// An object store that fails every call — a configured-but-dead
/// backend. `acquire` MUST error AND `authoritative()` MUST be true:
/// together they are the supervisor's "no lease, no workerd" gate.
#[test]
fn unreachable_store_acquire_fails_closed() {
    struct DeadStore;
    #[async_trait::async_trait]
    impl ObjectStore for DeadStore {
        async fn get(
            &self,
            _k: &str,
        ) -> Result<Option<of_objstore::StoredObject>, of_objstore::StoreError> {
            Err(of_objstore::StoreError::unavailable(false, "down"))
        }
        async fn head(
            &self,
            _k: &str,
        ) -> Result<Option<of_objstore::ObjectMeta>, of_objstore::StoreError> {
            Err(of_objstore::StoreError::unavailable(false, "down"))
        }
        async fn put_if_none_match(
            &self,
            _k: &str,
            _b: &[u8],
        ) -> Result<String, of_objstore::StoreError> {
            Err(of_objstore::StoreError::unavailable(false, "down"))
        }
        async fn put_if_match(
            &self,
            _k: &str,
            _e: &str,
            _b: &[u8],
        ) -> Result<String, of_objstore::StoreError> {
            Err(of_objstore::StoreError::unavailable(false, "down"))
        }
        async fn put(&self, _k: &str, _b: &[u8]) -> Result<String, of_objstore::StoreError> {
            Err(of_objstore::StoreError::unavailable(false, "down"))
        }
        async fn list(&self, _p: &str) -> Result<of_objstore::ListPage, of_objstore::StoreError> {
            Err(of_objstore::StoreError::unavailable(false, "down"))
        }
        async fn delete(&self, _k: &str) -> Result<(), of_objstore::StoreError> {
            Err(of_objstore::StoreError::unavailable(false, "down"))
        }
    }
    let tmp = tmpdir("dead");
    let plc = ManifestDoPlacement::new(Arc::new(DeadStore), "cell-a", 60_000, 5_000);
    assert!(plc.authoritative());
    let err = plc.acquire(&scope(tmp.join("c"))).unwrap_err();
    assert!(err.to_string().contains("down"), "{err}");
    // And LocalPlacement is NEVER authoritative — the two impls are
    // distinct config choices, not a fallback chain.
    assert!(!of_host::do_placement::LocalPlacement.authoritative());
}

// ---- Restore must never roll a healthy, newer local dir back ----

fn snap_fixture(
    tag: &str,
) -> (
    PathBuf,
    PathBuf,
    Arc<dyn ObjectStore>,
    Arc<ManifestDoPlacement>,
    PlacementScope,
) {
    let tmp = tmpdir(tag);
    let class_dir = tmp.join("a".repeat(64));
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let plc = Arc::new(ManifestDoPlacement::new(store.clone(), "c", 60_000, 5_000));
    let sc = scope(class_dir.clone());
    (tmp, class_dir, store, plc, sc)
}

fn take_snapshot(
    tmp: &std::path::Path,
    store: &Arc<dyn ObjectStore>,
    plc: &Arc<ManifestDoPlacement>,
    sc: &PlacementScope,
) -> of_host::do_placement_store::SnapRef {
    let lease = plc.acquire(sc).unwrap();
    upload_snapshot(
        store,
        plc,
        sc,
        lease.epoch,
        1,
        &tmp.join("stage"),
        of_host::do_placement_store::SnapKind::Periodic,
        None,
    )
    .unwrap();
    plc.snapshot_ref(sc).unwrap().unwrap()
}

/// Write `val` into `file` and close the connection cleanly — the
/// last close of a WAL database checkpoints and deletes `-wal`/`-shm`,
/// exactly what a stopped workerd leaves behind.
fn write_and_close(dir: &std::path::Path, file: &str, val: i64) {
    let conn = rusqlite::Connection::open(dir.join(file)).unwrap();
    conn.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE IF NOT EXISTS t(v INTEGER);")
        .unwrap();
    conn.execute("DELETE FROM t", []).unwrap();
    conn.execute("INSERT INTO t VALUES (?)", [val]).unwrap();
    drop(conn);
}

fn read_val(dir: &std::path::Path, file: &str) -> i64 {
    let conn = rusqlite::Connection::open(dir.join(file)).unwrap();
    conn.query_row("SELECT v FROM t", [], |r| r.get(0)).unwrap()
}

fn listing(dir: &std::path::Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

fn sibling(class_dir: &std::path::Path, suffix: &str) -> PathBuf {
    let mut s = class_dir.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

fn backup_dirs(class_dir: &std::path::Path) -> Vec<PathBuf> {
    // Every fixture uses a fresh parent with exactly one class, while a
    // few legacy tests deliberately use a shorter dir basename than the
    // synthetic uniqueKey. Match the backup infix rather than assuming
    // the basename here.
    let mut out: Vec<PathBuf> = std::fs::read_dir(class_dir.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .contains(of_host::do_placement::REPLACED_BAK_SUFFIX)
        })
        .collect();
    out.sort();
    out
}

fn only_backup(class_dir: &std::path::Path) -> PathBuf {
    let backups = backup_dirs(class_dir);
    assert_eq!(backups.len(), 1, "expected exactly one backup generation");
    backups.into_iter().next().unwrap()
}

fn assert_no_backup(class_dir: &std::path::Path) {
    assert!(
        backup_dirs(class_dir).is_empty(),
        "no replace happened, so no backup generation exists"
    );
}

fn assert_no_restore_tmp(class_dir: &std::path::Path) {
    assert!(
        !sibling(class_dir, ".restore-tmp").exists(),
        "restore stage must never outlive the attempt"
    );
}

/// The production incident, end to end: snapshot → the writer commits
/// more rows and stops cleanly (no `-wal`/`-shm` left, so the file set
/// equals the manifest and only the sha differs) → the switch runs
/// restore with `allow_replace=false`. The newer local data must win.
#[test]
fn clean_closed_newer_local_dir_is_not_rolled_back() {
    let (tmp, class_dir, store, plc, sc) = snap_fixture("newer");
    std::fs::create_dir_all(&class_dir).unwrap();
    write_and_close(&class_dir, "o1.sqlite", 1);
    let r = take_snapshot(&tmp, &store, &plc, &sc);

    write_and_close(&class_dir, "o1.sqlite", 2);
    assert_eq!(
        listing(&class_dir),
        vec!["o1.sqlite".to_string()],
        "precondition: clean close leaves exactly the manifest's file set"
    );

    assert!(
        !restore_snapshot(&store, &r, &sc, false, None).unwrap(),
        "a healthy newer local dir must not be replaced"
    );
    assert_eq!(
        read_val(&class_dir, "o1.sqlite"),
        2,
        "post-snapshot write lost"
    );
    assert_no_backup(&class_dir);
    assert_no_restore_tmp(&class_dir);
    // Idempotent across repeated switches.
    assert!(!restore_snapshot(&store, &r, &sc, false, None).unwrap());
    assert_eq!(read_val(&class_dir, "o1.sqlite"), 2);
    let _ = std::fs::remove_dir_all(&tmp);
}

/// Same incident shape with a larger DB (many pages, page count grows
/// after the snapshot) so size differs too — still newer, not corrupt.
#[test]
fn grown_local_db_is_newer_not_corrupt() {
    let (tmp, class_dir, store, plc, sc) = snap_fixture("grown");
    std::fs::create_dir_all(&class_dir).unwrap();
    write_and_close(&class_dir, "o1.sqlite", 1);
    let r = take_snapshot(&tmp, &store, &plc, &sc);
    {
        let conn = rusqlite::Connection::open(class_dir.join("o1.sqlite")).unwrap();
        conn.execute_batch("CREATE TABLE big(b BLOB);").unwrap();
        for _ in 0..64 {
            conn.execute("INSERT INTO big VALUES (zeroblob(8192))", [])
                .unwrap();
        }
    }
    assert_eq!(listing(&class_dir), vec!["o1.sqlite".to_string()]);
    assert!(!restore_snapshot(&store, &r, &sc, false, None).unwrap());
    let conn = rusqlite::Connection::open(class_dir.join("o1.sqlite")).unwrap();
    let n: i64 = conn
        .query_row("SELECT count(*) FROM big", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 64);
    let _ = std::fs::remove_dir_all(&tmp);
}

/// Multi-object class: only one DB changed since the snapshot, the
/// rest are byte-identical. Newer — local wins, nothing touched.
#[test]
fn multi_object_class_with_one_newer_db_keeps_local() {
    let (tmp, class_dir, store, plc, sc) = snap_fixture("multi");
    std::fs::create_dir_all(&class_dir).unwrap();
    write_and_close(&class_dir, "o1.sqlite", 1);
    write_and_close(&class_dir, "o2.sqlite", 10);
    write_and_close(&class_dir, "metadata.sqlite", 100);
    let r = take_snapshot(&tmp, &store, &plc, &sc);
    write_and_close(&class_dir, "o2.sqlite", 11);
    assert!(!restore_snapshot(&store, &r, &sc, false, None).unwrap());
    assert_eq!(read_val(&class_dir, "o1.sqlite"), 1);
    assert_eq!(read_val(&class_dir, "o2.sqlite"), 11);
    assert_eq!(read_val(&class_dir, "metadata.sqlite"), 100);
    let _ = std::fs::remove_dir_all(&tmp);
}

/// A byte-identical dir (a past restore product) is Intact: no-op.
#[test]
fn identical_local_dir_is_noop() {
    let (tmp, class_dir, store, plc, sc) = snap_fixture("ident");
    std::fs::create_dir_all(&class_dir).unwrap();
    write_and_close(&class_dir, "o1.sqlite", 5);
    let r = take_snapshot(&tmp, &store, &plc, &sc);
    std::fs::remove_dir_all(&class_dir).unwrap();
    assert!(restore_snapshot(&store, &r, &sc, false, None).unwrap());
    let before = std::fs::read(class_dir.join("o1.sqlite")).unwrap();
    assert!(!restore_snapshot(&store, &r, &sc, false, None).unwrap());
    assert_eq!(std::fs::read(class_dir.join("o1.sqlite")).unwrap(), before);
    assert_no_backup(&class_dir);
    assert_no_restore_tmp(&class_dir);
    let _ = std::fs::remove_dir_all(&tmp);
}

/// A DB whose pages are scrambled (same size, fails integrity_check)
/// is damaged: restore, and keep the damaged dir as a rotated backup generation.
#[test]
fn integrity_failure_restores_and_keeps_backup() {
    let (tmp, class_dir, store, plc, sc) = snap_fixture("integ");
    std::fs::create_dir_all(&class_dir).unwrap();
    {
        let conn = rusqlite::Connection::open(class_dir.join("o1.sqlite")).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode=WAL; CREATE TABLE t(v INTEGER); INSERT INTO t VALUES (7);
             CREATE TABLE big(b BLOB); CREATE INDEX bi ON big(b);",
        )
        .unwrap();
        for i in 0..200 {
            conn.execute("INSERT INTO big VALUES (?)", [format!("{i:0>500}")])
                .unwrap();
        }
    }
    let r = take_snapshot(&tmp, &store, &plc, &sc);
    // Scramble interior pages, keep the header (page 1) and the size.
    let p = class_dir.join("o1.sqlite");
    let mut bytes = std::fs::read(&p).unwrap();
    let len = bytes.len();
    assert!(len > 4096 * 4);
    for b in &mut bytes[4096..len - 4096] {
        *b ^= 0x5a;
    }
    std::fs::write(&p, &bytes).unwrap();
    // The snapshot's own read leaves an empty `-wal` and a `-shm`
    // beside the DB — inert sidecars that must not mask the damage.
    assert!(listing(&class_dir).contains(&"o1.sqlite-shm".to_string()));
    assert_eq!(
        std::fs::metadata(class_dir.join("o1.sqlite-wal"))
            .unwrap()
            .len(),
        0
    );

    assert!(restore_snapshot(&store, &r, &sc, false, None).unwrap());
    assert_eq!(read_val(&class_dir, "o1.sqlite"), 7);
    let bak = only_backup(&class_dir);
    assert_eq!(
        std::fs::read(bak.join("o1.sqlite")).unwrap(),
        bytes,
        "the swapped-out dir must be kept verbatim for recovery"
    );
    assert_no_restore_tmp(&class_dir);
    let _ = std::fs::remove_dir_all(&tmp);
}

/// Garbage where a DB should be (not a database at all) is damaged.
#[test]
fn not_a_database_restores() {
    let (tmp, class_dir, store, plc, sc) = snap_fixture("nadb");
    std::fs::create_dir_all(&class_dir).unwrap();
    write_and_close(&class_dir, "o1.sqlite", 3);
    let r = take_snapshot(&tmp, &store, &plc, &sc);
    let len = std::fs::metadata(class_dir.join("o1.sqlite"))
        .unwrap()
        .len() as usize;
    std::fs::write(class_dir.join("o1.sqlite"), vec![0xffu8; len]).unwrap();
    assert!(restore_snapshot(&store, &r, &sc, false, None).unwrap());
    assert_eq!(read_val(&class_dir, "o1.sqlite"), 3);
    assert!(only_backup(&class_dir).join("o1.sqlite").exists());
    let _ = std::fs::remove_dir_all(&tmp);
}

/// `wf_delete::reclaim_tenant` retires a workflow instance by
/// unlinking its DB and both sidecars. Snapshot, commit a newer row to
/// another DB, then reclaim one instance: that is a deletion, not
/// damage. Restoring the snapshot would resurrect the retired instance
/// and roll back the newer row.
#[test]
fn reclaimed_manifest_db_is_deleted_not_corrupt() {
    let (tmp, class_dir, store, plc, sc) = snap_fixture("reclaim");
    std::fs::create_dir_all(&class_dir).unwrap();
    write_and_close(&class_dir, "o1.sqlite", 1);
    write_and_close(&class_dir, "o2.sqlite", 2);
    let r = take_snapshot(&tmp, &store, &plc, &sc);
    write_and_close(&class_dir, "o1.sqlite", 9);
    // Reclaim unlinks the DB and both SQLite sidecars; a missing sidecar
    // simply means it was not present.
    for name in ["o2.sqlite", "o2.sqlite-wal", "o2.sqlite-shm"] {
        match std::fs::remove_file(class_dir.join(name)) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => panic!("remove {name}: {e}"),
        }
    }
    assert!(
        !listing(&class_dir)
            .iter()
            .any(|n| n.starts_with("o2.sqlite")),
        "precondition: every file of the retired instance is gone"
    );

    assert!(
        !restore_snapshot(&store, &r, &sc, false, None).unwrap(),
        "a reclaimed instance must not roll the class back to the snapshot"
    );
    assert_eq!(
        read_val(&class_dir, "o1.sqlite"),
        9,
        "post-snapshot write lost"
    );
    assert!(
        !class_dir.join("o2.sqlite").exists(),
        "the retired instance must stay deleted"
    );
    assert_no_backup(&class_dir);
    assert_no_restore_tmp(&class_dir);
    let _ = std::fs::remove_dir_all(&tmp);
}

/// A partially removed instance (the DB is gone but a sidecar remains,
/// as an interrupted unlink leaves it) is still damage: restore and
/// keep the backup.
#[test]
fn partially_removed_manifest_db_restores_and_keeps_backup() {
    let (tmp, class_dir, store, plc, sc) = snap_fixture("miss");
    std::fs::create_dir_all(&class_dir).unwrap();
    write_and_close(&class_dir, "o1.sqlite", 1);
    write_and_close(&class_dir, "o2.sqlite", 2);
    let r = take_snapshot(&tmp, &store, &plc, &sc);
    std::fs::remove_file(class_dir.join("o2.sqlite")).unwrap();
    // A `-wal` holding frames cannot belong to a cleanly retired
    // instance (reclaim removes it too), so the unlink was partial.
    std::fs::write(class_dir.join("o2.sqlite-wal"), vec![0x5au8; 128]).unwrap();
    assert!(restore_snapshot(&store, &r, &sc, false, None).unwrap());
    assert_eq!(read_val(&class_dir, "o2.sqlite"), 2);
    assert!(only_backup(&class_dir).join("o1.sqlite").exists());
    let _ = std::fs::remove_dir_all(&tmp);
}

/// A non-database manifest file missing from an otherwise identical
/// dir is a partial (ghost) dir: restore, keep the backup. Only a
/// retired SQLite DB has a legitimate reason to disappear.
#[test]
fn missing_non_db_manifest_file_restores_and_keeps_backup() {
    let (tmp, class_dir, store, plc, sc) = snap_fixture("missnb");
    std::fs::create_dir_all(&class_dir).unwrap();
    write_and_close(&class_dir, "o1.sqlite", 1);
    std::fs::write(class_dir.join("meta.bin"), b"manifest payload").unwrap();
    let r = take_snapshot(&tmp, &store, &plc, &sc);
    std::fs::remove_file(class_dir.join("meta.bin")).unwrap();
    assert!(restore_snapshot(&store, &r, &sc, false, None).unwrap());
    assert_eq!(
        std::fs::read(class_dir.join("meta.bin")).unwrap(),
        b"manifest payload"
    );
    assert!(only_backup(&class_dir).join("o1.sqlite").exists());
    let _ = std::fs::remove_dir_all(&tmp);
}

/// Damage in one DB plus newer data in another: the class must be
/// restored (it cannot serve a damaged DB), but the newer DB is only
/// recoverable from the backup — which therefore must exist and hold
/// the newer value.
#[test]
fn damaged_plus_newer_restores_and_backup_holds_newer_data() {
    let (tmp, class_dir, store, plc, sc) = snap_fixture("mixed");
    std::fs::create_dir_all(&class_dir).unwrap();
    write_and_close(&class_dir, "o1.sqlite", 1);
    write_and_close(&class_dir, "o2.sqlite", 2);
    let r = take_snapshot(&tmp, &store, &plc, &sc);
    write_and_close(&class_dir, "o1.sqlite", 9);
    std::fs::write(class_dir.join("o2.sqlite"), b"").unwrap();
    assert!(restore_snapshot(&store, &r, &sc, false, None).unwrap());
    assert_eq!(read_val(&class_dir, "o1.sqlite"), 1);
    assert_eq!(read_val(&class_dir, "o2.sqlite"), 2);
    let bak = only_backup(&class_dir);
    assert_eq!(read_val(&bak, "o1.sqlite"), 9);
    let _ = std::fs::remove_dir_all(&tmp);
}

/// A second replace must not delete the first swapped-out dir: the
/// backups rotate as generation-suffixed directories, so the original
/// data remains recoverable after back-to-back restores.
#[test]
fn replaced_bak_rotates_generations_across_back_to_back_replaces() {
    let (tmp, class_dir, store, plc, sc) = snap_fixture("onegen");
    std::fs::create_dir_all(&class_dir).unwrap();
    write_and_close(&class_dir, "o1.sqlite", 1);
    let r = take_snapshot(&tmp, &store, &plc, &sc);
    let backup_prefix = format!(
        "{}{}.",
        class_dir.file_name().unwrap().to_string_lossy(),
        of_host::do_placement::REPLACED_BAK_SUFFIX
    );
    let backup_dbs = |tmp: &std::path::Path| -> Vec<Vec<u8>> {
        let mut entries: Vec<PathBuf> = std::fs::read_dir(tmp)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| {
                p.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with(&backup_prefix)
            })
            .collect();
        entries.sort();
        entries
            .into_iter()
            .map(|p| std::fs::read(p.join("o1.sqlite")).unwrap())
            .collect()
    };
    let db_len = std::fs::metadata(class_dir.join("o1.sqlite"))
        .unwrap()
        .len() as usize;
    for marker in [b"first".as_slice(), b"second".as_slice()] {
        // Same length as the manifest DB but not a SQLite file: Corrupt
        // even though no file outside the manifest exists. `allow_replace`
        // is still passed, matching the stale-epoch caller path.
        let mut damaged = vec![0xa5u8; db_len];
        damaged[..marker.len()].copy_from_slice(marker);
        std::fs::write(class_dir.join("o1.sqlite"), &damaged).unwrap();
        assert!(restore_snapshot(&store, &r, &sc, true, None).unwrap());
    }
    let backups = backup_dbs(&tmp);
    assert_eq!(backups.len(), 2, "two newest generations are retained");
    assert_eq!(&backups[0][..5], b"first", "first original dir lost");
    assert_eq!(&backups[1][..6], b"second");
    assert!(
        listing(&tmp)
            .iter()
            .filter(|n| n.starts_with(&backup_prefix))
            .all(|n| n[backup_prefix.len()..].contains('-')),
        "new backups carry the .replaced-bak.<epoch>-<ms> generation suffix"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

/// A pre-rotation `<uniqueKey>.replaced-bak` dir is the only copy of
/// the dir an older build swapped out. The first rotated replace must
/// not delete it (the pre-fix `remove_dir_all(&backup)` shape), and an
/// immediate `allow_replace` retry must not delete the first rotated
/// generation either: after the first restore the dir is the
/// byte-identical snapshot product, so the retry replaces an Intact
/// dir. Keeping the newest two generations then rotates the legacy
/// shape out as the oldest generation.
#[test]
fn allow_replace_retry_keeps_legacy_and_first_rotated_backup() {
    let (tmp, class_dir, store, plc, sc) = snap_fixture("bak-retry");
    std::fs::create_dir_all(&class_dir).unwrap();
    write_and_close(&class_dir, "o1.sqlite", 1);
    let r = take_snapshot(&tmp, &store, &plc, &sc);

    // The single-generation backup an older build left behind.
    let legacy = sibling(&class_dir, of_host::do_placement::REPLACED_BAK_SUFFIX);
    std::fs::create_dir_all(&legacy).unwrap();
    std::fs::write(legacy.join("o1.sqlite"), b"legacy-original").unwrap();
    let db_len = std::fs::metadata(class_dir.join("o1.sqlite"))
        .unwrap()
        .len() as usize;
    let assert_backup_names = |dirs: &[PathBuf]| {
        for p in dirs {
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            assert_eq!(
                of_host::do_placement::lease_entry_class_key(&name),
                sc.class_key.as_str(),
                "backup generation must map back to its class: {name}"
            );
            if p != &legacy {
                let generation = name
                    .strip_prefix(&format!(
                        "{}{}.",
                        sc.class_key,
                        of_host::do_placement::REPLACED_BAK_SUFFIX
                    ))
                    .unwrap_or_else(|| panic!("rotated backup lacks generation prefix: {name}"));
                let (epoch, ms) = generation
                    .split_once('-')
                    .unwrap_or_else(|| panic!("rotated backup lacks epoch-ms label: {name}"));
                assert!(
                    !epoch.is_empty()
                        && epoch.bytes().all(|b| b.is_ascii_digit())
                        && !ms.is_empty()
                        && ms.bytes().all(|b| b.is_ascii_digit()),
                    "rotated backup carries a numeric epoch-ms generation: {name}"
                );
            }
        }
    };

    // First replace: the class dir is damaged (same length, not a
    // SQLite file), so restore swaps it out under `allow_replace`.
    let mut damaged = vec![0xa5u8; db_len];
    damaged[..5].copy_from_slice(b"first");
    std::fs::write(class_dir.join("o1.sqlite"), &damaged).unwrap();
    assert!(restore_snapshot(&store, &r, &sc, true, None).unwrap());
    assert_eq!(read_val(&class_dir, "o1.sqlite"), 1);
    assert_eq!(
        std::fs::read(legacy.join("o1.sqlite")).unwrap(),
        b"legacy-original".as_slice(),
        "first rotated replace deleted the legacy backup"
    );
    let backups = backup_dirs(&class_dir);
    assert_eq!(backups.len(), 2, "legacy plus the first rotated generation");
    assert_backup_names(&backups);

    // Back-to-back retry with no further damage: the restored dir is
    // Intact, and `allow_replace` replaces it again. The first
    // swapped-out dir must survive this second replace.
    assert!(restore_snapshot(&store, &r, &sc, true, None).unwrap());
    assert_eq!(read_val(&class_dir, "o1.sqlite"), 1);
    let backups = backup_dirs(&class_dir);
    assert_eq!(backups.len(), 2, "only the newest two generations are kept");
    assert_backup_names(&backups);
    let first = backups
        .iter()
        .find(|p| {
            std::fs::read(p.join("o1.sqlite"))
                .map(|b| b.starts_with(b"first"))
                .unwrap_or(false)
        })
        .expect("first swapped-out dir was deleted by the retry");
    let first_bytes = std::fs::read(first.join("o1.sqlite")).unwrap();
    assert_eq!(&first_bytes[..5], b"first");
    let retained = backups.iter().find(|p| *p != first).unwrap();
    assert_eq!(
        read_val(retained, "o1.sqlite"),
        1,
        "the retry backup holds the intact snapshot product"
    );
    assert!(
        !legacy.exists(),
        "the legacy shape is the oldest generation and rotates out at keep=2"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

/// Files outside the manifest (live `-wal`, new object) keep winning
/// even when a manifest DB is byte-different.
#[test]
fn live_dir_with_extra_files_keeps_local() {
    let (tmp, class_dir, store, plc, sc) = snap_fixture("live");
    std::fs::create_dir_all(&class_dir).unwrap();
    write_and_close(&class_dir, "o1.sqlite", 1);
    let r = take_snapshot(&tmp, &store, &plc, &sc);
    write_and_close(&class_dir, "o1.sqlite", 2);
    write_and_close(&class_dir, "o9.sqlite", 99); // created after the snapshot
    assert!(!restore_snapshot(&store, &r, &sc, false, None).unwrap());
    assert_eq!(read_val(&class_dir, "o1.sqlite"), 2);
    assert_eq!(read_val(&class_dir, "o9.sqlite"), 99);
    let _ = std::fs::remove_dir_all(&tmp);
}

/// A failed restore (tampered payload) leaves no stage dir behind and
/// never touches a damaged-but-present local dir.
#[test]
fn failed_restore_cleans_stage_and_preserves_local() {
    let (tmp, class_dir, store, plc, sc) = snap_fixture("failstage");
    std::fs::create_dir_all(&class_dir).unwrap();
    write_and_close(&class_dir, "o1.sqlite", 1);
    let r = take_snapshot(&tmp, &store, &plc, &sc);
    let key =
        of_host::do_placement_store::snap_file_key(&sc.class_key, r.epoch, r.seq, "o1.sqlite");
    of_objstore::block_on_store(store.put(&key, b"tampered")).unwrap();
    std::fs::write(class_dir.join("o1.sqlite"), b"").unwrap();
    assert!(restore_snapshot(&store, &r, &sc, false, None).is_err());
    assert_eq!(std::fs::read(class_dir.join("o1.sqlite")).unwrap(), b"");
    assert_no_backup(&class_dir);
    assert_no_restore_tmp(&class_dir);
    let _ = std::fs::remove_dir_all(&tmp);
}

/// `pre_place` (the WAL replay marker hook) must NOT fire when the
/// newer local dir wins — a marker beside live data would later
/// replay an old chain over it.
#[test]
fn pre_place_not_called_for_newer_local_dir() {
    let (tmp, class_dir, store, plc, sc) = snap_fixture("preplace");
    std::fs::create_dir_all(&class_dir).unwrap();
    write_and_close(&class_dir, "o1.sqlite", 1);
    let r = take_snapshot(&tmp, &store, &plc, &sc);
    write_and_close(&class_dir, "o1.sqlite", 2);
    let called = std::cell::Cell::new(false);
    let hook = || {
        called.set(true);
        Ok(())
    };
    assert!(!restore_snapshot(&store, &r, &sc, false, Some(&hook)).unwrap());
    assert!(!called.get());
    let _ = std::fs::remove_dir_all(&tmp);
}

/// A `-wal` holding frames is live writer data even when the main
/// file looks damaged on its own — never replace it.
#[test]
fn wal_with_frames_keeps_local_even_if_main_looks_damaged() {
    let (tmp, class_dir, store, plc, sc) = snap_fixture("walframes");
    std::fs::create_dir_all(&class_dir).unwrap();
    write_and_close(&class_dir, "o1.sqlite", 1);
    let r = take_snapshot(&tmp, &store, &plc, &sc);
    std::fs::write(class_dir.join("o1.sqlite-wal"), vec![1u8; 4096 + 32]).unwrap();
    std::fs::write(class_dir.join("o1.sqlite"), b"").unwrap();
    assert!(!restore_snapshot(&store, &r, &sc, false, None).unwrap());
    assert_eq!(std::fs::read(class_dir.join("o1.sqlite")).unwrap(), b"");
    let _ = std::fs::remove_dir_all(&tmp);
}

/// A `-shm`/`-wal` sidecar for a file NOT in the manifest is not
/// inert — it belongs to an object created after the snapshot.
#[test]
fn sidecar_of_unknown_db_is_live() {
    let (tmp, class_dir, store, plc, sc) = snap_fixture("sidecar");
    std::fs::create_dir_all(&class_dir).unwrap();
    write_and_close(&class_dir, "o1.sqlite", 1);
    let r = take_snapshot(&tmp, &store, &plc, &sc);
    std::fs::write(class_dir.join("o1.sqlite"), b"").unwrap();
    std::fs::write(class_dir.join("o7.sqlite-shm"), b"").unwrap();
    assert!(!restore_snapshot(&store, &r, &sc, false, None).unwrap());
    let _ = std::fs::remove_dir_all(&tmp);
}
