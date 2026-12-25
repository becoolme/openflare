use super::*;
use crate::do_placement_store::{snap_manifest_key, SnapKind};
use of_objstore::{MemoryStore, ObjectStore};
use sha2::{Digest, Sha256};
use std::sync::Arc;

const CK: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const STEM: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const EPOCH: u64 = 5;
const SEQ: u64 = 42;
const PAGE: usize = 4096;

fn tmpdir(tag: &str) -> PathBuf {
    let dir = Path::new("target/tmp-do-export").join(tag);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn scope(dir: &Path) -> PlacementScope {
    PlacementScope {
        tenant: "team".into(),
        worker: "worker".into(),
        class_key: CK.into(),
        class_dir: dir.join("live-class-dir"),
    }
}

fn write_db(path: &Path, rows: &[(i64, i64)]) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE t(k INTEGER PRIMARY KEY, v INTEGER)")
        .unwrap();
    for (k, v) in rows {
        conn.execute("INSERT OR REPLACE INTO t VALUES (?1, ?2)", [*k, *v])
            .unwrap();
    }
    drop(conn);
}

fn rows(path: &Path) -> Vec<(i64, i64)> {
    let conn = rusqlite::Connection::open(path).unwrap();
    let mut stmt = conn.prepare("SELECT k, v FROM t ORDER BY k").unwrap();
    stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(|r| r.unwrap())
        .collect()
}

fn journal_mode(path: &Path) -> String {
    rusqlite::Connection::open(path)
        .unwrap()
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .unwrap()
}

fn put_bytes(store: &Arc<dyn ObjectStore>, key: &str, body: &[u8]) {
    of_objstore::block_on_store(store.put(key, body)).unwrap();
}

fn put_snapshot(
    store: &Arc<dyn ObjectStore>,
    files: &[(&str, &Path)],
    kind: SnapKind,
    writer_epoch: u64,
) -> SnapRef {
    let mut metas = Vec::new();
    for (rel, path) in files {
        let body = std::fs::read(path).unwrap();
        put_bytes(store, &snap_file_key(CK, EPOCH, SEQ, rel), &body);
        metas.push(SnapFile {
            path: (*rel).to_string(),
            sha256: hex::encode(Sha256::digest(&body)),
            size: body.len() as u64,
            sqlite: rel.ends_with(".sqlite"),
        });
    }
    let meta = SnapshotMeta {
        v: 1,
        created_ms: 1_000,
        epoch: EPOCH,
        seq: SEQ,
        files: metas,
        source_marks: Vec::new(),
    };
    let manifest_key = snap_manifest_key(CK, EPOCH, SEQ);
    put_bytes(store, &manifest_key, &serde_json::to_vec(&meta).unwrap());
    let snap = SnapRef {
        manifest_key,
        epoch: EPOCH,
        seq: SEQ,
        files: files.len() as u32,
        bytes: meta.files.iter().map(|f| f.size).sum(),
        at_ms: 1_000,
        kind,
    };
    let rec = PlacementRecord {
        v: 1,
        epoch: EPOCH,
        holder: "holder".into(),
        expires_at_ms: u64::MAX,
        snapshot: Some(snap.clone()),
        reserved_for: None,
        reserve_until_ms: 0,
        accepted_baseline: None,
        writer_epoch,
        pre_deploy_pins: Vec::new(),
    };
    put_bytes(
        store,
        &placement_key(CK),
        &serde_json::to_vec(&rec).unwrap(),
    );
    snap
}

fn put_placement_without_snapshot(store: &Arc<dyn ObjectStore>) {
    let rec = PlacementRecord {
        v: 1,
        epoch: EPOCH,
        holder: "holder".into(),
        expires_at_ms: u64::MAX,
        snapshot: None,
        reserved_for: None,
        reserve_until_ms: 0,
        accepted_baseline: None,
        writer_epoch: EPOCH,
        pre_deploy_pins: Vec::new(),
    };
    put_bytes(
        store,
        &placement_key(CK),
        &serde_json::to_vec(&rec).unwrap(),
    );
}

fn database_id(stem: &str) -> String {
    let h = of_objstore::sigv4::sha256_hex(format!("{CK}/{stem}").as_bytes());
    h[..32].to_string()
}

fn seg_key(stem: &str, epoch: u64, seq: u64, lsn: u64) -> String {
    format!("do/{CK}/wal/{stem}/{epoch:016x}/{seq:016x}/{lsn:016x}.seg")
}

fn anchor_key(stem: &str, epoch: u64, seq: u64) -> String {
    format!("do/{CK}/wal/{stem}/{epoch:016x}/{seq:016x}/anchor")
}

fn put_anchor(store: &Arc<dyn ObjectStore>, stem: &str, b: u64, e: u64) {
    let mut body = vec![2u8];
    body.extend_from_slice(&b.to_be_bytes());
    body.extend_from_slice(&e.to_be_bytes());
    put_bytes(store, &anchor_key(stem, EPOCH, SEQ), &body);
}

fn put_segment_for_image(
    store: &Arc<dyn ObjectStore>,
    stem: &str,
    lsn: u64,
    wal_begin: u64,
    before: &Path,
    after: &Path,
) -> usize {
    let before = std::fs::read(before).unwrap();
    let after_bytes = std::fs::read(after).unwrap();
    assert_eq!(after_bytes.len() % PAGE, 0);
    let pages = after_bytes.len() / PAGE;
    let mut frames = Vec::new();
    for page in 0..pages {
        let mut data = vec![0u8; PAGE];
        data.copy_from_slice(&after_bytes[page * PAGE..(page + 1) * PAGE]);
        let old = before.get(page * PAGE..(page + 1) * PAGE).unwrap_or(&[]);
        if old != data.as_slice() {
            frames.push(of_sql::seg::SegFrame {
                page_no: page as u32 + 1,
                commit_db_size: 0,
                data,
            });
        }
    }
    assert!(!frames.is_empty(), "test images must differ");
    frames.last_mut().unwrap().commit_db_size = pages as u32;
    let count = frames.len();
    let seg = of_sql::seg::Segment {
        database_id: database_id(stem),
        epoch: EPOCH,
        lsn,
        prev_lsn: lsn.saturating_sub(1),
        page_size: PAGE as u32,
        wal_begin,
        frames,
    };
    put_bytes(
        store,
        &seg_key(stem, EPOCH, SEQ, lsn),
        &of_sql::seg::encode(&seg),
    );
    count
}

fn no_export_stages(dir: &Path) -> bool {
    match std::fs::read_dir(dir.join("tmp")) {
        Err(_) => true,
        Ok(mut entries) => !entries.any(|e| {
            e.ok()
                .and_then(|e| e.file_name().into_string().ok())
                .is_some_and(|n| {
                    n.starts_with("do-export-") && !n.starts_with("do-export-artifact-")
                })
        }),
    }
}

fn export(
    store: &Arc<dyn ObjectStore>,
    dir: &Path,
    stem: &str,
) -> Result<ExportReport, ExportError> {
    export_object(
        store,
        &scope(dir),
        stem,
        ExportPoint::Latest,
        &dir.join("tmp"),
        None,
        1 << 30,
    )
}

#[test]
fn exports_one_stem_from_snapshot_only() {
    let dir = tmpdir("snapshot-only");
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let db = dir.join("base.sqlite");
    write_db(&db, &[(1, 10), (2, 20)]);
    put_snapshot(
        &store,
        &[(&format!("{STEM}.sqlite"), &db)],
        SnapKind::Periodic,
        EPOCH,
    );
    let live = scope(&dir).class_dir;
    let report = export(&store, &dir, STEM).unwrap();
    assert_eq!(rows(&report.file), vec![(1, 10), (2, 20)]);
    assert_eq!(journal_mode(&report.file), "delete");
    assert!(!report.incomplete);
    assert_eq!(report.replayed_through_lsn, None);
    assert!(report.bytes > 0);
    assert!(!live.exists(), "export must never touch class_dir");
    let stage = report.stage_dir().to_path_buf();
    drop(report);
    assert!(!stage.exists(), "report drop cleans the staging dir");
}

#[test]
fn exports_snapshot_plus_contiguous_chain() {
    let dir = tmpdir("snapshot-chain");
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let before = dir.join("before.sqlite");
    write_db(&before, &[(1, 10)]);
    let after = dir.join("after.sqlite");
    std::fs::copy(&before, &after).unwrap();
    let conn = rusqlite::Connection::open(&after).unwrap();
    conn.execute("INSERT INTO t VALUES (2, 20)", []).unwrap();
    drop(conn);
    put_snapshot(
        &store,
        &[(&format!("{STEM}.sqlite"), &before)],
        SnapKind::Periodic,
        EPOCH,
    );
    put_anchor(&store, STEM, 0, 0);
    put_segment_for_image(&store, STEM, 1, 0, &before, &after);

    let report = export(&store, &dir, STEM).unwrap();
    assert_eq!(rows(&report.file), vec![(1, 10), (2, 20)]);
    assert_eq!(journal_mode(&report.file), "delete");
    assert!(!report.incomplete);
    assert_eq!(report.replayed_through_lsn, Some(1));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(report.stage_dir())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }
}

#[test]
fn gap_exports_last_readable_committed_state_as_incomplete() {
    let dir = tmpdir("chain-gap");
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let before = dir.join("before.sqlite");
    write_db(&before, &[(1, 10)]);
    let middle = dir.join("middle.sqlite");
    std::fs::copy(&before, &middle).unwrap();
    let conn = rusqlite::Connection::open(&middle).unwrap();
    conn.execute("INSERT INTO t VALUES (2, 20)", []).unwrap();
    drop(conn);
    let after_gap = dir.join("after-gap.sqlite");
    std::fs::copy(&middle, &after_gap).unwrap();
    let conn = rusqlite::Connection::open(&after_gap).unwrap();
    conn.execute("INSERT INTO t VALUES (3, 30)", []).unwrap();
    drop(conn);
    put_snapshot(
        &store,
        &[(&format!("{STEM}.sqlite"), &before)],
        SnapKind::Periodic,
        EPOCH,
    );
    put_anchor(&store, STEM, 0, 0);
    let first_len = put_segment_for_image(&store, STEM, 1, 0, &before, &middle);
    // lsn 2 is missing; lsn 3 proves the hole is interior rather
    // than a torn upload tail.
    put_segment_for_image(&store, STEM, 3, first_len as u64 + 8, &middle, &after_gap);

    let report = export(&store, &dir, STEM).unwrap();
    assert_eq!(rows(&report.file), vec![(1, 10), (2, 20)]);
    assert!(report.incomplete);
    assert_eq!(report.stop, Some(StemStop::ChainCorrupt));
    assert_eq!(report.replayed_through_lsn, Some(1));
}

#[test]
fn corrupt_interior_segment_exports_the_committed_prefix_as_incomplete() {
    let dir = tmpdir("chain-corrupt");
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let before = dir.join("before.sqlite");
    write_db(&before, &[(1, 10)]);
    let middle = dir.join("middle.sqlite");
    std::fs::copy(&before, &middle).unwrap();
    let conn = rusqlite::Connection::open(&middle).unwrap();
    conn.execute("INSERT INTO t VALUES (2, 20)", []).unwrap();
    drop(conn);
    put_snapshot(
        &store,
        &[(&format!("{STEM}.sqlite"), &before)],
        SnapKind::Periodic,
        EPOCH,
    );
    put_anchor(&store, STEM, 0, 0);
    let _ = put_segment_for_image(&store, STEM, 1, 0, &before, &middle);
    // The first segment is undecodable and a later key at the same
    // label proves this is interior damage, not a writer-died tail.
    put_bytes(&store, &seg_key(STEM, EPOCH, SEQ, 1), b"corrupt");
    put_bytes(&store, &seg_key(STEM, EPOCH, SEQ, 3), b"later");

    let report = export(&store, &dir, STEM).unwrap();
    assert_eq!(rows(&report.file), vec![(1, 10)]);
    assert!(report.incomplete);
    assert_eq!(report.stop, Some(StemStop::ChainCorrupt));
    assert_eq!(report.replayed_through_lsn, None);
}

#[test]
fn a_later_page_size_mismatch_stops_at_the_committed_prefix() {
    let dir = tmpdir("chain-page-size-mismatch");
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let before = dir.join("before.sqlite");
    write_db(&before, &[(1, 10)]);
    let middle = dir.join("middle.sqlite");
    write_db(&middle, &[(1, 10), (2, 20)]);
    put_snapshot(
        &store,
        &[(&format!("{STEM}.sqlite"), &before)],
        SnapKind::Periodic,
        EPOCH,
    );
    put_anchor(&store, STEM, 0, 0);
    let first_len = put_segment_for_image(&store, STEM, 1, 0, &before, &middle);
    let mismatched = of_sql::seg::Segment {
        database_id: database_id(STEM),
        epoch: EPOCH,
        lsn: 2,
        prev_lsn: 1,
        page_size: 8192,
        wal_begin: first_len as u64,
        frames: vec![of_sql::seg::SegFrame {
            page_no: 1,
            commit_db_size: 1,
            data: vec![0u8; 8192],
        }],
    };
    put_bytes(
        &store,
        &seg_key(STEM, EPOCH, SEQ, 2),
        &of_sql::seg::encode(&mismatched),
    );
    let report = export(&store, &dir, STEM).unwrap();
    assert_eq!(rows(&report.file), vec![(1, 10), (2, 20)]);
    assert!(report.incomplete);
    assert_eq!(report.stop, Some(StemStop::ChainTruncated));
    assert_eq!(report.replayed_through_lsn, Some(1));
}

#[test]
fn final_baseline_adopts_no_chain() {
    let dir = tmpdir("final-baseline");
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let before = dir.join("before.sqlite");
    write_db(&before, &[(1, 10)]);
    let after = dir.join("after.sqlite");
    std::fs::copy(&before, &after).unwrap();
    let conn = rusqlite::Connection::open(&after).unwrap();
    conn.execute("INSERT INTO t VALUES (2, 20)", []).unwrap();
    drop(conn);
    put_snapshot(
        &store,
        &[(&format!("{STEM}.sqlite"), &before)],
        SnapKind::Final,
        EPOCH,
    );
    put_anchor(&store, STEM, 0, 0);
    put_segment_for_image(&store, STEM, 1, 0, &before, &after);

    let report = export(&store, &dir, STEM).unwrap();
    assert_eq!(rows(&report.file), vec![(1, 10)]);
    assert!(!report.incomplete);
    assert_eq!(report.replayed_through_lsn, None);
}

#[test]
fn unknown_stem_is_not_an_empty_database() {
    let dir = tmpdir("unknown-stem");
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let db = dir.join("base.sqlite");
    write_db(&db, &[(1, 10)]);
    put_snapshot(
        &store,
        &[(&format!("{STEM}.sqlite"), &db)],
        SnapKind::Periodic,
        EPOCH,
    );
    let other = "b".repeat(64);
    let err = export(&store, &dir, &other).unwrap_err();
    assert!(matches!(err, ExportError::ObjectNotFound));
    assert!(no_export_stages(&dir));
}

#[test]
fn corrupt_snapshot_payload_fails_the_hash_check_and_cleans_stage() {
    let dir = tmpdir("corrupt-payload");
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let db = dir.join("base.sqlite");
    write_db(&db, &[(1, 10)]);
    let rel = format!("{STEM}.sqlite");
    put_snapshot(&store, &[(&rel, &db)], SnapKind::Periodic, EPOCH);
    let key = snap_file_key(CK, EPOCH, SEQ, &rel);
    put_bytes(&store, &key, b"corrupt");
    let err = export(&store, &dir, STEM).unwrap_err();
    assert!(matches!(err, ExportError::Corrupt(_)));
    assert!(no_export_stages(&dir));
}

#[test]
fn incomplete_artifact_carries_the_marker_and_last_committed_rows() {
    let dir = tmpdir("artifact-incomplete");
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let before = dir.join("before.sqlite");
    write_db(&before, &[(1, 10)]);
    let middle = dir.join("middle.sqlite");
    std::fs::copy(&before, &middle).unwrap();
    let conn = rusqlite::Connection::open(&middle).unwrap();
    conn.execute("INSERT INTO t VALUES (2, 20)", []).unwrap();
    drop(conn);
    put_snapshot(
        &store,
        &[(&format!("{STEM}.sqlite"), &before)],
        SnapKind::Periodic,
        EPOCH,
    );
    put_anchor(&store, STEM, 0, 0);
    let first_len = put_segment_for_image(&store, STEM, 1, 0, &before, &middle);
    let after = dir.join("after.sqlite");
    std::fs::copy(&middle, &after).unwrap();
    let conn = rusqlite::Connection::open(&after).unwrap();
    conn.execute("INSERT INTO t VALUES (3, 30)", []).unwrap();
    drop(conn);
    put_segment_for_image(&store, STEM, 3, first_len as u64 + 8, &middle, &after);

    let built = build_export_artifact(
        &store,
        &scope(&dir),
        STEM,
        &dir.join("tmp"),
        Instant::now() + std::time::Duration::from_secs(5),
        1 << 30,
    )
    .unwrap();
    assert!(built.incomplete);
    assert_eq!(built.stop, Some(StemStop::ChainCorrupt));
    let zip = std::fs::read(&built.path).unwrap();
    let entries = snapshot_protocol::do_export_zip::read_zip(&zip).unwrap();
    assert_eq!(entries.len(), 2);
    let marker = entries
        .iter()
        .find(|entry| entry.name == "INCOMPLETE.txt")
        .expect("incomplete marker")
        .data;
    let marker_text = String::from_utf8(marker.to_vec()).unwrap();
    assert!(marker_text.contains("gap or corrupt"));
    let main = entries
        .iter()
        .find(|entry| entry.name == "main.sqlite")
        .expect("main entry")
        .data;
    let extracted = dir.join("extracted.sqlite");
    std::fs::write(&extracted, main).unwrap();
    assert_eq!(rows(&extracted), vec![(1, 10), (2, 20)]);
    std::fs::remove_file(&built.path).unwrap();
}

#[test]
fn artifact_builder_zips_main_and_removes_reconstruction_stage() {
    let dir = tmpdir("artifact-builder");
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let db = dir.join("base.sqlite");
    write_db(&db, &[(1, 10)]);
    put_snapshot(
        &store,
        &[(&format!("{STEM}.sqlite"), &db)],
        SnapKind::Periodic,
        EPOCH,
    );
    let built = build_export_artifact(
        &store,
        &scope(&dir),
        STEM,
        &dir.join("tmp"),
        Instant::now() + std::time::Duration::from_secs(5),
        1 << 30,
    )
    .unwrap();
    let zip = std::fs::read(&built.path).unwrap();
    assert_eq!(zip.len() as u64, built.bytes);
    assert_eq!(hex::encode(Sha256::digest(&zip)), built.sha256);
    assert!(!built.incomplete);
    assert!(zip
        .windows(b"main.sqlite".len())
        .any(|w| w == b"main.sqlite"));
    let entries = snapshot_protocol::do_export_zip::read_zip(&zip).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "main.sqlite");
    assert!(no_export_stages(&dir));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&built.path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    std::fs::remove_file(&built.path).unwrap();
}

#[test]
fn object_absent_from_snapshot_reconstructs_only_from_zero_boundary_chain() {
    let dir = tmpdir("absent-object");
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    // An empty class snapshot proves the writer baseline exists even
    // though this object is not part of its image.
    put_snapshot(&store, &[], SnapKind::Periodic, EPOCH);
    let empty = dir.join("empty.sqlite");
    std::fs::write(&empty, b"").unwrap();
    let created = dir.join("created.sqlite");
    write_db(&created, &[(1, 10), (2, 20)]);
    put_anchor(&store, STEM, 0, 0);
    put_segment_for_image(&store, STEM, 1, 0, &empty, &created);

    let report = export(&store, &dir, STEM).unwrap();
    assert_eq!(rows(&report.file), vec![(1, 10), (2, 20)]);
    assert!(!report.incomplete);
    assert_eq!(report.replayed_through_lsn, Some(1));
}

struct SlowGetStore {
    inner: Arc<MemoryStore>,
    delay: std::time::Duration,
}

#[async_trait::async_trait]
impl ObjectStore for SlowGetStore {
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
        self.inner.put(key, body).await
    }
    async fn list(&self, prefix: &str) -> Result<of_objstore::ListPage, of_objstore::StoreError> {
        self.inner.list(prefix).await
    }
    async fn delete(&self, key: &str) -> Result<(), of_objstore::StoreError> {
        self.inner.delete(key).await
    }
    async fn get_to_file(
        &self,
        key: &str,
        dest: &Path,
    ) -> Result<Option<of_objstore::FileGetOutcome>, of_objstore::StoreError> {
        tokio::time::sleep(self.delay).await;
        self.inner.get_to_file(key, dest).await
    }
}

#[test]
fn artifact_ships_the_reconstructed_database() {
    let dir = tmpdir("artifact-reconstructed-contract");
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let before = dir.join("before.sqlite");
    write_db(&before, &[(1, 10)]);
    put_snapshot(
        &store,
        &[(&format!("{STEM}.sqlite"), &before)],
        SnapKind::Periodic,
        EPOCH,
    );
    let after = dir.join("after.sqlite");
    write_db(&after, &[(1, 10), (2, 20)]);
    put_anchor(&store, STEM, 0, 0);
    put_segment_for_image(&store, STEM, 1, 0, &before, &after);

    let built = build_export_artifact(
        &store,
        &scope(&dir),
        STEM,
        &dir.join("tmp"),
        Instant::now() + std::time::Duration::from_secs(5),
        1 << 30,
    )
    .unwrap();
    let zip = std::fs::read(&built.path).unwrap();
    let entries = snapshot_protocol::do_export_zip::read_zip(&zip).unwrap();
    assert_eq!(entries.len(), 1);
    let main = entries
        .iter()
        .find(|entry| entry.name == "main.sqlite")
        .expect("main.sqlite entry")
        .data;
    assert_ne!(main, std::fs::read(&before).unwrap().as_slice());
    let extracted = dir.join("extracted.sqlite");
    std::fs::write(&extracted, main).unwrap();
    assert_eq!(rows(&extracted), vec![(1, 10), (2, 20)]);
    std::fs::remove_file(&built.path).unwrap();
}

#[test]
fn deadline_during_payload_download_cleans_the_staging_dir() {
    let dir = tmpdir("deadline-download");
    let memory = Arc::new(MemoryStore::new());
    let seed: Arc<dyn ObjectStore> = memory.clone();
    let db = dir.join("base.sqlite");
    write_db(&db, &[(1, 10)]);
    put_snapshot(
        &seed,
        &[(&format!("{STEM}.sqlite"), &db)],
        SnapKind::Periodic,
        EPOCH,
    );
    let store: Arc<dyn ObjectStore> = Arc::new(SlowGetStore {
        inner: memory,
        delay: std::time::Duration::from_millis(100),
    });
    let err = export_object(
        &store,
        &scope(&dir),
        STEM,
        ExportPoint::Latest,
        &dir.join("tmp"),
        Some(Instant::now() + std::time::Duration::from_millis(20)),
        1 << 30,
    )
    .unwrap_err();
    assert!(matches!(err, ExportError::Timeout));
    assert!(no_export_stages(&dir));
}

#[test]
fn genesis_segments_fail_closed() {
    let dir = tmpdir("genesis");
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    put_placement_without_snapshot(&store);
    put_bytes(
        &store,
        &format!(
            "do/{CK}/wal/{STEM}/{EPOCH:016x}/{:016x}/{:016x}.seg",
            0u64, 1u64
        ),
        b"not even a decodable segment",
    );
    let err = export(&store, &dir, STEM).unwrap_err();
    assert!(matches!(err, ExportError::UnsupportedSource(_)));
}

#[test]
fn startup_sweep_removes_only_export_leftovers() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("do-export-abc-1-0")).unwrap();
    std::fs::write(root.path().join("do-export-abc-1-0").join("x.sqlite"), b"x").unwrap();
    std::fs::write(root.path().join("do-export-artifact-abc-u.zip"), b"z").unwrap();
    std::fs::create_dir(root.path().join("mig-stage-keep")).unwrap();
    assert_eq!(super::sweep_stale_export_temps(root.path()), 2);
    let left: Vec<_> = std::fs::read_dir(root.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(left, vec!["mig-stage-keep".to_string()]);
    assert_eq!(
        super::sweep_stale_export_temps(&root.path().join("missing")),
        0
    );
}
