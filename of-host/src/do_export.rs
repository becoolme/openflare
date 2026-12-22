//! Issue #1336: cold export of one SQLite-backed Durable Object.
//!
//! The export never opens `class_dir` and never contacts workerd. It reads
//! the committed class snapshot and the object's uploaded WAL chain from the
//! shared object store, reconstructs one staged `<stem>.sqlite`, verifies it,
//! and returns the staged artifact paths. The staging directory is owned by
//! the returned report and removed when the report drops.

use crate::do_placement::PlacementScope;
use crate::do_placement_store::{placement_key, snap_file_key, PlacementRecord, SnapRef};
use crate::do_wal::{StemStop, WalErr};
use of_objstore::ObjectStore;
use of_sql::do_snap::{self, SnapError, SnapFile, SnapshotMeta};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

/// Phase-1 export point: the latest committed snapshot plus whatever WAL
/// chain is adoptable on top of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportPoint {
    Latest,
}

#[derive(Debug, thiserror::Error)]
pub enum ExportError {
    #[error("store: {0}")]
    Store(#[from] of_objstore::StoreError),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("snapshot: {0}")]
    Snap(#[from] SnapError),
    #[error("wal: {0}")]
    Wal(#[from] WalErr),
    #[error("corrupt export state: {0}")]
    Corrupt(String),
    #[error("durable object not found")]
    ObjectNotFound,
    #[error("no committed snapshot exists for the class")]
    NoSnapshot,
    #[error("object state is not exportable from cold storage: {0}")]
    Unexportable(String),
    #[error("export deadline exceeded")]
    Timeout,
}

/// Whether the object-store state can be exported at all. This enum exists
/// as the typed boundary for the host admin route; cold-only phase 1 has no
/// unsupported-source cases of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportSupport {
    Supported,
}

/// Reconstructed export artifact. `file` and `wal_file` live under a private
/// staging directory. The directory — and therefore the paths — is removed
/// when this report is dropped; copy/archive the artifact before dropping it.
#[derive(Debug)]
pub struct ExportReport {
    pub file: PathBuf,
    pub wal_file: Option<PathBuf>,
    pub incomplete: bool,
    pub stop: Option<StemStop>,
    pub snapshot: SnapRef,
    pub replayed_through_lsn: Option<u64>,
    pub bytes: u64,
    stage_dir: PathBuf,
}

impl ExportReport {
    pub fn stage_dir(&self) -> &Path {
        &self.stage_dir
    }
}

impl Drop for ExportReport {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.stage_dir);
    }
}

/// Strict workerd object-file stem shape.
pub fn valid_stem(stem: &str) -> bool {
    stem.len() == 64
        && stem
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn check_deadline(deadline: Option<Instant>) -> Result<(), ExportError> {
    if deadline.is_some_and(|d| Instant::now() >= d) {
        return Err(ExportError::Timeout);
    }
    Ok(())
}

fn stage_path(out_dir: &Path, stem: &str) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    out_dir.join(format!("do-export-{stem}-{}-{seq}", std::process::id()))
}

fn wal_stem_listed(
    store: &Arc<dyn ObjectStore>,
    class_key: &str,
    stem: &str,
) -> Result<bool, ExportError> {
    // Existence only needs the first page. A non-empty truncated page is
    // still proof; an empty truncated page proves nothing and must fail
    // closed rather than become a false 404.
    let prefix = format!("do/{class_key}/wal/{stem}/");
    let page = of_objstore::block_on_store(store.list(&prefix))?;
    if !page.entries.is_empty() {
        return Ok(true);
    }
    if page.truncated {
        return Err(ExportError::Store(of_objstore::StoreError::unavailable(
            true,
            "wal stem listing truncated",
        )));
    }
    Ok(false)
}

fn download_manifest_file(
    store: &Arc<dyn ObjectStore>,
    class_key: &str,
    snap: &SnapRef,
    meta_file: &SnapFile,
    stage: &Path,
    deadline: Option<Instant>,
) -> Result<PathBuf, ExportError> {
    check_deadline(deadline)?;
    if !do_snap::valid_relpath_pub(&meta_file.path) {
        return Err(ExportError::Corrupt(format!(
            "unsafe snapshot path {}",
            meta_file.path
        )));
    }
    let key = snap_file_key(class_key, snap.epoch, snap.seq, &meta_file.path);
    let dst = stage.join(&meta_file.path);
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let got = of_objstore::block_on_store(store.get_to_file(&key, &dst))?
        .ok_or_else(|| ExportError::Corrupt(format!("missing object {key}")))?;
    if got.len != meta_file.size {
        return Err(ExportError::Corrupt(format!(
            "object {key} size {} != manifest size {}",
            got.len, meta_file.size
        )));
    }
    if got.sha256 != meta_file.sha256 {
        return Err(ExportError::Corrupt(format!(
            "object {key} sha256 mismatch"
        )));
    }
    check_deadline(deadline)?;
    Ok(dst)
}

fn has_sqlite_header(path: &Path) -> std::io::Result<bool> {
    use std::io::Read;
    let mut f = std::fs::File::open(path)?;
    let mut hdr = [0u8; 16];
    Ok(f.read_exact(&mut hdr).is_ok() && &hdr == b"SQLite format 3\0")
}

fn read_placement_record(
    store: &Arc<dyn ObjectStore>,
    class_key: &str,
) -> Result<Option<PlacementRecord>, ExportError> {
    let key = placement_key(class_key);
    let Some(obj) = of_objstore::block_on_store(store.get(&key))? else {
        return Ok(None);
    };
    serde_json::from_slice(&obj.body)
        .map(Some)
        .map_err(|e| ExportError::Corrupt(format!("placement record: {e}")))
}

fn fold_sidecar_if_present(main: &Path, wal: &Option<PathBuf>) -> Result<bool, ExportError> {
    if wal.is_none() {
        return Ok(false);
    }
    match of_sql::wal::fold_journal(main) {
        Ok(true) => Ok(true),
        Ok(false) => Err(ExportError::Corrupt(
            "snapshot sqlite sidecar would not checkpoint".into(),
        )),
        Err(e) => Err(ExportError::Corrupt(format!(
            "snapshot sqlite sidecar checkpoint: {e}"
        ))),
    }
}

/// Reconstruct one object at `point` into a private staging directory under
/// `out_dir`. The returned report owns that directory (see its documentation).
///
/// `scope` supplies the trusted tenant/worker/class identity; only
/// `scope.class_key` and `scope.tenant` are used for object-store reads and
/// diagnostics. `class_dir` is deliberately never touched.
pub fn export_object(
    store: &Arc<dyn ObjectStore>,
    scope: &PlacementScope,
    stem: &str,
    point: ExportPoint,
    out_dir: &Path,
    deadline: Option<Instant>,
    replay_max_bytes: u64,
) -> Result<ExportReport, ExportError> {
    if !valid_stem(stem) {
        return Err(ExportError::Corrupt("invalid object stem shape".into()));
    }
    match point {
        ExportPoint::Latest => {}
    }
    check_deadline(deadline)?;
    let rec = read_placement_record(store, &scope.class_key)?.ok_or(ExportError::ObjectNotFound)?;
    let wal_listed = wal_stem_listed(store, &scope.class_key, stem)?;
    let Some(snap) = rec.snapshot.clone() else {
        // Genesis-only chains are deliberately not adoptable (the same
        // fail-closed rule as restore): a fresh WAL cannot prove that its
        // first generation is complete. Never invent an empty database.
        return if wal_listed {
            Err(ExportError::Unexportable(
                "genesis WAL chains cannot prove a complete object".into(),
            ))
        } else {
            Err(ExportError::ObjectNotFound)
        };
    };

    let stage = stage_path(out_dir, stem);
    let _ = std::fs::remove_dir_all(&stage);
    std::fs::create_dir_all(&stage)?;
    let result = export_staged(
        store,
        scope,
        stem,
        &snap,
        rec.writer_epoch,
        wal_listed,
        &stage,
        deadline,
        replay_max_bytes,
    );
    match result {
        Ok(mut report) => {
            report.stage_dir = stage.clone();
            Ok(report)
        }
        Err(e) => {
            let _ = std::fs::remove_dir_all(&stage);
            Err(e)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn export_staged(
    store: &Arc<dyn ObjectStore>,
    scope: &PlacementScope,
    stem: &str,
    snap: &SnapRef,
    writer_epoch: u64,
    wal_listed: bool,
    stage: &Path,
    deadline: Option<Instant>,
    replay_max_bytes: u64,
) -> Result<ExportReport, ExportError> {
    // 1. Read and validate the manifest before any payload download.
    let obj = of_objstore::block_on_store(store.get(&snap.manifest_key))?
        .ok_or_else(|| ExportError::Corrupt("manifest object missing".into()))?;
    let meta: SnapshotMeta = serde_json::from_slice(&obj.body)
        .map_err(|e| ExportError::Corrupt(format!("manifest parse: {e}")))?;
    if meta.epoch != snap.epoch || meta.seq != snap.seq {
        return Err(ExportError::Corrupt("manifest epoch/seq mismatch".into()));
    }
    do_snap::validate_snapshot_meta(&meta)?;

    let main_rel = format!("{stem}.sqlite");
    let wal_rel = format!("{stem}.sqlite-wal");
    let main_meta = meta.files.iter().find(|f| f.path == main_rel);
    let wal_meta = meta.files.iter().find(|f| f.path == wal_rel);
    if main_meta.is_none() && !wal_listed {
        return Err(ExportError::ObjectNotFound);
    }

    // 2. Download only this object's payload(s), never the class dir.
    let mut file = None;
    if let Some(f) = main_meta {
        file = Some(download_manifest_file(
            store,
            &scope.class_key,
            snap,
            f,
            stage,
            deadline,
        )?);
    }
    let mut wal_file = None;
    if let Some(f) = wal_meta {
        wal_file = Some(download_manifest_file(
            store,
            &scope.class_key,
            snap,
            f,
            stage,
            deadline,
        )?);
    }
    check_deadline(deadline)?;

    // A snapshot normally is already self-contained (the online backup API
    // reads through the live journal). If an older/foreign manifest does
    // carry a sidecar, fold it before direct page replay; the exported main
    // file then carries that state and the sidecar is not shipped.
    let staged_db = stage.join(&main_rel);
    if file.is_some() && fold_sidecar_if_present(&staged_db, &wal_file)? {
        if let Some(w) = &wal_file {
            let _ = std::fs::remove_file(w);
        }
        wal_file = None;
    }

    // 3. Adopt the one stem's uploaded chain through the same chain scanner
    // and invariants as restore. Final/mismatched baselines intentionally
    // adopt nothing.
    let replay = crate::do_wal::replay_stem(
        store,
        &scope.class_key,
        stem,
        &staged_db,
        snap,
        writer_epoch,
        replay_max_bytes,
        &scope.tenant,
    )?;
    check_deadline(deadline)?;

    if file.is_none() {
        if !staged_db.exists() || !replay.applied {
            return Err(ExportError::Unexportable(
                "object is absent from the snapshot and its chain has no adoptable committed prefix"
                    .into(),
            ));
        }
        // For an object missing from the image, only a zero boundary proves
        // that no pre-image frames are missing. Anything else would be a
        // plausible-looking but structurally incomplete database.
        if replay.image_frame != Some(0) {
            return Err(ExportError::Unexportable(
                "object is absent from the snapshot and its chain starts above the image boundary"
                    .into(),
            ));
        }
    }

    // 4. Never hand back an empty or non-sqlite file. `integrity_check` is
    // mandatory even when no frames were adopted: snapshot bytes and object
    // store transport both had to be correct to get here, but the artifact
    // contract is a usable database, not merely a verified blob.
    if !staged_db.exists() || std::fs::metadata(&staged_db)?.len() == 0 {
        return Err(ExportError::Unexportable(
            "export reconstruction produced an empty database".into(),
        ));
    }
    if !has_sqlite_header(&staged_db)? {
        return Err(ExportError::Corrupt(
            "export reconstruction is not a sqlite database".into(),
        ));
    }
    if !of_sql::wal::integrity_ok(&staged_db)
        .map_err(|e| ExportError::Corrupt(format!("integrity check: {e}")))?
    {
        return Err(ExportError::Corrupt(
            "export reconstruction failed sqlite integrity_check".into(),
        ));
    }

    let bytes = std::fs::metadata(&staged_db)?.len()
        + match &wal_file {
            Some(w) => std::fs::metadata(w)?.len(),
            None => 0,
        };
    Ok(ExportReport {
        file: staged_db,
        wal_file,
        incomplete: replay.incomplete,
        stop: replay.stop,
        snapshot: snap.clone(),
        replayed_through_lsn: replay.replayed_through_lsn,
        bytes,
        stage_dir: PathBuf::new(),
    })
}

#[cfg(test)]
mod tests {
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
        conn.execute_batch(
            "PRAGMA journal_mode=WAL; CREATE TABLE t(k INTEGER PRIMARY KEY, v INTEGER)",
        )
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
                    .is_some_and(|n| n.starts_with("do-export-"))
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
        assert!(!report.incomplete);
        assert_eq!(report.replayed_through_lsn, Some(1));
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
        assert!(matches!(err, ExportError::Unexportable(_)));
    }
}
