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
use axum::http::StatusCode;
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
    #[error("export source is not supported: {0}")]
    UnsupportedSource(String),
    #[error("object state is not exportable from cold storage: {0}")]
    Unexportable(String),
    #[error("export deadline exceeded")]
    Timeout,
}

/// Reconstructed export artifact. `file` (and the optional SQLite journal
/// sidecar `wal_file`) lives under a private staging directory. The directory --
/// and therefore the paths -- is removed when this report is dropped;
/// copy/archive the artifact before dropping it.
#[derive(Debug)]
pub struct ExportReport {
    /// Fully reconstructed database used as the host-side integrity proof and
    /// shipped as `main.sqlite` in the zip artifact.
    pub file: PathBuf,
    /// Optional SQLite WAL sidecar belonging to `file`. Cold reconstruction
    /// currently folds every adoptable frame into `file` and leaves this `None`;
    /// the field is the artifact contract's future live-source escape hatch.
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

/// Remove `do-export-*` stage dirs and artifact zips left in `root` by a
/// previous process (crash or kill mid-export). Call only before any export
/// can start in this process. Returns how many entries were removed.
pub fn sweep_stale_export_temps(root: &Path) -> usize {
    let Ok(entries) = std::fs::read_dir(root) else {
        return 0;
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        if !entry
            .file_name()
            .to_string_lossy()
            .starts_with("do-export-")
        {
            continue;
        }
        let path = entry.path();
        let gone = match entry.file_type() {
            Ok(t) if t.is_dir() => std::fs::remove_dir_all(&path).is_ok(),
            Ok(_) => std::fs::remove_file(&path).is_ok(),
            Err(_) => false,
        };
        if gone {
            removed += 1;
        }
    }
    removed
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
    // Existence only needs the first page. An empty truncated page proves
    // nothing and must fail closed rather than become a false 404.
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
            Err(ExportError::UnsupportedSource(
                "genesis WAL chains cannot prove a complete object".into(),
            ))
        } else {
            Err(ExportError::ObjectNotFound)
        };
    };

    let stage = stage_path(out_dir, stem);
    let _ = std::fs::remove_dir_all(&stage);
    of_securefs::ensure_private_dir(&stage)?;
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
    if main_meta.is_none() && wal_meta.is_some() {
        return Err(ExportError::Corrupt(
            "snapshot carries a sqlite sidecar without its main file".into(),
        ));
    }
    if main_meta.is_none() && !wal_listed {
        return Err(ExportError::ObjectNotFound);
    }

    // 2. Download only this object's payload(s), never the class dir. The
    // artifact's `main.sqlite` is ultimately the reconstructed image. WAL
    // adoption below happens on a copy so the verified baseline remains
    // available until reconstruction has passed every check.
    let mut downloaded_main = None;
    if let Some(f) = main_meta {
        downloaded_main = Some(download_manifest_file(
            store,
            &scope.class_key,
            snap,
            f,
            stage,
            deadline,
        )?);
    }
    let mut snapshot_sidecar = None;
    if let Some(f) = wal_meta {
        snapshot_sidecar = Some(download_manifest_file(
            store,
            &scope.class_key,
            snap,
            f,
            stage,
            deadline,
        )?);
    }
    check_deadline(deadline)?;

    let baseline_db = stage.join("baseline.sqlite");
    let reconstructed_db = stage.join("reconstructed.sqlite");
    if let Some(downloaded) = downloaded_main {
        // A snapshot normally is already self-contained (the online backup
        // API reads through the live journal). If an older/foreign manifest
        // does carry a sidecar, fold it before moving the image to its
        // artifact-independent filename; the sidecar itself is never shipped.
        if fold_sidecar_if_present(&downloaded, &snapshot_sidecar)? {
            if let Some(w) = &snapshot_sidecar {
                let _ = std::fs::remove_file(w);
            }
            snapshot_sidecar = None;
        }
        if snapshot_sidecar.is_some() {
            return Err(ExportError::Corrupt(
                "snapshot sqlite sidecar was not folded".into(),
            ));
        }
        if std::fs::metadata(&downloaded)?.len() == 0 || !has_sqlite_header(&downloaded)? {
            return Err(ExportError::Corrupt(
                "snapshot object is not a non-empty sqlite database".into(),
            ));
        }
        if !of_sql::wal::integrity_ok(&downloaded)
            .map_err(|e| ExportError::Corrupt(format!("snapshot integrity check: {e}")))?
        {
            return Err(ExportError::Corrupt(
                "snapshot object failed sqlite integrity_check".into(),
            ));
        }
        std::fs::rename(&downloaded, &baseline_db)?;
    } else {
        // An object first created after the snapshot has no image bytes. The
        // zero-byte image is not a valid final database by itself; it is only
        // exportable when the zero-boundary chain below supplies every page.
        std::fs::write(&baseline_db, b"")?;
    }
    std::fs::copy(&baseline_db, &reconstructed_db)?;

    // 3. Adopt the one stem's uploaded chain through the same chain scanner
    // and invariants as restore. Final/mismatched baselines intentionally
    // adopt nothing; the staged image is already their complete state.
    let replay = match crate::do_wal::replay_stem(crate::do_wal::StemReplayJob {
        store,
        class_key: &scope.class_key,
        stem,
        staged_db: &reconstructed_db,
        baseline: snap,
        writer_epoch,
        replay_max_bytes,
        deadline,
        tenant: &scope.tenant,
    }) {
        Err(WalErr::Deadline) => return Err(ExportError::Timeout),
        outcome => outcome?,
    };
    check_deadline(deadline)?;

    if main_meta.is_none() {
        if !replay.applied {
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

    // 4. Make the reconstructed image journal-mode independent and then
    // validate nothing less than that committed state. Host-side
    // reconstruction is the authoritative integrity proof that this exact
    // frame selection folds into a usable standalone database.
    if !of_sql::wal::fold_journal_into_single_file(&reconstructed_db)
        .map_err(|e| ExportError::Corrupt(format!("export journal fold: {e}")))?
    {
        return Err(ExportError::Corrupt(
            "export reconstruction could not leave WAL mode".into(),
        ));
    }
    if !reconstructed_db.exists() || std::fs::metadata(&reconstructed_db)?.len() == 0 {
        return Err(ExportError::Unexportable(
            "export reconstruction produced an empty database".into(),
        ));
    }
    if !has_sqlite_header(&reconstructed_db)? {
        return Err(ExportError::Corrupt(
            "export reconstruction is not a sqlite database".into(),
        ));
    }
    if !of_sql::wal::integrity_ok(&reconstructed_db)
        .map_err(|e| ExportError::Corrupt(format!("integrity check: {e}")))?
    {
        return Err(ExportError::Corrupt(
            "export reconstruction failed sqlite integrity_check".into(),
        ));
    }

    // The zip carries the fully reconstructed image, not the baseline plus a
    // second copy of the chain. Once reconstruction has been integrity-checked
    // the baseline is transport-redundant; remove it before the report either
    // succeeds or the staging guard cleans the whole directory.
    let _ = std::fs::remove_file(&baseline_db);
    let bytes = std::fs::metadata(&reconstructed_db)?.len();
    Ok(ExportReport {
        file: reconstructed_db,
        wal_file: None,
        incomplete: replay.incomplete,
        stop: replay.stop,
        snapshot: snap.clone(),
        replayed_through_lsn: replay.replayed_through_lsn,
        bytes,
        stage_dir: PathBuf::new(),
    })
}

// ---- authenticated host admin operation (loopback control listener) ----

pub use snapshot_protocol::do_export::{
    EXPORT_BYTES_HEADER, EXPORT_INCOMPLETE_HEADER, EXPORT_REPLAYED_LSN_HEADER,
    EXPORT_SHA256_HEADER, EXPORT_SNAPSHOT_EPOCH_HEADER, EXPORT_SNAPSHOT_SEQ_HEADER,
    EXPORT_STOP_HEADER,
};

const EXPORT_HOST_MAX_DURATION: std::time::Duration = std::time::Duration::from_secs(10 * 60);

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DoExportReq {
    pub tenant_id: String,
    pub worker_id: String,
    pub unique_key: String,
    pub stem: String,
}

fn stop_code(stop: Option<StemStop>) -> &'static str {
    match stop {
        None => "none",
        Some(StemStop::ChainTruncated) => "chain_truncated",
        Some(StemStop::ChainCorrupt) => "chain_corrupt",
        Some(StemStop::ReplayCap) => "replay_cap",
        Some(StemStop::AnchorMissing) => "anchor_missing",
        Some(StemStop::ChainStartsAboveImage) => "chain_starts_above_image",
        Some(StemStop::ChainShortOfImageEnd) => "chain_short_of_image_end",
    }
}

struct BuiltArtifact {
    path: PathBuf,
    bytes: u64,
    sha256: String,
    incomplete: bool,
    stop: Option<StemStop>,
    snapshot_epoch: u64,
    snapshot_seq: u64,
    replayed_through_lsn: Option<u64>,
}

fn artifact_path(root: &Path, stem: &str) -> PathBuf {
    root.join(format!(
        "do-export-artifact-{stem}-{}.zip",
        uuid::Uuid::new_v4()
    ))
}

fn build_export_artifact(
    store: &Arc<dyn ObjectStore>,
    scope: &PlacementScope,
    stem: &str,
    tmp_root: &Path,
    deadline: Instant,
    replay_max_bytes: u64,
) -> Result<BuiltArtifact, ExportError> {
    let report = export_object(
        store,
        scope,
        stem,
        ExportPoint::Latest,
        tmp_root,
        Some(deadline),
        replay_max_bytes,
    )?;
    let zip_path = artifact_path(tmp_root, stem);
    let build = (|| {
        let mut entries = vec![("main.sqlite".to_string(), report.file.clone())];
        if let Some(wal) = &report.wal_file {
            entries.push(("main.sqlite-wal".to_string(), wal.clone()));
        }
        let mut marker_path = None;
        if report.incomplete {
            let path = report.stage_dir().join("INCOMPLETE.txt");
            let stop = report
                .stop
                .map(|s| s.to_string())
                .unwrap_or_else(|| "unknown".to_string());
            std::fs::write(
                &path,
                format!(
                    "This export is incomplete. The uploaded WAL chain stopped before all committed data could be reconstructed.\nstop: {stop}\nsnapshotEpoch: {}\nsnapshotSeq: {}\nreplayedThroughLsn: {}\n",
                    report.snapshot.epoch,
                    report.snapshot.seq,
                    report
                        .replayed_through_lsn
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "none".into())
                ),
            )?;
            entries.push(("INCOMPLETE.txt".to_string(), path.clone()));
            marker_path = Some(path);
        }
        let out = crate::do_export_zip::write_zip_checked(&entries, &zip_path, &mut || {
            if Instant::now() >= deadline {
                Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "do export deadline",
                ))
            } else {
                Ok(())
            }
        })
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::TimedOut {
                ExportError::Timeout
            } else {
                ExportError::Io(e)
            }
        })?;
        if let Some(path) = marker_path {
            let _ = std::fs::remove_file(path);
        }
        Ok::<_, ExportError>(out)
    })();
    let out = match build {
        Ok(out) => out,
        Err(e) => {
            let _ = std::fs::remove_file(&zip_path);
            return Err(e);
        }
    };
    let built = BuiltArtifact {
        path: zip_path,
        bytes: out.bytes,
        sha256: out.sha256,
        incomplete: report.incomplete,
        stop: report.stop,
        snapshot_epoch: report.snapshot.epoch,
        snapshot_seq: report.snapshot.seq,
        replayed_through_lsn: report.replayed_through_lsn,
    };
    drop(report); // removes the reconstructed input stage; the zip remains.
    Ok(built)
}

fn export_error_response(err: &ExportError) -> (StatusCode, &'static str) {
    use of_objstore::StoreError;
    let store_failure = match err {
        ExportError::Store(e) => Some(e),
        ExportError::Wal(WalErr::Store(e)) => Some(e),
        _ => None,
    };
    if let Some(e) = store_failure {
        return if matches!(e, StoreError::Corrupt(_)) {
            (StatusCode::INTERNAL_SERVER_ERROR, "corrupt export state")
        } else {
            (StatusCode::SERVICE_UNAVAILABLE, "export store unavailable")
        };
    }
    match err {
        ExportError::ObjectNotFound => (StatusCode::NOT_FOUND, "object not found"),
        ExportError::UnsupportedSource(_) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsupported export source",
        ),
        ExportError::Unexportable(_) => (StatusCode::CONFLICT, "export state ambiguous"),
        ExportError::Timeout => (StatusCode::GATEWAY_TIMEOUT, "export deadline exceeded"),
        ExportError::Io(_) => (StatusCode::SERVICE_UNAVAILABLE, "export store unavailable"),
        ExportError::Snap(_) | ExportError::Wal(_) | ExportError::Corrupt(_) => {
            (StatusCode::INTERNAL_SERVER_ERROR, "corrupt export state")
        }
        ExportError::Store(_) => unreachable!(),
    }
}

/// Stream that deletes the one-shot artifact when the response body is
/// finished or dropped. Cleanup is tied to the body so an aborted download
/// cannot leak a database export in tmp.
struct CleanupStream {
    inner: std::pin::Pin<
        Box<dyn futures_util::Stream<Item = Result<bytes::Bytes, std::io::Error>> + Send>,
    >,
    path: PathBuf,
}

impl futures_util::Stream for CleanupStream {
    type Item = Result<bytes::Bytes, std::io::Error>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        self.inner.as_mut().poll_next(cx)
    }
}

impl Drop for CleanupStream {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// `POST /v1/do/export` -- reconstruct one object from cold DO storage and
/// stream a one-shot ZIP artifact. This endpoint never opens or freezes the
/// live class directory. The same loopback control-listener trust model as
/// `/v1/do/migrate` applies.
pub async fn admin_export_object(
    axum::extract::State(st): axum::extract::State<crate::do_migration::admin::AdminState>,
    axum::Json(req): axum::Json<DoExportReq>,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    if !valid_stem(&req.stem)
        || snapshot_protocol::durable_object_id::validate_durable_object_id(
            &req.unique_key,
            &req.stem,
        )
        .is_err()
    {
        return (
            StatusCode::BAD_REQUEST,
            axum::Json(serde_json::json!({"error":"invalid input"})),
        )
            .into_response();
    }
    let scope = match crate::do_migration::admin::resolve_scope(
        &st,
        &req.tenant_id,
        &req.worker_id,
        &req.unique_key,
    ) {
        Ok(s) => s,
        Err((code, body)) => return (code, axum::Json(body)).into_response(),
    };
    let migrator = st.migrator.clone();
    let tenant = req.tenant_id.clone();
    let started = Instant::now();
    let outcome = tokio::task::spawn_blocking(move || {
        build_export_artifact(
            &migrator.store,
            &scope,
            &req.stem,
            &migrator.tmp_root,
            Instant::now() + EXPORT_HOST_MAX_DURATION,
            migrator.wal_replay_max_bytes,
        )
    })
    .await;
    let built = match outcome {
        Ok(Ok(built)) => built,
        Ok(Err(e)) => {
            let (code, stable) = export_error_response(&e);
            crate::metrics::registry().inc(
                "of_host_do_exports_total",
                &[("tenant", tenant.as_str()), ("outcome", stable)],
                1.0,
            );
            return (code, axum::Json(serde_json::json!({"error": stable}))).into_response();
        }
        Err(e) => {
            tracing::error!(err = %e, "do export worker join failure");
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                axum::Json(serde_json::json!({"error":"export store unavailable"})),
            )
                .into_response();
        }
    };

    crate::metrics::registry().inc(
        "of_host_do_exports_total",
        &[("tenant", tenant.as_str()), ("outcome", "ok")],
        1.0,
    );
    crate::metrics::registry().observe(
        "of_host_do_export_seconds",
        &[("tenant", tenant.as_str())],
        started.elapsed().as_secs_f64(),
    );
    let file = match tokio::fs::File::open(&built.path).await {
        Ok(file) => file,
        Err(e) => {
            let _ = std::fs::remove_file(&built.path);
            tracing::error!(err = %e, "do export artifact disappeared before streaming");
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                axum::Json(serde_json::json!({"error":"export store unavailable"})),
            )
                .into_response();
        }
    };
    let reader: std::pin::Pin<
        Box<dyn futures_util::Stream<Item = Result<bytes::Bytes, std::io::Error>> + Send>,
    > = Box::pin(tokio_util::io::ReaderStream::new(file));
    let stream = CleanupStream {
        inner: reader,
        path: built.path,
    };
    let mut response = axum::response::Response::builder()
        .status(StatusCode::OK)
        .header(axum::http::header::CONTENT_TYPE, "application/zip")
        .header(axum::http::header::CACHE_CONTROL, "no-store")
        .header(EXPORT_SHA256_HEADER, built.sha256)
        .header(EXPORT_BYTES_HEADER, built.bytes.to_string())
        .header(
            EXPORT_INCOMPLETE_HEADER,
            if built.incomplete { "true" } else { "false" },
        )
        .header(EXPORT_STOP_HEADER, stop_code(built.stop))
        .header(
            EXPORT_SNAPSHOT_EPOCH_HEADER,
            built.snapshot_epoch.to_string(),
        )
        .header(EXPORT_SNAPSHOT_SEQ_HEADER, built.snapshot_seq.to_string());
    if let Some(lsn) = built.replayed_through_lsn {
        response = response.header(EXPORT_REPLAYED_LSN_HEADER, lsn.to_string());
    }
    response
        .body(axum::body::Body::from_stream(stream))
        .unwrap_or_else(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                axum::Json(serde_json::json!({"error":"corrupt export state"})),
            )
                .into_response()
        })
}

#[cfg(test)]
mod tests;
