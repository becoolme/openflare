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
    #[error("no committed snapshot exists for the class")]
    NoSnapshot,
    #[error("export source is not supported: {0}")]
    UnsupportedSource(String),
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
    let replay = crate::do_wal::replay_stem(
        store,
        &scope.class_key,
        stem,
        &reconstructed_db,
        snap,
        writer_epoch,
        replay_max_bytes,
        &scope.tenant,
    )?;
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
#[serde(rename_all = "camelCase")]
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
        ExportError::NoSnapshot | ExportError::UnsupportedSource(_) => (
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
        async fn list(
            &self,
            prefix: &str,
        ) -> Result<of_objstore::ListPage, of_objstore::StoreError> {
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
}
