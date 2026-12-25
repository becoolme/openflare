//! P3c-2: Durable-Object class storage snapshots — consistent copy of
//! a `<uniqueKey>` dir for backup and cross-cell migration.
//!
//! Consistency (§6.4): workerd `localDisk` sqlite files are opened
//! from THIS process with rusqlite's **online backup API**
//! (`Connection::backup`) — a read-side API that takes shared locks
//! page-batch-wise and is safe against a concurrent WAL writer on the
//! same host filesystem (POSIX advisory locking; workerd localDisk
//! uses ordinary journal locking — if a file cannot be locked the
//! backup simply fails and the snapshot aborts, never fabricating
//! bytes). Non-sqlite artifacts are copied verbatim with sha256.
//! RPO = the snapshot interval (the backup captures the writer's
//! committed state at copy time, including still-open `-wal` content
//! — the API reads through the pager, so WAL bytes need no special
//! handling; `-wal`/`-shm`/`-journal` sidecars are NOT copied, the
//! restored file is already self-consistent).
//!
//! Restore is atomic: files materialize under `<dst>.tmp-*` and the
//! parent dir gets a single `rename` — a torn restore never leaves a
//! half-written class dir behind. Durability (RV-R31 #4): every
//! materialized file is fsynced, then each staging dir is fsynced,
//! then the rename, then the parent dir fsync — a power cut either
//! keeps the previous on-disk state or the fully-verified new one,
//! never a missing-page ghost. Verification is fail-closed:
//! sha256 per file + `PRAGMA integrity_check` per sqlite file; on ANY
//! failure the tmp dir is dropped and the caller keeps its previous
//! on-disk state.

use rusqlite::backup::{Backup, StepResult};
use rusqlite::{Connection, ErrorCode, OpenFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

mod source_marks;
pub use source_marks::{SnapSourceFileMark, SnapSourceMark};

/// Bound on files inside one class dir (workerd writes one
/// `<objectId>.sqlite` per object plus `metadata.sqlite`).
pub const SNAP_MAX_FILES: usize = 4096;
/// Bound on a single file's snapshot bytes. The source stat is checked
/// during collection as an early rejection, and the materialized
/// destination is checked again after every copy/backup: an online
/// sqlite backup reads through the pager, so it can include still-open
/// `-wal` pages and be larger than the source stat.
pub const SNAP_MAX_FILE_BYTES: u64 = 8 * 1024 * 1024 * 1024;
/// Bound on the total bytes of materialized snapshot files.
pub const SNAP_MAX_TOTAL_BYTES: u64 = 16 * 1024 * 1024 * 1024;
/// Default per-file deadline for the incremental online-backup
/// phase. A writer committing frequently can make the paged backup
/// restart from page one on every step and never finish; past this
/// deadline the backup falls back to a single-step full copy (see
/// `backup_sqlite`) and then fails with [`SnapError::Timeout`]
/// instead of running unbounded. 5s stays well inside a DO
/// placement lease window (30s lease / 5s margin in the shipped
/// examples renew at expiry-2*margin), so even a synchronous caller
/// cannot stall lease renewal past expiry on one file.
pub const SNAP_BACKUP_DEADLINE: Duration = Duration::from_secs(5);
/// Default overall deadline for one class snapshot, independent of the
/// file count. The per-file deadline above only bounds the time spent
/// on ONE file, so a class dir with many write-hot or write-locked
/// sqlite files (up to [`SNAP_MAX_FILES`]) could otherwise keep one
/// shared blocking-pool thread and the disk read path busy for
/// `files x ~10s`. This bounds the whole `snapshot_dir` call: each
/// file's budget is computed from the time left (see
/// `snapshot_dir_with_deadline`) and the attempt fails with
/// [`SnapError::Timeout`] once the aggregate limit is reached.
/// The budget covers every pass over the bytes, not only the copy: the
/// source read, the staging write and the hash re-read of the output,
/// i.e. ~3x [`SNAP_MAX_TOTAL_BYTES`] (~48 GiB) at the cap. 8 minutes
/// keeps that at ~100 MB/s of sustained disk throughput (below a
/// baseline cloud block volume) so a class near the cap can still
/// snapshot on slow disks instead of timing out every cycle, and stays
/// under the supervisor's stuck-flight report (issue #422, 10 minutes).
pub const SNAP_TOTAL_DEADLINE: Duration = Duration::from_secs(480);
/// Pause between incremental backup steps (existing pacing: yields
/// the source to the writer between page batches).
const BACKUP_PAGE_BATCH: i32 = 256;
const BACKUP_STEP_PAUSE: Duration = Duration::from_millis(5);
/// Pause between single-step fallback attempts.
const BACKUP_FALLBACK_PAUSE: Duration = Duration::from_millis(10);
/// Busy timeout while paging: short so a step blocked on the
/// writer's lock returns `Busy`/`Locked` promptly and the deadline
/// check between steps stays responsive; the loop retries, so the
/// short wait costs nothing.
const BACKUP_BUSY_TIMEOUT: Duration = Duration::from_millis(100);

/// Byte bounds for one snapshot. Production uses the public
/// `SNAP_MAX_*` values; tests pass small limits so the post-copy
/// actual-output checks can be exercised without multi-gigabyte
/// fixtures.
#[derive(Debug, Clone, Copy)]
struct SnapLimits {
    max_file_bytes: u64,
    max_total_bytes: u64,
}

const DEFAULT_SNAP_LIMITS: SnapLimits = SnapLimits {
    max_file_bytes: SNAP_MAX_FILE_BYTES,
    max_total_bytes: SNAP_MAX_TOTAL_BYTES,
};

/// Grace window for the single-step fallback after the incremental
/// deadline expires, clamped to [1s, 5s] of the requested deadline.
fn backup_fallback_grace(deadline: Duration) -> Duration {
    deadline.clamp(Duration::from_secs(1), Duration::from_secs(5))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapFile {
    /// Path relative to the class dir (`/` separated, no `..`).
    pub path: String,
    pub sha256: String,
    pub size: u64,
    /// Was copied via the sqlite online-backup API.
    #[serde(default)]
    pub sqlite: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotMeta {
    /// Format version (=1).
    pub v: u32,
    /// Wall clock (unix ms) at snapshot creation.
    pub created_ms: u64,
    /// Placement epoch this snapshot was taken under (uploader-side
    /// fencing key — the placement manifest only commits refs whose
    /// epoch still matches the manifest's own).
    pub epoch: u64,
    /// Monotonic per-epoch sequence (uploader-owned counter).
    pub seq: u64,
    pub files: Vec<SnapFile>,
    /// Physical source-file fingerprints used only by pre-deploy snapshot
    /// reuse. Empty for older snapshots and for snapshots whose source could
    /// not be fingerprinted; reuse then falls back to a fresh copy.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_marks: Vec<SnapSourceMark>,
}

#[derive(Debug, thiserror::Error)]
pub enum SnapError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("corrupt: {0}")]
    Corrupt(String),
    #[error("over cap: {0}")]
    OverCap(String),
    #[error("timeout: {0}")]
    Timeout(String),
    #[error("path unsafe: {0}")]
    Unsafe(String),
}

fn sha256_file(path: &Path) -> Result<String, SnapError> {
    sha256_file_before(path, None)
}

/// [`sha256_file`] with an optional hard deadline (the snapshot's
/// total deadline). Hashing a multi-GB file must not outlive the
/// snapshot budget, so the deadline is re-checked between read
/// chunks.
fn sha256_file_before(path: &Path, hard_deadline: Option<Instant>) -> Result<String, SnapError> {
    use std::io::Read;
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        if deadline_passed(hard_deadline) {
            return Err(SnapError::Timeout(format!(
                "snapshot total deadline exhausted while hashing {}",
                path.display()
            )));
        }
        let n = f.read(&mut buf)?;
        if n == 0 {
            return Ok(hex::encode(h.finalize()));
        }
        h.update(&buf[..n]);
    }
}

/// Has `deadline` (if any) been reached? `None` means "no bound".
fn deadline_passed(deadline: Option<Instant>) -> bool {
    deadline.is_some_and(|d| Instant::now() >= d)
}

fn is_sqlite_name(name: &str) -> bool {
    name.ends_with(".sqlite") || name.ends_with(".sqlite3") || name.ends_with(".db")
}

/// Reject absolute paths, `..`, backslashes and empty segments — a
/// manifest-produced relpath must never escape the restore dir.
pub fn valid_relpath_pub(rel: &str) -> bool {
    !rel.is_empty()
        && !rel.starts_with('/')
        && !rel.contains('\\')
        && rel
            .split('/')
            .all(|s| !s.is_empty() && s != "." && s != "..")
}

/// Collect `(abs, rel)` file pairs under `root`, enforcing the
/// per-file bound on the source stat. The stat is only an early
/// rejection: the materialized destination is re-checked after the
/// copy/backup, because a sqlite backup can be larger than its source.
fn collect_files(
    root: &Path,
    max_file_bytes: u64,
) -> Result<Vec<(PathBuf, String, u64)>, SnapError> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            // Skip live sqlite sidecars BEFORE stat: the backup API
            // reads through the pager and needs no wal/shm/journal
            // copy — and a rollback journal exists only for the
            // microseconds of a writer commit, so stat/copying it
            // would race its deletion (and snapshot torn bytes).
            let file_name = entry.file_name();
            let file_name = file_name.to_string_lossy();
            if file_name.ends_with("-wal")
                || file_name.ends_with("-shm")
                || file_name.ends_with("-journal")
            {
                continue;
            }
            let meta = entry.metadata()?;
            let path = entry.path();
            if meta.is_dir() {
                // Symlinked dirs: `entry.metadata` follows links — a
                // class dir must contain only workerd-written files.
                if entry.file_type()?.is_symlink() {
                    return Err(SnapError::Unsafe(format!(
                        "symlinked dir {}",
                        path.display()
                    )));
                }
                stack.push(path);
                continue;
            }
            if !meta.is_file() || entry.file_type()?.is_symlink() {
                return Err(SnapError::Unsafe(format!("non-file {}", path.display())));
            }
            let rel = path
                .strip_prefix(root)
                .map_err(|_| SnapError::Unsafe(path.display().to_string()))?
                .to_string_lossy()
                .replace('\\', "/");
            if !valid_relpath_pub(&rel) {
                return Err(SnapError::Unsafe(rel));
            }
            // (Sidecars already skipped by filename above; this
            // relpath check is belt-and-braces for nested dirs.)
            if rel.ends_with("-wal") || rel.ends_with("-shm") || rel.ends_with("-journal") {
                continue;
            }
            if meta.len() > max_file_bytes {
                return Err(SnapError::OverCap(rel));
            }
            out.push((path, rel, meta.len()));
            if out.len() > SNAP_MAX_FILES {
                return Err(SnapError::OverCap("file count".into()));
            }
        }
    }
    out.sort_by(|a, b| a.1.cmp(&b.1));
    Ok(out)
}

/// One sqlite file → `dst`, through the online-backup pager. The
/// SOURCE is opened READ-ONLY so a schema mutation can never leak
/// into the writer's file (and a source-side reader never upgrades
/// locks against workerd's writer).
///
/// Bounded in two phases (issue #422): the paged backup restarts
/// from page one whenever a concurrent writer commits between
/// steps, so on a hot database it may never finish — it now runs
/// only until `deadline`. Past the deadline a single-step full
/// copy (`step(-1)`) retries until the fallback grace expires:
/// one step holds the source read lock for the whole copy, so
/// there is no between-steps window for the writer to invalidate
/// (in WAL mode the writer keeps appending past the pinned
/// snapshot; in rollback-journal mode its commit busy-waits until
/// the copy lands). If the fallback also cannot land a consistent
/// copy inside its grace window the snapshot fails with
/// [`SnapError::Timeout`] — callers retry next interval rather
/// than blocking indefinitely.
///
/// The destination is stat'ed after every paged step and again on
/// completion; `max_bytes` (the per-file cap or the remaining total)
/// aborts the backup as soon as the materialized output passes it.
/// The single-step fallback cannot be interrupted mid-copy, so its
/// output is checked immediately after the step returns.
///
/// `hard_deadline` is the snapshot's total deadline: both phases stop
/// there even when the per-file `deadline` (or the fallback grace
/// derived from it) would allow longer, so one slow file cannot eat
/// the budget of the files that follow it.
fn backup_sqlite(
    src: &Path,
    dst: &Path,
    deadline: Duration,
    hard_deadline: Instant,
    max_bytes: u64,
) -> Result<(), SnapError> {
    let src_conn = Connection::open_with_flags(
        src,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    // Short busy wait in the paged phase: a step that meets the
    // writer's lock returns Busy/Locked promptly and the loop
    // re-checks the deadline, instead of one step spinning up to
    // the timeout past the deadline.
    src_conn.busy_timeout(BACKUP_BUSY_TIMEOUT)?;
    let mut dst_conn = Connection::open(dst)?;
    dst_conn.busy_timeout(Duration::from_secs(10))?;
    let incremental_deadline = (Instant::now() + deadline).min(hard_deadline);
    let paged_done = {
        let backup = Backup::new(&src_conn, &mut dst_conn)?;
        loop {
            let step = backup.step(BACKUP_PAGE_BATCH)?;
            check_backup_dst_size(dst, max_bytes)?;
            match step {
                StepResult::Done => break true,
                // `StepResult` is non-exhaustive; any future
                // transient variant retries like Busy/Locked.
                StepResult::More | StepResult::Busy | StepResult::Locked | _ => {
                    let now = Instant::now();
                    if now >= incremental_deadline {
                        break false;
                    }
                    std::thread::sleep(BACKUP_STEP_PAUSE.min(incremental_deadline - now));
                }
            }
        }
    };
    if paged_done {
        return Ok(());
    }
    // Fallback: discard the partial destination and retry a
    // single-step full copy. Each attempt starts from a fresh dst
    // file so no torn pages from the paged phase can survive, and
    // the source busy timeout is capped by the remaining grace so
    // one `step(-1)` call cannot overshoot the fallback deadline
    // by more than the copy itself takes.
    drop(dst_conn);
    let grace_deadline = (Instant::now() + backup_fallback_grace(deadline)).min(hard_deadline);
    loop {
        remove_dst_sidecars(dst);
        let remaining = grace_deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(backup_timeout(src, deadline, hard_deadline));
        }
        src_conn.busy_timeout(remaining)?;
        let mut dst_conn = Connection::open(dst)?;
        dst_conn.busy_timeout(remaining)?;
        let result = {
            let backup = Backup::new(&src_conn, &mut dst_conn)?;
            backup.step(-1)?
        };
        drop(dst_conn);
        match result {
            StepResult::Done => {
                check_backup_dst_size(dst, max_bytes)?;
                return Ok(());
            }
            // No single step holds the lock across a writer commit,
            // so Busy/Locked here is a writer that was mid-commit
            // at capture instant — retry until the grace deadline.
            // (`StepResult` is non-exhaustive; unknown transient
            // variants retry the same way.)
            StepResult::More | StepResult::Busy | StepResult::Locked | _ => {
                let now = Instant::now();
                if now >= grace_deadline {
                    return Err(backup_timeout(src, deadline, hard_deadline));
                }
                std::thread::sleep(BACKUP_FALLBACK_PAUSE.min(grace_deadline - now));
            }
        }
    }
}

/// The typed timeout for a sqlite file that could not be backed up in
/// its budget; names the snapshot's total deadline when that is what
/// stopped it (rather than the per-file budget).
fn backup_timeout(src: &Path, deadline: Duration, hard_deadline: Instant) -> SnapError {
    if Instant::now() >= hard_deadline {
        return SnapError::Timeout(format!(
            "snapshot total deadline exhausted during sqlite backup of {}",
            src.display()
        ));
    }
    SnapError::Timeout(format!(
        "sqlite backup of {} did not finish within {:?} (incremental) + {:?} (single-step fallback)",
        src.display(),
        deadline,
        backup_fallback_grace(deadline),
    ))
}

/// Fail closed as soon as the sqlite backup destination's actual
/// length passes `max_bytes`. The source stat cannot predict this:
/// the online-backup pager folds still-open `-wal` pages into the
/// destination.
fn check_backup_dst_size(dst: &Path, max_bytes: u64) -> Result<(), SnapError> {
    // A missing destination has no bytes yet; the caller's final stat
    // reports an unexpected disappearance as an io error.
    let len = match std::fs::metadata(dst) {
        Ok(m) => m.len(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(SnapError::Io(e)),
    };
    if len > max_bytes {
        return Err(SnapError::OverCap(format!(
            "sqlite backup destination grew to {len} bytes (cap {max_bytes})"
        )));
    }
    Ok(())
}

/// Copy `src` to `dst`, stopping before the destination passes
/// `max_bytes`. A plain `fs::copy` of a file that grew past its
/// preflight stat (or past the remaining total budget) would fill the
/// scratch disk unchecked. The snapshot's total deadline is re-checked
/// between read chunks so a large non-sqlite artifact cannot outlive
/// the aggregate budget either.
fn copy_bounded(
    src: &Path,
    dst: &Path,
    max_bytes: u64,
    hard_deadline: Instant,
) -> Result<(), SnapError> {
    use std::io::{Read, Write};
    let src_meta = std::fs::metadata(src)?;
    let mut reader = std::fs::File::open(src)?;
    let mut writer = std::fs::File::create(dst)?;
    // Match `fs::copy`: the staged file keeps the source permissions,
    // so a restore does not widen a private class artifact.
    writer.set_permissions(src_meta.permissions())?;
    let mut buf = [0u8; 64 * 1024];
    let mut copied: u64 = 0;
    loop {
        if Instant::now() >= hard_deadline {
            return Err(SnapError::Timeout(format!(
                "snapshot total deadline exhausted while copying {}",
                src.display()
            )));
        }
        let n = reader.read(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        copied = copied
            .checked_add(n as u64)
            .ok_or_else(|| SnapError::OverCap("copy size overflow".into()))?;
        if copied > max_bytes {
            return Err(SnapError::OverCap(format!(
                "copy destination exceeded {max_bytes} bytes"
            )));
        }
        writer.write_all(&buf[..n])?;
    }
}

/// Remove a (partial) backup destination and its sidecars before a
/// fallback attempt starts over.
fn remove_dst_sidecars(dst: &Path) {
    let _ = std::fs::remove_file(dst);
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut sidecar = dst.as_os_str().to_os_string();
        sidecar.push(suffix);
        let _ = std::fs::remove_file(PathBuf::from(sidecar));
    }
}

/// Copy `src_dir` into `out_dir` as a consistent snapshot, returning
/// the manifest describing every materialized file. `out_dir` must
/// not already exist (atomic-rename callers stage it). Each sqlite
/// file's backup is bounded by [`SNAP_BACKUP_DEADLINE`] (see
/// `backup_sqlite`); a hot-writer file that cannot land even via
/// the single-step fallback fails the snapshot with
/// [`SnapError::Timeout`] instead of blocking forever. The whole
/// snapshot is bounded by [`SNAP_TOTAL_DEADLINE`] regardless of the
/// file count.
///
/// Every materialized destination is measured after its copy/backup
/// and checked against [`SNAP_MAX_FILE_BYTES`], with the running sum
/// checked against [`SNAP_MAX_TOTAL_BYTES`]. A violation aborts the
/// attempt and removes `out_dir`.
pub fn snapshot_dir(
    src_dir: &Path,
    out_dir: &Path,
    epoch: u64,
    seq: u64,
) -> Result<SnapshotMeta, SnapError> {
    snapshot_dir_with_deadline(
        src_dir,
        out_dir,
        epoch,
        seq,
        SNAP_BACKUP_DEADLINE,
        SNAP_TOTAL_DEADLINE,
    )
}

/// [`snapshot_dir`] with explicit deadlines: `backup_deadline` is the
/// per-sqlite-file incremental backup budget (the single-step fallback
/// grace is derived from it — see `backup_fallback_grace`), and
/// `total_deadline` bounds the whole snapshot, traversal included.
/// Each file gets `min(backup_deadline, time left in total_deadline)`,
/// and the snapshot fails with [`SnapError::Timeout`] once the total
/// budget is spent — a class dir with many write-hot files cannot turn
/// into `files x backup_deadline` of work. Tests use short values to
/// exercise both paths quickly.
pub fn snapshot_dir_with_deadline(
    src_dir: &Path,
    out_dir: &Path,
    epoch: u64,
    seq: u64,
    backup_deadline: Duration,
    total_deadline: Duration,
) -> Result<SnapshotMeta, SnapError> {
    snapshot_dir_with_limits(
        src_dir,
        out_dir,
        epoch,
        seq,
        backup_deadline,
        total_deadline,
        DEFAULT_SNAP_LIMITS,
    )
}

/// [`snapshot_dir_with_deadline`] with explicit byte caps. The
/// materialized destination of every file is checked against
/// `max_file_bytes` and the running total against `max_total_bytes`;
/// a violation aborts the whole attempt and removes `out_dir` so a
/// partial over-cap stage never outlives the failure.
fn snapshot_dir_with_limits(
    src_dir: &Path,
    out_dir: &Path,
    epoch: u64,
    seq: u64,
    backup_deadline: Duration,
    total_deadline: Duration,
    limits: SnapLimits,
) -> Result<SnapshotMeta, SnapError> {
    let hard_deadline = Instant::now() + total_deadline;
    let files = collect_files(src_dir, limits.max_file_bytes)?;
    std::fs::create_dir_all(out_dir)?;
    let res = (|| -> Result<SnapshotMeta, SnapError> {
        let mut total: u64 = 0;
        let mut metas = Vec::with_capacity(files.len());
        for (abs, rel, _source_size) in files {
            // The total deadline bounds the aggregate work, not just one
            // file: once it is spent, stop instead of paying another
            // per-file budget for every remaining file.
            let time_left = hard_deadline.saturating_duration_since(Instant::now());
            if time_left.is_zero() {
                return Err(SnapError::Timeout(format!(
                    "snapshot total deadline of {total_deadline:?} exhausted before {rel}"
                )));
            }
            // The source stat is only an early rejection: reserve the
            // remaining total budget and let the copy/backup stop as
            // soon as the real destination reaches the limit.
            let remaining = limits.max_total_bytes.saturating_sub(total);
            if remaining == 0 {
                return Err(SnapError::OverCap("total".into()));
            }
            let limit = limits.max_file_bytes.min(remaining);
            let dst = out_dir.join(&rel);
            if let Some(parent) = dst.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let sqlite = is_sqlite_name(&rel);
            if sqlite {
                backup_sqlite(
                    &abs,
                    &dst,
                    backup_deadline.min(time_left),
                    hard_deadline,
                    limit,
                )?;
            } else {
                copy_bounded(&abs, &dst, limit, hard_deadline)?;
            }
            let actual = std::fs::metadata(&dst)?.len();
            if actual > limits.max_file_bytes {
                return Err(SnapError::OverCap(rel));
            }
            total = total
                .checked_add(actual)
                .ok_or_else(|| SnapError::OverCap("total".into()))?;
            if total > limits.max_total_bytes {
                return Err(SnapError::OverCap("total".into()));
            }
            metas.push(SnapFile {
                path: rel,
                sha256: sha256_file_before(&dst, Some(hard_deadline))?,
                size: actual,
                sqlite,
            });
        }
        Ok(SnapshotMeta {
            v: 1,
            created_ms: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0),
            epoch,
            seq,
            files: metas,
            source_marks: Vec::new(),
        })
    })();
    if res.is_err() {
        let _ = std::fs::remove_dir_all(out_dir);
    }
    res
}

/// Validate a manifest's shape and declared byte bounds without
/// touching any payload. Restore calls this before downloading: a
/// manifest must never make the restore stage more than the declared
/// per-file/total caps, however large each object claims to be.
pub fn validate_snapshot_meta(meta: &SnapshotMeta) -> Result<(), SnapError> {
    if meta.v != 1 {
        return Err(SnapError::Corrupt(format!("meta v{}", meta.v)));
    }
    if meta.files.len() > SNAP_MAX_FILES {
        return Err(SnapError::OverCap("meta files".into()));
    }
    let mut total: u64 = 0;
    for f in &meta.files {
        if !valid_relpath_pub(&f.path) {
            return Err(SnapError::Unsafe(f.path.clone()));
        }
        if f.size > SNAP_MAX_FILE_BYTES {
            return Err(SnapError::OverCap(format!("meta file {}", f.path)));
        }
        total = total
            .checked_add(f.size)
            .ok_or_else(|| SnapError::OverCap("meta total".into()))?;
        if total > SNAP_MAX_TOTAL_BYTES {
            return Err(SnapError::OverCap("meta total".into()));
        }
    }
    Ok(())
}

/// Verify `files_dir` against `meta` (sha256 + integrity_check) and
/// return the verified meta. Pure check — no placement.
pub fn verify_snapshot_files(meta: &SnapshotMeta, files_dir: &Path) -> Result<(), SnapError> {
    validate_snapshot_meta(meta)?;
    for f in &meta.files {
        let p = files_dir.join(&f.path);
        let m = std::fs::metadata(&p)
            .map_err(|e| SnapError::Corrupt(format!("missing {}: {e}", f.path)))?;
        if m.len() != f.size {
            return Err(SnapError::Corrupt(format!("size mismatch {}", f.path)));
        }
        let got = sha256_file(&p)?;
        if got != f.sha256 {
            return Err(SnapError::Corrupt(format!("sha256 mismatch {}", f.path)));
        }
        if f.sqlite {
            let conn = Connection::open_with_flags(
                &p,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )?;
            let ok: String = conn.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
            if ok != "ok" {
                return Err(SnapError::Corrupt(format!("integrity {}: {}", f.path, ok)));
            }
        }
    }
    Ok(())
}

/// How far [`check_staged_snapshot`] got on databases that look sound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StagedCheck {
    /// Every check the caller asked for ran to the end.
    Complete,
    /// The page structure is sound, but `integrity_check` did not finish
    /// within its budget for at least one database.
    Unfinished,
}

/// Check the databases of a freshly staged snapshot before it is committed.
/// The online backup copies pages as they are, so a damaged source yields a
/// damaged copy with a perfectly valid sha256.
///
/// Every database gets `PRAGMA quick_check`, which reads each b-tree page
/// once. `integrity_check`, the check a restore runs, also looks up every row
/// in every index and can take far longer on a large database, so all
/// databases together share `integrity_budget`; a zero budget skips it.
///
/// Damage is [`SnapError::Corrupt`]. Any other error means the check itself
/// could not run. The files are opened read-only and not changed.
pub fn check_staged_snapshot(
    meta: &SnapshotMeta,
    files_dir: &Path,
    integrity_budget: Duration,
) -> Result<StagedCheck, SnapError> {
    let databases = || meta.files.iter().filter(|f| f.sqlite);
    for f in databases() {
        run_check(&open_staged(files_dir, f)?, "quick_check", &f.path)?;
    }
    if integrity_budget.is_zero() {
        return Ok(StagedCheck::Complete);
    }
    let deadline = Instant::now() + integrity_budget;
    for f in databases() {
        let mut conn = open_staged(files_dir, f)?;
        conn.progress_handler(10_000, Some(move || Instant::now() >= deadline))?;
        match run_check(&conn, "integrity_check", &f.path) {
            Err(SnapError::Sqlite(e))
                if e.sqlite_error_code() == Some(ErrorCode::OperationInterrupted) =>
            {
                return Ok(StagedCheck::Unfinished);
            }
            other => other?,
        }
    }
    Ok(StagedCheck::Complete)
}

fn open_staged(files_dir: &Path, f: &SnapFile) -> Result<Connection, SnapError> {
    Ok(Connection::open_with_flags(
        files_dir.join(&f.path),
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?)
}

/// Run one check pragma. SQLite reports damage either as a result row or, when
/// it cannot even read the schema, as an error; both are `Corrupt` here.
fn run_check(conn: &Connection, pragma: &str, path: &str) -> Result<(), SnapError> {
    match conn.query_row(&format!("PRAGMA {pragma}"), [], |r| r.get::<_, String>(0)) {
        Ok(v) if v == "ok" => Ok(()),
        Ok(v) => Err(SnapError::Corrupt(format!("{pragma} {path}: {v}"))),
        Err(e)
            if matches!(
                e.sqlite_error_code(),
                Some(ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase)
            ) =>
        {
            Err(SnapError::Corrupt(format!("{pragma} {path}: {e}")))
        }
        Err(e) => Err(e.into()),
    }
}

/// Atomically place `files_dir` (already verified) at `dst_dir`:
/// write to a sibling tmp then rename. If `dst_dir` exists it is NOT
/// overwritten — callers keep local data on failure (fail closed).
/// Returns Err when dst exists (restore into a FRESH dir only).
/// RV-R31 #4: per-file fsync inside tmp -> fsync every tmp directory level -> rename ->
/// parent directory fsync -- only after all of it completes is the result on disk; power loss never leaves a directory with missing pages.
pub fn place_verified(files_dir: &Path, dst_dir: &Path) -> Result<(), SnapError> {
    if dst_dir.exists() {
        return Err(SnapError::Unsafe(format!(
            "refusing to overwrite {}",
            dst_dir.display()
        )));
    }
    let tmp = dst_dir.with_extension(format!("tmp-{}", std::process::id()));
    if tmp.exists() {
        std::fs::remove_dir_all(&tmp)?;
    }
    copy_tree(files_dir, &tmp)?;
    std::fs::rename(&tmp, dst_dir)?;
    if let Some(parent) = dst_dir.parent() {
        std::fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}

fn copy_tree(src: &Path, dst: &Path) -> Result<(), SnapError> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let d = dst.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_tree(&entry.path(), &d)?;
        } else {
            // Per-file fsync -- verified content must be durable first, otherwise the rename is meaningless.
            std::fs::copy(entry.path(), &d)?;
            std::fs::File::open(&d)?.sync_all()?;
        }
    }
    // Directory-entry fsync: all new names at this level are persisted (the parent entry is covered by
    // the caller / the directory fsync of the enclosing recursion).
    std::fs::File::open(dst)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_db(dir: &Path, name: &str, n: i64) {
        std::fs::create_dir_all(dir).unwrap();
        let conn = Connection::open(dir.join(name)).unwrap();
        conn.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE t(v INTEGER);")
            .unwrap();
        for i in 0..n {
            conn.execute("INSERT INTO t VALUES (?)", [i]).unwrap();
        }
    }

    #[test]
    fn snapshot_roundtrip_preserves_wal_committed_data() {
        let dir = std::env::temp_dir().join(format!("of-dosnap-{}", std::process::id()));
        let _g = Scopeguard(dir.clone());
        let src = dir.join("src");
        // WAL writer leaves a live -wal sidecar — backup must still
        // capture the committed rows through the pager.
        mk_db(&src, "obj.sqlite", 5);
        {
            let c = Connection::open(src.join("obj.sqlite")).unwrap();
            c.execute_batch("PRAGMA journal_mode=WAL").unwrap();
            c.execute("INSERT INTO t VALUES (99)", []).unwrap();
            std::mem::forget(c); // keep -wal alive (no checkpoint)
        }
        std::fs::write(src.join("blob.bin"), b"raw").unwrap();

        let out = dir.join("snap");
        let meta = snapshot_dir(&src, &out, 7, 1).unwrap();
        assert_eq!(meta.epoch, 7);
        assert!(meta.files.iter().any(|f| f.path == "obj.sqlite"));
        assert!(meta.files.iter().any(|f| f.path == "blob.bin"));
        verify_snapshot_files(&meta, &out).unwrap();

        let dst = dir.join("restored");
        place_verified(&out, &dst).unwrap();
        let conn = Connection::open(dst.join("obj.sqlite")).unwrap();
        let n: i64 = conn
            .query_row("SELECT COUNT(*) FROM t", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 6);
        assert_eq!(std::fs::read(dst.join("blob.bin")).unwrap(), b"raw");
        // Second restore into an existing dir refuses (fail closed).
        assert!(matches!(
            place_verified(&out, &dst),
            Err(SnapError::Unsafe(_))
        ));
    }

    /// #449: a hot rollback journal next to a DELETE-mode database must
    /// never be copied into the snapshot. If it were restored beside the
    /// image, opening the database could roll it back.
    #[test]
    fn snapshot_skips_hot_journal_sidecars() {
        let dir = std::env::temp_dir().join(format!("of-dosnap-journal-{}", std::process::id()));
        let _g = Scopeguard(dir.clone());
        let src = dir.join("src");
        std::fs::create_dir_all(&src).unwrap();
        let db = src.join("obj.sqlite");
        let conn = Connection::open(&db).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode=DELETE; \
             CREATE TABLE t(v INTEGER); \
             INSERT INTO t VALUES (1);",
        )
        .unwrap();
        // Leave a real hot rollback journal behind: copy the database and its
        // journal while an uncommitted transaction is open, then roll the
        // writer back. Opening the copy recovers the journal; the backup API
        // then captures only the committed row.
        conn.execute_batch("BEGIN IMMEDIATE; INSERT INTO t VALUES (2);")
            .unwrap();
        let hot = dir.join("hot");
        std::fs::create_dir_all(&hot).unwrap();
        std::fs::copy(&db, hot.join("obj.sqlite")).unwrap();
        std::fs::copy(
            src.join("obj.sqlite-journal"),
            hot.join("obj.sqlite-journal"),
        )
        .unwrap();
        conn.execute_batch("ROLLBACK").unwrap();
        drop(conn);

        let out = dir.join("snap");
        let meta = snapshot_dir(&hot, &out, 1, 1).unwrap();
        assert!(
            !meta.files.iter().any(|f| f.path.ends_with("-journal")),
            "journal sidecar must not be in the snapshot manifest"
        );
        assert!(!out.join("obj.sqlite-journal").exists());

        let dst = dir.join("restored");
        place_verified(&out, &dst).unwrap();
        assert!(!dst.join("obj.sqlite-journal").exists());
        let conn = Connection::open(dst.join("obj.sqlite")).unwrap();
        let n: i64 = conn
            .query_row("SELECT COUNT(*) FROM t", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 1);
    }

    /// Build a WAL-mode database whose still-open `-wal` holds
    /// committed pages beyond the main file's checkpointed length.
    /// Returns the live writer plus the main file's stat length: the
    /// baseline is folded into the main file, then more rows are
    /// committed to the WAL only, so a destination sized from the stat
    /// is smaller than the online backup's actual output.
    fn mk_wal_grown_db(src: &Path) -> (Connection, u64) {
        std::fs::create_dir_all(src).unwrap();
        let db = src.join("obj.sqlite");
        let conn = Connection::open(&db).unwrap();
        conn.execute_batch(
            "PRAGMA page_size=1024; \
             PRAGMA journal_mode=WAL; \
             PRAGMA wal_autocheckpoint=1000; \
             CREATE TABLE t(v BLOB); \
             INSERT INTO t VALUES (zeroblob(8192));",
        )
        .unwrap();
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
        let source_stat = std::fs::metadata(&db).unwrap().len();
        let tx = conn.unchecked_transaction().unwrap();
        for _ in 0..8 {
            tx.execute("INSERT INTO t VALUES (zeroblob(8192))", [])
                .unwrap();
        }
        tx.commit().unwrap();
        (conn, source_stat)
    }

    /// Issue #639 regression: the per-file cap must be enforced on the
    /// materialized destination, not only on the source stat. The
    /// online backup folds the still-open `-wal` into the destination,
    /// so a cap equal to the source stat used to be bypassed.
    #[test]
    fn snapshot_rejects_wal_grown_sqlite_over_file_cap() {
        let dir = std::env::temp_dir().join(format!("of-dosnap-cap-file-{}", std::process::id()));
        let _g = Scopeguard(dir.clone());
        let src = dir.join("src");
        let (writer, source_stat) = mk_wal_grown_db(&src);

        // Probe with the production caps to learn the real size.
        let probe = dir.join("probe");
        let probe_meta = snapshot_dir_with_limits(
            &src,
            &probe,
            1,
            1,
            SNAP_BACKUP_DEADLINE,
            SNAP_TOTAL_DEADLINE,
            DEFAULT_SNAP_LIMITS,
        )
        .unwrap();
        let actual = probe_meta
            .files
            .iter()
            .find(|f| f.path == "obj.sqlite")
            .unwrap()
            .size;
        assert!(
            actual > source_stat,
            "fixture needs WAL bytes beyond the main-file stat: {actual} <= {source_stat}"
        );
        std::fs::remove_dir_all(&probe).unwrap();

        let out = dir.join("snap");
        let err = snapshot_dir_with_limits(
            &src,
            &out,
            1,
            1,
            SNAP_BACKUP_DEADLINE,
            SNAP_TOTAL_DEADLINE,
            SnapLimits {
                max_file_bytes: source_stat,
                max_total_bytes: SNAP_MAX_TOTAL_BYTES,
            },
        )
        .unwrap_err();
        assert!(
            matches!(err, SnapError::OverCap(_)),
            "expected OverCap from the actual destination, got {err:?}"
        );
        assert!(
            !out.exists(),
            "a failed over-cap snapshot must remove its staging dir"
        );
        drop(writer);
    }

    /// The total cap is a running sum of actual materialized lengths,
    /// so a later file cannot push the stage past the budget even when
    /// every individual file is under the per-file cap.
    #[test]
    fn snapshot_rejects_running_total_of_actual_bytes() {
        let dir = std::env::temp_dir().join(format!("of-dosnap-cap-total-{}", std::process::id()));
        let _g = Scopeguard(dir.clone());
        let src = dir.join("src");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("a.bin"), b"12345678").unwrap();
        std::fs::write(src.join("b.bin"), b"abcdefgh").unwrap();

        let out = dir.join("snap");
        let err = snapshot_dir_with_limits(
            &src,
            &out,
            1,
            1,
            SNAP_BACKUP_DEADLINE,
            SNAP_TOTAL_DEADLINE,
            SnapLimits {
                max_file_bytes: 100,
                max_total_bytes: 12,
            },
        )
        .unwrap_err();
        assert!(
            matches!(err, SnapError::OverCap(_)),
            "expected OverCap from the running total, got {err:?}"
        );
        assert!(
            !out.exists(),
            "a failed over-cap snapshot must remove its staging dir"
        );
    }

    #[test]
    fn snapshot_manifests_without_source_marks_remain_readable() {
        let meta: SnapshotMeta =
            serde_json::from_str(r#"{"v":1,"created_ms":0,"epoch":1,"seq":1,"files":[]}"#).unwrap();
        assert!(meta.source_marks.is_empty());
    }

    /// A restore manifest is validated before any payload is fetched,
    /// so a forged document cannot declare more bytes than the caps.
    #[test]
    fn validate_snapshot_meta_rejects_over_cap_sizes() {
        let file = |path: &str, size: u64| SnapFile {
            path: path.into(),
            sha256: "0".repeat(64),
            size,
            sqlite: true,
        };
        let meta = SnapshotMeta {
            v: 1,
            created_ms: 0,
            epoch: 1,
            seq: 1,
            files: vec![file("a.sqlite", SNAP_MAX_FILE_BYTES + 1)],
            source_marks: Vec::new(),
        };
        assert!(matches!(
            validate_snapshot_meta(&meta),
            Err(SnapError::OverCap(_))
        ));

        let mut total = meta.clone();
        total.files = vec![
            file("a.sqlite", SNAP_MAX_FILE_BYTES),
            file("b.sqlite", SNAP_MAX_FILE_BYTES),
            file("c.sqlite", SNAP_MAX_FILE_BYTES),
        ];
        assert!(matches!(
            validate_snapshot_meta(&total),
            Err(SnapError::OverCap(_))
        ));
    }

    #[test]
    fn verify_rejects_tamper_and_traversal() {
        let dir = std::env::temp_dir().join(format!("of-dosnap-t-{}", std::process::id()));
        let _g = Scopeguard(dir.clone());
        let src = dir.join("src");
        mk_db(&src, "a.sqlite", 1);
        let out = dir.join("snap");
        let meta = snapshot_dir(&src, &out, 1, 1).unwrap();

        // Corrupt file bytes → sha256 mismatch.
        std::fs::write(out.join("a.sqlite"), b"tampered").unwrap();
        assert!(matches!(
            verify_snapshot_files(&meta, &out),
            Err(SnapError::Corrupt(_))
        ));
        // Traversal relpath in a forged manifest → unsafe.
        let mut evil = meta.clone();
        evil.files[0].path = "../escape".into();
        assert!(matches!(
            verify_snapshot_files(&evil, &out),
            Err(SnapError::Unsafe(_))
        ));
    }

    #[test]
    fn sqlite_integrity_failure_is_detected() {
        let dir = std::env::temp_dir().join(format!("of-dosnap-i-{}", std::process::id()));
        let _g = Scopeguard(dir.clone());
        let src = dir.join("src");
        std::fs::create_dir_all(&src).unwrap();
        // A file NAMED .sqlite that is not a database — backup_sqlite
        // must fail at open/backup time rather than copy bytes.
        std::fs::write(src.join("bad.sqlite"), b"not a database").unwrap();
        let out = dir.join("snap");
        assert!(snapshot_dir(&src, &out, 1, 1).is_err());
    }

    /// A database whose table and index both span many pages.
    fn indexed_db(path: &Path) {
        let mut c = Connection::open(path).unwrap();
        c.execute_batch("CREATE TABLE t(id INTEGER PRIMARY KEY, k TEXT); CREATE INDEX ik ON t(k);")
            .unwrap();
        let tx = c.transaction().unwrap();
        for i in 0..5000 {
            tx.execute(
                "INSERT INTO t VALUES (?1, ?2)",
                (i, format!("k{:08}", i * 7919 % 5000)),
            )
            .unwrap();
        }
        tx.commit().unwrap();
    }

    #[test]
    fn staged_check_finds_damage_that_the_backup_copies() {
        let dir = std::env::temp_dir().join(format!("of-dosnap-chk-{}", std::process::id()));
        let _g = Scopeguard(dir.clone());
        let src = dir.join("src");
        std::fs::create_dir_all(&src).unwrap();
        let db = src.join("a.sqlite");
        indexed_db(&db);
        let budget = Duration::from_secs(60);

        let sound = dir.join("sound");
        let meta = snapshot_dir(&src, &sound, 1, 1).unwrap();
        assert_eq!(
            check_staged_snapshot(&meta, &sound, budget).unwrap(),
            StagedCheck::Complete
        );
        // The check must leave the hashed bytes alone.
        verify_snapshot_files(&meta, &sound).unwrap();
        assert_eq!(
            check_staged_snapshot(&meta, &sound, Duration::from_nanos(1)).unwrap(),
            StagedCheck::Unfinished
        );

        // One page in the middle of the file is lost.
        let good = std::fs::read(&db).unwrap();
        let mut bad = good.clone();
        let at = bad.len() / 4096 / 2 * 4096;
        bad[at..at + 4096].fill(0xa5);
        std::fs::write(&db, &bad).unwrap();
        let damaged = dir.join("damaged");
        let meta = snapshot_dir(&src, &damaged, 1, 2).expect("the backup copies damaged pages");
        let err = check_staged_snapshot(&meta, &damaged, Duration::ZERO).unwrap_err();
        assert!(matches!(err, SnapError::Corrupt(_)), "{err}");

        // An index that disagrees with its table: only the full check sees it.
        std::fs::write(&db, &good).unwrap();
        drop_index_entry(&db);
        let stale = dir.join("stale");
        let meta = snapshot_dir(&src, &stale, 1, 3).unwrap();
        assert_eq!(
            check_staged_snapshot(&meta, &stale, Duration::ZERO).unwrap(),
            StagedCheck::Complete
        );
        let err = check_staged_snapshot(&meta, &stale, budget).unwrap_err();
        assert!(matches!(err, SnapError::Corrupt(_)), "{err}");
    }

    /// Change one key in the index only, by editing its bytes on disk. The
    /// last digit of the greatest key changes, so the order stays valid.
    fn drop_index_entry(db: &Path) {
        let c = Connection::open(db).unwrap();
        let root: i64 = c
            .query_row(
                "SELECT rootpage FROM sqlite_master WHERE name='ik'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        drop(c);
        let mut b = std::fs::read(db).unwrap();
        // Right-most leaf of the index: follow the right-child pointers.
        let mut page = root as usize;
        loop {
            let at = (page - 1) * 4096;
            if b[at] == 0x0a {
                break;
            }
            assert_eq!(b[at], 0x02, "index interior page");
            page = u32::from_be_bytes(b[at + 8..at + 12].try_into().unwrap()) as usize;
        }
        let leaf = (page - 1) * 4096;
        let key = b"k00004999";
        let hit = b[leaf..leaf + 4096]
            .windows(key.len())
            .position(|w| w == key)
            .expect("greatest key in the last leaf");
        b[leaf + hit + key.len() - 1] = b':';
        std::fs::write(db, &b).unwrap();
    }

    /// Build a ~20 MB database (5120 rows x 4 KiB payload) in
    /// `dir/name` under the given journal mode, with one hot row
    /// (`id = 1`) a writer thread can keep committing to.
    fn mk_large_db(dir: &Path, name: &str, journal_mode: &str) -> PathBuf {
        std::fs::create_dir_all(dir).unwrap();
        let db = dir.join(name);
        let conn = Connection::open(&db).unwrap();
        conn.busy_timeout(Duration::from_secs(10)).unwrap();
        conn.execute_batch(&format!(
            "PRAGMA journal_mode={journal_mode}; \
             PRAGMA synchronous=NORMAL; \
             CREATE TABLE t(id INTEGER PRIMARY KEY, v INTEGER, payload BLOB);"
        ))
        .unwrap();
        let blob = vec![0x5au8; 4096];
        let tx = conn.unchecked_transaction().unwrap();
        for i in 1..=5120 {
            tx.execute("INSERT INTO t VALUES (?, 0, ?)", rusqlite::params![i, blob])
                .unwrap();
        }
        tx.commit().unwrap();
        db
    }

    /// Spawn the hot writer: a separate connection committing an
    /// update to row 1 every 2 ms until `stop` is set. Returns the
    /// stop flag and the thread handle (join yields commit count).
    fn spawn_hot_writer(
        db: &Path,
    ) -> (
        std::sync::Arc<std::sync::atomic::AtomicBool>,
        std::thread::JoinHandle<u64>,
    ) {
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_w = stop.clone();
        let db_w = db.to_path_buf();
        let handle = std::thread::spawn(move || {
            let conn = Connection::open(&db_w).unwrap();
            conn.busy_timeout(Duration::from_secs(10)).unwrap();
            let _ = conn.execute_batch("PRAGMA synchronous=NORMAL");
            let mut commits = 0u64;
            while !stop_w.load(std::sync::atomic::Ordering::Relaxed) {
                if conn
                    .execute("UPDATE t SET v = v + 1 WHERE id = 1", [])
                    .is_ok()
                {
                    commits += 1;
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            commits
        });
        (stop, handle)
    }

    /// Issue #422 regression (failing before the fix: the paged
    /// online backup restarts on every writer commit and never
    /// finishes — probed >25s in both journal modes). With a
    /// writer committing every 2 ms to a ~20 MB database,
    /// `snapshot_dir_with_deadline` must return within a bounded
    /// time: either a consistent snapshot (the single-step
    /// fallback lands it) or a `Timeout` error.
    #[test]
    fn snapshot_hot_writer_db_is_bounded() {
        for journal_mode in ["WAL", "DELETE"] {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos();
            let dir = std::env::temp_dir().join(format!(
                "of-dosnap-hot-{}-{}-{}",
                std::process::id(),
                nanos,
                journal_mode.to_lowercase()
            ));
            let src = dir.join("src");
            let db = mk_large_db(&src, "obj.sqlite", journal_mode);
            let size = std::fs::metadata(&db).unwrap().len();
            assert!(
                size >= 16 * 1024 * 1024,
                "hot-writer fixture should be ~20 MB, got {size} bytes"
            );
            let (stop, writer) = spawn_hot_writer(&db);
            std::thread::sleep(Duration::from_millis(50));
            let out = dir.join("snap");
            let t0 = Instant::now();
            let result = snapshot_dir_with_deadline(
                &src,
                &out,
                1,
                1,
                Duration::from_millis(750),
                SNAP_TOTAL_DEADLINE,
            );
            let elapsed = t0.elapsed();
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
            let commits = writer.join().unwrap();
            assert!(commits > 0, "writer must have committed during setup");

            assert!(
                elapsed < Duration::from_secs(15),
                "snapshot of hot {journal_mode} db must be bounded, took {elapsed:?}"
            );
            match result {
                Ok(meta) => {
                    // A landed snapshot must be a consistent copy:
                    // manifest verification (sha256 + integrity)
                    // passes and every row survived.
                    verify_snapshot_files(&meta, &out).unwrap();
                    let conn = Connection::open(out.join("obj.sqlite")).unwrap();
                    let n: i64 = conn
                        .query_row("SELECT COUNT(*) FROM t", [], |r| r.get(0))
                        .unwrap();
                    assert_eq!(n, 5120);
                }
                Err(SnapError::Timeout(_)) => {}
                Err(e) => panic!("unexpected snapshot error for {journal_mode}: {e}"),
            }
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// The fallback grace expiring surfaces a typed `Timeout`
    /// (not an unbounded wait, not a corrupt copy): a second
    /// connection holding BEGIN EXCLUSIVE can never let either
    /// backup phase read a consistent page.
    #[test]
    fn snapshot_exclusively_locked_db_times_out() {
        let dir = std::env::temp_dir().join(format!("of-dosnap-lock-{}", std::process::id()));
        let _g = Scopeguard(dir.clone());
        let src = dir.join("src");
        let db = mk_large_db(&src, "obj.sqlite", "DELETE");
        let holder = Connection::open(&db).unwrap();
        holder.busy_timeout(Duration::from_secs(10)).unwrap();
        holder
            .execute_batch("BEGIN EXCLUSIVE; UPDATE t SET v = v + 1 WHERE id = 1;")
            .unwrap();
        let out = dir.join("snap");
        let t0 = Instant::now();
        let result = snapshot_dir_with_deadline(
            &src,
            &out,
            1,
            1,
            Duration::from_millis(50),
            SNAP_TOTAL_DEADLINE,
        );
        let elapsed = t0.elapsed();
        let _ = holder.execute_batch("ROLLBACK");
        drop(holder);
        assert!(
            elapsed < Duration::from_secs(10),
            "exclusively locked snapshot must be bounded, took {elapsed:?}"
        );
        assert!(
            matches!(result, Err(SnapError::Timeout(_))),
            "expected SnapError::Timeout, got {result:?}"
        );
    }

    /// Issue #601 regression: the per-file deadline alone gives no
    /// total bound, so a class dir full of write-locked sqlite files
    /// used to cost one per-file budget (incremental deadline plus
    /// fallback grace) for every file. With an overall deadline the
    /// snapshot must abort with `Timeout` once the aggregate budget is
    /// spent instead of paying the remaining files' budgets too, and
    /// must never leave its staging dir behind.
    #[test]
    fn snapshot_total_deadline_bounds_many_locked_files() {
        const FILES: usize = 8;
        let dir = std::env::temp_dir().join(format!("of-dosnap-total-{}", std::process::id()));
        let _g = Scopeguard(dir.clone());
        let src = dir.join("src");
        std::fs::create_dir_all(&src).unwrap();
        // One exclusively locked rollback-journal database per object:
        // neither backup phase can read a consistent page, so each file
        // on its own would spend the full per-file budget plus the
        // fallback grace.
        let mut holders = Vec::new();
        for i in 0..FILES {
            let db = src.join(format!("obj-{i}.sqlite"));
            let conn = Connection::open(&db).unwrap();
            conn.execute_batch(
                "PRAGMA journal_mode=DELETE; \
                 CREATE TABLE t(v INTEGER); \
                 INSERT INTO t VALUES (1);",
            )
            .unwrap();
            conn.execute_batch("BEGIN EXCLUSIVE; INSERT INTO t VALUES (2);")
                .unwrap();
            holders.push(conn);
        }

        let out = dir.join("snap");
        let t0 = Instant::now();
        let result = snapshot_dir_with_deadline(
            &src,
            &out,
            1,
            1,
            Duration::from_millis(50),
            Duration::from_millis(200),
        );
        let elapsed = t0.elapsed();
        for h in &holders {
            let _ = h.execute_batch("ROLLBACK");
        }
        drop(holders);

        assert!(
            matches!(result, Err(SnapError::Timeout(_))),
            "expected SnapError::Timeout from the total deadline, got {result:?}"
        );
        // Old behaviour: FILES x (50ms incremental + clamped 1s fallback
        // grace) is ~8s. The aggregate bound must cut that short.
        assert!(
            elapsed < Duration::from_secs(3),
            "the total deadline must bound the snapshot independently of the file count, took {elapsed:?}"
        );
        assert!(
            !out.exists(),
            "a timed-out snapshot must remove its staging dir"
        );
    }

    /// The total deadline also covers the non-sqlite phases: a plain
    /// copy and the manifest hash must stop at an expired budget
    /// rather than copying/hashing the whole artifact.
    #[test]
    fn copy_and_hash_stop_at_the_total_deadline() {
        let dir = std::env::temp_dir().join(format!("of-dosnap-deadline-{}", std::process::id()));
        let _g = Scopeguard(dir.clone());
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("blob.bin");
        std::fs::write(&src, vec![0x5au8; 1 << 20]).unwrap();
        let expired = Instant::now() - Duration::from_millis(1);

        let dst = dir.join("copy.bin");
        let err = copy_bounded(&src, &dst, SNAP_MAX_FILE_BYTES, expired).unwrap_err();
        assert!(
            matches!(err, SnapError::Timeout(_)),
            "expected Timeout from the copy, got {err:?}"
        );
        assert!(
            std::fs::metadata(&dst).map(|m| m.len()).unwrap_or(0) == 0,
            "an expired deadline must stop the copy before any chunk"
        );

        let err = sha256_file_before(&src, Some(expired)).unwrap_err();
        assert!(
            matches!(err, SnapError::Timeout(_)),
            "expected Timeout from the hash, got {err:?}"
        );
    }

    struct Scopeguard(PathBuf);
    impl Drop for Scopeguard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}
