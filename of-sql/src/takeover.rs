//! Writer takeover from the object-store chain when no follower exists.
//!
//! The follower replication code already knows how to download the newest
//! snapshot and segment chain, verify every checksum and `prev_lsn` link, and
//! materialize one immutable SQLite generation. A takeover uses that same
//! read-only materialization, then hands the verified generation to the
//! promotion CAS. The object-store manifest remains the only writer authority:
//! a stale `--expect-epoch` is rejected before any upload, and a head that
//! moves after materialization fails the promotion CAS instead of rolling
//! committed state back.

use crate::follower::{Follower, FollowerError, FollowerPhase};
use crate::persist::{PersistError, Persister, PromotedWriter};
use serde::Serialize;
use sha2::Digest;
use std::path::{Path, PathBuf};

/// Takeover failure. Every variant is fail-closed: a partially materialized
/// temporary generation is removed with the work directory, and no local
/// writer image is published unless the manifest CAS and adoption completed.
#[derive(Debug, thiserror::Error)]
pub enum TakeoverError {
    #[error("invalid database id")]
    InvalidDatabaseId,
    #[error("expected epoch cannot be advanced")]
    EpochExhausted,
    #[error("manifest does not exist")]
    NoManifest,
    #[error("database tombstoned (deleted)")]
    Tombstoned,
    #[error("expected epoch {expected} does not match manifest epoch {actual}")]
    UnexpectedEpoch { expected: u64, actual: u64 },
    #[error("object-store materialization failed: {0}")]
    Materialize(#[from] FollowerError),
    #[error("takeover CAS/adoption failed: {0}")]
    Persist(#[from] PersistError),
    #[error("writer database is open by a live writer")]
    LockBusy,
    #[error("local io: {0}")]
    LocalIo(String),
}

/// Result of one object-store takeover. The flattened writer fields are the
/// same contract as promotion (`epoch`/`lsn` are the new writer position).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TakeoverOutcome {
    #[serde(flatten)]
    pub writer: PromotedWriter,
    /// Segments replayed while materializing the object-store image.
    pub segments_replayed: u32,
    /// Whether materialization started from a snapshot/empty base rather than
    /// an existing follower generation. A fresh takeover work directory means
    /// this is normally true.
    pub bootstrapped: bool,
}

/// Default parent for takeover work directories: a sibling of the D1 root,
/// mirroring the queue/k2 root derivation. Keeping the temporary full image
/// off `{dbRoot}` prevents database scans from ever mistaking it for a leaf.
pub fn default_work_parent(db_root: &Path) -> PathBuf {
    match db_root.parent() {
        Some(parent) => parent.join("takeover-work"),
        None => db_root.join(".takeover-work"),
    }
}

/// Validate the takeover preconditions against the current manifest head.
/// Online callers use this before evicting a serving engine so a stale op is
/// refused without disturbing the writer; the head is checked again inside
/// [`takeover_from_store`] and finally by the promotion CAS.
pub fn preflight(
    persister: &Persister,
    database_id: &str,
    expected_epoch: u64,
) -> Result<(), TakeoverError> {
    crate::paths::validate_database_id(database_id)
        .map_err(|_| TakeoverError::InvalidDatabaseId)?;
    if expected_epoch == u64::MAX {
        return Err(TakeoverError::EpochExhausted);
    }
    let manifest = persister
        .read_manifest_doc(database_id)?
        .ok_or(TakeoverError::NoManifest)?;
    if manifest.tombstone {
        return Err(TakeoverError::Tombstoned);
    }
    // A rerun of this same operation can observe epoch+1 with the promotion
    // marker still present and the head still at the pre-promotion lsn (the
    // new epoch span begins one lsn later). Once that writer has committed,
    // the same expectation is simply stale. Anything else must stop before a
    // snapshot upload or CAS is attempted.
    let resume_candidate = manifest.epoch == expected_epoch.saturating_add(1)
        && manifest.promotion.is_some()
        && manifest.chain.last().is_some_and(|span| {
            span.epoch == manifest.epoch && span.first_lsn == manifest.lsn.saturating_add(1)
        });
    if manifest.epoch != expected_epoch && !resume_candidate {
        return Err(TakeoverError::UnexpectedEpoch {
            expected: expected_epoch,
            actual: manifest.epoch,
        });
    }
    // The promotion marker alone is not a resume permission: only the holder
    // that CASed the unfinished promotion may complete its local adoption.
    // Reject another holder before paying for the object-store rebuild. The
    // promotion path checks the same condition again after materialization.
    if resume_candidate && manifest.holder != persister.config().holder {
        return Err(PersistError::ManifestChanged {
            expected_epoch,
            expected_lsn: manifest.lsn,
        }
        .into());
    }
    Ok(())
}

/// Materialize the newest verified object-store generation for `database_id`
/// and promote it to writer epoch `expected_epoch + 1` in this persister's
/// local writer root.
///
/// `work_parent` holds one private scratch directory per writer root and
/// database. The database directory is reset under the writer lock at the
/// start of each attempt and removed on every return path, so crash leftovers
/// are reclaimed instead of stacking up. Its empty writer-root scope may
/// remain; removing that shared parent would race another database's takeover.
///
/// Resumability matches `of-sql promote`: if the process dies after the CAS
/// but before local adoption, rerunning with the same `expected_epoch` and the
/// same writer holder rebuilds the same image from the new baseline snapshot
/// and completes only adoption. A retry on another holder fails instead of
/// adopting a lease it does not own.
pub fn takeover_from_store(
    persister: &Persister,
    database_id: &str,
    expected_epoch: u64,
    work_parent: &Path,
) -> Result<TakeoverOutcome, TakeoverError> {
    takeover_from_store_impl(
        persister,
        database_id,
        expected_epoch,
        work_parent,
        None::<fn()>,
    )
}

/// [`takeover_from_store`] with one online-endpoint hook. The hook runs after
/// the cheap manifest/local-lock checks, after the expensive object-store
/// image has materialized and validated, and immediately before the first
/// promotion CAS. The online endpoint uses it to release an evicted writer's
/// old lease as late as possible: a rebuild that never reaches the CAS leaves
/// that lease untouched.
pub(crate) fn takeover_from_store_with_before_cas(
    persister: &Persister,
    database_id: &str,
    expected_epoch: u64,
    work_parent: &Path,
    before_cas: impl FnOnce(),
) -> Result<TakeoverOutcome, TakeoverError> {
    takeover_from_store_impl(
        persister,
        database_id,
        expected_epoch,
        work_parent,
        Some(before_cas),
    )
}

fn takeover_from_store_impl(
    persister: &Persister,
    database_id: &str,
    expected_epoch: u64,
    work_parent: &Path,
    before_cas: Option<impl FnOnce()>,
) -> Result<TakeoverOutcome, TakeoverError> {
    preflight(persister, database_id, expected_epoch)?;

    // Serialize with a live writer using the same advisory lock as
    // `RusqliteEngine` and Time Travel. The online endpoint normally evicts
    // and drains the engine before this point; the offline CLI relies on this
    // lock to refuse an operator mistake instead of renaming the image under
    // an open SQLite file.
    let db_file = persister.db_file_path(database_id);
    if let Some(parent) = db_file.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| TakeoverError::LocalIo(format!("db dir: {e}")))?;
    }
    let _lock = DbLock::acquire(&db_file)?;

    // Several writer roots can share the same sibling scratch parent (for
    // example sibling dbRoot values under one data directory). Scope the
    // fixed per-database directory by the canonical writer root so those
    // independent takeovers cannot delete each other's in-progress image.
    // Different spellings of the same root canonicalize to one scope and remain
    // serialized by the writer flock above.
    let canonical_root = db_file
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .ok_or_else(|| TakeoverError::LocalIo("writer db root shape missing".into()))?;
    let root_hash = hex::encode(sha2::Sha256::digest(
        canonical_root.as_os_str().as_encoded_bytes(),
    ));
    let scoped_parent = work_parent.join(&root_hash[..16]);
    let work = WorkDir::create(&scoped_parent, database_id)?;
    let follower = Follower::new(
        persister.store().clone(),
        persister.kind(),
        database_id,
        work.path().to_path_buf(),
        persister.clock().clone(),
    )?;
    let sync = follower.sync_once()?;
    if sync.phase == FollowerPhase::Empty {
        return Err(TakeoverError::NoManifest);
    }
    let generation = follower
        .current_db_path()?
        .ok_or_else(|| TakeoverError::LocalIo("materialized generation missing".into()))?;

    let writer = match before_cas {
        Some(hook) => persister.promote_takeover_generation_with_before_cas(
            database_id,
            expected_epoch,
            sync.to_lsn,
            &generation,
            hook,
        )?,
        None => persister.promote_takeover_generation(
            database_id,
            expected_epoch,
            sync.to_lsn,
            &generation,
        )?,
    };
    Ok(TakeoverOutcome {
        writer,
        segments_replayed: sync.segments_applied,
        bootstrapped: sync.bootstrapped,
    })
}

struct WorkDir {
    path: PathBuf,
}

impl WorkDir {
    /// Reset the one scratch directory for this database. The writer flock
    /// held by the caller serializes takeovers on this root, so resetting also
    /// reclaims a crash-leftover image instead of letting failed attempts
    /// accumulate unbounded copies.
    fn create(parent: &Path, database_id: &str) -> Result<Self, TakeoverError> {
        std::fs::create_dir_all(parent).map_err(|e| {
            TakeoverError::LocalIo(format!("takeover work parent {}: {e}", parent.display()))
        })?;
        let path = parent.join(database_id);
        if path.exists() {
            std::fs::remove_dir_all(&path).map_err(|e| {
                TakeoverError::LocalIo(format!("stale takeover work dir {}: {e}", path.display()))
            })?;
        }
        std::fs::create_dir(&path).map_err(|e| {
            TakeoverError::LocalIo(format!("takeover work dir {}: {e}", path.display()))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| TakeoverError::LocalIo(format!("takeover work dir mode: {e}")))?;
        }
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_dir_all(&self.path) {
            tracing::warn!(path = %self.path.display(), error = %e,
                "takeover work directory cleanup failed");
        }
    }
}

/// Local advisory lock matching `RusqliteEngine`'s `db.lock`.
struct DbLock {
    file: std::fs::File,
}

impl DbLock {
    fn acquire(db_file: &std::path::Path) -> Result<Self, TakeoverError> {
        let path = db_file.with_extension("lock");
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|e| TakeoverError::LocalIo(format!("lock open: {e}")))?;
        // SAFETY: flock only needs a valid fd; the File keeps it open for the guard's lifetime.
        let rc = unsafe {
            libc::flock(
                std::os::unix::io::AsRawFd::as_raw_fd(&file),
                libc::LOCK_EX | libc::LOCK_NB,
            )
        };
        if rc != 0 {
            return Err(TakeoverError::LockBusy);
        }
        Ok(Self { file })
    }
}

impl Drop for DbLock {
    fn drop(&mut self) {
        // SAFETY: fd is still open; best-effort unlock before close.
        unsafe {
            libc::flock(
                std::os::unix::io::AsRawFd::as_raw_fd(&self.file),
                libc::LOCK_UN,
            );
        }
    }
}
