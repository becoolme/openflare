//! RV-R70: bounded provider-side prefix purge — the backend half of
//! the `STORAGE_PURGE` cell op. A purge deletes EVERY object under
//! the resource's physical prefix — KV `of:kv:{enc(tenant)}:{enc(ns)}:*`
//! plus its `of:kx:*` index; R2 `of/{enc(tenant)}/{enc(bucket)}/*`
//! plus unfinished multipart uploads under it.
//!
//! Safety invariants:
//! - **prefix boundary is structural**: `segment_encode` output is
//!   `[A-Za-z0-9_-%]` (no `:`/`/`/glob metachars), and every layout
//!   separates segments with a literal `:` or `/` — so purging
//!   `{t}/a/` can never touch `{t}/ab/`.
//! - **enumeration is bounded**: a purge only walks structures the
//!   backend owns — the namespace's own directory, the KV lex index
//!   (the authoritative list of entry hashes), and a prefix-filtered
//!   object listing. It never scans the shared keyspace, because a
//!   match-filtered scan examines every key and cannot be bounded by
//!   the per-op budget (#673).
//! - **`complete` means verified gone**: a bounded pass returns
//!   `complete:false` whenever work may remain; `true` is emitted only
//!   after a clean final enumeration saw zero targets.
//! - **identity, not prefix**: the executor passes `(tenant, storageId)`
//!   and the backend derives the physical prefix — a payload can never
//!   name an arbitrary prefix.
//! - **cross-process writer fence**: tenant writes run in the
//!   provider process while purge passes run in the
//!   cell-controller process, so each fs backend also coordinates
//!   through an on-disk flock + generation guard
//!   ([`PurgeLockPaths`]): writers hold a shared flock and are
//!   refused if a purge completed since their generation snapshot;
//!   purge passes hold the exclusive flock while deleting and
//!   bump the generation on completion. Without it a writer in
//!   one process could recreate a directory another process had
//!   just reported purged (issue #593).

use crate::error::ProviderError;
use std::io::Read;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// One bounded purge pass's outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PurgeOutcome {
    /// Keys/objects deleted this pass (observability only).
    pub deleted: u64,
    /// True ONLY when the enumeration confirmed nothing remains —
    /// the sole signal that may flip a registry row to DELETED.
    pub complete: bool,
}

/// Registry-minted storage identity (`ofkv_…` / `of-…`), non-empty,
/// ≤128 chars, `[A-Za-z0-9_-]` — matching both random ids and every
/// adoptable legacy shape. Rejecting anything else keeps a forged
/// payload from widening the derived prefix (no `.`, `%`, `:`, `/`,
/// glob metachars, or empty input → never an "everything" or
/// sibling-tenant purge).
pub fn valid_purge_target_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// KV purge targets are `ofkv_*` (minted `ofkv_{24}` or legacy
/// `ofkv_{team}_{name}`) — strictly longer than the bare prefix, so
/// `ofkv_` alone can never name "every namespace".
pub fn valid_kv_purge_id(id: &str) -> bool {
    valid_purge_target_id(id) && id.starts_with("ofkv_") && id.len() > "ofkv_".len()
}

/// R2 purge targets are `of-*` (minted `of-{16}` or legacy
/// `of-{sha256[0..16]}`) — strictly longer than the bare prefix.
pub fn valid_r2_purge_id(id: &str) -> bool {
    valid_purge_target_id(id) && id.starts_with("of-") && id.len() > "of-".len()
}

/// Data operations may also target an authenticated per-bucket mount.
pub fn valid_r2_data_id(id: &str) -> bool {
    valid_r2_purge_id(id) || crate::r2::mounted::is_mount(id)
}

/// Team/tenant identity carried by the op payload — bounded,
/// `[A-Za-z0-9_-]` (cuids and team ids never need more).
pub fn valid_purge_tenant(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 191
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Sidecar paths coordinating writers and purge passes for one
/// purged directory across processes. Tenant writes run in the
/// provider process while `STORAGE_PURGE` runs in the
/// cell-controller process, so an in-process gate alone cannot fence
/// a writer in the other process from recreating a directory a
/// purge has just removed (issue #593, residual gap). The sidecars
/// are siblings of the purged directory — never inside it — so a
/// purge removing the directory cannot delete the very state that
/// fences late writers.
///
/// - The lock file is flocked: writers hold a shared lock for the
///   whole write, a purge pass holds the exclusive lock while it
///   deletes. The lock file is never unlinked or renamed, so its
///   inode — and therefore the flock domain — stays stable. (flock
///   does not exclude separate opens within one process on
///   macOS/BSD, which is why the fs backends keep their in-process
///   gates layered on top; across processes flock excludes on both
///   Linux and BSD.)
/// - The generation file holds a decimal counter bumped atomically
///   (tmp + rename, via `atomic_write`) only by a purge pass that
///   completed, while it holds the exclusive lock. A writer
///   snapshots the counter before taking the shared lock and
///   re-checks it under the lock: a writer descheduled across a
///   whole completed purge sees a newer counter and is refused
///   instead of landing after `complete` was reported. Lockless
///   snapshots only ever observe a whole old or whole new counter
///   because the update is a rename, never an in-place rewrite.
#[derive(Debug, Clone)]
pub(crate) struct PurgeLockPaths {
    lock: PathBuf,
    generation: PathBuf,
}

/// `.` + segment + suffix, hash-rendered when a long segment would
/// overflow a file name (same contract as the socket-file naming in
/// `of-securefs`): the mapping stays deterministic across processes
/// and versions, so every participant derives the same sidecars.
fn purge_sidecar_name(segment: &std::ffi::OsStr, suffix: &str) -> String {
    let segment = segment.to_string_lossy();
    if segment.len() + suffix.len() < 255 {
        format!(".{segment}{suffix}")
    } else {
        use sha2::Digest;
        let digest = sha2::Sha256::digest(segment.as_bytes());
        format!(".h{}{suffix}", hex::encode(&digest[..16]))
    }
}

/// Sidecar paths for `dir` (a bucket or namespace directory): both
/// live in `dir`'s parent, keyed by `dir`'s final segment.
pub(crate) fn purge_lock_paths(dir: &Path) -> PurgeLockPaths {
    let parent = dir
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let segment = dir.file_name().unwrap_or_default();
    PurgeLockPaths {
        lock: parent.join(purge_sidecar_name(segment, ".purge-lock")),
        generation: parent.join(purge_sidecar_name(segment, ".purge-gen")),
    }
}

/// Read the purge generation counter without taking any lock.
/// A missing file means no purge pass has completed yet (`0`).
/// Corrupt content fails closed instead of reading as some
/// generation a stale writer could match by accident.
fn read_generation_at(path: &Path) -> std::io::Result<u64> {
    let mut file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e),
    };
    let mut bytes = Vec::new();
    file.by_ref().take(65).read_to_end(&mut bytes)?;
    if bytes.len() > 64 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "purge generation file is oversized",
        ));
    }
    let text = std::str::from_utf8(&bytes)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    text.trim()
        .parse::<u64>()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

/// Lockless generation snapshot a writer takes before trying to
/// register as an active writer (see [`PurgeLockPaths`]).
pub(crate) fn snapshot_purge_generation(paths: &PurgeLockPaths) -> std::io::Result<u64> {
    read_generation_at(&paths.generation)
}

/// Why a shared writer guard could not be taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PurgeLockError {
    /// A purge pass owns the directory (exclusive lock held), or a
    /// purge completed since the caller's generation snapshot — the
    /// caller is a stale writer and must be refused, retryable once
    /// it re-snapshots against the new incarnation.
    Blocked,
    /// Lock-file or generation IO failed; details stay local like
    /// the backends' other unavailable-error mappings.
    Io,
}

impl From<std::io::Error> for PurgeLockError {
    fn from(_error: std::io::Error) -> Self {
        PurgeLockError::Io
    }
}

fn ensure_lock_parent(parent: &Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(parent) {
        Ok(meta) if meta.is_dir() => Ok(()),
        Ok(_) => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "purge lock parent is not a directory",
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // Created only when missing: an existing parent keeps
            // whatever mode its creator chose (the fs backends
            // validate/create the data directories themselves),
            // while a fresh parent chain is owner-only from birth.
            of_securefs::ensure_secure_dir(parent)
        }
        Err(e) => Err(e),
    }
}

fn open_lock_file(path: &Path) -> std::io::Result<std::fs::File> {
    if let Some(parent) = path.parent() {
        ensure_lock_parent(parent)?;
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "purge lock path is not a regular file",
        ));
    }
    if meta.permissions().mode() & 0o777 != 0o600 {
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

/// One non-blocking flock attempt. `Ok(false)` means a peer process
/// holds a conflicting lock.
fn try_flock(file: &std::fs::File, operation: libc::c_int) -> std::io::Result<bool> {
    loop {
        // SAFETY: flock(2) only requires an fd open on the lock file;
        // `file` is a live owned descriptor for this call.
        let rc = unsafe { libc::flock(file.as_raw_fd(), operation) };
        if rc == 0 {
            return Ok(true);
        }
        let error = std::io::Error::last_os_error();
        match error.raw_os_error() {
            Some(code) if code == libc::EINTR => continue,
            Some(code) if code == libc::EWOULDBLOCK => return Ok(false),
            _ => return Err(error),
        }
    }
}

/// A registered cross-process writer: holds the shared flock on the
/// lock file until dropped (the kernel releases it if the process
/// dies, so a crashed writer cannot wedge a later purge).
#[derive(Debug)]
pub(crate) struct SharedPurgeGuard {
    _lock_file: std::fs::File,
}

/// Take the shared writer lock for `paths`, refusing when a purge
/// pass owns the directory or when `snapshot` predates a completed
/// purge (the caller was descheduled across the whole pass).
pub(crate) fn acquire_shared_purge_guard(
    paths: &PurgeLockPaths,
    snapshot: u64,
) -> Result<SharedPurgeGuard, PurgeLockError> {
    let lock_file = open_lock_file(&paths.lock)?;
    if !try_flock(&lock_file, libc::LOCK_SH | libc::LOCK_NB)? {
        return Err(PurgeLockError::Blocked);
    }
    // Re-check under the lock: no purge pass can be completing now
    // (it needs the exclusive lock), so the counter is stable.
    if read_generation_at(&paths.generation)? != snapshot {
        return Err(PurgeLockError::Blocked);
    }
    Ok(SharedPurgeGuard {
        _lock_file: lock_file,
    })
}

/// A purge pass's exclusive lock for `paths`, held while it deletes
/// and — on completion — bumps the generation so stale writers
/// snapshot-fenced by [`snapshot_purge_generation`] stay refused.
#[derive(Debug)]
pub(crate) struct ExclusivePurgeGuard {
    _lock_file: std::fs::File,
    generation_path: PathBuf,
}

impl ExclusivePurgeGuard {
    /// Atomically advance the generation counter. Runs while the
    /// exclusive lock is held; rename-based, so lockless snapshots
    /// see the whole old or whole new value.
    pub(crate) fn bump_generation(&self) -> std::io::Result<u64> {
        let next = read_generation_at(&self.generation_path)?.wrapping_add(1);
        of_securefs::atomic_write(&self.generation_path, format!("{next}\n").as_bytes(), 0o600)?;
        Ok(next)
    }
}

/// Poll for the exclusive lock until `deadline`. `Ok(None)` means
/// writers in other processes were still active when the budget
/// ran out: the caller reports an incomplete pass (never a false
/// `complete`) and a later pass can claim the lock instead.
pub(crate) fn acquire_exclusive_purge_guard(
    paths: &PurgeLockPaths,
    deadline: Instant,
) -> std::io::Result<Option<ExclusivePurgeGuard>> {
    let lock_file = open_lock_file(&paths.lock)?;
    let mut poll = Duration::from_millis(5);
    loop {
        if try_flock(&lock_file, libc::LOCK_EX | libc::LOCK_NB)? {
            return Ok(Some(ExclusivePurgeGuard {
                _lock_file: lock_file,
                generation_path: paths.generation.clone(),
            }));
        }
        let now = Instant::now();
        if now >= deadline {
            return Ok(None);
        }
        std::thread::sleep(poll.min(deadline - now));
        poll = (poll * 2).min(Duration::from_millis(50));
    }
}

/// Bounded filesystem-directory purge — the shared pass behind the
/// FsKvProvider/FsR2Provider `purge_*` methods. Each call removes at
/// most `max_files` entries (files via `remove_file`, subdirectories
/// via `remove_dir_all` — the only subdirectory an fs layout can hold
/// is `.multipart` staging, which is capacity-bounded by the provider
/// config). An already-absent directory is a clean purge; an
/// emptied one is removed before `complete` is reported.
pub async fn purge_dir_bounded(
    dir: &std::path::Path,
    max_files: usize,
) -> Result<PurgeOutcome, ProviderError> {
    let dir = dir.to_path_buf();
    tokio::task::spawn_blocking(move || purge_dir_bounded_block(&dir, max_files))
        .await
        .map_err(|_| ProviderError::KvUnavailable)?
}

/// Synchronous core of [`purge_dir_bounded`] — the fs R2 and fs KV
/// purges run it inside `spawn_blocking` while holding their
/// writer/purge gates plus the cross-process exclusive flock
/// (issue #593), so the drain waits and the deletions share one
/// blocking thread.
pub(crate) fn purge_dir_bounded_block(
    dir: &std::path::Path,
    max_files: usize,
) -> Result<PurgeOutcome, ProviderError> {
    let mut deleted = 0u64;
    loop {
        if deleted as usize >= max_files {
            return Ok(PurgeOutcome {
                deleted,
                complete: false,
            });
        }
        let want = max_files - deleted as usize;
        let mut rd = match std::fs::read_dir(dir) {
            Ok(rd) => rd,
            // The directory is gone — nothing under the prefix can
            // remain. This IS the completion witness.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(PurgeOutcome {
                    deleted,
                    complete: true,
                })
            }
            Err(_) => return Err(ProviderError::KvUnavailable),
        };
        let mut names = Vec::with_capacity(want.min(1024));
        for ent in (&mut rd).take(want) {
            let ent = ent.map_err(|_| ProviderError::KvUnavailable)?;
            names.push(ent.file_name());
        }
        drop(rd);
        if names.is_empty() {
            // Enumeration saw nothing left — remove the directory
            // itself; a racing mkdir fails closed (retryable next op).
            match std::fs::remove_dir(dir) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err(ProviderError::KvUnavailable),
            }
            return Ok(PurgeOutcome {
                deleted,
                complete: true,
            });
        }
        for name in &names {
            let path = dir.join(name);
            let meta = std::fs::symlink_metadata(&path).map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    // Racing delete — already gone; count it purged.
                    ProviderError::KvInvalidOptions
                } else {
                    ProviderError::KvUnavailable
                }
            });
            match meta {
                Ok(m) if m.is_dir() => {
                    std::fs::remove_dir_all(&path).map_err(|_| ProviderError::KvUnavailable)?;
                }
                Ok(_) => match std::fs::remove_file(&path) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => return Err(ProviderError::KvUnavailable),
                },
                Err(ProviderError::KvInvalidOptions) => {}
                Err(e) => return Err(e),
            }
            deleted += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn purge_id_validation() {
        assert!(valid_purge_target_id("ofkv_abc123"));
        assert!(valid_r2_purge_id("of-0123456789abcdef"));
        // The two kinds are disjoint on purpose — and a bare prefix
        // is never a valid kind id (would name "every namespace").
        assert!(!valid_r2_purge_id("ofkv_abc"));
        assert!(!valid_kv_purge_id("of-abc"));
        assert!(!valid_kv_purge_id("ofkv_"));
        assert!(!valid_r2_purge_id("of-"));
        // Empty, oversized, and metachar input all reject — never a
        // wildcard or cross-boundary prefix.
        for bad in [
            "",
            &"v".repeat(129),
            "ofkv_a:b",
            "ofkv_a/b",
            "ofkv_a%2Fb",
            "ofkv_a*b",
            "ofkv_a?b",
            "ofkv_a.b",
            "of-a b",
            "of-a\tb",
        ] {
            assert!(!valid_purge_target_id(bad), "accepted {bad:?}");
        }
        assert!(!valid_kv_purge_id(&format!("ofkv_{}", "x".repeat(200))));
    }

    #[tokio::test]
    async fn purge_dir_bounded_deletes_in_budget_and_completes() {
        let dir = std::env::temp_dir().join(format!("purge-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for i in 0..5 {
            std::fs::write(dir.join(format!("k{i}")), b"v").unwrap();
        }
        // Budget smaller than the file count — incomplete, dir still
        // holds the remainder.
        let out = purge_dir_bounded(&dir, 3).await.unwrap();
        assert!(!out.complete);
        assert_eq!(out.deleted, 3);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2);
        // Second pass finishes: directory removed, complete reported.
        let out = purge_dir_bounded(&dir, 10).await.unwrap();
        assert!(out.complete);
        assert_eq!(out.deleted, 2);
        assert!(!dir.exists());
        // Idempotent on an already-absent directory.
        let out = purge_dir_bounded(&dir, 10).await.unwrap();
        assert!(out.complete);
        assert_eq!(out.deleted, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn purge_dir_bounded_never_touches_sibling_prefix() {
        // `{t}/a` vs `{t}/ab`: removing the `a` directory must leave
        // `ab` untouched (the boundary is the directory level itself,
        // but the test pins the guarantee).
        let base = std::env::temp_dir().join(format!("purge-sib-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let a = base.join("a");
        let ab = base.join("ab");
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&ab).unwrap();
        std::fs::write(a.join("x"), b"v").unwrap();
        let keep = ab.join("x");
        std::fs::write(&keep, b"v").unwrap();
        let out = purge_dir_bounded(&a, 100).await.unwrap();
        assert!(out.complete);
        assert!(keep.exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    /// The cross-process generation fence (issue #593): a writer
    /// whose snapshot predates a completed purge pass must be
    /// refused when it finally takes the shared lock, while a
    /// writer snapshotting after the pass proceeds. Sequential
    /// here (no concurrent flock contention, which the provider
    /// child-process tests exercise): release the exclusive lock
    /// first, then prove the stale snapshot alone fences.
    #[test]
    fn purge_generation_fences_stale_writer_snapshots() {
        let base = std::env::temp_dir().join(format!(
            "purge-gen-test-{}-{}",
            std::process::id(),
            uuid::Uuid::now_v7().simple()
        ));
        let dir = base.join("bucket");
        std::fs::create_dir_all(&dir).unwrap();
        let paths = purge_lock_paths(&dir);
        // Sidecars are siblings of the purged directory, never
        // inside it: deleting `dir` must not delete the fence.
        assert_eq!(paths.lock.parent(), Some(base.as_path()));
        assert_eq!(paths.generation.parent(), Some(base.as_path()));
        assert!(!paths.lock.starts_with(&dir));

        assert_eq!(snapshot_purge_generation(&paths).unwrap(), 0);
        let stale = snapshot_purge_generation(&paths).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let exclusive = acquire_exclusive_purge_guard(&paths, deadline)
            .unwrap()
            .expect("uncontended exclusive lock");
        assert_eq!(exclusive.bump_generation().unwrap(), 1);
        drop(exclusive);

        let denied = acquire_shared_purge_guard(&paths, stale).unwrap_err();
        assert!(
            matches!(denied, PurgeLockError::Blocked),
            "stale snapshot must be refused, got {denied:?}"
        );
        let fresh = snapshot_purge_generation(&paths).unwrap();
        assert_eq!(fresh, 1);
        drop(acquire_shared_purge_guard(&paths, fresh).unwrap());

        // A second completed pass advances the counter again.
        let exclusive = acquire_exclusive_purge_guard(&paths, deadline)
            .unwrap()
            .expect("uncontended exclusive lock");
        assert_eq!(exclusive.bump_generation().unwrap(), 2);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn purge_sidecar_names_stay_within_name_limits() {
        let long = "b".repeat(300);
        let dir = Path::new("/root/tenant").join(&long);
        let paths = purge_lock_paths(&dir);
        for sidecar in [&paths.lock, &paths.generation] {
            let name = sidecar.file_name().unwrap().to_string_lossy();
            assert!(name.len() <= 255, "sidecar name too long: {name}");
            assert!(name.starts_with('.'), "sidecar must be hidden: {name}");
        }
        // Deterministic across calls: every process derives the
        // same hash-rendered names for the same segment.
        let again = purge_lock_paths(&dir);
        assert_eq!(paths.lock, again.lock);
        assert_eq!(paths.generation, again.generation);
        // Short segments keep the readable rendering.
        let short = purge_lock_paths(Path::new("/root/tenant/bucket"));
        assert_eq!(
            short.lock.file_name().unwrap().to_string_lossy(),
            ".bucket.purge-lock"
        );
        assert_eq!(
            short.generation.file_name().unwrap().to_string_lossy(),
            ".bucket.purge-gen"
        );
    }

    #[test]
    fn purge_tenant_validation() {
        assert!(valid_purge_tenant("team_abc-123"));
        assert!(!valid_purge_tenant(""));
        assert!(!valid_purge_tenant(&"t".repeat(192)));
        assert!(!valid_purge_tenant("a:b"));
        assert!(!valid_purge_tenant("a/b"));
    }
}
