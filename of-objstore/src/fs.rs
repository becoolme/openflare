//! Filesystem object store (the standalone default).
//!
//! Layout: `{root}/{key}` maps directly to a file. Keys in the lock/temp
//! artifact namespace below are rejected by the shared `validate_key` rule.
//! Conditional writes are a **real CAS**:
//! 1. In-process `cas_lock` Mutex exclusion (**required** -- macOS/BSD flock locks are merged
//!    per process, so LOCK_EX on multiple fds in one process does not exclude; on Linux only per-fd does).
//! 2. Open the `{key}.lock` lock file -> `flock(LOCK_EX|LOCK_NB)` with a bounded
//!    polling deadline for cross-process exclusion. After acquiring the lock,
//!    re-check that the path still refers to the locked inode; a delete unlinks
//!    the lock file while holding it, so a waiter on an unlinked inode retries
//!    instead of entering the critical section beside a new inode's holder.
//! 3. Under the lock read the current content -> compare etag (sha256) -> write `.{name}.tmp-{pid}-{nonce}`
//!    -> fsync -> atomic rename -> fsync the directory.
//! 4. flock is released automatically when the fd closes. Delete unlinks the
//!    lock file while still holding the lock and prunes now-empty directories.
//!
//! Not "read then write" -- check and commit both happen entirely inside the exclusive lock.

use super::{
    FileGetOutcome, FilePutOutcome, ListChildrenPage, ListEntry, ListPage, ObjectMeta, ObjectStore,
    StoreError, StoredObject,
};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

static NONCE: AtomicU64 = AtomicU64::new(0);

/// Upper bound on the items (entries plus common prefixes) a bounded listing
/// walk collects before it stops and reports `truncated`. It matches the S3
/// backend's bounded-listing cap. Callers that need the complete set use
/// `list_children_complete`, whose bound is the caller's own limit instead of
/// this one. Either way the walk never materializes a subtree larger than the
/// bound: the fs layout lets the walk stop at the bound instead of collecting
/// every key first.
const LIST_ITEM_BOUND: usize = 65_536;
/// Maximum time spent acquiring a key lock. A peer process can legitimately
/// hold the lock across a commit, but a stopped peer must not pin the small
/// store runtime forever: the caller receives a retryable error instead.
const LOCK_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(2);
/// First poll interval for a contended lock; doubled up to the cap below.
const LOCK_POLL_INITIAL: Duration = Duration::from_millis(5);
const LOCK_POLL_MAX: Duration = Duration::from_millis(50);

fn etag_of(body: &[u8]) -> String {
    hex::encode(Sha256::digest(body))
}

/// Whether an object key names an internal lock or temporary artifact rather
/// than a visible object. Both the walk and the collapsed-directory visibility
/// probe use the same rule.
fn is_hidden_key(key: &str) -> bool {
    key.ends_with(".lock") || key.contains(".tmp-")
}

/// Order directory children the way their object keys sort: a directory's keys
/// continue with its trailing delimiter, so `a-b` sorts before the keys of
/// directory `a`, which in turn sort before `a0`.
fn cmp_key_order(
    a: &(std::ffi::OsString, bool),
    b: &(std::ffi::OsString, bool),
) -> std::cmp::Ordering {
    use std::os::unix::ffi::OsStrExt;
    let (ab, bb) = (a.0.as_bytes(), b.0.as_bytes());
    let len = ab.len().max(bb.len()) + 1;
    for i in 0..len {
        let x = key_byte(ab, a.1, i);
        let y = key_byte(bb, b.1, i);
        if x != y {
            return x.cmp(&y);
        }
    }
    std::cmp::Ordering::Equal
}

/// Byte `i` of a child's key prefix: the file name, plus `/` for a directory.
fn key_byte(name: &[u8], is_dir: bool, i: usize) -> Option<u8> {
    match name.get(i) {
        Some(b) => Some(*b),
        None if is_dir && i == name.len() => Some(b'/'),
        None => None,
    }
}

/// Filesystem store. The default backend for single-node standalone.
pub struct FsStore {
    root: PathBuf,
    /// In-process CAS exclusion: flock does not exclude within one process on macOS (see the file header).
    cas_lock: std::sync::Mutex<()>,
}

impl std::fmt::Debug for FsStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FsStore").field("root", &self.root).finish()
    }
}

impl FsStore {
    /// Open (creates root if missing).
    pub fn new(root: PathBuf) -> std::io::Result<Self> {
        std::fs::create_dir_all(&root)?;
        Ok(Self {
            root,
            cas_lock: std::sync::Mutex::new(()),
        })
    }

    fn path_of(&self, key: &str) -> Result<PathBuf, StoreError> {
        super::validate_key(key)?;
        Ok(self.root.join(key))
    }

    fn lock_path_of(&self, key: &str) -> Result<PathBuf, StoreError> {
        super::validate_key(key)?;
        Ok(self.root.join(format!("{key}.lock")))
    }

    /// Exclusive-lock guard: the flock file + released when the fd closes.
    /// Acquisition is polled with LOCK_NB under a bounded deadline. A peer
    /// stopped while holding the lock therefore produces a retryable error
    /// instead of wedging this synchronous call (and the store runtime worker
    /// it is running on) forever.
    ///
    /// Delete may unlink the lock file while holding its flock, and a waiting
    /// process may still hold an fd to that unlinked inode. After acquiring
    /// flock, the waiter verifies that the path still names the same
    /// device/inode; if not, it drops the stale fd and retries the open. A
    /// concurrent delete may also prune the parent directory between
    /// `create_dir_all` and `open`, which is retried within the deadline too.
    fn lock_key(&self, key: &str) -> Result<std::fs::File, StoreError> {
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::io::AsRawFd;
        let lp = self.lock_path_of(key)?;
        let deadline = Instant::now() + LOCK_ACQUIRE_TIMEOUT;
        let mut poll = LOCK_POLL_INITIAL;
        loop {
            if let Some(d) = lp.parent() {
                match std::fs::create_dir_all(d) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        Self::lock_retry_wait(deadline, &mut poll, "lock dir disappeared")?;
                        continue;
                    }
                    Err(e) => return Err(StoreError::unavailable(false, format!("lock dir: {e}"))),
                }
            }
            let f = match std::fs::OpenOptions::new()
                .create(true)
                .write(true)
                .open(&lp)
            {
                Ok(f) => f,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    Self::lock_retry_wait(deadline, &mut poll, "lock path disappeared")?;
                    continue;
                }
                Err(e) => return Err(StoreError::unavailable(true, format!("lock open: {e}"))),
            };
            loop {
                // SAFETY: flock(2) only requires an fd open on the lock file; the fd is a live owned or borrowed File.
                let rc = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
                if rc == 0 {
                    break;
                }
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::EINTR)
                    && err.raw_os_error() != Some(libc::EWOULDBLOCK)
                {
                    return Err(StoreError::unavailable(true, format!("flock: {err}")));
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(StoreError::unavailable(
                        true,
                        format!(
                            "flock timeout after {} ms",
                            LOCK_ACQUIRE_TIMEOUT.as_millis()
                        ),
                    ));
                }
                std::thread::sleep(poll.min(remaining));
                poll = (poll * 2).min(LOCK_POLL_MAX);
            }
            let held = f
                .metadata()
                .map_err(|e| StoreError::unavailable(true, format!("lock stat: {e}")))?;
            let same_inode = match std::fs::symlink_metadata(&lp) {
                Ok(on_disk) => on_disk.dev() == held.dev() && on_disk.ino() == held.ino(),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                Err(e) => {
                    return Err(StoreError::unavailable(
                        true,
                        format!("lock path stat: {e}"),
                    ))
                }
            };
            if same_inode {
                return Ok(f);
            }
            // The path was unlinked or replaced while we waited; never enter
            // the critical section on an inode the path no longer names.
            drop(f);
            Self::lock_retry_wait(deadline, &mut poll, "lock path changed")?;
        }
    }

    /// Sleep before retrying a lock-path or directory race inside the
    /// acquisition deadline.
    fn lock_retry_wait(
        deadline: Instant,
        poll: &mut Duration,
        reason: &str,
    ) -> Result<(), StoreError> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(StoreError::unavailable(
                true,
                format!(
                    "lock acquire timeout after {} ms ({reason})",
                    LOCK_ACQUIRE_TIMEOUT.as_millis()
                ),
            ));
        }
        std::thread::sleep((*poll).min(remaining));
        *poll = (*poll * 2).min(LOCK_POLL_MAX);
        Ok(())
    }

    /// Whether a directory subtree contains at least one visible object.
    /// The probe stops at the first visible file and keeps memory bounded by
    /// the recursion depth (lock/temp artifacts are skipped). If a subtree
    /// cannot be read, report it as visible: an unreadable directory may hold
    /// an object, and collapsed subtrees must not fail the listing.
    fn dir_has_visible_object(&self, dir: &Path) -> Result<bool, StoreError> {
        let rd = match std::fs::read_dir(dir) {
            Ok(r) => r,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(_) => return Ok(true),
        };
        for ent in rd {
            let Ok(ent) = ent else {
                return Ok(true);
            };
            let Ok(ft) = ent.file_type() else {
                return Ok(true);
            };
            if ft.is_dir() {
                if self.dir_has_visible_object(&ent.path())? {
                    return Ok(true);
                }
            } else if ft.is_file() {
                let key = self.key_of(&ent.path())?;
                if !is_hidden_key(&key) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Unlink the lock file only if it still names the locked inode. Delete
    /// calls this while holding the flock so no other process can be inside
    /// the same key's critical section; waiters verify the inode after flock.
    fn unlink_lock_file(lock_path: &Path, lock_file: &std::fs::File) -> Result<(), StoreError> {
        use std::os::unix::fs::MetadataExt;
        let held = lock_file
            .metadata()
            .map_err(|e| StoreError::unavailable(true, format!("lock stat: {e}")))?;
        match std::fs::symlink_metadata(lock_path) {
            Ok(on_disk) => {
                if on_disk.dev() != held.dev() || on_disk.ino() != held.ino() {
                    return Ok(());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                return Err(StoreError::unavailable(
                    true,
                    format!("lock path stat: {e}"),
                ))
            }
        }
        match std::fs::remove_file(lock_path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(StoreError::unavailable(true, format!("lock unlink: {e}"))),
        }
    }

    /// Create a temporary staging file, retrying if a concurrent delete
    /// pruned the empty parent directory between `create_dir_all` and open.
    fn create_tmp_file(dir: &Path, tmp: &Path) -> Result<std::fs::File, StoreError> {
        let deadline = Instant::now() + LOCK_ACQUIRE_TIMEOUT;
        let mut poll = LOCK_POLL_INITIAL;
        loop {
            match std::fs::create_dir_all(dir) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    Self::lock_retry_wait(deadline, &mut poll, "tmp dir disappeared")?;
                    continue;
                }
                Err(e) => return Err(StoreError::unavailable(true, format!("mkdir: {e}"))),
            }
            match std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(tmp)
            {
                Ok(f) => return Ok(f),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    Self::lock_retry_wait(deadline, &mut poll, "tmp dir disappeared")?;
                }
                Err(e) => return Err(StoreError::unavailable(true, format!("tmp create: {e}"))),
            }
        }
    }

    /// Remove empty directories from `start` up to (but excluding) the store
    /// root. A concurrent writer that created an entry makes `remove_dir`
    /// fail and stops the prune; it never removes a non-empty directory.
    fn prune_empty_dirs(root: &Path, start: &Path) {
        let mut cur = start;
        while cur != root && cur.starts_with(root) {
            if std::fs::remove_dir(cur).is_err() {
                break;
            }
            let Some(parent) = cur.parent() else {
                break;
            };
            cur = parent;
        }
    }

    fn read_current(&self, path: &Path) -> Result<Option<Vec<u8>>, StoreError> {
        match std::fs::read(path) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(StoreError::unavailable(true, format!("read: {e}"))),
        }
    }

    /// Object key of a path under the store root.
    fn key_of(&self, path: &Path) -> Result<String, StoreError> {
        let rel = path
            .strip_prefix(&self.root)
            .map_err(|_| StoreError::unavailable(false, "strip prefix"))?;
        Ok(rel.to_string_lossy().replace('\\', "/"))
    }

    /// Decide whether a directory can still hold keys that match `prefix` and
    /// sort past `start_after`. Every key below the directory starts with
    /// `dir_prefix`, so a directory whose whole subtree falls outside the
    /// requested key range is skipped without being read -- that keeps a
    /// resumed listing from walking the part an earlier page already covered.
    fn dir_is_relevant(&self, path: &Path, prefix: &str, start_after: Option<&str>) -> bool {
        let Ok(rel) = path.strip_prefix(&self.root) else {
            return false;
        };
        let rel = rel.to_string_lossy();
        if rel.is_empty() {
            return true;
        }
        let dir_prefix = format!("{rel}/");
        // `dir_prefix.starts_with(prefix)` is a directory at or below the
        // prefix; `prefix.starts_with(dir_prefix)` is an ancestor the prefix
        // continues into. Anything else cannot match.
        if !(dir_prefix.starts_with(prefix) || prefix.starts_with(&dir_prefix)) {
            return false;
        }
        match start_after {
            Some(after) => !(dir_prefix.as_str() < after && !after.starts_with(&dir_prefix)),
            None => true,
        }
    }

    /// Bounded, lexicographic walk over the objects under `prefix`.
    ///
    /// The walk keeps at most `item_bound` items (entries plus common
    /// prefixes) in memory: as soon as another item would cross the bound it
    /// stops and sets `truncated`, so the caller's limit bounds the work
    /// instead of being checked after the whole subtree is materialized.
    ///
    /// With a `delimiter`, a directory at or below `prefix` that still has the
    /// delimiter in its remainder becomes a common prefix only after a
    /// bounded-memory visibility probe finds a visible object below it (lock
    /// and temporary artifacts do not count), so listing `do/` neither
    /// reports lock-only directories nor materializes per-class WAL/snapshot
    /// objects.
    ///
    /// Directory children are visited in key order (a directory sorts as
    /// `name/`), so the returned entries are the lexicographic head of the
    /// matching set and `start_after` can resume without skipping keys. Merging
    /// children in key order needs each visited directory's own entry names, so
    /// peak memory is the collected items plus one directory listing per depth
    /// on the current path, not the whole subtree's entries.
    fn walk_listing(
        &self,
        prefix: &str,
        delimiter: Option<&str>,
        start_after: Option<&str>,
        item_bound: usize,
    ) -> Result<ListChildrenPage, StoreError> {
        // T36b: start walking from the longest directory prefix (O(matching subtree) rather than O(whole tree)).
        // "the prefix may land in the middle of a directory boundary" (`db/ab` must match `db/abc/x`) ->
        // the walk anchor is the part before the last '/'; no '/' -> whole tree.
        if prefix.starts_with('/')
            || prefix.split('/').any(|seg| seg == "..")
            || prefix.contains('\0')
        {
            return Err(StoreError::unavailable(false, "invalid list prefix"));
        }
        let walk_base = match prefix.rfind('/') {
            Some(i) => self.root.join(&prefix[..i + 1]),
            None => self.root.clone(),
        };
        let mut entries: Vec<ListEntry> = Vec::new();
        let mut common_prefixes: std::collections::BTreeSet<String> =
            std::collections::BTreeSet::new();
        let mut truncated = false;
        // (path, is_dir) stack; children are pushed in reverse key order.
        let mut stack: Vec<(PathBuf, bool)> = vec![(walk_base, true)];
        'walk: while let Some((path, is_dir)) = stack.pop() {
            if !is_dir {
                let key = self.key_of(&path)?;
                if !key.starts_with(prefix) || is_hidden_key(&key) {
                    continue;
                }
                if start_after.is_some_and(|after| key.as_str() <= after) {
                    continue;
                }
                let collapsed = delimiter.and_then(|d| {
                    key[prefix.len()..]
                        .find(d)
                        .map(|i| prefix.len() + i + d.len())
                });
                let items = entries.len() + common_prefixes.len();
                match collapsed {
                    Some(end) => {
                        let cp = key[..end].to_string();
                        if common_prefixes.contains(&cp) {
                            continue;
                        }
                        if items >= item_bound {
                            truncated = true;
                            break 'walk;
                        }
                        common_prefixes.insert(cp);
                    }
                    None => {
                        if items >= item_bound {
                            truncated = true;
                            break 'walk;
                        }
                        let meta = std::fs::metadata(&path).ok();
                        entries.push(ListEntry {
                            key,
                            size: meta.as_ref().map(|m| m.len()).unwrap_or(0),
                            last_modified: meta.and_then(|m| m.modified().ok()),
                        });
                    }
                }
                continue;
            }
            let rd = match std::fs::read_dir(&path) {
                Ok(r) => r,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(StoreError::unavailable(true, format!("readdir: {e}"))),
            };
            let mut children: Vec<(std::ffi::OsString, bool)> = Vec::new();
            for ent in rd {
                let ent =
                    ent.map_err(|e| StoreError::unavailable(true, format!("readdir: {e}")))?;
                let ft = ent
                    .file_type()
                    .map_err(|e| StoreError::unavailable(true, format!("filetype: {e}")))?;
                let name = ent.file_name();
                if ft.is_dir() {
                    let child = ent.path();
                    if !self.dir_is_relevant(&child, prefix, start_after) {
                        continue;
                    }
                    // Collapse this whole directory at the first delimiter in
                    // its remainder instead of reading its contents.
                    if let Some(d) = delimiter {
                        let rel = self.key_of(&child)?;
                        if let Some(rest) = rel.strip_prefix(prefix) {
                            let rest = format!("{rest}/");
                            if let Some(i) = rest.find(d) {
                                let cp = format!("{prefix}{}", &rest[..i + d.len()]);
                                if !common_prefixes.contains(&cp) {
                                    // A directory may hold only lock/tmp
                                    // artifacts (for example after deletes
                                    // from older versions). Report a common
                                    // prefix only when a visible object exists
                                    // below it, and only then count it against
                                    // the item bound.
                                    if !self.dir_has_visible_object(&child)? {
                                        continue;
                                    }
                                    let items = entries.len() + common_prefixes.len();
                                    if items >= item_bound {
                                        truncated = true;
                                        break 'walk;
                                    }
                                    common_prefixes.insert(cp);
                                }
                                continue;
                            }
                        }
                    }
                    children.push((name, true));
                } else if ft.is_file() {
                    children.push((name, false));
                }
            }
            children.sort_by(cmp_key_order);
            for (name, child_is_dir) in children.into_iter().rev() {
                stack.push((path.join(name), child_is_dir));
            }
        }
        Ok(ListChildrenPage {
            entries,
            common_prefixes: common_prefixes.into_iter().collect(),
            truncated,
        })
    }

    /// fsync a directory after a rename/unlink in it (called under the lock).
    fn sync_dir(dir: &Path) -> Result<(), StoreError> {
        let d = std::fs::File::open(dir)
            .map_err(|e| StoreError::unavailable(true, format!("dir open: {e}")))?;
        d.sync_all()
            .map_err(|e| StoreError::unavailable(true, format!("dir fsync: {e}")))?;
        Ok(())
    }

    /// tmp write + fsync + rename + directory fsync (called under the lock).
    fn atomic_commit(&self, path: &Path, body: &[u8]) -> Result<String, StoreError> {
        let dir = path
            .parent()
            .ok_or_else(|| StoreError::unavailable(false, "key path has no parent"))?;
        std::fs::create_dir_all(dir)
            .map_err(|e| StoreError::unavailable(true, format!("mkdir: {e}")))?;
        let nonce = NONCE.fetch_add(1, Ordering::Relaxed);
        let tmp = dir.join(format!(
            ".{}.tmp-{}-{nonce}",
            path.file_name().unwrap_or_default().to_string_lossy(),
            std::process::id()
        ));
        let res = (|| -> Result<(), StoreError> {
            let mut f = std::fs::File::create(&tmp)
                .map_err(|e| StoreError::unavailable(true, format!("tmp create: {e}")))?;
            f.write_all(body)
                .map_err(|e| StoreError::unavailable(true, format!("tmp write: {e}")))?;
            f.sync_all()
                .map_err(|e| StoreError::unavailable(true, format!("tmp fsync: {e}")))?;
            std::fs::rename(&tmp, path)
                .map_err(|e| StoreError::unavailable(true, format!("rename: {e}")))?;
            // directory fsync: persists the rename.
            Self::sync_dir(dir)
        })();
        if res.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        res.map(|_| etag_of(body))
    }

    /// Synchronous CAS: read-verify-write under the lock (the ObjectStore async methods call
    /// it directly -- file I/O returns as soon as ready, no reactor needed).
    pub fn put_cas_sync(
        &self,
        key: &str,
        expected: Option<&str>,
        body: &[u8],
    ) -> Result<String, StoreError> {
        let path = self.path_of(key)?;
        let _guard = self.cas_lock.lock().unwrap_or_else(|e| e.into_inner());
        let _lock = self.lock_key(key)?;
        let cur = self.read_current(&path)?;
        match (expected, &cur) {
            (Some(exp), Some(bytes)) if etag_of(bytes) == exp => {}
            (None, None) => {}
            // expected=Some + missing / etag mismatch / expected=None + already exists
            _ => return Err(StoreError::PreconditionFailed),
        }
        self.atomic_commit(&path, body)
    }
}

#[async_trait::async_trait]
impl ObjectStore for FsStore {
    async fn get(&self, key: &str) -> Result<Option<StoredObject>, StoreError> {
        let path = self.path_of(key)?;
        match self.read_current(&path)? {
            Some(body) => Ok(Some(StoredObject {
                meta: ObjectMeta {
                    etag: etag_of(&body),
                    size: body.len() as u64,
                },
                body,
            })),
            None => Ok(None),
        }
    }

    async fn head(&self, key: &str) -> Result<Option<ObjectMeta>, StoreError> {
        Ok(self.get(key).await?.map(|o| o.meta))
    }

    /// RV-R31 #5: streaming download -- the open fd reads the full snapshot committed by
    /// rename (object writes themselves go through tmp->rename), computing sha256 while copying.
    async fn get_range(
        &self,
        key: &str,
        start: u64,
        len: u64,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        use std::io::{Read, Seek, SeekFrom};
        // The returned slice is buffered in memory, so a request wider than
        // the single-object bound is refused before the file is opened. The
        // allocation itself is then capped by the object's remaining bytes:
        // a caller-controlled length must never materialize memory past what
        // this object can actually return.
        if len > super::MAX_BUFFERED_OBJECT_BYTES {
            return Err(StoreError::unavailable(
                false,
                format!(
                    "range too large: requested {len} bytes exceeds {} bytes",
                    super::MAX_BUFFERED_OBJECT_BYTES
                ),
            ));
        }
        let path = self.path_of(key)?;
        let mut f = match std::fs::File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(StoreError::unavailable(true, format!("open: {e}"))),
        };
        let object_size = f
            .metadata()
            .map_err(|e| StoreError::unavailable(true, format!("stat: {e}")))?
            .len();
        let read_len = len.min(object_size.saturating_sub(start));
        if read_len == 0 {
            return Ok(Some(Vec::new()));
        }
        f.seek(SeekFrom::Start(start))
            .map_err(|e| StoreError::unavailable(true, format!("seek: {e}")))?;
        let read_len = usize::try_from(read_len)
            .map_err(|_| StoreError::unavailable(false, "range does not fit in memory"))?;
        let mut buf = vec![0u8; read_len];
        let mut filled = 0usize;
        loop {
            match f.read(&mut buf[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(StoreError::unavailable(true, format!("read: {e}"))),
            }
        }
        buf.truncate(filled);
        Ok(Some(buf))
    }

    async fn get_to_file(
        &self,
        key: &str,
        dest: &std::path::Path,
    ) -> Result<Option<FileGetOutcome>, StoreError> {
        let path = self.path_of(key)?;
        let mut r = match std::fs::File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(StoreError::unavailable(
                    true,
                    format!("get_to_file src: {e}"),
                ))
            }
        };
        let mut w = std::fs::File::create(dest)
            .map_err(|e| StoreError::unavailable(true, format!("get_to_file dst: {e}")))?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 65536];
        let mut len = 0u64;
        use std::io::Read;
        loop {
            let n = r
                .read(&mut buf)
                .map_err(|e| StoreError::unavailable(true, format!("get_to_file read: {e}")))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            w.write_all(&buf[..n])
                .map_err(|e| StoreError::unavailable(true, format!("get_to_file write: {e}")))?;
            len += n as u64;
        }
        // The fs backend's etag is the content sha256 (same convention as etag_of/put_file).
        let sha256 = hex::encode(hasher.finalize());
        Ok(Some(FileGetOutcome {
            etag: sha256.clone(),
            sha256,
            len,
        }))
    }

    async fn put_if_none_match(&self, key: &str, body: &[u8]) -> Result<String, StoreError> {
        self.put_cas_sync(key, None, body)
    }

    async fn put_if_match(
        &self,
        key: &str,
        expected: &str,
        body: &[u8],
    ) -> Result<String, StoreError> {
        self.put_cas_sync(key, Some(expected), body)
    }

    async fn put(&self, key: &str, body: &[u8]) -> Result<String, StoreError> {
        let path = self.path_of(key)?;
        let _guard = self.cas_lock.lock().unwrap_or_else(|e| e.into_inner());
        let _lock = self.lock_key(key)?;
        self.atomic_commit(&path, body)
    }

    /// T36b: streaming snapshot write -- does not read the whole source file into memory.
    /// Two phases: lock-free stream copy src->tmp (with streaming sha256+fsync) -> under the CAS lock
    /// verify the precondition + rename + directory fsync (the lock is held only for the fast part and does not block
    /// CAS on other keys).
    async fn put_file(
        &self,
        key: &str,
        src: &std::path::Path,
        if_none_match: bool,
    ) -> Result<FilePutOutcome, StoreError> {
        let path = self.path_of(key)?;
        let dir = path
            .parent()
            .ok_or_else(|| StoreError::unavailable(false, "key path has no parent"))?;
        let nonce = NONCE.fetch_add(1, Ordering::Relaxed);
        let tmp = dir.join(format!(
            ".{}.tmp-{}-{nonce}",
            path.file_name().unwrap_or_default().to_string_lossy(),
            std::process::id()
        ));
        // Phase 1 (lock-free): streaming copy + sha256 + fsync.
        let streamed = (|| -> Result<(String, u64), StoreError> {
            use sha2::{Digest, Sha256};
            use std::io::{Read, Write};
            let mut r = std::fs::File::open(src)
                .map_err(|e| StoreError::unavailable(false, format!("put_file src: {e}")))?;
            let mut w = Self::create_tmp_file(dir, &tmp)?;
            let mut hasher = Sha256::new();
            let mut buf = [0u8; 65536];
            let mut len = 0u64;
            loop {
                let n = r
                    .read(&mut buf)
                    .map_err(|e| StoreError::unavailable(true, format!("src read: {e}")))?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                w.write_all(&buf[..n])
                    .map_err(|e| StoreError::unavailable(true, format!("tmp write: {e}")))?;
                len += n as u64;
            }
            w.sync_all()
                .map_err(|e| StoreError::unavailable(true, format!("tmp fsync: {e}")))?;
            Ok((hex::encode(hasher.finalize()), len))
        })();
        let (sha256, len) = match streamed {
            Ok(v) => v,
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                return Err(e);
            }
        };
        // Phase 2 (under the lock): precondition + rename + directory fsync.
        let _guard = self.cas_lock.lock().unwrap_or_else(|e| e.into_inner());
        let _lock = self.lock_key(key)?;
        if if_none_match && path.exists() {
            let _ = std::fs::remove_file(&tmp);
            return Err(StoreError::PreconditionFailed);
        }
        if let Err(e) = std::fs::rename(&tmp, &path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(StoreError::unavailable(true, format!("rename: {e}")));
        }
        // directory fsync: persists the rename (same convention as atomic_commit).
        Self::sync_dir(dir)?;
        // fs backend etag = content sha256 (same convention as etag_of).
        Ok(FilePutOutcome {
            etag: sha256.clone(),
            sha256,
            len,
        })
    }

    async fn list(&self, prefix: &str) -> Result<ListPage, StoreError> {
        let page = self.walk_listing(prefix, None, None, LIST_ITEM_BOUND)?;
        Ok(ListPage {
            entries: page.entries,
            truncated: page.truncated,
        })
    }

    /// Native cursor listing: the walk skips whole directories that sort at or
    /// below `start_after`, so resuming a bounded scan costs the remaining
    /// subtree rather than another full pass from the head.
    async fn list_after(
        &self,
        prefix: &str,
        start_after: Option<&str>,
    ) -> Result<ListPage, StoreError> {
        let page = self.walk_listing(prefix, None, start_after, LIST_ITEM_BOUND)?;
        Ok(ListPage {
            entries: page.entries,
            truncated: page.truncated,
        })
    }

    /// Native delimiter listing: the walk collapses a directory at the first
    /// delimiter after `prefix` and never reads below it, so listing top-level
    /// "directories" (for example the DO classes under `do/`) costs the
    /// immediate children instead of every snapshot and WAL object below them.
    async fn list_children(
        &self,
        prefix: &str,
        delimiter: &str,
    ) -> Result<ListChildrenPage, StoreError> {
        self.walk_listing(prefix, Some(delimiter), None, LIST_ITEM_BOUND)
    }

    /// Complete delimiter listing with the caller's own item bound: the walk
    /// stops one item past `max_items` and `ensure_complete_listing` turns
    /// that into an error instead of materializing the whole subtree.
    async fn list_children_complete(
        &self,
        prefix: &str,
        delimiter: &str,
        max_items: usize,
    ) -> Result<ListChildrenPage, StoreError> {
        let page = self.walk_listing(prefix, Some(delimiter), None, max_items.saturating_add(1))?;
        super::ensure_complete_listing(prefix, &page, max_items)?;
        Ok(page)
    }

    async fn delete(&self, key: &str) -> Result<(), StoreError> {
        let path = self.path_of(key)?;
        let lock_path = self.lock_path_of(key)?;
        let dir = path
            .parent()
            .ok_or_else(|| StoreError::unavailable(false, "key path has no parent"))?;
        let _guard = self.cas_lock.lock().unwrap_or_else(|e| e.into_inner());
        let lock = self.lock_key(key)?;
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(StoreError::unavailable(true, format!("delete: {e}"))),
        }
        Self::unlink_lock_file(&lock_path, &lock)?;
        // Whether this call removed the entry or an earlier delete already
        // did, flush the directory before reporting success: a retry after a
        // failed first delete must not skip the fsync that makes the absence
        // durable. A concurrent delete of another key in the same directory
        // may prune the directory first.
        match std::fs::File::open(dir) {
            Ok(d) => d
                .sync_all()
                .map_err(|e| StoreError::unavailable(true, format!("dir fsync: {e}")))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(StoreError::unavailable(true, format!("dir open: {e}"))),
        }
        Self::prune_empty_dirs(&self.root, dir);
        drop(lock);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store_with(keys: &[&str]) -> (tempfile::TempDir, FsStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = FsStore::new(dir.path().to_path_buf()).unwrap();
        for k in keys {
            let p = dir.path().join(k);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, b"x").unwrap();
        }
        (dir, store)
    }

    /// The walk stops at the caller's item bound instead of collecting the
    /// whole subtree, reports truncation, and returns the lexicographic head.
    #[test]
    fn walk_stops_at_the_item_bound() {
        let (_d, store) = store_with(&["p/a", "p/b", "p/c", "p/d", "p/e"]);
        let page = store.walk_listing("p/", None, None, 3).unwrap();
        let keys: Vec<&str> = page.entries.iter().map(|e| e.key.as_str()).collect();
        assert_eq!(keys, ["p/a", "p/b", "p/c"]);
        assert!(page.truncated);

        // Exactly at the bound is complete; one item past it truncates.
        let page = store.walk_listing("p/", None, None, 5).unwrap();
        assert_eq!(page.entries.len(), 5);
        assert!(!page.truncated);
        let page = store.walk_listing("p/", None, None, 6).unwrap();
        assert_eq!(page.entries.len(), 5);
        assert!(!page.truncated);
    }

    /// A delimiter listing counts top-level directories, never the objects
    /// below them, so a deep subtree does not consume the item budget.
    #[test]
    fn walk_delimiter_counts_directories_not_their_subtrees() {
        let (_d, store) = store_with(&[
            "do/c1/placement",
            "do/c1/wal/s/1/1/1.seg",
            "do/c1/snap/1.json",
            "do/c2/placement",
        ]);
        let page = store.walk_listing("do/", Some("/"), None, 2).unwrap();
        assert_eq!(page.common_prefixes, ["do/c1/", "do/c2/"]);
        assert!(page.entries.is_empty());
        assert!(!page.truncated, "subtree objects must not count");

        let page = store.walk_listing("do/", Some("/"), None, 1).unwrap();
        assert_eq!(page.common_prefixes, ["do/c1/"]);
        assert!(page.truncated);
    }

    /// The collapsed-directory visibility probe tolerates an unreadable
    /// nested subtree: it never fails the listing and still finds the visible
    /// object beside it.
    #[cfg(unix)]
    #[test]
    fn walk_delimiter_does_not_read_the_collapsed_subtree() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, store) = store_with(&["do/c1/placement", "do/c1/wal/s/1/1/1.seg"]);
        let nested = dir.path().join("do/c1/wal");
        let restore = std::fs::metadata(&nested).unwrap().permissions();
        std::fs::set_permissions(&nested, std::fs::Permissions::from_mode(0o000)).unwrap();
        let page = store.walk_listing("do/", Some("/"), None, 10);
        std::fs::set_permissions(&nested, restore).unwrap();
        let page = page.expect("collapsed subtrees must not be read");
        assert_eq!(page.common_prefixes, ["do/c1/"]);
        assert!(!page.truncated);
    }

    /// Directory children sort by their key prefix (`name/`), so a resumed
    /// scan neither repeats nor skips keys when a directory name is a prefix
    /// of a sibling object name.
    #[test]
    fn walk_cursor_matches_full_key_order() {
        let (_d, store) = store_with(&["d/w-b", "d/w.a", "d/w/x", "d/w/y", "d/w0"]);
        let all = store.walk_listing("", None, None, 100).unwrap();
        let keys: Vec<String> = all.entries.iter().map(|e| e.key.clone()).collect();
        assert_eq!(keys, ["d/w-b", "d/w.a", "d/w/x", "d/w/y", "d/w0"]);

        let mut paged = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let page = store.walk_listing("", None, cursor.as_deref(), 2).unwrap();
            if page.entries.is_empty() {
                break;
            }
            cursor = Some(page.entries.last().unwrap().key.clone());
            paged.extend(page.entries.into_iter().map(|e| e.key));
            assert!(!page.truncated || paged.len() < keys.len());
        }
        assert_eq!(paged, keys);
    }
}
