//! Ordered per-directory key index for the filesystem KV and R2
//! backends.
//!
//! Entry files are named by `sha256(key)` (see [`crate::kv::fs`] and
//! [`crate::r2::fs`]), so their on-disk order is unrelated to key order
//! and a listing cannot seek by key. Before this index, `list` read
//! every entry header in the directory and sorted the result in memory
//! on every page request, so a full pagination was O(N^2/L) header reads
//! (#399, #649).
//!
//! The index is a small SQLite database next to the entries:
//! `<directory>/.index` with `(key BLOB PRIMARY KEY, expires_at_ms)` in
//! a clustered (`WITHOUT ROWID`) table, so a page is an ordered B-tree
//! range scan that seeks to `prefix`/`after` and stops after `limit`
//! rows.
//!
//! It is a derived cache, never the source of truth:
//!
//! - The entry file still carries the value, metadata and expiry; `list`
//!   reads the header of each returned row (bounded by `limit`), so
//!   listed metadata can never drift from `get`.
//! - A missing index (a namespace or bucket written by an older release,
//!   or an index deleted by hand) is rebuilt from the directory in
//!   bounded batches and stamped with `user_version` only after the full
//!   scan. Each committed batch records the entry filenames it processed,
//!   so a build interrupted by a crash or cut short by a caller-supplied
//!   deadline resumes its remaining work instead of pinning one blocking
//!   thread on the whole directory or repeating completed rows.
//! - Rows whose entry file vanished are dropped by `list`; expired rows
//!   are deleted by the sweep and opportunistically by `get`. The
//!   converse — entry files with no row, left by a put whose row commit
//!   failed — is reclaimed by a bounded, resumable sweep pass
//!   ([`Index::sweep_orphans`]), since nothing else visits them.
//!
//! Writes that also touch the entry file (`put`, `delete`, expiry
//! reclaim) run inside one `BEGIN IMMEDIATE` transaction, so file
//! replacement and index mutation are serialized per directory: the
//! sweeper can never unlink a value a concurrent `put` just renamed into
//! place.
//!
//! Every call opens its own connection and runs on the blocking
//! threadpool (`spawn_blocking` at the provider boundary). The rollback
//! journal is left at SQLite's default (a short-lived `.index-journal`
//! beside it), so a directory only ever holds the index plus entry
//! files.

use rusqlite::{
    params, params_from_iter, Connection, OpenFlags, OptionalExtension, TransactionBehavior,
};
use std::ffi::{OsStr, OsString};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Index file name inside a directory. Dot-prefixed and not 64 hex
/// characters, so entry-file scans skip it by name.
pub(crate) const INDEX_FILE: &str = ".index";

/// Entry files are named by the 64-character hex sha256 of the key
/// (see [`crate::kv::fs`] and [`crate::r2::fs`]). The index (`.index`),
/// its journal and atomic-write temp files never collide with that
/// shape, so directory scans skip them by name alone.
pub(crate) fn is_entry_file_name(name: &OsStr) -> bool {
    name.to_str().is_some_and(|n| n.len() == 64)
}

/// One batch of entry-file names pulled from an [`OrphanScan`].
#[derive(Debug, Default)]
struct OrphanScanBatch {
    /// Entry-file candidates, in the directory stream's order.
    names: Vec<OsString>,
    /// Raw directory entries consumed while filling this batch. This
    /// includes skipped non-entry files such as `.index` and journals.
    dir_entries: u64,
    /// Wall-clock time taken to cover the directory when the stream
    /// wrapped in this batch.
    cycle_elapsed: Option<Duration>,
}

/// Resumable in-process directory scan used by the orphan sweep.
///
/// The scan keeps the directory iterator open between bounded batches,
/// so a pass consumes only enough entries to fill its own batch instead
/// of starting `read_dir` at the first entry every time. Entry names are
/// not ordered; ordering never mattered for correctness because every
/// candidate is re-checked under the index write lock before unlinking.
/// One entry is read ahead after a full batch so end-of-stream is known
/// (and the scan can close) on the batch that consumed the final entry.
///
/// Nothing is persisted: a process restart rescans from the beginning,
/// which is safe because the scan is only a reclamation hint. Large
/// namespaces hold at most one open directory stream here; small
/// namespaces complete in one batch and close it immediately. A caller
/// may also discard a scan between batches (for example to bound how
/// many streams it retains across namespaces); the replacement scan
/// simply restarts from the beginning.
#[derive(Debug)]
pub(crate) struct OrphanScan {
    entries: Option<std::fs::ReadDir>,
    pending: Option<OsString>,
    cycle_started: Instant,
    /// Device + inode of the directory the open stream belongs to. A
    /// purge can remove and recreate a namespace at the same path; the
    /// old stream must not keep deciding which files in the replacement
    /// directory are examined.
    directory: Option<(u64, u64)>,
}

impl Default for OrphanScan {
    fn default() -> Self {
        Self {
            entries: None,
            pending: None,
            cycle_started: Instant::now(),
            directory: None,
        }
    }
}

impl OrphanScan {
    /// Whether no resumable stream is held. Callers can drop the scan
    /// state instead of keeping an idle entry in their namespace map.
    pub(crate) fn is_idle(&self) -> bool {
        self.entries.is_none() && self.pending.is_none()
    }

    fn next_dir_entry(&mut self) -> io::Result<Option<std::fs::DirEntry>> {
        let next = match self.entries.as_mut() {
            Some(entries) => entries.next(),
            None => return Ok(None),
        };
        match next {
            Some(Ok(entry)) => Ok(Some(entry)),
            Some(Err(e)) => {
                // Do not pin every later pass on a persistent stream
                // error. The next batch starts a fresh directory scan.
                self.entries = None;
                self.pending = None;
                self.directory = None;
                Err(e)
            }
            None => {
                self.entries = None;
                self.pending = None;
                self.directory = None;
                Ok(None)
            }
        }
    }

    /// Pull at most `limit` entry-file names from the stream, consuming
    /// at most `limit` raw entries plus the one-entry lookahead. Raw
    /// directory entries are never re-read by later batches, apart from
    /// the lookahead carried in `pending`.
    fn next_batch(&mut self, dir: &Path, limit: usize) -> io::Result<OrphanScanBatch> {
        let mut batch = OrphanScanBatch::default();
        if limit == 0 {
            return Ok(batch);
        }
        let metadata = std::fs::metadata(dir)?;
        if !metadata.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "orphan scan path is not a directory",
            ));
        }
        let directory = (metadata.dev(), metadata.ino());
        if self.directory.is_some_and(|open| open != directory) {
            self.entries = None;
            self.pending = None;
            self.directory = None;
        }
        if self.entries.is_none() {
            self.entries = Some(std::fs::read_dir(dir)?);
            self.pending = None;
            self.cycle_started = Instant::now();
            self.directory = Some(directory);
        }

        if let Some(name) = self.pending.take() {
            // The lookahead entry was counted when it was consumed from
            // the directory in the previous batch.
            if is_entry_file_name(&name) {
                batch.names.push(name);
            }
        }
        while batch.names.len() < limit && batch.dir_entries < limit as u64 {
            let Some(entry) = self.next_dir_entry()? else {
                batch.cycle_elapsed = Some(self.cycle_started.elapsed());
                return Ok(batch);
            };
            batch.dir_entries += 1;
            let name = entry.file_name();
            if is_entry_file_name(&name) {
                batch.names.push(name);
            }
        }

        // Exactly-full batches otherwise would not observe end-of-stream
        // until an otherwise empty extra pass. Read one entry ahead; it
        // is either the first entry of the next batch or proof that this
        // batch completed the cycle. Raw-capped batches use the same
        // single lookahead, keeping enumeration bounded to `limit + 1`.
        if self.entries.is_some() {
            match self.next_dir_entry()? {
                Some(entry) => {
                    batch.dir_entries += 1;
                    self.pending = Some(entry.file_name());
                }
                None => {
                    batch.cycle_elapsed = Some(self.cycle_started.elapsed());
                }
            }
        }
        Ok(batch)
    }
}

/// Accounting for one bounded orphan-sweep batch.
#[derive(Debug, Default)]
pub(crate) struct OrphanSweepReport {
    /// Entry files removed.
    pub(crate) removed: u64,
    /// Candidate files whose header read was attempted.
    pub(crate) examined: u64,
    /// Raw directory entries consumed by the resumable scan.
    pub(crate) dir_entries: u64,
    /// Wall-clock time to cover the directory, present only when this
    /// batch reached the end of the scan.
    pub(crate) cycle_elapsed: Option<Duration>,
}

/// Parses one entry file into the key plus the backend's storage expiry
/// (`None` when the backend has none). `Ok(None)` means the file vanished
/// or is corrupt and therefore cannot be indexed; transient IO errors
/// abort the rebuild so the next open resumes it.
pub(crate) type IndexEntryParser = dyn Fn(&Path) -> io::Result<Option<(Vec<u8>, Option<i64>)>>;

/// Bumped when the table layout changes; older files are rebuilt.
const SCHEMA_VERSION: i64 = 1;

/// Newly parsed entries committed per rebuild transaction. Committing in
/// bounded batches caps the time the namespace write lock is held and
/// preserves completed work when the caller's deadline stops the scan.
const REBUILD_BATCH: usize = 128;

/// A concurrent writer (another provider thread, or a rebuild) may hold
/// the write lock briefly; wait instead of failing the operation.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// Lock wait for best-effort cleanup on a read path (`get` reclaiming an
/// expired entry, `list` dropping a stale row): the operation already
/// has its answer, so it must not stall seconds behind a writer — a
/// failed cleanup is retried by the sweep.
const RECLAIM_BUSY_TIMEOUT: Duration = Duration::from_millis(50);

fn busy_timeout_for(deadline: Option<tokio::time::Instant>) -> Duration {
    match deadline {
        Some(deadline) => deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .min(BUSY_TIMEOUT),
        None => BUSY_TIMEOUT,
    }
}

/// One open directory index.
pub(crate) struct Index {
    conn: Connection,
}

/// Hidden sibling used to preserve the previous contents of `path`
/// across the filesystem-plus-index mutation. It never has the
/// 64-character entry-file shape, so index rebuilds and entry scans skip
/// it. The fixed name is safe because callers hold the index write lock
/// for the whole mutation; the next mutation of the same key replaces or
/// removes any link a crash left behind.
fn backup_path(path: &Path) -> io::Result<PathBuf> {
    let name = path.file_name().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "entry path has no file name")
    })?;
    Ok(path.with_file_name(format!(
        ".{}.index-backup",
        name.to_string_lossy()
    )))
}

/// Hardlink the current target aside, returning the backup path and
/// whether the target existed. A stale link from a process crash is
/// removed first; hardlinking is metadata-only, so even a capped object
/// costs no extra data copy.
fn prepare_backup(path: &Path) -> io::Result<(PathBuf, bool)> {
    let backup = backup_path(path)?;
    match std::fs::remove_file(&backup) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    match std::fs::hard_link(path, &backup) {
        Ok(()) => Ok((backup, true)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok((backup, false)),
        Err(e) => Err(e),
    }
}

/// Undo the filesystem half of a failed mutation, preserving `primary`
/// unless the restore itself fails too (in which case the operator must
/// know the state is worse than the original error).
/// Commit `tx` without consuming it. `rusqlite::Transaction::commit`
/// is consuming: when the commit itself fails, its drop rollback runs
/// before the caller sees the error. The file/row mutation pairs below
/// must restore the filesystem half while the failed transaction still
/// holds the namespace write lock, so they use the same `COMMIT`
/// statement through this non-consuming helper and let the transaction
/// roll back on drop after that restore.
fn commit_in_place(tx: &rusqlite::Transaction<'_>) -> io::Result<()> {
    tx.execute_batch("COMMIT").map_err(sqlite_io)
}

fn restore_after_error(
    path: &Path,
    backup: &Path,
    had_file: bool,
    primary: io::Error,
) -> io::Error {
    let restored = if had_file {
        std::fs::rename(backup, path)
    } else {
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    };
    match restored {
        Ok(()) => primary,
        Err(restore) => io::Error::new(
            primary.kind(),
            format!("{primary}; previous entry could not be restored: {restore}"),
        ),
    }
}

impl Index {
    /// Open an index only when it already exists. `delete` and expiry
    /// reclaim use this: when no index exists, the next `list` builds
    /// one from the entry files instead of paying a full directory scan
    /// on that path.
    pub(crate) fn open_existing(dir: &Path) -> io::Result<Option<Self>> {
        Self::open_inner(dir, true, &|_| Ok(None), None)
    }

    /// Open the index, (re)building it from the directory when it is
    /// absent or a previous build did not finish. `deadline` bounds the
    /// rebuild scan when present; completed batches stay committed so the
    /// next open resumes them. `Ok(None)` means the directory does not
    /// exist (an absent namespace or bucket is empty, not an error).
    pub(crate) fn open_with(
        dir: &Path,
        parse: &IndexEntryParser,
        deadline: Option<tokio::time::Instant>,
    ) -> io::Result<Option<Self>> {
        Self::open_inner(dir, false, parse, deadline)
    }

    fn open_inner(
        dir: &Path,
        existing_only: bool,
        parse: &IndexEntryParser,
        deadline: Option<tokio::time::Instant>,
    ) -> io::Result<Option<Self>> {
        let path = dir.join(INDEX_FILE);
        let exists = match std::fs::metadata(&path) {
            Ok(_) => true,
            Err(e) if e.kind() == io::ErrorKind::NotFound => false,
            Err(e) => return Err(e),
        };
        if !exists && existing_only {
            return Ok(None);
        }
        match std::fs::metadata(dir) {
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "index path is not a directory",
                ))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        }
        if !exists {
            // Owner-only from birth: keys are data, not public names.
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
            {
                Ok(_) => {}
                // Another thread created it first; both then open it.
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }
        let mut conn = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(sqlite_io)?;
        conn.busy_timeout(busy_timeout_for(deadline))
            .map_err(sqlite_io)?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS entries (
                 key BLOB PRIMARY KEY,
                 expires_at_ms INTEGER
             ) WITHOUT ROWID;
             -- Only expired rows are scanned by the sweep; this partial
             -- index keeps an idle sweep O(1)-ish instead of a full
             -- namespace scan every interval.
             CREATE INDEX IF NOT EXISTS entries_expires
                 ON entries(expires_at_ms)
                 WHERE expires_at_ms IS NOT NULL;
             -- Bookkeeping for derived passes. Adding rows here never
             -- invalidates `entries`, so it needs no schema bump.
             CREATE TABLE IF NOT EXISTS meta (
                 name TEXT PRIMARY KEY,
                 value BLOB NOT NULL
             ) WITHOUT ROWID;",
        )
        .map_err(sqlite_io)?;
        let version: i64 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(sqlite_io)?;
        check_schema(version)?;
        if version < SCHEMA_VERSION {
            if existing_only {
                // An index interrupted before its schema stamp is not
                // trustworthy for row mutations; treat it as absent and
                // let the next rebuild-capable caller rescan the files.
                return Ok(None);
            }
            build(&mut conn, dir, parse, deadline)?;
        }
        Ok(Some(Self { conn }))
    }

    /// Write the entry file and its index row atomically with respect to
    /// callers as well as other writers. `write_file` runs while this
    /// transaction holds the namespace write lock. Because SQLite cannot
    /// roll a filesystem rename back, the previous entry is first kept as
    /// a hardlink beside the target; if the row insert or commit fails
    /// after the new file was renamed into place, that link is moved back
    /// before the error is returned. On success the backup link is
    /// dropped best-effort.
    pub(crate) fn upsert_with<F>(
        &mut self,
        key: &[u8],
        expires_at_ms: Option<i64>,
        path: &Path,
        write_file: F,
    ) -> io::Result<()>
    where
        F: FnOnce() -> io::Result<()>,
    {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_io)?;
        let (backup, had_file) = prepare_backup(path)?;
        let mut result = write_file();
        if result.is_ok() {
            result = tx
                .execute(
                    "INSERT OR REPLACE INTO entries (key, expires_at_ms) VALUES (?1, ?2)",
                    params![key, expires_at_ms],
                )
                .map(|_| ())
                .map_err(sqlite_io);
        }
        if let Err(primary) = result {
            return Err(restore_after_error(path, &backup, had_file, primary));
        }
        match commit_in_place(&tx) {
            Ok(()) => {
                let _ = std::fs::remove_file(&backup);
                Ok(())
            }
            Err(primary) => Err(restore_after_error(path, &backup, had_file, primary)),
        }
    }

    /// Unlink the entry file and drop its row under the namespace write
    /// lock. `delete` must serialize with `put` exactly like the sweep
    /// does: an unlink outside the lock can land before a concurrent
    /// put's write while the row delete lands after its commit, leaving
    /// a live entry file with no index row — readable by `get` but
    /// missing from every `list`, and never re-added because the index
    /// is only rebuilt when absent. As with `upsert_with`, the unlinked
    /// file is restored when the row delete or commit fails, so the
    /// caller is never told a delete failed after its value disappeared.
    pub(crate) fn remove_with<F>(&mut self, key: &[u8], path: &Path, unlink: F) -> io::Result<()>
    where
        F: FnOnce() -> io::Result<()>,
    {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_io)?;
        let (backup, had_file) = prepare_backup(path)?;
        let mut result = unlink();
        if result.is_ok() {
            result = tx
                .execute("DELETE FROM entries WHERE key = ?1", params![key])
                .map(|_| ())
                .map_err(sqlite_io);
        }
        if let Err(primary) = result {
            return Err(restore_after_error(path, &backup, had_file, primary));
        }
        match commit_in_place(&tx) {
            Ok(()) => {
                let _ = std::fs::remove_file(&backup);
                Ok(())
            }
            Err(primary) => Err(restore_after_error(path, &backup, had_file, primary)),
        }
    }

    /// Shorten the lock wait for the best-effort cleanup methods below.
    pub(crate) fn fail_fast_locks(&self) -> io::Result<()> {
        self.conn
            .busy_timeout(RECLAIM_BUSY_TIMEOUT)
            .map_err(sqlite_io)
    }

    /// Drop the row for `key` only when `still_stale` re-confirms it
    /// under the namespace write lock.
    ///
    /// The caller observed the entry missing or expired through a
    /// lock-free read; by the time cleanup runs a concurrent `put` may
    /// have rewritten the same key — with the same expiry, which for a
    /// persistent key is `NULL` for every rewrite — so matching on the
    /// expiry (as a bare `DELETE`) cannot tell a stale row from a fresh
    /// one. Holding `BEGIN IMMEDIATE` while the entry file is re-read
    /// serializes the decision with `put`/`delete`: a rewrite that
    /// completed before the lock is seen by the re-read and keeps its
    /// row, and a rewrite that starts afterwards waits for the commit.
    ///
    /// Best-effort like the other read-path reclaim: a lock wait over
    /// [`RECLAIM_BUSY_TIMEOUT`] fails the cleanup and the next `list`
    /// (or the sweep, for expired rows) retries it.
    pub(crate) fn remove_if_stale<F>(&mut self, key: &[u8], still_stale: F) -> io::Result<bool>
    where
        F: FnOnce() -> io::Result<bool>,
    {
        self.fail_fast_locks()?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_io)?;
        if !still_stale()? {
            return Ok(false);
        }
        tx.execute("DELETE FROM entries WHERE key = ?1", params![key])
            .map_err(sqlite_io)?;
        tx.commit().map_err(sqlite_io)?;
        Ok(true)
    }

    /// Keys in `[prefix, prefix||0xFF)` strictly after `after` together
    /// with the expiry the index holds, unexpired at `now_ms`,
    /// ascending, at most `limit` rows.
    ///
    /// UTF-8 keys never contain a `0xFF` byte, so `prefix||0xFF` is an
    /// exact exclusive upper bound for "starts with prefix" and SQLite's
    /// memcmp order on BLOBs matches Rust's key-byte order.
    pub(crate) fn range_keys(
        &self,
        prefix: &[u8],
        after: Option<&[u8]>,
        now_ms: i64,
        limit: usize,
    ) -> io::Result<Vec<(Vec<u8>, Option<i64>)>> {
        let mut sql = String::from(
            "SELECT key, expires_at_ms FROM entries \
             WHERE key >= ? AND (expires_at_ms IS NULL OR expires_at_ms > ?)",
        );
        if after.is_some() {
            sql.push_str(" AND key > ?");
        }
        let upper = prefix_upper_bound(prefix);
        if upper.is_some() {
            sql.push_str(" AND key < ?");
        }
        sql.push_str(" ORDER BY key LIMIT ?");

        let cap = limit as i64;
        let mut args = vec![
            rusqlite::types::Value::Blob(prefix.to_vec()),
            rusqlite::types::Value::Integer(now_ms),
        ];
        if let Some(after) = after {
            args.push(rusqlite::types::Value::Blob(after.to_vec()));
        }
        if let Some(upper) = upper {
            args.push(rusqlite::types::Value::Blob(upper));
        }
        args.push(rusqlite::types::Value::Integer(cap));

        let mut stmt = self.conn.prepare(&sql).map_err(sqlite_io)?;
        let rows = stmt
            .query_map(params_from_iter(args), |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Option<i64>>(1)?))
            })
            .map_err(sqlite_io)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(sqlite_io)
    }

    /// Last live key in `[lower, upper)`.
    fn last_key_in_range(
        &self,
        lower: &[u8],
        upper: &[u8],
        now_ms: i64,
    ) -> io::Result<Option<Vec<u8>>> {
        self.conn
            .query_row(
                "SELECT key FROM entries WHERE key >= ?1 AND key < ?2 \
                 AND (expires_at_ms IS NULL OR expires_at_ms > ?3) \
                 ORDER BY key DESC LIMIT 1",
                params![lower, upper, now_ms],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()
            .map_err(sqlite_io)
    }

    /// Last live key that starts with `prefix`, used by R2 delimiter
    /// listing to jump over every raw key that collapses into one common
    /// prefix instead of scanning them one by one.
    pub(crate) fn last_key_with_prefix(
        &self,
        prefix: &[u8],
        now_ms: i64,
    ) -> io::Result<Option<Vec<u8>>> {
        match prefix_upper_bound(prefix) {
            Some(upper) => self.last_key_in_range(prefix, &upper, now_ms),
            None => self
                .conn
                .query_row(
                    "SELECT key FROM entries \
                     WHERE expires_at_ms IS NULL OR expires_at_ms > ?1 \
                     ORDER BY key DESC LIMIT 1",
                    params![now_ms],
                    |row| row.get::<_, Vec<u8>>(0),
                )
                .optional()
                .map_err(sqlite_io),
        }
    }

    /// Reclaim up to `limit` expired entries. `reclaim` deletes the
    /// entry file and reports whether it actually did; it runs while
    /// this transaction holds the namespace write lock, so a concurrent
    /// put cannot replace the file mid-reclaim. Rows are dropped only
    /// while the index still says they are expired.
    ///
    /// An entry whose header is corrupt (unreadable by `get` too) has
    /// its expired row dropped and its file left in place, so one bad
    /// file cannot pin the head of the expired range and stall every
    /// later pass. Any other per-entry failure stops the pass after
    /// committing the reclaims already done, and is returned.
    pub(crate) fn sweep_expired<F>(
        &mut self,
        now_ms: i64,
        limit: usize,
        mut reclaim: F,
    ) -> io::Result<u64>
    where
        F: FnMut(&[u8]) -> io::Result<bool>,
    {
        // Cheap probe without the namespace write lock: an idle pass
        // (the common case) must not stall a concurrent put.
        if expired_keys(&self.conn, now_ms, limit)?.is_empty() {
            return Ok(0);
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_io)?;
        // Re-read under the write lock: a put may have refreshed a key
        // between the probe and here.
        let keys = expired_keys(&tx, now_ms, limit)?;
        let mut removed = 0u64;
        let mut failure = None;
        for key in keys {
            match reclaim(&key) {
                Ok(true) => removed += 1,
                Ok(false) => {}
                Err(e) if is_corrupt_entry(&e) => {}
                Err(e) => {
                    failure = Some(e);
                    break;
                }
            }
            tx.execute(
                "DELETE FROM entries \
                 WHERE key = ?1 AND expires_at_ms IS NOT NULL AND expires_at_ms <= ?2",
                params![key, now_ms],
            )
            .map_err(sqlite_io)?;
        }
        tx.commit().map_err(sqlite_io)?;
        match failure {
            Some(e) => Err(e),
            None => Ok(removed),
        }
    }

    /// Reclaim one known-expired entry under the namespace write lock
    /// (the `get`/`get_many` fast path).
    pub(crate) fn expire_one<F>(&mut self, key: &[u8], now_ms: i64, reclaim: F) -> io::Result<bool>
    where
        F: FnOnce() -> io::Result<bool>,
    {
        // The caller already has its answer; never stall a read behind
        // a writer just to reclaim.
        self.fail_fast_locks()?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_io)?;
        let reclaimed = reclaim()?;
        tx.execute(
            "DELETE FROM entries \
             WHERE key = ?1 AND expires_at_ms IS NOT NULL AND expires_at_ms <= ?2",
            params![key, now_ms],
        )
        .map_err(sqlite_io)?;
        tx.commit().map_err(sqlite_io)?;
        Ok(reclaimed)
    }

    /// Remove up to `limit` entry files that no index row names
    /// (unindexed files left behind by a put whose row commit failed, by
    /// a crash between the file rename and that commit, or by the row
    /// being dropped without its file).
    ///
    /// A file is an orphan when the index does not name its key: `list`
    /// and the expiry sweep walk index rows only, so no listing or
    /// reclamation would ever visit it, and it would hold disk space
    /// forever. `key_of` reads the key an entry file carries; `None`
    /// means the header is unreadable (a corrupt file `get` cannot read
    /// either, which is just as unreclaimable).
    ///
    /// Work is bounded per pass: at most `limit` entry files are
    /// examined. `scan` keeps the directory stream open across passes,
    /// so filling a batch consumes only enough directory entries for
    /// that batch instead of re-enumerating the whole namespace every
    /// time. Nothing is persisted; after a process restart the scan
    /// starts over, which only repeats header reads and never affects
    /// correctness.
    ///
    /// Headers are read before the write transaction so a large batch
    /// does not hold the namespace write lock behind disk IO. The delete
    /// decision is still made under `BEGIN IMMEDIATE`: a key-bearing
    /// file is removed only after its key is re-checked against
    /// `entries`, and an unreadable file is read again under the lock
    /// before removal (it may have been replaced by a valid put since
    /// the optimistic read). A put writes its file and row under the
    /// same lock, so a file seen without a row really is an orphan
    /// rather than a put in flight.
    /// Scan accounting is written to `report` even when a later header
    /// read or delete fails, so operators still see the directory work
    /// that an errored batch performed.
    pub(crate) fn sweep_orphans<F>(
        &mut self,
        dir: &Path,
        limit: usize,
        key_of: F,
        scan: &mut OrphanScan,
        report: &mut OrphanSweepReport,
    ) -> io::Result<()>
    where
        F: Fn(&Path) -> io::Result<Option<Vec<u8>>>,
    {
        *report = OrphanSweepReport::default();
        if limit == 0 {
            return Ok(());
        }
        let batch = scan.next_batch(dir, limit)?;
        report.dir_entries = batch.dir_entries;
        report.cycle_elapsed = batch.cycle_elapsed;
        if batch.names.is_empty() {
            // No candidates: nothing to examine, no reason to take the
            // namespace write lock.
            return Ok(());
        }

        let mut candidates = Vec::with_capacity(batch.names.len());
        for name in batch.names {
            let path = dir.join(&name);
            report.examined += 1;
            let key = key_of(&path)?;
            candidates.push((path, key));
        }

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_io)?;
        for (path, key) in candidates {
            let key = match key {
                Some(key) => Some(key),
                None => {
                    // A corrupt or missing optimistic read has no key
                    // whose row can be re-checked. Re-read under the
                    // write lock: if a put replaced the file in the
                    // meantime, its key is visible now and must be
                    // checked before any unlink.
                    report.examined += 1;
                    key_of(&path)?
                }
            };
            if let Some(key) = key {
                let indexed = tx
                    .query_row("SELECT 1 FROM entries WHERE key = ?1", params![key], |_| {
                        Ok(())
                    })
                    .optional()
                    .map_err(sqlite_io)?
                    .is_some();
                if indexed {
                    continue;
                }
            }
            match std::fs::remove_file(&path) {
                Ok(()) => report.removed += 1,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        tx.commit().map_err(sqlite_io)?;
        Ok(())
    }
}

fn expired_keys(conn: &Connection, now_ms: i64, limit: usize) -> io::Result<Vec<Vec<u8>>> {
    let cap = limit as i64;
    let mut stmt = conn
        .prepare(
            "SELECT key FROM entries \
             WHERE expires_at_ms IS NOT NULL AND expires_at_ms <= ?1 \
             LIMIT ?2",
        )
        .map_err(sqlite_io)?;
    let rows = stmt
        .query_map(params![now_ms, cap], |row| row.get::<_, Vec<u8>>(0))
        .map_err(sqlite_io)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(sqlite_io)
}

/// Exclusive upper bound for "keys starting with `prefix`"; `None` for
/// the empty prefix (unbounded).
fn prefix_upper_bound(prefix: &[u8]) -> Option<Vec<u8>> {
    if prefix.is_empty() {
        return None;
    }
    let mut upper = Vec::with_capacity(prefix.len() + 1);
    upper.extend_from_slice(prefix);
    upper.push(0xFF);
    Some(upper)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RebuildStep {
    /// The current transaction has its bounded share of new entries.
    BatchFull,
    /// The caller's deadline is spent. The batch read so far commits
    /// before this is returned to the caller.
    Deadline,
    /// The directory iterator is exhausted.
    Complete,
}

fn rebuild_deadline() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "key index rebuild deadline")
}

fn deadline_reached(deadline: Option<tokio::time::Instant>) -> bool {
    deadline.is_some_and(|deadline| tokio::time::Instant::now() >= deadline)
}

/// Scan at most one bounded batch of previously unseen entries inside
/// the transaction the caller already started. `rebuild_seen` is
/// rebuild-local bookkeeping, never part of the served index: because a
/// row and its seen marker commit together, the next open can skip the
/// file without reading its header again.
fn scan_rebuild_batch(
    tx: &Connection,
    entries: &mut std::fs::ReadDir,
    parse: &IndexEntryParser,
    deadline: Option<tokio::time::Instant>,
) -> io::Result<RebuildStep> {
    tx.execute(
        "CREATE TABLE IF NOT EXISTS rebuild_seen (
             name BLOB PRIMARY KEY
         ) WITHOUT ROWID",
        [],
    )
    .map_err(sqlite_io)?;
    let mut insert_entry = tx
        .prepare("INSERT OR REPLACE INTO entries (key, expires_at_ms) VALUES (?1, ?2)")
        .map_err(sqlite_io)?;
    let mut insert_seen = tx
        .prepare("INSERT OR IGNORE INTO rebuild_seen (name) VALUES (?1)")
        .map_err(sqlite_io)?;

    let mut parsed = 0usize;
    loop {
        if parsed >= REBUILD_BATCH {
            return Ok(RebuildStep::BatchFull);
        }
        if deadline_reached(deadline) {
            return Ok(RebuildStep::Deadline);
        }
        let Some(entry) = entries.next() else {
            return Ok(RebuildStep::Complete);
        };
        let entry = entry?;
        let name = entry.file_name();
        if !is_entry_file_name(&name) {
            continue;
        }
        let name = name.as_os_str().as_bytes();
        let new_marker = insert_seen.execute(params![name]).map_err(sqlite_io)?;
        if new_marker == 0 {
            continue;
        }
        if let Some((key, expires_at_ms)) = parse(&entry.path())? {
            insert_entry
                .execute(params![key, expires_at_ms])
                .map_err(sqlite_io)?;
        }
        parsed += 1;
    }
}

/// Full rebuild from the directory. Every batch runs inside one
/// IMMEDIATE transaction, so parsed rows and their seen markers commit
/// atomically. A commit between batches releases the namespace write
/// lock and preserves progress across a deadline or crash.
/// `user_version` is stamped only after the directory iterator is
/// exhausted.
fn build(
    conn: &mut Connection,
    dir: &Path,
    parse: &IndexEntryParser,
    deadline: Option<tokio::time::Instant>,
) -> io::Result<()> {
    let mut entries = std::fs::read_dir(dir)?;
    loop {
        let step = {
            conn.busy_timeout(busy_timeout_for(deadline))
                .map_err(sqlite_io)?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sqlite_io)?;
            // BEGIN IMMEDIATE returns only after the write lock is won;
            // another rebuilder may have finished while this thread was
            // waiting for it. Re-check under the lock instead of
            // rebuilding an already-complete index.
            let version: i64 = tx
                .pragma_query_value(None, "user_version", |row| row.get(0))
                .map_err(sqlite_io)?;
            check_schema(version)?;
            if version >= SCHEMA_VERSION {
                tx.commit().map_err(sqlite_io)?;
                return Ok(());
            }
            let step = scan_rebuild_batch(&tx, &mut entries, parse, deadline)?;
            if step == RebuildStep::Complete {
                tx.execute("DROP TABLE IF EXISTS rebuild_seen", [])
                    .map_err(sqlite_io)?;
                tx.pragma_update(None, "user_version", SCHEMA_VERSION)
                    .map_err(sqlite_io)?;
            }
            tx.commit().map_err(sqlite_io)?;
            step
        };
        match step {
            RebuildStep::Complete => return Ok(()),
            RebuildStep::Deadline => return Err(rebuild_deadline()),
            RebuildStep::BatchFull => {}
        }
    }
}

/// An entry file whose header cannot be parsed (truncated, or not the
/// entry format). Retrying cannot fix it, unlike a transient IO error.
pub(crate) fn is_corrupt_entry(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
    )
}

/// An index written by a newer build has a layout this build does not
/// know; fail closed instead of misreading it (the entry files remain
/// readable by `get`, so a rollback is recoverable).
fn check_schema(version: i64) -> io::Result<()> {
    if version > SCHEMA_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "key index schema is newer than this build",
        ));
    }
    Ok(())
}

fn sqlite_io(e: rusqlite::Error) -> io::Error {
    let busy = matches!(
        &e,
        rusqlite::Error::SqliteFailure(err, _)
            if matches!(
                err.code,
                rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
            )
    );
    let kind = if busy {
        io::ErrorKind::WouldBlock
    } else {
        io::ErrorKind::Other
    };
    io::Error::new(kind, e)
}

#[cfg(test)]
mod tests {
    use super::{prefix_upper_bound, Index, OrphanScan, INDEX_FILE};
    use std::os::unix::ffi::OsStrExt;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[test]
    fn rebuild_deadline_preserves_committed_batches() {
        let dir = tempfile::tempdir().unwrap();
        for i in 0..300u32 {
            std::fs::write(dir.path().join(format!("{i:064x}")), b"").unwrap();
        }

        let calls = Arc::new(AtomicUsize::new(0));
        let parse_calls = calls.clone();
        let parse = move |path: &std::path::Path| {
            let call = parse_calls.fetch_add(1, Ordering::SeqCst);
            if call == 130 {
                // Force the scan across its deadline after the first
                // bounded batch had time to commit.
                std::thread::sleep(std::time::Duration::from_millis(700));
            }
            Ok(Some((path.file_name().unwrap().as_bytes().to_vec(), None)))
        };
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(500);
        let err = match Index::open_with(dir.path(), &parse, Some(deadline)) {
            Ok(_) => panic!("rebuild must stop at its deadline"),
            Err(e) => e,
        };
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);

        let index_path = dir.path().join(INDEX_FILE);
        let conn = rusqlite::Connection::open(&index_path).unwrap();
        let rows: i64 = conn
            .query_row("SELECT COUNT(*) FROM entries", [], |row| row.get(0))
            .unwrap();
        assert!(rows > 0, "committed batches survive the deadline");
        assert!(rows < 300, "the scan stopped before the whole directory");
        let version: i64 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();
        assert_eq!(version, 0, "a partial rebuild stays unstamped");
        drop(conn);

        let reparsed = Arc::new(AtomicUsize::new(0));
        let parse_calls = reparsed.clone();
        let parse = move |path: &std::path::Path| {
            parse_calls.fetch_add(1, Ordering::SeqCst);
            Ok(Some((path.file_name().unwrap().as_bytes().to_vec(), None)))
        };
        assert!(
            Index::open_with(dir.path(), &parse, None)
                .unwrap()
                .is_some(),
            "the next open completes the rebuild"
        );
        assert_eq!(
            reparsed.load(Ordering::SeqCst),
            300 - rows as usize,
            "rows committed before the deadline are not parsed again"
        );

        let conn = rusqlite::Connection::open(&index_path).unwrap();
        let rows: i64 = conn
            .query_row("SELECT COUNT(*) FROM entries", [], |row| row.get(0))
            .unwrap();
        assert_eq!(rows, 300);
        let version: i64 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();
        assert_eq!(version, 1);
        let seen_tables: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'rebuild_seen'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(seen_tables, 0, "rebuild bookkeeping is dropped");
    }

    /// #830: filling one bounded batch must consume only that batch's
    /// share of the directory stream, not re-enumerate the whole
    /// namespace. The one-entry lookahead is still counted, but every
    /// directory entry is consumed at most once across a cycle.
    #[test]
    fn orphan_scan_streams_entries_once_per_cycle() {
        let dir = tempfile::tempdir().unwrap();
        for i in 0..6u32 {
            std::fs::write(dir.path().join(format!("{i:064x}")), b"").unwrap();
        }

        let mut scan = OrphanScan::default();
        let mut seen = Vec::new();
        let mut enumerated = 0u64;
        let mut wrapped = false;
        for _ in 0..3 {
            let batch = scan.next_batch(dir.path(), 2).unwrap();
            assert!(
                batch.dir_entries < 6,
                "a batch must not re-enumerate the whole directory"
            );
            enumerated += batch.dir_entries;
            seen.extend(batch.names);
            wrapped |= batch.cycle_elapsed.is_some();
        }
        assert!(wrapped, "three batches of two cover the six entries");
        assert_eq!(enumerated, 6, "no directory entry was enumerated twice");
        assert_eq!(seen.len(), 6);
        seen.sort();
        seen.dedup();
        assert_eq!(seen.len(), 6, "entries must not repeat within a cycle");
        assert!(scan.is_idle(), "the completed scan closes its stream");
    }

    /// Non-entry names (`.index`, journals and in-flight atomic-write
    /// temporaries) count toward enumeration cost too. They must not let
    /// one batch consume an unbounded run of the directory stream.
    #[test]
    fn orphan_scan_bounds_raw_entries_in_each_batch() {
        let dir = tempfile::tempdir().unwrap();
        for i in 0..20u32 {
            std::fs::write(dir.path().join(format!("temporary-{i}")), b"").unwrap();
        }
        for i in 0..3u32 {
            std::fs::write(dir.path().join(format!("{i:064x}")), b"").unwrap();
        }

        let mut scan = OrphanScan::default();
        let mut enumerated = 0u64;
        let mut batches = 0u32;
        loop {
            let batch = scan.next_batch(dir.path(), 4).unwrap();
            assert!(
                batch.dir_entries <= 5,
                "batch consumed {} raw entries beyond the bound plus lookahead",
                batch.dir_entries
            );
            enumerated += batch.dir_entries;
            batches += 1;
            if batch.cycle_elapsed.is_some() {
                break;
            }
            assert!(batches < 10, "23 raw entries must terminate quickly");
        }
        assert_eq!(enumerated, 23);
        assert!(scan.is_idle());
    }

    /// A purge can remove and recreate a namespace at the same path.
    /// The resumable stream is tied to the old inode and must not leak
    /// names from it into the replacement directory's scan.
    #[test]
    fn orphan_scan_restarts_when_the_directory_is_replaced() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("ns");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join(format!("{:064x}", 1)), b"").unwrap();
        std::fs::write(dir.join(format!("{:064x}", 2)), b"").unwrap();

        let mut scan = OrphanScan::default();
        let first = scan.next_batch(&dir, 1).unwrap();
        assert_eq!(first.names.len(), 1);
        assert!(!scan.is_idle());

        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::create_dir(&dir).unwrap();
        let replacement = std::ffi::OsString::from(format!("{:064x}", 3));
        std::fs::write(dir.join(&replacement), b"").unwrap();

        let second = scan.next_batch(&dir, 10).unwrap();
        assert_eq!(second.names, vec![replacement]);
        assert!(scan.is_idle());
    }

    /// A failing row insert must not leave the replacement entry file
    /// behind after the caller is told the put failed.
    #[test]
    fn upsert_restores_the_previous_entry_when_the_row_insert_fails() {
        let dir = tempfile::tempdir().unwrap();
        let parse = |_path: &std::path::Path| Ok(None);
        let mut index = Index::open_with(dir.path(), &parse, None)
            .unwrap()
            .unwrap();
        let target = dir.path().join("entry");
        index
            .upsert_with(b"key", Some(1_000), &target, || {
                of_securefs::atomic_write(&target, b"old", 0o600)
            })
            .unwrap();
        index
            .conn
            .execute_batch(
                "CREATE TRIGGER fail_entries_insert BEFORE INSERT ON entries
                 BEGIN SELECT RAISE(FAIL, 'injected insert failure'); END;",
            )
            .unwrap();

        let err = index
            .upsert_with(b"key", Some(2_000), &target, || {
                of_securefs::atomic_write(&target, b"new", 0o600)
            })
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::Other);
        assert_eq!(
            std::fs::read(&target).unwrap(),
            b"old",
            "the acknowledged value survives the failed overwrite"
        );
        let indexed_expiry: Option<i64> = index
            .conn
            .query_row(
                "SELECT expires_at_ms FROM entries WHERE key = ?1",
                rusqlite::params![b"key"],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            indexed_expiry,
            Some(1_000),
            "the acknowledged row survives the failed overwrite"
        );
        assert!(
            !dir.path().join(".entry.index-backup").exists(),
            "a successful restore removes the backup link"
        );
    }

    /// With no previous file, restoring the pre-write state means the
    /// newly renamed entry must disappear again when its row fails.
    #[test]
    fn upsert_removes_a_new_entry_when_the_row_insert_fails() {
        let dir = tempfile::tempdir().unwrap();
        let parse = |_path: &std::path::Path| Ok(None);
        let mut index = Index::open_with(dir.path(), &parse, None)
            .unwrap()
            .unwrap();
        index
            .conn
            .execute_batch(
                "CREATE TRIGGER fail_entries_insert BEFORE INSERT ON entries
                 BEGIN SELECT RAISE(FAIL, 'injected insert failure'); END;",
            )
            .unwrap();
        let target = dir.path().join("entry");

        let err = index
            .upsert_with(b"key", None, &target, || {
                of_securefs::atomic_write(&target, b"new", 0o600)
            })
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::Other);
        assert!(
            !target.exists(),
            "an unacknowledged first write does not remain as an orphan"
        );
        let row_count: i64 = index
            .conn
            .query_row(
                "SELECT COUNT(*) FROM entries WHERE key = ?1",
                rusqlite::params![b"key"],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(row_count, 0);
    }

    /// Commit is a distinct failure point from the row mutation: a
    /// deferred constraint fails only there. The same restore contract
    /// applies after the entry file has already been replaced.
    #[test]
    fn upsert_restores_the_previous_entry_when_the_commit_fails() {
        let dir = tempfile::tempdir().unwrap();
        let parse = |_path: &std::path::Path| Ok(None);
        let mut index = Index::open_with(dir.path(), &parse, None)
            .unwrap()
            .unwrap();
        let target = dir.path().join("entry");
        index
            .upsert_with(b"key", Some(1_000), &target, || {
                of_securefs::atomic_write(&target, b"old", 0o600)
            })
            .unwrap();
        index
            .conn
            .execute_batch(
                "PRAGMA foreign_keys = ON;
                 CREATE TABLE commit_parent (id INTEGER PRIMARY KEY);
                 CREATE TABLE commit_child (
                     id INTEGER PRIMARY KEY,
                     parent_id INTEGER REFERENCES commit_parent(id)
                         DEFERRABLE INITIALLY DEFERRED
                 );
                 CREATE TRIGGER fail_entries_commit AFTER INSERT ON entries
                 BEGIN INSERT INTO commit_child (parent_id) VALUES (1); END;",
            )
            .unwrap();

        let err = index
            .upsert_with(b"key", Some(2_000), &target, || {
                of_securefs::atomic_write(&target, b"new", 0o600)
            })
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::Other);
        assert_eq!(std::fs::read(&target).unwrap(), b"old");
        let indexed_expiry: Option<i64> = index
            .conn
            .query_row(
                "SELECT expires_at_ms FROM entries WHERE key = ?1",
                rusqlite::params![b"key"],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(indexed_expiry, Some(1_000));
        assert!(!dir.path().join(".entry.index-backup").exists());
    }

    /// The delete half of the same contract: a row-delete failure must
    /// not leave a live row pointing at a vanished value file.
    #[test]
    fn remove_restores_the_entry_when_the_row_delete_fails() {
        let dir = tempfile::tempdir().unwrap();
        let parse = |_path: &std::path::Path| Ok(None);
        let mut index = Index::open_with(dir.path(), &parse, None)
            .unwrap()
            .unwrap();
        let target = dir.path().join("entry");
        index
            .upsert_with(b"key", None, &target, || {
                of_securefs::atomic_write(&target, b"value", 0o600)
            })
            .unwrap();
        index
            .conn
            .execute_batch(
                "CREATE TRIGGER fail_entries_delete BEFORE DELETE ON entries
                 BEGIN SELECT RAISE(FAIL, 'injected delete failure'); END;",
            )
            .unwrap();

        let err = index
            .remove_with(b"key", &target, || std::fs::remove_file(&target))
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::Other);
        assert_eq!(
            std::fs::read(&target).unwrap(),
            b"value",
            "the value is restored when its row delete fails"
        );
        let row_count: i64 = index
            .conn
            .query_row(
                "SELECT COUNT(*) FROM entries WHERE key = ?1",
                rusqlite::params![b"key"],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(row_count, 1, "the row survives the failed delete");
        assert!(!dir.path().join(".entry.index-backup").exists());
    }

    #[test]
    fn prefix_upper_bound_is_exact_for_utf8_keys() {
        // Empty prefix has no upper bound.
        assert_eq!(prefix_upper_bound(b""), None);
        // `prefix||0xFF` sits above every key that starts with the
        // prefix and below every key that does not (UTF-8 never emits
        // 0xFF), so the range is exactly the prefix range.
        let upper = prefix_upper_bound(b"ab").unwrap();
        assert_eq!(upper, b"ab\xff".to_vec());
        let prefix: &[u8] = b"ab";
        for key in [&b"ab"[..], b"ab\x00", b"ab/1", b"ab\xf4\x8f\xbf\xbf"] {
            assert!(key >= prefix && key < upper.as_slice(), "{key:?}");
        }
        for key in [&b"aa"[..], b"ac", b"b"] {
            assert!(!(key >= prefix && key < upper.as_slice()), "{key:?}");
        }
    }
}
