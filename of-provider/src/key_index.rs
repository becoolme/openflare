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
//!   or an index deleted by hand) is rebuilt once from the directory
//!   with the backend's scanner and stamped with `user_version`. A build
//!   interrupted by a crash leaves `user_version` below the schema
//!   version, so the next open rebuilds instead of trusting a partial
//!   index. The one rebuild pass may outlast a single request's
//!   deadline; it completes once rather than aborting and repeating on
//!   every retry.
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
use std::collections::BinaryHeap;
use std::ffi::{OsStr, OsString};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::Duration;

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

/// `meta` row holding the orphan-scan cursor: the last entry-file name
/// examined, as raw bytes.
const ORPHAN_CURSOR: &str = "orphan_scan_after";

/// Feeds one indexed row to the sink. Backends pass the key plus their
/// storage expiry (`None` when the backend has none).
pub(crate) type IndexRowSink<'a> = &'a mut dyn FnMut(Vec<u8>, Option<i64>) -> io::Result<()>;

/// Scans a directory and feeds every live entry to the sink. Used only
/// when the index is absent or left incomplete by a crash.
pub(crate) type IndexScanner = dyn Fn(&Path, IndexRowSink<'_>) -> io::Result<()>;

/// Bumped when the table layout changes; older files are rebuilt.
const SCHEMA_VERSION: i64 = 1;

/// A concurrent writer (another provider thread, or a rebuild) may hold
/// the write lock briefly; wait instead of failing the operation.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// Lock wait for best-effort cleanup on a read path (`get` reclaiming an
/// expired entry, `list` dropping a stale row): the operation already
/// has its answer, so it must not stall seconds behind a writer — a
/// failed cleanup is retried by the sweep.
const RECLAIM_BUSY_TIMEOUT: Duration = Duration::from_millis(50);

/// One open directory index.
pub(crate) struct Index {
    conn: Connection,
}

impl Index {
    /// Open an index only when it already exists. `delete` and expiry
    /// reclaim use this: when no index exists, the next `list` builds
    /// one from the entry files instead of paying a full directory scan
    /// on that path.
    pub(crate) fn open_existing(dir: &Path) -> io::Result<Option<Self>> {
        Self::open_inner(dir, true, &|_, _| Ok(()))
    }

    /// Open the index, (re)building it from the directory when it is
    /// absent or a previous build did not finish. `Ok(None)` means the
    /// directory does not exist (an absent namespace or bucket is
    /// empty, not an error).
    pub(crate) fn open_with(dir: &Path, scan: &IndexScanner) -> io::Result<Option<Self>> {
        Self::open_inner(dir, false, scan)
    }

    fn open_inner(
        dir: &Path,
        existing_only: bool,
        scan: &IndexScanner,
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
        conn.busy_timeout(BUSY_TIMEOUT).map_err(sqlite_io)?;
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
             -- Bookkeeping for derived passes (the orphan-file sweep
             -- cursor). Adding rows here never invalidates `entries`,
             -- so it needs no schema bump.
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
            build(&mut conn, dir, scan)?;
        }
        Ok(Some(Self { conn }))
    }

    /// Write the entry file and its index row atomically with respect to
    /// other writers: `write_file` runs while this transaction holds the
    /// namespace write lock, so a failed write leaves the previous row
    /// (and file) in place.
    pub(crate) fn upsert_with<F>(
        &mut self,
        key: &[u8],
        expires_at_ms: Option<i64>,
        write_file: F,
    ) -> io::Result<()>
    where
        F: FnOnce() -> io::Result<()>,
    {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_io)?;
        write_file()?;
        tx.execute(
            "INSERT OR REPLACE INTO entries (key, expires_at_ms) VALUES (?1, ?2)",
            params![key, expires_at_ms],
        )
        .map_err(sqlite_io)?;
        tx.commit().map_err(sqlite_io)
    }

    /// Unlink the entry file and drop its row under the namespace write
    /// lock. `delete` must serialize with `put` exactly like the sweep
    /// does: an unlink outside the lock can land before a concurrent
    /// put's write while the row delete lands after its commit, leaving
    /// a live entry file with no index row — readable by `get` but
    /// missing from every `list`, and never re-added because the index
    /// is only rebuilt when absent.
    pub(crate) fn remove_with<F>(&mut self, key: &[u8], unlink: F) -> io::Result<()>
    where
        F: FnOnce() -> io::Result<()>,
    {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_io)?;
        unlink()?;
        tx.execute("DELETE FROM entries WHERE key = ?1", params![key])
            .map_err(sqlite_io)?;
        tx.commit().map_err(sqlite_io)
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
    /// examined. The scan resumes after the last name it examined
    /// (cursor kept in the index) and wraps to the start after the last
    /// file, so a namespace with many files is covered over several
    /// passes instead of rescanning headers from the start each time.
    /// Everything runs inside one `BEGIN IMMEDIATE` transaction: a put
    /// writes its file and row under the same lock, so a file seen
    /// without a row really is an orphan rather than a put in flight.
    pub(crate) fn sweep_orphans<F>(
        &mut self,
        dir: &Path,
        limit: usize,
        key_of: F,
    ) -> io::Result<u64>
    where
        F: Fn(&Path) -> io::Result<Option<Vec<u8>>>,
    {
        if limit == 0 {
            return Ok(0);
        }
        let cursor = meta_get(&self.conn, ORPHAN_CURSOR)?;
        let mut names: BinaryHeap<OsString> = BinaryHeap::new();
        let mut more_after = false;
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let name = entry.file_name();
            if !is_entry_file_name(&name) {
                continue;
            }
            if cursor
                .as_deref()
                .is_some_and(|c| name.as_os_str().as_bytes() <= c)
            {
                continue;
            }
            names.push(name);
            if names.len() > limit {
                // Keep the smallest `limit` names: covered in key order
                // across passes without holding the whole directory.
                names.pop();
                more_after = true;
            }
        }
        let mut batch: Vec<OsString> = names.into_vec();
        if batch.is_empty() && cursor.is_none() {
            // A namespace whose scan already wrapped and holds no entry
            // files: nothing to examine, no reason to take the lock.
            return Ok(0);
        }
        batch.sort_unstable();
        let next: Option<Vec<u8>> = if more_after {
            batch
                .last()
                .map(|name| name.as_os_str().as_bytes().to_vec())
        } else {
            None
        };
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_io)?;
        meta_set(&tx, ORPHAN_CURSOR, next.as_deref())?;
        let mut removed = 0u64;
        for name in &batch {
            let path = dir.join(name);
            if let Some(key) = key_of(&path)? {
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
                Ok(()) => removed += 1,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        tx.commit().map_err(sqlite_io)?;
        Ok(removed)
    }
}

fn meta_get(conn: &Connection, name: &str) -> io::Result<Option<Vec<u8>>> {
    conn.query_row(
        "SELECT value FROM meta WHERE name = ?1",
        params![name],
        |row| row.get(0),
    )
    .optional()
    .map_err(sqlite_io)
}

fn meta_set(conn: &Connection, name: &str, value: Option<&[u8]>) -> io::Result<()> {
    match value {
        Some(value) => conn
            .execute(
                "INSERT OR REPLACE INTO meta (name, value) VALUES (?1, ?2)",
                params![name, value],
            )
            .map(|_| ())
            .map_err(sqlite_io),
        None => conn
            .execute("DELETE FROM meta WHERE name = ?1", params![name])
            .map(|_| ())
            .map_err(sqlite_io),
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

/// Full rebuild from the directory. Runs inside one IMMEDIATE
/// transaction: either every entry file is indexed and `user_version` is
/// stamped, or the transaction rolls back and the next open retries.
fn build(conn: &mut Connection, dir: &Path, scan: &IndexScanner) -> io::Result<()> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(sqlite_io)?;
    let version: i64 = tx
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(sqlite_io)?;
    check_schema(version)?;
    if version < SCHEMA_VERSION {
        tx.execute("DELETE FROM entries", []).map_err(sqlite_io)?;
        {
            let mut insert = tx
                .prepare("INSERT OR REPLACE INTO entries (key, expires_at_ms) VALUES (?1, ?2)")
                .map_err(sqlite_io)?;
            scan(dir, &mut |key, expires_at_ms| {
                insert
                    .execute(params![key, expires_at_ms])
                    .map_err(sqlite_io)?;
                Ok(())
            })?;
        }
        tx.pragma_update(None, "user_version", SCHEMA_VERSION)
            .map_err(sqlite_io)?;
    }
    tx.commit().map_err(sqlite_io)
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
    io::Error::other(e)
}

#[cfg(test)]
mod tests {
    use super::prefix_upper_bound;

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
