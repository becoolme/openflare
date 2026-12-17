//! Filesystem [`KvProvider`] — the standalone-mode backend (T17).
//!
//! Layout: `<root>/<enc(tenant)>/<enc(namespace)>/<sha256(key)>`
//! where `enc` is `of_securefs::segment_encode` and the filename is a
//! raw sha256 — path traversal is impossible by construction, and
//! tenant/namespace isolation is a directory boundary.
//!
//! Entry file: `[u32 LE header_len][header JSON][value bytes]`
//! `{key_b64, metadata_b64?, expiresAtMs?}` — written via
//! `of_securefs::atomic_write` (0600). List reads headers only and
//! applies the SAME keyset ordering as `MemoryKvProvider`.
//!
//! Each namespace also holds an ordered key index (`.index`, see
//! [`crate::key_index`]) so `list` seeks to `prefix`/`after` instead of
//! reading every entry header per page. The index is derived from the
//! entry files and rebuilt when absent, so a namespace written by an
//! older release keeps working.
//!
//! Expired entries are removed opportunistically by `get` and `list`
//! and by a bounded background sweep (`sweep_expired`), which is also
//! how a namespace that only ever received TTL writes stops growing on
//! disk. The sweep additionally removes entry files that no index row
//! names (a put whose row commit failed leaves one), which expired
//! reclamation alone can never reach: it walks index rows.
//!
//! All entry-file and index IO runs on the blocking threadpool
//! (`spawn_blocking`); nothing here blocks a tokio worker.

use crate::context::BindingContext;
use crate::error::ProviderError;
use crate::limits::{KV_MAX_KEY_BYTES, KV_MAX_LIST_LIMIT, KV_MAX_VALUE_BYTES};
use async_trait::async_trait;
use std::io::{Read, Seek};
use std::path::{Path, PathBuf};

use super::{KvEntry, KvListPage, KvListRow, KvProvider, KvPutOptions};
use crate::key_index::{Index, IndexEntryParser, OrphanScan};

const MAX_HEADER_BYTES: u64 = 64 * 1024;

/// Maximum number of orphan scans whose directory streams are retained
/// between sweep passes. Each retained scan holds one open directory
/// descriptor, so without a bound a host with many large namespaces
/// could approach the process `nofile` limit and start failing
/// unrelated puts and gets with `EMFILE`. A scan that cannot be retained
/// is dropped when its batch ends and restarted from the beginning on a
/// later pass, which is safe because the scan is only a reclamation hint
/// (see [`crate::key_index::OrphanScan`]).
const MAX_RETAINED_ORPHAN_SCANS: usize = 32;

/// One index range-scan chunk. A page needs at most `limit + 1` live
/// rows and stale rows are rare, so this bounds the SQL work per step
/// while keeping the usual single-page case to one query.
const LIST_CHUNK: usize = 128;
/// Maximum index rows one list may inspect. This mirrors the kvrocks
/// bound: a long run of vanished or expired entries cannot keep one
/// blocking thread scanning and cleaning past its caller's budget.
const LIST_MAX_EXAMINED: usize = LIST_CHUNK * 32;

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

fn ns_dir(root: &std::path::Path, ctx: &BindingContext) -> PathBuf {
    match ctx.resource() {
        crate::context::BindingResource::KvNamespace { id } => {
            ns_dir_for(root, ctx.tenant_id(), id)
        }
        _ => unreachable!("KvProvider invoked with non-KV resource"),
    }
}

/// `<root>/<seg(t)>/<seg(ns)>` — the same boundary the binding-scoped
/// path derives (segment_encode keeps `..`/separators out).
fn ns_dir_for(root: &std::path::Path, tenant_id: &str, namespace_id: &str) -> PathBuf {
    root.join(of_securefs::segment_encode(tenant_id))
        .join(of_securefs::segment_encode(namespace_id))
}

fn entry_path(dir: &std::path::Path, key: &[u8]) -> PathBuf {
    use sha2::Digest;
    dir.join(hex::encode(sha2::Sha256::digest(key)))
}

fn write_entry_for(path: &std::path::Path, key: &[u8], entry: &KvEntry) -> std::io::Result<()> {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD;
    let header = serde_json::json!({
        "key": b64.encode(key),
        "metadata": entry.metadata_json.as_ref().map(|m| b64.encode(m)),
        "expiresAtMs": entry.expires_at_ms,
    });
    let hb = serde_json::to_vec(&header).unwrap_or_default();
    let mut out = Vec::with_capacity(4 + hb.len() + entry.value.len());
    out.extend_from_slice(&(hb.len() as u32).to_le_bytes());
    out.extend_from_slice(&hb);
    out.extend_from_slice(&entry.value);
    of_securefs::atomic_write(path, &out, 0o600)
}

/// Read the entry header only, leaving `f` positioned at the value.
fn read_header(f: &mut std::fs::File) -> std::io::Result<(Vec<u8>, Option<Vec<u8>>, Option<i64>)> {
    let mut len_buf = [0u8; 4];
    f.read_exact(&mut len_buf)?;
    let header_len = u32::from_le_bytes(len_buf) as u64;
    if header_len > MAX_HEADER_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "header",
        ));
    }
    let mut hb = vec![0u8; header_len as usize];
    f.read_exact(&mut hb)?;
    let header: serde_json::Value = serde_json::from_slice(&hb)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD;
    let key = b64
        .decode(header["key"].as_str().unwrap_or_default())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let metadata = header["metadata"]
        .as_str()
        .map(|m| b64.decode(m))
        .transpose()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let expires = header["expiresAtMs"].as_i64();
    Ok((key, metadata, expires))
}

/// Read the entry header + value; `body=false` reads the header only
/// (list/head paths never pull value bytes).
fn read_entry(
    path: &std::path::Path,
    body: bool,
) -> std::io::Result<Option<(Vec<u8>, Option<Vec<u8>>, Option<i64>, Option<Vec<u8>>)>> {
    let mut f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let (key, metadata, expires) = read_header(&mut f)?;
    let value = if body {
        let mut v = Vec::new();
        // Cap: a corrupt/oversized entry fails closed rather than
        // blowing memory.
        f.take((KV_MAX_VALUE_BYTES + 1) as u64)
            .read_to_end(&mut v)?;
        if v.len() > KV_MAX_VALUE_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "entry value exceeds the KV size cap",
            ));
        }
        Some(v)
    } else {
        None
    };
    Ok(Some((key, metadata, expires, value)))
}

/// Key + expiry from an entry header — the index rebuild path (no
/// value bytes, no metadata).
pub(crate) fn read_entry_key_expiry(
    path: &std::path::Path,
) -> std::io::Result<Option<(Vec<u8>, Option<i64>)>> {
    Ok(read_entry(path, false)?.map(|(key, _, expires, _)| (key, expires)))
}

/// Parse one entry header for the shared key index during a rebuild.
/// A corrupt entry file must not make the whole namespace unindexable
/// (and with it every `put` and `list`): it stays unreadable to `get`
/// as before and is simply not listed. Other IO errors abort the build
/// so the next open resumes it.
fn parse_index_entry(path: &Path) -> std::io::Result<Option<(Vec<u8>, Option<i64>)>> {
    match read_entry_key_expiry(path) {
        Ok(row) => Ok(row),
        Err(e) if crate::key_index::is_corrupt_entry(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

fn open_index(
    dir: &Path,
    deadline: Option<tokio::time::Instant>,
) -> std::io::Result<Option<Index>> {
    let parse: &IndexEntryParser = &parse_index_entry;
    Index::open_with(dir, parse, deadline)
}

fn index_error(e: std::io::Error) -> ProviderError {
    if matches!(
        e.kind(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
    ) {
        ProviderError::KvBusy
    } else {
        ProviderError::KvUnavailable
    }
}

/// RV-R8 #4: open an entry for the `get_many` two-phase read — parses
/// the header and returns the file (positioned at the value) plus the
/// DECLARED value length, so the aggregate budget can trip before a
/// single value byte is read.
fn open_entry_head(
    path: &std::path::Path,
) -> std::io::Result<Option<(std::fs::File, Vec<u8>, Option<Vec<u8>>, Option<i64>, u64)>> {
    let mut f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let (key, metadata, expires) = read_header(&mut f)?;
    let declared = f.metadata()?.len().saturating_sub(f.stream_position()?);
    Ok(Some((f, key, metadata, expires, declared)))
}

/// Per-namespace in-process writer/purge gate (issue #593): the
/// fs KV backend had no gate at all, so a namespace purge could
/// report complete while a concurrent `put` recreated the
/// namespace directory. Writers register before their first
/// filesystem write under the namespace directory and hold the
/// registration until the write commits; a purge claims the gate,
/// waits for registrations to drain, then deletes. Layered under
/// the cross-process flock + generation guard in
/// [`crate::purge`], which fences writers in the provider process
/// from a purge running in the cell-controller process (and vice
/// versa): flock merges per process on macOS/BSD, so neither layer
/// alone covers both same-process and cross-process racing.
#[derive(Debug)]
struct NsWriteGate {
    state: std::sync::Mutex<NsGateState>,
    drained: std::sync::Condvar,
}

#[derive(Debug)]
struct NsGateState {
    active_writers: usize,
    purging: bool,
}

impl NsWriteGate {
    fn new() -> Self {
        Self {
            state: std::sync::Mutex::new(NsGateState {
                active_writers: 0,
                purging: false,
            }),
            drained: std::sync::Condvar::new(),
        }
    }
}

/// One registered namespace writer. Holds no lock while alive —
/// only the registration — so it can move into the write's
/// `spawn_blocking` closure without blocking the purge drain.
struct NsWriteGuard {
    gate: std::sync::Arc<NsWriteGate>,
}

impl Drop for NsWriteGuard {
    fn drop(&mut self) {
        let mut state = self.gate.state.lock().unwrap_or_else(|e| e.into_inner());
        state.active_writers = state.active_writers.saturating_sub(1);
        if state.active_writers == 0 {
            self.gate.drained.notify_all();
        }
    }
}

/// How long a bounded purge pass waits for in-flight writers
/// (in-process drain, then the cross-process exclusive flock)
/// before reporting incomplete. A `put` is one entry write plus
/// one index transaction, so writers that are merely busy drain
/// far inside this budget; a later pass retries after a timeout.
const PURGE_WRITER_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// Local-filesystem KV backend (standalone mode).
#[derive(Debug)]
pub struct FsKvProvider {
    root: PathBuf,
    /// Resumable orphan scans by namespace directory. States are kept
    /// only while a large directory scan is mid-cycle; completed and
    /// deleted namespaces are dropped by `sweep_expired`. The map holds
    /// at most `max_retained_orphan_scans` entries, each with one open
    /// directory stream.
    orphan_scans: std::sync::Mutex<std::collections::HashMap<PathBuf, OrphanScan>>,
    /// Bound on retained orphan scans (see
    /// [`MAX_RETAINED_ORPHAN_SCANS`]); a field rather than a literal at
    /// the use site so tests can exercise the bound with few namespaces.
    max_retained_orphan_scans: usize,
    /// Per-namespace writer/purge gates (issue #593), keyed by
    /// namespace directory. Entries are dropped by
    /// `purge_namespace` once idle so the map does not grow per
    /// namespace ever seen.
    ns_gates: std::sync::Mutex<std::collections::HashMap<PathBuf, std::sync::Arc<NsWriteGate>>>,
}

impl FsKvProvider {
    /// `root` must be `0700` — created if absent (service-owned dir).
    pub fn new(root: PathBuf) -> std::io::Result<Self> {
        of_securefs::ensure_secure_dir(&root)?;
        Ok(Self {
            root,
            orphan_scans: std::sync::Mutex::new(std::collections::HashMap::new()),
            max_retained_orphan_scans: MAX_RETAINED_ORPHAN_SCANS,
            ns_gates: std::sync::Mutex::new(std::collections::HashMap::new()),
        })
    }

    fn ns_gate(&self, dir: &Path) -> std::sync::Arc<NsWriteGate> {
        let mut map = self.ns_gates.lock().unwrap_or_else(|e| e.into_inner());
        map.entry(dir.to_path_buf())
            .or_insert_with(|| std::sync::Arc::new(NsWriteGate::new()))
            .clone()
    }

    /// Register one writer for `dir` — call before the first
    /// filesystem write under the namespace directory. Refused
    /// with `KvBusy` while a purge pass owns the namespace.
    fn begin_ns_write(&self, dir: &Path) -> Result<NsWriteGuard, ProviderError> {
        let gate = self.ns_gate(dir);
        let mut state = gate.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.purging {
            return Err(ProviderError::KvBusy);
        }
        state.active_writers = state.active_writers.saturating_add(1);
        drop(state);
        Ok(NsWriteGuard { gate })
    }

    /// Drop the namespace-gate map entry iff it is idle (same
    /// discipline as the R2 bucket gates): removing an idle entry
    /// can never split mutual exclusion, because a later writer
    /// re-creates a fresh gate and no holder exists in between.
    fn drop_ns_gate_if_idle(&self, dir: &Path) {
        let mut map = self.ns_gates.lock().unwrap_or_else(|e| e.into_inner());
        let Some(gate) = map.get(dir) else {
            return;
        };
        if std::sync::Arc::strong_count(gate) != 1 {
            return;
        }
        let state = gate.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.active_writers == 0 && !state.purging {
            drop(state);
            map.remove(dir);
        }
    }
}

fn live(expires: Option<i64>, now: i64) -> bool {
    expires.is_none_or(|e| e > now)
}

/// Run one blocking backend operation off the tokio worker.
async fn blocking<T, F>(f: F) -> Result<T, ProviderError>
where
    F: FnOnce() -> Result<T, ProviderError> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| ProviderError::KvUnavailable)?
}

#[async_trait]
impl KvProvider for FsKvProvider {
    async fn get(
        &self,
        ctx: &BindingContext,
        key: &[u8],
    ) -> Result<Option<KvEntry>, ProviderError> {
        let dir = ns_dir(&self.root, ctx);
        let key = key.to_vec();
        blocking(move || get_blocking(&dir, &key)).await
    }

    async fn get_many(
        &self,
        ctx: &BindingContext,
        keys: &[Vec<u8>],
    ) -> Result<Vec<Option<KvEntry>>, ProviderError> {
        let dir = ns_dir(&self.root, ctx);
        let keys = keys.to_vec();
        blocking(move || get_many_blocking(&dir, &keys)).await
    }

    async fn put(
        &self,
        ctx: &BindingContext,
        key: &[u8],
        value: &[u8],
        options: &KvPutOptions,
    ) -> Result<(), ProviderError> {
        let deadline = ctx.deadline();
        if deadline <= tokio::time::Instant::now() {
            return Err(ProviderError::KvBusy);
        }
        let dir = ns_dir(&self.root, ctx);
        // Issue #593: register before the directory is (re)created —
        // a purge that starts after this waits for this put to
        // drain; a put arriving during a purge is refused here.
        let write_guard = self.begin_ns_write(&dir)?;
        let key = key.to_vec();
        let value = value.to_vec();
        let options = options.clone();
        blocking(move || {
            let _write_guard = write_guard;
            put_blocking(&dir, &key, &value, &options, Some(deadline))
        })
        .await
    }

    async fn delete(&self, ctx: &BindingContext, key: &[u8]) -> Result<(), ProviderError> {
        let dir = ns_dir(&self.root, ctx);
        let snapshot =
            crate::purge::snapshot_purge_generation(&crate::purge::purge_lock_paths(&dir))
                .map_err(|_| ProviderError::KvUnavailable)?;
        let key = key.to_vec();
        blocking(move || delete_blocking(&dir, &key, snapshot)).await
    }

    async fn list(
        &self,
        ctx: &BindingContext,
        prefix: &str,
        after: Option<&[u8]>,
        limit: u16,
    ) -> Result<KvListPage, ProviderError> {
        let dir = ns_dir(&self.root, ctx);
        let prefix = prefix.as_bytes().to_vec();
        let after = after.map(<[u8]>::to_vec);
        let deadline = ctx.deadline();
        if deadline <= tokio::time::Instant::now() {
            return Err(ProviderError::KvBusy);
        }
        blocking(move || list_blocking(&dir, &prefix, after.as_deref(), limit, deadline)).await
    }
}

fn get_blocking(dir: &Path, key: &[u8]) -> Result<Option<KvEntry>, ProviderError> {
    let path = entry_path(dir, key);
    let Some((_k, metadata, expires, value)) =
        read_entry(&path, true).map_err(|_| ProviderError::KvUnavailable)?
    else {
        return Ok(None);
    };
    let now = now_ms();
    if !live(expires, now) {
        discard_expired(dir, key, now);
        return Ok(None);
    }
    Ok(Some(KvEntry {
        value: value.unwrap_or_default(),
        metadata_json: metadata,
        expires_at_ms: expires,
    }))
}

fn get_many_blocking(dir: &Path, keys: &[Vec<u8>]) -> Result<Vec<Option<KvEntry>>, ProviderError> {
    let now = now_ms();
    let mut aggregate = 0usize;
    let mut entries = Vec::with_capacity(keys.len());
    for key in keys {
        // RV-R8 #4: header + declared size first — an over-budget
        // entry aborts on its header alone, before its value bytes
        // are read from the same open handle.
        let Some((f, _k, metadata, expires, declared)) =
            open_entry_head(&entry_path(dir, key)).map_err(|_| ProviderError::KvUnavailable)?
        else {
            entries.push(None);
            continue;
        };
        if !live(expires, now) {
            discard_expired(dir, key, now);
            entries.push(None);
            continue;
        }
        let meta_len = metadata.as_ref().map_or(0, Vec::len);
        aggregate = super::multi_get_budget_add(aggregate, declared as usize, meta_len)?;
        // Value read is bounded by the charge: take(declared+1)
        // can never pull more than the accounted size — a file
        // rewritten mid-read fails closed instead of slipping past
        // the budget.
        let mut value = Vec::new();
        f.take(declared + 1)
            .read_to_end(&mut value)
            .map_err(|_| ProviderError::KvUnavailable)?;
        if value.len() as u64 != declared {
            return Err(ProviderError::KvUnavailable);
        }
        entries.push(Some(KvEntry {
            value,
            metadata_json: metadata,
            expires_at_ms: expires,
        }));
    }
    Ok(entries)
}

fn put_blocking(
    dir: &Path,
    key: &[u8],
    value: &[u8],
    options: &KvPutOptions,
    deadline: Option<tokio::time::Instant>,
) -> Result<(), ProviderError> {
    if value.len() > KV_MAX_VALUE_BYTES {
        return Err(ProviderError::KvValueTooLarge);
    }
    if deadline.is_some_and(|deadline| deadline <= tokio::time::Instant::now()) {
        return Err(ProviderError::KvBusy);
    }
    // Issue #593: cross-process writer registration. A purge in
    // another process (the cell-controller) holds the exclusive
    // flock while it deletes; this put takes the shared flock for
    // the whole write and refuses — before recreating the
    // namespace directory — when a purge owns the namespace or
    // completed since the generation snapshot.
    let lock_paths = crate::purge::purge_lock_paths(dir);
    let snapshot = crate::purge::snapshot_purge_generation(&lock_paths)
        .map_err(|_| ProviderError::KvUnavailable)?;
    let _fs_guard =
        crate::purge::acquire_shared_purge_guard(&lock_paths, snapshot).map_err(|e| match e {
            crate::purge::PurgeLockError::Blocked => ProviderError::KvBusy,
            crate::purge::PurgeLockError::Io => ProviderError::KvUnavailable,
        })?;
    of_securefs::ensure_secure_dir(dir).map_err(|_| ProviderError::KvUnavailable)?;
    let path = entry_path(dir, key);
    let entry = KvEntry {
        value: value.to_vec(),
        metadata_json: options.metadata_json.clone(),
        expires_at_ms: options.expires_at_ms,
    };
    // The file write and the index row update share the index write
    // lock, so the expiry sweep (which re-checks the file under the same
    // lock before unlinking) can never delete a value this put just
    // wrote. The index is created here when absent, so every namespace
    // that took a write is indexed from then on.
    let mut index = open_index(dir, deadline)
        .map_err(index_error)?
        .ok_or(ProviderError::KvUnavailable)?;
    index
        .upsert_with(key, entry.expires_at_ms, &path, || {
            write_entry_for(&path, key, &entry)
        })
        .map_err(|_| ProviderError::KvUnavailable)
}

fn delete_blocking(dir: &Path, key: &[u8], snapshot: u64) -> Result<(), ProviderError> {
    // Issue #593: hold the shared cross-process flock across the
    // delete when the namespace directory exists, re-checking the
    // generation snapshotted at the caller's entry. A stale delete
    // descheduled across a completed purge is refused instead of
    // unlinking a fresh incarnation's entry; an absent directory
    // needs no guard (every unlink below is a no-op there).
    let _fs_guard = if dir.is_dir() {
        let lock_paths = crate::purge::purge_lock_paths(dir);
        Some(
            crate::purge::acquire_shared_purge_guard(&lock_paths, snapshot).map_err(
                |e| match e {
                    crate::purge::PurgeLockError::Blocked => ProviderError::KvBusy,
                    crate::purge::PurgeLockError::Io => ProviderError::KvUnavailable,
                },
            )?,
        )
    } else {
        None
    };
    let path = entry_path(dir, key);
    let unlink = || match std::fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    };
    // With an index, the unlink and the row delete share its write lock
    // (see `Index::remove_with`) so a concurrent put of the same key is
    // either fully before or fully after this delete. Without one there
    // is no row to keep consistent: the first index build scans files.
    match Index::open_existing(dir) {
        Ok(Some(mut index)) => index.remove_with(key, &path, unlink),
        Ok(None) => unlink(),
        Err(e) => Err(e),
    }
    .map_err(|_| ProviderError::KvUnavailable)
}

fn list_blocking(
    dir: &Path,
    prefix: &[u8],
    after: Option<&[u8]>,
    limit: u16,
    deadline: tokio::time::Instant,
) -> Result<KvListPage, ProviderError> {
    list_blocking_with_scan_cap(dir, prefix, after, limit, deadline, LIST_MAX_EXAMINED)
}

fn list_blocking_with_scan_cap(
    dir: &Path,
    prefix: &[u8],
    after: Option<&[u8]>,
    limit: u16,
    deadline: tokio::time::Instant,
    scan_cap: usize,
) -> Result<KvListPage, ProviderError> {
    if limit == 0 || limit > KV_MAX_LIST_LIMIT {
        return Err(ProviderError::KvInvalidOptions);
    }
    if prefix.len() > KV_MAX_KEY_BYTES {
        return Err(ProviderError::KvKeyTooLarge);
    }
    if let Some(after) = after {
        if after.len() > KV_MAX_KEY_BYTES || std::str::from_utf8(after).is_err() {
            return Err(ProviderError::KvCursorInvalid);
        }
    }
    if deadline <= tokio::time::Instant::now() {
        return Err(ProviderError::KvBusy);
    }
    let now = now_ms();
    let wanted = usize::from(limit) + 1;
    let Some(mut index) = open_index(dir, Some(deadline)).map_err(index_error)? else {
        // No namespace directory yet: an empty page is complete.
        return Ok(KvListPage {
            rows: Vec::new(),
            complete: true,
        });
    };
    let mut rows: Vec<KvListRow> = Vec::with_capacity(wanted);
    let mut cursor: Option<Vec<u8>> = after.map(<[u8]>::to_vec);
    // Index rows whose entry file is gone or already expired. They are
    // hidden immediately and dropped from the index after the scan
    // (bounded: only rows this page looked at).
    let mut dead: Vec<Vec<u8>> = Vec::new();
    let mut examined = 0usize;
    let mut scan_budget_exhausted = false;
    loop {
        if examined >= scan_cap {
            scan_budget_exhausted = true;
            break;
        }
        let chunk = index
            .range_keys(prefix, cursor.as_deref(), now, LIST_CHUNK)
            .map_err(|_| ProviderError::KvUnavailable)?;
        let exhausted = chunk.len() < LIST_CHUNK;
        for (key, _indexed_expiry) in chunk {
            if examined >= scan_cap {
                scan_budget_exhausted = true;
                break;
            }
            examined += 1;
            cursor = Some(key.clone());
            // The entry file is the source of truth for metadata and
            // expiry; at most `limit + 1` headers are read per page.
            match read_entry(&entry_path(dir, &key), false) {
                Ok(Some((_k, metadata, expires, _))) if live(expires, now) => {
                    rows.push(KvListRow {
                        key,
                        metadata_json: metadata,
                        expires_at_ms: expires,
                    });
                    if rows.len() >= wanted {
                        break;
                    }
                }
                // Expired or vanished under an index row that claimed it
                // was live: hide it and collect the stale row. The
                // cleanup re-reads the entry file under the index write
                // lock (see `drop_stale_rows`), so a row a concurrent
                // put rewrote since this read is left alone.
                Ok(Some(_)) | Ok(None) => dead.push(key),
                Err(_) => return Err(ProviderError::KvUnavailable),
            }
            if deadline <= tokio::time::Instant::now() {
                return Err(ProviderError::KvBusy);
            }
        }
        if scan_budget_exhausted || rows.len() >= wanted || exhausted {
            break;
        }
    }
    // Dropping stale rows is best-effort: a short lock wait keeps a
    // served page from stalling behind a writer, and the next scan
    // retries whatever could not be dropped. The caller's deadline also
    // bounds cleanup, not just the scan that discovered the rows.
    drop_stale_rows(&mut index, dir, dead, now_ms(), deadline);
    if scan_budget_exhausted {
        // Served rows are still a valid keyset page, but there may be
        // more live rows beyond the examined budget. With no live row
        // there is no cursor a caller could resume from, so fail closed
        // as retryable while the cleanup above drains the dead run.
        if rows.is_empty() {
            return Err(ProviderError::KvBusy);
        }
        rows.truncate(usize::from(limit));
        return Ok(KvListPage {
            rows,
            complete: false,
        });
    }
    let complete = rows.len() <= usize::from(limit);
    rows.truncate(usize::from(limit));
    Ok(KvListPage { rows, complete })
}

/// Drop index rows `list` found stale (entry file missing or expired).
///
/// Each row is dropped by [`Index::remove_if_stale`], which re-reads the
/// entry file while holding the namespace write lock: a concurrent
/// `put` that rewrote the key after the scan (same key, same expiry --
/// for a persistent key always `None`) keeps its fresh row instead of
/// losing it to a cleanup that only matched on key and expiry, and a
/// `put` that starts during the cleanup waits for the lock. Best-effort:
/// a row that cannot be dropped now is hidden again and retried by the
/// next scan.
fn drop_stale_rows(
    index: &mut Index,
    dir: &Path,
    dead: Vec<Vec<u8>>,
    now: i64,
    deadline: tokio::time::Instant,
) {
    for key in dead {
        if deadline <= tokio::time::Instant::now() {
            return;
        }
        let _ = index.remove_if_stale(&key, || reclaim_if_missing_or_expired(dir, &key, now));
    }
}

/// Reclaim one entry the scan proved stale, reporting whether its index
/// row may be dropped. Callers hold the namespace index write lock (via
/// [`Index::remove_if_stale`]), so the re-read and the unlink are
/// serialized with `put`/`delete`.
fn reclaim_if_missing_or_expired(dir: &Path, key: &[u8], now: i64) -> std::io::Result<bool> {
    let path = entry_path(dir, key);
    match read_entry(&path, false) {
        // Still missing (or removed between the read and the unlink):
        // the row is a phantom.
        Ok(None) => Ok(true),
        Ok(Some((_k, _metadata, expires, _))) if !live(expires, now) => {
            match std::fs::remove_file(&path) {
                Ok(()) => Ok(true),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
                Err(e) => Err(e),
            }
        }
        // Rewritten live since the row was read: keep the row.
        Ok(Some(_)) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Opportunistic reclaim of one expired entry. Best-effort: a failed
/// unlink or row delete is retried by the sweep and must never turn a
/// read that found an expired entry into an error.
///
/// Only runs when the index exists — the index write lock is what
/// excludes a concurrent put from replacing the file between the
/// expiry re-check and the unlink. Without an index the entry is left
/// for the sweep.
fn discard_expired(dir: &Path, key: &[u8], now: i64) {
    let Ok(Some(mut index)) = Index::open_existing(dir) else {
        return;
    };
    let _ = index.expire_one(key, now, || unlink_if_expired(dir, key, now));
}

/// Remove the entry file if its header still says expired. Callers hold
/// the namespace index write lock, so a put cannot be between its
/// rename and its row update.
fn unlink_if_expired(dir: &Path, key: &[u8], now: i64) -> std::io::Result<bool> {
    let path = entry_path(dir, key);
    match read_entry(&path, false) {
        Ok(Some((_k, _metadata, expires, _))) if !live(expires, now) => {
            match std::fs::remove_file(&path) {
                Ok(()) => Ok(true),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
                Err(e) => Err(e),
            }
        }
        // Rewritten live since the index row was read, or already gone.
        Ok(_) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Key stored in one entry file for the orphan sweep. `None` means the
/// header is unreadable: `get` cannot read that file either, so it is
/// just as unreclaimable as a file no row names.
fn orphan_entry_key(path: &Path) -> std::io::Result<Option<Vec<u8>>> {
    let mut f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    // Count only files that were actually opened. A vanished candidate
    // is directory-scan fallout, not a header read.
    crate::metrics::registry().inc("of_provider_kv_orphan_scan_headers_read_total", &[], 1.0);
    match read_header(&mut f) {
        Ok((key, _metadata, _expires)) => Ok(Some(key)),
        Err(e) if crate::key_index::is_corrupt_entry(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

/// One namespace's sweep pass: expired entries plus entry files the
/// index does not name.
struct NamespaceSweep {
    expired: u64,
    orphans: u64,
}

fn sweep_namespace(
    dir: &Path,
    max_entries: usize,
    orphan_scan: &mut OrphanScan,
) -> std::io::Result<NamespaceSweep> {
    if max_entries == 0 {
        return Ok(NamespaceSweep {
            expired: 0,
            orphans: 0,
        });
    }
    let Some(mut index) = open_index(dir, None)? else {
        return Ok(NamespaceSweep {
            expired: 0,
            orphans: 0,
        });
    };
    let now = now_ms();
    let expired = index.sweep_expired(now, max_entries, |key| unlink_if_expired(dir, key, now))?;

    let orphan_started = std::time::Instant::now();
    let mut orphan_report = crate::key_index::OrphanSweepReport::default();
    let orphan_result = index.sweep_orphans(
        dir,
        max_entries,
        orphan_entry_key,
        orphan_scan,
        &mut orphan_report,
    );
    let orphan_elapsed = orphan_started.elapsed();
    crate::metrics::registry().observe(
        "of_provider_kv_orphan_sweep_duration_ms",
        &[],
        orphan_elapsed.as_secs_f64() * 1_000.0,
    );
    if orphan_report.dir_entries > 0 {
        crate::metrics::registry().inc(
            "of_provider_kv_orphan_scan_entries_enumerated_total",
            &[],
            orphan_report.dir_entries as f64,
        );
    }
    if let Some(cycle) = orphan_report.cycle_elapsed {
        crate::metrics::registry().observe(
            "of_provider_kv_orphan_scan_cursor_wrap_seconds",
            &[],
            cycle.as_secs_f64(),
        );
        crate::metrics::registry().set(
            "of_provider_kv_orphan_scan_last_cursor_wrap_time_seconds",
            &[],
            chrono::Utc::now().timestamp() as f64,
        );
    }
    orphan_result?;
    Ok(NamespaceSweep {
        expired,
        orphans: orphan_report.removed,
    })
}

/// Outcome of one [`FsKvProvider::sweep_expired`] pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KvSweepReport {
    /// Namespace directories visited.
    pub namespaces: u64,
    /// Expired entry files removed (and their index rows dropped).
    pub entries: u64,
    /// Entry files removed because no index row named them.
    pub orphans: u64,
    /// Namespaces (or tenant directories) whose pass failed. One
    /// failing namespace never stops the rest; it is retried next pass.
    pub failed: u64,
}

impl FsKvProvider {
    /// Sweep one namespace, retaining its orphan scan only under the
    /// retained-stream bound.
    ///
    /// A scan already retained keeps its slot until its cycle completes
    /// or its namespace disappears; it is never evicted to admit a new
    /// namespace. Evicting the least-recently-used retained scan during
    /// this sequential full sweep would livelock: namespaces are visited
    /// in the same order every pass, so a pass with more large namespaces
    /// than slots would evict each early scan before its second batch and
    /// no cycle would ever finish. Instead a new scan runs with a
    /// transient stream (so a namespace small enough to finish in one
    /// batch still drains) and is retained only if a slot is free when
    /// its batch ends. A slot freed earlier in the same pass by a
    /// completing cycle is therefore reused by a later namespace in that
    /// pass, and groups of namespaces rotate through the slots as their
    /// cycles complete. A dropped scan rescans from the beginning on a
    /// later pass, which only repeats header reads.
    fn sweep_one_namespace(
        &self,
        dir: &Path,
        max_per_namespace: usize,
    ) -> std::io::Result<NamespaceSweep> {
        let mut scans = self.orphan_scans.lock().unwrap_or_else(|e| e.into_inner());
        if scans.contains_key(dir) {
            let (swept, idle) = {
                let scan = scans.get_mut(dir).expect("presence checked above");
                let swept = sweep_namespace(dir, max_per_namespace, scan);
                (swept, scan.is_idle())
            };
            if idle {
                scans.remove(dir);
            }
            return swept;
        }
        let mut scan = OrphanScan::default();
        let swept = sweep_namespace(dir, max_per_namespace, &mut scan);
        if !scan.is_idle() {
            if scans.len() < self.max_retained_orphan_scans {
                scans.insert(dir.to_path_buf(), scan);
            } else {
                // Dropping `scan` closes its directory stream; the next
                // pass restarts this namespace's scan from the beginning.
                crate::metrics::registry().inc(
                    "of_provider_kv_orphan_scan_dropped_total",
                    &[],
                    1.0,
                );
            }
        }
        swept
    }

    /// Bounded expired-entry sweep over every namespace under the root.
    ///
    /// Each namespace reclaims at most `max_per_namespace` expired
    /// entries per call and examines at most `max_per_namespace` entry
    /// files for ones the index no longer names, so a namespace full of
    /// expired keys drains across several passes instead of blocking one
    /// pass for minutes. A namespace (or tenant directory) that fails is
    /// counted in [`KvSweepReport::failed`] and skipped, so one broken namespace
    /// cannot starve every namespace listed after it; the next pass
    /// retries it. Only an unreadable root is returned as an error.
    ///
    /// Blocking filesystem IO — callers run it on a blocking thread.
    pub fn sweep_expired(&self, max_per_namespace: usize) -> std::io::Result<KvSweepReport> {
        let mut report = KvSweepReport::default();
        let mut seen_scan_dirs = std::collections::HashSet::new();
        let tenants = match std::fs::read_dir(&self.root) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // No namespaces exist, so no scan may be retained. Drop
                // any left over from a since-deleted root instead of
                // holding their streams (and slots) indefinitely.
                let mut scans = self.orphan_scans.lock().unwrap_or_else(|e| e.into_inner());
                scans.clear();
                crate::metrics::registry().set(
                    "of_provider_kv_orphan_scan_retained_streams",
                    &[],
                    0.0,
                );
                return Ok(report);
            }
            Err(e) => return Err(e),
        };
        for tenant in tenants {
            let Ok(tenant) = tenant else {
                report.failed += 1;
                continue;
            };
            match tenant.file_type() {
                Ok(t) if t.is_dir() => {}
                Ok(_) => continue,
                Err(_) => {
                    report.failed += 1;
                    continue;
                }
            }
            let namespaces = match std::fs::read_dir(tenant.path()) {
                Ok(rd) => rd,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(_) => {
                    report.failed += 1;
                    continue;
                }
            };
            for namespace in namespaces {
                let Ok(namespace) = namespace else {
                    report.failed += 1;
                    continue;
                };
                match namespace.file_type() {
                    Ok(t) if t.is_dir() => {}
                    Ok(_) => continue,
                    Err(_) => {
                        report.failed += 1;
                        continue;
                    }
                }
                report.namespaces += 1;
                let namespace_path = namespace.path();
                seen_scan_dirs.insert(namespace_path.clone());
                let swept = self.sweep_one_namespace(&namespace_path, max_per_namespace);
                match swept {
                    Ok(swept) => {
                        report.entries += swept.expired;
                        report.orphans += swept.orphans;
                    }
                    Err(_) => report.failed += 1,
                }
            }
        }
        let mut scans = self.orphan_scans.lock().unwrap_or_else(|e| e.into_inner());
        scans.retain(|path, _| seen_scan_dirs.contains(path));
        crate::metrics::registry().set(
            "of_provider_kv_orphan_scan_retained_streams",
            &[],
            scans.len() as f64,
        );
        Ok(report)
    }
}

#[async_trait]
impl super::KvDataBackend for FsKvProvider {
    async fn data_get(
        &self,
        tenant_id: &str,
        namespace_id: &str,
        key: &[u8],
    ) -> Result<Option<KvEntry>, ProviderError> {
        let dir = ns_dir_for(&self.root, tenant_id, namespace_id);
        let key = key.to_vec();
        blocking(move || get_blocking(&dir, &key)).await
    }

    async fn data_put(
        &self,
        tenant_id: &str,
        namespace_id: &str,
        key: &[u8],
        value: &[u8],
        options: &KvPutOptions,
    ) -> Result<(), ProviderError> {
        let dir = ns_dir_for(&self.root, tenant_id, namespace_id);
        let write_guard = self.begin_ns_write(&dir)?;
        let key = key.to_vec();
        let value = value.to_vec();
        let options = options.clone();
        blocking(move || {
            let _write_guard = write_guard;
            put_blocking(&dir, &key, &value, &options, None)
        })
        .await
    }

    async fn data_delete(
        &self,
        tenant_id: &str,
        namespace_id: &str,
        key: &[u8],
    ) -> Result<(), ProviderError> {
        let dir = ns_dir_for(&self.root, tenant_id, namespace_id);
        let snapshot =
            crate::purge::snapshot_purge_generation(&crate::purge::purge_lock_paths(&dir))
                .map_err(|_| ProviderError::KvUnavailable)?;
        let key = key.to_vec();
        blocking(move || delete_blocking(&dir, &key, snapshot)).await
    }

    async fn data_list(
        &self,
        tenant_id: &str,
        namespace_id: &str,
        prefix: &str,
        after: Option<&[u8]>,
        limit: u16,
    ) -> Result<KvListPage, ProviderError> {
        let dir = ns_dir_for(&self.root, tenant_id, namespace_id);
        let prefix = prefix.as_bytes().to_vec();
        let after = after.map(<[u8]>::to_vec);
        // No binding deadline on the op path — the cell bounds the op
        // end-to-end instead; far-future keeps list semantics identical.
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
        blocking(move || list_blocking(&dir, &prefix, after.as_deref(), limit, deadline)).await
    }
}

/// Release a purge claim on `gate` and wake any queued pass.
fn release_ns_purge(gate: &NsWriteGate) {
    let mut state = gate.state.lock().unwrap_or_else(|e| e.into_inner());
    state.purging = false;
    gate.drained.notify_all();
}

/// One bounded purge pass for `dir` under the namespace gate
/// (issue #593): wait for writers registered in this process to
/// drain, then take the cross-process exclusive flock (writers in
/// the other process finish first), delete under both claims, and
/// bump the on-disk generation iff the pass completes. A pass
/// that cannot drain or lock within [`PURGE_WRITER_WAIT`] reports
/// incomplete with nothing deleted, like the R2 purge.
fn purge_namespace_block(
    dir: &Path,
    gate: &NsWriteGate,
    max_files: usize,
) -> Result<crate::purge::PurgeOutcome, ProviderError> {
    let incomplete = || {
        Ok(crate::purge::PurgeOutcome {
            deleted: 0,
            complete: false,
        })
    };
    let deadline = std::time::Instant::now() + PURGE_WRITER_WAIT;
    {
        let mut state = gate.state.lock().unwrap_or_else(|e| e.into_inner());
        let queue_expired = loop {
            if !state.purging {
                break false;
            }
            let now = std::time::Instant::now();
            if now >= deadline {
                break true;
            }
            let (next, waited) = gate
                .drained
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            state = next;
            if waited.timed_out() && state.purging {
                break true;
            }
        };
        if queue_expired {
            return incomplete();
        }
        state.purging = true;
        let drain_expired = loop {
            if state.active_writers == 0 {
                break false;
            }
            let now = std::time::Instant::now();
            if now >= deadline {
                break true;
            }
            let (next, waited) = gate
                .drained
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            state = next;
            if waited.timed_out() && state.active_writers > 0 {
                break true;
            }
        };
        if drain_expired {
            state.purging = false;
            gate.drained.notify_all();
            return incomplete();
        }
    }
    let lock_paths = crate::purge::purge_lock_paths(dir);
    let fs_guard = match crate::purge::acquire_exclusive_purge_guard(&lock_paths, deadline) {
        Ok(Some(guard)) => guard,
        Ok(None) => {
            release_ns_purge(gate);
            return incomplete();
        }
        Err(_) => {
            release_ns_purge(gate);
            return Err(ProviderError::KvUnavailable);
        }
    };
    let mut outcome = crate::purge::purge_dir_bounded_block(dir, max_files);
    if matches!(
        outcome,
        Ok(crate::purge::PurgeOutcome { complete: true, .. })
    ) && fs_guard.bump_generation().is_err()
    {
        // The on-disk fence could not be advanced: downgrade to
        // incomplete so the next pass re-confirms and retries the
        // bump instead of letting a stale writer land afterwards.
        if let Ok(done) = outcome {
            outcome = Ok(crate::purge::PurgeOutcome {
                deleted: done.deleted,
                complete: false,
            });
        }
    }
    release_ns_purge(gate);
    drop(fs_guard);
    outcome
}

impl FsKvProvider {
    /// RV-R70: bounded purge of the namespace directory
    /// `<root>/<enc(t)>/<enc(ns)>/` — entries are removed in
    /// `max_files`-bounded passes; the directory itself is removed on
    /// the clean pass. `complete` means the directory is GONE —
    /// never a budget cut.
    ///
    /// Issue #593: the pass runs under the namespace write gate
    /// plus the cross-process flock and generation fence, so a
    /// concurrent `put` in this or another process either drains
    /// before the deletions (and is removed by them) or is refused
    /// before it can recreate the directory.
    pub async fn purge_namespace(
        &self,
        tenant_id: &str,
        namespace_id: &str,
        max_files: usize,
    ) -> Result<crate::purge::PurgeOutcome, ProviderError> {
        if !crate::purge::valid_kv_purge_id(namespace_id)
            || !crate::purge::valid_purge_tenant(tenant_id)
            || max_files == 0
        {
            return Err(ProviderError::KvInvalidOptions);
        }
        let dir = self
            .root
            .join(of_securefs::segment_encode(tenant_id))
            .join(of_securefs::segment_encode(namespace_id));
        let gate = self.ns_gate(&dir);
        let purge_dir = dir.clone();
        let outcome = blocking(move || purge_namespace_block(&purge_dir, &gate, max_files)).await;
        self.drop_ns_gate_if_idle(&dir);
        outcome
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Exercise the orphan sweep's optimistic header read racing a put
    /// of the same key. `corrupt` starts the orphan as an unreadable
    /// file, which forces the delete path to read it again under the
    /// index write lock before deciding.
    fn run_orphan_put_race(corrupt: bool) -> crate::key_index::OrphanSweepReport {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("ns");
        of_securefs::ensure_secure_dir(&dir).unwrap();
        // Build and stamp an empty index first; writing the orphan
        // afterwards bypasses the index exactly like a put whose row
        // commit failed.
        drop(open_index(&dir, None).unwrap().unwrap());
        let path = entry_path(&dir, b"race");
        if corrupt {
            std::fs::write(&path, b"\x01").unwrap();
        } else {
            write_entry_for(
                &path,
                b"race",
                &KvEntry {
                    value: b"old".to_vec(),
                    metadata_json: None,
                    expires_at_ms: None,
                },
            )
            .unwrap();
        }

        let (header_read_tx, header_read_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let sweep_dir = dir.clone();
        let sweep = std::thread::spawn(move || {
            let mut index = open_index(&sweep_dir, None).unwrap().unwrap();
            let mut scan = OrphanScan::default();
            let first_read = std::sync::atomic::AtomicBool::new(true);
            let key_of = |path: &Path| {
                let key = orphan_entry_key(path);
                if first_read.swap(false, std::sync::atomic::Ordering::SeqCst) {
                    header_read_tx.send(()).unwrap();
                    release_rx
                        .recv_timeout(std::time::Duration::from_secs(5))
                        .unwrap();
                }
                key
            };
            let mut report = crate::key_index::OrphanSweepReport::default();
            index
                .sweep_orphans(&sweep_dir, 16, key_of, &mut scan, &mut report)
                .map(|()| report)
        });

        header_read_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        put_blocking(&dir, b"race", b"new", &KvPutOptions::default(), None).unwrap();
        release_tx.send(()).unwrap();
        let report = sweep.join().unwrap().unwrap();
        assert_eq!(report.removed, 0, "the live put must not be unlinked");
        assert_eq!(
            get_blocking(&dir, b"race").unwrap().unwrap().value,
            b"new",
            "the rewritten value must stay readable"
        );
        report
    }

    /// The scanner unit tests prove one `OrphanScan` resumes; this
    /// exercises the provider wiring that must retain that scan between
    /// public sweep passes and drop it again when the cycle wraps.
    #[test]
    fn provider_retains_midcycle_orphan_scan_until_wrap() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("kv");
        let provider = FsKvProvider::new(root.clone()).unwrap();
        let ns = root
            .join(of_securefs::segment_encode("tenant"))
            .join(of_securefs::segment_encode("ns"));
        of_securefs::ensure_secure_dir(&ns).unwrap();
        drop(open_index(&ns, None).unwrap().unwrap());
        for i in 0..4u32 {
            let key = format!("orphan/{i}");
            let entry = KvEntry {
                value: b"v".to_vec(),
                metadata_json: None,
                expires_at_ms: None,
            };
            write_entry_for(&entry_path(&ns, key.as_bytes()), key.as_bytes(), &entry).unwrap();
        }

        let first = provider.sweep_expired(2).unwrap();
        assert!(first.orphans > 0);
        assert_eq!(
            provider.orphan_scans.lock().unwrap().len(),
            1,
            "an incomplete cycle must keep its resumable scan"
        );

        let mut orphans = first.orphans;
        for _ in 0..6 {
            orphans += provider.sweep_expired(2).unwrap().orphans;
            if provider.orphan_scans.lock().unwrap().is_empty() {
                break;
            }
        }
        assert_eq!(orphans, 4);
        assert!(
            provider.orphan_scans.lock().unwrap().is_empty(),
            "a completed cycle must close and drop its scan"
        );
    }

    /// #841: with more large namespaces than the retained-stream cap,
    /// the number of scans (and therefore open directory descriptors)
    /// held between passes must stay at the cap, and every namespace
    /// must still drain: dropped scans restart safely and groups of
    /// namespaces rotate through the slots as cycles complete.
    #[test]
    fn orphan_scan_retention_is_bounded_when_namespaces_exceed_the_cap() {
        const NAMESPACES: u32 = 5;
        const ORPHANS_PER_NS: u32 = 4;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("kv");
        let mut provider = FsKvProvider::new(root.clone()).unwrap();
        provider.max_retained_orphan_scans = 2;
        let tenant = root.join(of_securefs::segment_encode("tenant"));
        for ns_index in 0..NAMESPACES {
            let ns = tenant.join(of_securefs::segment_encode(&format!("ns-{ns_index}")));
            of_securefs::ensure_secure_dir(&ns).unwrap();
            drop(open_index(&ns, None).unwrap().unwrap());
            for i in 0..ORPHANS_PER_NS {
                let key = format!("orphan/{ns_index}/{i}");
                let entry = KvEntry {
                    value: b"v".to_vec(),
                    metadata_json: None,
                    expires_at_ms: None,
                };
                write_entry_for(&entry_path(&ns, key.as_bytes()), key.as_bytes(), &entry).unwrap();
            }
        }

        // A namespace small enough to finish in one batch must still
        // drain on the first pass even when the retention cap is full:
        // its transient stream completes the cycle and needs no
        // retention slot.
        let small_ns = tenant.join(of_securefs::segment_encode("small"));
        of_securefs::ensure_secure_dir(&small_ns).unwrap();
        drop(open_index(&small_ns, None).unwrap().unwrap());
        let small_entry = KvEntry {
            value: b"v".to_vec(),
            metadata_json: None,
            expires_at_ms: None,
        };
        write_entry_for(
            &entry_path(&small_ns, b"orphan/small"),
            b"orphan/small",
            &small_entry,
        )
        .unwrap();

        let total = NAMESPACES * ORPHANS_PER_NS + 1;
        let mut orphans = 0u64;
        for pass in 0..60 {
            orphans += provider.sweep_expired(2).unwrap().orphans;
            let retained = provider.orphan_scans.lock().unwrap().len();
            assert!(
                retained <= 2,
                "pass {pass}: retained {retained} orphan scans exceeds the cap of 2"
            );
            if pass == 0 {
                // Every large namespace is larger than one batch, so the
                // first two visited must occupy both retention slots.
                assert_eq!(retained, 2, "the retention cap must actually be engaged");
                assert!(
                    !entry_path(&small_ns, b"orphan/small").exists(),
                    "a one-batch namespace must drain despite the full cap"
                );
            }
            if orphans == u64::from(total) && retained == 0 {
                break;
            }
        }
        assert_eq!(
            orphans,
            u64::from(total),
            "every namespace's orphans must be reclaimed despite the cap"
        );
        assert!(
            provider.orphan_scans.lock().unwrap().is_empty(),
            "all scans must close once every cycle has completed"
        );
        // The namespaces dropped at the cap on the first pass must be
        // accounted on the dropped counter.
        let rendered = crate::metrics::registry().render();
        assert!(
            rendered
                .lines()
                .any(|line| { line.starts_with("of_provider_kv_orphan_scan_dropped_total ") }),
            "dropped scans must be counted\n{rendered}"
        );
    }

    /// #830: headers are read before the write transaction to keep the
    /// namespace lock short, so the delete decision must re-check the
    /// index after a concurrent put commits.
    #[test]
    fn orphan_sweep_rechecks_row_written_after_optimistic_header_read() {
        let report = run_orphan_put_race(false);
        assert_eq!(report.examined, 1);
    }

    /// A corrupt optimistic read carries no key to re-check. It must be
    /// read again under the write lock, or a put that replaced it with a
    /// valid indexed entry could still be unlinked.
    #[test]
    fn orphan_sweep_rereads_corrupt_entry_under_the_write_lock() {
        let report = run_orphan_put_race(true);
        assert_eq!(report.examined, 2);
    }

    fn list_keys(dir: &Path, prefix: &[u8]) -> Vec<Vec<u8>> {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
        list_blocking(dir, prefix, None, 10, deadline)
            .unwrap()
            .rows
            .into_iter()
            .map(|row| row.key)
            .collect()
    }

    /// Index rows visible at `now` (0 = every row with a future or
    /// absent expiry), used to prove a cleanup dropped or kept a row
    /// rather than merely hiding it.
    fn indexed_keys(dir: &Path, prefix: &[u8], now: i64) -> Vec<Vec<u8>> {
        let index = open_index(dir, None).unwrap().unwrap();
        index
            .range_keys(prefix, None, now, 10)
            .unwrap()
            .into_iter()
            .map(|(key, _expires)| key)
            .collect()
    }

    /// #607: the scan observes a key's entry file gone and queues its
    /// index row as stale; a concurrent put then rewrites the same
    /// persistent key (same `None` expiry) before the cleanup runs.
    /// The cleanup must keep the fresh row -- matching key + expiry
    /// alone would delete it, leaving the key readable by `get` but
    /// invisible to every `list`.
    #[test]
    fn stale_cleanup_keeps_row_rewritten_since_the_scan() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("ns");
        let persistent = KvPutOptions::default();

        put_blocking(&dir, b"race", b"old", &persistent, None).unwrap();
        // The entry file vanishes under a live index row, as the
        // scan in `list_blocking` observes it.
        std::fs::remove_file(entry_path(&dir, b"race")).unwrap();
        // The concurrent rewrite completes before the cleanup.
        put_blocking(&dir, b"race", b"new", &persistent, None).unwrap();

        let mut index = open_index(&dir, None).unwrap().unwrap();
        drop_stale_rows(
            &mut index,
            &dir,
            vec![b"race".to_vec()],
            now_ms(),
            tokio::time::Instant::now() + std::time::Duration::from_secs(30),
        );
        drop(index);

        assert_eq!(
            get_blocking(&dir, b"race").unwrap().unwrap().value,
            b"new",
            "the rewritten value must stay readable"
        );
        assert_eq!(
            indexed_keys(&dir, b"race", now_ms()),
            [b"race".to_vec()],
            "the cleanup must not drop the rewritten key's index row"
        );
        assert_eq!(list_keys(&dir, b"race"), [b"race".to_vec()]);
    }

    /// The examined-row budget is exact even when it ends inside one
    /// index chunk: rows beyond it stay indexed for a later retry, and
    /// an empty page is retryable rather than falsely complete.
    #[test]
    fn list_scan_cap_is_exact_and_bounds_dead_row_cleanup() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("ns");
        of_securefs::ensure_secure_dir(&dir).unwrap();
        drop(open_index(&dir, None).unwrap().unwrap());
        let mut conn = rusqlite::Connection::open(dir.join(crate::key_index::INDEX_FILE)).unwrap();
        let tx = conn.transaction().unwrap();
        for i in 0..4 {
            let key = format!("dead/{i}");
            tx.execute(
                "INSERT INTO entries (key, expires_at_ms) VALUES (?1, NULL)",
                rusqlite::params![key.as_bytes()],
            )
            .unwrap();
        }
        tx.commit().unwrap();
        drop(conn);

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
        let err = list_blocking_with_scan_cap(&dir, b"", None, 10, deadline, 3).unwrap_err();
        assert!(matches!(err, ProviderError::KvBusy), "{err:?}");
        assert_eq!(
            indexed_keys(&dir, b"", 0),
            [b"dead/3".to_vec()],
            "only the rows inside the scan budget are examined and cleaned"
        );
    }

    /// Cleanup is opportunistic work done for a caller with a deadline;
    /// it must stop at that deadline instead of draining every dead row
    /// the scan collected.
    #[test]
    fn stale_cleanup_stops_at_the_caller_deadline() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("ns");
        let persistent = KvPutOptions::default();
        put_blocking(&dir, b"gone", b"v", &persistent, None).unwrap();
        std::fs::remove_file(entry_path(&dir, b"gone")).unwrap();

        let mut index = open_index(&dir, None).unwrap().unwrap();
        drop_stale_rows(
            &mut index,
            &dir,
            vec![b"gone".to_vec()],
            now_ms(),
            tokio::time::Instant::now() - std::time::Duration::from_millis(1),
        );
        drop(index);

        assert_eq!(
            indexed_keys(&dir, b"gone", now_ms()),
            [b"gone".to_vec()],
            "an already-spent deadline leaves cleanup for a later pass"
        );
    }

    /// The locked re-check must not overcorrect: a row whose file is
    /// still missing, and one whose file is still expired, are both
    /// dropped (the expired file is unlinked too).
    #[test]
    fn stale_cleanup_still_drops_missing_and_expired_rows() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("ns");
        let persistent = KvPutOptions::default();
        let expired = KvPutOptions {
            expires_at_ms: Some(now_ms() - 1_000),
            metadata_json: None,
        };

        put_blocking(&dir, b"gone", b"v", &persistent, None).unwrap();
        std::fs::remove_file(entry_path(&dir, b"gone")).unwrap();
        put_blocking(&dir, b"stale", b"v", &expired, None).unwrap();

        let mut index = open_index(&dir, None).unwrap().unwrap();
        drop_stale_rows(
            &mut index,
            &dir,
            vec![b"gone".to_vec(), b"stale".to_vec()],
            now_ms(),
            tokio::time::Instant::now() + std::time::Duration::from_secs(30),
        );
        drop(index);

        assert!(
            !indexed_keys(&dir, b"gone", 0).contains(&b"gone".to_vec()),
            "the still-missing key's row must be dropped"
        );
        assert!(
            !indexed_keys(&dir, b"stale", 0).contains(&b"stale".to_vec()),
            "the still-expired key's row must be dropped"
        );
        assert!(
            !entry_path(&dir, b"stale").exists(),
            "the still-expired entry file must be unlinked"
        );
        assert!(list_keys(&dir, b"").is_empty());
    }

    /// Issue #593: a namespace purge must not report complete while
    /// a writer registered before the purge is still in flight,
    /// and writers arriving during the purge are refused before
    /// they recreate the namespace directory.
    #[test]
    fn purge_waits_for_registered_writer_and_refuses_new_writers() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("kv");
        let provider = FsKvProvider::new(root.clone()).unwrap();
        let dir = root
            .join(of_securefs::segment_encode("t1"))
            .join(of_securefs::segment_encode("ofkv_t_ns"));
        of_securefs::ensure_secure_dir(&dir).unwrap();
        std::fs::write(entry_path(&dir, b"kept"), b"v").unwrap();

        let held = provider.begin_ns_write(&dir).unwrap();
        let gate = provider.ns_gate(&dir);
        let purge_gate = gate.clone();
        let purge_dir = dir.clone();
        let purge = std::thread::spawn(move || purge_namespace_block(&purge_dir, &purge_gate, 100));

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            if gate.state.lock().unwrap_or_else(|e| e.into_inner()).purging {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "purge never claimed the namespace gate"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert!(!purge.is_finished(), "purge must wait for the writer");
        assert!(matches!(
            provider.begin_ns_write(&dir),
            Err(ProviderError::KvBusy)
        ));

        drop(held);
        let outcome = purge.join().unwrap().unwrap();
        assert!(outcome.complete);
        assert!(
            !dir.exists(),
            "purge complete must mean the namespace is gone"
        );

        // A put starting after the purge is a fresh incarnation.
        put_blocking(&dir, b"after", b"v", &KvPutOptions::default(), None).unwrap();
        assert_eq!(get_blocking(&dir, b"after").unwrap().unwrap().value, b"v");
    }

    /// Issue #593: a delete whose generation snapshot predates a
    /// completed purge must be refused instead of unlinking an
    /// entry of the fresh incarnation.
    #[test]
    fn stale_delete_is_refused_after_completed_purge() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("ns");
        let persistent = KvPutOptions::default();
        put_blocking(&dir, b"old", b"v", &persistent, None).unwrap();

        // A completed purge pass in another process bumps the
        // on-disk generation; the namespace is then rewritten by a
        // fresh incarnation writer.
        let paths = crate::purge::purge_lock_paths(&dir);
        let exclusive = crate::purge::acquire_exclusive_purge_guard(
            &paths,
            std::time::Instant::now() + std::time::Duration::from_secs(5),
        )
        .unwrap()
        .unwrap();
        exclusive.bump_generation().unwrap();
        drop(exclusive);
        put_blocking(&dir, b"fresh", b"v", &persistent, None).unwrap();

        let denied = delete_blocking(&dir, b"fresh", 0).unwrap_err();
        assert!(matches!(denied, ProviderError::KvBusy), "{denied:?}");
        assert_eq!(
            get_blocking(&dir, b"fresh").unwrap().unwrap().value,
            b"v",
            "stale delete must not unlink the fresh entry"
        );

        // A delete snapshotting the current generation proceeds.
        let snapshot = crate::purge::snapshot_purge_generation(&paths).unwrap();
        delete_blocking(&dir, b"fresh", snapshot).unwrap();
        assert!(get_blocking(&dir, b"fresh").unwrap().is_none());
    }

    /// Child-process half of
    /// [`tests::purge_waits_for_writer_in_another_process`]: when
    /// `OF593_KV_NS` is set, this process holds a shared
    /// cross-process writer guard for the namespace directory,
    /// signals readiness, and drops it when the release file
    /// appears. Without the env vars it returns immediately.
    #[test]
    fn cross_process_writer_helper() {
        let Ok(ns_dir) = std::env::var("OF593_KV_NS") else {
            return;
        };
        let ready = std::env::var("OF593_KV_READY").unwrap();
        let release = std::env::var("OF593_KV_RELEASE").unwrap();
        let paths = crate::purge::purge_lock_paths(std::path::Path::new(&ns_dir));
        let snapshot = crate::purge::snapshot_purge_generation(&paths).unwrap();
        let held = crate::purge::acquire_shared_purge_guard(&paths, snapshot)
            .unwrap_or_else(|e| panic!("helper writer guard refused: {e:?}"));
        std::fs::write(&ready, b"ready").unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while !std::path::Path::new(&release).exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "helper release timed out"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        drop(held);
    }

    /// Issue #593, cross-process: tenant writes run in the
    /// provider process while namespace purge passes run in the
    /// cell-controller process, each with its own provider
    /// instance over the same root. A purge must wait for a
    /// writer holding the shared flock in a real child process
    /// instead of deleting the namespace under it; without the
    /// cross-process guard it completes immediately.
    #[test]
    fn purge_waits_for_writer_in_another_process() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("kv");
        let provider = FsKvProvider::new(root.clone()).unwrap();
        let dir = root
            .join(of_securefs::segment_encode("t1"))
            .join(of_securefs::segment_encode("ofkv_t_ns"));
        of_securefs::ensure_secure_dir(&dir).unwrap();
        std::fs::write(entry_path(&dir, b"kept"), b"v").unwrap();
        let ready = tmp.path().join("ready");
        let release = tmp.path().join("release");

        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "kv::fs::tests::cross_process_writer_helper",
                "--nocapture",
            ])
            .env("OF593_KV_NS", &dir)
            .env("OF593_KV_READY", &ready)
            .env("OF593_KV_RELEASE", &release)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::inherit())
            .stderr(std::process::Stdio::inherit())
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            if ready.exists() {
                break;
            }
            if let Some(status) = child.try_wait().unwrap() {
                panic!("writer helper exited early with {status}");
            }
            assert!(
                std::time::Instant::now() < deadline,
                "writer helper never signalled readiness"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }

        let gate = provider.ns_gate(&dir);
        let purge_dir = dir.clone();
        let purge = std::thread::spawn(move || purge_namespace_block(&purge_dir, &gate, 100));
        std::thread::sleep(std::time::Duration::from_millis(300));
        // Release the helper before asserting so a failure here
        // cannot strand it waiting for the release file.
        let purge_finished = purge.is_finished();
        let dir_exists = dir.exists();
        std::fs::write(&release, b"release").unwrap();
        assert!(
            !purge_finished,
            "purge must wait for the other-process writer"
        );
        assert!(
            dir_exists,
            "purge must not delete the namespace under a live writer"
        );
        let outcome = purge.join().unwrap().unwrap();
        assert!(outcome.complete);
        assert!(
            !dir.exists(),
            "purge complete must mean the namespace is gone"
        );

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                assert!(status.success(), "writer helper failed: {status}");
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "writer helper never exited"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }
}
