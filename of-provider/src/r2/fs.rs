//! Filesystem [`R2Provider`] — the standalone-mode backend (T17).
//!
//! Layout: `<root>/<enc(tenant)>/<enc(bucket)>/<sha256(key).hex>` —
//! the digest filename makes traversal impossible; bucket isolation
//! is a directory boundary. Entry file:
//! `[u32 LE header_len][metadata JSON][body bytes]`, where the header
//! is the full `R2ObjectMetadata` document — `head`/`list` never
//! touch body bytes. Writes are `atomic_write` (0600); conditional
//! (`onlyIf`) and checksum semantics mirror `MemoryR2Provider`, and
//! a per-object lock serializes each conditional check with its
//! write (issue #620) just as the memory backend's buckets mutex
//! serializes check and insert there.
//!
//! Each bucket also holds an ordered key index (`.index`, see
//! [`crate::key_index`]) so `list` seeks to `prefix`/`after` instead of
//! reading every object header per page (#649). The index is derived
//! from the object files and rebuilt when absent, so a bucket written by
//! an older release keeps working. Index IO (list, put, delete) runs
//! on the blocking threadpool, and a page reads at most `limit` headers.

use crate::context::BindingContext;
use crate::error::ProviderError;
use crate::key_index::{Index, IndexEntryParser};
use crate::limits::{
    R2_MAX_KEY_BYTES, R2_MAX_LIST_LIMIT, R2_MAX_LIST_METADATA_BYTES, R2_MAX_LIST_SCAN_KEYS,
};
use async_trait::async_trait;
use std::io::Read;
use std::path::{Path, PathBuf};

use super::wire::{
    canonical_custom_metadata, check_min_part_sizes, etag_matches, hash_bytes, multipart_etag,
    part_md5_hex, resolve_range, validate_complete_parts, validate_part_number,
    MultipartCreateResult, R2Condition, R2ListEntry, R2ListPage, R2MultipartCreateOptions,
    R2ObjectMetadata, R2PutOptions, R2Range, R2SsecKey, R2UploadedPart,
    R2_MULTIPART_DEFAULT_TTL_MS, R2_MULTIPART_MAX_ACTIVE_UPLOADS,
};
use super::{R2GetResult, R2Provider};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex};

const MAX_HEADER_BYTES: u64 = 128 * 1024;

/// One index range-scan chunk. A page needs at most `limit + 1` live
/// entries, so this keeps the usual single-page case to one query.
const LIST_CHUNK: usize = 128;

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

fn bucket_dir(root: &std::path::Path, ctx: &BindingContext) -> PathBuf {
    match ctx.resource() {
        crate::context::BindingResource::R2Bucket { name } => root
            .join(of_securefs::segment_encode(ctx.tenant_id()))
            .join(of_securefs::segment_encode(name)),
        _ => unreachable!("R2Provider invoked with non-R2 resource"),
    }
}

fn object_path(dir: &std::path::Path, key: &str) -> PathBuf {
    use sha2::Digest;
    dir.join(hex::encode(sha2::Sha256::digest(key.as_bytes())))
}

fn write_object(
    path: &std::path::Path,
    metadata: &R2ObjectMetadata,
    body: &[u8],
) -> std::io::Result<()> {
    let hb = serde_json::to_vec(metadata)?;
    let mut out = Vec::with_capacity(4 + hb.len() + body.len());
    out.extend_from_slice(&(hb.len() as u32).to_le_bytes());
    out.extend_from_slice(&hb);
    out.extend_from_slice(body);
    of_securefs::atomic_write(path, &out, 0o600)
}

type StoredObjectRead = (R2ObjectMetadata, Option<Vec<u8>>, usize);

/// `(metadata, body, header_bytes)` — `body=None` reads the header only.
/// When `max_body_bytes` is present, body reads are bounded by both the
/// object's recorded size and that provider cap: a corrupt or oversized
/// backing file is invalid instead of an unbounded allocation.
fn read_object_with_header_len_and_cap(
    path: &std::path::Path,
    body: bool,
    max_body_bytes: Option<u64>,
) -> std::io::Result<Option<StoredObjectRead>> {
    let mut f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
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
    let metadata: R2ObjectMetadata = serde_json::from_slice(&hb)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let body = if body {
        if let Some(cap) = max_body_bytes {
            if metadata.size > cap {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "object body exceeds provider cap",
                ));
            }
        }
        let mut v = Vec::new();
        f.take(metadata.size.saturating_add(1))
            .read_to_end(&mut v)?;
        if v.len() as u64 != metadata.size {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "object body length does not match recorded size",
            ));
        }
        Some(v)
    } else {
        None
    };
    Ok(Some((metadata, body, header_len as usize)))
}

fn read_object_with_header_len(
    path: &std::path::Path,
    body: bool,
) -> std::io::Result<Option<StoredObjectRead>> {
    read_object_with_header_len_and_cap(path, body, None)
}

/// `(metadata, body)` with the body bounded by the provider object cap.
fn read_object_capped(
    path: &std::path::Path,
    max_body_bytes: u64,
) -> std::io::Result<Option<(R2ObjectMetadata, Option<Vec<u8>>)>> {
    read_object_with_header_len_and_cap(path, true, Some(max_body_bytes))
        .map(|object| object.map(|(m, b, _)| (m, b)))
}

/// `(metadata, body)` — `body=None` reads the header only.
fn read_object(
    path: &std::path::Path,
    body: bool,
) -> std::io::Result<Option<(R2ObjectMetadata, Option<Vec<u8>>)>> {
    read_object_with_header_len(path, body).map(|object| object.map(|(m, b, _)| (m, b)))
}

/// Parse one object header for the shared key index during a rebuild.
/// A corrupt file must not make the whole bucket unindexable (and with
/// it every `put` and `list`): `get` keeps failing on it as before and
/// it is simply not listed. Other IO errors abort the build so the next
/// open resumes it.
fn parse_index_entry(path: &Path) -> std::io::Result<Option<(Vec<u8>, Option<i64>)>> {
    match read_object(path, false) {
        Ok(Some((metadata, _))) => Ok(Some((metadata.key.into_bytes(), None))),
        Ok(None) => Ok(None),
        Err(e) if crate::key_index::is_corrupt_entry(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

fn open_index(dir: &Path) -> std::io::Result<Option<Index>> {
    let parse: &IndexEntryParser = &parse_index_entry;
    Index::open_with(dir, parse, None)
}

fn empty_page() -> R2ListPage {
    R2ListPage {
        objects: Vec::new(),
        delimited_prefixes: Vec::new(),
        next_after: None,
    }
}

/// Ordered listing over the bucket's key index. Only the objects that
/// end up on the page get their header read (at most `limit`), and the
/// scan stops at the first entry past the page instead of enumerating
/// the whole bucket (#649).
fn list_blocking(
    dir: &Path,
    prefix: &str,
    delimiter: Option<&str>,
    after: Option<&str>,
    limit: u16,
    max_scan_keys: usize,
    deadline: tokio::time::Instant,
) -> Result<R2ListPage, ProviderError> {
    let Some(index) = open_index(dir).map_err(|_| ProviderError::R2ProviderUnavailable(None))?
    else {
        // No bucket directory yet: an empty page is complete.
        return Ok(empty_page());
    };
    let wanted = usize::from(limit);
    let mut selected: Vec<(R2ListEntry, String)> = Vec::with_capacity(wanted);
    let mut cursor: Option<String> = after.map(str::to_owned);
    let mut truncated = false;
    let mut scanned = 0usize;
    let mut metadata_bytes = 0usize;

    'scan: loop {
        let chunk = index
            .range_keys(
                prefix.as_bytes(),
                cursor.as_deref().map(str::as_bytes),
                0,
                LIST_CHUNK,
            )
            .map_err(|_| ProviderError::R2ProviderUnavailable(None))?;
        let exhausted = chunk.len() < LIST_CHUNK;
        for (raw_bytes, _) in chunk {
            // Keys already covered by a delimiter group jump.
            if cursor
                .as_deref()
                .is_some_and(|current| raw_bytes.as_slice() <= current.as_bytes())
            {
                continue;
            }
            scanned = scanned.saturating_add(1);
            if scanned > max_scan_keys {
                return Err(ProviderError::R2Overloaded);
            }
            let raw = String::from_utf8(raw_bytes)
                .map_err(|_| ProviderError::R2ProviderUnavailable(None))?;
            cursor = Some(raw.clone());

            let group = delimiter.and_then(|separator| {
                raw[prefix.len()..]
                    .find(separator)
                    .map(|position| raw[..prefix.len() + position + separator.len()].to_owned())
            });

            // The group jump below normally makes this unreachable, but
            // a concurrent write can add a key to the last selected
            // group after its end was read. Collapse it into the same
            // page entry instead of returning a duplicate prefix.
            let same_entry = match (selected.last(), &group) {
                (Some((R2ListEntry::DelimitedPrefix(previous), _)), Some(group)) => {
                    previous == group
                }
                (Some((R2ListEntry::Object(previous), _)), None) => previous.key == raw,
                _ => false,
            };
            if same_entry {
                if let Some((_, last_raw)) = selected.last_mut() {
                    *last_raw = raw;
                }
                continue;
            }

            // A distinct entry past `limit` proves the page is
            // truncated; stop before reading its header.
            if selected.len() == wanted {
                truncated = true;
                break 'scan;
            }

            match group {
                Some(group) => {
                    // The whole group collapses into one common prefix.
                    // Jump to its last raw key so a page costs one index
                    // seek per prefix, never one per member.
                    if let Some(end) = index
                        .last_key_with_prefix(group.as_bytes(), 0)
                        .map_err(|_| ProviderError::R2ProviderUnavailable(None))?
                    {
                        cursor = Some(
                            String::from_utf8(end)
                                .map_err(|_| ProviderError::R2ProviderUnavailable(None))?,
                        );
                    }
                    let end = cursor.clone().unwrap_or(raw);
                    selected.push((R2ListEntry::DelimitedPrefix(group), end));
                }
                None => {
                    let path = object_path(dir, &raw);
                    match read_object_with_header_len(&path, false) {
                        Ok(Some((meta, _, header_len))) => {
                            if metadata_bytes.saturating_add(header_len)
                                > R2_MAX_LIST_METADATA_BYTES
                            {
                                truncated = true;
                                break 'scan;
                            }
                            metadata_bytes = metadata_bytes.saturating_add(header_len);
                            selected.push((R2ListEntry::Object(meta), raw));
                        }
                        // The file vanished under a live index row: hide
                        // it. The index is a derived cache and `delete`
                        // removes the row, so this is a crash/external
                        // removal path rather than a normal state.
                        Ok(None) => continue,
                        Err(_) => return Err(ProviderError::R2ProviderUnavailable(None)),
                    }
                }
            }
            if deadline <= tokio::time::Instant::now() {
                return Err(ProviderError::R2Overloaded);
            }
        }
        if exhausted {
            break;
        }
    }

    let next_after = truncated
        .then(|| selected.last().map(|(_, raw)| raw.clone()))
        .flatten();
    let mut objects = Vec::new();
    let mut delimited_prefixes = Vec::new();
    for (entry, _) in selected {
        match entry {
            R2ListEntry::Object(meta) => objects.push(meta),
            R2ListEntry::DelimitedPrefix(prefix) => delimited_prefixes.push(prefix),
        }
    }
    Ok(R2ListPage {
        objects,
        delimited_prefixes,
        next_after,
    })
}

/// Persisted staging metadata — survives provider restarts; ops
/// resume against the on-disk state. `total_bytes` tracks staged
/// capacity so the per-upload cap is enforced incrementally.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FsUploadMeta {
    key: String,
    http_metadata: super::wire::R2HttpMetadata,
    custom_metadata: std::collections::BTreeMap<String, String>,
    storage_class: String,
    expires_ms: i64,
    total_bytes: u64,
}

/// Multipart staging lives in `<bucket>/.multipart/<upload_id>/`:
/// `meta.json` + `parts/<NNNNNNNN>` (raw bytes; etag recomputed on
/// read). `.multipart` never collides with object names (sha256 hex).
const MULTIPART_DIR: &str = ".multipart";

/// Process-wide ceiling for per-upload lock entries. Entries are
/// removed by their last user, so this is defense-in-depth against
/// leaks and racing terminal operations rather than a throughput
/// target; new distinct uploads past the ceiling fail as overloaded.
const MAX_UPLOAD_LOCKS: usize = 1024;

/// Process-wide ceiling for per-object lock entries (issue #620).
/// Entries are removed by their last user, so the ceiling bounds
/// distinct keys with a write in flight at once, not keys ever seen;
/// a new distinct key past the ceiling fails as overloaded before
/// allocating an entry, while writes to keys already locked proceed.
const MAX_OBJECT_LOCKS: usize = 1024;

/// Internal upload ids are uuid v7 — strict shape check before ANY
/// path join keeps the staging namespace traversal-proof.
fn valid_upload_id(id: &str) -> bool {
    id.len() == 36
        && id
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase() || c == '-')
}

fn staging_dir(bucket: &std::path::Path) -> PathBuf {
    bucket.join(MULTIPART_DIR)
}

fn upload_dir(bucket: &std::path::Path, id: &str) -> PathBuf {
    staging_dir(bucket).join(id)
}

fn read_meta(dir: &std::path::Path) -> std::io::Result<Option<FsUploadMeta>> {
    match std::fs::read(dir.join("meta.json")) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn write_meta(dir: &std::path::Path, meta: &FsUploadMeta) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(meta)?;
    of_securefs::atomic_write(&dir.join("meta.json"), &bytes, 0o600)
}

/// Tenant data root (`<root>/<enc(tenant)>`) — the per-tenant quota
/// and create-count accounting scope (cross-bucket).
fn tenant_dir(root: &std::path::Path, ctx: &BindingContext) -> PathBuf {
    root.join(of_securefs::segment_encode(ctx.tenant_id()))
}

/// Sum of part-file sizes under `<upload>/parts` — the on-disk truth
/// used for every byte ledger (meta.total_bytes is only a hint
/// written back for the gauge; a part whose meta write failed can
/// never desynchronise the cap check).
fn parts_bytes(dir: &std::path::Path) -> u64 {
    std::fs::read_dir(dir.join("parts"))
        .map(|parts| {
            parts
                .flatten()
                .filter_map(|p| p.metadata().ok().map(|m| m.len()))
                .sum()
        })
        .unwrap_or(0)
}

/// Per-bucket writer/purge gate state (issue #593). Writers register
/// in `active_writers` before touching the bucket directory and hold
/// the registration until their write commits; a purge sets
/// `purging`, waits for the registration count to drain, then deletes
/// the directory. A writer that only snapshots the gate (and its
/// `generation`) before a purge completes is fenced by the generation
/// bump on completion, so it cannot land after `complete` was
/// reported. A writer arriving after the purge clears `purging`
/// snapshots the new generation and starts a fresh incarnation —
/// the registry layer stops routing data ops to a purged bucket, so
/// at this layer such a write is simply later than the purge.
///
/// This gate is per-process state: tenant writes (this provider)
/// and purge passes (the cell-controller's own provider instance)
/// run in different processes, so the gate is layered over the
/// cross-process flock + generation guard in
/// [`crate::purge`] — writers also hold a shared flock and re-check
/// the on-disk generation under it, and a purge pass takes the
/// exclusive flock (bumping the on-disk generation when it
/// completes) before deleting. The in-process gate remains the
/// same-process exclusion (macOS/BSD flock does not exclude
/// separate opens within one process).
#[derive(Debug)]
struct BucketGate {
    state: Mutex<BucketGateState>,
    drained: Condvar,
}

#[derive(Debug)]
struct BucketGateState {
    active_writers: usize,
    purging: bool,
    generation: u64,
}

impl BucketGate {
    fn new() -> Self {
        Self {
            state: Mutex::new(BucketGateState {
                active_writers: 0,
                purging: false,
                generation: 0,
            }),
            drained: Condvar::new(),
        }
    }

    /// Register one writer against the generation snapshot taken at
    /// gate lookup. Fails while a purge pass owns the bucket and
    /// when the snapshot predates a completed purge (the caller was
    /// descheduled across the whole purge).
    fn register_writer(
        self: &Arc<Self>,
        generation: u64,
    ) -> Result<BucketWriteGuard, ProviderError> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.purging || state.generation != generation {
            return Err(ProviderError::R2Overloaded);
        }
        state.active_writers = state.active_writers.saturating_add(1);
        drop(state);
        Ok(BucketWriteGuard {
            gate: self.clone(),
            fs_guard: None,
        })
    }
}

/// One registered bucket writer. Holds no lock while alive — only
/// the registration — so holding it across tenant/upload lock
/// acquisition and across `.await` (it moves into the write's
/// `spawn_blocking` closure) cannot deadlock the purge drain: the
/// purge condvar wait releases the state lock, and this guard only
/// re-acquires it briefly on drop to unregister.
struct BucketWriteGuard {
    gate: Arc<BucketGate>,
    /// Cross-process shared flock guard (issue #593), taken by
    /// [`FsR2Inner::begin_bucket_write`] after the in-process
    /// registration. Guards built directly via
    /// [`BucketGate::register_writer`] (tests) carry none.
    fs_guard: Option<crate::purge::SharedPurgeGuard>,
}

impl Drop for BucketWriteGuard {
    fn drop(&mut self) {
        let mut state = self.gate.state.lock().unwrap_or_else(|e| e.into_inner());
        state.active_writers = state.active_writers.saturating_sub(1);
        if state.active_writers == 0 {
            self.gate.drained.notify_all();
        }
    }
}

#[cfg(test)]
type GetHook = Arc<dyn Fn() + Send + Sync>;

/// Test-only seam between the precondition read and the response read
/// of `FsR2Provider::get`, so a regression test can install a newer
/// object version exactly in that window (issue #605). Compiled out of
/// production builds.
#[cfg(test)]
#[derive(Clone, Default)]
struct GetBarrier(Arc<Mutex<Option<GetHook>>>);

#[cfg(test)]
impl std::fmt::Debug for GetBarrier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("GetBarrier")
    }
}

#[cfg(test)]
impl GetBarrier {
    /// Install a one-shot callback run by the next `get`.
    fn install(&self, hook: impl Fn() + Send + Sync + 'static) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(hook));
    }

    /// Run the installed callback, if any, and clear it.
    fn run(&self) {
        let hook = self.0.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(hook) = hook {
            hook();
        }
    }
}

/// Shared mutable state — an `Arc` so `spawn_blocking` closures can
/// own a handle without borrowing the provider across `.await`.
#[derive(Debug)]
struct FsR2Inner {
    root: PathBuf,
    max_object_bytes: u64,
    /// Unfinished-upload lifetime (configurable; default 7 days).
    upload_ttl_ms: i64,
    /// Per-tenant (cross-bucket) staged-bytes ceiling enforced at
    /// `uploadPart` (default `4 × max_object_bytes` — a few max-size
    /// uploads in flight, never a disk-filling backlog).
    staging_max_bytes_per_tenant: u64,
    /// Per-tenant (cross-bucket) active-upload ceiling enforced at
    /// `create` (default 64).
    max_active_uploads: usize,
    /// Per-list-call index-row scan ceiling (default
    /// [`R2_MAX_LIST_SCAN_KEYS`]); tests lower it to exercise the
    /// refusal path.
    max_list_scan_keys: usize,
    /// Per-upload serialisation for complete/abort/part ops.
    locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    /// Per-tenant serialisation for quota accounting (create count +
    /// staged-bytes checks). Lock order is strictly tenant → upload;
    /// nothing holding an upload lock may acquire a tenant lock.
    tenant_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    /// Per-object serialisation for the conditional check-and-write
    /// (issue #620): `put`'s current-state read, `onlyIf` evaluation
    /// and commit, `delete`'s unlink, and multipart `complete`'s
    /// final commit for one key run under its lock, so two racing
    /// writers cannot both observe the pre-write state. Lock order
    /// extends the chain above: tenant → upload → object (multipart
    /// complete takes the object lock, under its upload lock, only
    /// for the final commit); nothing holding an object lock may
    /// acquire a tenant or upload lock.
    object_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    /// Per-bucket writer/purge gates (issue #593): every op that
    /// writes under a bucket directory registers before its first
    /// filesystem write, and purge drains the registrations before
    /// deleting. The map mutex is only ever held briefly for lookup
    /// (map → gate state, the one allowed nesting order); the gate
    /// state lock is held only for counter/flag updates, never
    /// across IO.
    bucket_gates: Mutex<HashMap<String, Arc<BucketGate>>>,
    /// Issue #605 regression seam (tests only).
    #[cfg(test)]
    get_barrier: GetBarrier,
}

impl FsR2Inner {
    /// Lock serialising ops on one existing upload. `Ok(None)` means
    /// the staging directory is already gone, so terminal or unknown
    /// upload ids are refused before a map entry is allocated.
    fn upload_lock(
        &self,
        bucket: &std::path::Path,
        id: &str,
    ) -> Result<Option<Arc<Mutex<()>>>, ProviderError> {
        if !upload_dir(bucket, id).is_dir() {
            return Ok(None);
        }
        let key = format!("{}/{}", bucket.display(), id);
        let mut map = self.locks.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(lock) = map.get(&key) {
            return Ok(Some(lock.clone()));
        }
        if map.len() >= MAX_UPLOAD_LOCKS {
            // Idle entries are only cache state: strong_count == 1 means
            // no operation can still use them, so they can be reclaimed
            // before the hard ceiling is enforced.
            map.retain(|_, held| Arc::strong_count(held) > 1);
            if map.len() >= MAX_UPLOAD_LOCKS {
                return Err(ProviderError::R2Overloaded);
            }
        }
        let lock = Arc::new(Mutex::new(()));
        map.insert(key, lock.clone());
        Ok(Some(lock))
    }

    /// Drop the map entry iff the caller is its last user: the map's
    /// `Arc` plus the caller's clone are the only two references
    /// (`strong_count == 2`), checked under the map lock so no clone can
    /// slip in between check and removal. A concurrent waiter keeps the
    /// entry alive and the last finisher removes it.
    fn drop_upload_lock_if_last(&self, bucket: &std::path::Path, id: &str, lock: &Arc<Mutex<()>>) {
        let key = format!("{}/{}", bucket.display(), id);
        let mut map = self.locks.lock().unwrap_or_else(|e| e.into_inner());
        if map
            .get(&key)
            .is_some_and(|held| Arc::ptr_eq(held, lock) && Arc::strong_count(lock) == 2)
        {
            map.remove(&key);
        }
    }

    /// Run `f` under an existing upload's lock, or run `missing` without
    /// allocating a lock when the upload staging directory is gone. The
    /// lock entry is dropped after `f` finishes on every result path, so
    /// validation failures cannot accumulate entries.
    fn with_staged_upload_lock<T>(
        &self,
        bucket: &std::path::Path,
        id: &str,
        missing: impl FnOnce() -> Result<T, ProviderError>,
        f: impl FnOnce() -> Result<T, ProviderError>,
    ) -> Result<T, ProviderError> {
        let Some(lock) = self.upload_lock(bucket, id)? else {
            return missing();
        };
        let result = {
            let _guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            f()
        };
        self.drop_upload_lock_if_last(bucket, id, &lock);
        result
    }

    /// Lock serialising per-tenant quota decisions (create count and
    /// staged-bytes checks are atomic under it).
    fn tenant_lock(&self, tdir: &std::path::Path) -> Arc<Mutex<()>> {
        let mut map = self.tenant_locks.lock().unwrap_or_else(|e| e.into_inner());
        map.entry(format!("{}", tdir.display()))
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    /// Drop the tenant-lock entry iff it is idle: the map's `Arc`
    /// is the only reference (`strong_count == 1`, checked under
    /// the map lock so no clone can slip in between check and
    /// removal). An in-flight op holding the lock keeps its entry;
    /// a later op re-creates a fresh one. Called on tenant purge
    /// so locks do not accumulate per tenant ever seen (issue
    /// #400) — removing an idle entry can never split mutual
    /// exclusion because no holder exists at removal time.
    fn drop_tenant_lock_if_idle(&self, tdir: &std::path::Path) {
        let mut map = self.tenant_locks.lock().unwrap_or_else(|e| e.into_inner());
        let key = format!("{}", tdir.display());
        if map
            .get(&key)
            .is_some_and(|held| Arc::strong_count(held) == 1)
        {
            map.remove(&key);
        }
    }

    /// Lock serialising writers of one object file (issue #620),
    /// keyed by object path so tenant, bucket and key all participate.
    /// Fails as overloaded before allocating an entry when the map is
    /// at its ceiling with every entry still referenced by an
    /// in-flight writer (idle entries are reclaimed first, exactly
    /// as in [`Self::upload_lock`]).
    fn object_lock(&self, path: &std::path::Path) -> Result<Arc<Mutex<()>>, ProviderError> {
        let key = format!("{}", path.display());
        let mut map = self.object_locks.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(lock) = map.get(&key) {
            return Ok(lock.clone());
        }
        if map.len() >= MAX_OBJECT_LOCKS {
            map.retain(|_, held| Arc::strong_count(held) > 1);
            if map.len() >= MAX_OBJECT_LOCKS {
                return Err(ProviderError::R2Overloaded);
            }
        }
        let lock = Arc::new(Mutex::new(()));
        map.insert(key, lock.clone());
        Ok(lock)
    }

    /// Drop the object-lock entry iff the caller is its last user.
    /// The caller's clone is taken by value and dropped under the map
    /// lock before the refcount is checked, so two back-to-back
    /// finishers cannot both count their own clone and both keep the
    /// entry. Holding the map lock across the check means no
    /// `object_lock` caller can clone the map entry before removal; a
    /// concurrent waiter already holds its own reference and keeps the
    /// entry alive for that waiter to remove when it finishes.
    fn drop_object_lock_if_last(&self, path: &std::path::Path, lock: Arc<Mutex<()>>) {
        let key = format!("{}", path.display());
        let mut map = self.object_locks.lock().unwrap_or_else(|e| e.into_inner());
        if !map.get(&key).is_some_and(|held| Arc::ptr_eq(held, &lock)) {
            return;
        }
        drop(lock);
        if map
            .get(&key)
            .is_some_and(|held| Arc::strong_count(held) == 1)
        {
            map.remove(&key);
        }
    }

    /// Run `f` under one object's lock, dropping the lock-map entry
    /// after `f` finishes on every result path. The guard is released
    /// before the entry is dropped: a latecomer either cloned the old
    /// `Arc` before removal and serializes on it, or creates a fresh
    /// entry after the previous holder fully finished — removal can
    /// never split mutual exclusion (same discipline as the upload
    /// and per-digest locks). Callers run on the blocking threadpool:
    /// the std mutex may wait across slow filesystem commits.
    fn with_object_lock<T>(
        &self,
        path: &std::path::Path,
        f: impl FnOnce() -> Result<T, ProviderError>,
    ) -> Result<T, ProviderError> {
        let lock = self.object_lock(path)?;
        let result = {
            let _guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            f()
        };
        self.drop_object_lock_if_last(path, lock);
        result
    }

    /// Gate for one bucket directory plus the generation snapshot
    /// taken under the map lock (map → gate state is the only
    /// nesting order; both locks are released before any IO).
    fn bucket_gate_snapshot(&self, bdir: &std::path::Path) -> (Arc<BucketGate>, u64) {
        let mut map = self.bucket_gates.lock().unwrap_or_else(|e| e.into_inner());
        let gate = map
            .entry(format!("{}", bdir.display()))
            .or_insert_with(|| Arc::new(BucketGate::new()))
            .clone();
        let generation = gate
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .generation;
        (gate, generation)
    }

    fn bucket_gate(&self, bdir: &std::path::Path) -> Arc<BucketGate> {
        self.bucket_gate_snapshot(bdir).0
    }

    /// Register a writer for `bdir` — call before the first
    /// filesystem write under the bucket directory (put's
    /// `ensure_secure_dir`, multipart create/part/complete). While
    /// the returned guard lives, a purge of this bucket waits in
    /// its drain instead of deleting; a writer arriving after the
    /// purge sets `purging` (or holding a pre-purge generation) is
    /// refused with `R2_OVERLOADED` before allocating anything.
    fn begin_bucket_write(
        &self,
        bdir: &std::path::Path,
    ) -> Result<BucketWriteGuard, ProviderError> {
        // Cross-process snapshot first (issue #593): writers and
        // purge passes live in different processes, so the
        // in-process gate below cannot see a purge in the other
        // process. Each snapshot is re-checked under its own lock
        // (in-process generation at registration, on-disk
        // generation under the shared flock), so a writer
        // descheduled across a completed purge in either process
        // is fenced by whichever re-check runs after it.
        let lock_paths = crate::purge::purge_lock_paths(bdir);
        let fs_snapshot = crate::purge::snapshot_purge_generation(&lock_paths)
            .map_err(|_| ProviderError::R2ProviderUnavailable(None))?;
        let (gate, generation) = self.bucket_gate_snapshot(bdir);
        let mut guard = gate.register_writer(generation)?;
        guard.fs_guard = Some(
            crate::purge::acquire_shared_purge_guard(&lock_paths, fs_snapshot).map_err(
                |e| match e {
                    crate::purge::PurgeLockError::Blocked => ProviderError::R2Overloaded,
                    crate::purge::PurgeLockError::Io => ProviderError::R2ProviderUnavailable(None),
                },
            )?,
        );
        Ok(guard)
    }

    /// Drop the bucket-gate map entry iff it is idle: the map's
    /// `Arc` is the only reference (`strong_count == 1`, checked
    /// under the map lock as in [`Self::drop_tenant_lock_if_idle`]),
    /// no writer is registered, and no purge owns the bucket.
    /// Called after a purge pass so gate entries do not accumulate
    /// per bucket ever seen; a holder of a stale gate clone keeps
    /// that gate object alive and its generation check still fences
    /// it after the map entry is gone.
    fn drop_bucket_gate_if_idle(&self, bdir: &std::path::Path) {
        let mut map = self.bucket_gates.lock().unwrap_or_else(|e| e.into_inner());
        let key = format!("{}", bdir.display());
        let Some(gate) = map.get(&key) else {
            return;
        };
        if Arc::strong_count(gate) != 1 {
            return;
        }
        let state = gate.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.active_writers == 0 && !state.purging {
            drop(state);
            map.remove(&key);
        }
    }

    /// One bounded purge pass for `dir` under the bucket gate
    /// (issue #593): claim the bucket (`purging`), wait for every
    /// writer registered before the claim to drain — its writes
    /// then precede the deletions and are removed by them — refuse
    /// writers that arrive meanwhile, and bump the generation iff
    /// the pass completes so a descheduled pre-purge writer cannot
    /// register afterwards. Concurrent purge passes serialize on
    /// the same flag. Runs on the blocking threadpool: the drain
    /// wait is a condvar wait and the deletions are synchronous IO.
    ///
    /// Writer processes are other processes (the cell-controller
    /// purge runs its own provider instance), so after the
    /// in-process drain the pass also takes the cross-process
    /// exclusive flock ([`crate::purge`]) and holds it across the
    /// deletions: writers that registered in their own process
    /// before the claim finish first (their objects are deleted
    /// here), writers arriving meanwhile are refused at their
    /// shared-flock attempt, and a completed pass bumps the
    /// on-disk generation so a writer descheduled across the
    /// whole pass is fenced by its re-check. A pass that cannot
    /// take the exclusive lock within the deadline reports
    /// incomplete with nothing deleted, like a drain timeout.
    fn purge_prefix_block(
        &self,
        dir: &std::path::Path,
        max_files: usize,
        deadline: std::time::Instant,
    ) -> Result<crate::purge::PurgeOutcome, ProviderError> {
        let incomplete = || {
            Ok(crate::purge::PurgeOutcome {
                deleted: 0,
                complete: false,
            })
        };
        let gate = self.bucket_gate(dir);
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
                drop(state);
                drop(gate);
                self.drop_bucket_gate_if_idle(dir);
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
                // Fail this pass without bumping the generation: the
                // writers that outlived the budget still belong to this
                // bucket incarnation, and a later purge pass can claim
                // the gate instead of every purge wedging behind them.
                state.purging = false;
                gate.drained.notify_all();
                drop(state);
                drop(gate);
                self.drop_bucket_gate_if_idle(dir);
                return incomplete();
            }
        }
        // Cross-process claim (issue #593): poll for the exclusive
        // flock until the same deadline. Writers in other
        // processes holding the shared lock finish their writes
        // first; their objects then precede the deletions below.
        let lock_paths = crate::purge::purge_lock_paths(dir);
        let fs_guard = match crate::purge::acquire_exclusive_purge_guard(&lock_paths, deadline) {
            Ok(Some(guard)) => guard,
            Ok(None) => {
                let mut state = gate.state.lock().unwrap_or_else(|e| e.into_inner());
                state.purging = false;
                gate.drained.notify_all();
                drop(state);
                drop(gate);
                self.drop_bucket_gate_if_idle(dir);
                return incomplete();
            }
            Err(_) => {
                let mut state = gate.state.lock().unwrap_or_else(|e| e.into_inner());
                state.purging = false;
                gate.drained.notify_all();
                drop(state);
                drop(gate);
                self.drop_bucket_gate_if_idle(dir);
                return Err(ProviderError::R2ProviderUnavailable(None));
            }
        };
        let mut outcome = crate::purge::purge_dir_bounded_block(dir, max_files);
        if matches!(
            outcome,
            Ok(crate::purge::PurgeOutcome { complete: true, .. })
        ) && fs_guard.bump_generation().is_err()
        {
            // The on-disk fence could not be advanced: reporting
            // complete would let a writer descheduled across this
            // pass land afterwards, so downgrade to incomplete —
            // the next pass re-confirms (the directory is already
            // gone) and retries the bump.
            if let Ok(done) = outcome {
                outcome = Ok(crate::purge::PurgeOutcome {
                    deleted: done.deleted,
                    complete: false,
                });
            }
        }
        {
            let mut state = gate.state.lock().unwrap_or_else(|e| e.into_inner());
            if matches!(
                outcome,
                Ok(crate::purge::PurgeOutcome { complete: true, .. })
            ) {
                state.generation = state.generation.wrapping_add(1);
            }
            state.purging = false;
            gate.drained.notify_all();
        }
        drop(fs_guard);
        drop(gate);
        self.drop_bucket_gate_if_idle(dir);
        outcome
    }

    /// Staged bytes for the whole tenant across every bucket —
    /// disk truth, same ledger as the part/quota checks.
    fn tenant_staging_bytes(&self, tdir: &std::path::Path) -> u64 {
        let mut total = 0u64;
        let Ok(buckets) = std::fs::read_dir(tdir) else {
            return 0;
        };
        for bucket in buckets.flatten() {
            let Ok(uploads) = std::fs::read_dir(staging_dir(&bucket.path())) else {
                continue;
            };
            for entry in uploads.flatten() {
                total = total.saturating_add(parts_bytes(&entry.path()));
            }
        }
        total
    }
}

/// Local-filesystem R2 backend (standalone mode).
///
/// Multipart ops run inside `spawn_blocking` (all staging IO and both
/// lock domains live in the blocking closure) so slow disks can never
/// stall tokio worker threads; a dropped join handle still lets the
/// closure finish — every write is atomic-rename, so a cancelled
/// upload_part either commits whole or not at all.
#[derive(Debug)]
pub struct FsR2Provider {
    inner: Arc<FsR2Inner>,
}

impl FsR2Provider {
    /// `root` must be `0700` — created if absent (service-owned dir).
    pub fn new(root: PathBuf, max_object_bytes: u64) -> std::io::Result<Self> {
        of_securefs::ensure_secure_dir(&root)?;
        Ok(Self {
            inner: Arc::new(FsR2Inner {
                root,
                max_object_bytes,
                upload_ttl_ms: R2_MULTIPART_DEFAULT_TTL_MS,
                staging_max_bytes_per_tenant: max_object_bytes.saturating_mul(4),
                max_active_uploads: R2_MULTIPART_MAX_ACTIVE_UPLOADS,
                max_list_scan_keys: R2_MAX_LIST_SCAN_KEYS,
                locks: Mutex::new(HashMap::new()),
                tenant_locks: Mutex::new(HashMap::new()),
                object_locks: Mutex::new(HashMap::new()),
                bucket_gates: Mutex::new(HashMap::new()),
                #[cfg(test)]
                get_barrier: GetBarrier::default(),
            }),
        })
    }

    /// Single-part object byte cap this provider enforces.
    pub fn max_object_bytes(&self) -> u64 {
        self.inner.max_object_bytes
    }

    /// Override the unfinished-upload TTL (GC horizon).
    pub fn with_upload_ttl_ms(mut self, ttl_ms: i64) -> Self {
        Arc::get_mut(&mut self.inner)
            .expect("builder runs before sharing")
            .upload_ttl_ms = ttl_ms;
        self
    }

    /// Override the per-tenant staged-bytes ceiling.
    pub fn with_staging_max_bytes_per_tenant(mut self, max: u64) -> Self {
        Arc::get_mut(&mut self.inner)
            .expect("builder runs before sharing")
            .staging_max_bytes_per_tenant = max;
        self
    }

    /// Override the per-tenant active-upload ceiling.
    pub fn with_max_active_uploads(mut self, max: usize) -> Self {
        Arc::get_mut(&mut self.inner)
            .expect("builder runs before sharing")
            .max_active_uploads = max;
        self
    }

    /// Override the per-list-call index scan ceiling (tests).
    pub fn with_max_list_scan_keys(mut self, max: usize) -> Self {
        Arc::get_mut(&mut self.inner)
            .expect("builder runs before sharing")
            .max_list_scan_keys = max;
        self
    }

    /// Bounded staging GC: remove `.multipart/<id>` dirs whose
    /// `expires_ms` passed, plus orphans — dirs with a missing or
    /// corrupt `meta.json` (or a non-upload-id name) whose directory
    /// mtime is older than the TTL. Without the mtime fallback an
    /// upload whose meta write failed at create would pin staging
    /// bytes forever. Returns a per-reason [`SweepReport`]. Safe to
    /// run concurrently — each removal takes the per-upload lock and
    /// re-checks under it.
    pub fn sweep_staging(&self) -> std::io::Result<SweepReport> {
        self.inner.sweep_staging()
    }

    /// Current staged byte totals `(tenant, bucket, bytes)` — disk
    /// truth (sums `parts/` files), emitted by the binary as the
    /// `staging_bytes` gauge.
    pub fn staging_bytes(&self) -> std::io::Result<Vec<(String, String, u64)>> {
        self.inner.staging_bytes()
    }
}

/// Staging-GC outcome split by reclamation reason.
#[derive(Clone, Copy, Debug, Default)]
pub struct SweepReport {
    /// Uploads removed because `meta.expires_ms` passed.
    pub expired: u64,
    /// Uploads removed because meta was absent/corrupt (or the dir
    /// name was never a valid upload id) and dir mtime aged past TTL.
    pub orphans: u64,
    /// Part bytes freed by all removals.
    pub bytes_freed: u64,
}

impl FsR2Inner {
    fn sweep_staging(&self) -> std::io::Result<SweepReport> {
        let now = now_ms();
        let mut report = SweepReport::default();
        let Ok(tenants) = std::fs::read_dir(&self.root) else {
            return Ok(report);
        };
        for tenant in tenants.flatten() {
            let Ok(buckets) = std::fs::read_dir(tenant.path()) else {
                continue;
            };
            for bucket in buckets.flatten() {
                let staging = staging_dir(&bucket.path());
                let Ok(uploads) = std::fs::read_dir(&staging) else {
                    continue;
                };
                for entry in uploads.flatten() {
                    let dir = entry.path();
                    let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                        continue;
                    };
                    enum Stale {
                        Expired,
                        Orphan,
                    }
                    // A dir is reclaimable when its meta says expired,
                    // or when it can never be a live upload (bad name /
                    // unreadable meta) and nothing has touched it
                    // within the TTL. mtime tracks staging activity —
                    // a stalled-but-written upload keeps refreshing it.
                    let stale = match read_meta(&dir) {
                        Ok(Some(meta)) if meta.expires_ms <= now => Some(Stale::Expired),
                        Ok(Some(_)) => None,
                        _ if !valid_upload_id(&name)
                            || matches!(read_meta(&dir), Ok(None) | Err(_)) =>
                        {
                            let aged = entry
                                .metadata()
                                .and_then(|m| m.modified())
                                .ok()
                                .and_then(|mtime| {
                                    mtime
                                        .elapsed()
                                        .ok()
                                        .map(|e| e.as_millis() as i64 > self.upload_ttl_ms)
                                })
                                .unwrap_or(false);
                            aged.then_some(Stale::Orphan)
                        }
                        _ => None,
                    };
                    let Some(stale) = stale else {
                        continue;
                    };
                    let lock = match self.upload_lock(&bucket.path(), &name) {
                        Ok(Some(lock)) => lock,
                        _ => continue,
                    };
                    let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                    let bytes = parts_bytes(&dir);
                    // Re-check under the lock — a concurrent op may have
                    // completed or refreshed the upload since listing.
                    let still_stale = match read_meta(&dir) {
                        Ok(Some(meta)) => meta.expires_ms <= now,
                        Ok(None) | Err(_) => matches!(stale, Stale::Orphan),
                    };
                    if still_stale && std::fs::remove_dir_all(&dir).is_ok() {
                        match stale {
                            Stale::Expired => report.expired += 1,
                            Stale::Orphan => report.orphans += 1,
                        }
                        report.bytes_freed += bytes;
                    }
                    drop(guard);
                    self.drop_upload_lock_if_last(&bucket.path(), &name, &lock);
                }
            }
        }
        Ok(report)
    }

    fn staging_bytes(&self) -> std::io::Result<Vec<(String, String, u64)>> {
        let mut out = Vec::new();
        let Ok(tenants) = std::fs::read_dir(&self.root) else {
            return Ok(out);
        };
        for tenant in tenants.flatten() {
            let Some(tname) = tenant.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let Ok(buckets) = std::fs::read_dir(tenant.path()) else {
                continue;
            };
            for bucket in buckets.flatten() {
                let staging = staging_dir(&bucket.path());
                let Ok(uploads) = std::fs::read_dir(&staging) else {
                    continue;
                };
                let mut total = 0u64;
                for entry in uploads.flatten() {
                    total = total.saturating_add(parts_bytes(&entry.path()));
                }
                if let (Some(t), Some(b)) = (
                    of_securefs::segment_decode(&tname),
                    bucket
                        .file_name()
                        .to_str()
                        .and_then(of_securefs::segment_decode),
                ) {
                    out.push((t, b, total));
                }
            }
        }
        Ok(out)
    }
}

/// Incremental object checksum state — the streaming equivalent of
/// `hash_bytes`, so `complete` never materialises the whole object.
struct ObjHasher {
    md5: md5::Context,
    sha1: sha1::Sha1,
    sha256: sha2::Sha256,
    sha384: sha2::Sha384,
    sha512: sha2::Sha512,
}

impl ObjHasher {
    fn new() -> Self {
        use sha2::Digest;
        Self {
            md5: md5::Context::new(),
            sha1: sha1::Sha1::new(),
            sha256: sha2::Sha256::new(),
            sha384: sha2::Sha384::new(),
            sha512: sha2::Sha512::new(),
        }
    }
    fn update(&mut self, chunk: &[u8]) {
        use sha2::Digest;
        self.md5.consume(chunk);
        self.sha1.update(chunk);
        self.sha256.update(chunk);
        self.sha384.update(chunk);
        self.sha512.update(chunk);
    }
    fn finish(self) -> super::wire::R2ComputedChecksums {
        use sha2::Digest;
        super::wire::R2ComputedChecksums {
            md5: self.md5.compute().0,
            sha1: self.sha1.finalize().into(),
            sha256: self.sha256.finalize().into(),
            sha384: self.sha384.finalize().into(),
            sha512: self.sha512.finalize().into(),
        }
    }
}

/// `write_object` layout (`[u32 hdr][JSON hdr][body]`) without
/// buffering the body: header+json first, then a streamed copy from
/// `body_src`. Same atomic contract as `of_securefs::atomic_write`
/// (unique tmp → fsync → mode → rename → dir fsync).
fn write_object_streaming(
    path: &std::path::Path,
    metadata: &R2ObjectMetadata,
    body_src: &std::path::Path,
) -> std::io::Result<()> {
    use std::io::Write;
    let hb = serde_json::to_vec(metadata)?;
    let dir = path.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "path has no parent")
    })?;
    let tmp = dir.join(format!(
        ".{}.tmp-mp-{}",
        path.file_name().unwrap_or_default().to_string_lossy(),
        uuid::Uuid::now_v7().simple()
    ));
    let result = (|| -> std::io::Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        file.write_all(&(hb.len() as u32).to_le_bytes())?;
        file.write_all(&hb)?;
        let mut src = std::fs::File::open(body_src)?;
        std::io::copy(&mut src, &mut file)?;
        file.sync_all()?;
        drop(file);
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result?;
    let dir_file = std::fs::File::open(dir)?;
    dir_file.sync_all()
}

/// Streaming concat of listed part files into `tmp_out`: verifies
/// each supplied etag against the streamed bytes, returns per-part
/// md5 hex, sizes, and the object checksums. Early-aborts when the
/// running total exceeds `cap`.
fn concat_parts(
    dir: &std::path::Path,
    tmp_out: &std::path::Path,
    parts: &[R2UploadedPart],
    cap: u64,
) -> Result<(Vec<String>, Vec<u64>, super::wire::R2ComputedChecksums), ProviderError> {
    use std::io::{Read, Write};
    let mut tmp = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(tmp_out)
        .map_err(|_| ProviderError::R2ProviderUnavailable(None))?;
    let mut md5s = Vec::with_capacity(parts.len());
    let mut sizes = Vec::with_capacity(parts.len());
    let mut hasher = ObjHasher::new();
    let mut total = 0u64;
    let result = (|| -> Result<_, ProviderError> {
        let mut buf = vec![0u8; 64 * 1024];
        for listed in parts {
            let part_path = dir.join("parts").join(format!("{:08}", listed.part_number));
            let mut file = std::fs::File::open(&part_path).map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    ProviderError::R2MultipartInvalid
                } else {
                    ProviderError::R2ProviderUnavailable(None)
                }
            })?;
            let mut part_md5 = md5::Context::new();
            let mut part_size = 0u64;
            loop {
                let n = file
                    .read(&mut buf)
                    .map_err(|_| ProviderError::R2ProviderUnavailable(None))?;
                if n == 0 {
                    break;
                }
                let chunk = &buf[..n];
                tmp.write_all(chunk)
                    .map_err(|_| ProviderError::R2ProviderUnavailable(None))?;
                part_md5.consume(chunk);
                hasher.update(chunk);
                part_size += n as u64;
                total += n as u64;
                if total > cap {
                    return Err(ProviderError::R2ObjectTooLarge);
                }
            }
            let etag = format!("{:x}", part_md5.compute());
            if !etag_matches(&listed.etag, &etag) {
                return Err(ProviderError::R2MultipartInvalid);
            }
            md5s.push(etag);
            sizes.push(part_size);
        }
        tmp.sync_all()
            .map_err(|_| ProviderError::R2ProviderUnavailable(None))?;
        Ok((md5s, sizes, hasher.finish()))
    })();
    if result.is_err() {
        drop(tmp);
        let _ = std::fs::remove_file(tmp_out);
    }
    result
}

#[async_trait]
impl R2Provider for FsR2Provider {
    async fn head(
        &self,
        ctx: &BindingContext,
        key: &str,
    ) -> Result<Option<R2ObjectMetadata>, ProviderError> {
        let path = object_path(&bucket_dir(&self.inner.root, ctx), key);
        tokio::task::spawn_blocking(move || {
            Ok(read_object(&path, false)
                .map_err(|_| ProviderError::R2ProviderUnavailable(None))?
                .map(|(m, _)| m))
        })
        .await
        .map_err(|_| ProviderError::R2ProviderUnavailable(None))?
    }

    async fn get(
        &self,
        ctx: &BindingContext,
        key: &str,
        range: Option<R2Range>,
        only_if: Option<&R2Condition>,
        ssec_key: Option<&R2SsecKey>,
    ) -> Result<R2GetResult, ProviderError> {
        // A local store cannot honor SSE-C; fail closed rather than
        // returning plaintext for an encrypted-object request.
        if ssec_key.is_some() {
            return Err(ProviderError::R2SsecInvalid);
        }
        let path = object_path(&bucket_dir(&self.inner.root, ctx), key);
        let condition = only_if.cloned();
        let max_object_bytes = self.inner.max_object_bytes;
        #[cfg(test)]
        let barrier = self.inner.get_barrier.clone();
        tokio::task::spawn_blocking(move || {
            // A failing condition is decided from a header-only read so a
            // cache revalidation miss never pays for the body read.
            if let Some(condition) = &condition {
                let Some((meta, _)) = read_object(&path, false)
                    .map_err(|_| ProviderError::R2ProviderUnavailable(None))?
                else {
                    return Ok(R2GetResult::Missing);
                };
                if !condition.matches_object(&meta.etag, meta.uploaded) {
                    return Ok(R2GetResult::Precondition(meta));
                }
            }
            // Issue #605: `put` commits by renaming a new version over the
            // path, so a second open can observe a different version than
            // the one the condition matched. The response metadata and body
            // therefore come from this single read, and `onlyIf` is
            // re-evaluated against that same read: a version that fails the
            // condition is refused with its own metadata instead of being
            // returned under the previous etag, size and version.
            #[cfg(test)]
            barrier.run();
            let Some((meta, body)) = read_object_capped(&path, max_object_bytes)
                .map_err(|_| ProviderError::R2ProviderUnavailable(None))?
            else {
                return Ok(R2GetResult::Missing);
            };
            if let Some(condition) = &condition {
                if !condition.matches_object(&meta.etag, meta.uploaded) {
                    return Ok(R2GetResult::Precondition(meta));
                }
            }
            let body = body.unwrap_or_default();
            let mut meta = meta;
            if let Some(range) = range {
                let (start, end) = resolve_range(range, body.len() as u64)?;
                meta.range = Some(R2Range {
                    offset: Some(start),
                    length: Some(end - start + 1),
                    suffix: None,
                });
                return Ok(R2GetResult::Body(
                    meta,
                    body[start as usize..=end as usize].to_vec(),
                ));
            }
            Ok(R2GetResult::Body(meta, body))
        })
        .await
        .map_err(|_| ProviderError::R2ProviderUnavailable(None))?
    }

    async fn put(
        &self,
        ctx: &BindingContext,
        key: &str,
        body: &[u8],
        options: &R2PutOptions,
    ) -> Result<Option<R2ObjectMetadata>, ProviderError> {
        if options.ssec_key.is_some() {
            return Err(ProviderError::R2SsecInvalid);
        }
        canonical_custom_metadata(&options.custom_metadata)?;
        if body.len() as u64 > self.inner.max_object_bytes {
            return Err(ProviderError::R2ObjectTooLarge);
        }
        let dir = bucket_dir(&self.inner.root, ctx);
        // Issue #593: register before the directory is (re)created —
        // a purge that starts after this waits for this put to drain
        // and deletes its object; a put arriving during a purge is
        // refused here instead of recreating the purged directory.
        let write_guard = self.inner.begin_bucket_write(&dir)?;
        of_securefs::ensure_secure_dir(&dir)
            .map_err(|_| ProviderError::R2ProviderUnavailable(None))?;
        // Hashing is pure, so it stays outside the per-object lock
        // below; the checksum verdict is still only reported after
        // the condition passes, the order the memory backend uses.
        let checksums = hash_bytes(body);
        let inner = self.inner.clone();
        let path = object_path(&dir, key);
        let key = key.to_owned();
        let body = body.to_vec();
        let options = options.clone();
        // Issue #620: the current-state read, `onlyIf` evaluation,
        // checksum verdict and commit run under one per-object lock
        // on the blocking threadpool, so two concurrent conditional
        // puts to the same key cannot both observe the pre-write
        // state and both pass (the memory backend gets the same
        // atomicity from its buckets mutex). Unconditional puts take
        // the lock too: a conditional put must not evaluate against
        // a state an overlapping unconditional put already replaced.
        // The object file and its ordered key row commit under one
        // index write transaction inside the lock, so `list` can seek
        // to the key instead of reading every header in the bucket
        // (#649); opening the index may rebuild it from every object
        // header (a bucket written by an older release) and the write
        // waits on the bucket's SQLite lock, so both run here.
        tokio::task::spawn_blocking(move || {
            // The guard moves with the write: it unregisters only
            // after the commit below, even if the awaiting future
            // is dropped first (the blocking task still runs).
            let _write_guard = write_guard;
            inner.with_object_lock(&path, || {
                let current = read_object(&path, false)
                    .map_err(|_| ProviderError::R2ProviderUnavailable(None))?
                    .map(|(m, _)| m);
                let condition_ok = match (&options.only_if, &current) {
                    (Some(condition), Some(meta)) => {
                        condition.matches_object(&meta.etag, meta.uploaded)
                    }
                    (Some(condition), None) => condition.matches_missing(),
                    (None, _) => true,
                };
                if !condition_ok {
                    return Ok(None);
                }
                if let Some(expected) = &options.checksum {
                    if !checksums.matches(expected) {
                        return Err(ProviderError::R2ChecksumMismatch);
                    }
                }
                let version = uuid::Uuid::now_v7().hyphenated().to_string();
                let etag = hex::encode(checksums.md5);
                let metadata = R2ObjectMetadata {
                    key: key.clone(),
                    version,
                    size: body.len() as u64,
                    etag: etag.clone(),
                    http_etag: format!("\"{etag}\""),
                    uploaded: now_ms(),
                    http_metadata: Some(options.http_metadata.clone()),
                    custom_metadata: Some(options.custom_metadata.clone()),
                    range: None,
                    checksums: checksums.exposed(options.checksum.as_ref()),
                    storage_class: options.storage_class.as_str().to_string(),
                    ssec_key_md5: None,
                };
                let mut index = open_index(&dir)
                    .map_err(|_| ProviderError::R2ProviderUnavailable(None))?
                    .ok_or(ProviderError::R2ProviderUnavailable(None))?;
                index
                    .upsert_with(key.as_bytes(), None, &path, || {
                        write_object(&path, &metadata, &body)
                    })
                    .map_err(|_| ProviderError::R2ProviderUnavailable(None))?;
                Ok(Some(metadata))
            })
        })
        .await
        .map_err(|_| ProviderError::R2ProviderUnavailable(None))?
    }

    async fn delete(&self, ctx: &BindingContext, keys: &[String]) -> Result<(), ProviderError> {
        let dir = bucket_dir(&self.inner.root, ctx);
        // Issue #593: snapshot the cross-process purge generation
        // at entry (before any await), so the blocking closure can
        // fence this delete against a purge that completes while
        // it is queued (see the closure body).
        let lock_paths = crate::purge::purge_lock_paths(&dir);
        let fs_snapshot = crate::purge::snapshot_purge_generation(&lock_paths)
            .map_err(|_| ProviderError::R2ProviderUnavailable(None))?;
        let keys = keys.to_vec();
        let inner = self.inner.clone();
        // One locked index transaction per key: keep the whole loop on
        // the blocking threadpool, off the tokio workers.
        tokio::task::spawn_blocking(move || {
            // Hold the shared cross-process flock across the whole
            // delete when the bucket directory exists: a purge pass
            // in another process then either precedes this delete
            // (the generation re-check refuses a stale delete
            // instead of unlinking a fresh incarnation's object)
            // or waits for it. An absent directory needs no guard:
            // every unlink below is a no-op there.
            let _fs_guard = if dir.is_dir() {
                Some(
                    crate::purge::acquire_shared_purge_guard(&lock_paths, fs_snapshot).map_err(
                        |e| match e {
                            crate::purge::PurgeLockError::Blocked => ProviderError::R2Overloaded,
                            crate::purge::PurgeLockError::Io => {
                                ProviderError::R2ProviderUnavailable(None)
                            }
                        },
                    )?,
                )
            } else {
                None
            };
            let mut index = Index::open_existing(&dir)
                .map_err(|_| ProviderError::R2ProviderUnavailable(None))?;
            for key in &keys {
                let path = object_path(&dir, key);
                // Issue #620: each unlink runs under the same
                // per-object lock as `put`, taken one key at a time,
                // so a delete cannot slip between a conditional put's
                // check and its commit (the memory backend serializes
                // deletes through the same buckets mutex as puts).
                inner.with_object_lock(&path, || {
                    let unlink = || match std::fs::remove_file(&path) {
                        Ok(()) => Ok(()),
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                        Err(e) => Err(e),
                    };
                    // With an index, the unlink and the row delete
                    // share its write lock so a concurrent listing
                    // cannot observe a file removed before its row
                    // (or the reverse).
                    match index.as_mut() {
                        Some(index) => index.remove_with(key.as_bytes(), &path, unlink),
                        None => unlink(),
                    }
                    .map_err(|_| ProviderError::R2ProviderUnavailable(None))
                })?;
            }
            Ok(())
        })
        .await
        .map_err(|_| ProviderError::R2ProviderUnavailable(None))?
    }

    async fn list(
        &self,
        ctx: &BindingContext,
        prefix: &str,
        delimiter: Option<&str>,
        after: Option<&str>,
        limit: u16,
    ) -> Result<R2ListPage, ProviderError> {
        if limit == 0 || limit > R2_MAX_LIST_LIMIT || delimiter.is_some_and(str::is_empty) {
            return Err(ProviderError::R2InvalidOptions);
        }
        if prefix.len() > R2_MAX_KEY_BYTES {
            return Err(ProviderError::R2KeyTooLarge);
        }
        let dir = bucket_dir(&self.inner.root, ctx);
        let prefix = prefix.to_owned();
        let delimiter = delimiter.map(str::to_owned);
        let after = after.map(str::to_owned);
        let deadline = ctx.deadline();
        let max_scan_keys = self.inner.max_list_scan_keys;
        // All index and header IO runs on the blocking threadpool so a
        // slow disk or a large bucket cannot stall tokio workers.
        tokio::task::spawn_blocking(move || {
            list_blocking(
                &dir,
                &prefix,
                delimiter.as_deref(),
                after.as_deref(),
                limit,
                max_scan_keys,
                deadline,
            )
        })
        .await
        .map_err(|_| ProviderError::R2ProviderUnavailable(None))?
    }

    async fn create_multipart(
        &self,
        ctx: &BindingContext,
        key: &str,
        options: &R2MultipartCreateOptions,
    ) -> Result<MultipartCreateResult, ProviderError> {
        if options.ssec_key.is_some() {
            return Err(ProviderError::R2SsecInvalid);
        }
        canonical_custom_metadata(&options.custom_metadata)?;
        let inner = self.inner.clone();
        let tdir = tenant_dir(&inner.root, ctx);
        let bdir = bucket_dir(&inner.root, ctx);
        let key = key.to_string();
        let options = options.clone();
        tokio::task::spawn_blocking(move || {
            inner.create_multipart_block(&tdir, &bdir, &key, &options)
        })
        .await
        .map_err(|_| ProviderError::R2ProviderUnavailable(None))?
    }

    async fn upload_part(
        &self,
        ctx: &BindingContext,
        key: &str,
        upload_id: &str,
        part_number: i32,
        body: &[u8],
        ssec_key: Option<&R2SsecKey>,
    ) -> Result<R2UploadedPart, ProviderError> {
        if ssec_key.is_some() {
            return Err(ProviderError::R2SsecInvalid);
        }
        validate_part_number(part_number as i64)?;
        if body.len() as u64 > self.inner.max_object_bytes {
            return Err(ProviderError::R2ObjectTooLarge);
        }
        if !valid_upload_id(upload_id) {
            return Err(ProviderError::R2MultipartInvalid);
        }
        let inner = self.inner.clone();
        let tdir = tenant_dir(&inner.root, ctx);
        let bdir = bucket_dir(&inner.root, ctx);
        let key = key.to_string();
        let upload_id = upload_id.to_string();
        let body = body.to_vec();
        tokio::task::spawn_blocking(move || {
            inner.upload_part_block(&tdir, &bdir, &key, &upload_id, part_number, &body)
        })
        .await
        .map_err(|_| ProviderError::R2ProviderUnavailable(None))?
    }

    async fn complete_multipart(
        &self,
        ctx: &BindingContext,
        key: &str,
        upload_id: &str,
        parts: &[R2UploadedPart],
    ) -> Result<Option<R2ObjectMetadata>, ProviderError> {
        validate_complete_parts(parts)?;
        if !valid_upload_id(upload_id) {
            return Err(ProviderError::R2MultipartInvalid);
        }
        let inner = self.inner.clone();
        let bdir = bucket_dir(&inner.root, ctx);
        let key = key.to_string();
        let upload_id = upload_id.to_string();
        let parts = parts.to_vec();
        tokio::task::spawn_blocking(move || {
            inner.complete_multipart_block(&bdir, &key, &upload_id, &parts)
        })
        .await
        .map_err(|_| ProviderError::R2ProviderUnavailable(None))?
    }

    async fn abort_multipart(
        &self,
        ctx: &BindingContext,
        key: &str,
        upload_id: &str,
    ) -> Result<(), ProviderError> {
        if !valid_upload_id(upload_id) {
            return Err(ProviderError::R2MultipartInvalid);
        }
        let inner = self.inner.clone();
        let bdir = bucket_dir(&inner.root, ctx);
        let key = key.to_string();
        let upload_id = upload_id.to_string();
        tokio::task::spawn_blocking(move || inner.abort_multipart_block(&bdir, &key, &upload_id))
            .await
            .map_err(|_| ProviderError::R2ProviderUnavailable(None))?
    }
}

/// Retry/idempotency decision for a complete whose staging directory is
/// already gone. The committed object decides: a stored etag matching the
/// composite derived from THIS request's part list means the exact
/// requested content is what was committed; otherwise the typed invalid
/// stands.
fn complete_multipart_missing(
    bdir: &std::path::Path,
    key: &str,
    parts: &[R2UploadedPart],
) -> Result<Option<R2ObjectMetadata>, ProviderError> {
    let expected = multipart_etag(
        &parts
            .iter()
            .map(|p| p.etag.trim_matches('"').to_string())
            .collect::<Vec<_>>(),
    )?;
    let committed = read_object(&object_path(bdir, key), false)
        .map_err(|_| ProviderError::R2ProviderUnavailable(None))?;
    match committed {
        Some((m, _)) if etag_matches(&m.etag, &expected) => Ok(Some(m.completed_multipart())),
        _ => Err(ProviderError::R2MultipartInvalid),
    }
}

/// Blocking multipart bodies — every fs IO and both lock domains run
/// on the blocking threadpool inside `spawn_blocking`.
impl FsR2Inner {
    fn create_multipart_block(
        &self,
        tdir: &std::path::Path,
        bdir: &std::path::Path,
        key: &str,
        options: &R2MultipartCreateOptions,
    ) -> Result<MultipartCreateResult, ProviderError> {
        // Issue #593: register as a bucket writer before creating
        // any directory under `bdir` (a racing purge must either
        // wait for this create or refuse it via the gate).
        let _write_guard = self.begin_bucket_write(bdir)?;
        // Per-tenant lock makes the active-upload count + dir create
        // atomic across buckets — concurrent creates can never slip
        // past the ceiling.
        let tlock = self.tenant_lock(tdir);
        let _tguard = tlock.lock().unwrap_or_else(|e| e.into_inner());
        of_securefs::ensure_secure_dir(bdir)
            .map_err(|_| ProviderError::R2ProviderUnavailable(None))?;
        let staging = staging_dir(bdir);
        of_securefs::ensure_secure_dir(&staging)
            .map_err(|_| ProviderError::R2ProviderUnavailable(None))?;
        // Cross-bucket count under the tenant lock; expired entries
        // are reaped inline.
        let now = now_ms();
        let mut active = 0usize;
        let Ok(buckets) = std::fs::read_dir(tdir) else {
            return Err(ProviderError::R2ProviderUnavailable(None));
        };
        for bucket in buckets.flatten() {
            let Ok(entries) = std::fs::read_dir(staging_dir(&bucket.path())) else {
                continue;
            };
            for entry in entries.flatten() {
                match read_meta(&entry.path()) {
                    Ok(Some(meta)) if meta.expires_ms <= now => {
                        // Inline reaping must not violate the tenant →
                        // upload lock order nor race an in-flight op:
                        // a complete holding this upload's lock may be
                        // mid-concat (expiry is checked before concat
                        // but concat can cross the deadline). try_lock
                        // never blocks — a busy upload is skipped here
                        // and reaped by the periodic sweep instead.
                        let name = entry.file_name().to_string_lossy().into_owned();
                        let lock = match self.upload_lock(&bucket.path(), &name) {
                            Ok(Some(lock)) => lock,
                            _ => continue,
                        };
                        if let Ok(guard) = lock.try_lock() {
                            // Re-check under the upload lock — the entry
                            // may have been removed or refreshed since the
                            // directory listing.
                            let still_expired = matches!(
                                read_meta(&entry.path()),
                                Ok(Some(m)) if m.expires_ms <= now_ms()
                            );
                            if still_expired {
                                let _ = std::fs::remove_dir_all(entry.path());
                            }
                            drop(guard);
                        }
                        self.drop_upload_lock_if_last(&bucket.path(), &name, &lock);
                    }
                    Ok(Some(_)) => active += 1,
                    _ => {}
                }
                if active >= self.max_active_uploads {
                    return Err(ProviderError::R2Overloaded);
                }
            }
        }
        let expires_ms = now + self.upload_ttl_ms;
        let upload_id = uuid::Uuid::now_v7().hyphenated().to_string();
        let dir = upload_dir(bdir, &upload_id);
        std::fs::create_dir_all(dir.join("parts"))
            .map_err(|_| ProviderError::R2ProviderUnavailable(None))?;
        write_meta(
            &dir,
            &FsUploadMeta {
                key: key.to_string(),
                http_metadata: options.http_metadata.clone(),
                custom_metadata: options.custom_metadata.clone(),
                storage_class: options.storage_class.as_str().to_string(),
                expires_ms,
                total_bytes: 0,
            },
        )
        .map_err(|_| ProviderError::R2ProviderUnavailable(None))?;
        Ok(MultipartCreateResult {
            upload_id,
            expires_at_ms: expires_ms,
        })
    }

    fn upload_part_block(
        &self,
        tdir: &std::path::Path,
        bdir: &std::path::Path,
        key: &str,
        upload_id: &str,
        part_number: i32,
        body: &[u8],
    ) -> Result<R2UploadedPart, ProviderError> {
        // Issue #593: register as a bucket writer before staging
        // bytes under `bdir` (see `create_multipart_block`).
        let _write_guard = self.begin_bucket_write(bdir)?;
        // Lock order tenant → upload: the staged-bytes decision must
        // see a stable cross-bucket ledger while the per-upload lock
        // serialises part-file replacement.
        let tlock = self.tenant_lock(tdir);
        let _tguard = tlock.lock().unwrap_or_else(|e| e.into_inner());
        let dir = upload_dir(bdir, upload_id);
        self.with_staged_upload_lock(
            bdir,
            upload_id,
            || -> Result<R2UploadedPart, ProviderError> { Err(ProviderError::R2MultipartInvalid) },
            || {
                let Some(mut meta) =
                    read_meta(&dir).map_err(|_| ProviderError::R2ProviderUnavailable(None))?
                else {
                    return Err(ProviderError::R2MultipartInvalid);
                };
                if meta.key != key || meta.expires_ms <= now_ms() {
                    return Err(ProviderError::R2MultipartInvalid);
                }
                let part_path = dir.join("parts").join(format!("{part_number:08}"));
                let replaced = part_path.metadata().map(|m| m.len()).unwrap_or(0);
                // P1-1: both ledgers read DISK truth under the locks — a part
                // file written but whose meta write failed can never make
                // `replaced > total` (u64 underflow) or desynchronise the cap.
                let staged = parts_bytes(&dir);
                let total = staged - replaced + body.len() as u64;
                if total > self.max_object_bytes {
                    return Err(ProviderError::R2ObjectTooLarge);
                }
                let tenant_staged = self.tenant_staging_bytes(tdir);
                if tenant_staged - replaced + body.len() as u64 > self.staging_max_bytes_per_tenant
                {
                    return Err(ProviderError::R2Overloaded);
                }
                // tmp write + fsync + rename via atomic_write; re-uploading a
                // partNumber replaces the previous part file.
                of_securefs::atomic_write(&part_path, body, 0o600)
                    .map_err(|_| ProviderError::R2ProviderUnavailable(None))?;
                // meta.total_bytes is kept as a gauge hint only — the ledger
                // above is always disk-derived, so this write-back also
                // self-heals any drift left by an earlier partial failure.
                meta.total_bytes = total;
                write_meta(&dir, &meta).map_err(|_| ProviderError::R2ProviderUnavailable(None))?;
                Ok(R2UploadedPart {
                    part_number,
                    etag: part_md5_hex(body),
                })
            },
        )
    }

    fn complete_multipart_block(
        &self,
        bdir: &std::path::Path,
        key: &str,
        upload_id: &str,
        parts: &[R2UploadedPart],
    ) -> Result<Option<R2ObjectMetadata>, ProviderError> {
        // Issue #593: register as a bucket writer before the
        // completed object is written under `bdir`.
        let _write_guard = self.begin_bucket_write(bdir)?;
        let dir = upload_dir(bdir, upload_id);
        self.with_staged_upload_lock(
            bdir,
            upload_id,
            || complete_multipart_missing(bdir, key, parts),
            || {
                let Some(meta) =
                    read_meta(&dir).map_err(|_| ProviderError::R2ProviderUnavailable(None))?
                else {
                    return complete_multipart_missing(bdir, key, parts);
                };
                if meta.key != key || meta.expires_ms <= now_ms() {
                    return Err(ProviderError::R2MultipartInvalid);
                }
                // Stream-concat inside the staging dir: per-part md5 + object
                // checksums computed on the fly; memory stays O(64KiB), never
                // O(2×object).
                // Unique tmp name per attempt — a crash between concat and
                // cleanup must not wedge the upload: the stale file rides out
                // with the staging dir on the next complete/abort/GC.
                let tmp_body = dir.join(format!(".concat-{}.tmp", uuid::Uuid::now_v7().simple()));
                let (md5s, sizes, checksums) =
                    concat_parts(&dir, &tmp_body, parts, self.max_object_bytes)?;
                check_min_part_sizes(&sizes)?;
                let size = sizes.iter().sum::<u64>();
                let etag = multipart_etag(&md5s)?;
                let version = uuid::Uuid::now_v7().hyphenated().to_string();
                let metadata = R2ObjectMetadata {
                    key: key.to_string(),
                    version,
                    size,
                    etag: etag.clone(),
                    http_etag: format!("\"{etag}\""),
                    uploaded: now_ms(),
                    http_metadata: Some(meta.http_metadata.clone()),
                    custom_metadata: Some(meta.custom_metadata.clone()),
                    range: None,
                    checksums: checksums.exposed(None),
                    storage_class: meta.storage_class.clone(),
                    ssec_key_md5: None,
                };
                // Header + streamed body into a tmp object then atomic rename —
                // the final file appears whole or not at all. The key row
                // commits in the same index transaction as the rename, so a
                // completed upload is immediately listable. Issue #620:
                // the commit runs under the same per-object lock as
                // `put`/`delete` (lock order upload → object; the concat
                // above deliberately runs outside it), so a completed
                // upload cannot land between a conditional put's check
                // and its commit for the same key. A refused commit
                // leaves the staging directory intact for a retry.
                let path = object_path(bdir, key);
                self.with_object_lock(&path, || {
                    let mut index = open_index(bdir)
                        .map_err(|_| ProviderError::R2ProviderUnavailable(None))?
                        .ok_or(ProviderError::R2ProviderUnavailable(None))?;
                    index
                        .upsert_with(key.as_bytes(), None, &path, || {
                            write_object_streaming(&path, &metadata, &tmp_body)
                        })
                        .map_err(|_| ProviderError::R2ProviderUnavailable(None))
                })?;
                let _ = std::fs::remove_file(&tmp_body);
                let _ = std::fs::remove_dir_all(&dir);
                Ok(Some(metadata.completed_multipart()))
            },
        )
    }

    fn abort_multipart_block(
        &self,
        bdir: &std::path::Path,
        key: &str,
        upload_id: &str,
    ) -> Result<(), ProviderError> {
        // Issue #593: hold the shared cross-process flock across
        // the staging removal when the bucket directory exists, so
        // an abort cannot race a purge pass deleting the same
        // staging subtree in another process (and a purge that
        // completed since the snapshot refuses the abort instead
        // of letting it act on a fresh incarnation). An absent
        // bucket needs no guard: the upload is already gone.
        let _fs_guard = if bdir.is_dir() {
            let lock_paths = crate::purge::purge_lock_paths(bdir);
            let snapshot = crate::purge::snapshot_purge_generation(&lock_paths)
                .map_err(|_| ProviderError::R2ProviderUnavailable(None))?;
            Some(
                crate::purge::acquire_shared_purge_guard(&lock_paths, snapshot).map_err(
                    |e| match e {
                        crate::purge::PurgeLockError::Blocked => ProviderError::R2Overloaded,
                        crate::purge::PurgeLockError::Io => {
                            ProviderError::R2ProviderUnavailable(None)
                        }
                    },
                )?,
            )
        } else {
            None
        };
        let dir = upload_dir(bdir, upload_id);
        self.with_staged_upload_lock(
            bdir,
            upload_id,
            || -> Result<(), ProviderError> { Err(ProviderError::R2MultipartInvalid) },
            || {
                let Some(meta) =
                    read_meta(&dir).map_err(|_| ProviderError::R2ProviderUnavailable(None))?
                else {
                    return Err(ProviderError::R2MultipartInvalid);
                };
                if meta.key != key {
                    return Err(ProviderError::R2MultipartInvalid);
                }
                std::fs::remove_dir_all(&dir)
                    .map_err(|_| ProviderError::R2ProviderUnavailable(None))?;
                Ok(())
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Issue #667: replaying a terminal or otherwise unknown upload id
    /// must fail before an upload-lock map entry is allocated.
    #[test]
    fn unknown_multipart_uploads_do_not_allocate_upload_locks() {
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crate dir has a workspace parent")
            .join("target/tmp-issue667-unknown-upload-lock")
            .join(uuid::Uuid::now_v7().hyphenated().to_string());
        std::fs::create_dir_all(&base).unwrap();
        let root = base.join("r2");
        let provider = FsR2Provider::new(root.clone(), 64 * 1024 * 1024).unwrap();
        let inner = &provider.inner;
        let tdir = root.join(of_securefs::segment_encode("t1"));
        let bdir = tdir.join(of_securefs::segment_encode("b1"));
        std::fs::create_dir_all(staging_dir(&bdir)).unwrap();
        let part = R2UploadedPart {
            part_number: 1,
            etag: "0123456789abcdef0123456789abcdef".to_string(),
        };

        for op in 0..3 {
            let upload_id = uuid::Uuid::now_v7().hyphenated().to_string();
            let result = match op {
                0 => inner
                    .upload_part_block(&tdir, &bdir, "k", &upload_id, 1, b"part")
                    .map(|_| ()),
                1 => inner
                    .complete_multipart_block(&bdir, "k", &upload_id, std::slice::from_ref(&part))
                    .map(|_| ()),
                _ => inner.abort_multipart_block(&bdir, "k", &upload_id),
            };
            assert!(
                matches!(result, Err(ProviderError::R2MultipartInvalid)),
                "unknown upload id must be refused"
            );
            assert!(
                inner.locks.lock().unwrap().is_empty(),
                "refused upload id must not allocate a lock entry"
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// An existing upload refused after lock acquisition (here expired)
    /// also drops the entry once the operation finishes.
    #[test]
    fn refused_existing_upload_drops_upload_lock() {
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crate dir has a workspace parent")
            .join("target/tmp-issue667-expired-upload-lock")
            .join(uuid::Uuid::now_v7().hyphenated().to_string());
        std::fs::create_dir_all(&base).unwrap();
        let root = base.join("r2");
        let provider = FsR2Provider::new(root.clone(), 64 * 1024 * 1024).unwrap();
        let inner = &provider.inner;
        let tdir = root.join(of_securefs::segment_encode("t1"));
        let bdir = tdir.join(of_securefs::segment_encode("b1"));
        let upload_id = inner
            .create_multipart_block(&tdir, &bdir, "k", &Default::default())
            .unwrap()
            .upload_id;
        let dir = upload_dir(&bdir, &upload_id);
        let mut meta = read_meta(&dir).unwrap().unwrap();
        meta.expires_ms = now_ms() - 1;
        write_meta(&dir, &meta).unwrap();

        let result = inner.upload_part_block(&tdir, &bdir, "k", &upload_id, 1, b"part");
        assert!(matches!(result, Err(ProviderError::R2MultipartInvalid)));
        assert!(
            inner.locks.lock().unwrap().is_empty(),
            "refused existing upload must not leave a lock entry"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// The process-wide lock map has a hard ceiling even when every
    /// existing entry is still referenced by an in-flight operation.
    #[test]
    fn upload_lock_map_is_capped() {
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crate dir has a workspace parent")
            .join("target/tmp-issue667-upload-lock-cap")
            .join(uuid::Uuid::now_v7().hyphenated().to_string());
        std::fs::create_dir_all(&base).unwrap();
        let root = base.join("r2");
        let provider = FsR2Provider::new(root.clone(), 64 * 1024 * 1024).unwrap();
        let inner = &provider.inner;
        let tdir = root.join(of_securefs::segment_encode("t1"));
        let bdir = tdir.join(of_securefs::segment_encode("b1"));
        let upload_id = inner
            .create_multipart_block(&tdir, &bdir, "k", &Default::default())
            .unwrap()
            .upload_id;
        let mut held = Vec::new();
        for _ in 0..MAX_UPLOAD_LOCKS {
            let held_id = uuid::Uuid::now_v7().hyphenated().to_string();
            std::fs::create_dir_all(upload_dir(&bdir, &held_id)).unwrap();
            held.push(
                inner
                    .upload_lock(&bdir, &held_id)
                    .unwrap()
                    .expect("staged upload has a lock"),
            );
        }

        let result = inner.upload_part_block(&tdir, &bdir, "k", &upload_id, 1, b"part");
        assert!(matches!(result, Err(ProviderError::R2Overloaded)));
        let key = format!("{}/{}", bdir.display(), upload_id);
        assert!(
            !inner.locks.lock().unwrap().contains_key(&key),
            "saturated lock map must not admit another key"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Issue #620: concurrent conditional puts to the same key must
    /// not both observe the pre-write state and both succeed. Sixteen
    /// racing create-only puts (`etag_does_not_match: *`) yield exactly
    /// one winner, and sixteen racing `If-Match` puts against the
    /// winner's etag yield exactly one winner; lock entries are
    /// dropped when the last writer finishes, and concurrent puts to
    /// distinct keys all succeed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_conditional_puts_to_same_key_have_single_winner() {
        use crate::r2::wire::R2EtagMatch;
        use crate::r2::R2Provider as _;
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crate dir has a workspace parent")
            .join("target/tmp-issue620-conditional-put-race")
            .join(uuid::Uuid::now_v7().hyphenated().to_string());
        std::fs::create_dir_all(&base).unwrap();
        let root = base.join("r2");
        let provider =
            std::sync::Arc::new(FsR2Provider::new(root.clone(), 64 * 1024 * 1024).unwrap());
        let bucket = "of-0123456789abcdef";
        let make_ctx = || {
            crate::context::BindingContext::grant(
                "t1".to_string(),
                "w1".to_string(),
                "v1".to_string(),
                "w1~B".to_string(),
                "B".to_string(),
                crate::context::BindingResource::R2Bucket {
                    name: bucket.to_string(),
                },
                crate::context::Permissions {
                    read: true,
                    write: true,
                },
                0,
                0,
                tokio::time::Instant::now() + std::time::Duration::from_secs(60),
            )
        };
        let plain = R2Condition {
            etag_matches: Vec::new(),
            etag_does_not_match: Vec::new(),
            uploaded_before: None,
            uploaded_after: None,
            seconds_granularity: false,
            http_headers: false,
        };

        // Create-only race: every racer observes a missing object
        // unless the check-and-write is serialized per key.
        let create_only = R2Condition {
            etag_does_not_match: vec![R2EtagMatch::Wildcard],
            ..plain.clone()
        };
        let mut handles = Vec::new();
        for i in 0..16 {
            let provider = provider.clone();
            let condition = create_only.clone();
            let ctx = make_ctx();
            handles.push(tokio::spawn(async move {
                let opt = R2PutOptions {
                    only_if: Some(condition),
                    ..Default::default()
                };
                provider
                    .put(&ctx, "lock-file", format!("writer-{i}").as_bytes(), &opt)
                    .await
            }));
        }
        let mut winners = 0usize;
        for handle in handles {
            if handle.await.unwrap().unwrap().is_some() {
                winners += 1;
            }
        }
        assert_eq!(winners, 1, "exactly one create-only put may succeed");
        let winner = provider
            .head(&make_ctx(), "lock-file")
            .await
            .unwrap()
            .expect("winning put commits the object");

        // If-Match race: every racer matches the winner's etag until
        // the first commit replaces it.
        let if_match = R2Condition {
            etag_matches: vec![R2EtagMatch::Strong {
                value: winner.etag.clone(),
            }],
            ..plain.clone()
        };
        let mut handles = Vec::new();
        for i in 0..16 {
            let provider = provider.clone();
            let condition = if_match.clone();
            let ctx = make_ctx();
            handles.push(tokio::spawn(async move {
                let opt = R2PutOptions {
                    only_if: Some(condition),
                    ..Default::default()
                };
                provider
                    .put(&ctx, "lock-file", format!("updater-{i}").as_bytes(), &opt)
                    .await
            }));
        }
        let mut winners = 0usize;
        for handle in handles {
            if handle.await.unwrap().unwrap().is_some() {
                winners += 1;
            }
        }
        assert_eq!(winners, 1, "exactly one If-Match put may succeed");
        let updated = provider
            .head(&make_ctx(), "lock-file")
            .await
            .unwrap()
            .expect("winning update commits the object");
        assert_ne!(updated.etag, winner.etag);

        // Distinct keys are not refused by the per-object lock.
        let mut handles = Vec::new();
        for i in 0..8 {
            let provider = provider.clone();
            let ctx = make_ctx();
            handles.push(tokio::spawn(async move {
                provider
                    .put(
                        &ctx,
                        &format!("distinct-{i}"),
                        b"v",
                        &R2PutOptions::default(),
                    )
                    .await
            }));
        }
        for handle in handles {
            assert!(handle.await.unwrap().unwrap().is_some());
        }
        assert!(
            provider.inner.object_locks.lock().unwrap().is_empty(),
            "per-object lock entries must not accumulate per distinct key"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Issue #1228 regression: when two operations finish back to
    /// back, each one still owns its lock clone at entry-drop time.
    /// The last finisher, not neither finisher, must remove the map
    /// entry once both clones are gone.
    #[test]
    fn concurrent_object_lock_finishers_remove_entry() {
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crate dir has a workspace parent")
            .join("target/tmp-issue1228-object-lock-finishers")
            .join(uuid::Uuid::now_v7().hyphenated().to_string());
        std::fs::create_dir_all(&base).unwrap();
        let root = base.join("r2");
        let provider = FsR2Provider::new(root.clone(), 64 * 1024 * 1024).unwrap();
        let inner = &provider.inner;
        let bdir = root
            .join(of_securefs::segment_encode("t1"))
            .join(of_securefs::segment_encode("b1"));
        let path = object_path(&bdir, "shared-key");
        let first = inner.object_lock(&path).unwrap();
        let second = first.clone();

        inner.drop_object_lock_if_last(&path, first);
        assert!(
            inner
                .object_locks
                .lock()
                .unwrap()
                .get(&format!("{}", path.display()))
                .is_some_and(|held| Arc::ptr_eq(held, &second)),
            "first finisher must keep the entry while another reference lives"
        );
        inner.drop_object_lock_if_last(&path, second);

        assert!(
            inner.object_locks.lock().unwrap().is_empty(),
            "last object-lock finisher must remove the idle map entry"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Issue #620: the per-object lock map has a hard ceiling while
    /// every entry is referenced by an in-flight writer; a new
    /// distinct key is refused before allocating an entry, an
    /// already-locked key still resolves, and once the held clones
    /// drop the idle entries are reclaimed and the map drains.
    #[test]
    fn object_lock_map_is_capped_and_drains_when_idle() {
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crate dir has a workspace parent")
            .join("target/tmp-issue620-object-lock-cap")
            .join(uuid::Uuid::now_v7().hyphenated().to_string());
        std::fs::create_dir_all(&base).unwrap();
        let root = base.join("r2");
        let provider = FsR2Provider::new(root.clone(), 64 * 1024 * 1024).unwrap();
        let inner = &provider.inner;
        let bdir = root
            .join(of_securefs::segment_encode("t1"))
            .join(of_securefs::segment_encode("b1"));
        let mut held = Vec::new();
        for i in 0..MAX_OBJECT_LOCKS {
            held.push(
                inner
                    .object_lock(&object_path(&bdir, &format!("key-{i}")))
                    .unwrap(),
            );
        }

        let existing = inner.object_lock(&object_path(&bdir, "key-0")).unwrap();
        assert!(Arc::ptr_eq(&existing, &held[0]));
        drop(existing);

        let new_path = object_path(&bdir, "one-too-many");
        assert!(
            matches!(
                inner.object_lock(&new_path),
                Err(ProviderError::R2Overloaded)
            ),
            "saturated object-lock map must refuse a new distinct key"
        );
        assert!(
            !inner
                .object_locks
                .lock()
                .unwrap()
                .contains_key(&format!("{}", new_path.display())),
            "refused key must not allocate a lock entry"
        );

        // Idle entries are reclaimed before the ceiling is enforced,
        // and a completed locked section drops its own entry.
        drop(held);
        inner
            .with_object_lock(&new_path, || Ok::<(), ProviderError>(()))
            .unwrap();
        assert!(
            inner.object_locks.lock().unwrap().is_empty(),
            "idle object-lock entries must drain"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// W5-r3/P1-1: `create`'s inline reap holds only the tenant lock —
    /// it must skip (not delete) an expired upload whose per-upload
    /// lock is held by an in-flight op (e.g. a complete mid-concat
    /// that crossed the expiry point). Once the lock frees, the next
    /// create reaps it and the lock map entry is dropped.
    #[test]
    fn create_inline_reap_skips_locked_expired_upload() {
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crate dir has a workspace parent")
            .join("target/tmp-w5r3")
            .join(uuid::Uuid::now_v7().hyphenated().to_string());
        std::fs::create_dir_all(&base).unwrap();
        let root = base.join("r2");
        let provider = FsR2Provider::new(root.clone(), 64 * 1024 * 1024).unwrap();
        let inner = &provider.inner;

        let tdir = root.join(of_securefs::segment_encode("t1"));
        let bdir = tdir.join(of_securefs::segment_encode("b1"));
        // Stage an upload through the real create (secure dir chain,
        // meta shape), then expire it in place via meta.json.
        let upload_id = inner
            .create_multipart_block(&tdir, &bdir, "k", &Default::default())
            .unwrap()
            .upload_id;
        let dir = upload_dir(&bdir, &upload_id);
        let mut meta = read_meta(&dir).unwrap().unwrap();
        meta.expires_ms = now_ms() - 1;
        write_meta(&dir, &meta).unwrap();

        // Hold the upload's lock (as an in-flight complete would) —
        // create must not delete the directory.
        let lock = inner
            .upload_lock(&bdir, &upload_id)
            .unwrap()
            .expect("staged upload has a lock");
        let guard = lock.lock().unwrap();
        inner
            .create_multipart_block(&tdir, &bdir, "new", &Default::default())
            .expect("create succeeds while an expired upload is locked");
        assert!(
            dir.exists(),
            "locked expired upload must survive inline reap"
        );
        drop(guard);
        drop(lock);

        // Freed: the next create reaps it and drops the lock entry.
        inner
            .create_multipart_block(&tdir, &bdir, "new2", &Default::default())
            .expect("create succeeds after lock release");
        assert!(!dir.exists(), "unlocked expired upload must be reaped");
        assert!(
            !inner
                .locks
                .lock()
                .unwrap()
                .contains_key(&format!("{}/{}", bdir.display(), upload_id)),
            "reaped upload's lock entry must be dropped"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Issue #400: a completed tenant purge drops the idle
    /// tenant-lock entry; a lock with an in-flight holder is kept
    /// (removing it could split mutual exclusion) and drops on a
    /// later purge once idle.
    #[tokio::test]
    async fn purge_drops_idle_tenant_lock_only() {
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crate dir has a workspace parent")
            .join("target/tmp-issue400-r2lock")
            .join(uuid::Uuid::now_v7().hyphenated().to_string());
        std::fs::create_dir_all(&base).unwrap();
        let root = base.join("r2");
        let provider = FsR2Provider::new(root.clone(), 64 * 1024 * 1024).unwrap();
        let inner = &provider.inner;
        // A valid purge target id (`of-...`) and tenant.
        let bucket = "of-0123456789abcdef";
        let tdir = root.join(of_securefs::segment_encode("t1"));
        let bdir = tdir.join(of_securefs::segment_encode(bucket));

        // Stage a tenant lock via a real multipart create.
        inner
            .create_multipart_block(&tdir, &bdir, "k", &Default::default())
            .unwrap();
        assert_eq!(inner.tenant_locks.lock().unwrap().len(), 1);

        // Held lock: purge completes but the entry stays.
        let held = inner.tenant_lock(&tdir);
        let _guard = held.lock().unwrap();
        let outcome = provider
            .purge_prefix("t1", bucket, 100, std::time::Duration::from_secs(5))
            .await
            .unwrap();
        assert!(outcome.complete);
        assert_eq!(
            inner.tenant_locks.lock().unwrap().len(),
            1,
            "in-flight tenant lock must survive purge"
        );
        drop(_guard);
        drop(held);

        // Once idle, the next completed purge drops the entry.
        let outcome = provider
            .purge_prefix("t1", bucket, 100, std::time::Duration::from_secs(5))
            .await
            .unwrap();
        assert!(outcome.complete);
        assert!(
            inner.tenant_locks.lock().unwrap().is_empty(),
            "idle tenant lock dropped on purge"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Issue #593: a purge must not report complete while a writer
    /// registered before the purge is still in flight, and writers
    /// arriving during the purge are refused before they create
    /// anything under the bucket directory.
    #[test]
    fn purge_waits_for_registered_writer_and_refuses_new_writers() {
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crate dir has a workspace parent")
            .join("target/tmp-issue593-purge-gate")
            .join(uuid::Uuid::now_v7().hyphenated().to_string());
        std::fs::create_dir_all(&base).unwrap();
        let root = base.join("r2");
        let provider = FsR2Provider::new(root.clone(), 64 * 1024 * 1024).unwrap();
        let inner = &provider.inner;
        let bucket = "of-0123456789abcdef";
        let tdir = root.join(of_securefs::segment_encode("t1"));
        let bdir = tdir.join(of_securefs::segment_encode(bucket));

        // Snapshot taken before the purge (a writer descheduled at
        // exactly this point) and one writer already in flight.
        let (stale_gate, stale_generation) = inner.bucket_gate_snapshot(&bdir);
        let held = inner.begin_bucket_write(&bdir).unwrap();
        of_securefs::ensure_secure_dir(&bdir).unwrap();

        let purge_inner = provider.inner.clone();
        let purge_dir = bdir.clone();
        let purge = std::thread::spawn(move || {
            purge_inner.purge_prefix_block(
                &purge_dir,
                100,
                std::time::Instant::now() + std::time::Duration::from_secs(5),
            )
        });

        // The purge claims the bucket, then waits for the drain.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            if stale_gate.state.lock().unwrap().purging {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "purge never claimed the bucket gate"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert!(!purge.is_finished(), "purge must wait for the writer");

        // The in-flight writer commits while the purge waits; its
        // object is then part of what the purge deletes.
        std::fs::write(bdir.join("inflight"), b"x").unwrap();
        assert!(
            matches!(
                inner.begin_bucket_write(&bdir),
                Err(ProviderError::R2Overloaded)
            ),
            "writer arriving during purge must be refused"
        );
        assert!(
            matches!(
                inner.create_multipart_block(&tdir, &bdir, "k", &Default::default()),
                Err(ProviderError::R2Overloaded)
            ),
            "multipart create during purge must be refused"
        );
        assert!(
            !staging_dir(&bdir).exists(),
            "refused create must not create staging directories"
        );

        drop(held);
        let outcome = purge.join().unwrap().unwrap();
        assert!(outcome.complete);
        assert!(
            !bdir.exists(),
            "purge complete must mean the bucket directory is gone"
        );

        // The pre-purge snapshot is fenced by the generation bump
        // even though the gate entry may already be dropped...
        assert!(
            matches!(
                stale_gate.register_writer(stale_generation),
                Err(ProviderError::R2Overloaded)
            ),
            "descheduled pre-purge writer must stay fenced"
        );
        // ...while a writer starting after the purge is a fresh
        // incarnation and may register anew. Other tests in this
        // binary spawn child processes concurrently; a child forked
        // while the purge held its exclusive flock shares that open
        // file description until it execs, so the shared lock can
        // briefly report busy. Production writers see that as the
        // retryable R2_OVERLOADED, so retry the same way here.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let fresh = loop {
            match inner.begin_bucket_write(&bdir) {
                Err(ProviderError::R2Overloaded) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                other => break other,
            }
        };
        drop(fresh.unwrap());
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Issue #593, end to end through the provider trait: `put` and
    /// `create_multipart` arriving during a purge are refused and
    /// cannot recreate the bucket directory the purge is removing;
    /// the staged-upload writers (`uploadPart`/`complete`) refuse
    /// at the gate as well.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn put_and_multipart_writers_are_refused_during_purge() {
        use crate::r2::R2Provider as _;
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crate dir has a workspace parent")
            .join("target/tmp-issue593-purge-put")
            .join(uuid::Uuid::now_v7().hyphenated().to_string());
        std::fs::create_dir_all(&base).unwrap();
        let root = base.join("r2");
        let provider =
            std::sync::Arc::new(FsR2Provider::new(root.clone(), 64 * 1024 * 1024).unwrap());
        let bucket = "of-0123456789abcdef";
        let tdir = root.join(of_securefs::segment_encode("t1"));
        let bdir = tdir.join(of_securefs::segment_encode(bucket));
        let ctx = crate::context::BindingContext::grant(
            "t1".to_string(),
            "w1".to_string(),
            "v1".to_string(),
            "w1~B".to_string(),
            "B".to_string(),
            crate::context::BindingResource::R2Bucket {
                name: bucket.to_string(),
            },
            crate::context::Permissions {
                read: true,
                write: true,
            },
            0,
            0,
            tokio::time::Instant::now() + std::time::Duration::from_secs(30),
        );
        let opt = R2PutOptions::default();
        provider
            .put(&ctx, "before", b"v", &opt)
            .await
            .unwrap()
            .unwrap();
        let upload_id = provider
            .inner
            .create_multipart_block(&tdir, &bdir, "staged", &Default::default())
            .unwrap()
            .upload_id;

        // One writer stays in flight so the purge must claim the
        // gate and wait instead of deleting immediately.
        let held = provider.inner.begin_bucket_write(&bdir).unwrap();
        let gate = provider.inner.bucket_gate(&bdir);
        let purger_provider = provider.clone();
        let purger = tokio::spawn(async move {
            purger_provider
                .purge_prefix("t1", bucket, 100, std::time::Duration::from_secs(5))
                .await
        });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            if gate.state.lock().unwrap().purging {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "purge never claimed the bucket gate"
            );
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }

        let err = provider.put(&ctx, "during", b"v", &opt).await.unwrap_err();
        assert!(
            matches!(err, ProviderError::R2Overloaded),
            "put during purge must be refused, got {err:?}"
        );
        let err = provider
            .create_multipart(&ctx, "during", &Default::default())
            .await
            .unwrap_err();
        assert!(
            matches!(err, ProviderError::R2Overloaded),
            "create_multipart during purge must be refused, got {err:?}"
        );
        let part = R2UploadedPart {
            part_number: 1,
            etag: "0123456789abcdef0123456789abcdef".to_string(),
        };
        assert!(matches!(
            provider
                .inner
                .upload_part_block(&tdir, &bdir, "staged", &upload_id, 1, b"part"),
            Err(ProviderError::R2Overloaded)
        ));
        assert!(matches!(
            provider.inner.complete_multipart_block(
                &bdir,
                "staged",
                &upload_id,
                std::slice::from_ref(&part)
            ),
            Err(ProviderError::R2Overloaded)
        ));
        assert!(
            upload_dir(&bdir, &upload_id).exists(),
            "purge is still drained-waiting, staging must be untouched"
        );

        drop(held);
        let outcome = purger.await.unwrap().unwrap();
        assert!(outcome.complete);
        assert!(!bdir.exists(), "no writer may recreate the purged bucket");
        assert!(provider.head(&ctx, "during").await.unwrap().is_none());

        // A put that starts after the purge is a new incarnation.
        provider
            .put(&ctx, "after", b"v", &opt)
            .await
            .unwrap()
            .unwrap();
        assert!(provider.head(&ctx, "after").await.unwrap().is_some());
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Child-process half of
    /// [`tests::purge_waits_for_writer_in_another_process`]: when
    /// `OF593_R2_ROOT` is set, this process acts as the tenant-write
    /// process — it writes one object, holds a registered bucket
    /// writer, signals readiness, and drops the registration when
    /// the release file appears. Without the env vars (normal test
    /// runs) it returns immediately.
    #[test]
    fn cross_process_writer_helper() {
        let Ok(root) = std::env::var("OF593_R2_ROOT") else {
            return;
        };
        let ready = std::env::var("OF593_R2_READY").unwrap();
        let release = std::env::var("OF593_R2_RELEASE").unwrap();
        let root = std::path::PathBuf::from(root);
        let provider = FsR2Provider::new(root.clone(), 64 * 1024 * 1024).unwrap();
        let bucket = "of-0123456789abcdef";
        let bdir = root
            .join(of_securefs::segment_encode("t1"))
            .join(of_securefs::segment_encode(bucket));
        let ctx = crate::context::BindingContext::grant(
            "t1".to_string(),
            "w1".to_string(),
            "v1".to_string(),
            "w1~B".to_string(),
            "B".to_string(),
            crate::context::BindingResource::R2Bucket {
                name: bucket.to_string(),
            },
            crate::context::Permissions {
                read: true,
                write: true,
            },
            0,
            0,
            tokio::time::Instant::now() + std::time::Duration::from_secs(30),
        );
        use crate::r2::R2Provider as _;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime
            .block_on(provider.put(&ctx, "before", b"v", &R2PutOptions::default()))
            .unwrap()
            .unwrap();
        let held = provider.inner.begin_bucket_write(&bdir).unwrap();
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

    /// Issue #593, cross-process: the in-process bucket gate cannot
    /// see writers in another process, and tenant writes and purge
    /// passes run in different processes (provider vs
    /// cell-controller, each with its own provider instance over
    /// the same root). A purge from a second instance must wait
    /// for a writer held by a real child process, then delete its
    /// object; without the cross-process flock the purge completes
    /// immediately and deletes the bucket under the live writer.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn purge_waits_for_writer_in_another_process() {
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crate dir has a workspace parent")
            .join("target/tmp-issue593-xproc")
            .join(uuid::Uuid::now_v7().hyphenated().to_string());
        std::fs::create_dir_all(&base).unwrap();
        let root = base.join("r2");
        let bucket = "of-0123456789abcdef";
        let bdir = root
            .join(of_securefs::segment_encode("t1"))
            .join(of_securefs::segment_encode(bucket));
        let ready = base.join("ready");
        let release = base.join("release");

        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "r2::fs::tests::cross_process_writer_helper",
                "--nocapture",
            ])
            .env("OF593_R2_ROOT", &root)
            .env("OF593_R2_READY", &ready)
            .env("OF593_R2_RELEASE", &release)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::inherit())
            .stderr(std::process::Stdio::inherit())
            .spawn()
            .unwrap();
        let wait_child = |child: &mut std::process::Child, done: &std::path::Path| {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
            loop {
                if done.exists() {
                    return;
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
        };
        wait_child(&mut child, &ready);
        assert!(
            bdir.exists(),
            "helper writer must have created the bucket before signalling"
        );

        // Second provider instance over the same root: its
        // in-process gate knows nothing about the child writer.
        let purger_provider =
            std::sync::Arc::new(FsR2Provider::new(root.clone(), 64 * 1024 * 1024).unwrap());
        let purger = tokio::spawn(async move {
            purger_provider
                .purge_prefix("t1", bucket, 100, std::time::Duration::from_secs(10))
                .await
        });
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        // Release the helper before asserting so a failure here
        // cannot strand it waiting for the release file.
        let purge_finished = purger.is_finished();
        let bucket_exists = bdir.exists();
        std::fs::write(&release, b"release").unwrap();
        assert!(
            !purge_finished,
            "purge must wait for the other-process writer"
        );
        assert!(
            bucket_exists,
            "purge must not delete the bucket under a live writer"
        );
        let outcome = purger.await.unwrap().unwrap();
        assert!(outcome.complete);
        assert!(
            !bdir.exists(),
            "purge complete must mean the bucket is gone"
        );

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                assert!(status.success(), "writer helper failed: {status}");
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "writer helper never exited"
            );
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Child-process half of
    /// [`tests::delete_and_abort_are_refused_while_purge_lock_held_in_another_process`]:
    /// when `OF593_R2X_DIR` is set, this process holds the
    /// cross-process exclusive purge lock for the bucket, signals
    /// readiness, and drops it when the release file appears.
    #[test]
    fn cross_process_exclusive_lock_helper() {
        let Ok(bdir) = std::env::var("OF593_R2X_DIR") else {
            return;
        };
        let ready = std::env::var("OF593_R2X_READY").unwrap();
        let release = std::env::var("OF593_R2X_RELEASE").unwrap();
        let paths = crate::purge::purge_lock_paths(std::path::Path::new(&bdir));
        let held = crate::purge::acquire_exclusive_purge_guard(
            &paths,
            std::time::Instant::now() + std::time::Duration::from_secs(60),
        )
        .unwrap()
        .expect("helper must take the exclusive lock");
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

    /// Issue #593: while a purge pass in another process holds the
    /// exclusive lock, tenant `delete` and multipart `abort` from
    /// this process are refused instead of unlinking objects and
    /// staging under the purge.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn delete_and_abort_are_refused_while_purge_lock_held_in_another_process() {
        use crate::r2::R2Provider as _;
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crate dir has a workspace parent")
            .join("target/tmp-issue593-xproc-delete")
            .join(uuid::Uuid::now_v7().hyphenated().to_string());
        std::fs::create_dir_all(&base).unwrap();
        let root = base.join("r2");
        let bucket = "of-0123456789abcdef";
        let bdir = root
            .join(of_securefs::segment_encode("t1"))
            .join(of_securefs::segment_encode(bucket));
        let provider =
            std::sync::Arc::new(FsR2Provider::new(root.clone(), 64 * 1024 * 1024).unwrap());
        let ctx = crate::context::BindingContext::grant(
            "t1".to_string(),
            "w1".to_string(),
            "v1".to_string(),
            "w1~B".to_string(),
            "B".to_string(),
            crate::context::BindingResource::R2Bucket {
                name: bucket.to_string(),
            },
            crate::context::Permissions {
                read: true,
                write: true,
            },
            0,
            0,
            tokio::time::Instant::now() + std::time::Duration::from_secs(30),
        );
        provider
            .put(&ctx, "k", b"v", &R2PutOptions::default())
            .await
            .unwrap()
            .unwrap();
        let tdir = root.join(of_securefs::segment_encode("t1"));
        let upload_id = provider
            .inner
            .create_multipart_block(&tdir, &bdir, "mk", &Default::default())
            .unwrap()
            .upload_id;

        let ready = base.join("ready");
        let release = base.join("release");
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "r2::fs::tests::cross_process_exclusive_lock_helper",
                "--nocapture",
            ])
            .env("OF593_R2X_DIR", &bdir)
            .env("OF593_R2X_READY", &ready)
            .env("OF593_R2X_RELEASE", &release)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::inherit())
            .stderr(std::process::Stdio::inherit())
            .spawn()
            .unwrap();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            if ready.exists() {
                break;
            }
            if let Some(status) = child.try_wait().unwrap() {
                panic!("exclusive-lock helper exited early with {status}");
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "exclusive-lock helper never signalled readiness"
            );
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }

        let denied_delete = provider.delete(&ctx, &["k".to_string()]).await.unwrap_err();
        let denied_abort = provider
            .abort_multipart(&ctx, "mk", &upload_id)
            .await
            .unwrap_err();
        let staging_exists = upload_dir(&bdir, &upload_id).exists();
        // Release the helper before asserting (see the writer test).
        std::fs::write(&release, b"release").unwrap();
        assert!(
            matches!(denied_delete, ProviderError::R2Overloaded),
            "delete during a purge must be refused, got {denied_delete:?}"
        );
        assert!(
            matches!(denied_abort, ProviderError::R2Overloaded),
            "abort during a purge must be refused, got {denied_abort:?}"
        );
        assert!(staging_exists, "refused abort must keep the staging dir");
        assert!(
            provider.head(&ctx, "k").await.unwrap().is_some(),
            "refused delete must not unlink the object"
        );

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                assert!(status.success(), "exclusive-lock helper failed: {status}");
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "exclusive-lock helper never exited"
            );
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }

        provider.delete(&ctx, &["k".to_string()]).await.unwrap();
        assert!(provider.head(&ctx, "k").await.unwrap().is_none());
        provider
            .abort_multipart(&ctx, "mk", &upload_id)
            .await
            .unwrap();
        assert!(!upload_dir(&bdir, &upload_id).exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A stuck writer must not wedge the bucket gate forever: the purge
    /// pass times out as incomplete, clears `purging`, and leaves the
    /// generation unchanged so a later pass can claim the bucket again.
    #[test]
    fn purge_drain_timeout_releases_gate_without_completion() {
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crate dir has a workspace parent")
            .join("target/tmp-issue908-purge-timeout")
            .join(uuid::Uuid::now_v7().hyphenated().to_string());
        std::fs::create_dir_all(&base).unwrap();
        let root = base.join("r2");
        let provider = FsR2Provider::new(root.clone(), 64 * 1024 * 1024).unwrap();
        let inner = &provider.inner;
        let bucket = "of-0123456789abcdef";
        let bdir = root
            .join(of_securefs::segment_encode("t1"))
            .join(of_securefs::segment_encode(bucket));
        of_securefs::ensure_secure_dir(&bdir).unwrap();
        std::fs::write(bdir.join("kept"), b"x").unwrap();

        let (gate, generation) = inner.bucket_gate_snapshot(&bdir);
        let held = inner.begin_bucket_write(&bdir).unwrap();
        let purge_inner = provider.inner.clone();
        let purge_dir = bdir.clone();
        let started = std::time::Instant::now();
        let purge = std::thread::spawn(move || {
            purge_inner.purge_prefix_block(
                &purge_dir,
                100,
                std::time::Instant::now() + std::time::Duration::from_millis(50),
            )
        });

        let outcome = purge.join().unwrap().unwrap();
        assert!(!outcome.complete, "timed-out purge is incomplete");
        assert_eq!(outcome.deleted, 0);
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        let state = gate.state.lock().unwrap();
        assert!(!state.purging, "timed-out purge must release the gate");
        assert_eq!(state.generation, generation);
        drop(state);
        assert!(
            bdir.exists(),
            "nothing may be deleted by the timed-out pass"
        );

        // Because no completion was reported, no generation bump is
        // needed: writers of this same bucket incarnation may continue,
        // and a later purge pass can still delete their objects.
        let resumed = gate.register_writer(generation).unwrap();
        drop(resumed);
        drop(held);
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A filesystem object whose backing file exceeds either its own
    /// recorded size or the provider object cap is corrupt input, not a
    /// body worth buffering without bound.
    #[tokio::test]
    async fn get_rejects_oversized_or_mismatched_object_bodies() {
        use crate::r2::R2Provider as _;
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crate dir has a workspace parent")
            .join("target/tmp-issue904-read-cap")
            .join(uuid::Uuid::now_v7().hyphenated().to_string());
        std::fs::create_dir_all(&base).unwrap();
        let root = base.join("r2");
        let provider = FsR2Provider::new(root.clone(), 4).unwrap();
        let ctx = crate::context::BindingContext::grant(
            "t1".to_string(),
            "w1".to_string(),
            "v1".to_string(),
            "w1~B".to_string(),
            "B".to_string(),
            crate::context::BindingResource::R2Bucket {
                name: "of-0123456789abcdef".to_string(),
            },
            crate::context::Permissions {
                read: true,
                write: true,
            },
            0,
            0,
            tokio::time::Instant::now() + std::time::Duration::from_secs(30),
        );
        let opt = R2PutOptions::default();
        let mut meta = provider.put(&ctx, "k", b"ab", &opt).await.unwrap().unwrap();
        let path = object_path(&bucket_dir(&root, &ctx), "k");

        // The recorded size itself is beyond the configured cap.
        meta.size = 5;
        write_object(&path, &meta, b"abcde").unwrap();
        assert!(matches!(
            provider.get(&ctx, "k", None, None, None).await,
            Err(ProviderError::R2ProviderUnavailable(_))
        ));

        // The recorded size fits, but the backing file carries extra
        // bytes after it.
        meta.size = 2;
        write_object(&path, &meta, b"abc").unwrap();
        assert!(matches!(
            provider.get(&ctx, "k", None, None, None).await,
            Err(ProviderError::R2ProviderUnavailable(_))
        ));

        // A truncated backing file is corrupt too: metadata and body
        // must describe the same object bytes.
        write_object(&path, &meta, b"a").unwrap();
        assert!(matches!(
            provider.get(&ctx, "k", None, None, None).await,
            Err(ProviderError::R2ProviderUnavailable(_))
        ));
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Issue #605: a conditional or ranged GET must not return a body
    /// that fails `onlyIf`. A put that renames a newer version between
    /// the precondition read and the response read surfaces as a
    /// precondition failure carrying the version actually read, never as
    /// a 200 body labelled with the previous etag, size and version.
    #[tokio::test]
    async fn conditional_and_ranged_get_recheck_only_if_on_the_returned_read() {
        use crate::r2::wire::R2EtagMatch;
        use crate::r2::R2Provider as _;
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crate dir has a workspace parent")
            .join("target/tmp-issue605-conditional-get")
            .join(uuid::Uuid::now_v7().hyphenated().to_string());
        std::fs::create_dir_all(&base).unwrap();
        let root = base.join("r2");
        let provider = FsR2Provider::new(root.clone(), 64 * 1024 * 1024).unwrap();
        let ctx = crate::context::BindingContext::grant(
            "t1".to_string(),
            "w1".to_string(),
            "v1".to_string(),
            "w1~B".to_string(),
            "B".to_string(),
            crate::context::BindingResource::R2Bucket {
                name: "of-0123456789abcdef".to_string(),
            },
            crate::context::Permissions {
                read: true,
                write: true,
            },
            0,
            0,
            tokio::time::Instant::now() + std::time::Duration::from_secs(30),
        );
        let opt = R2PutOptions::default();
        let version_a = provider
            .put(&ctx, "k", b"AAAA", &opt)
            .await
            .unwrap()
            .unwrap();
        let path = object_path(&bucket_dir(&root, &ctx), "k");

        // Encode version B on disk, then restore A: B is the blob the
        // concurrent put installs between the two reads.
        provider.put(&ctx, "k", b"BB", &opt).await.unwrap();
        let blob_b = std::fs::read(&path).unwrap();
        provider.put(&ctx, "k", b"AAAA", &opt).await.unwrap();

        let condition = R2Condition {
            etag_matches: vec![R2EtagMatch::Strong {
                value: version_a.etag.clone(),
            }],
            ..Default::default()
        };
        let range = R2Range {
            offset: Some(0),
            length: Some(2),
            suffix: None,
        };
        // Both the whole-body and the ranged branch must refuse the
        // version they actually read once it fails the condition.
        for range in [None, Some(range)] {
            let install_path = path.clone();
            let install_blob = blob_b.clone();
            provider.inner.get_barrier.install(move || {
                std::fs::write(&install_path, &install_blob).unwrap();
            });
            match provider
                .get(&ctx, "k", range, Some(&condition), None)
                .await
                .unwrap()
            {
                R2GetResult::Precondition(meta) => {
                    assert_ne!(
                        meta.etag, version_a.etag,
                        "precondition metadata must be the version actually read"
                    );
                    assert_eq!(meta.size, 2);
                    assert!(meta.range.is_none(), "a refused read carries no range");
                }
                other => panic!("GET returned a version that fails onlyIf: {other:?}"),
            }
            provider.put(&ctx, "k", b"AAAA", &opt).await.unwrap();
        }

        // A conditional ranged GET over the version it actually reads
        // still returns that version's bytes and metadata.
        let condition = R2Condition {
            etag_matches: vec![R2EtagMatch::Wildcard],
            ..Default::default()
        };
        let range = R2Range {
            offset: Some(1),
            length: Some(2),
            suffix: None,
        };
        match provider
            .get(&ctx, "k", Some(range), Some(&condition), None)
            .await
            .unwrap()
        {
            R2GetResult::Body(meta, bytes) => {
                assert_eq!(bytes, b"AA");
                assert_eq!(meta.size, 4);
                assert_eq!(meta.range.unwrap().offset, Some(1));
            }
            other => panic!("expected body, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&base);
    }
}

impl FsR2Provider {
    /// RV-R70: bounded purge of the bucket directory
    /// `<root>/<enc(t)>/<enc(bucket)>/` — objects AND the `.multipart`
    /// staging subtree are removed in `max_files`-bounded passes; the
    /// directory itself is removed on the clean pass. `complete`
    /// means the directory is GONE — never a budget cut.
    ///
    /// Issue #593: the pass runs under the bucket write gate on the
    /// blocking threadpool — writers registered before the purge
    /// drain first (their objects are then deleted by the pass),
    /// writers arriving during it are refused, and a completed pass
    /// bumps the gate generation so no pre-purge writer can land
    /// after `complete` is reported.
    pub async fn purge_prefix(
        &self,
        tenant_id: &str,
        bucket_name: &str,
        max_files: usize,
        timeout: std::time::Duration,
    ) -> Result<crate::purge::PurgeOutcome, ProviderError> {
        if !crate::purge::valid_r2_purge_id(bucket_name)
            || !crate::purge::valid_purge_tenant(tenant_id)
            || max_files == 0
        {
            return Err(ProviderError::R2InvalidOptions);
        }
        let dir = self
            .inner
            .root
            .join(of_securefs::segment_encode(tenant_id))
            .join(of_securefs::segment_encode(bucket_name));
        let inner = self.inner.clone();
        let now = std::time::Instant::now();
        // A misconfigured enormous timeout is still bounded in practice;
        // the wait must never become effectively infinite.
        let deadline = now
            .checked_add(timeout)
            .unwrap_or_else(|| now + std::time::Duration::from_secs(24 * 60 * 60));
        let outcome = tokio::task::spawn_blocking(move || {
            inner.purge_prefix_block(&dir, max_files, deadline)
        })
        .await
        .map_err(|_| ProviderError::R2ProviderUnavailable(None))??;
        if outcome.complete {
            // Issue #400: the tenant's bucket is gone — drop its
            // (now idle) tenant lock so the map does not grow by
            // one entry per tenant ever seen.
            let tdir = self.inner.root.join(of_securefs::segment_encode(tenant_id));
            self.inner.drop_tenant_lock_if_idle(&tdir);
        }
        Ok(outcome)
    }
}
