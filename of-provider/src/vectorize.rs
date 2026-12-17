//! Vectorize data plane — `facade-vectorize` -> provider -> per-index
//! sqlite-vec files. Exact-KNN backend (recall = 1.0, a strict
//! superset of CF's ANN recall): `vec0` virtual table for the
//! cosine/l2 fast path, Rust exact scan over stored f32 blobs for
//! `dot-product` (vec0 has no dot metric) and for filtered queries.
//!
//! Mutations apply synchronously, then return a `mutationId` — CF's
//! async visibility lag is an implementation detail, not the contract.
//! Layout: `<dir>/<tenant>/<indexId>.vec.db`.

use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Map, Value};
use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::purge::PurgeOutcome;

/// CF caps: vectors per insert/upsert batch, vector id, metadata blob.
pub const MAX_VECTORS_PER_BATCH: usize = 1000;
/// Default per-index vector-count cap. Operators may tune it in the
/// provider config; insert/upsert enforce it (growth only).
pub const DEFAULT_MAX_VECTORS_PER_INDEX: u64 = 100_000;
/// Default per-index logical byte cap (id + namespace + metadata +
/// vector bytes), enforced on insert/upsert. Sized so a full default-count
/// index at Cloudflare's largest dimension (1536) with maximal ids,
/// namespaces and metadata still fits: the count cap, not the byte cap, is
/// the binding limit for realistic indexes.
pub const DEFAULT_MAX_VECTOR_BYTES_PER_INDEX: u64 = 1024 * 1024 * 1024;
const MAX_ID_BYTES: usize = 64;
const MAX_META_BYTES: usize = 1024;
const MAX_NAMESPACE_BYTES: usize = 63;
/// `topK` bound — CF documents a max well above this; we bound the
/// result set since our scans are exact.
const MAX_TOP_K: u32 = 10_000;
/// Largest serialized JSON response a vectorize read (`query` /
/// `getByIds`) may build. The cap mirrors the 8 MiB request-body cap
/// on the same route: a tenant asking for `topK` matches of
/// `returnValues` on a 1536-dimension index would otherwise expand
/// 10000 sparse blobs into hundreds of megabytes of `serde_json`
/// numbers plus a full response string in the shared provider.
/// Oversized expansions are rejected with code 3015 before the scan
/// (worst-case estimate) and again while matches are built
/// (cumulative actual bytes), so a successful payload always fits.
pub const MAX_VECTORIZE_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
/// Bytes charged per returned float. Values reach the response through
/// `json!`, and without `arbitrary_precision` `serde_json` stores an f32
/// as `f as f64`, so the spelling is the f64 one: `0.1f32` becomes
/// `0.10000000149011612`, and the longest finite case
/// (`-1.1754943508222875e-38`) is 23 bytes. Plus the separating comma.
const MAX_SERIALIZED_F32_BYTES: usize = 24;
/// Per-match skeleton charged against the response budget: object
/// keys, punctuation, the score number and array brackets.
const MATCH_OVERHEAD_BYTES: usize = 128;
/// Bounded conn cache: one index db per entry, closed on store drop.
const MAX_OPEN_CONNS: usize = 64;
/// sqlite-vec caps a single KNN query at 4096 rows.
const MAX_VEC0_K: usize = 4096;
const VEC0_KNN_SQL: &str = "SELECT rowid, distance FROM vecs \
     WHERE embedding MATCH ?1 AND k = ?2 ORDER BY distance";
/// How often a long loop in the blocking store checks the request
/// deadline. A clock read per row would sit on the hot scan path;
/// every 64 rows bounds the overshoot after expiry to a handful of
/// rows while still releasing the index lock -- and, via the
/// dispatch timeout, the shared permits -- promptly.
const DEADLINE_CHECK_INTERVAL: usize = 64;

// Declared directly rather than through the `sqlite-vec` crate, whose
// binding exposes `sqlite3_vec_init` with the extension-callback
// signature (`fn()`). The real entry point registers the vec functions
// on one `sqlite3*` and takes `(db, pzErrMsg, pApi)`.
// SAFETY: declares a stable C symbol exported by the linked sqlite-vec
// static library; the signature matches the public sqlite3 extension API.
unsafe extern "C" {
    fn sqlite3_vec_init(
        db: *mut rusqlite::ffi::sqlite3,
        pz_err_msg: *mut *mut std::ffi::c_char,
        p_api: *const std::ffi::c_void,
    ) -> std::ffi::c_int;
}

/// Register sqlite-vec on this connection only, so its functions and the
/// `vec0` virtual table do not leak into every other SQLite connection
/// the provider process opens. The crate is built with `SQLITE_CORE`,
/// so the `pApi` argument is ignored and may be null.
fn init_sqlite_vec(conn: &Connection) -> Result<(), (u16, Value)> {
    // Keep the sqlite-vec crate linked so the symbol declared above
    // resolves; its own binding is only used as a link anchor.
    let _ = sqlite_vec::sqlite3_vec_init as *const ();
    // SAFETY: `conn` is an open rusqlite connection and `handle()` is
    // passed to the bundled sqlite's extension entry point only for the
    // duration of this call; the null error-pointer and null API-table
    // arguments match what the static build accepts.
    let rc = unsafe { sqlite3_vec_init(conn.handle(), std::ptr::null_mut(), std::ptr::null()) };
    if rc == rusqlite::ffi::SQLITE_OK {
        Ok(())
    } else {
        Err(vec_err(3100, "vector index init failed"))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Metric {
    Cosine,
    Euclidean,
    DotProduct,
}

impl Metric {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "cosine" => Some(Self::Cosine),
            "euclidean" => Some(Self::Euclidean),
            "dot-product" => Some(Self::DotProduct),
            _ => None,
        }
    }

    fn parse_stored(s: &str) -> Option<Self> {
        Self::parse(s).or(match s {
            "Cosine" => Some(Self::Cosine),
            "Euclidean" => Some(Self::Euclidean),
            "DotProduct" => Some(Self::DotProduct),
            _ => None,
        })
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Cosine => "cosine",
            Self::Euclidean => "euclidean",
            Self::DotProduct => "dot-product",
        }
    }
}

struct Index {
    conn: Connection,
    dims: u32,
    metric: Metric,
    max_vectors: u64,
    max_bytes: u64,
}

/// Cache entry whose signed spec is immutable, so spec validation never
/// needs the per-index mutex.
struct CachedIndex {
    dims: u32,
    metric: Metric,
    inner: Mutex<Index>,
}

fn lock_recoverable<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// Take an index mutex without letting a queued request outlive its
/// operation budget on a blocking-pool thread. `std::sync::Mutex` has
/// no timed lock, so poll `try_lock` with a short bounded backoff; this
/// is the same pattern the SQL engine uses for its single-writer lock.
fn lock_recoverable_until<T>(
    mutex: &Mutex<T>,
    deadline: Instant,
) -> Result<MutexGuard<'_, T>, (u16, Value)> {
    let mut pause = Duration::from_micros(200);
    loop {
        check_deadline(deadline)?;
        match mutex.try_lock() {
            Ok(guard) => return Ok(guard),
            Err(std::sync::TryLockError::Poisoned(error)) => return Ok(error.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) => {
                let now = Instant::now();
                if now >= deadline {
                    return Err(deadline_err());
                }
                std::thread::sleep(pause.min(deadline - now));
                pause = (pause * 2).min(Duration::from_millis(5));
            }
        }
    }
}

fn cached_index(
    conns: &HashMap<String, Arc<CachedIndex>>,
    key: &str,
    dims: u32,
    metric: Metric,
) -> Option<Result<Arc<CachedIndex>, (u16, Value)>> {
    conns.get(key).map(|ix| {
        if ix.dims == dims && ix.metric == metric {
            Ok(ix.clone())
        } else {
            Err(vec_err(
                3101,
                "index spec drifted from signed desired state",
            ))
        }
    })
}

/// Remove one index's SQLite files (db + WAL/SHM) with a bounded
/// pass. `complete` is true only when all three paths are absent after
/// the pass; a missing index is a clean complete purge. Validation is
/// the same as the other purge targets: identity, never a caller-chosen
/// path. A live provider connection may keep the unlinked inode until
/// it closes; the control plane only dispatches this after every
/// version reference is gone.
pub fn purge_index_files(
    root: &Path,
    tenant: &str,
    index_id: &str,
    max_files: usize,
) -> Result<PurgeOutcome, crate::error::ProviderError> {
    if !crate::purge::valid_purge_tenant(tenant)
        || !crate::purge::valid_purge_target_id(index_id)
        || max_files == 0
    {
        return Err(crate::error::ProviderError::Protocol);
    }
    // The root holds every tenant's index files. Refuse to operate on a
    // root that is not currently owner-only: startup narrows a legacy
    // root, so a loose one here means it was replaced or chmod'ed after
    // connect. A missing root has no index files left (clean complete).
    match std::fs::symlink_metadata(root) {
        Ok(_) => of_securefs::validate_secure_dir(root)
            .map_err(|_| crate::error::ProviderError::ResourceUnavailable)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(PurgeOutcome {
                deleted: 0,
                complete: true,
            })
        }
        Err(_) => return Err(crate::error::ProviderError::ResourceUnavailable),
    }
    let dir = root.join(tenant);
    let base = format!("{index_id}.vec.db");
    let names = [base.clone(), format!("{base}-wal"), format!("{base}-shm")];
    let mut deleted = 0u64;
    for name in &names {
        if deleted as usize >= max_files {
            break;
        }
        match std::fs::remove_file(dir.join(name)) {
            Ok(()) => deleted += 1,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(crate::error::ProviderError::ResourceUnavailable),
        }
    }
    let complete = names.iter().all(|name| !dir.join(name).exists());
    Ok(PurgeOutcome { deleted, complete })
}

/// Create the main sqlite file with `0600` from birth (or tighten an
/// existing regular file to `0600`). A symlink or non-regular file at
/// the db path is refused instead of followed: the tenant dir is
/// `0700` and owner-only, so only a same-uid principal could plant
/// one, but following it would silently write tenant data through
/// the link to a path outside the store.
fn create_private_sqlite_file(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    match std::fs::symlink_metadata(path) {
        Ok(meta) if !meta.is_file() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "vectorize index path is not a regular file",
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)?;
    // Tighten a pre-existing file (an older release created it with
    // sqlite's default mode) through the opened handle.
    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    if file.metadata()?.permissions().mode() & 0o777 != 0o600 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "vectorize index file has wrong mode",
        ));
    }
    Ok(())
}

/// Tighten the db plus its `-wal`/`-shm` sidecars to `0600` after
/// sqlite has created/opened them during index init. Missing
/// sidecars are fine (sqlite creates them lazily); a symlink or
/// non-regular file refuses instead of being chmodded through.
fn tighten_sqlite_files(db_path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    for suffix in ["", "-wal", "-shm"] {
        let mut name = db_path.as_os_str().to_owned();
        name.push(suffix);
        let path = PathBuf::from(name);
        match std::fs::symlink_metadata(&path) {
            Ok(meta) if !meta.is_file() => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "vectorize index path is not a regular file",
                ));
            }
            Ok(_) => {
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
                if std::fs::metadata(&path)?.permissions().mode() & 0o777 != 0o600 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "vectorize index file has wrong mode",
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Per-tenant store: lazily-opened sqlite files keyed `tenant/indexId`.
pub struct VectorizeStore {
    root: PathBuf,
    conns: Mutex<HashMap<String, Arc<CachedIndex>>>,
    init_lock: Mutex<()>,
    max_vectors_per_index: u64,
    max_bytes_per_index: u64,
}

/// `{code,error}` wire envelope — the upstream shim turns a non-200
/// `{code:number,error:string}` body into `<OP>_ERROR (code = N)`.
fn vec_err(code: u32, error: impl Into<String>) -> (u16, Value) {
    (400, json!({ "code": code, "error": error.into() }))
}

/// Deadline exceeded inside the blocking store. The status mirrors
/// the facade's own backend-timeout shape (504 + code 3059) so a
/// cooperative store abort and a dispatch-level timeout surface
/// identically to callers.
fn deadline_err() -> (u16, Value) {
    (
        504,
        json!({ "code": 3059, "error": "vectorize operation timed out; retry" }),
    )
}

fn check_deadline(deadline: Instant) -> Result<(), (u16, Value)> {
    if Instant::now() >= deadline {
        Err(deadline_err())
    } else {
        Ok(())
    }
}

/// Serialized response would exceed [`MAX_VECTORIZE_RESPONSE_BYTES`].
/// Status 413 mirrors the request-oversize shape (`3001`); code 3015
/// is the next free per-op code after the capacity code (3014).
fn response_too_large_err() -> (u16, Value) {
    (
        413,
        json!({
            "code": 3015,
            "error": "vectorize response too large; reduce topK, disable returnValues, or split the request"
        }),
    )
}

/// Worst-case serialized bytes for `rows` matches of `dims` floats.
/// Charged nominal per-row fields (max id, max metadata) before any
/// scan: it rejects `topK x dims x returnValues` expansions that
/// cannot fit the response budget, without first reading the
/// index rows into heap blobs.
fn response_estimate(rows: usize, dims: u32, return_values: bool, return_metadata: bool) -> usize {
    let per_row = MATCH_OVERHEAD_BYTES
        .saturating_add(MAX_ID_BYTES)
        .saturating_add(if return_values {
            (dims as usize).saturating_mul(MAX_SERIALIZED_F32_BYTES)
        } else {
            0
        })
        .saturating_add(if return_metadata { MAX_META_BYTES } else { 0 });
    per_row
        .saturating_mul(rows)
        .saturating_add(MATCH_OVERHEAD_BYTES)
}

fn ensure_response_estimate_fits(
    rows: usize,
    dims: u32,
    return_values: bool,
    return_metadata: bool,
) -> Result<(), (u16, Value)> {
    if response_estimate(rows, dims, return_values, return_metadata) > MAX_VECTORIZE_RESPONSE_BYTES
    {
        Err(response_too_large_err())
    } else {
        Ok(())
    }
}

/// Charged bytes for one match before its values are decoded and
/// expanded into JSON numbers. The id is charged at the worst JSON
/// escape (`\u00XX`, six bytes per input byte); metadata at its
/// stored length plus slack for its keys and punctuation; floats at
/// [`MAX_SERIALIZED_F32_BYTES`] each.
fn row_response_estimate(
    vid_len: usize,
    meta_len: usize,
    float_count: usize,
    return_values: bool,
    return_metadata: bool,
) -> usize {
    MATCH_OVERHEAD_BYTES
        .saturating_add(vid_len.saturating_mul(6))
        .saturating_add(if return_values {
            float_count
                .saturating_mul(MAX_SERIALIZED_F32_BYTES)
                .saturating_add(2)
        } else {
            0
        })
        .saturating_add(if return_metadata {
            meta_len.saturating_add(64)
        } else {
            0
        })
}

/// Payload bytes retained for one scored row in a top-k candidate
/// set. Fields the caller did not ask for have already been dropped
/// to empty by the candidate producers, so summing the retained
/// field lengths charges exactly what the set holds.
fn retained_payload_bytes(row: &ScoredRow) -> usize {
    row.2
        .len()
        .saturating_add(row.3.len())
        .saturating_add(row.4.len())
}

/// Charge `payload` against the bytes retained in a candidate set,
/// rejecting past the response budget. Raw retained bytes never
/// exceed the eventual serialized size of the same rows (f32 blobs
/// serialize at no fewer than four bytes per float including the
/// comma; metadata reserializes at about its stored length).
fn charge_retained(retained: usize, payload: usize) -> Result<usize, (u16, Value)> {
    let next = retained
        .checked_add(payload)
        .ok_or_else(response_too_large_err)?;
    if next > MAX_VECTORIZE_RESPONSE_BYTES {
        Err(response_too_large_err())
    } else {
        Ok(next)
    }
}

impl VectorizeStore {
    /// `root` must be `0700` — created if absent (service-owned dir),
    /// matching the `[vectorize] dir` config contract. An existing
    /// root left looser by an older release (`create_dir_all`, so
    /// typically `0755`) is narrowed to `0700` when this process owns
    /// it; a root owned by another uid, a symlink, or one whose mode
    /// cannot be tightened fails startup rather than serving tenant
    /// index files from a directory other local principals can
    /// traverse and read.
    pub fn new(root: PathBuf) -> std::io::Result<Self> {
        of_securefs::ensure_private_dir(&root)?;
        Ok(Self {
            root,
            conns: Mutex::new(HashMap::new()),
            init_lock: Mutex::new(()),
            max_vectors_per_index: DEFAULT_MAX_VECTORS_PER_INDEX,
            max_bytes_per_index: DEFAULT_MAX_VECTOR_BYTES_PER_INDEX,
        })
    }

    /// Override the per-index resource caps. Both limits are positive;
    /// the provider config validates them before constructing the store.
    pub fn with_index_limits(mut self, max_vectors: u64, max_bytes: u64) -> Self {
        self.max_vectors_per_index = max_vectors;
        self.max_bytes_per_index = max_bytes;
        self
    }

    fn index(
        &self,
        tenant: &str,
        id: &str,
        dims: u32,
        metric: Metric,
    ) -> Result<Arc<CachedIndex>, (u16, Value)> {
        // Both path segments come from signed platform state, but the
        // filesystem boundary must still reject `..`, separators and NUL
        // before any path is joined or directory created. The purge path
        // uses the same two validators, so an index the store opens is
        // always one purge can remove and neither can escape the root.
        if !crate::purge::valid_purge_tenant(tenant) || !crate::purge::valid_purge_target_id(id) {
            return Err(vec_err(3100, "index store unavailable"));
        }
        let key = format!("{tenant}/{id}");
        {
            let conns = lock_recoverable(&self.conns);
            if let Some(ix) = cached_index(&conns, &key, dims, metric) {
                return ix;
            }
        }
        let _init_guard = lock_recoverable(&self.init_lock);
        {
            let conns = lock_recoverable(&self.conns);
            if let Some(ix) = cached_index(&conns, &key, dims, metric) {
                return ix;
            }
        }
        let dir = self.root.join(tenant);
        // Tenant dirs written by an older release are narrowed to
        // `0700` (owned by us, never followed through a symlink) so an
        // upgrade does not make existing indexes unavailable.
        of_securefs::ensure_private_dir(&dir)
            .map_err(|_| vec_err(3100, "index store unavailable"))?;
        let path = dir.join(format!("{id}.vec.db"));
        // `0600` from birth for the main file; sqlite would otherwise
        // create it `0666 & ~umask`. The `0700` tenant dir already
        // blocks traversal in the window before the sidecars below
        // are tightened, and the file mode keeps the data private
        // even if a directory mode is later loosened.
        create_private_sqlite_file(&path).map_err(|_| vec_err(3100, "index store unavailable"))?;
        let conn = Connection::open(&path).map_err(|_| vec_err(3100, "index store unavailable"))?;
        init_sqlite_vec(&conn)?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(|_| vec_err(3100, "index store unavailable"))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS meta(
               key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS ids(
               rowid INTEGER PRIMARY KEY,
               vid   TEXT NOT NULL UNIQUE,
               ns    TEXT NOT NULL DEFAULT '',
               meta  TEXT NOT NULL DEFAULT '{}',
               vals  BLOB NOT NULL);",
        )
        .map_err(|_| vec_err(3100, "index init failed"))?;
        // Signed spec is the source of truth; the on-disk index must
        // agree — a rebuilt file with the wrong dims would corrupt
        // ranking silently otherwise.
        let dims_string = dims.to_string();
        conn.execute(
            "INSERT OR IGNORE INTO meta(key,value) VALUES('dims',?1),
             ('metric',?2),('mut_seq','0')",
            params![dims_string, metric.as_str()],
        )
        .map_err(|_| vec_err(3100, "index init failed"))?;
        let stored_dims: Option<String> = conn
            .query_row("SELECT value FROM meta WHERE key='dims'", [], |r| r.get(0))
            .optional()
            .map_err(|_| vec_err(3100, "index init failed"))?;
        let stored_metric: Option<String> = conn
            .query_row("SELECT value FROM meta WHERE key='metric'", [], |r| {
                r.get(0)
            })
            .optional()
            .map_err(|_| vec_err(3100, "index init failed"))?;
        if stored_dims.as_deref() != Some(dims_string.as_str())
            || stored_metric.as_deref().and_then(Metric::parse_stored) != Some(metric)
        {
            return Err(vec_err(
                3101,
                "index spec drifted from signed desired state",
            ));
        }
        // vec0 has no dot-product metric — dot indexes rank via the
        // Rust exact scan over `ids.vals` instead.
        if metric != Metric::DotProduct {
            let dm = if metric == Metric::Cosine {
                "cosine"
            } else {
                "L2"
            };
            conn.execute_batch(&format!(
                "CREATE VIRTUAL TABLE IF NOT EXISTS vecs USING \
                 vec0(embedding float[{dims}] distance_metric={dm});"
            ))
            .map_err(|_| vec_err(3100, "vector index init failed"))?;
        }
        // Init writes have created the WAL/SHM sidecars (with
        // sqlite's default mode); tighten db + sidecars to `0600`
        // before the connection is cached or serves any request.
        // A pre-existing loose sidecar from an older release is
        // narrowed the same way.
        tighten_sqlite_files(&path).map_err(|_| vec_err(3100, "index store unavailable"))?;
        let mut conns = lock_recoverable(&self.conns);
        if let Some(ix) = cached_index(&conns, &key, dims, metric) {
            return ix;
        }
        if conns.len() >= MAX_OPEN_CONNS {
            let idle: Vec<String> = conns
                .iter()
                .filter(|(_, ix)| Arc::strong_count(ix) == 1)
                .map(|(key, _)| key.clone())
                .collect();
            for idle_key in idle {
                if conns.len() < MAX_OPEN_CONNS {
                    break;
                }
                conns.remove(&idle_key);
            }
            if conns.len() >= MAX_OPEN_CONNS {
                return Err(vec_err(3100, "too many open vectorize indexes"));
            }
        }
        let ix = Arc::new(CachedIndex {
            dims,
            metric,
            inner: Mutex::new(Index {
                conn,
                dims,
                metric,
                max_vectors: self.max_vectors_per_index,
                max_bytes: self.max_bytes_per_index,
            }),
        });
        conns.insert(key, ix.clone());
        Ok(ix)
    }

    /// One op, blocking — callers wrap in `spawn_blocking` and bound
    /// the await by the request budget. `deadline` is the same budget
    /// as an absolute instant: it is checked before any index work,
    /// again after the index lock wait, and periodically inside the
    /// long loops (exact scan, batch mutations, id lookups/deletes)
    /// so an expired request stops consuming the blocking thread —
    /// and the index lock — instead of scanning to completion.
    #[allow(clippy::too_many_arguments)]
    pub fn op(
        &self,
        tenant: &str,
        id: &str,
        dims: u32,
        metric: &str,
        op: &str,
        body: &[u8],
        deadline: Instant,
    ) -> (u16, Value) {
        if let Err(e) = check_deadline(deadline) {
            return e;
        }
        let Some(metric) = Metric::parse(metric) else {
            return vec_err(3102, "unknown index metric");
        };
        let ix = match self.index(tenant, id, dims, metric) {
            Ok(ix) => ix,
            Err(e) => return e,
        };
        let mut ix = match lock_recoverable_until(&ix.inner, deadline) {
            Ok(ix) => ix,
            Err(e) => return e,
        };
        if let Err(e) = check_deadline(deadline) {
            return e;
        }
        let r = match op {
            "info" => ix.info(),
            "query" => ix.query(body, deadline),
            "insert" => ix.mutate(body, false, deadline),
            "upsert" => ix.mutate(body, true, deadline),
            "getByIds" => ix.get_by_ids(body, deadline),
            "deleteByIds" => ix.delete(body, deadline),
            _ => return vec_err(3000, "unsupported vectorize op"),
        };
        r.unwrap_or_else(|e| e)
    }
}

fn decode_vals(blob: &[u8]) -> Vec<f32> {
    blob.as_chunks::<4>()
        .0
        .iter()
        .map(|c| f32::from_le_bytes(*c))
        .collect()
}

fn encode_vals(v: &[f32]) -> Vec<u8> {
    v.iter().flat_map(|f| f.to_le_bytes()).collect()
}

type ScoredRow = (f64, i64, String, String, Vec<u8>);

/// Ordering used for the exact top-k heap: `Ordering::Less` means the
/// left row ranks ahead of the right row. Rowid is the deterministic
/// tie-break.
fn best_row_order(metric: Metric, a: &ScoredRow, b: &ScoredRow) -> Ordering {
    let by_score = match metric {
        Metric::Cosine => b.0.total_cmp(&a.0),
        Metric::Euclidean | Metric::DotProduct => a.0.total_cmp(&b.0),
    };
    by_score.then_with(|| a.1.cmp(&b.1))
}

/// BinaryHeap is a max-heap under `Ord`. Because `best_row_order`
/// orders best-before-worst, the greatest element is the current worst
/// row - exactly the element a bounded top-k heap must evict.
struct HeapRow {
    metric: Metric,
    row: ScoredRow,
}

impl Ord for HeapRow {
    fn cmp(&self, other: &Self) -> Ordering {
        best_row_order(self.metric, &self.row, &other.row)
    }
}

impl PartialOrd for HeapRow {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for HeapRow {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for HeapRow {}

fn usage_err() -> (u16, Value) {
    vec_err(3100, "index usage read failed")
}

fn capacity_err() -> (u16, Value) {
    vec_err(3014, "vectorize index capacity exceeded")
}

/// Bounded logical usage: the subquery scans at most
/// `max_vectors + 1` rows, so even a legacy or externally corrupted
/// oversized index cannot make the limit check itself unbounded.
fn index_usage_limited(conn: &Connection, max_vectors: u64) -> Result<(u64, u64), (u16, Value)> {
    let scan_limit = max_vectors.saturating_add(1).min(i64::MAX as u64) as i64;
    let (count, bytes): (i64, i64) = conn
        .query_row(
            "SELECT COUNT(*), COALESCE(SUM(
               LENGTH(CAST(vid AS BLOB)) +
               LENGTH(CAST(ns AS BLOB)) +
               LENGTH(CAST(meta AS BLOB)) +
               LENGTH(vals)
             ), 0)
             FROM (SELECT vid, ns, meta, vals FROM ids LIMIT ?1)",
            params![scan_limit],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|_| usage_err())?;
    Ok((count.max(0) as u64, bytes.max(0) as u64))
}

fn enforce_index_limits(
    conn: &Connection,
    max_vectors: u64,
    max_bytes: u64,
) -> Result<(), (u16, Value)> {
    let (count, bytes) = index_usage_limited(conn, max_vectors)?;
    if count > max_vectors || bytes > max_bytes {
        return Err(capacity_err());
    }
    Ok(())
}

fn vector_score(metric: Metric, qvec: &[f32], vals: &[f32]) -> f64 {
    match metric {
        Metric::Cosine => {
            let dot: f64 = qvec
                .iter()
                .zip(vals)
                .map(|(a, b)| (*a as f64) * (*b as f64))
                .sum();
            let qa: f64 = qvec.iter().map(|x| (*x as f64).powi(2)).sum::<f64>().sqrt();
            let va: f64 = vals.iter().map(|x| (*x as f64).powi(2)).sum::<f64>().sqrt();
            if qa == 0.0 || va == 0.0 {
                0.0
            } else {
                dot / (qa * va)
            }
        }
        Metric::Euclidean => qvec
            .iter()
            .zip(vals)
            .map(|(a, b)| ((*a as f64) - (*b as f64)).powi(2))
            .sum::<f64>()
            .sqrt(),
        Metric::DotProduct => -qvec
            .iter()
            .zip(vals)
            .map(|(a, b)| (*a as f64) * (*b as f64))
            .sum::<f64>(),
    }
}

fn sort_scored(metric: Metric, scored: &mut [ScoredRow]) {
    match metric {
        Metric::Cosine => {
            scored.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal))
        }
        Metric::Euclidean | Metric::DotProduct => {
            scored.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal))
        }
    }
}

/// Expand scored rows into match objects under the response budget
/// and the request deadline. Cumulative bytes are charged (before
/// decoding each row's values) so a row whose actual metadata or
/// blob is larger than the nominal pre-scan estimate aborts the
/// response instead of growing it past
/// [`MAX_VECTORIZE_RESPONSE_BYTES`]; the deadline is rechecked per
/// row so match building cannot outlive the operation budget the
/// way the scan check alone would allow.
fn build_matches(
    scored: Vec<ScoredRow>,
    return_values: bool,
    return_metadata: &str,
    deadline: Instant,
) -> Result<Vec<Value>, (u16, Value)> {
    let mut matches = Vec::with_capacity(scored.len());
    let mut response_bytes = MATCH_OVERHEAD_BYTES;
    for (score, _rowid, vid, meta, vals) in scored {
        check_deadline(deadline)?;
        let want_metadata = return_metadata != "none";
        let float_count = if return_values { vals.len() / 4 } else { 0 };
        let row_bytes = row_response_estimate(
            vid.len(),
            meta.len(),
            float_count,
            return_values,
            want_metadata,
        );
        response_bytes = response_bytes
            .checked_add(row_bytes)
            .ok_or_else(response_too_large_err)?;
        if response_bytes > MAX_VECTORIZE_RESPONSE_BYTES {
            return Err(response_too_large_err());
        }
        let mut m = Map::new();
        m.insert("id".into(), json!(vid));
        m.insert("score".into(), json!(score));
        if return_values {
            m.insert("values".into(), json!(decode_vals(&vals)));
        }
        if want_metadata {
            let meta: Value = serde_json::from_str(&meta).unwrap_or_else(|_| json!({}));
            m.insert("metadata".into(), meta);
        }
        matches.push(Value::Object(m));
    }
    Ok(matches)
}

fn parse_vec(v: &Value, dims: u32) -> Result<Vec<f32>, (u16, Value)> {
    let arr = v
        .as_array()
        .ok_or_else(|| vec_err(3010, "vector must be a number array"))?;
    if arr.len() != dims as usize {
        return Err(vec_err(3010, "vector dimensions mismatch"));
    }
    arr.iter()
        .map(|x| {
            x.as_f64()
                .filter(|f| f.is_finite())
                .map(|f| f as f32)
                .ok_or_else(|| vec_err(3010, "vector values must be finite numbers"))
        })
        .collect()
}

fn validate_meta(meta: &Value) -> Result<(), (u16, Value)> {
    let obj = meta
        .as_object()
        .ok_or_else(|| vec_err(3011, "metadata must be an object"))?;
    let mut bytes = 0usize;
    for (k, v) in obj {
        // Charge every entry at its stored (serialized) size:
        // quoted/escaped key, value including number/bool/array
        // contents and string escapes, plus separators. Raw lengths
        // were previously uncounted for number/bool/array values
        // (arrays were only bounded per-field), so many fields
        // could store a metadata blob far past MAX_META_BYTES while
        // nominally validating — the payload a later query retains.
        bytes += serde_json::to_string(k).map_or_else(|_| k.len() + 2, |s| s.len())
            + v.to_string().len()
            + 2;
        let ok = match v {
            Value::String(_) | Value::Bool(_) => true,
            Value::Number(n) => n.is_f64() || n.is_i64() || n.is_u64(),
            Value::Array(a) => a.iter().all(|x| x.is_string()),
            _ => false,
        };
        if !ok {
            return Err(vec_err(3011, "unsupported metadata value type"));
        }
    }
    if bytes > MAX_META_BYTES {
        return Err(vec_err(3011, "metadata too large"));
    }
    Ok(())
}

fn new_mutation(tx: &rusqlite::Transaction<'_>) -> Result<String, (u16, Value)> {
    let seq: i64 = tx
        .query_row(
            "UPDATE meta SET value=CAST(value AS INTEGER)+1 WHERE key='mut_seq' \
             RETURNING CAST(value AS INTEGER)",
            [],
            |r| r.get(0),
        )
        .map_err(|_| vec_err(3100, "index write failed"))?;
    // Opaque to callers; mutationIds only need uniqueness for clients
    // polling `describe` lag — not part of CF's response contract.
    Ok(format!("{seq:016x}"))
}

impl Index {
    fn info(&self) -> Result<(u16, Value), (u16, Value)> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM ids", [], |r| r.get(0))
            .map_err(|_| vec_err(3100, "index read failed"))?;
        let mut_seq: String = self
            .conn
            .query_row("SELECT value FROM meta WHERE key='mut_seq'", [], |r| {
                r.get(0)
            })
            .unwrap_or_else(|_| "0".into());
        Ok((
            200,
            json!({
                "vectorCount": count,
                "dimensions": self.dims,
                "processedUpToDatetime": 0,
                "processedUpToMutation": mut_seq,
            }),
        ))
    }

    /// `{vectors:[…]}` insert (replace=false) / upsert (replace=true).
    fn mutate(
        &mut self,
        body: &[u8],
        replace: bool,
        deadline: Instant,
    ) -> Result<(u16, Value), (u16, Value)> {
        let parsed: Value =
            serde_json::from_slice(body).map_err(|_| vec_err(3000, "malformed request body"))?;
        let vectors = parsed
            .get("vectors")
            .and_then(|v| v.as_array())
            .ok_or_else(|| vec_err(3000, "missing vectors array"))?;
        if vectors.is_empty() || vectors.len() > MAX_VECTORS_PER_BATCH {
            return Err(vec_err(3000, "batch size out of bounds"));
        }
        let tx = self
            .conn
            .transaction()
            .map_err(|_| vec_err(3100, "index write failed"))?;
        for v in vectors {
            // Returning here drops `tx` uncommitted, rolling the
            // partial batch back: an expired request mutates nothing.
            check_deadline(deadline)?;
            let id = v
                .get("id")
                .and_then(|x| x.as_str())
                .filter(|s| !s.is_empty() && s.len() <= MAX_ID_BYTES)
                .ok_or_else(|| vec_err(3012, "invalid vector id"))?;
            let vals = parse_vec(
                v.get("values")
                    .ok_or_else(|| vec_err(3010, "missing values"))?,
                self.dims,
            )?;
            let ns = v
                .get("namespace")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            if ns.len() > MAX_NAMESPACE_BYTES {
                return Err(vec_err(3013, "namespace too long"));
            }
            let meta = match v.get("metadata") {
                Some(m) => {
                    validate_meta(m)?;
                    m.to_string()
                }
                None => "{}".to_string(),
            };
            if replace {
                // Keep the rowid so vecs stays aligned across the
                // update; delete the stale vector row first.
                if let Some(rowid) = tx
                    .query_row("SELECT rowid FROM ids WHERE vid=?1", params![id], |r| {
                        r.get::<_, i64>(0)
                    })
                    .optional()
                    .map_err(|_| vec_err(3100, "index write failed"))?
                {
                    if self.metric != Metric::DotProduct {
                        tx.execute("DELETE FROM vecs WHERE rowid=?1", params![rowid])
                            .map_err(|_| vec_err(3100, "index write failed"))?;
                    }
                    tx.execute(
                        "UPDATE ids SET ns=?2, meta=?3, vals=?4 WHERE rowid=?1",
                        params![rowid, ns, meta, encode_vals(&vals)],
                    )
                    .map_err(|_| vec_err(3100, "index write failed"))?;
                    if self.metric != Metric::DotProduct {
                        tx.execute(
                            "INSERT INTO vecs(rowid,embedding) VALUES(?1,?2)",
                            params![rowid, serde_json::to_string(&vals).unwrap()],
                        )
                        .map_err(|_| vec_err(3100, "index write failed"))?;
                    }
                    continue;
                }
            }
            let blob = encode_vals(&vals);
            let inserted = tx.execute(
                "INSERT INTO ids(vid,ns,meta,vals) VALUES(?1,?2,?3,?4)",
                params![id, ns, meta, blob],
            );
            match inserted {
                Ok(_) => {
                    let rowid = tx.last_insert_rowid();
                    if self.metric != Metric::DotProduct {
                        tx.execute(
                            "INSERT INTO vecs(rowid,embedding) VALUES(?1,?2)",
                            params![rowid, serde_json::to_string(&vals).unwrap()],
                        )
                        .map_err(|_| vec_err(3100, "index write failed"))?;
                    }
                }
                Err(rusqlite::Error::SqliteFailure(e, _))
                    if e.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    return Err(vec_err(3020, "duplicate vector id"))
                }
                Err(_) => return Err(vec_err(3100, "index write failed")),
            }
        }
        enforce_index_limits(&tx, self.max_vectors, self.max_bytes)?;
        let mutation_id = new_mutation(&tx)?;
        tx.commit()
            .map_err(|_| vec_err(3100, "index write failed"))?;
        Ok((200, json!({ "mutationId": mutation_id })))
    }

    fn vec0_candidates(
        &self,
        qvec: &[f32],
        top_k: usize,
        return_values: bool,
        return_metadata: bool,
        deadline: Instant,
    ) -> Result<Vec<ScoredRow>, (u16, Value)> {
        let query_json = serde_json::to_string(qvec).unwrap();
        let mut stmt = self
            .conn
            .prepare(VEC0_KNN_SQL)
            .map_err(|_| vec_err(3100, "index read failed"))?;
        let hits: Vec<(i64, f64)> = stmt
            .query_map(params![query_json, top_k as i64], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .map_err(|_| vec_err(3100, "index read failed"))?
            .collect::<Result<_, _>>()
            .map_err(|_| vec_err(3100, "index read failed"))?;
        drop(stmt);

        let mut scored = Vec::with_capacity(hits.len());
        let mut retained = 0usize;
        for (i, (rowid, _)) in hits.into_iter().enumerate() {
            if i.is_multiple_of(DEADLINE_CHECK_INTERVAL) {
                check_deadline(deadline)?;
            }
            let (vid, meta, vals): (String, String, Vec<u8>) = self
                .conn
                .query_row(
                    "SELECT vid, meta, vals FROM ids WHERE rowid=?1",
                    params![rowid],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .map_err(|_| vec_err(3100, "index read failed"))?;
            let decoded = decode_vals(&vals);
            // Retain payloads only when the caller asked for them:
            // the top-k set is the transient allocation this bounds,
            // exactly as the exact-scan path already drops.
            let vals = if return_values { vals } else { Vec::new() };
            let meta = if return_metadata { meta } else { String::new() };
            let candidate = (
                vector_score(self.metric, qvec, &decoded),
                rowid,
                vid,
                meta,
                vals,
            );
            // The hit set is the final match set: stop before
            // retaining payloads past the response budget.
            retained = charge_retained(retained, retained_payload_bytes(&candidate))?;
            scored.push(candidate);
        }
        Ok(scored)
    }

    #[allow(clippy::too_many_arguments)]
    fn exact_candidates(
        &self,
        qvec: &[f32],
        ns: Option<&str>,
        filter: Option<&Value>,
        top_k: usize,
        return_values: bool,
        return_metadata: bool,
        deadline: Instant,
    ) -> Result<Vec<ScoredRow>, (u16, Value)> {
        // Candidates = namespace filter (if any), else the full index.
        // Rows are streamed one at a time; the heap below is the only
        // candidate storage and is bounded by top_k.
        let mut stmt = self
            .conn
            .prepare(if ns.is_some() {
                "SELECT rowid, vid, meta, vals FROM ids WHERE ns=?1"
            } else {
                "SELECT rowid, vid, meta, vals FROM ids"
            })
            .map_err(|_| vec_err(3100, "index read failed"))?;
        let mut rows = match ns {
            Some(n) => stmt.query(params![n]),
            None => stmt.query([]),
        }
        .map_err(|_| vec_err(3100, "index read failed"))?;

        let mut heap = BinaryHeap::new();
        // Payload bytes currently retained in the heap, credited on
        // eviction below: the heap is the transient allocation that
        // must stay bounded while scanning, before any match is
        // built (a stored row's metadata or blob can be far larger
        // than the nominal per-row estimate the pre-scan gate used).
        let mut retained = 0usize;
        check_deadline(deadline)?;
        let mut scanned = 0usize;
        while let Some(row) = rows
            .next()
            .map_err(|_| vec_err(3100, "index read failed"))?
        {
            scanned += 1;
            if scanned.is_multiple_of(DEADLINE_CHECK_INTERVAL) {
                check_deadline(deadline)?;
            }
            let rowid: i64 = row.get(0).map_err(|_| vec_err(3100, "index read failed"))?;
            let vid: String = row.get(1).map_err(|_| vec_err(3100, "index read failed"))?;
            let meta: String = row.get(2).map_err(|_| vec_err(3100, "index read failed"))?;
            let vals: Vec<u8> = row.get(3).map_err(|_| vec_err(3100, "index read failed"))?;
            if !meta_matches(&meta, filter) {
                continue;
            }
            let decoded = decode_vals(&vals);
            let score = vector_score(self.metric, qvec, &decoded);
            let vals = if return_values { vals } else { Vec::new() };
            let meta = if return_metadata { meta } else { String::new() };
            let candidate = HeapRow {
                metric: self.metric,
                row: (score, rowid, vid, meta, vals),
            };
            let payload = retained_payload_bytes(&candidate.row);
            if heap.len() < top_k {
                retained = charge_retained(retained, payload)?;
                heap.push(candidate);
            } else if let Some(mut worst) = heap.peek_mut() {
                if candidate.cmp(&worst) == Ordering::Less {
                    // Credit the evicted row before charging the new
                    // one, so retained tracks the heap's actual
                    // contents over a long scan instead of growing
                    // with every replacement.
                    let credited = retained.saturating_sub(retained_payload_bytes(&worst.row));
                    retained = charge_retained(credited, payload)?;
                    *worst = candidate;
                }
            }
        }

        Ok(heap
            .into_sorted_vec()
            .into_iter()
            .map(|candidate| candidate.row)
            .collect())
    }

    fn query(&self, body: &[u8], deadline: Instant) -> Result<(u16, Value), (u16, Value)> {
        let parsed: Value =
            serde_json::from_slice(body).map_err(|_| vec_err(3000, "malformed request body"))?;
        let top_k = parsed
            .get("topK")
            .and_then(|v| v.as_u64())
            .unwrap_or(5)
            .clamp(1, MAX_TOP_K as u64) as usize;
        let return_values = parsed
            .get("returnValues")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let return_metadata = parsed
            .get("returnMetadata")
            .and_then(|v| v.as_str())
            .unwrap_or("none");
        if !matches!(return_metadata, "none" | "all" | "indexed") {
            return Err(vec_err(3000, "bad returnMetadata"));
        }
        // Reject expansions that cannot fit the response budget
        // before scanning: at topK=10000 on a 1536-dimension index
        // with returnValues the heap plus JSON expansion would be
        // hundreds of megabytes for a single query.
        ensure_response_estimate_fits(top_k, self.dims, return_values, return_metadata != "none")?;
        let ns = parsed.get("namespace").and_then(|v| v.as_str());
        let filter = parsed.get("filter");
        let use_vec0 = self.metric != Metric::DotProduct
            && ns.is_none()
            && filter.is_none()
            && top_k <= MAX_VEC0_K;
        // Resolve the query vector: raw `vector` or `vectorId` lookup.
        let qvec = if let Some(q) = parsed.get("vector") {
            parse_vec(q, self.dims)?
        } else if let Some(vid) = parsed.get("vectorId").and_then(|v| v.as_str()) {
            let blob: Option<Vec<u8>> = self
                .conn
                .query_row("SELECT vals FROM ids WHERE vid=?1", params![vid], |r| {
                    r.get(0)
                })
                .optional()
                .map_err(|_| vec_err(3100, "index read failed"))?;
            let Some(blob) = blob else {
                return Err(vec_err(3030, "query vector id not found"));
            };
            decode_vals(&blob)
        } else {
            return Err(vec_err(3000, "missing query vector"));
        };

        let mut scored = if use_vec0 {
            self.vec0_candidates(
                &qvec,
                top_k,
                return_values,
                return_metadata != "none",
                deadline,
            )?
        } else {
            self.exact_candidates(
                &qvec,
                ns,
                filter,
                top_k,
                return_values,
                return_metadata != "none",
                deadline,
            )?
        };
        // Score = CF semantics: cosine → similarity in [-1,1];
        // euclidean → L2 distance; dot-product → NEGATIVE dot.
        sort_scored(self.metric, &mut scored);
        scored.truncate(top_k);
        let count = scored.len();
        let matches = build_matches(scored, return_values, return_metadata, deadline)?;
        Ok((200, json!({ "count": count, "matches": matches })))
    }

    fn get_by_ids(&self, body: &[u8], deadline: Instant) -> Result<(u16, Value), (u16, Value)> {
        let parsed: Value =
            serde_json::from_slice(body).map_err(|_| vec_err(3000, "malformed request body"))?;
        let ids = parsed
            .get("ids")
            .and_then(|v| v.as_array())
            .ok_or_else(|| vec_err(3000, "missing ids array"))?;
        if ids.is_empty() || ids.len() > MAX_VECTORS_PER_BATCH {
            return Err(vec_err(3000, "ids out of bounds"));
        }
        // Same expansion hazard as query: a full batch at 1536
        // dimensions expands to tens of megabytes of JSON numbers.
        // Reject batches whose worst case cannot fit the response
        // budget up front; callers split the id list instead.
        ensure_response_estimate_fits(ids.len(), self.dims, true, true)?;
        let mut out = Vec::with_capacity(ids.len());
        let mut response_bytes = MATCH_OVERHEAD_BYTES;
        for id in ids {
            check_deadline(deadline)?;
            let id = id
                .as_str()
                .ok_or_else(|| vec_err(3000, "ids must be strings"))?;
            let row: Option<(String, String, Vec<u8>)> = self
                .conn
                .query_row(
                    "SELECT vid, meta, vals FROM ids WHERE vid=?1",
                    params![id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()
                .map_err(|_| vec_err(3100, "index read failed"))?;
            if let Some((vid, meta, vals)) = row {
                // Charge before decoding this row's values, as in
                // `build_matches`, so an oversized stored row aborts
                // the response instead of expanding into it.
                let row_bytes =
                    row_response_estimate(vid.len(), meta.len(), vals.len() / 4, true, true);
                response_bytes = response_bytes
                    .checked_add(row_bytes)
                    .ok_or_else(response_too_large_err)?;
                if response_bytes > MAX_VECTORIZE_RESPONSE_BYTES {
                    return Err(response_too_large_err());
                }
                out.push(json!({
                    "id": vid,
                    "values": decode_vals(&vals),
                    "metadata": serde_json::from_str::<Value>(&meta).unwrap_or_else(|_| json!({})),
                }));
            }
        }
        Ok((200, json!(out)))
    }

    fn delete(&mut self, body: &[u8], deadline: Instant) -> Result<(u16, Value), (u16, Value)> {
        let parsed: Value =
            serde_json::from_slice(body).map_err(|_| vec_err(3000, "malformed request body"))?;
        let ids = parsed
            .get("ids")
            .and_then(|v| v.as_array())
            .ok_or_else(|| vec_err(3000, "missing ids array"))?;
        if ids.is_empty() || ids.len() > MAX_VECTORS_PER_BATCH {
            return Err(vec_err(3000, "ids out of bounds"));
        }
        let tx = self
            .conn
            .transaction()
            .map_err(|_| vec_err(3100, "index write failed"))?;
        for id in ids {
            // As in `mutate`: bailing drops `tx` uncommitted, so an
            // expired request deletes nothing.
            check_deadline(deadline)?;
            let id = id
                .as_str()
                .ok_or_else(|| vec_err(3000, "ids must be strings"))?;
            if let Some(rowid) = tx
                .query_row("SELECT rowid FROM ids WHERE vid=?1", params![id], |r| {
                    r.get::<_, i64>(0)
                })
                .optional()
                .map_err(|_| vec_err(3100, "index write failed"))?
            {
                if self.metric != Metric::DotProduct {
                    tx.execute("DELETE FROM vecs WHERE rowid=?1", params![rowid])
                        .map_err(|_| vec_err(3100, "index write failed"))?;
                }
                tx.execute("DELETE FROM ids WHERE rowid=?1", params![rowid])
                    .map_err(|_| vec_err(3100, "index write failed"))?;
            }
        }
        let mutation_id = new_mutation(&tx)?;
        tx.commit()
            .map_err(|_| vec_err(3100, "index write failed"))?;
        Ok((200, json!({ "mutationId": mutation_id })))
    }
}

/// `{key: value}` (implicit `$eq`) or `{key: {$op: value}}` filters
/// over stored metadata. Array-valued fields satisfy a scalar op when
/// ANY element does (CF string[] semantics).
fn meta_matches(meta: &str, filter: Option<&Value>) -> bool {
    let Some(filter) = filter else { return true };
    let Some(fobj) = filter.as_object() else {
        return true;
    };
    let meta: Value = serde_json::from_str(meta).unwrap_or_else(|_| json!({}));
    let mobj = meta.as_object().cloned().unwrap_or_default();
    for (k, cond) in fobj {
        let field = mobj.get(k).cloned().unwrap_or(Value::Null);
        let ops: Vec<(&str, Value)> = match cond {
            Value::Object(o) if o.keys().next().is_some_and(|k| k.starts_with('$')) => {
                o.iter().map(|(op, v)| (op.as_str(), v.clone())).collect()
            }
            v => vec![("$eq", v.clone())],
        };
        for (op, target) in ops {
            let elems: Vec<&Value> = match &field {
                Value::Array(a) => a.iter().collect(),
                v => vec![v],
            };
            let hit = elems.iter().any(|e| cmp_meta(op, e, &target));
            if !hit {
                return false;
            }
        }
    }
    true
}

fn cmp_meta(op: &str, field: &Value, target: &Value) -> bool {
    use std::cmp::Ordering;
    // Numeric compare when both sides are numbers; string compare for
    // string-vs-string; otherwise no ordering exists.
    let ord: Option<Ordering> = match (field.as_f64(), target.as_f64()) {
        (Some(a), Some(b)) => a.partial_cmp(&b),
        _ => match (field.as_str(), target.as_str()) {
            (Some(a), Some(b)) => Some(a.cmp(b)),
            _ => None,
        },
    };
    match op {
        "$eq" => field == target,
        "$ne" => field != target,
        "$lt" => ord == Some(Ordering::Less),
        "$lte" => matches!(ord, Some(Ordering::Less | Ordering::Equal)),
        "$gt" => ord == Some(Ordering::Greater),
        "$gte" => matches!(ord, Some(Ordering::Greater | Ordering::Equal)),
        "$in" => target
            .as_array()
            .is_some_and(|a| a.iter().any(|t| field == t)),
        "$nin" => !target
            .as_array()
            .is_some_and(|a| a.iter().any(|t| field == t)),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::{Arc, Barrier};
    use std::thread;

    fn store() -> (tempfile::TempDir, VectorizeStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = VectorizeStore::new(dir.path().join("vx")).unwrap();
        (dir, store)
    }

    fn body(v: Value) -> Vec<u8> {
        serde_json::to_vec(&v).unwrap()
    }

    /// Generous deadline for tests that are not exercising expiry.
    fn far_deadline() -> Instant {
        Instant::now() + std::time::Duration::from_secs(30)
    }

    /// Already-expired deadline: a request whose operation budget was
    /// spent before the store was reached.
    fn expired_deadline() -> Instant {
        Instant::now() - std::time::Duration::from_secs(1)
    }

    fn mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    fn set_mode(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn insert(store: &VectorizeStore, vectors: Value) -> (u16, Value) {
        store.op(
            "t1",
            "abcdefghijklmnopqrstuvwxyz",
            3,
            "cosine",
            "insert",
            &body(json!({ "vectors": vectors })),
            far_deadline(),
        )
    }

    #[test]
    fn insert_query_roundtrip_cosine() {
        let (_dir, store) = store();
        let (s, _) = insert(
            &store,
            json!([
              {"id":"a","values":[1.0,0.0,0.0],"metadata":{"k":"x"}},
              {"id":"b","values":[0.0,1.0,0.0]},
              {"id":"c","values":[0.9,0.1,0.0]}
            ]),
        );
        assert_eq!(s, 200);
        let (s, out) = store.op(
            "t1",
            "abcdefghijklmnopqrstuvwxyz",
            3,
            "cosine",
            "query",
            &body(json!({"vector":[1.0,0.0,0.0],"topK":2,"returnValues":true,
                         "returnMetadata":"all"})),
            far_deadline(),
        );
        assert_eq!(s, 200);
        assert_eq!(out["count"], 2);
        let m = &out["matches"];
        // Cosine similarity ordering: a (1.0) before c (~0.994).
        assert_eq!(m[0]["id"], "a");
        assert!((m[0]["score"].as_f64().unwrap() - 1.0).abs() < 1e-6);
        assert_eq!(m[1]["id"], "c");
        assert_eq!(m[0]["values"], json!([1.0, 0.0, 0.0]));
        assert_eq!(m[0]["metadata"], json!({"k":"x"}));
        assert!(m[0].get("namespace").is_none());
    }

    #[test]
    fn duplicate_insert_rejected_upsert_replaces() {
        let (_dir, store) = store();
        assert_eq!(
            insert(&store, json!([{"id":"a","values":[1.0,0.0,0.0]}])).0,
            200
        );
        let (s, e) = insert(&store, json!([{"id":"a","values":[0.0,1.0,0.0]}]));
        assert_eq!(s, 400);
        assert_eq!(e["code"], 3020);
        let (s, _) = store.op(
            "t1",
            "abcdefghijklmnopqrstuvwxyz",
            3,
            "cosine",
            "upsert",
            &body(json!({"vectors":[{"id":"a","values":[0.0,1.0,0.0]}]})),
            far_deadline(),
        );
        assert_eq!(s, 200);
        let (s, out) = store.op(
            "t1",
            "abcdefghijklmnopqrstuvwxyz",
            3,
            "cosine",
            "getByIds",
            &body(json!({"ids":["a"]})),
            far_deadline(),
        );
        assert_eq!(s, 200);
        assert_eq!(out[0]["values"], json!([0.0, 1.0, 0.0]));
    }

    #[test]
    fn sqlite_vec_is_scoped_to_vectorize_connections() {
        let (_dir, store) = store();
        // Constructing the store must not register sqlite-vec process-wide:
        // a plain connection opened afterwards sees neither the functions
        // nor the vec0 virtual table.
        let plain = Connection::open_in_memory().unwrap();
        let err = plain
            .query_row("SELECT vec_version()", [], |r| r.get::<_, String>(0))
            .unwrap_err();
        assert!(
            err.to_string().contains("no such function"),
            "unexpected error: {err}"
        );
        let err = plain
            .execute_batch("CREATE VIRTUAL TABLE v USING vec0(embedding float[2])")
            .unwrap_err();
        assert!(
            err.to_string().contains("no such module"),
            "unexpected error: {err}"
        );

        // The vectorize index connection itself has the extension:
        // creating the index proves vec0 works, and vec_version answers.
        let ix = store
            .index("t1", "abcdefghijklmnopqrstuvwxyz", 3, Metric::Cosine)
            .unwrap();
        let version: String = lock_recoverable(&ix.inner)
            .conn
            .query_row("SELECT vec_version()", [], |r| r.get(0))
            .unwrap();
        assert!(version.starts_with('v'));
    }

    #[test]
    fn dims_mismatch_and_bad_metric_fail() {
        let (_dir, store) = store();
        let (s, e) = store.op(
            "t1",
            "abcdefghijklmnopqrstuvwxyz",
            3,
            "cosine",
            "insert",
            &body(json!({"vectors":[{"id":"a","values":[1.0,2.0]}]})),
            far_deadline(),
        );
        assert_eq!(s, 400);
        assert_eq!(e["code"], 3010);
        let (s, _) = store.op(
            "t1",
            "abcdefghijklmnopqrstuvwxyz",
            3,
            "bogus",
            "insert",
            b"{}",
            far_deadline(),
        );
        assert_eq!(s, 400);
    }

    #[test]
    fn namespace_and_metadata_filter() {
        let (_dir, store) = store();
        insert(
            &store,
            json!([
              {"id":"a","values":[1.0,0.0,0.0],"namespace":"n1","metadata":{"tier":"gold"}},
              {"id":"b","values":[1.0,0.0,0.0],"namespace":"n2","metadata":{"tier":"free"}},
              {"id":"c","values":[1.0,0.0,0.0],"namespace":"n1","metadata":{"tier":"free"}}
            ]),
        );
        let (s, out) = store.op(
            "t1",
            "abcdefghijklmnopqrstuvwxyz",
            3,
            "cosine",
            "query",
            &body(json!({"vector":[1.0,0.0,0.0],"topK":5,"namespace":"n1"})),
            far_deadline(),
        );
        assert_eq!(s, 200);
        assert_eq!(out["count"], 2);
        let (s, out) = store.op(
            "t1",
            "abcdefghijklmnopqrstuvwxyz",
            3,
            "cosine",
            "query",
            &body(json!({"vector":[1.0,0.0,0.0],"topK":5,
                         "filter":{"tier":{"$eq":"gold"}}})),
            far_deadline(),
        );
        assert_eq!(s, 200);
        assert_eq!(out["count"], 1);
        assert_eq!(out["matches"][0]["id"], "a");
    }

    #[test]
    fn euclidean_query_uses_l2_ordering() {
        let (_dir, store) = store();
        let (s, _) = store.op(
            "t1",
            "abcdefghijklmnopqrstuvwxyz",
            3,
            "euclidean",
            "insert",
            &body(json!({"vectors":[
              {"id":"near","values":[1.0,0.0,0.0]},
              {"id":"far","values":[2.0,0.0,0.0]}
            ]})),
            far_deadline(),
        );
        assert_eq!(s, 200);
        let (s, out) = store.op(
            "t1",
            "abcdefghijklmnopqrstuvwxyz",
            3,
            "euclidean",
            "query",
            &body(json!({"vector":[0.0,0.0,0.0],"topK":2})),
            far_deadline(),
        );
        assert_eq!(s, 200);
        assert_eq!(out["matches"][0]["id"], "near");
        assert_eq!(out["matches"][0]["score"], 1.0);
        assert_eq!(out["matches"][1]["id"], "far");
        assert_eq!(out["matches"][1]["score"], 2.0);
    }

    #[test]
    fn dot_product_negative_score_ordering() {
        let (_dir, store) = store();
        store.op(
            "t1",
            "abcdefghijklmnopqrstuvwxyz",
            3,
            "dot-product",
            "insert",
            &body(json!({"vectors":[
              {"id":"big","values":[10.0,0.0,0.0]},
              {"id":"small","values":[1.0,0.0,0.0]}
            ]})),
            far_deadline(),
        );
        let (s, out) = store.op(
            "t1",
            "abcdefghijklmnopqrstuvwxyz",
            3,
            "dot-product",
            "query",
            &body(json!({"vector":[1.0,0.0,0.0],"topK":2})),
            far_deadline(),
        );
        assert_eq!(s, 200);
        // CF: score = negative dot product; most negative first.
        assert_eq!(out["matches"][0]["id"], "big");
        assert_eq!(out["matches"][0]["score"], -10.0);
        assert_eq!(out["matches"][1]["score"], -1.0);
    }

    #[test]
    fn delete_and_query_by_id() {
        let (_dir, store) = store();
        insert(
            &store,
            json!([{"id":"a","values":[1.0,0.0,0.0]},{"id":"b","values":[0.0,1.0,0.0]}]),
        );
        let (s, out) = store.op(
            "t1",
            "abcdefghijklmnopqrstuvwxyz",
            3,
            "cosine",
            "query",
            &body(json!({"vectorId":"a","topK":2})),
            far_deadline(),
        );
        assert_eq!(s, 200);
        assert_eq!(out["matches"][0]["id"], "a");
        let (s, out) = store.op(
            "t1",
            "abcdefghijklmnopqrstuvwxyz",
            3,
            "cosine",
            "deleteByIds",
            &body(json!({"ids":["a"]})),
            far_deadline(),
        );
        assert_eq!(s, 200);
        assert!(out.get("mutationId").is_some());
        let (s, out) = store.op(
            "t1",
            "abcdefghijklmnopqrstuvwxyz",
            3,
            "cosine",
            "getByIds",
            &body(json!({"ids":["a","b"]})),
            far_deadline(),
        );
        assert_eq!(s, 200);
        assert_eq!(out.as_array().unwrap().len(), 1);
        assert_eq!(out[0]["id"], "b");
    }

    #[test]
    fn info_reports_count_and_dims() {
        let (_dir, store) = store();
        insert(&store, json!([{"id":"a","values":[1.0,0.0,0.0]}]));
        let (s, out) = store.op(
            "t1",
            "abcdefghijklmnopqrstuvwxyz",
            3,
            "cosine",
            "info",
            b"",
            far_deadline(),
        );
        assert_eq!(s, 200);
        assert_eq!(out["vectorCount"], 1);
        assert_eq!(out["dimensions"], 3);
    }

    #[test]
    fn concurrent_first_open_caches_one_connection() {
        let (_dir, store) = store();
        const THREADS: usize = 16;
        let barrier = Arc::new(Barrier::new(THREADS));
        let results: Vec<Result<Arc<CachedIndex>, (u16, Value)>> = thread::scope(|scope| {
            let handles: Vec<_> = (0..THREADS)
                .map(|_| {
                    let barrier = Arc::clone(&barrier);
                    let store = &store;
                    scope.spawn(move || {
                        barrier.wait();
                        store.index("t1", "abcdefghijklmnopqrstuvwxyz", 3, Metric::Cosine)
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });

        let errors: Vec<&Value> = results
            .iter()
            .filter_map(|r| r.as_ref().err().map(|e| &e.1))
            .collect();
        assert!(errors.is_empty(), "open errors: {errors:?}");
        let first = results[0].as_ref().unwrap();
        assert!(results
            .iter()
            .all(|r| Arc::ptr_eq(r.as_ref().unwrap(), first)));
        assert_eq!(lock_recoverable(&store.conns).len(), 1);

        let ix = lock_recoverable(&first.inner);
        let mut stmt = ix
            .conn
            .prepare("SELECT key, value FROM meta ORDER BY key")
            .unwrap();
        let rows: Vec<(String, String)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(
            rows.iter().filter(|(k, v)| k == "dims" && v == "3").count(),
            1
        );
        assert_eq!(
            rows.iter()
                .filter(|(k, v)| k == "metric" && v == "cosine")
                .count(),
            1
        );
        assert_eq!(rows.iter().filter(|(k, _)| k == "mut_seq").count(), 1);
    }

    #[test]
    fn stored_metric_mismatch_fails_closed() {
        let (dir, store) = store();
        insert(&store, json!([{"id":"a","values":[1.0,0.0,0.0]}]));
        let root = dir.path().join("vx");
        drop(store);

        let reopened = VectorizeStore::new(root).unwrap();
        let (s, e) = reopened.op(
            "t1",
            "abcdefghijklmnopqrstuvwxyz",
            3,
            "euclidean",
            "info",
            b"",
            far_deadline(),
        );
        assert_eq!(s, 400);
        assert_eq!(e["code"], 3101);
    }

    #[test]
    fn legacy_debug_metric_name_is_accepted() {
        let (dir, store) = store();
        insert(&store, json!([{"id":"a","values":[1.0,0.0,0.0]}]));
        let ix = store
            .index("t1", "abcdefghijklmnopqrstuvwxyz", 3, Metric::Cosine)
            .unwrap();
        lock_recoverable(&ix.inner)
            .conn
            .execute("UPDATE meta SET value='Cosine' WHERE key='metric'", [])
            .unwrap();
        let root = dir.path().join("vx");
        drop(ix);
        drop(store);

        let reopened = VectorizeStore::new(root).unwrap();
        let (s, _) = reopened.op(
            "t1",
            "abcdefghijklmnopqrstuvwxyz",
            3,
            "cosine",
            "info",
            b"",
            far_deadline(),
        );
        assert_eq!(s, 200);
    }

    #[test]
    fn poisoned_index_mutex_does_not_poison_store() {
        let (_dir, store) = store();
        let ix = store
            .index("t1", "abcdefghijklmnopqrstuvwxyz", 3, Metric::Cosine)
            .unwrap();
        let poisoned = Arc::clone(&ix);
        let panicked = thread::spawn(move || {
            let _guard = poisoned.inner.lock().unwrap();
            panic!("forced mutex poisoning");
        })
        .join();
        assert!(panicked.is_err());

        let (s, _) = store.op(
            "t1",
            "bcdefghijklmnopqrstuvwxyza",
            3,
            "cosine",
            "insert",
            &body(json!({"vectors":[{"id":"a","values":[1.0,0.0,0.0]}]})),
            far_deadline(),
        );
        assert_eq!(s, 200);
        let (s, _) = store.op(
            "t2",
            "abcdefghijklmnopqrstuvwxyz",
            3,
            "cosine",
            "insert",
            &body(json!({"vectors":[{"id":"a","values":[1.0,0.0,0.0]}]})),
            far_deadline(),
        );
        assert_eq!(s, 200);
        let (s, _) = store.op(
            "t1",
            "abcdefghijklmnopqrstuvwxyz",
            3,
            "cosine",
            "info",
            b"",
            far_deadline(),
        );
        assert_eq!(s, 200);
    }

    #[test]
    fn full_cache_does_not_evict_in_flight_index() {
        let (_dir, store) = store();
        let first = store.index("t1", "idx-000", 3, Metric::Cosine).unwrap();
        let _in_flight = lock_recoverable(&first.inner);
        for i in 1..MAX_OPEN_CONNS {
            store
                .index("t1", &format!("idx-{i:03}"), 3, Metric::Cosine)
                .unwrap();
        }
        assert_eq!(lock_recoverable(&store.conns).len(), MAX_OPEN_CONNS);

        store.index("t1", "idx-new", 3, Metric::Cosine).unwrap();
        let conns = lock_recoverable(&store.conns);
        assert!(conns.len() <= MAX_OPEN_CONNS);
        assert!(conns.contains_key("t1/idx-000"));
    }

    #[test]
    fn cosine_100k_unfiltered_query_uses_vec0_knn_plan() {
        let (_dir, store) = store();
        let ix = store
            .index("t1", "abcdefghijklmnopqrstuvwxyz", 3, Metric::Cosine)
            .unwrap();
        {
            let ix = lock_recoverable(&ix.inner);
            ix.conn
                .execute_batch(
                    "WITH RECURSIVE seq(x) AS (
                       SELECT 1
                       UNION ALL SELECT x+1 FROM seq WHERE x < 100000
                     )
                     INSERT INTO ids(vid, vals)
                     SELECT 'v' || x, x'0000803f0000000000000000' FROM seq;
                     INSERT INTO vecs(rowid, embedding)
                     SELECT rowid, x'0000803f0000000000000000' FROM ids;",
                )
                .unwrap();
        }

        let (s, out) = store.op(
            "t1",
            "abcdefghijklmnopqrstuvwxyz",
            3,
            "cosine",
            "query",
            &body(json!({"vector":[1.0,0.0,0.0],"topK":10})),
            far_deadline(),
        );
        assert_eq!(s, 200);
        assert_eq!(out["count"], 10);

        let ix = store
            .index("t1", "abcdefghijklmnopqrstuvwxyz", 3, Metric::Cosine)
            .unwrap();
        let ix = lock_recoverable(&ix.inner);
        let mut stmt = ix
            .conn
            .prepare(&format!("EXPLAIN QUERY PLAN {VEC0_KNN_SQL}"))
            .unwrap();
        let query_json = serde_json::to_string(&[1.0f32, 0.0, 0.0]).unwrap();
        let plan: Vec<String> = stmt
            .query_map(params![query_json, 10i64], |r| r.get::<_, String>(3))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert!(
            plan.iter()
                .any(|detail| detail.contains("SCAN vecs VIRTUAL TABLE INDEX 0:3")),
            "plan: {plan:?}"
        );
    }

    #[test]
    fn filtered_exact_query_keeps_true_top_k() {
        let (_dir, store) = store();
        let vectors: Vec<Value> = (0..20)
            .map(|i| {
                json!({
                    "id": format!("v{i}"),
                    "values": [i as f32, (20 - i) as f32, 0.0],
                    "metadata": {"group":"g"},
                })
            })
            .collect();
        assert_eq!(insert(&store, json!(vectors)).0, 200);

        let (s, out) = store.op(
            "t1",
            "abcdefghijklmnopqrstuvwxyz",
            3,
            "cosine",
            "query",
            &body(json!({
                "vector":[1.0,0.0,0.0],
                "topK":5,
                "filter":{"group":{"$eq":"g"}},
                "returnValues":true,
            })),
            far_deadline(),
        );
        assert_eq!(s, 200);
        let ids: Vec<&str> = out["matches"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, ["v19", "v18", "v17", "v16", "v15"]);
        assert_eq!(out["matches"][0]["values"], json!([19.0, 1.0, 0.0]));
    }

    #[test]
    fn exact_heap_eviction_uses_ascending_metric_order() {
        let (_dir, store) = store();
        let (s, _) = store.op(
            "t1",
            "abcdefghijklmnopqrstuvwxyz",
            3,
            "euclidean",
            "insert",
            &body(json!({"vectors":[
                {"id":"far","values":[10.0,0.0,0.0]},
                {"id":"near","values":[1.0,0.0,0.0]},
                {"id":"mid","values":[2.0,0.0,0.0]}
            ]})),
            far_deadline(),
        );
        assert_eq!(s, 200);
        let (s, out) = store.op(
            "t1",
            "abcdefghijklmnopqrstuvwxyz",
            3,
            "euclidean",
            "query",
            &body(json!({"vector":[0.0,0.0,0.0],"topK":2,"filter":{}})),
            far_deadline(),
        );
        assert_eq!(s, 200);
        assert_eq!(out["matches"][0]["id"], "near");
        assert_eq!(out["matches"][1]["id"], "mid");

        let (s, _) = store.op(
            "t1",
            "bcdefghijklmnopqrstuvwxyza",
            3,
            "dot-product",
            "insert",
            &body(json!({"vectors":[
                {"id":"small","values":[1.0,0.0,0.0]},
                {"id":"big","values":[10.0,0.0,0.0]},
                {"id":"mid","values":[5.0,0.0,0.0]}
            ]})),
            far_deadline(),
        );
        assert_eq!(s, 200);
        let (s, out) = store.op(
            "t1",
            "bcdefghijklmnopqrstuvwxyza",
            3,
            "dot-product",
            "query",
            &body(json!({"vector":[1.0,0.0,0.0],"topK":2})),
            far_deadline(),
        );
        assert_eq!(s, 200);
        assert_eq!(out["matches"][0]["id"], "big");
        assert_eq!(out["matches"][1]["id"], "mid");
    }

    #[test]
    fn insert_count_cap_is_atomic_and_upsert_can_replace() {
        let dir = tempfile::tempdir().unwrap();
        let store = VectorizeStore::new(dir.path().join("vx"))
            .unwrap()
            .with_index_limits(2, 1024 * 1024);

        let (s, e) = insert(
            &store,
            json!([
                {"id":"a","values":[1.0,0.0,0.0]},
                {"id":"b","values":[0.0,1.0,0.0]},
                {"id":"c","values":[0.0,0.0,1.0]}
            ]),
        );
        assert_eq!(s, 400);
        assert_eq!(e["code"], 3014);
        let (s, out) = store.op(
            "t1",
            "abcdefghijklmnopqrstuvwxyz",
            3,
            "cosine",
            "info",
            b"",
            far_deadline(),
        );
        assert_eq!(s, 200);
        assert_eq!(out["vectorCount"], 0);

        assert_eq!(
            insert(
                &store,
                json!([
                    {"id":"a","values":[1.0,0.0,0.0]},
                    {"id":"b","values":[0.0,1.0,0.0]}
                ]),
            )
            .0,
            200
        );
        let (s, e) = insert(&store, json!([{"id":"c","values":[0.0,0.0,1.0]}]));
        assert_eq!(s, 400);
        assert_eq!(e["code"], 3014);

        let (s, _) = store.op(
            "t1",
            "abcdefghijklmnopqrstuvwxyz",
            3,
            "cosine",
            "upsert",
            &body(json!({"vectors":[{"id":"a","values":[0.5,0.0,0.0]}]})),
            far_deadline(),
        );
        assert_eq!(s, 200);
        let (s, out) = store.op(
            "t1",
            "abcdefghijklmnopqrstuvwxyz",
            3,
            "cosine",
            "info",
            b"",
            far_deadline(),
        );
        assert_eq!(s, 200);
        assert_eq!(out["vectorCount"], 2);

        let (s, _) = store.op(
            "t1",
            "abcdefghijklmnopqrstuvwxyz",
            3,
            "cosine",
            "deleteByIds",
            &body(json!({"ids":["b"]})),
            far_deadline(),
        );
        assert_eq!(s, 200);
        assert_eq!(
            insert(&store, json!([{"id":"c","values":[0.0,0.0,1.0]}])).0,
            200
        );
    }

    #[test]
    fn insert_byte_cap_counts_stored_row_bytes() {
        let dir = tempfile::tempdir().unwrap();
        // One row is exactly 15 logical bytes with the fixture shape:
        // id 1 + empty namespace 0 + default metadata 2 + 3 f32 bytes 12.
        let store = VectorizeStore::new(dir.path().join("vx"))
            .unwrap()
            .with_index_limits(100, 15);
        assert_eq!(
            insert(&store, json!([{"id":"a","values":[1.0,0.0,0.0]}])).0,
            200
        );
        let (s, _) = store.op(
            "t1",
            "abcdefghijklmnopqrstuvwxyz",
            3,
            "cosine",
            "upsert",
            &body(json!({"vectors":[{"id":"a","values":[0.5,0.0,0.0]}]})),
            far_deadline(),
        );
        assert_eq!(s, 200);

        let (s, e) = insert(&store, json!([{"id":"b","values":[0.0,1.0,0.0]}]));
        assert_eq!(s, 400);
        assert_eq!(e["code"], 3014);
        let (s, out) = store.op(
            "t1",
            "abcdefghijklmnopqrstuvwxyz",
            3,
            "cosine",
            "info",
            b"",
            far_deadline(),
        );
        assert_eq!(s, 200);
        assert_eq!(out["vectorCount"], 1);
    }

    #[test]
    fn default_byte_cap_admits_a_full_index_at_max_dimensions() {
        // Cloudflare's largest index dimension, with every per-row field at
        // its cap. The byte default must not be stricter than the count cap.
        const CF_MAX_DIMS: u64 = 1536;
        let max_row =
            CF_MAX_DIMS * 4 + (MAX_ID_BYTES + MAX_NAMESPACE_BYTES + MAX_META_BYTES) as u64;
        assert!(DEFAULT_MAX_VECTORS_PER_INDEX * max_row <= DEFAULT_MAX_VECTOR_BYTES_PER_INDEX);
    }

    #[test]
    fn oversized_existing_index_stays_queryable_but_cannot_grow() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("vx");
        {
            let store = VectorizeStore::new(root.clone()).unwrap();
            assert_eq!(
                insert(
                    &store,
                    json!([
                        {"id":"a","values":[1.0,0.0,0.0],"metadata":{"g":"x"}},
                        {"id":"b","values":[0.0,1.0,0.0],"metadata":{"g":"x"}}
                    ]),
                )
                .0,
                200
            );
        }

        for (max_vectors, max_bytes) in [(1, 1024 * 1024), (100, 1)] {
            let store = VectorizeStore::new(root.clone())
                .unwrap()
                .with_index_limits(max_vectors, max_bytes);
            // Exact (filtered, dot-free) queries still answer: the scan is
            // streamed into a bounded top-k heap.
            let (s, out) = store.op(
                "t1",
                "abcdefghijklmnopqrstuvwxyz",
                3,
                "cosine",
                "query",
                &body(json!({
                    "vector":[1.0,0.0,0.0],
                    "topK":1,
                    "filter":{"g":{"$eq":"x"}},
                })),
                far_deadline(),
            );
            assert_eq!(s, 200, "{out}");
            assert_eq!(out["matches"][0]["id"], "a");

            // Growth is refused, including an upsert while still over cap.
            let (s, e) = insert(&store, json!([{"id":"c","values":[0.0,0.0,1.0]}]));
            assert_eq!(s, 400);
            assert_eq!(e["code"], 3014);
            let (s, e) = store.op(
                "t1",
                "abcdefghijklmnopqrstuvwxyz",
                3,
                "cosine",
                "upsert",
                &body(json!({"vectors":[{"id":"a","values":[0.5,0.0,0.0]}]})),
                far_deadline(),
            );
            assert_eq!(s, 400);
            assert_eq!(e["code"], 3014);
        }

        // Deletes always work, so the tenant can shrink back under the cap.
        let store = VectorizeStore::new(root.clone())
            .unwrap()
            .with_index_limits(1, 1024 * 1024);
        let (s, _) = store.op(
            "t1",
            "abcdefghijklmnopqrstuvwxyz",
            3,
            "cosine",
            "deleteByIds",
            &body(json!({"ids":["b"]})),
            far_deadline(),
        );
        assert_eq!(s, 200);
        let (s, _) = store.op(
            "t1",
            "abcdefghijklmnopqrstuvwxyz",
            3,
            "cosine",
            "upsert",
            &body(json!({"vectors":[{"id":"a","values":[0.5,0.0,0.0]}]})),
            far_deadline(),
        );
        assert_eq!(s, 200);
    }

    #[test]
    fn purge_index_files_is_bounded_and_scoped() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("vx");
        let tenant = root.join("t1");
        of_securefs::ensure_secure_dir(&tenant).unwrap();
        for name in [
            "abcdefghijklmnopqrstuvwxyz.vec.db",
            "abcdefghijklmnopqrstuvwxyz.vec.db-wal",
            "abcdefghijklmnopqrstuvwxyz.vec.db-shm",
        ] {
            std::fs::write(tenant.join(name), b"x").unwrap();
        }
        std::fs::write(tenant.join("keep.vec.db"), b"x").unwrap();

        let first = purge_index_files(&root, "t1", "abcdefghijklmnopqrstuvwxyz", 2).unwrap();
        assert_eq!(first.deleted, 2);
        assert!(!first.complete);
        assert!(tenant.join("keep.vec.db").exists());
        let second = purge_index_files(&root, "t1", "abcdefghijklmnopqrstuvwxyz", 2).unwrap();
        assert_eq!(second.deleted, 1);
        assert!(second.complete);
        assert!(tenant.join("keep.vec.db").exists());
        assert!(
            purge_index_files(&root, "t1", "abcdefghijklmnopqrstuvwxyz", 2)
                .unwrap()
                .complete
        );
        assert!(purge_index_files(&root, "../t1", "abcdefghijklmnopqrstuvwxyz", 2).is_err());
        assert!(purge_index_files(&root, "t1", "../abcdefghijklmnopqrstuvwxyz", 2).is_err());
    }

    /// #690: purge never deletes through a root that is no longer
    /// owner-only. A missing root is complete (nothing left); a loose
    /// one is refused before any tenant file is touched.
    #[test]
    fn purge_index_files_refuses_loose_root() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("vx");
        let tenant = root.join("t1");
        of_securefs::ensure_secure_dir(&tenant).unwrap();
        let index = tenant.join("abcdefghijklmnopqrstuvwxyz.vec.db");
        std::fs::write(&index, b"dummy tenant index data").unwrap();
        set_mode(&root, 0o755);

        assert!(
            purge_index_files(&root, "t1", "abcdefghijklmnopqrstuvwxyz", 3).is_err(),
            "a loose root must be refused"
        );
        assert!(index.exists(), "refused purge must not delete tenant data");

        set_mode(&root, 0o700);
        let outcome = purge_index_files(&root, "t1", "abcdefghijklmnopqrstuvwxyz", 3).unwrap();
        assert_eq!(outcome.deleted, 1);
        assert!(outcome.complete);

        let missing = dir.path().join("gone");
        let outcome = purge_index_files(&missing, "t1", "abcdefghijklmnopqrstuvwxyz", 3).unwrap();
        assert_eq!(outcome.deleted, 0);
        assert!(outcome.complete);
        assert!(!missing.exists(), "purge must not create the root");
    }

    #[test]
    fn invalid_index_path_segments_rejected_before_filesystem() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("vx");
        let store = VectorizeStore::new(root.clone()).unwrap();
        let invalid = ["..", "a/b", "", "bad\0id", ".", "a.b"];
        for value in invalid {
            for (tenant, id) in [(value, "abcdefghijklmnopqrstuvwxyz"), ("t1", value)] {
                let (s, e) = store.op(tenant, id, 3, "cosine", "info", b"", far_deadline());
                assert_eq!(s, 400, "tenant={tenant:?} id={id:?}");
                assert_eq!(e["code"], 3100, "tenant={tenant:?} id={id:?}");
                assert_eq!(e["error"], "index store unavailable");
            }
        }
        let long_id = "a".repeat(129);
        let (s, e) = store.op("t1", &long_id, 3, "cosine", "info", b"", far_deadline());
        assert_eq!(s, 400);
        assert_eq!(e["code"], 3100);
        // No tenant directory or index file was created (and nothing
        // escaped the root through `..` or a path separator).
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
        let entries: Vec<_> = std::fs::read_dir(dir.path()).unwrap().collect();
        assert_eq!(entries.len(), 1, "only the root should exist: {entries:?}");
    }

    #[test]
    fn spec_drift_fails_closed() {
        let (_dir, store) = store();
        insert(&store, json!([{"id":"a","values":[1.0,0.0,0.0]}]));
        // Same index id, different dims — signed desired says 3, caller
        // claims 4 → refuse rather than corrupt the index.
        let (s, e) = store.op(
            "t1",
            "abcdefghijklmnopqrstuvwxyz",
            4,
            "cosine",
            "info",
            b"",
            far_deadline(),
        );
        assert_eq!(s, 400);
        assert_eq!(e["code"], 3101);
    }

    #[test]
    fn root_tenant_and_sqlite_files_are_private() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("vx");
        let store = VectorizeStore::new(root.clone()).unwrap();
        assert_eq!(mode(&root), 0o700, "data root must be 0700");

        assert_eq!(
            insert(&store, json!([{"id":"a","values":[1.0,0.0,0.0]}])).0,
            200
        );
        let tenant = root.join("t1");
        assert_eq!(mode(&tenant), 0o700, "tenant dir must be 0700");
        let db = tenant.join("abcdefghijklmnopqrstuvwxyz.vec.db");
        assert_eq!(mode(&db), 0o600, "index db must be 0600");
        for suffix in ["-wal", "-shm"] {
            let sidecar = PathBuf::from(format!("{}{}", db.display(), suffix));
            if sidecar.exists() {
                assert_eq!(mode(&sidecar), 0o600, "index {suffix} must be 0600");
            }
        }
    }

    #[test]
    fn loose_existing_root_is_narrowed_on_startup() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("vx");
        std::fs::create_dir_all(&root).unwrap();
        set_mode(&root, 0o755);
        // An older release created the root with `create_dir_all`; an
        // upgrade narrows it instead of failing startup.
        VectorizeStore::new(root.clone()).unwrap();
        assert_eq!(mode(&root), 0o700, "loose root must be narrowed");
    }

    #[test]
    fn symlinked_root_fails_startup() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("elsewhere");
        std::fs::create_dir_all(&target).unwrap();
        set_mode(&target, 0o755);
        let root = dir.path().join("vx");
        std::os::unix::fs::symlink(&target, &root).unwrap();
        assert!(VectorizeStore::new(root).is_err());
        assert_eq!(mode(&target), 0o755, "symlink target is not chmodded");
    }

    #[test]
    fn loose_existing_tenant_dir_is_narrowed_before_creating_db() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("vx");
        let store = VectorizeStore::new(root.clone()).unwrap();
        let tenant = root.join("t1");
        std::fs::create_dir_all(&tenant).unwrap();
        set_mode(&tenant, 0o755);

        let (s, e) = insert(&store, json!([{"id":"a","values":[1.0,0.0,0.0]}]));
        assert_eq!(s, 200, "{e}");
        assert_eq!(mode(&tenant), 0o700, "loose tenant dir must be narrowed");
        assert_eq!(
            mode(&tenant.join("abcdefghijklmnopqrstuvwxyz.vec.db")),
            0o600
        );
    }

    #[test]
    fn loose_existing_db_file_is_tightened_on_open() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("vx");
        {
            let store = VectorizeStore::new(root.clone()).unwrap();
            assert_eq!(
                insert(&store, json!([{"id":"a","values":[1.0,0.0,0.0]}])).0,
                200
            );
        }
        let db = root.join("t1").join("abcdefghijklmnopqrstuvwxyz.vec.db");
        set_mode(&db, 0o644);

        let reopened = VectorizeStore::new(root.clone()).unwrap();
        let (s, _) = reopened.op(
            "t1",
            "abcdefghijklmnopqrstuvwxyz",
            3,
            "cosine",
            "info",
            b"",
            far_deadline(),
        );
        assert_eq!(s, 200);
        assert_eq!(mode(&db), 0o600, "legacy loose db file must be tightened");
    }

    #[test]
    fn symlinked_db_path_is_refused_without_following_it() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("vx");
        let store = VectorizeStore::new(root.clone()).unwrap();
        let tenant = root.join("t1");
        of_securefs::ensure_secure_dir(&tenant).unwrap();
        let victim = dir.path().join("victim.txt");
        std::fs::write(&victim, b"keep").unwrap();
        set_mode(&victim, 0o644);
        std::os::unix::fs::symlink(&victim, tenant.join("abcdefghijklmnopqrstuvwxyz.vec.db"))
            .unwrap();

        let (s, e) = insert(&store, json!([{"id":"a","values":[1.0,0.0,0.0]}]));
        assert_eq!(s, 400);
        assert_eq!(e["code"], 3100);
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
        assert_eq!(
            mode(&victim),
            0o644,
            "victim must not be chmodded through the link"
        );
    }

    #[test]
    fn expired_deadline_refuses_ops_without_lookup_or_mutation() {
        let (_dir, store) = store();
        assert_eq!(
            insert(&store, json!([{"id":"a","values":[1.0,0.0,0.0]}])).0,
            200
        );

        // Every op family refuses an already-spent budget with the
        // shared timeout shape instead of doing the work.
        for (op, op_body) in [
            (
                "query",
                body(json!({"vector":[1.0,0.0,0.0],"filter":{"g":{"$eq":"x"}}})),
            ),
            (
                "insert",
                body(json!({"vectors":[{"id":"b","values":[0.0,1.0,0.0]}]})),
            ),
            ("getByIds", body(json!({"ids":["a"]}))),
            ("deleteByIds", body(json!({"ids":["a"]}))),
            ("info", Vec::new()),
        ] {
            let (s, e) = store.op(
                "t1",
                "abcdefghijklmnopqrstuvwxyz",
                3,
                "cosine",
                op,
                &op_body,
                expired_deadline(),
            );
            assert_eq!(s, 504, "{op}: {e}");
            assert_eq!(e["code"], 3059, "{op}: {e}");
        }

        // Nothing was inserted, deleted, or otherwise mutated: the
        // seeded vector is still there and alone.
        let (s, out) = store.op(
            "t1",
            "abcdefghijklmnopqrstuvwxyz",
            3,
            "cosine",
            "info",
            b"",
            far_deadline(),
        );
        assert_eq!(s, 200);
        assert_eq!(out["vectorCount"], 1);
        let (s, out) = store.op(
            "t1",
            "abcdefghijklmnopqrstuvwxyz",
            3,
            "cosine",
            "getByIds",
            &body(json!({"ids":["a", "b"]})),
            far_deadline(),
        );
        assert_eq!(s, 200);
        assert_eq!(out.as_array().unwrap().len(), 1);
        assert_eq!(out[0]["id"], "a");
    }

    #[test]
    fn index_lock_wait_stops_at_the_request_deadline() {
        let (_dir, store) = store();
        assert_eq!(
            insert(&store, json!([{"id":"a","values":[1.0,0.0,0.0]}])).0,
            200
        );
        let ix = store
            .index("t1", "abcdefghijklmnopqrstuvwxyz", 3, Metric::Cosine)
            .unwrap();
        let _held = lock_recoverable(&ix.inner);

        let deadline = Instant::now() + Duration::from_millis(20);
        let started = Instant::now();
        let (status, error) = store.op(
            "t1",
            "abcdefghijklmnopqrstuvwxyz",
            3,
            "cosine",
            "insert",
            &body(json!({"vectors":[{"id":"b","values":[0.0,1.0,0.0]}]})),
            deadline,
        );
        assert_eq!(status, 504, "{error}");
        assert_eq!(error["code"], 3059, "{error}");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "lock wait outlived the request deadline"
        );
        drop(_held);

        // The timed-out waiter did not perform its mutation after the
        // holder released the lock.
        let (status, out) = store.op(
            "t1",
            "abcdefghijklmnopqrstuvwxyz",
            3,
            "cosine",
            "info",
            b"",
            far_deadline(),
        );
        assert_eq!(status, 200);
        assert_eq!(out["vectorCount"], 1);
    }

    #[test]
    fn mutation_sequence_failure_rolls_back_the_batch() {
        let (_dir, store) = store();
        assert_eq!(
            insert(&store, json!([{"id":"a","values":[1.0,0.0,0.0]}])).0,
            200
        );
        let ix = store
            .index("t1", "abcdefghijklmnopqrstuvwxyz", 3, Metric::Cosine)
            .unwrap();
        lock_recoverable(&ix.inner)
            .conn
            .execute("DELETE FROM meta WHERE key='mut_seq'", [])
            .unwrap();

        // Insert must not commit its vector when advancing mut_seq
        // fails: sequence and batch are one transaction.
        let (status, error) = insert(&store, json!([{"id":"b","values":[0.0,1.0,0.0]}]));
        assert_eq!(status, 400);
        assert_eq!(error["code"], 3100);
        let (status, out) = store.op(
            "t1",
            "abcdefghijklmnopqrstuvwxyz",
            3,
            "cosine",
            "getByIds",
            &body(json!({"ids":["a", "b"]})),
            far_deadline(),
        );
        assert_eq!(status, 200);
        assert_eq!(out.as_array().unwrap().len(), 1);
        assert_eq!(out[0]["id"], "a");

        // The delete path is atomic the same way: the failed sequence
        // update must not report a committed delete as failed.
        let (status, error) = store.op(
            "t1",
            "abcdefghijklmnopqrstuvwxyz",
            3,
            "cosine",
            "deleteByIds",
            &body(json!({"ids":["a"]})),
            far_deadline(),
        );
        assert_eq!(status, 400);
        assert_eq!(error["code"], 3100);
        let (status, out) = store.op(
            "t1",
            "abcdefghijklmnopqrstuvwxyz",
            3,
            "cosine",
            "getByIds",
            &body(json!({"ids":["a"]})),
            far_deadline(),
        );
        assert_eq!(status, 200);
        assert_eq!(out.as_array().unwrap().len(), 1);
    }

    #[test]
    fn exact_scan_aborts_at_deadline_instead_of_completing() {
        let (_dir, store) = store();
        let ix = store
            .index("t1", "abcdefghijklmnopqrstuvwxyz", 3, Metric::Cosine)
            .unwrap();
        {
            let ix = lock_recoverable(&ix.inner);
            ix.conn
                .execute_batch(
                    "WITH RECURSIVE seq(x) AS (
                       SELECT 1
                       UNION ALL SELECT x+1 FROM seq WHERE x < 100000
                     )
                     INSERT INTO ids(vid, vals)
                     SELECT 'v' || x, x'0000803f0000000000000000' FROM seq;",
                )
                .unwrap();
        }

        // A filtered query takes the exact-scan path over the whole
        // index. With a 1ms budget the scan must abort with the
        // timeout shape rather than run to completion.
        let deadline = Instant::now() + std::time::Duration::from_millis(1);
        let started = Instant::now();
        let (s, e) = store.op(
            "t1",
            "abcdefghijklmnopqrstuvwxyz",
            3,
            "cosine",
            "query",
            &body(json!({
                "vector":[1.0,0.0,0.0],
                "topK":5,
                "filter":{"g":{"$eq":"x"}},
            })),
            deadline,
        );
        assert_eq!(s, 504, "{e}");
        assert_eq!(e["code"], 3059, "{e}");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "exact scan was not bounded by the deadline"
        );

        // The abort released the index lock: the same query with a
        // live budget answers normally.
        let (s, out) = store.op(
            "t1",
            "abcdefghijklmnopqrstuvwxyz",
            3,
            "cosine",
            "query",
            &body(json!({
                "vector":[1.0,0.0,0.0],
                "topK":5,
                "filter":{"g":{"$eq":"x"}},
            })),
            far_deadline(),
        );
        assert_eq!(s, 200, "{out}");
        assert_eq!(out["count"], 0);
    }

    #[test]
    fn serialized_f32_charge_covers_extreme_spellings() {
        for f in [
            f32::MAX,
            -f32::MAX,
            f32::MIN_POSITIVE,
            -f32::MIN_POSITIVE,
            f32::from_bits(1),
            -f32::from_bits(1),
            0.0,
            -0.0,
            123_456_789.0,
            0.000_001_234_567_89,
            0.1,
            -0.1,
            1.0 / 3.0,
            -1.1754942e-38,
        ] {
            // Spell it the way responses do: through `json!` (f32 widened
            // to f64), not `to_string(&f32)`'s shorter ryu f32 spelling.
            let s = serde_json::to_string(&json!(f)).unwrap();
            assert!(
                s.len() + 1 <= MAX_SERIALIZED_F32_BYTES,
                "{f} spelled {s:?} exceeds the per-float charge"
            );
        }
    }

    #[test]
    fn query_return_values_expansion_is_rejected_by_response_budget() {
        let (_dir, store) = store();
        const IDX: &str = "abcdefghijklmnopqrstuvwxyz";
        let mut values = vec![0.0f32; 1536];
        values[0] = 1.0;
        let (s, e) = store.op(
            "t1",
            IDX,
            1536,
            "cosine",
            "insert",
            &body(json!({"vectors":[{"id":"a","values":values}]})),
            far_deadline(),
        );
        assert_eq!(s, 200, "{e}");

        // topK=10000 with returnValues at 1536 dimensions cannot fit
        // the response budget even though the index holds one row:
        // the worst-case estimate rejects it before any scan.
        let (s, e) = store.op(
            "t1",
            IDX,
            1536,
            "cosine",
            "query",
            &body(json!({"vector":values,"topK":10000,"returnValues":true})),
            far_deadline(),
        );
        assert_eq!(s, 413, "{e}");
        assert_eq!(e["code"], 3015, "{e}");

        // The same topK without returned values fits: per-match
        // bytes are only the id and score.
        let (s, out) = store.op(
            "t1",
            IDX,
            1536,
            "cosine",
            "query",
            &body(json!({"vector":values,"topK":10000})),
            far_deadline(),
        );
        assert_eq!(s, 200, "{out}");
        assert_eq!(out["count"], 1);
        assert!(out["matches"][0].get("values").is_none());

        // A topK whose expansion fits still returns full values.
        let (s, out) = store.op(
            "t1",
            IDX,
            1536,
            "cosine",
            "query",
            &body(json!({"vector":values,"topK":2,"returnValues":true})),
            far_deadline(),
        );
        assert_eq!(s, 200, "{out}");
        assert_eq!(out["matches"][0]["values"].as_array().unwrap().len(), 1536);
        assert_eq!(out["matches"][0]["values"][0], 1.0);
    }

    #[test]
    fn query_cumulative_metadata_bytes_abort_past_response_budget() {
        let (_dir, store) = store();
        let ix = store
            .index("t1", "abcdefghijklmnopqrstuvwxyz", 3, Metric::Cosine)
            .unwrap();
        // Seed directly (bypassing insert-time metadata validation):
        // 5000 rows whose stored metadata is ~2 KB each. The nominal
        // pre-scan estimate charges MAX_META_BYTES per row and so
        // passes; only the retained/cumulative actual accounting
        // stops this response (~10 MiB of metadata) before it is
        // built and sent.
        let meta = format!("{{\"k\":\"{}\"}}", "x".repeat(2000));
        let blob = encode_vals(&[1.0, 0.0, 0.0]);
        {
            let mut ix = lock_recoverable(&ix.inner);
            assert!(
                response_estimate(5000, 3, false, true) <= MAX_VECTORIZE_RESPONSE_BYTES,
                "precondition: nominal estimate must pass"
            );
            let tx = ix.conn.transaction().unwrap();
            for i in 0..5000 {
                tx.execute(
                    "INSERT INTO ids(vid, meta, vals) VALUES(?1, ?2, ?3)",
                    params![format!("v{i}"), meta, blob],
                )
                .unwrap();
            }
            tx.commit().unwrap();
        }

        let (s, e) = store.op(
            "t1",
            "abcdefghijklmnopqrstuvwxyz",
            3,
            "cosine",
            "query",
            &body(json!({
                "vector":[1.0,0.0,0.0],
                "topK":5000,
                "returnMetadata":"all",
            })),
            far_deadline(),
        );
        assert_eq!(s, 413, "{e}");
        assert_eq!(e["code"], 3015, "{e}");

        // A small page of the same rows still succeeds. The empty
        // filter forces the exact-scan path over `ids` (the seeded
        // rows have no `vecs` counterparts for the vec0 fast path).
        let (s, out) = store.op(
            "t1",
            "abcdefghijklmnopqrstuvwxyz",
            3,
            "cosine",
            "query",
            &body(json!({
                "vector":[1.0,0.0,0.0],
                "topK":10,
                "filter":{},
                "returnMetadata":"all",
            })),
            far_deadline(),
        );
        assert_eq!(s, 200, "{out}");
        assert_eq!(out["count"], 10);
        assert_eq!(
            out["matches"][0]["metadata"]["k"].as_str().unwrap().len(),
            2000
        );
    }

    #[test]
    fn get_by_ids_batch_is_rejected_by_response_budget() {
        let (_dir, store) = store();
        let ix = store
            .index("t1", "abcdefghijklmnopqrstuvwxyz", 1536, Metric::Cosine)
            .unwrap();
        let blob = encode_vals(&vec![0.0f32; 1536]);
        {
            let ix = lock_recoverable(&ix.inner);
            for i in 0..400 {
                ix.conn
                    .execute(
                        "INSERT INTO ids(vid, meta, vals) VALUES(?1, '{}', ?2)",
                        params![format!("v{i}"), blob],
                    )
                    .unwrap();
            }
        }
        assert!(
            response_estimate(400, 1536, true, true) > MAX_VECTORIZE_RESPONSE_BYTES,
            "precondition: 400 rows at 1536 dimensions exceed the budget"
        );

        let ids: Vec<String> = (0..400).map(|i| format!("v{i}")).collect();
        let (s, e) = store.op(
            "t1",
            "abcdefghijklmnopqrstuvwxyz",
            1536,
            "cosine",
            "getByIds",
            &body(json!({"ids":ids})),
            far_deadline(),
        );
        assert_eq!(s, 413, "{e}");
        assert_eq!(e["code"], 3015, "{e}");

        let ids: Vec<String> = (0..10).map(|i| format!("v{i}")).collect();
        let (s, out) = store.op(
            "t1",
            "abcdefghijklmnopqrstuvwxyz",
            1536,
            "cosine",
            "getByIds",
            &body(json!({"ids":ids})),
            far_deadline(),
        );
        assert_eq!(s, 200, "{e}");
        assert_eq!(out.as_array().unwrap().len(), 10);
        assert_eq!(out[0]["values"].as_array().unwrap().len(), 1536);
    }

    #[test]
    fn build_matches_checks_deadline_and_cumulative_bytes() {
        let scored: Vec<ScoredRow> = (0..3)
            .map(|i| {
                (
                    1.0,
                    i,
                    format!("v{i}"),
                    "{}".to_string(),
                    encode_vals(&[1.0, 0.0]),
                )
            })
            .collect();

        // An expired budget aborts match building itself, not just
        // the preceding scan.
        let (s, e) = build_matches(scored.clone(), true, "none", expired_deadline()).unwrap_err();
        assert_eq!(s, 504, "{e}");
        assert_eq!(e["code"], 3059, "{e}");

        // One row claiming 600k floats charges past the budget
        // before its values are decoded.
        let oversized: Vec<ScoredRow> = vec![(
            1.0,
            0,
            "v".to_string(),
            "{}".to_string(),
            encode_vals(&vec![0.0f32; 600_000]),
        )];
        let (s, e) = build_matches(oversized, true, "none", far_deadline()).unwrap_err();
        assert_eq!(s, 413, "{e}");
        assert_eq!(e["code"], 3015, "{e}");

        let matches = build_matches(scored, true, "none", far_deadline()).unwrap();
        assert_eq!(matches.len(), 3);
        assert_eq!(matches[0]["values"], json!([1.0, 0.0]));
    }

    #[test]
    fn metadata_size_counts_array_and_number_values() {
        let (_dir, store) = store();
        // Each array field is under any per-field bound, but the
        // stored metadata is far over the ~1 KiB cap in total.
        // Array contents were previously uncounted, so this passed.
        let wide = json!({
            "a": ["x".repeat(600)],
            "b": ["y".repeat(600)],
        });
        let (s, e) = insert(
            &store,
            json!([{"id":"a","values":[1.0,0.0,0.0],"metadata":wide}]),
        );
        assert_eq!(s, 400, "{e}");
        assert_eq!(e["code"], 3011, "{e}");

        // Numeric values carry stored bytes too.
        let mut obj = Map::new();
        for i in 0..200 {
            obj.insert(format!("k{i}"), json!(123_456_789.0));
        }
        let numeric = Value::Object(obj);
        assert!(numeric.to_string().len() > MAX_META_BYTES);
        let (s, e) = insert(
            &store,
            json!([{"id":"a","values":[1.0,0.0,0.0],"metadata":numeric}]),
        );
        assert_eq!(s, 400, "{e}");
        assert_eq!(e["code"], 3011, "{e}");

        // Escapes count at stored size: 300 control characters are
        // 300 raw bytes but ~1800 serialized bytes.
        let escaped = json!({"k": "\u{1}".repeat(300)});
        let (s, e) = insert(
            &store,
            json!([{"id":"a","values":[1.0,0.0,0.0],"metadata":escaped}]),
        );
        assert_eq!(s, 400, "{e}");
        assert_eq!(e["code"], 3011, "{e}");
    }

    #[test]
    fn exact_heap_retained_charge_credits_evictions() {
        let (_dir, store) = store();
        let ix = store
            .index("t1", "abcdefghijklmnopqrstuvwxyz", 3, Metric::Cosine)
            .unwrap();
        // Scores strictly improve with scan order, so every row
        // after the heap fills evicts the current worst. Retained
        // bytes must track the heap contents (five rows), not grow
        // by one payload per replacement (20000 rows): without the
        // eviction credit this query is falsely rejected below.
        let meta = format!("{{\"k\":\"{}\"}}", "x".repeat(500));
        {
            let mut ix = lock_recoverable(&ix.inner);
            let tx = ix.conn.transaction().unwrap();
            for i in 0..20_000 {
                let t = (20_000 - i) as f32 / 1000.0;
                tx.execute(
                    "INSERT INTO ids(vid, meta, vals) VALUES(?1, ?2, ?3)",
                    params![format!("v{i}"), meta, encode_vals(&[1.0, t, 0.0])],
                )
                .unwrap();
            }
            tx.commit().unwrap();
        }

        let (s, out) = store.op(
            "t1",
            "abcdefghijklmnopqrstuvwxyz",
            3,
            "cosine",
            "query",
            &body(json!({
                "vector":[1.0,0.0,0.0],
                "topK":5,
                "filter":{},
                "returnMetadata":"all",
            })),
            far_deadline(),
        );
        assert_eq!(s, 200, "{out}");
        assert_eq!(out["count"], 5);
        assert_eq!(out["matches"][0]["id"], "v19999");
    }
}
