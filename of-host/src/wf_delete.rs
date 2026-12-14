//! W6-r2: tombstone-based `MINIFLARE_LOOPBACK` workflow-storage delete.
//!
//! The vendored workflows Engine calls two endpoints around
//! `ctx.storage.deleteAll()` + `abort()`:
//!
//!   DELETE /core/workflow-storage/<uniqueKey>/<hexId>?defer=1
//!       → persist a tombstone → 204. NO file is unlinked here.
//!   GET    /core/workflow-storage/<uniqueKey>/<hexId>?waitForPendingDelete=1
//!       → 204 (always — after the same fail-closed validation).
//!
//! ## Why no unlink while workerd lives
//!
//! W6 shipped a convergence loop that unlinked `<hex>.sqlite*` and
//! re-deleted reappearing files. That is UNSAFE: the Engine namespace
//! is `preventEviction = true`, so any `get()`/`status()`/alarm inside
//! the window re-instantiates the actor and has it open the sqlite
//! while the loop is still deleting. The actor then commits into an
//! inode no path reaches — a subsequent `create()` confirms from that
//! in-memory state and the instance is lost at the next workerd
//! restart (proven by `real_workerd_wf_delete_get_race_loses_recreate`
//! — it FAILED on the pre-r2 implementation). Deleting `-shm`/`-wal`
//! under open connections also desyncs the shared-memory index.
//!
//! ## Logical delete is already durable
//!
//! `deleteInstance` runs `ctx.storage.deleteAll()` INSIDE the actor's
//! storage transaction before calling us — the wipe is a set of
//! ordinary WAL frames that WAL1 replicates like any other write.
//! Restore/replay therefore yields the same EMPTY database (no
//! resurrection), and a same-id recreate starts clean BECAUSE the
//! emptied state is what got copied. A tombstone + safe-point reclaim
//! is thus sufficient; nothing needs the file gone eagerly.
//!
//! ## Tombstone
//!
//! Atomic write (tmp + rename + dir fsync) under the host-owned
//! `<work_dir>/wf-del/<tenant>/<classKey>/<hexId>.json`, recording the
//! resolved storage identity (class dir + instance path) so reclaim
//! needs no registry.
//!
//! Quota (#586): a delete need not name an existing instance, so an
//! unbounded tombstone set would be a disk/CPU sink shared by every
//! tenant on the host. A tenant may hold at most `MAX_TOMBSTONES` live
//! tombstones. Past that, a DELETE that would ALLOCATE a new
//! tombstone is refused with `429 workflow.tombstone_quota` BEFORE
//! the write, and counted
//! (`of_host_wf_storage_delete_rejected_total`). The vendored engine
//! only logs a non-ok DELETE answer (miniflare semantics:
//! `!response.ok && status !== 404` → `console.error`) and then
//! aborts the instance anyway, so the refusal never hangs the
//! engine; the bounded residue is the already-wiped sqlite of a
//! refused delete, which the class/tenant purge (or a same-id
//! recreate followed by a delete) later removes. Deleting an id that
//! already has a tombstone stays idempotent (`204`, no new file), so
//! retries and double deletes keep working at the cap.
//!
//! ## Tombstone accounting
//!
//! Counting the durable tree on every delete made attacker-controlled
//! O(n) work run on the async request path. The live count now lives
//! in-process (`TombIndex`, keyed by tombstone root + tenant): seeded
//! from the durable tree once per tenant after a cold start, then
//! incremented on a tombstone write and decremented when reclaim or a
//! lifecycle purge removes the file. No request walks more than its
//! own tombstone path.
//!
//! ## Safe-point reclaim (`reclaim_tenant`)
//!
//! Called from the supervisor ONLY where `active.is_none() &&
//! draining.is_empty()` — inside the serialized DO switch the old
//! generation is provably dead before the new one opens class dirs,
//! and a cold start has no generation at all. No workerd actor can
//! hold the sqlite; `wal.retire_db` is invoked BEFORE each unlink to
//! drop the replicator's own open read connection (WalPin) AND seal
//! the deleted incarnation's label.
//!
//! Per tombstone: re-verify the recorded instance path inside the
//! recorded class dir (canonicalize), open the db with rusqlite and
//! apply the ENGINE'S OWN liveness marker — `_cf_KV` row
//! `INSTANCE_METADATA` (vendored `get()` keys existence on exactly
//! this): absent → `retire_db` + unlink `.sqlite{,-shm,-wal}` + drop
//! tombstone; present → drop tombstone, KEEP the file (a same-id
//! recreate must never be unlinked — this is the only gate that
//! prevents it); missing file → drop tombstone; I/O error → keep
//! tombstone + `reclaim_failed_total` + structured log. Empty
//! per-class and per-tenant tombstone dirs left by a pass are removed.
//!
//! The placement-lease ownership gate splits in two (#446): a LEASED
//! class gets the full reclaim above; an UNLEASED class (deleted from
//! the spec, or owned by another cell) is never opened or unlinked —
//! its tombstones are dropped only when the instance file is gone
//! everywhere locally (the deleted-class case, where the class-delete
//! lifecycle already swept the DO dir) and kept while any local copy
//! remains. Without this, a deleted class's tombstones were skipped
//! forever. The supervisor's undeploy/purge paths additionally remove
//! `wf-del/<tenant>` (and per-class dirs) directly via
//! [`remove_tenant_tombstones`] / [`remove_class_tombstones`].
//!
//! Class transfer (`#420`): the recorded `class_dir` is the path at
//! delete time (`<tenant_dir>/<src_worker>/<classKey>`). A same-cell
//! transfer renames that dir to `<tenant_dir>/<dst_worker>/<classKey>`
//! (`move_class_dir`), so the recorded path stops holding the file.
//! When the recorded dir no longer holds the instance, reclaim scans
//! the sibling worker segments under the same tenant dir: exactly
//! one candidate still holding `<hexId>.sqlite` → the tombstone is
//! retargeted (rewritten atomically) and reclaim proceeds there;
//! none → missing, exactly as before; several → ambiguous, tombstone
//! kept (fail closed — never guess which copy is authoritative).
//!
//! OF-hardened validation (fail closed, never silent) — unchanged:
//!   - `uniqueKey` must be declared in the SERVING spec's
//!     `DoStorageView` (signed desired);
//!   - `hexId` must be exactly 64 lowercase hex;
//!   - the resolved `<hexId>.sqlite` must canonicalize inside the
//!     class dir (symlink/traversal escape → explicit 400);
//!   - bare-name DELETE → explicit 501 (the engine never calls it).

use crate::do_wal::DoWalReplicator;
use crate::supervisor::TenantRegistry;
use axum::extract::{Path as AxPath, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::delete;
use axum::Router;
use std::collections::{HashMap, HashSet};
use std::path::{Path as FsPath, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

/// Per-file unlink retry budget (transient fs errors only — at the
/// safe point no actor holds these files).
const UNLINK_ATTEMPTS: u32 = 3;
const UNLINK_RETRY_MS: u64 = 50;
/// Tombstone ceiling per tenant. Reaching it refuses NEW tombstone
/// allocations with `429` (`workflow.tombstone_quota`) until reclaim
/// or a purge frees slots — see the module-level `Quota` note. The
/// check is against the in-memory index, never a tree scan.
const MAX_TOMBSTONES: usize = 10_000;
/// Reclaim work cap per safe-point pass — the scan runs inline on
/// the supervisor's serialized launch path, so each pass must stay
/// bounded; leftovers keep their tombstones for the next pass.
const MAX_RECLAIM_PER_PASS: u32 = 512;
/// Deleted-file suffixes (miniflare `WORKFLOW_STORAGE_EXTENSIONS`):
/// `<hexId>.sqlite{,-shm,-wal}` on disk.
const SQLITE_EXT: [&str; 3] = [".sqlite", ".sqlite-shm", ".sqlite-wal"];
/// Engine liveness marker — the vendored engine keys instance
/// existence on `storage.get("INSTANCE_METADATA")`, which lands in
/// `_cf_KV` in every workerd DO sqlite file.
const INSTANCE_METADATA_KEY: &str = "INSTANCE_METADATA";
const CF_KV_TABLE: &str = "_cf_KV";

pub struct WfDelState {
    /// Serving-spec tenant registry — storage-identity resolution
    /// (uniqueKey → class dir) for incoming requests.
    registry: Arc<TenantRegistry>,
    /// Durable tombstone root `<work_dir>/wf-del` (host-owned 0700).
    tomb_dir: PathBuf,
}

impl WfDelState {
    pub fn new(registry: Arc<TenantRegistry>, tomb_dir: PathBuf) -> Self {
        Self { registry, tomb_dir }
    }
}

pub fn router(state: WfDelState) -> Router {
    Router::new()
        .route(
            "/core/workflow-storage/{uk}/{hex}",
            delete(del_instance).get(wait_instance),
        )
        .route("/core/workflow-storage/{uk}", delete(del_namespace))
        .with_state(Arc::new(state))
}

fn err(status: StatusCode, code: &str) -> Response {
    (
        status,
        axum::Json(serde_json::json!({"error": {"code": code}})),
    )
        .into_response()
}

fn valid_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// uk → (tenant, worker_id, class_dir): exactly one serving worker
/// may declare this storage identity; ambiguity is a hard error.
fn resolve_class_dir(
    registry: &TenantRegistry,
    uk: &str,
) -> Result<Option<(String, String, PathBuf)>, ()> {
    let mut found: Option<(String, String, PathBuf)> = None;
    for tid in registry.tenant_ids() {
        let Some(rt) = registry.get(&tid) else {
            continue;
        };
        let Some(view) = rt.do_storage_view() else {
            continue;
        };
        for (wid, keys) in &view.worker_classes {
            if keys.iter().any(|k| k == uk) {
                let Some(dir) = view.class_dir(wid, uk) else {
                    continue;
                };
                if found.is_some() {
                    return Err(());
                }
                found = Some((tid.clone(), wid.clone(), dir));
            }
        }
    }
    Ok(found)
}

struct ResolvedInstance {
    tenant: String,
    worker_id: String,
    class_key: String,
    /// The class dir AS RESOLVED AT DELETE TIME — recorded into the
    /// tombstone so reclaim needs no registry. A later class
    /// transfer moves this dir; reclaim re-derives the destination
    /// from the tenant dir (see the module-level `#420` note).
    class_dir: PathBuf,
    /// `<class_dir>/<hexId>` — extension-less instance path
    /// (canonicalized inside the verified class dir).
    instance_path: PathBuf,
    hex_id: String,
}

/// Shared validation: uniqueKey + hexId shape + declared-class +
/// canonicalization inside the class dir.
fn resolve(state: &WfDelState, uk: &str, hex_id: &str) -> Result<ResolvedInstance, Response> {
    if !valid_hex64(uk) {
        return Err(err(StatusCode::BAD_REQUEST, "workflow.undeclared"));
    }
    if !valid_hex64(hex_id) {
        return Err(err(StatusCode::BAD_REQUEST, "instance.id_invalid"));
    }
    let (tenant, wid, class_dir) = match resolve_class_dir(&state.registry, uk) {
        Ok(Some(r)) => r,
        Ok(None) => return Err(err(StatusCode::BAD_REQUEST, "workflow.undeclared")),
        Err(()) => return Err(err(StatusCode::INTERNAL_SERVER_ERROR, "workflow.ambiguous")),
    };
    // `class_dir` is registry-trusted; canonicalize it once, then
    // verify each resolved target stays inside — a hostile symlink
    // at <hexId>.sqlite must not redirect anything outside the
    // tenant's DO storage.
    let canon_dir = std::fs::canonicalize(&class_dir)
        .map_err(|_| err(StatusCode::NOT_FOUND, "workflow.storage_gone"))?;
    let instance_path = canon_dir.join(hex_id);
    if let Ok(real) = std::fs::canonicalize(format!("{}.sqlite", instance_path.display())) {
        if !real.starts_with(&canon_dir) {
            return Err(err(StatusCode::BAD_REQUEST, "instance.path_escape"));
        }
    }
    Ok(ResolvedInstance {
        tenant,
        worker_id: wid,
        class_key: uk.to_string(),
        class_dir,
        instance_path,
        hex_id: hex_id.to_string(),
    })
}

// ---- tombstones ----

fn tomb_json_path(tomb_dir: &FsPath, tenant: &str, class_key: &str, hex_id: &str) -> PathBuf {
    tomb_dir
        .join(tenant)
        .join(class_key)
        .join(format!("{hex_id}.json"))
}

/// Live tombstone count for one tenant by scanning the durable tree.
/// Tests use it to verify on-disk state independently of the
/// in-process index — the request path never calls it (module
/// `Tombstone accounting` note).
#[cfg(test)]
fn tomb_count(tomb_dir: &FsPath, tenant: &str) -> usize {
    let mut n = 0usize;
    let tdir = tomb_dir.join(tenant);
    let Ok(classes) = std::fs::read_dir(&tdir) else {
        return 0;
    };
    for c in classes.flatten() {
        if c.file_type().is_ok_and(|t| t.is_dir()) {
            if let Ok(rd) = std::fs::read_dir(c.path()) {
                n += rd
                    .flatten()
                    .filter(|e| e.file_name().to_string_lossy().ends_with(".json"))
                    .count();
            }
        }
    }
    n
}

/// Tombstone identities a tenant is believed to hold, maintained in
/// process so neither the delete path nor the gauge needs a tree scan.
/// Identity is `(class_key, hex_id)`: the tombstone's own path below
/// `<tomb_dir>/<tenant>/`.
#[derive(Default)]
struct TombIndex {
    /// class_key -> hex ids with a live tombstone.
    live: HashMap<String, HashSet<String>>,
    /// Total live tombstones (always the sum of `live` set sizes).
    count: usize,
    /// The quota warning was already emitted for this tenant; cleared
    /// once the count drops below the cap so a later crossing logs
    /// again instead of a warning per refused delete.
    quota_logged: bool,
}

impl TombIndex {
    fn contains(&self, class_key: &str, hex_id: &str) -> bool {
        self.live.get(class_key).is_some_and(|s| s.contains(hex_id))
    }

    fn insert(&mut self, class_key: &str, hex_id: &str) {
        if self
            .live
            .entry(class_key.to_string())
            .or_default()
            .insert(hex_id.to_string())
        {
            self.count += 1;
        }
    }

    fn remove(&mut self, class_key: &str, hex_id: &str) {
        let removed = self
            .live
            .get_mut(class_key)
            .is_some_and(|s| s.remove(hex_id));
        if !removed {
            return;
        }
        self.count = self.count.saturating_sub(1);
        if self.live.get(class_key).is_some_and(|s| s.is_empty()) {
            self.live.remove(class_key);
        }
        if self.count < MAX_TOMBSTONES {
            self.quota_logged = false;
        }
    }
}

/// Process-wide index keyed by `(tombstone root, tenant)` so the
/// delete handler, safe-point reclaim and lifecycle purges share one
/// count.
static TOMB_INDEX: OnceLock<Mutex<HashMap<(PathBuf, String), TombIndex>>> = OnceLock::new();

fn tomb_index_map() -> &'static Mutex<HashMap<(PathBuf, String), TombIndex>> {
    TOMB_INDEX.get_or_init(|| Mutex::new(HashMap::new()))
}

fn scan_tomb_index(tomb_dir: &FsPath, tenant: &str) -> TombIndex {
    let mut idx = TombIndex::default();
    let Ok(classes) = std::fs::read_dir(tomb_dir.join(tenant)) else {
        return idx;
    };
    for c in classes.flatten() {
        if !c.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let class_key = c.file_name().to_string_lossy().to_string();
        let Ok(rd) = std::fs::read_dir(c.path()) else {
            continue;
        };
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if let Some(hex_id) = name.strip_suffix(".json") {
                idx.insert(&class_key, hex_id);
            }
        }
    }
    idx
}

/// Run `f` against one tenant's index, seeding it from the durable
/// tree on first use in this process (one bounded scan per tenant
/// after a cold start — never per request).
fn with_tomb_index<R>(tomb_dir: &FsPath, tenant: &str, f: impl FnOnce(&mut TombIndex) -> R) -> R {
    let mut guard = tomb_index_map()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let key = (tomb_dir.to_path_buf(), tenant.to_string());
    let idx = guard
        .entry(key)
        .or_insert_with(|| scan_tomb_index(tomb_dir, tenant));
    f(idx)
}

/// Drop the tenant's index entry so the next use re-seeds from the
/// durable tree — lifecycle purges removed files behind its back.
fn forget_tomb_index(tomb_dir: &FsPath, tenant: &str) {
    let mut guard = tomb_index_map()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    guard.remove(&(tomb_dir.to_path_buf(), tenant.to_string()));
}

/// Outcome of the pre-write tombstone quota check.
enum TombAdmission {
    /// A slot was reserved for a NEW tombstone — roll it back when the
    /// write fails.
    Reserved,
    /// A tombstone for this exact instance is already accounted for
    /// (rewrite or adoption), so the write allocates no new slot.
    Existing,
    /// The tenant is at `MAX_TOMBSTONES`: allocate nothing.
    AtCap {
        count: usize,
        /// No quota warning was emitted yet for this crossing.
        first: bool,
    },
}

/// Reserve a tombstone slot BEFORE the write. The cap is compared
/// against the in-memory index and the identity of the target file —
/// no tree scan, no allocation on refusal.
fn admit_tombstone(tomb_dir: &FsPath, inst: &ResolvedInstance, target: &FsPath) -> TombAdmission {
    with_tomb_index(tomb_dir, &inst.tenant, |idx| {
        if idx.contains(&inst.class_key, &inst.hex_id) {
            return TombAdmission::Existing;
        }
        if target.exists() {
            // A durable tombstone the index has not seen yet (a purge
            // raced a concurrent delete): count it, allocate nothing.
            idx.insert(&inst.class_key, &inst.hex_id);
            return TombAdmission::Existing;
        }
        if idx.count >= MAX_TOMBSTONES {
            let first = !idx.quota_logged;
            idx.quota_logged = true;
            return TombAdmission::AtCap {
                count: idx.count,
                first,
            };
        }
        idx.insert(&inst.class_key, &inst.hex_id);
        TombAdmission::Reserved
    })
}

fn release_tombstone(tomb_dir: &FsPath, tenant: &str, class_key: &str, hex_id: &str) {
    with_tomb_index(tomb_dir, tenant, |idx| idx.remove(class_key, hex_id));
}

/// Remove one tombstone file and release its index slot (a file
/// already gone releases the slot too).
fn drop_tombstone_file(tomb_dir: &FsPath, tomb: &Tombstone, tpath: &FsPath) {
    match std::fs::remove_file(tpath) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return,
    }
    release_tombstone(tomb_dir, &tomb.tenant, &tomb.class_key, &tomb.hex_id);
}

fn set_tomb_gauge(tomb_dir: &FsPath, tenant: &str) {
    let n = with_tomb_index(tomb_dir, tenant, |idx| idx.count);
    crate::metrics::registry().set(
        "of_host_wf_storage_tombstones",
        &[("tenant", tenant)],
        n as f64,
    );
}

fn tombstone_body(
    tenant: &str,
    class_key: &str,
    hex_id: &str,
    worker_id: &str,
    class_dir: &FsPath,
    instance_path: &FsPath,
) -> String {
    serde_json::json!({
        "v": 1,
        "tenant": tenant,
        "class_key": class_key,
        "hex_id": hex_id,
        "worker_id": worker_id,
        "class_dir": class_dir,
        // Informational only — reclaim recomputes the target from
        // class_dir + hex_id so a tampered path can never redirect
        // the unlink.
        "instance_path": instance_path,
        "ts_ms": std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0),
    })
    .to_string()
}

/// Atomically persist a tombstone body at `target`: tmp-write +
/// fsync + atomic rename + dir fsync. A tombstone surviving of-host
/// crash is the WHOLE point — the pending physical delete must
/// outlive this process.
fn atomic_write_tombstone(
    target: &FsPath,
    body: &str,
    tenant: &str,
    class_key: &str,
    hex_id: &str,
) -> std::io::Result<()> {
    let dir = target.parent().unwrap().to_path_buf();
    std::fs::create_dir_all(&dir)?;
    let tmp = dir.join(format!("{hex_id}.tmp"));
    {
        let mut f = std::fs::File::create(&tmp)?;
        use std::io::Write;
        f.write_all(body.as_bytes())?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, target)?;
    // Directory fsync so the rename itself is durable (unix semantics).
    // Best-effort: some filesystems reject dir fsync — the file fsync +
    // atomic rename already protects the record's content; a dropped
    // dir fsync only widens the crash window to dentry-loss, which the
    // next safe-point reclaim would surface as an absent tombstone.
    match std::fs::File::open(&dir).and_then(|d| d.sync_all()) {
        Ok(()) => {}
        Err(e) => {
            tracing::warn!(
                tenant = %tenant,
                class = %class_key,
                instance = %hex_id,
                error = %e,
                "tombstone dir fsync failed — record may not survive a host crash"
            );
        }
    }
    Ok(())
}

/// Persist the tombstone: tmp-write + fsync + atomic rename + dir
/// fsync. A tombstone surviving of-host crash is the WHOLE point —
/// the pending physical delete must outlive this process.
fn write_tombstone(state: &WfDelState, inst: &ResolvedInstance) -> std::io::Result<()> {
    let target = tomb_json_path(&state.tomb_dir, &inst.tenant, &inst.class_key, &inst.hex_id);
    let body = tombstone_body(
        &inst.tenant,
        &inst.class_key,
        &inst.hex_id,
        &inst.worker_id,
        &inst.class_dir,
        &inst.instance_path,
    );
    atomic_write_tombstone(&target, &body, &inst.tenant, &inst.class_key, &inst.hex_id)
}

#[derive(serde::Deserialize)]
struct Tombstone {
    tenant: String,
    /// Worker segment AS RECORDED AT DELETE TIME — informational
    /// after a transfer (reclaim re-derives the worker from the
    /// destination segment on retarget). Absent on pre-#420 records.
    #[serde(default)]
    worker_id: String,
    class_key: String,
    hex_id: String,
    class_dir: PathBuf,
}

/// `DELETE /core/workflow-storage/{uk}/{hex}[?defer=1]` — records the
/// tombstone only. `defer` is accepted for contract parity but is a
/// no-op: nothing is unlinked online, so there is nothing to defer.
async fn del_instance(
    State(state): State<Arc<WfDelState>>,
    AxPath((uk, hex)): AxPath<(String, String)>,
    Query(_q): Query<HashMap<String, String>>,
) -> Response {
    let inst = match resolve(&state, &uk, &hex) {
        Ok(i) => i,
        Err(r) => return r,
    };
    // #586: the quota gate runs BEFORE any allocation — a caller that
    // never names an existing instance still cannot grow the tombstone
    // tree past MAX_TOMBSTONES, and no request rescans it.
    let target = tomb_json_path(&state.tomb_dir, &inst.tenant, &inst.class_key, &inst.hex_id);
    let reserved = match admit_tombstone(&state.tomb_dir, &inst, &target) {
        TombAdmission::Reserved => true,
        TombAdmission::Existing => false,
        TombAdmission::AtCap { count, first } => {
            crate::metrics::registry().inc(
                "of_host_wf_storage_delete_rejected_total",
                &[("tenant", &inst.tenant), ("reason", "tombstone_quota")],
                1.0,
            );
            if first {
                tracing::warn!(
                    tenant = %inst.tenant,
                    tombstones = count,
                    "workflow delete refused — tenant tombstone quota reached"
                );
            }
            return err(StatusCode::TOO_MANY_REQUESTS, "workflow.tombstone_quota");
        }
    };
    if let Err(e) = write_tombstone(&state, &inst) {
        if reserved && !target.exists() {
            release_tombstone(&state.tomb_dir, &inst.tenant, &inst.class_key, &inst.hex_id);
        }
        crate::metrics::registry().inc(
            "of_host_wf_storage_reclaim_failed_total",
            &[("tenant", &inst.tenant)],
            1.0,
        );
        tracing::error!(
            tenant = %inst.tenant,
            class = %inst.class_key,
            instance = %inst.hex_id,
            error = %e,
            "workflow delete tombstone write failed — files leak until next spawn"
        );
        return err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "instance.tombstone_failed",
        );
    }
    set_tomb_gauge(&state.tomb_dir, &inst.tenant);
    tracing::info!(
        tenant = %inst.tenant,
        class = %inst.class_key,
        instance = %inst.hex_id,
        "workflow instance delete tombstoned — reclaim at next safe point"
    );
    (StatusCode::NO_CONTENT, "").into_response()
}

/// `GET /core/workflow-storage/{uk}/{hex}?waitForPendingDelete=1` —
/// always 204 after validation. Miniflare parity for the no-pending
/// case AND the only correct answer now: the vendored `create()`
/// polls this before every create and throws on non-ok; the physical
/// unlink is owned by the safe-point reclaimer, not by any wait here.
async fn wait_instance(
    State(state): State<Arc<WfDelState>>,
    AxPath((uk, hex)): AxPath<(String, String)>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if !q.contains_key("waitForPendingDelete") {
        return err(StatusCode::BAD_REQUEST, "query.unsupported");
    }
    // Shape validation still applies — a malformed caller must not
    // observe "204" for an id that could never exist.
    let _inst = match resolve(&state, &uk, &hex) {
        Ok(i) => i,
        Err(r) => return r,
    };
    (StatusCode::NO_CONTENT, "").into_response()
}

/// `DELETE /core/workflow-storage/{uk}` — miniflare's namespace wipe.
/// The vendored engine never calls it; refuse explicitly rather than
/// silently succeeding (fail closed).
async fn del_namespace() -> Response {
    err(StatusCode::NOT_IMPLEMENTED, "workflow.namespace_delete")
}

/// Remove a tenant's whole tombstone tree `<tomb_dir>/<tenant>`
/// (#446 undeploy / host-level tenant purge). No-op when the tombstone
/// root is unconfigured, the tenant segment is not a single path
/// component, or the tree is already gone. Failures are logged and
/// counted, never propagated — callers are already on a delete path.
pub fn remove_tenant_tombstones(tomb_dir: &FsPath, tenant: &str) {
    if tomb_dir.as_os_str().is_empty() || !is_single_component(tenant) {
        return;
    }
    let dir = tomb_dir.join(tenant);
    if dir.exists() {
        match std::fs::remove_dir_all(&dir) {
            Ok(()) => {
                tracing::info!(
                    tenant = %tenant,
                    "workflow tombstone dir removed"
                );
            }
            Err(e) => {
                crate::metrics::registry().inc(
                    "of_host_wf_storage_reclaim_failed_total",
                    &[("tenant", tenant)],
                    1.0,
                );
                tracing::warn!(
                    tenant = %tenant,
                    error = %e,
                    "workflow tombstone dir removal failed"
                );
            }
        }
    }
    // The in-memory index follows the durable tree; re-seeding on the
    // next use is a lifecycle-time scan, never a per-request one.
    forget_tomb_index(tomb_dir, tenant);
    set_tomb_gauge(tomb_dir, tenant);
}

/// Remove one class's tombstone dir `<tomb_dir>/<tenant>/<class_key>`
/// (#446 class/worker delete purges), then the tenant dir if it became
/// empty. Same no-op/failure contract as
/// [`remove_tenant_tombstones`].
pub fn remove_class_tombstones(tomb_dir: &FsPath, tenant: &str, class_key: &str) {
    if tomb_dir.as_os_str().is_empty()
        || !is_single_component(tenant)
        || !is_single_component(class_key)
    {
        return;
    }
    let dir = tomb_dir.join(tenant).join(class_key);
    if dir.exists() {
        match std::fs::remove_dir_all(&dir) {
            Ok(()) => {
                tracing::info!(
                    tenant = %tenant,
                    class = %class_key,
                    "workflow class tombstone dir removed"
                );
            }
            Err(e) => {
                crate::metrics::registry().inc(
                    "of_host_wf_storage_reclaim_failed_total",
                    &[("tenant", tenant)],
                    1.0,
                );
                tracing::warn!(
                    tenant = %tenant,
                    class = %class_key,
                    error = %e,
                    "workflow class tombstone dir removal failed"
                );
            }
        }
    }
    // Only succeeds when the tenant dir is now empty.
    let _ = std::fs::remove_dir(tomb_dir.join(tenant));
    // A class purge changes the tenant's live set — forget and reseed
    // from what remains on disk (lifecycle-time scan only).
    forget_tomb_index(tomb_dir, tenant);
    set_tomb_gauge(tomb_dir, tenant);
}

fn remove_dir_if_empty(dir: &FsPath) {
    // `remove_dir` fails on a non-empty dir — the authoritative check.
    let _ = std::fs::remove_dir(dir);
}

// ---- safe-point reclaim ----

#[derive(Default, Debug)]
pub struct ReclaimStats {
    pub scanned: u32,
    pub reclaimed: u32,
    /// Tombstone dropped because the file holds a LIVE instance
    /// (`_cf_KV.INSTANCE_METADATA` present) — the recreate survives.
    pub skipped_nonempty: u32,
    /// File already gone — tombstone dropped.
    pub missing: u32,
    /// Error — tombstone KEPT for the next safe point.
    pub failed: u32,
}

/// Reclaim tombstoned instance files for one tenant.
///
/// SAFE-POINT CONTRACT — call ONLY where no workerd process of this
/// tenant can hold these files: inside the serialized DO switch after
/// the old generation fully exits (and before the new one spawns), or
/// on a cold start. The caller additionally gates on
/// `active.is_none() && draining.is_empty()`. `wal.retire_db` runs
/// BEFORE each unlink to drop the replicator's own open read
/// connection (WalPin holds `-wal` fds in-process) and seal the dead
/// incarnation's label.
///
/// `leased` ownership gate (#446): leased classes get the full
/// reclaim; unleased classes are never opened or unlinked — their
/// tombstones are dropped only when the instance file is already gone
/// everywhere locally (deleted class), kept while a local copy
/// remains (another cell's class). Leased classes are processed first
/// so the per-pass cap cannot starve them behind unleased keeps.
pub fn reclaim_tenant(
    tenant: &str,
    tomb_dir: &FsPath,
    wal: &Option<Arc<DoWalReplicator>>,
    leased: Option<&std::collections::BTreeSet<String>>,
) -> ReclaimStats {
    let mut stats = ReclaimStats::default();
    if tomb_dir.as_os_str().is_empty() {
        return stats;
    }
    let tdir = tomb_dir.join(tenant);
    let classes = match std::fs::read_dir(&tdir) {
        Ok(classes) => classes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // The tenant's durable tree is gone (purge or external
            // cleanup): the in-memory count must not keep refusing
            // deletes for tombstones that no longer exist.
            forget_tomb_index(tomb_dir, tenant);
            set_tomb_gauge(tomb_dir, tenant);
            return stats;
        }
        Err(_) => return stats,
    };
    let mut class_entries: Vec<_> = classes.flatten().collect();
    // W6-r3 ownership gate, split by #446: leased classes are FULLY
    // reclaimed first (so the per-pass cap is spent on them before
    // unleased keeps); unleased classes are handled read-only below.
    if let Some(set) = leased {
        class_entries.sort_by_key(|c| {
            std::cmp::Reverse(set.contains(&c.file_name().to_string_lossy().to_string()))
        });
    }
    'outer: for class in class_entries {
        let key = class.file_name().to_string_lossy().to_string();
        let class_leased = leased.is_none_or(|set| set.contains(&key));
        let Ok(rd) = std::fs::read_dir(class.path()) else {
            continue;
        };
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if !name.ends_with(".json") {
                // Crash-orphaned `*.tmp` from an interrupted
                // tombstone write (create→fsync ok, rename never
                // ran). Only touch files older than a minute — a
                // live writer's tmp must never be pulled mid-write.
                if name.ends_with(".tmp") {
                    if let Ok(meta) = entry.metadata() {
                        let old = meta
                            .modified()
                            .ok()
                            .and_then(|t| t.elapsed().ok())
                            .map(|d| d.as_secs() > 60)
                            .unwrap_or(false);
                        if old {
                            let _ = std::fs::remove_file(entry.path());
                        }
                    }
                }
                continue;
            }
            if stats.scanned >= MAX_RECLAIM_PER_PASS {
                tracing::warn!(
                    tenant = %tenant,
                    scanned = stats.scanned,
                    "wf reclaim pass hit MAX_RECLAIM_PER_PASS — leftovers retry next safe point"
                );
                break 'outer;
            }
            stats.scanned += 1;
            let tpath = entry.path();
            let tomb = match std::fs::read_to_string(&tpath)
                .ok()
                .and_then(|s| serde_json::from_str::<Tombstone>(&s).ok())
            {
                Some(t) if t.tenant == tenant => t,
                _ => {
                    // Corrupt or foreign record — cannot trust its
                    // paths; keep it (retried at every safe point) and
                    // make it loud rather than silently leaking.
                    stats.failed += 1;
                    tracing::warn!(path = %tpath.display(), "wf tombstone unreadable — kept");
                    continue;
                }
            };
            if class_leased {
                reclaim_one(tomb_dir, &tomb, &tpath, wal, &mut stats);
            } else {
                reclaim_unleased(tomb_dir, &tomb, &tpath, &mut stats);
            }
        }
        // #446: a class whose tombstones all dropped leaves an empty
        // dir behind — remove it (no-op while anything remains).
        remove_dir_if_empty(&class.path());
    }
    remove_dir_if_empty(&tdir);
    set_tomb_gauge(tomb_dir, tenant);
    if stats.reclaimed + stats.skipped_nonempty + stats.failed > 0 {
        tracing::info!(
            tenant = %tenant,
            reclaimed = stats.reclaimed,
            skipped_nonempty = stats.skipped_nonempty,
            missing = stats.missing,
            failed = stats.failed,
            "workflow storage reclaim pass complete"
        );
    }
    stats
}

/// The class dir reclaim should act on for one tombstone.
enum EffectiveDir {
    /// The recorded class dir still holds the instance file.
    Recorded(PathBuf),
    /// The class moved after the delete was recorded: canonical
    /// destination dir, the destination path as walked (recorded
    /// form for the retarget rewrite), and its worker segment.
    Moved(PathBuf, PathBuf, String),
    /// No class dir anywhere still holds the instance file.
    Gone,
    /// Several candidates hold the file (or the single candidate
    /// vanished mid-scan) — cannot safely pick one; keep tombstone.
    Ambiguous,
}

fn resolve_effective_class_dir(tomb: &Tombstone) -> EffectiveDir {
    // Fast path: the recorded dir still holds the instance.
    if let Ok(canon) = std::fs::canonicalize(&tomb.class_dir) {
        let sqlite = canon.join(format!("{}.sqlite", tomb.hex_id));
        if sqlite.exists() {
            return EffectiveDir::Recorded(canon);
        }
    }
    match find_moved_class_dir(tomb) {
        MovedClassDir::Found(dst_dir, worker) => match std::fs::canonicalize(&dst_dir) {
            Ok(canon) => EffectiveDir::Moved(canon, dst_dir, worker),
            Err(_) => {
                // Vanished between scan and canonicalize — a race the
                // serialized safe point should never produce; keep
                // the tombstone rather than guess.
                tracing::warn!(
                    tenant = %tomb.tenant,
                    class = %tomb.class_key,
                    instance = %tomb.hex_id,
                    destination = %dst_dir.display(),
                    "wf reclaim: moved class dir vanished before canonicalize — tombstone kept"
                );
                EffectiveDir::Ambiguous
            }
        },
        MovedClassDir::Ambiguous => EffectiveDir::Ambiguous,
        MovedClassDir::NotFound => EffectiveDir::Gone,
    }
}

enum MovedClassDir {
    Found(PathBuf, String),
    Ambiguous,
    NotFound,
}

/// `#420` relocation scan: find `<tenant_dir>/<worker>/<class_key>`
/// holding `<hex_id>.sqlite` under any worker segment of the tenant
/// dir the recorded class dir belonged to (`<tenant_dir>/<src>/
/// <classKey>` → tenant dir is two levels up). This is the layout
/// `move_class_dir` renames within. Bounded: one directory level,
/// no recursion. Fails closed: a candidate whose canonical path is
/// not at `<tenant_dir>/<worker>/<classKey>` (symlink escape) is
/// ignored, and more than one holding candidate is `Ambiguous`.
fn find_moved_class_dir(tomb: &Tombstone) -> MovedClassDir {
    // class_key / hex_id become path components below — a tampered
    // tombstone must not widen the scan outside the tenant dir.
    if !is_single_component(&tomb.class_key) || !is_single_component(&tomb.hex_id) {
        return MovedClassDir::NotFound;
    }
    // Only the canonical DO layout relocates; anything else (flat
    // test dirs, corrupt records) keeps the pre-#420 behavior.
    if tomb
        .class_dir
        .file_name()
        .is_none_or(|n| n != tomb.class_key.as_str())
    {
        return MovedClassDir::NotFound;
    }
    let Some(tenant_root) = tomb
        .class_dir
        .parent()
        .and_then(|worker_dir| worker_dir.parent())
    else {
        return MovedClassDir::NotFound;
    };
    let Ok(root_canon) = std::fs::canonicalize(tenant_root) else {
        return MovedClassDir::NotFound;
    };
    let Ok(workers) = std::fs::read_dir(tenant_root) else {
        return MovedClassDir::NotFound;
    };
    let mut found: Option<(PathBuf, String)> = None;
    for entry in workers.flatten() {
        let cand = entry.path().join(&tomb.class_key);
        if !cand.is_dir() {
            continue;
        }
        let Ok(cand_canon) = std::fs::canonicalize(&cand) else {
            continue;
        };
        // The candidate must sit at `<tenant_dir>/<worker>/<class>`
        // — its grandparent is the tenant dir. A symlinked worker
        // segment pointing outside the tenant's DO storage fails
        // this and is not a transfer destination.
        let under_root = cand_canon.parent().and_then(|w| w.parent()) == Some(root_canon.as_path());
        if !under_root
            || cand_canon
                .file_name()
                .is_none_or(|n| n != tomb.class_key.as_str())
        {
            continue;
        }
        if !cand.join(format!("{}.sqlite", tomb.hex_id)).exists() {
            continue;
        }
        if found.is_some() {
            return MovedClassDir::Ambiguous;
        }
        let worker = entry.file_name().to_string_lossy().to_string();
        found = Some((cand, worker));
    }
    match found {
        Some((dst_dir, worker)) => MovedClassDir::Found(dst_dir, worker),
        None => MovedClassDir::NotFound,
    }
}

pub(crate) fn is_single_component(s: &str) -> bool {
    let p = FsPath::new(s);
    let mut comps = p.components();
    matches!(comps.next(), Some(std::path::Component::Normal(_))) && comps.next().is_none()
}

/// Rewrite the tombstone at `tpath` to point at the moved class dir
/// (same atomic write as the initial record, so a crash mid-rewrite
/// leaves either the old or the new record intact).
fn rewrite_tombstone(
    tpath: &FsPath,
    tomb: &Tombstone,
    class_dir: &FsPath,
    worker_id: &str,
) -> std::io::Result<()> {
    let instance_path = class_dir.join(&tomb.hex_id);
    let body = tombstone_body(
        &tomb.tenant,
        &tomb.class_key,
        &tomb.hex_id,
        worker_id,
        class_dir,
        &instance_path,
    );
    atomic_write_tombstone(tpath, &body, &tomb.tenant, &tomb.class_key, &tomb.hex_id)
}

/// #446 unleased-class handling: NEVER open or unlink an instance
/// file this host does not lease. The tombstone is dropped only when
/// no local class dir holds the instance any more (`Gone` — the
/// deleted-class case, where the DO dir was already swept by the
/// signed-delete lifecycle); while a local copy remains — another
/// cell's class, a retained dir — the tombstone is KEPT so a later
/// proof of ownership can still reclaim it.
fn reclaim_unleased(tomb_dir: &FsPath, tomb: &Tombstone, tpath: &FsPath, stats: &mut ReclaimStats) {
    match resolve_effective_class_dir(tomb) {
        EffectiveDir::Gone => {
            drop_tombstone_file(tomb_dir, tomb, tpath);
            stats.missing += 1;
            tracing::info!(
                tenant = %tomb.tenant,
                class = %tomb.class_key,
                instance = %tomb.hex_id,
                "wf reclaim: unleased tombstone dropped — instance file gone (class deleted)"
            );
        }
        EffectiveDir::Recorded(_) | EffectiveDir::Moved(..) | EffectiveDir::Ambiguous => {}
    }
}

fn reclaim_one(
    tomb_dir: &FsPath,
    tomb: &Tombstone,
    tpath: &FsPath,
    wal: &Option<Arc<DoWalReplicator>>,
    stats: &mut ReclaimStats,
) {
    let r = crate::metrics::registry();
    // Re-verify the recorded path: the recorded class_dir and the
    // resolved instance file must still sit inside it. A tombstone is
    // host-written, but defense-in-depth costs one canonicalize.
    // #420: when the recorded dir no longer holds the instance (the
    // class was transferred to another worker segment), resolve the
    // moved destination instead of dropping the tombstone as missing.
    let canon_dir = match resolve_effective_class_dir(tomb) {
        EffectiveDir::Recorded(d) => d,
        EffectiveDir::Moved(canon, dst_dir, worker) => {
            // Persist the retarget BEFORE touching files so a failed
            // reclaim keeps pointing at the destination. A failed
            // rewrite only warns — the next pass re-derives the same
            // destination from the tenant dir.
            match rewrite_tombstone(tpath, tomb, &dst_dir, &worker) {
                Ok(()) => {
                    tracing::info!(
                        tenant = %tomb.tenant,
                        class = %tomb.class_key,
                        instance = %tomb.hex_id,
                        recorded = %tomb.class_dir.display(),
                        recorded_worker = %tomb.worker_id,
                        destination = %dst_dir.display(),
                        worker = %worker,
                        "wf reclaim: tombstone retargeted to moved class dir"
                    );
                }
                Err(e) => {
                    tracing::warn!(
                        tenant = %tomb.tenant,
                        class = %tomb.class_key,
                        instance = %tomb.hex_id,
                        error = %e,
                        destination = %dst_dir.display(),
                        "wf reclaim: tombstone retarget rewrite failed — proceeding at destination"
                    );
                }
            }
            canon
        }
        EffectiveDir::Gone => {
            // No class dir anywhere still holds the instance —
            // nothing left to unlink (recorded dir gone entirely, or
            // the file already gone at the destination).
            drop_tombstone_file(tomb_dir, tomb, tpath);
            stats.missing += 1;
            return;
        }
        EffectiveDir::Ambiguous => {
            stats.failed += 1;
            r.inc(
                "of_host_wf_storage_reclaim_failed_total",
                &[("tenant", &tomb.tenant)],
                1.0,
            );
            tracing::error!(
                tenant = %tomb.tenant,
                class = %tomb.class_key,
                instance = %tomb.hex_id,
                recorded = %tomb.class_dir.display(),
                "wf reclaim: cannot pick a single moved class dir — tombstone kept"
            );
            return;
        }
    };
    let instance_path = canon_dir.join(&tomb.hex_id);
    let sqlite = format!("{}.sqlite", instance_path.display());
    if !FsPath::new(&sqlite).exists() {
        drop_tombstone_file(tomb_dir, tomb, tpath);
        stats.missing += 1;
        return;
    }
    match std::fs::canonicalize(&sqlite) {
        Ok(real) if real.starts_with(&canon_dir) => {}
        _ => {
            stats.failed += 1;
            r.inc(
                "of_host_wf_storage_reclaim_failed_total",
                &[("tenant", &tomb.tenant)],
                1.0,
            );
            tracing::error!(
                tenant = %tomb.tenant,
                class = %tomb.class_key,
                instance = %tomb.hex_id,
                "wf reclaim: instance path escaped recorded class dir — kept"
            );
            return;
        }
    }
    match instance_db_is_empty(FsPath::new(&sqlite)) {
        Ok(true) => {
            // WAL1: retire BEFORE unlink — drops the replicator's own
            // open read connection (WalPin) and seals the deleted
            // incarnation's label so a same-name recreate emits under
            // a fresh baseline, never colliding on old LSN keys. This
            // is the ONLY place retire_db runs for deletes — once per
            // reclaimed file at a workerd stop, so `wants_baseline` is
            // bounded by stop events, never by delete rate (and it is
            // a bool: N reclaims still request ≤1 class baseline).
            if let Some(w) = wal {
                w.retire_db(&tomb.class_key, &tomb.hex_id);
            }
            match unlink_instance(&instance_path) {
                Ok(()) => {
                    drop_tombstone_file(tomb_dir, tomb, tpath);
                    stats.reclaimed += 1;
                    r.inc(
                        "of_host_wf_storage_reclaimed_total",
                        &[("tenant", &tomb.tenant)],
                        1.0,
                    );
                }
                Err(e) => {
                    stats.failed += 1;
                    r.inc(
                        "of_host_wf_storage_reclaim_failed_total",
                        &[("tenant", &tomb.tenant)],
                        1.0,
                    );
                    tracing::error!(
                        tenant = %tomb.tenant,
                        class = %tomb.class_key,
                        instance = %tomb.hex_id,
                        error = %e,
                        "wf reclaim unlink failed — tombstone kept"
                    );
                }
            }
        }
        Ok(false) => {
            // INSTANCE_METADATA present → a same-id recreate wrote a
            // live instance over this path. Drop the tombstone and
            // KEEP the file — this check is the only thing standing
            // between a tombstone and a live instance's storage.
            drop_tombstone_file(tomb_dir, tomb, tpath);
            stats.skipped_nonempty += 1;
            r.inc(
                "of_host_wf_storage_reclaim_skipped_nonempty_total",
                &[("tenant", &tomb.tenant)],
                1.0,
            );
            tracing::info!(
                tenant = %tomb.tenant,
                class = %tomb.class_key,
                instance = %tomb.hex_id,
                "wf reclaim skipped — instance recreated (nonempty); file kept"
            );
        }
        Err(e) => {
            stats.failed += 1;
            r.inc(
                "of_host_wf_storage_reclaim_failed_total",
                &[("tenant", &tomb.tenant)],
                1.0,
            );
            tracing::error!(
                tenant = %tomb.tenant,
                class = %tomb.class_key,
                instance = %tomb.hex_id,
                error = %e,
                "wf reclaim empty-check failed — tombstone kept"
            );
        }
    }
}

/// Empty ⟺ the engine's own liveness marker is absent: `_cf_KV` has
/// no `INSTANCE_METADATA` row (or the kv table does not exist at all —
/// a file that never became a real DO db). Opened RW so any `-wal`
/// folds into the visible state; at the safe point nothing else
/// holds the file.
fn instance_db_is_empty(path: &FsPath) -> Result<bool, String> {
    let conn = rusqlite::Connection::open(path).map_err(|e| format!("open: {e}"))?;
    let has_kv: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?1",
            [CF_KV_TABLE],
            |r: &rusqlite::Row| r.get(0),
        )
        .map_err(|e| format!("schema: {e}"))?;
    if has_kv == 0 {
        return Ok(true);
    }
    let n: i64 = conn
        .query_row(
            &format!("SELECT COUNT(*) FROM {CF_KV_TABLE} WHERE key=?1"),
            [INSTANCE_METADATA_KEY],
            |r: &rusqlite::Row| r.get(0),
        )
        .map_err(|e| format!("marker: {e}"))?;
    Ok(n == 0)
}

/// Unlink `<instance>.sqlite` + `-shm` + `-wal`; bounded per-file
/// retry for transient errors only.
fn unlink_instance(instance_path: &FsPath) -> std::io::Result<()> {
    for ext in SQLITE_EXT {
        let f = format!("{}{}", instance_path.display(), ext);
        let p = FsPath::new(&f);
        if !p.exists() {
            continue;
        }
        let mut attempt = 0u32;
        loop {
            attempt += 1;
            match std::fs::remove_file(p) {
                Ok(()) => break,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                Err(e) if attempt < UNLINK_ATTEMPTS => {
                    let _ = e;
                    std::thread::sleep(Duration::from_millis(UNLINK_RETRY_MS));
                }
                Err(e) => return Err(e),
            }
        }
    }
    Ok(())
}

// ---- tests ----

#[cfg(test)]
mod tests {
    use super::*;
    use crate::supervisor::{DoStorageView, TenantRuntime};
    use axum::body::Body;
    use axum::http::Request;
    use std::collections::BTreeMap;
    use tower::ServiceExt;

    const UK: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const HEX: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("of-wfdel-{}-{}", tag, std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Registry where `w1` declares `UK` under `<dir>/do`; tombstones
    /// under `<dir>/wf-del`.
    fn setup(dir: &FsPath) -> (Router, Arc<TenantRegistry>) {
        let reg = TenantRegistry::new();
        let rt = TenantRuntime::new("t1");
        rt.set_do_storage_view(Some(DoStorageView {
            tenant_dir: dir.join("do"),
            worker_classes: BTreeMap::from([("w1".to_string(), vec![UK.to_string()])]),
        }));
        reg.insert("t1".into(), rt);
        let class_dir = dir.join("do").join("w1").join(UK);
        std::fs::create_dir_all(&class_dir).unwrap();
        (
            router(WfDelState::new(reg.clone(), dir.join("wf-del"))),
            reg,
        )
    }

    fn req(method: &str, path: &str) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri(path)
            .body(Body::empty())
            .unwrap()
    }

    fn class_dir(dir: &FsPath) -> PathBuf {
        dir.join("do").join("w1").join(UK)
    }

    /// Real empty DO sqlite: `_cf_KV`/`_cf_METADATA` but NO
    /// `INSTANCE_METADATA` row — the post-deleteAll shape.
    fn write_empty_instance(dir: &FsPath) -> PathBuf {
        let p = class_dir(dir).join(format!("{HEX}.sqlite"));
        let conn = rusqlite::Connection::open(&p).unwrap();
        conn.execute(
            "CREATE TABLE _cf_KV (key TEXT PRIMARY KEY, value BLOB) WITHOUT ROWID",
            [],
        )
        .unwrap();
        conn.execute(
            "CREATE TABLE _cf_METADATA (k INTEGER PRIMARY KEY, v INTEGER)",
            [],
        )
        .unwrap();
        p
    }

    fn write_live_instance(dir: &FsPath) -> PathBuf {
        let p = write_empty_instance(dir);
        let conn = rusqlite::Connection::open(&p).unwrap();
        conn.execute(
            "INSERT INTO _cf_KV (key, value) VALUES ('INSTANCE_METADATA', X'7B7D')",
            [],
        )
        .unwrap();
        p
    }

    fn tomb_path(dir: &FsPath) -> PathBuf {
        tomb_json_path(&dir.join("wf-del"), "t1", UK, HEX)
    }

    /// Tombstone via the real write path, recorded at the w1 segment.
    fn write_tombstone_w1(dir: &FsPath) {
        let st = WfDelState::new(TenantRegistry::new(), dir.join("wf-del"));
        let inst = ResolvedInstance {
            tenant: "t1".into(),
            worker_id: "w1".into(),
            class_key: UK.into(),
            class_dir: class_dir(dir),
            instance_path: class_dir(dir).join(HEX),
            hex_id: HEX.into(),
        };
        write_tombstone(&st, &inst).unwrap();
    }

    fn dst_w2(dir: &FsPath) -> PathBuf {
        dir.join("do").join("w2").join(UK)
    }

    /// Same-cell transfer of the w1 class dir to w2 (the real
    /// `move_class_dir` handoff); returns the destination dir.
    fn move_class_w1_to_w2(dir: &FsPath) -> PathBuf {
        let dst = dst_w2(dir);
        let moved = crate::do_transfer::move_class_dir(&dir.join("do"), "w1", UK, &dst).unwrap();
        assert_eq!(moved, crate::do_transfer::HandoffMove::Moved);
        dst
    }

    fn leased_uk() -> std::collections::BTreeSet<String> {
        [UK.to_string()].into_iter().collect()
    }

    /// Fill the tenant's in-memory index with `n` dummy tombstone
    /// identities (no files) so the quota gate can be exercised
    /// without writing MAX_TOMBSTONES files.
    fn fill_tomb_index(dir: &FsPath, n: usize) {
        with_tomb_index(&dir.join("wf-del"), "t1", |idx| {
            for i in 0..n {
                idx.insert(UK, &format!("{:064x}", i));
            }
        });
    }

    fn index_count(dir: &FsPath) -> usize {
        with_tomb_index(&dir.join("wf-del"), "t1", |idx| idx.count)
    }

    /// #586: tombstone creation is bounded per tenant. At the cap a
    /// DELETE that would allocate a NEW tombstone is refused (429)
    /// BEFORE the write — no file, no tree scan — and stays refused
    /// while a re-delete of an id that already owns a tombstone keeps
    /// succeeding (204, no new allocation).
    #[tokio::test]
    async fn delete_refused_at_tombstone_quota_before_write() {
        let dir = tmpdir("quota");
        let (app, _r) = setup(&dir);
        // One real tombstone through the request path.
        let res = app
            .clone()
            .oneshot(req(
                "DELETE",
                &format!("/core/workflow-storage/{UK}/{HEX}?defer=1"),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NO_CONTENT);
        // Fill the remaining budget in memory (no files needed).
        fill_tomb_index(&dir, MAX_TOMBSTONES - 1);
        assert_eq!(index_count(&dir), MAX_TOMBSTONES);

        // Same id again: an idempotent rewrite allocates nothing.
        let res = app
            .clone()
            .oneshot(req("DELETE", &format!("/core/workflow-storage/{UK}/{HEX}")))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NO_CONTENT);

        // A new id at the cap must be refused before any allocation.
        let before = metric_counter("of_host_wf_storage_delete_rejected_total", "t1");
        let new_hex = "c".repeat(64);
        let res = app
            .oneshot(req(
                "DELETE",
                &format!("/core/workflow-storage/{UK}/{new_hex}"),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(
            !tomb_json_path(&dir.join("wf-del"), "t1", UK, &new_hex).exists(),
            "refusal must happen before the tombstone write"
        );
        assert!(
            metric_counter("of_host_wf_storage_delete_rejected_total", "t1") >= before + 1.0,
            "every refusal is counted"
        );
        // Only the one real tombstone exists on disk.
        assert_eq!(tomb_count(&dir.join("wf-del"), "t1"), 1);
        assert_eq!(index_count(&dir), MAX_TOMBSTONES);
    }

    /// #586: reclaim frees quota slots — once a tombstone is dropped
    /// at the safe point, new deletes are admitted again without a
    /// restart or a rescan.
    #[tokio::test]
    async fn reclaim_releases_tombstone_quota() {
        let dir = tmpdir("quota-reclaim");
        let (app, _r) = setup(&dir);
        write_empty_instance(&dir);
        let res = app
            .clone()
            .oneshot(req(
                "DELETE",
                &format!("/core/workflow-storage/{UK}/{HEX}?defer=1"),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NO_CONTENT);
        fill_tomb_index(&dir, MAX_TOMBSTONES - 1);
        assert_eq!(index_count(&dir), MAX_TOMBSTONES);

        let blocked = "c".repeat(64);
        let res = app
            .clone()
            .oneshot(req(
                "DELETE",
                &format!("/core/workflow-storage/{UK}/{blocked}"),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);

        let stats = reclaim_tenant("t1", &dir.join("wf-del"), &None, None);
        assert_eq!(stats.reclaimed, 1, "{stats:?}");
        assert_eq!(index_count(&dir), MAX_TOMBSTONES - 1);
        assert!(!tomb_path(&dir).exists());

        let res = app
            .oneshot(req(
                "DELETE",
                &format!("/core/workflow-storage/{UK}/{blocked}"),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NO_CONTENT);
        assert!(tomb_json_path(&dir.join("wf-del"), "t1", UK, &blocked).exists());
    }

    /// #586: the gauge follows the in-process index (updated by the
    /// delete path), not a disk rescan — a tombstone identity counted
    /// without a scan is still reported. Uses a test-unique tenant so
    /// the process-wide metrics registry cannot race another test.
    #[test]
    fn tomb_gauge_follows_index() {
        let dir = tmpdir("quota-gauge");
        let tenant = format!("gauge-{}", std::process::id());
        let root = dir.join("wf-del");
        with_tomb_index(&root, &tenant, |idx| {
            for i in 0..3u32 {
                idx.insert(UK, &format!("{:064x}", i));
            }
        });
        set_tomb_gauge(&root, &tenant);
        let rendered = crate::metrics::registry().render();
        let gauge = rendered
            .lines()
            .filter(|l| l.starts_with("of_host_wf_storage_tombstones"))
            .filter(|l| l.contains(&format!("tenant=\"{tenant}\"")))
            .filter_map(|l| l.rsplit(' ').next().and_then(|v| v.parse::<f64>().ok()))
            .next_back()
            .unwrap_or(0.0);
        assert_eq!(gauge, 3.0, "{rendered}");
        assert_eq!(tomb_count(&root, &tenant), 0, "no files exist");
    }

    #[tokio::test]
    async fn delete_writes_tombstone_and_keeps_files() {
        let dir = tmpdir("tomb");
        let (app, _r) = setup(&dir);
        let db = write_live_instance(&dir);
        let res = app
            .clone()
            .oneshot(req(
                "DELETE",
                &format!("/core/workflow-storage/{UK}/{HEX}?defer=1"),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NO_CONTENT);
        // The file MUST remain — reclaim is safe-point only.
        assert!(db.exists(), "delete must not unlink");
        assert!(tomb_path(&dir).exists(), "tombstone persisted");
        assert!(
            !class_dir(&dir).join(format!("{HEX}.tmp")).exists(),
            "tmp cleaned by rename"
        );
        // Second delete idempotent — same 204, still one tombstone.
        let res = app
            .oneshot(req("DELETE", &format!("/core/workflow-storage/{UK}/{HEX}")))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NO_CONTENT);
        assert_eq!(tomb_count(&dir.join("wf-del"), "t1"), 1);
    }

    #[tokio::test]
    async fn wait_is_204_and_validation_still_fail_closed() {
        let dir = tmpdir("wait");
        let (app, _r) = setup(&dir);
        // No pending, no file — still 204 (create() requires ok).
        let res = app
            .clone()
            .oneshot(req(
                "GET",
                &format!("/core/workflow-storage/{UK}/{HEX}?waitForPendingDelete=1"),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NO_CONTENT);
        // Unknown param → 400; bad hex → 400; undeclared uk → 400.
        let res = app
            .clone()
            .oneshot(req("GET", &format!("/core/workflow-storage/{UK}/{HEX}")))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        let res = app
            .oneshot(req(
                "GET",
                &format!("/core/workflow-storage/{UK}/zz?waitForPendingDelete=1"),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn validation_fail_closed_matrix() {
        let dir = tmpdir("valid");
        let (app, _r) = setup(&dir);
        // uppercase hex → 400
        let bad = "B".repeat(64);
        let res = app
            .clone()
            .oneshot(req("DELETE", &format!("/core/workflow-storage/{UK}/{bad}")))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        // undeclared uk → 400
        let res = app
            .clone()
            .oneshot(req(
                "DELETE",
                &format!("/core/workflow-storage/{}/{HEX}", "9".repeat(64)),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        // symlink escape → 400: <hex>.sqlite pointing outside class dir
        let outside = dir.join("outside.sqlite");
        std::fs::write(&outside, b"x").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, class_dir(&dir).join(format!("{HEX}.sqlite")))
            .unwrap();
        let res = app
            .clone()
            .oneshot(req(
                "DELETE",
                &format!("/core/workflow-storage/{UK}/{HEX}?defer=1"),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        // bare namespace delete → 501
        let res = app
            .oneshot(req("DELETE", &format!("/core/workflow-storage/{UK}")))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NOT_IMPLEMENTED);
    }

    #[test]
    fn reclaim_unlinks_empty_and_drops_tombstone() {
        let dir = tmpdir("recl-empty");
        let (_app, _r) = setup(&dir);
        write_empty_instance(&dir);
        for ext in [".sqlite-shm", ".sqlite-wal"] {
            std::fs::write(class_dir(&dir).join(format!("{HEX}{ext}")), b"x").unwrap();
        }
        // Tombstone via the real write path.
        let st = WfDelState::new(TenantRegistry::new(), dir.join("wf-del"));
        let inst = ResolvedInstance {
            tenant: "t1".into(),
            worker_id: "w1".into(),
            class_key: UK.into(),
            class_dir: class_dir(&dir),
            instance_path: class_dir(&dir).join(HEX),
            hex_id: HEX.into(),
        };
        write_tombstone(&st, &inst).unwrap();

        let stats = reclaim_tenant("t1", &dir.join("wf-del"), &None, None);
        assert_eq!(stats.reclaimed, 1, "{stats:?}");
        for ext in SQLITE_EXT {
            assert!(
                !class_dir(&dir).join(format!("{HEX}{ext}")).exists(),
                "{ext} must be unlinked"
            );
        }
        assert!(!tomb_path(&dir).exists(), "tombstone dropped");
        assert_eq!(tomb_count(&dir.join("wf-del"), "t1"), 0);
    }

    #[test]
    fn reclaim_keeps_recreated_and_drops_tombstone() {
        let dir = tmpdir("recl-live");
        let (_app, _r) = setup(&dir);
        let db = write_live_instance(&dir);
        let st = WfDelState::new(TenantRegistry::new(), dir.join("wf-del"));
        let inst = ResolvedInstance {
            tenant: "t1".into(),
            worker_id: "w1".into(),
            class_key: UK.into(),
            class_dir: class_dir(&dir),
            instance_path: class_dir(&dir).join(HEX),
            hex_id: HEX.into(),
        };
        write_tombstone(&st, &inst).unwrap();

        let stats = reclaim_tenant("t1", &dir.join("wf-del"), &None, None);
        assert_eq!(stats.skipped_nonempty, 1, "{stats:?}");
        assert!(db.exists(), "live instance file MUST be kept");
        assert!(!tomb_path(&dir).exists(), "tombstone dropped");
    }

    #[test]
    fn reclaim_drops_tombstone_when_file_missing() {
        let dir = tmpdir("recl-miss");
        let (_app, _r) = setup(&dir);
        let st = WfDelState::new(TenantRegistry::new(), dir.join("wf-del"));
        let inst = ResolvedInstance {
            tenant: "t1".into(),
            worker_id: "w1".into(),
            class_key: UK.into(),
            class_dir: class_dir(&dir),
            instance_path: class_dir(&dir).join(HEX),
            hex_id: HEX.into(),
        };
        write_tombstone(&st, &inst).unwrap();
        let stats = reclaim_tenant("t1", &dir.join("wf-del"), &None, None);
        assert_eq!(stats.missing, 1, "{stats:?}");
        assert!(!tomb_path(&dir).exists());
    }

    /// #420: a tombstone records the class dir at delete time. After
    /// a same-cell class transfer (`move_class_dir`: w1 -> w2 under
    /// the same tenant dir) that path is gone — reclaim must not
    /// drop the tombstone as "missing" while the deleted instance
    /// file survives at the destination. The tombstone here uses
    /// the legacy shape (no `worker_id`) so pre-fix records relocate
    /// too.
    #[test]
    fn reclaim_after_class_dir_transfer_reclaims_moved_instance() {
        let dir = tmpdir("recl-xfer");
        let (_app, _r) = setup(&dir);
        write_empty_instance(&dir);
        let tp = tomb_path(&dir);
        std::fs::create_dir_all(tp.parent().unwrap()).unwrap();
        std::fs::write(
            &tp,
            serde_json::json!({
                "v": 1, "tenant": "t1", "class_key": UK,
                "hex_id": HEX, "class_dir": class_dir(&dir),
            })
            .to_string(),
        )
        .unwrap();

        let tenant_dir = dir.join("do");
        let dst = tenant_dir.join("w2").join(UK);
        let moved = crate::do_transfer::move_class_dir(&tenant_dir, "w1", UK, &dst).unwrap();
        assert_eq!(moved, crate::do_transfer::HandoffMove::Moved);
        assert!(
            dst.join(format!("{HEX}.sqlite")).exists(),
            "instance file moved to the destination worker segment"
        );

        let stats = reclaim_tenant("t1", &dir.join("wf-del"), &None, Some(&leased_uk()));
        assert_eq!(stats.reclaimed, 1, "{stats:?}");
        assert!(
            !dst.join(format!("{HEX}.sqlite")).exists(),
            "moved instance must be reclaimed at the destination"
        );
        assert!(!tp.exists(), "tombstone dropped after reclaim");
    }

    /// `#420`: a LIVE instance (same-id recreate) at the transfer
    /// destination must survive reclaim exactly as at the recorded
    /// dir — relocation must not weaken the `INSTANCE_METADATA`
    /// gate.
    #[test]
    fn reclaim_after_transfer_keeps_live_moved_instance() {
        let dir = tmpdir("recl-xfer-live");
        let (_app, _r) = setup(&dir);
        write_live_instance(&dir);
        write_tombstone_w1(&dir);
        let dst = move_class_w1_to_w2(&dir);

        let stats = reclaim_tenant("t1", &dir.join("wf-del"), &None, Some(&leased_uk()));
        assert_eq!(stats.skipped_nonempty, 1, "{stats:?}");
        assert_eq!(stats.reclaimed, 0, "{stats:?}");
        assert!(
            dst.join(format!("{HEX}.sqlite")).exists(),
            "live instance at the destination MUST be kept"
        );
        assert!(!tomb_path(&dir).exists(), "tombstone dropped");
    }

    /// `#420`: when reclaim at the destination fails (here: the
    /// moved file is not a database, so the empty-check errors),
    /// the tombstone is KEPT and retargeted to the destination —
    /// the next safe point acts there, not at the vanished w1 path.
    #[test]
    fn reclaim_after_transfer_retargets_tombstone_when_reclaim_fails() {
        let dir = tmpdir("recl-xfer-retarget");
        let (_app, _r) = setup(&dir);
        std::fs::write(
            class_dir(&dir).join(format!("{HEX}.sqlite")),
            b"not a database",
        )
        .unwrap();
        write_tombstone_w1(&dir);
        let dst = move_class_w1_to_w2(&dir);

        let stats = reclaim_tenant("t1", &dir.join("wf-del"), &None, Some(&leased_uk()));
        assert_eq!(stats.failed, 1, "{stats:?}");
        assert_eq!(stats.reclaimed, 0, "{stats:?}");
        let tp = tomb_path(&dir);
        assert!(tp.exists(), "tombstone kept after failed reclaim");
        let body: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&tp).unwrap()).unwrap();
        assert_eq!(body["class_dir"].as_str(), dst.to_str(), "{body}");
        assert_eq!(body["worker_id"].as_str(), Some("w2"), "{body}");
        assert!(
            dst.join(format!("{HEX}.sqlite")).exists(),
            "failed reclaim must not unlink"
        );
    }

    /// `#420`: two worker segments holding `<hexId>.sqlite` with the
    /// recorded dir gone is ambiguous — fail closed (keep the
    /// tombstone, touch neither copy) rather than guessing.
    #[test]
    fn reclaim_after_transfer_ambiguous_candidates_keep_tombstone() {
        let dir = tmpdir("recl-xfer-ambig");
        let (_app, _r) = setup(&dir);
        write_empty_instance(&dir);
        write_tombstone_w1(&dir);
        let dst = move_class_w1_to_w2(&dir);
        // A second segment also holding the instance file.
        let other = dir.join("do").join("w3").join(UK);
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(other.join(format!("{HEX}.sqlite")), b"x").unwrap();

        let stats = reclaim_tenant("t1", &dir.join("wf-del"), &None, Some(&leased_uk()));
        assert_eq!(stats.failed, 1, "{stats:?}");
        assert_eq!(stats.missing, 0, "{stats:?}");
        assert_eq!(stats.reclaimed, 0, "{stats:?}");
        assert!(tomb_path(&dir).exists(), "ambiguous tombstone kept");
        assert!(dst.join(format!("{HEX}.sqlite")).exists());
        assert!(other.join(format!("{HEX}.sqlite")).exists());
    }

    /// `#420`: after a transfer, an instance file gone at the
    /// destination (and everywhere else) still resolves as missing —
    /// the tombstone is dropped, never kept forever.
    #[test]
    fn reclaim_after_transfer_missing_everywhere_drops_tombstone() {
        let dir = tmpdir("recl-xfer-miss");
        let (_app, _r) = setup(&dir);
        write_empty_instance(&dir);
        write_tombstone_w1(&dir);
        let dst = move_class_w1_to_w2(&dir);
        std::fs::remove_file(dst.join(format!("{HEX}.sqlite"))).unwrap();

        let stats = reclaim_tenant("t1", &dir.join("wf-del"), &None, Some(&leased_uk()));
        assert_eq!(stats.missing, 1, "{stats:?}");
        assert_eq!(stats.failed, 0, "{stats:?}");
        assert!(!tomb_path(&dir).exists());
    }

    /// #446: a class delete removes the DO class dir (the supervisor
    /// sweep / host purge), but the class is then no longer leased,
    /// so the `leased` gate used to skip its tombstones forever and
    /// leak `<tomb_dir>/<tenant>/<key>`. With the instance file gone
    /// everywhere, the tombstone has nothing left to reclaim: it is
    /// dropped (`missing`) and the empty tombstone dirs are cleaned.
    #[test]
    fn reclaim_drops_tombstone_for_deleted_class_and_cleans_dir() {
        let dir = tmpdir("recl-deleted-class");
        let (_app, _r) = setup(&dir);
        write_empty_instance(&dir);
        write_tombstone_w1(&dir);
        // The class-delete lifecycle removes the whole DO class dir.
        std::fs::remove_dir_all(class_dir(&dir)).unwrap();

        let empty = std::collections::BTreeSet::new();
        let stats = reclaim_tenant("t1", &dir.join("wf-del"), &None, Some(&empty));
        assert_eq!(stats.missing, 1, "{stats:?}");
        assert_eq!(stats.reclaimed, 0, "{stats:?}");
        assert!(!tomb_path(&dir).exists(), "deleted-class tombstone dropped");
        assert!(
            !dir.join("wf-del").join("t1").join(UK).exists(),
            "deleted class tombstone dir must be cleaned"
        );
        assert!(
            !dir.join("wf-del").join("t1").exists(),
            "empty tenant tombstone dir must be cleaned"
        );
    }

    /// #446 guard for the fix above: an UNLEASED class whose instance
    /// file still exists locally may belong to another cell — its
    /// tombstone and file stay untouched (no unlink, no open), exactly
    /// as the W6-r3 ownership gate requires. Only the gone case drops.
    #[test]
    fn reclaim_keeps_unleased_tombstone_when_instance_file_remains() {
        let dir = tmpdir("recl-unleased-keeps");
        let (_app, _r) = setup(&dir);
        let db = write_empty_instance(&dir);
        write_tombstone_w1(&dir);

        let empty = std::collections::BTreeSet::new();
        let stats = reclaim_tenant("t1", &dir.join("wf-del"), &None, Some(&empty));
        assert_eq!(stats.reclaimed, 0, "{stats:?}");
        assert_eq!(stats.missing, 0, "{stats:?}");
        assert_eq!(stats.skipped_nonempty, 0, "{stats:?}");
        assert_eq!(stats.failed, 0, "{stats:?}");
        assert!(db.exists(), "unleased instance file must survive");
        assert!(tomb_path(&dir).exists(), "unleased tombstone must survive");
    }

    /// #446 pin (suspected resurrection): a stale restore that rolls
    /// back `deleteAll` brings `INSTANCE_METADATA` back, so the
    /// reclaim gate sees a live instance, drops the tombstone and
    /// KEEPS the file. At this gate a resurrected pre-delete db is
    /// indistinguishable from a genuine same-id recreate (both carry
    /// the marker), and keeping the file is the fail-safe choice for
    /// live data — resurrection prevention belongs to restore/WAL
    /// ordering, not to reclaim. This test pins that behavior so a
    /// future change here is deliberate.
    #[test]
    fn reclaim_after_stale_restore_resurrection_drops_tombstone_and_keeps_file() {
        let dir = tmpdir("recl-stale-restore");
        let (_app, _r) = setup(&dir);
        // Restored (rolled-back) db: INSTANCE_METADATA present again.
        let db = write_live_instance(&dir);
        write_tombstone_w1(&dir);

        let stats = reclaim_tenant("t1", &dir.join("wf-del"), &None, Some(&leased_uk()));
        assert_eq!(stats.skipped_nonempty, 1, "{stats:?}");
        assert_eq!(stats.reclaimed, 0, "{stats:?}");
        assert!(db.exists(), "resurrected file is kept by the nonempty gate");
        assert!(
            !tomb_path(&dir).exists(),
            "tombstone dropped on nonempty gate"
        );
    }

    /// #446: the purge helpers remove exactly their scope — a class
    /// dir (plus the tenant dir once its last class goes) or a whole
    /// tenant tree — and no-op on an unconfigured root.
    #[test]
    fn remove_tombstone_dirs_scoped_and_noop_on_empty_root() {
        let dir = tmpdir("446-remove-dirs");
        let other_key = "d".repeat(64);
        for k in [UK, other_key.as_str()] {
            let d = dir.join("wf-del").join("t1").join(k);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join(format!("{HEX}.json")), b"{}").unwrap();
        }
        let other_tenant = dir.join("wf-del").join("t2").join(UK);
        std::fs::create_dir_all(&other_tenant).unwrap();
        std::fs::write(other_tenant.join(format!("{HEX}.json")), b"{}").unwrap();

        remove_class_tombstones(&dir.join("wf-del"), "t1", UK);
        assert!(!dir.join("wf-del").join("t1").join(UK).exists());
        assert!(
            dir.join("wf-del").join("t1").join(&other_key).exists(),
            "sibling class untouched"
        );
        remove_class_tombstones(&dir.join("wf-del"), "t1", &other_key);
        assert!(
            !dir.join("wf-del").join("t1").exists(),
            "tenant dir removed once its last class dir goes"
        );
        assert!(other_tenant.exists(), "other tenant untouched");

        remove_tenant_tombstones(&dir.join("wf-del"), "t2");
        assert!(!dir.join("wf-del").join("t2").exists());

        // Unconfigured root and traversal-ish segments are no-ops.
        remove_tenant_tombstones(FsPath::new(""), "t1");
        remove_tenant_tombstones(&dir.join("wf-del"), "..");
        remove_class_tombstones(&dir.join("wf-del"), "t1", "../t2");
        assert!(dir.exists());
    }

    #[test]
    fn reclaim_keeps_corrupt_tombstone() {
        let dir = tmpdir("recl-corrupt");
        let (_app, _r) = setup(&dir);
        let tp = tomb_path(&dir);
        std::fs::create_dir_all(tp.parent().unwrap()).unwrap();
        std::fs::write(&tp, b"{not json").unwrap();
        let stats = reclaim_tenant("t1", &dir.join("wf-del"), &None, None);
        assert_eq!(stats.failed, 1, "{stats:?}");
        assert!(tp.exists(), "corrupt tombstone kept for next point");
    }

    /// Counter value from the rendered registry (f64 parse of the
    /// `name{...labels} v` line for the given tenant).
    fn metric_counter(name: &str, tenant: &str) -> f64 {
        let rendered = crate::metrics::registry().render();
        rendered
            .lines()
            .filter(|l| l.starts_with(name) && l.contains(&format!("tenant=\"{tenant}\"")))
            .filter_map(|l| l.rsplit(' ').next().and_then(|v| v.parse::<f64>().ok()))
            .sum()
    }

    #[tokio::test(flavor = "current_thread")]
    async fn churn_1000_deletes_no_baseline_then_one_reclaim_pass() {
        // 1003 real HTTP DELETEs → tombstones only. The delete path
        // NEVER touches the WAL layer, so `retired_total` (the call
        // count that drives `wants_baseline`) must not move at all
        // during the delete storm. ONE safe-point reclaim then calls
        // retire_db at most once per reclaimed file — and the flag is
        // a per-class bool, so N retires still collapse to ≤1
        // baseline emission per class per snapshot.
        let dir = tmpdir("recl-churn");
        let (app, _r) = setup(&dir);
        let class = class_dir(&dir);
        let mut live: Vec<String> = Vec::new();
        for i in 0..3u32 {
            let hex = format!("{:064x}", i + 1);
            let p = class.join(format!("{hex}.sqlite"));
            let conn = rusqlite::Connection::open(&p).unwrap();
            conn.execute(
                "CREATE TABLE _cf_KV (key TEXT PRIMARY KEY, value BLOB) WITHOUT ROWID",
                [],
            )
            .unwrap();
            live.push(hex);
        }
        let before = metric_counter("of_host_do_wal_retired_total", "t1");
        for i in 0..1003u32 {
            let hex = if i < 3 {
                live[i as usize].clone()
            } else {
                format!("{:064x}", i + 100)
            };
            let res = app
                .clone()
                .oneshot(req(
                    "DELETE",
                    &format!("/core/workflow-storage/{UK}/{hex}?defer=1"),
                ))
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::NO_CONTENT);
        }
        assert_eq!(tomb_count(&dir.join("wf-del"), "t1"), 1003);
        assert_eq!(
            metric_counter("of_host_do_wal_retired_total", "t1"),
            before,
            "delete storm must not touch the WAL layer at all"
        );
        // Reclaim is capped at MAX_RECLAIM_PER_PASS per pass — loop
        // passes like successive safe points do; bounded count of
        // passes MUST fully drain.
        let mut reclaimed = 0u32;
        let mut missing = 0u32;
        for pass in 0..8 {
            let stats = reclaim_tenant("t1", &dir.join("wf-del"), &None, None);
            reclaimed += stats.reclaimed;
            missing += stats.missing;
            assert_eq!(stats.failed, 0, "{stats:?}");
            if tomb_count(&dir.join("wf-del"), "t1") == 0 {
                break;
            }
            assert!(pass < 7, "tombstones must drain in bounded passes");
        }
        assert_eq!(reclaimed, 3);
        assert_eq!(missing, 1000);
        assert_eq!(tomb_count(&dir.join("wf-del"), "t1"), 0);
        for hex in &live {
            assert!(!class.join(format!("{hex}.sqlite")).exists());
        }
    }
}
