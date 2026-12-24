//! P3c-2: epoch-fenced DO snapshot upload / verified restore /
//! lifecycle cleanup over the shared object store (§6.4).
//!
//! Object layout (all under the class's own `do/{uniqueKey}/` prefix —
//! cleanup can never reach another class or tenant):
//!   `do/{uniqueKey}/placement`                    placement record (CAS)
//!   `do/{uniqueKey}/{epoch}/snap-{seq}.json`      snapshot manifest
//!   `do/{uniqueKey}/{epoch}/snap-{seq}/files/…`   snapshot payload
//!
//! Fencing rule: a snapshot is only referenced by `commit_snapshot`
//! while the placement manifest still records the uploading epoch —
//! objects uploaded under a fenced epoch are unreachable orphans
//! (the post-commit snapshot GC in `do_placement_store` reclaims
//! them on the next successful commit, issue #421; a stale uploader
//! can never resurrect them through the manifest).
//!
//! Consistency: `of_sql::do_snap::snapshot_dir` copies each
//! `*.sqlite` through the rusqlite ONLINE BACKUP API — WAL-safe
//! cross-process copies while workerd writes (SQLite page-lock
//! semantics; if a future workerd pinned `locking_mode=EXCLUSIVE`
//! the backup/open simply fails → observable error, never a torn
//! copy). Non-sqlite files are byte copies with sha256.

use crate::do_placement::{PlacementEpoch, PlacementError, PlacementScope};
use crate::do_placement_store::{snap_file_key, snap_manifest_key, SnapRef};
use of_objstore::ObjectStore;
use of_sql::do_snap::{self, SnapError, SnapshotMeta};
use std::path::{Path, PathBuf};
use std::sync::Arc;

mod local_check;
mod pre_deploy;
use local_check::classify_local;
#[cfg(test)]
pub(crate) use local_check::local_restore_state;
pub(crate) use local_check::spawn_recheck as spawn_integrity_recheck;
pub use pre_deploy::{restore_snapshot_forced, upload_snapshot_pre_deploy};

#[derive(Debug)]
pub enum DoSnapOp {
    Io(std::io::Error),
    Store(String),
    Snap(SnapError),
    Fenced,
    Corrupt(String),
    /// The staged copy of the local databases failed its check, so the
    /// snapshot was not committed and the committed ones stay in place.
    Damaged(String),
    /// A stale-provenance hint collides with local data that cannot be
    /// proven stale. Neither serving nor replacing is provably safe.
    AmbiguousLocal(String),
    /// The caller's restore deadline passed before the download
    /// finished. The stage is discarded and the local dir is
    /// untouched (the deadline is checked before `pre_place` and
    /// before any placement), so the caller can retry cleanly.
    Timeout,
}

impl std::fmt::Display for DoSnapOp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "io: {e}"),
            Self::Store(e) => write!(f, "store: {e}"),
            Self::Snap(e) => write!(f, "snap: {e}"),
            Self::Fenced => write!(f, "placement fenced"),
            Self::Corrupt(e) => write!(f, "corrupt: {e}"),
            Self::Damaged(e) => write!(f, "local database damaged, snapshot not committed: {e}"),
            Self::AmbiguousLocal(e) => write!(f, "ambiguous local data: {e}"),
            Self::Timeout => write!(f, "restore deadline exceeded"),
        }
    }
}
impl std::error::Error for DoSnapOp {}

fn serr(e: of_objstore::StoreError) -> DoSnapOp {
    DoSnapOp::Store(e.to_string())
}

/// Snapshot `class_dir` and commit it to the placement manifest under
/// `epoch`/`seq` (CAS-checked: a fenced epoch can never commit).
/// Returns the committed ref. Caller holds the lease.
/// The staging copy under `tmp_root` is removed after EVERY attempt,
/// success or failure.
pub fn upload_snapshot(
    store: &Arc<dyn ObjectStore>,
    placement: &crate::do_placement_store::ManifestDoPlacement,
    scope: &PlacementScope,
    epoch: PlacementEpoch,
    seq: u64,
    tmp_root: &Path,
    kind: crate::do_placement_store::SnapKind,
    // WAL1-r3 P0-B: invoked right after the image is durably taken
    // (the backup's read txn has closed inside `snapshot_dir`) and
    // BEFORE objects upload / placement commits — the WAL tailer
    // records its {B,E} anchor here so E provably ≥ the image's
    // mxFrame. `None` for snapshots that adopt no chain (Final).
    // `Send + Sync` so callers may run the whole upload on a
    // blocking thread (issue #422 periodic snapshots).
    image_hook: Option<&(dyn Fn() + Send + Sync)>,
) -> Result<SnapRef, DoSnapOp> {
    // Process-unique suffix: uploads may run concurrently now
    // (off-actor periodic flights vs. departing/manual snapshots)
    // and two attempts for one class in the same millisecond
    // share a `seq` — their staging dirs must not collide.
    static STAGE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let stage_n = STAGE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let stage = tmp_root.join(format!("snap-{}-{seq}-{stage_n}", scope.class_key));
    let _ = std::fs::remove_dir_all(&stage);
    let res = upload_staged(
        store, placement, scope, epoch, seq, &stage, kind, image_hook,
    );
    // The stage is a full scratch copy of the class — it must never
    // outlive the attempt, success OR failure. `seq = now_ms` mints a
    // fresh name per attempt, so removing it only on success leaks one
    // more copy per failed upload: fastest exactly when the disk is
    // already filling up.
    let _ = std::fs::remove_dir_all(&stage);
    res
}

#[allow(clippy::too_many_arguments)]
fn upload_staged(
    store: &Arc<dyn ObjectStore>,
    placement: &crate::do_placement_store::ManifestDoPlacement,
    scope: &PlacementScope,
    epoch: PlacementEpoch,
    seq: u64,
    stage: &Path,
    kind: crate::do_placement_store::SnapKind,
    image_hook: Option<&(dyn Fn() + Send + Sync)>,
) -> Result<SnapRef, DoSnapOp> {
    let meta =
        do_snap::snapshot_dir(&scope.class_dir, stage, epoch.0, seq).map_err(DoSnapOp::Snap)?;
    if let Some(h) = image_hook {
        h();
    }
    crate::do_snapshot_check::check_before_commit(scope, seq, &meta, stage, kind)?;
    // Upload payload objects first, manifest LAST — a manifest is
    // only valid once every listed object exists.
    upload_staged_files(store, &scope.class_key, epoch.0, seq, &meta, stage)?;
    let mkey = snap_manifest_key(&scope.class_key, epoch.0, seq);
    let mbody = serde_json::to_vec(&meta)
        .map_err(|e| DoSnapOp::Io(std::io::Error::new(std::io::ErrorKind::Other, e)))?;
    of_objstore::block_on_store(store.put(&mkey, &mbody)).map_err(serr)?;
    let bytes: u64 = meta.files.iter().map(|f| f.size).sum();
    let snap = SnapRef {
        manifest_key: mkey,
        epoch: epoch.0,
        seq,
        files: meta.files.len() as u32,
        bytes,
        at_ms: meta.created_ms,
        kind,
    };
    placement
        .commit_snapshot(scope, epoch, snap.clone())
        .map_err(|e| match e {
            PlacementError::Fenced { .. } => DoSnapOp::Fenced,
            _ => DoSnapOp::Store(e.to_string()),
        })?;
    Ok(snap)
}

/// Upload the payload files listed in `meta` from their staged copies
/// under `stage`, manifest excluded. Each file is streamed straight from
/// disk into the store (`put_file`), never read whole: the snapshot caps
/// allow a single file at the per-file bound, and buffering that in the
/// host process just to upload it is a resource-exhaustion vector
/// (issue #681). The staged copy is a private, freshly written directory,
/// so an uploaded length that differs from the manifest means local
/// corruption rather than a concurrent writer.
pub(crate) fn upload_staged_files(
    store: &Arc<dyn ObjectStore>,
    class_key: &str,
    epoch: u64,
    seq: u64,
    meta: &SnapshotMeta,
    stage: &Path,
) -> Result<(), DoSnapOp> {
    for f in &meta.files {
        let src = stage.join(&f.path);
        let key = snap_file_key(class_key, epoch, seq, &f.path);
        let out = of_objstore::block_on_store(store.put_file(&key, &src, false)).map_err(serr)?;
        if out.len != f.size {
            return Err(DoSnapOp::Corrupt(format!(
                "staged {} is {} bytes, manifest says {}",
                f.path, out.len, f.size
            )));
        }
    }
    Ok(())
}

/// Restore the manifest-referenced snapshot into `class_dir` — ONLY
/// when the local dir is missing, empty, or provably damaged. A
/// healthy local dir is at-least-as-fresh as the last snapshot: it
/// was written under a held lease, so overwriting it would LOSE
/// every post-snapshot commit — fail closed instead of clobbering.
///
/// When the local dir is non-empty, [`classify_local`] classifies
/// it against the snapshot meta before any replacement:
///
/// - **Live** — files outside the manifest (a `-wal` holding frames,
///   objects created after the snapshot, unenumerable dir) → local
///   wins when provenance is not suspicious. A `-shm` or a `-wal`
///   holding no complete frame beside a manifest database carries no
///   data and is not evidence either way.
/// - **Intact** — byte-identical to the snapshot → nothing to do when
///   provenance is not suspicious.
/// - **Newer** — same file set, but at least one database differs
///   from the snapshot and passes `PRAGMA integrity_check` (and none
///   is damaged). This is the normal state of a dir whose writer
///   closed cleanly after the snapshot — SQLite checkpoints and
///   deletes `-wal`/`-shm` on close — so it is NOT corruption:
///   local wins when provenance is not suspicious.
/// - **Corrupt** — a manifest file is missing (except a retired
///   database whose sidecars are gone too), a database is truncated
///   to zero bytes, or a database fails the integrity check (a
///   power-loss ghost) → restore.
///
///   A manifest database that is missing together with all of its
///   `-wal`/`-shm` sidecars is a retired workflow instance: the
///   safe-point reclaim unlinks exactly that file set, so the local
///   dir is newer, not damaged. A missing database with a sidecar
///   left behind is a partial unlink and stays Corrupt.
///
/// A sha256 mismatch alone is never evidence of damage.
///
/// Stages into `<class_dir>.restore-tmp`, verifies sha256 + size +
/// `PRAGMA integrity_check`, then atomically places it. The stage is
/// removed after every attempt. Any failure before the backup rename
/// leaves existing local data untouched. A replaced dir is kept as a
/// rotated `<uniqueKey>.replaced-bak.<epoch>-<ms>` generation for
/// operator recovery (newest two generations, with older generations
/// pruned above a 2 GiB total-backup safety cap).
/// `allow_replace` is only a stale-provenance HINT (used by the
/// supervisor when the dir's recorded lease-epoch is older than the
/// snapshot's epoch, or older than the placement record's last
/// writer epoch — lineage X->Y->X, where the snapshot epoch alone
/// equals the returning dir's stamp while a later writer Y, who
/// never committed a snapshot, owns the newest commits; see the
/// switch pipeline). It never bypasses classification: Corrupt and
/// byte-identical Intact dirs may be replaced, but Live/Newer data is
/// ambiguous — the marker may itself be stale because an earlier
/// marker write failed — so restore returns [`DoSnapOp::AmbiguousLocal`]
/// without touching the dir. Neither serving nor destroying that data
/// is provably safe without operator intervention.
/// MIG-17-r3 (B1a): `pre_place` is invoked ONCE, only when the
/// local dir will actually be replaced (missing/corrupt/stale-epoch
/// paths) — never on the Intact/Live/Newer early return. Callers use
/// it to arm the `wal-replay-pending` marker so it exists ONLY beside
/// restore products; a transient manifest failure or a crash before
/// this point can never leave one bound to a live dir.
pub fn restore_snapshot(
    store: &Arc<dyn ObjectStore>,
    snap: &SnapRef,
    scope: &PlacementScope,
    allow_replace: bool,
    pre_place: Option<&dyn Fn() -> std::io::Result<()>>,
) -> Result<bool, DoSnapOp> {
    restore_snapshot_with_deadline(store, snap, scope, allow_replace, false, pre_place, None)
}

/// Result of a snapshot restore attempt. `restored` matches the bool
/// the public wrapper returns: whether this attempt replaced or placed
/// the local dir from the snapshot. `unfinished_integrity` lists local
/// databases kept on `quick_check` alone (the dir was kept unchanged);
/// the caller schedules the full check after launch (#1355).
#[derive(Debug, Default)]
pub(crate) struct RestoreOutcome {
    pub(crate) restored: bool,
    pub(crate) unfinished_integrity: Vec<String>,
}

/// [`restore_snapshot`] with a total deadline for the download
/// stage: checked between files and again before verify/place, so
/// a store degraded to a slow trickle aborts the restore at the
/// deadline instead of pinning the caller (the switch pipeline's
/// actor turn) indefinitely. Aborting is safe at every check
/// point: the stage is discarded and `pre_place` has not run, so
/// the local dir is untouched for the retry. A single in-flight
/// `get_to_file` call cannot be interrupted — the deadline bounds
/// the total across files, plus at most one file's transfer.
///
/// `clean_handoff` (#1298/#1330): the caller proved that the previous
/// generation wrote this dir, exited cleanly, and had no intervening
/// writer (in-memory carry, or the durable restart proof). The dir is
/// then kept on constant-time checks per database; if one fails, it is
/// classified by content as usual.
pub fn restore_snapshot_with_deadline(
    store: &Arc<dyn ObjectStore>,
    snap: &SnapRef,
    scope: &PlacementScope,
    allow_replace: bool,
    clean_handoff: bool,
    pre_place: Option<&dyn Fn() -> std::io::Result<()>>,
    deadline: Option<std::time::Instant>,
) -> Result<bool, DoSnapOp> {
    restore_snapshot_with_deadline_reporting(
        store,
        snap,
        scope,
        allow_replace,
        clean_handoff,
        pre_place,
        deadline,
    )
    .map(|o| o.restored)
}

pub(crate) fn restore_snapshot_with_deadline_reporting(
    store: &Arc<dyn ObjectStore>,
    snap: &SnapRef,
    scope: &PlacementScope,
    allow_replace: bool,
    clean_handoff: bool,
    pre_place: Option<&dyn Fn() -> std::io::Result<()>>,
    deadline: Option<std::time::Instant>,
) -> Result<RestoreOutcome, DoSnapOp> {
    let local_nonempty = scope.class_dir.exists()
        && std::fs::read_dir(&scope.class_dir)
            .map(|mut d| d.next().is_some())
            .unwrap_or(true);
    // 1. manifest object → SnapshotMeta (schema + caps enforced).
    let obj = of_objstore::block_on_store(store.get(&snap.manifest_key))
        .map_err(serr)?
        .ok_or_else(|| DoSnapOp::Corrupt("manifest object missing".into()))?;
    let meta: SnapshotMeta = serde_json::from_slice(&obj.body)
        .map_err(|e| DoSnapOp::Corrupt(format!("manifest parse: {e}")))?;
    if meta.epoch != snap.epoch || meta.seq != snap.seq {
        return Err(DoSnapOp::Corrupt("manifest epoch/seq mismatch".into()));
    }
    // Enforce the declared caps BEFORE any payload download: a forged
    // manifest must not make restore stage more than the bounds.
    do_snap::validate_snapshot_meta(&meta).map_err(DoSnapOp::Snap)?;
    if local_nonempty && clean_handoff && !allow_replace {
        if local_check::plausible_without_scan(&scope.class_dir, &meta) {
            crate::metrics::registry().inc(
                "of_host_do_restore_scan_skipped_total",
                &[("tenant", &scope.tenant)],
                1.0,
            );
            return Ok(RestoreOutcome::default());
        }
        tracing::warn!(
            tenant = %scope.tenant,
            class_key = %scope.class_key,
            "do local dir failed the quick check after a clean switch; verifying its content"
        );
    }
    if local_nonempty {
        let (state, unfinished) = classify_local(&scope.class_dir, &meta);
        local_check::note_unfinished(scope, &unfinished);
        match state {
            LocalDirState::Intact => {
                if !allow_replace {
                    return Ok(RestoreOutcome::default()); // already the snapshot product — nothing to restore
                }
                // Byte-identical replacement is harmless and preserves the
                // restore-product/replay contract for a genuinely stale dir.
            }
            LocalDirState::Live => {
                if !allow_replace {
                    return Ok(RestoreOutcome::default()); // local data wins — nothing to restore
                }
                tracing::error!(
                    tenant = %scope.tenant,
                    class_key = %scope.class_key,
                    snapshot_epoch = meta.epoch,
                    snapshot_seq = meta.seq,
                    "stale lease-epoch marker collides with live local state; refusing to serve or replace"
                );
                return Err(DoSnapOp::AmbiguousLocal(
                    "stale lease-epoch marker but local dir contains live state outside the snapshot"
                        .into(),
                ));
            }
            LocalDirState::Newer(changed) => {
                if !allow_replace {
                    crate::metrics::registry().inc(
                        "of_host_do_restore_local_newer_total",
                        &[("tenant", &scope.tenant)],
                        1.0,
                    );
                    tracing::info!(
                        tenant = %scope.tenant,
                        class_key = %scope.class_key,
                        snapshot_epoch = meta.epoch,
                        snapshot_seq = meta.seq,
                        changed = %changed.join(","),
                        "do local dir is newer than the committed snapshot; keeping local data"
                    );
                    return Ok(RestoreOutcome {
                        restored: false,
                        unfinished_integrity: unfinished,
                    });
                }
                // A stale epoch marker is only a hint about provenance,
                // never proof that the bytes on disk are the stale copy.
                // When the hint collides with healthy divergent data,
                // neither serving (it may really be stale) nor replacing
                // (it may be newer data whose marker write failed) is safe.
                tracing::error!(
                    tenant = %scope.tenant,
                    class_key = %scope.class_key,
                    snapshot_epoch = meta.epoch,
                    snapshot_seq = meta.seq,
                    changed = %changed.join(","),
                    "stale lease-epoch marker collides with healthy divergent local data; refusing to serve or replace"
                );
                return Err(DoSnapOp::AmbiguousLocal(format!(
                    "stale lease-epoch marker but local dir has healthy post-snapshot content: {}",
                    changed.join(",")
                )));
            }
            LocalDirState::Corrupt(detail) => {
                crate::metrics::registry().inc(
                    "of_host_do_restore_local_corrupt_total",
                    &[("tenant", &scope.tenant)],
                    1.0,
                );
                tracing::warn!(
                    tenant = %scope.tenant,
                    class_key = %scope.class_key,
                    detail = %detail,
                    "do local dir is damaged; restoring from snapshot (old dir kept as a rotated .replaced-bak generation)"
                );
                // fall through: take the same stage ->
                // verify -> backup-rename -> place atomic swap-in path as allow_replace.
            }
        }
    }
    // 2. stage files: download → verify → atomic place.
    let stage = scope
        .class_dir
        .with_extension(crate::do_placement::RESTORE_STAGE_SUFFIX.trim_start_matches('.'));
    let _ = std::fs::remove_dir_all(&stage);
    std::fs::create_dir_all(&stage).map_err(DoSnapOp::Io)?;
    let res = stage_and_place(
        store,
        snap,
        scope,
        &meta,
        &stage,
        local_nonempty,
        pre_place,
        deadline,
    );
    // The stage is a scratch copy — `place_verified` copies out of it
    // — so it never outlives the attempt, success or failure.
    let _ = std::fs::remove_dir_all(&stage);
    res.map(|restored| RestoreOutcome {
        restored,
        unfinished_integrity: Vec::new(),
    })
}

/// Backup rotation policy per class. Count is the primary bound; the
/// byte cap is a safety valve for pathological classes. The newest
/// generation is never deleted by the byte cap: deleting the only
/// evidence of the dir just swapped out would defeat the backup.
const REPLACED_BAK_KEEP: usize = 2;
const REPLACED_BAK_MAX_TOTAL_BYTES: u64 = 2 * (1 << 30);

fn unix_ms_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// `<uniqueKey>.replaced-bak.<epoch>-<ms>` beside the class dir. Two
/// replaces in the same millisecond must still produce two names, so a
/// collision advances the label deterministically until it is unique.
fn fresh_replaced_backup_path(scope: &PlacementScope, epoch: u64) -> PathBuf {
    let parent = scope.class_dir.parent().unwrap_or(&scope.class_dir);
    // The millisecond label is the generation ordering. Keep it
    // monotonic across clock regression so a later replace never sorts
    // before the evidence of an earlier one.
    let highest_ms = scan_replaced_backups(scope)
        .iter()
        .map(|(_, (_, ms))| *ms)
        .max()
        .map(|ms| ms.saturating_add(1))
        .unwrap_or(0);
    let base_ms = unix_ms_now().max(highest_ms);
    let mut bump = 0u64;
    loop {
        let ms = base_ms.saturating_add(bump);
        let path = parent.join(format!(
            "{}{}.{}-{}",
            scope.class_key,
            crate::do_placement::REPLACED_BAK_SUFFIX,
            epoch,
            ms
        ));
        if !path.exists() {
            return path;
        }
        bump = bump.saturating_add(1);
    }
}

/// Parsed generation label for a backup name. The pre-rotation legacy
/// `<key>.replaced-bak` shape is accepted as the oldest generation so
/// upgrade cleanup cannot strand it. Malformed generation labels are
/// not rotated here; they still map back to the class for retention
/// and tombstone sweeps through `lease_entry_class_key`.
fn replaced_backup_generation(name: &str, class_key: &str) -> Option<(u64, u64)> {
    let legacy = format!("{class_key}{}", crate::do_placement::REPLACED_BAK_SUFFIX);
    if name == legacy {
        return Some((0, 0));
    }
    let generation = name.strip_prefix(&format!("{legacy}."))?;
    let (epoch, ms) = generation.split_once('-')?;
    if epoch.is_empty()
        || ms.is_empty()
        || !epoch.bytes().all(|b| b.is_ascii_digit())
        || !ms.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    Some((epoch.parse().ok()?, ms.parse().ok()?))
}

fn scan_replaced_backups(scope: &PlacementScope) -> Vec<(PathBuf, (u64, u64))> {
    let parent = scope.class_dir.parent().unwrap_or(&scope.class_dir);
    let Ok(entries) = std::fs::read_dir(parent) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            continue;
        }
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if let Some(generation) = replaced_backup_generation(name, &scope.class_key) {
            out.push((entry.path(), generation));
        }
    }
    out.sort_by_key(|(_, (epoch, ms))| (*ms, *epoch));
    out
}

fn tree_size(path: &Path) -> std::io::Result<u64> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_dir() {
        return Ok(meta.len());
    }
    let mut total = 0u64;
    for entry in std::fs::read_dir(path)? {
        total = total.saturating_add(tree_size(&entry?.path())?);
    }
    Ok(total)
}

fn remove_replaced_backup(scope: &PlacementScope, path: &Path) -> bool {
    match std::fs::remove_dir_all(path) {
        Ok(()) => {
            tracing::info!(
                tenant = %scope.tenant,
                class_key = %scope.class_key,
                backup = %path.display(),
                "do replaced-backup rotation removed an old generation"
            );
            true
        }
        Err(e) => {
            crate::metrics::registry().inc(
                "of_host_do_replaced_backup_prune_failures_total",
                &[],
                1.0,
            );
            tracing::warn!(
                tenant = %scope.tenant,
                class_key = %scope.class_key,
                backup = %path.display(),
                %e,
                "do replaced-backup rotation could not remove an old generation"
            );
            false
        }
    }
}

/// Rotate backup generations after a successful install. `protect` is
/// the generation just created and is never removed here. Removal is
/// deliberately best-effort: the replacement is already serving the
/// correct bytes, and a cleanup failure must not fail the launch.
fn prune_replaced_backups(
    scope: &PlacementScope,
    protect: &Path,
    keep: usize,
    max_total_bytes: u64,
) {
    // Per-entry failures (a generation that became undeletable, an
    // unreadable tree) must not abandon the whole rotation: every
    // other generation is still attempted, and the loop stops only
    // when no removable non-protected generation remains. Failed
    // paths are remembered for this pass so the oldest-first scan
    // cannot spin on the same entry.
    let mut failed: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();
    let mut entries = scan_replaced_backups(scope);
    while entries.len() > keep {
        let Some(pos) = entries
            .iter()
            .position(|(path, _)| path != protect && !failed.contains(path))
        else {
            break;
        };
        let (path, _) = entries[pos].clone();
        if !remove_replaced_backup(scope, &path) {
            failed.insert(path);
            continue;
        }
        entries.remove(pos);
    }

    // Entries whose size cannot be read are skipped for the byte
    // cap (logged + counted) instead of aborting it: the cap is
    // judged over the readable generations, and the unreadable one
    // is retried on the next rotation.
    let mut sized = Vec::with_capacity(entries.len());
    for (path, generation) in entries {
        match tree_size(&path) {
            Ok(size) => sized.push((path, generation, size)),
            Err(e) => {
                crate::metrics::registry().inc(
                    "of_host_do_replaced_backup_prune_failures_total",
                    &[],
                    1.0,
                );
                tracing::warn!(
                    tenant = %scope.tenant,
                    class_key = %scope.class_key,
                    backup = %path.display(),
                    %e,
                    "do replaced-backup size cap skipped: backup size unreadable"
                );
            }
        }
    }
    let mut total: u64 = sized
        .iter()
        .fold(0u64, |acc, (_, _, size)| acc.saturating_add(*size));
    while sized.len() > 1 && total > max_total_bytes {
        let Some(pos) = sized
            .iter()
            .position(|(path, _, _)| path != protect && !failed.contains(path))
        else {
            break;
        };
        let (path, _, size) = sized[pos].clone();
        if !remove_replaced_backup(scope, &path) {
            failed.insert(path);
            continue;
        }
        sized.remove(pos);
        total = total.saturating_sub(size);
    }
}

fn check_restore_deadline(deadline: Option<std::time::Instant>) -> Result<(), DoSnapOp> {
    if deadline.is_some_and(|d| std::time::Instant::now() >= d) {
        crate::metrics::registry().inc("of_host_do_restore_deadline_total", &[], 1.0);
        return Err(DoSnapOp::Timeout);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn stage_and_place(
    store: &Arc<dyn ObjectStore>,
    snap: &SnapRef,
    scope: &PlacementScope,
    meta: &SnapshotMeta,
    stage: &Path,
    local_nonempty: bool,
    pre_place: Option<&dyn Fn() -> std::io::Result<()>>,
    deadline: Option<std::time::Instant>,
) -> Result<bool, DoSnapOp> {
    for f in &meta.files {
        // Total deadline across the whole download, checked
        // between files: a slow-trickle store must not pin the
        // caller past its restore budget file after file.
        check_restore_deadline(deadline)?;
        if !of_sql::do_snap::valid_relpath_pub(&f.path) {
            return Err(DoSnapOp::Corrupt(format!("unsafe path {}", f.path)));
        }
        let key = snap_file_key(&scope.class_key, snap.epoch, snap.seq, &f.path);
        let dst = stage.join(&f.path);
        if let Some(p) = dst.parent() {
            std::fs::create_dir_all(p).map_err(DoSnapOp::Io)?;
        }
        // Stream straight to the stage file: the previous whole-object
        // read buffered up to the per-file cap in the host process.
        let got = of_objstore::block_on_store(store.get_to_file(&key, &dst))
            .map_err(serr)?
            .ok_or_else(|| DoSnapOp::Corrupt(format!("missing object {key}")))?;
        if got.len != f.size {
            return Err(DoSnapOp::Corrupt(format!(
                "object {key} size {} != manifest size {}",
                got.len, f.size
            )));
        }
    }
    // Final check before verify/place (and therefore before
    // `pre_place`): an overrun here still leaves the local dir
    // untouched for the retry.
    check_restore_deadline(deadline)?;
    do_snap::verify_snapshot_files(meta, stage).map_err(DoSnapOp::Snap)?;
    // 3. atomic install: place_verified copies stage → class_dir.
    //    Replacing keeps the old dir until the verified one lands —
    //    a post-verify failure restores the backup, never an empty
    //    hole. `pre_place` arms durable state (the replay-pending
    //    marker) that must exist BEFORE the dir becomes a restore
    //    product — its failure aborts the whole restore (typed,
    //    retryable), so a marker is never missing beside a placed dir.
    if let Some(h) = pre_place {
        h().map_err(DoSnapOp::Io)?;
    }
    if local_nonempty {
        // The swapped-out dir is the only copy of whatever it held —
        // keep it as a generation-suffixed backup so a second replace
        // cannot delete the evidence of the first one. Rotation is
        // best-effort and runs only after the verified replacement is
        // in place; a pruning failure must never turn a successful
        // restore into a launch failure.
        let backup = fresh_replaced_backup_path(scope, snap.epoch);
        std::fs::rename(&scope.class_dir, &backup).map_err(DoSnapOp::Io)?;
        if let Err(e) = do_snap::place_verified(stage, &scope.class_dir) {
            let _ = std::fs::remove_dir_all(&scope.class_dir);
            let _ = std::fs::rename(&backup, &scope.class_dir);
            return Err(DoSnapOp::Snap(e));
        }
        prune_replaced_backups(
            scope,
            &backup,
            REPLACED_BAK_KEEP,
            REPLACED_BAK_MAX_TOTAL_BYTES,
        );
        tracing::warn!(
            tenant = %scope.tenant,
            class_key = %scope.class_key,
            backup = %backup.display(),
            "do local dir replaced by snapshot; previous dir kept"
        );
    } else {
        do_snap::place_verified(stage, &scope.class_dir).map_err(DoSnapOp::Snap)?;
    }
    Ok(true)
}

/// Determination of a local directory relative to a snapshot.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum LocalDirState {
    /// Byte-identical to the snapshot (a past restore product) — pass.
    Intact,
    /// Contains files outside the snapshot manifest (-wal/-shm/new
    /// objects/symlink/enumeration failure) or cannot be judged —
    /// a live directory, local-wins, never overwritten.
    Live,
    /// Locally newer than the snapshot: a listed database holds healthy
    /// content that differs (post-snapshot commits from a writer that
    /// closed cleanly), or a listed database was deleted together with
    /// all of its sidecars (a retired workflow instance). Local-wins.
    Newer(Vec<String>),
    /// Provably damaged (missing file / zero-length database /
    /// integrity failure) — restore.
    Corrupt(String),
}

/// A database file is legitimately deleted by the workflow reclaim,
/// which unlinks `<hex>.sqlite{,-shm,-wal}` as one unit. A DB that is
/// gone while a sidecar remains is a partial unlink — still damage.
fn has_sqlite_sidecar(dir: &Path, rel: &str) -> bool {
    ["-wal", "-shm"]
        .iter()
        .any(|suffix| std::fs::symlink_metadata(dir.join(format!("{rel}{suffix}"))).is_ok())
}

fn sqlite_sidecar_base(rel: &str) -> Option<&str> {
    rel.strip_suffix("-wal")
        .or_else(|| rel.strip_suffix("-shm"))
}

/// Collect the relative paths (`/`-separated) of all non-directory entries under a directory -- symlink,
/// socket, fifo all count as "files" (not in the meta manifest -> live).
/// A `-shm`, or a `-wal` holding no complete frame, next to a
/// manifest database carries no data: any connection — the snapshot
/// uploader, our own `integrity_check` — materializes them, and a
/// clean close leaves them empty. Same evidence rule as
/// [`has_live_wal_frames`]. Anything else outside the manifest
/// (frames in `-wal`, a new object) is live data.
fn is_inert_sidecar(dir: &Path, rel: &str, meta_paths: &std::collections::HashSet<&str>) -> bool {
    let base = if let Some(b) = rel.strip_suffix("-shm") {
        b
    } else if let Some(b) = rel.strip_suffix("-wal") {
        b
    } else {
        return false;
    };
    meta_paths.contains(base) && is_inert_sidecar_file(dir, rel)
}

/// Manifest-free inert-sidecar test shared with the transfer
/// handoff's emptiness probe ([`crate::do_transfer::dir_nonempty`]):
/// a regular `-shm` file (a transient WAL index any connection
/// materializes — carries no committed frames by itself) or a
/// `-wal` whose file content proves it holds no complete frame
/// (header-only, truncated, or a torn first frame). The snapshot
/// caller additionally gates on the base file being a manifest
/// member ([`is_inert_sidecar`]); the handoff has no manifest, so
/// a lone remnant sidecar is simply not data.
pub(crate) fn is_inert_sidecar_file(dir: &Path, rel: &str) -> bool {
    let wal = if rel.ends_with("-shm") {
        false
    } else if rel.ends_with("-wal") {
        true
    } else {
        return false;
    };
    let p = dir.join(rel);
    match std::fs::symlink_metadata(&p) {
        Ok(m) if m.is_file() => {
            // An unreadable `-wal` is NOT inert: the caller must
            // treat a dir holding one as populated/live (fail closed).
            !wal || matches!(probe_wal_frames(&p), Ok(WalFrames::Inert))
        }
        _ => false,
    }
}

fn collect_local_files(root: &Path, dir: &Path, out: &mut Vec<String>) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            collect_local_files(root, &path, out)?;
        } else {
            let rel = path
                .strip_prefix(root)
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "relpath strip"))?
                .to_string_lossy()
                .replace('\\', "/");
            out.push(rel);
        }
    }
    Ok(())
}

/// Sibling marker recording which lease epoch wrote this class dir —
/// `<uniqueKey>.lease-epoch` next to the dir (kept OUT of it so a
/// snapshot never carries another epoch's marker).
pub fn sibling_epoch_file(scope: &PlacementScope) -> std::path::PathBuf {
    scope
        .class_dir
        .parent()
        .unwrap_or(&scope.class_dir)
        .join(format!(
            "{}{}",
            scope.class_key,
            crate::do_placement::LEASE_EPOCH_SUFFIX
        ))
}

/// Epoch recorded beside `class_dir`; `None` = pre-P3c-2 dir or
/// absent marker (treated as "unknown provenance" by callers).
pub fn local_dir_epoch(scope: &PlacementScope) -> Option<u64> {
    let s = std::fs::read_to_string(sibling_epoch_file(scope)).ok()?;
    serde_json::from_str::<serde_json::Value>(&s)
        .ok()?
        .get("epoch")?
        .as_u64()
}

/// Persist the acquiring epoch beside `class_dir` (tmp -> fsync ->
/// rename -> fsync directory; RV-R31 #4 -- the marker is the startup
/// trust-decision credential and must be durable). A write failure is
/// returned to the caller, which must fail the launch closed: a stale
/// marker is indistinguishable from stale data provenance on the next
/// switch, and both serving and replacing become unsafe.
///
/// Callers must also write it as soon as the dir becomes a restore
/// product — BEFORE the WAL tail replay mutates it. A marker that is
/// only written at the end of the restore+replay unit leaves a stale
/// (E-1) marker beside an already-replayed, newer-than-snapshot dir
/// when that write fails: the next attempt then classifies the dir
/// `AmbiguousLocal` and the class can never launch again.
pub fn mark_local_dir_epoch(scope: &PlacementScope, epoch: u64) -> std::io::Result<()> {
    let p = sibling_epoch_file(scope);
    #[cfg(test)]
    if epoch_marker_faults::is_blocked(&p) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "injected lease-epoch marker write failure",
        ));
    }
    if let Some(parent) = p.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let body = format!("{{\"epoch\":{epoch}}}");
    of_securefs::atomic_write(&p, body.as_bytes(), 0o600)
}

/// Test seam (cfg-gated — no production surface): block the durable
/// lease-epoch marker write for one class dir, so a test can leave the
/// exact post-restore shape of a marker write that failed after the dir
/// was already placed. Keyed by marker path, so concurrently running
/// tests in the same process never see each other's block.
#[cfg(test)]
pub(crate) mod epoch_marker_faults {
    use std::collections::HashSet;
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, OnceLock};

    fn blocked() -> &'static Mutex<HashSet<PathBuf>> {
        static BLOCKED: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();
        BLOCKED.get_or_init(|| Mutex::new(HashSet::new()))
    }

    pub(crate) fn is_blocked(path: &Path) -> bool {
        blocked().lock().unwrap().contains(path)
    }

    /// Blocks writes to `path` until the guard is dropped.
    pub(crate) struct BlockGuard(PathBuf);

    impl Drop for BlockGuard {
        fn drop(&mut self) {
            blocked().lock().unwrap().remove(&self.0);
        }
    }

    pub(crate) fn block(path: &Path) -> BlockGuard {
        blocked().lock().unwrap().insert(path.to_path_buf());
        BlockGuard(path.to_path_buf())
    }
}

/// MIG-17-r2 (B1): `<uniqueKey>.wal-replay-pending` beside `class_dir`
/// — "the dir's WAL tail replay has not yet completed". Restore and
/// replay are ONE preparation step: the marker is written the moment a
/// restored (or genesis-replayable) dir exists and cleared only after
/// `replay_for_restore` succeeds. A later attempt that finds the dir
/// `Intact` but the marker still present must re-run the replay — the
/// previous attempt could have timed out or failed between the two,
/// and launching on the bare snapshot baseline would silently drop
/// every committed post-baseline write.
pub fn sibling_replay_pending_file(scope: &PlacementScope) -> std::path::PathBuf {
    scope
        .class_dir
        .parent()
        .unwrap_or(&scope.class_dir)
        .join(format!(
            "{}{}",
            scope.class_key,
            crate::do_placement::REPLAY_PENDING_SUFFIX
        ))
}

/// Context the pending marker binds the replay to — the baseline the
/// local dir was restored from plus the writer epoch whose chain must
/// apply. `(0, 0)` = genesis replay (no committed snapshot yet).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ReplayPending {
    pub snap_epoch: u64,
    pub snap_seq: u64,
    pub writer_epoch: u64,
}

/// Mark "replay incomplete" beside `class_dir` BEFORE the replay runs
/// — MIG-17-r3 (B1b): fail-CLOSED durable launch provenance.
/// A marker that can't be written must not let the unit proceed — the
/// caller converts `Err` into a retryable typed failure rather than
/// risk an unmarked restore product.
pub fn mark_replay_pending(scope: &PlacementScope, ctx: ReplayPending) -> std::io::Result<()> {
    let file = sibling_replay_pending_file(scope);
    // The worker seg dir may not exist yet (genesis onto a missing
    // class dir) — the marker is tenant bookkeeping, so an absent
    // seg root is created rather than reported as a write failure.
    if let Some(parent) = file.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let body = serde_json::to_vec(&ctx).unwrap_or_default();
    of_securefs::atomic_write(&file, &body, 0o600)
}

/// The pending marker's context. A corrupt/undecodable marker reads
/// as `None` — same "unknown provenance" contract as
/// `local_dir_epoch` (the atomic_write tmp→rename dance makes partial
/// bodies impossible short of fs-level corruption).
pub fn replay_pending(scope: &PlacementScope) -> Option<ReplayPending> {
    let s = std::fs::read_to_string(sibling_replay_pending_file(scope)).ok()?;
    serde_json::from_str(&s).ok()
}

/// Flush a directory's entry table so renames and removals just made in
/// it survive a power loss. A process crash alone does not reorder them,
/// but a power loss can drop the directory entry after the caller has
/// already observed the operation succeed.
pub(crate) fn fsync_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(test)]
    if fsync_faults::should_fail(dir) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "injected directory fsync failure",
        ));
    }
    std::fs::File::open(dir)?.sync_all()
}

/// Test seam (cfg-gated — no production surface): fail `fsync_dir` for
/// one directory path so tests can exercise the fail-closed paths without
/// racing other tests.
#[cfg(test)]
pub(crate) mod fsync_faults;

/// Clear the marker — only after `replay_for_restore` succeeded (or
/// the marker provably belongs to a different baseline/writer epoch).
/// The removal is fsynced on the parent directory so a power loss cannot
/// resurrect the marker after the class launches and writes new state.
pub fn clear_replay_pending(scope: &PlacementScope) -> std::io::Result<()> {
    let file = sibling_replay_pending_file(scope);
    let parent = file.parent().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "replay-pending marker has no parent directory",
        )
    })?;
    match std::fs::remove_file(&file) {
        Ok(()) => fsync_dir(parent),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // An earlier attempt may have unlinked the marker and then
            // failed its parent fsync, failing the launch closed. The
            // retry must not treat the missing directory entry as durable
            // without syncing the parent; a missing parent means there is
            // no directory entry to make durable.
            match fsync_dir(parent) {
                Ok(()) => Ok(()),
                Err(f) if f.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(f) => Err(f),
            }
        }
        Err(e) => Err(e),
    }
}

/// What one `-wal` file's content proves about its frame area,
/// judged by parsing the file rather than by its length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WalFrames {
    /// No complete, checksum-verified frame: an empty/header-only
    /// file, a truncated header, or a torn first frame. SQLite's own
    /// recovery stops at the first bad frame, so such a file carries
    /// no committed pages and folds harmlessly.
    Inert,
    /// At least one complete, checksum-verified frame.
    Live,
}

/// Parse `path` (a `-wal`) far enough to prove whether it holds a
/// complete frame. Errors are reserved for a file that cannot be read
/// or that is long enough to hold frames but whose header does not
/// parse: callers must treat those as "cannot tell" and fail closed
/// instead of guessing either way.
pub(crate) fn probe_wal_frames(path: &Path) -> std::io::Result<WalFrames> {
    use std::io::Read;
    /// Smallest legal SQLite page size, hence the smallest complete
    /// frame (`WAL_FRAME_HDR` + page).
    const MIN_WAL_PAGE: u64 = 512;
    let len = std::fs::metadata(path)?.len();
    let hdr_len = of_sql::wal::WAL_HDR as u64;
    if len < hdr_len {
        return Ok(WalFrames::Inert);
    }
    let mut f = std::fs::File::open(path)?;
    let mut hdr_bytes = [0u8; of_sql::wal::WAL_HDR];
    f.read_exact(&mut hdr_bytes)?;
    let Some(hdr) = of_sql::wal::wal_header(&hdr_bytes) else {
        // An unparseable header is harmless while the file is too
        // short to hold even one frame: no frame boundary is needed
        // to prove there is no frame. Past that point we cannot tell
        // what the file holds -> the caller fails closed.
        let min_frame = of_sql::wal::WAL_FRAME_HDR as u64 + MIN_WAL_PAGE;
        if len < hdr_len + min_frame {
            return Ok(WalFrames::Inert);
        }
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "unparseable -wal header",
        ));
    };
    let frame_len = of_sql::wal::WAL_FRAME_HDR + hdr.page_size() as usize;
    if len < hdr_len + frame_len as u64 {
        return Ok(WalFrames::Inert);
    }
    // Verify the FIRST frame the same way the tailer does: salt
    // continuity plus the cumulative checksum. A torn first frame is
    // where SQLite recovery stops, so nothing after it is committed.
    let mut frame = vec![0u8; frame_len];
    f.read_exact(&mut frame)?;
    let seed = (
        u32::from_be_bytes(hdr_bytes[24..28].try_into().unwrap()),
        u32::from_be_bytes(hdr_bytes[28..32].try_into().unwrap()),
    );
    let (_end, heads, _ck) = of_sql::wal::scan_frames(
        &frame,
        0,
        hdr.page_size(),
        hdr.cksum_be(),
        (hdr.salt1, hdr.salt2),
        seed,
    );
    Ok(if heads.is_empty() {
        WalFrames::Inert
    } else {
        WalFrames::Live
    })
}

/// MIG-17-r3 (B1a): does `dir` hold live WAL frames — a `*-wal`
/// with at least one complete, checksum-verified frame? Snapshots
/// never carry `-wal`, so frames there mean live writer commits
/// beyond any baseline — replaying onto such a dir would regress
/// state, and a stray replay-pending marker there is stale by
/// definition. (`-shm` is NOT evidence: any connection — including
/// our own `integrity_check`/verify — materializes it. A `-wal` with
/// no complete frame — header-only, truncated, torn first frame —
/// holds no data and folds harmlessly; its LENGTH is not evidence.)
///
/// An unreadable or unparseable `-wal` is an `Err`, never a silent
/// "live": treating it live would drop a matching replay-pending
/// marker and lose the owed replay (#437), while treating it inert
/// could fold away live commits. Callers must fail closed and retry.
pub fn has_live_wal_frames(dir: &Path) -> std::io::Result<bool> {
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        // A missing dir has no wal — the genesis arm probes before
        // its first replay may have created one.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    for entry in rd {
        let entry = entry?;
        if !entry.file_name().to_string_lossy().ends_with("-wal") {
            continue;
        }
        if probe_wal_frames(&entry.path())? == WalFrames::Live {
            return Ok(true);
        }
    }
    Ok(false)
}

/// RV-R53.4: typed outcome of a prefix cleanup. `complete == false`
/// means the prefix is NOT confirmed empty (the `max_keys` cap was hit,
/// or the final listing was still truncated) — the caller MUST requeue
/// instead of treating the deletion as done.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CleanupOutcome {
    /// Objects deleted in this call.
    pub deleted: usize,
    /// `true` only when a post-deletion listing proved the prefix empty.
    pub complete: bool,
}

/// Delete every object under `do/{class_key}/` — placement record,
/// all snapshots across epochs. Idempotent + bounded: at most
/// `max_keys` objects are deleted per call; [`CleanupOutcome::complete`]
/// is `false` while the prefix may still hold objects (the caller's
/// ledger/queue re-drives the next round). Deletion of a missing key
/// is a no-op. MUST only be called with the class's own uniqueKey —
/// the prefix IS the tenant boundary.
pub fn cleanup_class_objects(
    store: &Arc<dyn ObjectStore>,
    class_key: &str,
    max_keys: usize,
) -> Result<CleanupOutcome, DoSnapOp> {
    // uniqueKey is a 64-hex namespace mint — a key outside that shape
    // is a caller bug; refuse rather than prefix-delete `do/`.
    if class_key.len() != 64 || !class_key.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(DoSnapOp::Corrupt("class_key shape".into()));
    }
    let prefix = format!("do/{class_key}/");
    let mut deleted = 0usize;
    loop {
        let page = of_objstore::block_on_store(store.list(&prefix)).map_err(serr)?;
        if page.entries.is_empty() {
            // A truncated page claiming no entries is contradictory —
            // fail closed: not confirmed empty, retry next round.
            return Ok(CleanupOutcome {
                deleted,
                complete: !page.truncated,
            });
        }
        if deleted >= max_keys {
            return Ok(CleanupOutcome {
                deleted,
                complete: false,
            });
        }
        for entry in page.entries {
            if deleted >= max_keys {
                return Ok(CleanupOutcome {
                    deleted,
                    complete: false,
                });
            }
            of_objstore::block_on_store(store.delete(&entry.key)).map_err(serr)?;
            deleted += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_scope(root: &Path, class_key: &str) -> PlacementScope {
        PlacementScope {
            tenant: "t".into(),
            worker: "w".into(),
            class_key: class_key.into(),
            class_dir: root.join(class_key),
        }
    }

    fn write_backup(root: &Path, class_key: &str, generation: &str, bytes: usize) -> PathBuf {
        let dir = root.join(format!(
            "{class_key}{}.{generation}",
            crate::do_placement::REPLACED_BAK_SUFFIX
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("data"), vec![7u8; bytes]).unwrap();
        dir
    }

    #[test]
    fn replaced_backup_generation_parses_legacy_and_rotated_names() {
        let key = "a".repeat(64);
        assert_eq!(
            replaced_backup_generation(&format!("{key}.replaced-bak"), &key),
            Some((0, 0)),
            "the pre-rotation shape rotates out as the oldest generation"
        );
        assert_eq!(
            replaced_backup_generation(&format!("{key}.replaced-bak.2-1700000000000"), &key),
            Some((2, 1700000000000))
        );
        assert_eq!(
            replaced_backup_generation(&format!("{key}.replaced-bak.not-a-generation"), &key),
            None,
            "malformed labels are retained for the class sweep, not rotated blindly"
        );
    }

    #[test]
    fn replaced_backup_rotation_keeps_two_newest_generations() {
        let tmp = tempfile::tempdir().unwrap();
        let key = "a".repeat(64);
        let scope = test_scope(tmp.path(), &key);
        let legacy = tmp.path().join(format!("{key}.replaced-bak"));
        std::fs::create_dir_all(&legacy).unwrap();
        std::fs::write(legacy.join("data"), b"legacy").unwrap();
        let first = write_backup(tmp.path(), &key, "1-1", 1);
        let second = write_backup(tmp.path(), &key, "1-2", 1);

        prune_replaced_backups(&scope, &second, 2, u64::MAX);

        assert!(!legacy.exists(), "legacy single backup rotates out");
        assert!(first.exists());
        assert!(second.exists());
    }

    #[test]
    fn replaced_backup_ordering_uses_creation_time_not_snapshot_epoch() {
        let tmp = tempfile::tempdir().unwrap();
        let key = "a".repeat(64);
        let scope = test_scope(tmp.path(), &key);
        let oldest = write_backup(tmp.path(), &key, "9-100", 1);
        let middle = write_backup(tmp.path(), &key, "1-200", 1);
        let newest = write_backup(tmp.path(), &key, "1-300", 1);

        prune_replaced_backups(&scope, &newest, 2, u64::MAX);

        assert!(!oldest.exists(), "oldest creation time pruned first");
        assert!(middle.exists());
        assert!(newest.exists());
    }

    #[test]
    fn fresh_replaced_backup_label_stays_monotonic_across_clock_regression() {
        let tmp = tempfile::tempdir().unwrap();
        let key = "a".repeat(64);
        let scope = test_scope(tmp.path(), &key);
        let future_ms = unix_ms_now() + 60_000;
        write_backup(tmp.path(), &key, &format!("1-{future_ms}"), 1);

        let fresh = fresh_replaced_backup_path(&scope, 2);
        let generation =
            replaced_backup_generation(fresh.file_name().unwrap().to_str().unwrap(), &key).unwrap();

        assert!(
            generation.1 > future_ms,
            "a later replace must never sort before an existing generation"
        );
    }

    #[test]
    fn replaced_backup_size_cap_prunes_oldest_but_never_the_new_generation() {
        let tmp = tempfile::tempdir().unwrap();
        let key = "a".repeat(64);
        let scope = test_scope(tmp.path(), &key);
        let old = write_backup(tmp.path(), &key, "1-1", 80);
        let current = write_backup(tmp.path(), &key, "1-2", 80);

        prune_replaced_backups(&scope, &current, 2, 100);

        assert!(!old.exists(), "oldest generation pruned to fit the cap");
        assert!(current.exists());

        let tmp = tempfile::tempdir().unwrap();
        let scope = test_scope(tmp.path(), &key);
        let old = write_backup(tmp.path(), &key, "1-1", 10);
        let oversized_current = write_backup(tmp.path(), &key, "1-2", 200);

        prune_replaced_backups(&scope, &oversized_current, 2, 100);

        assert!(!old.exists());
        assert!(
            oversized_current.exists(),
            "the generation just swapped out is never cap-deleted"
        );
    }

    /// A syntactically valid 32-byte SQLite WAL header (LE checksum
    /// magic, 512-byte pages).
    fn wal_header_bytes() -> [u8; 32] {
        let mut h = [0u8; 32];
        h[0..4].copy_from_slice(&0x377f_0682u32.to_be_bytes());
        h[4..8].copy_from_slice(&3007000u32.to_be_bytes()); // WAL format version
        h[8..12].copy_from_slice(&512u32.to_be_bytes());
        h[12..16].copy_from_slice(&1u32.to_be_bytes());
        h[16..20].copy_from_slice(&7u32.to_be_bytes());
        h[20..24].copy_from_slice(&9u32.to_be_bytes());
        let (c1, c2) = of_sql::wal::wal_cksum(false, (0, 0), &h[..24]);
        h[24..28].copy_from_slice(&c1.to_be_bytes());
        h[28..32].copy_from_slice(&c2.to_be_bytes());
        h
    }

    /// A `-wal` holding ONE complete, checksum-verified frame.
    fn live_wal_bytes() -> Vec<u8> {
        let h = wal_header_bytes();
        let mut frame = vec![0u8; of_sql::wal::WAL_FRAME_HDR + 512];
        frame[0..4].copy_from_slice(&1u32.to_be_bytes()); // page 1
        frame[4..8].copy_from_slice(&1u32.to_be_bytes()); // commit
        frame[8..12].copy_from_slice(&7u32.to_be_bytes()); // salt 1
        frame[12..16].copy_from_slice(&9u32.to_be_bytes()); // salt 2
        for (i, b) in frame[of_sql::wal::WAL_FRAME_HDR..].iter_mut().enumerate() {
            *b = i as u8;
        }
        let seed = (
            u32::from_be_bytes(h[24..28].try_into().unwrap()),
            u32::from_be_bytes(h[28..32].try_into().unwrap()),
        );
        let ck = of_sql::wal::wal_cksum(false, seed, &frame[..8]);
        let (c1, c2) = of_sql::wal::wal_cksum(false, ck, &frame[of_sql::wal::WAL_FRAME_HDR..]);
        frame[16..20].copy_from_slice(&c1.to_be_bytes());
        frame[20..24].copy_from_slice(&c2.to_be_bytes());
        let mut out = h.to_vec();
        out.extend_from_slice(&frame);
        out
    }

    #[test]
    fn wal_frame_probe_judges_frames_not_file_length() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("obj1.sqlite-wal");
        let h = wal_header_bytes();

        // Header-only (32) and header+stray byte (33): no frame.
        std::fs::write(&p, h).unwrap();
        assert_eq!(probe_wal_frames(&p).unwrap(), WalFrames::Inert);
        let mut h33 = h.to_vec();
        h33.push(0);
        std::fs::write(&p, &h33).unwrap();
        assert_eq!(
            probe_wal_frames(&p).unwrap(),
            WalFrames::Inert,
            "33 bytes cannot hold a frame header, let alone a frame"
        );

        // Garbage shorter than one minimum frame is provably inert,
        // even though its header does not parse.
        std::fs::write(&p, vec![0xAAu8; 100]).unwrap();
        assert_eq!(probe_wal_frames(&p).unwrap(), WalFrames::Inert);

        // A real frame is live.
        std::fs::write(&p, live_wal_bytes()).unwrap();
        assert_eq!(probe_wal_frames(&p).unwrap(), WalFrames::Live);

        // A torn first frame (bad page checksum) is where SQLite
        // recovery stops: nothing after it is committed.
        let mut torn = live_wal_bytes();
        let last = torn.len() - 1;
        torn[last] ^= 0xFF;
        std::fs::write(&p, &torn).unwrap();
        assert_eq!(probe_wal_frames(&p).unwrap(), WalFrames::Inert);

        // Long enough to hold frames, header does not parse: cannot
        // tell -> the caller must fail closed.
        std::fs::write(&p, vec![0xAAu8; 1024]).unwrap();
        assert_eq!(
            probe_wal_frames(&p).unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );

        // An unreadable file is an error, not "live".
        let p2 = tmp.path().join("obj2.sqlite-wal");
        std::os::unix::fs::symlink(tmp.path().join("gone"), &p2).unwrap();
        assert!(probe_wal_frames(&p2).is_err());
    }

    #[test]
    fn has_live_wal_frames_fails_closed_and_ignores_frame_less_wals() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        assert!(!has_live_wal_frames(dir).unwrap(), "empty dir");
        assert!(
            !has_live_wal_frames(&dir.join("missing")).unwrap(),
            "a missing dir has no wal"
        );

        let mut h33 = wal_header_bytes().to_vec();
        h33.push(0);
        std::fs::write(dir.join("a.sqlite-wal"), &h33).unwrap();
        assert!(
            !has_live_wal_frames(dir).unwrap(),
            "a 33-byte header+byte wal holds no frame"
        );
        std::fs::write(dir.join("b.sqlite-wal"), live_wal_bytes()).unwrap();
        assert!(
            has_live_wal_frames(dir).unwrap(),
            "one complete frame beside an inert one is live"
        );

        let bad = tmp.path().join("bad");
        std::fs::create_dir(&bad).unwrap();
        std::os::unix::fs::symlink(tmp.path().join("gone"), bad.join("x.sqlite-wal")).unwrap();
        assert!(
            has_live_wal_frames(&bad).is_err(),
            "an unreadable wal is an explicit error, never a silent verdict"
        );
    }

    #[test]
    fn clear_replay_pending_fsyncs_parent_and_reports_failure() {
        let tmp = tempfile::tempdir().unwrap();
        let key = "a".repeat(64);
        let scope = test_scope(tmp.path(), &key);
        std::fs::create_dir_all(&scope.class_dir).unwrap();
        mark_replay_pending(
            &scope,
            ReplayPending {
                snap_epoch: 5,
                snap_seq: 42,
                writer_epoch: 5,
            },
        )
        .unwrap();
        let marker = sibling_replay_pending_file(&scope);
        assert!(marker.exists());

        let guard = fsync_faults::block(scope.class_dir.parent().unwrap());
        assert!(
            clear_replay_pending(&scope).is_err(),
            "a failed parent-directory fsync must surface as an error"
        );
        drop(guard);
        assert!(!marker.exists(), "the marker file itself was unlinked");
        let guard = fsync_faults::block(scope.class_dir.parent().unwrap());
        assert!(
            clear_replay_pending(&scope).is_err(),
            "a retry after a failed fsync must still sync the parent"
        );
        drop(guard);
        assert!(
            clear_replay_pending(&scope).is_ok(),
            "clearing an absent marker is idempotent once the parent syncs"
        );
    }

    #[test]
    fn inert_sidecar_uses_the_frame_probe_for_wals() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let mut h33 = wal_header_bytes().to_vec();
        h33.push(0);
        std::fs::write(dir.join("a.sqlite-wal"), &h33).unwrap();
        assert!(
            is_inert_sidecar_file(dir, "a.sqlite-wal"),
            "no complete frame -> inert"
        );

        std::fs::write(dir.join("a.sqlite-wal"), live_wal_bytes()).unwrap();
        assert!(
            !is_inert_sidecar_file(dir, "a.sqlite-wal"),
            "a complete frame is data"
        );

        std::os::unix::fs::symlink(tmp.path().join("gone"), dir.join("b.sqlite-wal")).unwrap();
        assert!(
            !is_inert_sidecar_file(dir, "b.sqlite-wal"),
            "an unreadable wal is never inert"
        );
    }

    fn set_perm(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// True when `dir`'s permission bits actually deny file
    /// creation. Root (and some CI containers) bypass permission
    /// bits, which would make the undeletable/unreadable fixtures
    /// below silently deletable — those tests skip instead.
    fn write_denied(dir: &Path) -> bool {
        match std::fs::File::create(dir.join(".probe")) {
            Ok(_) => {
                let _ = std::fs::remove_file(dir.join(".probe"));
                false
            }
            Err(_) => true,
        }
    }

    /// An undeletable oldest generation (read-only tree) must not
    /// abandon the count rotation: the other over-keep generations
    /// are still removed, down to the keep bound.
    #[test]
    fn replaced_backup_count_rotation_continues_past_undeletable_generation() {
        let tmp = tempfile::tempdir().unwrap();
        let key = "a".repeat(64);
        let scope = test_scope(tmp.path(), &key);
        let broken = write_backup(tmp.path(), &key, "1-1", 1);
        let sub = broken.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(sub.join("inner"), b"x").unwrap();
        set_perm(&sub, 0o500);
        set_perm(&broken, 0o500);
        if !write_denied(&broken) {
            // Permission bits are bypassed (e.g. running as root):
            // the generation is in fact deletable, nothing to prove.
            set_perm(&broken, 0o700);
            set_perm(&sub, 0o700);
            return;
        }
        let middle = write_backup(tmp.path(), &key, "1-2", 1);
        let newer = write_backup(tmp.path(), &key, "1-3", 1);
        let protect = write_backup(tmp.path(), &key, "1-4", 1);

        prune_replaced_backups(&scope, &protect, 2, u64::MAX);
        // Restore writability so the tempdir can clean up even if an
        // assert below fails.
        set_perm(&broken, 0o700);
        set_perm(&sub, 0o700);

        assert!(
            broken.exists(),
            "undeletable generation stays for the next pass"
        );
        assert!(
            !middle.exists(),
            "rotation continues past the broken generation"
        );
        assert!(
            !newer.exists(),
            "rotation reaches the keep bound despite the failure"
        );
        assert!(protect.exists());
    }

    /// A generation whose tree size cannot be read must not abort
    /// the byte-cap loop: readable generations over the cap are
    /// still pruned.
    #[test]
    fn replaced_backup_size_cap_continues_past_unreadable_generation() {
        let tmp = tempfile::tempdir().unwrap();
        let key = "a".repeat(64);
        let scope = test_scope(tmp.path(), &key);
        let unreadable = write_backup(tmp.path(), &key, "1-1", 10);
        let sub = unreadable.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(sub.join("inner"), b"x").unwrap();
        set_perm(&sub, 0o000);
        if !write_denied(&sub) {
            set_perm(&sub, 0o700);
            return;
        }
        let old = write_backup(tmp.path(), &key, "1-2", 80);
        let protect = write_backup(tmp.path(), &key, "1-3", 80);

        // keep=10 disables the count loop; cap=100 over the two
        // readable generations (160 known bytes).
        prune_replaced_backups(&scope, &protect, 10, 100);
        set_perm(&sub, 0o700);

        assert!(
            !old.exists(),
            "readable generation pruned to the cap despite unreadable sibling"
        );
        assert!(protect.exists());
        assert!(
            unreadable.exists(),
            "unreadable generation is skipped, not deleted blind"
        );
    }

    /// Restore deadline: a store that trickles (25ms per file)
    /// against a 90ms total deadline aborts between files with
    /// `Timeout`, places nothing, never runs `pre_place`, and
    /// discards the stage — while the same restore with a generous
    /// deadline succeeds. (90ms ≈ 3–4 files: enough slack that a
    /// loaded runner cannot eat the whole budget before the first
    /// between-files check, itself a `Timeout` abort.)
    #[test]
    fn restore_deadline_aborts_between_files_leaving_local_dir_untouched() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering as AtomicOrdering};
        use std::time::Duration as StdDuration;

        struct SlowFileStore {
            inner: of_objstore::MemoryStore,
            calls: Arc<AtomicUsize>,
            delay: StdDuration,
        }
        #[async_trait::async_trait]
        impl ObjectStore for SlowFileStore {
            async fn get(
                &self,
                k: &str,
            ) -> Result<Option<of_objstore::StoredObject>, of_objstore::StoreError> {
                self.inner.get(k).await
            }
            async fn head(
                &self,
                k: &str,
            ) -> Result<Option<of_objstore::ObjectMeta>, of_objstore::StoreError> {
                self.inner.head(k).await
            }
            async fn put_if_none_match(
                &self,
                k: &str,
                b: &[u8],
            ) -> Result<String, of_objstore::StoreError> {
                self.inner.put_if_none_match(k, b).await
            }
            async fn put_if_match(
                &self,
                k: &str,
                e: &str,
                b: &[u8],
            ) -> Result<String, of_objstore::StoreError> {
                self.inner.put_if_match(k, e, b).await
            }
            async fn put(&self, k: &str, b: &[u8]) -> Result<String, of_objstore::StoreError> {
                self.inner.put(k, b).await
            }
            async fn list(
                &self,
                p: &str,
            ) -> Result<of_objstore::ListPage, of_objstore::StoreError> {
                self.inner.list(p).await
            }
            async fn delete(&self, k: &str) -> Result<(), of_objstore::StoreError> {
                self.inner.delete(k).await
            }
            async fn get_to_file(
                &self,
                k: &str,
                dest: &Path,
            ) -> Result<Option<of_objstore::FileGetOutcome>, of_objstore::StoreError> {
                self.calls.fetch_add(1, AtomicOrdering::SeqCst);
                std::thread::sleep(self.delay);
                self.inner.get_to_file(k, dest).await
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let key = "a".repeat(64);
        let scope = test_scope(tmp.path(), &key);
        let epoch = 3;
        let seq = 9;
        let calls = Arc::new(AtomicUsize::new(0));
        let store: Arc<dyn ObjectStore> = Arc::new(SlowFileStore {
            inner: of_objstore::MemoryStore::new(),
            calls: calls.clone(),
            delay: StdDuration::from_millis(25),
        });
        let mut files = Vec::new();
        let mut total_bytes = 0u64;
        for i in 0..8 {
            let path = format!("f{i}.txt");
            let body = format!("content-{i}");
            let sha = {
                use sha2::{Digest, Sha256};
                Sha256::digest(body.as_bytes())
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect()
            };
            total_bytes += body.len() as u64;
            files.push(do_snap::SnapFile {
                path: path.clone(),
                sha256: sha,
                size: body.len() as u64,
                sqlite: false,
            });
            of_objstore::block_on_store(
                store.put(&snap_file_key(&key, epoch, seq, &path), body.as_bytes()),
            )
            .unwrap();
        }
        let meta = SnapshotMeta {
            v: 1,
            created_ms: 0,
            epoch,
            seq,
            files,
        };
        let snap = SnapRef {
            manifest_key: snap_manifest_key(&key, epoch, seq),
            epoch,
            seq,
            files: 8,
            bytes: total_bytes,
            at_ms: 0,
            kind: crate::do_placement_store::SnapKind::Periodic,
        };
        of_objstore::block_on_store(
            store.put(&snap.manifest_key, &serde_json::to_vec(&meta).unwrap()),
        )
        .unwrap();

        let placed = Arc::new(AtomicBool::new(false));
        let placed2 = placed.clone();
        let hook = move || {
            placed2.store(true, AtomicOrdering::SeqCst);
            Ok(())
        };
        let deadline = std::time::Instant::now() + StdDuration::from_millis(90);
        let err = restore_snapshot_with_deadline(
            &store,
            &snap,
            &scope,
            false,
            false,
            Some(&hook as &dyn Fn() -> std::io::Result<()>),
            Some(deadline),
        )
        .unwrap_err();
        assert!(
            matches!(err, DoSnapOp::Timeout),
            "expired deadline must abort with Timeout, got {err:?}"
        );
        let calls_at_abort = calls.load(AtomicOrdering::SeqCst);
        assert!(
            calls_at_abort >= 1 && calls_at_abort < 8,
            "download must stop between files, not fetch all 8: {calls_at_abort} calls"
        );
        assert!(
            !placed.load(AtomicOrdering::SeqCst),
            "pre_place must not run on abort"
        );
        assert!(!scope.class_dir.exists(), "local dir untouched on abort");
        assert!(
            !tmp.path().join(format!("{key}.restore-tmp")).exists(),
            "stage discarded on abort"
        );

        // Same store, generous deadline: the restore completes.
        let placed3 = placed.clone();
        let hook2 = move || {
            placed3.store(true, AtomicOrdering::SeqCst);
            Ok(())
        };
        let far = std::time::Instant::now() + StdDuration::from_secs(60);
        assert!(restore_snapshot_with_deadline(
            &store,
            &snap,
            &scope,
            false,
            false,
            Some(&hook2 as &dyn Fn() -> std::io::Result<()>),
            Some(far),
        )
        .unwrap());
        assert!(placed.load(AtomicOrdering::SeqCst));
        assert_eq!(
            std::fs::read_to_string(scope.class_dir.join("f3.txt")).unwrap(),
            "content-3"
        );
    }
}
