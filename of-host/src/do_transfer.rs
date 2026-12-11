//! DO1 `transferred_classes` cell-side handoff (doc §6 transfer
//! state machine).
//!
//! A class row moved `srcWorker → dstWorker` keeping `uniqueKey`.
//! On-disk that is `<tenant>/<src>/<key>` → `<tenant>/<dst>/<key>`.
//! The launch path runs the handoff AFTER the placement lease for
//! the destination scope is acquired and BEFORE workerd opens the
//! class dir:
//!
//! ```text
//!   lease acquired (dst scope, epoch N+1; src writer fenced/dead)
//!        │
//!        ├─ <src>/<key> exists, <dst>/<key> absent/empty
//!        │      → atomic rename (+ epoch siblings)      [same cell]
//!        ├─ <src>/<key> exists, <dst>/<key> non-empty
//!        │      → dst wins (written under ≥ epoch);
//!        │        src quarantined                       [crash residue]
//!        └─ <src>/<key> absent
//!               → cross-cell: snapshot restore decides;
//!                 no committed snapshot ⇒ FAIL CLOSED
//!                 (retry; never open an empty dir)
//! ```
//!
//! Every failure keeps the source dir untouched — the move is either
//! a single atomic rename or nothing.

use std::path::{Path, PathBuf};

/// DO1-r2 P1-1: quarantine retention marker — written next to a
/// quarantined source dir as `<name>.since` containing the unix-ms
/// quarantine time. The stale sweep keeps the dir until the marker's
/// age exceeds the configured retention; a missing/corrupt marker is
/// treated as "just quarantined" (fail closed — keep, never early-
/// delete data whose provenance is in doubt).
pub const QUARANTINE_SINCE_SUFFIX: &str = ".since";
pub const QUARANTINE_SUFFIX: &str = ".xfer-quarantine";

/// Write the retention marker for `quarantine_name` inside
/// `worker_dir`; the marker is best-effort (a failed write means the
/// sweep keeps the dir — the conservative outcome).
pub fn mark_quarantine(worker_dir: &Path, quarantine_name: &str) {
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let _ = std::fs::write(
        worker_dir.join(format!("{quarantine_name}{QUARANTINE_SINCE_SUFFIX}")),
        now_ms.to_string(),
    );
}

/// Read a quarantine marker's age in ms; `None` when absent/corrupt.
pub fn quarantine_age_ms(worker_dir: &Path, quarantine_name: &str, now_ms: u64) -> Option<u64> {
    let body = std::fs::read_to_string(
        worker_dir.join(format!("{quarantine_name}{QUARANTINE_SINCE_SUFFIX}")),
    )
    .ok()?;
    let at: u64 = body.trim().parse().ok()?;
    Some(now_ms.saturating_sub(at))
}

/// Class-owned sibling entries that must move WITH the class dir —
/// `crate::do_placement::LEASE_FILE_SUFFIXES` is the fixed-suffix part
/// of the name contract the sweep maps through (including the fixed
/// wal-replay stage suffix, #418). Rotated backup generations and
/// legacy per-stem wal-replay stage dirs have variable file names, so
/// they are discovered by their exact `<key>.replaced-bak.` /
/// `<key>.wal-replay-{stem}-tmp` shapes as well.
pub fn sibling_paths(worker_dir: &Path, class_key: &str) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = crate::do_placement::LEASE_FILE_SUFFIXES
        .iter()
        .map(|s| worker_dir.join(format!("{class_key}{s}")))
        .collect();
    let rotated_prefix = format!("{class_key}{}.", crate::do_placement::REPLACED_BAK_SUFFIX);
    let legacy_stage_prefix = format!(
        "{class_key}{}",
        crate::do_placement::WAL_REPLAY_STAGE_LEGACY_INFIX
    );
    let legacy_stage_suffix = crate::do_placement::WAL_REPLAY_STAGE_LEGACY_SUFFIX;
    if let Ok(entries) = std::fs::read_dir(worker_dir) {
        let mut discovered: Vec<PathBuf> = entries
            .flatten()
            .filter(|e| {
                e.file_name().to_str().is_some_and(|name| {
                    name.starts_with(&rotated_prefix)
                        || (name.starts_with(&legacy_stage_prefix)
                            && name.ends_with(legacy_stage_suffix)
                            && name.len() > legacy_stage_prefix.len() + legacy_stage_suffix.len())
                })
            })
            .map(|e| e.path())
            .collect();
        discovered.sort();
        out.extend(discovered);
    }
    out
}

/// Non-empty-dir probe shared with the launch handoff gate. A dir
/// holding ONLY inert sidecars (see
/// `crate::do_snapshot::is_inert_sidecar_file` — a lone `-shm`
/// remnant or a `-wal` holding no complete frame) counts as empty:
/// those files carry no committed data, so they must neither win over
/// a real source dir (dst-wins quarantine) nor gate out a
/// restore/replay retry. Only top-level entries are judged — a
/// subdirectory is always data (conservative). An unenumerable dir is
/// non-empty (fail closed).
pub fn dir_nonempty(dir: &Path) -> bool {
    if !dir.is_dir() {
        return false;
    }
    match std::fs::read_dir(dir) {
        Ok(mut rd) => rd.any(|e| match e {
            Ok(e) => {
                !crate::do_snapshot::is_inert_sidecar_file(dir, &e.file_name().to_string_lossy())
            }
            Err(_) => true,
        }),
        Err(_) => true,
    }
}

/// Strict any-entry probe for the sibling preflight: `rename(2)`
/// of a directory onto ANY non-empty directory fails, even when
/// every entry inside is an inert sidecar — so the preflight
/// cannot reuse the inert-filtered [`dir_nonempty`].
fn dir_has_any_entry(dir: &Path) -> bool {
    std::fs::read_dir(dir)
        .map(|mut d| d.next().is_some())
        .unwrap_or(true)
}

/// Remove the inert-only contents of an empty-stub destination
/// dir so the class-dir rename lands cleanly. A non-inert entry
/// (data that appeared after the emptiness check) is left in
/// place — the trailing `remove_dir` then fails and the handoff
/// errors fail-closed instead of deleting it.
fn remove_inert_stub(dir: &Path) -> std::io::Result<()> {
    let mut inert = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        if crate::do_snapshot::is_inert_sidecar_file(dir, &entry.file_name().to_string_lossy()) {
            inert.push(entry.path());
        }
    }
    for p in inert {
        std::fs::remove_file(p)?;
    }
    std::fs::remove_dir(dir)
}

/// Preflight one sibling rename: error unless `rename(src, dst)`
/// can land. POSIX `rename(2)` overwrites a destination file
/// (epoch/marker siblings may legitimately replace a stale dst
/// copy) and replaces an EMPTY destination directory, but fails
/// over a non-empty directory or across a file/dir mismatch —
/// exactly the cases a swallowed `let _ =` used to lose (the
/// wal-replay-pending marker or the replaced-bak backup, or
/// orphan them in the source worker).
fn check_sibling_destination(src: &Path, dst: &Path) -> std::io::Result<()> {
    let Ok(dst_meta) = std::fs::symlink_metadata(dst) else {
        return Ok(()); // absent — the rename creates it
    };
    let src_is_dir = std::fs::symlink_metadata(src)
        .map(|m| m.is_dir())
        .unwrap_or(false);
    let conflict = |what: &str| {
        std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!("handoff sibling destination {}: {what}", dst.display()),
        )
    };
    if dst_meta.is_dir() {
        if !src_is_dir {
            return Err(conflict("source sibling is not a directory"));
        }
        if dir_has_any_entry(dst) {
            return Err(conflict("destination directory is non-empty"));
        }
    } else if src_is_dir {
        return Err(conflict("source sibling is a directory"));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandoffMove {
    /// Source dir (+ epoch siblings) renamed into the destination.
    Moved,
    /// Destination already has data — the source dir was fenced
    /// provenance; it is renamed aside as `<key>.xfer-quarantine`
    /// for the stale-sweep to reclaim (never silently dual-served).
    Quarantined,
    /// No local source dir — cross-cell path; the snapshot restore
    /// owns the decision.
    NoLocalSource,
}

#[derive(Debug)]
pub enum HandoffError {
    Io(std::io::Error),
}

impl std::fmt::Display for HandoffError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "handoff io: {e}"),
        }
    }
}
impl std::error::Error for HandoffError {}

/// Move `<tenant_dir>/<src_worker>/<class_key>` → `dst_dir`
/// (`<tenant_dir>/<dst_worker>/<class_key>`) including the sibling
/// epoch files. Caller MUST hold the destination's placement lease —
/// the acquire is what fenced the old owner, so after this rename the
/// dst dir is the sole writable copy. Atomicity: each entry moves by
/// one `rename(2)` on the same filesystem (both workers share the
/// tenant root). Sibling destinations are preflighted before
/// anything moves, and a sibling rename that still fails rolls
/// the already-moved siblings and the class dir back to the
/// source worker — a failed handoff returns an error with the
/// source intact, never a placed dir with a lost or orphaned
/// replay marker / backup.
pub fn move_class_dir(
    tenant_dir: &Path,
    src_worker: &str,
    class_key: &str,
    dst_dir: &Path,
) -> Result<HandoffMove, HandoffError> {
    let src_dir = tenant_dir.join(src_worker).join(class_key);
    if !src_dir.is_dir() {
        return Ok(HandoffMove::NoLocalSource);
    }
    if dir_nonempty(dst_dir) {
        // dst wins — it exists non-empty (inert sidecars alone do
        // not count, see `dir_nonempty`), meaning it was written
        // under a lease epoch ≥ the source's fenced one (or already
        // restored). Quarantine the stale source aside; the sweep
        // reclaims it only after the retention window (P1-1 — the
        // dst data may itself be a stale restore, so the source is
        // evidence, not garbage).
        quarantine_src(tenant_dir, src_worker, class_key).map_err(HandoffError::Io)?;
        return Ok(HandoffMove::Quarantined);
    }
    // dst missing or an empty stub (an interrupted earlier attempt /
    // a rolled-back old cell that created the dir) — remove the stub
    // so the rename lands cleanly. A NON-empty dst is handled above;
    // an empty (or inert-sidecar-only) one carries no data.
    let src_worker_dir = tenant_dir.join(src_worker);
    let dst_worker_dir = dst_dir.parent().unwrap_or(tenant_dir);
    std::fs::create_dir_all(dst_worker_dir).map_err(HandoffError::Io)?;
    if dst_dir.is_dir() {
        remove_inert_stub(dst_dir).map_err(HandoffError::Io)?;
    } else if dst_dir.exists() {
        // A non-dir stub can never be renamed over — fail closed.
        std::fs::remove_dir(dst_dir).map_err(HandoffError::Io)?;
    }
    // Sibling lease/epoch files follow the dir — `<key>.epoch`
    // (LocalPlacement durable epoch), `<key>.lease-epoch` (the
    // provenance marker the stale-dir guard reads),
    // `<key>.wal-replay-pending`, `<key>.replaced-bak`, .... Their
    // destinations are validated BEFORE anything moves, so a
    // rename that cannot land errors with the source fully intact
    // instead of stranding the class dir at the dst while a
    // sibling is lost or orphaned at the source.
    let mut siblings: Vec<(PathBuf, PathBuf)> = Vec::new();
    for sib in sibling_paths(&src_worker_dir, class_key) {
        if !sib.exists() {
            continue;
        }
        let Some(name) = sib.file_name().map(|n| n.to_owned()) else {
            continue;
        };
        siblings.push((sib, dst_worker_dir.join(name)));
    }
    for (src_sib, dst_sib) in &siblings {
        check_sibling_destination(src_sib, dst_sib).map_err(HandoffError::Io)?;
    }
    std::fs::rename(&src_dir, dst_dir).map_err(HandoffError::Io)?;
    let mut moved: Vec<&(PathBuf, PathBuf)> = Vec::new();
    for pair in &siblings {
        match std::fs::rename(&pair.0, &pair.1) {
            Ok(()) => moved.push(pair),
            Err(e) => {
                // Roll back best-effort: siblings already moved and
                // the class dir itself go back to the source worker
                // so no sibling is stranded away from its dir, then
                // surface the original error (fail closed — the
                // caller retries / refuses to launch).
                for (src_sib, dst_sib) in moved.iter().rev() {
                    let _ = std::fs::rename(dst_sib, src_sib);
                }
                let _ = std::fs::rename(dst_dir, &src_dir);
                return Err(HandoffError::Io(e));
            }
        }
    }
    Ok(HandoffMove::Moved)
}

/// DO1-r4: the target-side restore gate for a `transferred_classes`
/// class — one pure predicate over (committed snapshot, persisted
/// acceptance, the epoch WE acquired, the record's `writer_epoch`).
/// Returns true iff serving this snapshot cannot drop provable writes:
///
/// - `Final` is accepted ONLY when committed under the epoch of the
///   LAST REAL WRITER (`snap.epoch == writer_epoch`). `writer_epoch`
///   is claimed by CAS right before workerd opens the dir, so an
///   acquire-only epoch (transient restore failure, host restart,
///   sibling class's fail-closed releasing every lease) NEVER
///   advances it — a retry at a later acquire epoch still matches
///   the same Final. This is the r4 liveness fix over r3's strict
///   `epoch+1` rule, which made any such retry permanently stuck.
/// - `writer_epoch == 0` (pre-r4 record or never-launched): fall
///   back to the r3 rule `snap.epoch + 1 == acquired_epoch`. Legacy
///   records keep r3 semantics for the rolling-upgrade window;
///   correctness is preserved (an old-epoch Final still can't stand
///   in when an intermediate holder wrote), only the r4 liveness is
///   unavailable until an r4 host first claims the writer epoch.
/// - ANY kind (in practice `Periodic`) is accepted when the record's
///   `accepted_baseline` pins THIS snapshot's exact {epoch, seq} —
///   the operator's explicit RPO acceptance (DO1-r3 P0-1: bound to
///   the snapshot, cleared by every later commit, never sticky).
pub fn transfer_baseline_ok(
    snap: &crate::do_placement_store::SnapRef,
    accepted: Option<crate::do_placement_store::AcceptedBaseline>,
    acquired_epoch: u64,
    writer_epoch: u64,
) -> bool {
    if accepted.is_some_and(|a| a.epoch == snap.epoch && a.seq == snap.seq) {
        return true;
    }
    if !matches!(snap.kind, crate::do_placement_store::SnapKind::Final) {
        return false;
    }
    if writer_epoch == 0 {
        snap.epoch + 1 == acquired_epoch // legacy fallback — see above
    } else {
        snap.epoch == writer_epoch
    }
}

/// Move `<tenant>/<src_worker>/<key>` (+ siblings) aside as
/// `<key>.xfer-quarantine` and stamp the retention marker. Shared by
/// the dst-wins handoff path AND the supervisor's terminal-fenced
/// pending path — both mean "this copy is fenced provenance, keep it
/// for operator recovery, never silently delete".
pub fn quarantine_src(
    tenant_dir: &Path,
    src_worker: &str,
    class_key: &str,
) -> Result<(), std::io::Error> {
    let src_dir = tenant_dir.join(src_worker).join(class_key);
    let src_worker_dir = tenant_dir.join(src_worker);
    let qname = format!("{class_key}{QUARANTINE_SUFFIX}");
    let quarantine = src_worker_dir.join(&qname);
    let _ = std::fs::remove_dir_all(&quarantine);
    if src_dir.is_dir() {
        std::fs::rename(&src_dir, &quarantine)?;
    }
    for sib in sibling_paths(&src_worker_dir, class_key) {
        if sib.exists() {
            let _ = std::fs::rename(
                &sib,
                src_worker_dir.join(format!(
                    "{qname}-sib-{}",
                    sib.file_name().and_then(|n| n.to_str()).unwrap_or("x")
                )),
            );
        }
    }
    mark_quarantine(&src_worker_dir, &qname);
    Ok(())
}

/// Reclaim an expired quarantine: the `-sib-*` entries the quarantine
/// moved aside, the quarantined dir itself, then the `.since` marker.
///
/// Siblings are renamed from `LEASE_FILE_SUFFIXES`, which mixes plain
/// files with directories (`<key>.replaced-bak` is the swapped-out
/// local class dir), so each entry is removed according to its own
/// type. Siblings go FIRST: if one cannot be removed the parent dir
/// and its marker stay in place, so the next expiry pass retries the
/// whole set instead of stranding a sibling under the sweep's
/// "decided with the parent" skip. Errors are returned, never ignored
/// — a silent failure here leaks the entry forever.
pub fn expire_quarantine(worker_dir: &Path, quarantine_name: &str) -> std::io::Result<()> {
    let sibling_prefix = format!("{quarantine_name}-sib-");
    for entry in std::fs::read_dir(worker_dir)?.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if name.starts_with(&sibling_prefix) {
            remove_entry(&entry.path())?;
        }
    }
    remove_entry(&worker_dir.join(quarantine_name))?;
    match std::fs::remove_file(
        worker_dir.join(format!("{quarantine_name}{QUARANTINE_SINCE_SUFFIX}")),
    ) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Remove one entry of either kind: directories recursively,
/// everything else (files, symlinks — never followed) with
/// `remove_file`. A missing path is a no-op, so a partially completed
/// expiry resumes cleanly.
fn remove_entry(path: &Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => std::fs::remove_dir_all(path),
        Ok(_) => std::fs::remove_file(path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}
