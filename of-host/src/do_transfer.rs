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

/// True unless `path` is provably absent. An entry whose metadata
/// cannot be read (anything but `NotFound`) counts as present, so a
/// caller that must never replace an existing entry fails safe.
fn entry_present(path: &Path) -> bool {
    match std::fs::symlink_metadata(path) {
        Ok(_) => true,
        Err(e) => e.kind() != std::io::ErrorKind::NotFound,
    }
}

/// Fsync both worker dirs of a handoff, source first.
fn fsync_worker_dirs(src_worker_dir: &Path, dst_worker_dir: &Path) -> std::io::Result<()> {
    crate::do_snapshot::fsync_dir(src_worker_dir)?;
    crate::do_snapshot::fsync_dir(dst_worker_dir)
}

/// Best-effort directory fsync on an error path that already reports
/// a failure: a further fsync error cannot change the outcome, but it
/// is logged so the operator sees that the directory entries may not
/// be durable.
fn fsync_dir_logged(dir: &Path, stage: &'static str) {
    if let Err(e) = crate::do_snapshot::fsync_dir(dir) {
        tracing::error!(
            dir = %dir.display(),
            stage,
            %e,
            "do transfer: directory fsync failed on the error path"
        );
    }
}

/// Undo already-moved sibling renames, newest first, then fsync both
/// worker dirs. Each step is best-effort because the caller is already
/// failing the handoff, but every failure is logged: a sibling that
/// cannot move back stays beside the destination worker and needs
/// operator attention.
fn rollback_sibling_moves(
    moved: &[&(PathBuf, PathBuf)],
    src_worker_dir: &Path,
    dst_worker_dir: &Path,
) {
    for (src_sib, dst_sib) in moved.iter().rev() {
        if let Err(e) = std::fs::rename(dst_sib, src_sib) {
            tracing::error!(
                from = %dst_sib.display(),
                to = %src_sib.display(),
                %e,
                "do transfer rollback: sibling could not move back to the source worker"
            );
        }
    }
    fsync_dir_logged(src_worker_dir, "rollback");
    fsync_dir_logged(dst_worker_dir, "rollback");
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandoffMove {
    /// Source dir (+ epoch siblings) renamed into the destination.
    Moved,
    /// Destination already has data — the source dir was fenced
    /// provenance; it is renamed aside as `<key>.xfer-quarantine`
    /// (or the next `<key>.xfer-quarantine.<n>` generation when an
    /// earlier quarantine of the key is still retained) for the
    /// stale-sweep to reclaim (never silently dual-served). Also
    /// returned when stranded source siblings of an earlier handoff
    /// would collide with existing destination siblings: the orphans
    /// are quarantined rather than renamed over the newer copies.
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

fn validate_src_worker(src_worker: &str) -> std::io::Result<()> {
    if crate::wf_delete::is_single_component(src_worker) {
        return Ok(());
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        "transfer source worker id is not a single path component",
    ))
}

/// Move `<tenant_dir>/<src_worker>/<class_key>` → `dst_dir`
/// (`<tenant_dir>/<dst_worker>/<class_key>`) including the sibling
/// epoch files. Caller MUST hold the destination's placement lease —
/// the acquire is what fenced the old owner, so after this rename the
/// dst dir is the sole writable copy. Atomicity: each entry moves by
/// one `rename(2)` on the same filesystem (both workers share the
/// tenant root). Sibling destinations are preflighted before
/// anything moves. Siblings move BEFORE the class dir and both worker
/// dirs are fsynced between the two phases, so a crash cannot leave the
/// class dir at the destination while a `wal-replay-pending` marker (or
/// epoch/backup sibling) stays under the source worker. A failed sibling
/// rename rolls the already-moved siblings back to the source worker —
/// a failed handoff returns an error with the source intact, never a
/// placed dir with a lost or orphaned replay marker / backup.
///
/// When the source class dir is already gone but the destination dir
/// exists (an interrupted handoff from an older build), leftover source
/// siblings are moved after it only if none of their destination names
/// exists yet. Otherwise the destination owns newer sibling state and
/// every source orphan is quarantined instead (`Quarantined`), so a
/// stale `.epoch`, `.lease-epoch` or replay marker never replaces the
/// destination's copy.
pub fn move_class_dir(
    tenant_dir: &Path,
    src_worker: &str,
    class_key: &str,
    dst_dir: &Path,
) -> Result<HandoffMove, HandoffError> {
    validate_src_worker(src_worker).map_err(HandoffError::Io)?;
    let src_dir = tenant_dir.join(src_worker).join(class_key);
    let src_worker_dir = tenant_dir.join(src_worker);
    let dst_worker_dir = dst_dir.parent().unwrap_or(tenant_dir);
    if !src_dir.is_dir() {
        // Crash recovery for a handoff interrupted after the class dir
        // rename but before a remaining sibling moved (the order older
        // builds used): complete the leftover sibling moves so the
        // replay-pending marker and epoch files end up beside the
        // destination class dir instead of staying stranded under the
        // source worker.
        if !src_dir.exists() && dst_dir.is_dir() {
            let leftovers: Vec<(PathBuf, PathBuf)> = sibling_paths(&src_worker_dir, class_key)
                .into_iter()
                .filter(|sib| sib.exists())
                .filter_map(|sib| {
                    let name = sib.file_name()?.to_owned();
                    Some((sib, dst_worker_dir.join(name)))
                })
                .collect();
            if !leftovers.is_empty() {
                // This branch runs on every launch that finds the
                // source dir gone and the destination present, and the
                // state it targets is mostly left by older builds, so
                // the destination may have been serving for a while.
                // A destination sibling that already exists is then
                // newer than the stranded source copy: renaming over it
                // would roll back `.epoch` fencing or put a stale
                // replay marker next to newer data, and nothing could
                // restore the overwritten file. Any such conflict means
                // the destination owns its own sibling state, so none of
                // the source orphans is moved; they are all kept aside
                // as quarantine evidence instead (stricter than
                // `check_sibling_destination`, which allows replacing a
                // regular file).
                if let Some((_, conflict)) = leftovers.iter().find(|(_, dst)| entry_present(dst)) {
                    tracing::error!(
                        from_worker = %src_worker,
                        class = %class_key,
                        conflict = %conflict.display(),
                        "do transfer recovery: destination already holds a stranded sibling; quarantining the source orphans instead of overwriting"
                    );
                    quarantine_src(tenant_dir, src_worker, class_key).map_err(HandoffError::Io)?;
                    return Ok(HandoffMove::Quarantined);
                }
                let mut moved: Vec<&(PathBuf, PathBuf)> = Vec::new();
                for pair in &leftovers {
                    match std::fs::rename(&pair.0, &pair.1) {
                        Ok(()) => moved.push(pair),
                        Err(e) => {
                            rollback_sibling_moves(&moved, &src_worker_dir, dst_worker_dir);
                            return Err(HandoffError::Io(e));
                        }
                    }
                }
                if let Err(e) = fsync_worker_dirs(&src_worker_dir, dst_worker_dir) {
                    rollback_sibling_moves(&moved, &src_worker_dir, dst_worker_dir);
                    return Err(HandoffError::Io(e));
                }
                return Ok(HandoffMove::Moved);
            }
        }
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
    let mut moved: Vec<&(PathBuf, PathBuf)> = Vec::new();
    for pair in &siblings {
        match std::fs::rename(&pair.0, &pair.1) {
            Ok(()) => moved.push(pair),
            Err(e) => {
                // Roll back: siblings already moved go back to the
                // source worker so no sibling is stranded away from
                // its dir, then surface the original error (fail
                // closed — the caller retries / refuses).
                rollback_sibling_moves(&moved, &src_worker_dir, dst_worker_dir);
                return Err(HandoffError::Io(e));
            }
        }
    }
    // Make the sibling renames durable BEFORE moving the class dir, so
    // a power loss cannot persist the class-dir rename ahead of them.
    if let Err(e) = fsync_worker_dirs(&src_worker_dir, dst_worker_dir) {
        rollback_sibling_moves(&moved, &src_worker_dir, dst_worker_dir);
        return Err(HandoffError::Io(e));
    }
    if let Err(e) = std::fs::rename(&src_dir, dst_dir) {
        rollback_sibling_moves(&moved, &src_worker_dir, dst_worker_dir);
        return Err(HandoffError::Io(e));
    }
    if let Err(e) = fsync_worker_dirs(&src_worker_dir, dst_worker_dir) {
        // A retry must not observe the destination dir and skip this
        // durability barrier: roll the dir and siblings back to the
        // source when possible so the whole move is retried.
        match std::fs::rename(dst_dir, &src_dir) {
            Ok(()) => rollback_sibling_moves(&moved, &src_worker_dir, dst_worker_dir),
            Err(back) => {
                // The class dir is stuck at the destination. A retry
                // would see the source gone and return `NoLocalSource`
                // without this barrier, so retry the two-dir fsync once
                // here. When it succeeds the move is complete and
                // durable. When it fails too, the handoff still errors:
                // the next attempt launches the destination without the
                // barrier, and a power loss before the kernel flushes
                // the entries can at worst revert the class-dir rename.
                // That leaves the dir at the source with its siblings
                // already durable at the destination (they were synced
                // above), which the normal path then moves again.
                tracing::error!(
                    from_worker = %src_worker,
                    class = %class_key,
                    %e,
                    rename_back = %back,
                    "do transfer: final directory fsync failed and the class dir could not move back; retrying the fsync once"
                );
                match fsync_worker_dirs(&src_worker_dir, dst_worker_dir) {
                    Ok(()) => return Ok(HandoffMove::Moved),
                    Err(retry) => tracing::error!(
                        from_worker = %src_worker,
                        class = %class_key,
                        %retry,
                        "do transfer: final directory fsync retry failed; the move may not be durable"
                    ),
                }
            }
        }
        return Err(HandoffError::Io(e));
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

/// Split `<class_key>.xfer-quarantine<tail>` into its class key and
/// the tail after the quarantine marker; `None` when the name does
/// not name a quarantine-related entry at all.
fn quarantine_prefix_tail(name: &str) -> Option<(&str, &str)> {
    let (class_key, tail) = name.split_once(QUARANTINE_SUFFIX)?;
    if class_key.is_empty() {
        return None;
    }
    Some((class_key, tail))
}

/// `Some((class_key, None))` for the base quarantine name
/// `<key>.xfer-quarantine`, `Some((class_key, Some(n)))` for a
/// generation `<key>.xfer-quarantine.<n>`, `None` for anything else
/// (a `.since` marker, a `-sib-` sibling, an unrelated entry).
fn quarantine_dir_parts(name: &str) -> Option<(&str, Option<u64>)> {
    let (class_key, tail) = quarantine_prefix_tail(name)?;
    if tail.is_empty() {
        return Some((class_key, None));
    }
    let generation = tail.strip_prefix('.')?;
    if generation.is_empty() || !generation.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((class_key, Some(generation.parse().ok()?)))
}

/// True for the name of a quarantined class dir: the base
/// `<key>.xfer-quarantine` or a later generation
/// `<key>.xfer-quarantine.<n>`. Its `.since` marker and `-sib-`
/// siblings deliberately do not match; they belong to the parent
/// entry and are reclaimed with it.
pub fn is_quarantine_dir_name(name: &str) -> bool {
    quarantine_dir_parts(name).is_some()
}

/// The class key a quarantine-related entry name belongs to: the
/// quarantined dir itself (any generation), its `.since` retention
/// marker, or one of its `-sib-` siblings. `None` for anything else.
pub fn quarantine_entry_class_key(name: &str) -> Option<&str> {
    let name = name.strip_suffix(QUARANTINE_SINCE_SUFFIX).unwrap_or(name);
    let (class_key, tail) = quarantine_prefix_tail(name)?;
    if is_quarantine_dir_name(name) {
        return Some(class_key);
    }
    // `<qname>-sib-<sibling>` or `<qname>.<n>-sib-<sibling>`.
    let after_generation = match tail.strip_prefix('.') {
        Some(after_dot) => {
            let digits = after_dot.bytes().take_while(|b| b.is_ascii_digit()).count();
            if digits == 0 {
                return None;
            }
            &after_dot[digits..]
        }
        None => tail,
    };
    let sibling = after_generation.strip_prefix("-sib-")?;
    if sibling.is_empty() {
        return None;
    }
    Some(class_key)
}

/// Pick the quarantine name for `class_key` in `worker_dir`. The
/// first quarantine keeps the base `<key>.xfer-quarantine`; once it
/// exists, each later copy gets `<key>.xfer-quarantine.<n>` with the
/// smallest free generation, so an earlier quarantine is never
/// overwritten before its retention window lapses (#444).
fn next_quarantine_name(worker_dir: &Path, class_key: &str) -> std::io::Result<String> {
    let base = format!("{class_key}{QUARANTINE_SUFFIX}");
    let mut base_used = false;
    let mut max_generation: u64 = 0;
    for entry in std::fs::read_dir(worker_dir)?.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        match quarantine_dir_parts(name) {
            Some((key, generation)) if key == class_key => match generation {
                None => base_used = true,
                Some(generation) => max_generation = max_generation.max(generation),
            },
            _ => {}
        }
    }
    if !base_used {
        return Ok(base);
    }
    Ok(format!("{base}.{}", max_generation.saturating_add(1)))
}

/// Move `<tenant>/<src_worker>/<key>` (+ siblings) aside as
/// `<key>.xfer-quarantine` (or `<key>.xfer-quarantine.<n>` when an
/// earlier quarantine of the same key is still inside its retention
/// window) and stamp the retention marker. Shared by the dst-wins
/// handoff path AND the supervisor's terminal-fenced pending path —
/// both mean "this copy is fenced provenance, keep it for operator
/// recovery, never silently delete".
pub fn quarantine_src(
    tenant_dir: &Path,
    src_worker: &str,
    class_key: &str,
) -> Result<(), std::io::Error> {
    validate_src_worker(src_worker)?;
    let src_dir = tenant_dir.join(src_worker).join(class_key);
    let src_worker_dir = tenant_dir.join(src_worker);
    let siblings: Vec<PathBuf> = sibling_paths(&src_worker_dir, class_key)
        .into_iter()
        .filter(|p| p.exists())
        .collect();
    if !src_dir.is_dir() && siblings.is_empty() {
        // Nothing to preserve; do not stamp a phantom generation for
        // the sweep to carry until retention.
        return Ok(());
    }
    let qname = next_quarantine_name(&src_worker_dir, class_key)?;
    let quarantine = src_worker_dir.join(&qname);
    if src_dir.is_dir() {
        std::fs::rename(&src_dir, &quarantine)?;
    } else {
        // Siblings only (the class dir already left, e.g. stranded
        // handoff siblings): an empty anchor dir reserves this
        // generation, so a later quarantine of the key cannot reuse
        // the name and overwrite these `-sib-` entries, and gives the
        // stale sweep a quarantine dir to expire them with.
        std::fs::create_dir(&quarantine)?;
    }
    for sib in siblings {
        let to = src_worker_dir.join(format!(
            "{qname}-sib-{}",
            sib.file_name().and_then(|n| n.to_str()).unwrap_or("x")
        ));
        if let Err(e) = std::fs::rename(&sib, &to) {
            // Best-effort like the marker: the sibling stays under its
            // own name, so a later handoff or quarantine sees it again.
            tracing::error!(
                from = %sib.display(),
                to = %to.display(),
                %e,
                "do transfer quarantine: sibling could not be moved aside"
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

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "a";

    /// The quarantine name contract: the base entry, every later
    /// generation, and each entry's `.since` marker / `-sib-`
    /// siblings map to the class key, while unrelated names do not.
    #[test]
    fn quarantine_names_map_to_their_class() {
        let base = format!("{KEY}{QUARANTINE_SUFFIX}");
        let generation = format!("{base}.2");
        for dir in [&base, &generation] {
            assert!(is_quarantine_dir_name(dir), "{dir} is a quarantine dir");
            assert_eq!(quarantine_entry_class_key(dir), Some(KEY));
        }
        for owned in [
            format!("{base}{QUARANTINE_SINCE_SUFFIX}"),
            format!("{generation}{QUARANTINE_SINCE_SUFFIX}"),
            format!("{base}-sib-{KEY}.replaced-bak"),
            format!("{generation}-sib-{KEY}.replaced-bak.1-1700000000000"),
        ] {
            assert!(!is_quarantine_dir_name(&owned), "{owned} is no dir entry");
            assert_eq!(quarantine_entry_class_key(&owned), Some(KEY));
        }
        for unrelated in [
            format!("{KEY}.replaced-bak"),
            format!("{KEY}.replaced-bak.1-1700000000000"),
            format!("{KEY}.lease-epoch"),
            format!("{KEY}{QUARANTINE_SUFFIX}-sib-"),
            KEY.to_string(),
        ] {
            assert!(!is_quarantine_dir_name(&unrelated));
            assert_eq!(
                quarantine_entry_class_key(&unrelated),
                None,
                "{unrelated} has no quarantine class key"
            );
        }
    }

    #[test]
    fn move_class_dir_recovers_marker_left_after_class_dir_move() {
        let dir = tempfile::tempdir().unwrap();
        let tenant = dir.path().join("do");
        let key = "a".repeat(64);
        let src_marker = tenant.join("w1").join(format!("{key}.wal-replay-pending"));
        let dst = tenant.join("w2").join(&key);
        let dst_marker = tenant.join("w2").join(format!("{key}.wal-replay-pending"));
        // Simulated crash state: the class dir already moved, but the
        // pending marker was still under the source worker.
        std::fs::create_dir_all(&dst).unwrap();
        std::fs::write(dst.join("obj1.sqlite"), b"db").unwrap();
        std::fs::create_dir_all(src_marker.parent().unwrap()).unwrap();
        std::fs::write(&src_marker, b"{\"snap_epoch\":5}").unwrap();

        let moved = move_class_dir(&tenant, "w1", &key, &dst).unwrap();
        assert_eq!(moved, HandoffMove::Moved);
        assert!(!src_marker.exists(), "source marker is recovered");
        assert_eq!(
            std::fs::read(&dst_marker).unwrap(),
            b"{\"snap_epoch\":5}",
            "pending marker ends up beside the destination class dir"
        );
    }

    /// Recovery must never rename a stranded source sibling over an
    /// existing destination sibling: the destination copy is newer (a
    /// rolled-back `.epoch` undoes fencing, a stale replay marker would
    /// replay an old chain over newer data). Any conflict quarantines
    /// every source orphan, including the non-conflicting
    /// `.lease-epoch`, and leaves the destination untouched.
    #[test]
    fn move_class_dir_recovery_keeps_newer_destination_siblings() {
        let dir = tempfile::tempdir().unwrap();
        let tenant = dir.path().join("do");
        let key = "a".repeat(64);
        let src_worker = tenant.join("w1");
        let dst_worker = tenant.join("w2");
        let dst = dst_worker.join(&key);
        std::fs::create_dir_all(&dst).unwrap();
        std::fs::write(dst.join("obj1.sqlite"), b"newer-db").unwrap();
        std::fs::create_dir_all(&src_worker).unwrap();
        let sibling = |worker: &PathBuf, suffix: &str| worker.join(format!("{key}{suffix}"));
        // The destination has been serving: its own epoch and marker.
        std::fs::write(sibling(&dst_worker, ".epoch"), b"9").unwrap();
        std::fs::write(sibling(&dst_worker, ".wal-replay-pending"), b"newer").unwrap();
        // Stale copies stranded at the source by an older build.
        std::fs::write(sibling(&src_worker, ".epoch"), b"3").unwrap();
        std::fs::write(sibling(&src_worker, ".wal-replay-pending"), b"stale").unwrap();
        std::fs::write(sibling(&src_worker, ".lease-epoch"), b"3").unwrap();

        let moved = move_class_dir(&tenant, "w1", &key, &dst).unwrap();
        assert_eq!(moved, HandoffMove::Quarantined);
        assert_eq!(
            std::fs::read(sibling(&dst_worker, ".epoch")).unwrap(),
            b"9",
            "destination epoch is not rolled back"
        );
        assert_eq!(
            std::fs::read(sibling(&dst_worker, ".wal-replay-pending")).unwrap(),
            b"newer",
            "destination replay marker is not replaced"
        );
        assert!(
            !sibling(&dst_worker, ".lease-epoch").exists(),
            "no source orphan moves once any sibling conflicts"
        );
        assert_eq!(std::fs::read(dst.join("obj1.sqlite")).unwrap(), b"newer-db");
        let qname = format!("{key}{QUARANTINE_SUFFIX}");
        assert!(
            src_worker.join(&qname).is_dir(),
            "an anchor dir reserves the generation for the sweep"
        );
        assert!(src_worker
            .join(format!("{qname}{QUARANTINE_SINCE_SUFFIX}"))
            .is_file());
        for (suffix, body) in [
            (".epoch", &b"3"[..]),
            (".wal-replay-pending", &b"stale"[..]),
            (".lease-epoch", &b"3"[..]),
        ] {
            assert!(
                !sibling(&src_worker, suffix).exists(),
                "{suffix} left its stranded name"
            );
            assert_eq!(
                std::fs::read(src_worker.join(format!("{qname}-sib-{key}{suffix}"))).unwrap(),
                body,
                "{suffix} is kept as quarantine evidence"
            );
        }

        // Nothing is left to recover: the next launch is a plain
        // `NoLocalSource` and the destination still keeps its copies.
        let again = move_class_dir(&tenant, "w1", &key, &dst).unwrap();
        assert_eq!(again, HandoffMove::NoLocalSource);
        assert_eq!(std::fs::read(sibling(&dst_worker, ".epoch")).unwrap(), b"9");
        assert_eq!(
            std::fs::read(sibling(&dst_worker, ".wal-replay-pending")).unwrap(),
            b"newer"
        );
    }

    #[test]
    fn move_class_dir_recovery_fsync_failure_rolls_marker_back() {
        let dir = tempfile::tempdir().unwrap();
        let tenant = dir.path().join("do");
        let key = "a".repeat(64);
        let dst_worker = tenant.join("w2");
        let dst = dst_worker.join(&key);
        std::fs::create_dir_all(&dst).unwrap();
        std::fs::write(dst.join("obj1.sqlite"), b"db").unwrap();
        let src_marker = tenant.join("w1").join(format!("{key}.wal-replay-pending"));
        std::fs::create_dir_all(src_marker.parent().unwrap()).unwrap();
        std::fs::write(&src_marker, b"pending").unwrap();

        {
            let _guard = crate::do_snapshot::fsync_faults::block(&dst_worker);
            let err = move_class_dir(&tenant, "w1", &key, &dst).unwrap_err();
            assert!(matches!(err, HandoffError::Io(_)));
        }
        assert!(
            src_marker.exists(),
            "marker stays at the source when recovery fsync fails"
        );
        assert!(
            !dst_worker
                .join(format!("{key}.wal-replay-pending"))
                .exists(),
            "failed recovery does not leave a second marker at destination"
        );

        let moved = move_class_dir(&tenant, "w1", &key, &dst).unwrap();
        assert_eq!(moved, HandoffMove::Moved);
        assert!(dst_worker
            .join(format!("{key}.wal-replay-pending"))
            .exists());
        assert!(!src_marker.exists());
    }

    #[test]
    fn move_class_dir_fsync_failure_rolls_siblings_back() {
        let dir = tempfile::tempdir().unwrap();
        let tenant = dir.path().join("do");
        let key = "a".repeat(64);
        let src = tenant.join("w1").join(&key);
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("obj1.sqlite"), b"db").unwrap();
        let src_marker = tenant.join("w1").join(format!("{key}.wal-replay-pending"));
        std::fs::write(&src_marker, b"pending").unwrap();
        let dst_worker = tenant.join("w2");
        let dst = dst_worker.join(&key);

        {
            let _guard = crate::do_snapshot::fsync_faults::block(&dst_worker);
            let err = move_class_dir(&tenant, "w1", &key, &dst).unwrap_err();
            assert!(matches!(err, HandoffError::Io(_)));
        }
        assert!(
            src.join("obj1.sqlite").exists(),
            "class dir stays at source on failed fsync"
        );
        assert!(src_marker.exists(), "sibling marker rolled back to source");
        assert!(!dst_worker
            .join(format!("{key}.wal-replay-pending"))
            .exists());

        let moved = move_class_dir(&tenant, "w1", &key, &dst).unwrap();
        assert_eq!(moved, HandoffMove::Moved);
        assert!(dst.join("obj1.sqlite").exists());
        assert!(dst_worker
            .join(format!("{key}.wal-replay-pending"))
            .exists());
    }

    #[test]
    fn move_class_dir_final_fsync_failure_rolls_back_all() {
        let dir = tempfile::tempdir().unwrap();
        let tenant = dir.path().join("do");
        let key = "a".repeat(64);
        let src_worker = tenant.join("w1");
        let src = src_worker.join(&key);
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("obj1.sqlite"), b"db").unwrap();
        let src_marker = src_worker.join(format!("{key}.wal-replay-pending"));
        std::fs::write(&src_marker, b"pending").unwrap();
        let dst_worker = tenant.join("w2");
        let dst = dst_worker.join(&key);
        let dst_marker = dst_worker.join(format!("{key}.wal-replay-pending"));

        {
            // First fsync (sibling phase) passes, final fsync after the
            // class-dir rename fails.
            let _guard = crate::do_snapshot::fsync_faults::fail_after(&src_worker, 1);
            let err = move_class_dir(&tenant, "w1", &key, &dst).unwrap_err();
            assert!(matches!(err, HandoffError::Io(_)));
        }
        assert!(
            src.join("obj1.sqlite").exists(),
            "class dir rolled back to source on failed final fsync"
        );
        assert!(src_marker.exists(), "sibling marker rolled back to source");
        assert!(!dst.exists(), "no class dir left at destination");
        assert!(!dst_marker.exists(), "no marker left at destination");

        let moved = move_class_dir(&tenant, "w1", &key, &dst).unwrap();
        assert_eq!(moved, HandoffMove::Moved);
        assert!(dst.join("obj1.sqlite").exists());
        assert!(dst_marker.exists());
        assert!(!src_marker.exists());
    }

    /// The next name is the base until it is taken, then the smallest
    /// free generation above every existing one. Marker and sibling
    /// entries never make a generation look occupied.
    #[test]
    fn next_quarantine_name_skips_existing_generations() {
        let dir = tempfile::tempdir().unwrap();
        let base = format!("{KEY}{QUARANTINE_SUFFIX}");
        assert_eq!(next_quarantine_name(dir.path(), KEY).unwrap(), base);

        std::fs::create_dir_all(dir.path().join(&base)).unwrap();
        std::fs::write(
            dir.path().join(format!("{base}{QUARANTINE_SINCE_SUFFIX}")),
            b"1",
        )
        .unwrap();
        assert_eq!(
            next_quarantine_name(dir.path(), KEY).unwrap(),
            format!("{base}.1")
        );

        std::fs::create_dir_all(dir.path().join(format!("{base}.1"))).unwrap();
        std::fs::create_dir_all(dir.path().join(format!("{base}.1-sib-{KEY}.epoch"))).unwrap();
        assert_eq!(
            next_quarantine_name(dir.path(), KEY).unwrap(),
            format!("{base}.2")
        );

        std::fs::create_dir_all(dir.path().join(format!("{base}.3"))).unwrap();
        assert_eq!(
            next_quarantine_name(dir.path(), KEY).unwrap(),
            format!("{base}.4")
        );
    }
}
