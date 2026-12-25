//! Rotated `.replaced-bak` generations kept beside a class dir when a
//! restore swaps the local copy out: naming, scanning and pruning.
//! Split out of `do_snapshot.rs` to keep that file inside its size
//! budget.

use super::*;

/// Backup rotation policy per class. Count is the primary bound; the
/// byte cap is a safety valve for pathological classes. The newest
/// generation is never deleted by the byte cap: deleting the only
/// evidence of the dir just swapped out would defeat the backup.
pub(super) const REPLACED_BAK_KEEP: usize = 2;
pub(super) const REPLACED_BAK_MAX_TOTAL_BYTES: u64 = 2 * (1 << 30);

pub(super) fn unix_ms_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// `<uniqueKey>.replaced-bak.<epoch>-<ms>` beside the class dir. Two
/// replaces in the same millisecond must still produce two names, so a
/// collision advances the label deterministically until it is unique.
pub(super) fn fresh_replaced_backup_path(scope: &PlacementScope, epoch: u64) -> PathBuf {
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
pub(super) fn replaced_backup_generation(name: &str, class_key: &str) -> Option<(u64, u64)> {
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
pub(super) fn prune_replaced_backups(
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
