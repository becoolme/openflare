//! Durable filesystem helpers for the replay-pending marker.

use std::path::Path;

use super::{sibling_replay_pending_file, PlacementScope};

/// Flush a directory's entry table so renames and removals just made in
/// it survive a power loss. A process crash alone does not reorder them,
/// but a power loss can drop the directory entry after the caller has
/// already observed the operation succeed.
pub(crate) fn fsync_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(test)]
    if super::fsync_faults::should_fail(dir) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "injected directory fsync failure",
        ));
    }
    std::fs::File::open(dir)?.sync_all()
}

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
