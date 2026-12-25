//! Startup recovery and visibility for the dedicated snapshot staging root.
//!
//! Every entry directly under `tmp_root` is private scratch state owned by one
//! snapshot attempt. Attempts remove their entry on every completion path, so
//! anything still present before the host starts its first snapshot is by
//! definition orphaned by a crash or kill and can be reclaimed.

use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Remove one dedicated staging directory even if the snapshot attempt
/// panics before returning its result. Removal remains best-effort: the
/// startup sweep is the backstop for an unclean process exit or an I/O error
/// here.
pub(crate) struct StagingCleanup<'a> {
    path: &'a Path,
}

impl<'a> StagingCleanup<'a> {
    pub(crate) fn new(path: &'a Path) -> Self {
        Self { path }
    }
}

impl Drop for StagingCleanup<'_> {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.path);
    }
}

/// Result of the startup staging sweep.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotStagingSweep {
    pub entries: usize,
    pub bytes: u64,
    /// Entries that could not be read or removed. The sweep is best-effort;
    /// startup continues and the caller logs this count as a warning.
    pub failed: usize,
}

/// Metadata-only recursive size. Symlinks contribute only their own metadata
/// and are never followed; disappearing entries (a concurrent cleanup) are
/// treated as zero because this value is observational, not authoritative.
fn tree_size(path: &Path) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![path.to_path_buf()];
    while let Some(path) = stack.pop() {
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.is_dir() && !meta.file_type().is_symlink() {
            if let Ok(entries) = std::fs::read_dir(&path) {
                for entry in entries.flatten() {
                    stack.push(entry.path());
                }
            }
        } else {
            total = total.saturating_add(meta.len());
        }
    }
    total
}

/// Remove every orphaned staging entry left in the dedicated snapshot staging
/// root. Call only before any snapshot can start in this process. Returns the
/// number of removed entries and their approximate recursive bytes.
pub fn sweep_stale_snapshot_temps(root: &Path) -> SnapshotStagingSweep {
    // A leftover symlink must never redirect the wholesale sweep into a
    // directory outside the dedicated staging root. Startup removes only a
    // real directory's entries; a non-directory or unreadable root is one
    // failed sweep item so the operator gets the warning instead of silence.
    let root_meta = match std::fs::symlink_metadata(root) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return SnapshotStagingSweep::default()
        }
        Err(_) => {
            return SnapshotStagingSweep {
                failed: 1,
                ..SnapshotStagingSweep::default()
            }
        }
    };
    if !root_meta.is_dir() || root_meta.file_type().is_symlink() {
        return SnapshotStagingSweep {
            failed: 1,
            ..SnapshotStagingSweep::default()
        };
    }
    let Ok(entries) = std::fs::read_dir(root) else {
        return SnapshotStagingSweep {
            failed: 1,
            ..SnapshotStagingSweep::default()
        };
    };
    let mut swept = SnapshotStagingSweep::default();
    for entry in entries {
        let Ok(entry) = entry else {
            swept.failed += 1;
            continue;
        };
        let path = entry.path();
        let bytes = tree_size(&path);
        let gone = match entry.file_type() {
            Ok(t) if t.is_dir() && !t.is_symlink() => std::fs::remove_dir_all(&path).is_ok(),
            Ok(_) => std::fs::remove_file(&path).is_ok(),
            Err(_) => false,
        };
        if gone {
            swept.entries += 1;
            swept.bytes = swept.bytes.saturating_add(bytes);
        } else {
            swept.failed += 1;
        }
    }
    swept
}

/// Log the startup sweep outcome, including a warning when entries remain
/// because they could not be removed.
pub fn log_staging_sweep(root: &Path, swept: SnapshotStagingSweep) {
    if swept.entries > 0 {
        tracing::info!(
            entries = swept.entries,
            bytes = swept.bytes,
            "do snapshot: removed stale staging entries"
        );
    }
    if swept.failed > 0 {
        tracing::warn!(
            entries = swept.failed,
            root = %root.display(),
            "do snapshot: some stale staging entries could not be removed"
        );
    }
}

/// Publish the current recursive staging bytes at most once every few seconds
/// process-wide. Tenant actors share one host staging root; the throttle keeps
/// many actors from duplicating the same metadata walk on their ticks.
pub(crate) fn record_staging_bytes_metric(root: &Path) {
    static LAST_SCAN: Mutex<Option<Instant>> = Mutex::new(None);
    const SCAN_INTERVAL: Duration = Duration::from_secs(5);
    {
        let mut last = LAST_SCAN.lock().unwrap();
        let now = Instant::now();
        if last.is_some_and(|t| now.duration_since(t) < SCAN_INTERVAL) {
            return;
        }
        *last = Some(now);
    }
    crate::metrics::registry().set(
        "of_host_do_snapshot_staging_bytes",
        &[],
        tree_size(root) as f64,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_sweep_removes_every_staging_leftover() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("snap-class-1-0")).unwrap();
        std::fs::write(root.path().join("snap-class-1-0").join("x.sqlite"), b"abc").unwrap();
        std::fs::write(root.path().join("predeploy-class-2-1-0"), b"z").unwrap();
        let swept = sweep_stale_snapshot_temps(root.path());
        assert_eq!(swept.entries, 2);
        assert!(swept.bytes >= 4);
        assert!(std::fs::read_dir(root.path()).unwrap().next().is_none());
        assert_eq!(
            sweep_stale_snapshot_temps(&root.path().join("missing")),
            SnapshotStagingSweep::default()
        );
    }

    #[cfg(unix)]
    #[test]
    fn startup_sweep_refuses_a_symlinked_staging_root() {
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        let victim = outside.join("victim");
        std::fs::write(&victim, b"keep").unwrap();
        let root = dir.path().join("do-snap-tmp");
        std::os::unix::fs::symlink(&outside, &root).unwrap();
        let swept = sweep_stale_snapshot_temps(&root);
        assert_eq!(swept.entries, 0);
        assert_eq!(swept.failed, 1);
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
    }
}
