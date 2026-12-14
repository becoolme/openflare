//! Analytics Engine object-store sync: lift immutable parquet part files from
//! `<work>/ae/out/<seg>/<dataset>/dt=<day>/part-*.parquet` into the object store
//! under the byte-identical key layout `ae/<seg>/<dataset>/dt=<day>/<part>`.
//!
//! Parts are content-derived and immutable once renamed into place, so upload
//! is idempotent: a crash anywhere in the loop just re-heads and re-uploads.
//! This pass is also the durability story — pod-local disk loss no longer
//! loses accepted events — and the query path prerequisite (multi-pod cells
//! must read one shared copy; fan-out aggregation would be wrong).

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// Default scan interval.
pub const DEFAULT_INTERVAL: Duration = Duration::from_secs(60);
/// Per-part read cap: skip (and count) anything larger rather than
/// buffering unbounded bytes in memory.
pub const MAX_PART_BYTES: u64 = 256 * 1024 * 1024;
/// Bounded work per pass — a large backlog costs passes, never memory.
pub const MAX_FILES_PER_PASS: usize = 64;

pub struct AeSync {
    store: Arc<dyn of_objstore::ObjectStore>,
    out_root: PathBuf,
    interval: Duration,
    /// Basenames already uploaded this process (key shape is immutable, so a
    /// hit means the object exists unless an operator deleted it out-of-band —
    /// startup reconciliation re-heads everything once).
    synced: HashSet<PathBuf>,
}

/// One pass over the tree, exposed for tests. Returns `(uploaded, errors, scanned)`.
pub async fn sync_pass(sync: &mut AeSync) -> (u64, u64, u64) {
    // Prune history: retention deletes expired local partitions
    // without telling this process, so entries for files that no
    // longer exist are dead weight — memory and the per-pass walk
    // would otherwise grow with every part ever uploaded.
    sync.synced
        .retain(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file()));
    // Collect at most MAX_FILES_PER_PASS *unsynced* candidates: the
    // budget counts candidates actually examined, not total history,
    // so a large synced prefix cannot starve new parts.
    let mut candidates: Vec<PathBuf> = Vec::new();
    collect_unsynced_parts(
        &sync.out_root,
        &sync.synced,
        &mut candidates,
        MAX_FILES_PER_PASS,
    );
    let (mut uploaded, mut errors, mut scanned) = (0u64, 0u64, 0u64);
    for path in candidates {
        scanned += 1;
        let Some(key) = object_key(&sync.out_root, &path) else {
            continue;
        };
        match head_then_upload(&sync.store, &key, &path).await {
            Ok(did_upload) => {
                sync.synced.insert(path);
                if did_upload {
                    uploaded += 1;
                }
            }
            Err(e) => {
                errors += 1;
                tracing::warn!(error = %e, path = %path.display(), "ae sync upload failed; retrying next pass");
            }
        }
    }
    (uploaded, errors, scanned)
}

/// Depth-first collection of not-yet-synced `part-*.parquet` files,
/// stopping once `cap` candidates are collected. Already-synced files
/// are skipped during the walk (counted nowhere), so the walk cost is
/// bounded by the live tree, not by cumulative upload history.
/// Never follows symlinks out of the tree (the flush writes real
/// files only; a symlinked part is operator interference — skip it
/// closed).
fn collect_unsynced_parts(
    dir: &Path,
    synced: &HashSet<PathBuf>,
    out: &mut Vec<PathBuf>,
    cap: usize,
) {
    if out.len() >= cap {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if out.len() >= cap {
            return;
        }
        let path = entry.path();
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.is_dir() {
            collect_unsynced_parts(&path, synced, out, cap);
        } else if meta.is_file()
            && entry.file_name().to_string_lossy().starts_with("part-")
            && entry.file_name().to_string_lossy().ends_with(".parquet")
            && !synced.contains(&path)
        {
            out.push(path);
        }
    }
}

/// `out/<seg>/<dataset>/dt=<day>/<name>` → `ae/<seg>/<dataset>/dt=<day>/<name>`.
fn object_key(root: &Path, part: &Path) -> Option<String> {
    let rel = part.strip_prefix(root).ok()?;
    let mut key = String::from("ae/");
    for (i, comp) in rel.components().enumerate() {
        if i > 0 {
            key.push('/');
        }
        key.push_str(&comp.as_os_str().to_string_lossy());
    }
    Some(key)
}

/// Upload when the object is absent. Parts are immutable, so an existing
/// object is definitionally the same bytes — no etag comparison needed.
async fn head_then_upload(
    store: &Arc<dyn of_objstore::ObjectStore>,
    key: &str,
    path: &Path,
) -> Result<bool, String> {
    match store.head(key).await {
        Ok(Some(_)) => return Ok(false),
        Ok(None) => {}
        Err(e) => return Err(format!("head: {e}")),
    }
    let meta = std::fs::metadata(path).map_err(|e| format!("stat: {e}"))?;
    if meta.len() > MAX_PART_BYTES {
        crate::metrics::registry().inc("of_host_ae_sync_oversize_total", &[], 1.0);
        return Err(format!("part exceeds {} bytes", MAX_PART_BYTES));
    }
    let bytes = std::fs::read(path).map_err(|e| format!("read: {e}"))?;
    store
        .put(key, &bytes)
        .await
        .map_err(|e| format!("put: {e}"))?;
    Ok(true)
}

impl AeSync {
    pub fn new(store: Arc<dyn of_objstore::ObjectStore>, data_root: &Path) -> Self {
        Self {
            store,
            out_root: data_root.join("out"),
            interval: DEFAULT_INTERVAL,
            synced: HashSet::new(),
        }
    }

    /// Periodic loop; exits on the shutdown watch after one final pass so a
    /// graceful stop does not strand freshly written parts.
    pub async fn run(mut self, mut shutdown: tokio::sync::watch::Receiver<bool>) {
        loop {
            let (uploaded, errors, scanned) = sync_pass(&mut self).await;
            if uploaded > 0 || errors > 0 {
                crate::metrics::registry().inc(
                    "of_host_ae_sync_uploaded_total",
                    &[],
                    uploaded as f64,
                );
                crate::metrics::registry().inc("of_host_ae_sync_errors_total", &[], errors as f64);
                tracing::info!(uploaded, errors, scanned, "ae sync pass");
            }
            tokio::select! {
                _ = tokio::time::sleep(self.interval) => {}
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        let (uploaded, _, _) = sync_pass(&mut self).await;
                        if uploaded > 0 {
                            tracing::info!(uploaded, "ae sync final pass");
                        }
                        return;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn object_key_mirrors_layout() {
        let root = Path::new("/work/ae/out");
        let part = root.join("segX/weather/dt=2026-01-02/part-abcd1234-0.parquet");
        assert_eq!(
            object_key(root, &part).as_deref(),
            Some("ae/segX/weather/dt=2026-01-02/part-abcd1234-0.parquet")
        );
    }

    #[tokio::test]
    async fn pass_uploads_missing_and_skips_synced() {
        let store: Arc<dyn of_objstore::ObjectStore> = Arc::new(of_objstore::MemoryStore::new());
        let tmp = tempfile::tempdir().unwrap();
        let day = tmp.path().join("out/segX/weather/dt=2026-01-02");
        std::fs::create_dir_all(&day).unwrap();
        std::fs::write(day.join("part-abcd1234-0.parquet"), b"parquet-bytes").unwrap();
        // Non-part files are never touched.
        std::fs::write(day.join("notes.txt"), b"x").unwrap();

        let mut sync = AeSync::new(store.clone(), tmp.path());
        let (uploaded, errors, scanned) = sync_pass(&mut sync).await;
        assert_eq!((uploaded, errors, scanned), (1, 0, 1));
        let obj = store
            .get("ae/segX/weather/dt=2026-01-02/part-abcd1234-0.parquet")
            .await
            .unwrap()
            .expect("uploaded");
        assert_eq!(obj.body, b"parquet-bytes");

        // Second pass: the in-memory set short-circuits before any head.
        let (uploaded, errors, _) = sync_pass(&mut sync).await;
        assert_eq!((uploaded, errors), (0, 0));

        // A new process (empty synced set) reconciles via head: no re-upload.
        let mut fresh = AeSync::new(store.clone(), tmp.path());
        let (uploaded, errors, scanned) = sync_pass(&mut fresh).await;
        assert_eq!((uploaded, errors, scanned), (0, 0, 1));

        // A late-arriving part is picked up on the next pass.
        std::fs::write(day.join("part-abcd1234-1.parquet"), b"more").unwrap();
        let (uploaded, errors, _) = sync_pass(&mut fresh).await;
        assert_eq!((uploaded, errors), (1, 0));
    }

    /// Retention deletes local parts without telling the sync loop:
    /// the next pass must forget the vanished path (bounded memory),
    /// and a large synced history must not starve a new part past
    /// `MAX_FILES_PER_PASS`.
    #[tokio::test]
    async fn pass_prunes_vanished_synced_paths_and_finds_new_parts() {
        let store: Arc<dyn of_objstore::ObjectStore> = Arc::new(of_objstore::MemoryStore::new());
        let tmp = tempfile::tempdir().unwrap();
        let day = tmp.path().join("out/segX/weather/dt=2026-01-02");
        std::fs::create_dir_all(&day).unwrap();
        // More parts than one pass may upload.
        let total = MAX_FILES_PER_PASS + 6;
        for i in 0..total {
            std::fs::write(day.join(format!("part-{i:04}-0.parquet")), b"x").unwrap();
        }
        let mut sync = AeSync::new(store.clone(), tmp.path());
        // Drain the backlog over successive passes.
        for _ in 0..10 {
            let (uploaded, errors, _) = sync_pass(&mut sync).await;
            assert_eq!(errors, 0);
            if uploaded == 0 {
                break;
            }
        }
        assert_eq!(sync.synced.len(), total, "all parts synced");

        // A part arriving after the backlog must be found immediately,
        // not crowded out by the synced history.
        let late = day.join("part-late-0.parquet");
        std::fs::write(&late, b"late").unwrap();
        let (uploaded, errors, scanned) = sync_pass(&mut sync).await;
        assert_eq!((uploaded, errors, scanned), (1, 0, 1));

        // Retention removes two synced parts locally; the next pass
        // prunes exactly those entries from the in-memory set.
        std::fs::remove_file(day.join("part-0000-0.parquet")).unwrap();
        std::fs::remove_file(&late).unwrap();
        let _ = sync_pass(&mut sync).await;
        assert_eq!(sync.synced.len(), total - 1);
        assert!(!sync.synced.contains(&day.join("part-0000-0.parquet")));
        assert!(!sync.synced.contains(&late));
    }

    #[tokio::test]
    async fn oversize_part_fails_closed_without_upload() {
        let store: Arc<dyn of_objstore::ObjectStore> = Arc::new(of_objstore::MemoryStore::new());
        let tmp = tempfile::tempdir().unwrap();
        let day = tmp.path().join("out/segX/weather/dt=2026-01-02");
        std::fs::create_dir_all(&day).unwrap();
        let part = day.join("part-big-0.parquet");
        std::fs::write(&part, b"x").unwrap();
        // Lie about size by patching metadata is not portable; instead exercise the branch
        // through a sparse file.
        let f = std::fs::OpenOptions::new().write(true).open(&part).unwrap();
        f.set_len(MAX_PART_BYTES + 1).unwrap();
        drop(f);
        let mut sync = AeSync::new(store.clone(), tmp.path());
        let (_, errors, _) = sync_pass(&mut sync).await;
        assert_eq!(errors, 1);
        assert!(store
            .head("ae/segX/weather/dt=2026-01-02/part-big-0.parquet")
            .await
            .unwrap()
            .is_none());
    }
}
