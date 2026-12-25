//! Source-file fingerprints for unchanged pre-deploy snapshot reuse.
//!
//! The backup image in a snapshot is not byte-comparable with the live class
//! directory (SQLite online backup folds WAL state into the image). These
//! marks therefore hash the live source files and their data-bearing SQLite
//! sidecars both before and after the image is taken; only an equal pair is
//! attached. A later deploy may reuse the pin only when the complete file set
//! and every hash still match exactly. Any missing mark, read error, extra
//! file or mismatch returns `false`; that is always safe because the caller
//! falls back to the existing full snapshot path.

use of_sql::do_snap::{valid_relpath_pub, SnapSourceFileMark, SnapSourceMark, SnapshotMeta};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

fn stopped(deadline: Option<Instant>, cancel: Option<&AtomicBool>) -> bool {
    deadline.is_some_and(|d| Instant::now() >= d)
        || cancel.is_some_and(|c| c.load(Ordering::SeqCst))
}

fn hash_file(
    path: &Path,
    deadline: Option<Instant>,
    cancel: Option<&AtomicBool>,
) -> Option<SnapSourceFileMark> {
    use std::io::Read;
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let mut file = std::fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        if stopped(deadline, cancel) {
            return None;
        }
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(SnapSourceFileMark {
        size: meta.len(),
        sha256: hex::encode(hasher.finalize()),
    })
}

fn suffixed(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

/// Hash a SQLite data sidecar. Missing and zero-length sidecars both map to
/// `None`: neither carries any committed bytes, and canonicalising them avoids
/// treating workerd's clean-close unlink as a data change. Any other read or
/// shape error makes the whole mark unavailable.
fn hash_sidecar(
    path: &Path,
    suffix: &str,
    deadline: Option<Instant>,
    cancel: Option<&AtomicBool>,
) -> Option<Option<SnapSourceFileMark>> {
    let sidecar = suffixed(path, suffix);
    let meta = match std::fs::symlink_metadata(&sidecar) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(None),
        Err(_) => return None,
    };
    if !meta.is_file() {
        return None;
    }
    if meta.len() == 0 {
        return Some(None);
    }
    hash_file(&sidecar, deadline, cancel).map(Some)
}

fn capture_mark(
    root: &Path,
    rel: &str,
    sqlite: bool,
    deadline: Option<Instant>,
    cancel: Option<&AtomicBool>,
) -> Option<SnapSourceMark> {
    if !valid_relpath_pub(rel) {
        return None;
    }
    let path = root.join(rel);
    let file = hash_file(&path, deadline, cancel)?;
    let (wal, journal) = if sqlite {
        (
            hash_sidecar(&path, "-wal", deadline, cancel)?,
            hash_sidecar(&path, "-journal", deadline, cancel)?,
        )
    } else {
        (None, None)
    };
    Some(SnapSourceMark {
        path: rel.to_string(),
        file,
        wal,
        journal,
    })
}

fn is_sqlite_data_name(name: &str) -> bool {
    name.ends_with(".sqlite") || name.ends_with(".sqlite3") || name.ends_with(".db")
}

/// Capture marks for the complete live data-file set, independent of a
/// snapshot manifest. `None` means unusable for any reason (race, unreadable
/// file, deadline or unsafe shape) and merely disables unchanged reuse.
pub(crate) fn capture_source_marks(
    class_dir: &Path,
    deadline: Option<Instant>,
    cancel: Option<&AtomicBool>,
) -> Option<Vec<SnapSourceMark>> {
    let files = collect_data_files(class_dir)?;
    let mut marks = Vec::with_capacity(files.len());
    for rel in files {
        marks.push(capture_mark(
            class_dir,
            &rel,
            is_sqlite_data_name(&rel),
            deadline,
            cancel,
        )?);
    }
    Some(marks)
}

/// Attach source marks only when the post-image capture is byte-for-byte the
/// same physical state captured before the image began. A write during the
/// backup can otherwise leave the live hash ahead of the snapshot image while
/// still looking stable to a capture made only after the copy. Any unreadable
/// file (or the deadline) leaves the manifest unmarked and simply disables
/// unchanged reuse for that snapshot.
pub(crate) fn attach_source_marks(
    class_dir: &Path,
    meta: &mut SnapshotMeta,
    before: Option<Vec<SnapSourceMark>>,
    deadline: Option<Instant>,
    cancel: Option<&AtomicBool>,
) {
    let mut after = Vec::with_capacity(meta.files.len());
    for file in &meta.files {
        let Some(mark) = capture_mark(class_dir, &file.path, file.sqlite, deadline, cancel) else {
            meta.source_marks.clear();
            return;
        };
        after.push(mark);
    }
    if before.as_deref() == Some(after.as_slice()) {
        meta.source_marks = after;
    } else {
        meta.source_marks.clear();
    }
}

fn is_sidecar_name(name: &str) -> bool {
    name.ends_with("-wal") || name.ends_with("-shm") || name.ends_with("-journal")
}

/// Enumerate the data files exactly as snapshot collection does: recurse into
/// real directories, skip SQLite sidecars, and fail closed on symlinks,
/// non-files and races. The count cap matches snapshot collection so a huge
/// unexpected tree never turns reuse detection into an unbounded walk.
fn collect_data_files(root: &Path) -> Option<BTreeSet<String>> {
    let mut out = BTreeSet::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).ok()? {
            let entry = entry.ok()?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if is_sidecar_name(&name) {
                continue;
            }
            let path = entry.path();
            let file_type = entry.file_type().ok()?;
            if file_type.is_symlink() {
                return None;
            }
            if file_type.is_dir() {
                stack.push(path);
                continue;
            }
            if !file_type.is_file() {
                return None;
            }
            let rel = path
                .strip_prefix(root)
                .ok()?
                .to_string_lossy()
                .replace('\\', "/");
            if !valid_relpath_pub(&rel) || is_sidecar_name(&rel) {
                return None;
            }
            out.insert(rel);
            if out.len() > of_sql::do_snap::SNAP_MAX_FILES {
                return None;
            }
        }
    }
    Some(out)
}

/// Whether the live class directory is exactly the physical source state
/// fingerprinted in `meta`. This is deliberately exact rather than a heuristic:
/// reuse is allowed only when the file set and every content hash match.
pub(crate) fn source_matches_marks(
    class_dir: &Path,
    meta: &SnapshotMeta,
    deadline: Option<Instant>,
    cancel: Option<&AtomicBool>,
) -> bool {
    if meta.files.is_empty() || meta.source_marks.len() != meta.files.len() {
        return false;
    }
    let expected: BTreeSet<String> = match meta
        .files
        .iter()
        .map(|f| valid_relpath_pub(&f.path).then(|| f.path.clone()).ok_or(()))
        .collect::<Result<BTreeSet<_>, ()>>()
    {
        Ok(paths) => paths,
        Err(()) => return false,
    };
    if expected.len() != meta.files.len() || collect_data_files(class_dir) != Some(expected) {
        return false;
    }
    for (file, mark) in meta.files.iter().zip(&meta.source_marks) {
        if file.path != mark.path || stopped(deadline, cancel) {
            return false;
        }
        let Some(current) = capture_mark(class_dir, &file.path, file.sqlite, deadline, cancel)
        else {
            return false;
        };
        if current != *mark {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_marks_detect_file_set_and_content_changes() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("obj.sqlite");
        std::fs::write(&file, b"one").unwrap();
        let meta_file = of_sql::do_snap::SnapFile {
            path: "obj.sqlite".into(),
            sha256: String::new(),
            size: 3,
            sqlite: true,
        };
        let mut meta = SnapshotMeta {
            v: 1,
            created_ms: 0,
            epoch: 1,
            seq: 1,
            files: vec![meta_file],
            source_marks: Vec::new(),
        };
        let before = capture_source_marks(dir.path(), None, None);
        attach_source_marks(dir.path(), &mut meta, before, None, None);
        assert!(source_matches_marks(dir.path(), &meta, None, None));
        std::fs::write(&file, b"two").unwrap();
        assert!(!source_matches_marks(dir.path(), &meta, None, None));
        std::fs::write(&file, b"one").unwrap();
        assert!(source_matches_marks(dir.path(), &meta, None, None));
        std::fs::write(dir.path().join("extra.sqlite"), b"x").unwrap();
        assert!(!source_matches_marks(dir.path(), &meta, None, None));
    }

    #[test]
    fn sqlite_wal_sidecar_changes_disable_reuse() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("obj.sqlite");
        let conn = rusqlite::Connection::open(&file).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA wal_autocheckpoint=0;
             CREATE TABLE t(v TEXT);
             INSERT INTO t VALUES ('one');",
        )
        .unwrap();
        assert!(
            std::fs::metadata(dir.path().join("obj.sqlite-wal"))
                .map(|m| m.len() > 0)
                .unwrap_or(false),
            "test setup must leave a data-bearing WAL sidecar"
        );
        let mut meta = SnapshotMeta {
            v: 1,
            created_ms: 0,
            epoch: 1,
            seq: 1,
            files: vec![of_sql::do_snap::SnapFile {
                path: "obj.sqlite".into(),
                sha256: String::new(),
                size: 0,
                sqlite: true,
            }],
            source_marks: Vec::new(),
        };
        let before = capture_source_marks(dir.path(), None, None);
        attach_source_marks(dir.path(), &mut meta, before, None, None);
        assert!(source_matches_marks(dir.path(), &meta, None, None));
        conn.execute("INSERT INTO t VALUES ('two')", []).unwrap();
        assert!(
            !source_matches_marks(dir.path(), &meta, None, None),
            "a committed write still inside the WAL must invalidate reuse"
        );
    }

    #[test]
    fn a_write_during_the_image_disables_reuse_marks() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("obj.sqlite");
        std::fs::write(&file, b"one").unwrap();
        let before = capture_source_marks(dir.path(), None, None);
        std::fs::write(&file, b"two").unwrap();
        let mut meta = SnapshotMeta {
            v: 1,
            created_ms: 0,
            epoch: 1,
            seq: 1,
            files: vec![of_sql::do_snap::SnapFile {
                path: "obj.sqlite".into(),
                sha256: String::new(),
                size: 3,
                sqlite: true,
            }],
            source_marks: Vec::new(),
        };
        attach_source_marks(dir.path(), &mut meta, before, None, None);
        assert!(meta.source_marks.is_empty());
        assert!(!source_matches_marks(dir.path(), &meta, None, None));
    }
}
