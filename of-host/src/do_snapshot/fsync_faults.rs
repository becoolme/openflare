//! Test seam (cfg-gated — no production surface): fail `fsync_dir` for
//! one directory path so tests can exercise the fail-closed paths without
//! racing other tests.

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
