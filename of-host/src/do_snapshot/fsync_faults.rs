//! Test seam (cfg-gated — no production surface): fail `fsync_dir` for
//! one directory path so tests can exercise the fail-closed paths without
//! racing other tests.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

/// Remaining calls allowed before `fsync_dir` fails for that path.
/// `usize::MAX` fails every call.
fn blocked() -> &'static Mutex<HashMap<PathBuf, usize>> {
    static BLOCKED: OnceLock<Mutex<HashMap<PathBuf, usize>>> = OnceLock::new();
    BLOCKED.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(crate) fn should_fail(path: &Path) -> bool {
    let mut blocked = blocked().lock().unwrap();
    let Some(remaining) = blocked.get_mut(path) else {
        return false;
    };
    if *remaining == 0 || *remaining == usize::MAX {
        return true;
    }
    *remaining -= 1;
    false
}

pub(crate) struct BlockGuard(PathBuf);

impl Drop for BlockGuard {
    fn drop(&mut self) {
        blocked().lock().unwrap().remove(&self.0);
    }
}

/// Fail every `fsync_dir` call on `path` until the guard drops.
pub(crate) fn block(path: &Path) -> BlockGuard {
    blocked()
        .lock()
        .unwrap()
        .insert(path.to_path_buf(), usize::MAX);
    BlockGuard(path.to_path_buf())
}

/// Let the next `allowed` `fsync_dir` calls on `path` succeed, then fail
/// every later call until the guard drops.
pub(crate) fn fail_after(path: &Path, allowed: usize) -> BlockGuard {
    blocked()
        .lock()
        .unwrap()
        .insert(path.to_path_buf(), allowed);
    BlockGuard(path.to_path_buf())
}
