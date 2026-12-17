//! Content-addressed materialization for helpers embedded in the `of`
//! binary.
//!
//! Embedded helpers are write-once, versioned by their own bytes, and never
//! trusted from the cache by name alone: every hit is checked for type,
//! ownership, permissions and exact content before it is handed to a child
//! process. This is the same trust boundary as the embedded bundler: the
//! cache only avoids a rewrite, it is never authority.

use sha2::Digest;
use std::path::{Path, PathBuf};

/// Write `bytes` below the per-user private temporary directory and return
/// their content-addressed path. `mode` is the exact final Unix mode
/// (`0o700` for executables, `0o600` for data files read by a helper
/// runtime). `extension` is appended without its dot so runtimes that key
/// module type off the file name (for example Node's `.mjs`) keep it. The
/// caller owns the meaning of `name`; both pieces are restricted here so
/// they can never alter the path shape.
pub(crate) fn materialize(
    name: &str,
    bytes: &'static [u8],
    mode: u32,
    extension: &str,
) -> Result<PathBuf, String> {
    if bytes.is_empty() {
        return Err(format!("{name} is not embedded"));
    }
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return Err("embedded resource name is invalid".into());
    }
    if extension.len() > 16 || !extension.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err("embedded resource extension is invalid".into());
    }

    #[cfg(unix)]
    let uid = {
        // SAFETY: geteuid(2) has no preconditions and cannot fail.
        unsafe { libc::geteuid() }
    };
    #[cfg(not(unix))]
    let uid = 0u32;
    // The materialized path is handed to helper processes after their working
    // directory is changed. A relative TMPDIR must be pinned against this
    // process's cwd now; returning it unchanged would make the helper resolve
    // the cache again below its own project directory.
    let temp_dir = std::path::absolute(std::env::temp_dir())
        .map_err(|e| format!("cannot resolve the embedded-resource temporary directory: {e}"))?;
    let dir = temp_dir.join(format!("openflare-{uid}"));
    of_securefs::ensure_private_dir(&dir)
        .map_err(|e| format!("cannot create a private embedded-resource cache: {e}"))?;

    let digest = hex::encode(sha2::Sha256::digest(bytes));
    let suffix = if extension.is_empty() {
        String::new()
    } else {
        format!(".{extension}")
    };
    let path = dir.join(format!("{name}-{digest}{suffix}"));
    if verified(&path, bytes, mode) {
        return Ok(path);
    }
    of_securefs::atomic_write_ephemeral(&path, bytes, mode)
        .map_err(|e| format!("cannot write the embedded-resource cache: {e}"))?;
    if verified(&path, bytes, mode) {
        Ok(path)
    } else {
        Err("embedded-resource cache verification failed".into())
    }
}

fn verified(path: &Path, bytes: &[u8], mode: u32) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() != bytes.len() as u64 {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // SAFETY: geteuid(2) has no preconditions and cannot fail.
        let uid = unsafe { libc::geteuid() };
        if meta.uid() != uid || meta.permissions().mode() & 0o7777 != mode & 0o7777 {
            return false;
        }
    }
    std::fs::read(path).is_ok_and(|existing| existing == bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_empty_and_unsafe_names() {
        assert!(materialize("of-test", b"", 0o600, "").is_err());
        assert!(materialize("bad/name", b"x", 0o600, "").is_err());
        assert!(materialize("of-test", b"x", 0o600, "bad/ext").is_err());
    }

    #[test]
    fn content_bytes_select_the_cache_path() {
        struct RemoveOnDrop(PathBuf);
        impl Drop for RemoveOnDrop {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }

        let name = format!("of-test-versioned-resource-{}", std::process::id());
        let v1 = materialize(&name, b"version-one", 0o600, "").unwrap();
        let v2 = materialize(&name, b"version-two", 0o600, "").unwrap();
        let _cleanup1 = RemoveOnDrop(v1.clone());
        let _cleanup2 = RemoveOnDrop(v2.clone());
        assert_ne!(v1, v2);
        assert_eq!(std::fs::read(&v1).unwrap(), b"version-one");
        assert_eq!(std::fs::read(&v2).unwrap(), b"version-two");
    }

    #[cfg(unix)]
    #[test]
    fn tampered_cache_is_rewritten_and_mode_is_exact() {
        use std::os::unix::fs::PermissionsExt;
        struct RemoveOnDrop(PathBuf);
        impl Drop for RemoveOnDrop {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }

        const BYTES: &[u8] = b"embedded-resource-test-v1";
        let name = format!("of-test-resource-{}", std::process::id());
        let path = materialize(&name, BYTES, 0o600, "").unwrap();
        let _cleanup = RemoveOnDrop(path.clone());

        std::fs::write(&path, b"tampered").unwrap();
        let again = materialize(&name, BYTES, 0o600, "").unwrap();
        assert_eq!(again, path);
        assert_eq!(std::fs::read(&path).unwrap(), BYTES);

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let again = materialize(&name, BYTES, 0o600, "").unwrap();
        assert_eq!(again, path);
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o7777,
            0o600
        );

        let victim_dir = tempfile::tempdir().unwrap();
        let victim = victim_dir.path().join("victim");
        std::fs::write(&victim, b"not the embedded resource").unwrap();
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&victim, &path).unwrap();
        let again = materialize(&name, BYTES, 0o600, "").unwrap();
        assert_eq!(again, path);
        assert!(!std::fs::symlink_metadata(&path)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(std::fs::read(&path).unwrap(), BYTES);
    }
}
