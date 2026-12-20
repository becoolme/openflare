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

fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn cache_dir() -> Result<PathBuf, String> {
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
    Ok(dir)
}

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
    if !valid_name(name) {
        return Err("embedded resource name is invalid".into());
    }
    if extension.len() > 16 || !extension.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err("embedded resource extension is invalid".into());
    }
    let dir = cache_dir()?;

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

fn valid_tree_path(path: &str) -> bool {
    !path.is_empty()
        && path.split('/').all(|segment| {
            !segment.is_empty()
                && segment != "."
                && segment != ".."
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        })
}

/// Materialize a fixed relative-file tree as one content-addressed unit and
/// return its root. The tree digest covers every path, byte and the mode, so
/// one member of a versioned helper set can never be paired with another
/// version by name alone.
pub(crate) fn materialize_tree(
    name: &str,
    files: &[(&'static str, &'static [u8])],
    mode: u32,
) -> Result<PathBuf, String> {
    if !valid_name(name) {
        return Err("embedded resource name is invalid".into());
    }
    if files.is_empty() {
        return Err(format!("{name} is not embedded"));
    }
    let mut ordered = files.to_vec();
    ordered.sort_by(|a, b| a.0.cmp(b.0));
    if ordered.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return Err("embedded resource tree has a duplicate path".into());
    }

    let mut hasher = sha2::Sha256::new();
    hasher.update((mode as u64).to_be_bytes());
    for (relative, bytes) in &ordered {
        if !valid_tree_path(relative) {
            return Err(format!(
                "embedded resource tree path is invalid: {relative}"
            ));
        }
        if bytes.is_empty() {
            return Err(format!(
                "embedded resource tree member is empty: {relative}"
            ));
        }
        hasher.update((relative.len() as u64).to_be_bytes());
        hasher.update(relative.as_bytes());
        hasher.update((bytes.len() as u64).to_be_bytes());
        hasher.update(bytes);
    }
    let digest = hex::encode(hasher.finalize());
    let root = cache_dir()?.join(format!("{name}-{digest}"));
    of_securefs::ensure_private_dir(&root)
        .map_err(|e| format!("cannot create a private embedded-resource tree: {e}"))?;

    for (relative, bytes) in &ordered {
        let path = root.join(relative);
        if let Some(parent) = path.parent() {
            of_securefs::ensure_private_dir(parent)
                .map_err(|e| format!("cannot create an embedded-resource tree directory: {e}"))?;
        }
        if !verified(&path, bytes, mode) {
            of_securefs::atomic_write_ephemeral(&path, bytes, mode).map_err(|e| {
                format!("cannot write embedded resource tree member {relative}: {e}")
            })?;
        }
    }
    for (relative, bytes) in &ordered {
        if !verified(&root.join(relative), bytes, mode) {
            return Err(format!(
                "embedded-resource tree verification failed for {relative}"
            ));
        }
    }
    Ok(root)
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

    #[test]
    fn tree_rejects_invalid_members() {
        assert!(materialize_tree("of-test-tree-invalid", &[], 0o600).is_err());
        assert!(
            materialize_tree("of-test-tree-invalid", &[("../escape.mjs", b"x")], 0o600).is_err()
        );
        assert!(
            materialize_tree("of-test-tree-invalid", &[("shims//gap.mjs", b"x")], 0o600).is_err()
        );
        assert!(materialize_tree("of-test-tree-invalid", &[("empty.mjs", b"")], 0o600).is_err());
        assert!(materialize_tree(
            "of-test-tree-invalid",
            &[("same.mjs", b"x"), ("same.mjs", b"x")],
            0o600
        )
        .is_err());
    }

    #[test]
    fn tree_is_content_addressed_and_preserves_the_relative_shape() {
        struct RemoveTreeOnDrop(PathBuf);
        impl Drop for RemoveTreeOnDrop {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        let name = format!("of-test-tree-shape-{}", std::process::id());
        let v1 = materialize_tree(
            &name,
            &[("load.mjs", b"driver-v1"), ("shims/shim.mjs", b"shim-v1")],
            0o600,
        )
        .unwrap();
        let v2 = materialize_tree(
            &name,
            &[("load.mjs", b"driver-v1"), ("shims/shim.mjs", b"shim-v2")],
            0o600,
        )
        .unwrap();
        let _cleanup1 = RemoveTreeOnDrop(v1.clone());
        let _cleanup2 = RemoveTreeOnDrop(v2.clone());
        assert_ne!(v1, v2);
        assert_eq!(std::fs::read(v1.join("load.mjs")).unwrap(), b"driver-v1");
        assert_eq!(
            std::fs::read(v1.join("shims/shim.mjs")).unwrap(),
            b"shim-v1"
        );
        assert_eq!(
            std::fs::read(v2.join("shims/shim.mjs")).unwrap(),
            b"shim-v2"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for dir in [&v1, &v1.join("shims")] {
                assert_eq!(
                    std::fs::metadata(dir).unwrap().permissions().mode() & 0o7777,
                    0o700
                );
            }
            assert_eq!(
                std::fs::metadata(v1.join("load.mjs"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o7777,
                0o600
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn tree_tampering_is_repaired_before_use() {
        struct RemoveTreeOnDrop(PathBuf);
        impl Drop for RemoveTreeOnDrop {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        let name = format!("of-test-tree-tamper-{}", std::process::id());
        let files: &[(&'static str, &'static [u8])] =
            &[("load.mjs", b"driver"), ("shims/shim.mjs", b"shim")];
        let root = materialize_tree(&name, files, 0o600).unwrap();
        let _cleanup = RemoveTreeOnDrop(root.clone());
        let shim = root.join("shims/shim.mjs");
        std::fs::write(&shim, b"tampered").unwrap();
        assert_eq!(materialize_tree(&name, files, 0o600).unwrap(), root);
        assert_eq!(std::fs::read(&shim).unwrap(), b"shim");

        let victim_dir = tempfile::tempdir().unwrap();
        let victim = victim_dir.path().join("victim");
        std::fs::write(&victim, b"not the shim").unwrap();
        std::fs::remove_file(&shim).unwrap();
        std::os::unix::fs::symlink(&victim, &shim).unwrap();
        assert_eq!(materialize_tree(&name, files, 0o600).unwrap(), root);
        assert!(!std::fs::symlink_metadata(&shim)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(std::fs::read(&shim).unwrap(), b"shim");
    }
}
