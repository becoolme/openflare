//! Lexical mount-path normalization shared by standalone create and policy.

use std::path::{Component, Path, PathBuf};

/// Lexically normalize an absolute container path: collapse repeated and
/// trailing slashes, drop `.` segments, and resolve `..` segments against
/// preceding components without escaping the root. Relative paths and paths
/// containing NUL return `None`.
pub(crate) fn normalize_mount_path(path: &str) -> Option<PathBuf> {
    if path.is_empty() || path.contains('\0') {
        return None;
    }
    let path = Path::new(path);
    if !path.is_absolute() {
        return None;
    }
    let mut normalized = PathBuf::from("/");
    for component in path.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            Component::Normal(segment) => normalized.push(segment),
            Component::Prefix(_) => return None,
        }
    }
    Some(normalized)
}

/// True when two container paths are equal or one is an ancestor of the other
/// after lexical normalization. Paths that cannot be normalized conservatively
/// count as overlapping so a malformed path cannot bypass a mount guard.
pub(crate) fn mount_paths_overlap(first: &str, second: &str) -> bool {
    let (Some(first), Some(second)) = (normalize_mount_path(first), normalize_mount_path(second))
    else {
        return true;
    };
    first.starts_with(&second) || second.starts_with(&first)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_dots_and_trailing_slashes() {
        assert_eq!(
            normalize_mount_path("/ofx-abc/"),
            Some(PathBuf::from("/ofx-abc"))
        );
        assert_eq!(
            normalize_mount_path("//data/./sub/../sub/"),
            Some(PathBuf::from("/data/sub"))
        );
        assert_eq!(
            normalize_mount_path("/../../../data"),
            Some(PathBuf::from("/data"))
        );
        assert_eq!(normalize_mount_path("/"), Some(PathBuf::from("/")));
        assert_eq!(normalize_mount_path("relative/data"), None);
        assert_eq!(normalize_mount_path(""), None);
        assert_eq!(normalize_mount_path("/data\0"), None);
    }

    #[test]
    fn detects_overlap_in_both_directions() {
        let helper = "/ofx-0123456789abcdef0123456789abcdef";
        assert!(mount_paths_overlap(helper, helper));
        assert!(mount_paths_overlap(&format!("{helper}/"), helper));
        assert!(mount_paths_overlap("/", helper));
        assert!(mount_paths_overlap(&format!("{helper}/sub"), helper));
        assert!(mount_paths_overlap(&format!("/data/../{helper}"), helper));
        assert!(mount_paths_overlap("relative", helper));
        assert!(!mount_paths_overlap("/data", helper));
        assert!(!mount_paths_overlap(&format!("{helper}0"), helper));
    }
}
