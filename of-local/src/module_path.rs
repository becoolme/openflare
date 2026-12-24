//! Hidden-tree policy for `/`-separated, project-relative module paths.
//!
//! The module scan never enters a dot-prefixed directory unless `main`
//! lives under that framework build root (Nitro `.output`, OpenNext
//! `.open-next`). The bundler and every filesystem fallback must apply
//! the same policy: scan exclusions are a security boundary, not just a
//! size optimization. These helpers are lexical; callers still own
//! canonicalization, containment and symlink checks.

/// Dot-directories never scanned, even under a [`dot_roots_for_main`] subtree.
pub(crate) const NEVER_SCANNED_DOT_DIRS: &[&str] = &[".git", ".of"];

/// pnpm's package store. `node_modules/<pkg>` is a symlink into
/// `node_modules/.pnpm/...`, and resolvers report that real path, so the
/// store holds ordinary dependency code rather than a hidden tree.
const PNPM_STORE_DIR: &str = ".pnpm";

/// `.`-prefixed directory subtrees the module scan must enter because
/// `main` explicitly lives inside one. The root is the OUTERMOST dot
/// component of `main`'s directory; inside it, nested dot-dirs are
/// scanned too (dotfiles still are not). `.git` and `.of` never open.
pub(crate) fn dot_roots_for_main(main_module: &str) -> Vec<String> {
    let comps: Vec<&str> = main_module.split('/').collect();
    let dirs = &comps[..comps.len().saturating_sub(1)];
    match dirs.iter().position(|c| c.starts_with('.')) {
        Some(i)
            if dirs[..=i]
                .iter()
                .all(|c| !c.is_empty() && *c != "." && *c != "..")
                && !NEVER_SCANNED_DOT_DIRS.contains(&dirs[i]) =>
        {
            vec![dirs[..=i].join("/")]
        }
        _ => Vec::new(),
    }
}

/// `rel` (a `/`-separated directory path) is a dot root or lies inside one.
pub(crate) fn under_dot_root(rel: &str, roots: &[String]) -> bool {
    roots.iter().any(|r| {
        rel == r
            || rel
                .strip_prefix(r.as_str())
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

/// Does a normalized project-relative file path obey the module scan's
/// hidden-tree policy? Every dot-prefixed directory must be at/under a
/// root opened by `main`, `.git`/`.of` are never allowed, and a
/// dot-prefixed leaf is always a dotfile (never a module). The pnpm store
/// directly under `node_modules` is ordinary dependency code, though
/// dot-dirs inside it stay hidden. Empty, current-directory and
/// parent-directory components fail closed.
pub(crate) fn dot_file_path_allowed(rel: &str, dot_roots: &[String]) -> bool {
    if rel.is_empty() || rel.contains('\\') || rel.contains('\0') {
        return false;
    }
    let comps: Vec<&str> = rel.split('/').collect();
    if comps
        .iter()
        .any(|c| c.is_empty() || *c == "." || *c == "..")
    {
        return false;
    }
    let last = comps.len() - 1;
    for (i, c) in comps.iter().enumerate() {
        if *c == PNPM_STORE_DIR && i != last && i > 0 && comps[i - 1] == "node_modules" {
            continue;
        }
        if c.starts_with('.')
            && (i == last
                || NEVER_SCANNED_DOT_DIRS.contains(c)
                || !under_dot_root(&comps[..=i].join("/"), dot_roots))
        {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dot_file_paths_follow_scan_exclusions() {
        let roots = vec![".open-next".to_string()];
        assert!(dot_file_path_allowed("src/index.js", &roots));
        assert!(dot_file_path_allowed("node_modules/pkg/x.wasm", &roots));
        assert!(dot_file_path_allowed(".open-next/worker.js", &roots));
        assert!(dot_file_path_allowed(".open-next/.build/x.js", &roots));

        assert!(!dot_file_path_allowed(".of/keys/signing.seed", &roots));
        assert!(!dot_file_path_allowed(".git/config", &roots));
        assert!(!dot_file_path_allowed(".open-next/.git/config", &roots));
        assert!(!dot_file_path_allowed(".open-next/.env", &roots));
        assert!(!dot_file_path_allowed("src/.cache/x.js", &roots));
        assert!(dot_file_path_allowed(
            "node_modules/.pnpm/pkg@1.0.0/node_modules/pkg/x.wasm",
            &roots
        ));
        assert!(dot_file_path_allowed("node_modules/.pnpm/pkg/x.wasm", &[]));
        assert!(!dot_file_path_allowed(
            "node_modules/.pnpm/pkg/.of/x.wasm",
            &roots
        ));
        assert!(!dot_file_path_allowed("node_modules/.pnpm", &roots));
        assert!(!dot_file_path_allowed(".pnpm/pkg/x.wasm", &roots));
        assert!(!dot_file_path_allowed("src/.pnpm/pkg/x.wasm", &roots));
        assert!(!dot_file_path_allowed(".open-nextx/x.js", &roots));
        assert!(!dot_file_path_allowed("../.of/key", &roots));
    }

    #[test]
    fn dot_roots_come_from_outermost_main_dot_dir() {
        assert_eq!(
            dot_roots_for_main(".output/server/index.mjs"),
            vec![".output"]
        );
        assert_eq!(dot_roots_for_main("app/.gen/x/main.js"), vec!["app/.gen"]);
        assert!(dot_roots_for_main("src/index.js").is_empty());
        assert!(dot_roots_for_main(".git/index.js").is_empty());
        assert!(dot_roots_for_main(".of/index.js").is_empty());
    }
}
