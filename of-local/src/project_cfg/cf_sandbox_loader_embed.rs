//! Embedded driver tree for `--config-sandbox=worker`.
//!
//! The worker-sandbox driver imports two sibling shim modules, so the three
//! files are versioned and materialized as one content-addressed unit. This
//! keeps single-file installs self-contained without letting a cache entry
//! pair one driver version with another shim version.

use std::path::PathBuf;

const DRIVER: &[u8] = include_bytes!("../../../scripts/load-cloudflare-config-worker.mjs");
const CLOUDFLARE_SHIM: &[u8] =
    include_bytes!("../../../scripts/shims/cloudflare-config-public.mjs");
const WRANGLER_SHIM: &[u8] = include_bytes!("../../../scripts/shims/wrangler-config-public.mjs");

pub(crate) fn materialize_loader() -> Result<PathBuf, String> {
    crate::embedded_resource::materialize_tree(
        "of-cf-config-sandbox-loader",
        &[
            ("load-cloudflare-config-worker.mjs", DRIVER),
            ("shims/cloudflare-config-public.mjs", CLOUDFLARE_SHIM),
            ("shims/wrangler-config-public.mjs", WRANGLER_SHIM),
        ],
        0o600,
    )
    .map(|root| root.join("load-cloudflare-config-worker.mjs"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn embedded_tree_materializes_exactly() {
        let driver = materialize_loader().unwrap();
        let root = driver.parent().unwrap();
        assert_eq!(fs::read(&driver).unwrap(), DRIVER);
        assert_eq!(
            fs::read(root.join("shims/cloudflare-config-public.mjs")).unwrap(),
            CLOUDFLARE_SHIM
        );
        assert_eq!(
            fs::read(root.join("shims/wrangler-config-public.mjs")).unwrap(),
            WRANGLER_SHIM
        );
        assert!(
            root.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("of-cf-config-sandbox-loader-")),
            "unexpected embedded sandbox tree: {}",
            root.display()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&driver).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(root.join("shims"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
        }
    }
}
