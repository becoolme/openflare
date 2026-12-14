//! H1-r1: the deployment TOMLs must load through the REAL
//! `HostConfig::load` (deny_unknown_fields + semantic validation) —
//! a config the binary cannot parse means a pod that cannot start.
//! Placeholders (strings only) are substituted with valid values;
//! real paths are redirected into a temp root.
#[path = "../../test-support/deploy_tomls.rs"]
mod deploy_tomls;
#[path = "../../test-support/example_trusted_keys.rs"]
mod example_trusted_keys;
use std::path::{Path, PathBuf};

/// Valid Ed25519 public key (base64) — same fixture the deploy TOMLs use.
const DEPLOY_PUBLIC_KEY: &str = "MCowBQYDK2VwAyEAO4cbNjsO7FQzisOvZshKKMa67lIim3ikig7RdntOAZM=";

struct TmpDir(PathBuf);
impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tmp_root() -> TmpDir {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "of-host-deploy-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&root).unwrap();
    TmpDir(root)
}

fn secret_0600(path: &Path, contents: &str) {
    std::fs::write(path, contents).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn host_text(raw: &str, root: &Path) -> String {
    // The two dialects are substituted separately: deployment TOMLs use
    // absolute paths (`/data`, `/run/of`, `/opt/of/workerd`), while
    // `examples/*.toml` use the documented `__OF_*__` placeholders.
    // Mixing both passes would rewrite `/data` inside an example's own
    // `__OF_ROOT__/provider/data/...` path.
    if raw.contains("__OF_ROOT__") {
        let operator_key = example_trusted_keys::operator_key();
        return raw
            // Socket relocation: of init renders workDir / the geoip
            // pin from the sockroot tree — substitute the
            // pre-relocation spelling so the trailing __OF_ROOT__
            // pass resolves it (same substitution as examples_parse.rs).
            .replace("__OF_WORKDIR__", "__OF_ROOT__/work")
            .replace("__OF_GEOIP_MMDB__", "# mmdbPath default <workDir>/geoip")
            // `bindingBackendDir`/socket: ≤104B `sun_path` at emit.
            .replace("__OF_ROOT__/provider/listeners", "/of-test/listeners")
            .replace("__OF_BACKEND_SOCK__", "/of-test/listeners")
            .replace("__OF_CELL__", "cell-1")
            .replace("__OF_KEY_ID__", &operator_key.key_id)
            .replace("__OF_PUBKEY__", &operator_key.public_key)
            .replace("__OF_LISTEN__", "127.0.0.1:18080")
            .replace("__OF_CONTROL__", "127.0.0.1:19091")
            .replace("__OF_METRICS__", "127.0.0.1:19093")
            // of init renders the container keys only with
            // --enable-containers; the examples validate the default
            // disabled path (same substitution as examples_parse.rs).
            .replace(
                "__OF_CONTAINER_RENDER_CONFIG__",
                "# containers disabled in these examples",
            )
            .replace("__WORKERD__", &root.join("workerd").to_string_lossy())
            .replace("__OF_ROOT__", &root.to_string_lossy());
    }
    // `bindingBackendDir` is validated like a socket path at emit
    // (≤104B `sun_path` bound) — deep CARGO_TARGET_TMPDIR paths
    // exceed it, so substitute a short literal dir BEFORE the
    // generic `/run/of` rewrite (provider validates the same bound
    // at bind; no bind happens in this test).
    raw.replace("/run/of/listeners", "/of-test/listeners")
        .replace("/opt/of/workerd", &root.join("workerd").to_string_lossy())
        .replace(
            "/opt/of/facade/manifest.json",
            &Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../facade/manifest.json")
                .to_string_lossy(),
        )
        .replace("/data", &root.join("data").to_string_lossy())
        .replace("/run/of", &root.join("run").to_string_lossy())
        .replace("REPLACE_ME_CELL_ID", "cell-1")
        .replace("REPLACE_ME_CP_HOST", "cp.example.com")
        .replace("REPLACE_ME_KEY_ID", "deploy-key")
        .replace("REPLACE_ME_PUBLIC_KEY", DEPLOY_PUBLIC_KEY)
}

#[test]
fn deploy_host_tomls_load_and_emit() {
    let Some(tomls) = deploy_tomls::deploy_tomls("of-host.toml") else {
        return;
    };
    for toml in tomls {
        let root = tmp_root();
        // Recreate the fs contract the initContainer materializes:
        // work dirs, the seeded render-inputs file (0600), the
        // normalized cell token (0600), a stand-in workerd binary.
        for d in [
            "data/work",
            "data/cache",
            "data/do",
            "data/assets",
            "run/render-inputs",
            "run/secrets",
            "run/pod-delivery",
            "run/listeners",
            // examples/: `__OF_ROOT__` layouts (platform pod dirs and the
            // standalone work/objects/desired set).
            "pods/pod-0/work",
            "pods/pod-0/cache",
            "provider/listeners",
            // `facade/kitesurf-public` — the manifest's diskServices
            // target; resolve_disk_paths fails closed on a missing dir.
            "secrets",
            "facade",
            "facade/kitesurf-public",
            "work",
            "objects",
            "desired",
        ] {
            std::fs::create_dir_all(root.0.join(d)).unwrap();
        }
        secret_0600(
            &root.0.join("run/render-inputs/render-inputs.json"),
            "{\"vars\":{},\"secrets\":{}}",
        );
        secret_0600(
            &root.0.join("run/secrets/cell-token"),
            "test-cell-token-32bytes-000000000000",
        );
        // examples render/validate against the real facade manifest and the
        // `[bundles].tokenFile` / render-secrets paths under `__OF_ROOT__`.
        std::fs::copy(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../facade/manifest.json"),
            root.0.join("facade/manifest.json"),
        )
        .map(|_| ())
        .unwrap_or_else(|e| panic!("copy facade manifest: {e}"));
        secret_0600(
            &root.0.join("secrets/cell-token"),
            "test-cell-token-32bytes-000000000000",
        );
        secret_0600(
            &root.0.join("secrets/render-secrets.json"),
            "{\"secrets\":{}}",
        );
        // standalone-of-host.toml keeps its render inputs under
        // `__OF_ROOT__/{secrets,vars}/*.json` (platform uses
        // `secrets/render-secrets.json`), both 0600.
        std::fs::create_dir_all(root.0.join("vars")).unwrap();
        secret_0600(&root.0.join("secrets/secrets.json"), "{\"secrets\":{}}");
        secret_0600(&root.0.join("vars/vars.json"), "{\"vars\":{}}");
        std::fs::write(root.0.join("workerd"), "#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(root.0.join("run"), std::fs::Permissions::from_mode(0o700))
                .unwrap();
            for d in [
                "run/secrets",
                "run/pod-delivery",
                "run/render-inputs",
                "run/listeners",
            ] {
                std::fs::set_permissions(root.0.join(d), std::fs::Permissions::from_mode(0o700))
                    .unwrap();
            }
        }

        let text = host_text(&std::fs::read_to_string(&toml).unwrap(), &root.0);
        let cfg_path = root.0.join("of-host.toml");
        std::fs::write(&cfg_path, &text).unwrap();
        let config = of_host::config::HostConfig::load(&cfg_path)
            .unwrap_or_else(|e| panic!("{} failed validation: {e}", toml.display()));
        // emit_mode exercises facade-manifest → RuntimeParams derive
        // (the same code startup uses). bindingBackendDir mode must
        // come out the far side with a working params struct.
        let mode = config
            .emit_mode()
            .unwrap_or_else(|e| panic!("{} emit_mode failed: {e}", toml.display()));
        match mode {
            of_host::assemble::EmitMode::Capnp { params } => {
                assert!(!params.system_workers.is_empty());
            }
            #[cfg(feature = "dev-stub")]
            _ => panic!("{}: unexpected emit mode", toml.display()),
        }
    }
}
