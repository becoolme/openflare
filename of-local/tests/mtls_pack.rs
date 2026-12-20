//! Standalone packing of `[[mtls_certificates]]`: the desired binding is
//! reference-only (certificate id + rotation fence); no key material ever
//! enters the bundle.

use std::path::Path;

use of_local::DeployOverrides;

fn worker(dir: &Path, wrangler: &str) {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join("wrangler.toml"), wrangler).unwrap();
    std::fs::write(dir.join("main.js"), "export default {}\n").unwrap();
}

/// mTLS certificate bindings: `[[mtls_certificates]]` packs as a
/// reference-only desired binding (certificate id + rotation fence); no
/// key material ever enters the bundle or desired state.
#[test]
fn pack_mtls_certificate_binding_is_reference_only() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("worker-mtls");
    worker(
        &dir,
        "name = \"mtls-worker\"\nmain = \"main.js\"\n\
         compatibility_date = \"2025-01-01\"\n\
         [[mtls_certificates]]\nbinding = \"MTLS\"\n\
         certificate_id = \"aaaaaaaaaaaaaaaaaaaaaaaaaa\"\n",
    );

    let pkg = of_local::pack_with_resolver(&dir, &DeployOverrides::default(), "local", &|_| None)
        .unwrap();
    let mtls = pkg
        .bindings
        .iter()
        .find_map(|b| match b {
            snapshot_protocol::compute_desired::BindingDesired::MtlsCertificate(m) => Some(m),
            _ => None,
        })
        .expect("mtls certificate binding");
    assert_eq!(mtls.name, "MTLS");
    assert_eq!(mtls.certificate_id, "aaaaaaaaaaaaaaaaaaaaaaaaaa");
    // Standalone has no control-plane revision source: the fence is the
    // documented constant 1 (hand-written credential files omit
    // `revision`, so the provider's fence is inert there).
    assert_eq!(mtls.certificate_revision, 1);
    let wire = serde_json::to_string(mtls).unwrap();
    assert!(!wire.contains("privateKey"));
    assert!(!wire.contains("PEM"));
}

#[test]
fn pack_rejects_non_canonical_mtls_certificate_id() {
    let root = tempfile::tempdir().unwrap();
    for (tag, id) in [
        ("short", "abc"),
        ("upper", "AAAAAAAAAAAAAAAAAAAAAAAAAA"),
        ("dash", "aaaaaaaaaaaaaaaaaaaaaaaaa-"),
    ] {
        let dir = root.path().join(format!("worker-mtls-{tag}"));
        worker(
            &dir,
            &format!(
                "name = \"mtls-{tag}\"\nmain = \"main.js\"\n\
                 compatibility_date = \"2025-01-01\"\n\
                 [[mtls_certificates]]\nbinding = \"MTLS\"\ncertificate_id = \"{id}\"\n"
            ),
        );
        assert!(
            of_local::pack_with_resolver(&dir, &DeployOverrides::default(), "local", &|_| None)
                .is_err(),
            "{tag} id must fail closed"
        );
    }
}
