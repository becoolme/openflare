//! mTLS certificate binding render: a plain service binding to
//! `facade-mtls` (never straight to binding-backend), props carrying the
//! certificate reference only, and the facade system worker holding the
//! backend plus the egress policy.

mod common;

use common::*;
use of_config::render_tenant_config;

fn bundles() -> Vec<of_config::VersionBundle> {
    vec![bundle_main(), bundle_aux()]
}

/// mTLS certificate bindings render as a plain service binding to
/// `facade-mtls` — never straight to binding-backend — and the signed
/// props carry the certificate reference only: the rotation fence stays
/// in desired state and key material never appears anywhere.
#[test]
fn mtls_certificate_binding_renders_through_facade() {
    let mut tenant = tenant();
    tenant.workers[0].bindings.push(
        snapshot_protocol::compute_desired::BindingDesired::MtlsCertificate(
            snapshot_protocol::compute_desired::MtlsCertificateBinding {
                name: "MTLS".into(),
                certificate_id: "abcdefghijklmnopqrstuvwxyz".into(),
                certificate_revision: 5,
                permissions: snapshot_protocol::compute_desired::BindingPermissions {
                    read: true,
                    write: false,
                },
            },
        ),
    );
    let bs = bundles();
    let params = runtime_params();
    let out = render_tenant_config(&input(&tenant, &bs, &params))
        .unwrap()
        .text;
    assert!(
        out.contains(
            "(name = \"MTLS\", service = (name = \"facade-mtls\", entrypoint = \"MtlsCertificate\", props = (json ="
        ),
        "mtls binding must be a facade service binding"
    );
    assert!(out.contains("\\\"namespaceResourceId\\\":\\\"abcdefghijklmnopqrstuvwxyz\\\""));
    assert!(out.contains("\\\"bindingId\\\":\\\"w-alpha-1~MTLS\\\""));
    // The rotation fence is verified provider-side against the credential
    // file; it must never travel the facade wire.
    assert!(!out.contains("certificateRevision"));
    // The facade system worker holds the backend and the egress policy.
    let mtls_block = out
        .split("(name = \"facade-mtls\", worker = (")
        .nth(1)
        .expect("facade-mtls system worker emitted");
    assert!(mtls_block.contains("(name = \"BINDING_BACKEND\", service = \"binding-backend\")"));
    assert!(mtls_block.contains("(name = \"OF_EGRESS_POLICY\", text = \"{"));
    // Tenant workers keep their deny-all posture: no direct backend.
    assert!(!out.contains("(name = \"MTLS\", service = \"binding-backend\")"));
}
