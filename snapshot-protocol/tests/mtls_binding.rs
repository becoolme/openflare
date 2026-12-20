//! `mtlsCertificate` binding schema: reference-only round trip, canonical
//! certificate id, positive rotation fence, and no key-material fields.

use serde_json::json;
use snapshot_protocol::compute_desired::{BindingDesired, ComputeDesired};

fn payload(binding: serde_json::Value) -> serde_json::Value {
    json!({
        "schemaVersion": 1,
        "cellId": "cell-01",
        "revision": 7,
        "tenants": [{
            "tenantId": "team-alpha",
            "workers": [{
                "workerId": "w-alpha-1",
                "name": "api",
                "activeVersion": {
                    "versionId": "v-2026-11-08-1",
                    "artifactDigest": "a".repeat(64),
                    "compatibilityDate": "2026-11-01",
                    "compatibilityFlags": []
                },
                "bindings": [binding],
                "routes": [],
                "crons": [],
                "quotas": {"cpuMs": 50, "memoryMb": 128, "subrequests": 100, "outboundConnections": 16}
            }]
        }]
    })
}

fn mtls_binding(cert_id: &str, revision: u64) -> serde_json::Value {
    json!({
        "type": "mtlsCertificate",
        "name": "MTLS",
        "certificateId": cert_id,
        "certificateRevision": revision,
        "permissions": {"read": true, "write": false}
    })
}

fn validated(value: &serde_json::Value) -> Result<(), String> {
    let desired: ComputeDesired = match serde_json::from_value(value.clone()) {
        Ok(d) => d,
        Err(e) => return Err(format!("deserialize: {e}")),
    };
    desired.validate().map_err(|e| format!("{e:?}"))
}

#[test]
fn mtls_certificate_binding_round_trips() {
    let p = payload(mtls_binding("aaaaaaaaaaaaaaaaaaaaaaaaaa", 3));
    assert!(validated(&p).is_ok(), "{:?}", validated(&p));
    let desired: ComputeDesired = serde_json::from_value(p).unwrap();
    let binding = &desired.tenants[0].workers[0].bindings[0];
    match binding {
        BindingDesired::MtlsCertificate(m) => {
            assert_eq!(m.certificate_id, "aaaaaaaaaaaaaaaaaaaaaaaaaa");
            assert_eq!(m.certificate_revision, 3);
        }
        other => panic!("wrong variant: {other:?}"),
    }
    // The signed document carries the reference only — no key material
    // field exists on the type at all.
    let wire = serde_json::to_string(binding).unwrap();
    assert!(!wire.contains("privateKey"));
    assert!(!wire.contains("certificatePem"));
}

#[test]
fn mtls_certificate_id_must_be_canonical() {
    for bad in [
        "short",
        "AAAAAAAAAAAAAAAAAAAAAAAAAA",
        &"a".repeat(27),
        "aaaaaaaaaaaaaaaaaaaaaaaaa-",
    ] {
        let p = payload(mtls_binding(bad, 1));
        assert!(validated(&p).is_err(), "{bad} must be rejected");
    }
}

#[test]
fn mtls_certificate_revision_zero_is_rejected() {
    // A zero fence could never equal a positive render-inputs revision —
    // the binding would be silently bricked at runtime.
    let p = payload(mtls_binding("aaaaaaaaaaaaaaaaaaaaaaaaaa", 0));
    assert!(validated(&p).is_err());
}

#[test]
fn mtls_certificate_binding_denies_unknown_fields() {
    let mut b = mtls_binding("aaaaaaaaaaaaaaaaaaaaaaaaaa", 1);
    b["privateKeyPem"] = json!("-----BEGIN PRIVATE KEY-----");
    // Key material must not even deserialize into signed state.
    assert!(validated(&payload(b)).is_err());
}
