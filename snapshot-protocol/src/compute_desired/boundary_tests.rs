use super::*;

#[test]
fn network_ingress_socket_name_is_stable_and_scoped() {
    let name = network_ingress_socket_name("team_a", "env_1");
    assert_eq!(name, network_ingress_socket_name("team_a", "env_1"));
    assert!(name.starts_with("net-") && name.ends_with(".sock"));
    assert_eq!(name.len(), "net-.sock".len() + 20);
    assert_ne!(name, network_ingress_socket_name("team_b", "env_1"));
    assert_ne!(name, network_ingress_socket_name("team_a", "env_2"));
    // Separator: ("ab","c") and ("a","bc") must not collide.
    assert_ne!(
        network_ingress_socket_name("ab", "c"),
        network_ingress_socket_name("a", "bc")
    );
}

#[test]
fn path_components_are_not_identifiers() {
    // `.`/`..` pass the charset rule but name a path component, not an
    // identifier; joined into a storage path they escape the directory.
    assert!(!valid_identifier(".", MAX_IDENTIFIER_LEN));
    assert!(!valid_identifier("..", MAX_IDENTIFIER_LEN));
    assert!(valid_identifier("a..b", MAX_IDENTIFIER_LEN));
    assert!(valid_identifier("team:worker", MAX_IDENTIFIER_LEN));
}

fn admission_payload() -> serde_json::Value {
    serde_json::json!({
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
                "bindings": [],
                "routes": [],
                "crons": [],
                "workflows": [{
                    "name": "order-flow",
                    "binding": "WF",
                    "className": "OrderFlow",
                    "uniqueKey": "d".repeat(64),
                    "concurrencyLimit": 1,
                    "admissionMode": "queue",
                    "queueDepthLimit": 250
                }],
                "quotas": {"cpuMs": 50, "memoryMb": 128, "subrequests": 100, "outboundConnections": 16}
            }]
        }]
    })
}

#[test]
fn workflow_admission_wire_shape_and_validation() {
    let p = admission_payload();
    let d: ComputeDesired = serde_json::from_value(p.clone()).unwrap();
    d.validate().expect("valid queued workflow admission");
    let wf = &d.tenants[0].workers[0].workflows[0];
    assert_eq!(wf.admission_mode.as_deref(), Some("queue"));
    assert_eq!(wf.queue_depth_limit, Some(250));
    let back = serde_json::to_value(&d).unwrap();
    let wire = &back["tenants"][0]["workers"][0]["workflows"][0];
    assert_eq!(wire["admissionMode"], "queue");
    assert_eq!(wire["queueDepthLimit"], 250);

    for (field, value) in [
        ("admissionMode", serde_json::json!("sometimes")),
        ("admissionMode", serde_json::json!("queued")),
        ("queueDepthLimit", serde_json::json!(0)),
        ("queueDepthLimit", serde_json::json!(100_001)),
    ] {
        let mut bad = p.clone();
        bad["tenants"][0]["workers"][0]["workflows"][0][field] = value.clone();
        assert!(
            serde_json::from_value::<ComputeDesired>(bad)
                .unwrap()
                .validate()
                .is_err(),
            "{field}={value}"
        );
    }

    let mut legacy = p;
    legacy["tenants"][0]["workers"][0]["workflows"][0]["admissionMode"] =
        serde_json::json!("reject");
    serde_json::from_value::<ComputeDesired>(legacy)
        .unwrap()
        .validate()
        .expect("explicit reject mode remains valid");
}
