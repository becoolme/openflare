//! Wire-shape and production-wiring fixtures for the DO failover capability.

use cell_controller::ack::AckCapabilities;

#[test]
fn do_failover_capability_wire_shape() {
    let off = serde_json::to_value(AckCapabilities::default()).unwrap();
    assert!(off.get("doFailoverFence").is_none());
    assert!(off.get("doPlacementStore").is_none());

    let store = snapshot_protocol::cell_capabilities::DoPlacementStoreCapability {
        fingerprint: "ab".repeat(32),
        snapshots_enabled: true,
        wal_enabled: false,
    };
    let on = serde_json::to_value(AckCapabilities {
        do_failover_fence: true,
        do_placement_store: Some(store.clone()),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(on["doFailoverFence"], serde_json::json!(true));
    assert_eq!(
        on["doPlacementStore"],
        serde_json::json!({
            "fingerprint": "ab".repeat(32),
            "snapshotsEnabled": true,
            "walEnabled": false
        })
    );
    assert!(on.get("do_failover_fence").is_none());
    assert!(on.get("do_placement_store").is_none());

    let definition: serde_json::Value = serde_json::from_str(include_str!(
        "../../contract/definitions/runtime-ack-do-failover-fence-capability.v1.json"
    ))
    .unwrap();
    for case in definition["cases"].as_array().unwrap() {
        let parsed =
            serde_json::from_value::<cell_controller::ack::AckCapabilities>(case["input"].clone());
        assert_eq!(
            parsed.is_ok(),
            case["accept"].as_bool().unwrap(),
            "case {}",
            case["id"]
        );
        if let Ok(caps) = parsed {
            assert_eq!(caps.do_failover_fence, case["value"].as_bool().unwrap());
            let wire = serde_json::to_value(caps).unwrap();
            assert_eq!(
                wire.get("doFailoverFence").is_some(),
                case["emits"].as_bool().unwrap()
            );
            assert!(wire.get("do_failover_fence").is_none());
        }
    }
}

#[test]
fn production_cell_controller_wires_do_failover_capability_through_host_proof() {
    let source = include_str!("../src/bin/cell-controller.rs");
    let start = source
        .find("let capabilities = cell_controller::ack::AckCapabilities {")
        .expect("production AckCapabilities literal missing");
    let end = source[start..]
        .find("\n    };")
        .expect("production AckCapabilities literal end missing");
    let literal = &source[start..start + end];
    assert!(
        literal.contains("do_failover_fence: do_failover_exec.is_some(),"),
        "the production capability set must wire the failover relay executor"
    );
    assert!(
        literal.contains("do_placement_store: None,"),
        "the placement descriptor must start empty and be derived from host probes"
    );
}
