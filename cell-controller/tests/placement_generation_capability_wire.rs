//! Wire-shape and production-wiring fixtures for the placement-generation
//! ACK capability.

use cell_controller::ack::AckCapabilities;

#[test]
fn placement_generation_capability_wire_shape() {
    let off = serde_json::to_value(AckCapabilities::default()).unwrap();
    assert!(off.get("placementGeneration").is_none());

    let on = serde_json::to_value(AckCapabilities {
        placement_generation: true,
        ..Default::default()
    })
    .unwrap();
    assert_eq!(on["placementGeneration"], serde_json::json!(true));
    assert!(on.get("placement_generation").is_none());

    let absent: AckCapabilities =
        serde_json::from_value(serde_json::json!({"cron": true, "assets": true})).unwrap();
    assert!(!absent.placement_generation);

    let definition: serde_json::Value = serde_json::from_str(include_str!(
        "../../contract/definitions/runtime-ack-placement-generation-capability.v1.json"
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
            assert_eq!(caps.placement_generation, case["value"].as_bool().unwrap());
            let wire = serde_json::to_value(caps).unwrap();
            assert_eq!(
                wire.get("placementGeneration").is_some(),
                case["emits"].as_bool().unwrap()
            );
            assert!(wire.get("placement_generation").is_none());
        }
    }
}

#[test]
fn production_cell_controller_reports_placement_generation_capability() {
    let source = include_str!("../src/bin/cell-controller.rs");
    let start = source
        .find("let capabilities = cell_controller::ack::AckCapabilities {")
        .expect("production AckCapabilities literal missing");
    let end = source[start..]
        .find("\n    };")
        .expect("production AckCapabilities literal end missing");
    let literal = &source[start..start + end];
    assert!(
        literal.contains("placement_generation: true,"),
        "this snapshot-protocol generation understands placementGeneration unconditionally"
    );
}
