//! Wire-shape and production-wiring fixtures for D1 takeover capabilities.

use cell_controller::ack::AckCapabilities;

#[test]
fn d1_takeover_and_store_capabilities_wire_shape() {
    let off = serde_json::to_value(AckCapabilities::default()).unwrap();
    assert!(off.get("d1Takeover").is_none());
    assert!(off.get("d1Store").is_none());

    let store = "cd".repeat(32);
    let on = serde_json::to_value(AckCapabilities {
        d1_takeover: true,
        d1_store: Some(store.clone()),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(on["d1Takeover"], serde_json::json!(true));
    assert_eq!(on["d1Store"], serde_json::json!(store));
    assert!(on.get("d1_takeover").is_none());
    assert!(on.get("d1_store").is_none());

    let absent: AckCapabilities =
        serde_json::from_value(serde_json::json!({"cron": true, "assets": true})).unwrap();
    assert!(!absent.d1_takeover);
    assert_eq!(absent.d1_store, None);
    assert!(
        serde_json::from_value::<AckCapabilities>(serde_json::json!({
            "cron": true,
            "assets": true,
            "d1Takeover": null
        }))
        .is_err()
    );
    let null_store: AckCapabilities = serde_json::from_value(serde_json::json!({
        "cron": true,
        "assets": true,
        "d1Store": null
    }))
    .unwrap();
    assert_eq!(null_store.d1_store, None);

    let definition: serde_json::Value = serde_json::from_str(include_str!(
        "../../contract/definitions/runtime-ack-d1-takeover-capability.v1.json"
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
            assert_eq!(caps.d1_takeover, case["value"].as_bool().unwrap());
            let wire = serde_json::to_value(caps).unwrap();
            assert_eq!(
                wire.get("d1Takeover").is_some(),
                case["emits"].as_bool().unwrap()
            );
            assert!(wire.get("d1_takeover").is_none());
        }
    }
}

#[test]
fn production_cell_controller_probes_d1_takeover_capability_fail_closed() {
    let source = include_str!("../src/bin/cell-controller.rs");
    let start = source
        .find("let capabilities = cell_controller::ack::AckCapabilities {")
        .expect("production AckCapabilities literal missing");
    let end = source[start..]
        .find("\n    };")
        .expect("production AckCapabilities literal end missing");
    let literal = &source[start..start + end];
    assert!(
        literal.contains("d1_takeover: false,"),
        "startup must not claim d1Takeover before the signed endpoint proof"
    );
    assert!(
        literal.contains("d1_store: None,"),
        "startup must not invent a d1Store fingerprint"
    );
    assert!(
        source.contains("D1CapabilityRefresher::new(config.d1sql.as_ref())"),
        "production must construct the signed of-sql capability probe"
    );
    assert!(
        source.contains("d1_capability_refresher.refresh(&mut controller).await;"),
        "production must refresh the probed bits before desired-state ACKs"
    );

    let ofsql = include_str!("../../of-sql/src/bin/of-sql.rs");
    assert!(
        ofsql.contains("of_sql::service::persistence_store_fingerprint(&config.persistence)"),
        "production of-sql must hand its real persistence fingerprint to the internal route"
    );
}
