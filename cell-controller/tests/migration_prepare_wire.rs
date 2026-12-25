//! CONTAINER_MIGRATION_PREPARE wire fixtures and capability contract coverage.

use cell_controller::execset::CellOpAck;
use serde_json::Value;
use std::path::{Path, PathBuf};

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/of-wire")
}

fn check(name: &str, actual: Value) {
    let path = fixture_dir().join(name);
    if std::env::var("UPDATE_FIXTURES").is_ok() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(
            &path,
            format!("{}\n", serde_json::to_string_pretty(&actual).unwrap()),
        )
        .unwrap();
        return;
    }
    let committed: Value = serde_json::from_str(
        &std::fs::read_to_string(&path)
            .unwrap_or_else(|_| panic!("fixture {name} missing -- run UPDATE_FIXTURES=1")),
    )
    .unwrap();
    assert_eq!(committed, actual, "wire fixture {name} drifted");
}

/// The serde output of `CellOpAck` = a single entry of the cell's real POST body.
fn ack(seq: i64, status: &'static str, result: Option<Value>, error: Option<String>) -> Value {
    serde_json::to_value(CellOpAck {
        bookmark: None,
        seq,
        status,
        result,
        error,
    })
    .unwrap()
}

/// CONTAINER_MIGRATION_PREPARE: terminal acks and the controller<->runner
/// file protocol. These fixtures pin the exact migration evidence the control
/// plane consumes; the private age identity never appears in either document.
#[test]
fn migration_prepare_fixtures() {
    use cell_controller::migration_prepare::{
        PreparePayload, PrepareVolume, RunnerRequest, RunnerResult, VolumeResult,
        E_TARGET_VOLUME_NON_EMPTY, MIGRATION_PREPARE_KIND,
    };
    let digest = "a".repeat(64);
    let recipient = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p";
    let payload = PreparePayload {
        migration_id: "mig_01".into(),
        tenant: "tn_01".into(),
        container_id: "ct_01".into(),
        image: "ghcr.io/acme/api:2026.03".into(),
        image_digest: digest.clone(),
        image_credential_ref: Some("reg_01".into()),
        volumes: vec![PrepareVolume {
            volume_id: "vol_01".into(),
            name: "data".into(),
        }],
    };
    check(
        "migration-prepare-runner-request.json",
        serde_json::to_value(RunnerRequest {
            op_id: "op_migprep_01".into(),
            migration_id: payload.migration_id.clone(),
            tenant: payload.tenant.clone(),
            container_id: payload.container_id.clone(),
            image: payload.image.clone(),
            image_digest: payload.image_digest.clone(),
            image_credential_ref: payload.image_credential_ref.clone(),
            volumes: payload.volumes.clone(),
            deadline_unix_ms: 1_767_225_600_000,
        })
        .unwrap(),
    );
    let volume = VolumeResult {
        volume_id: "vol_01".into(),
        name: Some("data".into()),
        volume_name: Some("ofv-tn-01-vol-01-5d0dbb9f".into()),
        state: "empty".into(),
        safe: true,
        evidence: Some("networkless read-only helper found no entries".into()),
    };
    check(
        "migration-prepare-runner-result-done.json",
        serde_json::to_value(RunnerResult {
            op_id: "op_migprep_01".into(),
            status: "DONE".into(),
            migration_id: Some("mig_01".into()),
            container_id: Some("ct_01".into()),
            image_digest: Some(digest.clone()),
            image_pulled: Some(true),
            ready: Some(true),
            recipient_public_key: Some(recipient.into()),
            volumes: Some(vec![volume.clone()]),
            duration_ms: 48_211,
            code: None,
            message: None,
        })
        .unwrap(),
    );
    check(
        "migration-prepare-ack-done.json",
        ack(
            31,
            "DONE",
            Some(serde_json::json!({
                "migrationId": "mig_01",
                "containerId": "ct_01",
                "imageDigest": digest,
                "imagePulled": true,
                "ready": true,
                "recipientPublicKey": recipient,
                "volumes": [{
                    "volumeId": "vol_01",
                    "state": "empty",
                    "safe": true,
                    "evidence": "networkless read-only helper found no entries"
                }],
                "durationMs": 48_211
            })),
            None,
        ),
    );
    check(
        "migration-prepare-ack-failed.json",
        ack(
            32,
            "FAILED",
            None,
            Some(format!(
                "{E_TARGET_VOLUME_NON_EMPTY}: target volume vol_01 is not empty"
            )),
        ),
    );
    assert_eq!(MIGRATION_PREPARE_KIND, "CONTAINER_MIGRATION_PREPARE");
}

#[test]
fn container_migration_prepare_capability_is_optional_and_has_the_control_plane_wire_name() {
    let definition: serde_json::Value = serde_json::from_str(include_str!(
        "../../contract/definitions/runtime-ack-container-migration-prepare-capability.v1.json"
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
            assert_eq!(
                caps.container_migration_prepare,
                case["value"].as_bool().unwrap()
            );
            let wire = serde_json::to_value(caps).unwrap();
            assert_eq!(
                wire.get("containerMigrationPrepare").is_some(),
                case["emits"].as_bool().unwrap()
            );
            assert!(wire.get("container_migration_prepare").is_none());
        }
    }
}

#[test]
fn migration_prepare_error_codes_match_contract() {
    let definition: serde_json::Value = serde_json::from_str(include_str!(
        "../../contract/definitions/runtime-cell-op-container-migration-prepare-error-codes.v1.json"
    ))
    .unwrap();
    let contracted: std::collections::BTreeSet<String> = definition["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|case| case["input"].as_str().unwrap().to_string())
        .collect();
    let implemented: std::collections::BTreeSet<String> = [
        cell_controller::migration_prepare::E_INVALID,
        cell_controller::migration_prepare::E_TIMEOUT,
        cell_controller::migration_prepare::E_IO,
        cell_controller::migration_prepare::E_RUNNER,
        cell_controller::migration_prepare::E_REGISTRY_CREDENTIAL,
        cell_controller::migration_prepare::E_IMAGE_PULL,
        cell_controller::migration_prepare::E_TARGET_VOLUME_NON_EMPTY,
        cell_controller::migration_prepare::E_TARGET_VOLUME_CONFLICT,
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    assert_eq!(implemented, contracted);
}

#[test]
fn production_cell_controller_reports_container_migration_prepare_capability() {
    let source = include_str!("../src/bin/cell-controller.rs");
    let start = source
        .find("let capabilities = cell_controller::ack::AckCapabilities {")
        .expect("production AckCapabilities literal missing");
    let end = source[start..]
        .find("\n    };")
        .expect("production AckCapabilities literal end missing");
    let literal = &source[start..start + end];
    assert!(
        literal.contains("container_migration_prepare: migration_prepare::ready(&migration_prepare_exec)"),
        "the production capability set must derive containerMigrationPrepare from the runner-backed executor"
    );
    assert!(
        source
            .contains("migration_prepare::refresh_capability(&mut controller, migration_prepare_exec.as_ref())"),
        "the reconcile loop must refresh containerMigrationPrepare when the runner marker appears"
    );
}
