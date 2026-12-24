//! Container validation and credential refs, and serialization-shape stability for absent containers and observability defaults.

use super::*;

#[test]
fn containers_validation_accepts_digest_and_rejects_unsafe_shapes() {
    let key64 = "a".repeat(64);
    let image = format!("registry.example.com/of/app@sha256:{}", "c".repeat(64));

    // Valid default-policy declaration on a same-worker SQLite class.
    let mut v = valid_payload();
    v["tenants"][0]["workers"][0]["durableObjectClasses"] =
        json!([{"className":"Counter","uniqueKey":key64,"enableSql":true}]);
    v["tenants"][0]["workers"][0]["containers"] = json!([{
        "className":"Counter","schedulingPolicy":"default","imageName":image
    }]);
    assert!(desired(&v).unwrap().validate().is_ok());

    // Mutable tags, missing classes, non-SQLite classes, duplicate classes
    // and tenant-controlled privilege input all fail closed.
    let mut bad = valid_payload();
    bad["tenants"][0]["workers"][0]["durableObjectClasses"] =
        json!([{"className":"Counter","uniqueKey":"a".repeat(64),"enableSql":true}]);
    bad["tenants"][0]["workers"][0]["containers"] = json!([{
        "className":"Counter","schedulingPolicy":"default",
        "imageName":"registry.example.com/of/app:latest"
    }]);
    assert_eq!(
        desired(&bad).unwrap().validate(),
        Err(DesiredError::Identifier("containers.imageName"))
    );

    let mut bad = valid_payload();
    bad["tenants"][0]["workers"][0]["containers"] = json!([{
        "className":"Counter","schedulingPolicy":"default",
        "imageName":format!("registry.example.com/of/app@sha256:{}","c".repeat(64))
    }]);
    assert_eq!(
        desired(&bad).unwrap().validate(),
        Err(DesiredError::DoClass)
    );

    let mut bad = valid_payload();
    bad["tenants"][0]["workers"][0]["durableObjectClasses"] =
        json!([{"className":"Counter","uniqueKey":"a".repeat(64),"enableSql":false}]);
    bad["tenants"][0]["workers"][0]["containers"] = json!([{
        "className":"Counter","schedulingPolicy":"default",
        "imageName":format!("registry.example.com/of/app@sha256:{}","c".repeat(64))
    }]);
    assert_eq!(
        desired(&bad).unwrap().validate(),
        Err(DesiredError::Identifier("containers.className"))
    );

    let mut raw = serde_json::to_value(valid_payload()).unwrap();
    raw["tenants"][0]["workers"][0]["containers"] = json!([{
        "className":"Counter","schedulingPolicy":"default",
        "imageName":format!("registry.example.com/of/app@sha256:{}","c".repeat(64)),
        "privileges":{"capabilities":["SYS_ADMIN"]}
    }]);
    assert!(desired(&raw).is_err());

    let mut valid = valid_payload();
    valid["tenants"][0]["workers"][0]["durableObjectClasses"] =
        json!([{"className":"Counter","uniqueKey":"a".repeat(64),"enableSql":true}]);
    valid["tenants"][0]["workers"][0]["containers"] = json!([{
        "className":"Counter","schedulingPolicy":"default",
        "imageName":format!("registry.example.com/of/app@sha256:{}","c".repeat(64)),
        "maxInstances":0
    }]);
    assert!(desired(&valid).unwrap().validate().is_ok());
    valid["tenants"][0]["workers"][0]["containers"][0]["maxInstances"] = json!(1025);
    assert_eq!(
        desired(&valid).unwrap().validate(),
        Err(DesiredError::Identifier("containers.maxInstances"))
    );
    valid["tenants"][0]["workers"][0]["containers"][0]["maxInstances"] = json!(20);
    valid["tenants"][0]["workers"][0]["containers"][0]["imageName"] = json!(null);
    valid["tenants"][0]["workers"][0]["containers"][0]["schedulingPolicy"] =
        json!("durable_object");
    assert_eq!(
        desired(&valid).unwrap().validate(),
        Err(DesiredError::Identifier("containers.maxInstances"))
    );
}

#[test]
fn container_credential_refs_validate_and_roundtrip() {
    let key64 = "a".repeat(64);
    let image = format!("registry.example.com/of/app@sha256:{}", "c".repeat(64));
    let mut valid = valid_payload();
    valid["tenants"][0]["workers"][0]["durableObjectClasses"] =
        json!([{"className":"Counter","uniqueKey":key64,"enableSql":true}]);
    valid["tenants"][0]["workers"][0]["containers"] = json!([
        {
            "className":"Counter",
            "schedulingPolicy":"default",
            "imageName":image,
            "imageCredentialRef":"platform-runtime-images"
        },
        {
            "className":"Counter2",
            "schedulingPolicy":"durable_object",
            "namedImages":[{"name":"img","image":image,"credentialRef":"platform-runtime-images"}]
        }
    ]);
    // Credential refs are scoped per image; a durable-object row must not
    // carry the default-image-only container-level key.
    valid["tenants"][0]["workers"][0]["durableObjectClasses"] = json!([
        {"className":"Counter","uniqueKey":"a".repeat(64),"enableSql":true},
        {"className":"Counter2","uniqueKey":"b".repeat(64),"enableSql":true}
    ]);
    let parsed = desired(&valid).unwrap();
    assert!(parsed.validate().is_ok());
    let roundtrip = serde_json::to_value(&parsed).unwrap();
    assert_eq!(
        roundtrip["tenants"][0]["workers"][0]["containers"][0]["imageCredentialRef"],
        json!("platform-runtime-images")
    );
    assert_eq!(
        roundtrip["tenants"][0]["workers"][0]["containers"][1]["namedImages"][0]["credentialRef"],
        json!("platform-runtime-images")
    );

    valid["tenants"][0]["workers"][0]["containers"][0]["imageCredentialRef"] = json!("bad ref");
    assert_eq!(
        desired(&valid).unwrap().validate(),
        Err(DesiredError::Identifier("containers.imageCredentialRef"))
    );
    valid["tenants"][0]["workers"][0]["containers"][0]["imageCredentialRef"] =
        json!("platform-runtime-images");
    valid["tenants"][0]["workers"][0]["containers"][1]["imageCredentialRef"] =
        json!("platform-runtime-images");
    assert_eq!(
        desired(&valid).unwrap().validate(),
        Err(DesiredError::Identifier("containers.imageCredentialRef"))
    );
    valid["tenants"][0]["workers"][0]["containers"][1]
        .as_object_mut()
        .unwrap()
        .remove("imageCredentialRef");
    valid["tenants"][0]["workers"][0]["containers"][1]["namedImages"][0]["credentialRef"] =
        json!("bad ref");
    assert_eq!(
        desired(&valid).unwrap().validate(),
        Err(DesiredError::Identifier(
            "containers.namedImages.credentialRef"
        ))
    );
}

#[test]
fn absent_containers_do_not_change_serialization_shape() {
    let worker = serde_json::to_value(valid_payload()["tenants"][0]["workers"][0].clone()).unwrap();
    assert!(worker.get("containers").is_none());
}

#[test]
fn observability_reqbody_defaults_are_byte_identical_and_opt_in_round_trips() {
    // #478: defaults (capture off, no bound, contact masking on)
    // emit no requestBody keys, so pre-#478 snapshots stay
    // byte-identical; an explicit opt-in round-trips.
    let base = ObservabilityDesired {
        enabled: true,
        logs_enabled: true,
        head_sampling_rate_ppm: 1_000_000,
        invocation_logs: true,
        request_body_capture: false,
        request_body_max_bytes: None,
        request_body_mask_contact: true,
        traffic_analytics: None,
    };
    let v = serde_json::to_value(&base).unwrap();
    assert!(v.get("requestBodyCapture").is_none(), "{v}");
    assert!(v.get("requestBodyMaxBytes").is_none(), "{v}");
    assert!(v.get("requestBodyMaskContact").is_none(), "{v}");
    let back: ObservabilityDesired = serde_json::from_value(v).unwrap();
    assert_eq!(back, base);

    let on = ObservabilityDesired {
        request_body_capture: true,
        request_body_max_bytes: Some(4096),
        request_body_mask_contact: false,
        ..base
    };
    let v = serde_json::to_value(&on).unwrap();
    assert_eq!(v["requestBodyCapture"], true);
    assert_eq!(v["requestBodyMaxBytes"], 4096);
    assert_eq!(v["requestBodyMaskContact"], false);
    let back: ObservabilityDesired = serde_json::from_value(v).unwrap();
    assert_eq!(back, on);
}
