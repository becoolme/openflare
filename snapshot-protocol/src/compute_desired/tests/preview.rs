//! Preview instance validation, round trips and misuse.

use super::*;

/// PREVIEW: one production worker + one preview instance in the same
/// tenant. The preview instance must be a *valid* worker entry — its
/// own id/socket/version pin — but may never carry routes, side
/// effects or secrets.
fn preview_payload() -> serde_json::Value {
    let mut p = valid_payload();
    p["tenants"][0]["workers"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "workerId": "w-alpha-1.pv01234567",
            "name": "api-pv01234567",
            "activeVersion": {
                "versionId": "v-2026-11-09-preview",
                "artifactDigest": "e".repeat(64),
                "compatibilityDate": "2026-11-01",
                "compatibilityFlags": []
            },
            "bindings": [],
            "routes": [],
            "crons": [],
            "quotas": {"cpuMs": 50, "memoryMb": 128, "subrequests": 100, "outboundConnections": 16},
            "preview": {"workerId": "w-alpha-1", "versionId": "v-2026-11-09-preview"}
        }));
    p
}

#[test]
fn preview_instance_validates_and_round_trips() {
    let parsed = desired(&preview_payload()).expect("decode");
    parsed.validate().expect("valid preview payload");
    // The marker is a typed field, not a naming convention.
    let preview = parsed.tenants[0]
        .workers
        .iter()
        .find(|w| w.preview.is_some())
        .unwrap();
    assert_eq!(
        preview.preview.as_ref().unwrap().worker_id.as_str(),
        "w-alpha-1"
    );
    // Absent markers stay absent on the wire (no snapshot churn).
    let plain = serde_json::to_value(&parsed).unwrap();
    assert!(plain["tenants"][0]["workers"][0].get("preview").is_none());
    assert_eq!(
        plain["tenants"][0]["workers"][2]["preview"]["workerId"],
        json!("w-alpha-1")
    );
    // Round-trip: the signed wire shape decodes back identically.
    assert_eq!(desired(&plain).unwrap(), parsed);
}

#[test]
fn preview_instance_misuse_fails_closed() {
    let cases: Vec<(&str, Box<dyn Fn(&mut serde_json::Value)>, &'static str)> = vec![
        (
            "no-routes",
            Box::new(|v| {
                v["tenants"][0]["workers"][2]["routes"] =
                    json!([{"hostname": "sneaky.example.com"}])
            }),
            "DESIRED_PREVIEW_ROUTES",
        ),
        (
            "no-crons",
            Box::new(|v| {
                v["tenants"][0]["workers"][2]["crons"] =
                    json!([{"scheduleId": "c", "expression": "*/5 * * * *"}])
            }),
            "DESIRED_PREVIEW_SIDE_EFFECTS",
        ),
        (
            "no-queues",
            Box::new(|v| {
                v["tenants"][0]["workers"][2]["queueConsumers"] = json!([{
                    "queueId": "q".repeat(26),
                    "queueName": "jobs",
                    "deadLetterQueueId": null,
                    "maxBatchSize": 10,
                    "maxBatchTimeoutSecs": 5,
                    "maxRetries": 3,
                    "retryDelaySecs": 0,
                    "maxConcurrency": 10
                }])
            }),
            "DESIRED_PREVIEW_SIDE_EFFECTS",
        ),
        (
            "no-durable-objects",
            Box::new(|v| {
                v["tenants"][0]["workers"][2]["durableObjectClasses"] = json!([{
                    "className": "Counter",
                    "uniqueKey": "c".repeat(64),
                    "enableSql": true
                }])
            }),
            "DESIRED_PREVIEW_SIDE_EFFECTS",
        ),
        (
            "no-secrets",
            Box::new(|v| {
                v["tenants"][0]["workers"][2]["bindings"] = json!([
                    {"type": "secret", "name": "API_TOKEN", "secretRef": "sec:x:tok"}
                ])
            }),
            "DESIRED_PREVIEW_SECRET_BINDING",
        ),
        (
            "no-secrets-store",
            Box::new(|v| {
                v["tenants"][0]["workers"][2]["bindings"] = json!([{
                    "type": "secretsStore",
                    "name": "API_KEY",
                    "storeId": "default",
                    "secretName": "api-key",
                    "secretRef": "secrets-store:default:api-key"
                }])
            }),
            "DESIRED_PREVIEW_SECRET_BINDING",
        ),
        (
            "version-mismatch",
            Box::new(|v| v["tenants"][0]["workers"][2]["preview"]["versionId"] = json!("v-other")),
            "DESIRED_PREVIEW_VERSION",
        ),
        (
            "unknown-target",
            Box::new(|v| v["tenants"][0]["workers"][2]["preview"]["workerId"] = json!("w-missing")),
            "DESIRED_PREVIEW_TARGET",
        ),
        (
            "self-target",
            Box::new(|v| {
                v["tenants"][0]["workers"][2]["preview"]["workerId"] = json!("w-alpha-1.pv01234567")
            }),
            "DESIRED_PREVIEW_TARGET",
        ),
        (
            "preview-chain",
            Box::new(|v| {
                // The only other worker is the preview instance itself.
                v["tenants"][0]["workers"][0]["preview"] = json!({
                    "workerId": "w-alpha-1.pv01234567",
                    "versionId": v["tenants"][0]["workers"][0]["activeVersion"]["versionId"]
                });
            }),
            "DESIRED_PREVIEW_TARGET",
        ),
    ];
    for (id, mutate, expected) in cases {
        let mut value = preview_payload();
        mutate(&mut value);
        let err = desired(&value)
            .unwrap_or_else(|e| panic!("{id}: decode failed: {e}"))
            .validate()
            .expect_err(id);
        assert_eq!(err.code(), expected, "{id}");
    }

    // Capacity: a fifth preview of one worker is refused.
    let mut many = preview_payload();
    let mut workers = many["tenants"][0]["workers"].as_array().unwrap().clone();
    let base = workers[2].clone();
    for i in 0..MAX_PREVIEWS_PER_WORKER {
        let mut w = base.clone();
        w["workerId"] = json!(format!("w-alpha-1.pv{i:08}"));
        w["name"] = json!(format!("api-pv{i:08}"));
        w["activeVersion"]["versionId"] = json!(format!("v-preview-{i}"));
        w["preview"]["versionId"] = json!(format!("v-preview-{i}"));
        workers.push(w);
    }
    many["tenants"][0]["workers"] = json!(workers);
    assert_eq!(
        desired(&many).unwrap().validate(),
        Err(DesiredError::Capacity("previews"))
    );
}
