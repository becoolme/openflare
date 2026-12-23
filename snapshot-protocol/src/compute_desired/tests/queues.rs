//! Queue consumer id shape and dead-letter ownership across tenants.

use super::*;

fn queue_binding(name: &str, queue_id: &str) -> serde_json::Value {
    json!({
        "type": "queue",
        "name": name,
        "queueId": queue_id,
        "queueName": name.to_ascii_lowercase(),
        "permissions": {"read": true, "write": true}
    })
}

fn queue_consumer(queue_id: &str, dlq: Option<&str>) -> serde_json::Value {
    json!({
        "queueId": queue_id,
        "queueName": "jobs",
        "deadLetterQueueId": dlq,
        "maxBatchSize": 10,
        "maxBatchTimeoutSecs": 5,
        "maxRetries": 3,
        "retryDelaySecs": 0,
        "maxConcurrency": 10
    })
}

fn add_second_tenant(value: &mut serde_json::Value, worker_id: &str) {
    value["tenants"].as_array_mut().unwrap().push(json!({
        "tenantId": "team-beta",
        "workers": [{
            "workerId": worker_id,
            "name": "beta",
            "activeVersion": {
                "versionId": "v-beta-1",
                "artifactDigest": "d".repeat(64),
                "compatibilityDate": "2026-11-01",
                "compatibilityFlags": []
            },
            "bindings": [],
            "routes": [],
            "crons": [],
            "quotas": {
                "cpuMs": 10, "memoryMb": 64,
                "subrequests": 0, "outboundConnections": 0
            }
        }]
    }));
}

#[test]
fn queue_consumer_ids_must_be_26_char_lowercase_alphanumeric() {
    let with_consumer = |queue_id: &str, dlq: Option<&str>| {
        let mut value = valid_payload();
        value["tenants"][0]["workers"][0]["queueConsumers"] =
            json!([queue_consumer(queue_id, dlq)]);
        desired(&value).unwrap().validate()
    };
    let good = "q".repeat(26);
    let good_dlq = format!("{}0123456789", "d".repeat(16));
    with_consumer(&good, None).expect("well-formed queueId");
    with_consumer(&good, Some(&good_dlq)).expect("well-formed deadLetterQueueId");

    let malformed = [
        String::new(),
        "q".repeat(25),
        "q".repeat(27),
        format!("{}Q", "q".repeat(25)),
        format!("{}-", "q".repeat(25)),
        format!("{}_", "q".repeat(25)),
    ];
    for bad in &malformed {
        assert_eq!(
            with_consumer(bad, None),
            Err(DesiredError::Identifier("queueConsumers.queueId")),
            "queueId {bad:?} must be rejected"
        );
        assert_eq!(
            with_consumer(&good, Some(bad)),
            Err(DesiredError::Identifier("queueConsumers.deadLetterQueueId")),
            "deadLetterQueueId {bad:?} must be rejected"
        );
    }
}

#[test]
fn queue_dead_letter_must_be_owned_by_the_same_tenant() {
    let victim = "v".repeat(26);
    let source = "s".repeat(26);
    let beta_dlq = "d".repeat(26);

    // Cross-tenant target: tenant alpha owns `victim`, tenant beta's
    // consumer points its dead-letter queue at it by id alone.
    let mut cross = valid_payload();
    cross["tenants"][0]["workers"][0]["bindings"]
        .as_array_mut()
        .unwrap()
        .push(queue_binding("VICTIM", &victim));
    add_second_tenant(&mut cross, "w-beta-1");
    cross["tenants"][1]["workers"][0]["queueConsumers"] =
        json!([queue_consumer(&source, Some(&victim))]);
    let err = desired(&cross).unwrap().validate().unwrap_err();
    assert_eq!(err, DesiredError::QueueDeadLetterScope);
    assert_eq!(err.code(), "DESIRED_QUEUE_DLQ_SCOPE");

    // Cross-tenant target listed after the consumer: ownership is
    // resolved over the whole snapshot, not tenant by tenant.
    let mut later = valid_payload();
    later["tenants"][0]["workers"][0]["queueConsumers"] =
        json!([queue_consumer(&source, Some(&victim))]);
    add_second_tenant(&mut later, "w-beta-1");
    later["tenants"][1]["workers"][0]["bindings"] = json!([queue_binding("VICTIM", &victim)]);
    assert_eq!(
        desired(&later).unwrap().validate(),
        Err(DesiredError::QueueDeadLetterScope)
    );

    // Unbound target: a team's dead-letter queue need not be bound or
    // consumed anywhere (the control plane resolved it in the team), so
    // one tenant's otherwise-unknown target is accepted.
    let mut unbound = valid_payload();
    add_second_tenant(&mut unbound, "w-beta-1");
    unbound["tenants"][1]["workers"][0]["queueConsumers"] =
        json!([queue_consumer(&source, Some(&victim))]);
    desired(&unbound)
        .unwrap()
        .validate()
        .expect("unbound same-team DLQ");

    // Two tenants dead-lettering into the same id is a cross-tenant
    // reference even when nobody binds it.
    let mut both = valid_payload();
    both["tenants"][0]["workers"][0]["queueConsumers"] =
        json!([queue_consumer(&"a".repeat(26), Some(&victim))]);
    add_second_tenant(&mut both, "w-beta-1");
    both["tenants"][1]["workers"][0]["queueConsumers"] =
        json!([queue_consumer(&source, Some(&victim))]);
    assert_eq!(
        desired(&both).unwrap().validate(),
        Err(DesiredError::QueueDeadLetterScope)
    );

    // Same-tenant target: beta binds `beta_dlq`, so its consumer may
    // dead-letter into it.
    let mut same = valid_payload();
    add_second_tenant(&mut same, "w-beta-1");
    same["tenants"][1]["workers"][0]["bindings"] = json!([queue_binding("FAILED", &beta_dlq)]);
    same["tenants"][1]["workers"][0]["queueConsumers"] =
        json!([queue_consumer(&source, Some(&beta_dlq))]);
    desired(&same).unwrap().validate().expect("same-tenant DLQ");

    // A queue id claimed by two tenants is rejected even without a
    // consumer referencing it.
    let mut shared = valid_payload();
    shared["tenants"][0]["workers"][0]["bindings"]
        .as_array_mut()
        .unwrap()
        .push(queue_binding("VICTIM", &victim));
    add_second_tenant(&mut shared, "w-beta-1");
    shared["tenants"][1]["workers"][0]["bindings"] = json!([queue_binding("STOLEN", &victim)]);
    assert_eq!(
        desired(&shared).unwrap().validate(),
        Err(DesiredError::QueueScope)
    );
}
