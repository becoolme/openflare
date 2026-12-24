use of_sql::{
    engine::EngineRegistry,
    queue::{IncomingMsg, QueueBackend, QueueId, SqliteQueueBackend},
};
use serde_json::Value;
use std::sync::Arc;
#[tokio::test]
async fn definition_driven_ack_counter_survives_reopen_and_excludes_non_ack_settlement() {
    let defs: Value = serde_json::from_str(include_str!(
        "../../contract/definitions/runtime-live-metrics.v1.json"
    ))
    .unwrap();
    for case in defs["queueCases"].as_array().unwrap() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("db");
        let make = || SqliteQueueBackend::new(Arc::new(EngineRegistry::new(root.clone())));
        let mut backend = Some(make());
        let queue = QueueId::parse(&"q".repeat(26)).unwrap();
        let mut now = 1_700_000_000_000i64;
        let mut lease = String::new();
        let mut ids = Vec::new();
        for step in case["steps"].as_array().unwrap() {
            let b = backend.as_ref().unwrap();
            let op = step["op"].as_str().unwrap();
            match op {
                "send" => {
                    let messages = (0..step["n"].as_u64().unwrap())
                        .map(|i| IncomingMsg {
                            id: Some(format!("m{i}")),
                            body: b"x".to_vec(),
                            content_type: "text".into(),
                            delay_secs: 0,
                            timestamp_ms: None,
                        })
                        .collect::<Vec<_>>();
                    b.send(&queue, &messages, now).await.unwrap();
                }
                "claim" => {
                    let batch = b
                        .claim(
                            &queue,
                            "holder",
                            300000,
                            step["n"].as_u64().unwrap() as u32,
                            None,
                            30000,
                            now,
                        )
                        .await
                        .unwrap();
                    lease = batch.lease_id;
                    ids = batch.messages.into_iter().map(|m| m.id).collect();
                }
                "ack" | "invalid-ack" => {
                    let mut actual = ids.clone();
                    if op == "invalid-ack" {
                        actual.push("missing".into());
                    }
                    let result = b.ack(&queue, &lease, &actual, now).await;
                    if step["reject"] == true {
                        assert!(result.is_err(), "{}", case["id"]);
                    } else {
                        assert_eq!(result.unwrap(), ids.len() as u32);
                    }
                }
                "retry" => {
                    b.retry(
                        &queue,
                        &lease,
                        &ids.iter().map(|id| (id.clone(), 0)).collect::<Vec<_>>(),
                        now,
                    )
                    .await
                    .unwrap();
                }
                "dead" => {
                    b.dead_letter(&queue, &lease, &ids, "test", now)
                        .await
                        .unwrap();
                }
                "advance" => now += step["ms"].as_i64().unwrap(),
                "reopen" => {
                    drop(backend.take());
                    backend = Some(make());
                }
                _ => panic!("unknown definition op {op}"),
            }
            if let Some(expected) = step["expected"].as_u64() {
                assert_eq!(
                    backend
                        .as_ref()
                        .unwrap()
                        .metrics(&queue, now)
                        .await
                        .unwrap()
                        .delivered_count,
                    expected,
                    "{} {op}",
                    case["id"]
                );
            }
        }
    }
}

#[tokio::test]
async fn http_ack_replay_and_duplicate_receipts_count_once() {
    use serde_json::json;
    let tmp = tempfile::tempdir().unwrap();
    let backend = SqliteQueueBackend::new(Arc::new(EngineRegistry::new(tmp.path().join("db"))));
    let q = QueueId::parse(&"h".repeat(26)).unwrap();
    let now = 1_700_000_000_000;
    backend
        .http_operation(
            &q,
            "http-config",
            json!({"requestId":"config","enabled":true}),
            now,
        )
        .await
        .unwrap();
    backend
        .send(
            &q,
            &[IncomingMsg {
                id: Some("message".into()),
                body: b"x".to_vec(),
                content_type: "text".into(),
                delay_secs: 0,
                timestamp_ms: None,
            }],
            now,
        )
        .await
        .unwrap();
    let batch = backend
        .http_operation(&q, "http-pull", json!({"requestId":"pull"}), now)
        .await
        .unwrap();
    let receipt = batch["messages"][0]["lease_id"].as_str().unwrap();
    let request =
        json!({"requestId":"ack","acks":[{"lease_id":receipt},{"lease_id":receipt}],"retries":[]});
    let ack = backend
        .http_operation(&q, "http-ack", request.clone(), now)
        .await
        .unwrap();
    assert_eq!(ack["ackCount"], 1);
    assert_eq!(
        backend
            .http_operation(&q, "http-ack", request, now)
            .await
            .unwrap(),
        ack
    );
    assert_eq!(backend.metrics(&q, now).await.unwrap().delivered_count, 1);
    let other = QueueId::parse(&"z".repeat(26)).unwrap();
    assert_eq!(
        backend.metrics(&other, now).await.unwrap().delivered_count,
        0
    );
}
