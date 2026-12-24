//! Queue retention forwarding in the periodic cell report. The stats input
//! is decoded from JSON here (as the production HTTP collector does) so the
//! legacy absence case exercises the wire decoder, not only struct literals.

use cell_controller::report::{
    CellReport, InstanceTarget, InstancesView, ReportIo, Reporter, StatsPayload,
};
use of_sql::queue::MESSAGE_RETENTION_DEFAULT_MS;
use snapshot_protocol::compute_desired::ComputeDesired;
use std::collections::{BTreeMap, BTreeSet};

struct QueueStatsWireIo {
    stats_body: serde_json::Value,
    pushes: std::sync::Arc<std::sync::Mutex<Vec<CellReport>>>,
}

#[async_trait::async_trait]
impl ReportIo for QueueStatsWireIo {
    async fn scrape(&self, _pod_id: &str) -> Result<String, String> {
        Err("no pod in queue stats test".into())
    }
    async fn instances(
        &self,
        _pod_id: &str,
        _target: &InstanceTarget,
    ) -> Result<InstancesView, String> {
        Err("no instances in queue stats test".into())
    }
    async fn stats(
        &self,
        _d1: &[String],
        _shape_d1: &[String],
        queues: &[String],
    ) -> Result<StatsPayload, String> {
        let offered: BTreeSet<&str> = self.stats_body["queues"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|entry| entry["queueId"].as_str())
            .collect();
        let requested: BTreeSet<&str> = queues.iter().map(String::as_str).collect();
        assert_eq!(offered, requested);
        serde_json::from_value(self.stats_body.clone()).map_err(|e| format!("stats decode: {e}"))
    }
    async fn push(&self, report: &CellReport) -> Result<(), String> {
        self.pushes.lock().unwrap().push(report.clone());
        Ok(())
    }
}

fn desired_with_only_queue_bindings(bindings: serde_json::Value) -> ComputeDesired {
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../snapshot-protocol/fixtures/ts_compute_desired.json"
    ))
    .unwrap();
    let envelope: serde_json::Value =
        serde_json::from_str(fixture["envelope"].as_str().unwrap()).unwrap();
    let mut payload = envelope["payload"].clone();
    for tenant in payload["tenants"].as_array_mut().unwrap() {
        for worker in tenant["workers"].as_array_mut().unwrap() {
            worker["bindings"] = serde_json::json!([]);
            worker["workflows"] = serde_json::json!([]);
            worker["durableObjectClasses"] = serde_json::json!([]);
        }
    }
    payload["tenants"][0]["workers"][0]["bindings"] = bindings;
    serde_json::from_value(payload).unwrap()
}

#[tokio::test]
async fn reporter_forwards_queue_message_retention_only_when_reported() {
    let custom = "a".repeat(26);
    let default = "b".repeat(26);
    let legacy = "c".repeat(26);
    let binding = |name: &str, queue_id: &str, queue_name: &str| {
        serde_json::json!({
            "type": "queue",
            "name": name,
            "queueId": queue_id,
            "queueName": queue_name,
            "permissions": {"read": true, "write": true}
        })
    };
    let desired = desired_with_only_queue_bindings(serde_json::json!([
        binding("Q_CUSTOM", &custom, "custom"),
        binding("Q_DEFAULT", &default, "default"),
        binding("Q_LEGACY", &legacy, "legacy"),
    ]));
    let metrics = |retention_ms: Option<i64>| {
        let mut value = serde_json::json!({
            "deliveredCount": 0,
            "backlogCount": 0,
            "backlogBytes": 0,
            "oldestMessageTimestampMs": null,
            "visibleCount": 0,
            "inFlightCount": 0,
            "delayedCount": 0,
            "deadCount": 0
        });
        if let Some(retention_ms) = retention_ms {
            value["messageRetentionMs"] = serde_json::json!(retention_ms);
        }
        value
    };
    let stats_body = serde_json::json!({
        "queues": [
            {"queueId": custom, "metrics": metrics(Some(60_000))},
            {"queueId": default, "metrics": metrics(Some(MESSAGE_RETENTION_DEFAULT_MS))},
            {"queueId": legacy, "metrics": metrics(None)},
        ]
    });
    let pushes = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut reporter = Reporter::new(
        QueueStatsWireIo {
            stats_body,
            pushes: pushes.clone(),
        },
        "cell-001",
    );

    let tick = reporter
        .tick(&desired, &BTreeMap::new(), 1_060_000)
        .await
        .unwrap();
    assert_eq!(tick.queues, 3);
    let report = pushes.lock().unwrap()[0].clone();
    let queues = &report.resources.as_ref().unwrap().queues;
    assert_eq!(
        queues.get(&custom).unwrap().message_retention_ms,
        Some(60_000)
    );
    assert_eq!(
        queues.get(&default).unwrap().message_retention_ms,
        Some(MESSAGE_RETENTION_DEFAULT_MS)
    );
    assert_eq!(queues.get(&legacy).unwrap().message_retention_ms, None);

    let wire = serde_json::to_value(&report).unwrap();
    let wire_queues = wire["resources"]["queues"].as_object().unwrap();
    assert_eq!(
        wire_queues.get(&custom).unwrap()["messageRetentionMs"],
        serde_json::json!(60_000)
    );
    assert_eq!(
        wire_queues.get(&default).unwrap()["messageRetentionMs"],
        serde_json::json!(MESSAGE_RETENTION_DEFAULT_MS)
    );
    assert!(wire_queues
        .get(&legacy)
        .unwrap()
        .get("messageRetentionMs")
        .is_none());
}
