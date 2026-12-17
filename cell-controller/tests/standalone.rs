//! Standalone containers: controller → runner delivery + ACK verdicts.

use cell_controller::ack::{AckStatus, MemoryAckSink};
use cell_controller::controller::{CellController, CellControllerDeps, ReconcileOutcome};
use cell_controller::pod::MemoryPodChannel;
use cell_controller::retry::RetryPlan;
use cell_controller::source::MemoryDesiredSource;
use cell_controller::standalone::MemoryStandaloneSink;
use cell_controller::verify::{CellVerifier, RejectReason};
use chrono::{DateTime, Duration, Utc};
use serde_json::json;
use snapshot_protocol::envelope::{sign, SignParams, SignedSnapshot, SigningKey};
use std::sync::Arc;

fn key() -> SigningKey {
    SigningKey::from_seed(&[0x42; 32]).unwrap()
}

fn now() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-11-08T00:00:00.000Z")
        .unwrap()
        .with_timezone(&Utc)
}

fn container() -> serde_json::Value {
    json!({
        "containerId": "ctr_1",
        "name": "api",
        "networkId": "env_a",
        "deploymentId": "dep_1",
        "image": format!("ghcr.io/a/b@sha256:{}", "a".repeat(64)),
        "env": [],
        "ports": [{"name": "http", "containerPort": 8080, "protocol": "http"}],
        "routes": [{"hostname": "api.example.com", "portName": "http"}],
        "instance": {"vcpuMicros": 1000000, "memoryMib": 1024, "diskMb": 4000},
        "replicas": 1,
        "volumes": [],
        "restartPolicy": "always"
    })
}

fn publish(revision: u64, with_container: bool) -> SignedSnapshot {
    let mut tenant = json!({"tenantId": "team-a", "workers": []});
    if with_container {
        tenant["networks"] = json!([{"networkId": "env_a", "egress": "internet"}]);
        tenant["standaloneContainers"] = json!([container()]);
    }
    let payload = json!({
        "schemaVersion": 1,
        "cellId": "cell-1",
        "revision": revision,
        "tenants": [tenant]
    });
    sign(
        &SignParams {
            kind: "compute.desired",
            scope: "cell:cell-1",
            revision,
            issued_at: now(),
            expires_at: now() + Duration::seconds(3600),
            payload: &payload,
        },
        &key(),
    )
    .unwrap()
}

struct Rig {
    controller: CellController,
    source: Arc<MemoryDesiredSource>,
    ack: Arc<MemoryAckSink>,
    sink: Arc<MemoryStandaloneSink>,
}

fn rig(with_sink: bool) -> Rig {
    let source = Arc::new(MemoryDesiredSource::new(Ok(None)));
    let channel = Arc::new(MemoryPodChannel::new(&["p0"]));
    let ack = Arc::new(MemoryAckSink::default());
    let sink = Arc::new(MemoryStandaloneSink::default());
    let zero = RetryPlan {
        max_attempts: 2,
        base_delay: std::time::Duration::ZERO,
        max_delay: std::time::Duration::ZERO,
        jitter_seed: 0,
    };
    let controller = CellController::new(
        "cell-1",
        CellVerifier::new("cell-1", vec![key().trusted_key()]),
        CellControllerDeps {
            source: source.clone(),
            channel,
            ack: ack.clone(),
            deliver_retry: zero.clone(),
            ack_retry: zero,
            manifests: None,
            egress_required: false,
            netpolicy: None,
            fence: None,
            capabilities: Default::default(),
        },
    );
    let controller = if with_sink {
        controller.with_standalone(sink.clone())
    } else {
        controller
    };
    Rig {
        controller,
        source,
        ack,
        sink,
    }
}

#[tokio::test]
async fn verified_snapshot_is_projected_to_the_runner_and_acks_applied() {
    let mut rig = rig(true);
    let snapshot = publish(7, true);
    rig.source.push(Ok(Some(snapshot.bytes.clone())));
    let outcome = rig.controller.reconcile_once(now()).await;
    assert_eq!(
        outcome,
        ReconcileOutcome::Applied {
            revision: 7,
            acked: true
        }
    );
    let delivered = rig.sink.delivered();
    assert_eq!(delivered.len(), 1);
    assert_eq!(delivered[0].revision, 7);
    assert_eq!(delivered[0].tenants[0].tenant_id, "team-a");
    assert_eq!(
        delivered[0].tenants[0].standalone_containers[0].container_id,
        "ctr_1"
    );
    assert_eq!(
        delivered[0].envelope_digest,
        cell_controller::file_channel::envelope_digest_of(&snapshot.bytes)
    );
    assert_eq!(rig.ack.sent()[0].status, AckStatus::Applied);

    // Identical replay short-circuits — no redundant runner write.
    rig.source.push(Ok(Some(publish(7, true).bytes)));
    assert_eq!(
        rig.controller.reconcile_once(now()).await,
        ReconcileOutcome::AlreadyApplied { revision: 7 }
    );
    assert_eq!(rig.sink.delivered().len(), 1);
}

#[tokio::test]
async fn cross_tenant_network_id_reuse_is_rejected_before_delivery() {
    // Both tenants declare `env_a` (with no containers), so the runner would
    // key one bridge by that id and refuse the whole assignment. The
    // controller must reject the snapshot and keep the previous assignment.
    let mut rig = rig(true);
    let payload = json!({
        "schemaVersion": 1,
        "cellId": "cell-1",
        "revision": 7,
        "tenants": [
            {"tenantId": "team-a", "workers": [], "networks": [{"networkId": "env_a", "egress": "internet"}]},
            {"tenantId": "team-b", "workers": [], "networks": [{"networkId": "env_a", "egress": "none"}]}
        ]
    });
    let snapshot = sign(
        &SignParams {
            kind: "compute.desired",
            scope: "cell:cell-1",
            revision: 7,
            issued_at: now(),
            expires_at: now() + Duration::seconds(3600),
            payload: &payload,
        },
        &key(),
    )
    .unwrap();
    rig.source.push(Ok(Some(snapshot.bytes)));
    let outcome = rig.controller.reconcile_once(now()).await;
    assert_eq!(
        outcome,
        ReconcileOutcome::Rejected {
            reason: RejectReason::PayloadInvalid,
            acked: true
        }
    );
    assert!(rig.sink.delivered().is_empty());
    assert_eq!(rig.ack.sent()[0].status, AckStatus::Rejected);
    assert_eq!(rig.ack.sent()[0].reason.as_deref(), Some("payload-invalid"));
}

#[tokio::test]
async fn configured_runner_gets_an_empty_document_for_worker_only_snapshots() {
    let mut rig = rig(true);
    rig.source.push(Ok(Some(publish(7, false).bytes)));
    rig.controller.reconcile_once(now()).await;
    let delivered = rig.sink.delivered();
    assert_eq!(delivered.len(), 1);
    assert!(delivered[0].tenants.is_empty(), "absent tenant = stop all");
}

#[tokio::test]
async fn standalone_content_without_runner_acks_partial_unsupported() {
    let mut rig = rig(false);
    rig.source.push(Ok(Some(publish(7, true).bytes)));
    let outcome = rig.controller.reconcile_once(now()).await;
    assert!(
        matches!(outcome, ReconcileOutcome::Partial { revision: 7, .. }),
        "{outcome:?}"
    );
    let sent = rig.ack.sent();
    assert_eq!(sent[0].status, AckStatus::Partial);
    assert_eq!(sent[0].reason.as_deref(), Some("standalone-unsupported"));
}

#[tokio::test]
async fn runner_write_failure_acks_partial_then_recovers_on_replay() {
    let mut rig = rig(true);
    rig.sink.fail_next(1);
    rig.source.push(Ok(Some(publish(7, true).bytes)));
    let outcome = rig.controller.reconcile_once(now()).await;
    assert!(
        matches!(outcome, ReconcileOutcome::Partial { revision: 7, .. }),
        "{outcome:?}"
    );
    assert_eq!(
        rig.ack.sent()[0].reason.as_deref(),
        Some("standalone-delivery-failed")
    );
    assert!(rig.sink.delivered().is_empty());

    // Same revision again: not short-circuited, re-delivered, APPLIED.
    rig.source.push(Ok(Some(publish(7, true).bytes)));
    let outcome = rig.controller.reconcile_once(now()).await;
    assert_eq!(
        outcome,
        ReconcileOutcome::Applied {
            revision: 7,
            acked: true
        }
    );
    assert_eq!(rig.sink.delivered().len(), 1);
    assert_eq!(rig.ack.sent().last().unwrap().status, AckStatus::Applied);
}
