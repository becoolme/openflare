//! DO failover stage 2: operator pod exclusion drives the live pod set
//! used by assignment + delivery, and the takeover status is derived
//! from probe results.

use cell_controller::ack::MemoryAckSink;
use cell_controller::controller::{CellController, CellControllerDeps, ReconcileOutcome};
use cell_controller::pod::{MemoryPodChannel, PodChannel, TenantFailure};
use cell_controller::pod_exclusion::{ExcludingPodChannel, PodExclusions, TakeoverStatus};
use cell_controller::retry::RetryPlan;
use cell_controller::source::MemoryDesiredSource;
use cell_controller::verify::CellVerifier;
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

fn worker(id: &str) -> serde_json::Value {
    json!({
        "workerId": id,
        "name": id,
        "activeVersion": {
            "versionId": format!("vrt_{id}"),
            "artifactDigest": "a".repeat(64),
            "compatibilityDate": "2024-01-01",
            "compatibilityFlags": []
        },
        "bindings": [],
        "crons": [],
        "quotas": {"cpuMs": 10, "memoryMb": 32, "outboundConnections": 4, "subrequests": 10},
        "routes": []
    })
}

fn publish(revision: u64, workers: &[serde_json::Value]) -> SignedSnapshot {
    let payload = json!({
        "schemaVersion": 1,
        "cellId": "cell-1",
        "revision": revision,
        "tenants": [{"tenantId": "team-a", "workers": workers}]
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
    memory: Arc<MemoryPodChannel>,
    exclusions: Arc<PodExclusions>,
}

fn rig(pods: &[&str]) -> Rig {
    let source = Arc::new(MemoryDesiredSource::new(Ok(None)));
    let memory = Arc::new(MemoryPodChannel::new(pods));
    let exclusions = Arc::new(PodExclusions::open(None).unwrap());
    let channel: Arc<dyn PodChannel> =
        Arc::new(ExcludingPodChannel::new(memory.clone(), exclusions.clone()));
    let plan = RetryPlan {
        max_attempts: 2,
        base_delay: std::time::Duration::ZERO,
        max_delay: std::time::Duration::ZERO,
        jitter_seed: 0,
    };
    Rig {
        controller: CellController::new(
            "cell-1",
            CellVerifier::new("cell-1", vec![key().trusted_key()]),
            CellControllerDeps {
                source: source.clone(),
                channel,
                ack: Arc::new(MemoryAckSink::default()),
                deliver_retry: plan.clone(),
                ack_retry: plan,
                manifests: None,
                egress_required: false,
                netpolicy: None,
                fence: None,
                capabilities: Default::default(),
            },
        ),
        source,
        memory,
        exclusions,
    }
}

fn configured() -> Vec<String> {
    vec!["p0".into(), "p1".into(), "p2".into()]
}

fn worker_count(r: &Rig, pod: &str) -> usize {
    r.memory.applied(pod).map(|(_, _, n)| n).unwrap_or(0)
}

#[tokio::test]
async fn exclude_repartitions_same_revision_and_readmit_redelivers() {
    let mut r = rig(&["p0", "p1", "p2"]);
    let workers: Vec<_> = (0..12).map(|i| worker(&format!("w{i}"))).collect();
    let snap = publish(7, &workers);
    r.source.push(Ok(Some(snap.bytes.clone())));
    assert!(matches!(
        r.controller.reconcile_once(now()).await,
        ReconcileOutcome::Applied { revision: 7, .. }
    ));
    let total: usize = ["p0", "p1", "p2"].iter().map(|p| worker_count(&r, p)).sum();
    assert_eq!(total, 12);
    let p1_before = worker_count(&r, "p1");
    assert!(p1_before > 0, "12 workers should land on every pod");

    // Operator excludes p1. The SAME revision is replayed: it must not
    // short-circuit as AlreadyApplied, and no worker may be assigned to p1.
    r.exclusions.exclude("p1", &configured()).unwrap();
    let p1_calls = r.memory.apply_calls("p1");
    r.source.push(Ok(Some(snap.bytes.clone())));
    let outcome = r.controller.reconcile_once(now()).await;
    assert!(
        matches!(outcome, ReconcileOutcome::Applied { revision: 7, .. }),
        "exclusion must re-converge, got {outcome:?}"
    );
    assert_eq!(
        r.memory.apply_calls("p1"),
        p1_calls,
        "excluded pod gets no delivery"
    );
    assert_eq!(worker_count(&r, "p0") + worker_count(&r, "p2"), 12);

    // Replay again with no change: now a true no-op.
    r.source.push(Ok(Some(snap.bytes.clone())));
    assert!(matches!(
        r.controller.reconcile_once(now()).await,
        ReconcileOutcome::AlreadyApplied { revision: 7 }
    ));

    // Readmit: p1 is delivered its (rendezvous) share again.
    r.exclusions.readmit("p1", &configured()).unwrap();
    r.source.push(Ok(Some(snap.bytes.clone())));
    r.controller.reconcile_once(now()).await;
    assert_eq!(worker_count(&r, "p1"), p1_before, "HRW is deterministic");
    let total: usize = ["p0", "p1", "p2"].iter().map(|p| worker_count(&r, p)).sum();
    assert_eq!(total, 12);
}

#[tokio::test]
async fn takeover_status_follows_probe_failures() {
    let mut r = rig(&["p0"]);
    let snap = publish(3, &[worker("w0")]);
    r.source.push(Ok(Some(snap.bytes.clone())));
    r.controller.reconcile_once(now()).await;
    let view = r.controller.takeover_view();

    r.controller.probe_tick(now()).await;
    assert_eq!(view.get("team-a"), Some(TakeoverStatus::Serving));

    let failure = |detail: &str| {
        vec![TenantFailure {
            tenant: "team-a".into(),
            worker_ids: vec![],
            code: "launch-failed".into(),
            detail: Some(detail.into()),
        }]
    };
    r.memory
        .set_tenant_failures("p0", failure("do-placement-unavailable"));
    r.controller.probe_tick(now()).await;
    assert_eq!(view.get("team-a"), Some(TakeoverStatus::WaitingForLease));

    r.memory
        .set_tenant_failures("p0", failure("do-restore-failed"));
    r.controller.probe_tick(now()).await;
    assert_eq!(view.get("team-a"), Some(TakeoverStatus::Failed));

    r.memory.set_tenant_failures("p0", vec![]);
    r.controller.probe_tick(now()).await;
    assert_eq!(view.get("team-a"), Some(TakeoverStatus::Serving));
}
