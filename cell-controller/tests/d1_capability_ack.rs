//! Desired-state ACKs carry the D1 takeover proof exactly when the signed
//! of-sql probe refreshes it, and retract it when that proof is lost.

use cell_controller::ack::MemoryAckSink;
use cell_controller::controller::{CellController, CellControllerDeps, ReconcileOutcome};
use cell_controller::pod::MemoryPodChannel;
use cell_controller::retry::RetryPlan;
use cell_controller::source::MemoryDesiredSource;
use cell_controller::verify::CellVerifier;
use chrono::{DateTime, Duration, Utc};
use serde_json::json;
use snapshot_protocol::envelope::{sign, SignParams, SignedSnapshot, SigningKey};
use std::sync::Arc;

fn now() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-11-08T00:00:00.000Z")
        .unwrap()
        .with_timezone(&Utc)
}

struct Rig {
    controller: CellController,
    source: Arc<MemoryDesiredSource>,
    ack: Arc<MemoryAckSink>,
    snapshot: SignedSnapshot,
}

impl Rig {
    fn new() -> Self {
        let key = SigningKey::from_seed(&[0x42; 32]).unwrap();
        let snapshot = sign(
            &SignParams {
                kind: "compute.desired",
                scope: "cell:cell-1",
                revision: 7,
                issued_at: now(),
                expires_at: now() + Duration::seconds(3600),
                payload: &json!({
                    "schemaVersion": 1, "cellId": "cell-1", "revision": 7, "tenants": []
                }),
            },
            &key,
        )
        .unwrap();
        let channel = Arc::new(MemoryPodChannel::new(&["p0"]));
        let source = Arc::new(MemoryDesiredSource::new(Ok(None)));
        let ack = Arc::new(MemoryAckSink::default());
        let retry = RetryPlan {
            max_attempts: 2,
            base_delay: std::time::Duration::ZERO,
            max_delay: std::time::Duration::ZERO,
            jitter_seed: 0,
        };
        Self {
            controller: CellController::new(
                "cell-1",
                CellVerifier::new("cell-1", vec![key.trusted_key()]),
                CellControllerDeps {
                    source: source.clone(),
                    channel,
                    ack: ack.clone(),
                    deliver_retry: retry.clone(),
                    ack_retry: retry,
                    manifests: None,
                    egress_required: false,
                    netpolicy: None,
                    fence: None,
                    capabilities: Default::default(),
                },
            ),
            source,
            ack,
            snapshot,
        }
    }

    async fn tick(&mut self) -> ReconcileOutcome {
        self.source.push(Ok(Some(self.snapshot.bytes.clone())));
        let outcome = self.controller.reconcile_once(now()).await;
        self.controller.probe_tick(now()).await;
        outcome
    }

    fn acked(&self) -> Vec<(bool, Option<String>)> {
        self.ack
            .sent()
            .iter()
            .map(|report| {
                let capabilities = report.capabilities.as_ref().unwrap();
                (capabilities.d1_takeover, capabilities.d1_store.clone())
            })
            .collect()
    }
}

#[tokio::test]
async fn refreshed_d1_capabilities_ride_the_ack_and_retract_fail_closed() {
    let mut rig = Rig::new();
    rig.tick().await;
    rig.tick().await;
    assert_eq!(rig.acked(), [(false, None)]);

    let store = "ef".repeat(32);
    rig.controller
        .set_d1_capabilities(true, Some(store.clone()));
    rig.tick().await;
    rig.tick().await;
    assert_eq!(
        rig.acked(),
        [(false, None), (true, Some(store.clone()))],
        "the newly proved takeover capability re-ACKs exactly once"
    );

    let moved_store = "aa".repeat(32);
    rig.controller
        .set_d1_capabilities(true, Some(moved_store.clone()));
    rig.tick().await;
    rig.tick().await;
    assert_eq!(
        rig.acked(),
        [
            (false, None),
            (true, Some(store)),
            (true, Some(moved_store.clone()))
        ],
        "a changed persistence fingerprint re-ACKs even when takeover stays true"
    );

    rig.controller.set_d1_capabilities(false, None);
    rig.tick().await;
    rig.tick().await;
    assert_eq!(
        rig.acked(),
        [
            (false, None),
            (true, Some("ef".repeat(32))),
            (true, Some(moved_store)),
            (false, None)
        ],
        "losing the endpoint proof retracts both fields"
    );
}
