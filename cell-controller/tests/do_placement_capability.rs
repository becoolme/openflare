//! The cell reports a shared DO placement store only when every live host
//! proves the same descriptor; the failover bit never precedes that proof.

use cell_controller::ack::MemoryAckSink;
use cell_controller::controller::{CellController, CellControllerDeps, ReconcileOutcome};
use cell_controller::pod::MemoryPodChannel;
use cell_controller::pod_exclusion::{ExcludingPodChannel, PodExclusions};
use cell_controller::retry::RetryPlan;
use cell_controller::source::MemoryDesiredSource;
use cell_controller::verify::CellVerifier;
use chrono::{DateTime, Duration, Utc};
use serde_json::json;
use snapshot_protocol::cell_capabilities::DoPlacementStoreCapability;
use snapshot_protocol::envelope::{sign, SignParams, SignedSnapshot, SigningKey};
use std::sync::Arc;

fn now() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-11-08T00:00:00.000Z")
        .unwrap()
        .with_timezone(&Utc)
}

fn store(fingerprint: char, wal: bool) -> DoPlacementStoreCapability {
    DoPlacementStoreCapability {
        fingerprint: fingerprint.to_string().repeat(64),
        snapshots_enabled: true,
        wal_enabled: wal,
    }
}

struct Rig {
    controller: CellController,
    source: Arc<MemoryDesiredSource>,
    channel: Arc<MemoryPodChannel>,
    exclusions: Arc<PodExclusions>,
    ack: Arc<MemoryAckSink>,
    snapshot: SignedSnapshot,
}

impl Rig {
    fn new(pods: &[&str]) -> Self {
        Self::with_failover_relay(pods, true)
    }

    fn with_failover_relay(pods: &[&str], failover_relay: bool) -> Self {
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
        let channel = Arc::new(MemoryPodChannel::new(pods));
        let source = Arc::new(MemoryDesiredSource::new(Ok(None)));
        let exclusions = Arc::new(PodExclusions::open(None).unwrap());
        let ack = Arc::new(MemoryAckSink::default());
        let retry = RetryPlan {
            max_attempts: 2,
            base_delay: std::time::Duration::ZERO,
            max_delay: std::time::Duration::ZERO,
            jitter_seed: 0,
        };
        let capabilities = cell_controller::ack::AckCapabilities {
            do_failover_fence: failover_relay,
            ..Default::default()
        };
        Self {
            controller: CellController::new(
                "cell-1",
                CellVerifier::new("cell-1", vec![key.trusted_key()]),
                CellControllerDeps {
                    source: source.clone(),
                    channel: Arc::new(ExcludingPodChannel::new(
                        channel.clone(),
                        exclusions.clone(),
                    )),
                    ack: ack.clone(),
                    deliver_retry: retry.clone(),
                    ack_retry: retry,
                    manifests: None,
                    egress_required: false,
                    netpolicy: None,
                    fence: None,
                    capabilities,
                },
            ),
            source,
            channel,
            exclusions,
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

    fn acked(&self) -> Vec<(bool, Option<DoPlacementStoreCapability>)> {
        self.ack
            .sent()
            .iter()
            .map(|report| {
                let capabilities = report.capabilities.as_ref().unwrap();
                (
                    capabilities.do_failover_fence,
                    capabilities.do_placement_store.clone(),
                )
            })
            .collect()
    }
}

#[tokio::test]
async fn uniform_host_descriptors_claim_the_store_and_failover_relay() {
    let mut rig = Rig::new(&["p0", "p1"]);
    for pod in ["p0", "p1"] {
        rig.channel
            .set_do_placement_store(pod, Some(store('a', true)));
    }
    rig.tick().await;
    rig.tick().await;
    assert_eq!(
        rig.acked(),
        [(true, Some(store('a', true)))],
        "identical answers are claimed once, without a duplicate ACK"
    );
}

#[tokio::test]
async fn a_uniform_store_does_not_claim_failover_without_the_relay() {
    let mut rig = Rig::with_failover_relay(&["p0", "p1"], false);
    for pod in ["p0", "p1"] {
        rig.channel
            .set_do_placement_store(pod, Some(store('a', true)));
    }
    rig.tick().await;
    rig.tick().await;
    assert_eq!(
        rig.acked(),
        [(false, Some(store('a', true)))],
        "the store descriptor is still useful while the missing relay masks the op bit"
    );
}

#[tokio::test]
async fn missing_mixed_or_local_host_answers_omit_the_store_and_mask_failover() {
    for (p0, p1, case) in [
        (
            Some(store('a', true)),
            None,
            "one host has local/old placement",
        ),
        (
            Some(store('a', true)),
            Some(store('b', true)),
            "fingerprints differ",
        ),
    ] {
        let mut rig = Rig::new(&["p0", "p1"]);
        rig.channel.set_do_placement_store("p0", p0);
        rig.channel.set_do_placement_store("p1", p1);
        rig.tick().await;
        assert_eq!(rig.acked(), [(false, None)], "{case}");
    }
}

#[tokio::test]
async fn mixed_wal_posture_keeps_the_store_but_reports_the_anded_feature() {
    let mut rig = Rig::new(&["p0", "p1"]);
    rig.channel
        .set_do_placement_store("p0", Some(store('a', true)));
    rig.channel
        .set_do_placement_store("p1", Some(store('a', false)));
    rig.tick().await;
    rig.tick().await;
    assert_eq!(rig.acked(), [(true, Some(store('a', false)))]);
}

#[tokio::test]
async fn a_late_uniform_answer_re_acks_and_a_withdrawn_answer_masks_failover() {
    let mut rig = Rig::new(&["p0", "p1"]);
    rig.channel
        .set_do_placement_store("p0", Some(store('a', false)));
    rig.tick().await;
    rig.tick().await;
    assert_eq!(rig.acked(), [(false, None)]);

    rig.channel
        .set_do_placement_store("p1", Some(store('a', false)));
    rig.tick().await;
    rig.tick().await;
    assert_eq!(
        rig.acked(),
        [(false, None), (true, Some(store('a', false)))]
    );

    rig.channel.set_do_placement_store("p1", None);
    rig.tick().await;
    rig.tick().await;
    assert_eq!(
        rig.acked(),
        [
            (false, None),
            (true, Some(store('a', false))),
            (false, None)
        ]
    );
}

#[tokio::test]
async fn an_excluded_or_absent_pod_set_does_not_block_or_claim_a_store() {
    let mut rig = Rig::new(&["p0", "p1"]);
    rig.channel
        .set_do_placement_store("p0", Some(store('a', true)));
    rig.exclusions
        .exclude("p1", &["p0".to_string(), "p1".to_string()])
        .unwrap();
    rig.tick().await;
    rig.tick().await;
    assert_eq!(rig.acked(), [(true, Some(store('a', true)))]);

    let mut empty = Rig::new(&[]);
    empty.tick().await;
    assert_eq!(empty.acked(), [(false, None)]);
}
