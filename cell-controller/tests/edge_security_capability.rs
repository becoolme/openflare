//! The cell claims edge security v2 only when every live host reports it.

use cell_controller::ack::MemoryAckSink;
use cell_controller::controller::{CellController, CellControllerDeps, ReconcileOutcome};
use cell_controller::pod::{MemoryPodChannel, PodError};
use cell_controller::pod_exclusion::{ExcludingPodChannel, PodExclusions};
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
    channel: Arc<MemoryPodChannel>,
    exclusions: Arc<PodExclusions>,
    ack: Arc<MemoryAckSink>,
    snapshot: SignedSnapshot,
}

impl Rig {
    /// `hosts` maps each pod to whether it reports v2 support.
    fn new(hosts: &[(&str, bool)]) -> Self {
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
        let pods: Vec<&str> = hosts.iter().map(|(id, _)| *id).collect();
        let channel = Arc::new(MemoryPodChannel::new(&pods));
        for (id, supported) in hosts {
            channel.set_edge_security_v2(id, *supported);
        }
        let source = Arc::new(MemoryDesiredSource::new(Ok(None)));
        let exclusions = Arc::new(PodExclusions::open(None).unwrap());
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
                    capabilities: Default::default(),
                },
            ),
            source,
            channel,
            exclusions,
            ack,
            snapshot,
        }
    }

    /// One pass of the main loop: reconcile, then probe.
    async fn tick(&mut self) -> ReconcileOutcome {
        self.source.push(Ok(Some(self.snapshot.bytes.clone())));
        let outcome = self.controller.reconcile_once(now()).await;
        self.controller.probe_tick(now()).await;
        outcome
    }

    /// The bit in every ACK so far.
    fn acked(&self) -> Vec<bool> {
        self.ack
            .sent()
            .iter()
            .map(|report| report.capabilities.as_ref().unwrap().edge_security_v2)
            .collect()
    }
}

#[tokio::test]
async fn mixed_cell_claims_v2_only_after_the_last_host_is_upgraded() {
    let mut rig = Rig::new(&[("p0", true), ("p1", false)]);
    rig.tick().await;
    rig.tick().await;
    assert_eq!(rig.acked(), [false], "no repeated ACK without a change");
    let deliveries = rig.channel.apply_calls("p1");

    rig.channel.set_edge_security_v2("p1", true);
    rig.tick().await;
    rig.tick().await;
    rig.tick().await;
    assert_eq!(rig.acked(), [false, true]);
    let sent = rig.ack.sent();
    assert_eq!(sent[1].revision, 7);
    assert_eq!(sent[1].status, sent[0].status);
    assert_eq!(rig.channel.apply_calls("p1"), deliveries);

    // A downgraded host withdraws the claim.
    rig.channel.set_edge_security_v2("p0", false);
    rig.tick().await;
    rig.tick().await;
    assert_eq!(rig.acked(), [false, true, false]);
}

#[tokio::test]
async fn first_ack_after_a_controller_start_is_already_correct() {
    let mut rig = Rig::new(&[("p0", true), ("p1", true)]);
    rig.tick().await;
    rig.tick().await;
    assert_eq!(rig.acked(), [true]);
}

#[tokio::test]
async fn an_unreachable_host_keeps_its_last_answer() {
    let mut rig = Rig::new(&[("p0", true), ("p1", true)]);
    rig.tick().await;
    rig.channel.set_probe_error("p1", PodError::Unreachable);
    rig.tick().await;
    rig.tick().await;
    assert_eq!(rig.acked(), [true]);

    // Returning as an older version withdraws the claim.
    rig.channel.set_edge_security_v2("p1", false);
    rig.channel.clear_probe_error("p1");
    rig.tick().await;
    rig.tick().await;
    assert_eq!(rig.acked(), [true, false]);
}

#[tokio::test]
async fn a_host_that_never_answered_counts_until_it_is_excluded() {
    let mut rig = Rig::new(&[("p0", true), ("p1", true)]);
    rig.channel.set_probe_error("p1", PodError::Unreachable);
    rig.tick().await;
    assert!(rig.acked().iter().all(|bit| !bit));

    rig.exclusions
        .exclude("p1", &["p0".to_string(), "p1".to_string()])
        .unwrap();
    rig.tick().await;
    rig.tick().await;
    assert_eq!(rig.acked().last(), Some(&true));
}

#[tokio::test]
async fn a_cell_without_hosts_does_not_claim_v2() {
    let mut rig = Rig::new(&[]);
    rig.tick().await;
    assert_eq!(rig.acked(), [false]);
}
