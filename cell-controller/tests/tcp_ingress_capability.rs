//! Inbound TCP for workers: the cell claims `tcpIngress` (and reports its
//! port range) only when every live host runs the listener with the same
//! range, and the ACK wire shape matches the contract definition.

use cell_controller::ack::{AckCapabilities, MemoryAckSink};
use cell_controller::controller::{CellController, CellControllerDeps};
use cell_controller::pod::MemoryPodChannel;
use cell_controller::retry::RetryPlan;
use cell_controller::source::MemoryDesiredSource;
use cell_controller::verify::CellVerifier;
use chrono::{DateTime, Duration, Utc};
use serde_json::json;
use snapshot_protocol::cell_capabilities::TcpIngressCapability;
use snapshot_protocol::envelope::{sign, SignParams, SignedSnapshot, SigningKey};
use std::sync::Arc;

fn now() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-11-08T00:00:00.000Z")
        .unwrap()
        .with_timezone(&Utc)
}

fn range(from: u16, to: u16) -> TcpIngressCapability {
    TcpIngressCapability {
        port_range: [from, to],
    }
}

struct Rig {
    controller: CellController,
    source: Arc<MemoryDesiredSource>,
    channel: Arc<MemoryPodChannel>,
    ack: Arc<MemoryAckSink>,
    snapshot: SignedSnapshot,
}

impl Rig {
    fn new(pods: &[&str]) -> Self {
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
                    channel: channel.clone(),
                    ack: ack.clone(),
                    deliver_retry: retry.clone(),
                    ack_retry: retry,
                    manifests: None,
                    egress_required: false,
                    netpolicy: None,
                    fence: None,
                    capabilities: AckCapabilities::default(),
                },
            ),
            source,
            channel,
            ack,
            snapshot,
        }
    }

    async fn tick(&mut self) {
        self.source.push(Ok(Some(self.snapshot.bytes.clone())));
        self.controller.reconcile_once(now()).await;
        self.controller.probe_tick(now()).await;
    }

    fn acked(&self) -> Vec<(bool, Option<TcpIngressCapability>)> {
        self.ack
            .sent()
            .iter()
            .map(|report| {
                let caps = report.capabilities.as_ref().unwrap();
                (caps.tcp_ingress, caps.tcp_ingress_ports.clone())
            })
            .collect()
    }
}

#[tokio::test]
async fn uniform_ranges_claim_the_capability() {
    let mut rig = Rig::new(&["p0", "p1"]);
    for pod in ["p0", "p1"] {
        rig.channel.set_tcp_ingress(pod, Some(range(20000, 20099)));
    }
    rig.tick().await;
    rig.tick().await;
    assert_eq!(rig.acked(), [(true, Some(range(20000, 20099)))]);
}

#[tokio::test]
async fn a_missing_or_mixed_range_omits_the_capability() {
    for (p0, p1, case) in [
        (Some(range(20000, 20099)), None, "one host did not opt in"),
        (
            Some(range(20000, 20099)),
            Some(range(20000, 20199)),
            "ranges differ",
        ),
    ] {
        let mut rig = Rig::new(&["p0", "p1"]);
        rig.channel.set_tcp_ingress("p0", p0);
        rig.channel.set_tcp_ingress("p1", p1);
        rig.tick().await;
        assert_eq!(rig.acked(), [(false, None)], "{case}");
    }
    let mut empty = Rig::new(&[]);
    empty.tick().await;
    assert_eq!(empty.acked(), [(false, None)]);
}

#[tokio::test]
async fn a_late_answer_re_acks_and_a_withdrawn_one_drops_the_bit() {
    let mut rig = Rig::new(&["p0", "p1"]);
    rig.channel.set_tcp_ingress("p0", Some(range(20000, 20099)));
    rig.tick().await;
    rig.tick().await;
    assert_eq!(rig.acked(), [(false, None)]);

    rig.channel.set_tcp_ingress("p1", Some(range(20000, 20099)));
    rig.tick().await;
    rig.tick().await;
    assert_eq!(
        rig.acked(),
        [(false, None), (true, Some(range(20000, 20099)))]
    );

    rig.channel.set_tcp_ingress("p1", None);
    rig.tick().await;
    rig.tick().await;
    assert_eq!(
        rig.acked(),
        [
            (false, None),
            (true, Some(range(20000, 20099))),
            (false, None)
        ]
    );
}

#[test]
fn tcp_ingress_capability_wire_shape() {
    let off = serde_json::to_value(AckCapabilities::default()).unwrap();
    assert!(off.get("tcpIngress").is_none());
    assert!(off.get("tcpIngressPorts").is_none());

    let on = serde_json::to_value(AckCapabilities {
        tcp_ingress: true,
        tcp_ingress_ports: Some(range(20000, 20099)),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(on["tcpIngress"], json!(true));
    assert_eq!(on["tcpIngressPorts"], json!({"portRange": [20000, 20099]}));
    assert!(on.get("tcp_ingress").is_none());

    let definition: serde_json::Value = serde_json::from_str(include_str!(
        "../../contract/definitions/runtime-ack-tcp-ingress-capability.v1.json"
    ))
    .unwrap();
    for case in definition["cases"].as_array().unwrap() {
        let parsed = serde_json::from_value::<AckCapabilities>(case["input"].clone());
        assert_eq!(
            parsed.is_ok(),
            case["accept"].as_bool().unwrap(),
            "case {}",
            case["id"]
        );
        if let Ok(caps) = parsed {
            assert_eq!(caps.tcp_ingress, case["value"].as_bool().unwrap());
            let wire = serde_json::to_value(caps).unwrap();
            assert_eq!(
                wire.get("tcpIngress").is_some(),
                case["emits"].as_bool().unwrap()
            );
        }
    }
}
