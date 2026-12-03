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

/// Records the last assignment delivered to each pod.
struct Recording {
    inner: Arc<MemoryPodChannel>,
    last: std::sync::Mutex<
        std::collections::BTreeMap<String, std::collections::BTreeSet<(String, String)>>,
    >,
}

#[async_trait::async_trait]
impl PodChannel for Recording {
    fn pods(&self) -> Vec<String> {
        self.inner.pods()
    }
    async fn apply(
        &self,
        pod_id: &str,
        envelope_raw: &[u8],
        assignment: &cell_controller::assign::PodAssignment,
    ) -> Result<cell_controller::pod::PodApplyResult, cell_controller::pod::PodError> {
        let r = self.inner.apply(pod_id, envelope_raw, assignment).await?;
        self.last.lock().unwrap().insert(
            pod_id.to_string(),
            assignment
                .workers
                .iter()
                .map(|w| (w.tenant_id.clone(), w.worker_id.clone()))
                .collect(),
        );
        Ok(r)
    }
    async fn probe(
        &self,
        pod_id: &str,
    ) -> Result<cell_controller::pod::PodProbeResult, cell_controller::pod::PodError> {
        self.inner.probe(pod_id).await
    }
}

type WorkerSet = std::collections::BTreeSet<(String, String)>;

/// Stage 3 end to end: the auto loop (driven by a scripted probe
/// failure) excludes a pod after `failure_threshold`, the next
/// reconcile moves ONLY that pod's workers to their next rendezvous
/// choice, and after recovery + `recovery_threshold` the pod is
/// readmitted and the original placement returns.
#[tokio::test]
async fn auto_loop_excludes_failed_pod_moves_only_its_workers_then_readmits() {
    use cell_controller::assign::rendezvous_pick;
    use cell_controller::pod::PodError;
    use cell_controller::pod_auto::{PodAutoEvent, PodAutoFailover, PodAutoFailoverConfig};
    use std::time::{Duration as StdDuration, Instant};

    let memory = Arc::new(MemoryPodChannel::new(&["p0", "p1", "p2"]));
    let rec = Arc::new(Recording {
        inner: memory.clone(),
        last: Default::default(),
    });
    let exclusions = Arc::new(PodExclusions::open(None).unwrap());
    let channel: Arc<dyn PodChannel> =
        Arc::new(ExcludingPodChannel::new(rec.clone(), exclusions.clone()));
    let source = Arc::new(MemoryDesiredSource::new(Ok(None)));
    let plan = RetryPlan {
        max_attempts: 2,
        base_delay: std::time::Duration::ZERO,
        max_delay: std::time::Duration::ZERO,
        jitter_seed: 0,
    };
    let mut controller = CellController::new(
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
    );
    let mut auto = PodAutoFailover::new(PodAutoFailoverConfig {
        enabled: true,
        failure_threshold: 3,
        recovery_threshold: 2,
        cooldown_secs: 30,
        max_excluded: 1,
        probe_interval_secs: 10,
    });
    let t0 = Instant::now();
    let at = |s: u64| t0 + StdDuration::from_secs(s);

    let names: Vec<String> = (0..24).map(|i| format!("w{i}")).collect();
    let workers: Vec<_> = names.iter().map(|n| worker(n)).collect();
    let snap = publish(9, &workers);
    source.push(Ok(Some(snap.bytes.clone())));
    controller.reconcile_once(now()).await;
    let snapshot_of = |rec: &Recording, pod: &str| -> WorkerSet {
        rec.last
            .lock()
            .unwrap()
            .get(pod)
            .cloned()
            .unwrap_or_default()
    };
    let before: Vec<WorkerSet> = ["p0", "p1", "p2"]
        .iter()
        .map(|p| snapshot_of(&rec, p))
        .collect();
    assert!(!before[1].is_empty());
    assert_eq!(before.iter().map(|s| s.len()).sum::<usize>(), 24);

    // p1 starts failing probes: nothing happens below the threshold.
    memory.set_probe_error("p1", PodError::Unreachable);
    for s in [1, 2] {
        let ev = auto.tick(&*rec, &exclusions, at(s)).await;
        assert!(ev.is_empty(), "below threshold: {ev:?}");
    }
    assert!(exclusions.excluded().is_empty());
    let ev = auto.tick(&*rec, &exclusions, at(3)).await;
    assert_eq!(ev, vec![PodAutoEvent::Excluded("p1".into())]);
    assert!(exclusions.auto_excluded().contains("p1"));

    // Same revision replays and re-converges onto {p0, p2}.
    let p1_calls = memory.apply_calls("p1");
    source.push(Ok(Some(snap.bytes.clone())));
    assert!(matches!(
        controller.reconcile_once(now()).await,
        ReconcileOutcome::Applied { revision: 9, .. }
    ));
    assert_eq!(memory.apply_calls("p1"), p1_calls);
    let live = vec!["p0".to_string(), "p2".to_string()];
    let (p0, p2) = (snapshot_of(&rec, "p0"), snapshot_of(&rec, "p2"));
    for n in &names {
        let owner = rendezvous_pick("team-a", n, &live).unwrap();
        let key = ("team-a".to_string(), n.clone());
        let (got, other) = if owner == "p0" {
            (&p0, &p2)
        } else {
            (&p2, &p0)
        };
        assert!(got.contains(&key), "{n} should be on {owner}");
        assert!(!other.contains(&key));
    }
    // No unaffected worker moved: p0/p2 only gained, never lost.
    assert!(before[0].is_subset(&p0), "p0 lost a worker");
    assert!(before[2].is_subset(&p2), "p2 lost a worker");
    assert_eq!(p0.len() + p2.len(), 24);

    // p1 recovers: needs recovery_threshold passes AND the cooldown.
    memory.clear_probe_error("p1");
    let ev = auto.tick(&*rec, &exclusions, at(10)).await;
    assert!(ev.is_empty(), "one pass < recovery_threshold: {ev:?}");
    let ev = auto.tick(&*rec, &exclusions, at(20)).await;
    assert_eq!(ev, vec![PodAutoEvent::SuppressedCooldown("p1".into())]);
    let ev = auto.tick(&*rec, &exclusions, at(40)).await;
    assert_eq!(ev, vec![PodAutoEvent::Readmitted("p1".into())]);
    assert!(exclusions.excluded().is_empty());

    source.push(Ok(Some(snap.bytes.clone())));
    controller.reconcile_once(now()).await;
    let after: Vec<WorkerSet> = ["p0", "p1", "p2"]
        .iter()
        .map(|p| snapshot_of(&rec, p))
        .collect();
    assert_eq!(before, after, "readmit restores the original placement");
}
