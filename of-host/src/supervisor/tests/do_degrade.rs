//! Degraded DO launch: a user DO class whose placement fails is left
//! out of the generation; every other class and worker still launches.

use super::*;
use crate::supervisor::actor::degrade::{DegradeFallback, DEGRADE_FALLBACK_ATTEMPTS};
use std::collections::BTreeSet;

/// Refuses `acquire` for one class key, grants every other.
struct RefuseOne(String);
impl DoPlacement for RefuseOne {
    fn authoritative(&self) -> bool {
        true
    }
    fn acquire(
        &self,
        s: &crate::do_placement::PlacementScope,
    ) -> Result<crate::do_placement::PlacementLease, PlacementError> {
        if s.class_key == self.0 {
            return Err(PlacementError::Reserved { until_ms: u64::MAX });
        }
        Ok(crate::do_placement::PlacementLease {
            epoch: PlacementEpoch(3),
            expires_at_ms: u64::MAX / 2,
        })
    }
    fn fence(
        &self,
        _s: &crate::do_placement::PlacementScope,
        _e: PlacementEpoch,
    ) -> Result<(), PlacementError> {
        Ok(())
    }
    fn claim_writer(
        &self,
        _s: &crate::do_placement::PlacementScope,
        _e: PlacementEpoch,
    ) -> Result<(), PlacementError> {
        Ok(())
    }
}

/// Records every degraded rebuild's left-out set.
struct DegradeAsm {
    root: PathBuf,
    do_storage: crate::spec::DoStorageSpec,
    full: Arc<AtomicUsize>,
    degraded: Arc<std::sync::Mutex<Vec<BTreeSet<String>>>>,
}
impl DegradeAsm {
    /// The real assembler keeps the FULL class list in every spec.
    fn spec(&self, g: u64) -> TenantLaunchSpec {
        let mut s = test_spec(&self.root.join(format!("gen-{g}")));
        s.do_storage = Some(self.do_storage.clone());
        s
    }
}
impl TenantAssembler for DegradeAsm {
    fn assemble(
        &self,
        _t: &snapshot_protocol::compute_desired::TenantDesired,
        _r: u64,
        g: u64,
    ) -> Result<TenantLaunchSpec, crate::assemble::AssembleError> {
        self.full.fetch_add(1, Ordering::SeqCst);
        Ok(self.spec(g))
    }
    fn assemble_degraded(
        &self,
        _t: &snapshot_protocol::compute_desired::TenantDesired,
        _r: u64,
        g: u64,
        unavailable: &BTreeSet<String>,
    ) -> Result<TenantLaunchSpec, crate::assemble::AssembleError> {
        self.degraded.lock().unwrap().push(unavailable.clone());
        Ok(self.spec(g))
    }
    fn params_fingerprint(&self) -> Result<String, crate::assemble::AssembleError> {
        Ok("fp".into())
    }
}

struct Fx {
    actor: Actor,
    root: PathBuf,
    full: Arc<AtomicUsize>,
    degraded: Arc<std::sync::Mutex<Vec<BTreeSet<String>>>>,
}

/// Worker `w` with two classes, `bad` refused by placement. `user`
/// lists the keys the relaunch tenant declares as user DO classes.
fn fixture(name: &str, bad: &str, good: &str, user: &[&str], relaunch: bool) -> Fx {
    let placement = Arc::new(RefuseOne(bad.to_string()));
    fixture_with(name, bad, good, user, relaunch, placement)
}

fn fixture_with(
    name: &str,
    bad: &str,
    good: &str,
    user: &[&str],
    relaunch: bool,
    placement: Arc<dyn DoPlacement>,
) -> Fx {
    let dir = tmpdir(name);
    let root = dir.join("gens");
    let full = Arc::new(AtomicUsize::new(0));
    let degraded = Arc::new(std::sync::Mutex::new(Vec::new()));
    let do_storage = crate::spec::DoStorageSpec {
        tenant_dir: dir.join("do-t"),
        worker_classes: [("w".to_string(), vec![bad.to_string(), good.to_string()])]
            .into_iter()
            .collect(),
        transfer_sources: Default::default(),
    };
    let mut actor = test_actor(SupervisorDeps {
        placement,
        assembler: Some(Arc::new(DegradeAsm {
            root: root.clone(),
            do_storage: do_storage.clone(),
            full: full.clone(),
            degraded: degraded.clone(),
        })),
        ..Default::default()
    });
    actor.preflight_ok_digest = Some("d".into());
    let desired_dir = dir.join("desired");
    std::fs::create_dir_all(&desired_dir).unwrap();
    let mut desired = test_spec(&desired_dir);
    desired.do_storage = Some(do_storage);
    let mut worker = taint_worker("w", vec![], true);
    let template = worker.durable_object_classes[0].clone();
    worker.durable_object_classes = user
        .iter()
        .map(|k| snapshot_protocol::compute_desired::DoClassDesired {
            unique_key: k.to_string(),
            ..template.clone()
        })
        .collect();
    desired.relaunch = relaunch.then(|| crate::spec::RelaunchCtx {
        tenant: snapshot_protocol::compute_desired::TenantDesired {
            networks: Vec::new(),
            edge_security: None,
            standalone_containers: Vec::new(),
            tenant_id: "t".into(),
            workers: vec![worker],
            flagship_apps: vec![],
        },
        revision: 4,
    });
    actor.desired_spec = Some(Box::new(desired));
    Fx {
        actor,
        root,
        full,
        degraded,
    }
}

#[tokio::test]
async fn failed_user_class_is_left_out_and_the_rest_launches() {
    let (bad, good) = ("b1".repeat(32), "b2".repeat(32));
    let mut fx = fixture("degrade-user", &bad, &good, &[&bad, &good], true);
    fx.actor.start_pending_launch(false);
    let p = fx.actor.pending.as_ref().expect("launch dispatched");
    let held: Vec<&str> = p
        .leases
        .iter()
        .map(|l| l.scope.class_key.as_str())
        .collect();
    assert_eq!(
        held,
        vec![good.as_str()],
        "only the healthy class is leased"
    );
    assert_eq!(fx.actor.degraded_do, BTreeSet::from([bad.clone()]));
    assert_eq!(
        *fx.degraded.lock().unwrap(),
        vec![BTreeSet::from([bad.clone()])],
        "one rebuild without the failed class"
    );
    assert_eq!(fx.full.load(Ordering::SeqCst), 0, "no extra full rebuild");
    let p = fx
        .actor
        .pending
        .as_ref()
        .expect("degraded launch dispatched");
    assert!(
        p.work_dir.starts_with(&fx.root),
        "launches the rebuilt generation"
    );
}

#[tokio::test]
async fn left_out_class_stays_out_on_the_next_attempt() {
    let (bad, good) = ("b3".repeat(32), "b4".repeat(32));
    let mut fx = fixture("degrade-sticky", &bad, &good, &[&bad, &good], true);
    fx.actor.degraded_do = BTreeSet::from([bad.clone()]);
    fx.actor.start_pending_launch(false);
    let p = fx.actor.pending.as_ref().expect("launch dispatched");
    let held: Vec<&str> = p
        .leases
        .iter()
        .map(|l| l.scope.class_key.as_str())
        .collect();
    assert_eq!(
        held,
        vec![good.as_str()],
        "the left-out class is not retried"
    );
    assert!(
        fx.degraded
            .lock()
            .unwrap()
            .iter()
            .all(|s| s == &BTreeSet::from([bad.clone()])),
        "every rebuild keeps the class out"
    );
}

/// A failing class the tenant does not declare as a user DO class (a
/// Workflow Engine class) keeps the whole-tenant fail-closed path.
#[tokio::test]
async fn engine_class_failure_still_fails_closed() {
    let (bad, good) = ("b5".repeat(32), "b6".repeat(32));
    let mut fx = fixture("degrade-engine", &bad, &good, &[&good], true);
    fx.actor.start_pending_launch(false);
    assert!(fx.actor.pending.is_none(), "nothing launched");
    assert!(fx.actor.pending_do_leases.is_empty());
    assert!(fx.actor.degraded_do.is_empty());
    assert!(fx.degraded.lock().unwrap().is_empty());
    assert_eq!(
        fx.actor.runtime.last_error().as_deref(),
        Some("do-placement-unavailable")
    );
}

/// Without the desired fragment the generation cannot be rebuilt, so
/// there is nothing to degrade to.
#[tokio::test]
async fn no_relaunch_context_still_fails_closed() {
    let (bad, good) = ("b7".repeat(32), "b8".repeat(32));
    let mut fx = fixture("degrade-norelaunch", &bad, &good, &[&bad, &good], false);
    fx.actor.start_pending_launch(false);
    assert!(fx.actor.pending.is_none(), "nothing launched");
    assert!(fx.actor.degraded_do.is_empty());
    assert_eq!(
        fx.actor.runtime.last_error().as_deref(),
        Some("do-placement-unavailable")
    );
}

/// Refuses a fresh `acquire` of one class (the launch would leave it
/// out again) but honours a reaffirm of the probed lease; counts the
/// releases (fences).
struct ProbedOnly {
    bad: String,
    fences: AtomicUsize,
}
impl DoPlacement for ProbedOnly {
    fn authoritative(&self) -> bool {
        true
    }
    fn acquire(
        &self,
        s: &crate::do_placement::PlacementScope,
    ) -> Result<crate::do_placement::PlacementLease, PlacementError> {
        if s.class_key == self.bad {
            return Err(PlacementError::Reserved { until_ms: u64::MAX });
        }
        Ok(crate::do_placement::PlacementLease {
            epoch: PlacementEpoch(3),
            expires_at_ms: u64::MAX / 2,
        })
    }
    fn reaffirm(
        &self,
        _s: &crate::do_placement::PlacementScope,
        expected: PlacementEpoch,
    ) -> Result<crate::do_placement::PlacementLease, PlacementError> {
        Ok(crate::do_placement::PlacementLease {
            epoch: expected,
            expires_at_ms: u64::MAX / 2,
        })
    }
    fn fence(
        &self,
        _s: &crate::do_placement::PlacementScope,
        _e: PlacementEpoch,
    ) -> Result<(), PlacementError> {
        self.fences.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    fn claim_writer(
        &self,
        _s: &crate::do_placement::PlacementScope,
        _e: PlacementEpoch,
    ) -> Result<(), PlacementError> {
        Ok(())
    }
}

/// A degraded tenant serving its desired: `bad` left out, the active
/// generation on the same digest.
async fn settled_degraded_with(
    name: &str,
    bad: &str,
    good: &str,
    placement: Arc<dyn DoPlacement>,
) -> Fx {
    let mut fx = fixture_with(name, bad, good, &[bad, good], true, placement);
    fx.actor.degraded_do = BTreeSet::from([bad.to_string()]);
    fx.actor.state = TenantState::Ready;
    let gen_dir = tmpdir(&format!("{name}-active"));
    fx.actor.active = Some(fake_live_gen(&gen_dir, wall_now_ms() + 120_000).await);
    fx
}

async fn settled_degraded(name: &str, bad: &str, good: &str) -> (Fx, Arc<ProbedOnly>) {
    let p = Arc::new(ProbedOnly {
        bad: bad.to_string(),
        fences: AtomicUsize::new(0),
    });
    let fx = settled_degraded_with(name, bad, good, p.clone()).await;
    (fx, p)
}

fn probe_ok(fx: &Fx, key: &str, epoch: u64) -> crate::do_switch_pipeline::ProbeOutcome {
    let tenant_dir = fx
        .actor
        .desired_spec
        .as_ref()
        .and_then(|d| d.do_storage.as_ref())
        .map(|d| d.tenant_dir.clone())
        .unwrap();
    crate::do_switch_pipeline::ProbeOutcome {
        scope: crate::do_placement::PlacementScope {
            tenant: "t".into(),
            worker: "w".into(),
            class_key: key.into(),
            class_dir: tenant_dir.join("w").join(key),
        },
        unfinished_integrity: Vec::new(),
        result: Ok(Some((
            crate::do_placement::PlacementLease {
                epoch: PlacementEpoch(epoch),
                expires_at_ms: u64::MAX / 2,
            },
            crate::do_switch_pipeline::ProbeProof {
                epoch: PlacementEpoch(epoch),
                writer_epoch: 0,
                local_epoch: None,
            },
        ))),
    }
}

fn probe_err(fx: &Fx, key: &str) -> crate::do_switch_pipeline::ProbeOutcome {
    let mut o = probe_ok(fx, key, 0);
    o.result = Err(crate::do_switch_pipeline::PipeFail::Restore(
        "still damaged".into(),
    ));
    o
}

fn abort_pending(fx: &mut Fx) {
    if let Some(p) = fx.actor.pending.take() {
        p.task.abort();
    }
}

/// A passing probe brings the class back: the full generation launches
/// on the probed lease (no fresh acquire, which would be refused), and
/// nothing is rebuilt without it.
#[tokio::test]
async fn passing_probe_switches_back_on_the_probed_lease() {
    let (bad, good) = ("c1".repeat(32), "c2".repeat(32));
    let (mut fx, p) = settled_degraded("probe-recover", &bad, &good).await;
    let seq = fx.actor.degrade_probe.seq;
    fx.actor.degrade_probe.in_flight = Some(seq);
    let ok = probe_ok(&fx, &bad, 7);
    fx.actor.on_degrade_probe_done(seq, vec![ok]);
    assert!(fx.actor.degraded_do.is_empty(), "the class rejoined");
    assert_eq!(fx.actor.degrade_probe.in_flight, None);
    // The serialized switch drains the degraded generation first; the
    // probed lease is held across that window.
    assert!(fx.actor.active.is_none() && fx.actor.pending.is_none());
    assert_eq!(fx.actor.draining.len(), 1, "degraded generation drains");
    assert_eq!(fx.actor.probed.len(), 1, "probed lease held over the drain");
    fx.actor.draining.clear();
    fx.actor.start_pending_launch(false);
    assert!(
        fx.actor.probed.is_empty(),
        "the launch took the probed lease"
    );
    let pend = fx.actor.pending.as_ref().expect("full launch dispatched");
    let bad_epoch = pend
        .leases
        .iter()
        .find(|l| l.scope.class_key == bad)
        .map(|l| l.epoch);
    assert_eq!(bad_epoch, Some(PlacementEpoch(7)), "probed lease reused");
    assert!(pend.leases.iter().any(|l| l.scope.class_key == good));
    assert!(fx.degraded.lock().unwrap().is_empty(), "no reduced rebuild");
    assert_eq!(p.fences.load(Ordering::SeqCst), 0, "nothing released");
    abort_pending(&mut fx);
}

/// A failing probe changes nothing and backs off: 1 min, then doubling.
#[tokio::test]
async fn failing_probe_keeps_the_class_out_and_backs_off() {
    let (bad, good) = ("c3".repeat(32), "c4".repeat(32));
    let (mut fx, _) = settled_degraded("probe-fail", &bad, &good).await;
    let seq = fx.actor.degrade_probe.seq;
    for want in [60, 120, 240] {
        let err = probe_err(&fx, &bad);
        fx.actor.on_degrade_probe_done(seq, vec![err]);
        assert_eq!(fx.actor.degraded_do, BTreeSet::from([bad.clone()]));
        assert!(fx.actor.pending.is_none(), "no switch");
        assert_eq!(fx.actor.degrade_probe.backoff, Duration::from_secs(want));
        assert!(fx.actor.degrade_probe.next_at.is_some());
    }
    assert!(fx.actor.probed.is_empty());
}

/// One class may span several workers: it rejoins only when every
/// scope passed, and the passing scopes' leases go back otherwise.
#[tokio::test]
async fn class_rejoins_only_when_every_scope_passed() {
    let (bad, good) = ("c5".repeat(32), "c6".repeat(32));
    let (mut fx, p) = settled_degraded("probe-partial", &bad, &good).await;
    let seq = fx.actor.degrade_probe.seq;
    let ok = probe_ok(&fx, &bad, 7);
    let mut err = probe_err(&fx, &bad);
    err.scope.worker = "w2".into();
    fx.actor.on_degrade_probe_done(seq, vec![ok, err]);
    assert_eq!(fx.actor.degraded_do, BTreeSet::from([bad.clone()]));
    assert!(fx.actor.probed.is_empty());
    assert_eq!(p.fences.load(Ordering::SeqCst), 1, "passing scope released");
}

/// A result from before a new desired is dropped and its leases go
/// back; a new desired also releases leases a passing probe holds.
#[tokio::test]
async fn stale_probe_result_and_new_desired_release_leases() {
    let (bad, good) = ("c7".repeat(32), "c8".repeat(32));
    let (mut fx, p) = settled_degraded("probe-stale", &bad, &good).await;
    let old = fx.actor.degrade_probe.seq;
    fx.actor.reset_degrade_probe();
    let ok = probe_ok(&fx, &bad, 7);
    fx.actor.on_degrade_probe_done(old, vec![ok]);
    assert_eq!(fx.actor.degraded_do, BTreeSet::from([bad.clone()]));
    assert!(fx.actor.probed.is_empty() && fx.actor.pending.is_none());
    assert_eq!(p.fences.load(Ordering::SeqCst), 1, "stale lease released");

    let ok = probe_ok(&fx, &bad, 8);
    if let Ok(Some((lease, proof))) = ok.result {
        fx.actor.probed.push((
            DoLeaseEntry {
                scope: ok.scope,
                epoch: lease.epoch,
                expires_at_ms: lease.expires_at_ms,
            },
            proof,
        ));
    }
    fx.actor.reset_degrade_probe();
    assert!(fx.actor.probed.is_empty());
    assert_eq!(
        p.fences.load(Ordering::SeqCst),
        2,
        "held probe lease released"
    );
}

/// The probe waits for a settled tenant and starts on the backoff, so a
/// fresh degraded launch is not probed straight away.
#[tokio::test]
async fn probe_is_armed_one_backoff_after_the_degraded_launch() {
    let (bad, good) = ("c9".repeat(32), "ca".repeat(32));
    let (mut fx, _) = settled_degraded("probe-arm", &bad, &good).await;
    let now = Instant::now();
    fx.actor.service_degrade_probe(now);
    assert_eq!(fx.actor.degrade_probe.in_flight, None, "not yet due");
    assert_eq!(
        fx.actor.degrade_probe.next_at,
        Some(now + Duration::from_secs(60))
    );
    fx.actor.degraded_do.clear();
    fx.actor
        .service_degrade_probe(now + Duration::from_secs(61));
    assert_eq!(fx.actor.degrade_probe.next_at, None, "nothing to probe");
}

/// #1351: a deploy that lands while a degrade probe is still running
/// must not drain the old generation and then fail the switch with
/// `ScopeBusy`. It keeps the old generation serving until the probe
/// result lands, then re-drives the launch.
#[tokio::test]
async fn new_digest_during_probe_keeps_the_old_generation_serving() {
    let (bad, good) = ("c11".repeat(32), "c12".repeat(32));
    let (mut fx, _) = settled_degraded("probe-deploy", &bad, &good).await;
    fx.actor.active.as_mut().unwrap().pid = DEAD_PID;
    let old_id = fx.actor.active.as_ref().unwrap().id;
    let seq = fx.actor.degrade_probe.seq;
    let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    fx.actor.degrade_probe.in_flight = Some(seq);
    fx.actor.degrade_probe.cancel = Some(cancel.clone());

    let mut next = (**fx.actor.desired_spec.as_ref().unwrap()).clone();
    next.config_digest = "d2".into();
    fx.actor.preflight_ok_digest = Some("d2".into());
    fx.actor.on_apply(next);

    assert!(
        cancel.load(std::sync::atomic::Ordering::SeqCst),
        "the superseded probe is asked to stop"
    );
    assert!(
        fx.actor.degrade_probe_deferred_launch,
        "the launch waits for the probe's locks"
    );
    assert_eq!(
        fx.actor.active.as_ref().map(|g| g.id),
        Some(old_id),
        "the old generation keeps serving"
    );
    assert!(fx.actor.draining.is_empty(), "nothing drained");
    assert!(fx.actor.pending.is_none(), "no switch attempted yet");
    assert!(
        !fx.actor.runtime.switch_gate.active(),
        "the switch gate never opened"
    );

    fx.actor.on_degrade_probe_done(seq, Vec::new());

    assert_eq!(fx.actor.degrade_probe.in_flight, None);
    assert!(fx.actor.degrade_probe.cancel.is_none());
    assert!(!fx.actor.degrade_probe_deferred_launch);
    assert!(
        fx.actor.active.is_none(),
        "the deferred launch now takes the old generation"
    );
    assert_eq!(fx.actor.draining.len(), 1, "old generation drains now");
    assert!(fx.actor.draining.iter().any(|g| g.id == old_id));
}

/// Refuses the probe lease when the real full-generation launch tries
/// to reaffirm it — the class is left out again by the pipeline.
struct ReaffirmRefused {
    bad: String,
    fences: AtomicUsize,
}
impl DoPlacement for ReaffirmRefused {
    fn authoritative(&self) -> bool {
        true
    }
    fn acquire(
        &self,
        s: &crate::do_placement::PlacementScope,
    ) -> Result<crate::do_placement::PlacementLease, PlacementError> {
        if s.class_key == self.bad {
            return Err(PlacementError::Reserved { until_ms: u64::MAX });
        }
        Ok(crate::do_placement::PlacementLease {
            epoch: PlacementEpoch(3),
            expires_at_ms: u64::MAX / 2,
        })
    }
    fn reaffirm(
        &self,
        s: &crate::do_placement::PlacementScope,
        _expected: PlacementEpoch,
    ) -> Result<crate::do_placement::PlacementLease, PlacementError> {
        if s.class_key == self.bad {
            return Err(PlacementError::Precondition("probe lease lost".into()));
        }
        Ok(crate::do_placement::PlacementLease {
            epoch: PlacementEpoch(3),
            expires_at_ms: u64::MAX / 2,
        })
    }
    fn fence(
        &self,
        _s: &crate::do_placement::PlacementScope,
        _e: PlacementEpoch,
    ) -> Result<(), PlacementError> {
        self.fences.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    fn claim_writer(
        &self,
        _s: &crate::do_placement::PlacementScope,
        _e: PlacementEpoch,
    ) -> Result<(), PlacementError> {
        Ok(())
    }
}

/// A passing probe keeps the backoff earned by earlier failures; when
/// the real full-generation launch leaves the class out again, the
/// backoff escalates instead of returning to the base delay.
#[tokio::test]
async fn redegrade_after_recovery_keeps_and_escalates_backoff() {
    let (bad, good) = ("d1".repeat(32), "d2".repeat(32));
    let placement = Arc::new(ReaffirmRefused {
        bad: bad.clone(),
        fences: AtomicUsize::new(0),
    });
    let mut fx = settled_degraded_with("probe-redegrade", &bad, &good, placement).await;
    let seq = fx.actor.degrade_probe.seq;
    // Two failed probes earn a 120 s backoff before the class recovers.
    for want in [60u64, 120] {
        fx.actor.degrade_probe.in_flight = Some(seq);
        fx.actor
            .on_degrade_probe_done(seq, vec![probe_err(&fx, &bad)]);
        assert_eq!(fx.actor.degrade_probe.backoff, Duration::from_secs(want));
    }

    fx.actor.degrade_probe.in_flight = Some(seq);
    fx.actor
        .on_degrade_probe_done(seq, vec![probe_ok(&fx, &bad, 7)]);
    assert!(fx.actor.degraded_do.is_empty(), "the class rejoined");
    assert_eq!(
        fx.actor.degrade_probe.backoff,
        Duration::from_secs(120),
        "a passing probe does not reset the earned backoff"
    );
    assert!(fx.actor.degrade_probe.recovering);

    // The serialized switch drains the degraded generation first;
    // then the full launch fails to reaffirm the probed lease and
    // leaves the class out again.
    assert_eq!(fx.actor.draining.len(), 1);
    fx.actor.draining.clear();
    fx.actor.start_pending_launch(false);
    assert_eq!(fx.actor.degraded_do, BTreeSet::from([bad.clone()]));
    assert_eq!(fx.actor.degrade_probe.backoff, Duration::from_secs(240));
    assert_eq!(fx.actor.degrade_probe.re_degrade_streak, 1);
    assert!(!fx.actor.degrade_probe.recovering);
    let now = Instant::now();
    fx.actor.service_degrade_probe(now);
    assert_eq!(
        fx.actor.degrade_probe.next_at,
        Some(now + Duration::from_secs(240)),
        "the next probe waits the escalated backoff"
    );
    assert_eq!(
        fx.actor.degrade_probe_wake(),
        Some(now + Duration::from_secs(240))
    );
    abort_pending(&mut fx);
}

/// Re-degrade streaks escalate to the cap and reset only after a full
/// generation has stayed stable for the window (or a new desired).
#[tokio::test]
async fn redegrade_streak_escalates_to_cap_and_resets_after_stable_window() {
    const WINDOW: Duration = Duration::from_secs(300);
    let (bad, good) = ("d3".repeat(32), "d4".repeat(32));
    let (mut fx, _) = settled_degraded("probe-streak", &bad, &good).await;
    let now = Instant::now();
    fx.actor.degraded_do.clear();
    for (want_streak, want_secs) in [
        (1u32, 120u64),
        (2, 240),
        (3, 480),
        (4, 960),
        (5, 1800),
        (6, 1800),
    ] {
        fx.actor.degrade_probe.note_recovered();
        assert!(fx.actor.degrade_probe.note_redegrade(now));
        assert_eq!(fx.actor.degrade_probe.re_degrade_streak, want_streak);
        assert_eq!(
            fx.actor.degrade_probe.backoff,
            Duration::from_secs(want_secs)
        );
        assert!(!fx.actor.degrade_probe.recovering);
    }

    // A full generation installed after recovery starts the clock.
    fx.actor.degrade_probe.note_recovered();
    fx.actor.degrade_probe.note_full_install(now, true);
    assert_eq!(fx.actor.degrade_probe.stable_since, Some(now));
    assert_eq!(
        fx.actor.degrade_probe_wake(),
        Some(now + WINDOW),
        "the stable-window reset is scheduled"
    );
    // Re-degrade before the window still escalates.
    assert!(fx
        .actor
        .degrade_probe
        .note_redegrade(now + WINDOW - Duration::from_secs(1)));
    assert_eq!(fx.actor.degrade_probe.re_degrade_streak, 7);
    assert_eq!(fx.actor.degrade_probe.backoff, Duration::from_secs(1800));

    // Ticking before the window keeps the backoff; at the window it resets.
    fx.actor.degrade_probe.note_recovered();
    fx.actor.degrade_probe.note_full_install(now, true);
    fx.actor
        .service_degrade_probe(now + WINDOW - Duration::from_secs(1));
    assert_eq!(fx.actor.degrade_probe.backoff, Duration::from_secs(1800));
    assert_eq!(fx.actor.degrade_probe.re_degrade_streak, 7);
    fx.actor.service_degrade_probe(now + WINDOW);
    assert_eq!(fx.actor.degrade_probe.backoff, Duration::ZERO);
    assert_eq!(fx.actor.degrade_probe.re_degrade_streak, 0);
    assert!(!fx.actor.degrade_probe.recovering);
    assert_eq!(fx.actor.degrade_probe.stable_since, None);
    assert_eq!(
        fx.actor.degrade_probe_wake(),
        None,
        "no wake remains after the reset"
    );

    // Without an intervening tick, a re-degrade after the window still
    // starts fresh at the base delay.
    fx.actor.degrade_probe.note_recovered();
    fx.actor.degrade_probe.note_full_install(now, true);
    assert!(!fx.actor.degrade_probe.note_redegrade(now + WINDOW));
    assert_eq!(fx.actor.degrade_probe.backoff, Duration::ZERO);
    assert_eq!(fx.actor.degrade_probe.re_degrade_streak, 0);
    assert!(!fx.actor.degrade_probe.recovering);

    // A reduced generation is not a stable full generation.
    fx.actor.degrade_probe.note_recovered();
    fx.actor.degrade_probe.note_full_install(now, false);
    assert_eq!(fx.actor.degrade_probe.stable_since, None);

    // A new desired resets the escalation completely.
    fx.actor.degrade_probe.note_recovered();
    fx.actor.degrade_probe.note_full_install(now, true);
    assert!(fx.actor.degrade_probe.note_redegrade(now));
    assert!(fx.actor.degrade_probe.backoff > Duration::ZERO);
    fx.actor.reset_degrade_probe();
    assert_eq!(fx.actor.degrade_probe.backoff, Duration::ZERO);
    assert_eq!(fx.actor.degrade_probe.re_degrade_streak, 0);
    assert!(!fx.actor.degrade_probe.recovering);
    assert_eq!(fx.actor.degrade_probe.stable_since, None);
    assert_eq!(fx.actor.degrade_probe.next_at, None);
}

/// A full generation installed after a probe recovery arms the
/// stability window in the actor's real install path and resets the
/// earned backoff only when that window elapses.
#[tokio::test]
async fn full_install_after_probe_recovery_starts_stable_window() {
    let (bad, good) = ("d5".repeat(32), "d6".repeat(32));
    let (mut fx, _) = settled_degraded("probe-stable-install", &bad, &good).await;
    let seq = fx.actor.degrade_probe.seq;
    fx.actor.degrade_probe.in_flight = Some(seq);
    fx.actor
        .on_degrade_probe_done(seq, vec![probe_err(&fx, &bad)]);
    assert_eq!(fx.actor.degrade_probe.backoff, Duration::from_secs(60));

    fx.actor.degrade_probe.in_flight = Some(seq);
    fx.actor
        .on_degrade_probe_done(seq, vec![probe_ok(&fx, &bad, 7)]);
    assert!(fx.actor.degrade_probe.recovering);
    assert_eq!(fx.actor.degrade_probe.backoff, Duration::from_secs(60));
    assert_eq!(fx.actor.draining.len(), 1);
    fx.actor.draining.clear();
    fx.actor.start_pending_launch(false);
    let launch_seq = fx.actor.pending.as_ref().expect("full launch").seq;
    let gen_dir = tmpdir("probe-stable-gen");
    fx.actor.on_ev(Ev::Launched {
        seq: launch_seq,
        result: Ok(fake_pending_gen(&gen_dir).await),
    });

    assert_eq!(fx.actor.state, TenantState::Ready);
    assert!(fx.actor.degraded_do.is_empty());
    let since = fx
        .actor
        .degrade_probe
        .stable_since
        .expect("full install starts the stability clock");
    assert_eq!(
        fx.actor.degrade_probe_wake(),
        Some(since + Duration::from_secs(300))
    );
    fx.actor
        .service_degrade_probe(since + Duration::from_secs(299));
    assert_eq!(fx.actor.degrade_probe.backoff, Duration::from_secs(60));
    fx.actor
        .service_degrade_probe(since + Duration::from_secs(300));
    assert_eq!(fx.actor.degrade_probe.backoff, Duration::ZERO);
    assert_eq!(fx.actor.degrade_probe.re_degrade_streak, 0);
    assert!(!fx.actor.degrade_probe.recovering);
    assert_eq!(fx.actor.degrade_probe.stable_since, None);
    assert_eq!(fx.actor.degrade_probe_wake(), None);
}

/// A healthy placement for the probe task itself: grants every
/// acquire and counts fences (leases released).
struct ProbeLeasePlacement {
    fences: AtomicUsize,
}
impl DoPlacement for ProbeLeasePlacement {
    fn authoritative(&self) -> bool {
        true
    }
    fn acquire(
        &self,
        _s: &crate::do_placement::PlacementScope,
    ) -> Result<crate::do_placement::PlacementLease, PlacementError> {
        Ok(crate::do_placement::PlacementLease {
            epoch: PlacementEpoch(4),
            expires_at_ms: u64::MAX / 2,
        })
    }
    fn fence(
        &self,
        _s: &crate::do_placement::PlacementScope,
        _e: PlacementEpoch,
    ) -> Result<(), PlacementError> {
        self.fences.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    fn claim_writer(
        &self,
        _s: &crate::do_placement::PlacementScope,
        _e: PlacementEpoch,
    ) -> Result<(), PlacementError> {
        Ok(())
    }
}

/// Simulate a spawned launch failing its ready/spawn step.
async fn fail_pending(fx: &mut Fx, reason: &'static str) {
    let seq = {
        let pending = fx.actor.pending.as_mut().expect("pending launch");
        pending.task.abort();
        pending.seq
    };
    fx.actor.on_ev(Ev::Launched {
        seq,
        result: Err(SpawnFailure {
            reason,
            detail: Some("boom".into()),
        }),
    });
}

/// A probe result that cannot reach a stopped actor releases the
/// leases the probe already took instead of leaving them to TTL.
#[tokio::test]
async fn probe_leases_release_when_the_actor_stopped_before_result() {
    let (bad, good) = ("e1".repeat(32), "e2".repeat(32));
    let p = Arc::new(ProbeLeasePlacement {
        fences: AtomicUsize::new(0),
    });
    let mut fx = fixture_with(
        "probe-dead-actor",
        &bad,
        &good,
        &[&bad, &good],
        true,
        p.clone(),
    );
    fx.actor.degraded_do = BTreeSet::from([bad.clone()]);
    fx.actor.state = TenantState::Ready;
    let gen_dir = tmpdir("probe-dead-actor-active");
    fx.actor.active = Some(fake_live_gen(&gen_dir, wall_now_ms() + 120_000).await);
    // Replace the event channel with one whose receiver is already
    // gone, as it is once the actor task has stopped.
    let (dead_tx, dead_rx) = mpsc::channel(1);
    drop(dead_rx);
    fx.actor.ev_tx = dead_tx;
    fx.actor.degrade_probe.next_at = Some(Instant::now() - Duration::from_secs(1));
    fx.actor.service_degrade_probe(Instant::now());
    assert!(fx.actor.degrade_probe.in_flight.is_some());
    let deadline = Instant::now() + Duration::from_secs(5);
    while p.fences.load(Ordering::SeqCst) == 0 {
        assert!(Instant::now() < deadline, "probe lease was never released");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(p.fences.load(Ordering::SeqCst), 1);
}

/// A probe result already queued when the actor drops also has its
/// leases released.
#[tokio::test]
async fn queued_probe_result_releases_leases_on_actor_drop() {
    let (bad, good) = ("e3".repeat(32), "e4".repeat(32));
    let p = Arc::new(ProbeLeasePlacement {
        fences: AtomicUsize::new(0),
    });
    let fx = fixture_with("probe-drop", &bad, &good, &[&bad, &good], true, p.clone());
    let ok = probe_ok(&fx, &bad, 7);
    fx.actor
        .ev_tx
        .try_send(Ev::DegradeProbeDone {
            seq: 1,
            outcomes: vec![ok],
        })
        .expect("event queued");
    let actor = fx.actor;
    drop(actor);
    assert_eq!(p.fences.load(Ordering::SeqCst), 1);
}

/// A probe recovery whose full generation fails to spawn or become
/// ready restores the last good degraded set and retries it.
#[tokio::test]
async fn full_launch_failure_falls_back_to_the_last_degraded_set() {
    let (bad, good) = ("e5".repeat(32), "e6".repeat(32));
    let (mut fx, p) = settled_degraded("fallback-retry", &bad, &good).await;
    let seq = fx.actor.degrade_probe.seq;
    fx.actor.degrade_probe.in_flight = Some(seq);
    fx.actor
        .on_degrade_probe_done(seq, vec![probe_ok(&fx, &bad, 7)]);
    assert!(fx.actor.degraded_do.is_empty());
    assert!(fx.actor.degrade_fallback.is_some());
    assert_eq!(fx.actor.draining.len(), 1);
    fx.actor.draining.clear();
    fx.actor.start_pending_launch(false);
    assert!(fx.actor.pending.is_some(), "full launch dispatched");
    let fences_before = p.fences.load(Ordering::SeqCst);
    fail_pending(&mut fx, "ready").await;
    assert_eq!(fx.actor.degraded_do, BTreeSet::from([bad.clone()]));
    let fb = fx
        .actor
        .degrade_fallback
        .as_ref()
        .expect("fallback kept for its bounded retries");
    assert_eq!(fb.classes, BTreeSet::from([bad.clone()]));
    assert_eq!(fb.remaining, DEGRADE_FALLBACK_ATTEMPTS - 1);
    assert!(fx.actor.pending.is_none());
    assert!(fx.actor.probed.is_empty());
    assert!(
        fx.actor.retry_at.is_some(),
        "immediate degraded retry armed"
    );
    assert!(p.fences.load(Ordering::SeqCst) > fences_before);
    assert_eq!(fx.actor.degrade_probe.re_degrade_streak, 1);
    assert_eq!(fx.actor.degrade_probe.backoff, Duration::from_secs(120));
    assert!(!fx.actor.degrade_probe.recovering);

    fx.actor.start_pending_launch(false);
    let pend = fx
        .actor
        .pending
        .as_ref()
        .expect("degraded retry dispatched");
    assert_eq!(
        *fx.degraded.lock().unwrap().last().unwrap(),
        BTreeSet::from([bad.clone()]),
        "the retry is assembled without the failed class"
    );
    assert!(
        pend.leases.iter().all(|l| l.scope.class_key == good),
        "only the healthy class is leased"
    );
    let launch_seq = pend.seq;
    let gen_dir = tmpdir("fallback-retry-gen");
    let gen = fake_pending_gen(&gen_dir).await;
    fx.actor.on_ev(Ev::Launched {
        seq: launch_seq,
        result: Ok(gen),
    });
    assert!(fx.actor.degrade_fallback.is_none());
    assert_eq!(fx.actor.degraded_do, BTreeSet::from([bad.clone()]));
}

/// The degraded fallback is bounded: after its attempts the tenant
/// goes back to the normal crash backoff instead of retrying forever.
#[tokio::test]
async fn degrade_fallback_retries_are_bounded() {
    let (bad, good) = ("e7".repeat(32), "e8".repeat(32));
    let (mut fx, _) = settled_degraded("fallback-bounded", &bad, &good).await;
    let seq = fx.actor.degrade_probe.seq;
    fx.actor.degrade_probe.in_flight = Some(seq);
    fx.actor
        .on_degrade_probe_done(seq, vec![probe_ok(&fx, &bad, 7)]);
    fx.actor.draining.clear();
    fx.actor.start_pending_launch(false);
    fail_pending(&mut fx, "ready").await;
    for _ in 0..DEGRADE_FALLBACK_ATTEMPTS {
        fx.actor.start_pending_launch(false);
        assert!(fx.actor.pending.is_some(), "degraded fallback retry");
        fail_pending(&mut fx, "ready").await;
    }
    assert!(fx.actor.degrade_fallback.is_none());
    assert!(fx.actor.pending.is_none());
    assert_eq!(fx.actor.degraded_do, BTreeSet::from([bad.clone()]));
    assert!(
        matches!(
            fx.actor.state,
            TenantState::Crashed | TenantState::CircuitOpen
        ),
        "falls through to crash backoff, got {:?}",
        fx.actor.state
    );
    assert!(fx.actor.retry_at.is_some());
}

/// A full launch failure before the old degraded generation drained
/// keeps that generation serving and restores its degraded set.
#[tokio::test]
async fn full_launch_failure_keeps_serving_degraded_generation() {
    let (bad, good) = ("e9".repeat(32), "ea".repeat(32));
    let (mut fx, p) = settled_degraded("fallback-serving", &bad, &good).await;
    fx.actor.degraded_do.clear();
    fx.actor.degrade_probe.note_recovered();
    let ok = probe_ok(&fx, &bad, 7);
    let scope = ok.scope.clone();
    if let Ok(Some((lease, proof))) = ok.result {
        fx.actor.probed.push((
            DoLeaseEntry {
                scope,
                epoch: lease.epoch,
                expires_at_ms: lease.expires_at_ms,
            },
            proof,
        ));
    } else {
        panic!("probe outcome");
    }
    fx.actor.degrade_fallback = Some(DegradeFallback {
        classes: BTreeSet::from([bad.clone()]),
        remaining: DEGRADE_FALLBACK_ATTEMPTS,
    });
    let active_id = fx.actor.active.as_ref().expect("active degraded gen").id;
    let fences_before = p.fences.load(Ordering::SeqCst);
    fx.actor.on_launch_failed(SpawnFailure {
        reason: "ready",
        detail: Some("boom".into()),
    });
    assert_eq!(fx.actor.active.as_ref().map(|g| g.id), Some(active_id));
    assert_eq!(fx.actor.degraded_do, BTreeSet::from([bad.clone()]));
    assert!(fx.actor.degrade_fallback.is_none());
    assert!(fx.actor.probed.is_empty());
    assert!(fx.actor.retry_at.is_none());
    assert_eq!(fx.actor.state, TenantState::Ready);
    assert_eq!(fx.actor.degrade_probe.re_degrade_streak, 1);
    assert!(!fx.actor.degrade_probe.recovering);
    assert_eq!(p.fences.load(Ordering::SeqCst), fences_before + 1);
}
