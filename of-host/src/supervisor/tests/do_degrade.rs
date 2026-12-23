//! Degraded DO launch: a user DO class whose placement fails is left
//! out of the generation; every other class and worker still launches.

use super::*;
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
        placement: Arc::new(RefuseOne(bad.to_string())),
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
