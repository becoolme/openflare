//! Issue #1307: pre-deploy snapshot runs before the serialized switch,
//! old generation keeps serving while it runs, and failures/timeouts
//! follow the default-continue or strict-stop contract.

use super::*;
use crate::do_placement_store::ManifestDoPlacement;
use crate::do_pre_deploy::{PreDeployClassOutcome, PreDeployClassResult};
use crate::supervisor::DoSnapCtx;

const PD_KEY: &str = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";

fn make_sqlite(path: &Path) {
    let c = rusqlite::Connection::open(path).unwrap();
    c.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT); INSERT INTO t VALUES (1, 'hello');").unwrap();
    c.close().unwrap();
}

fn damage_sqlite(path: &Path) {
    let mut c = rusqlite::Connection::open(path).unwrap();
    c.execute_batch("CREATE TABLE t(id INTEGER PRIMARY KEY, v BLOB);")
        .unwrap();
    let tx = c.transaction().unwrap();
    for i in 0..200 {
        tx.execute("INSERT INTO t VALUES (?1, randomblob(1000))", [i])
            .unwrap();
    }
    tx.commit().unwrap();
    drop(c);
    let mut b = std::fs::read(path).unwrap();
    let at = b.len() / 4096 / 2 * 4096;
    b[at..at + 4096].fill(0xa5);
    std::fs::write(path, b).unwrap();
}

fn pre_deploy_worker(
    version: &str,
    key: &str,
) -> snapshot_protocol::compute_desired::WorkerDesired {
    let mut w = taint_worker("w", vec![], true);
    w.durable_object_classes[0].unique_key = key.to_string();
    w.active_version.version_id = version.to_string();
    w
}

fn pre_deploy_spec(
    dir: &Path,
    tenant_dir: &Path,
    key: &str,
    version: &str,
    digest: &str,
    tag: &str,
) -> TenantLaunchSpec {
    let mut spec = test_spec(dir);
    spec.config_digest = digest.to_string();
    spec.do_storage = Some(crate::spec::DoStorageSpec {
        tenant_dir: tenant_dir.to_path_buf(),
        worker_classes: BTreeMap::from([("w".to_string(), vec![key.to_string()])]),
        transfer_sources: BTreeMap::new(),
    });
    spec.relaunch = Some(crate::spec::RelaunchCtx {
        tenant: snapshot_protocol::compute_desired::TenantDesired {
            networks: Vec::new(),
            edge_security: None,
            standalone_containers: Vec::new(),
            tenant_id: tag.to_string(),
            workers: vec![pre_deploy_worker(version, key)],
            flagship_apps: vec![],
        },
        revision: 1,
    });
    spec
}

struct PdFx {
    _dir: tempfile::TempDir,
    plc: Arc<ManifestDoPlacement>,
    scope: crate::do_placement::PlacementScope,
    new_spec: TenantLaunchSpec,
    actor: Actor,
    old_id: u64,
}

fn pd_fixture(tag: &str, strict: bool, timeout_ms: u64, damaged: bool) -> PdFx {
    pd_fixture_with_floor(tag, strict, timeout_ms, damaged, 0)
}

fn pd_fixture_with_floor(
    tag: &str,
    strict: bool,
    timeout_ms: u64,
    damaged: bool,
    free_floor_bytes: u64,
) -> PdFx {
    let dir = tempfile::tempdir().unwrap();
    let tenant_dir = dir.path().join("do-t");
    let class_dir = tenant_dir.join("w").join(PD_KEY);
    std::fs::create_dir_all(&class_dir).unwrap();
    let db = class_dir.join("obj.sqlite");
    if damaged {
        damage_sqlite(&db);
    } else {
        make_sqlite(&db);
    }
    let store: Arc<dyn of_objstore::ObjectStore> = Arc::new(of_objstore::MemoryStore::new());
    let clk = Arc::new(AtomicU64::new(wall_now_ms()));
    let c2 = clk.clone();
    let plc = Arc::new(
        ManifestDoPlacement::new(store.clone(), "cell-test", 60_000, 5_000)
            .with_clock(Arc::new(move || c2.load(Ordering::SeqCst))),
    );
    let scope = crate::do_placement::PlacementScope {
        tenant: tag.to_string(),
        worker: "w".into(),
        class_key: PD_KEY.into(),
        class_dir,
    };
    let lease = plc.acquire(&scope).unwrap();
    let deps = SupervisorDeps {
        placement: plc.clone(),
        do_snap: Some(Arc::new(DoSnapCtx {
            store: store.clone(),
            placement: plc.clone(),
            tmp_root: dir.path().join("snap-tmp"),
            interval_ms: 3_600_000,
            jitter_ms: 0,
            departing_max_ms: 60_000,
            xfer_quarantine_ms: 3_600_000,
            departing_retry_base_ms: 10,
            departing_retry_cap_ms: 100,
            pre_deploy_timeout_ms: timeout_ms,
            pre_deploy_strict: strict,
            pre_deploy_keep: 3,
            pre_deploy_retention_ms: 24 * 3600 * 1000,
            pre_deploy_reuse_ms: 60_000,
            pre_deploy_free_floor_bytes: free_floor_bytes,
            wal: None,
        })),
        ..Default::default()
    };
    let mut actor = test_actor(deps);
    actor.tenant_id = tag.to_string();
    actor.runtime.test_install(BTreeMap::from([(
        "w".to_string(),
        crate::endpoint::WorkerEndpoint::Tcp("127.0.0.1:1".parse().unwrap()),
    )]));
    let old_spec = pre_deploy_spec(
        &dir.path().join("old"),
        &tenant_dir,
        PD_KEY,
        "v-old",
        "digest-old",
        tag,
    );
    let new_spec = pre_deploy_spec(
        &dir.path().join("new"),
        &tenant_dir,
        PD_KEY,
        "v-new",
        "digest-new",
        tag,
    );
    let mut gen = {
        let (_a, b) = tokio::net::UnixStream::pair().unwrap();
        LiveGen {
            id: 1,
            pid: DEAD_PID,
            spec: Box::new(old_spec),
            slots: Arc::new(BTreeMap::new()),
            qconsumer_slots: Arc::new(BTreeMap::new()),
            wfops_slots: Arc::new(BTreeMap::new()),
            cron_slots: Arc::new(BTreeMap::new()),
            watcher: tokio::spawn(std::future::pending::<()>()),
            _control: b,
            work_dir: dir.path().join("old"),
            leases: vec![DoLeaseEntry {
                scope: scope.clone(),
                epoch: lease.epoch,
                expires_at_ms: wall_now_ms() + 120_000,
            }],
            do_usage: Default::default(),
        }
    };
    gen.id = 1;
    let old_id = gen.id;
    actor.active = Some(gen);
    actor.desired_spec = Some(Box::new(new_spec.clone()));
    PdFx {
        _dir: dir,
        plc,
        scope,
        new_spec,
        actor,
        old_id,
    }
}

fn pre_deploy_metric(tenant: &str, outcome: &str) -> f64 {
    crate::metrics::registry()
        .render()
        .lines()
        .filter(|l| {
            l.starts_with("of_host_do_pre_deploy_snapshots_total")
                && l.contains(&format!("tenant=\"{tenant}\""))
                && l.contains(&format!("outcome=\"{outcome}\""))
        })
        .map(|l| l.rsplit(' ').next().unwrap().parse::<f64>().unwrap())
        .sum()
}

async fn next_pre_deploy_done(a: &mut Actor) -> Ev {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let ev = tokio::time::timeout_at(deadline, a.ev_rx.recv())
            .await
            .expect("pre-deploy snapshot result must land")
            .expect("event channel open");
        if matches!(ev, Ev::PreDeploySnapDone { .. }) {
            return ev;
        }
    }
}

#[tokio::test]
async fn old_generation_serves_while_pre_deploy_snapshot_runs_and_switch_starts_after() {
    let mut fx = pd_fixture("pd-serve", false, 60_000, false);
    let new_spec = fx.new_spec.clone();
    fx.actor
        .launch_after_preflight(Box::new(new_spec.clone()), &new_spec);
    // Before the snapshot result lands the old generation is still live,
    // routable and serving, and the serialized switch has not started.
    assert!(fx.actor.runtime.serving(), "old generation still serving");
    assert_eq!(
        fx.actor.active.as_ref().map(|g| g.id),
        Some(fx.old_id),
        "old generation still active while snapshotting"
    );
    assert!(fx.actor.draining.is_empty(), "no drain yet");
    assert!(
        !fx.actor.runtime.switch_gate.active(),
        "switch hold not opened during snapshot"
    );
    let slot = fx
        .actor
        .runtime
        .endpoint_slot("w")
        .expect("old route still resolves requests");
    assert!(slot.acquire().is_some(), "old generation accepts requests");

    let ev = next_pre_deploy_done(&mut fx.actor).await;
    // Result has landed but not folded yet: switch still not started.
    assert!(!fx.actor.runtime.switch_gate.active());
    assert_eq!(fx.actor.active.as_ref().map(|g| g.id), Some(fx.old_id));
    fx.actor.on_ev(ev);
    assert!(
        fx.actor.runtime.switch_gate.active(),
        "serialized switch begins only after the snapshot step completes"
    );
    assert!(
        fx.actor.active.is_none(),
        "old generation entered the drain"
    );
    assert_eq!(fx.actor.draining.len(), 1);
    assert_eq!(fx.actor.draining[0].id, fx.old_id);
    let rec = fx.plc.record(&fx.scope).unwrap().unwrap();
    let pin = rec
        .pre_deploy_pins
        .first()
        .expect("pre-deploy pin recorded");
    assert_eq!(pin.replaced_version, "v-old");
    assert_eq!(pin.version, "v-new");
}

#[tokio::test]
async fn pre_deploy_failure_continues_deploy_in_default_mode_and_counts() {
    let tag = "pd-default-fail";
    let before = pre_deploy_metric(tag, "failed");
    let mut fx = pd_fixture(tag, false, 60_000, true);
    let new_spec = fx.new_spec.clone();
    fx.actor
        .launch_after_preflight(Box::new(new_spec.clone()), &new_spec);
    let ev = next_pre_deploy_done(&mut fx.actor).await;
    fx.actor.on_ev(ev);
    assert_eq!(
        pre_deploy_metric(tag, "failed") - before,
        1.0,
        "failed pre-deploy snapshot bumps the counter"
    );
    assert!(
        fx.plc
            .record(&fx.scope)
            .unwrap()
            .unwrap()
            .snapshot
            .is_none(),
        "damaged copy was not committed"
    );
    assert!(
        fx.actor.runtime.switch_gate.active(),
        "default mode continues the deploy after a failure"
    );
    assert!(
        fx.actor.active.is_none(),
        "old generation entered the switch"
    );
    assert_eq!(fx.actor.draining.len(), 1);
}

#[tokio::test]
async fn pre_deploy_failure_stops_deploy_in_strict_mode_and_old_keeps_serving() {
    let tag = "pd-strict-fail";
    let before = pre_deploy_metric(tag, "failed");
    let mut fx = pd_fixture(tag, true, 60_000, true);
    let new_spec = fx.new_spec.clone();
    fx.actor
        .launch_after_preflight(Box::new(new_spec.clone()), &new_spec);
    let ev = next_pre_deploy_done(&mut fx.actor).await;
    fx.actor.on_ev(ev);
    assert_eq!(pre_deploy_metric(tag, "failed") - before, 1.0);
    assert_eq!(
        fx.actor.active.as_ref().map(|g| g.id),
        Some(fx.old_id),
        "strict failure keeps the old generation active"
    );
    assert!(fx.actor.draining.is_empty(), "no drain in strict failure");
    assert!(!fx.actor.runtime.switch_gate.active(), "no switch hold");
    assert!(fx.actor.runtime.serving(), "old generation keeps serving");
    assert!(
        fx.actor
            .runtime
            .last_error()
            .as_deref()
            .is_some_and(|e| e.starts_with("pre-deploy-snapshot")),
        "typed last_error names the failed pre-deploy snapshot"
    );
    assert!(fx.actor.retry_at.is_some(), "bounded retry armed");
    assert!(fx.actor.runtime.endpoint_slot("w").is_some());
}

#[tokio::test]
async fn low_disk_pre_deploy_skip_continues_deploy_in_default_mode() {
    let tag = "pd-default-low-disk";
    let before = pre_deploy_metric(tag, "skipped_low_disk");
    let mut fx = pd_fixture_with_floor(tag, false, 60_000, false, u64::MAX);
    let new_spec = fx.new_spec.clone();
    fx.actor
        .launch_after_preflight(Box::new(new_spec.clone()), &new_spec);
    let ev = next_pre_deploy_done(&mut fx.actor).await;
    fx.actor.on_ev(ev);
    assert_eq!(pre_deploy_metric(tag, "skipped_low_disk") - before, 1.0);
    assert!(
        fx.plc
            .record(&fx.scope)
            .unwrap()
            .unwrap()
            .pre_deploy_pins
            .is_empty(),
        "low-disk skip does not create or refresh a pin"
    );
    assert!(
        fx.actor.runtime.switch_gate.active(),
        "non-strict low-disk skip continues the deploy"
    );
    assert!(fx.actor.active.is_none());
    assert_eq!(fx.actor.draining.len(), 1);
}

#[tokio::test]
async fn low_disk_pre_deploy_skip_stops_deploy_in_strict_mode() {
    let tag = "pd-strict-low-disk";
    let before = pre_deploy_metric(tag, "skipped_low_disk");
    let mut fx = pd_fixture_with_floor(tag, true, 60_000, false, u64::MAX);
    let new_spec = fx.new_spec.clone();
    fx.actor
        .launch_after_preflight(Box::new(new_spec.clone()), &new_spec);
    let ev = next_pre_deploy_done(&mut fx.actor).await;
    fx.actor.on_ev(ev);
    assert_eq!(pre_deploy_metric(tag, "skipped_low_disk") - before, 1.0);
    assert_eq!(fx.actor.active.as_ref().map(|g| g.id), Some(fx.old_id));
    assert!(fx.actor.draining.is_empty());
    assert!(!fx.actor.runtime.switch_gate.active());
    assert!(fx.actor.runtime.serving());
    assert!(fx
        .actor
        .runtime
        .last_error()
        .as_deref()
        .is_some_and(|e| e.starts_with("pre-deploy-snapshot")));
    assert!(fx.actor.retry_at.is_some());
}

#[tokio::test]
async fn pre_deploy_timeout_continues_in_default_mode_and_counts() {
    let tag = "pd-default-timeout";
    let before = pre_deploy_metric(tag, "timeout");
    let mut fx = pd_fixture(tag, false, 0, false);
    let new_spec = fx.new_spec.clone();
    fx.actor
        .launch_after_preflight(Box::new(new_spec.clone()), &new_spec);
    // timeoutMs=0 expires before the task starts: the default mode
    // continues the serialized switch in the same turn.
    assert_eq!(pre_deploy_metric(tag, "timeout") - before, 1.0);
    assert!(fx.actor.runtime.switch_gate.active());
    assert!(fx.actor.active.is_none());
    assert_eq!(fx.actor.draining.len(), 1);
}

#[tokio::test]
async fn pre_deploy_timeout_stops_in_strict_mode_and_old_keeps_serving() {
    let tag = "pd-strict-timeout";
    let before = pre_deploy_metric(tag, "timeout");
    let mut fx = pd_fixture(tag, true, 0, false);
    let new_spec = fx.new_spec.clone();
    fx.actor
        .launch_after_preflight(Box::new(new_spec.clone()), &new_spec);
    assert_eq!(pre_deploy_metric(tag, "timeout") - before, 1.0);
    assert_eq!(fx.actor.active.as_ref().map(|g| g.id), Some(fx.old_id));
    assert!(fx.actor.draining.is_empty());
    assert!(!fx.actor.runtime.switch_gate.active());
    assert!(fx.actor.runtime.serving());
    assert!(fx
        .actor
        .runtime
        .last_error()
        .as_deref()
        .is_some_and(|e| e.starts_with("pre-deploy-snapshot")));
    assert!(fx.actor.retry_at.is_some());
}

#[tokio::test]
async fn crash_during_pre_deploy_snapshot_drops_the_late_result() {
    for strict in [false, true] {
        let tag = format!("pd-crash-{strict}");
        let mut fx = pd_fixture(&tag, strict, 60_000, true);
        let new_spec = fx.new_spec.clone();
        fx.actor
            .launch_after_preflight(Box::new(new_spec.clone()), &new_spec);
        let seq = fx.actor.pre_deploy.as_ref().expect("snapshot running").seq;
        fx.actor.on_exited(fx.old_id, false);
        assert!(fx.actor.pre_deploy.is_none(), "crash ends the snapshot");
        let retry_at = fx.actor.retry_at.expect("crash retry armed");
        fx.actor.on_pre_deploy_snap_done(
            seq,
            vec![PreDeployClassResult {
                scope: fx.scope.clone(),
                outcome: PreDeployClassOutcome::Failed("old writer gone".into()),
                elapsed_ms: 1,
                wal_touched: false,
            }],
        );
        assert_eq!(
            fx.actor.retry_at,
            Some(retry_at),
            "a late result must not bypass or extend the crash backoff"
        );
        assert!(fx.actor.pending.is_none(), "no second launch");
        assert!(fx.actor.pre_deploy_done.is_none());
    }
}

#[tokio::test]
async fn lease_loss_during_pre_deploy_snapshot_cancels_it() {
    let mut fx = pd_fixture("pd-lease-lost", false, 60_000, false);
    let new_spec = fx.new_spec.clone();
    fx.actor
        .launch_after_preflight(Box::new(new_spec.clone()), &new_spec);
    let cancel = fx
        .actor
        .pre_deploy
        .as_ref()
        .expect("snapshot running")
        .cancel
        .clone();
    fx.actor.lease_lost_kill_active();
    assert!(fx.actor.pre_deploy.is_none());
    assert!(cancel.load(Ordering::SeqCst), "blocking copy told to stop");
}

#[tokio::test]
async fn strict_mode_deploys_a_class_that_never_stored_data() {
    let tag = "pd-strict-empty";
    let mut fx = pd_fixture(tag, true, 60_000, false);
    std::fs::remove_dir_all(&fx.scope.class_dir).unwrap();
    let new_spec = fx.new_spec.clone();
    fx.actor
        .launch_after_preflight(Box::new(new_spec.clone()), &new_spec);
    let ev = next_pre_deploy_done(&mut fx.actor).await;
    fx.actor.on_ev(ev);
    assert_eq!(pre_deploy_metric(tag, "empty"), 1.0);
    assert_eq!(pre_deploy_metric(tag, "failed"), 0.0);
    assert!(
        fx.actor.runtime.switch_gate.active(),
        "an unused class does not block a strict deploy"
    );
}
