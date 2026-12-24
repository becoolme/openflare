//! Undeploy, worker delete, and stop during a DO switch (#454).

use super::*;

// ---- issue #454: undeploy / worker delete / stop during a DO switch ----

/// A real purge ledger over a memory store plus one class object,
/// wired into `deps.purge` — the durable path an undeploy uses.
fn purge_fixture(
    dir: &Path,
    class_key: &str,
) -> (
    Arc<crate::do_purge::DoPurge>,
    Arc<dyn of_objstore::ObjectStore>,
) {
    let store: Arc<dyn of_objstore::ObjectStore> = Arc::new(of_objstore::MemoryStore::new());
    of_objstore::block_on_store(store.put(&format!("do/{class_key}/wal/seg"), b"x"))
        .expect("seed object");
    let placement = Arc::new(crate::do_placement_store::ManifestDoPlacement::new(
        store.clone(),
        "cell-test",
        60_000,
        30_000,
    ));
    let purge = Arc::new(crate::do_purge::DoPurge::open(
        dir,
        store.clone(),
        placement,
    ));
    (purge, store)
}

fn object_keys(store: &Arc<dyn of_objstore::ObjectStore>, class_key: &str) -> Vec<String> {
    of_objstore::block_on_store(store.list(&format!("do/{class_key}/")))
        .expect("list class prefix")
        .entries
        .into_iter()
        .map(|e| e.key)
        .collect()
}

/// No stage, temp, backup or replay-marker sibling is left beside
/// a class dir (lease/epoch markers are live bookkeeping, not
/// leftovers).
fn assert_no_switch_artifacts(tenant_dir: &Path, worker: &str, class_key: &str) {
    let worker_dir = tenant_dir.join(worker);
    for suffix in [
        ".restore-tmp",
        ".replaced-bak",
        ".final-snap-pending",
        ".wal-replay-pending",
    ] {
        let p = worker_dir.join(format!("{class_key}{suffix}"));
        assert!(!p.exists(), "switch artifact left behind: {p:?}");
    }
}

/// Undeploy arriving while the serialized switch WAITS for the old
/// generation to exit — the window before the placement pipeline
/// (restore/replay) starts. The pipeline is abandoned wholesale:
/// nothing acquires, restores or claims; the class dir is NOT
/// touched while the old writer may still be alive; the lease
/// fences only at the exit event; the delete lifecycle then purges
/// the tenant dir and every class object, leaving no stage, temp,
/// backup or marker dir.
#[tokio::test]
async fn undeploy_during_switch_wait_skips_pipeline_and_purges_after_exit() {
    let dir = tmpdir("ud-switch-wait");
    let tenant_dir = dir.join("do-t");
    let key = "6b".repeat(32);
    let class_dir = tenant_dir.join("w").join(&key);
    std::fs::create_dir_all(&class_dir).unwrap();
    std::fs::write(class_dir.join("obj1.sqlite"), b"committed").unwrap();
    let store: Arc<dyn of_objstore::ObjectStore> = Arc::new(of_objstore::MemoryStore::new());
    let plc = Arc::new(crate::do_placement_store::ManifestDoPlacement::new(
        store.clone(),
        "cell-test",
        60_000,
        30_000,
    ));
    let scope = mig17_scope(&tenant_dir, "w", &key);
    let lease = plc.acquire(&scope).unwrap();
    let (purge, purge_store) = purge_fixture(&dir, &key);
    let deps = SupervisorDeps {
        placement: plc.clone(),
        purge: Some(purge.clone()),
        ..Default::default()
    };
    let mut actor = test_actor(deps);
    let mut spec = *actor.desired_spec.take().unwrap();
    spec.do_storage = Some(crate::spec::DoStorageSpec {
        tenant_dir: tenant_dir.clone(),
        worker_classes: [("w".to_string(), vec![key.clone()])].into_iter().collect(),
        transfer_sources: Default::default(),
    });
    actor.desired_spec = Some(Box::new(spec));
    actor.do_tenant_dir = Some(tenant_dir.clone());
    actor.do_class_keys.insert(key.clone());
    // Old generation still alive, switch waiting for its exit.
    let live = fake_live_gen(&dir, wall_now_ms() + 60_000).await;
    let gen_id = live.id;
    mig17_push_drain(
        &mut actor,
        live,
        true,
        vec![DoLeaseEntry {
            scope: scope.clone(),
            epoch: lease.epoch,
            expires_at_ms: wall_now_ms() + 60_000,
        }],
    );
    actor.do_wait_since = Some(Instant::now());
    // Undeploy lands BEFORE the pipeline turn.
    actor.on_cmd(SupervisorCmd::Undeploy);
    assert!(actor.desired_spec.is_none(), "drain drops the desired");
    assert!(actor.do_wait_since.is_none(), "switch wait abandoned");
    assert_eq!(
        plc.record(&scope).unwrap().unwrap().holder,
        "cell-test",
        "lease stays held while the old writer may still be alive"
    );
    assert!(
        class_dir.join("obj1.sqlite").exists(),
        "no restore/purge may touch the dir under a live generation"
    );
    assert!(
        !tenant_dir.join("w").join(format!("{key}.epoch")).exists(),
        "the abandoned pipeline never marked the dir as a restore product"
    );
    assert_no_switch_artifacts(&tenant_dir, "w", &key);
    // The old generation exits (reaped) — only NOW does the lease
    // fence.
    actor.on_ev(Ev::Exited {
        id: gen_id,
        success: true,
    });
    assert_eq!(
        plc.record(&scope).unwrap().unwrap().holder,
        "",
        "lease fences at the exit, after the process is gone"
    );
    assert_eq!(actor.state, TenantState::Stopped);
    // The actor epilogue runs the delete lifecycle: objects first
    // (purge ledger), then the whole tenant dir.
    tokio::time::timeout(Duration::from_secs(10), actor.run())
        .await
        .expect("undeploy finishes without a live generation");
    assert!(!tenant_dir.exists(), "tenant DO dir purged");
    assert!(
        object_keys(&purge_store, &key).is_empty(),
        "class object prefix purged"
    );
    assert_eq!(purge.pending(), 0, "purge ledger drained");
    assert!(
        !tenant_dir.join("w").exists(),
        "no worker dir resurrected by the purge"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Undeploy (and the `Stop` variant) arriving during the LAUNCH
/// stage: the pipeline already completed, leases live in the
/// pending launch, workerd is parked in its readiness wait. The
/// aborted launch must not fence anything while the child is alive;
/// the reap service releases the leases only after the process is
/// gone, and only then does the undeploy delete lifecycle purge.
/// A tenant stop keeps the storage but follows the same fence-after-
/// reap order.
async fn switch_launch_then_command(tag: &str, undeploy: bool) {
    let dir = tmpdir(tag);
    let tenant_dir = dir.join("do-t");
    let tomb_dir = dir.join("wf-del");
    let key = "7c".repeat(32);
    let class_dir = tenant_dir.join("w").join(&key);
    std::fs::create_dir_all(&class_dir).unwrap();
    std::fs::write(class_dir.join("obj1.sqlite"), b"committed").unwrap();
    // #446: workflow tombstones for this tenant (one leased class,
    // one other) — undeploy must remove `wf-del/<tenant>`
    // wholesale; a plain stop must retain it.
    for k in [&key, &"9e".repeat(32)] {
        let wf_dir = tomb_dir.join("t").join(k);
        std::fs::create_dir_all(&wf_dir).unwrap();
        std::fs::write(wf_dir.join(format!("{}.json", "c".repeat(64))), b"{}").unwrap();
    }
    let spy = Arc::new(PipeSpy::default());
    let (mut actor, _wal) = launch_actor(spy.clone(), &dir, &tenant_dir, &tomb_dir, &key);
    actor.do_tenant_dir = Some(tenant_dir.clone());
    actor.do_class_keys.insert(key.clone());
    let (purge, purge_store) = purge_fixture(&dir, &key);
    actor.deps.purge = Some(purge.clone());
    // Pipeline runs: acquire → record → restore → claim, and the
    // held leases move into the pending launch.
    actor.start_pending_launch(false);
    let pending = actor.pending.take().expect("pipeline reached spawn");
    assert_eq!(pending.leases.len(), 1, "one class leased by the switch");
    let leases = pending.leases.clone();
    pending.task.abort();
    // Swap the (instantly failing) real launcher for a live child
    // parked in the readiness wait — the process the ordering
    // assertions need.
    let mut gen = fake_pending_gen(&dir).await;
    let pid = gen.pid;
    gen.leases = leases.clone();
    let task = tokio::spawn(async move {
        let _g = gen;
        std::future::pending::<()>().await;
    });
    actor.pending = Some(PendingLaunch {
        seq: 99,
        task,
        work_dir: dir.clone(),
        desired_digest: "d".into(),
        leases: leases.clone(),
        prewarm_swap: false,
        cold_workers: Default::default(),
        child_pid: Arc::new(AtomicU32::new(pid)),
        integrity_rechecks: Vec::new(),
    });
    // The undeploy / tenant stop lands in the launch window.
    actor.on_cmd(if undeploy {
        SupervisorCmd::Undeploy
    } else {
        SupervisorCmd::Stop
    });
    assert!(crate::launch::pid_alive(pid), "child is still running");
    assert!(
        actor.pending.is_none(),
        "aborted launch left the pending slot"
    );
    assert_eq!(actor.dying_pending.len(), 1, "parked until the reap");
    assert_eq!(
        spy.fences.load(Ordering::SeqCst),
        0,
        "no lease may fence while the launch child is alive"
    );
    assert!(
        class_dir.join("obj1.sqlite").exists(),
        "purge/restore must not touch the dir under the live child"
    );
    assert_eq!(purge.pending(), 0, "no object cleanup before the reap");
    assert_no_switch_artifacts(&tenant_dir, "w", &key);
    // Drive the actor: reap proof → fence → Stopped → delete
    // lifecycle (only for undeploy).
    tokio::time::timeout(Duration::from_secs(15), actor.run())
        .await
        .expect("actor reaches Stopped after the reap");
    assert!(!crate::launch::pid_alive(pid), "aborted child reaped");
    assert_eq!(
        spy.fences.load(Ordering::SeqCst),
        1,
        "the switch's partial lease set fences exactly once, after the reap"
    );
    if undeploy {
        assert!(!tenant_dir.exists(), "undeploy purges the tenant DO dir");
        assert!(
            object_keys(&purge_store, &key).is_empty(),
            "undeploy purges the class object prefix"
        );
        assert_eq!(purge.pending(), 0, "purge ledger drained");
        assert!(
            !tomb_dir.join("t").exists(),
            "undeploy removes wf-del/<tenant> (#446)"
        );
    } else {
        assert!(
            tomb_dir.join("t").exists(),
            "tenant stop retains wf tombstones (#446)"
        );
        assert!(
            class_dir.join("obj1.sqlite").exists(),
            "tenant stop retains DO storage"
        );
        assert!(
            !object_keys(&purge_store, &key).is_empty(),
            "tenant stop retains class objects"
        );
    }
    assert!(!tenant_dir
        .join("w")
        .join(format!("{key}.restore-tmp"))
        .exists());
    assert!(!tenant_dir
        .join("w")
        .join(format!("{key}.replaced-bak"))
        .exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn undeploy_during_switch_launch_releases_leases_after_reap_and_purges() {
    switch_launch_then_command("ud-switch-launch", true).await;
}

#[tokio::test]
async fn stop_during_switch_launch_releases_leases_after_reap_and_keeps_storage() {
    switch_launch_then_command("stop-switch-launch", false).await;
}

/// Whole-worker tombstone arriving MID-SWITCH: the local sweep must
/// not run while the old generation is still draining. The live
/// (declared) class is never purged (#415 keep set); a stale class
/// dir from the previous incarnation is queued for the object purge
/// and destroyed only AFTER the new generation installs — no
/// restore target is removed under the switch.
#[tokio::test]
async fn worker_tombstone_during_switch_defers_local_purge_until_install() {
    let dir = tmpdir("tomb-switch");
    let tenant_dir = dir.join("do-t");
    let tomb_dir = dir.join("wf-del");
    let live_key = "8d".repeat(32);
    let stale_key = "9e".repeat(32);
    let live_dir = tenant_dir.join("w").join(&live_key);
    let stale_dir = tenant_dir.join("w").join(&stale_key);
    for (d, name) in [(&live_dir, "live"), (&stale_dir, "stale")] {
        std::fs::create_dir_all(d).unwrap();
        std::fs::write(d.join("data"), name).unwrap();
    }
    // A stale class's sibling marker must go with it, never alone.
    std::fs::write(
        tenant_dir.join("w").join(format!("{stale_key}.epoch")),
        b"{}",
    )
    .unwrap();
    let spy = Arc::new(PipeSpy::default());
    let (mut actor, _wal) = launch_actor(spy, &dir, &tenant_dir, &tomb_dir, &live_key);
    let (purge, purge_store) = purge_fixture(&dir, &stale_key);
    of_objstore::block_on_store(purge_store.put(&format!("do/{live_key}/wal/seg"), b"live"))
        .unwrap();
    actor.deps.purge = Some(purge.clone());
    actor.do_tenant_dir = Some(tenant_dir.clone());
    // Switch in progress: the old generation is still draining.
    let live = fake_live_gen(&dir, wall_now_ms() + 60_000).await;
    mig17_push_drain(&mut actor, live, true, vec![]);
    actor.do_wait_since = Some(Instant::now());
    actor.state = TenantState::Ready;
    // Whole-worker tombstone lands during the switch.
    actor.on_deletions(vec![DoDeletion {
        worker_id: "w".into(),
        class_key: None,
        revision: 9,
    }]);
    assert!(
        live_dir.join("data").exists(),
        "declared class retained (#415) — never purged under the switch"
    );
    assert!(
        stale_dir.join("data").exists(),
        "local sweep deferred while a DO generation drains"
    );
    assert!(
        tenant_dir
            .join("w")
            .join(format!("{stale_key}.epoch"))
            .exists(),
        "class siblings are decided with their class, not mid-switch"
    );
    // The object purge is queued durably but not applied to the
    // live class.
    assert_eq!(purge.pending(), 1, "stale class queued for object cleanup");
    assert!(
        !object_keys(&purge_store, &stale_key).is_empty(),
        "objects untouched before the switch ends"
    );
    let drained = purge.drain(32, 10_000);
    assert_eq!(drained.completed, 1);
    assert!(
        object_keys(&purge_store, &stale_key).is_empty(),
        "queued object prefix purged"
    );
    assert!(
        !object_keys(&purge_store, &live_key).is_empty(),
        "declared class objects never queued"
    );
    // The switch ends and the new generation installs.
    actor.draining.clear();
    let mut gen = fake_live_gen(&dir, wall_now_ms() + 60_000).await;
    let mut spec = *gen.spec.clone();
    spec.do_storage = Some(crate::spec::DoStorageSpec {
        tenant_dir: tenant_dir.clone(),
        worker_classes: [("w".to_string(), vec![live_key.clone()])]
            .into_iter()
            .collect(),
        transfer_sources: Default::default(),
    });
    spec.worker_endpoints.insert(
        "w".to_string(),
        crate::endpoint::WorkerEndpoint::Unix(dir.join("w.sock")),
    );
    gen.spec = Box::new(spec);
    actor.active = Some(gen);
    actor.state = TenantState::Ready;
    actor.maybe_sweep_do_dirs();
    assert!(
        live_dir.join("data").exists(),
        "the live class survives the deferred sweep"
    );
    assert!(!stale_dir.exists(), "stale class purged after the switch");
    assert!(
        !tenant_dir
            .join("w")
            .join(format!("{stale_key}.epoch"))
            .exists(),
        "stale class sibling removed with its class"
    );
    assert!(!tenant_dir
        .join("w")
        .join(format!("{live_key}.epoch"))
        .exists());
    let _ = std::fs::remove_dir_all(&dir);
}
