//! Tombstone-gated destruction tests (RV-R53): converge purges, sweeps, and recreated-worker guards.

use super::*;

// ---- RV-R53.1/4: tombstone-gated destruction ----

/// Stub assembler — never actually called in these tests (they
/// converge only `tenants: []` + deletions), but required by
/// `converge`'s signature.
struct NullAssembler;
impl TenantAssembler for NullAssembler {
    fn assemble(
        &self,
        _tenant: &snapshot_protocol::compute_desired::TenantDesired,
        _revision: u64,
        _generation: u64,
    ) -> Result<TenantLaunchSpec, crate::assemble::AssembleError> {
        panic!("no tenants in these tests");
    }
    fn params_fingerprint(&self) -> Result<String, crate::assemble::AssembleError> {
        Ok("null".into())
    }
}

fn purge_host(dir: &Path) -> (SupervisorHost, Arc<of_objstore::MemoryStore>) {
    let store = Arc::new(of_objstore::MemoryStore::new());
    let plc = Arc::new(crate::do_placement_store::ManifestDoPlacement::new(
        store.clone(),
        "cell-test",
        60_000,
        30_000,
    ));
    let mut deps = SupervisorDeps::default();
    deps.do_storage_root = Some(dir.to_path_buf());
    deps.placement = plc.clone();
    deps.purge = Some(Arc::new(crate::do_purge::DoPurge::open(
        dir,
        store.clone(),
        plc,
    )));
    let host = SupervisorHost::new(TenantRegistry::new(), deps, SupervisorParams::default());
    (host, store)
}

/// Empty desired + no tombstones = "nothing serves here" — local
/// DO dirs and object prefixes MUST be retained verbatim. This is
/// the fail-closed contract behind capacity eviction, exclusion,
/// poisoning and dependency-cycle removal.
#[test]
fn converge_empty_desired_retains_all_do_data() {
    let dir = tmpdir("r53-empty");
    let key = "ab".repeat(32);
    let class_dir = dir.join("t").join("w1").join(&key);
    std::fs::create_dir_all(&class_dir).unwrap();
    std::fs::write(class_dir.join("sqlite.db"), b"data").unwrap();
    let (mut host, store) = purge_host(&dir);
    of_objstore::block_on_store(store.put(&format!("do/{key}/manifest"), b"m")).unwrap();
    let desired = snapshot_protocol::compute_desired::ComputeDesired {
        container_deletions: Vec::new(),
        schema_version: 1,
        cell_id: "cell".into(),
        revision: 1,
        tenants: vec![],
        deletions: vec![],
    };
    let asm: Arc<dyn TenantAssembler> = Arc::new(NullAssembler);
    let outcome = host.converge(&desired, &asm);
    assert!(outcome.removed.is_empty());
    assert!(class_dir.join("sqlite.db").exists());
    assert_eq!(store.len(), 1, "no tombstone → objects retained");
}

/// A worker-scope tombstone for a tenant with no live actor
/// destroys the worker dir AND queues the class prefix for
/// object-store deletion — drained inside the same converge.
#[test]
fn converge_worker_tombstone_purges_local_and_objects() {
    let dir = tmpdir("r53-worker");
    let key = "cd".repeat(32);
    let keep = "ef".repeat(32);
    // w1 is the deleted worker; w2 is a different worker of the
    // same tenant — a worker tombstone must never reach across.
    let wdir = dir.join("t").join("w1");
    std::fs::create_dir_all(wdir.join(&key)).unwrap();
    std::fs::create_dir_all(dir.join("t").join("w2").join(&keep)).unwrap();
    std::fs::write(wdir.join(&key).join("sqlite.db"), b"data").unwrap();
    // #446: the deleted worker's class wf tombstones go with it;
    // the sibling worker's stay.
    for k in [&key, &keep] {
        let wf_dir = dir.join("wf-del").join("t").join(k);
        std::fs::create_dir_all(&wf_dir).unwrap();
        std::fs::write(wf_dir.join(format!("{}.json", "c".repeat(64))), b"{}").unwrap();
    }
    let (mut host, store) = purge_host(&dir);
    host.deps.wf_tomb_dir = dir.join("wf-del");
    for k in [&key, &keep] {
        of_objstore::block_on_store(store.put(&format!("do/{k}/obj"), b"x")).unwrap();
    }
    let desired = snapshot_protocol::compute_desired::ComputeDesired {
        container_deletions: Vec::new(),
        schema_version: 1,
        cell_id: "cell".into(),
        revision: 1,
        tenants: vec![],
        deletions: vec![tombstone("t", Some("w1"), None)],
    };
    let asm: Arc<dyn TenantAssembler> = Arc::new(NullAssembler);
    host.converge(&desired, &asm);
    assert!(!wdir.exists(), "worker tombstone removes the worker dir");
    assert!(
        !dir.join("wf-del").join("t").join(&key).exists(),
        "deleted worker's class wf dir removed (#446)"
    );
    assert!(
        dir.join("wf-del").join("t").join(&keep).exists(),
        "sibling worker's class wf dir retained"
    );
    // The tombstoned class prefix is drained; the other worker's
    // (not-tombstoned) class is untouched.
    assert_eq!(store.len(), 1);
    assert!(dir.join("t").join("w2").join(&keep).exists());
    assert!(
        of_objstore::block_on_store(store.get(&format!("do/{keep}/obj")))
            .unwrap()
            .is_some()
    );
}

/// A signed tombstone is still untrusted input: a worker id of
/// `..` must not be joined into the tenant dir and delete it.
#[test]
fn worker_tombstone_with_path_component_worker_id_is_ignored() {
    let dir = tmpdir("r53-dotdot");
    let key = "cd".repeat(32);
    let root = dir.join("t");
    std::fs::create_dir_all(root.join("w1").join(&key)).unwrap();
    std::fs::write(root.join("w1").join(&key).join("sqlite.db"), b"data").unwrap();
    let (mut host, _store) = purge_host(&dir);
    let desired = snapshot_protocol::compute_desired::ComputeDesired {
        container_deletions: Vec::new(),
        schema_version: 1,
        cell_id: "cell".into(),
        revision: 1,
        tenants: vec![],
        deletions: vec![tombstone("t", Some(".."), None)],
    };
    let asm: Arc<dyn TenantAssembler> = Arc::new(NullAssembler);
    host.converge(&desired, &asm);
    assert!(
        root.exists(),
        "the tenant dir survives a `..` worker tombstone"
    );
    assert!(
        root.join("w1").join(&key).join("sqlite.db").exists(),
        "the worker data survives a `..` worker tombstone"
    );
}

/// Issue #400: a worker tombstone for an absent worker also
/// drops its log-hub state (ring + redaction), while sibling
/// workers of the same tenant keep theirs.
#[test]
fn converge_worker_tombstone_unregisters_worker_logs() {
    let dir = tmpdir("r53-worker-logs");
    let key = "cd".repeat(32);
    let wdir = dir.join("t").join("w1");
    std::fs::create_dir_all(wdir.join(&key)).unwrap();
    std::fs::create_dir_all(dir.join("t").join("w2")).unwrap();
    let (mut host, _store) = purge_host(&dir);
    let hub = crate::logs::LogHub::with_pepper(crate::logs::HubLimits::default(), "pep");
    hub.register_tenant(&["w1".into(), "w2".into()], &["s3cr3t-value".into()]);
    host.deps.log_hub = Some(hub.clone());
    let desired = snapshot_protocol::compute_desired::ComputeDesired {
        container_deletions: Vec::new(),
        schema_version: 1,
        cell_id: "cell".into(),
        revision: 1,
        tenants: vec![],
        deletions: vec![tombstone("t", Some("w1"), None)],
    };
    let asm: Arc<dyn TenantAssembler> = Arc::new(NullAssembler);
    host.converge(&desired, &asm);
    assert!(!wdir.exists(), "worker tombstone removes the worker dir");
    assert!(
        hub.tail("w1", None, 0, 10).is_none(),
        "w1 log state dropped"
    );
    assert!(hub.tail("w2", None, 0, 10).is_some(), "w2 untouched");
    let tok = of_config::log_token("pep", "w1");
    assert_eq!(
        hub.ingest("w1", &tok, br#"{"records":[{"message":"x"}]}"#),
        Err(crate::logs::IngestError::UnknownWorker)
    );
}

/// Issue #400: queued log cleanup survives until reap-flush,
/// and a tenant that reappears cancels cleanup only for the
/// workers it still declares.
#[test]
fn log_cleanup_pending_flush_and_cancel() {
    let hub = crate::logs::LogHub::with_pepper(crate::logs::HubLimits::default(), "pep");
    hub.register_tenant(&["w1".into(), "w2".into(), "w3".into()], &[]);
    let mut deps = SupervisorDeps::default();
    deps.log_hub = Some(hub.clone());
    let mut host = SupervisorHost::new(TenantRegistry::new(), deps, SupervisorParams::default());
    // Stop queues; nothing drops while the actor drains.
    host.queue_log_cleanup("t", &["w1".into(), "w2".into()]);
    host.queue_log_cleanup("t", &["w2".into(), "w3".into()]);
    assert!(hub.tail("w1", None, 0, 10).is_some());
    // Tenant reappears declaring w2 + w3 (w1 dropped): w2/w3
    // cancel, w1 stays queued.
    host.cancel_log_cleanup_for_present("t", &["w2".into(), "w3".into()]);
    assert_eq!(
        host.log_cleanup_pending.get("t").map(|v| v.len()),
        Some(1),
        "only the dropped worker stays queued"
    );
    // Reap flushes exactly the queued remainder.
    host.flush_log_cleanup("t");
    assert!(hub.tail("w1", None, 0, 10).is_none());
    assert!(hub.tail("w2", None, 0, 10).is_some());
    assert!(hub.tail("w3", None, 0, 10).is_some());
    assert!(host.log_cleanup_pending.is_empty());
    // Flushing again is a no-op.
    host.flush_log_cleanup("t");
    assert!(hub.tail("w2", None, 0, 10).is_some());
}

/// A class-scope tombstone removes exactly that class dir + prefix;
/// sibling classes and the worker shell stay.
#[test]
fn converge_class_tombstone_purges_only_that_class() {
    let dir = tmpdir("r53-class");
    let key = "12".repeat(32);
    let keep = "34".repeat(32);
    let wdir = dir.join("t").join("w1");
    std::fs::create_dir_all(wdir.join(&key)).unwrap();
    std::fs::create_dir_all(wdir.join(&keep)).unwrap();
    std::fs::write(wdir.join(&key).join("sqlite.db"), b"data").unwrap();
    // Lease + quarantine siblings naming the class are removed too,
    // including a rotated recovery-backup generation and a later
    // transfer-quarantine generation with its marker and sibling.
    std::fs::write(wdir.join(format!("{key}.lease-epoch")), b"1").unwrap();
    std::fs::create_dir_all(wdir.join(format!("{key}.replaced-bak.1-1700000000000"))).unwrap();
    // #446: the tombstoned class's wf dir goes with the class;
    // the sibling's stays.
    for k in [&key, &keep] {
        let wf_dir = dir.join("wf-del").join("t").join(k);
        std::fs::create_dir_all(&wf_dir).unwrap();
        std::fs::write(wf_dir.join(format!("{}.json", "c".repeat(64))), b"{}").unwrap();
    }
    let qgen = wdir.join(format!("{key}.xfer-quarantine.1"));
    std::fs::create_dir_all(&qgen).unwrap();
    std::fs::write(qgen.join("sqlite.db"), b"fenced").unwrap();
    std::fs::write(wdir.join(format!("{key}.xfer-quarantine.1.since")), b"1").unwrap();
    std::fs::write(
        wdir.join(format!("{key}.xfer-quarantine.1-sib-{key}.lease-epoch")),
        b"1",
    )
    .unwrap();
    let (mut host, store) = purge_host(&dir);
    host.deps.wf_tomb_dir = dir.join("wf-del");
    for k in [&key, &keep] {
        of_objstore::block_on_store(store.put(&format!("do/{k}/obj"), b"x")).unwrap();
    }
    let desired = snapshot_protocol::compute_desired::ComputeDesired {
        container_deletions: Vec::new(),
        schema_version: 1,
        cell_id: "cell".into(),
        revision: 1,
        tenants: vec![],
        deletions: vec![tombstone("t", Some("w1"), Some(&key))],
    };
    let asm: Arc<dyn TenantAssembler> = Arc::new(NullAssembler);
    host.converge(&desired, &asm);
    assert!(!wdir.join(&key).exists(), "class dir removed");
    assert!(!wdir.join(format!("{key}.lease-epoch")).exists());
    assert!(
        !wdir
            .join(format!("{key}.replaced-bak.1-1700000000000"))
            .exists(),
        "rotated recovery backup purges with its class"
    );
    assert!(
        !qgen.exists()
            && !wdir.join(format!("{key}.xfer-quarantine.1.since")).exists()
            && !wdir
                .join(format!("{key}.xfer-quarantine.1-sib-{key}.lease-epoch"))
                .exists(),
        "every transfer-quarantine generation purges with its class"
    );
    assert!(wdir.join(&keep).exists(), "sibling class retained");
    assert!(
        !dir.join("wf-del").join("t").join(&key).exists(),
        "tombstoned class wf dir removed (#446)"
    );
    assert!(
        dir.join("wf-del").join("t").join(&keep).exists(),
        "sibling class wf dir retained"
    );
    assert_eq!(store.len(), 1);
}

/// A tenant-scope tombstone for an absent tenant removes the
/// whole tenant dir + every class prefix it held.
#[test]
fn converge_tenant_tombstone_purges_whole_dir() {
    let dir = tmpdir("r53-tenant");
    let k1 = "aa".repeat(32);
    let k2 = "bb".repeat(32);
    std::fs::create_dir_all(dir.join("t").join("w1").join(&k1)).unwrap();
    std::fs::create_dir_all(dir.join("t").join("w2").join(&k2)).unwrap();
    // #446: the tenant's whole wf tombstone tree goes with it.
    let wf_dir = dir.join("wf-del").join("t").join(&k1);
    std::fs::create_dir_all(&wf_dir).unwrap();
    std::fs::write(wf_dir.join(format!("{}.json", "c".repeat(64))), b"{}").unwrap();
    let (mut host, store) = purge_host(&dir);
    host.deps.wf_tomb_dir = dir.join("wf-del");
    for k in [&k1, &k2] {
        of_objstore::block_on_store(store.put(&format!("do/{k}/obj"), b"x")).unwrap();
    }
    let desired = snapshot_protocol::compute_desired::ComputeDesired {
        container_deletions: Vec::new(),
        schema_version: 1,
        cell_id: "cell".into(),
        revision: 1,
        tenants: vec![],
        deletions: vec![tombstone("t", None, None)],
    };
    let asm: Arc<dyn TenantAssembler> = Arc::new(NullAssembler);
    host.converge(&desired, &asm);
    assert!(!dir.join("t").exists(), "tenant dir removed");
    assert!(
        !dir.join("wf-del").join("t").exists(),
        "tenant wf tombstone tree removed (#446)"
    );
    assert_eq!(store.len(), 0, "all class prefixes drained");
}

/// #446: when the sweep reaps a tombstoned class (or a whole
/// tombstoned worker), the class's workflow tombstone dir
/// `wf-del/<tenant>/<key>` is removed with it — otherwise the
/// unleased reclaim gate skips it forever. A retained class's
/// tombstone dir stays.
#[tokio::test]
async fn sweep_removes_wf_tombstones_with_tombstoned_class_and_worker() {
    let dir = tmpdir("446-sweep-wf");
    let tenant_dir = dir.join("do-t");
    let tomb_root = dir.join("wf-del");
    let keep_key = "56".repeat(32);
    let dead_key = "78".repeat(32);
    let gone_key = "9a".repeat(32);
    std::fs::create_dir_all(tenant_dir.join("w-live").join(&keep_key)).unwrap();
    std::fs::create_dir_all(tenant_dir.join("w-live").join(&dead_key)).unwrap();
    std::fs::create_dir_all(tenant_dir.join("w-gone").join(&gone_key)).unwrap();
    for k in [&keep_key, &dead_key, &gone_key] {
        let wf_dir = tomb_root.join("t").join(k);
        std::fs::create_dir_all(&wf_dir).unwrap();
        std::fs::write(wf_dir.join(format!("{}.json", "c".repeat(64))), b"{}").unwrap();
    }

    let mut deps = SupervisorDeps::default();
    deps.wf_tomb_dir = tomb_root.clone();
    let mut actor = test_actor(deps);
    let mut live = fake_live_gen(&dir, u64::MAX / 2).await;
    live.spec.worker_endpoints.insert(
        "w-live".to_string(),
        crate::endpoint::WorkerEndpoint::Tcp("127.0.0.1:1".parse().unwrap()),
    );
    live.spec.do_storage = Some(crate::spec::DoStorageSpec {
        tenant_dir: tenant_dir.clone(),
        worker_classes: std::collections::BTreeMap::from([(
            "w-live".to_string(),
            vec![keep_key.clone()],
        )]),
        transfer_sources: Default::default(),
    });
    actor.active = Some(live);
    actor.do_tenant_dir = Some(tenant_dir.clone());
    actor
        .do_deletions
        .entry("w-live".to_string())
        .or_default()
        .insert(dead_key.clone());
    actor
        .do_deletions
        .entry("w-gone".to_string())
        .or_default()
        .insert(String::new());

    actor.maybe_sweep_do_dirs();

    assert!(!tenant_dir.join("w-live").join(&dead_key).exists());
    assert!(!tenant_dir.join("w-gone").exists());
    assert!(
        !tomb_root.join("t").join(&dead_key).exists(),
        "tombstoned class wf dir removed with the class (#446)"
    );
    assert!(
        !tomb_root.join("t").join(&gone_key).exists(),
        "removed worker's class wf dir removed with the worker (#446)"
    );
    assert!(
        tomb_root.join("t").join(&keep_key).exists(),
        "retained class wf dir untouched"
    );
    assert!(tenant_dir.join("w-live").join(&keep_key).exists());
    let _ = std::fs::remove_dir_all(&dir);
}

/// Actor sweep: worker gone from the serving spec is retained
/// without a tombstone; with one, it is reaped. A dropped class on
/// a live worker follows the same rule at class scope.
#[tokio::test]
async fn sweep_requires_tombstone_for_removed_worker_and_class() {
    let dir = tmpdir("r53-sweep");
    let tenant_dir = dir.join("do-t");
    let key = "56".repeat(32);
    let stale_key = "78".repeat(32);
    // w-gone: whole removed worker; w-live keeps one class, drops
    // the other.
    std::fs::create_dir_all(tenant_dir.join("w-gone").join(&key)).unwrap();
    std::fs::create_dir_all(tenant_dir.join("w-live").join(&key)).unwrap();
    std::fs::create_dir_all(tenant_dir.join("w-live").join(&stale_key)).unwrap();

    let mut actor = test_actor(SupervisorDeps::default());
    let mut live = fake_live_gen(&dir, u64::MAX / 2).await;
    live.spec.worker_endpoints.insert(
        "w-live".to_string(),
        crate::endpoint::WorkerEndpoint::Tcp("127.0.0.1:1".parse().unwrap()),
    );
    live.spec.do_storage = Some(crate::spec::DoStorageSpec {
        tenant_dir: tenant_dir.clone(),
        worker_classes: std::collections::BTreeMap::from([(
            "w-live".to_string(),
            vec![key.clone()],
        )]),
        transfer_sources: Default::default(),
    });
    actor.active = Some(live);
    actor.do_tenant_dir = Some(tenant_dir.clone());

    // No tombstones: EVERYTHING is retained — this is the
    // eviction/exclusion/empty-desired failure mode.
    actor.maybe_sweep_do_dirs();
    assert!(tenant_dir.join("w-gone").join(&key).exists());
    assert!(tenant_dir.join("w-live").join(&stale_key).exists());

    // A class-scope tombstone hits only the named class — even
    // under a live worker; a worker-scope tombstone reaps the
    // removed worker.
    actor
        .do_deletions
        .entry("w-live".to_string())
        .or_default()
        .insert(stale_key.clone());
    actor.maybe_sweep_do_dirs();
    assert!(!tenant_dir.join("w-live").join(&stale_key).exists());
    assert!(tenant_dir.join("w-live").join(&key).exists());
    assert!(
        tenant_dir.join("w-gone").exists(),
        "still no worker tombstone"
    );

    actor
        .do_deletions
        .entry("w-gone".to_string())
        .or_default()
        .insert(String::new());
    actor.maybe_sweep_do_dirs();
    assert!(!tenant_dir.join("w-gone").exists());
}

/// Quarantine expiry must reclaim EVERY sibling `quarantine_src`
/// moved aside, including directory siblings: `<key>.replaced-bak`
/// is a swapped-out class dir, not a file. Before this guard the
/// sweep used `remove_file`, the directory survived, and the entry
/// then matched the "decided with the parent" skip forever.
#[tokio::test]
async fn quarantine_expiry_removes_directory_siblings() {
    let dir = tmpdir("q-expiry-sib-dir");
    let tenant_dir = dir.join("do-t");
    let key = "ab".repeat(32);
    let wdir = tenant_dir.join("w1");
    let class_dir = wdir.join(&key);
    std::fs::create_dir_all(&class_dir).unwrap();
    std::fs::write(class_dir.join("o1.sqlite"), b"live").unwrap();
    // A restore swapped this dir out and KEPT it for recovery — a
    // non-empty DIRECTORY sibling of the class.
    let bak = wdir.join(format!("{key}.replaced-bak"));
    std::fs::create_dir_all(&bak).unwrap();
    std::fs::write(bak.join("o1.sqlite"), b"damaged").unwrap();
    std::fs::write(wdir.join(format!("{key}.lease-epoch")), b"1").unwrap();

    crate::do_transfer::quarantine_src(&tenant_dir, "w1", &key).unwrap();
    let qname = format!("{key}{}", crate::do_transfer::QUARANTINE_SUFFIX);
    assert!(wdir.join(&qname).is_dir(), "class dir quarantined");
    assert!(
        wdir.join(format!("{qname}-sib-{key}.replaced-bak"))
            .is_dir(),
        "directory sibling follows the quarantine rename"
    );

    // #444: an earlier quarantine of the same key may already
    // exist; each generation must expire on its own marker.
    let qgen = format!("{qname}.1");
    let gen_dir = wdir.join(&qgen);
    std::fs::create_dir_all(&gen_dir).unwrap();
    std::fs::write(gen_dir.join("o1.sqlite"), b"older").unwrap();

    // Backdate the retention markers past the configured window.
    for name in [&qname, &qgen] {
        std::fs::write(
            wdir.join(format!(
                "{name}{}",
                crate::do_transfer::QUARANTINE_SINCE_SUFFIX
            )),
            (wall_now_ms() - 60_000).to_string(),
        )
        .unwrap();
    }

    let store: Arc<dyn of_objstore::ObjectStore> = Arc::new(of_objstore::MemoryStore::new());
    let plc = Arc::new(crate::do_placement_store::ManifestDoPlacement::new(
        store.clone(),
        "cell-test",
        60_000,
        30_000,
    ));
    let mut deps = snap_deps(&dir, store, plc);
    Arc::get_mut(deps.do_snap.as_mut().unwrap())
        .unwrap()
        .xfer_quarantine_ms = 1_000;
    let mut actor = test_actor(deps);
    let mut live = fake_live_gen(&dir, u64::MAX / 2).await;
    live.spec.worker_endpoints.insert(
        "w1".to_string(),
        crate::endpoint::WorkerEndpoint::Tcp("127.0.0.1:1".parse().unwrap()),
    );
    live.spec.do_storage = Some(crate::spec::DoStorageSpec {
        tenant_dir: tenant_dir.clone(),
        worker_classes: Default::default(),
        transfer_sources: Default::default(),
    });
    actor.active = Some(live);
    actor.do_tenant_dir = Some(tenant_dir.clone());

    actor.maybe_sweep_do_dirs();

    assert!(!wdir.join(&qname).exists(), "expired quarantine removed");
    assert!(!wdir.join(&qgen).exists(), "expired generation removed");
    let leftovers: Vec<String> = std::fs::read_dir(&wdir)
        .unwrap()
        .flatten()
        .filter_map(|e| e.file_name().to_str().map(str::to_owned))
        .filter(|n| n.contains("-sib-"))
        .collect();
    assert!(
        leftovers.is_empty(),
        "quarantine siblings left behind: {leftovers:?}"
    );
}

/// MIG-17c: `<uniqueKey>.wal-replay-pending` maps back to its
/// class via `lease_entry_class_key` — a DECLARED class's marker
/// is retained with the class (and never counts as a retained
/// stale entry), while a TOMBSTONED class's marker is swept with
/// it. Before the suffix joined `LEASE_FILE_SUFFIXES` the marker
/// was an unnamed foreign entry: retained classes inflated
/// `of_host_do_sweep_retained_total{kind="class"}` and removed
/// classes orphaned their markers.
#[tokio::test]
async fn sweep_maps_replay_pending_marker_to_its_class() {
    let dir = tmpdir("17c-sweep-marker");
    let tenant_dir = dir.join("do-t");
    let keep_key = "56".repeat(32);
    let dead_key = "78".repeat(32);
    let w = tenant_dir.join("w-live");
    std::fs::create_dir_all(w.join(&keep_key)).unwrap();
    std::fs::create_dir_all(w.join(&dead_key)).unwrap();
    // Markers sit as sibling FILES next to the class dirs.
    std::fs::write(w.join(format!("{keep_key}.wal-replay-pending")), b"{}").unwrap();
    std::fs::write(w.join(format!("{dead_key}.wal-replay-pending")), b"{}").unwrap();
    // The registry is global across parallel tests — measure
    // per-SWEEP deltas instead of one before/after pair: our
    // fixture contributes EXACTLY 1 (the dead class dir; its
    // marker never counts) and concurrent tests can only ADD, so
    // the first delta==1 observation is provably unpolluted.
    let retained_class = || -> f64 {
        crate::metrics::registry()
            .render()
            .lines()
            .filter(|l| l.starts_with("of_host_do_sweep_retained_total") && l.contains("class"))
            .map(|l| l.rsplit(' ').next().unwrap().parse::<f64>().unwrap())
            .sum()
    };

    let mut actor = test_actor(SupervisorDeps::default());
    let mut live = fake_live_gen(&dir, u64::MAX / 2).await;
    live.spec.worker_endpoints.insert(
        "w-live".to_string(),
        crate::endpoint::WorkerEndpoint::Tcp("127.0.0.1:1".parse().unwrap()),
    );
    live.spec.do_storage = Some(crate::spec::DoStorageSpec {
        tenant_dir: tenant_dir.clone(),
        worker_classes: std::collections::BTreeMap::from([(
            "w-live".to_string(),
            vec![keep_key.clone()],
        )]),
        transfer_sources: Default::default(),
    });
    actor.active = Some(live);
    actor.do_tenant_dir = Some(tenant_dir.clone());

    // No tombstone for the undeclared class: dir AND its marker
    // are retained — and the marker must NOT inflate the
    // retained-class metric (it isn't a class).
    let mut measured = false;
    for _ in 0..50 {
        let before = retained_class();
        actor.maybe_sweep_do_dirs();
        if retained_class() - before == 1.0 {
            measured = true;
            break;
        }
    }
    assert!(
        measured,
        "exactly the dead class dir counts as a retained class — its marker does not"
    );
    assert!(w.join(&dead_key).exists());
    assert!(
        w.join(format!("{dead_key}.wal-replay-pending")).exists(),
        "untombstoned marker is retained with its class"
    );
    // The declared class's marker is retained silently too.
    assert!(w.join(format!("{keep_key}.wal-replay-pending")).exists());

    // Tombstone the undeclared class: dir and marker sweep away
    // together.
    actor
        .do_deletions
        .entry("w-live".to_string())
        .or_default()
        .insert(dead_key.clone());
    actor.maybe_sweep_do_dirs();
    assert!(!w.join(&dead_key).exists());
    assert!(
        !w.join(format!("{dead_key}.wal-replay-pending")).exists(),
        "tombstoned class's marker sweeps with it"
    );
    assert!(w.join(&keep_key).exists());
    assert!(w.join(format!("{keep_key}.wal-replay-pending")).exists());
}

/// #418: the wal-replay staging dir (`<key>.wal-replay-tmp`, and
/// the legacy per-stem `<key>.wal-replay-{stem}-tmp` shape) is
/// class bookkeeping — retained with a declared class, swept with
/// a tombstoned one. Before the stage name joined the placement
/// name contract it was an unnamed foreign entry the sweep kept
/// forever.
#[tokio::test]
async fn sweep_removes_wal_replay_stage_dir_with_tombstoned_class() {
    let dir = tmpdir("418-sweep-wal-stage");
    let tenant_dir = dir.join("do-t");
    let keep_key = "34".repeat(32);
    let dead_key = "56".repeat(32);
    let w = tenant_dir.join("w-live");
    for key in [&keep_key, &dead_key] {
        std::fs::create_dir_all(w.join(key)).unwrap();
        for stage in [
            format!("{key}.wal-replay-tmp"),
            format!("{key}.wal-replay-obj1-tmp"),
        ] {
            std::fs::create_dir_all(w.join(&stage)).unwrap();
            std::fs::write(w.join(&stage).join("obj1.sqlite"), b"staged").unwrap();
        }
    }

    let mut actor = test_actor(SupervisorDeps::default());
    let mut live = fake_live_gen(&dir, u64::MAX / 2).await;
    live.spec.worker_endpoints.insert(
        "w-live".to_string(),
        crate::endpoint::WorkerEndpoint::Tcp("127.0.0.1:1".parse().unwrap()),
    );
    live.spec.do_storage = Some(crate::spec::DoStorageSpec {
        tenant_dir: tenant_dir.clone(),
        worker_classes: std::collections::BTreeMap::from([(
            "w-live".to_string(),
            vec![keep_key.clone()],
        )]),
        transfer_sources: Default::default(),
    });
    actor.active = Some(live);
    actor.do_tenant_dir = Some(tenant_dir.clone());

    // No tombstone for the undeclared class: its stage dirs are
    // retained WITH the class dir, as is the declared class's.
    actor.maybe_sweep_do_dirs();
    assert!(w.join(format!("{dead_key}.wal-replay-tmp")).exists());
    assert!(
        w.join(format!("{dead_key}.wal-replay-obj1-tmp")).exists(),
        "untombstoned legacy stage is retained with its class"
    );

    // Tombstone the undeclared class: class dir and both stage
    // shapes sweep away together; the declared class's stages stay.
    actor
        .do_deletions
        .entry("w-live".to_string())
        .or_default()
        .insert(dead_key.clone());
    actor.maybe_sweep_do_dirs();
    assert!(!w.join(&dead_key).exists());
    assert!(
        !w.join(format!("{dead_key}.wal-replay-tmp")).exists(),
        "tombstoned class's wal-replay stage dir sweeps with it"
    );
    assert!(
        !w.join(format!("{dead_key}.wal-replay-obj1-tmp")).exists(),
        "tombstoned class's legacy per-stem stage dir sweeps with it"
    );
    assert!(w.join(&keep_key).exists());
    assert!(w.join(format!("{keep_key}.wal-replay-tmp")).exists());
    assert!(w.join(format!("{keep_key}.wal-replay-obj1-tmp")).exists());
}

/// `on_deletions` merges the tombstone set AND queues the object
/// prefix into the durable ledger — the tombstone drives BOTH the
/// local sweep and the object-store purge.
#[test]
fn on_deletions_merges_and_queues_purge() {
    let dir = tmpdir("r53-ondel");
    let key = "9a".repeat(32);
    let store = Arc::new(of_objstore::MemoryStore::new());
    let plc = Arc::new(crate::do_placement_store::ManifestDoPlacement::new(
        store.clone(),
        "cell-test",
        60_000,
        30_000,
    ));
    let mut deps = SupervisorDeps::default();
    deps.placement = plc.clone();
    deps.purge = Some(Arc::new(crate::do_purge::DoPurge::open(
        &dir.join("ledger"),
        store.clone(),
        plc,
    )));
    std::fs::create_dir_all(dir.join("ledger")).unwrap();
    let mut actor = test_actor(deps);
    actor.on_deletions(vec![super::DoDeletion {
        worker_id: "w1".into(),
        class_key: Some(key.clone()),
        revision: 1,
    }]);
    assert!(actor
        .do_deletions
        .get("w1")
        .is_some_and(|s| s.contains(&key)));
    assert_eq!(actor.deps.purge.as_ref().unwrap().pending(), 1);
}

/// Issue #1373: a class key whose purge is already queued in the
/// durable ledger must be dropped when a new desired spec declares
/// that class again — the drain must not delete the re-created
/// class's objects under the shared `do/{class_key}/` prefix.
#[tokio::test]
async fn on_apply_cancels_pending_purge_for_redeclared_class() {
    let dir = tmpdir("1373-apply-cancel");
    let tenant_dir = dir.join("do-t");
    let key = "d7".repeat(32);
    let store = Arc::new(of_objstore::MemoryStore::new());
    let plc = Arc::new(crate::do_placement_store::ManifestDoPlacement::new(
        store.clone(),
        "cell-test",
        60_000,
        30_000,
    ));
    let purge = Arc::new(crate::do_purge::DoPurge::open(
        &dir.join("ledger"),
        store.clone(),
        plc.clone(),
    ));
    std::fs::create_dir_all(dir.join("ledger")).unwrap();
    of_objstore::block_on_store(store.put(&format!("do/{key}/snap"), b"new")).unwrap();
    purge.queue("t", "w", &key);
    assert_eq!(purge.pending(), 1);
    let mut deps = SupervisorDeps::default();
    deps.placement = plc;
    deps.purge = Some(purge.clone());
    let mut actor = test_actor(deps);
    actor.state = TenantState::Hibernated;
    let mut spec = test_spec(&dir);
    spec.config_digest = "redeclared".into();
    spec.do_storage = Some(crate::spec::DoStorageSpec {
        tenant_dir,
        worker_classes: std::collections::BTreeMap::from([("w".to_string(), vec![key.clone()])]),
        transfer_sources: Default::default(),
    });
    actor.on_apply(spec);
    assert_eq!(purge.pending(), 0, "declared class purge cancelled");
    let d = purge.drain(32, 100);
    assert_eq!(d.deleted, 0);
    assert_eq!(d.pending, 0);
    assert!(
        of_objstore::block_on_store(store.get(&format!("do/{key}/snap")))
            .unwrap()
            .is_some(),
        "re-created class objects must survive the drain"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Issue #1373 through `on_deletions`: a pending ledger entry for a
/// class declared by the re-created worker is cancelled even when a
/// replayed class tombstone arrives.
#[tokio::test]
async fn on_deletions_cancels_pending_purge_for_redeclared_class() {
    let dir = tmpdir("1373-ondel-cancel");
    let tenant_dir = dir.join("do-t");
    let key = "f7".repeat(32);
    let mut actor = recreated_worker_actor(&dir, &tenant_dir, &key).await;
    let purge = actor.deps.purge.as_ref().unwrap().clone();
    purge.queue("t", "w", &key);
    assert_eq!(purge.pending(), 1);
    actor.on_deletions(vec![super::DoDeletion {
        worker_id: "w".into(),
        class_key: Some(key.clone()),
        revision: 9,
    }]);
    assert_eq!(purge.pending(), 0, "declared class purge cancelled");
    let d = purge.drain(32, 100);
    assert_eq!(d.deleted, 0);
    assert_eq!(d.pending, 0);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Issue #1373 at host level: a ledger entry queued before the class
/// was declared again in desired is cancelled by `process_deletions`
/// before the converge drain, so its objects survive.
#[test]
fn process_deletions_cancels_pending_purge_for_redeclared_class() {
    let dir = tmpdir("1373-host-cancel");
    let key = "e7".repeat(32);
    let (mut host, store) = purge_host(&dir);
    let obj = format!("do/{key}/snap");
    of_objstore::block_on_store(store.put(&obj, b"new")).unwrap();
    host.deps.purge.as_ref().unwrap().queue("t", "w", &key);
    assert_eq!(host.deps.purge.as_ref().unwrap().pending(), 1);
    let mut worker = taint_worker("w", vec![], true);
    worker.durable_object_classes[0].unique_key = key.clone();
    let tenant = snapshot_protocol::compute_desired::TenantDesired {
        networks: Vec::new(),
        edge_security: None,
        standalone_containers: Vec::new(),
        tenant_id: "t".into(),
        workers: vec![worker],
        flagship_apps: vec![],
    };
    let desired = snapshot_protocol::compute_desired::ComputeDesired {
        container_deletions: Vec::new(),
        schema_version: 1,
        cell_id: "cell".into(),
        revision: 5,
        tenants: vec![tenant],
        deletions: vec![],
    };
    let seen: std::collections::HashSet<String> = ["t".to_string()].into_iter().collect();
    host.process_deletions(&desired, &seen);
    assert_eq!(
        host.deps.purge.as_ref().unwrap().pending(),
        0,
        "declared class purge cancelled before drain"
    );
    let d = host.deps.purge.as_ref().unwrap().drain(32, 100);
    assert_eq!(d.deleted, 0);
    assert_eq!(d.pending, 0);
    assert!(
        of_objstore::block_on_store(store.get(&obj))
            .unwrap()
            .is_some(),
        "re-created class objects must survive the drain"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Issue #415 fixture: an actor whose desired AND serving specs
/// both declare worker `w` with the single class `keep_key`
/// (the re-created worker), plus a purge ledger.
async fn recreated_worker_actor(dir: &Path, tenant_dir: &Path, keep_key: &str) -> Actor {
    let store = Arc::new(of_objstore::MemoryStore::new());
    let plc = Arc::new(crate::do_placement_store::ManifestDoPlacement::new(
        store.clone(),
        "cell-test",
        60_000,
        30_000,
    ));
    let mut deps = SupervisorDeps::default();
    deps.placement = plc.clone();
    deps.purge = Some(Arc::new(crate::do_purge::DoPurge::open(
        &dir.join("ledger"),
        store,
        plc,
    )));
    std::fs::create_dir_all(dir.join("ledger")).unwrap();
    let mut actor = test_actor(deps);
    let mut gen = fake_live_gen(dir, u64::MAX / 2).await;
    gen.spec.worker_endpoints.insert(
        "w".to_string(),
        crate::endpoint::WorkerEndpoint::Tcp("127.0.0.1:1".parse().unwrap()),
    );
    gen.spec.do_storage = Some(crate::spec::DoStorageSpec {
        tenant_dir: tenant_dir.to_path_buf(),
        worker_classes: std::collections::BTreeMap::from([(
            "w".to_string(),
            vec![keep_key.to_string()],
        )]),
        transfer_sources: Default::default(),
    });
    actor.desired_spec = Some(gen.spec.clone());
    actor.active = Some(gen);
    actor.do_tenant_dir = Some(tenant_dir.to_path_buf());
    actor
}

/// Issue #415: a stale whole-worker `(w, "")` tombstone arriving
/// after `w` was re-created (same `team:name`, class K2 in the
/// desired spec) must not queue a purge for K2 — and must not be
/// retained as a blanket licence. A class dir from the PREVIOUS
/// incarnation (not in the keep set) is still purged.
#[tokio::test]
async fn stale_whole_worker_tombstone_does_not_purge_recreated_class() {
    let dir = tmpdir("415-stale-whole");
    let tenant_dir = dir.join("do-t");
    let k2 = "c2".repeat(32);
    let k_old = "01".repeat(32);
    for k in [&k2, &k_old] {
        let class_dir = tenant_dir.join("w").join(k);
        std::fs::create_dir_all(&class_dir).unwrap();
        std::fs::write(class_dir.join("payload.bin"), b"live").unwrap();
    }
    let mut actor = recreated_worker_actor(&dir, &tenant_dir, &k2).await;
    actor.on_deletions(vec![super::DoDeletion {
        worker_id: "w".into(),
        class_key: None,
        revision: 1,
    }]);
    assert_eq!(
        actor.deps.purge.as_ref().unwrap().pending(),
        1,
        "only the previous incarnation's class is queued — never K2"
    );
    let recorded = actor.do_deletions.get("w").cloned().unwrap_or_default();
    assert!(!recorded.contains(""), "no blanket whole-worker licence");
    assert!(!recorded.contains(&k2), "K2 tombstone pruned as superseded");
    assert!(recorded.contains(&k_old));
    actor.maybe_sweep_do_dirs();
    assert!(
        tenant_dir.join("w").join(&k2).join("payload.bin").exists(),
        "K2 dir survives the sweep"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Issue #415 variant: dropping `w` from the spec later must not
/// let the earlier stale tombstone wipe the re-created worker's
/// dir — absence alone is never deletion authority.
#[tokio::test]
async fn stale_tombstone_alone_does_not_wipe_worker_after_spec_drop() {
    let dir = tmpdir("415-stale-drop");
    let tenant_dir = dir.join("do-t");
    let k2 = "c2".repeat(32);
    let class_dir = tenant_dir.join("w").join(&k2);
    std::fs::create_dir_all(&class_dir).unwrap();
    std::fs::write(class_dir.join("payload.bin"), b"live").unwrap();
    let mut actor = recreated_worker_actor(&dir, &tenant_dir, &k2).await;
    actor.on_deletions(vec![super::DoDeletion {
        worker_id: "w".into(),
        class_key: None,
        revision: 1,
    }]);
    actor.maybe_sweep_do_dirs();
    assert!(class_dir.join("payload.bin").exists());
    // w leaves the spec (eviction, not a new deletion).
    actor.active = Some(fake_live_gen(&dir, u64::MAX / 2).await);
    actor.desired_spec = Some(Box::new(test_spec(&dir)));
    actor.maybe_sweep_do_dirs();
    assert!(
        class_dir.join("payload.bin").exists(),
        "the earlier stale tombstone alone must not authorise the wipe"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Issue #415 at host level: `process_deletions` with no live
/// actor must skip the host purge for a worker/class that the
/// SAME snapshot declares (re-created worker) — and still skip a
/// re-sent stale tombstone after the worker drops out, while a
/// genuinely NEW tombstone (revision past the last observed
/// presence) purges exactly its scope.
#[test]
fn process_deletions_stale_tombstone_skips_recreated_worker() {
    let dir = tmpdir("415-host-stale");
    let k2 = "d4".repeat(32);
    let wdir = dir.join("t").join("w");
    let class_dir = wdir.join(&k2);
    std::fs::create_dir_all(&class_dir).unwrap();
    std::fs::write(class_dir.join("sqlite.db"), b"live").unwrap();
    let (mut host, store) = purge_host(&dir);
    of_objstore::block_on_store(store.put(&format!("do/{k2}/obj"), b"x")).unwrap();
    let mut worker = taint_worker("w", vec![], true);
    worker.durable_object_classes[0].unique_key = k2.clone();
    let tenant = snapshot_protocol::compute_desired::TenantDesired {
        networks: Vec::new(),
        edge_security: None,
        standalone_containers: Vec::new(),
        tenant_id: "t".into(),
        workers: vec![worker],
        flagship_apps: vec![],
    };
    let pending = |h: &SupervisorHost| h.deps.purge.as_ref().unwrap().pending();
    // Snapshot rev 5: w/K2 declared again; stale tombstone rev 1.
    let desired = snapshot_protocol::compute_desired::ComputeDesired {
        container_deletions: Vec::new(),
        schema_version: 1,
        cell_id: "cell".into(),
        revision: 5,
        tenants: vec![tenant],
        deletions: vec![tombstone("t", Some("w"), None)],
    };
    let seen: std::collections::HashSet<String> = ["t".to_string()].into_iter().collect();
    host.process_deletions(&desired, &seen);
    assert!(
        class_dir.join("sqlite.db").exists(),
        "re-created class kept"
    );
    assert_eq!(pending(&host), 0, "no purge queued for the live class");
    // Snapshot rev 6: w dropped (eviction); the SAME stale
    // tombstone (rev 1) is re-sent — still not authority.
    let dropped = snapshot_protocol::compute_desired::ComputeDesired {
        container_deletions: Vec::new(),
        schema_version: 1,
        cell_id: "cell".into(),
        revision: 6,
        tenants: vec![],
        deletions: vec![tombstone("t", Some("w"), None)],
    };
    let unseen: std::collections::HashSet<String> = std::collections::HashSet::new();
    host.process_deletions(&dropped, &unseen);
    assert!(class_dir.join("sqlite.db").exists(), "stale re-send kept");
    assert_eq!(pending(&host), 0);
    // A NEW class tombstone (rev 9, past the last presence at
    // rev 5) is genuine: exactly that class is purged.
    let genuine = snapshot_protocol::compute_desired::ComputeDesired {
        container_deletions: Vec::new(),
        schema_version: 1,
        cell_id: "cell".into(),
        revision: 9,
        tenants: vec![],
        deletions: vec![snapshot_protocol::compute_desired::DeletionDesired {
            tenant_id: "t".into(),
            worker_id: Some("w".into()),
            class_key: Some(k2.clone()),
            revision: 9,
        }],
    };
    host.process_deletions(&genuine, &unseen);
    assert!(!class_dir.exists(), "genuine tombstone purges the class");
    assert_eq!(pending(&host), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Issue #452 at host level: a workflow declared on `wdecl` with
/// `service_worker_id = wdef` stores under `wdef` (of-config
/// renders the Engine on the defining worker's localDisk), so a
/// stale class tombstone scoped to `(wdef, ukey)` while the same
/// snapshot still declares that workflow must be recognised as
/// superseded — the presence/keep sets are keyed by the defining
/// worker, not the declarer. A genuine new tombstone past the
/// last presence still purges exactly that defining scope.
#[test]
fn process_deletions_cross_worker_workflow_tombstone_skips_defining_class() {
    let dir = tmpdir("452-host-cross-wf");
    let ukey = "c9".repeat(32);
    let class_dir = dir.join("t").join("wdef").join(&ukey);
    std::fs::create_dir_all(&class_dir).unwrap();
    std::fs::write(class_dir.join("sqlite.db"), b"live").unwrap();
    let (mut host, store) = purge_host(&dir);
    of_objstore::block_on_store(store.put(&format!("do/{ukey}/obj"), b"x")).unwrap();
    let mut declarer = taint_worker("wdecl", vec![], false);
    declarer.workflows = vec![serde_json::from_value(serde_json::json!({
        "serviceWorkerId": "wdef",
        "name": "pipe",
        "binding": "PIPE",
        "className": "Pipe",
        "uniqueKey": ukey,
        "limitsSteps": 0
    }))
    .unwrap()];
    let defining = taint_worker("wdef", vec![], false);
    let tenant = snapshot_protocol::compute_desired::TenantDesired {
        networks: Vec::new(),
        edge_security: None,
        standalone_containers: Vec::new(),
        tenant_id: "t".into(),
        workers: vec![declarer, defining],
        flagship_apps: vec![],
    };
    let pending = |h: &SupervisorHost| h.deps.purge.as_ref().unwrap().pending();
    // Snapshot rev 5 declares the workflow (via wdecl, defining
    // on wdef); the (wdef, ukey) tombstone is stale at rev 1.
    let desired = snapshot_protocol::compute_desired::ComputeDesired {
        container_deletions: Vec::new(),
        schema_version: 1,
        cell_id: "cell".into(),
        revision: 5,
        tenants: vec![tenant],
        deletions: vec![tombstone("t", Some("wdef"), Some(&ukey))],
    };
    let seen: std::collections::HashSet<String> = ["t".to_string()].into_iter().collect();
    host.process_deletions(&desired, &seen);
    assert!(
        class_dir.join("sqlite.db").exists(),
        "stale cross-worker tombstone must not purge the defining worker's class"
    );
    assert_eq!(pending(&host), 0, "no purge queued for the live class");
    // A NEW class tombstone (rev 9, past presence at rev 5) is
    // genuine and purges exactly the defining scope.
    let genuine = snapshot_protocol::compute_desired::ComputeDesired {
        container_deletions: Vec::new(),
        schema_version: 1,
        cell_id: "cell".into(),
        revision: 9,
        tenants: vec![],
        deletions: vec![snapshot_protocol::compute_desired::DeletionDesired {
            tenant_id: "t".into(),
            worker_id: Some("wdef".into()),
            class_key: Some(ukey.clone()),
            revision: 9,
        }],
    };
    let unseen: std::collections::HashSet<String> = std::collections::HashSet::new();
    host.process_deletions(&genuine, &unseen);
    assert!(!class_dir.exists(), "genuine tombstone purges the class");
    assert_eq!(pending(&host), 1);
    let _ = std::fs::remove_dir_all(&dir);
}
