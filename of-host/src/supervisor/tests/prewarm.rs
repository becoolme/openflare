//! Prewarm hardening tests (MIG-13-r2).

use super::*;

// ---- MIG-13-r2: prewarm hardening ----

/// H1: `start_prewarm` materializes the twin compiler input via
/// the shared atomic writer — 0600 (the twin can carry
/// secret-bearing text), tmp-in-dir + rename — strips the marker,
/// and repoints every disk path at owned scratch dirs (chowned to
/// the tenant uid when the host is root; the launcher's
/// spawn-side ownership check is the hard fail otherwise).
#[tokio::test]
async fn start_prewarm_writes_live_config_secure() {
    let dir = tmpdir("prewarm-secure");
    let text = concat!(
        "using Workerd = import \"/workerd/workerd.capnp\";\n",
        "const config :Workerd.Config = (\n",
        "  services = [ (name = \"do-storage-w0\", disk = (path = \"/real/do/w0\", writable = true)) ],\n",
        "  sockets = [\n",
        "    (name = \"sock-w0\", address = \"unix:/x/sock-w0.sock\", http = (), service = \"worker-w0\"),\n",
        "    (name = \"of-wu\", address = \"unix:/x/of-wu.sock\", http = (), service = \"of-wu-probe\"),\n",
        "    (name = \"of-switch\", address = \"unix:/x/of-sw.sock\", http = (), service = \"of-wu-probe\"),\n",
        "  ],\n",
        ");\n",
    );
    let config_path = dir.join("config.capnp");
    std::fs::write(&config_path, text).unwrap();
    let mut spec = test_spec(&dir);
    spec.config_path = config_path;
    spec.binary = crate::prewarm::recording_compile_workerd(&dir);
    spec.do_storage = Some(crate::spec::DoStorageSpec {
        tenant_dir: dir.join("do"),
        worker_classes: Default::default(),
        transfer_sources: Default::default(),
    });
    spec.worker_endpoints.insert(
        "w-existing".to_string(),
        crate::endpoint::WorkerEndpoint::Unix(dir.join("existing.sock")),
    );
    spec.worker_endpoints.insert(
        "w-added".to_string(),
        crate::endpoint::WorkerEndpoint::Unix(dir.join("added.sock")),
    );
    let mut actor = test_actor(SupervisorDeps::default());
    let mut old = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
    old.spec.worker_endpoints.insert(
        "w-existing".to_string(),
        crate::endpoint::WorkerEndpoint::Unix(dir.join("old.sock")),
    );
    actor.active = Some(old);
    actor.start_prewarm(&spec, &spec).expect("prewarm starts");
    let ctx = actor.prewarm.take().expect("ctx parked");
    assert_eq!(
        ctx.cold_workers,
        BTreeSet::from(["w-added".to_string()]),
        "prewarm judges cold workers before the old generation drains"
    );
    assert!(ctx.task.is_some(), "spawn task dispatched");
    drop(ctx.task);
    let live = dir.join("config.live.capnp");
    let meta = std::fs::metadata(&live).unwrap();
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    let twin = std::fs::read_to_string(&live).unwrap();
    assert!(!twin.contains("of-switch"), "marker stripped: {twin}");
    let scratch = dir.join("prewarm-disks").canonicalize().unwrap();
    assert!(scratch.join("disk-0").is_dir(), "scratch disk created");
    assert!(twin.contains(&scratch.join("disk-0").to_string_lossy().to_string()));
    assert!(!twin.contains("/real/do"), "no live path leaked: {twin}");
    assert!(!std::path::Path::new("/real/do").exists());

    let ev = tokio::time::timeout(Duration::from_secs(5), actor.ev_rx.recv())
        .await
        .expect("prewarm launch verdict timed out")
        .expect("event channel open");
    assert!(matches!(ev, Ev::PrewarmDone { .. }), "prewarm verdict");
    let argv = std::fs::read_to_string(dir.join("serve-argv")).unwrap();
    let files = crate::prewarm::PrewarmFiles::new(&dir);
    let serve = format!("serve\n{}", files.live_binary.display());
    assert!(argv.contains(&serve), "{argv}");
    assert!(argv.contains("--watch"), "{argv}");
    assert!(argv.contains("--binary"), "{argv}");
    assert!(argv.contains(&files.env_file_arg()), "{argv}");
    assert!(files.live_binary.metadata().unwrap().len() > 0);
    assert!(files.final_binary.metadata().unwrap().len() > 0);
}

/// H0: a DO spec whose render carries no `of-switch` marker
/// cannot prove reload completion — `start_prewarm` refuses and
/// the serialized path owns the switch (never a false success).
#[tokio::test]
async fn prewarm_refused_without_marker() {
    let dir = tmpdir("prewarm-nomarker");
    let text = concat!(
        "const config :Workerd.Config = (\n",
        "  services = [ (name = \"do-storage-w0\", disk = (path = \"/real/do/w0\", writable = true)) ],\n",
        "  sockets = [\n",
        "    (name = \"sock-w0\", address = \"unix:/x/sock-w0.sock\", http = (), service = \"worker-w0\"),\n",
        "  ],\n",
        ");\n",
    );
    let config_path = dir.join("config.capnp");
    std::fs::write(&config_path, text).unwrap();
    let mut spec = test_spec(&dir);
    spec.config_path = config_path;
    spec.do_storage = Some(crate::spec::DoStorageSpec {
        tenant_dir: dir.join("do"),
        worker_classes: Default::default(),
        transfer_sources: Default::default(),
    });
    let mut actor = test_actor(SupervisorDeps::default());
    let err = actor.start_prewarm(&spec, &spec);
    assert!(err.is_err(), "no marker -> no prewarm");
    assert!(actor.prewarm.is_none());
}

/// M1: a prewarm failure lands on the SAME handler as a classic
/// launch failure — attribution, active=None circuit accounting
/// and the bounded retry are the shared semantics the bespoke
/// branch skipped.
#[tokio::test]
async fn prewarm_failure_routes_through_launch_failed() {
    let dir = tmpdir("prewarm-m1");
    let mut actor = test_actor(SupervisorDeps::default());
    actor.runtime.test_set_state(TenantState::Ready);
    actor.prewarm = Some(prewarm_ctx(&dir, 7, None));
    actor.on_ev(Ev::PrewarmDone {
        seq: 7,
        result: Err(SpawnFailure {
            reason: "ready-timeout",
            detail: Some("worker-w0 blew up".into()),
        }),
    });
    assert!(actor.prewarm.is_none(), "ctx consumed");
    assert!(!actor.runtime.serving(), "no live gen -> not serving");
    assert!(actor.runtime.last_error().is_some());
    assert!(actor.retry_at.is_some(), "bounded retry armed");
    assert_eq!(actor.runtime.stats.launch_fails.load(Ordering::Relaxed), 1);
}

/// Compiler failure falls back without a switch failure, and the
/// fallback's own generation dir survives the episode scrub.
#[tokio::test]
async fn prewarm_compile_failure_falls_back_serialized() {
    let dir = tmpdir("prewarm-compile-fallback");
    std::fs::write(dir.join("config.capnp"), "final").unwrap();
    std::fs::write(dir.join("config.live.capnp"), "twin").unwrap();
    let mut actor = test_actor(SupervisorDeps::default());
    actor.prewarm = Some(prewarm_ctx(&dir, 8, None));
    actor.on_ev(Ev::PrewarmDone {
        seq: 8,
        result: Err(SpawnFailure {
            reason: "prewarm-compile",
            detail: None,
        }),
    });
    assert!(actor.prewarm_burned);
    assert!(actor.pending.is_some(), "serialized fallback launched");
    assert!(actor.runtime.stats.launch_fails.load(Ordering::Relaxed) == 0);
    assert!(dir.join("config.capnp").exists(), "fallback dir survives");
    assert!(!dir.join("config.live.capnp").exists(), "episode scrubbed");
    if let Some(p) = actor.pending.take() {
        p.task.abort();
    }
}

/// M3: a prewarm SPAWN in flight is a launch attempt — a stray
/// `start_pending_launch` (retry tick, monitor restart) must not
/// stack a third workerd on (old gen + warm spawn).
#[tokio::test]
async fn prewarm_in_flight_blocks_extra_launch() {
    let dir = tmpdir("prewarm-m3-guard");
    let mut actor = test_actor(SupervisorDeps::default());
    actor.runtime.test_set_state(TenantState::Ready);
    let mut ctx = prewarm_ctx(&dir, 3, None);
    ctx.task = Some(tokio::spawn(std::future::pending::<()>()));
    actor.prewarm = Some(ctx);
    actor.start_pending_launch(false);
    assert!(actor.pending.is_none() && actor.preflight.is_none());
}

/// M3: the armed warm generation is consumed BEFORE retry
/// reassembly — a reassembled spec would allocate a fresh gen-<n>
/// dir the already-running process never uses (the leak).
#[tokio::test]
async fn warm_consumed_before_retry_reassembly() {
    let dir = tmpdir("prewarm-m3-order");
    let calls = Arc::new(AtomicUsize::new(0));
    struct CountAsm(Arc<AtomicUsize>);
    impl TenantAssembler for CountAsm {
        fn assemble(
            &self,
            _t: &snapshot_protocol::compute_desired::TenantDesired,
            _r: u64,
            _g: u64,
        ) -> Result<TenantLaunchSpec, crate::assemble::AssembleError> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Err(crate::assemble::AssembleError::Io(std::io::Error::new(
                std::io::ErrorKind::Other,
                "must not assemble",
            )))
        }
        fn params_fingerprint(&self) -> Result<String, crate::assemble::AssembleError> {
            Ok("fp".into())
        }
    }
    let mut actor = test_actor(SupervisorDeps {
        assembler: Some(Arc::new(CountAsm(calls.clone()))),
        ..Default::default()
    });
    actor.attempted_once = true;
    actor.runtime.test_set_state(TenantState::Ready);
    let warm = fake_warm_gen(&dir, false).await;
    let mut ctx = prewarm_ctx(&dir, 1, Some(warm));
    ctx.cold_workers = BTreeSet::from(["w-added".to_string()]);
    actor.prewarm = Some(ctx);
    let mut desired = test_spec(&dir);
    desired.do_storage = Some(crate::spec::DoStorageSpec {
        tenant_dir: dir.join("do"),
        worker_classes: Default::default(),
        transfer_sources: Default::default(),
    });
    desired.relaunch = Some(crate::spec::RelaunchCtx {
        tenant: snapshot_protocol::compute_desired::TenantDesired {
            networks: Vec::new(),
            edge_security: None,
            standalone_containers: Vec::new(),
            tenant_id: "t".into(),
            workers: vec![taint_worker("w0", vec![], true)],
            flagship_apps: vec![],
        },
        revision: 9,
    });
    actor.desired_spec = Some(Box::new(desired.clone()));
    actor.launch_after_preflight(Box::new(desired.clone()), &desired);
    assert_eq!(
        calls.load(Ordering::Relaxed),
        0,
        "no reassembly (no fresh gen dir) while a warm gen exists"
    );
    assert!(actor.pending.is_some(), "swap consume registered");
    assert_eq!(
        actor.pending.as_ref().map(|p| &p.cold_workers),
        Some(&BTreeSet::from(["w-added".to_string()])),
        "the warm generation's launch-time cold verdict rides the swap"
    );
    if let Some(p) = actor.pending.take() {
        p.task.abort();
    }
}

/// H2: the parked warm gen is death-polled on ticks — a dead warm
/// process loses its early-flip routes in the same tick and the
/// failure lands on the shared launch-failure path.
#[tokio::test]
async fn warm_death_clears_early_routes() {
    let dir = tmpdir("warm-dead");
    let mut actor = test_actor(SupervisorDeps::default());
    actor.runtime.test_set_state(TenantState::Ready);
    // Gate-window state: active taken, early maps published.
    actor.runtime.switch_gate.begin();
    actor.runtime.routing.store(Arc::new(BTreeMap::from([(
        "w0".to_string(),
        Arc::new(EndpointSlot {
            endpoint: WorkerEndpoint::Unix(PathBuf::from("/nonexistent/w0.sock")),
            regular_in_flight: AtomicUsize::new(0),
            upgraded_in_flight: AtomicUsize::new(0),
            upgraded_close: Arc::new(UpgradedCloseSignal::new()),
            closed: AtomicBool::new(false),
            drain_notify: actor.runtime.drain_notify.clone(),
        }),
    )])));
    let warm = fake_warm_gen(&dir, false).await;
    signal_process_group(warm.gen.pid, libc::SIGKILL);
    tokio::time::sleep(Duration::from_millis(60)).await;
    actor.prewarm = Some(prewarm_ctx(&dir, 5, Some(warm)));
    actor.on_tick();
    assert!(actor.prewarm.is_none(), "dead warm gen dropped");
    assert!(
        actor.runtime.routing.load().is_empty(),
        "early routes cleared"
    );
    assert!(!actor.runtime.serving());
    assert!(actor.retry_at.is_some(), "fail-closed retry armed");
    assert_eq!(actor.runtime.stats.launch_fails.load(Ordering::Relaxed), 1);
}

/// L2: a warm generation parked past `prewarm_ttl` is killed and
/// the same desired falls back to the serialized switch —
/// `outcome="expired"` is counted and no second warm is spawned.
#[tokio::test]
async fn prewarm_expiry_kills_warm_and_falls_back() {
    let dir = tmpdir("prewarm-expire");
    let mut actor = test_actor(SupervisorDeps::default());
    actor.runtime.test_set_state(TenantState::Ready);
    let warm = fake_warm_gen(&dir, false).await;
    let mut ctx = prewarm_ctx(&dir, 9, Some(warm));
    ctx.expires_at = Instant::now() - Duration::from_millis(1);
    actor.prewarm = Some(ctx);
    actor.on_tick();
    assert!(actor.prewarm.is_none());
    assert!(actor.prewarm_burned, "same desired cannot re-prewarm");
    assert!(actor.retry_at.is_some(), "serialized retry armed");
}

/// L2: an in-flight prewarm spawn past TTL aborts identically —
/// the cap binds the whole episode, not just the parked window.
#[tokio::test]
async fn prewarm_expiry_aborts_in_flight_spawn() {
    let dir = tmpdir("prewarm-expire2");
    let mut actor = test_actor(SupervisorDeps::default());
    let mut ctx = prewarm_ctx(&dir, 11, None);
    ctx.task = Some(tokio::spawn(std::future::pending::<()>()));
    ctx.expires_at = Instant::now() - Duration::from_millis(1);
    actor.prewarm = Some(ctx);
    actor.on_tick();
    assert!(actor.prewarm.is_none());
    assert!(actor.prewarm_burned);
    assert!(actor.retry_at.is_some());
}

/// M2+H1+L1: the swap drains pending waitUntil work only up to
/// the do-switch bound (counting the cut), activates the compiled
/// final artifact (0600), waits the marker, and
/// re-probes before handing back a LIVE process.
#[tokio::test]
async fn swap_finalize_drains_then_swaps() {
    let dir = tmpdir("swap-final");
    let files = crate::prewarm::compiled_swap_files_for_test(&dir, "FINAL");
    // Probe endpoint that always reports pending work — the drain
    // must bound at wu_grace and count the truncation. TCP stub:
    // the sandbox forbids unix binds and the probe path is
    // address-family agnostic.
    let wu_addr = wu_tcp_stub("{\"pending\":3,\"failed\":0}").await;
    let mut warm = fake_warm_gen(&dir, true).await;
    warm.gen.spec.waituntil_endpoint = Some(WorkerEndpoint::Tcp(wu_addr));
    let (mut a, b) = tokio::net::UnixStream::pair().unwrap();
    warm.gen.control = b;
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(120)).await;
        use tokio::io::AsyncWriteExt;
        let _ = a
            .write_all(b"{\"event\":\"listen\",\"socket\":\"of-switch\",\"address\":\"unix:/x\"}\n")
            .await;
    });
    let gen = swap_finalize(
        warm,
        files.clone(),
        vec![],
        Duration::from_secs(5),
        Duration::from_millis(80),
        Duration::from_millis(120),
        Duration::from_millis(150),
        "t".into(),
    )
    .await
    .expect("swap completes");
    let live = std::fs::read_to_string(&files.live_binary).unwrap();
    assert_eq!(live, "FINAL");
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(&files.live_binary)
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    let mut gen = gen;
    let _ = terminate_child(&mut gen.child.inner, gen.pid, Duration::from_millis(100)).await;
}

/// H2-r2: `!swap_needed` installs only after a re-probe — an
/// already-dead warm process fails closed instead of installing.
#[tokio::test]
async fn swap_finalize_no_swap_fails_closed_on_dead_warm() {
    let dir = tmpdir("swap-dead");
    let mut warm = fake_warm_gen(&dir, false).await;
    warm.gen
        .endpoints
        .insert("w0".into(), WorkerEndpoint::Unix(dir.join("nope.sock")));
    signal_process_group(warm.gen.pid, libc::SIGKILL);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let res = swap_finalize(
        warm,
        crate::prewarm::PrewarmFiles::new(&dir),
        vec![],
        Duration::from_secs(1),
        Duration::from_millis(60),
        Duration::from_millis(100),
        Duration::from_millis(50),
        "t".into(),
    )
    .await;
    assert!(res.is_err(), "dead warm process must not install");
}
