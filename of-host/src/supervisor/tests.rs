//! Supervisor unit tests: shared fixtures and helpers; the tests live in
//! the per-area child modules below.

use super::*;

mod abandon;
mod clean_exit_carry;
mod cold_start;
mod damaged_snapshot;
mod departing_final;
mod do_degrade;
mod do_liveness;
mod do_usage;
mod early_flip_taint;
mod launch_admission_401;
mod lease_carry;
mod lease_fence;
mod never_stuck;
mod pre_deploy;
mod preflight;
mod prewarm;
mod reaper;
mod runaway;
mod standby;
mod swap_preclear;
mod switch_hold_1268;
mod switch_undeploy;
mod switch_window;
mod tombstone_purge;
mod tombstone_reclaim;
mod wait_until;
use crate::do_placement::{DoPlacement, PlacementEpoch, PlacementError};
use of_objstore::ObjectStore as _;

mod write_executable {
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../test-support/write_executable.rs"
    ));
}
use write_executable::write_executable_script;
mod memory_restart;

fn tmpdir(tag: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "of-host-sup-{}-{tag}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// `renew` always answers the injected verdict — `Fenced` is a
/// terminal verdict (epoch/holder provably moved on), `Store` is
/// transient unreachability.
struct StubPlacement(PlacementError);
impl DoPlacement for StubPlacement {
    fn authoritative(&self) -> bool {
        true
    }
    // renew_due = expiry - 120s < kill_due = expiry - 60s — with
    // expiry = now+120s the lease is DUE NOW but the kill boundary
    // is still a minute out: exactly the window where the old code
    // kept a fenced writer alive.
    fn renew_margin_ms(&self) -> u64 {
        120_000
    }
    fn kill_margin_ms(&self) -> u64 {
        60_000
    }
    fn acquire(
        &self,
        _s: &crate::do_placement::PlacementScope,
    ) -> Result<crate::do_placement::PlacementLease, PlacementError> {
        Ok(crate::do_placement::PlacementLease {
            epoch: PlacementEpoch(1),
            expires_at_ms: wall_now_ms() + 120_000,
        })
    }
    fn renew(
        &self,
        _s: &crate::do_placement::PlacementScope,
        _e: PlacementEpoch,
    ) -> Result<u64, PlacementError> {
        Err(match &self.0 {
            PlacementError::Fenced { current, until_ms } => PlacementError::Fenced {
                current: *current,
                until_ms: *until_ms,
            },
            PlacementError::Reserved { until_ms } => PlacementError::Reserved {
                until_ms: *until_ms,
            },
            PlacementError::Precondition(s) => PlacementError::Precondition(s.clone()),
            PlacementError::Store(_) => PlacementError::Store(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                "store down",
            )),
        })
    }
    fn fence(
        &self,
        _s: &crate::do_placement::PlacementScope,
        _e: PlacementEpoch,
    ) -> Result<(), PlacementError> {
        Ok(())
    }
}

fn lease_scope(dir: &Path) -> crate::do_placement::PlacementScope {
    crate::do_placement::PlacementScope {
        tenant: "t".into(),
        worker: "w".into(),
        class_key: "a".repeat(64),
        class_dir: dir.to_path_buf(),
    }
}

fn test_spec(dir: &Path) -> TenantLaunchSpec {
    TenantLaunchSpec {
        tenant_id: "t".into(),
        binary: PathBuf::from("/nonexistent"),
        config_path: dir.join("config.capnp"),
        config_digest: "d".into(),
        work_dir: dir.to_path_buf(),
        external_addrs: vec![],
        env: Default::default(),
        base_env: Default::default(),
        images_endpoints: Default::default(),
        worker_endpoints: Default::default(),
        qconsumer_endpoints: Default::default(),
        wfops_endpoints: Default::default(),
        cron_endpoints: Default::default(),
        wfop_tokens: Default::default(),
        limits: crate::spec::ResourceLimits::default(),
        heartbeat_endpoint: None,
        waituntil_endpoint: None,
        extra_args: vec![],
        generation: 1,
        isolation: None,
        relaunch: None,
        do_storage: None,
    }
}

fn test_actor(deps: SupervisorDeps) -> Actor {
    let params = SupervisorParams::default();
    let (cmd_tx, cmd_rx) = mpsc::channel(8);
    let (ev_tx, ev_rx) = mpsc::channel(32);
    drop(cmd_tx);
    let dir = tmpdir("actor");
    Actor {
        tenant_id: "t".into(),
        runtime: TenantRuntime::new("t"),
        cmd_rx,
        ev_tx,
        ev_rx,
        deps,
        ready_timeout: params.ready_timeout,
        probe_timeout: params.probe_timeout,
        kill_grace: params.kill_grace,
        fail_threshold: params.fail_threshold,
        circuit_cooldown: params.circuit_cooldown,
        drain_timeout: params.drain_timeout,
        monitor_interval: params.monitor_interval,
        backoff: RestartBackoff::new(params.backoff.0, params.backoff.1),
        window: FailureWindow::new(params.fail_window, params.fail_threshold),
        state: TenantState::Ready,
        desired_spec: Some(Box::new(test_spec(&dir))),
        active: None,
        draining: Vec::new(),
        pending: None,
        dying_pending: Vec::new(),
        launch_deferred: false,
        seq: 0,
        cooldown_until: None,
        half_open: false,
        retry_at: None,
        next_monitor: Instant::now(),
        seg_dir: None,
        attempted_once: false,
        switch_fail_streak: 0,
        latched_digest: None,
        attributed: std::collections::BTreeSet::new(),
        excluded: std::collections::BTreeSet::new(),
        degraded_do: std::collections::BTreeSet::new(),
        max_switch_failures: params.max_switch_failures,
        runaway: None,
        runaway_kill: None,
        probe_in_flight: None,
        probe_seq: 0,
        wait_until_grace: params.wait_until_grace,
        do_switch_wait_until_grace: params.do_switch_wait_until_grace,
        switch_hold_budget: params.switch_hold_budget,
        switch_hold_hard_budget: params.switch_hold_hard_budget,
        wu_probe_seq: 0,
        do_usage_poll_interval: params.do_usage_poll_interval,
        next_do_usage_poll: Instant::now(),
        do_usage_seq: 0,
        do_usage_poll_in_flight: None,
        runaway_window: FailureWindow::new(params.fail_window, params.fail_threshold),
        runaway_breaker_pending: false,
        do_wait_since: None,
        do_switch_exit_at: None,
        preflight_timeout: params.preflight_timeout,
        preflight_ok_digest: None,
        preflight: None,
        pre_deploy: None,
        pre_deploy_seq: 0,
        pre_deploy_done: None,
        prewarm: None,
        prewarm_ttl: params.prewarm_ttl,
        do_standby: params.do_standby,
        prewarm_burned: false,
        spent_dir: None,
        burst_gen: None,
        preflight_seq: 0,
        do_tenant_dir: None,
        undeploy: false,
        pending_do_leases: Vec::new(),
        do_lease_wake: None,
        do_liveness: params.do_liveness.map(|l| l.max_stall),
        live_probe: None,
        live_seq: 0,
        live_ok: None,
        live_no_signal_warned: false,
        do_class_keys: Default::default(),
        do_deletions: Default::default(),
        do_presence_rev: Default::default(),
        departing_snap_pending: Default::default(),
        held_departing: Vec::new(),
        carried_leases: Vec::new(),
        carried_lost: Default::default(),
        carried_clean: Default::default(),
        degrade_probe: Default::default(),
        degrade_probe_deferred_launch: false,
        degrade_fallback: None,
        probed: Vec::new(),
        probed_integrity: Default::default(),
        do_pipeline: params.do_pipeline,
        do_snap_due: Default::default(),
        do_snap_ok_at: Default::default(),
        do_snap_damaged: Default::default(),
        do_snap_in_flight: None,
        do_snap_seq: 0,
        departing_snap_in_flight: None,
        departing_snap_seq: 0,
        cache_listener: None,
        ae_listener: None,
        fenced_log: (None, Duration::from_secs(5)),
        s2z: None,
        launch_coordinator: params.launch_coordinator.clone(),
        launch_permit: None,
        launch_waiting: false,
        prepared_launch: None,
        launch_notify: Arc::new(Notify::new()),
        ready_since: Instant::now(),
        hib_next_eval: Instant::now(),
        hib_backoff: Default::default(),
        hib: None,
        wake_run: None,
        hib_probe_seq: 0,
        auto_state: params
            .scale_to_zero
            .as_ref()
            .and_then(|s| s.auto)
            .map(crate::hibernate::AutoState::new),
        sleep_until: None,
    }
}

async fn fake_live_gen(dir: &Path, lease_expiry_ms: u64) -> LiveGen {
    let (_a, b) = tokio::net::UnixStream::pair().unwrap();
    LiveGen {
        id: 1,
        pid: std::process::id(),
        spec: Box::new(test_spec(dir)),
        slots: Arc::new(BTreeMap::new()),
        qconsumer_slots: Arc::new(BTreeMap::new()),
        wfops_slots: Arc::new(BTreeMap::new()),
        cron_slots: Arc::new(BTreeMap::new()),
        watcher: tokio::spawn(std::future::pending::<()>()),
        _control: b,
        work_dir: dir.to_path_buf(),
        leases: vec![DoLeaseEntry {
            scope: lease_scope(dir),
            epoch: PlacementEpoch(1),
            expires_at_ms: lease_expiry_ms,
        }],
        do_usage: Default::default(),
    }
}

/// A pid whose process GROUP provably does not exist (macOS/Linux
/// pids stay far below 4e9) — `kill(-pgid)` returns ESRCH, so the
/// kill path is exercised without signalling anything real.
const DEAD_PID: u32 = 4_000_000_000;

/// A spec carrying DO storage → the serialized switch branch.
fn do_spec(dir: &Path) -> TenantLaunchSpec {
    let mut spec = test_spec(dir);
    spec.do_storage = Some(crate::spec::DoStorageSpec {
        tenant_dir: dir.join("do-t"),
        worker_classes: Default::default(),
        transfer_sources: Default::default(),
    });
    spec
}

/// Launch-path ordering: acquire → (restore pass) → wal.start →
/// RECLAIM → spawn. `start_pending_launch` is driven on a real
/// Actor with a DO spec; the binary is `/nonexistent`, so spawn
/// fails AFTER the assertions' window — the filesystem state is
/// the evidence.
fn launch_actor(
    placement: Arc<dyn DoPlacement>,
    dir: &Path,
    tenant_dir: &Path,
    tomb_dir: &Path,
    leased_ck: &str,
) -> (Actor, Arc<crate::do_wal::DoWalReplicator>) {
    let store: Arc<dyn of_objstore::ObjectStore> = Arc::new(of_objstore::MemoryStore::new());
    let wal = Arc::new(crate::do_wal::DoWalReplicator::new(
        crate::do_wal::WalCfg {
            enabled: true,
            tick_ms: 0,
            max_dbs: 8,
            max_pending_bytes: 1 << 20,
            max_segment_bytes: 1 << 20,
            upload_attempts: 1,
            tick_upload_budget_ms: 500,
            idle_stop_ms: u64::MAX,
            flush_max_ms: 1_000,
            gc_max_per_tick: 64,
            replay_max_bytes: 1 << 30,
            rebaseline_chain_bytes: 1 << 29,
            baseline_backoff_max_ms: 300_000,
        },
        store.clone(),
        dir.join("wal-tmp"),
        Arc::new(|| 0),
    ));
    let deps = SupervisorDeps {
        placement,
        wf_tomb_dir: tomb_dir.to_path_buf(),
        do_snap: Some(Arc::new(DoSnapCtx {
            store,
            placement: Arc::new(crate::do_placement_store::ManifestDoPlacement::new(
                Arc::new(of_objstore::MemoryStore::new()),
                "cell-test",
                60_000,
                30_000,
            )),
            tmp_root: dir.join("snap-tmp"),
            interval_ms: 60_000,
            jitter_ms: 0,
            departing_max_ms: 60_000,
            xfer_quarantine_ms: 3_600_000,
            departing_retry_base_ms: 1_000,
            departing_retry_cap_ms: 60_000,
            pre_deploy_timeout_ms: 60_000,
            pre_deploy_strict: false,
            pre_deploy_keep: 3,
            pre_deploy_retention_ms: 24 * 3600 * 1000,
            pre_deploy_reuse_ms: 60_000,
            pre_deploy_free_floor_bytes: 0,
            wal: Some(wal.clone()),
        })),
        ..Default::default()
    };
    let mut actor = test_actor(deps);
    let mut spec = *actor.desired_spec.take().unwrap();
    spec.do_storage = Some(crate::spec::DoStorageSpec {
        tenant_dir: tenant_dir.to_path_buf(),
        worker_classes: [("w".to_string(), vec![leased_ck.to_string()])]
            .into_iter()
            .collect(),
        transfer_sources: Default::default(),
    });
    // Skip the `workerd test` subprocess — the digest is marked
    // proven so the launch reaches the DO block deterministically.
    actor.preflight_ok_digest = Some(spec.config_digest.clone());
    actor.desired_spec = Some(Box::new(spec));
    (actor, wal)
}

fn snap_deps(
    dir: &Path,
    store: Arc<dyn of_objstore::ObjectStore>,
    plc: Arc<crate::do_placement_store::ManifestDoPlacement>,
) -> SupervisorDeps {
    snap_deps_with_wal(dir, store, plc, None)
}

/// `snap_deps` with WAL replication enabled — the snapshot
/// service drives the replicator's baseline requests, so a
/// takeover test needs both halves wired exactly as production.
fn snap_deps_with_wal(
    dir: &Path,
    store: Arc<dyn of_objstore::ObjectStore>,
    plc: Arc<crate::do_placement_store::ManifestDoPlacement>,
    wal: Option<Arc<crate::do_wal::DoWalReplicator>>,
) -> SupervisorDeps {
    let mut deps = SupervisorDeps::default();
    deps.placement = plc.clone();
    deps.do_snap = Some(Arc::new(DoSnapCtx {
        store,
        placement: plc,
        tmp_root: dir.join("snap-tmp"),
        interval_ms: 3_600_000,
        jitter_ms: 0,
        departing_max_ms: 60_000,
        xfer_quarantine_ms: 3_600_000,
        departing_retry_base_ms: 10,
        departing_retry_cap_ms: 100,
        pre_deploy_timeout_ms: 60_000,
        pre_deploy_strict: false,
        pre_deploy_keep: 3,
        pre_deploy_retention_ms: 24 * 3600 * 1000,
        pre_deploy_reuse_ms: 60_000,
        pre_deploy_free_floor_bytes: 0,
        wal,
    }));
    deps
}

/// Drive one off-actor snapshot flight to landing: await its
/// `Ev::DoSnapDone` (bounded) and fold it into the actor, the
/// way the actor loop would. Other events are fed through too.
async fn flush_do_snap_done(a: &mut Actor) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        let ev = tokio::time::timeout_at(deadline, a.ev_rx.recv())
            .await
            .expect("snapshot flight must land within the bound")
            .expect("ev channel open");
        let landing = matches!(ev, Ev::DoSnapDone { .. });
        a.on_ev(ev);
        if landing {
            return;
        }
    }
}

fn tombstone(
    tenant: &str,
    worker: Option<&str>,
    class_key: Option<&str>,
) -> snapshot_protocol::compute_desired::DeletionDesired {
    snapshot_protocol::compute_desired::DeletionDesired {
        tenant_id: tenant.into(),
        worker_id: worker.map(|s| s.into()),
        class_key: class_key.map(|s| s.into()),
        revision: 1,
    }
}

/// TCP aggregate-probe stub: one canned 200 reply per connection.
async fn wu_tcp_stub(body: &'static str) -> std::net::SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = s.write_all(resp.as_bytes()).await;
        }
    });
    addr
}

fn wu_spec(dir: &Path, ep: crate::endpoint::WorkerEndpoint) -> TenantLaunchSpec {
    let mut spec = test_spec(dir);
    spec.waituntil_endpoint = Some(ep);
    spec
}

/// Pull the next WuProbeResult the spawned probe delivers (bounded).
async fn next_wu_ev(actor: &mut Actor) -> Ev {
    match tokio::time::timeout(Duration::from_secs(5), actor.ev_rx.recv())
        .await
        .expect("probe event must land")
        .expect("ev channel open")
    {
        ev @ Ev::WuProbeResult { .. } => ev,
        _ => panic!("expected WuProbeResult"),
    }
}

fn taint_worker(
    worker_id: &str,
    bindings: Vec<snapshot_protocol::compute_desired::BindingDesired>,
    has_do: bool,
) -> snapshot_protocol::compute_desired::WorkerDesired {
    use snapshot_protocol::compute_desired::{
        DoClassDesired, RouteDesired, VersionDesired, WorkerDesired, WorkerQuotas,
    };
    WorkerDesired {
        network_id: None,
        tcp_routes: Vec::new(),
        cache: None,
        containers: vec![],
        worker_id: worker_id.into(),
        name: worker_id.into(),
        active_version: VersionDesired {
            version_id: "v1".into(),
            artifact_digest: "0".repeat(64),
            compatibility_date: "2024-01-01".into(),
            compatibility_flags: vec![],
            tag: String::new(),
            created_at: String::new(),
        },
        bindings,
        routes: vec![RouteDesired {
            hostname: format!("{worker_id}.test"),
        }],
        crons: vec![],
        queue_consumers: vec![],
        observability: None,
        durable_object_classes: if has_do {
            vec![DoClassDesired {
                class_name: "C".into(),
                unique_key: "a".repeat(64),
                enable_sql: true,
                from_worker_id: None,
            }]
        } else {
            vec![]
        },
        workflows: vec![],
        tail_consumers: vec![],
        streaming_tail_consumers: vec![],
        preview: None,
        quotas: WorkerQuotas {
            cpu_ms: 50,
            memory_mb: 128,
            subrequests: 0,
            outbound_connections: 0,
        },
        traffic_split: Vec::new(),
        placement_generation: 0,
    }
}
fn prewarm_ctx(dir: &Path, seq: u64, warm: Option<WarmGen>) -> PrewarmCtx {
    PrewarmCtx {
        seq,
        attempt: Box::new(test_spec(dir)),
        desired: Box::new(test_spec(dir)),
        task: None,
        warm,
        cold_workers: Default::default(),
        standby: false,
        files: crate::prewarm::PrewarmFiles::new(dir),
        work_dir: dir.to_path_buf(),
        child_pid: Arc::new(AtomicU32::new(0)),
        started_at: Instant::now(),
        expires_at: Instant::now() + Duration::from_secs(60),
    }
}

/// A parked warm generation: a real `sleep` stands in for workerd
/// (own process group, like the launcher arranges) so exit polls
/// and group kills exercise real process state.
async fn fake_warm_gen(dir: &Path, swap_needed: bool) -> WarmGen {
    let (_a, b) = tokio::net::UnixStream::pair().unwrap();
    let child = {
        let mut cmd = tokio::process::Command::new("sleep");
        cmd.arg("60").process_group(0);
        cmd.spawn().unwrap()
    };
    let pid = child.id().expect("fresh spawn has pid");
    WarmGen {
        swap_needed,
        standby: false,
        gen: PendingGen {
            spec: Box::new(test_spec(dir)),
            pid,
            child: crate::launch::GroupChild::wrap(child, pid),
            control: b,
            endpoints: Default::default(),
            qconsumer_endpoints: Default::default(),
            wfops_endpoints: Default::default(),
            cron_endpoints: Default::default(),
            leases: vec![],
            do_usage: Default::default(),
        },
        early: EarlyFlip::default(),
        warmed_at: Instant::now(),
    }
}

/// A live `sleep` standing in for an installed generation's
/// workerd (same stand-in as `fake_warm_gen`, returned as the
/// `PendingGen` `Ev::Launched` carries).
async fn fake_pending_gen(dir: &Path) -> PendingGen {
    let (_a, b) = tokio::net::UnixStream::pair().unwrap();
    let child = {
        let mut cmd = tokio::process::Command::new("sleep");
        cmd.arg("60").process_group(0);
        cmd.spawn().unwrap()
    };
    let pid = child.id().expect("fresh spawn has pid");
    PendingGen {
        spec: Box::new(test_spec(dir)),
        pid,
        child: crate::launch::GroupChild::wrap(child, pid),
        control: b,
        endpoints: Default::default(),
        qconsumer_endpoints: Default::default(),
        wfops_endpoints: Default::default(),
        cron_endpoints: Default::default(),
        leases: vec![],
        do_usage: Default::default(),
    }
}

/// Read one counter out of the shared registry's text exposition —
/// `needle` pins the series (unique per-test tenant labels keep
/// parallel tests out of each other's counts).
fn rendered_counter(metric: &str, needle: &str) -> f64 {
    crate::metrics::registry()
        .render()
        .lines()
        .filter(|l| l.starts_with(metric) && l.contains(needle))
        .filter_map(|l| l.rsplit(' ').next()?.parse::<f64>().ok())
        .sum()
}

/// Counting placement — the carry tests assert `reaffirm` (not
/// `acquire`) consumed the lease and the exit path never fenced.
#[derive(Default)]
struct PipeSpy {
    acquires: AtomicUsize,
    reaffirms: AtomicUsize,
    claims: AtomicUsize,
    fences: AtomicUsize,
    renew_err: std::sync::Mutex<Option<&'static str>>,
}
impl DoPlacement for PipeSpy {
    fn authoritative(&self) -> bool {
        true
    }
    fn renew_margin_ms(&self) -> u64 {
        60_000
    }
    fn acquire(
        &self,
        _s: &crate::do_placement::PlacementScope,
    ) -> Result<crate::do_placement::PlacementLease, PlacementError> {
        self.acquires.fetch_add(1, Ordering::SeqCst);
        Ok(crate::do_placement::PlacementLease {
            epoch: PlacementEpoch(9),
            expires_at_ms: u64::MAX / 2,
        })
    }
    fn reaffirm(
        &self,
        _s: &crate::do_placement::PlacementScope,
        expected: PlacementEpoch,
    ) -> Result<crate::do_placement::PlacementLease, PlacementError> {
        self.reaffirms.fetch_add(1, Ordering::SeqCst);
        Ok(crate::do_placement::PlacementLease {
            epoch: expected,
            expires_at_ms: u64::MAX / 2,
        })
    }
    fn renew(
        &self,
        _s: &crate::do_placement::PlacementScope,
        _e: PlacementEpoch,
    ) -> Result<u64, PlacementError> {
        match *self.renew_err.lock().unwrap() {
            Some("fenced") => Err(PlacementError::Fenced {
                current: 9,
                until_ms: 0,
            }),
            Some("store") => Err(PlacementError::Store(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                "store down",
            ))),
            _ => Ok(u64::MAX / 2),
        }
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
        self.claims.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

fn mig17_scope(
    tenant_dir: &Path,
    worker: &str,
    class_key: &str,
) -> crate::do_placement::PlacementScope {
    crate::do_placement::PlacementScope {
        tenant: "t".into(),
        worker: worker.into(),
        class_key: class_key.into(),
        class_dir: tenant_dir.join(worker).join(class_key),
    }
}

fn mig17_push_drain(actor: &mut Actor, live: LiveGen, do_switch: bool, leases: Vec<DoLeaseEntry>) {
    actor.draining.push(DrainingGen {
        id: live.id,
        pid: live.pid,
        slots: live.slots.clone(),
        qconsumer_slots: live.qconsumer_slots.clone(),
        wfops_slots: live.wfops_slots.clone(),
        cron_slots: live.cron_slots.clone(),
        entered_at: Instant::now(),
        deadline: Instant::now() + Duration::from_secs(60),
        sigterm_at: Some(Instant::now()),
        killed: false,
        watcher: live.watcher,
        work_dir: live.work_dir.clone(),
        had_do_storage: true,
        do_switch,
        leases,
        waituntil: None,
        wu_idle_since: None,
        wu_last: None,
        wu_probe: None,
        wu_next_at: Instant::now(),
        do_usage: Default::default(),
        usage_final_done: false,
        usage_final_probe: None,
    });
}
