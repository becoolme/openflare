//! Tenant-level scale-to-zero (P0) — real supervisor + of-stub-workerd
//! behind the real ingress. Spec: doc/platform/workers-runtime-scale-to-zero.md §9.2.

mod common;

use common::*;
use of_host::do_placement::{
    DoPlacement, PlacementEpoch, PlacementError, PlacementLease, PlacementScope,
};
use of_host::do_placement_store::ManifestDoPlacement;
use of_host::endpoint::WorkerEndpoint;
use of_host::hibernate::{BlockerChain, FixedWindowPolicy, ScaleToZero, WakeCoordinator};
use of_host::ingress::IngressState;
use of_host::route::RouteTable;
use of_host::spec::{DoStorageSpec, TenantLaunchSpec};
use of_host::state::TenantState;
use of_host::supervisor::{
    SupervisorCmd, SupervisorDeps, SupervisorHandle, TenantRegistry, TenantRuntime,
};
use of_objstore::{MemoryStore, ObjectStore};
use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn s2z(idle_ms: u64) -> ScaleToZero {
    ScaleToZero {
        policy: Arc::new(FixedWindowPolicy {
            idle_window: Duration::from_millis(idle_ms),
            min_residency: Duration::from_millis(50),
        }),
        auto: None,
        max_sleep: None,
        blockers: Arc::new(BlockerChain::p0()),
        coordinator: WakeCoordinator::new(4, 256),
        drain_timeout: Duration::from_millis(1_500),
        wake_deadline: Duration::from_secs(8),
        blocked_recheck: Duration::from_millis(200),
        quiesce_poll: Duration::from_millis(20),
        alarm_wake_grace: Duration::from_secs(60),
    }
}

fn spawn_s2z(
    runtime: &Arc<TenantRuntime>,
    spec: TenantLaunchSpec,
    cfg: Option<ScaleToZero>,
) -> SupervisorHandle {
    let mut p = test_params();
    p.scale_to_zero = cfg;
    of_host::supervisor::spawn_supervisor(runtime.clone(), spec, SupervisorDeps::default(), p)
}

fn desired() -> snapshot_protocol::compute_desired::ComputeDesired {
    snapshot_protocol::compute_desired::ComputeDesired {
        container_deletions: Vec::new(),
        schema_version: 1,
        cell_id: "cell".into(),
        revision: 1,
        tenants: vec![tenant("t1", vec![worker("w1", "app.example.com", "d1")])],
        deletions: vec![],
    }
}

fn ingress_for(rt: &Arc<TenantRuntime>) -> Arc<IngressState> {
    let registry = TenantRegistry::new();
    registry.insert("t1".to_string(), rt.clone());
    let state = IngressState::new(
        registry,
        Duration::from_secs(5),
        Duration::from_millis(500),
        1024,
    );
    state.set_routes(RouteTable::from_desired(&desired()));
    state
}

async fn stop(rt: &Arc<TenantRuntime>, h: SupervisorHandle) {
    h.send(SupervisorCmd::Stop).await;
    wait_state(rt, TenantState::Stopped, Duration::from_secs(8)).await;
    h.join().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idle_hibernates_then_http_wake_serves() {
    let mut fx = Fixture::new();
    let spec = fx.stub_spec("t1", &["w1"], &[]);
    let rt = TenantRuntime::new("t1");
    let h = spawn_s2z(&rt, spec, Some(s2z(300)));
    wait_state(&rt, TenantState::Ready, Duration::from_secs(8)).await;
    wait_state(&rt, TenantState::Hibernated, Duration::from_secs(10)).await;
    assert!(rt.state().is_asleep());
    assert_eq!(rt.stats().hibernations.load(Ordering::Relaxed), 1);
    // A hibernated exit is expected: no crash, no backoff.
    assert_eq!(rt.stats().crashes.load(Ordering::Relaxed), 0);

    let state = ingress_for(&rt);
    let ig = start_ingress(&state).await;
    let (status, _, body) = http_get(ig.addr, "app.example.com", "/", &[]).await;
    assert_eq!(status, 200, "wake must serve the held request: {body}");
    assert!(body.contains("stub ok"));
    assert_eq!(rt.stats().wakes.load(Ordering::Relaxed), 1);
    assert_eq!(rt.stats().crashes.load(Ordering::Relaxed), 0);
    assert_eq!(rt.state(), TenantState::Ready);
    ig.stop().await;
    stop(&rt, h).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_requests_cause_one_wake() {
    let mut fx = Fixture::new();
    let spec = fx.stub_spec("t1", &["w1"], &[]);
    let rt = TenantRuntime::new("t1");
    let h = spawn_s2z(&rt, spec, Some(s2z(300)));
    wait_state(&rt, TenantState::Hibernated, Duration::from_secs(12)).await;
    let readies_before = rt.stats().readies.load(Ordering::Relaxed);
    let flights_before = rt.wake.flights_started();

    let state = ingress_for(&rt);
    let ig = start_ingress(&state).await;
    let addr = ig.addr;
    let mut joins = Vec::new();
    for _ in 0..10 {
        joins.push(tokio::spawn(async move {
            http_get(addr, "app.example.com", "/", &[]).await.0
        }));
    }
    for j in joins {
        assert_eq!(j.await.unwrap(), 200);
    }
    assert_eq!(
        rt.wake.flights_started() - flights_before,
        1,
        "single flight"
    );
    assert_eq!(
        rt.stats().readies.load(Ordering::Relaxed) - readies_before,
        1,
        "exactly one launch"
    );
    ig.stop().await;
    stop(&rt, h).await;
}

/// Issue #434: if the generation goes back to sleep after this request's
/// first wake, the request must fail fast rather than paying for a second
/// wake. The ingress test hook models the exact post-wake pre-resolve race;
/// `test_uninstall` gives the resolver the same shape a real hibernation
/// commit leaves behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn second_sleep_after_initial_http_wake_fails_fast() {
    let mut fx = Fixture::new();
    let spec = fx.stub_spec("t1", &["w1"], &[]);
    let rt = TenantRuntime::new("t1");
    let h = spawn_s2z(&rt, spec, Some(s2z(300)));
    wait_state(&rt, TenantState::Hibernated, Duration::from_secs(12)).await;

    let state = race_ingress(&rt, Duration::from_secs(5));
    let hook_rt = rt.clone();
    state.set_pre_resolve_hook_for_tests(Arc::new(move || {
        hook_rt.test_uninstall();
        hook_rt.test_set_state(TenantState::Hibernated);
    }));
    let ig = start_ingress(&state).await;
    let (status, _, body) = tokio::time::timeout(
        Duration::from_secs(8),
        http_get(ig.addr, "app.example.com", "/", &[]),
    )
    .await
    .expect("request must fail fast after the second sleep");
    assert_eq!(
        status, 503,
        "second sleep must not start a second wake: {body}"
    );
    assert_eq!(rt.stats().wakes.load(Ordering::Relaxed), 1);
    assert_eq!(rt.wake.flights_started(), 1);
    ig.stop().await;
    stop(&rt, h).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wake_failure_returns_503() {
    let mut fx = Fixture::new();
    let spec = fx.stub_spec("t1", &["w1"], &[]);
    let rt = TenantRuntime::new("t1");
    let h = spawn_s2z(&rt, spec, Some(s2z(300)));
    wait_state(&rt, TenantState::Hibernated, Duration::from_secs(10)).await;
    // Redeploy-less breakage: a lazily applied spec that can never bind.
    let bad = fx.stub_spec("t1", &["w1"], &[("OF_STUB_FAIL_BIND", "1")]);
    h.send(SupervisorCmd::Apply(Box::new(bad))).await;
    // Apply on a hibernated tenant is lazy: still asleep.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(rt.state().is_asleep());

    let state = ingress_for(&rt);
    let ig = start_ingress(&state).await;
    let (status, hdrs, _) = http_get(ig.addr, "app.example.com", "/", &[]).await;
    assert_eq!(status, 503);
    assert!(
        hdrs.iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("retry-after")),
        "503 carries Retry-After: {hdrs:?}"
    );
    assert!(rt.stats().wake_failures.load(Ordering::Relaxed) >= 1);
    ig.stop().await;
    stop(&rt, h).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn in_flight_request_blocks_hibernation() {
    let mut fx = Fixture::new();
    // Each response takes 1.2 s: idle window (100 ms) elapses mid-request.
    let spec = fx.stub_spec("t1", &["w1"], &[("OF_STUB_SLOW_MS", "1200")]);
    let rt = TenantRuntime::new("t1");
    let h = spawn_s2z(&rt, spec, Some(s2z(100)));
    wait_state(&rt, TenantState::Ready, Duration::from_secs(8)).await;
    let state = ingress_for(&rt);
    let ig = start_ingress(&state).await;
    let addr = ig.addr;
    let req = tokio::spawn(async move { http_get(addr, "app.example.com", "/", &[]).await.0 });
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        !rt.state().is_asleep(),
        "must not hibernate with a request in flight"
    );
    assert_eq!(req.await.unwrap(), 200, "in-flight request completes");
    ig.stop().await;
    stop(&rt, h).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn switch_off_never_hibernates() {
    let mut fx = Fixture::new();
    let spec = fx.stub_spec("t1", &["w1"], &[]);
    let rt = TenantRuntime::new("t1");
    let h = spawn_s2z(&rt, spec, None);
    wait_state(&rt, TenantState::Ready, Duration::from_secs(8)).await;
    tokio::time::sleep(Duration::from_millis(1_000)).await;
    assert_eq!(rt.state(), TenantState::Ready);
    assert_eq!(rt.stats().hibernations.load(Ordering::Relaxed), 0);
    stop(&rt, h).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stop_while_hibernated_completes() {
    let mut fx = Fixture::new();
    let spec = fx.stub_spec("t1", &["w1"], &[]);
    let rt = TenantRuntime::new("t1");
    let h = spawn_s2z(&rt, spec, Some(s2z(300)));
    wait_state(&rt, TenantState::Hibernated, Duration::from_secs(10)).await;
    stop(&rt, h).await;
}

// ---- Apply racing a wake (Hibernated / Waking) ----

const REV_CHECK: &str = "REV_A,REV_B,REV_C";

/// Which `REV_*` marker env the answering generation carries (the stub
/// echoes presence of the names in `x-stub-env-check`).
fn rev_of(hdrs: &[(String, String)]) -> String {
    let mut present: Vec<String> = hdrs
        .iter()
        .filter(|(k, v)| k.starts_with("x-stub-env-rev_") && v == "present")
        .map(|(k, _)| k.trim_start_matches("x-stub-env-").to_string())
        .collect();
    present.sort();
    present.join(",")
}

async fn get_rev(addr: std::net::SocketAddr) -> (u16, String, Vec<(String, String)>) {
    let (status, hdrs, _) = http_get(
        addr,
        "app.example.com",
        "/",
        &[("x-stub-env-check", REV_CHECK)],
    )
    .await;
    (status, rev_of(&hdrs), hdrs)
}

/// Apply while Hibernated is lazy; the HTTP wake must launch the NEWEST
/// desired (never the pre-sleep revision) and `serving_digest` follows.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn apply_while_hibernated_wakes_into_new_revision() {
    let mut fx = Fixture::new();
    let spec_a = fx.stub_spec("t1", &["w1"], &[("REV_A", "1")]);
    let digest_a = spec_a.config_digest.clone();
    let rt = TenantRuntime::new("t1");
    let h = spawn_s2z(&rt, spec_a, Some(s2z(300)));
    wait_state(&rt, TenantState::Hibernated, Duration::from_secs(10)).await;
    assert_eq!(rt.serving_digest().as_deref(), Some(digest_a.as_str()));

    let spec_b = fx.stub_spec("t1", &["w1"], &[("REV_B", "1")]);
    let digest_b = spec_b.config_digest.clone();
    h.send(SupervisorCmd::Apply(Box::new(spec_b))).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    // Lazy: still asleep, no process was started for the Apply.
    assert!(rt.state().is_asleep());
    assert_eq!(rt.stats().wakes.load(Ordering::Relaxed), 0);

    let state = ingress_for(&rt);
    let ig = start_ingress(&state).await;
    let (status, rev, hdrs) = get_rev(ig.addr).await;
    assert_eq!(status, 200, "{hdrs:?}");
    assert_eq!(rev, "rev_b", "wake must serve the new revision: {hdrs:?}");
    assert_eq!(rt.state(), TenantState::Ready);
    assert_eq!(
        rt.serving_digest().as_deref(),
        Some(digest_b.as_str()),
        "ACK digest reflects the revision actually serving"
    );
    ig.stop().await;
    stop(&rt, h).await;
}

/// Apply arriving mid-wake restarts the launch against the newest
/// desired; the held request is answered (200) by the NEW revision, the
/// serving digest is the new one, and nothing hangs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn apply_during_waking_restarts_into_newest_revision() {
    let mut fx = Fixture::new();
    let spec_a = fx.stub_spec("t1", &["w1"], &[("REV_A", "1")]);
    let rt = TenantRuntime::new("t1");
    let h = spawn_s2z(&rt, spec_a, Some(s2z(300)));
    wait_state(&rt, TenantState::Hibernated, Duration::from_secs(10)).await;

    // Lazy slow revision B: the wake launch is held ~2 s before ready.
    let spec_b = fx.stub_spec(
        "t1",
        &["w1"],
        &[("REV_B", "1"), ("OF_STUB_READY_DELAY_MS", "2000")],
    );
    h.send(SupervisorCmd::Apply(Box::new(spec_b))).await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    let state = ingress_for(&rt);
    let ig = start_ingress(&state).await;
    let addr = ig.addr;
    let req = tokio::spawn(async move { get_rev(addr).await });
    wait_state(&rt, TenantState::Waking, Duration::from_secs(5)).await;

    let spec_c = fx.stub_spec("t1", &["w1"], &[("REV_C", "1")]);
    let digest_c = spec_c.config_digest.clone();
    h.send(SupervisorCmd::Apply(Box::new(spec_c))).await;

    let (status, rev, hdrs) = tokio::time::timeout(Duration::from_secs(12), req)
        .await
        .expect("held wake request must not hang")
        .unwrap();
    assert_eq!(status, 200, "{hdrs:?}");
    assert_eq!(
        rev, "rev_c",
        "newest revision serves, not the aborted one: {hdrs:?}"
    );
    wait_state(&rt, TenantState::Ready, Duration::from_secs(5)).await;
    assert_eq!(rt.serving_digest().as_deref(), Some(digest_c.as_str()));
    assert_eq!(rt.stats().crashes.load(Ordering::Relaxed), 0);
    // A follow-up request is served by the same new generation.
    let (s2, rev2, _) = get_rev(ig.addr).await;
    assert_eq!((s2, rev2.as_str()), (200, "rev_c"));
    ig.stop().await;
    stop(&rt, h).await;
}

/// Invalid (never-binding) revision arriving mid-wake: fail closed. The
/// held request gets a typed 503 (not a hang, not a 200 from the old
/// revision), the bad digest is never reported as serving, and a later
/// good Apply recovers the tenant.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bad_apply_during_waking_fails_closed() {
    let mut fx = Fixture::new();
    let spec_a = fx.stub_spec("t1", &["w1"], &[("REV_A", "1")]);
    let digest_a = spec_a.config_digest.clone();
    let rt = TenantRuntime::new("t1");
    let h = spawn_s2z(&rt, spec_a, Some(s2z(300)));
    wait_state(&rt, TenantState::Hibernated, Duration::from_secs(10)).await;

    let spec_b = fx.stub_spec(
        "t1",
        &["w1"],
        &[("REV_B", "1"), ("OF_STUB_READY_DELAY_MS", "2000")],
    );
    h.send(SupervisorCmd::Apply(Box::new(spec_b))).await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    let state = ingress_for(&rt);
    let ig = start_ingress(&state).await;
    let addr = ig.addr;
    let req = tokio::spawn(async move { get_rev(addr).await });
    wait_state(&rt, TenantState::Waking, Duration::from_secs(5)).await;

    let bad = fx.stub_spec("t1", &["w1"], &[("REV_C", "1"), ("OF_STUB_FAIL_BIND", "1")]);
    let bad_digest = bad.config_digest.clone();
    h.send(SupervisorCmd::Apply(Box::new(bad))).await;

    let (status, rev, hdrs) = tokio::time::timeout(Duration::from_secs(12), req)
        .await
        .expect("held wake request must not hang")
        .unwrap();
    assert_eq!(status, 503, "fail closed, no stale 200: rev={rev} {hdrs:?}");
    assert!(rev.is_empty(), "no generation answered: {hdrs:?}");
    assert!(rt.stats().wake_failures.load(Ordering::Relaxed) >= 1);
    assert_ne!(rt.serving_digest().as_deref(), Some(bad_digest.as_str()));
    // Observable: the pre-sleep revision stays the last serving digest
    // and the tenant is not serving.
    assert_eq!(rt.serving_digest().as_deref(), Some(digest_a.as_str()));
    assert!(!rt.state().can_serve(), "state={:?}", rt.state());

    // Recovery: a fixed revision applied afterwards serves again.
    let spec_d = fx.stub_spec("t1", &["w1"], &[("REV_B", "1")]);
    let digest_d = spec_d.config_digest.clone();
    h.send(SupervisorCmd::Apply(Box::new(spec_d))).await;
    let mut ok = None;
    for _ in 0..40 {
        let (s, rev, _) = get_rev(ig.addr).await;
        if s == 200 {
            ok = Some(rev);
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert_eq!(
        ok.as_deref(),
        Some("rev_b"),
        "tenant recovers after a fixed Apply"
    );
    assert_eq!(rt.serving_digest().as_deref(), Some(digest_d.as_str()));
    ig.stop().await;
    stop(&rt, h).await;
}

// ---- Hibernation/wake ordering with DO leases (issue #453) ----

/// `DoPlacement` wrapper over a real `ManifestDoPlacement` that records
/// every granted class lease. While one epoch is live for a class, a
/// second DISTINCT epoch may never be granted: that would be two
/// generations opening the same class dirs. `fence` is the supervisor's
/// release path and clears the live entry; a carried switch lease is
/// revalidated at the SAME epoch, which is not a second writer.
struct SingleWriterPlacement {
    inner: Arc<ManifestDoPlacement>,
    live: Mutex<BTreeMap<String, PlacementEpoch>>,
    violations: Mutex<Vec<String>>,
}

impl SingleWriterPlacement {
    fn new(inner: Arc<ManifestDoPlacement>) -> Self {
        Self {
            inner,
            live: Mutex::new(BTreeMap::new()),
            violations: Mutex::new(Vec::new()),
        }
    }

    fn grant(&self, scope: &PlacementScope, epoch: PlacementEpoch) {
        let mut live = self.live.lock().unwrap();
        if let Some(prev) = live.get(&scope.class_key) {
            if *prev != epoch {
                self.violations.lock().unwrap().push(format!(
                    "class {}: epoch {} granted while epoch {} is still live",
                    scope.class_key, epoch.0, prev.0
                ));
            }
        }
        live.insert(scope.class_key.clone(), epoch);
    }

    fn release(&self, scope: &PlacementScope, epoch: PlacementEpoch) {
        let mut live = self.live.lock().unwrap();
        if live.get(&scope.class_key) == Some(&epoch) {
            live.remove(&scope.class_key);
        }
    }
}

impl DoPlacement for SingleWriterPlacement {
    fn authoritative(&self) -> bool {
        self.inner.authoritative()
    }

    fn renew_margin_ms(&self) -> u64 {
        self.inner.renew_margin_ms()
    }

    fn kill_margin_ms(&self) -> u64 {
        self.inner.kill_margin_ms()
    }

    fn acquire(&self, scope: &PlacementScope) -> Result<PlacementLease, PlacementError> {
        let lease = self.inner.acquire(scope)?;
        self.grant(scope, lease.epoch);
        Ok(lease)
    }

    fn reaffirm(
        &self,
        scope: &PlacementScope,
        expected: PlacementEpoch,
    ) -> Result<PlacementLease, PlacementError> {
        let lease = self.inner.reaffirm(scope, expected)?;
        self.grant(scope, lease.epoch);
        Ok(lease)
    }

    fn renew(&self, scope: &PlacementScope, epoch: PlacementEpoch) -> Result<u64, PlacementError> {
        self.inner.renew(scope, epoch)
    }

    fn fence(&self, scope: &PlacementScope, epoch: PlacementEpoch) -> Result<(), PlacementError> {
        let result = self.inner.fence(scope, epoch);
        if result.is_ok() {
            self.release(scope, epoch);
        }
        result
    }

    fn claim_writer(
        &self,
        scope: &PlacementScope,
        epoch: PlacementEpoch,
    ) -> Result<(), PlacementError> {
        self.inner.claim_writer(scope, epoch)
    }
}

fn tracker_pair() -> (Arc<ManifestDoPlacement>, Arc<SingleWriterPlacement>) {
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let inner = Arc::new(ManifestDoPlacement::new(store, "cell-test", 60_000, 5_000));
    let tracker = Arc::new(SingleWriterPlacement::new(inner.clone()));
    (inner, tracker)
}

fn race_scope(tenant_dir: &std::path::Path, key: &str) -> PlacementScope {
    PlacementScope {
        tenant: "t1".into(),
        worker: "w1".into(),
        class_key: key.into(),
        class_dir: tenant_dir.join("w1").join(key),
    }
}

fn race_spec(
    fx: &mut Fixture,
    tenant_dir: &std::path::Path,
    key: &str,
    env: &[(&str, &str)],
) -> TenantLaunchSpec {
    let mut spec = fx.stub_spec("t1", &["w1"], env);
    spec.do_storage = Some(DoStorageSpec {
        tenant_dir: tenant_dir.to_path_buf(),
        worker_classes: BTreeMap::from([("w1".to_string(), vec![key.to_string()])]),
        transfer_sources: BTreeMap::new(),
    });
    spec
}

fn spawn_s2z_deps(
    runtime: &Arc<TenantRuntime>,
    spec: TenantLaunchSpec,
    placement: Arc<dyn DoPlacement>,
) -> SupervisorHandle {
    let mut p = test_params();
    p.scale_to_zero = Some(s2z(250));
    let deps = SupervisorDeps {
        placement,
        ..Default::default()
    };
    of_host::supervisor::spawn_supervisor(runtime.clone(), spec, deps, p)
}

/// Ingress with a 15 s request timeout (longer than the wake/hold
/// deadlines under test) and an explicit hold budget, so a request
/// that waits past the budget is a real failure rather than a test
/// timeout.
fn race_ingress(rt: &Arc<TenantRuntime>, hold: Duration) -> Arc<IngressState> {
    let registry = TenantRegistry::new();
    registry.insert("t1".to_string(), rt.clone());
    let state = IngressState::new(
        registry,
        Duration::from_secs(15),
        Duration::from_millis(500),
        1024,
    );
    let state = state.with_switch_hold(hold, 256, 32 * 1024 * 1024);
    state.set_routes(RouteTable::from_desired(&desired()));
    state
}

async fn wait_lease_free(plc: &ManifestDoPlacement, scope: &PlacementScope) {
    wait_for(
        || {
            plc.record(scope)
                .unwrap()
                .is_none_or(|r| r.holder.is_empty())
        },
        Duration::from_secs(5),
        "DO lease released by the hibernated generation",
    )
    .await;
}

fn assert_single_writer(
    plc: &ManifestDoPlacement,
    tracker: &SingleWriterPlacement,
    scope: &PlacementScope,
) {
    let violations = tracker.violations.lock().unwrap();
    assert!(violations.is_empty(), "{violations:?}");
    let rec = plc.record(scope).unwrap().expect("placement record");
    assert_eq!(rec.holder, "cell-test", "the host still owns the class");
    assert_eq!(
        rec.writer_epoch, rec.epoch,
        "the live epoch is the one that launched the writer"
    );
    let live = tracker.live.lock().unwrap();
    assert_eq!(
        live.len(),
        1,
        "exactly one class lease is live, got {live:?}"
    );
    assert_eq!(
        live.get(&scope.class_key).copied(),
        Some(PlacementEpoch(rec.epoch)),
        "the live lease is the placement record's epoch"
    );
}

/// A waitUntil probe endpoint that answers `pending: 0` only after
/// `delay`: long enough to observe the actor's `Hibernating` state
/// (probe in flight) and race an Apply against it.
struct SlowWuProbe {
    addr: std::net::SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for SlowWuProbe {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn slow_wu_probe(delay: Duration) -> SlowWuProbe {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                tokio::time::sleep(delay).await;
                let body = "{\"pending\":0,\"failed\":0}";
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.write_all(body.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    SlowWuProbe { addr, task }
}

/// Apply while `Hibernated`, then a request wakes the tenant: the wake
/// must launch the newest desired exactly once, the held requests must
/// finish inside the hold budget, and the class keeps a single writer
/// lease.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn do_apply_while_hibernated_then_wake_keeps_one_writer() {
    let mut fx = Fixture::new();
    let key = "a1".repeat(32);
    let tenant_dir = fx.dir.path().join("do").join("t1");
    std::fs::create_dir_all(tenant_dir.join("w1").join(&key)).unwrap();
    let scope = race_scope(&tenant_dir, &key);
    let (plc, tracker) = tracker_pair();
    let spec_a = race_spec(&mut fx, &tenant_dir, &key, &[("REV_A", "1")]);
    let rt = TenantRuntime::new("t1");
    let h = spawn_s2z_deps(&rt, spec_a, tracker.clone());
    rt.set_alarm_gate(true, Duration::from_secs(3_600));
    wait_state(&rt, TenantState::Ready, Duration::from_secs(8)).await;
    wait_state(&rt, TenantState::Hibernated, Duration::from_secs(10)).await;
    wait_lease_free(&plc, &scope).await;
    let readies = rt.stats().readies.load(Ordering::Relaxed);

    let spec_b = race_spec(&mut fx, &tenant_dir, &key, &[("REV_B", "1")]);
    let digest_b = spec_b.config_digest.clone();
    h.send(SupervisorCmd::Apply(Box::new(spec_b))).await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(
        rt.state(),
        TenantState::Hibernated,
        "an Apply while hibernated is lazy"
    );
    assert_eq!(
        rt.stats().readies.load(Ordering::Relaxed),
        readies,
        "no generation launches for a lazy Apply"
    );

    let state = race_ingress(&rt, Duration::from_secs(5));
    let ig = start_ingress(&state).await;
    let addr = ig.addr;
    let started = tokio::time::Instant::now();
    let mut joins = Vec::new();
    for _ in 0..3 {
        joins.push(tokio::spawn(async move { get_rev(addr).await }));
    }
    for j in joins {
        let (status, rev, hdrs) = tokio::time::timeout(Duration::from_secs(12), j)
            .await
            .expect("held wake requests must finish inside the hold budget")
            .unwrap();
        assert_eq!(status, 200, "{hdrs:?}");
        assert_eq!(rev, "rev_b", "{hdrs:?}");
    }
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "held requests stayed past the wake budget: {:?}",
        started.elapsed()
    );

    assert_eq!(rt.state(), TenantState::Ready);
    assert_eq!(
        rt.stats().readies.load(Ordering::Relaxed) - readies,
        1,
        "exactly one generation serves the new config"
    );
    assert_eq!(rt.serving_digest().as_deref(), Some(digest_b.as_str()));
    assert_eq!(rt.stats().crashes.load(Ordering::Relaxed), 0);
    assert_single_writer(&plc, &tracker, &scope);
    let (s, rev, _) = get_rev(ig.addr).await;
    assert_eq!((s, rev.as_str()), (200, "rev_b"));
    ig.stop().await;
    stop(&rt, h).await;
}

/// A request starts the wake, then an Apply arrives mid-wake with a
/// slower rewrite. The launch restarts against the newest desired; the
/// held request is answered by it within the budget, and only one
/// generation installs (one writer lease).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn do_wake_then_apply_mid_waking_keeps_one_writer() {
    let mut fx = Fixture::new();
    let key = "b2".repeat(32);
    let tenant_dir = fx.dir.path().join("do").join("t1");
    std::fs::create_dir_all(tenant_dir.join("w1").join(&key)).unwrap();
    let scope = race_scope(&tenant_dir, &key);
    let (plc, tracker) = tracker_pair();
    let spec_a = race_spec(&mut fx, &tenant_dir, &key, &[("REV_A", "1")]);
    let rt = TenantRuntime::new("t1");
    let h = spawn_s2z_deps(&rt, spec_a, tracker.clone());
    rt.set_alarm_gate(true, Duration::from_secs(3_600));
    wait_state(&rt, TenantState::Ready, Duration::from_secs(8)).await;
    wait_state(&rt, TenantState::Hibernated, Duration::from_secs(10)).await;
    wait_lease_free(&plc, &scope).await;
    let readies = rt.stats().readies.load(Ordering::Relaxed);

    let spec_b = race_spec(
        &mut fx,
        &tenant_dir,
        &key,
        &[("REV_B", "1"), ("OF_STUB_READY_DELAY_MS", "1500")],
    );
    h.send(SupervisorCmd::Apply(Box::new(spec_b))).await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    let state = race_ingress(&rt, Duration::from_secs(5));
    let ig = start_ingress(&state).await;
    let addr = ig.addr;
    let started = tokio::time::Instant::now();
    let req = tokio::spawn(async move { get_rev(addr).await });
    wait_state(&rt, TenantState::Waking, Duration::from_secs(5)).await;

    let spec_c = race_spec(&mut fx, &tenant_dir, &key, &[("REV_C", "1")]);
    let digest_c = spec_c.config_digest.clone();
    h.send(SupervisorCmd::Apply(Box::new(spec_c))).await;

    let (status, rev, hdrs) = tokio::time::timeout(Duration::from_secs(12), req)
        .await
        .expect("held wake request must finish inside the hold budget")
        .unwrap();
    assert_eq!(status, 200, "{hdrs:?}");
    assert_eq!(rev, "rev_c", "the newest desired serves: {hdrs:?}");
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "held request stayed past the wake budget: {:?}",
        started.elapsed()
    );

    wait_state(&rt, TenantState::Ready, Duration::from_secs(5)).await;
    assert_eq!(
        rt.stats().readies.load(Ordering::Relaxed) - readies,
        1,
        "exactly one generation installs (the aborted launch never serves)"
    );
    assert_eq!(rt.serving_digest().as_deref(), Some(digest_c.as_str()));
    assert_eq!(rt.stats().crashes.load(Ordering::Relaxed), 0);
    assert_single_writer(&plc, &tracker, &scope);
    let (s, rev, _) = get_rev(ig.addr).await;
    assert_eq!((s, rev.as_str()), (200, "rev_c"));
    ig.stop().await;
    stop(&rt, h).await;
}

/// Apply while the hibernation attempt is still STARTING (waitUntil
/// probe in flight, not yet committed). The Apply aborts the attempt
/// and switches; requests held by the serialized DO switch are served
/// by the new generation inside the hold budget, and the carried lease
/// keeps one writer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn do_hibernate_start_then_apply_keeps_one_writer() {
    let mut fx = Fixture::new();
    let key = "c3".repeat(32);
    let tenant_dir = fx.dir.path().join("do").join("t1");
    std::fs::create_dir_all(tenant_dir.join("w1").join(&key)).unwrap();
    let scope = race_scope(&tenant_dir, &key);
    let (plc, tracker) = tracker_pair();
    let wu = slow_wu_probe(Duration::from_millis(1_200)).await;
    let mut spec_a = race_spec(&mut fx, &tenant_dir, &key, &[("REV_A", "1")]);
    spec_a.waituntil_endpoint = Some(WorkerEndpoint::Tcp(wu.addr));
    let rt = TenantRuntime::new("t1");
    let h = spawn_s2z_deps(&rt, spec_a, tracker.clone());
    rt.set_alarm_gate(true, Duration::from_secs(3_600));
    wait_state(&rt, TenantState::Ready, Duration::from_secs(8)).await;
    let readies = rt.stats().readies.load(Ordering::Relaxed);
    wait_state(&rt, TenantState::Hibernating, Duration::from_secs(5)).await;
    assert_eq!(
        rt.stats().hibernations.load(Ordering::Relaxed),
        0,
        "the race lands during the attempt, before the commit"
    );

    let spec_b = race_spec(
        &mut fx,
        &tenant_dir,
        &key,
        &[("REV_B", "1"), ("OF_STUB_READY_DELAY_MS", "600")],
    );
    let digest_b = spec_b.config_digest.clone();
    h.send(SupervisorCmd::Apply(Box::new(spec_b))).await;
    wait_for(
        || rt.switch_gate.active(),
        Duration::from_secs(5),
        "serialized DO switch hold",
    )
    .await;

    // Requests that arrive inside the hold wait for the new generation
    // (the old one is draining), then resolve to it.
    let state = race_ingress(&rt, Duration::from_secs(5));
    let ig = start_ingress(&state).await;
    let addr = ig.addr;
    let started = tokio::time::Instant::now();
    let mut joins = Vec::new();
    for _ in 0..4 {
        joins.push(tokio::spawn(async move { get_rev(addr).await }));
    }
    for j in joins {
        let (status, rev, hdrs) = tokio::time::timeout(Duration::from_secs(12), j)
            .await
            .expect("held switch requests must finish inside the hold budget")
            .unwrap();
        assert_eq!(status, 200, "{hdrs:?}");
        assert_eq!(rev, "rev_b", "the switch must resolve onto rev_b: {hdrs:?}");
    }
    assert!(
        started.elapsed() < Duration::from_secs(7),
        "held requests stayed past the 5s switch hold budget: {:?}",
        started.elapsed()
    );

    wait_state(&rt, TenantState::Ready, Duration::from_secs(5)).await;
    assert_eq!(
        rt.stats().readies.load(Ordering::Relaxed) - readies,
        1,
        "exactly one generation installs for the new config"
    );
    assert_eq!(rt.serving_digest().as_deref(), Some(digest_b.as_str()));
    assert_eq!(rt.stats().crashes.load(Ordering::Relaxed), 0);
    assert_eq!(
        rt.stats().hibernations.load(Ordering::Relaxed),
        0,
        "the Apply aborted the hibernation attempt before the commit"
    );
    assert!(
        rt.stats().hibernate_aborts.load(Ordering::Relaxed) >= 1,
        "the attempted sleep must be accounted as aborted"
    );
    assert_single_writer(&plc, &tracker, &scope);
    let (s, rev, _) = get_rev(ig.addr).await;
    assert_eq!((s, rev.as_str()), (200, "rev_b"));
    ig.stop().await;
    stop(&rt, h).await;
}
