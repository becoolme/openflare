//! Issue #411: converge used to publish the new route table right after
//! enqueueing the switch, so a hostname only the NEW generation declares
//! went live before that generation was ready (traffic hit the old
//! generation, or 404/503'd), and it stayed live even after the switch
//! latched `SwitchFailed`.
//!
//! The route table must keep matching the PREVIOUS generation for the
//! whole switch window and after the latch.

mod common;

use common::*;
use of_host::state::TenantState;
use of_host::supervisor::{
    SupervisorDeps, SupervisorHost, SupervisorParams, TenantAssembler, TenantRegistry,
    TenantRuntime,
};
use snapshot_protocol::compute_desired::{ComputeDesired, RouteDesired, TenantDesired};
use std::sync::Arc;
use std::time::Duration;

/// Millisecond-scale params: two failed readiness attempts are enough
/// to latch `SwitchFailed`, and each attempt is short.
fn fast_params() -> SupervisorParams {
    let mut params = test_params();
    params.ready_timeout = Duration::from_millis(500);
    params.max_switch_failures = 2;
    params.backoff = (Duration::from_millis(10), Duration::from_millis(50));
    params
}

/// Stub assembler: revision 2+ launches with a child that never reports
/// ready, so the switch runs out of retries and latches `SwitchFailed`.
/// `config_digest` is the production fingerprint so the runtime's
/// expected/serving comparison is meaningful (see `routes_ready`).
struct ReadinessFailAssembler {
    fixture: std::sync::Mutex<Fixture>,
    fail_from_revision: u64,
}

impl TenantAssembler for ReadinessFailAssembler {
    fn assemble(
        &self,
        tenant: &snapshot_protocol::compute_desired::TenantDesired,
        revision: u64,
        _generation: u64,
    ) -> Result<of_host::spec::TenantLaunchSpec, of_host::assemble::AssembleError> {
        let workers: Vec<&str> = tenant
            .workers
            .iter()
            .map(|w| w.worker_id.as_str())
            .collect();
        let env: Vec<(&str, &str)> = if revision >= self.fail_from_revision {
            vec![("OF_STUB_MODE", "never")]
        } else {
            Vec::new()
        };
        let mut spec = self
            .fixture
            .lock()
            .unwrap()
            .stub_spec(&tenant.tenant_id, &workers, &env);
        spec.config_digest = of_host::assemble::spec_fingerprint(tenant, "stub");
        Ok(spec)
    }

    fn params_fingerprint(&self) -> Result<String, of_host::assemble::AssembleError> {
        Ok("stub".to_string())
    }
}

/// One tenant, one desired revision, the given `(worker, hostname)`
/// routes.
fn desired(revision: u64, routes: &[(&str, &str)]) -> ComputeDesired {
    ComputeDesired {
        container_deletions: Vec::new(),
        schema_version: 1,
        cell_id: "cell".into(),
        revision,
        tenants: vec![TenantDesired {
            networks: Vec::new(),
            edge_security: None,
            standalone_containers: Vec::new(),
            tenant_id: "t1".into(),
            workers: routes
                .iter()
                .map(|(worker_id, hostname)| {
                    let mut w = worker(worker_id, hostname, "d1");
                    w.active_version.version_id = format!("v-{worker_id}-r{revision}");
                    w.routes = vec![RouteDesired {
                        hostname: (*hostname).to_string(),
                    }];
                    w
                })
                .collect(),
            flagship_apps: Vec::new(),
        }],
        deletions: vec![],
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn new_routes_stay_off_the_table_until_ready_and_after_switch_failed() {
    init_logs();
    let registry = TenantRegistry::new();
    let mut host = SupervisorHost::new(registry.clone(), SupervisorDeps::default(), fast_params());
    let assembler: Arc<dyn TenantAssembler> = Arc::new(ReadinessFailAssembler {
        fixture: std::sync::Mutex::new(Fixture::new()),
        fail_from_revision: 2,
    });
    let ingress = of_host::ingress::IngressState::new(
        registry.clone(),
        Duration::from_secs(5),
        Duration::from_millis(500),
        1024,
    );

    // Revision 1: w1 serves old.test and its generation proves ready.
    let rev1 = desired(1, &[("w1", "old.test")]);
    host.converge(&rev1, &assembler);
    let runtime = registry.get("t1").expect("tenant runtime");
    wait_state(&runtime, TenantState::Ready, Duration::from_secs(8)).await;
    assert!(
        host.routes_ready("t1"),
        "a Ready generation matching the expected spec publishes routes"
    );
    ingress.publish_converged_routes(&rev1, &rev1, None, |t| host.routes_ready(t));
    let published = ingress.route_table();
    assert!(
        matches!(
            published.lookup("old.test"),
            Some(of_host::route::RouteTarget::Worker(w)) if w.worker_id == "w1"
        ),
        "the ready generation's hostname is routable"
    );

    // Revision 2 adds w2 / new.test, but the new generation never
    // becomes ready. While the old generation switches, the new route
    // must NOT be on the table.
    let rev2 = desired(2, &[("w1", "old.test"), ("w2", "new.test")]);
    host.converge(&rev2, &assembler);
    assert!(
        !host.routes_ready("t1"),
        "the expected spec did not install yet"
    );
    ingress.publish_converged_routes(&rev2, &rev2, None, |t| host.routes_ready(t));
    assert_eq!(
        *ingress.route_table(),
        *published,
        "during the switch the route table still matches the previous generation"
    );
    assert!(
        ingress.route_table().lookup("new.test").is_none(),
        "the new hostname must not be routable yet"
    );

    // The bounded retries exhaust: the tenant latches SwitchFailed with
    // the old generation still serving. The table must not change.
    wait_state(&runtime, TenantState::SwitchFailed, Duration::from_secs(15)).await;
    assert!(!host.routes_ready("t1"), "a latched switch is not ready");
    ingress.publish_converged_routes(&rev2, &rev2, None, |t| host.routes_ready(t));
    assert_eq!(
        *ingress.route_table(),
        *published,
        "SwitchFailed keeps the previous generation's routes"
    );
    assert!(
        ingress.route_table().lookup("new.test").is_none(),
        "the failed route must never go live"
    );

    // A latched `SwitchFailed` tenant has no BeginDrain transition today,
    // so a host shutdown falls through to the deadline abort. Use a short
    // deadline: it kills the group instead of waiting 10 s.
    host.shutdown_all(Duration::from_millis(200)).await;
}

/// The converge loop republishes on this wake, so an install must fire
/// it even when the generation was launched asynchronously (the route
/// table would otherwise wait a whole reload interval).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn generation_install_fires_the_route_wake() {
    let mut fixture = Fixture::new();
    let spec = fixture.stub_spec("t1", &["w1"], &[]);
    let runtime = TenantRuntime::new("t1");
    let wake = Arc::new(tokio::sync::Notify::new());
    runtime.set_route_wake(wake.clone());
    let handle = of_host::supervisor::spawn_supervisor(
        runtime.clone(),
        spec,
        SupervisorDeps::default(),
        test_params(),
    );
    tokio::time::timeout(Duration::from_secs(8), wake.notified())
        .await
        .expect("an install must fire the route-republish wake");
    // The converge loop runs `routes_ready` as soon as it wakes, which
    // requires `Ready` plus a serving generation. A wake fired earlier
    // in the install is consumed while the state is still `Starting`
    // and the held routes stay unpublished.
    assert_eq!(
        runtime.state(),
        TenantState::Ready,
        "the route wake must fire only once the tenant is Ready"
    );
    assert!(runtime.serving(), "the route wake must fire after serving");
    handle.send(of_host::supervisor::SupervisorCmd::Stop).await;
    wait_state(&runtime, TenantState::Stopped, Duration::from_secs(8)).await;
    handle.join().await;
}
