//! Issue #1310: a host restart must not answer a definitive 404 while
//! its first usable route table is still waiting for worker readiness.

mod common;

use common::*;
use of_host::ingress::{ColdStartHoldParams, IngressState};
use of_host::state::TenantState;
use of_host::supervisor::{TenantRegistry, TenantRuntime};
use snapshot_protocol::compute_desired::{ComputeDesired, RouteDesired};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Ingress state with the cold-start hold disabled: these tests pin the
/// immediate classification of a miss (`host_starting` vs `unknown_host`).
fn state() -> Arc<IngressState> {
    held_state(Duration::ZERO, 256)
}

fn held_state(budget: Duration, max_reqs: usize) -> Arc<IngressState> {
    held_state_with_registry(TenantRegistry::new(), budget, max_reqs)
}

fn held_state_with_registry(
    registry: Arc<TenantRegistry>,
    budget: Duration,
    max_reqs: usize,
) -> Arc<IngressState> {
    let state = IngressState::new(
        registry,
        Duration::from_secs(5),
        Duration::from_millis(500),
        1024,
    );
    state.set_cold_start_hold(ColdStartHoldParams {
        budget,
        max_reqs,
        max_bytes: 1024 * 1024,
    });
    state
}

/// Wait until `n` requests are held for `tenant` (`None`: unattributed).
async fn wait_held(state: &IngressState, tenant: Option<&str>, n: usize) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while state.cold_start_held(tenant) != n {
        assert!(Instant::now() < deadline, "held count never reached {n}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn desired() -> ComputeDesired {
    ComputeDesired {
        container_deletions: Vec::new(),
        schema_version: 1,
        cell_id: "cell".into(),
        revision: 1,
        tenants: vec![
            tenant("t1", vec![worker("w1", "one.test", "d1")]),
            tenant("t2", vec![worker("w2", "two.test", "d2")]),
        ],
        deletions: vec![],
    }
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

async fn assert_error(
    addr: std::net::SocketAddr,
    host: &str,
    status: u16,
    code: &str,
) -> Vec<(String, String)> {
    let (got, headers, body) = http_get(addr, host, "/", &[]).await;
    assert_eq!(got, status, "{host}: {body}");
    assert_eq!(header(&headers, "x-of-error"), Some(code), "{host}: {body}");
    assert!(body.contains(code), "{host}: {body}");
    headers
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn before_first_route_table_every_miss_is_retryable_host_starting() {
    let state = state();
    let ig = start_ingress(&state).await;

    for host in ["one.test", "unknown.test"] {
        let headers = assert_error(ig.addr, host, 503, "host_starting").await;
        assert_eq!(header(&headers, "retry-after"), Some("1"));
    }

    assert!(ig.stop().await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_hosts_stay_starting_after_the_first_partial_table() {
    let state = state();
    let desired = desired();
    state.publish_converged_routes(&desired, &desired, None, |_| false);
    let ig = start_ingress(&state).await;

    // Every worker route is still withheld: there is no usable first
    // table yet, so even an unknown name gets the temporary response.
    assert_error(ig.addr, "one.test", 503, "host_starting").await;
    assert_error(ig.addr, "unknown.test", 503, "host_starting").await;

    // t1 installs the first usable table. A genuinely unknown hostname
    // now gets the definitive 404, while configured t2 remains temporary.
    state.publish_converged_routes(&desired, &desired, None, |tenant_id| tenant_id == "t1");
    let headers = assert_error(ig.addr, "unknown.test", 404, "unknown_host").await;
    assert_eq!(header(&headers, "retry-after"), Some("0"));
    assert_error(ig.addr, "two.test", 503, "host_starting").await;
    assert_error(ig.addr, "one.test", 503, "tenant_unavailable").await;

    // Once t2's generation is ready its route leaves the pending set;
    // with no tenant runtime in this routing-only fixture it reaches the
    // ordinary tenant error rather than the startup error.
    state.publish_converged_routes(&desired, &desired, None, |_| true);
    assert_error(ig.addr, "two.test", 503, "tenant_unavailable").await;
    assert_error(ig.addr, "unknown.test", 404, "unknown_host").await;

    assert!(ig.stop().await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn serving_tenant_switch_leaves_new_hostnames_unknown() {
    let state = state();
    let mut desired = desired();
    desired.tenants.truncate(1);
    state.publish_converged_routes(&desired, &desired, None, |_| true);
    let ig = start_ingress(&state).await;

    desired.revision = 2;
    let worker = &mut desired.tenants[0].workers[0];
    worker.active_version.version_id.push_str("-v2");
    worker.active_version.artifact_digest = "d3".into();
    worker.routes.push(RouteDesired {
        hostname: "new-one.test".into(),
    });
    state.publish_converged_routes(&desired, &desired, None, |_| false);

    // This is a switch, not a cold start: the previous generation is
    // already serving. The new hostname stays invisible (the definitive
    // issue-#411 behavior) instead of being mistaken for a startup gap.
    assert_error(ig.addr, "new-one.test", 404, "unknown_host").await;
    assert_error(ig.addr, "one.test", 503, "tenant_unavailable").await;

    assert!(ig.stop().await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dev_catch_all_counts_as_first_table_content() {
    let state = state();
    state.set_dev_catch_all(vec!["localhost".to_string()]);
    let mut desired = desired();
    desired.tenants.truncate(1);
    desired.tenants[0].workers[0].routes.clear();
    state.publish_converged_routes(&desired, &desired, None, |_| false);
    let ig = start_ingress(&state).await;

    // `of dev` usually declares no explicit hostname: its single-worker
    // catch-all is still the first route-table content, so an allow-listed
    // dev host gets the temporary response while that worker starts.
    assert_error(ig.addr, "localhost", 503, "host_starting").await;

    state.publish_converged_routes(&desired, &desired, None, |_| true);
    assert_error(ig.addr, "localhost", 503, "tenant_unavailable").await;
    assert_error(ig.addr, "unknown.test", 404, "unknown_host").await;

    assert!(ig.stop().await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn intentionally_empty_first_table_is_installed() {
    let state = state();
    let mut empty = desired();
    empty.tenants.clear();
    state.publish_converged_routes(&empty, &empty, None, |_| false);
    let ig = start_ingress(&state).await;

    assert_error(ig.addr, "unknown.test", 404, "unknown_host").await;

    assert!(ig.stop().await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cold_start_hold_releases_when_the_route_goes_live() {
    let state = held_state(Duration::from_secs(30), 256);
    let desired = desired();
    state.publish_converged_routes(&desired, &desired, None, |_| false);
    let ig = start_ingress(&state).await;

    let addr = ig.addr;
    let started = Instant::now();
    let held = tokio::spawn(async move { http_get(addr, "one.test", "/", &[]).await });
    wait_held(&state, Some("t1"), 1).await;

    // t1's generation becomes ready: the held request continues with the
    // new table. This routing-only fixture has no tenant runtime, so it
    // reaches the ordinary tenant error, never the startup one.
    state.publish_converged_routes(&desired, &desired, None, |tenant_id| tenant_id == "t1");
    let (status, headers, body) = held.await.unwrap();
    assert_eq!(status, 503, "{body}");
    assert_eq!(header(&headers, "x-of-error"), Some("tenant_unavailable"));
    assert!(started.elapsed() < Duration::from_secs(30));
    assert_eq!(state.cold_start_held(Some("t1")), 0);

    assert!(ig.stop().await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cold_start_hold_times_out_as_host_starting() {
    let state = held_state(Duration::from_millis(300), 256);
    let desired = desired();
    state.publish_converged_routes(&desired, &desired, None, |_| false);
    let ig = start_ingress(&state).await;

    let started = Instant::now();
    let headers = assert_error(ig.addr, "one.test", 503, "host_starting").await;
    assert!(started.elapsed() >= Duration::from_millis(300));
    assert_eq!(header(&headers, "retry-after"), Some("1"));
    assert_eq!(state.cold_start_held(Some("t1")), 0);

    assert!(ig.stop().await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn held_before_the_first_table_an_unknown_host_ends_as_404() {
    let state = held_state(Duration::from_secs(30), 256);
    let ig = start_ingress(&state).await;

    // No table yet: nothing names the hostname, so the request waits in
    // the unattributed bucket.
    let addr = ig.addr;
    let held = tokio::spawn(async move { http_get(addr, "unknown.test", "/", &[]).await });
    wait_held(&state, None, 1).await;

    let desired = desired();
    state.publish_converged_routes(&desired, &desired, None, |tenant_id| tenant_id == "t1");
    let (status, headers, body) = held.await.unwrap();
    assert_eq!(status, 404, "{body}");
    assert_eq!(header(&headers, "x-of-error"), Some("unknown_host"));
    assert_eq!(state.cold_start_held(None), 0);

    assert!(ig.stop().await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cold_start_hold_is_bounded_per_tenant() {
    let state = held_state(Duration::from_secs(30), 1);
    let desired = desired();
    state.publish_converged_routes(&desired, &desired, None, |_| false);
    let ig = start_ingress(&state).await;

    let addr = ig.addr;
    let held = tokio::spawn(async move { http_get(addr, "one.test", "/", &[]).await });
    wait_held(&state, Some("t1"), 1).await;

    // t1 is at its cap: the next request is refused at once, while t2
    // still has its own slot.
    let started = Instant::now();
    assert_error(ig.addr, "one.test", 503, "host_starting").await;
    assert!(started.elapsed() < Duration::from_secs(5));
    let other = tokio::spawn(async move { http_get(addr, "two.test", "/", &[]).await });
    wait_held(&state, Some("t2"), 1).await;

    state.publish_converged_routes(&desired, &desired, None, |_| true);
    for task in [held, other] {
        let (status, headers, body) = task.await.unwrap();
        assert_eq!(status, 503, "{body}");
        assert_eq!(header(&headers, "x-of-error"), Some("tenant_unavailable"));
    }

    assert!(ig.stop().await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failing_tenant_fails_fast_with_host_starting() {
    type Prepare = fn(&TenantRuntime);
    let cases: [(&str, Prepare); 7] = [
        ("launch_error", |rt| {
            rt.set_last_error(Some("do-placement-unavailable".into()));
        }),
        ("assemble_error", |rt| {
            rt.set_assemble_error(Some("bundle-unavailable".into()));
        }),
        ("backing_off", |rt| rt.test_set_backing_off(true)),
        ("crashed", |rt| rt.test_set_state(TenantState::Crashed)),
        ("draining", |rt| rt.test_set_state(TenantState::Draining)),
        ("circuit_open", |rt| {
            rt.test_set_state(TenantState::CircuitOpen)
        }),
        ("stopped", |rt| rt.test_set_state(TenantState::Stopped)),
    ];
    for (name, prepare) in cases {
        let registry = TenantRegistry::new();
        let rt = TenantRuntime::new("t1");
        prepare(&rt);
        registry.insert("t1".to_string(), rt);
        let state = held_state_with_registry(registry, Duration::from_secs(30), 256);
        let desired = desired();
        state.publish_converged_routes(&desired, &desired, None, |_| false);
        let ig = start_ingress(&state).await;

        let started = Instant::now();
        let headers = assert_error(ig.addr, "one.test", 503, "host_starting").await;
        assert_eq!(header(&headers, "retry-after"), Some("1"), "{name}");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "{name}: failing tenant must not hold: {:?}",
            started.elapsed()
        );
        assert_eq!(state.cold_start_held(Some("t1")), 0, "{name}");
        assert!(ig.stop().await, "{name}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn held_request_wakes_when_tenant_launch_fails() {
    let registry = TenantRegistry::new();
    let rt = TenantRuntime::new("t1");
    registry.insert("t1".to_string(), rt.clone());
    let state = held_state_with_registry(registry, Duration::from_secs(30), 256);
    let desired = desired();
    state.publish_converged_routes(&desired, &desired, None, |_| false);
    let ig = start_ingress(&state).await;

    let addr = ig.addr;
    let held = tokio::spawn(async move { http_get(addr, "one.test", "/", &[]).await });
    wait_held(&state, Some("t1"), 1).await;

    let failed = Instant::now();
    rt.set_last_error(Some("do-placement-unavailable".into()));
    let (status, headers, body) = held.await.unwrap();
    assert_eq!(status, 503, "{body}");
    assert_eq!(header(&headers, "x-of-error"), Some("host_starting"));
    assert_eq!(header(&headers, "retry-after"), Some("1"));
    assert!(failed.elapsed() < Duration::from_secs(2));
    assert_eq!(state.cold_start_held(Some("t1")), 0);

    assert!(ig.stop().await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn held_request_wakes_when_tenant_circuit_opens() {
    let registry = TenantRegistry::new();
    let rt = TenantRuntime::new("t1");
    registry.insert("t1".to_string(), rt.clone());
    let state = held_state_with_registry(registry, Duration::from_secs(30), 256);
    let desired = desired();
    state.publish_converged_routes(&desired, &desired, None, |_| false);
    let ig = start_ingress(&state).await;

    let addr = ig.addr;
    let held = tokio::spawn(async move { http_get(addr, "one.test", "/", &[]).await });
    wait_held(&state, Some("t1"), 1).await;

    let opened = Instant::now();
    rt.test_set_state(TenantState::CircuitOpen);
    let (status, headers, body) = held.await.unwrap();
    assert_eq!(status, 503, "{body}");
    assert_eq!(header(&headers, "x-of-error"), Some("host_starting"));
    assert_eq!(header(&headers, "retry-after"), Some("1"));
    assert!(opened.elapsed() < Duration::from_secs(2));
    assert_eq!(state.cold_start_held(Some("t1")), 0);

    assert!(ig.stop().await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unattributed_request_uses_a_shorter_hold() {
    let budget = Duration::from_millis(1200);
    let state = held_state(budget, 256);
    let ig = start_ingress(&state).await;

    let started = Instant::now();
    let headers = assert_error(ig.addr, "unknown.test", 503, "host_starting").await;
    let elapsed = started.elapsed();
    assert_eq!(header(&headers, "retry-after"), Some("1"));
    assert!(
        elapsed >= Duration::from_millis(50) && elapsed < budget / 2,
        "unattributed hold should be much shorter than the configured budget: {elapsed:?}"
    );
    assert_eq!(state.cold_start_held(None), 0);

    assert!(ig.stop().await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn healthy_starting_tenant_still_holds_until_route_is_live() {
    let registry = TenantRegistry::new();
    let rt = TenantRuntime::new("t1");
    registry.insert("t1".to_string(), rt.clone());
    // A degraded listener bind is not a launch failure; the tenant is
    // still starting and its requests should keep waiting.
    rt.set_last_error(Some("cache-bind: permission denied".into()));
    let state = held_state_with_registry(registry, Duration::from_secs(30), 256);
    let desired = desired();
    state.publish_converged_routes(&desired, &desired, None, |_| false);
    let ig = start_ingress(&state).await;

    let addr = ig.addr;
    let started = Instant::now();
    let held = tokio::spawn(async move { http_get(addr, "one.test", "/", &[]).await });
    wait_held(&state, Some("t1"), 1).await;

    state.publish_converged_routes(&desired, &desired, None, |_| true);
    let (status, headers, body) = held.await.unwrap();
    assert_eq!(status, 503, "{body}");
    assert_eq!(header(&headers, "x-of-error"), Some("tenant_unavailable"));
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(state.cold_start_held(Some("t1")), 0);

    assert!(ig.stop().await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cleared_launch_failure_holds_again() {
    let registry = TenantRegistry::new();
    let rt = TenantRuntime::new("t1");
    rt.set_last_error(Some("do-placement-unavailable".into()));
    registry.insert("t1".to_string(), rt.clone());
    let state = held_state_with_registry(registry, Duration::from_secs(30), 256);
    let desired = desired();
    state.publish_converged_routes(&desired, &desired, None, |_| false);
    let ig = start_ingress(&state).await;

    let started = Instant::now();
    assert_error(ig.addr, "one.test", 503, "host_starting").await;
    assert!(started.elapsed() < Duration::from_secs(1));

    // Once the failure clears the next request is held again instead
    // of failing fast on a stale error.
    rt.set_last_error(None);
    let addr = ig.addr;
    let held = tokio::spawn(async move { http_get(addr, "one.test", "/", &[]).await });
    wait_held(&state, Some("t1"), 1).await;
    state.publish_converged_routes(&desired, &desired, None, |_| true);
    let (status, headers, body) = held.await.unwrap();
    assert_eq!(status, 503, "{body}");
    assert_eq!(header(&headers, "x-of-error"), Some("tenant_unavailable"));
    assert_eq!(state.cold_start_held(Some("t1")), 0);

    assert!(ig.stop().await);
}
