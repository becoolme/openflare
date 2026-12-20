//! Issue #1310: a host restart must not answer a definitive 404 while
//! its first usable route table is still waiting for worker readiness.

mod common;

use common::*;
use of_host::ingress::IngressState;
use of_host::supervisor::TenantRegistry;
use snapshot_protocol::compute_desired::{ComputeDesired, RouteDesired};
use std::sync::Arc;
use std::time::Duration;

fn state() -> Arc<IngressState> {
    IngressState::new(
        TenantRegistry::new(),
        Duration::from_secs(5),
        Duration::from_millis(500),
        1024,
    )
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
