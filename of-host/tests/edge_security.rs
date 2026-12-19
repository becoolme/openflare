//! Edge-security HTTP integration: canonicalized path/query spellings are
//! enforced before a request reaches the worker endpoint.

mod common;

use common::*;
use of_host::ingress::IngressState;
use of_host::route::RouteTable;
use of_host::state::TenantState;
use of_host::supervisor::{SupervisorCmd, TenantRegistry, TenantRuntime};
use snapshot_protocol::compute_desired::ComputeDesired;
use std::time::Duration;

fn desired_with_policy(policy: snapshot_protocol::edge::Policy) -> ComputeDesired {
    let mut tenant = tenant("t1", vec![worker("w1", "app.example.com", "d1")]);
    tenant.edge_security = Some(policy);
    ComputeDesired {
        container_deletions: Vec::new(),
        schema_version: 1,
        cell_id: "cell".into(),
        revision: 1,
        tenants: vec![tenant],
        deletions: vec![],
    }
}

fn policy(action: &str) -> snapshot_protocol::edge::Policy {
    serde_json::from_value(serde_json::json!({
        "lists": {},
        "rules": [{
            "id": "r",
            "action": action,
            "resource": "",
            "port": "",
            "host": "",
            "rate": 1,
            "period": 60,
            "burst": 1,
            "simulate": false,
            "groups": [
                [{"field": "path", "name": "", "op": "is", "value": "/.env"}],
                [{"field": "path", "name": "", "op": "prefix", "value": "/.git/"}],
                [{"field": "path", "name": "", "op": "is", "value": "/admin"}],
                [{"field": "query", "name": "", "op": "is", "value": "token=secret"}],
                [{"field": "query", "name": "", "op": "is", "value": "token=/"}]
            ]
        }]
    }))
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn canonical_path_and_query_spellings_hit_block_and_limit_rules() {
    init_logs();
    let mut fx = Fixture::new();
    let spec = fx.stub_spec("t1", &["w1"], &[]);
    let rt = TenantRuntime::new("t1");
    let handle = spawn(&rt, spec);
    wait_state(&rt, TenantState::Ready, Duration::from_secs(8)).await;

    let registry = TenantRegistry::new();
    registry.insert("t1".to_string(), rt.clone());
    let state = IngressState::new(
        registry,
        Duration::from_secs(5),
        Duration::from_millis(500),
        1024,
    );
    state.set_routes(RouteTable::from_desired(&desired_with_policy(policy(
        "block",
    ))));
    let ig = start_ingress(&state).await;

    for path in [
        "/admin",
        "/%61dmin",
        "/%2e%2e/admin",
        "/foo/../admin",
        "//admin",
        "/%2fadmin",
        "/%2E%2e%2Fadmin",
        "/%2eenv",
        "/%2e%2e/.git/config",
        "//.git/config",
        "/%2f.git/config",
        "/%ff",
        "/%zz",
    ] {
        let (status, _, body) = http_get(ig.addr, "app.example.com", path, &[]).await;
        assert_eq!(status, 403, "{path}: {body}");
    }
    for path in [
        "/public?token=%73ecret",
        "/public?token=%73%65cret",
        "/public?token=%2F",
        "/public?token=%ff",
        "/public?token=%zz",
    ] {
        let (status, _, body) = http_get(ig.addr, "app.example.com", path, &[]).await;
        assert_eq!(status, 403, "{path}: {body}");
    }
    let (status, _, body) = http_get(ig.addr, "app.example.com", "/public", &[]).await;
    assert_eq!(status, 200, "unmatched path must reach the worker: {body}");
    assert!(body.contains("stub ok"), "{body}");

    state.set_routes(RouteTable::from_desired(&desired_with_policy(policy(
        "limit",
    ))));
    let (status, _, body) = http_get(ig.addr, "app.example.com", "/%61dmin", &[]).await;
    assert_eq!(
        status, 200,
        "first encoded equivalent must consume budget and pass: {body}"
    );
    let (status, _, body) = http_get(ig.addr, "app.example.com", "/foo/../admin", &[]).await;
    assert_eq!(
        status, 429,
        "normalized equivalent must share the limit budget: {body}"
    );

    ig.stop().await;
    handle.send(SupervisorCmd::Stop).await;
    wait_state(&rt, TenantState::Stopped, Duration::from_secs(8)).await;
    handle.join().await;
}
