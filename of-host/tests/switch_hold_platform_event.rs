//! #1268: switch-hold rejection platform events name the reject reason.

mod common;

use common::*;
use of_host::ingress::IngressState;
use of_host::route::RouteTable;
use of_host::state::TenantState;
use of_host::supervisor::{SupervisorCmd, TenantRegistry, TenantRuntime};
use std::collections::BTreeMap;
use std::time::Duration;

fn desired_with_routes() -> snapshot_protocol::compute_desired::ComputeDesired {
    snapshot_protocol::compute_desired::ComputeDesired {
        container_deletions: Vec::new(),
        schema_version: 1,
        cell_id: "cell".into(),
        revision: 1,
        tenants: vec![
            tenant("t1", vec![worker("w1", "App.Example.com", "d1")]),
            tenant("t2", vec![worker("w2", "b.example.com", "d2")]),
        ],
        deletions: vec![],
    }
}

/// #1268: a switch-hold rejection surfaces as `worker_unavailable`
/// (503) and its platform log event in the hub names the reject reason
/// (`timeout` for budget expiry, `capacity` at the hold ceiling) so
/// `of logs` can tell them apart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn switch_hold_rejects_include_reason_in_platform_event() {
    let registry = TenantRegistry::new();
    let rt = TenantRuntime::new("t1");
    registry.insert("t1".to_string(), rt.clone());
    let mut fx = Fixture::new();
    let spec = fx.stub_spec("t1", &["w1"], &[]);
    let handle = spawn(&rt, spec);
    wait_state(&rt, TenantState::Ready, Duration::from_secs(8)).await;

    let mut limits = of_host::logs::HubLimits::default();
    limits.platform_min_interval = Duration::ZERO;
    let hub = of_host::logs::LogHub::with_pepper(limits, "pep");
    hub.register_tenant(&["w1".into()], &[]);

    let state = IngressState::new(
        registry.clone(),
        Duration::from_secs(5),
        Duration::from_millis(500),
        1024,
    )
    .with_switch_hold(Duration::from_millis(80), 256, 1 << 20);
    state.set_routes(RouteTable::from_desired(&desired_with_routes()));
    state.set_log_hub(hub.clone());
    let ig = start_ingress(&state).await;

    // Open the switch window: routes empty, gate active.
    rt.switch_gate.begin();
    rt.test_install(BTreeMap::new());
    let (status, _, _) = http_get(ig.addr, "app.example.com", "/", &[]).await;
    assert_eq!(status, 503);

    // Capacity rejection on a second switch window with maxReqs = 1 and
    // the single permit already held.
    rt.switch_gate.end();
    let capped = state.with_switch_hold(Duration::from_secs(5), 1, 1 << 20);
    capped.set_log_hub(hub.clone());
    let ig2 = start_ingress(&capped).await;
    rt.switch_gate.begin();
    rt.test_install(BTreeMap::new());
    assert!(
        rt.switch_gate.try_hold(0, 1, 1 << 20),
        "occupy the only permit"
    );
    let (status, _, _) = http_get(ig2.addr, "app.example.com", "/", &[]).await;
    assert_eq!(status, 503);
    rt.switch_gate.end();
    ig.stop().await;
    ig2.stop().await;

    let d = hub.drain(None, 0, 20);
    let worker_unavailable: Vec<_> = d
        .records
        .iter()
        .filter(|r| r.level == "platform" && r.code.as_deref() == Some("worker_unavailable"))
        .collect();
    assert_eq!(
        worker_unavailable.len(),
        2,
        "expected timeout and capacity platform events: {:?}",
        d.records
    );
    assert!(
        worker_unavailable
            .iter()
            .any(|r| r.status == Some(503) && r.message.contains("reason=timeout")),
        "timeout reject event missing: {:?}",
        worker_unavailable
    );
    assert!(
        worker_unavailable
            .iter()
            .any(|r| r.status == Some(503) && r.message.contains("reason=capacity")),
        "capacity reject event missing: {:?}",
        worker_unavailable
    );

    handle.send(SupervisorCmd::Stop).await;
    wait_state(&rt, TenantState::Stopped, Duration::from_secs(8)).await;
    handle.join().await;
}

/// #1268: switch-hold rejections keep the `worker_unavailable` wire
/// code/status, and the platform log message names the reject reason.
#[test]
fn switch_hold_reject_reason_is_in_the_platform_message() {
    use of_host::ingress::IngressError;
    use of_host::logs::PlatformCode as C;
    use of_host::supervisor::SwitchHoldReject;

    for (reason, label) in [
        (SwitchHoldReject::Timeout, "reason=timeout"),
        (SwitchHoldReject::Capacity, "reason=capacity"),
    ] {
        let e = IngressError::WorkerUnavailableHold(reason);
        assert_eq!(e.to_string(), "worker_unavailable");
        assert_eq!(
            e.status_and_detail().0,
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(e.platform_code(), Some(C::WorkerUnavailable));
        assert_eq!(e.metric_reason(), Some("worker_unavailable"));
        let message = e.platform_message();
        assert!(message.contains("worker_unavailable"), "{message}");
        assert!(message.contains(label), "{message}");
    }
    assert_eq!(
        IngressError::WorkerUnavailable.platform_message(),
        "request failed: worker_unavailable"
    );
}
