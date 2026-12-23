//! DO-reachability taint tests for early flip (MIG-13).

use super::*;

// ---- MIG-13: DO-reachability taint for early-flip ----

fn taint_tenant(
    workers: Vec<snapshot_protocol::compute_desired::WorkerDesired>,
) -> std::collections::BTreeSet<String> {
    do_tainted_workers(&snapshot_protocol::compute_desired::TenantDesired {
        networks: Vec::new(),
        edge_security: None,
        standalone_containers: Vec::new(),
        tenant_id: "t".into(),
        workers,
        flagship_apps: Vec::new(),
    })
}

#[test]
fn taint_marks_do_declarers_and_do_binding_callers() {
    use snapshot_protocol::compute_desired::{BindingDesired, DoBindingDesired};
    // w0 declares a DO class; w1 binds it cross-worker; w2 plain.
    let tainted = taint_tenant(vec![
        taint_worker("w0", vec![], true),
        taint_worker(
            "w1",
            vec![BindingDesired::DurableObject(DoBindingDesired {
                name: "D".into(),
                class_name: "C".into(),
                service_worker_id: Some("w0".into()),
            })],
            false,
        ),
        taint_worker("w2", vec![], false),
    ]);
    assert!(tainted.contains("w0"), "declarer tainted");
    assert!(tainted.contains("w1"), "cross-worker DO caller tainted");
    assert!(!tainted.contains("w2"), "unrelated worker flips early");
}

#[test]
fn taint_propagates_through_service_bindings() {
    use snapshot_protocol::compute_desired::{BindingDesired, ServiceBinding};
    // w0 DO declarer <- w1 service-binds w0 <- w2 service-binds w1.
    let tainted = taint_tenant(vec![
        taint_worker("w0", vec![], true),
        taint_worker(
            "w1",
            vec![BindingDesired::Service(ServiceBinding {
                name: "S".into(),
                worker_id: "w0".into(),
                entrypoint: None,
                props: None,
            })],
            false,
        ),
        taint_worker(
            "w2",
            vec![BindingDesired::Service(ServiceBinding {
                name: "S".into(),
                worker_id: "w1".into(),
                entrypoint: None,
                props: None,
            })],
            false,
        ),
    ]);
    assert_eq!(
        tainted,
        ["w0", "w1", "w2"].into_iter().map(String::from).collect(),
        "transitive service-binding callers reach the namespace"
    );
}

/// MIG-13: aborting a switch with NO live generation must clear
/// every published route map — otherwise early-flip slots of a
/// killed warm generation stay routable and held requests resolve
/// to dead sockets.
#[tokio::test]
async fn abort_pending_clears_early_maps_without_active() {
    let mut actor = test_actor(SupervisorDeps::default());
    actor.runtime.test_install(BTreeMap::from([(
        "w0".to_string(),
        crate::endpoint::WorkerEndpoint::Unix(PathBuf::from("/nonexistent/w0.sock")),
    )]));
    assert!(!actor.runtime.routing.load().is_empty());
    actor.abort_pending();
    assert!(
        actor.runtime.routing.load().is_empty(),
        "no live generation -> early-flip routes must not survive the abort"
    );
    assert!(actor.runtime.qconsumer_routing.load().is_empty());
    assert!(actor.runtime.cron_routing.load().is_empty());
}

#[test]
fn taint_empty_when_no_do() {
    let tainted = taint_tenant(vec![
        taint_worker("w0", vec![], false),
        taint_worker("w1", vec![], false),
    ]);
    assert!(tainted.is_empty());
}

#[test]
fn taint_marks_worker_loader_holders() {
    use snapshot_protocol::compute_desired::{BindingDesired, WorkerLoaderBinding};
    // A loader holder can fetch DO classes out of dynamic code —
    // an actor-namespace path the static graph cannot see.
    let tainted = taint_tenant(vec![
        taint_worker(
            "w0",
            vec![BindingDesired::WorkerLoader(WorkerLoaderBinding {
                name: "LOADER".into(),
            })],
            false,
        ),
        taint_worker("w1", vec![], false),
    ]);
    assert!(tainted.contains("w0"), "loader holder tainted");
    assert!(!tainted.contains("w1"), "unrelated worker untainted");
}
