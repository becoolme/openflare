//! Standalone containers: `containerService` bindings render as workerd
//! HTTP `external` services whose `--external-addr` is the runner's
//! per-port unix socket; S11 network isolation fails the worker closed.

mod common;

use common::*;
use of_config::*;
use serde_json::{json, Value};
use snapshot_protocol::compute_desired::TenantDesired;

fn bs() -> Vec<VersionBundle> {
    vec![bundle_main(), bundle_aux()]
}

fn container(id: &str, network: &str) -> Value {
    json!({
        "containerId": id,
        "name": "api",
        "networkId": network,
        "deploymentId": "dep_1",
        "image": format!("ghcr.io/a/b@sha256:{}", "a".repeat(64)),
        "ports": [
            {"name": "http", "containerPort": 8080, "protocol": "http"},
            {"name": "admin", "containerPort": 9090, "protocol": "http"}
        ],
        "routes": [],
        "instance": {"vcpuMicros": 1000000, "memoryMib": 512, "diskMb": 1000},
        "replicas": 1,
        "restartPolicy": "always"
    })
}

/// `w-alpha-1` gets `binding` (plus `networkId` when given); `w-alpha-2`
/// stays a plain worker so exclusion never empties the tenant.
fn tenant_with(worker_network: Option<&str>, binding: Value) -> TenantDesired {
    let mut v = serde_json::to_value(tenant()).unwrap();
    if let Some(n) = worker_network {
        v["workers"][0]["networkId"] = json!(n);
    }
    v["workers"][0]["bindings"]
        .as_array_mut()
        .unwrap()
        .push(binding);
    v["networks"] = json!([
        {"networkId": "env_a", "egress": "internet"},
        {"networkId": "env_b", "egress": "none"}
    ]);
    v["standaloneContainers"] = json!([container("ctr_1", "env_a")]);
    serde_json::from_value(v).unwrap()
}

fn params() -> RuntimeParams {
    let mut p = runtime_params();
    p.container_runtime_dir = "/run/openflare/containers".into();
    p
}

fn binding(port: Option<&str>) -> Value {
    let mut b = json!({"type": "containerService", "name": "API_CTR", "containerId": "ctr_1"});
    if let Some(p) = port {
        b["portName"] = json!(p);
    }
    b
}

#[test]
fn renders_external_service_on_the_runner_socket() {
    let t = tenant_with(Some("env_a"), binding(Some("admin")));
    let r = render_tenant_config(&input(&t, &bs(), &params())).unwrap();
    assert!(r.skipped_workers.is_empty(), "{:?}", r.skipped_reasons);
    assert!(
        r.text
            .contains("(name = \"API_CTR\", service = (name = \"ctr/ctr_1/admin\")),"),
        "{}",
        r.text
    );
    assert!(
        r.text
            .contains("(name = \"ctr/ctr_1/admin\", external = (http = ())),"),
        "{}",
        r.text
    );
    let addr = r
        .external_addrs
        .iter()
        .find(|a| a.service == "ctr/ctr_1/admin")
        .expect("external addr");
    assert_eq!(
        addr.address,
        "unix:/run/openflare/containers/team-alpha/ctr_1/admin.sock"
    );
    // The socket path never leaks into the config text itself.
    assert!(!r.text.contains("/run/openflare/containers"), "{}", r.text);
}

#[test]
fn absent_port_resolves_to_first_http_port_and_dedupes() {
    let mut t = tenant_with(Some("env_a"), binding(None));
    // A second binding to the same target shares one external service.
    let mut dup = t.workers[0].bindings.last().unwrap().clone();
    if let snapshot_protocol::compute_desired::BindingDesired::ContainerService(b) = &mut dup {
        b.name = "API_CTR2".into();
        b.port_name = Some("http".into());
    }
    t.workers[0].bindings.push(dup);
    let r = render_tenant_config(&input(&t, &bs(), &params())).unwrap();
    assert!(r.skipped_workers.is_empty(), "{:?}", r.skipped_reasons);
    assert!(r
        .text
        .contains("(name = \"API_CTR\", service = (name = \"ctr/ctr_1/http\")),"));
    assert!(r
        .text
        .contains("(name = \"API_CTR2\", service = (name = \"ctr/ctr_1/http\")),"));
    assert_eq!(
        r.text
            .matches("(name = \"ctr/ctr_1/http\", external = (http = ())),")
            .count(),
        1
    );
    assert_eq!(
        r.external_addrs
            .iter()
            .filter(|a| a.service.starts_with("ctr/"))
            .count(),
        1
    );
}

fn assert_excluded(t: &TenantDesired, p: &RuntimeParams, code: &str, detail: &str) {
    let r = render_tenant_config(&input(t, &bs(), p)).unwrap();
    assert_eq!(r.skipped_workers, vec!["w-alpha-1".to_string()]);
    let reason = &r.skipped_reasons[0];
    assert_eq!(reason.code, code, "{reason:?}");
    assert!(reason.detail.contains(detail), "{reason:?}");
    // Nothing container-shaped is emitted for the excluded worker.
    assert!(!r.text.contains("ctr/"), "{}", r.text);
    assert!(r
        .external_addrs
        .iter()
        .all(|a| !a.service.starts_with("ctr/")));
}

#[test]
fn network_mismatch_is_rejected() {
    let t = tenant_with(Some("env_b"), binding(Some("http")));
    assert_excluded(
        &t,
        &params(),
        "CONFIG_CONTAINER_SERVICE_TARGET",
        "networkId",
    );
}

#[test]
fn project_less_worker_is_rejected() {
    let t = tenant_with(None, binding(Some("http")));
    assert_excluded(
        &t,
        &params(),
        "CONFIG_CONTAINER_SERVICE_TARGET",
        "networkId",
    );
}

#[test]
fn missing_container_is_rejected() {
    let t = tenant_with(
        Some("env_a"),
        json!({"type": "containerService", "name": "API_CTR", "containerId": "ctr_nope"}),
    );
    assert_excluded(
        &t,
        &params(),
        "CONFIG_CONTAINER_SERVICE_TARGET",
        "container",
    );
}

#[test]
fn missing_port_is_rejected() {
    let t = tenant_with(Some("env_a"), binding(Some("grpc")));
    assert_excluded(&t, &params(), "CONFIG_CONTAINER_SERVICE_TARGET", "portName");
}

#[test]
fn unconfigured_runtime_dir_fails_closed() {
    let t = tenant_with(Some("env_a"), binding(Some("http")));
    assert_excluded(
        &t,
        &runtime_params(),
        "CONFIG_INVALID_IDENTIFIER",
        "containerRuntimeDir",
    );
}

#[test]
fn socket_path_over_sun_len_fails_closed() {
    let t = tenant_with(Some("env_a"), binding(Some("http")));
    let mut p = params();
    p.container_runtime_dir = format!("/{}", "d".repeat(90));
    assert_excluded(&t, &p, "CONFIG_INVALID_IDENTIFIER", "socketPathSUNLEN");
}

#[test]
fn dot_container_ids_are_excluded_before_the_socket_join() {
    for bad in [".", ".."] {
        let mut t = tenant_with(Some("env_a"), binding(Some("http")));
        t.standalone_containers[0].container_id = bad.into();
        for binding in &mut t.workers[0].bindings {
            if let snapshot_protocol::compute_desired::BindingDesired::ContainerService(b) = binding
            {
                b.container_id = bad.into();
            }
        }
        assert_excluded(
            &t,
            &params(),
            "CONFIG_INVALID_IDENTIFIER",
            "containerSocket.containerId",
        );
    }
}
