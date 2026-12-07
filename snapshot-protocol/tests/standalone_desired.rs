//! Standalone containers wire shape + fail-closed validation
//! (`networks`, `standaloneContainers`, worker `networkId`,
//! `containerService` bindings, top-level `containerDeletions`).

use serde_json::{json, Value};
use snapshot_protocol::compute_desired::{
    BindingDesired, ComputeDesired, ContainerRestartPolicy, EgressMode,
};

fn worker(network: Option<&str>, bindings: Value) -> Value {
    let mut w = json!({
        "workerId": "w1",
        "name": "web",
        "activeVersion": {
            "versionId": "v1",
            "artifactDigest": "a".repeat(64),
            "compatibilityDate": "2026-11-01",
            "compatibilityFlags": []
        },
        "bindings": bindings,
        "routes": [{"hostname": "web.example.com"}],
        "crons": [],
        // Pre-existing always-serialized worker fields.
        "durableObjectClasses": [],
        "queueConsumers": [],
        "quotas": {"cpuMs": 10, "memoryMb": 64, "subrequests": 0, "outboundConnections": 0}
    });
    if let Some(n) = network {
        w["networkId"] = json!(n);
    }
    w
}

fn container() -> Value {
    json!({
        "containerId": "ctr_1",
        "name": "api",
        "networkId": "env_a",
        "deploymentId": "dep_1",
        "image": format!("ghcr.io/a/b@sha256:{}", "a".repeat(64)),
        "command": ["/bin/server"],
        "args": ["--port", "8080"],
        "env": [
            {"name": "LOG_LEVEL", "value": "info"},
            {"name": "DB_URL", "secretRef": "ctrsec:ctr_1:DB_URL", "asFile": true}
        ],
        "ports": [
            {"name": "http", "containerPort": 8080, "protocol": "http"},
            {"name": "admin", "containerPort": 9090, "protocol": "http"}
        ],
        "routes": [{"hostname": "api.example.com", "portName": "http"}],
        "instance": {"vcpuMicros": 1000000, "memoryMib": 1024, "diskMb": 4000},
        "replicas": 1,
        "healthCheck": {
            "kind": "http", "portName": "http", "path": "/healthz",
            "intervalSecs": 10, "timeoutSecs": 5, "retries": 3, "startPeriodSecs": 10
        },
        "volumes": [{"volumeId": "vol_1", "mountPath": "/data", "readOnly": false}],
        "restartPolicy": "always",
        "readonlyRootfs": true
    })
}

fn payload() -> Value {
    json!({
        "schemaVersion": 1,
        "cellId": "cell-1",
        "revision": 7,
        "tenants": [{
            "tenantId": "t1",
            "workers": [worker(
                Some("env_a"),
                json!([{"type": "containerService", "name": "API", "containerId": "ctr_1", "portName": "http"}])
            )],
            "networks": [
                {"networkId": "env_a", "egress": "internet"},
                {"networkId": "env_b", "egress": "none"}
            ],
            "standaloneContainers": [container()]
        }],
        "containerDeletions": [
            {"tenantId": "t1", "containerId": "ctr_old", "revision": 6},
            {"tenantId": "t1", "containerId": "ctr_old", "volumeId": "vol_9", "revision": 6}
        ]
    })
}

fn parse(v: &Value) -> ComputeDesired {
    serde_json::from_value(v.clone()).expect("typed decode")
}

/// Decode + validate; `Err(code)` on a semantic rejection.
fn check(v: &Value) -> Result<ComputeDesired, &'static str> {
    let d = parse(v);
    d.validate().map_err(|e| e.code())?;
    Ok(d)
}

type Mutation = Box<dyn Fn(&mut Value)>;

fn ctr(p: &mut Value) -> &mut Value {
    &mut p["tenants"][0]["standaloneContainers"][0]
}

#[test]
fn full_payload_validates_and_roundtrips() {
    let d = check(&payload()).unwrap();
    let t = &d.tenants[0];
    assert_eq!(t.networks.len(), 2);
    assert_eq!(t.networks[1].egress, EgressMode::None);
    assert_eq!(t.workers[0].network_id.as_deref(), Some("env_a"));
    let c = &t.standalone_containers[0];
    assert_eq!(c.restart_policy, ContainerRestartPolicy::Always);
    assert!(c.readonly_rootfs);
    assert!(c.env[1].as_file);
    assert!(matches!(
        t.workers[0].bindings[0],
        BindingDesired::ContainerService(_)
    ));
    assert_eq!(d.container_deletions.len(), 2);
    let back = serde_json::to_value(&d).unwrap();
    assert_eq!(back, payload());
}

#[test]
fn legacy_payload_stays_byte_identical() {
    let mut p = payload();
    let t = p["tenants"][0].as_object_mut().unwrap();
    t.remove("networks");
    t.remove("standaloneContainers");
    t.insert("workers".into(), json!([worker(None, json!([]))]));
    p.as_object_mut().unwrap().remove("containerDeletions");
    let d = check(&p).unwrap();
    let back = serde_json::to_value(&d).unwrap();
    assert_eq!(back, p, "new fields must be omitted when empty");
    assert!(back["tenants"][0]["workers"][0].get("networkId").is_none());
}

#[test]
fn unknown_fields_fail_closed() {
    for (path, field) in [
        ("container", "privileged"),
        ("container", "capAdd"),
        ("network", "bogus"),
        ("deletion", "workerId"),
    ] {
        let mut p = payload();
        let target = match path {
            "container" => ctr(&mut p),
            "network" => &mut p["tenants"][0]["networks"][0],
            _ => &mut p["containerDeletions"][0],
        };
        target[field] = json!(true);
        assert!(
            serde_json::from_value::<ComputeDesired>(p).is_err(),
            "{path}.{field} must be rejected"
        );
    }
    let mut p = payload();
    p["tenants"][0]["networks"][0]["egress"] = json!("host");
    assert!(serde_json::from_value::<ComputeDesired>(p).is_err());
}

#[test]
fn rejects_bad_containers() {
    let cases: Vec<(&str, Mutation)> = vec![
        (
            "env value and secretRef",
            Box::new(|p| {
                ctr(p)["env"][0]["secretRef"] = json!("ctrsec:ctr_1:X");
            }),
        ),
        (
            "env neither",
            Box::new(|p| {
                ctr(p)["env"][0] = json!({"name": "X"});
            }),
        ),
        (
            "asFile with value",
            Box::new(|p| {
                ctr(p)["env"][0]["asFile"] = json!(true);
            }),
        ),
        (
            "bad env name",
            Box::new(|p| {
                ctr(p)["env"][0]["name"] = json!("1BAD");
            }),
        ),
        (
            "replicas>1 with volumes",
            Box::new(|p| {
                ctr(p)["replicas"] = json!(2);
            }),
        ),
        (
            "replicas 0",
            Box::new(|p| {
                ctr(p)["replicas"] = json!(0);
            }),
        ),
        (
            "replicas 9",
            Box::new(|p| {
                ctr(p)["volumes"] = json!([]);
                ctr(p)["replicas"] = json!(9);
            }),
        ),
        (
            "/proc mount",
            Box::new(|p| {
                ctr(p)["volumes"][0]["mountPath"] = json!("/proc/x");
            }),
        ),
        (
            "/run/secrets mount",
            Box::new(|p| {
                ctr(p)["volumes"][0]["mountPath"] = json!("/run/secrets");
            }),
        ),
        (
            "root mount",
            Box::new(|p| {
                ctr(p)["volumes"][0]["mountPath"] = json!("/");
            }),
        ),
        (
            "relative mount",
            Box::new(|p| {
                ctr(p)["volumes"][0]["mountPath"] = json!("data");
            }),
        ),
        (
            "dotdot mount",
            Box::new(|p| {
                ctr(p)["volumes"][0]["mountPath"] = json!("/data/../etc");
            }),
        ),
        (
            "image without digest",
            Box::new(|p| {
                ctr(p)["image"] = json!("ghcr.io/a/b:latest");
            }),
        ),
        (
            "undeclared network",
            Box::new(|p| {
                ctr(p)["networkId"] = json!("env_zzz");
            }),
        ),
        (
            "bad name",
            Box::new(|p| {
                ctr(p)["name"] = json!("API_");
            }),
        ),
        (
            "http check without path",
            Box::new(|p| {
                ctr(p)["healthCheck"]
                    .as_object_mut()
                    .unwrap()
                    .remove("path");
            }),
        ),
        (
            "tcp check with path",
            Box::new(|p| {
                ctr(p)["healthCheck"]["kind"] = json!("tcp");
            }),
        ),
        (
            "check timeout > interval",
            Box::new(|p| {
                ctr(p)["healthCheck"]["timeoutSecs"] = json!(20);
            }),
        ),
        (
            "check undeclared port",
            Box::new(|p| {
                ctr(p)["healthCheck"]["portName"] = json!("nope");
            }),
        ),
        (
            "route undeclared port",
            Box::new(|p| {
                ctr(p)["routes"][0]["portName"] = json!("nope");
            }),
        ),
        (
            "duplicate port name",
            Box::new(|p| {
                ctr(p)["ports"][1]["name"] = json!("http");
            }),
        ),
        (
            "duplicate container port",
            Box::new(|p| {
                ctr(p)["ports"][1]["containerPort"] = json!(8080);
            }),
        ),
        (
            "no ports",
            Box::new(|p| {
                ctr(p)["ports"] = json!([]);
                ctr(p)["routes"] = json!([]);
                ctr(p).as_object_mut().unwrap().remove("healthCheck");
            }),
        ),
        (
            "empty command",
            Box::new(|p| {
                ctr(p)["command"] = json!([]);
            }),
        ),
        (
            "NUL in arg",
            Box::new(|p| {
                ctr(p)["args"][0] = json!("a\u{0}b");
            }),
        ),
    ];
    for (label, mutate) in cases {
        let mut p = payload();
        mutate(&mut p);
        assert!(check(&p).is_err(), "{label} must be rejected");
    }
}

#[test]
fn hostnames_are_unique_across_workers_and_containers() {
    let mut p = payload();
    ctr(&mut p)["routes"][0]["hostname"] = json!("web.example.com");
    assert_eq!(check(&p).unwrap_err(), "DESIRED_DUPLICATE");
}

#[test]
fn container_names_unique_per_network_only() {
    let mut p = payload();
    let mut second = container();
    second["containerId"] = json!("ctr_2");
    second["routes"] = json!([]);
    second["volumes"] = json!([]);
    p["tenants"][0]["standaloneContainers"]
        .as_array_mut()
        .unwrap()
        .push(second.clone());
    assert!(check(&p).is_err(), "same name, same network");

    second["networkId"] = json!("env_b");
    p["tenants"][0]["standaloneContainers"][1] = second.clone();
    check(&p).expect("same name on another network is fine");

    second["containerId"] = json!("ctr_1");
    p["tenants"][0]["standaloneContainers"][1] = second;
    assert!(check(&p).is_err(), "duplicate containerId");
}

#[test]
fn worker_network_must_be_declared() {
    let mut p = payload();
    p["tenants"][0]["workers"][0]["networkId"] = json!("env_zzz");
    assert_eq!(check(&p).unwrap_err(), "DESIRED_NETWORK_SCOPE");
}

#[test]
fn container_service_binding_scope() {
    // Worker without a network.
    let mut p = payload();
    p["tenants"][0]["workers"][0]
        .as_object_mut()
        .unwrap()
        .remove("networkId");
    assert_eq!(check(&p).unwrap_err(), "DESIRED_CONTAINER_SERVICE_TARGET");

    // Worker on another network.
    let mut p = payload();
    p["tenants"][0]["workers"][0]["networkId"] = json!("env_b");
    assert_eq!(check(&p).unwrap_err(), "DESIRED_CONTAINER_SERVICE_TARGET");

    // Unknown container.
    let mut p = payload();
    p["tenants"][0]["workers"][0]["bindings"][0]["containerId"] = json!("ctr_x");
    assert_eq!(check(&p).unwrap_err(), "DESIRED_CONTAINER_SERVICE_TARGET");

    // Unknown port.
    let mut p = payload();
    p["tenants"][0]["workers"][0]["bindings"][0]["portName"] = json!("grpc");
    assert_eq!(check(&p).unwrap_err(), "DESIRED_CONTAINER_SERVICE_TARGET");

    // Port name omitted → first http port, fine.
    let mut p = payload();
    p["tenants"][0]["workers"][0]["bindings"][0]
        .as_object_mut()
        .unwrap()
        .remove("portName");
    check(&p).unwrap();
}

#[test]
fn container_deletions_are_validated() {
    let mut p = payload();
    p["containerDeletions"][1]
        .as_object_mut()
        .unwrap()
        .remove("volumeId");
    assert_eq!(check(&p).unwrap_err(), "DESIRED_DUPLICATE");

    let mut p = payload();
    p["containerDeletions"][0]["revision"] = json!(0);
    assert!(check(&p).is_err());

    let mut p = payload();
    p["containerDeletions"][0]["containerId"] = json!("bad id/");
    assert!(check(&p).is_err());
}
