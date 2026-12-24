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
fn network_ids_are_unique_across_tenants() {
    // A network id maps both tenants onto one runner bridge, so the runner
    // would refuse the whole assignment and block every tenant's containers
    // on the cell. The snapshot itself must be refused.
    let mut p = payload();
    p["tenants"].as_array_mut().unwrap().push(json!({
        "tenantId": "t2",
        "workers": [],
        "networks": [{"networkId": "env_a", "egress": "none"}]
    }));
    assert_eq!(check(&p).unwrap_err(), "DESIRED_DUPLICATE");

    // A duplicate inside one tenant is refused as well.
    let mut p = payload();
    p["tenants"][0]["networks"]
        .as_array_mut()
        .unwrap()
        .push(json!({"networkId": "env_a", "egress": "none"}));
    assert_eq!(check(&p).unwrap_err(), "DESIRED_DUPLICATE");

    // Distinct ids across tenants stay valid.
    let mut p = payload();
    p["tenants"].as_array_mut().unwrap().push(json!({
        "tenantId": "t2",
        "workers": [],
        "networks": [{"networkId": "env_c", "egress": "none"}]
    }));
    check(&p).unwrap();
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

fn with_tcp_port(p: &mut Value) {
    ctr(p)["ports"]
        .as_array_mut()
        .unwrap()
        .push(json!({"name": "pg", "containerPort": 5432, "protocol": "tcp"}));
}

#[test]
fn public_tcp_roundtrips_and_is_omitted_when_empty() {
    let mut p = payload();
    with_tcp_port(&mut p);
    ctr(&mut p)["publicTcp"] = json!([
        {"portName": "pg", "hostPort": 20003, "allowCidrs": ["198.51.100.7/32", "2001:db8::/32"]}
    ]);
    let d = check(&p).unwrap();
    let c = &d.tenants[0].standalone_containers[0];
    assert_eq!(c.public_tcp[0].host_port, 20003);
    assert_eq!(c.public_tcp[0].entry_error(&c.ports), None);
    assert_eq!(serde_json::to_value(&d).unwrap(), p);
    let plain = serde_json::to_value(check(&payload()).unwrap()).unwrap();
    assert!(plain["tenants"][0]["standaloneContainers"][0]
        .get("publicTcp")
        .is_none());
}

#[test]
fn stopped_roundtrips_and_is_omitted_when_false() {
    let mut p = payload();
    ctr(&mut p)["stopped"] = json!(true);
    let d = check(&p).unwrap();
    assert!(d.tenants[0].standalone_containers[0].stopped);
    assert_eq!(serde_json::to_value(&d).unwrap(), p);

    let plain = serde_json::to_value(check(&payload()).unwrap()).unwrap();
    assert!(plain["tenants"][0]["standaloneContainers"][0]
        .get("stopped")
        .is_none());

    // An explicit false is accepted and omitted again on the wire.
    let mut p = payload();
    ctr(&mut p)["stopped"] = json!(false);
    let d = check(&p).unwrap();
    assert!(!d.tenants[0].standalone_containers[0].stopped);
    assert!(
        serde_json::to_value(&d).unwrap()["tenants"][0]["standaloneContainers"][0]
            .get("stopped")
            .is_none()
    );
}

#[test]
fn tcp_ports_are_never_routed_bound_or_http_probed() {
    let cases: Vec<(&str, Mutation)> = vec![
        (
            "route to tcp port",
            Box::new(|p| {
                ctr(p)["routes"][0]["portName"] = json!("pg");
            }),
        ),
        (
            "http probe on tcp port",
            Box::new(|p| {
                ctr(p)["healthCheck"]["portName"] = json!("pg");
            }),
        ),
        (
            "containerService on tcp port",
            Box::new(|p| {
                p["tenants"][0]["workers"][0]["bindings"][0]["portName"] = json!("pg");
            }),
        ),
        (
            "publicTcp on undeclared port",
            Box::new(|p| {
                ctr(p)["publicTcp"] =
                    json!([{"portName": "nope", "hostPort": 20000, "allowCidrs": ["0.0.0.0/0"]}]);
            }),
        ),
    ];
    for (label, mutate) in cases {
        let mut p = payload();
        with_tcp_port(&mut p);
        mutate(&mut p);
        assert!(check(&p).is_err(), "{label} must be rejected");
    }
    // A tcp probe on a tcp port is fine.
    let mut p = payload();
    with_tcp_port(&mut p);
    ctr(&mut p)["healthCheck"] = json!({
        "kind": "tcp", "portName": "pg",
        "intervalSecs": 10, "timeoutSecs": 5, "retries": 3, "startPeriodSecs": 30
    });
    check(&p).unwrap();
}

#[test]
fn public_tcp_entry_errors_do_not_reject_the_payload() {
    // Entry-level problems are the runtime's skip-and-report, not a
    // payload rejection that would stop every container of the cell.
    for entry in [
        json!({"portName": "http", "hostPort": 20000, "allowCidrs": ["0.0.0.0/0"]}),
        json!({"portName": "pg", "hostPort": 80, "allowCidrs": ["0.0.0.0/0"]}),
        json!({"portName": "pg", "hostPort": 20000, "allowCidrs": []}),
        json!({"portName": "pg", "hostPort": 20000, "allowCidrs": ["10.0.0.1/8"]}),
        json!({"portName": "pg", "hostPort": 20000, "allowCidrs": ["nope"]}),
    ] {
        let mut p = payload();
        with_tcp_port(&mut p);
        ctr(&mut p)["publicTcp"] = json!([entry.clone()]);
        let d = check(&p).unwrap();
        let c = &d.tenants[0].standalone_containers[0];
        assert!(c.public_tcp[0].entry_error(&c.ports).is_some(), "{entry}");
    }
}

#[test]
fn cidr_parsing() {
    use snapshot_protocol::compute_desired::parse_cidr;
    for ok in [
        "0.0.0.0/0",
        "198.51.100.7/32",
        "10.0.0.0/8",
        "::/0",
        "2001:db8::/32",
        "::1/128",
    ] {
        assert!(parse_cidr(ok).is_some(), "{ok}");
    }
    for bad in [
        "10.0.0.1/8",
        "10.0.0.0",
        "10.0.0.0/33",
        "::/129",
        "a/1",
        "1.2.3.4/+1",
        "1.2.3.4/",
    ] {
        assert!(parse_cidr(bad).is_none(), "{bad}");
    }
}
