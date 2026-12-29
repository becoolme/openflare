//! Inbound TCP worker routes (`WorkerDesired.tcpRoutes`): wire shape,
//! byte-identical omission, structural validation, and the entry-level
//! skip-and-report rule.

use serde_json::{json, Value};
use snapshot_protocol::compute_desired::ComputeDesired;

fn worker(id: &str, name: &str) -> Value {
    json!({
        "workerId": id,
        "name": name,
        "activeVersion": {
            "versionId": "v1",
            "artifactDigest": "a".repeat(64),
            "compatibilityDate": "2026-11-01",
            "compatibilityFlags": []
        },
        "bindings": [],
        "routes": [],
        "crons": [],
        "durableObjectClasses": [],
        "queueConsumers": [],
        "quotas": {"cpuMs": 10, "memoryMb": 64, "subrequests": 0, "outboundConnections": 0}
    })
}

fn payload(workers: Vec<Value>) -> Value {
    json!({
        "schemaVersion": 1,
        "cellId": "cell-1",
        "revision": 7,
        "tenants": [{"tenantId": "t1", "workers": workers}]
    })
}

fn check(v: &Value) -> Result<ComputeDesired, &'static str> {
    let d: ComputeDesired = serde_json::from_value(v.clone()).expect("typed decode");
    d.validate().map_err(|e| e.code())?;
    Ok(d)
}

#[test]
fn routes_roundtrip_and_absence_stays_byte_identical() {
    let mut w = worker("w1", "echo");
    w["tcpRoutes"] = json!([{"port": 20000, "allowCidrs": ["0.0.0.0/0", "::/0"]}]);
    let d = check(&payload(vec![w])).unwrap();
    let route = &d.tenants[0].workers[0].tcp_routes[0];
    assert_eq!(route.port, 20000);
    assert_eq!(route.entry_error(), None);
    let back = serde_json::to_value(&d).unwrap();
    assert_eq!(
        back["tenants"][0]["workers"][0]["tcpRoutes"],
        json!([{"port": 20000, "allowCidrs": ["0.0.0.0/0", "::/0"]}])
    );

    let plain = check(&payload(vec![worker("w1", "echo")])).unwrap();
    let back = serde_json::to_value(&plain).unwrap();
    assert!(back["tenants"][0]["workers"][0].get("tcpRoutes").is_none());
}

#[test]
fn unknown_route_fields_are_rejected() {
    let mut w = worker("w1", "echo");
    w["tcpRoutes"] = json!([{"port": 20000, "allowCidrs": ["0.0.0.0/0"], "protocol": "udp"}]);
    assert!(serde_json::from_value::<ComputeDesired>(payload(vec![w])).is_err());
}

#[test]
fn duplicate_ports_reject_the_payload() {
    let mut a = worker("w1", "a");
    a["tcpRoutes"] = json!([{"port": 20000, "allowCidrs": ["0.0.0.0/0"]}]);
    let mut b = worker("w2", "b");
    b["tcpRoutes"] = json!([{"port": 20000, "allowCidrs": ["10.0.0.0/8"]}]);
    assert_eq!(
        check(&payload(vec![a, b])).unwrap_err(),
        "DESIRED_DUPLICATE"
    );
}

#[test]
fn too_many_routes_reject_the_payload() {
    let mut w = worker("w1", "echo");
    let routes: Vec<Value> = (0..17)
        .map(|i| json!({"port": 20000 + i, "allowCidrs": ["0.0.0.0/0"]}))
        .collect();
    w["tcpRoutes"] = json!(routes);
    assert_eq!(
        check(&payload(vec![w])).unwrap_err(),
        "DESIRED_CAPACITY_EXCEEDED"
    );
}

#[test]
fn entry_errors_do_not_reject_the_payload() {
    for entry in [
        json!({"port": 80, "allowCidrs": ["0.0.0.0/0"]}),
        json!({"port": 20000, "allowCidrs": []}),
        json!({"port": 20000, "allowCidrs": ["10.0.0.1/8"]}),
        json!({"port": 20000, "allowCidrs": ["nope"]}),
    ] {
        let mut w = worker("w1", "echo");
        w["tcpRoutes"] = json!([entry.clone()]);
        let d = check(&payload(vec![w])).unwrap();
        assert!(
            d.tenants[0].workers[0].tcp_routes[0]
                .entry_error()
                .is_some(),
            "{entry}"
        );
    }
    let mut w = worker("w1", "echo");
    let cidrs: Vec<String> = (0..33).map(|i| format!("10.0.{i}.0/24")).collect();
    w["tcpRoutes"] = json!([{"port": 20000, "allowCidrs": cidrs}]);
    let d = check(&payload(vec![w])).unwrap();
    assert!(d.tenants[0].workers[0].tcp_routes[0]
        .entry_error()
        .is_some());
}
