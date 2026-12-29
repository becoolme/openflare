//! Worker TCP routes: a worker with `tcpRoutes` gets one raw `tcp = ()`
//! socket on `<socketDir>/<workerId>-tcp.sock` bound to its own worker
//! service (workerd dispatches each connection to `connect()`); a worker
//! without routes renders byte-identically.

mod common;

use common::*;
use of_config::*;
use snapshot_protocol::compute_desired::WorkerTcpRouteDesired;

fn bs() -> Vec<VersionBundle> {
    vec![bundle_main(), bundle_aux()]
}

#[test]
fn no_routes_no_tcp_socket() {
    let t = tenant();
    let params = runtime_params();
    let r = render_tenant_config(&input(&t, &bs(), &params)).unwrap();
    assert!(!r.text.contains("tcp = ()"), "{}", r.text);
    assert!(!r.text.contains("sock-tcp-"), "{}", r.text);
}

#[test]
fn routes_emit_one_tcp_socket_per_worker() {
    let base = tenant();
    let params = runtime_params();
    let before = render_tenant_config(&input(&base, &bs(), &params)).unwrap();

    let mut t = base.clone();
    t.workers[0].tcp_routes = vec![
        WorkerTcpRouteDesired {
            port: 20001,
            allow_cidrs: vec!["0.0.0.0/0".into()],
        },
        WorkerTcpRouteDesired {
            port: 20002,
            allow_cidrs: vec!["10.0.0.0/8".into()],
        },
    ];
    let id = t.workers[0].worker_id.clone();
    let r = render_tenant_config(&input(&t, &bs(), &params)).unwrap();
    let out = &r.text;
    let expected = format!(
        "(name = \"sock-tcp-{id}\", address = \"unix:{}/{id}-tcp.sock\", tcp = (), service = \"worker-{id}\")",
        params.socket_dir
    );
    assert_eq!(out.matches(&expected).count(), 1, "{out}");
    assert_eq!(out.matches("tcp = ()").count(), 1, "{out}");
    // The only difference from the route-less render is that one line.
    let without: String = out
        .lines()
        .filter(|l| !l.contains("sock-tcp-"))
        .map(|l| format!("{l}\n"))
        .collect();
    let before_lines: String = before.text.lines().map(|l| format!("{l}\n")).collect();
    assert_eq!(without, before_lines);
}
