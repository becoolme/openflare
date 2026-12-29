use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use snapshot_protocol::cell_capabilities::TcpIngressCapability;
use snapshot_protocol::compute_desired::ComputeDesired;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

use super::*;
use crate::endpoint::WorkerEndpoint;
use crate::supervisor::{SwitchHoldParams, TenantRegistry, TenantRuntime};

const RANGE: TcpIngressCapability = TcpIngressCapability {
    port_range: [20000, 20099],
};

fn worker(id: &str, routes: Value) -> Value {
    json!({
        "workerId": id,
        "name": id,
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
        "quotas": {"cpuMs": 10, "memoryMb": 64, "subrequests": 0, "outboundConnections": 0},
        "tcpRoutes": routes
    })
}

fn desired(workers: Vec<Value>) -> ComputeDesired {
    serde_json::from_value(json!({
        "schemaVersion": 1,
        "cellId": "cell-1",
        "revision": 7,
        "tenants": [{"tenantId": "t1", "workers": workers}]
    }))
    .expect("typed decode")
}

fn route(port: u16) -> Value {
    json!({"port": port, "allowCidrs": ["0.0.0.0/0"]})
}

#[test]
fn from_desired_keeps_valid_routes_and_skips_the_rest() {
    let mut preview = worker("w-prev", json!([route(20005)]));
    preview["preview"] = json!({"workerId": "w1", "versionId": "v1"});
    let d = desired(vec![
        worker("w1", json!([route(20000), route(20001)])),
        worker(
            "w2",
            json!([route(20001), route(30000), {"port": 20002, "allowCidrs": []}]),
        ),
        preview,
    ]);
    let r = WorkerTcpRoutes::from_desired(&d, &RANGE);
    assert_eq!(
        r.routes.keys().copied().collect::<Vec<_>>(),
        vec![20000, 20001]
    );
    assert_eq!(r.routes[&20001].worker_id, "w1");
    assert_eq!(r.routes[&20000].tenant_id, "t1");
    let reasons: Vec<(u16, &str)> = r.rejected.iter().map(|x| (x.port, x.reason)).collect();
    assert_eq!(reasons.len(), 4, "{reasons:?}");
    assert!(reasons.contains(&(20001, "port already routed")));
    assert!(reasons.contains(&(30000, "port outside the node's tcpIngress range")));
    assert!(reasons.contains(&(20002, "allowCidrs must have 1..=32 entries")));
    assert!(reasons.contains(&(20005, "preview workers take no TCP routes")));
}

fn short_tempdir() -> tempfile::TempDir {
    // unix socket paths are capped near 104 bytes; keep the root short.
    tempfile::Builder::new()
        .prefix("wtcp")
        .tempdir_in("/tmp")
        .unwrap()
}

fn limits() -> Limits {
    Limits {
        idle_timeout: Duration::from_secs(30),
        max_lifetime: Duration::from_secs(60),
        accept_timeout: Duration::from_secs(5),
        max_per_tenant: 8,
    }
}

fn ingress(dir: &Path, registry: Arc<TenantRegistry>, limits: Limits) -> WorkerTcpIngress {
    WorkerTcpIngress::with_limits(
        dir.join("ingress"),
        RANGE,
        registry,
        SwitchHoldParams::default(),
        limits,
        64,
    )
    .unwrap()
}

fn read_map(ingress: &WorkerTcpIngress) -> of_container_gateway::public_tcp::PublicTcpMap {
    let bytes = std::fs::read(ingress.map_path()).unwrap();
    of_container_gateway::public_tcp::PublicTcpMap::parse(&bytes)
        .expect("of-tcp-ingress accepts the map")
}

#[tokio::test]
async fn apply_binds_sockets_and_writes_a_map_of_tcp_ingress_accepts() {
    let tmp = short_tempdir();
    let ing = ingress(tmp.path(), TenantRegistry::new(), limits());
    assert!(
        read_map(&ing).entries.is_empty(),
        "starts from an empty map"
    );

    ing.apply(ing.routes_from(&desired(vec![worker(
        "w1",
        json!([route(20000), route(20001)]),
    )])));
    let map = read_map(&ing);
    assert_eq!(map.entries.len(), 2);
    assert_eq!(map.entries[0].host_port, 20000);
    assert_eq!(map.entries[0].container_id, "w1");
    assert_eq!(map.entries[0].socket, ing.socket_path(20000));
    assert!(ing.socket_path(20000).exists() && ing.socket_path(20001).exists());

    // Route removed ⇒ socket and map entry go.
    ing.apply(ing.routes_from(&desired(vec![worker("w1", json!([route(20001)]))])));
    let map = read_map(&ing);
    assert_eq!(
        map.entries.iter().map(|e| e.host_port).collect::<Vec<_>>(),
        vec![20001]
    );
    assert!(!ing.socket_path(20000).exists());
    assert!(ing.socket_path(20001).exists());
}

#[tokio::test]
async fn unknown_tenant_connection_is_closed() {
    let tmp = short_tempdir();
    let ing = ingress(tmp.path(), TenantRegistry::new(), limits());
    ing.apply(ing.routes_from(&desired(vec![worker("w1", json!([route(20000)]))])));
    let mut c = UnixStream::connect(ing.socket_path(20000)).await.unwrap();
    let mut buf = [0u8; 1];
    let n = tokio::time::timeout(Duration::from_secs(5), c.read(&mut buf))
        .await
        .expect("closed promptly")
        .unwrap_or(0);
    assert_eq!(n, 0);
}

/// A tenant whose worker `w1` is served, with a fake workerd answering
/// on `<sock>/w1-tcp.sock` by echoing upper-cased bytes.
async fn served_tenant(tmp: &Path) -> (Arc<TenantRegistry>, Arc<TenantRuntime>) {
    let sock = tmp.join("sock");
    std::fs::create_dir_all(&sock).unwrap();
    let cron = of_securefs::socket_path(&sock, "w1-cron");
    let tcp = of_securefs::socket_path(&sock, "w1-tcp");
    let listener = UnixListener::bind(&tcp).unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => {
                            let _ = s.write_all(b"BYE").await;
                            let _ = s.shutdown().await;
                            return;
                        }
                        Ok(n) => {
                            let up = buf[..n].to_ascii_uppercase();
                            if s.write_all(&up).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    let rt = TenantRuntime::new("t1");
    rt.test_install_cron(BTreeMap::from([(
        "w1".to_string(),
        WorkerEndpoint::Unix(cron),
    )]));
    let registry = TenantRegistry::new();
    registry.insert("t1".into(), rt.clone());
    (registry, rt)
}

#[tokio::test]
async fn connection_reaches_the_worker_tcp_socket_with_half_close() {
    let tmp = short_tempdir();
    let (registry, rt) = served_tenant(tmp.path()).await;
    let ing = ingress(tmp.path(), registry, limits());
    ing.apply(ing.routes_from(&desired(vec![worker("w1", json!([route(20000)]))])));

    let mut c = UnixStream::connect(ing.socket_path(20000)).await.unwrap();
    c.write_all(b"hello").await.unwrap();
    let mut buf = [0u8; 5];
    c.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"HELLO");
    // The session is an upgraded in-flight on the worker's slot.
    let slot = rt.cron_endpoint_slot("w1").unwrap();
    assert!(!slot.is_closed());
    // Half-close: the worker still answers after our EOF.
    c.shutdown().await.unwrap();
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), c.read_to_end(&mut rest))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rest, b"BYE");
}

#[tokio::test]
async fn switch_force_close_ends_the_session() {
    let tmp = short_tempdir();
    let (registry, rt) = served_tenant(tmp.path()).await;
    let ing = ingress(tmp.path(), registry, limits());
    ing.apply(ing.routes_from(&desired(vec![worker("w1", json!([route(20000)]))])));
    let mut c = UnixStream::connect(ing.socket_path(20000)).await.unwrap();
    c.write_all(b"x").await.unwrap();
    let mut one = [0u8; 1];
    c.read_exact(&mut one).await.unwrap();
    let slot = rt.cron_endpoint_slot("w1").unwrap();
    assert_eq!(
        slot.force_close_upgraded(),
        1,
        "the session counts as upgraded"
    );
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), c.read_to_end(&mut rest))
        .await
        .expect("closed by the switch")
        .unwrap();
}

#[tokio::test]
async fn per_tenant_cap_closes_extra_connections() {
    let tmp = short_tempdir();
    let (registry, _rt) = served_tenant(tmp.path()).await;
    let ing = ingress(
        tmp.path(),
        registry,
        Limits {
            max_per_tenant: 1,
            ..limits()
        },
    );
    ing.apply(ing.routes_from(&desired(vec![worker("w1", json!([route(20000)]))])));
    let mut first = UnixStream::connect(ing.socket_path(20000)).await.unwrap();
    first.write_all(b"a").await.unwrap();
    let mut one = [0u8; 1];
    first.read_exact(&mut one).await.unwrap();
    let mut second = UnixStream::connect(ing.socket_path(20000)).await.unwrap();
    let mut buf = [0u8; 1];
    let n = tokio::time::timeout(Duration::from_secs(5), second.read(&mut buf))
        .await
        .expect("closed promptly")
        .unwrap_or(0);
    assert_eq!(n, 0, "over the tenant cap the connection is closed");
}

#[tokio::test]
async fn splice_idle_timeout_and_lifetime() {
    let (a, _a_peer) = tokio::io::duplex(64);
    let (b, _b_peer) = tokio::io::duplex(64);
    let end = splice(
        a,
        b,
        Duration::from_millis(50),
        Duration::from_secs(10),
        std::future::pending(),
    )
    .await;
    assert_eq!(end, SpliceEnd::IdleTimeout);

    let (a, mut a_peer) = tokio::io::duplex(64);
    let (b, _b_peer) = tokio::io::duplex(64);
    let keepalive = tokio::spawn(async move {
        loop {
            if a_peer.write_all(b"k").await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });
    let end = splice(
        a,
        b,
        Duration::from_millis(200),
        Duration::from_millis(100),
        std::future::pending(),
    )
    .await;
    keepalive.abort();
    assert_eq!(end, SpliceEnd::MaxLifetime);
}

#[test]
fn config_range_parsing() {
    let ok = crate::config::TcpIngressConfig::from_ports("20000-20099".into());
    assert_eq!(ok.range(), Some(RANGE));
    ok.validate().unwrap();
    for bad in ["80-90", "3000-2000", "x-y", "20000", "1024-65535"] {
        let cfg = crate::config::TcpIngressConfig::from_ports(bad.into());
        assert!(cfg.range().is_none(), "{bad}");
        assert!(cfg.validate().is_err(), "{bad}");
    }
}
