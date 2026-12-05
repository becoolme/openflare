//! Per-network internal ingress: container -> Worker over the unix socket
//! `vrt-container-gateway` relays to. Dispatch is scoped to the socket's
//! (tenant, network), by Worker name; the caller header is re-stamped
//! after scrubbing.

mod common;

use common::*;
use std::collections::BTreeMap;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use vrt_host::ingress::IngressState;
use vrt_host::network_ingress::{NetworkIngress, NetworkRoutes};
use vrt_host::supervisor::{TenantRegistry, TenantRuntime};

/// Minimal worker: answers every request with the headers it received.
async fn echo_worker() -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&buf).to_ascii_lowercase();
                let body: String = head
                    .lines()
                    .filter(|l| {
                        l.starts_with("x-openflare-")
                            || l.starts_with("x-vrt-worker-id")
                            || l.starts_with("host:")
                    })
                    .map(|l| format!("{l}\n"))
                    .collect();
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
            });
        }
    });
    addr
}

fn net_worker(
    id: &str,
    name: &str,
    network: Option<&str>,
) -> snapshot_protocol::compute_desired::WorkerDesired {
    let mut w = worker(id, &format!("{name}.example.com"), "d");
    w.name = name.to_string();
    w.network_id = network.map(str::to_string);
    w
}

async fn request(socket: &std::path::Path, host: &str, headers: &[(&str, &str)]) -> (u16, String) {
    let stream = tokio::net::UnixStream::connect(socket).await.unwrap();
    let (mut sender, conn) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
            .await
            .unwrap();
    tokio::spawn(conn);
    let mut req = hyper::Request::builder().uri("/").header("host", host);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let req = req
        .body(http_body_util::Empty::<bytes::Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status().as_u16();
    use http_body_util::BodyExt;
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dispatches_only_to_workers_on_the_socket_network() {
    let worker_addr = echo_worker().await;
    let registry = TenantRegistry::new();
    let rt = TenantRuntime::new("t1");
    registry.insert("t1".to_string(), rt.clone());
    rt.test_install(BTreeMap::from([
        (
            "w-web".to_string(),
            vrt_host::endpoint::WorkerEndpoint::Tcp(worker_addr),
        ),
        (
            "w-other".to_string(),
            vrt_host::endpoint::WorkerEndpoint::Tcp(worker_addr),
        ),
    ]));
    let state = IngressState::new(
        registry,
        Duration::from_secs(5),
        Duration::from_millis(500),
        1024,
    );
    let desired = snapshot_protocol::compute_desired::ComputeDesired {
        container_deletions: Vec::new(),
        schema_version: 1,
        cell_id: "cell".into(),
        revision: 1,
        tenants: vec![tenant(
            "t1",
            vec![
                net_worker("w-web", "web", Some("prod")),
                net_worker("w-other", "other", Some("staging")),
                net_worker("w-legacy", "legacy", None),
            ],
        )],
        deletions: vec![],
    };
    let root = unix_root("netingress");
    let ingress = NetworkIngress::new(root.clone(), state);
    ingress.apply(NetworkRoutes::from_desired(&desired));

    let prod = ingress.socket_path("t1", "prod");
    let staging = ingress.socket_path("t1", "staging");
    assert!(prod.exists() && staging.exists());
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&prod).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o660);
    }
    let caller = [("x-openflare-caller", "container:api")];

    let (status, body) = request(&prod, "web.internal", &caller).await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("x-openflare-caller: container:api"), "{body}");
    assert!(body.contains("x-vrt-worker-id: w-web"), "{body}");
    assert_eq!(body.matches("x-openflare-").count(), 1, "{body}");

    // A Worker on another network is not reachable through this socket.
    let (status, _) = request(&prod, "other.internal", &caller).await;
    assert_eq!(status, 404);
    let (status, body) = request(&staging, "other.internal:80", &caller).await;
    assert_eq!(status, 200, "{body}");

    // No / malformed caller, non-internal host.
    let (status, _) = request(&prod, "web.internal", &[]).await;
    assert_eq!(status, 403);
    let (status, _) = request(
        &prod,
        "web.internal",
        &[("x-openflare-caller", "worker:admin")],
    )
    .await;
    assert_eq!(status, 403);
    let (status, _) = request(&prod, "web.example.com", &caller).await;
    assert_eq!(status, 404);

    // Network loses its Workers -> socket closed and removed.
    let mut next = desired.clone();
    next.tenants[0].workers.retain(|w| w.worker_id != "w-other");
    ingress.apply(NetworkRoutes::from_desired(&next));
    assert!(!staging.exists());
    assert!(prod.exists());
    drop(ingress);
    assert!(!prod.exists());
    let _ = std::fs::remove_dir_all(root);
}
