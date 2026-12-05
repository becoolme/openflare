//! Listener lifecycle: follow the runner's map, bind `<gateway>:53` (udp +
//! tcp) and `<gateway>:80` for every network, drop listeners for networks
//! that disappear.
//!
//! The bridge address only exists once the runner created the network, so a
//! bind that fails is simply retried on the next poll.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;

use crate::dns::{self, Decision, ParseError, Query};
use crate::map::{GatewayMap, Index, NetworkView};

#[derive(Clone, Debug)]
pub struct Config {
    pub map_path: PathBuf,
    /// vrt-host's internal ingress dir (`net-<hash>.sock` per network).
    pub ingress_dir: PathBuf,
    /// Upstream resolvers for names that are not ours (empty = SERVFAIL).
    pub upstreams: Vec<SocketAddr>,
    pub poll_interval: Duration,
    pub dns_port: u16,
    pub http_port: u16,
}

const MAX_FORWARDS: usize = 256;
const MAX_CONNECTIONS: usize = 4096;
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(3);
const TCP_DNS_IDLE: Duration = Duration::from_secs(10);
const HTTP_HEADER_TIMEOUT: Duration = Duration::from_secs(30);

pub struct Shared {
    index: RwLock<Arc<Index>>,
    pub ingress_dir: PathBuf,
    pub upstreams: Vec<SocketAddr>,
    forwards: Arc<Semaphore>,
    connections: Arc<Semaphore>,
}

impl Shared {
    pub fn new(ingress_dir: PathBuf, upstreams: Vec<SocketAddr>) -> Self {
        Self {
            index: RwLock::new(Arc::new(Index::default())),
            ingress_dir,
            upstreams,
            forwards: Arc::new(Semaphore::new(MAX_FORWARDS)),
            connections: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
        }
    }

    pub fn set_index(&self, index: Index) {
        *self.index.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(index);
    }

    pub fn index(&self) -> Arc<Index> {
        self.index.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn network(&self, gateway: Ipv4Addr) -> Option<NetworkView> {
        self.index().by_gateway.get(&gateway).cloned()
    }
}

/// What to do with one DNS packet.
pub enum Outcome {
    Reply(Vec<u8>),
    Forward(Query),
    Drop,
}

pub fn answer(net: Option<&NetworkView>, peer: Ipv4Addr, packet: &[u8]) -> Outcome {
    let query = match dns::parse_query(packet) {
        Ok(query) => query,
        Err(ParseError::Garbage) => return Outcome::Drop,
        Err(ParseError::Reject { id, rcode }) => {
            return Outcome::Reply(dns::error_reply(id, rcode))
        }
    };
    let Some(net) = net.filter(|net| net.contains(peer)) else {
        return Outcome::Reply(dns::refused(query.id));
    };
    match dns::decide(net, &query) {
        Decision::Forward => Outcome::Forward(query),
        decision => Outcome::Reply(dns::reply(packet, &query, &decision)),
    }
}

async fn forward_udp(upstreams: &[SocketAddr], packet: &[u8], query: &Query) -> Option<Vec<u8>> {
    for upstream in upstreams {
        let bind: SocketAddr = if upstream.is_ipv4() {
            "0.0.0.0:0".parse().ok()?
        } else {
            "[::]:0".parse().ok()?
        };
        let Ok(socket) = UdpSocket::bind(bind).await else {
            continue;
        };
        if socket.connect(upstream).await.is_err() || socket.send(packet).await.is_err() {
            continue;
        }
        let mut buf = vec![0u8; 4096];
        let deadline = tokio::time::Instant::now() + UPSTREAM_TIMEOUT;
        loop {
            match tokio::time::timeout_at(deadline, socket.recv(&mut buf)).await {
                Ok(Ok(n)) if dns::matches_response(query, &buf[..n]) => {
                    return Some(buf[..n].to_vec())
                }
                Ok(Ok(_)) => continue,
                _ => break,
            }
        }
    }
    None
}

async fn forward_tcp(upstreams: &[SocketAddr], packet: &[u8], query: &Query) -> Option<Vec<u8>> {
    for upstream in upstreams {
        let attempt = async {
            let mut stream = TcpStream::connect(upstream).await.ok()?;
            stream
                .write_all(&(packet.len() as u16).to_be_bytes())
                .await
                .ok()?;
            stream.write_all(packet).await.ok()?;
            let len = stream.read_u16().await.ok()? as usize;
            let mut buf = vec![0u8; len];
            stream.read_exact(&mut buf).await.ok()?;
            dns::matches_response(query, &buf).then_some(buf)
        };
        if let Ok(Some(reply)) = tokio::time::timeout(UPSTREAM_TIMEOUT, attempt).await {
            return Some(reply);
        }
    }
    None
}

fn peer_v4(addr: SocketAddr) -> Option<Ipv4Addr> {
    match addr {
        SocketAddr::V4(v4) => Some(*v4.ip()),
        SocketAddr::V6(v6) => v6.ip().to_ipv4_mapped(),
    }
}

pub async fn serve_dns_udp(socket: UdpSocket, gateway: Ipv4Addr, shared: Arc<Shared>) {
    let socket = Arc::new(socket);
    let mut buf = vec![0u8; 4096];
    loop {
        let Ok((n, peer)) = socket.recv_from(&mut buf).await else {
            continue;
        };
        let Some(peer_ip) = peer_v4(peer) else {
            continue;
        };
        let packet = buf[..n].to_vec();
        let net = shared.network(gateway);
        match answer(net.as_ref(), peer_ip, &packet) {
            Outcome::Drop => {}
            Outcome::Reply(reply) => {
                let _ = socket.send_to(&reply, peer).await;
            }
            Outcome::Forward(query) => {
                let Ok(permit) = shared.forwards.clone().try_acquire_owned() else {
                    let _ = socket.send_to(&dns::servfail(&packet, &query), peer).await;
                    continue;
                };
                let socket = socket.clone();
                let shared = shared.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let reply = forward_udp(&shared.upstreams, &packet, &query)
                        .await
                        .unwrap_or_else(|| dns::servfail(&packet, &query));
                    let _ = socket.send_to(&reply, peer).await;
                });
            }
        }
    }
}

async fn dns_tcp_connection(
    mut stream: TcpStream,
    peer: Ipv4Addr,
    gateway: Ipv4Addr,
    shared: Arc<Shared>,
) {
    loop {
        let Ok(Ok(len)) = tokio::time::timeout(TCP_DNS_IDLE, stream.read_u16()).await else {
            return;
        };
        let mut packet = vec![0u8; len as usize];
        if tokio::time::timeout(TCP_DNS_IDLE, stream.read_exact(&mut packet))
            .await
            .map_or(true, |r| r.is_err())
        {
            return;
        }
        let net = shared.network(gateway);
        let reply = match answer(net.as_ref(), peer, &packet) {
            Outcome::Drop => return,
            Outcome::Reply(reply) => reply,
            Outcome::Forward(query) => forward_tcp(&shared.upstreams, &packet, &query)
                .await
                .unwrap_or_else(|| dns::servfail(&packet, &query)),
        };
        if stream
            .write_all(&(reply.len() as u16).to_be_bytes())
            .await
            .is_err()
            || stream.write_all(&reply).await.is_err()
        {
            return;
        }
    }
}

pub async fn serve_dns_tcp(listener: TcpListener, gateway: Ipv4Addr, shared: Arc<Shared>) {
    loop {
        let Ok((stream, peer)) = listener.accept().await else {
            continue;
        };
        let Some(peer) = peer_v4(peer) else {
            continue;
        };
        let Ok(permit) = shared.connections.clone().try_acquire_owned() else {
            continue;
        };
        let shared = shared.clone();
        tokio::spawn(async move {
            let _permit = permit;
            dns_tcp_connection(stream, peer, gateway, shared).await;
        });
    }
}

pub async fn serve_http(listener: TcpListener, gateway: Ipv4Addr, shared: Arc<Shared>) {
    loop {
        let Ok((stream, peer)) = listener.accept().await else {
            continue;
        };
        let Some(peer) = peer_v4(peer) else {
            continue;
        };
        let Ok(permit) = shared.connections.clone().try_acquire_owned() else {
            continue;
        };
        let shared = shared.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let service = service_fn(|request| {
                let shared = shared.clone();
                async move {
                    let net = shared.network(gateway);
                    crate::http::handle(net, &shared.ingress_dir, peer, request).await
                }
            });
            let _ = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(HTTP_HEADER_TIMEOUT)
                .serve_connection(TokioIo::new(stream), service)
                .with_upgrades()
                .await;
        });
    }
}

struct Listeners(Vec<JoinHandle<()>>);

impl Drop for Listeners {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}

async fn bind(
    gateway: Ipv4Addr,
    config: &Config,
    shared: &Arc<Shared>,
) -> std::io::Result<Listeners> {
    let dns_addr = SocketAddrV4::new(gateway, config.dns_port);
    let udp = UdpSocket::bind(dns_addr).await?;
    let tcp = TcpListener::bind(dns_addr).await?;
    let http = TcpListener::bind(SocketAddrV4::new(gateway, config.http_port)).await?;
    Ok(Listeners(vec![
        tokio::spawn(serve_dns_udp(udp, gateway, shared.clone())),
        tokio::spawn(serve_dns_tcp(tcp, gateway, shared.clone())),
        tokio::spawn(serve_http(http, gateway, shared.clone())),
    ]))
}

fn read_map(path: &std::path::Path) -> Result<Option<Vec<u8>>, String> {
    use std::io::Read;
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("gateway map unreadable: {error}")),
    };
    let mut bytes = Vec::new();
    file.take(crate::map::MAX_MAP_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("gateway map unreadable: {error}"))?;
    Ok(Some(bytes))
}

/// Follow the map until `shutdown` resolves.
pub async fn run(config: Config, shutdown: impl std::future::Future<Output = ()>) {
    let shared = Arc::new(Shared::new(
        config.ingress_dir.clone(),
        config.upstreams.clone(),
    ));
    let mut listeners: BTreeMap<Ipv4Addr, Listeners> = BTreeMap::new();
    let mut last: Option<Vec<u8>> = None;
    tokio::pin!(shutdown);
    loop {
        match read_map(&config.map_path) {
            Ok(bytes) if bytes != last => {
                let parsed = match &bytes {
                    None => Ok(GatewayMap::default()),
                    Some(bytes) => GatewayMap::parse(bytes),
                };
                match parsed {
                    Ok(map) => {
                        shared.set_index(Index::build(&map));
                        tracing::info!(networks = map.networks.len(), "gateway map loaded");
                    }
                    // Keep serving the last good map.
                    Err(error) => tracing::warn!(%error, "gateway map rejected"),
                }
                last = bytes;
            }
            Ok(_) => {}
            Err(error) => tracing::warn!(%error, "gateway map read failed"),
        }
        let index = shared.index();
        listeners.retain(|gateway, _| index.by_gateway.contains_key(gateway));
        for gateway in index.by_gateway.keys() {
            if listeners.contains_key(gateway) {
                continue;
            }
            match bind(*gateway, &config, &shared).await {
                Ok(set) => {
                    tracing::info!(%gateway, "gateway listening");
                    listeners.insert(*gateway, set);
                }
                // The bridge may not carry its address yet; retry next poll.
                Err(error) => tracing::debug!(%gateway, %error, "gateway bind failed"),
            }
        }
        tokio::select! {
            _ = &mut shutdown => return,
            _ = tokio::time::sleep(config.poll_interval) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::tests::query;
    use crate::map::{tests::sample, EgressMode};

    fn net() -> NetworkView {
        Index::build(&sample())
            .by_gateway
            .remove(&Ipv4Addr::new(10, 200, 0, 1))
            .unwrap()
    }

    #[test]
    fn answer_refuses_peers_outside_the_network() {
        let net = net();
        let packet = query("api.internal", dns::TYPE_A);
        let Outcome::Reply(ok) = answer(Some(&net), Ipv4Addr::new(10, 200, 0, 9), &packet) else {
            panic!("expected reply")
        };
        assert_eq!(ok[3] & 0x0f, 0);
        let Outcome::Reply(refused) = answer(Some(&net), Ipv4Addr::new(10, 9, 0, 9), &packet)
        else {
            panic!("expected reply")
        };
        assert_eq!(refused[3] & 0x0f, 5);
        assert!(matches!(
            answer(None, Ipv4Addr::new(10, 200, 0, 9), &packet),
            Outcome::Reply(_)
        ));
        assert!(matches!(
            answer(Some(&net), Ipv4Addr::new(10, 200, 0, 9), &[1, 2]),
            Outcome::Drop
        ));
        assert!(matches!(
            answer(
                Some(&net),
                Ipv4Addr::new(10, 200, 0, 9),
                &query("example.com", dns::TYPE_A)
            ),
            Outcome::Forward(_)
        ));
    }

    /// Loopback stand-in for a bridge: the test network's /24 is 127.0.0.0
    /// and the caller is 127.0.0.1 itself.
    fn loopback_shared(ingress_dir: PathBuf, upstreams: Vec<SocketAddr>) -> Arc<Shared> {
        let shared = Arc::new(Shared::new(ingress_dir, upstreams));
        let mut net = net();
        net.subnet = Ipv4Addr::new(127, 0, 0, 0);
        net.gateway = Ipv4Addr::LOCALHOST;
        net.callers = [(Ipv4Addr::LOCALHOST, "api".to_string())].into();
        net.egress = EgressMode::Internet;
        shared.set_index(Index {
            by_gateway: [(Ipv4Addr::LOCALHOST, net)].into(),
        });
        shared
    }

    #[tokio::test]
    async fn udp_dns_answers_and_forwards() {
        // Fake upstream: answers everything with a fixed reply header.
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let (n, peer) = upstream.recv_from(&mut buf).await.unwrap();
                let mut reply = buf[..n].to_vec();
                reply[2] |= 0x80;
                reply[3] = 0x83; // NXDOMAIN, from "upstream"
                upstream.send_to(&reply, peer).await.unwrap();
            }
        });
        let shared = loopback_shared(PathBuf::from("/nonexistent"), vec![upstream_addr]);
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        tokio::spawn(serve_dns_udp(server, Ipv4Addr::LOCALHOST, shared));

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(server_addr).await.unwrap();
        let mut buf = [0u8; 512];

        client
            .send(&query("redis.internal", dns::TYPE_A))
            .await
            .unwrap();
        let n = client.recv(&mut buf).await.unwrap();
        assert_eq!(buf[3] & 0x0f, 0);
        assert_eq!(&buf[n - 4..n], &[10, 200, 0, 4]);

        client
            .send(&query("example.com", dns::TYPE_A))
            .await
            .unwrap();
        let _ = client.recv(&mut buf).await.unwrap();
        assert_eq!(buf[3], 0x83, "relayed upstream reply");
    }

    #[tokio::test]
    async fn http_relays_to_network_ingress_with_caller_identity() {
        use http_body_util::{BodyExt, Empty};
        use snapshot_protocol::compute_desired::network_ingress_socket_name;

        let dir = tempfile::tempdir().unwrap();
        let socket = dir
            .path()
            .join(network_ingress_socket_name("team_a", "env_1"));
        // Fake vrt-host ingress: echoes Host + caller + any spoof attempt.
        let ingress = tokio::net::UnixListener::bind(&socket).unwrap();
        tokio::spawn(async move {
            loop {
                let (stream, _) = ingress.accept().await.unwrap();
                tokio::spawn(async move {
                    let service =
                        service_fn(|req: hyper::Request<hyper::body::Incoming>| async move {
                            let h = req.headers();
                            let text = format!(
                                "{} {} {} {}",
                                req.uri(),
                                h["host"].to_str().unwrap(),
                                h["x-openflare-caller"].to_str().unwrap(),
                                h.contains_key("x-openflare-tenant"),
                            );
                            Ok::<_, std::convert::Infallible>(hyper::Response::new(
                                http_body_util::Full::new(bytes::Bytes::from(text)),
                            ))
                        });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });

        let shared = loopback_shared(dir.path().to_path_buf(), vec![]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve_http(listener, Ipv4Addr::LOCALHOST, shared));

        let send = |host: &'static str| async move {
            let stream = TcpStream::connect(addr).await.unwrap();
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
                .await
                .unwrap();
            tokio::spawn(conn);
            let req = hyper::Request::builder()
                .uri("/hello?x=1")
                .header("host", host)
                .header("x-openflare-caller", "worker:admin")
                .header("x-openflare-tenant", "team_b")
                .body(Empty::<bytes::Bytes>::new())
                .unwrap();
            let resp = sender.send_request(req).await.unwrap();
            let status = resp.status();
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            (status, String::from_utf8(body.to_vec()).unwrap())
        };

        let (status, body) = send("web.internal").await;
        assert_eq!(status, 200);
        assert_eq!(body, "/hello?x=1 web.internal container:api false");

        let (status, _) = send("redis.internal").await;
        assert_eq!(status, 404, "container names are not proxied");

        let (status, _) = send("example.com").await;
        assert_eq!(status, 404);
    }

    #[tokio::test]
    async fn http_rejects_unknown_callers_and_missing_ingress() {
        use http_body_util::Empty;
        let dir = tempfile::tempdir().unwrap();
        let shared = loopback_shared(dir.path().to_path_buf(), vec![]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve_http(listener, Ipv4Addr::LOCALHOST, shared.clone()));

        let send = || async move {
            let stream = TcpStream::connect(addr).await.unwrap();
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
                .await
                .unwrap();
            tokio::spawn(conn);
            let req = hyper::Request::builder()
                .uri("/")
                .header("host", "web.internal")
                .body(Empty::<bytes::Bytes>::new())
                .unwrap();
            sender.send_request(req).await.unwrap().status()
        };
        assert_eq!(send().await, 502, "no vrt-host ingress socket yet");

        let mut index = (*shared.index()).clone();
        index
            .by_gateway
            .get_mut(&Ipv4Addr::LOCALHOST)
            .unwrap()
            .callers
            .clear();
        shared.set_index(index);
        assert_eq!(send().await, 403);
    }
}
