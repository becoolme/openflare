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
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;

use crate::dns::{self, Decision, ParseError, Query};
use crate::map::{GatewayMap, Index, NetworkView};

#[derive(Clone, Debug)]
pub struct Config {
    pub map_path: PathBuf,
    /// of-host's internal ingress dir (`net-<hash>.sock` per network).
    pub ingress_dir: PathBuf,
    /// Upstream resolvers for names that are not ours (empty = SERVFAIL).
    pub upstreams: Vec<SocketAddr>,
    pub poll_interval: Duration,
    pub dns_port: u16,
    pub http_port: u16,
}

const MAX_FORWARDS: usize = 256;
/// Process-wide connection budget shared by every network's listeners.
const MAX_CONNECTIONS: usize = 4096;
/// Per-network share of the process budget. Reserving a quarter of the total
/// per network means one tenant's containers can saturate their own gateway
/// without taking the permits the other networks need, so four networks can
/// still be served in full at the same time.
const MAX_CONNECTIONS_PER_NETWORK: usize = MAX_CONNECTIONS / 4;
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(3);
const TCP_DNS_IDLE: Duration = Duration::from_secs(10);
const HTTP_HEADER_TIMEOUT: Duration = Duration::from_secs(30);
/// Pause before retrying a listener that failed to accept or receive. Without
/// it a persistent error (for example fd exhaustion) spins a runtime worker at
/// 100% CPU and starves the other listeners.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(50);

/// Logs a repeated listener failure once per distinct error: a persistent
/// accept/receive error stays operator-visible without flooding every retry.
#[derive(Default)]
struct RetryLog {
    last: Option<String>,
}

impl RetryLog {
    /// Whether this error is new since the last logged one.
    fn should_log(&mut self, error: &std::io::Error) -> bool {
        let text = error.to_string();
        if self.last.as_deref() == Some(text.as_str()) {
            return false;
        }
        self.last = Some(text);
        true
    }

    /// A success followed the failure; a recurrence is worth logging again.
    fn recovered(&mut self) {
        self.last = None;
    }
}

/// A network's share of the process-wide connection budget.
///
/// `serve_http` and `serve_dns_tcp` admit an accepted connection only when
/// both this network's semaphore and the process semaphore have a free
/// permit. A network that exhausts its own share is refused, and its
/// refused connections never consume process permits, so it cannot stop the
/// other networks' listeners.
pub struct ConnectionBudget {
    process: Arc<Semaphore>,
    network: Arc<Semaphore>,
}

/// Held for the life of one accepted connection; releases both permits.
struct ConnectionPermit {
    _process: OwnedSemaphorePermit,
    _network: OwnedSemaphorePermit,
}

impl ConnectionBudget {
    /// Take the network share first: a network at its own limit must not
    /// spend process permits that other networks draw from.
    fn try_acquire(&self) -> Option<ConnectionPermit> {
        let network = Arc::clone(&self.network).try_acquire_owned().ok()?;
        let process = Arc::clone(&self.process).try_acquire_owned().ok()?;
        Some(ConnectionPermit {
            _process: process,
            _network: network,
        })
    }
}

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

    /// A fresh budget for one network, layered on the shared process budget.
    /// The budget lives as long as that network's listeners.
    pub fn budget(&self) -> ConnectionBudget {
        self.budget_with(MAX_CONNECTIONS_PER_NETWORK)
    }

    fn budget_with(&self, per_network: usize) -> ConnectionBudget {
        ConnectionBudget {
            process: Arc::clone(&self.connections),
            network: Arc::new(Semaphore::new(per_network)),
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
    let mut retry = RetryLog::default();
    loop {
        let (n, peer) = match socket.recv_from(&mut buf).await {
            Ok(received) => {
                retry.recovered();
                received
            }
            Err(error) => {
                if retry.should_log(&error) {
                    tracing::warn!(%gateway, %error, "gateway dns udp receive failed; retrying");
                }
                tokio::time::sleep(ACCEPT_BACKOFF).await;
                continue;
            }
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

pub async fn serve_dns_tcp(
    listener: TcpListener,
    gateway: Ipv4Addr,
    shared: Arc<Shared>,
    budget: Arc<ConnectionBudget>,
) {
    let mut retry = RetryLog::default();
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => {
                retry.recovered();
                accepted
            }
            Err(error) => {
                if retry.should_log(&error) {
                    tracing::warn!(%gateway, %error, "gateway dns tcp accept failed; retrying");
                }
                tokio::time::sleep(ACCEPT_BACKOFF).await;
                continue;
            }
        };
        let Some(peer) = peer_v4(peer) else {
            continue;
        };
        let Some(permit) = budget.try_acquire() else {
            tracing::debug!(%gateway, "network connection limit reached, dropping dns tcp");
            continue;
        };
        let shared = shared.clone();
        tokio::spawn(async move {
            let _permit = permit;
            dns_tcp_connection(stream, peer, gateway, shared).await;
        });
    }
}

pub async fn serve_http(
    listener: TcpListener,
    gateway: Ipv4Addr,
    shared: Arc<Shared>,
    budget: Arc<ConnectionBudget>,
) {
    let mut retry = RetryLog::default();
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => {
                retry.recovered();
                accepted
            }
            Err(error) => {
                if retry.should_log(&error) {
                    tracing::warn!(%gateway, %error, "gateway http accept failed; retrying");
                }
                tokio::time::sleep(ACCEPT_BACKOFF).await;
                continue;
            }
        };
        let Some(peer) = peer_v4(peer) else {
            continue;
        };
        let Some(permit) = budget.try_acquire() else {
            tracing::debug!(%gateway, "network connection limit reached, dropping http");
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

struct Listeners {
    dns: Vec<JoinHandle<()>>,
    http: Option<JoinHandle<()>>,
    /// Shared by this network's DNS-TCP and HTTP listeners.
    budget: Arc<ConnectionBudget>,
    /// Last distinct HTTP bind error already logged for this network.
    http_error: Option<String>,
}

impl Drop for Listeners {
    fn drop(&mut self) {
        for task in &self.dns {
            task.abort();
        }
        if let Some(task) = &self.http {
            task.abort();
        }
    }
}

/// Bind the DNS pair as one unit: UDP without TCP (or vice versa) is a
/// partial resolver and must not be left behind when the second bind fails.
async fn bind_dns(
    gateway: Ipv4Addr,
    config: &Config,
    shared: &Arc<Shared>,
) -> std::io::Result<(Vec<JoinHandle<()>>, Arc<ConnectionBudget>)> {
    let dns_addr = SocketAddrV4::new(gateway, config.dns_port);
    let udp = UdpSocket::bind(dns_addr).await?;
    let tcp = TcpListener::bind(dns_addr).await?;
    let budget = Arc::new(shared.budget());
    Ok((
        vec![
            tokio::spawn(serve_dns_udp(udp, gateway, shared.clone())),
            tokio::spawn(serve_dns_tcp(
                tcp,
                gateway,
                shared.clone(),
                Arc::clone(&budget),
            )),
        ],
        budget,
    ))
}

async fn bind_http(
    gateway: Ipv4Addr,
    config: &Config,
    shared: &Arc<Shared>,
    budget: Arc<ConnectionBudget>,
) -> std::io::Result<JoinHandle<()>> {
    let http = TcpListener::bind(SocketAddrV4::new(gateway, config.http_port)).await?;
    Ok(tokio::spawn(serve_http(
        http,
        gateway,
        shared.clone(),
        budget,
    )))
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
    let mut dns_errors: BTreeMap<Ipv4Addr, String> = BTreeMap::new();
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
        dns_errors.retain(|gateway, _| index.by_gateway.contains_key(gateway));
        for gateway in index.by_gateway.keys() {
            if !listeners.contains_key(gateway) {
                match bind_dns(*gateway, &config, &shared).await {
                    Ok((dns, budget)) => {
                        tracing::info!(%gateway, port = config.dns_port, "gateway dns listening");
                        dns_errors.remove(gateway);
                        listeners.insert(
                            *gateway,
                            Listeners {
                                dns,
                                http: None,
                                budget,
                                http_error: None,
                            },
                        );
                    }
                    Err(error) => {
                        // The bridge may not carry its address yet; retry next
                        // poll. This is operator-visible because a persistent
                        // conflict or missing address otherwise looks like a
                        // DNS outage with no log at the default level.
                        let error_text = error.to_string();
                        if dns_errors.get(gateway) != Some(&error_text) {
                            tracing::warn!(
                                %gateway,
                                port = config.dns_port,
                                %error,
                                "gateway dns bind failed; internal name resolution is unavailable on this network; retrying"
                            );
                        }
                        dns_errors.insert(*gateway, error_text);
                        continue;
                    }
                }
            }
            let Some(set) = listeners.get_mut(gateway) else {
                continue;
            };
            if set.http.is_some() {
                continue;
            }
            match bind_http(*gateway, &config, &shared, Arc::clone(&set.budget)).await {
                Ok(http) => {
                    tracing::info!(%gateway, port = config.http_port, "gateway http listening");
                    set.http = Some(http);
                    set.http_error = None;
                }
                Err(error) => {
                    // HTTP is degraded mode, not a reason to sacrifice DNS.
                    // Keep retrying; log only when the distinct error changes
                    // so a permanent conflict does not flood every poll.
                    let error_text = error.to_string();
                    if set.http_error.as_deref() != Some(error_text.as_str()) {
                        tracing::warn!(
                            %gateway,
                            port = config.http_port,
                            %error,
                            "gateway http bind failed; container-to-worker traffic is unavailable on this network; dns remains available; retrying"
                        );
                    }
                    set.http_error = Some(error_text);
                }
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

    fn loopback_map() -> GatewayMap {
        let mut map = sample();
        let network = &mut map.networks[0];
        network.subnet = Ipv4Addr::new(127, 0, 0, 0);
        network.gateway = Ipv4Addr::LOCALHOST;
        let mut octet = 2;
        for container in &mut network.containers {
            for instance in &mut container.instances {
                instance.ip = Ipv4Addr::new(127, 0, 0, octet);
                octet += 1;
            }
        }
        map
    }

    /// A port free for both DNS transports. TCP and UDP allocation are
    /// independent, so the usual TCP-only ephemeral probe is not enough.
    fn free_dns_port() -> u16 {
        for _ in 0..100 {
            let probe = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let port = probe.local_addr().unwrap().port();
            drop(probe);
            if let Ok(udp) = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, port)) {
                drop(udp);
                return port;
            }
        }
        panic!("no loopback port free for both udp and tcp")
    }

    async fn wait_for_tcp_listener(port: u16) {
        for _ in 0..200 {
            if TcpStream::connect((Ipv4Addr::LOCALHOST, port))
                .await
                .is_ok()
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("tcp listener on port {port} did not appear")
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
    async fn http_bind_conflict_does_not_stop_dns_and_http_recovers() {
        let dir = tempfile::tempdir().unwrap();
        let map_path = dir.path().join("map.json");
        std::fs::write(&map_path, serde_json::to_vec(&loopback_map()).unwrap()).unwrap();
        let dns_port = free_dns_port();
        // Simulate a host process already owning this network's HTTP port.
        let conflict = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let http_port = conflict.local_addr().unwrap().port();
        let config = Config {
            map_path,
            ingress_dir: dir.path().join("ingress"),
            upstreams: vec![],
            poll_interval: Duration::from_millis(20),
            dns_port,
            http_port,
        };
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(run(config, async {
            let _ = stop_rx.await;
        }));

        // UDP and TCP DNS are the atomic unit and both answer while HTTP is
        // still blocked by the conflicting listener.
        wait_for_tcp_listener(dns_port).await;
        let packet = query("redis.internal", dns::TYPE_A);
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        udp.connect((Ipv4Addr::LOCALHOST, dns_port)).await.unwrap();
        udp.send(&packet).await.unwrap();
        let mut udp_buf = [0u8; 512];
        let n = tokio::time::timeout(Duration::from_secs(1), udp.recv(&mut udp_buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(udp_buf[3] & 0x0f, 0);
        assert_eq!(&udp_buf[n - 4..n], &[127, 0, 0, 4]);

        let mut tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, dns_port))
            .await
            .unwrap();
        tcp.write_all(&(packet.len() as u16).to_be_bytes())
            .await
            .unwrap();
        tcp.write_all(&packet).await.unwrap();
        let len = tcp.read_u16().await.unwrap() as usize;
        let mut tcp_buf = vec![0u8; len];
        tcp.read_exact(&mut tcp_buf).await.unwrap();
        assert_eq!(tcp_buf[3] & 0x0f, 0);
        assert_eq!(&tcp_buf[len - 4..len], &[127, 0, 0, 4]);
        assert!(!task.is_finished(), "gateway exited with DNS still useful");

        // HTTP is independently retried: once the conflicting process goes
        // away, the gateway binds the port without losing the DNS listeners.
        drop(conflict);
        let mut recovered = false;
        for _ in 0..150 {
            if let Ok(mut stream) = TcpStream::connect((Ipv4Addr::LOCALHOST, http_port)).await {
                let mut out = Vec::new();
                if stream
                    .write_all(b"GET / HTTP/1.1\r\nHost: web.internal\r\nConnection: close\r\n\r\n")
                    .await
                    .is_ok()
                {
                    let _ = tokio::time::timeout(
                        Duration::from_millis(200),
                        stream.read_to_end(&mut out),
                    )
                    .await;
                    if out.starts_with(b"HTTP/1.1 ") {
                        recovered = true;
                        break;
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            recovered,
            "http listener did not recover after the conflict ended"
        );

        drop(stop_tx);
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn http_relays_to_network_ingress_with_caller_identity() {
        use http_body_util::{BodyExt, Empty};
        use snapshot_protocol::compute_desired::network_ingress_socket_name;

        let dir = tempfile::tempdir().unwrap();
        let socket = dir
            .path()
            .join(network_ingress_socket_name("team_a", "env_1"));
        // Fake of-host ingress: echoes Host + caller + any spoof attempt.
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
        tokio::spawn(serve_http(
            listener,
            Ipv4Addr::LOCALHOST,
            Arc::clone(&shared),
            Arc::new(shared.budget()),
        ));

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
        tokio::spawn(serve_http(
            listener,
            Ipv4Addr::LOCALHOST,
            Arc::clone(&shared),
            Arc::new(shared.budget()),
        ));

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
        assert_eq!(send().await, 502, "no of-host ingress socket yet");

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

    /// First four bytes of the first DNS answer over TCP, or `None` when the
    /// gateway closes the connection without replying (refused).
    async fn dns_tcp_answer(addr: SocketAddr) -> Option<Vec<u8>> {
        let packet = query("redis.internal", dns::TYPE_A);
        let attempt = async {
            let mut stream = TcpStream::connect(addr).await.ok()?;
            stream
                .write_all(&(packet.len() as u16).to_be_bytes())
                .await
                .ok()?;
            stream.write_all(&packet).await.ok()?;
            let len = stream.read_u16().await.ok()? as usize;
            let mut reply = vec![0u8; len];
            stream.read_exact(&mut reply).await.ok()?;
            Some(reply[len - 4..].to_vec())
        };
        tokio::time::timeout(Duration::from_secs(2), attempt)
            .await
            .ok()
            .flatten()
    }

    /// Status code of one HTTP/1.1 exchange, or `None` when the gateway
    /// closes the connection without answering (refused).
    async fn http_status(addr: SocketAddr) -> Option<u16> {
        let mut stream = TcpStream::connect(addr).await.ok()?;
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: web.internal\r\nConnection: close\r\n\r\n")
            .await
            .ok()?;
        let mut head = [0u8; 12];
        tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut head))
            .await
            .ok()?
            .ok()?;
        std::str::from_utf8(&head[9..12]).ok()?.parse().ok()
    }

    /// A persistent listener error is logged once, not on every retry, and a
    /// recurrence after recovery is logged again.
    #[test]
    fn retry_log_dedupes_repeated_errors() {
        let mut retry = RetryLog::default();
        let error = std::io::Error::other("fd exhaustion");
        assert!(retry.should_log(&error));
        assert!(!retry.should_log(&error));
        assert!(retry.should_log(&std::io::Error::other("other failure")));
        retry.recovered();
        assert!(retry.should_log(&error));
    }

    /// A network's share of the process budget is bounded, so the permits it
    /// leaves behind are enough for the other networks.
    #[test]
    fn one_network_cannot_spend_the_whole_process_budget() {
        let dir = tempfile::tempdir().unwrap();
        let shared = Shared::new(dir.path().to_path_buf(), vec![]);

        let attacker = shared.budget();
        let mut held = Vec::new();
        while let Some(permit) = attacker.try_acquire() {
            held.push(permit);
        }
        assert_eq!(held.len(), MAX_CONNECTIONS_PER_NETWORK);
        assert!(
            attacker.try_acquire().is_none(),
            "the network share is capped"
        );

        let victim = shared.budget();
        let mut victim_held = Vec::new();
        while let Some(permit) = victim.try_acquire() {
            victim_held.push(permit);
        }
        assert_eq!(victim_held.len(), MAX_CONNECTIONS_PER_NETWORK);

        // The process budget still bounds the cell: the two remaining shares
        // are handed out in full, then a fifth network is refused.
        let mut more = Vec::new();
        for _ in 0..(MAX_CONNECTIONS / MAX_CONNECTIONS_PER_NETWORK) {
            let budget = shared.budget();
            let mut network_held = Vec::new();
            while let Some(permit) = budget.try_acquire() {
                network_held.push(permit);
            }
            more.push(network_held);
        }
        let total: usize = held.len()
            + victim_held.len()
            + more.iter().map(|network| network.len()).sum::<usize>();
        assert_eq!(total, MAX_CONNECTIONS);
        assert!(
            shared.budget().try_acquire().is_none(),
            "the process budget is bounded"
        );
    }

    /// The dummy tenant's containers fill their network's budget. That
    /// network's listeners then drop new connections before serving them,
    /// while a second network sharing the process budget keeps answering on
    /// both transports.
    #[tokio::test]
    async fn saturated_network_budget_only_stops_its_own_listeners() {
        let dir = tempfile::tempdir().unwrap();
        let shared = loopback_shared(dir.path().to_path_buf(), vec![]);

        // One permit per network keeps the reproduction cheap; production
        // uses `MAX_CONNECTIONS_PER_NETWORK`.
        let attacker = Arc::new(shared.budget_with(1));
        let _held = attacker
            .try_acquire()
            .expect("the first connection fits the network share");
        let victim = Arc::new(shared.budget_with(1));

        let attacker_http = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let attacker_http_addr = attacker_http.local_addr().unwrap();
        tokio::spawn(serve_http(
            attacker_http,
            Ipv4Addr::LOCALHOST,
            Arc::clone(&shared),
            Arc::clone(&attacker),
        ));
        let attacker_dns = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let attacker_dns_addr = attacker_dns.local_addr().unwrap();
        tokio::spawn(serve_dns_tcp(
            attacker_dns,
            Ipv4Addr::LOCALHOST,
            Arc::clone(&shared),
            Arc::clone(&attacker),
        ));

        let victim_http = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let victim_http_addr = victim_http.local_addr().unwrap();
        tokio::spawn(serve_http(
            victim_http,
            Ipv4Addr::LOCALHOST,
            Arc::clone(&shared),
            Arc::clone(&victim),
        ));
        let victim_dns = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let victim_dns_addr = victim_dns.local_addr().unwrap();
        tokio::spawn(serve_dns_tcp(
            victim_dns,
            Ipv4Addr::LOCALHOST,
            Arc::clone(&shared),
            Arc::clone(&victim),
        ));

        // Saturated tenant: refused before the request is handled.
        assert_eq!(http_status(attacker_http_addr).await, None);
        assert_eq!(dns_tcp_answer(attacker_dns_addr).await, None);

        // Other tenant: still admitted through the shared process budget
        // (502 = this fixture has no of-host ingress socket).
        assert_eq!(http_status(victim_http_addr).await, Some(502));
        assert_eq!(
            dns_tcp_answer(victim_dns_addr).await,
            Some(vec![10, 200, 0, 4])
        );
    }
}
