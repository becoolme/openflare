//! `of-tcp-ingress`: public TCP listeners for standalone containers
//! (containers-public-tcp-design §5).
//!
//! Follows the runner's `public-tcp.json`, opens one dual-stack listener
//! per entry on `[::]:<hostPort>` (falling back to `0.0.0.0` without IPv6),
//! filters peers by `allowCidrs` and splices every accepted connection to
//! the runner's per container×port unix socket. It never parses the bytes.
//!
//! - Removing an entry closes its listener and its live connections.
//! - Changing an entry's allowlist or socket closes the connections that
//!   no longer match; the rest are kept. A connection whose rule changes
//!   after it was accepted but before it is spliced is refused instead of
//!   being connected to the new target.
//! - A bind that fails (port taken by another host process) is reported as
//!   `bind_failed` in `public-tcp-status.json` and retried every poll.
//! - Limits: per peer IP 64 concurrent / 20 new per second (tracked for at
//!   most 65536 IPs), per listener 1024 concurrent. TCP keepalive is on;
//!   there is no idle timeout (database connections idle for long).

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::net::{TcpListener, TcpStream, UnixStream};
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;

use crate::public_tcp::{
    parse_cidr, PublicTcpMap, PublicTcpMapEntry, PublicTcpStatus, PublicTcpStatusEntry,
    MAX_PUBLIC_TCP_BYTES, PUBLIC_TCP_VERSION, STATE_BIND_FAILED, STATE_LISTENING,
};

pub const PER_IP_CONCURRENT: u32 = 64;
pub const PER_IP_NEW_PER_SEC: u32 = 20;
pub const MAX_TRACKED_IPS: usize = 65_536;
pub const PER_PORT_CONCURRENT: usize = 1024;
const KEEPALIVE_TIME: Duration = Duration::from_secs(60);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Debug)]
pub struct Config {
    pub map_path: PathBuf,
    pub status_path: PathBuf,
    pub poll_interval: Duration,
    /// Listen address; `None` = `[::]` dual-stack with `0.0.0.0` fallback.
    /// Tests bind loopback.
    pub bind_ip: Option<IpAddr>,
}

/// What a listener forwards to and who may connect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub socket: PathBuf,
    pub cidrs: Vec<(IpAddr, u8)>,
}

impl Rule {
    fn from_entry(entry: &PublicTcpMapEntry) -> Self {
        Self {
            socket: entry.socket.clone(),
            cidrs: entry
                .allow_cidrs
                .iter()
                .filter_map(|c| parse_cidr(c))
                .collect(),
        }
    }

    pub fn allows(&self, peer: IpAddr) -> bool {
        let peer = canonical(peer);
        self.cidrs
            .iter()
            .any(|(net, len)| cidr_contains(*net, *len, peer))
    }
}

/// `::ffff:a.b.c.d` (a v4 peer on a dual-stack socket) → `a.b.c.d`.
pub fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

pub fn cidr_contains(net: IpAddr, len: u8, ip: IpAddr) -> bool {
    match (net, ip) {
        (IpAddr::V4(net), IpAddr::V4(ip)) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
            u32::from(net) & mask == u32::from(ip) & mask
        }
        (IpAddr::V6(net), IpAddr::V6(ip)) => {
            let mask = u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0);
            u128::from(net) & mask == u128::from(ip) & mask
        }
        _ => false,
    }
}

#[derive(Default)]
struct IpState {
    active: u32,
    window: Option<Instant>,
    new_in_window: u32,
}

/// Per peer IP concurrency and new-connection rate.
#[derive(Default)]
pub struct IpLimiter {
    ips: Mutex<HashMap<IpAddr, IpState>>,
}

/// Held for the life of one connection.
pub struct IpPermit {
    limiter: Arc<IpLimiter>,
    ip: IpAddr,
}

impl Drop for IpPermit {
    fn drop(&mut self) {
        let mut ips = self.limiter.ips.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(state) = ips.get_mut(&self.ip) {
            state.active = state.active.saturating_sub(1);
        }
    }
}

impl IpLimiter {
    pub fn admit(self: &Arc<Self>, ip: IpAddr, now: Instant) -> Option<IpPermit> {
        let ip = canonical(ip);
        let mut ips = self.ips.lock().unwrap_or_else(|e| e.into_inner());
        if !ips.contains_key(&ip) && ips.len() >= MAX_TRACKED_IPS {
            let second = Duration::from_secs(1);
            ips.retain(|_, s| s.active > 0 || s.window.is_some_and(|w| now - w < second));
            if ips.len() >= MAX_TRACKED_IPS {
                return None;
            }
        }
        let state = ips.entry(ip).or_default();
        if state.active >= PER_IP_CONCURRENT {
            return None;
        }
        match state.window {
            Some(start) if now.duration_since(start) < Duration::from_secs(1) => {
                if state.new_in_window >= PER_IP_NEW_PER_SEC {
                    return None;
                }
                state.new_in_window += 1;
            }
            _ => {
                state.window = Some(now);
                state.new_in_window = 1;
            }
        }
        state.active += 1;
        Some(IpPermit {
            limiter: Arc::clone(self),
            ip,
        })
    }
}

struct Listener {
    rule: watch::Sender<Arc<Rule>>,
    task: JoinHandle<()>,
}

impl Drop for Listener {
    fn drop(&mut self) {
        // Dropping `rule` closes every connection's watch; aborting the
        // accept loop closes the socket.
        self.task.abort();
    }
}

fn bind_listener(ip: Option<IpAddr>, port: u16) -> std::io::Result<TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    let open = |addr: SocketAddr, v6only: Option<bool>| -> std::io::Result<TcpListener> {
        let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
        if let Some(v6only) = v6only {
            socket.set_only_v6(v6only)?;
        }
        socket.set_reuse_address(true)?;
        socket.set_nonblocking(true)?;
        socket.bind(&addr.into())?;
        socket.listen(1024)?;
        TcpListener::from_std(socket.into())
    };
    match ip {
        Some(ip) => open(SocketAddr::new(ip, port), None),
        None => match open(
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port),
            Some(false),
        ) {
            Ok(listener) => Ok(listener),
            Err(error) if error.raw_os_error() == Some(libc_eafnosupport()) => {
                open(SocketAddr::new(IpAddr::from([0, 0, 0, 0]), port), None)
            }
            Err(error) => Err(error),
        },
    }
}

/// `EAFNOSUPPORT`: the host has IPv6 disabled.
const fn libc_eafnosupport() -> i32 {
    if cfg!(target_os = "linux") {
        97
    } else {
        47
    }
}

fn set_keepalive(stream: &TcpStream) {
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(KEEPALIVE_TIME)
        .with_interval(KEEPALIVE_INTERVAL);
    if let Err(error) = socket2::SockRef::from(stream).set_tcp_keepalive(&keepalive) {
        tracing::debug!(%error, "keepalive setup failed");
    }
}

async fn accept_loop(
    listener: TcpListener,
    port: u16,
    rule: watch::Receiver<Arc<Rule>>,
    limiter: Arc<IpLimiter>,
) {
    let slots = Arc::new(Semaphore::new(PER_PORT_CONCURRENT));
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                tracing::debug!(port, %error, "accept failed");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let peer_ip = canonical(peer.ip());
        // Capture the exact rule that admitted this peer. `serve` re-verifies
        // it against the current rule before connecting, so a map update in
        // between cannot admit the peer under one rule and connect it under
        // another.
        let admitted = Arc::clone(&rule.borrow());
        if !admitted.allows(peer_ip) {
            tracing::debug!(port, peer = %peer_ip, "denied by allowCidrs");
            continue;
        }
        let Ok(slot) = Arc::clone(&slots).try_acquire_owned() else {
            tracing::warn!(port, "per-port connection limit reached");
            continue;
        };
        let Some(permit) = limiter.admit(peer_ip, Instant::now()) else {
            tracing::debug!(port, peer = %peer_ip, "per-ip limit reached");
            continue;
        };
        tokio::spawn(serve(stream, peer_ip, admitted, rule.clone(), slot, permit));
    }
}

async fn serve(
    mut stream: TcpStream,
    peer: IpAddr,
    admitted: Arc<Rule>,
    mut rule: watch::Receiver<Arc<Rule>>,
    _slot: OwnedSemaphorePermit,
    _permit: IpPermit,
) {
    set_keepalive(&stream);
    // Re-verify the peer against the rule we are about to connect under.
    // `borrow_and_update` also marks this version seen, so the `changed`
    // loop below fires for the next update instead of missing this one.
    // A changed socket is refused outright: the peer was admitted for the
    // old target, and a retry will be admitted under the new rule.
    let current = Arc::clone(&rule.borrow_and_update());
    if current.socket != admitted.socket || !current.allows(peer) {
        tracing::debug!(peer = %peer, "rule changed after accept; refusing");
        return;
    }
    let mut upstream = match tokio::time::timeout(
        UPSTREAM_CONNECT_TIMEOUT,
        UnixStream::connect(&current.socket),
    )
    .await
    {
        Ok(Ok(upstream)) => upstream,
        _ => return,
    };
    // The rule may have changed while connecting; check again before any
    // bytes are spliced so a revoked peer never reaches the upstream.
    {
        let latest = rule.borrow();
        if latest.socket != current.socket || !latest.allows(peer) {
            tracing::debug!(peer = %peer, "rule changed while connecting; refusing");
            return;
        }
    }
    let copy = tokio::io::copy_bidirectional(&mut stream, &mut upstream);
    tokio::pin!(copy);
    loop {
        tokio::select! {
            biased;
            changed = rule.changed() => {
                // Entry removed, or the peer / target no longer matches.
                if changed.is_err() {
                    return;
                }
                let next = rule.borrow_and_update();
                if next.socket != current.socket || !next.allows(peer) {
                    return;
                }
            }
            _ = &mut copy => return,
        }
    }
}

fn read_capped(path: &Path) -> Result<Option<Vec<u8>>, String> {
    use std::io::Read;
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("public tcp map unreadable: {error}")),
    };
    let mut bytes = Vec::new();
    file.take(MAX_PUBLIC_TCP_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("public tcp map unreadable: {error}"))?;
    Ok(Some(bytes))
}

fn write_status(path: &Path, status: &PublicTcpStatus) -> std::io::Result<()> {
    use std::io::Write;
    let bytes = serde_json::to_vec(status).map_err(std::io::Error::other)?;
    let tmp = path.with_extension("json.tmp");
    {
        let mut file = std::fs::File::create(&tmp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
    }
    std::fs::rename(&tmp, path)
}

/// Follows the map until `shutdown` resolves.
pub async fn run(config: Config, shutdown: impl std::future::Future<Output = ()>) {
    let limiter = Arc::new(IpLimiter::default());
    let mut map = PublicTcpMap {
        version: PUBLIC_TCP_VERSION,
        entries: vec![],
    };
    let mut last: Option<Vec<u8>> = None;
    let mut listeners: BTreeMap<u16, Listener> = BTreeMap::new();
    let mut bind_errors: BTreeMap<u16, String> = BTreeMap::new();
    let mut last_status: Option<PublicTcpStatus> = None;
    tokio::pin!(shutdown);
    loop {
        match read_capped(&config.map_path) {
            Ok(bytes) if bytes != last => {
                let parsed = match &bytes {
                    None => Ok(PublicTcpMap {
                        version: PUBLIC_TCP_VERSION,
                        entries: vec![],
                    }),
                    Some(bytes) => PublicTcpMap::parse(bytes),
                };
                match parsed {
                    Ok(next) => {
                        tracing::info!(entries = next.entries.len(), "public tcp map loaded");
                        map = next;
                    }
                    // Keep serving the last good map.
                    Err(error) => tracing::warn!(%error, "public tcp map rejected"),
                }
                last = bytes;
            }
            Ok(_) => {}
            Err(error) => tracing::warn!(%error, "public tcp map read failed"),
        }

        let wanted: BTreeMap<u16, Rule> = map
            .entries
            .iter()
            .map(|e| (e.host_port, Rule::from_entry(e)))
            .collect();
        listeners.retain(|port, _| wanted.contains_key(port));
        bind_errors.retain(|port, _| wanted.contains_key(port));
        for (port, rule) in &wanted {
            if let Some(listener) = listeners.get(port) {
                listener.rule.send_if_modified(|current| {
                    if **current == *rule {
                        return false;
                    }
                    *current = Arc::new(rule.clone());
                    true
                });
                continue;
            }
            match bind_listener(config.bind_ip, *port) {
                Ok(socket) => {
                    let (tx, rx) = watch::channel(Arc::new(rule.clone()));
                    let task = tokio::spawn(accept_loop(socket, *port, rx, Arc::clone(&limiter)));
                    tracing::info!(port, "public tcp listening");
                    bind_errors.remove(port);
                    listeners.insert(*port, Listener { rule: tx, task });
                }
                Err(error) => {
                    if bind_errors.get(port) != Some(&error.to_string()) {
                        tracing::warn!(port, %error, "public tcp bind failed");
                    }
                    bind_errors.insert(*port, error.to_string());
                }
            }
        }

        let status = PublicTcpStatus {
            version: PUBLIC_TCP_VERSION,
            entries: wanted
                .keys()
                .map(|port| match bind_errors.get(port) {
                    Some(error) => PublicTcpStatusEntry {
                        host_port: *port,
                        state: STATE_BIND_FAILED.into(),
                        error: Some(error.clone()),
                    },
                    None => PublicTcpStatusEntry {
                        host_port: *port,
                        state: STATE_LISTENING.into(),
                        error: None,
                    },
                })
                .collect(),
        };
        if last_status.as_ref() != Some(&status) {
            match write_status(&config.status_path, &status) {
                Ok(()) => last_status = Some(status),
                Err(error) => tracing::warn!(%error, "public tcp status write failed"),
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
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixListener;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn cidr_matching() {
        let rule = Rule {
            socket: "/x.sock".into(),
            cidrs: vec![
                parse_cidr("198.51.100.0/24").unwrap(),
                parse_cidr("2001:db8::/32").unwrap(),
            ],
        };
        assert!(rule.allows(ip("198.51.100.7")));
        assert!(rule.allows(ip("::ffff:198.51.100.7")), "v4-mapped peer");
        assert!(!rule.allows(ip("198.51.101.7")));
        assert!(rule.allows(ip("2001:db8::1")));
        assert!(!rule.allows(ip("2001:db9::1")));
        let any = Rule {
            socket: "/x.sock".into(),
            cidrs: vec![parse_cidr("0.0.0.0/0").unwrap()],
        };
        assert!(any.allows(ip("203.0.113.9")));
        assert!(!any.allows(ip("2001:db8::1")), "v4 /0 does not admit v6");
    }

    #[test]
    fn per_ip_limits() {
        let limiter = Arc::new(IpLimiter::default());
        let now = Instant::now();
        let permits: Vec<_> = (0..PER_IP_NEW_PER_SEC)
            .map(|_| limiter.admit(ip("203.0.113.1"), now).unwrap())
            .collect();
        assert!(limiter.admit(ip("203.0.113.1"), now).is_none(), "rate");
        assert!(limiter.admit(ip("203.0.113.2"), now).is_some(), "other ip");
        let later = now + Duration::from_secs(1);
        let mut more = Vec::new();
        while let Some(p) = limiter.admit(
            ip("203.0.113.1"),
            later + Duration::from_secs(more.len() as u64),
        ) {
            more.push(p);
        }
        assert_eq!(
            permits.len() + more.len(),
            PER_IP_CONCURRENT as usize,
            "concurrency"
        );
        drop(more);
        assert!(limiter
            .admit(ip("203.0.113.1"), later + Duration::from_secs(100))
            .is_some());
    }

    fn free_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    async fn echo_upstream(path: &Path) {
        let listener = UnixListener::bind(path).unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    while let Ok(n) = stream.read(&mut buf).await {
                        if n == 0 || stream.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
    }

    /// Like `echo_upstream`, but counts accepted upstream connections.
    async fn counting_echo_upstream(path: &Path) -> Arc<AtomicUsize> {
        let accepted = Arc::new(AtomicUsize::new(0));
        let listener = UnixListener::bind(path).unwrap();
        let counter = Arc::clone(&accepted);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    while let Ok(n) = stream.read(&mut buf).await {
                        if n == 0 || stream.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        accepted
    }

    async fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).await.unwrap();
        let (accepted, _) = listener.accept().await.unwrap();
        (client, accepted)
    }

    /// Runs `serve` for a peer admitted under `admitted` after the watched
    /// rule has already been replaced by `updated`, as happens when a map
    /// poll lands between accept and the spawned task running. Asserts the
    /// client is closed without receiving any upstream data and that
    /// `serve` finishes by itself instead of splicing.
    async fn serve_after_update_refuses(admitted: Arc<Rule>, updated: Arc<Rule>) {
        let (mut client, server_stream) = tcp_pair().await;
        let (tx, rx) = watch::channel(Arc::clone(&admitted));
        let serve_rx = rx.clone();
        assert!(tx.send(updated).is_ok());
        let limiter = Arc::new(IpLimiter::default());
        let peer = ip("127.0.0.1");
        let permit = limiter.admit(peer, Instant::now()).unwrap();
        let slots = Arc::new(Semaphore::new(1));
        let slot = Arc::clone(&slots).try_acquire_owned().unwrap();
        let task = tokio::spawn(serve(server_stream, peer, admitted, serve_rx, slot, permit));
        let _ = client.write_all(b"ping").await;
        let mut received = Vec::new();
        let _ =
            tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut received)).await;
        assert!(
            received.is_empty(),
            "refused peer must not receive upstream data, got {received:?}"
        );
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("serve must finish instead of splicing a refused peer")
            .unwrap();
    }

    fn write_map(path: &Path, port: u16, socket: &Path, cidr: &str) {
        let map = PublicTcpMap {
            version: PUBLIC_TCP_VERSION,
            entries: vec![PublicTcpMapEntry {
                host_port: port,
                tenant_id: "t1".into(),
                container_id: "c1".into(),
                port_name: "pg".into(),
                socket: socket.to_path_buf(),
                allow_cidrs: vec![cidr.into()],
            }],
        };
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, serde_json::to_vec(&map).unwrap()).unwrap();
        std::fs::rename(tmp, path).unwrap();
    }

    async fn wait_for(mut check: impl FnMut() -> bool) {
        for _ in 0..200 {
            if check() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("condition not reached");
    }

    async fn round_trip(port: u16) -> std::io::Result<Vec<u8>> {
        let mut client = TcpStream::connect(("127.0.0.1", port)).await?;
        client.write_all(b"ping").await?;
        let mut buf = vec![0u8; 4];
        tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut buf))
            .await
            .map_err(|_| std::io::Error::other("timeout"))??;
        Ok(buf)
    }

    #[tokio::test]
    async fn serve_refuses_peer_revoked_after_accept() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("pg.sock");
        let accepted = counting_echo_upstream(&socket).await;
        let admitted = Arc::new(Rule {
            socket: socket.clone(),
            cidrs: vec![parse_cidr("127.0.0.0/8").unwrap()],
        });
        // Same target, but the peer's CIDR has been revoked.
        let updated = Arc::new(Rule {
            socket: socket.clone(),
            cidrs: vec![parse_cidr("198.51.100.0/24").unwrap()],
        });
        serve_after_update_refuses(admitted, updated).await;
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            0,
            "revoked peer must never reach the upstream"
        );
    }

    #[tokio::test]
    async fn serve_refuses_retargeted_peer_after_accept() {
        let dir = tempfile::tempdir().unwrap();
        let old_socket = dir.path().join("old.sock");
        let new_socket = dir.path().join("new.sock");
        let old_accepted = counting_echo_upstream(&old_socket).await;
        let new_accepted = counting_echo_upstream(&new_socket).await;
        let admitted = Arc::new(Rule {
            socket: old_socket.clone(),
            cidrs: vec![parse_cidr("127.0.0.0/8").unwrap()],
        });
        // The peer is still allowed, but the entry now points at a
        // different target than the one it was admitted for.
        let updated = Arc::new(Rule {
            socket: new_socket.clone(),
            cidrs: vec![parse_cidr("127.0.0.0/8").unwrap()],
        });
        serve_after_update_refuses(admitted, updated).await;
        assert_eq!(old_accepted.load(Ordering::SeqCst), 0);
        assert_eq!(
            new_accepted.load(Ordering::SeqCst),
            0,
            "peer must not be connected to the new target under the old admission"
        );
    }

    #[tokio::test]
    async fn serve_splices_when_rule_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("pg.sock");
        let accepted = counting_echo_upstream(&socket).await;
        let admitted = Arc::new(Rule {
            socket: socket.clone(),
            cidrs: vec![parse_cidr("127.0.0.0/8").unwrap()],
        });
        let (mut client, server_stream) = tcp_pair().await;
        let (_tx, rx) = watch::channel(Arc::clone(&admitted));
        let limiter = Arc::new(IpLimiter::default());
        let peer = ip("127.0.0.1");
        let permit = limiter.admit(peer, Instant::now()).unwrap();
        let slots = Arc::new(Semaphore::new(1));
        let slot = Arc::clone(&slots).try_acquire_owned().unwrap();
        let task = tokio::spawn(serve(server_stream, peer, admitted, rx, slot, permit));
        client.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut buf))
            .await
            .expect("echo timed out")
            .unwrap();
        assert_eq!(&buf, b"ping");
        assert_eq!(accepted.load(Ordering::SeqCst), 1);
        drop(client);
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("serve must finish after the client closes")
            .unwrap();
    }

    #[tokio::test]
    async fn splices_filters_and_follows_the_map() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("pg.sock");
        echo_upstream(&socket).await;
        let map_path = dir.path().join("public-tcp.json");
        let status_path = dir.path().join("public-tcp-status.json");
        let port = free_port();
        write_map(&map_path, port, &socket, "127.0.0.0/8");
        let config = Config {
            map_path: map_path.clone(),
            status_path: status_path.clone(),
            poll_interval: Duration::from_millis(20),
            bind_ip: Some(ip("127.0.0.1")),
        };
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(run(config, async {
            let _ = stop_rx.await;
        }));
        let status = || {
            std::fs::read(&status_path)
                .ok()
                .and_then(|b| PublicTcpStatus::parse(&b).ok())
        };
        wait_for(|| status().is_some_and(|s| s.entries.len() == 1)).await;
        assert_eq!(status().unwrap().entries[0].state, STATE_LISTENING);
        assert_eq!(round_trip(port).await.unwrap(), b"ping");

        // A live connection is cut when the allowlist stops matching.
        let mut held = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        held.write_all(b"x").await.unwrap();
        let mut one = [0u8; 1];
        held.read_exact(&mut one).await.unwrap();
        write_map(&map_path, port, &socket, "198.51.100.0/24");
        let mut rest = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(2), held.read_to_end(&mut rest)).await;
        assert!(
            matches!(read, Ok(Ok(0)) | Ok(Err(_))),
            "held connection closed"
        );
        assert!(round_trip(port).await.is_err(), "new peers denied");

        // Removing the entry closes the listener.
        std::fs::write(
            &map_path,
            serde_json::to_vec(&PublicTcpMap {
                version: PUBLIC_TCP_VERSION,
                entries: vec![],
            })
            .unwrap(),
        )
        .unwrap();
        wait_for(|| status().is_some_and(|s| s.entries.is_empty())).await;
        wait_for(|| std::net::TcpStream::connect(("127.0.0.1", port)).is_err()).await;

        let _ = stop_tx.send(());
        task.await.unwrap();
    }

    #[tokio::test]
    async fn reports_bind_failures() {
        let dir = tempfile::tempdir().unwrap();
        let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = taken.local_addr().unwrap().port();
        let map_path = dir.path().join("public-tcp.json");
        let status_path = dir.path().join("public-tcp-status.json");
        write_map(&map_path, port, &dir.path().join("pg.sock"), "0.0.0.0/0");
        let config = Config {
            map_path,
            status_path: status_path.clone(),
            poll_interval: Duration::from_millis(20),
            bind_ip: Some(ip("127.0.0.1")),
        };
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(run(config, async {
            let _ = stop_rx.await;
        }));
        let status = || {
            std::fs::read(&status_path)
                .ok()
                .and_then(|b| PublicTcpStatus::parse(&b).ok())
        };
        wait_for(|| status().is_some()).await;
        let entry = status().unwrap().entries.remove(0);
        assert_eq!(entry.state, STATE_BIND_FAILED);
        assert!(entry.error.is_some());

        drop(taken);
        wait_for(|| status().is_some_and(|s| s.entries[0].state == STATE_LISTENING)).await;
        let _ = stop_tx.send(());
        task.await.unwrap();
    }
}
