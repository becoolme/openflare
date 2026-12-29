//! Inbound TCP for Workers (capability `tcpIngress`).
//!
//! A worker's `tcpRoutes` each name a public port inside the node's
//! configured range. For every accepted route of this host, of-host binds
//! `<dir>/wtcp-<port>.sock` (0660) and lists it in `<dir>/public-tcp.json`
//! — the same map format the standalone-container `of-tcp-ingress` reads.
//! A separate `of-tcp-ingress` instance in the host network namespace owns
//! the public listener, the allow-list, per-IP limits and keepalive, and
//! splices each accepted connection to that socket.
//!
//! Here each connection:
//! 1. wakes a sleeping tenant (`WakeSourceKind::Tcp`);
//! 2. resolves the worker's serving generation through the switch gate and
//!    holds an in-flight guard on its dispatch slot, promoted to an
//!    upgraded session so a serialized switch force-closes it like a
//!    WebSocket instead of waiting for it;
//! 3. connects to the worker's `<id>-tcp.sock`, which workerd hands to the
//!    worker's `connect(socket, env, ctx)` handler;
//! 4. splices bytes with an idle timeout and a maximum lifetime.
//!
//! The slot used for lifecycle is the worker's cron dispatch slot: assembly
//! materializes it for every active worker on every generation, and its
//! `<id>-cron.sock` sits in the same socket directory as `<id>-tcp.sock`.
//!
//! Routes that are malformed, outside the node's range, on a preview, or a
//! second claim on one port are skipped one by one and logged; the rest of
//! the snapshot applies.

use std::collections::{btree_map, BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use serde::Serialize;
use snapshot_protocol::cell_capabilities::TcpIngressCapability;
use snapshot_protocol::compute_desired::ComputeDesired;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::Semaphore;

use crate::config::TcpIngressConfig;
use crate::endpoint::WorkerEndpoint;
use crate::supervisor::{SwitchHoldParams, TenantRegistry};

/// File name of the map `of-tcp-ingress` reads (its `PUBLIC_TCP_MAP_FILE`).
pub const MAP_FILE: &str = "public-tcp.json";
/// Map format version (`of-tcp-ingress` `PUBLIC_TCP_VERSION`).
const MAP_VERSION: u32 = 1;
/// Concurrent connections one port listener serves (matches the
/// `of-tcp-ingress` per-port cap).
const MAX_CONNECTIONS_PER_PORT: usize = 1024;
const COPY_BUF: usize = 16 * 1024;

/// One accepted route.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TcpRoute {
    pub tenant_id: String,
    pub worker_id: String,
    pub allow_cidrs: Vec<String>,
}

/// A route this host will not serve, and why.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RejectedRoute {
    pub port: u16,
    pub worker_id: String,
    pub reason: &'static str,
}

/// The routes of one snapshot, by public port.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WorkerTcpRoutes {
    pub routes: BTreeMap<u16, TcpRoute>,
    pub rejected: Vec<RejectedRoute>,
}

impl WorkerTcpRoutes {
    /// Production workers' routes inside `range`.
    pub fn from_desired(desired: &ComputeDesired, range: &TcpIngressCapability) -> Self {
        let mut out = Self::default();
        for tenant in &desired.tenants {
            for worker in &tenant.workers {
                for route in &worker.tcp_routes {
                    let reject = |reason| RejectedRoute {
                        port: route.port,
                        worker_id: worker.worker_id.clone(),
                        reason,
                    };
                    if worker.preview.is_some() {
                        out.rejected
                            .push(reject("preview workers take no TCP routes"));
                    } else if let Some(reason) = route.entry_error() {
                        out.rejected.push(reject(reason));
                    } else if !range.contains(route.port) {
                        out.rejected
                            .push(reject("port outside the node's tcpIngress range"));
                    } else if let btree_map::Entry::Vacant(slot) = out.routes.entry(route.port) {
                        slot.insert(TcpRoute {
                            tenant_id: tenant.tenant_id.clone(),
                            worker_id: worker.worker_id.clone(),
                            allow_cidrs: route.allow_cidrs.clone(),
                        });
                    } else {
                        out.rejected.push(reject("port already routed"));
                    }
                }
            }
        }
        out.rejected.sort();
        out
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MapFile<'a> {
    version: u32,
    entries: Vec<MapEntry<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MapEntry<'a> {
    host_port: u16,
    tenant_id: &'a str,
    container_id: &'a str,
    port_name: &'static str,
    socket: PathBuf,
    allow_cidrs: &'a [String],
}

/// Connection limits.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub idle_timeout: Duration,
    pub max_lifetime: Duration,
    pub accept_timeout: Duration,
    pub max_per_tenant: usize,
}

impl Limits {
    pub fn from_config(config: &TcpIngressConfig) -> Self {
        Self {
            idle_timeout: Duration::from_millis(config.idle_timeout_ms),
            max_lifetime: Duration::from_millis(config.max_lifetime_ms),
            accept_timeout: Duration::from_millis(config.accept_timeout_ms),
            max_per_tenant: config.max_connections_per_tenant,
        }
    }
}

/// Per-tenant concurrent connection counts.
#[derive(Default)]
struct TenantCounts(Mutex<HashMap<String, usize>>);

struct TenantPermit {
    counts: Arc<TenantCounts>,
    tenant: String,
}

impl TenantCounts {
    fn try_acquire(self: &Arc<Self>, tenant: &str, cap: usize) -> Option<TenantPermit> {
        let mut map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let n = map.entry(tenant.to_string()).or_insert(0);
        if *n >= cap {
            return None;
        }
        *n += 1;
        Some(TenantPermit {
            counts: self.clone(),
            tenant: tenant.to_string(),
        })
    }
}

impl Drop for TenantPermit {
    fn drop(&mut self) {
        let mut map = self.counts.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = map.get_mut(&self.tenant) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                map.remove(&self.tenant);
            }
        }
    }
}

struct Shared {
    registry: Arc<TenantRegistry>,
    hold: SwitchHoldParams,
    limits: Limits,
    routes: ArcSwap<BTreeMap<u16, TcpRoute>>,
    tenants: Arc<TenantCounts>,
    node: Arc<Semaphore>,
}

struct Listener {
    path: PathBuf,
    task: tokio::task::JoinHandle<()>,
}

/// Owns the per-port sockets and the map file.
pub struct WorkerTcpIngress {
    dir: PathBuf,
    range: TcpIngressCapability,
    shared: Arc<Shared>,
    listeners: Mutex<BTreeMap<u16, Listener>>,
    rejected: Mutex<BTreeSet<RejectedRoute>>,
}

impl WorkerTcpIngress {
    /// Creates `dir` (0750) and writes an empty map, so `of-tcp-ingress`
    /// starts from a known state. `None` when the config's range is bad
    /// (validated at load, so only a caller bug reaches this).
    pub fn new(
        config: &TcpIngressConfig,
        registry: Arc<TenantRegistry>,
        hold: SwitchHoldParams,
    ) -> std::io::Result<Self> {
        let range = config.range().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "tcpIngress.ports invalid")
        })?;
        Self::with_limits(
            config.dir.clone(),
            range,
            registry,
            hold,
            Limits::from_config(config),
            config.max_connections,
        )
    }

    pub fn with_limits(
        dir: PathBuf,
        range: TcpIngressCapability,
        registry: Arc<TenantRegistry>,
        hold: SwitchHoldParams,
        limits: Limits,
        max_connections: usize,
    ) -> std::io::Result<Self> {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(&dir)?;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o750))?;
        let this = Self {
            dir,
            range,
            shared: Arc::new(Shared {
                registry,
                hold,
                limits,
                routes: ArcSwap::from_pointee(BTreeMap::new()),
                tenants: Arc::new(TenantCounts::default()),
                node: Arc::new(Semaphore::new(max_connections)),
            }),
            listeners: Mutex::new(BTreeMap::new()),
            rejected: Mutex::new(BTreeSet::new()),
        };
        this.write_map(&BTreeMap::new())?;
        Ok(this)
    }

    /// The range reported to the plane as `tcpIngressPorts`.
    pub fn range(&self) -> TcpIngressCapability {
        self.range.clone()
    }

    pub fn map_path(&self) -> PathBuf {
        self.dir.join(MAP_FILE)
    }

    pub fn socket_path(&self, port: u16) -> PathBuf {
        self.dir.join(format!("wtcp-{port}.sock"))
    }

    /// Routes of a verified snapshot, filtered by this node's range.
    pub fn routes_from(&self, desired: &ComputeDesired) -> WorkerTcpRoutes {
        WorkerTcpRoutes::from_desired(desired, &self.range)
    }

    /// Swap the routes, bind sockets for new ports, close the ones no
    /// longer routed and rewrite the map with the ports actually bound.
    /// Must run inside a tokio runtime. A bind or map write failure is
    /// logged and retried next converge.
    pub fn apply(&self, routes: WorkerTcpRoutes) {
        self.log_rejections(&routes.rejected);
        self.shared.routes.store(Arc::new(routes.routes.clone()));
        let mut listeners = self.listeners.lock().unwrap_or_else(|e| e.into_inner());
        let stale: Vec<u16> = listeners
            .keys()
            .filter(|port| !routes.routes.contains_key(port))
            .copied()
            .collect();
        for port in stale {
            if let Some(listener) = listeners.remove(&port) {
                listener.task.abort();
                let _ = std::fs::remove_file(&listener.path);
                tracing::info!(port, "worker tcp route closed");
            }
        }
        for port in routes.routes.keys().copied() {
            if listeners.get(&port).is_some_and(|l| !l.task.is_finished()) {
                continue;
            }
            let path = self.socket_path(port);
            match bind(&path) {
                Ok(listener) => {
                    let task = tokio::spawn(serve(listener, port, self.shared.clone()));
                    tracing::info!(port, "worker tcp route listening");
                    listeners.insert(port, Listener { path, task });
                }
                Err(error) => {
                    tracing::warn!(port, %error, "worker tcp socket bind failed");
                }
            }
        }
        let bound: BTreeMap<u16, TcpRoute> = routes
            .routes
            .into_iter()
            .filter(|(port, _)| listeners.contains_key(port))
            .collect();
        crate::metrics::registry().set("of_host_worker_tcp_routes", &[], bound.len() as f64);
        if let Err(error) = self.write_map(&bound) {
            tracing::warn!(%error, "worker tcp map write failed");
        }
    }

    fn write_map(&self, routes: &BTreeMap<u16, TcpRoute>) -> std::io::Result<()> {
        let map = MapFile {
            version: MAP_VERSION,
            entries: routes
                .iter()
                .map(|(port, route)| MapEntry {
                    host_port: *port,
                    tenant_id: &route.tenant_id,
                    container_id: &route.worker_id,
                    port_name: "tcp",
                    socket: self.socket_path(*port),
                    allow_cidrs: &route.allow_cidrs,
                })
                .collect(),
        };
        let bytes = serde_json::to_vec(&map).map_err(std::io::Error::other)?;
        of_securefs::atomic_write_if_changed(&self.map_path(), &bytes, 0o640)
    }

    /// Log each rejected route once, not on every converge.
    fn log_rejections(&self, rejected: &[RejectedRoute]) {
        let now: BTreeSet<RejectedRoute> = rejected.iter().cloned().collect();
        let mut seen = self.rejected.lock().unwrap_or_else(|e| e.into_inner());
        for r in now.difference(&seen) {
            tracing::warn!(
                port = r.port,
                worker_id = %r.worker_id,
                reason = r.reason,
                "worker tcp route skipped"
            );
        }
        crate::metrics::registry().set("of_host_worker_tcp_routes_rejected", &[], now.len() as f64);
        *seen = now;
    }
}

impl Drop for WorkerTcpIngress {
    fn drop(&mut self) {
        let listeners = self.listeners.get_mut().unwrap_or_else(|e| e.into_inner());
        for listener in listeners.values() {
            listener.task.abort();
            let _ = std::fs::remove_file(&listener.path);
        }
    }
}

fn bind(path: &Path) -> std::io::Result<tokio::net::UnixListener> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    // A leftover socket from a previous process is replaced; anything
    // else at that path is an operator error and is left alone.
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if !meta.file_type().is_socket() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "path exists and is not a socket",
            ));
        }
        std::fs::remove_file(path)?;
    }
    let listener = std::os::unix::net::UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    listener.set_nonblocking(true)?;
    tokio::net::UnixListener::from_std(listener)
}

fn outcome(outcome: &'static str) {
    crate::metrics::registry().inc(
        "of_host_worker_tcp_connections_total",
        &[("outcome", outcome)],
        1.0,
    );
}

async fn serve(listener: tokio::net::UnixListener, port: u16, shared: Arc<Shared>) {
    let per_port = Arc::new(Semaphore::new(MAX_CONNECTIONS_PER_PORT));
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(error) => {
                tracing::warn!(port, %error, "worker tcp accept failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        // Permits are taken before spawning, so the loop never has more
        // than the caps in flight: over a cap the connection is closed.
        let Ok(port_permit) = per_port.clone().try_acquire_owned() else {
            outcome("port_cap");
            continue;
        };
        let Ok(node_permit) = shared.node.clone().try_acquire_owned() else {
            outcome("node_cap");
            continue;
        };
        let Some(route) = shared.routes.load().get(&port).cloned() else {
            outcome("unrouted");
            continue;
        };
        let Some(tenant_permit) = shared
            .tenants
            .try_acquire(&route.tenant_id, shared.limits.max_per_tenant)
        else {
            outcome("tenant_cap");
            continue;
        };
        let shared = shared.clone();
        tokio::spawn(async move {
            let permits = (port_permit, node_permit, tenant_permit);
            let result = handle(stream, &route, &shared).await;
            drop(permits);
            outcome(result);
        });
    }
}

/// Wake + resolve + connect, then splice. Returns the outcome label.
async fn handle(client: UnixStream, route: &TcpRoute, shared: &Shared) -> &'static str {
    let setup = tokio::time::timeout(shared.limits.accept_timeout, connect(route, shared)).await;
    let (upstream, guard) = match setup {
        Ok(Ok(pair)) => pair,
        Ok(Err(reason)) => return reason,
        Err(_) => return "accept_timeout",
    };
    let close = guard.upgraded_close_signal();
    let result = splice(
        client,
        upstream,
        shared.limits.idle_timeout,
        shared.limits.max_lifetime,
        async move { close.wait_closed().await },
    )
    .await;
    drop(guard);
    result.label()
}

async fn connect(
    route: &TcpRoute,
    shared: &Shared,
) -> Result<(UnixStream, crate::supervisor::InFlightGuard), &'static str> {
    use crate::hibernate::WakeSourceKind;
    use crate::supervisor::{HoldExtend, SwitchResolve};
    let runtime = shared
        .registry
        .get(&route.tenant_id)
        .ok_or("unknown_tenant")?;
    runtime.touch();
    let st = runtime.state();
    if st.is_asleep() || st == crate::state::TenantState::Hibernating {
        runtime
            .await_wake(
                0,
                shared.hold.max_reqs,
                shared.hold.max_bytes,
                WakeSourceKind::Tcp,
            )
            .await
            .map_err(|_| "wake_failed")?;
    }
    if !runtime.state().can_serve() {
        return Err("not_ready");
    }
    let slot = match runtime
        .resolve_through_switch(
            0,
            shared.hold.budget,
            shared.hold.max_reqs,
            shared.hold.max_bytes,
            HoldExtend::Never,
            |rt| rt.cron_endpoint_slot(&route.worker_id),
        )
        .await
    {
        Ok(SwitchResolve::Hit(slot)) => slot,
        Ok(SwitchResolve::NotDeclared) => return Err("unknown_worker"),
        Ok(SwitchResolve::NoServing) => return Err("not_ready"),
        Err(_) => return Err("switching"),
    };
    let mut guard = slot.acquire().ok_or("draining")?;
    guard.mark_upgraded();
    let path = tcp_socket_for(slot.endpoint(), &route.worker_id).ok_or("unsupported")?;
    let upstream = UnixStream::connect(&path)
        .await
        .map_err(|_| "connect_failed")?;
    Ok((upstream, guard))
}

/// `<socket_dir>/<id>-tcp.sock`, next to the cron dispatch socket.
fn tcp_socket_for(cron: &WorkerEndpoint, worker_id: &str) -> Option<PathBuf> {
    match cron {
        WorkerEndpoint::Unix(path) => Some(of_securefs::socket_path(
            path.parent()?,
            &format!("{worker_id}-tcp"),
        )),
        #[cfg(feature = "dev-stub")]
        WorkerEndpoint::Tcp(_) => None,
    }
}

/// Why a splice ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpliceEnd {
    /// Both sides finished (EOF each way) or one side errored.
    Closed,
    IdleTimeout,
    MaxLifetime,
    /// The worker's generation is switching or draining.
    Switch,
}

impl SpliceEnd {
    fn label(self) -> &'static str {
        match self {
            Self::Closed => "closed",
            Self::IdleTimeout => "idle_timeout",
            Self::MaxLifetime => "max_lifetime",
            Self::Switch => "switch",
        }
    }
}

/// Copy both ways until both directions reach EOF (half-close is
/// forwarded), one side errors, nothing moves for `idle`, `lifetime`
/// elapses, or `close` resolves.
pub async fn splice<A, B>(
    a: A,
    b: B,
    idle: Duration,
    lifetime: Duration,
    close: impl std::future::Future<Output = ()>,
) -> SpliceEnd
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let start = Instant::now();
    let last = AtomicU64::new(0);
    let (mut ar, mut aw) = tokio::io::split(a);
    let (mut br, mut bw) = tokio::io::split(b);
    let both = async {
        let _ = tokio::try_join!(
            pump(&mut ar, &mut bw, &last, start),
            pump(&mut br, &mut aw, &last, start)
        );
    };
    let idle_watch = async {
        loop {
            let since = Duration::from_millis(last.load(Ordering::Relaxed));
            let quiet = start.elapsed().saturating_sub(since);
            if quiet >= idle {
                return;
            }
            tokio::time::sleep(idle - quiet).await;
        }
    };
    tokio::select! {
        _ = both => SpliceEnd::Closed,
        _ = idle_watch => SpliceEnd::IdleTimeout,
        _ = tokio::time::sleep(lifetime) => SpliceEnd::MaxLifetime,
        _ = close => SpliceEnd::Switch,
    }
}

async fn pump<R, W>(r: &mut R, w: &mut W, last: &AtomicU64, start: Instant) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; COPY_BUF];
    loop {
        let n = r.read(&mut buf).await?;
        if n == 0 {
            // Forward the half-close and keep the other direction open.
            w.shutdown().await?;
            return Ok(());
        }
        w.write_all(&buf[..n]).await?;
        last.store(start.elapsed().as_millis() as u64, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests;
