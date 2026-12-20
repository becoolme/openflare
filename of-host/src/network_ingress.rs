//! Per-network internal ingress (containers-unified-design §5.3).
//!
//! For every tenant network that has Workers on this host, of-host binds
//! `<network_ingress_dir>/<network_ingress_socket_name(tenant, network)>`.
//! `of-container-gateway` relays container -> Worker HTTP (and WebSocket)
//! there with `Host: <worker>.internal` and a stamped
//! `x-openflare-caller: container:<name>`.
//!
//! Authorization holds by construction: a socket only dispatches to the
//! Workers of its own (tenant, network), looked up by Worker name. The
//! socket is 0660 so only the gateway's group can connect; the gateway is
//! the only writer of the caller header (it drops any inbound copy), and
//! this side still rejects a value that is not `container:<dns label>`.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use axum::body::Body;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use hyper_util::rt::TokioIo;
use snapshot_protocol::compute_desired::{network_ingress_socket_name, ComputeDesired};

use crate::ingress::{IngressState, INTERNAL_CALLER_HEADER};
use crate::route::{RouteTable, WorkerRoute};

/// `<worker>.internal`
pub const INTERNAL_SUFFIX: &str = ".internal";

/// `(tenant_id, network_id)`
pub type NetworkKey = (String, String);

/// Worker routes per (tenant, network), keyed by Worker name.
#[derive(Clone, Debug, Default)]
pub struct NetworkRoutes {
    networks: BTreeMap<NetworkKey, HashMap<String, WorkerRoute>>,
}

impl NetworkRoutes {
    /// Production (non-preview) Workers that declare a network.
    pub fn from_desired(desired: &ComputeDesired) -> Self {
        let mut networks: BTreeMap<NetworkKey, HashMap<String, WorkerRoute>> = BTreeMap::new();
        for tenant in &desired.tenants {
            for worker in &tenant.workers {
                let Some(network_id) = &worker.network_id else {
                    continue;
                };
                if worker.preview.is_some() {
                    continue;
                }
                networks
                    .entry((tenant.tenant_id.clone(), network_id.clone()))
                    .or_default()
                    .entry(worker.name.to_ascii_lowercase())
                    .or_insert_with(|| RouteTable::target_for(tenant, worker));
            }
        }
        Self { networks }
    }

    pub fn lookup(&self, key: &NetworkKey, worker: &str) -> Option<&WorkerRoute> {
        self.networks.get(key)?.get(worker)
    }

    pub fn keys(&self) -> impl Iterator<Item = &NetworkKey> {
        self.networks.keys()
    }
}

struct Listener {
    path: PathBuf,
    task: tokio::task::JoinHandle<()>,
}

/// Binds one unix listener per network with Workers and keeps the route
/// table they dispatch on current.
pub struct NetworkIngress {
    dir: PathBuf,
    state: Arc<IngressState>,
    routes: Arc<ArcSwap<NetworkRoutes>>,
    listeners: Mutex<BTreeMap<NetworkKey, Listener>>,
}

impl NetworkIngress {
    pub fn new(dir: PathBuf, state: Arc<IngressState>) -> Self {
        Self {
            dir,
            state,
            routes: Arc::new(ArcSwap::from_pointee(NetworkRoutes::default())),
            listeners: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn socket_path(&self, tenant_id: &str, network_id: &str) -> PathBuf {
        self.dir
            .join(network_ingress_socket_name(tenant_id, network_id))
    }

    /// Swap the route table, bind sockets for new networks and close the
    /// ones whose network no longer has Workers here. Must run inside a
    /// tokio runtime. A bind failure is logged and retried next converge.
    pub fn apply(&self, routes: NetworkRoutes) {
        let wanted: Vec<NetworkKey> = routes.keys().cloned().collect();
        self.routes.store(Arc::new(routes));
        let mut listeners = self.listeners.lock().unwrap_or_else(|e| e.into_inner());
        let stale: Vec<NetworkKey> = listeners
            .keys()
            .filter(|key| !wanted.contains(key))
            .cloned()
            .collect();
        for key in stale {
            if let Some(listener) = listeners.remove(&key) {
                listener.task.abort();
                let _ = std::fs::remove_file(&listener.path);
                tracing::info!(tenant = %key.0, network = %key.1, "network ingress closed");
            }
        }
        for key in wanted {
            if listeners.get(&key).is_some_and(|l| !l.task.is_finished()) {
                continue;
            }
            let path = self.socket_path(&key.0, &key.1);
            match bind(&path) {
                Ok(listener) => {
                    let task = tokio::spawn(serve(
                        listener,
                        key.clone(),
                        self.state.clone(),
                        self.routes.clone(),
                        Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS_PER_LISTENER)),
                    ));
                    tracing::info!(tenant = %key.0, network = %key.1, "network ingress listening");
                    listeners.insert(key, Listener { path, task });
                }
                Err(error) => {
                    tracing::warn!(
                        tenant = %key.0,
                        network = %key.1,
                        %error,
                        "network ingress bind failed"
                    );
                }
            }
        }
    }
}

impl Drop for NetworkIngress {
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

/// Concurrent connections one network listener serves. Every accepted
/// connection holds a socket FD for its whole lifetime, and the header
/// read timeout only bounds its first phase: a wedged worker (gateway
/// retries, responses that never arrive) would otherwise grow tasks and
/// FDs until the pod's descriptor limit is hit, starving every other
/// listener. At the cap a new connection is closed immediately instead.
const MAX_CONNECTIONS_PER_LISTENER: usize = 256;

async fn serve(
    listener: tokio::net::UnixListener,
    key: NetworkKey,
    state: Arc<IngressState>,
    routes: Arc<ArcSwap<NetworkRoutes>>,
    permits: Arc<tokio::sync::Semaphore>,
) {
    let key = Arc::new(key);
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(error) => {
                tracing::warn!(%error, "network ingress accept failed");
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                continue;
            }
        };
        // The permit is held for the life of the connection task, so the
        // accept loop never has more than the cap in flight. Dropping the
        // stream closes it: backpressure at the socket, not a task that
        // would only wait for a permit.
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            crate::metrics::registry().inc(
                "of_host_network_ingress_connection_rejected_total",
                &[],
                1.0,
            );
            tracing::debug!(
                tenant = %key.0,
                network = %key.1,
                cap = MAX_CONNECTIONS_PER_LISTENER,
                "network ingress connection cap reached"
            );
            drop(stream);
            continue;
        };
        let (key, state, routes) = (key.clone(), state.clone(), routes.clone());
        tokio::spawn(async move {
            let _permit = permit;
            let service =
                hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let (key, state, routes) = (key.clone(), state.clone(), routes.clone());
                    async move {
                        Ok::<_, std::convert::Infallible>(
                            handle(&key, state, &routes, req.map(Body::new)).await,
                        )
                    }
                });
            let _ = hyper::server::conn::http1::Builder::new()
                .timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(std::time::Duration::from_secs(30))
                .serve_connection(TokioIo::new(stream), service)
                .with_upgrades()
                .await;
        });
    }
}

fn reject(status: StatusCode, code: &'static str) -> Response {
    (
        status,
        axum::Json(serde_json::json!({ "error": { "code": code } })),
    )
        .into_response()
}

/// Worker label from `Host: <label>.internal[:port]`.
fn worker_label(host: &str) -> Option<String> {
    let host = host.to_ascii_lowercase();
    let host = match host.rsplit_once(':') {
        Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => name.to_string(),
        _ => host,
    };
    let label = host.trim_end_matches('.').strip_suffix(INTERNAL_SUFFIX)?;
    valid_label(label).then(|| label.to_string())
}

fn valid_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// `container:<dns label>` only.
fn valid_caller(value: &HeaderValue) -> bool {
    value
        .to_str()
        .ok()
        .and_then(|v| v.strip_prefix("container:"))
        .is_some_and(valid_label)
}

async fn handle(
    key: &NetworkKey,
    state: Arc<IngressState>,
    routes: &ArcSwap<NetworkRoutes>,
    req: axum::extract::Request,
) -> Response {
    let Some(caller) = req
        .headers()
        .get(INTERNAL_CALLER_HEADER)
        .filter(|v| valid_caller(v))
        .cloned()
    else {
        return reject(StatusCode::FORBIDDEN, "caller_required");
    };
    let Some(label) = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .and_then(worker_label)
    else {
        return reject(StatusCode::NOT_FOUND, "unknown_host");
    };
    let Some(target) = routes
        .load()
        .lookup(key, &label)
        .map(|target| target.route_for_request().into_owned())
    else {
        return reject(StatusCode::NOT_FOUND, "unknown_worker");
    };
    let host = format!("{label}{INTERNAL_SUFFIX}");
    crate::ingress::serve_internal(state, req, &host, &target, caller).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_and_callers() {
        assert_eq!(worker_label("Web.internal:80").as_deref(), Some("web"));
        assert_eq!(worker_label("web.internal.").as_deref(), Some("web"));
        for bad in [
            "web",
            "a.b.internal",
            ".internal",
            "-a.internal",
            "a_b.internal",
        ] {
            assert_eq!(worker_label(bad), None, "{bad}");
        }
        assert!(valid_caller(&HeaderValue::from_static("container:api")));
        for bad in ["worker:api", "container:", "container:A", "container:a.b"] {
            assert!(!valid_caller(&HeaderValue::from_static(bad)), "{bad}");
        }
    }

    /// Issue #961: the accept loop must not spawn an unbounded task (and
    /// hold a socket FD) per connection. At the cap a new connection is
    /// closed immediately; releasing a permit admits the next one.
    #[tokio::test]
    async fn connection_cap_closes_over_limit_connections() {
        use tokio::io::AsyncReadExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("net.sock");
        let listener = bind(&path).unwrap();
        let state = IngressState::new(
            crate::supervisor::TenantRegistry::new(),
            std::time::Duration::from_secs(5),
            std::time::Duration::from_millis(500),
            1024,
        );
        let routes = Arc::new(ArcSwap::from_pointee(NetworkRoutes::default()));
        let permits = Arc::new(tokio::sync::Semaphore::new(1));
        let task = tokio::spawn(serve(
            listener,
            ("t1".to_string(), "n1".to_string()),
            state,
            routes,
            permits,
        ));

        let first = tokio::net::UnixStream::connect(&path).await.unwrap();
        // Let the accept loop take the only permit.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let mut second = tokio::net::UnixStream::connect(&path).await.unwrap();
        let mut buf = [0u8; 1];
        let n = tokio::time::timeout(std::time::Duration::from_secs(2), second.read(&mut buf))
            .await
            .expect("an over-cap connection must be closed, not left waiting")
            .unwrap_or(0);
        assert_eq!(n, 0, "an over-cap connection must see EOF");

        // Dropping the first connection releases its permit; a new
        // connection is then served (it stays open instead of EOF).
        drop(first);
        let mut admitted = false;
        for _ in 0..50 {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            let mut third = tokio::net::UnixStream::connect(&path).await.unwrap();
            match tokio::time::timeout(std::time::Duration::from_millis(100), third.read(&mut buf))
                .await
            {
                // Still open: the permit was released and this
                // connection is waiting for a request head.
                Err(_) => {
                    admitted = true;
                    break;
                }
                Ok(_) => continue,
            }
        }
        assert!(admitted, "a released permit must admit a new connection");
        task.abort();
    }
}
