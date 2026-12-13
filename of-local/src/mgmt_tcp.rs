//! Bounded serving loop for the optional TCP management listener.
//!
//! `axum::serve` accepts every connection and starts one task per
//! connection with no pre-authentication bound: the bearer check and
//! the per-source-IP rate limit only run after a complete request head
//! has been parsed. A peer that opens many connections and feeds
//! partial headers therefore keeps one task, socket and read buffer per
//! connection before any credential is checked, which can exhaust the
//! control plane (issue #597).
//!
//! This module keeps the same axum router but replaces the unbounded
//! accept loop with two bounds:
//!
//! * a live-connection cap — one semaphore permit per served
//!   connection. While the cap is reached the listener stops accepting,
//!   so the kernel backlog bounds the pending queue instead of the
//!   process growing one task per connection;
//! * an HTTP/1 header-read timeout — armed for the first request head
//!   and again for every keep-alive request, so a partial or idle
//!   connection is closed by hyper instead of being held forever.
//!
//! The connection tasks also end when the listener task stops, so a
//! restarted `of serve` does not leave sockets behind. The unix socket
//! keeps `axum::serve`: it is owner-only (0600) and not part of this
//! pre-authentication surface.

use axum::Router;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{watch, Semaphore};
use tower::Service as _;

/// Maximum number of connections served at once. An operator needs a
/// handful (one per `of` CLI process, maybe a few tunnels); the cap is
/// deliberately far above that while still bounding tasks and file
/// descriptors.
pub const MAX_CONNECTIONS: usize = 128;

/// Deadline for a client to send a complete request head after the
/// connection (or the previous response on it) is ready for one.
pub const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Backoff after an `accept` error (for example `EMFILE`) so a
/// persistent error cannot spin the loop.
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(100);

/// Connection bounds for the TCP management listener.
#[derive(Clone, Copy, Debug)]
pub struct TcpLimits {
    /// Served connections at once; `0` is treated as `1`.
    pub max_connections: usize,
    /// Per-request head read deadline (`HEADER_READ_TIMEOUT`).
    pub header_read_timeout: Duration,
}

impl Default for TcpLimits {
    fn default() -> Self {
        Self {
            max_connections: MAX_CONNECTIONS,
            header_read_timeout: HEADER_READ_TIMEOUT,
        }
    }
}

/// Serve `router` on `listener` until the returned future is dropped.
///
/// `router` must be the TCP management router (connect info included),
/// so the per-source rate limit keeps working.
pub async fn serve(listener: TcpListener, router: Router, limits: TcpLimits) {
    let permits = Arc::new(Semaphore::new(limits.max_connections.max(1)));
    // Dropping the sender (listener task stops) closes every live
    // connection through the graceful-shutdown arm below.
    let (_shutdown_tx, shutdown_rx) = watch::channel(());
    let mut make_service = router.into_make_service_with_connect_info::<SocketAddr>();
    loop {
        // Acquire BEFORE accepting: at the cap the loop stops pulling
        // connections off the backlog instead of spawning unbounded
        // tasks, and the permit is released when the connection task
        // ends (client close, header timeout, or shutdown).
        let permit = match Arc::clone(&permits).acquire_owned().await {
            Ok(p) => p,
            Err(_) => return,
        };
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                drop(permit);
                tracing::warn!(error = %e, "mgmt tcp accept failed; retrying");
                tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                continue;
            }
        };
        let service = match make_service.call(peer).await {
            Ok(service) => service,
            // `IntoMakeServiceWithConnectInfo` is infallible.
            Err(e) => match e {},
        };
        let mut shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let service = TowerToHyperService::new(service);
            let mut conn = std::pin::pin!(hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(limits.header_read_timeout)
                .serve_connection(TokioIo::new(stream), service));
            tokio::select! {
                result = conn.as_mut() => {
                    if let Err(e) = result {
                        tracing::debug!(peer = %peer, error = %e, "mgmt tcp connection ended");
                    }
                }
                // Sender dropped: stop accepting and finish in-flight
                // requests instead of leaving the socket open.
                _ = async { let _ = shutdown.changed().await; } => {
                    conn.as_mut().graceful_shutdown();
                    let _ = conn.await;
                }
            }
        });
    }
}
