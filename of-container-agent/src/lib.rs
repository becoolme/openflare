//! `of-container-agent` — workerd-container Docker API agent.
//!
//! M1.2 intentionally implements only the transport-compatibility skeleton:
//! every accepted byte is proxied unchanged between a workerd-facing unix
//! socket and the configured Docker unix socket. The proxy deliberately does
//! not parse HTTP yet; that keeps the M0/M1 compatibility proof honest because
//! there is no policy or protocol emulation layer that could accidentally hide
//! a wire incompatibility. Policy injection (M1.3+) belongs in a typed HTTP
//! interception layer in front of the same connection pipeline.
//!
//! Security posture of this skeleton:
//!
//! - the workerd-facing socket is created `0600` from birth through
//!   `of-securefs::bind_unix_private`;
//! - stale socket takeover only removes filesystem sockets, never regular
//!   files, directories, or symlinks;
//! - concurrent connections are bounded and upstream connects have a bounded
//!   timeout;
//! - shutdown stops accept first, then gives active streams a bounded grace
//!   period before aborting them.
//!
//! This is not yet a multi-tenant authorization boundary. Until M2 identity
//! injection exists, the socket must be reachable only by the intended
//! workerd peer (private directory, same-uid local deployment, or equivalent
//! platform isolation).

use std::future::Future;
use std::io;
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use thiserror::Error;
use tokio::io::copy_bidirectional;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;

const ACCEPT_BACKOFF_MIN_MS: u64 = 10;
const ACCEPT_BACKOFF_MAX_MS: u64 = 100;

mod control_api;
mod control_auth;
mod docker_control;
mod firewall;
mod lease;
mod policy;
mod policy_transport;
mod reaper;
pub mod standalone;
pub mod supervisor;

pub use control_auth::{
    encode_activity_claim, sign_activity_claim, ActivityIdentity, ControlAuthConfig,
    MAX_CLAIM_FUTURE_MS,
};
pub use docker_control::DockerControl;
pub use firewall::{network_interface_name, HostFirewall};
pub use lease::{
    build_lease_watcher, LeaseStoreArgs, LeaseStoreConfig, LeaseWatchConfig, S3LeaseConfig,
};
pub use policy::{ContainerInstanceQuota, ImageResourceCeiling, PolicyConfig, PolicyError};
pub use reaper::{ActivityTracker, OwnershipTracker, ReaperConfig, ReaperControlConfig};

/// Runtime configuration for the transparent proxy.
#[derive(Clone, Debug)]
pub struct AgentConfig {
    /// Unix socket workerd connects to (`containerEngine.localDocker.socketPath`).
    pub listen_path: PathBuf,
    /// Unix socket of the real Docker-compatible daemon.
    pub upstream_path: PathBuf,
    /// Maximum simultaneously proxied connections. Docker `wait` and exec are
    /// long-lived, so unbounded acceptance would let one tenant exhaust the agent.
    pub max_connections: usize,
    /// Bound for connecting to the upstream unix socket.
    pub upstream_connect_timeout: Duration,
    /// Grace period for active streams after the listener shuts down.
    pub shutdown_timeout: Duration,
    /// Filesystem mode of the workerd-facing socket. Defaults to `0600`.
    pub socket_mode: u32,
    /// Optional per-tenant socket owner `(uid, gid)` under uid isolation.
    /// The agent must have the privilege to chown; failure aborts startup
    /// rather than exposing a socket the tenant cannot reach.
    pub socket_owner: Option<(u32, u32)>,
    /// Optional M1.3 create-policy enforcement. `None` preserves the M1.2
    /// transparent byte-for-byte proxy behavior.
    pub policy: Option<PolicyConfig>,
    /// Optional M1.4 inactivity reaper and shim control API.
    pub reaper: Option<ReaperConfig>,
}

impl AgentConfig {
    pub fn new(listen_path: PathBuf, upstream_path: PathBuf) -> Self {
        Self {
            listen_path,
            upstream_path,
            max_connections: 256,
            upstream_connect_timeout: Duration::from_secs(2),
            shutdown_timeout: Duration::from_secs(5),
            socket_mode: 0o600,
            socket_owner: None,
            policy: None,
            reaper: None,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if !self.listen_path.is_absolute() {
            return Err(AgentError::InvalidConfig(
                "listen path must be absolute".to_string(),
            ));
        }
        if !self.upstream_path.is_absolute() {
            return Err(AgentError::InvalidConfig(
                "upstream path must be absolute".to_string(),
            ));
        }
        if self.listen_path == self.upstream_path {
            return Err(AgentError::InvalidConfig(
                "listen and upstream paths must differ".to_string(),
            ));
        }
        if self.max_connections == 0 {
            return Err(AgentError::InvalidConfig(
                "max connections must be greater than zero".to_string(),
            ));
        }
        if self.upstream_connect_timeout.is_zero() {
            return Err(AgentError::InvalidConfig(
                "upstream connect timeout must be greater than zero".to_string(),
            ));
        }
        if self.shutdown_timeout.is_zero() {
            return Err(AgentError::InvalidConfig(
                "shutdown timeout must be greater than zero".to_string(),
            ));
        }
        if self.socket_mode & !0o777 != 0 {
            return Err(AgentError::InvalidConfig(
                "socket mode must be an octal permission bits value".to_string(),
            ));
        }
        if let Some(policy) = &self.policy {
            policy.validate().map_err(|error| {
                AgentError::InvalidConfig(format!("invalid policy: {}", error.reason))
            })?;
        }
        if let Some(reaper) = &self.reaper {
            reaper.validate().map_err(AgentError::InvalidConfig)?;
            if let Some(control) = &reaper.control {
                if control.listen_path == self.listen_path
                    || control.listen_path == self.upstream_path
                {
                    return Err(AgentError::InvalidConfig(
                        "reaper control socket path must differ from listen and upstream paths"
                            .to_string(),
                    ));
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Error)]
pub enum AgentError {
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

pub type Result<T> = std::result::Result<T, AgentError>;

struct BroadcastShutdownOnDrop(watch::Sender<bool>);

impl Drop for BroadcastShutdownOnDrop {
    fn drop(&mut self) {
        let _ = self.0.send(true);
    }
}

struct SocketCleanupOnDrop(PathBuf);

impl Drop for SocketCleanupOnDrop {
    fn drop(&mut self) {
        // The parent directory is owner-writable only, so the path cannot be
        // replaced by another local principal while the listener is live.
        // Remove only filesystem sockets; anything else is left for the
        // startup safety check to refuse.
        if std::fs::symlink_metadata(&self.0)
            .map(|meta| meta.file_type().is_socket())
            .unwrap_or(false)
        {
            let _ = std::fs::remove_file(&self.0);
        }
    }
}

/// Serve until `shutdown` resolves. The future is intentionally injected so
/// integration tests can stop the listener without sending process signals.
pub async fn serve<F>(config: AgentConfig, shutdown: F) -> Result<()>
where
    F: Future<Output = ()> + Send,
{
    config.validate()?;
    of_securefs::remove_stale_socket(&config.listen_path)?;
    let std_listener = of_securefs::bind_unix_private(&config.listen_path, config.socket_mode)?;
    let mut socket_cleanups = vec![SocketCleanupOnDrop(config.listen_path.clone())];
    if let Some((uid, gid)) = config.socket_owner {
        let cpath = std::ffi::CString::new(config.listen_path.as_os_str().as_encoded_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "socket path contains NUL"))?;
        // SAFETY: path is a valid NUL-terminated CString; uid/gid are plain
        // integers and the result is checked before exposing the listener.
        if unsafe { libc::chown(cpath.as_ptr(), uid, gid) } != 0 {
            let error = io::Error::last_os_error();
            let _ = std::fs::remove_file(&config.listen_path);
            return Err(error.into());
        }
    }
    std_listener.set_nonblocking(true)?;
    let listener = UnixListener::from_std(std_listener)?;

    tracing::info!(
        listen = %config.listen_path.display(),
        upstream = %config.upstream_path.display(),
        max_connections = config.max_connections,
        "container agent listening"
    );

    let semaphore = Arc::new(Semaphore::new(config.max_connections));
    let mut accept_failures = 0u32;
    let mut tasks = JoinSet::new();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let _shutdown_broadcast = BroadcastShutdownOnDrop(shutdown_tx);

    let ownership = OwnershipTracker::default();
    if let Some(reaper_config) = config.reaper.clone() {
        let activity = ActivityTracker::default();
        let docker = DockerControl::new(
            config.upstream_path.clone(),
            config.upstream_connect_timeout,
        );
        let mut reaper = reaper::Reaper::new(docker, reaper_config.clone(), activity.clone())
            .with_ownership(ownership.clone());
        if let Some(lease_config) = &reaper_config.lease_watch {
            reaper = reaper.with_lease_watcher(build_lease_watcher(lease_config)?);
        }
        tasks.spawn(reaper::run_reaper(reaper, shutdown_rx.clone()));
        if let Some(control) = reaper_config.control.clone() {
            of_securefs::remove_stale_socket(&control.listen_path)?;
            let control_std = of_securefs::bind_unix_private(&control.listen_path, 0o600)?;
            socket_cleanups.push(SocketCleanupOnDrop(control.listen_path.clone()));
            control_std.set_nonblocking(true)?;
            let control_listener = UnixListener::from_std(control_std)?;
            tasks.spawn(control_api::serve_control(
                control_listener,
                activity,
                control.max_body_bytes,
                control.auth,
                reaper_config.session_id.clone(),
                shutdown_rx.clone(),
            ));
            tracing::info!(
                control = %control.listen_path.display(),
                session = %reaper_config.session_id,
                "container activity reaper enabled"
            );
        } else {
            tracing::info!(
                session = %reaper_config.session_id,
                "container lease reaper enabled without activity control plane"
            );
        }
    }

    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                tracing::info!("container agent shutdown requested");
                break;
            }
            accept_result = listener.accept() => {
                match accept_result {
                    Ok((client, _address)) => {
                        accept_failures = 0;
                        let permit = match semaphore.clone().try_acquire_owned() {
                            Ok(permit) => permit,
                            Err(_) => {
                                // Drop the accepted connection immediately. This is deliberate
                                // fail-closed backpressure: a caller may retry, but the agent does
                                // not queue unbounded long-lived sockets behind the semaphore.
                                drop(client);
                                tracing::warn!(
                                    max_connections = config.max_connections,
                                    "connection rejected: agent connection limit reached"
                                );
                                continue;
                            }
                        };
                        let upstream = config.upstream_path.clone();
                        let timeout = config.upstream_connect_timeout;
                        let policy = config.policy.clone();
                        let ownership = ownership.clone();
                        tasks.spawn(async move {
                            handle_connection(client, upstream, timeout, permit, policy, ownership)
                                .await;
                        });
                    }
                    Err(error) if is_transient_accept_error(&error) => {
                        accept_failures = accept_failures.saturating_add(1);
                        let backoff_ms = accept_backoff_ms(accept_failures);
                        tracing::warn!(
                            error = %error,
                            backoff_ms,
                            "transient accept failure; retrying listener accept"
                        );
                        tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                    }
                    Err(error) => {
                        tracing::error!(error = %error, "unrecoverable accept failure");
                        return Err(error.into());
                    }
                }
            }
            join_result = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(Err(error)) = join_result {
                    tracing::warn!(error = %error, "connection task join failed");
                }
            }
        }
    }

    // Notify long-lived control/reaper tasks before waiting on the JoinSet.
    // Keeping the guard alive until the end of the function would deadlock:
    // those tasks wait for this broadcast while serve waits for those tasks.
    drop(_shutdown_broadcast);
    drop(listener);
    let wait_for_tasks = async {
        while let Some(result) = tasks.join_next().await {
            if let Err(error) = result {
                tracing::warn!(error = %error, "connection task join failed during shutdown");
            }
        }
    };
    if tokio::time::timeout(config.shutdown_timeout, wait_for_tasks)
        .await
        .is_err()
    {
        tracing::warn!(
            timeout_ms = config.shutdown_timeout.as_millis(),
            "shutdown grace expired; aborting active proxied connections"
        );
        tasks.abort_all();
        while let Some(result) = tasks.join_next().await {
            if let Err(error) = result {
                if !error.is_cancelled() {
                    tracing::warn!(error = %error, "connection task abort failed");
                }
            }
        }
    }

    tracing::info!("container agent stopped");
    Ok(())
}

/// Serve until SIGINT or SIGTERM.
pub async fn run(config: AgentConfig) -> Result<()> {
    serve(config, shutdown_signal()).await
}

async fn shutdown_signal() {
    let mut terminate =
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(signal) => signal,
            Err(error) => {
                tracing::error!(error = %error, "failed to install SIGTERM handler");
                return;
            }
        };
    tokio::select! {
        result = tokio::signal::ctrl_c() => {
            if let Err(error) = result {
                tracing::error!(error = %error, "failed while waiting for SIGINT");
            }
        }
        _ = terminate.recv() => {}
    }
}

async fn handle_connection(
    client: UnixStream,
    upstream_path: PathBuf,
    connect_timeout: Duration,
    _permit: OwnedSemaphorePermit,
    policy: Option<PolicyConfig>,
    ownership: OwnershipTracker,
) {
    match proxy_connection_with_policy_and_ownership(
        client,
        &upstream_path,
        connect_timeout,
        policy.as_ref(),
        ownership,
    )
    .await
    {
        Ok((client_to_upstream, upstream_to_client)) => {
            tracing::debug!(
                client_to_upstream_bytes = client_to_upstream,
                upstream_to_client_bytes = upstream_to_client,
                "proxied connection closed"
            );
        }
        Err(error) if is_expected_disconnect(&error) => {
            tracing::debug!(error = %error, "proxied connection closed by peer");
        }
        Err(error) => {
            tracing::warn!(error = %error, "proxied connection failed");
        }
    }
}

/// Proxy one already accepted client stream to the upstream Docker socket.
///
/// The byte counts are `(client_to_upstream, upstream_to_client)`. This helper
/// is public so tests and the future policy pipeline can exercise the stream
/// semantics independently from listener lifecycle code.
pub async fn proxy_connection(
    client: UnixStream,
    upstream_path: &Path,
    connect_timeout: Duration,
) -> io::Result<(u64, u64)> {
    proxy_connection_with_policy(client, upstream_path, connect_timeout, None).await
}

/// Proxy one connection, optionally enforcing the M1.3 container-create policy.
pub async fn proxy_connection_with_policy(
    client: UnixStream,
    upstream_path: &Path,
    connect_timeout: Duration,
    policy: Option<&PolicyConfig>,
) -> io::Result<(u64, u64)> {
    proxy_connection_with_policy_and_ownership(
        client,
        upstream_path,
        connect_timeout,
        policy,
        OwnershipTracker::default(),
    )
    .await
}

/// Proxy one connection and report exact workerd monitor ownership while the
/// connection is live. This helper is internal because the tracker is part of
/// the agent/reaper trust boundary, not a general-purpose observer API.
async fn proxy_connection_with_policy_and_ownership(
    mut client: UnixStream,
    upstream_path: &Path,
    connect_timeout: Duration,
    policy: Option<&PolicyConfig>,
    ownership: OwnershipTracker,
) -> io::Result<(u64, u64)> {
    let connect = UnixStream::connect(upstream_path);
    let mut upstream = match tokio::time::timeout(connect_timeout, connect).await {
        Ok(result) => result?,
        Err(_) => {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "timed out connecting to upstream Docker socket",
            ));
        }
    };
    if let Some(policy) = policy {
        policy_transport::proxy_with_policy(
            client,
            upstream,
            policy,
            &ownership,
            upstream_path.to_path_buf(),
            connect_timeout,
        )
        .await
    } else {
        copy_bidirectional(&mut client, &mut upstream).await
    }
}

fn accept_backoff_ms(failures: u32) -> u64 {
    let shift = failures.saturating_sub(1).min(4);
    (ACCEPT_BACKOFF_MIN_MS << shift).min(ACCEPT_BACKOFF_MAX_MS)
}

fn is_transient_accept_error(error: &io::Error) -> bool {
    if matches!(
        error.kind(),
        io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::OutOfMemory
    ) {
        return true;
    }
    if matches!(
        error.raw_os_error(),
        Some(code) if matches!(code, libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
    ) {
        return true;
    }
    #[cfg(target_os = "linux")]
    if error.raw_os_error() == Some(libc::EPROTO) {
        return true;
    }
    false
}

fn is_expected_disconnect(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::NotConnected
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transient_accept_errors_cover_connection_and_fd_pressure() {
        for code in [
            libc::ECONNABORTED,
            libc::EMFILE,
            libc::ENFILE,
            libc::ENOBUFS,
        ] {
            assert!(
                is_transient_accept_error(&io::Error::from_raw_os_error(code)),
                "os error {code}"
            );
        }
        assert!(is_transient_accept_error(&io::Error::new(
            io::ErrorKind::ConnectionReset,
            "reset before accept"
        )));
        #[cfg(target_os = "linux")]
        assert!(is_transient_accept_error(&io::Error::from_raw_os_error(
            libc::EPROTO
        )));
        assert!(!is_transient_accept_error(&io::Error::from_raw_os_error(
            libc::EBADF
        )));
    }

    #[test]
    fn accept_backoff_is_capped() {
        assert_eq!(accept_backoff_ms(1), 10);
        assert_eq!(accept_backoff_ms(2), 20);
        assert_eq!(accept_backoff_ms(4), 80);
        assert_eq!(accept_backoff_ms(5), 100);
        assert_eq!(accept_backoff_ms(u32::MAX), 100);
    }
}
