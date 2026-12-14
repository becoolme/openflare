//! Per-tenant unix-socket hardening and serving.
//!
//! - The listener directory must be a real directory owned by the
//!   current euid with mode `0700` (`0711` under per-tenant uid
//!   isolation — traverse, never list) — anything else refuses to
//!   bind (fail closed: a loose directory would let another local
//!   principal drop a same-named socket and impersonate the tenant
//!   listener).
//! - A pre-existing path must be a socket (stale leftovers are removed);
//!   a regular file or directory at the path is a hard error.
//! - The bound socket is chmod'd `0600` (`0666` under isolation —
//!   authorization then comes from the SO_PEERCRED gate).
//! - Serving uses `axum::serve` over `tokio::net::UnixListener` with
//!   caller-supplied graceful shutdown.

use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tokio::net::UnixListener;

/// Compute the socket path for `tenant_id` under `dir`. Delegates to the
/// shared `of-securefs` helper — the same segment-encoded layout of-host
/// uses to derive the per-tenant `binding-backend` address.
pub fn socket_path(dir: &Path, tenant_id: &str) -> PathBuf {
    of_securefs::socket_path(dir, tenant_id)
}

/// Validate that `dir` is a directory owned by us with mode `0700`.
/// Delegates to `of_securefs::validate_secure_dir` (extracted shared
/// check, no copy-paste).
pub fn validate_listener_dir(dir: &Path) -> io::Result<()> {
    of_securefs::validate_secure_dir(dir)
}

/// Bind a per-tenant unix listener under `dir` — T25/L6: the dir is
/// created when absent (0700, owned by us); an existing one must pass
/// the same secure-dir validation. Stale sockets at the target path
/// are removed; a non-socket file there is a hard error.
pub fn bind_listener(dir: &Path, tenant_id: &str) -> io::Result<UnixListener> {
    bind_listener_inner(dir, tenant_id, false)
}

fn bind_listener_inner(dir: &Path, tenant_id: &str, traversable: bool) -> io::Result<UnixListener> {
    of_securefs::ensure_socket_dir(dir, traversable)?;
    let path = socket_path(dir, tenant_id);
    // T34e: fail closed BEFORE bind — a bare ENAMETOOLONG surfaces as
    // "tenant listener bind failed" with zero hint of the cause.
    of_securefs::check_socket_path_len(&path)?;
    of_securefs::remove_stale_socket(&path)?;
    // F1: from birth (staged bind + rename). `0600` owner-only in the
    // shared-uid model; `0666` when the dir is traversable — under
    // per-tenant uid isolation the connecting workerd is a different
    // uid by design, and the peer gate (PeerGuardListener, kernel
    // SO_PEERCRED) carries the authorization DAC can't express.
    let mode = if traversable { 0o666 } else { 0o600 };
    let std_listener = of_securefs::bind_unix_private(&path, mode)?;
    std_listener.set_nonblocking(true)?;
    UnixListener::from_std(std_listener)
}

/// Peer-uid gate on a per-tenant unix listener — SO_PEERCRED on every
/// accepted stream must equal `expected_uid`. Tenant identity for the
/// listener is the socket NAME; the kernel-reported peer uid is what
/// proves the connecting workerd IS that tenant under per-tenant uid
/// isolation (T13/M2). A cross-tenant connect is dropped before a
/// single byte is read — closing the A→B dial path that socket-file
/// DAC cannot cover once `listenerDir` is traversable (0711) and
/// sockets are connectable by other uids (0666).
///
/// In the shared-uid model (`expected_uid` = our own euid) the gate
/// only blocks DIFFERENT-uid processes — useful against non-runtime
/// tenants on the host. It does NOT separate co-uid tenants: when
/// workerd for tenant A and tenant B run under the same uid (the k8s
/// pod model today), a connect from A's workerd to B's socket carries
/// the expected peer uid and is indistinguishable at this layer.
/// There the cross-tenant boundary is rendered-address scoping plus
/// the workerd sandbox, NOT this gate — see
/// `doc/platform/workers-runtime-deploy.md` known-limits.
pub struct PeerGuardListener {
    inner: UnixListener,
    expected_uid: u32,
}

/// Retry state for listener accept failures. `accept` cannot return an
/// error under the axum listener contract, so permanent fd exhaustion or
/// a dead listener must not turn into a fixed-interval log/CPU spin.
/// The first failure is reported immediately; later reports are at most
/// once per second and carry the consecutive-failure count. After a
/// sustained failure period the summary is escalated to error level.
struct AcceptBackoff {
    delay: Duration,
    failures: u64,
    first_failure: Option<Instant>,
    last_log: Option<Instant>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AcceptLogLevel {
    Warn,
    Error,
}

struct AcceptFailureAction {
    sleep: Duration,
    log: Option<AcceptLogLevel>,
    failures: u64,
}

impl AcceptBackoff {
    const INITIAL_DELAY: Duration = Duration::from_millis(10);
    const MAX_DELAY: Duration = Duration::from_secs(1);
    const LOG_INTERVAL: Duration = Duration::from_secs(1);
    const ESCALATE_AFTER: Duration = Duration::from_secs(30);

    fn new() -> Self {
        Self {
            delay: Self::INITIAL_DELAY,
            failures: 0,
            first_failure: None,
            last_log: None,
        }
    }

    fn failure(&mut self, now: Instant) -> AcceptFailureAction {
        self.failures = self.failures.saturating_add(1);
        let first = *self.first_failure.get_or_insert(now);
        let due = self.failures == 1
            || self
                .last_log
                .map_or(false, |last| now.duration_since(last) >= Self::LOG_INTERVAL);
        let log = if due {
            self.last_log = Some(now);
            Some(if now.duration_since(first) >= Self::ESCALATE_AFTER {
                AcceptLogLevel::Error
            } else {
                AcceptLogLevel::Warn
            })
        } else {
            None
        };
        let sleep = self.delay;
        self.delay = (self.delay * 2).min(Self::MAX_DELAY);
        AcceptFailureAction {
            sleep,
            log,
            failures: self.failures,
        }
    }
}

impl axum::serve::Listener for PeerGuardListener {
    type Io = tokio::net::UnixStream;
    type Addr = tokio::net::unix::SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        let mut backoff = AcceptBackoff::new();
        loop {
            match self.inner.accept().await {
                Ok((stream, addr)) => match stream.peer_cred() {
                    Ok(cred) if cred.uid() == self.expected_uid => {
                        return (stream, addr);
                    }
                    Ok(cred) => {
                        tracing::warn!(
                            peer_uid = cred.uid(),
                            expected_uid = self.expected_uid,
                            "of-provider: dropped cross-tenant binding-backend peer"
                        );
                    }
                    Err(error) => {
                        tracing::warn!(
                            error = %error,
                            "of-provider: peer_cred failed — dropped peer"
                        );
                    }
                },
                Err(error) => {
                    // Accept failures can be permanent (fd exhaustion or
                    // a dead listener). Retry with bounded exponential
                    // backoff and rate-limit the reports; a Listener's
                    // accept is not allowed to fail, per the axum contract.
                    let action = backoff.failure(Instant::now());
                    match action.log {
                        Some(AcceptLogLevel::Warn) => tracing::warn!(
                            error = %error,
                            consecutive_failures = action.failures,
                            "of-provider: accept failed — retrying"
                        ),
                        Some(AcceptLogLevel::Error) => tracing::error!(
                            error = %error,
                            consecutive_failures = action.failures,
                            "of-provider: accept still failing — retrying"
                        ),
                        None => {}
                    }
                    tokio::time::sleep(action.sleep).await;
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

/// Bind a peer-guarded per-tenant listener.
///
/// `expected_uid = Some(uid)` — isolation mode (T13/M2): the dir is
/// `0711` (traverse, never list), the socket `0666`, and accepted
/// peers must carry exactly `uid` — pass the tenant's uid from the
/// host's registry (`listeners::TenantUids`) so the gate expects the
/// SAME uid the host setuids the tenant to.
/// `None` — shared-uid model: `0700` dir + `0600` socket, peers must
/// equal our own euid (pod-uid deployments).
pub fn bind_listener_guarded(
    dir: &Path,
    tenant_id: &str,
    expected_uid: Option<u32>,
) -> io::Result<PeerGuardListener> {
    let isolated = expected_uid.is_some();
    let listener = bind_listener_inner(dir, tenant_id, isolated)?;
    Ok(PeerGuardListener {
        inner: listener,
        // SAFETY: geteuid(2) has no preconditions and cannot fail.
        expected_uid: expected_uid.unwrap_or_else(|| unsafe { libc::geteuid() }),
    })
}

/// Serve `router` on `listener` until `shutdown` resolves, then drain
/// in-flight requests. Returns when the listener has fully drained.
/// Generic over [`axum::serve::Listener`] so the same drain path is
/// exercised over `TcpListener` in tests (unix `bind()` is unavailable
/// there) and `UnixListener` in production.
pub async fn serve<L>(
    listener: L,
    router: axum::Router,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> io::Result<()>
where
    L: axum::serve::Listener,
    L::Addr: std::fmt::Debug + Send + 'static,
    axum::routing::IntoMakeService<axum::Router>: Send + 'static,
    for<'a> axum::routing::IntoMakeService<axum::Router>: tower::Service<
        axum::serve::IncomingStream<'a, L>,
        Error = std::convert::Infallible,
        Response = axum::Router,
    >,
    for<'a> <axum::routing::IntoMakeService<axum::Router> as tower::Service<
        axum::serve::IncomingStream<'a, L>,
    >>::Future: Send,
{
    axum::serve(listener, router.into_make_service())
        .with_graceful_shutdown(shutdown)
        .await
}

#[cfg(test)]
mod tests {
    use super::{AcceptBackoff, AcceptLogLevel};
    use std::time::{Duration, Instant};

    #[test]
    fn accept_backoff_doubles_caps_and_rate_limits_reports() {
        let start = Instant::now();
        let mut backoff = AcceptBackoff::new();

        let first = backoff.failure(start);
        assert_eq!(first.sleep, Duration::from_millis(10));
        assert_eq!(first.log, Some(AcceptLogLevel::Warn));

        let second = backoff.failure(start + Duration::from_millis(20));
        assert_eq!(second.sleep, Duration::from_millis(20));
        assert_eq!(second.log, None, "reports are rate limited");

        let mut action = backoff.failure(start + Duration::from_millis(1100));
        assert_eq!(action.log, Some(AcceptLogLevel::Warn));
        for _ in 0..20 {
            action = backoff.failure(start + Duration::from_secs(2));
        }
        assert_eq!(action.sleep, Duration::from_secs(1), "backoff is capped");
    }

    #[test]
    fn accept_backoff_escalates_only_after_sustained_failure() {
        let start = Instant::now();
        let mut backoff = AcceptBackoff::new();
        assert_eq!(backoff.failure(start).log, Some(AcceptLogLevel::Warn));
        assert_eq!(
            backoff.failure(start + Duration::from_secs(31)).log,
            Some(AcceptLogLevel::Error)
        );
    }

    /// T34e: a too-long socket path fails closed BEFORE bind —
    /// never a bare ENAMETOOLONG. Tenant ids no longer reach the path
    /// unbounded (overlong segments hash to fixed-width file names), so
    /// the overlong case is the dir side: a deep listener root.
    #[test]
    fn bind_listener_rejects_overlong_socket_path() {
        let dir = std::env::temp_dir().join(format!(
            "of-usock-{}-{}",
            std::process::id(),
            "d".repeat(120)
        ));
        let tenant = "t".repeat(200);
        let err = super::bind_listener(&dir, &tenant).unwrap_err();
        assert!(
            err.to_string().contains("bytes") || err.to_string().contains("socket"),
            "{err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The whole point of the bounded encoding: a tenant id far beyond
    /// the old unbounded percent-encoding budget now binds fine because
    /// its socket file name is a fixed-width hash.
    #[tokio::test]
    async fn bind_listener_accepts_overlong_tenant_id() {
        if !unix_enabled() {
            return;
        }
        // Keep the parent short so this exercises tenant-name hashing.
        // The directory-length limit has its own rejection test above.
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let tenant = "t".repeat(200);
        let listener = super::bind_listener(&dir.path().join("sockets"), &tenant)
            .unwrap_or_else(|e| panic!("200-char tenant must bind under hashed names: {e}"));
        drop(listener);
    }

    /// unix `bind()` is denied in the dev sandbox — same gate as the
    /// crate's other unix tests (`OF_HOST_UNIX_TESTS=1` outside).
    fn unix_enabled() -> bool {
        if std::env::var("OF_HOST_UNIX_TESTS").ok().as_deref() == Some("1") {
            true
        } else {
            eprintln!("SKIP: unix bind unavailable — set OF_HOST_UNIX_TESTS=1");
            false
        }
    }

    /// Panic-safe cleanup for unix-bind test dirs — a failed assert
    /// must not leave socket files/dirs behind in temp.
    struct RmDirOnDrop(std::path::PathBuf);
    impl RmDirOnDrop {
        fn new(tag: &str) -> Self {
            Self(std::env::temp_dir().join(format!("of-{tag}-{}", std::process::id())))
        }
    }
    impl Drop for RmDirOnDrop {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// H5-r1: socket/dir modes track the deployment's isolation
    /// contract — shared-uid stays 0700/0600; isolation mode needs
    /// the traversable 0711 dir + connectable 0666 socket (peer-uid
    /// gate carries the auth DAC can't express across uids).
    #[tokio::test]
    #[ignore = "requires OF_HOST_UNIX_TESTS=1 and unix bind() allowed"]
    async fn bind_modes_track_isolation() {
        if !unix_enabled() {
            return;
        }
        use std::os::unix::fs::PermissionsExt;
        // Exclusive-per-test dir under a drop guard — panics still
        // clean up (bind_listener_guarded calls tokio's
        // `UnixListener::from_std`, hence `#[tokio::test]`).
        let base = RmDirOnDrop::new("iso");
        let shared = base.0.join("shared");
        let iso = base.0.join("iso");

        let _l1 = super::bind_listener_guarded(&shared, "t1", None).unwrap();
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&shared), 0o700, "shared-uid dir stays 0700");
        assert_eq!(
            mode(&of_securefs::socket_path(&shared, "t1")),
            0o600,
            "shared-uid socket stays 0600"
        );

        let _l2 = super::bind_listener_guarded(&iso, "t1", Some(4242)).unwrap();
        assert_eq!(mode(&iso), 0o711, "isolated dir traverses, never lists");
        assert_eq!(
            mode(&of_securefs::socket_path(&iso, "t1")),
            0o666,
            "isolated socket connectable — peer uid gates"
        );
    }

    /// H5-r1: the peer gate drops a connection whose SO_PEERCRED uid
    /// differs from the listener's expected tenant uid — before a
    /// single byte is read. Same-euid peers pass. (A real
    /// different-uid connect can't be simulated without root/user
    /// namespaces — the wrong-uid drop is proven by expecting a uid
    /// that can never match our own process's credentials.)
    #[tokio::test]
    #[ignore = "requires OF_HOST_UNIX_TESTS=1 and unix bind() allowed"]
    async fn peer_guard_accepts_own_uid_and_drops_others() {
        if !unix_enabled() {
            return;
        }
        use axum::serve::Listener as _;
        use std::os::unix::fs::PermissionsExt;
        use tokio::io::AsyncReadExt;
        use tokio::net::UnixStream;

        let guard = RmDirOnDrop::new("pg");
        let dir = guard.0.clone();
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let euid = unsafe { libc::geteuid() };
        let path = of_securefs::socket_path(&dir, "t1");

        // 1) Expected uid == our euid → the connection is accepted.
        let mut guard = super::bind_listener_guarded(&dir, "t1", Some(euid)).unwrap();
        let conn = UnixStream::connect(&path).await.unwrap();
        let _accepted = tokio::time::timeout(std::time::Duration::from_secs(2), guard.accept())
            .await
            .expect("own-uid peer must be accepted");
        drop(conn);

        // 2) Expected uid == euid+1 (never matches any peer this
        //    process can produce) → the connection is dropped at
        //    accept: the client's socket sees EOF.
        let mut guard = super::bind_listener_guarded(&dir.join("x"), "t1", Some(euid + 1)).unwrap();
        let path2 = of_securefs::socket_path(&dir.join("x"), "t1");
        let mut conn = UnixStream::connect(&path2).await.unwrap();
        let accept = tokio::spawn(async move { guard.accept().await });
        let mut buf = [0u8; 4];
        let n = tokio::time::timeout(std::time::Duration::from_secs(2), conn.read(&mut buf))
            .await
            .expect("wrong-uid peer must be closed, not hang")
            .expect("wrong-uid read");
        assert_eq!(n, 0, "wrong-uid peer must see EOF");
        drop(accept);
    }
}
