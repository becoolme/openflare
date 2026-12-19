//! MIG-15: Hyperdrive-compatible pg-wire proxy.
//!
//! The egress facade's internal-TCP provider dials this loopback
//! listener for synthetic `*.hyperdrive.of.internal` targets. Each
//! session starts with an identity preamble `OF-PG1 <binding-label>`
//! written by the facade BEFORE any tenant byte — the label is pinned
//! here, so tenant input can never forge another binding.
//!
//! Protocol: `SSLRequest` answers `N` then loops for the real startup;
//! `GSSENC`, `CancelRequest`, `replication` params and non-3.x startup
//! variants are typed rejections. Client `user`/`database` are ignored
//! — upstream identity comes from the credential-file `tcp` payload
//! (provider-held, rotated via render-inputs). After upstream
//! ReadyForQuery the session is a transparent bidirectional relay
//! bounded by idle/session timeouts and byte accounting. Sessions whose
//! binding vanishes from desired state are aborted by the sweeper
//! within one sweep interval.
//!
//! MIG-15 r3: with `[hyperdrive.pool]` configured, backend connections
//! come from a per-process session pool ([`crate::pgpool`]) keyed by
//! `(tenant, endpoint, user, database)`; without it every session owns a
//! fresh connection. A session is only returned to the pool when the
//! relay stopped on a clean ReadyForQuery boundary.
//!
//! #652: admission is also capped per tenant — across all of the
//! tenant's bindings — for proxy sessions (`maxSessionsPerTenant`,
//! default half of `maxSessions`) and, in the pool, for live backend
//! sockets (`maxConnectionsPerTenant`, default half of
//! `maxConnections`). One tenant therefore cannot exhaust the global
//! session semaphore or the shared backend pool.
//!
//! Binding grants are enforced on this path (issue #553): the route
//! carries the signed binding's `permissions` and the session's
//! effective grant intersects them with the credential's `readOnly`
//! flag. A binding without the read permission gets no TCP session
//! at all — a pg-wire session cannot be kept from reading (driver
//! startup probes, `RETURNING`, subqueries), so write-only is denied
//! typed instead of silently downgraded. A read-only effective grant
//! pins the backend with `default_transaction_read_only = on` before
//! the client is admitted — verified through the backend's own
//! `ParameterStatus` report, failing closed — and every client
//! message then passes the fail-closed gate in [`crate::pgreadonly`]:
//! only allowlisted statements reach the backend as written, anything
//! else is answered with a PostgreSQL error, and the session ends
//! (backend discarded) only when the backend state can no longer be
//! known. Writes the gate lets through (a data-modifying CTE) are
//! rejected by PostgreSQL's read-only transaction.
//! The grant is part of the pool key, so a read-write backend socket
//! is never reused for a read-only session.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tracing::{info, warn};

use crate::config::{PgProxyConfig, PoolConfig};
use crate::desired_file::FileDesiredStore;
use crate::metrics::reg;
use crate::pgpool::{AcquireError, Checkin, ConnectionPool, PoolKey};
use crate::pgreadonly::{self, GateKill, ReadOnlyGate};
use crate::pgwire::{self, RelayState, WireError};

const SSL_REQUEST: u32 = 808_771_03;
const GSSENC_REQUEST: u32 = 808_771_04;
const CANCEL_REQUEST: u32 = 808_771_02;
const PROTO_V3: u32 = 196_608;
/// Startup frame cap — a tenant cannot grow work/memory via the packet.
const STARTUP_MAX: u32 = 16 * 1024;
const PREAMBLE_MAX: usize = 128;
const SWEEP_MS: u64 = 5_000;

/// Typed session denial reasons — metric label + wire code suffix.
/// Fixed enum set only: never tenant data.
#[derive(Clone, Copy, Debug)]
pub enum Deny {
    BadPreamble,
    UnknownBinding,
    CredentialUnavailable,
    SessionLimit,
    StartupInvalid,
    StartupUnsupported,
    UpstreamConnect,
    UpstreamAuth,
    /// The upstream's TLS posture does not match the credential's
    /// `sslmode` — handshake failure, verification failure, or the
    /// server refusing SSL under a mode that mandates it. Never a
    /// silent plaintext fallback.
    UpstreamTls,
    /// MIG-15 r2: tenant is in a migration read-only window —
    /// render-inputs withhold TCP creds + emit `tcp_blocked`; proxy
    /// denies typed, sweeper kills live sessions within one interval.
    MigrationReadOnly,
    /// MIG-15 r2: the whole accept→ReadyForQuery phase exceeded
    /// `connect_timeout_ms` — a stalled handshake can no longer pin a
    /// global/per-binding slot indefinitely.
    HandshakeTimeout,
    IdleTimeout,
    SessionDeadline,
    BindingRevoked,
    /// MIG-15 r3: `maxConnections` stayed saturated for the whole
    /// `acquireTimeoutMs` — the queue is bounded, never unbounded.
    PoolExhausted,
    /// The binding's signed grant carries no read permission (or no
    /// permission at all). A pg-wire session cannot be kept from
    /// reading, so it is denied rather than admitted read-write.
    PermissionDenied,
    /// Read-only session: the backend's read-only state could no
    /// longer be guaranteed (see [`crate::pgreadonly::GateKill`]). The
    /// session is terminated and its backend connection discarded.
    /// Ordinary rejected statements do not end the session.
    ReadOnlyViolation,
    /// Read-only session: a client message (or the client bytes held
    /// at once) exceeded [`crate::pgreadonly::READ_ONLY_BUFFER_MAX`].
    ReadOnlyMessageTooLarge,
    /// Read-only session: pinning `default_transaction_read_only`
    /// on the backend failed. Fail closed — never admit the client
    /// on an unpinned backend.
    ReadOnlySetup,
}

impl Deny {
    fn code(self) -> &'static str {
        match self {
            Self::BadPreamble => "PGPREAMBLE_INVALID",
            Self::UnknownBinding => "PG_BINDING_UNKNOWN",
            Self::CredentialUnavailable => "PG_CREDENTIAL_UNAVAILABLE",
            Self::SessionLimit => "PG_SESSION_LIMIT",
            Self::StartupInvalid => "PG_STARTUP_INVALID",
            Self::StartupUnsupported => "PG_STARTUP_UNSUPPORTED",
            Self::UpstreamConnect => "PG_UPSTREAM_CONNECT",
            Self::UpstreamAuth => "PG_UPSTREAM_AUTH",
            Self::UpstreamTls => "PG_UPSTREAM_TLS",
            Self::MigrationReadOnly => "PG_MIGRATION_READ_ONLY",
            Self::HandshakeTimeout => "PG_HANDSHAKE_TIMEOUT",
            Self::IdleTimeout => "PG_IDLE_TIMEOUT",
            Self::SessionDeadline => "PG_SESSION_DEADLINE",
            Self::BindingRevoked => "PG_BINDING_REVOKED",
            Self::PoolExhausted => "PG_CONNECTION_LIMIT",
            Self::PermissionDenied => "PG_PERMISSION_DENIED",
            Self::ReadOnlyViolation => "PG_READ_ONLY_VIOLATION",
            Self::ReadOnlySetup => "PG_READ_ONLY_UNAVAILABLE",
            Self::ReadOnlyMessageTooLarge => "PG_READ_ONLY_MESSAGE_TOO_LARGE",
        }
    }
}

/// The writability a session is admitted with, after intersecting
/// the signed binding grant with the credential payload. The
/// sweeper compares it against the binding's current grant, so a
/// mid-session tightening (write revoked, read revoked) kills the
/// live session within one sweep interval.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SessionGrant {
    read_only: bool,
}

/// Effective grant for a binding+credential pair, or `None` when the
/// binding carries no read permission. Without `read` there is no
/// session: every pg-wire driver reads during startup and most
/// writes (`RETURNING`, `INSERT ... SELECT`) read too, so a
/// "write-only" flag on this transport could only ever be a lie.
/// `read_only` is the intersection: either source may take writes
/// away, neither may grant them back.
fn effective_grant(read: bool, write: bool, credential_read_only: bool) -> Option<SessionGrant> {
    if !read {
        return None;
    }
    Some(SessionGrant {
        read_only: !write || credential_read_only,
    })
}

/// One binding's route: tenant + credential ref + the signed
/// binding permissions, carried into the session so admission,
/// backend pinning and the pool key all see the same grant.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Route {
    tenant: String,
    credential_ref: String,
    permissions: snapshot_protocol::compute_desired::BindingPermissions,
}

/// One live session for the revoker sweep: its kill channel plus
/// the grant it was admitted with. The channel is `Option` so the
/// sweeper can `take()` it out of the retained entry to fire it.
struct SessionEntry {
    kill_tx: Option<tokio::sync::oneshot::Sender<()>>,
    grant: SessionGrant,
}

/// One binding's live session set for the revoker sweep.
type SessionMap = Mutex<HashMap<String, HashMap<u64, SessionEntry>>>;

pub struct PgProxy {
    cfg: PgProxyConfig,
    /// `[hyperdrive.pool]` — `None` keeps the pre-r3 one-connection-per-
    /// session shape.
    pool: Option<Arc<ConnectionPool>>,
    creds: Arc<crate::pg::PgCredentialStore>,
    desired: Arc<FileDesiredStore>,
    sessions: SessionMap,
    per_binding: Mutex<HashMap<String, usize>>,
    /// Live sessions per tenant across all of its bindings (#652).
    per_tenant: Mutex<HashMap<String, usize>>,
    global: Arc<Semaphore>,
    next_id: AtomicU64,
    active: AtomicU64,
    #[cfg(test)]
    test_routes: Mutex<Option<HashMap<String, Route>>>,
    #[cfg(test)]
    allow_private_origin: bool,
}

impl PgProxy {
    pub fn new(
        cfg: PgProxyConfig,
        pool: Option<PoolConfig>,
        creds: Arc<crate::pg::PgCredentialStore>,
        desired: Arc<FileDesiredStore>,
    ) -> Arc<Self> {
        let io_timeout = Duration::from_millis(cfg.connect_timeout_ms);
        Arc::new(Self {
            global: Arc::new(Semaphore::new(cfg.max_sessions)),
            pool: pool.map(|p| ConnectionPool::new(p, io_timeout)),
            cfg,
            creds,
            desired,
            sessions: Mutex::new(HashMap::new()),
            per_binding: Mutex::new(HashMap::new()),
            per_tenant: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(1),
            active: AtomicU64::new(0),
            #[cfg(test)]
            test_routes: Mutex::new(None),
            #[cfg(test)]
            allow_private_origin: false,
        })
    }

    #[cfg(test)]
    fn new_unrestricted_for_test(
        cfg: PgProxyConfig,
        pool: Option<PoolConfig>,
        creds: Arc<crate::pg::PgCredentialStore>,
        desired: Arc<FileDesiredStore>,
    ) -> Arc<Self> {
        let io_timeout = Duration::from_millis(cfg.connect_timeout_ms);
        Arc::new(Self {
            global: Arc::new(Semaphore::new(cfg.max_sessions)),
            pool: pool.map(|p| ConnectionPool::new_unrestricted_for_test(p, io_timeout)),
            cfg,
            creds,
            desired,
            sessions: Mutex::new(HashMap::new()),
            per_binding: Mutex::new(HashMap::new()),
            per_tenant: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(1),
            active: AtomicU64::new(0),
            test_routes: Mutex::new(None),
            allow_private_origin: true,
        })
    }

    /// Pool handle (reaper / readiness), `None` when pooling is off.
    pub fn pool(&self) -> Option<&Arc<ConnectionPool>> {
        self.pool.as_ref()
    }

    fn push_active(&self) {
        let n = self.active.load(Ordering::Relaxed);
        reg().set("of_provider_pgproxy_sessions_active", &[], n as f64);
    }

    #[cfg(test)]
    fn set_routes(&self, routes: HashMap<String, Route>) {
        *self.test_routes.lock().unwrap_or_else(|e| e.into_inner()) = Some(routes);
    }

    /// Current effective grant for a route, credential included —
    /// `None` when the credential no longer resolves, is blocked,
    /// or the binding lost its read permission. The sweeper kills
    /// live sessions whose admitted grant differs.
    fn effective_grant_for_route(&self, route: &Route) -> Option<SessionGrant> {
        let cred = self.creds.lookup(&route.tenant, &route.credential_ref)?;
        if cred.tcp.is_none() || cred.tcp_blocked.is_some() {
            return None;
        }
        effective_grant(
            route.permissions.read,
            route.permissions.write,
            cred.read_only,
        )
    }

    /// binding-label -> route (tenant, credential ref, signed
    /// permissions) from the verified snapshot. Snapshot failure
    /// returns an empty map — fail closed.
    fn routes(&self) -> HashMap<String, Route> {
        #[cfg(test)]
        if let Some(r) = self
            .test_routes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            return r;
        }
        let mut out = HashMap::new();
        let mut duplicate_labels = HashSet::new();
        let Ok(desired) = self.desired.snapshot(chrono::Utc::now()) else {
            return out;
        };
        for t in &desired.tenants {
            for w in &t.workers {
                for b in &w.bindings {
                    if let snapshot_protocol::compute_desired::BindingDesired::Hyperdrive(h) = b {
                        let label = h.synthetic_host.split('.').next().unwrap_or_default();
                        if !label.is_empty() {
                            let route = Route {
                                tenant: t.tenant_id.clone(),
                                credential_ref: h.credential_ref.clone(),
                                permissions: h.permissions.clone(),
                            };
                            // Control mints one binding id (and so one
                            // label) per tenant database and binding
                            // name, so several workers can legitimately
                            // carry the same route. Only a label that
                            // maps to DIFFERENT routes is ambiguous.
                            match out.get(label) {
                                Some(existing) if *existing != route => {
                                    duplicate_labels.insert(label.to_string());
                                }
                                Some(_) => {}
                                None => {
                                    out.insert(label.to_string(), route);
                                }
                            }
                        }
                    }
                }
            }
        }
        for label in duplicate_labels {
            out.remove(&label);
        }
        // MIG-15 r2: a route is live only while its credential still
        // resolves AND is not migration-blocked. Rotation keeps
        // sessions (credential still resolvable under the same ref);
        // migration-block and revocation kill them within one sweep.
        // A binding that lost its read permission stays routed so
        // admission denies it typed (`PG_PERMISSION_DENIED`) and the
        // sweeper kills its live sessions (grant mismatch below).
        out.retain(|_, route| {
            self.creds
                .lookup(&route.tenant, &route.credential_ref)
                .map(|c| c.tcp.is_some() && c.tcp_blocked.is_none())
                .unwrap_or(false)
        });
        out
    }

    /// Abort every session whose label is no longer routed, or
    /// whose route's effective grant no longer matches the grant it
    /// was admitted with (write revoked mid-session, credential
    /// turned read-only, read permission removed). Bound: one sweep
    /// interval.
    pub async fn sweep(self: &Arc<Self>, mut shutdown: tokio::sync::watch::Receiver<bool>) {
        loop {
            tokio::select! {
                _ = shutdown.changed() => return,
                _ = tokio::time::sleep(Duration::from_millis(SWEEP_MS)) => {}
            }
            let live = self.routes();
            let mut killed = 0usize;
            {
                let mut reg = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
                reg.retain(|label, sessions| {
                    let live_grant = live
                        .get(label)
                        .and_then(|route| self.effective_grant_for_route(route));
                    let mut label_killed = false;
                    sessions.retain(|_, entry| {
                        if live_grant == Some(entry.grant) {
                            return true;
                        }
                        if let Some(tx) = entry.kill_tx.take() {
                            let _ = tx.send(());
                        }
                        killed += 1;
                        label_killed = true;
                        false
                    });
                    if label_killed {
                        deny_metric("binding_revoked");
                    }
                    !sessions.is_empty()
                });
            }
            // MIG-15 r3: idle pooled sockets follow the same lifecycle —
            // a revoked binding must not keep a backend session alive.
            // (A grant change alone needs no eviction: the pool key
            // carries the grant, so parked sockets of the old grant
            // are simply never handed to a session of the new one.)
            if let Some(pool) = &self.pool {
                let tenants: HashSet<String> =
                    live.values().map(|route| route.tenant.clone()).collect();
                pool.evict_tenants(&tenants);
            }
            if killed > 0 {
                info!(
                    killed,
                    "pgproxy: sessions aborted — binding left desired state or lost its grant"
                );
            }
        }
    }

    pub async fn serve(self: &Arc<Self>, listener: TcpListener) {
        loop {
            let Ok((sock, _peer)) = listener.accept().await else {
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            };
            let _ = sock.set_nodelay(true);
            let Ok(permit) = self.global.clone().try_acquire_owned() else {
                deny_metric("session_limit");
                continue;
            };
            let proxy = Arc::clone(self);
            tokio::spawn(async move {
                let _permit = permit;
                proxy.connection(sock).await;
            });
        }
    }

    async fn connection(self: &Arc<Self>, sock: TcpStream) {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let res = self.session(sock, id).await;
        if let Err((d, label)) = res {
            deny_metric(match d {
                Deny::BindingRevoked => "binding_revoked",
                Deny::IdleTimeout => "idle_timeout",
                Deny::SessionDeadline => "session_deadline",
                Deny::BadPreamble => "bad_preamble",
                Deny::UnknownBinding => "unknown_binding",
                Deny::CredentialUnavailable => "credential_unavailable",
                Deny::SessionLimit => "session_limit",
                Deny::StartupInvalid => "startup_invalid",
                Deny::StartupUnsupported => "startup_unsupported",
                Deny::UpstreamConnect => "upstream_connect",
                Deny::UpstreamAuth => "upstream_auth",
                Deny::UpstreamTls => "upstream_tls",
                Deny::MigrationReadOnly => "migration_read_only",
                Deny::HandshakeTimeout => "handshake_timeout",
                Deny::PoolExhausted => "connection_limit",
                Deny::PermissionDenied => "permission_denied",
                Deny::ReadOnlyViolation => "read_only_violation",
                Deny::ReadOnlySetup => "read_only_setup",
                Deny::ReadOnlyMessageTooLarge => "read_only_message_too_large",
            });
            warn!(code = d.code(), label = %label.unwrap_or_default(), "pgproxy session denied");
        }
    }

    /// Release a per-binding + per-tenant session slot + registry entry.
    fn release(&self, label: &str, tenant: &str, id: u64) {
        {
            let mut pb = self.per_binding.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(n) = pb.get_mut(label) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    pb.remove(label);
                }
            }
        }
        {
            let mut pt = self.per_tenant.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(n) = pt.get_mut(tenant) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    pt.remove(tenant);
                }
            }
        }
        {
            let mut reg = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(m) = reg.get_mut(label) {
                m.remove(&id);
                if m.is_empty() {
                    reg.remove(label);
                }
            }
        }
    }

    async fn session(
        self: &Arc<Self>,
        sock: TcpStream,
        id: u64,
    ) -> Result<(), (Deny, Option<String>)> {
        // MIG-15 r2: ONE deadline covers the whole accept→client-startup
        // phase — preamble, route/credential resolution, client startup
        // frames. A client that stalls anywhere inside releases the
        // global permit + per-binding slot on timeout; the dropped future
        // closes the socket.
        //
        // MIG-15 r3: backend acquisition (pool queue + dial/auth) is OUT
        // of that deadline on purpose — a saturated pool must answer with
        // its own typed denial after `acquireTimeoutMs` instead of being
        // pre-empted by the handshake timeout.
        let admitted = match tokio::time::timeout(
            Duration::from_millis(self.cfg.connect_timeout_ms),
            self.pre_relay(sock, id),
        )
        .await
        {
            Err(_) => return Err((Deny::HandshakeTimeout, None)),
            Ok(v) => v?,
        };
        let parts = self.attach_upstream(admitted).await?;
        let PreRelay {
            rd: mut client_rd,
            wr: mut client_wr,
            mut conn,
            label,
            grant,
            mut kill_rx,
            active: _active,
            release: _release,
        } = parts;

        // Bidirectional relay bounded by idle + session deadlines and
        // by the revocation kill channel; all bytes are metered.
        // MIG-15 r2: idle = no bytes in EITHER direction (shared
        // last-activity); any side ending (EOF/IO/idle) ends BOTH.
        // A read-only grant additionally routes client messages
        // through the read-only gate (see `relay_both`).
        let idle = Duration::from_millis(self.cfg.idle_timeout_ms);
        let deadline = Duration::from_millis(self.cfg.max_session_ms);
        let (up_rd, up_wr) = conn.halves();
        let relay = async {
            tokio::select! {
                _ = &mut kill_rx => RelayOutcome::killed(),
                v = relay_both(&mut client_rd, up_wr, up_rd, &mut client_wr, idle, grant.read_only) => v,
            }
        };
        let outcome = match tokio::time::timeout(deadline, relay).await {
            Err(_) => return Err((Deny::SessionDeadline, Some(label))),
            Ok(v) => v,
        };
        reg().add(
            "of_provider_pgproxy_bytes_total",
            &[("dir", "up")],
            outcome.c2u as f64,
        );
        reg().add(
            "of_provider_pgproxy_bytes_total",
            &[("dir", "down")],
            outcome.u2c as f64,
        );
        if kill_rx.is_terminated() {
            // Revoked binding: the socket must not come back to the pool.
            return Err((Deny::BindingRevoked, Some(label)));
        }
        if let PumpEnd::ReadOnly(kill) = outcome.end {
            // The client already got the typed FATAL frame from the
            // relay; the backend connection is dropped with `conn`
            // here (never checked in), partial frames and all.
            return Err((read_only_deny(kill), Some(label.clone())));
        }
        // MIG-15 r3: only a connection that stopped exactly on a
        // ReadyForQuery boundary with no client request outstanding may
        // be reset and reused.
        let reusable =
            matches!(outcome.end, PumpEnd::ClientEof | PumpEnd::Idle) && outcome.state.reusable();
        conn.finish(Checkin {
            reusable,
            ready_status: outcome.state.ready_status(),
        })
        .await;
        if outcome.end == PumpEnd::Idle {
            return Err((Deny::IdleTimeout, Some(label)));
        }
        Ok(())
    }

    /// Client half of the admission: preamble → route → admission →
    /// credential → client startup frames. Runs under the
    /// `connect_timeout_ms` deadline in `session`; the guards it returns
    /// keep the per-binding slot, registry entry and active counter until
    /// the whole session (or a cancel) drops them.
    async fn pre_relay(
        self: &Arc<Self>,
        mut sock: TcpStream,
        id: u64,
    ) -> Result<Admitted, (Deny, Option<String>)> {
        let label = read_preamble(&mut sock)
            .await
            .map_err(|_| (Deny::BadPreamble, None))?;
        let Some(route) = self.routes().get(&label).cloned() else {
            send_error(&mut sock, Deny::UnknownBinding.code()).await;
            return Err((Deny::UnknownBinding, Some(label)));
        };
        let team = route.tenant.clone();
        let cref = route.credential_ref.clone();
        // Per-binding concurrency cap — checked before any upstream
        // work; the guard is dropped before any await.
        let admitted = {
            let mut pb = self.per_binding.lock().unwrap_or_else(|e| e.into_inner());
            let n = pb.entry(label.clone()).or_insert(0);
            if *n >= self.cfg.max_sessions_per_binding {
                false
            } else {
                *n += 1;
                true
            }
        };
        if !admitted {
            send_error(&mut sock, Deny::SessionLimit.code()).await;
            return Err((Deny::SessionLimit, Some(label)));
        }
        // Per-tenant concurrency cap across all of the tenant's
        // bindings (#652): with several bindings a tenant could
        // otherwise fill the global `max_sessions` semaphore (taken
        // in `serve`) and deny every other tenant a session. Checked
        // before any upstream dial or pool acquisition; on denial the
        // per-binding slot above is rolled back. No await happens
        // between this increment and the `ReleaseGuard` below, so a
        // cancelled handshake cannot leak either slot.
        let tenant_admitted = {
            let mut pt = self.per_tenant.lock().unwrap_or_else(|e| e.into_inner());
            let n = pt.entry(team.clone()).or_insert(0);
            if *n >= self.cfg.effective_max_sessions_per_tenant() {
                false
            } else {
                *n += 1;
                true
            }
        };
        if !tenant_admitted {
            {
                let mut pb = self.per_binding.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(n) = pb.get_mut(&label) {
                    *n = n.saturating_sub(1);
                    if *n == 0 {
                        pb.remove(&label);
                    }
                }
            }
            send_error(&mut sock, Deny::SessionLimit.code()).await;
            return Err((Deny::SessionLimit, Some(label)));
        }
        let (kill_tx, kill_rx) = tokio::sync::oneshot::channel::<()>();
        reg().add(
            "of_provider_pgproxy_sessions_total",
            &[("binding", "bound")],
            1.0,
        );
        self.active.fetch_add(1, Ordering::Relaxed);
        self.push_active();
        let active = ActiveGuard {
            proxy: Arc::clone(self),
        };
        let release = ReleaseGuard {
            proxy: Arc::clone(self),
            label: label.clone(),
            tenant: team.clone(),
            id,
        };

        // Credential: required `tcp` payload; absent → typed fail closed.
        let cred = self.creds.lookup(&team, &cref);
        // MIG-15 r2: explicit migration-read-only marker → typed deny
        // (the TCP data plane cannot be fenced by session GUCs).
        if cred
            .as_ref()
            .and_then(|c| c.tcp_blocked.as_deref())
            .is_some()
        {
            send_error(&mut sock, Deny::MigrationReadOnly.code()).await;
            return Err((Deny::MigrationReadOnly, Some(label)));
        }
        let tcp = cred.as_ref().and_then(|c| c.tcp.clone());
        let Some(tcp) = tcp else {
            send_error(&mut sock, Deny::CredentialUnavailable.code()).await;
            return Err((Deny::CredentialUnavailable, Some(label)));
        };

        // Effective grant = signed binding permissions intersected
        // with the credential's read-only flag. A binding without
        // the read permission (write-only or no-access) gets no TCP
        // session — see `effective_grant`.
        let grant = effective_grant(
            route.permissions.read,
            route.permissions.write,
            cred.as_ref().is_some_and(|c| c.read_only),
        );
        let Some(grant) = grant else {
            send_error(&mut sock, Deny::PermissionDenied.code()).await;
            return Err((Deny::PermissionDenied, Some(label)));
        };
        {
            let mut reg = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            reg.entry(label.clone()).or_default().insert(
                id,
                SessionEntry {
                    kill_tx: Some(kill_tx),
                    grant,
                },
            );
        }

        // Client-side startup handshake first (SSLRequest → 'N'), so a
        // failed upstream doesn't mask a protocol violation.
        let mut client_startup_attempts = 0u8;
        let (mut rd, mut wr) = sock.into_split();
        loop {
            client_startup_attempts += 1;
            if client_startup_attempts > 4 {
                send_error_w(&mut wr, Deny::StartupInvalid.code()).await;
                return Err((Deny::StartupInvalid, Some(label)));
            }
            let (code, body) = match read_frame(&mut rd, STARTUP_MAX).await {
                Ok(f) => f,
                Err(_) => return Err((Deny::StartupInvalid, Some(label))),
            };
            match code {
                SSL_REQUEST => {
                    if wr.write_all(b"N").await.is_err() {
                        return Err((Deny::StartupInvalid, Some(label)));
                    }
                    continue;
                }
                GSSENC_REQUEST | CANCEL_REQUEST => {
                    send_error_w(&mut wr, Deny::StartupUnsupported.code()).await;
                    return Err((Deny::StartupUnsupported, Some(label)));
                }
                PROTO_V3 => {
                    if startup_is_replication(&body) {
                        send_error_w(&mut wr, Deny::StartupUnsupported.code()).await;
                        return Err((Deny::StartupUnsupported, Some(label)));
                    }
                    break;
                }
                _ => {
                    send_error_w(&mut wr, Deny::StartupUnsupported.code()).await;
                    return Err((Deny::StartupUnsupported, Some(label)));
                }
            }
        }

        Ok(Admitted {
            rd,
            wr,
            tcp,
            team,
            label,
            grant,
            kill_rx,
            active,
            release,
        })
    }

    /// Backend half of the admission: pooled checkout or a direct dial,
    /// then the synthetic client_ready.
    ///
    /// MIG-15 r3: deliberately outside the `connect_timeout_ms`
    /// handshake deadline — a saturated pool answers with the typed
    /// `PG_CONNECTION_LIMIT` after `acquireTimeoutMs` instead of being
    /// pre-empted by the handshake timeout.
    async fn attach_upstream(
        self: &Arc<Self>,
        admitted: Admitted,
    ) -> Result<PreRelay, (Deny, Option<String>)> {
        let Admitted {
            rd,
            mut wr,
            tcp,
            team,
            label,
            grant,
            kill_rx,
            active,
            release,
        } = admitted;
        // Upstream connection (provider-held identity): pooled session
        // reuse, or a per-session connection when pooling is off. The
        // effective grant is pool-key material: a read-write socket
        // is never reused for a read-only session (or the reverse).
        let conn = match &self.pool {
            Some(pool) => {
                let key = PoolKey::new_for_grant(&team, &tcp, grant.read_only);
                match pool.acquire(&key, &tcp).await {
                    Ok(conn) => SessionConn::Pooled {
                        pool: Arc::clone(pool),
                        conn,
                    },
                    Err(AcquireError::Timeout) => {
                        let _ = wr.write_all(&pool_limit_frame()).await;
                        return Err((Deny::PoolExhausted, Some(label)));
                    }
                    Err(AcquireError::Upstream(e)) => {
                        let deny = upstream_deny(e);
                        send_error_w(&mut wr, deny.code()).await;
                        return Err((deny, Some(label)));
                    }
                }
            }
            None => {
                let started = Instant::now();
                let timeout = Duration::from_millis(self.cfg.connect_timeout_ms);
                #[cfg(test)]
                let dialed = if self.allow_private_origin {
                    pgwire::connect_unrestricted_for_test(&tcp, timeout).await
                } else {
                    pgwire::connect(&tcp, timeout).await
                };
                #[cfg(not(test))]
                let dialed = pgwire::connect(&tcp, timeout).await;
                match dialed {
                    Ok(conn) => {
                        reg().observe(
                            "of_provider_pgproxy_upstream_connect_ms",
                            &[],
                            started.elapsed().as_secs_f64() * 1000.0,
                        );
                        SessionConn::Direct(conn)
                    }
                    Err(e) => {
                        let deny = upstream_deny(e);
                        send_error_w(&mut wr, deny.code()).await;
                        return Err((deny, Some(label)));
                    }
                }
            }
        };
        // Read-only grant: pin the backend session before the client
        // is admitted. `default_transaction_read_only = on` makes
        // every transaction on this backend read-only in PostgreSQL
        // itself — writes, DDL, data-modifying CTEs and prepared
        // inserts all fail there. The relay additionally gates client
        // messages (see `crate::pgreadonly`). Applied on every
        // checkout, pooled or direct: a parked socket's mode was reset
        // by the checkin `DISCARD ALL` (when enabled), so the pin must
        // be re-asserted per session, and a failure to pin fails the
        // session closed on a dropped connection.
        let mut conn = conn;
        if grant.read_only {
            let pinned = {
                let (up_rd, up_wr) = conn.halves();
                matches!(
                    tokio::time::timeout(
                        Duration::from_millis(self.cfg.connect_timeout_ms),
                        pin_read_only(up_rd, up_wr),
                    )
                    .await,
                    Ok(Ok(true))
                )
            };
            if !pinned {
                send_error_w(&mut wr, Deny::ReadOnlySetup.code()).await;
                return Err((Deny::ReadOnlySetup, Some(label)));
            }
        }
        // Client is admitted on the already-authenticated channel:
        // AuthenticationOk + minimal parameters + ReadyForQuery.
        let _ = wr.write_all(&client_ready(&tcp.user)).await;
        Ok(PreRelay {
            rd,
            wr,
            conn,
            label,
            grant,
            kill_rx,
            active,
            release,
        })
    }
}

/// Map an upstream wire failure onto the typed session denial.
fn upstream_deny(err: WireError) -> Deny {
    match err {
        WireError::Auth => Deny::UpstreamAuth,
        WireError::Tls => Deny::UpstreamTls,
        WireError::Connect | WireError::Protocol => Deny::UpstreamConnect,
    }
}

/// Backend connection of one session: either straight from
/// [`pgwire::connect`] or checked out of the pool (and returned on a
/// clean boundary).
enum SessionConn {
    Direct(pgwire::PgConn),
    Pooled {
        pool: Arc<ConnectionPool>,
        conn: crate::pgpool::PooledConn,
    },
}

impl SessionConn {
    /// Backend read/write halves — one call so both borrows stay
    /// disjoint.
    fn halves(
        &mut self,
    ) -> (
        &mut tokio::io::ReadHalf<pgwire::UpstreamStream>,
        &mut tokio::io::WriteHalf<pgwire::UpstreamStream>,
    ) {
        match self {
            Self::Direct(conn) => (&mut conn.rd, &mut conn.wr),
            Self::Pooled { conn, .. } => conn.halves(),
        }
    }

    /// Hand the backend socket back: pooled connections are reset and
    /// parked, direct ones simply close.
    async fn finish(self, outcome: Checkin) {
        match self {
            Self::Direct(_) => {}
            Self::Pooled { pool, conn } => pool.checkin(conn, outcome).await,
        }
    }
}

/// Client half of an admitted session, handed from `pre_relay` to
/// `attach_upstream`.
struct Admitted {
    rd: OwnedReadHalf,
    wr: OwnedWriteHalf,
    tcp: crate::pg::PgTcpCredential,
    team: String,
    label: String,
    grant: SessionGrant,
    kill_rx: tokio::sync::oneshot::Receiver<()>,
    active: ActiveGuard,
    release: ReleaseGuard,
}

/// Pieces handed from `pre_relay` to the relay phase; guards keep the
/// per-binding slot, registry entry and active counter until the whole
/// session (or a handshake timeout cancel) drops them.
struct PreRelay {
    rd: OwnedReadHalf,
    wr: OwnedWriteHalf,
    conn: SessionConn,
    label: String,
    grant: SessionGrant,
    kill_rx: tokio::sync::oneshot::Receiver<()>,
    active: ActiveGuard,
    release: ReleaseGuard,
}

struct ActiveGuard {
    proxy: Arc<PgProxy>,
}
impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.proxy.active.fetch_sub(1, Ordering::Relaxed);
        self.proxy.push_active();
    }
}

struct ReleaseGuard {
    proxy: Arc<PgProxy>,
    label: String,
    tenant: String,
    id: u64,
}
impl Drop for ReleaseGuard {
    fn drop(&mut self) {
        self.proxy.release(&self.label, &self.tenant, self.id);
    }
}

fn deny_metric(reason: &'static str) {
    reg().add(
        "of_provider_pgproxy_denied_total",
        &[("reason", reason)],
        1.0,
    );
}

/// First bytes from the facade: `OF-PG1 <label>\n`.
async fn read_preamble(sock: &mut TcpStream) -> std::io::Result<String> {
    let mut buf = Vec::with_capacity(64);
    let mut byte = [0u8; 1];
    while buf.len() < PREAMBLE_MAX {
        sock.read_exact(&mut byte).await?;
        if byte[0] == b'\n' {
            break;
        }
        buf.push(byte[0]);
    }
    let line = String::from_utf8(buf).map_err(|_| std::io::ErrorKind::InvalidData)?;
    let label = line
        .strip_prefix("OF-PG1 ")
        .ok_or(std::io::ErrorKind::InvalidData)?;
    // Label charset mirrors compute_desired validation: [a-z0-9].
    if label.is_empty()
        || label.len() > 28
        || !label
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
    {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    Ok(label.to_string())
}

/// Read one startup-phase frame: u32 BE length (includes itself) + body.
async fn read_frame(rd: &mut OwnedReadHalf, max: u32) -> std::io::Result<(u32, Vec<u8>)> {
    let len = rd.read_u32().await?;
    if !(8..=max).contains(&len) {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    let body_len = (len - 4) as usize;
    let mut head = [0u8; 4];
    rd.read_exact(&mut head).await?;
    let code = u32::from_be_bytes(head);
    let mut body = vec![0u8; body_len - 4];
    rd.read_exact(&mut body).await?;
    Ok((code, body))
}

fn startup_is_replication(body: &[u8]) -> bool {
    body.split(|b| *b == 0).any(|k| k == b"replication")
}

async fn send_error(sock: &mut TcpStream, code: &str) {
    let _ = sock.write_all(&error_frame(code)).await;
}
async fn send_error_w(wr: &mut OwnedWriteHalf, code: &str) {
    let _ = wr.write_all(&error_frame(code)).await;
}

/// FATAL ErrorResponse with the typed code — no tenant data, no creds.
fn error_frame(code: &str) -> Vec<u8> {
    error_frame_detail("0A000", &format!("of pgproxy {}", code))
}

/// MIG-15 r3: pool exhaustion is a capacity answer, not a protocol
/// rejection — SQLSTATE 53300 (`too_many_connections`) is what clients
/// already understand, and the message names the feature.
fn pool_limit_frame() -> Vec<u8> {
    error_frame_detail("53300", "hyperdrive: connection limit reached")
}

fn error_frame_detail(sqlstate: &str, msg: &str) -> Vec<u8> {
    let mut body = Vec::with_capacity(48 + msg.len());
    body.extend_from_slice(b"SERROR\0VFATAL\0C");
    body.extend_from_slice(sqlstate.as_bytes());
    body.push(0);
    body.push(b'M');
    body.extend_from_slice(msg.as_bytes());
    body.push(0);
    body.push(0);
    let mut out = Vec::with_capacity(9 + body.len());
    out.push(b'E');
    out.extend_from_slice(&((body.len() + 4) as u32).to_be_bytes());
    out.extend_from_slice(&body);
    out
}

fn client_ready(user: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(b"R\x00\x00\x00\x08\x00\x00\x00\x00"); // AuthenticationOk
    let params = [
        ("server_version", "15"),
        ("client_encoding", "UTF8"),
        ("standard_conforming_strings", "on"),
        ("DateStyle", "ISO, MDY"),
        ("integer_datetimes", "on"),
        ("TimeZone", "UTC"),
        ("is_superuser", "off"),
        ("session_authorization", user),
    ];
    for (k, v) in params {
        // Frame length counts itself (4) + both NUL-terminated strings.
        let n = (4 + k.len() + 1 + v.len() + 1) as u32;
        out.push(b'S');
        out.extend_from_slice(&n.to_be_bytes());
        out.extend_from_slice(k.as_bytes());
        out.push(0);
        out.extend_from_slice(v.as_bytes());
        out.push(0);
    }
    out.extend_from_slice(b"K\x00\x00\x00\x0c\x00\x00\x00\x00\x00\x00\x00\x00");
    out.extend_from_slice(b"Z\x00\x00\x00\x05I");
    out
}

/// Pin a backend session read-only and verify it. Two cycles: the
/// first sets a known client encoding and turns the mode *off*, the
/// second turns it back *on*. PostgreSQL (14+) reports
/// `default_transaction_read_only` through `ParameterStatus` whenever
/// its value changes, so the second cycle must carry an `on` report —
/// proof that the backend (and anything between it and the proxy)
/// forwards the reports the relay's watch depends on. Any error,
/// missing report or non-idle status is a failure.
async fn pin_read_only<R, W>(rd: &mut R, wr: &mut W) -> Result<bool, WireError>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    pgwire::send_query(
        wr,
        "SET client_encoding = 'UTF8'; SET default_transaction_read_only = off",
    )
    .await?;
    pgwire::send_query(wr, PIN_READ_ONLY_ON).await?;
    let (first, reports) = pgwire::read_until_ready_reports(rd).await?;
    if first.errored || first.status != b'I' || reports_break_read_only(&reports, false) {
        // Drain the second cycle so a pooled socket is never left
        // mid-answer; the connection is discarded either way.
        let _ = pgwire::read_until_ready(rd).await;
        return Ok(false);
    }
    let (second, reports) = pgwire::read_until_ready_reports(rd).await?;
    let reported_on = reports
        .iter()
        .any(|(n, v)| n == b"default_transaction_read_only" && v == b"on");
    Ok(!second.errored
        && second.status == b'I'
        && reported_on
        && !reports_break_read_only(&reports, true))
}

/// The second pin statement (kept as a constant for tests).
const PIN_READ_ONLY_ON: &str = "SET default_transaction_read_only = on";

/// True when a report seen during the pin is unacceptable. During the
/// first cycle the mode is expected to be reported `off`, so only the
/// encoding is checked there.
fn reports_break_read_only(reports: &[(Vec<u8>, Vec<u8>)], check_mode: bool) -> bool {
    reports.iter().any(|(n, v)| {
        (check_mode || n != b"default_transaction_read_only")
            && pgreadonly::parameter_breaks_read_only(n, v)
    })
}

fn read_only_deny(kill: GateKill) -> Deny {
    match kill {
        GateKill::TooLarge => Deny::ReadOnlyMessageTooLarge,
        GateKill::BackendState | GateKill::Uncertain => Deny::ReadOnlyViolation,
    }
}

#[derive(PartialEq, Debug)]
enum PumpEnd {
    /// The client closed its side — the backend may be reusable.
    ClientEof,
    /// The backend ended the connection.
    UpstreamEof,
    /// The revocation channel fired.
    Killed,
    Idle,
    Io,
    /// Read-only session: the gate could no longer vouch for the
    /// backend state. The typed FATAL error was already written to
    /// the client; the backend connection must be discarded, never
    /// reused.
    ReadOnly(GateKill),
}

/// Relay result: byte counters, how it ended and what it learned about
/// protocol boundaries (used to decide whether the backend connection
/// may go back to the pool).
struct RelayOutcome {
    c2u: u64,
    u2c: u64,
    end: PumpEnd,
    state: RelayState,
}

impl RelayOutcome {
    /// Revocation kill: nothing transferred, nothing reusable.
    fn killed() -> Self {
        Self {
            c2u: 0,
            u2c: 0,
            end: PumpEnd::Killed,
            state: RelayState::new(),
        }
    }
}

/// Bidirectional relay; the idle timeout applies to silence in BOTH
/// directions, and either side ending closes both. With `read_only`,
/// client messages pass through a [`ReadOnlyGate`]: rejected
/// statements are replaced before they reach the backend (the backend
/// then answers them with an ordinary error), client messages are held
/// while a cycle awaits its `ReadyForQuery` (so the client socket is
/// not read meanwhile), and backend `ParameterStatus` reports are
/// watched. When the gate can no longer vouch for the backend state
/// the client gets a typed FATAL error and the relay ends with
/// [`PumpEnd::ReadOnly`] so the caller discards the backend.
async fn relay_both<R1, W1, R2, W2>(
    rd: &mut R1,
    uwr: &mut W1,
    urd: &mut R2,
    wr: &mut W2,
    idle: Duration,
    read_only: bool,
) -> RelayOutcome
where
    R1: tokio::io::AsyncRead + Unpin,
    W1: tokio::io::AsyncWrite + Unpin,
    R2: tokio::io::AsyncRead + Unpin,
    W2: tokio::io::AsyncWrite + Unpin,
{
    let mut state = RelayState::new();
    let mut gate = read_only.then(ReadOnlyGate::new);
    let mut c2u = 0u64;
    let mut u2c = 0u64;
    let mut b_c = vec![0u8; 16 * 1024];
    let mut b_u = vec![0u8; 16 * 1024];
    loop {
        let client_open = gate.as_ref().is_none_or(|g| !g.awaiting_ready());
        let end = tokio::select! {
            r = rd.read(&mut b_c), if client_open => match r {
                Ok(0) => Some(PumpEnd::ClientEof),
                Err(_) => Some(PumpEnd::Io),
                Ok(n) => {
                    c2u += n as u64;
                    match gate.as_mut() {
                        None => forward_client(&mut state, uwr, &b_c[..n], idle).await,
                        Some(g) => match g.feed_client(&b_c[..n]) {
                            Ok(out) => forward_gated(&mut state, uwr, out, idle).await,
                            Err(kill) => Some(read_only_kill(wr, kill, idle).await),
                        },
                    }
                }
            },
            r = urd.read(&mut b_u) => match r {
                Ok(0) => Some(PumpEnd::UpstreamEof),
                Err(_) => Some(PumpEnd::Io),
                Ok(n) => {
                    u2c += n as u64;
                    let checked = match gate.as_mut() {
                        Some(g) => g.feed_upstream(&b_u[..n]),
                        None => Ok(()),
                    };
                    match checked {
                        // Nothing of a chunk that breaks the read-only
                        // guarantee reaches the client.
                        Err(kill) => Some(read_only_kill(wr, kill, idle).await),
                        Ok(()) => {
                            state.feed_upstream(&b_u[..n]);
                            if let Err(end) = write_all_idle(wr, &b_u[..n], idle).await {
                                Some(end)
                            } else {
                                match gate.as_mut() {
                                    // A ReadyForQuery may release held
                                    // client messages.
                                    Some(g) if !g.awaiting_ready() => match g.drain() {
                                        Ok(out) => forward_gated(&mut state, uwr, out, idle).await,
                                        Err(kill) => Some(read_only_kill(wr, kill, idle).await),
                                    },
                                    _ => None,
                                }
                            }
                        }
                    }
                }
            },
            _ = tokio::time::sleep(idle) => Some(PumpEnd::Idle),
        };
        if let Some(end) = end {
            return RelayOutcome {
                c2u,
                u2c,
                end,
                state,
            };
        }
    }
}

/// Forward client bytes unchanged. A Terminate frame ends the session
/// and is NOT forwarded: the backend socket survives the client for the
/// next session of the same key.
async fn forward_client<W: tokio::io::AsyncWrite + Unpin>(
    state: &mut RelayState,
    uwr: &mut W,
    bytes: &[u8],
    idle: Duration,
) -> Option<PumpEnd> {
    let forwarded = state.feed_client(bytes).unwrap_or(bytes.len());
    if let Err(end) = write_all_idle(uwr, &bytes[..forwarded], idle).await {
        Some(end)
    } else if forwarded < bytes.len() {
        Some(PumpEnd::ClientEof)
    } else {
        None
    }
}

/// Forward what the read-only gate released (the gate never releases
/// Terminate; it reports it instead).
async fn forward_gated<W: tokio::io::AsyncWrite + Unpin>(
    state: &mut RelayState,
    uwr: &mut W,
    out: pgreadonly::ClientOutput,
    idle: Duration,
) -> Option<PumpEnd> {
    if !out.forward.is_empty() {
        state.feed_client(&out.forward);
        if let Err(end) = write_all_idle(uwr, &out.forward, idle).await {
            return Some(end);
        }
    }
    out.terminated.then_some(PumpEnd::ClientEof)
}

/// One relay write bounded by the session idle budget. Without this
/// the select loop cannot observe its idle timer while a full peer
/// buffer keeps `write_all` pending, so a stuck reader would pin the
/// session until the much longer lifetime cap.
async fn write_all_idle<W: tokio::io::AsyncWrite + Unpin>(
    wr: &mut W,
    bytes: &[u8],
    idle: Duration,
) -> Result<(), PumpEnd> {
    match tokio::time::timeout(idle, wr.write_all(bytes)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) => Err(PumpEnd::Io),
        Err(_) => Err(PumpEnd::Idle),
    }
}

/// Tell the client why a read-only session ends (typed FATAL frame).
async fn read_only_kill<W: tokio::io::AsyncWrite + Unpin>(
    wr: &mut W,
    kill: GateKill,
    idle: Duration,
) -> PumpEnd {
    let frame = error_frame(read_only_deny(kill).code());
    let _ = write_all_idle(wr, &frame, idle).await;
    PumpEnd::ReadOnly(kill)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// MIG-17: every frame `client_ready` emits must be self-consistent
    /// (a real pg client walks frames by their length word; a wrong
    /// ParameterStatus length desynchronises the whole handshake).
    #[test]
    fn client_ready_frames_are_well_formed() {
        let out = client_ready("someone");
        let mut i = 0;
        let mut tags = Vec::new();
        while i < out.len() {
            let tag = out[i];
            let len = u32::from_be_bytes(out[i + 1..i + 5].try_into().unwrap()) as usize;
            assert!(i + 1 + len <= out.len(), "frame {} overruns", tag as char);
            if tag == b'S' {
                let body = &out[i + 5..i + 1 + len];
                assert_eq!(body.iter().filter(|b| **b == 0).count(), 2);
                assert_eq!(*body.last().unwrap(), 0, "ParameterStatus ends on NUL");
            }
            tags.push(tag);
            i += 1 + len;
        }
        assert_eq!(i, out.len(), "frames tile the buffer exactly");
        assert_eq!(*tags.first().unwrap(), b'R');
        assert_eq!(*tags.last().unwrap(), b'Z');
    }

    #[test]
    fn error_frame_shape() {
        let f = error_frame("PG_TEST");
        assert_eq!(f[0], b'E');
        let len = u32::from_be_bytes(f[1..5].try_into().unwrap()) as usize;
        assert_eq!(len + 1, f.len());
        assert!(f.windows(7).any(|w| w == b"PG_TEST"));
    }

    #[test]
    fn startup_replication_detected() {
        assert!(startup_is_replication(b"user\0u\0replication\0database\0"));
        assert!(!startup_is_replication(b"user\0u\0database\0d\0"));
    }

    #[test]
    fn preamble_charset() {
        // Charset guard mirrored by compute_desired; test the pure gate.
        assert!("hd0123456789abcdef01234567".len() == 26);
        for bad in ["", "HD1", "hd1.x", "hd_1", "hd-"] {
            assert!(
                !bad.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
                    || bad.is_empty()
                    || bad.len() > 28
            );
        }
    }

    /// Four one-way duplex pairs forming a session: client→relay
    /// (c_tx→c_rx), relay→client (r2c_tx→c_rd), relay→upstream
    /// (r2u_tx→u_rd), upstream→relay (u_tx→u_rx).
    fn chan() -> Channels {
        let (c_tx, c_rx) = tokio::io::duplex(1024);
        let (r2c_tx, c_rd) = tokio::io::duplex(1024);
        let (r2u_tx, u_rd) = tokio::io::duplex(1024);
        let (u_tx, u_rx) = tokio::io::duplex(1024);
        Channels {
            c_tx,
            c_rx,
            r2c_tx,
            c_rd,
            r2u_tx,
            u_rd,
            u_tx,
            u_rx,
        }
    }

    struct Channels {
        c_tx: tokio::io::DuplexStream,
        c_rx: tokio::io::DuplexStream,
        r2c_tx: tokio::io::DuplexStream,
        c_rd: tokio::io::DuplexStream,
        r2u_tx: tokio::io::DuplexStream,
        u_rd: tokio::io::DuplexStream,
        u_tx: tokio::io::DuplexStream,
        u_rx: tokio::io::DuplexStream,
    }

    #[tokio::test]
    async fn relay_shared_idle() {
        use tokio::io::AsyncWriteExt;
        let mut ch = chan();
        let idle = Duration::from_millis(60);
        let fut = relay_both(
            &mut ch.c_rx,
            &mut ch.r2u_tx,
            &mut ch.u_rx,
            &mut ch.r2c_tx,
            idle,
            false,
        );
        tokio::pin!(fut);
        // Traffic in EITHER direction resets the shared timer — total
        // elapsed exceeds `idle` without Idling out.
        for _ in 0..3 {
            ch.c_tx.write_all(b"q").await.unwrap();
            tokio::time::sleep(Duration::from_millis(40)).await;
            assert!(
                tokio::time::timeout(Duration::from_millis(10), fut.as_mut())
                    .await
                    .is_err()
            );
            assert_eq!(
                tokio::io::AsyncReadExt::read(&mut ch.u_rd, &mut [0u8; 1])
                    .await
                    .unwrap(),
                1
            );
            ch.u_tx.write_all(b"r").await.unwrap();
            tokio::time::sleep(Duration::from_millis(40)).await;
            assert!(
                tokio::time::timeout(Duration::from_millis(10), fut.as_mut())
                    .await
                    .is_err()
            );
            assert_eq!(
                tokio::io::AsyncReadExt::read(&mut ch.c_rd, &mut [0u8; 1])
                    .await
                    .unwrap(),
                1
            );
        }
        // Then silence in both directions → Idle.
        let outcome = fut.await;
        assert_eq!(outcome.end, PumpEnd::Idle);
        // Raw `q`/`r` bytes are not valid frames, so the tracker can
        // never vouch for this connection.
        assert!(!outcome.state.reusable());
    }

    #[tokio::test]
    async fn relay_blocked_upstream_to_client_write_ends_at_idle() {
        use tokio::io::AsyncWriteExt;
        let mut ch = chan();
        let mut u_tx = ch.u_tx;
        tokio::spawn(async move {
            // Nobody reads `c_rd`, so the relay's client socket buffer
            // fills and the write blocks after the first chunk.
            let _ = u_tx.write_all(&vec![b'x'; 4096]).await;
        });
        let outcome = tokio::time::timeout(
            Duration::from_secs(2),
            relay_both(
                &mut ch.c_rx,
                &mut ch.r2u_tx,
                &mut ch.u_rx,
                &mut ch.r2c_tx,
                Duration::from_millis(80),
                false,
            ),
        )
        .await
        .expect("a blocked downstream write must not outlive idle");
        assert_eq!(outcome.end, PumpEnd::Idle);
    }

    #[tokio::test]
    async fn relay_blocked_client_to_upstream_write_ends_at_idle() {
        use tokio::io::AsyncWriteExt;
        let mut ch = chan();
        let mut c_tx = ch.c_tx;
        tokio::spawn(async move {
            let mut sql = b"SELECT ".to_vec();
            sql.extend(std::iter::repeat_n(b'1', 3_000));
            let _ = c_tx
                .write_all(&sql_frame(&String::from_utf8_lossy(&sql)))
                .await;
        });
        let outcome = tokio::time::timeout(
            Duration::from_secs(2),
            relay_both(
                &mut ch.c_rx,
                &mut ch.r2u_tx,
                &mut ch.u_rx,
                &mut ch.r2c_tx,
                Duration::from_millis(80),
                false,
            ),
        )
        .await
        .expect("a blocked upstream write must not outlive idle");
        assert_eq!(outcome.end, PumpEnd::Idle);
    }

    #[tokio::test]
    async fn relay_client_eof_closes_both() {
        let mut ch = chan();
        drop(ch.c_tx); // client EOF — relay must end BOTH directions now.
        let outcome = tokio::time::timeout(
            Duration::from_millis(500),
            relay_both(
                &mut ch.c_rx,
                &mut ch.r2u_tx,
                &mut ch.u_rx,
                &mut ch.r2c_tx,
                Duration::from_secs(60),
                false,
            ),
        )
        .await
        .expect("eof must not hang");
        assert_eq!(outcome.end, PumpEnd::ClientEof);
        // Nothing was exchanged: the backend is still exactly where the
        // session found it.
        assert!(outcome.state.reusable());
        // In a real session the OwnedWriteHalf/OwnedReadHalf drops
        // close the sibling socket; here the writer lives in `ch` —
        // assert the relay returned (no per-direction orphan pump).
    }

    fn wire(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut f = vec![tag];
        f.extend_from_slice(&((body.len() + 4) as u32).to_be_bytes());
        f.extend_from_slice(body);
        f
    }

    fn sql_frame(s: &str) -> Vec<u8> {
        let mut body = s.as_bytes().to_vec();
        body.push(0);
        wire(b'Q', &body)
    }

    /// Read whatever arrives on `rd` within `ms` of silence.
    async fn drain_for<R: tokio::io::AsyncRead + Unpin>(rd: &mut R, ms: u64) -> Vec<u8> {
        let mut got = Vec::new();
        let mut buf = [0u8; 1024];
        while let Ok(Ok(n)) = tokio::time::timeout(
            Duration::from_millis(ms),
            tokio::io::AsyncReadExt::read(rd, &mut buf),
        )
        .await
        {
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        got
    }

    fn has(hay: &[u8], needle: &[u8]) -> bool {
        hay.windows(needle.len()).any(|w| w == needle)
    }

    #[tokio::test]
    async fn relay_read_only_substitutes_rejected_statements_and_holds_until_ready() {
        use tokio::io::AsyncWriteExt;
        let mut ch = chan();
        // One chunk: an allowed query, then a statement the gate must
        // never forward as written.
        let chunk = [
            sql_frame("SELECT 1"),
            sql_frame("SET default_transaction_read_only = off"),
        ]
        .concat();
        ch.c_tx.write_all(&chunk).await.unwrap();
        let relay = relay_both(
            &mut ch.c_rx,
            &mut ch.r2u_tx,
            &mut ch.u_rx,
            &mut ch.r2c_tx,
            Duration::from_millis(400),
            true,
        );
        let backend = async {
            // Only the first query is released before its ReadyForQuery.
            let first = drain_for(&mut ch.u_rd, 100).await;
            assert_eq!(first, sql_frame("SELECT 1"));
            ch.u_tx.write_all(&wire(b'C', b"SELECT 1\0")).await.unwrap();
            ch.u_tx.write_all(&wire(b'Z', b"I")).await.unwrap();
            // The second is released now, replaced.
            let second = drain_for(&mut ch.u_rd, 100).await;
            assert!(has(&second, b"PG_READ_ONLY_VIOLATION"), "{second:?}");
            assert!(!has(&second, b"transaction_read_only"), "{second:?}");
            ch.u_tx
                .write_all(&wire(
                    b'E',
                    b"SERROR\0C22P02\0Mof pgproxy PG_READ_ONLY_VIOLATION\0\0",
                ))
                .await
                .unwrap();
            ch.u_tx.write_all(&wire(b'Z', b"I")).await.unwrap();
        };
        let (outcome, ()) = tokio::join!(relay, backend);
        // The rejection did not end the session; it went idle on a
        // clean boundary and the backend stays reusable.
        assert_eq!(outcome.end, PumpEnd::Idle);
        assert!(outcome.state.reusable());
        let got = drain_for(&mut ch.c_rd, 100).await;
        assert!(has(&got, b"C22P02"), "client must see the backend error");
    }

    #[tokio::test]
    async fn relay_read_only_ends_with_typed_fatal_when_the_backend_leaves_read_only() {
        use tokio::io::AsyncWriteExt;
        let mut ch = chan();
        ch.c_tx.write_all(&sql_frame("SELECT f()")).await.unwrap();
        let relay = relay_both(
            &mut ch.c_rx,
            &mut ch.r2u_tx,
            &mut ch.u_rx,
            &mut ch.r2c_tx,
            Duration::from_secs(60),
            true,
        );
        let backend = async {
            drain_for(&mut ch.u_rd, 100).await;
            let mut chunk = wire(b'C', b"SELECT 1\0");
            chunk.extend(wire(b'S', b"default_transaction_read_only\0off\0"));
            chunk.extend(wire(b'Z', b"I"));
            ch.u_tx.write_all(&chunk).await.unwrap();
        };
        let (outcome, ()) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(relay, backend)
        })
        .await
        .expect("kill must not hang");
        assert_eq!(outcome.end, PumpEnd::ReadOnly(GateKill::BackendState));
        let got = drain_for(&mut ch.c_rd, 100).await;
        // Nothing of the offending chunk reached the client: only the
        // typed FATAL frame did.
        assert_eq!(got, error_frame("PG_READ_ONLY_VIOLATION"));
    }

    #[tokio::test]
    async fn relay_read_only_caps_client_messages() {
        use tokio::io::AsyncWriteExt;
        let mut ch = chan();
        // A message larger than the read-only cap is refused as soon as
        // its header arrives; nothing of it is buffered or forwarded.
        let mut header = vec![b'Q'];
        header.extend_from_slice(&((pgreadonly::READ_ONLY_BUFFER_MAX as u32) + 64).to_be_bytes());
        header.extend_from_slice(b"SELECT ");
        ch.c_tx.write_all(&header).await.unwrap();
        let outcome = tokio::time::timeout(
            Duration::from_secs(2),
            relay_both(
                &mut ch.c_rx,
                &mut ch.r2u_tx,
                &mut ch.u_rx,
                &mut ch.r2c_tx,
                Duration::from_secs(60),
                true,
            ),
        )
        .await
        .expect("cap must not hang");
        assert_eq!(outcome.end, PumpEnd::ReadOnly(GateKill::TooLarge));
        assert!(drain_for(&mut ch.u_rd, 50).await.is_empty());
        let got = drain_for(&mut ch.c_rd, 100).await;
        assert_eq!(got, error_frame("PG_READ_ONLY_MESSAGE_TOO_LARGE"));
    }

    fn tmpdir(tag: &str) -> std::path::PathBuf {
        let d = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("pgproxy-test-{}", tag));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn write_creds(dir: &std::path::Path, json: &str) -> std::path::PathBuf {
        let p = dir.join("pg-credentials.json");
        std::fs::write(&p, json).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        p
    }

    fn cfg(connect_ms: u64) -> PgProxyConfig {
        PgProxyConfig {
            listen: "127.0.0.1:0".to_string(),
            connect_timeout_ms: connect_ms,
            idle_timeout_ms: 60_000,
            max_session_ms: 300_000,
            max_sessions: 8,
            max_sessions_per_binding: 4,
            max_sessions_per_tenant: None,
        }
    }

    fn proxy(
        dir: &std::path::Path,
        creds_json: &str,
        routes: &[(&str, &str, &str)],
        cfg: PgProxyConfig,
    ) -> Arc<PgProxy> {
        proxy_pooled(dir, creds_json, routes, cfg, None)
    }

    fn proxy_pooled(
        dir: &std::path::Path,
        creds_json: &str,
        routes: &[(&str, &str, &str)],
        cfg: PgProxyConfig,
        pool: Option<PoolConfig>,
    ) -> Arc<PgProxy> {
        // Existing fixtures are read+write bindings.
        let granted: Vec<(&str, &str, &str, bool, bool)> = routes
            .iter()
            .map(|(l, t, c)| (*l, *t, *c, true, true))
            .collect();
        proxy_pooled_grants(dir, creds_json, &granted, cfg, pool)
    }

    /// Like `proxy_pooled` but each route carries its signed
    /// permissions `(label, tenant, credential_ref, read, write)`.
    fn proxy_pooled_grants(
        dir: &std::path::Path,
        creds_json: &str,
        routes: &[(&str, &str, &str, bool, bool)],
        cfg: PgProxyConfig,
        pool: Option<PoolConfig>,
    ) -> Arc<PgProxy> {
        let creds_path = write_creds(dir, creds_json);
        let creds = Arc::new(crate::pg::PgCredentialStore::new(creds_path));
        let desired = Arc::new(FileDesiredStore::new(
            dir.join("desired-absent"),
            "cell-test",
            vec![],
            1,
        ));
        let p = PgProxy::new_unrestricted_for_test(cfg, pool, creds, desired);
        p.set_routes(
            routes
                .iter()
                .map(|(l, t, c, read, write)| {
                    (
                        l.to_string(),
                        Route {
                            tenant: t.to_string(),
                            credential_ref: c.to_string(),
                            permissions: snapshot_protocol::compute_desired::BindingPermissions {
                                read: *read,
                                write: *write,
                            },
                        },
                    )
                })
                .collect(),
        );
        p
    }

    const TCP_CREDS: &str = r#"{"tenants":{"team-a":{"ref-1":{"token":"t","endpoint":"http://gw","tenantSlug":"team-a-x","credentialVersion":1,"readOnly":false,"tcp":{"host":"127.0.0.1","port":1,"user":"u","password":"p","database":"d"}}}}}"#;

    fn desired_store_duplicate_hyperdrive_label(dir: &std::path::Path) -> Arc<FileDesiredStore> {
        let worker = |id: &str, binding_id: &str, credential_ref: &str, synthetic_host: &str| {
            serde_json::json!({
                "workerId": id,
                "name": id,
                "activeVersion": {
                    "versionId": format!("v-{id}-1"),
                    "artifactDigest": "0000000000000000000000000000000000000000000000000000000000000000",
                    "compatibilityDate": "2026-09-08",
                    "compatibilityFlags": [],
                },
                "bindings": [{
                    "type": "hyperdrive",
                    "name": "DB",
                    "bindingId": binding_id,
                    "syntheticHost": synthetic_host,
                    "credentialRef": credential_ref,
                    "permissions": {"read": true, "write": true},
                }],
                "routes": [],
                "crons": [],
                "quotas": {
                    "cpuMs": 50,
                    "memoryMb": 128,
                    "subrequests": 100,
                    "outboundConnections": 16,
                },
            })
        };
        let workers = [
            (
                "w-a",
                "ofhd:team-a:w-a:DB",
                "ref-1",
                "hdduplicate.hyperdrive.of.internal",
            ),
            (
                "w-b",
                "ofhd:team-a:w-b:DB",
                "ref-2",
                "hdduplicate.hyperdrive.of.internal",
            ),
            (
                "w-c",
                "ofhd:team-a:w-c:DB",
                "ref-3",
                "hdunique.hyperdrive.of.internal",
            ),
            // Two workers sharing one control-minted binding (same
            // label, same credential, same grant): one route, kept.
            (
                "w-d",
                "ofhd:team-a:DB",
                "ref-3",
                "hdshared.hyperdrive.of.internal",
            ),
            (
                "w-e",
                "ofhd:team-a:DB",
                "ref-3",
                "hdshared.hyperdrive.of.internal",
            ),
        ]
        .map(|(id, binding_id, credential_ref, synthetic_host)| {
            worker(id, binding_id, credential_ref, synthetic_host)
        });
        let payload: snapshot_protocol::compute_desired::ComputeDesired =
            serde_json::from_value(serde_json::json!({
                "schemaVersion": 1,
                "cellId": "cell-test",
                "revision": 1,
                "tenants": [{
                    "tenantId": "team-a",
                    "workers": workers,
                }],
            }))
            .expect("desired payload decodes");
        let key =
            snapshot_protocol::envelope::SigningKey::from_seed(&[41u8; 32]).expect("seeded key");
        let now = chrono::Utc::now();
        let scope = snapshot_protocol::compute_desired::cell_scope("cell-test");
        let signed = snapshot_protocol::envelope::sign(
            &snapshot_protocol::envelope::SignParams {
                kind: snapshot_protocol::compute_desired::KIND,
                scope: &scope,
                revision: 1,
                issued_at: now,
                expires_at: now + chrono::Duration::minutes(30),
                payload: &payload,
            },
            &key,
        )
        .expect("sign desired");
        let store = Arc::new(FileDesiredStore::new(
            dir.join("desired.json"),
            "cell-test",
            vec![key.trusted_key()],
            1,
        ));
        store
            .load_bytes(&signed.bytes, now)
            .expect("verify and load desired");
        store
    }

    async fn connect_preamble(proxy: &Arc<PgProxy>, preamble: &str) -> tokio::net::TcpStream {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let px = Arc::clone(proxy);
        tokio::spawn(async move { px.serve(listener).await });
        let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
        tokio::io::AsyncWriteExt::write_all(&mut c, preamble.as_bytes())
            .await
            .unwrap();
        c
    }

    fn creds_json(port: u16) -> String {
        format!(
            r#"{{"tenants":{{"team-a":{{"ref-1":{{"token":"t","endpoint":"http://gw","tenantSlug":"team-a-x","credentialVersion":1,"readOnly":false,"tcp":{{"host":"127.0.0.1","port":{port},"user":"u","password":"p","database":"d"}}}}}}}}}}"#
        )
    }

    fn pool_cfg(max: usize, acquire: u64) -> PoolConfig {
        PoolConfig {
            max_connections: max,
            max_connections_per_tenant: None,
            acquire_timeout_ms: acquire,
            idle_timeout_ms: 60_000,
            max_lifetime_ms: 300_000,
            reset_on_return: true,
        }
    }

    async fn serve_proxy(proxy: &Arc<PgProxy>) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let px = Arc::clone(proxy);
        tokio::spawn(async move { px.serve(listener).await });
        addr
    }

    /// Framed client-side read up to (and including) the next
    /// ReadyForQuery — the proxy speaks plain pg-wire to the client.
    async fn read_to_ready(c: &mut TcpStream) -> Vec<(u8, Vec<u8>)> {
        let mut acc = Vec::new();
        let mut cursor = 0usize;
        let mut frames = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = match tokio::time::timeout(Duration::from_secs(5), c.read(&mut buf)).await {
                Ok(Ok(0)) | Err(_) => return frames,
                Ok(Ok(n)) => n,
                Ok(Err(_)) => return frames,
            };
            acc.extend_from_slice(&buf[..n]);
            while acc.len() >= cursor + 5 {
                let tag = acc[cursor];
                let len =
                    u32::from_be_bytes(acc[cursor + 1..cursor + 5].try_into().unwrap()) as usize;
                if len < 4 || acc.len() < cursor + 1 + len {
                    break;
                }
                let body = acc[cursor + 5..cursor + 1 + len].to_vec();
                cursor += 1 + len;
                frames.push((tag, body));
                if tag == b'Z' {
                    return frames;
                }
            }
        }
    }

    /// Open the session up to `ReadyForQuery` (preamble + v3 startup).
    async fn open_session(addr: std::net::SocketAddr, label: &str) -> TcpStream {
        let mut c = TcpStream::connect(addr).await.unwrap();
        let frames = startup_frames(&mut c, label).await;
        assert!(
            frames.iter().any(|(t, _)| *t == b'Z'),
            "proxy never admitted the session"
        );
        c
    }

    /// Send the preamble and startup packet; return the proxy's answer
    /// up to ReadyForQuery (or until the socket closes).
    async fn startup_frames(c: &mut TcpStream, label: &str) -> Vec<(u8, Vec<u8>)> {
        c.write_all(format!("OF-PG1 {label}\n").as_bytes())
            .await
            .unwrap();
        let mut body = Vec::new();
        for kv in ["user", "of-hd", "database", "of"] {
            body.extend_from_slice(kv.as_bytes());
            body.push(0);
        }
        body.push(0);
        let mut startup = Vec::new();
        startup.extend_from_slice(&((body.len() + 8) as u32).to_be_bytes());
        startup.extend_from_slice(&PROTO_V3.to_be_bytes());
        startup.extend_from_slice(&body);
        c.write_all(&startup).await.unwrap();
        read_to_ready(c).await
    }

    async fn query(c: &mut TcpStream, sql: &str) -> Vec<(u8, Vec<u8>)> {
        let mut q = vec![b'Q'];
        q.extend_from_slice(&((sql.len() + 5) as u32).to_be_bytes());
        q.extend_from_slice(sql.as_bytes());
        q.push(0);
        c.write_all(&q).await.unwrap();
        read_to_ready(c).await
    }

    async fn terminate(c: TcpStream) {
        let mut c = c;
        let _ = c.write_all(&[b'X', 0, 0, 0, 4]).await;
        let _ = c.shutdown().await;
    }

    #[tokio::test]
    async fn duplicate_hyperdrive_labels_are_refused() {
        let dir = tmpdir("duplicate-label");
        let tcp = serde_json::json!({
            "host": "127.0.0.1",
            "port": 1,
            "user": "u",
            "password": "p",
            "database": "d",
        });
        let credential = |tcp: serde_json::Value| {
            serde_json::json!({
                "token": "t",
                "endpoint": "http://gw",
                "tenantSlug": "team-a-x",
                "credentialVersion": 1,
                "readOnly": false,
                "tcp": tcp,
            })
        };
        let creds_json = serde_json::json!({
            "tenants": {
                "team-a": {
                    "ref-1": credential(tcp.clone()),
                    "ref-2": credential(tcp.clone()),
                    "ref-3": credential(tcp),
                },
            },
        })
        .to_string();
        let creds_path = write_creds(&dir, &creds_json);
        let creds = Arc::new(crate::pg::PgCredentialStore::new(creds_path));
        let desired = desired_store_duplicate_hyperdrive_label(&dir);
        let proxy = PgProxy::new(cfg(2_000), None, creds, desired);
        assert!(!proxy.routes().contains_key("hdduplicate"));
        assert!(proxy.routes().contains_key("hdunique"));
        assert!(
            proxy.routes().contains_key("hdshared"),
            "identical routes under one label must stay routed"
        );

        let addr = serve_proxy(&proxy).await;
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(b"OF-PG1 hdduplicate\n").await.unwrap();
        let frames = read_to_ready(&mut c).await;
        let text: String = frames
            .iter()
            .filter(|(tag, _)| *tag == b'E')
            .flat_map(|(_, body)| body.clone())
            .map(char::from)
            .collect();
        assert!(
            text.contains("PG_BINDING_UNKNOWN"),
            "duplicate label must be refused as unknown, got {text:?}"
        );
    }

    #[tokio::test]
    async fn pooled_sessions_share_one_backend_connection() {
        let dir = tmpdir("pool-reuse");
        let (pg_port, mock) = crate::pgmock::backend().await;
        let proxy = proxy_pooled(
            &dir,
            &creds_json(pg_port),
            &[("lbl1", "team-a", "ref-1")],
            cfg(2000),
            Some(pool_cfg(1, 2_000)),
        );
        let addr = serve_proxy(&proxy).await;

        let mut c = open_session(addr, "lbl1").await;
        query(&mut c, "SELECT 42").await;
        terminate(c).await;

        let mut c = open_session(addr, "lbl1").await;
        query(&mut c, "SELECT 43").await;
        terminate(c).await;

        assert_eq!(
            mock.accepted(),
            1,
            "both sessions ran on one backend connection"
        );
        let stmts = mock.statements();
        let reset = stmts.iter().position(|s| s == "DISCARD ALL");
        let second = stmts.iter().position(|s| s == "SELECT 43");
        assert_eq!(mock.resets(), 1, "the returned session was reset");
        assert!(
            matches!((reset, second), (Some(r), Some(s)) if r < s),
            "DISCARD ALL must run before the next session: {stmts:?}"
        );
        // The client's Terminate is swallowed, never forwarded: the
        // backend socket outlives the client session.
        assert!(!stmts.iter().any(|s| s == "X"));
    }

    #[tokio::test]
    async fn capacity_denies_the_queued_session_with_the_pool_error() {
        let dir = tmpdir("pool-deny");
        let (pg_port, _mock) = crate::pgmock::backend().await;
        let proxy = proxy_pooled(
            &dir,
            &creds_json(pg_port),
            &[("lbl1", "team-a", "ref-1")],
            cfg(2000),
            Some(pool_cfg(1, 150)),
        );
        let addr = serve_proxy(&proxy).await;

        // Session A holds the only backend connection.
        let mut a = open_session(addr, "lbl1").await;
        query(&mut a, "SELECT 1").await;

        let mut b = TcpStream::connect(addr).await.unwrap();
        b.write_all(b"OF-PG1 lbl1\n").await.unwrap();
        let mut body = Vec::new();
        for kv in ["user", "of-hd", "database", "of"] {
            body.extend_from_slice(kv.as_bytes());
            body.push(0);
        }
        body.push(0);
        let mut startup = Vec::new();
        startup.extend_from_slice(&((body.len() + 8) as u32).to_be_bytes());
        startup.extend_from_slice(&PROTO_V3.to_be_bytes());
        startup.extend_from_slice(&body);
        b.write_all(&startup).await.unwrap();
        let frames = read_to_ready(&mut b).await;
        let error: Vec<u8> = frames
            .iter()
            .filter(|(t, _)| *t == b'E')
            .flat_map(|(_, body)| body.clone())
            .collect();
        let text = String::from_utf8_lossy(&error);
        assert!(
            text.contains("hyperdrive: connection limit reached"),
            "want the typed pool denial, got {text:?} ({frames:?})"
        );
        assert!(text.contains("53300"), "want SQLSTATE 53300: {text:?}");
        terminate(a).await;
    }

    #[tokio::test]
    async fn a_second_tenant_gets_its_own_backend_connection() {
        let dir = tmpdir("pool-tenant");
        let (pg_port, mock) = crate::pgmock::backend().await;
        let creds = format!(
            r#"{{"tenants":{{"team-a":{{"ref-1":{{"token":"t","endpoint":"http://gw","tenantSlug":"team-a-x","credentialVersion":1,"readOnly":false,"tcp":{{"host":"127.0.0.1","port":{pg_port},"user":"u","password":"p","database":"d"}}}}}},"team-b":{{"ref-1":{{"token":"t","endpoint":"http://gw","tenantSlug":"team-b-x","credentialVersion":1,"readOnly":false,"tcp":{{"host":"127.0.0.1","port":{pg_port},"user":"u","password":"p","database":"d"}}}}}}}}}}"#
        );
        let proxy = proxy_pooled(
            &dir,
            &creds,
            &[("lbla", "team-a", "ref-1"), ("lblb", "team-b", "ref-1")],
            cfg(2000),
            Some(pool_cfg(4, 2_000)),
        );
        let addr = serve_proxy(&proxy).await;

        let mut a = open_session(addr, "lbla").await;
        query(&mut a, "SET application_name = 'leak'").await;
        terminate(a).await;

        let mut b = open_session(addr, "lblb").await;
        query(&mut b, "SELECT 43").await;
        terminate(b).await;

        assert_eq!(
            mock.accepted(),
            2,
            "tenant is part of the pool key: no shared session state"
        );
    }

    #[tokio::test]
    async fn the_pool_queue_outlives_the_handshake_deadline() {
        // connect_timeout_ms is deliberately shorter than acquireTimeoutMs:
        // a saturated pool must answer with the typed pool denial, not
        // with PG_HANDSHAKE_TIMEOUT.
        let dir = tmpdir("pool-deadline");
        let (pg_port, _mock) = crate::pgmock::backend().await;
        let proxy = proxy_pooled(
            &dir,
            &creds_json(pg_port),
            &[("lbl1", "team-a", "ref-1")],
            cfg(150),
            Some(pool_cfg(1, 600)),
        );
        let addr = serve_proxy(&proxy).await;

        let mut a = open_session(addr, "lbl1").await;
        query(&mut a, "SELECT 1").await;

        let started = Instant::now();
        let mut b = TcpStream::connect(addr).await.unwrap();
        b.write_all(b"OF-PG1 lbl1\n").await.unwrap();
        let mut body = Vec::new();
        for kv in ["user", "of-hd", "database", "of"] {
            body.extend_from_slice(kv.as_bytes());
            body.push(0);
        }
        body.push(0);
        let mut startup = Vec::new();
        startup.extend_from_slice(&((body.len() + 8) as u32).to_be_bytes());
        startup.extend_from_slice(&PROTO_V3.to_be_bytes());
        startup.extend_from_slice(&body);
        b.write_all(&startup).await.unwrap();
        let frames = read_to_ready(&mut b).await;
        let text: String = frames
            .iter()
            .filter(|(t, _)| *t == b'E')
            .flat_map(|(_, body)| body.clone())
            .map(char::from)
            .collect();
        assert!(
            text.contains("hyperdrive: connection limit reached"),
            "want the pool denial, got {text:?}"
        );
        assert!(
            started.elapsed() >= Duration::from_millis(500),
            "the queue must run its own acquireTimeoutMs ({:?})",
            started.elapsed()
        );
        terminate(a).await;
    }

    #[tokio::test]
    async fn without_a_pool_a_session_still_relays() {
        let dir = tmpdir("direct");
        let (pg_port, mock) = crate::pgmock::backend().await;
        let proxy = proxy_pooled(
            &dir,
            &creds_json(pg_port),
            &[("lbl1", "team-a", "ref-1")],
            cfg(2_000),
            None,
        );
        assert!(proxy.pool().is_none());
        let addr = serve_proxy(&proxy).await;
        for _ in 0..2 {
            let mut c = open_session(addr, "lbl1").await;
            let reply = query(&mut c, "SELECT 1").await;
            assert!(reply.iter().any(|(t, _)| *t == b'Z'));
            terminate(c).await;
        }
        // No pooling: every session dials its own backend connection.
        assert_eq!(mock.accepted(), 2);
        assert_eq!(mock.resets(), 0);
    }

    fn slots(proxy: &PgProxy) -> (usize, usize) {
        let pb = proxy.per_binding.lock().unwrap();
        let total: usize = pb.values().sum();
        (total, proxy.global.available_permits())
    }

    #[tokio::test]
    async fn handshake_stall_after_preamble_releases_slots() {
        let dir = tmpdir("hs-stall");
        let proxy = proxy(&dir, TCP_CREDS, &[("lbl1", "team-a", "ref-1")], cfg(120));
        let _c = connect_preamble(
            &proxy,
            "OF-PG1 lbl1
",
        )
        .await;
        // Wait for the slot to be taken… then silence → handshake timeout.
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(slots(&proxy).0, 1);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(slots(&proxy).0, 0);
        assert_eq!(slots(&proxy).1, 8);
    }

    #[tokio::test]
    async fn handshake_stall_after_sslrequest_releases_slots() {
        let dir = tmpdir("hs-ssl");
        let proxy = proxy(&dir, TCP_CREDS, &[("lbl1", "team-a", "ref-1")], cfg(120));
        let mut c = connect_preamble(
            &proxy,
            "OF-PG1 lbl1
",
        )
        .await;
        // SSLRequest: len=8, code=80877103.
        tokio::io::AsyncWriteExt::write_all(
            &mut c,
            &8u32
                .to_be_bytes()
                .into_iter()
                .chain(80877103u32.to_be_bytes())
                .collect::<Vec<u8>>(),
        )
        .await
        .unwrap();
        let mut one = [0u8; 1];
        tokio::io::AsyncReadExt::read_exact(&mut c, &mut one)
            .await
            .unwrap();
        assert_eq!(one[0], b'N');
        // Silence → handshake timeout frees slots.
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert_eq!(slots(&proxy).0, 0);
        assert_eq!(slots(&proxy).1, 8);
    }

    #[tokio::test]
    async fn handshake_unresponsive_upstream_releases_slots() {
        let dir = tmpdir("hs-upstream");
        // Upstream accepts but never responds.
        let ul = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let uaddr = ul.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((s, _)) = ul.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let _s = s;
                    tokio::time::sleep(Duration::from_secs(30)).await
                });
            }
        });
        let creds = format!(
            r#"{{"tenants":{{"team-a":{{"ref-1":{{"token":"t","endpoint":"http://gw","tenantSlug":"team-a-x","credentialVersion":1,"readOnly":false,"tcp":{{"host":"127.0.0.1","port":{},"user":"u","password":"p","database":"d"}}}}}}}}}}"#,
            uaddr.port()
        );
        let proxy = proxy(&dir, &creds, &[("lbl1", "team-a", "ref-1")], cfg(120));
        let mut c = connect_preamble(
            &proxy,
            "OF-PG1 lbl1
",
        )
        .await;
        // Valid v3 startup frame so we reach upstream_handshake.
        let mut body = b"user\0w\0database\0d\0\0".to_vec();
        let mut fr = Vec::new();
        fr.extend_from_slice(&((body.len() + 8) as u32).to_be_bytes());
        fr.extend_from_slice(&196608u32.to_be_bytes());
        fr.append(&mut body);
        tokio::io::AsyncWriteExt::write_all(&mut c, &fr)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(slots(&proxy).0, 1);
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert_eq!(slots(&proxy).0, 0);
        assert_eq!(slots(&proxy).1, 8);
    }

    #[tokio::test]
    async fn migration_read_only_denied_typed() {
        let dir = tmpdir("hs-mro");
        let creds = r#"{"tenants":{"team-a":{"ref-1":{"token":"t","endpoint":"http://gw","tenantSlug":"team-a-x","credentialVersion":1,"readOnly":true,"tcpBlocked":"migration_read_only"}}}}"#;
        let proxy = proxy(&dir, creds, &[("lbl1", "team-a", "ref-1")], cfg(2000));
        let mut c = connect_preamble(
            &proxy,
            "OF-PG1 lbl1
",
        )
        .await;
        // Deny arrives right after the preamble (before startup).
        let mut got = vec![0u8; 128];
        let mut acc = Vec::new();
        loop {
            let n = tokio::time::timeout(
                Duration::from_millis(300),
                tokio::io::AsyncReadExt::read(&mut c, &mut got),
            )
            .await;
            match n {
                Err(_) => break,
                Ok(Err(_)) | Ok(Ok(0)) => break,
                Ok(Ok(n)) => acc.extend_from_slice(&got[..n]),
            }
            if acc.len() > 5
                && acc.len() >= 5 + u32::from_be_bytes(acc[1..5].try_into().unwrap()) as usize
            {
                break;
            }
        }
        assert!(
            acc.windows(b"PG_MIGRATION_READ_ONLY".len())
                .any(|w| w == b"PG_MIGRATION_READ_ONLY"),
            "want typed deny, got {:?}",
            String::from_utf8_lossy(&acc)
        );
        assert_eq!(slots(&proxy).0, 0);
        assert_eq!(slots(&proxy).1, 8);
    }

    #[tokio::test]
    async fn read_only_binding_pins_backend_and_rejects_without_ending_the_session() {
        let dir = tmpdir("grant-ro");
        let (pg_port, mock) = crate::pgmock::backend().await;
        let proxy = proxy_pooled_grants(
            &dir,
            &creds_json(pg_port),
            &[("lblro", "team-a", "ref-1", true, false)],
            cfg(2000),
            Some(pool_cfg(4, 2_000)),
        );
        let addr = serve_proxy(&proxy).await;

        let mut c = open_session(addr, "lblro").await;
        query(&mut c, "SELECT 42").await;
        let stmts = mock.statements();
        let pin = stmts
            .iter()
            .position(|s| s == PIN_READ_ONLY_ON)
            .expect("backend pinned read-only before client_ready");
        let select = stmts.iter().position(|s| s == "SELECT 42").unwrap();
        assert!(pin < select, "pin must precede client traffic: {stmts:?}");

        // A statement outside the allowlist gets an ordinary error and
        // never reaches the backend as written; the session goes on.
        let frames = query(&mut c, "SET default_transaction_read_only = off").await;
        let text: Vec<u8> = frames
            .iter()
            .filter(|(t, _)| *t == b'E')
            .flat_map(|(_, body)| body.clone())
            .collect();
        assert!(
            text.windows(b"PG_READ_ONLY_VIOLATION".len())
                .any(|w| w == b"PG_READ_ONLY_VIOLATION"),
            "want the violation error, got {frames:?}"
        );
        assert!(
            !mock
                .statements()
                .iter()
                .any(|s| s.contains("transaction_read_only = off;")
                    || s == "SET default_transaction_read_only = off"),
            "rejected statement must not be forwarded: {:?}",
            mock.statements()
        );
        let frames = query(&mut c, "SELECT 43").await;
        assert!(frames.iter().all(|(t, _)| *t != b'E'), "{frames:?}");

        // An oversized message ends the session with a typed FATAL
        // frame and the backend is discarded, not pooled.
        let mut header = vec![b'Q'];
        header.extend_from_slice(&((pgreadonly::READ_ONLY_BUFFER_MAX as u32) + 64).to_be_bytes());
        c.write_all(&header).await.unwrap();
        let mut got = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), c.read_to_end(&mut got)).await;
        assert_eq!(got, error_frame("PG_READ_ONLY_MESSAGE_TOO_LARGE"));
        drop(c);

        let mut c = open_session(addr, "lblro").await;
        query(&mut c, "SELECT 44").await;
        terminate(c).await;
        assert_eq!(mock.accepted(), 2, "killed backend must not be reused");
    }

    #[tokio::test]
    async fn read_only_pin_fails_closed_without_parameter_status() {
        let dir = tmpdir("grant-ro-noreport");
        let (pg_port, mock) = crate::pgmock::backend().await;
        mock.suppress_reports(true);
        let proxy = proxy_pooled_grants(
            &dir,
            &creds_json(pg_port),
            &[("lblro", "team-a", "ref-1", true, false)],
            cfg(2000),
            Some(pool_cfg(4, 2_000)),
        );
        let addr = serve_proxy(&proxy).await;
        let mut c = TcpStream::connect(addr).await.unwrap();
        let frames = startup_frames(&mut c, "lblro").await;
        let text: Vec<u8> = frames.iter().flat_map(|(_, b)| b.clone()).collect();
        assert!(
            text.windows(b"PG_READ_ONLY_UNAVAILABLE".len())
                .any(|w| w == b"PG_READ_ONLY_UNAVAILABLE"),
            "want typed setup failure, got {frames:?}"
        );
    }

    #[tokio::test]
    async fn credential_read_only_pins_even_when_the_binding_allows_writes() {
        let dir = tmpdir("grant-cred-ro");
        let (pg_port, mock) = crate::pgmock::backend().await;
        // Binding says read+write; the credential payload says
        // readOnly. The intersection wins (direct dial, no pool).
        let creds = format!(
            r#"{{"tenants":{{"team-a":{{"ref-1":{{"token":"t","endpoint":"http://gw","tenantSlug":"team-a-x","credentialVersion":1,"readOnly":true,"tcp":{{"host":"127.0.0.1","port":{pg_port},"user":"u","password":"p","database":"d"}}}}}}}}}}"#
        );
        let proxy = proxy(&dir, &creds, &[("lbl1", "team-a", "ref-1")], cfg(2000));
        let addr = serve_proxy(&proxy).await;

        let mut c = open_session(addr, "lbl1").await;
        query(&mut c, "SELECT 1").await;
        terminate(c).await;
        assert!(
            mock.statements()
                .iter()
                .any(|s| s == "SET default_transaction_read_only = on"),
            "credential readOnly must pin the backend: {:?}",
            mock.statements()
        );
    }

    #[tokio::test]
    async fn write_only_binding_is_denied_typed_and_other_tenant_is_unaffected() {
        let dir = tmpdir("grant-write-only");
        let (pg_port, mock) = crate::pgmock::backend().await;
        // Two dummy tenants sharing one mock upstream endpoint:
        // team-a read+write, team-b write-only (read=false). The
        // write-only binding must get no session at all.
        let creds = format!(
            r#"{{"tenants":{{"team-a":{{"ref-1":{{"token":"t","endpoint":"http://gw","tenantSlug":"team-a-x","credentialVersion":1,"readOnly":false,"tcp":{{"host":"127.0.0.1","port":{pg_port},"user":"u","password":"p","database":"d"}}}}}},"team-b":{{"ref-1":{{"token":"t","endpoint":"http://gw","tenantSlug":"team-b-x","credentialVersion":1,"readOnly":false,"tcp":{{"host":"127.0.0.1","port":{pg_port},"user":"u","password":"p","database":"d"}}}}}}}}}}"#
        );
        let proxy = proxy_pooled_grants(
            &dir,
            &creds,
            &[
                ("lbla", "team-a", "ref-1", true, true),
                ("lblb", "team-b", "ref-1", false, true),
            ],
            cfg(2000),
            Some(pool_cfg(4, 2_000)),
        );
        let addr = serve_proxy(&proxy).await;

        let mut a = open_session(addr, "lbla").await;
        query(&mut a, "SELECT 1").await;
        assert_eq!(mock.accepted(), 1);

        // Team-b's deny arrives right after the preamble.
        let mut b = TcpStream::connect(addr).await.unwrap();
        b.write_all(b"OF-PG1 lblb\n").await.unwrap();
        let mut got = vec![0u8; 128];
        let mut acc = Vec::new();
        loop {
            let n = tokio::time::timeout(
                Duration::from_millis(500),
                tokio::io::AsyncReadExt::read(&mut b, &mut got),
            )
            .await;
            match n {
                Err(_) => break,
                Ok(Err(_)) | Ok(Ok(0)) => break,
                Ok(Ok(n)) => acc.extend_from_slice(&got[..n]),
            }
            if acc
                .windows(b"PG_PERMISSION_DENIED".len())
                .any(|w| w == b"PG_PERMISSION_DENIED")
            {
                break;
            }
        }
        assert!(
            acc.windows(b"PG_PERMISSION_DENIED".len())
                .any(|w| w == b"PG_PERMISSION_DENIED"),
            "want typed permission deny, got {:?}",
            String::from_utf8_lossy(&acc)
        );
        assert_eq!(
            mock.accepted(),
            1,
            "denied tenant must never dial the upstream"
        );
        terminate(a).await;
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(slots(&proxy), (0, 8));
    }

    #[tokio::test]
    async fn read_only_and_read_write_sessions_never_share_a_backend() {
        let dir = tmpdir("grant-pool-split");
        let (pg_port, mock) = crate::pgmock::backend().await;
        // Same tenant, same credential, same upstream user/database —
        // only the signed permissions differ between the labels.
        let proxy = proxy_pooled_grants(
            &dir,
            &creds_json(pg_port),
            &[
                ("lblro", "team-a", "ref-1", true, false),
                ("lblrw", "team-a", "ref-1", true, true),
            ],
            cfg(2000),
            Some(pool_cfg(4, 2_000)),
        );
        let addr = serve_proxy(&proxy).await;

        let mut ro = open_session(addr, "lblro").await;
        query(&mut ro, "SELECT 1").await;
        terminate(ro).await;

        let mut rw = open_session(addr, "lblrw").await;
        query(&mut rw, "SELECT 2").await;
        terminate(rw).await;
        assert_eq!(
            mock.accepted(),
            2,
            "read-only grant is pool-key material: separate backends"
        );
        assert_eq!(
            mock.statements()
                .iter()
                .filter(|s| *s == "SET default_transaction_read_only = on")
                .count(),
            1,
            "only the read-only checkout is pinned: {:?}",
            mock.statements()
        );

        // A second read-only session reuses the read-only backend
        // (still one dial per grant) and is pinned again, because
        // checkin's DISCARD ALL cleared the mode while parked.
        let mut ro = open_session(addr, "lblro").await;
        query(&mut ro, "SELECT 3").await;
        terminate(ro).await;
        assert_eq!(mock.accepted(), 2);
        assert_eq!(
            mock.statements()
                .iter()
                .filter(|s| *s == "SET default_transaction_read_only = on")
                .count(),
            2,
            "reuse is re-pinned per checkout: {:?}",
            mock.statements()
        );
    }

    /// #652 regression (pool half): one tenant holding its whole
    /// per-tenant pool share must not deny a second tenant a backend
    /// connection, and its own over-share session is refused with the
    /// typed pool error before any further upstream dial.
    #[tokio::test]
    async fn one_tenant_cannot_exhaust_the_pool_for_another_tenant() {
        let dir = tmpdir("pool-tenant-quota");
        let (pg_port, mock) = crate::pgmock::backend().await;
        let creds = format!(
            r#"{{"tenants":{{"team-a":{{"ref-1":{{"token":"t","endpoint":"http://gw","tenantSlug":"team-a-x","credentialVersion":1,"readOnly":false,"tcp":{{"host":"127.0.0.1","port":{pg_port},"user":"u","password":"p","database":"d"}}}}}},"team-b":{{"ref-1":{{"token":"t","endpoint":"http://gw","tenantSlug":"team-b-x","credentialVersion":1,"readOnly":false,"tcp":{{"host":"127.0.0.1","port":{pg_port},"user":"u","password":"p","database":"d"}}}}}}}}}}"#
        );
        let mut pool = pool_cfg(4, 250);
        pool.max_connections_per_tenant = Some(2);
        let proxy = proxy_pooled(
            &dir,
            &creds,
            &[("lbla", "team-a", "ref-1"), ("lblb", "team-b", "ref-1")],
            cfg(2000),
            Some(pool),
        );
        let addr = serve_proxy(&proxy).await;

        // The hog tenant holds its entire pool share concurrently.
        let mut a1 = open_session(addr, "lbla").await;
        query(&mut a1, "SELECT 1").await;
        let mut a2 = open_session(addr, "lbla").await;
        query(&mut a2, "SELECT 2").await;
        assert_eq!(mock.accepted(), 2);

        // The victim tenant is admitted while the hog is at its cap.
        let mut b = open_session(addr, "lblb").await;
        query(&mut b, "SELECT 3").await;
        assert_eq!(mock.accepted(), 3, "victim must get its own backend");

        // The hog's over-share session gets the typed pool denial and
        // never reaches the upstream.
        let mut hog = TcpStream::connect(addr).await.unwrap();
        hog.write_all(b"OF-PG1 lbla\n").await.unwrap();
        let mut body = Vec::new();
        for kv in ["user", "of-hd", "database", "of"] {
            body.extend_from_slice(kv.as_bytes());
            body.push(0);
        }
        body.push(0);
        let mut startup = Vec::new();
        startup.extend_from_slice(&((body.len() + 8) as u32).to_be_bytes());
        startup.extend_from_slice(&PROTO_V3.to_be_bytes());
        startup.extend_from_slice(&body);
        hog.write_all(&startup).await.unwrap();
        let frames = read_to_ready(&mut hog).await;
        let text: Vec<u8> = frames
            .iter()
            .filter(|(t, _)| *t == b'E')
            .flat_map(|(_, body)| body.clone())
            .collect();
        let text = String::from_utf8_lossy(&text);
        assert!(
            text.contains("hyperdrive: connection limit reached") && text.contains("53300"),
            "want the typed pool denial, got {text:?}"
        );
        assert_eq!(mock.accepted(), 3, "over-share session must not dial");

        terminate(a1).await;
        terminate(a2).await;
        terminate(b).await;
    }

    /// #652 regression (session half): a tenant with several bindings
    /// must not fill the global session semaphore. Its over-share
    /// session is refused typed before any upstream dial, the victim
    /// tenant is admitted, and ending the hog's sessions frees the
    /// per-tenant slots again.
    #[tokio::test]
    async fn one_tenant_cannot_fill_global_sessions_with_many_bindings() {
        let dir = tmpdir("session-tenant-quota");
        let (pg_port, mock) = crate::pgmock::backend().await;
        let creds = format!(
            r#"{{"tenants":{{"team-a":{{"ref-1":{{"token":"t","endpoint":"http://gw","tenantSlug":"team-a-x","credentialVersion":1,"readOnly":false,"tcp":{{"host":"127.0.0.1","port":{pg_port},"user":"u","password":"p","database":"d"}}}}}},"team-b":{{"ref-1":{{"token":"t","endpoint":"http://gw","tenantSlug":"team-b-x","credentialVersion":1,"readOnly":false,"tcp":{{"host":"127.0.0.1","port":{pg_port},"user":"u","password":"p","database":"d"}}}}}}}}}}"#
        );
        let mut proxy_cfg = cfg(2000);
        proxy_cfg.max_sessions = 4;
        proxy_cfg.max_sessions_per_binding = 4;
        proxy_cfg.max_sessions_per_tenant = Some(2);
        let proxy = proxy_pooled(
            &dir,
            &creds,
            &[
                ("lbla1", "team-a", "ref-1"),
                ("lbla2", "team-a", "ref-1"),
                ("lblb", "team-b", "ref-1"),
            ],
            proxy_cfg,
            None,
        );
        let addr = serve_proxy(&proxy).await;

        // The hog tenant fills its per-tenant share via two bindings.
        let mut a1 = open_session(addr, "lbla1").await;
        query(&mut a1, "SELECT 1").await;
        let mut a2 = open_session(addr, "lbla2").await;
        query(&mut a2, "SELECT 2").await;
        assert_eq!(mock.accepted(), 2);

        // A third hog session (either binding) is refused typed at
        // admission, before its startup is even read.
        let mut hog = TcpStream::connect(addr).await.unwrap();
        hog.write_all(b"OF-PG1 lbla1\n").await.unwrap();
        let frames = read_to_ready(&mut hog).await;
        let text: Vec<u8> = frames
            .iter()
            .filter(|(t, _)| *t == b'E')
            .flat_map(|(_, body)| body.clone())
            .collect();
        let text = String::from_utf8_lossy(&text);
        assert!(
            text.contains("PG_SESSION_LIMIT"),
            "want the typed session-limit denial, got {text:?}"
        );
        assert_eq!(mock.accepted(), 2, "over-share session must not dial");

        // The victim tenant still gets a session and a backend.
        let mut b = open_session(addr, "lblb").await;
        query(&mut b, "SELECT 3").await;
        assert_eq!(mock.accepted(), 3);

        terminate(a1).await;
        terminate(a2).await;
        terminate(b).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(slots(&proxy), (0, 4), "all slots freed at session end");
    }
}
