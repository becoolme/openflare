//! MIG-15 r3: per-process Hyperdrive session pool.
//!
//! One pool per `of-provider` process (the pg-wire proxy owns it).
//! Backend connections are keyed by
//! `(tenant, origin endpoint, user, database, read-only grant)`, so two
//! sessions of the same binding continue on the same authenticated
//! backend socket while a different tenant/database — or a session
//! whose binding grant differs in writability — can never inherit it.
//! The grant has to be key material: a read-only session's backend
//! runs with `default_transaction_read_only` on, and that session
//! state must never leak into (or be inherited by) a read-write one.
//!
//! Semantics — **session pooling only**:
//!
//! - A client session holds exactly one backend connection for its whole
//!   lifetime (no transaction multiplexing); the pool reuses that
//!   connection after the client leaves.
//! - `max_connections` bounds live backend sockets **per process**. With
//!   `N` replicas the cluster-wide ceiling is `N × max_connections`.
//! - One tenant may hold at most `max_connections_per_tenant` of those
//!   sockets (idle + in use, across all of its pool keys; default half
//!   of `max_connections` rounded up). A tenant at its share queues
//!   without holding a global slot and is denied after
//!   `acquire_timeout_ms`, so a single binding can never exhaust the
//!   shared pool for other tenants (#652). Reusing one of the tenant's
//!   own idle sockets needs no new share and is always allowed; a
//!   tenant at its share that parks idle sockets under another key
//!   (other binding or database) closes its own oldest one instead of
//!   queueing.
//! - Acquisition beyond the cap is queued for at most
//!   `acquire_timeout_ms`, then denied (`AcquireError::Timeout`) — never
//!   unbounded waiting.
//! - A connection is only pooled when the relay ended on a clean
//!   `ReadyForQuery` boundary with no client request outstanding
//!   ([`crate::pgwire::RelayState`]); anything else is closed.
//! - On return the session is rolled back if needed and `DISCARD ALL`-ed
//!   (`reset_on_return`); any failure closes the socket instead of
//!   handing dirty state to the next session.
//! - `idle_timeout_ms` reclaims unused sockets, `max_lifetime_ms` retires
//!   them even under steady use, and the checkout probe (`SELECT 1`)
//!   drops sockets that died while idle.
//!
//! The pool is in-memory only: a process restart drops every backend
//! connection, which is expected and never a correctness problem.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use tokio::io::{ReadHalf, WriteHalf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tracing::debug;

use crate::config::PoolConfig;
use crate::metrics::reg;
use crate::pg::PgTcpCredential;
use crate::pgwire::{self, UpstreamStream, WireError};

/// Idle-connection reaper cadence.
const REAP_MS: u64 = 2_000;

/// Identity of a reusable backend connection. Never contains secrets —
/// the password is not part of the key.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct PoolKey {
    tenant: String,
    endpoint: String,
    user: String,
    database: String,
    /// TLS posture of the dial — a `verify-full` session must never
    /// inherit the plaintext or unverified socket another mode opened
    /// against the same endpoint. The root-pin bytes ride along for
    /// the same reason (same mode, different CA pin, different trust
    /// decision baked into the parked connection).
    sslmode: Option<String>,
    sslrootcert: Option<String>,
    /// Effective writability of the session grant (`true` = the
    /// backend session runs read-only). A parked read-write socket
    /// must never serve a read-only session (its transaction mode
    /// is off) and vice versa (a read-only socket would silently
    /// reject a read-write session's writes after `DISCARD ALL`
    /// resets the mode only on the return path that may be off).
    read_only: bool,
}

impl PoolKey {
    /// `(tenant, origin endpoint, user, database, tls posture)` for a
    /// read-write grant — the granularity at which session state may
    /// be shared.
    pub fn new(tenant: &str, tcp: &PgTcpCredential) -> Self {
        Self::new_for_grant(tenant, tcp, false)
    }

    /// Same key with the session's effective read-only grant as key
    /// material.
    pub fn new_for_grant(tenant: &str, tcp: &PgTcpCredential, read_only: bool) -> Self {
        Self {
            tenant: tenant.to_string(),
            endpoint: format!("{}:{}", tcp.host, tcp.port),
            user: tcp.user.clone(),
            database: tcp.database.clone(),
            sslmode: tcp.sslmode.map(|m| m.as_str().to_string()),
            sslrootcert: tcp.sslrootcert.clone(),
            read_only,
        }
    }

    /// Tenant the connection belongs to (sweeper revocation).
    pub fn tenant(&self) -> &str {
        &self.tenant
    }
}

/// Why a connection was closed — bounded metric label.
#[derive(Clone, Copy, Debug)]
enum CloseReason {
    /// Probe or reset failed, or the client left mid-exchange.
    Broken,
    /// Idle longer than `idle_timeout_ms`.
    Idle,
    /// Older than `max_lifetime_ms`.
    Lifetime,
    /// Binding/tenant left desired state.
    TenantRevoked,
}

impl CloseReason {
    fn as_str(self) -> &'static str {
        match self {
            Self::Broken => "broken",
            Self::Idle => "idle",
            Self::Lifetime => "lifetime",
            Self::TenantRevoked => "tenant_revoked",
        }
    }
}

/// Acquire failures. `Timeout` is the bounded-queue denial; `Upstream`
/// is a dial/auth failure (never a silent fallback to an unpooled
/// connection).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AcquireError {
    /// `max_connections` reached, or the tenant already holds its
    /// per-tenant share, and nothing freed up within
    /// `acquire_timeout_ms`.
    Timeout,
    /// Dialling/authenticating a replacement backend failed.
    Upstream(WireError),
}

/// A checked-out backend connection. Dropping it without
/// [`ConnectionPool::checkin`] closes the socket (the permit goes back).
pub struct PooledConn {
    rd: ReadHalf<UpstreamStream>,
    wr: WriteHalf<UpstreamStream>,
    key: PoolKey,
    opened: Instant,
    /// Holds one `max_connections` slot for the socket's lifetime.
    _permit: OwnedSemaphorePermit,
    /// Holds one per-tenant share slot for the socket's lifetime.
    _tenant_slot: TenantSlot,
}

impl PooledConn {
    /// Backend read/write halves — one call so both borrows stay
    /// disjoint.
    pub fn halves(
        &mut self,
    ) -> (
        &mut ReadHalf<UpstreamStream>,
        &mut WriteHalf<UpstreamStream>,
    ) {
        (&mut self.rd, &mut self.wr)
    }
}

/// What the session learned about the connection when the client left.
#[derive(Clone, Copy, Debug)]
pub struct Checkin {
    /// Relay ended on a clean `ReadyForQuery` boundary.
    pub reusable: bool,
    /// Transaction status of that boundary (`None` before the first).
    pub ready_status: Option<u8>,
}

impl Checkin {
    /// The connection cannot be trusted — close it.
    pub fn discard() -> Self {
        Self {
            reusable: false,
            ready_status: None,
        }
    }
}

struct IdleConn {
    rd: ReadHalf<UpstreamStream>,
    wr: WriteHalf<UpstreamStream>,
    key: PoolKey,
    opened: Instant,
    idle_since: Instant,
    _permit: OwnedSemaphorePermit,
    _tenant_slot: TenantSlot,
}

#[derive(Default)]
struct PoolState {
    idle: HashMap<PoolKey, Vec<IdleConn>>,
}

/// One tenant's share of the pool, held for a backend socket's whole
/// lifetime (in use and while parked idle). Dropping the slot — socket
/// closed, discarded, reaped, evicted, or a checked-out connection
/// dropped without checkin — releases the share and wakes queued
/// acquisitions.
///
/// The count lives behind its own mutex, separate from
/// [`ConnectionPool::state`]: idle sockets are dropped while the state
/// lock is held (reaper, tenant eviction, expiry on checkout), so the
/// drop path must never lock the state or republish gauges from here.
struct TenantSlot {
    pool: Weak<ConnectionPool>,
    tenant: String,
}

impl Drop for TenantSlot {
    fn drop(&mut self) {
        if let Some(pool) = self.pool.upgrade() {
            pool.release_tenant_slot(&self.tenant);
        }
    }
}

/// Per-process session pool over `max_connections` backend sockets.
pub struct ConnectionPool {
    cfg: PoolConfig,
    /// Bound for dial/auth, probe and reset round trips.
    io_timeout: Duration,
    sem: Arc<Semaphore>,
    /// Wakes queued acquisitions when a socket is parked or closed (a
    /// permit is only freed by a close, so returns need their own
    /// signal).
    notify: tokio::sync::Notify,
    state: Mutex<PoolState>,
    /// Live sockets (idle + in use) reserved per tenant. Separate
    /// from `state` (see [`TenantSlot`]).
    tenant_live: Mutex<HashMap<String, usize>>,
    #[cfg(test)]
    allow_private_origin: bool,
    /// Rounds of the `acquire` loop, so tests can detect wakeup storms.
    #[cfg(test)]
    acquire_rounds: std::sync::atomic::AtomicUsize,
}

impl ConnectionPool {
    /// Build the pool. `io_timeout` bounds one dial, one probe and one
    /// reset statement (the proxy passes `connectTimeoutMs`).
    pub fn new(cfg: PoolConfig, io_timeout: Duration) -> Arc<Self> {
        let sem = Arc::new(Semaphore::new(cfg.max_connections));
        let pool = Arc::new(Self {
            cfg,
            io_timeout,
            sem,
            notify: tokio::sync::Notify::new(),
            state: Mutex::new(PoolState::default()),
            tenant_live: Mutex::new(HashMap::new()),
            #[cfg(test)]
            allow_private_origin: false,
            #[cfg(test)]
            acquire_rounds: std::sync::atomic::AtomicUsize::new(0),
        });
        pool.publish();
        pool
    }

    #[cfg(test)]
    pub(crate) fn new_unrestricted_for_test(cfg: PoolConfig, io_timeout: Duration) -> Arc<Self> {
        let sem = Arc::new(Semaphore::new(cfg.max_connections));
        let pool = Arc::new(Self {
            cfg,
            io_timeout,
            sem,
            notify: tokio::sync::Notify::new(),
            state: Mutex::new(PoolState::default()),
            tenant_live: Mutex::new(HashMap::new()),
            allow_private_origin: true,
            acquire_rounds: std::sync::atomic::AtomicUsize::new(0),
        });
        pool.publish();
        pool
    }

    /// Configuration in force.
    pub fn config(&self) -> &PoolConfig {
        &self.cfg
    }

    /// Borrow an idle connection for `key`, else dial one. Bounded by
    /// `acquire_timeout_ms`.
    pub async fn acquire(
        self: &Arc<Self>,
        key: &PoolKey,
        tcp: &PgTcpCredential,
    ) -> Result<PooledConn, AcquireError> {
        let started = Instant::now();
        let mut evicted = false;
        loop {
            #[cfg(test)]
            self.acquire_rounds
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            // Register for wakeups before looking at any pool state:
            // `notify_waiters` stores no permit, so a return, close or
            // share release landing between a check below and the wait
            // would otherwise be lost and the round would sleep until
            // the deadline.
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let tenant_capped = self.tenant_at_cap(key.tenant());
            // 1. Reuse an idle socket of this key (LIFO, expiry-checked).
            // Reuse needs no new tenant share: the parked socket already
            // counts against its tenant.
            if let Some(idle) = self.take_idle(key) {
                if let Some(conn) = self.try_reuse(idle, started, tenant_capped).await? {
                    return Ok(conn);
                }
            }
            // 2. A fresh dial needs a global permit and a tenant-share
            // slot. The permit is taken first and the share reserved
            // atomically under it, so a share is only ever reserved for
            // a dial that happens: an unused reservation never has to be
            // rolled back (and never wakes every queued acquisition). A
            // tenant at its share queues below without holding a global
            // permit, so other tenants keep theirs (#652).
            if !tenant_capped {
                if let Ok(permit) = self.sem.clone().try_acquire_owned() {
                    match self.try_reserve_tenant_slot(key.tenant()) {
                        Some(slot) => return self.dial(key, tcp, permit, slot, started).await,
                        // The last share was taken since the check: give
                        // the permit back and queue on the tenant cap.
                        None => {
                            drop(permit);
                            continue;
                        }
                    }
                }
                // 3. Full of idle sockets for other keys: reclaim the
                // oldest so a different tenant/database cannot starve a
                // new key until `idle_timeout_ms` elapses.
                if !evicted {
                    evicted = true;
                    if self.evict_oldest_idle(None) {
                        continue;
                    }
                }
            } else if self.evict_oldest_idle(Some(key)) {
                // 3b. At its share but parking idle sockets under other
                // keys (another binding or database): the tenant may
                // reclaim its own share instead of queueing. Every round
                // here closes a socket, so this cannot spin.
                continue;
            }
            // 4. Bounded queue: wake on a return (idle reuse), a
            // capacity free (close/expiry) or a tenant share freeing,
            // never indefinitely.
            let Some(wait_left) = self.acquire_left(started) else {
                return Err(self.acquire_timeout(started, tenant_capped));
            };
            if tenant_capped {
                tokio::select! {
                    _ = tokio::time::sleep(wait_left) => {
                        return Err(self.acquire_timeout(started, true));
                    }
                    _ = notified => {}
                }
                continue;
            }
            let permit = self.sem.clone().acquire_owned();
            tokio::select! {
                _ = tokio::time::sleep(wait_left) => return Err(self.acquire_timeout(started, false)),
                _ = notified => {}
                acquired = permit => match acquired {
                    Ok(permit) => {
                        // A return may have raced with the permit; prefer
                        // the parked socket over a new dial.
                        if let Some(idle) = self.take_idle(key) {
                            drop(permit);
                            if let Some(conn) = self
                                .try_reuse(idle, started, self.tenant_at_cap(key.tenant()))
                                .await?
                            {
                                return Ok(conn);
                            }
                            continue;
                        }
                        match self.try_reserve_tenant_slot(key.tenant()) {
                            Some(slot) => {
                                return self.dial(key, tcp, permit, slot, started).await;
                            }
                            // The last share was taken while queueing:
                            // drop the global permit and queue on the
                            // tenant cap until the deadline instead.
                            None => drop(permit),
                        }
                    }
                    // The semaphore is never closed; treat it as a denial.
                    Err(_) => return Err(self.acquire_timeout(started, false)),
                },
            }
        }
    }

    /// Live sockets (idle + in use) currently counted for `tenant`.
    fn tenant_live_count(&self, tenant: &str) -> usize {
        self.tenant_live
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(tenant)
            .copied()
            .unwrap_or(0)
    }

    fn tenant_at_cap(&self, tenant: &str) -> bool {
        self.tenant_live_count(tenant) >= self.cfg.effective_max_connections_per_tenant()
    }

    /// Atomically take one tenant-share slot, or `None` at the cap.
    fn try_reserve_tenant_slot(self: &Arc<Self>, tenant: &str) -> Option<TenantSlot> {
        let mut live = self.tenant_live.lock().unwrap_or_else(|e| e.into_inner());
        let n = live.entry(tenant.to_string()).or_insert(0);
        if *n >= self.cfg.effective_max_connections_per_tenant() {
            return None;
        }
        *n += 1;
        Some(TenantSlot {
            pool: Arc::downgrade(self),
            tenant: tenant.to_string(),
        })
    }

    fn release_tenant_slot(&self, tenant: &str) {
        {
            let mut live = self.tenant_live.lock().unwrap_or_else(|e| e.into_inner());
            let at_zero = match live.get_mut(tenant) {
                Some(n) => {
                    *n = n.saturating_sub(1);
                    *n == 0
                }
                None => false,
            };
            if at_zero {
                live.remove(tenant);
            }
        }
        // A queued acquisition may now fit under its tenant cap (and a
        // global permit freed with the same socket).
        self.notify.notify_waiters();
    }

    /// Return a connection after the client left. Rolls back an open
    /// transaction, resets session state (`reset_on_return`), and pools
    /// it — or closes it if any of that fails.
    pub async fn checkin(&self, mut conn: PooledConn, outcome: Checkin) {
        if !outcome.reusable {
            return self.close(conn, CloseReason::Broken);
        }
        // A transaction block left open by the client must never leak
        // into the next session, whatever `reset_on_return` says.
        if matches!(outcome.ready_status, Some(status) if status != b'I') {
            match self.run(&mut conn, "ROLLBACK").await {
                Ok(ready) if ready.status == b'I' => {}
                _ => return self.close(conn, CloseReason::Broken),
            }
        }
        if self.cfg.reset_on_return {
            match self.run(&mut conn, "DISCARD ALL").await {
                Ok(ready) if ready.status == b'I' && !ready.errored => {}
                _ => {
                    reg().inc("of_provider_pgproxy_pool_reset_failed_total", &[], 1.0);
                    return self.close(conn, CloseReason::Broken);
                }
            }
        }
        let PooledConn {
            rd,
            wr,
            key,
            opened,
            _permit,
            _tenant_slot,
        } = conn;
        let idle = IdleConn {
            rd,
            wr,
            key: key.clone(),
            opened,
            idle_since: Instant::now(),
            _permit,
            _tenant_slot,
        };
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.idle.entry(key).or_default().push(idle);
        }
        self.publish();
        // A queued acquisition waiting on this key can now be served
        // without a new dial.
        self.notify.notify_waiters();
    }

    /// Drop idle connections for tenants that left desired state — a
    /// revoked binding must not keep a live backend session around.
    pub fn evict_tenants(&self, live: &HashSet<String>) {
        let mut closed = 0usize;
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.idle.retain(|key, conns| {
                if live.contains(key.tenant()) {
                    return true;
                }
                closed += conns.len();
                false
            });
        }
        for _ in 0..closed {
            close_metric(CloseReason::TenantRevoked);
        }
        if closed > 0 {
            debug!(
                closed,
                "pgpool: idle connections dropped — tenant left desired state"
            );
            self.publish();
        }
    }

    /// Close idle connections past `idle_timeout_ms` / `max_lifetime_ms`.
    pub fn reap(&self) {
        let now = Instant::now();
        let cfg = self.cfg;
        let (mut idle_closed, mut lifetime_closed) = (0usize, 0usize);
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.idle.retain(|_, conns| {
                conns.retain(|c| match expired(c, now, &cfg) {
                    Some(CloseReason::Lifetime) => {
                        lifetime_closed += 1;
                        false
                    }
                    Some(_) => {
                        idle_closed += 1;
                        false
                    }
                    None => true,
                });
                !conns.is_empty()
            });
        }
        for _ in 0..idle_closed {
            close_metric(CloseReason::Idle);
        }
        for _ in 0..lifetime_closed {
            close_metric(CloseReason::Lifetime);
        }
        if idle_closed + lifetime_closed > 0 {
            self.publish();
        }
    }

    /// Reaper loop: bounded idle reclamation.
    pub async fn sweep(self: &Arc<Self>, mut shutdown: tokio::sync::watch::Receiver<bool>) {
        loop {
            tokio::select! {
                _ = shutdown.changed() => return,
                _ = tokio::time::sleep(Duration::from_millis(REAP_MS)) => {}
            }
            self.reap();
        }
    }

    // ------------------------------------------------------------ internals

    /// Probe a parked socket and hand it over, or close it when the
    /// health check fails (the caller then dials a replacement). The
    /// probe shares the caller's acquisition budget: a row of silently
    /// hung parked sockets may not multiply `io_timeout` past
    /// `acquire_timeout_ms`.
    async fn try_reuse(
        &self,
        idle: IdleConn,
        started: Instant,
        tenant_capped: bool,
    ) -> Result<Option<PooledConn>, AcquireError> {
        let Some(left) = self.acquire_left(started) else {
            return Err(self.acquire_timeout(started, tenant_capped));
        };
        match self.probe(idle, self.io_timeout.min(left)).await {
            Ok(conn) => {
                reg().inc("of_provider_pgproxy_pool_reused_total", &[], 1.0);
                self.observe_wait(started);
                Ok(Some(conn))
            }
            Err(_) => {
                // Died while idle — unless the probe consumed the whole
                // acquisition budget, in which case this is the documented
                // bounded-acquire denial rather than a broken socket.
                if self.acquire_left(started).is_none() {
                    return Err(self.acquire_timeout(started, tenant_capped));
                }
                close_metric(CloseReason::Broken);
                self.publish();
                Ok(None)
            }
        }
    }

    /// Time left in the acquisition budget; `None` once it is spent.
    fn acquire_left(&self, started: Instant) -> Option<Duration> {
        Duration::from_millis(self.cfg.acquire_timeout_ms)
            .checked_sub(started.elapsed())
            .filter(|left| !left.is_zero())
    }

    /// Dial + authenticate a replacement backend, holding the capacity
    /// slot it was admitted with.
    async fn dial(
        &self,
        key: &PoolKey,
        tcp: &PgTcpCredential,
        permit: OwnedSemaphorePermit,
        tenant_slot: TenantSlot,
        started: Instant,
    ) -> Result<PooledConn, AcquireError> {
        let Some(left) = self.acquire_left(started) else {
            return Err(self.acquire_timeout(started, false));
        };
        let connect_timeout = self.io_timeout.min(left);
        let connect_started = Instant::now();
        #[cfg(test)]
        let dialed = if self.allow_private_origin {
            pgwire::connect_unrestricted_for_test(tcp, connect_timeout).await
        } else {
            pgwire::connect(tcp, connect_timeout).await
        };
        #[cfg(not(test))]
        let dialed = pgwire::connect(tcp, connect_timeout).await;
        match dialed {
            Ok(conn) => {
                reg().observe(
                    "of_provider_pgproxy_upstream_connect_ms",
                    &[],
                    connect_started.elapsed().as_secs_f64() * 1000.0,
                );
                reg().inc("of_provider_pgproxy_pool_opened_total", &[], 1.0);
                self.observe_wait(started);
                Ok(PooledConn {
                    rd: conn.rd,
                    wr: conn.wr,
                    key: key.clone(),
                    opened: Instant::now(),
                    _permit: permit,
                    _tenant_slot: tenant_slot,
                })
            }
            Err(e) => {
                // Permit and tenant slot drop here, freeing both shares.
                drop(permit);
                drop(tenant_slot);
                self.publish();
                if self.acquire_left(started).is_none() {
                    Err(self.acquire_timeout(started, false))
                } else {
                    Err(AcquireError::Upstream(e))
                }
            }
        }
    }

    /// Health-check a reused socket with `SELECT 1` before handing it to
    /// a tenant session.
    async fn probe(&self, idle: IdleConn, timeout: Duration) -> Result<PooledConn, WireError> {
        let IdleConn {
            mut rd,
            mut wr,
            key,
            opened,
            _permit,
            _tenant_slot,
            ..
        } = idle;
        let ready = match tokio::time::timeout(
            timeout,
            pgwire::query(&mut rd, &mut wr, "SELECT 1"),
        )
        .await
        {
            Ok(Ok(ready)) => ready,
            _ => return Err(WireError::Connect),
        };
        if ready.status != b'I' || ready.errored {
            return Err(WireError::Protocol);
        }
        Ok(PooledConn {
            rd,
            wr,
            key,
            opened,
            _permit,
            _tenant_slot,
        })
    }

    /// One bounded statement on a checked-out connection.
    async fn run(
        &self,
        conn: &mut PooledConn,
        sql: &'static str,
    ) -> Result<pgwire::Ready, WireError> {
        match tokio::time::timeout(
            self.io_timeout,
            pgwire::query(&mut conn.rd, &mut conn.wr, sql),
        )
        .await
        {
            Ok(ready) => ready,
            Err(_) => Err(WireError::Connect),
        }
    }

    /// Pop the newest non-expired idle connection for `key`. Expired
    /// sockets are dropped (their permits free up immediately).
    fn take_idle(&self, key: &PoolKey) -> Option<IdleConn> {
        let now = Instant::now();
        let cfg = self.cfg;
        let mut closed = Vec::new();
        let taken = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let mut taken = None;
            if let Some(conns) = st.idle.get_mut(key) {
                while let Some(c) = conns.pop() {
                    match expired(&c, now, &cfg) {
                        Some(reason) => closed.push(reason),
                        None => {
                            taken = Some(c);
                            break;
                        }
                    }
                }
                if conns.is_empty() {
                    st.idle.remove(key);
                }
            }
            taken
        };
        for reason in closed {
            close_metric(reason);
        }
        self.publish();
        taken
    }

    /// Close the oldest idle connection of any key or, given `own`,
    /// only among the other keys of `own`'s tenant (a socket parked
    /// under `own` itself is reused, not evicted); `false` when there
    /// is no such idle socket.
    fn evict_oldest_idle(&self, own: Option<&PoolKey>) -> bool {
        let now = Instant::now();
        let victim = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let mut oldest: Option<(PoolKey, Instant)> = None;
            for (key, conns) in st.idle.iter() {
                if own.is_some_and(|own| key.tenant() != own.tenant() || key == own) {
                    continue;
                }
                let first_is_oldest = match conns.first() {
                    Some(c) => match &oldest {
                        Some((_, t)) => c.idle_since < *t,
                        None => true,
                    },
                    None => false,
                };
                if first_is_oldest {
                    oldest = Some((key.clone(), conns[0].idle_since));
                }
            }
            oldest.and_then(|(key, _)| {
                let conns = st.idle.get_mut(&key)?;
                let victim = if conns.is_empty() {
                    None
                } else {
                    Some(conns.remove(0))
                };
                if conns.is_empty() {
                    st.idle.remove(&key);
                }
                victim
            })
        };
        let Some(victim) = victim else {
            return false;
        };
        // An eviction that happens to hit an expired socket is still a
        // capacity reclaim; label it by its expiry when it has one.
        let reason = expired(&victim, now, &self.cfg).unwrap_or(CloseReason::Idle);
        drop(victim);
        close_metric(reason);
        self.publish();
        true
    }

    /// Close a checked-out connection: the permit (capacity slot) is
    /// released with the socket.
    fn close(&self, conn: PooledConn, reason: CloseReason) {
        close_metric(reason);
        drop(conn);
        self.publish();
        self.notify.notify_waiters();
    }

    fn acquire_timeout(&self, started: Instant, tenant_quota: bool) -> AcquireError {
        if tenant_quota {
            reg().inc("of_provider_pgproxy_pool_tenant_quota_total", &[], 1.0);
        } else {
            reg().inc("of_provider_pgproxy_pool_acquire_timeout_total", &[], 1.0);
        }
        self.observe_wait(started);
        AcquireError::Timeout
    }

    fn observe_wait(&self, started: Instant) {
        reg().observe(
            "of_provider_pgproxy_pool_acquire_wait_ms",
            &[],
            started.elapsed().as_secs_f64() * 1000.0,
        );
    }

    /// Publish `pool_in_use` / `pool_idle` from one snapshot. Note the
    /// two step reads (idle map, permit count) can straddle a concurrent
    /// state change by one sample — the reaper republishes every sweep.
    fn publish(&self) {
        let idle: usize = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.idle.values().map(Vec::len).sum()
        };
        let live = self
            .cfg
            .max_connections
            .saturating_sub(self.sem.available_permits());
        let in_use = live.saturating_sub(idle);
        reg().set("of_provider_pgproxy_pool_in_use", &[], in_use as f64);
        reg().set("of_provider_pgproxy_pool_idle", &[], idle as f64);
    }
}

/// Expiry check shared by the reaper and checkout.
fn expired(conn: &IdleConn, now: Instant, cfg: &PoolConfig) -> Option<CloseReason> {
    if now.duration_since(conn.opened) >= Duration::from_millis(cfg.max_lifetime_ms) {
        return Some(CloseReason::Lifetime);
    }
    if now.duration_since(conn.idle_since) >= Duration::from_millis(cfg.idle_timeout_ms) {
        return Some(CloseReason::Idle);
    }
    None
}

fn close_metric(reason: CloseReason) {
    reg().inc(
        "of_provider_pgproxy_pool_closed_total",
        &[("reason", reason.as_str())],
        1.0,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pgmock::{backend, Mock};

    async fn mock_backend() -> (u16, Arc<Mock>) {
        backend().await
    }

    fn tcp(port: u16) -> PgTcpCredential {
        PgTcpCredential {
            host: "127.0.0.1".into(),
            port,
            user: "u".into(),
            password: "p".into(),
            database: "d".into(),
            sslmode: None,
            sslrootcert: None,
        }
    }

    fn cfg(max: usize, acquire: u64, idle: u64, lifetime: u64) -> PoolConfig {
        PoolConfig {
            max_connections: max,
            max_connections_per_tenant: None,
            acquire_timeout_ms: acquire,
            idle_timeout_ms: idle,
            max_lifetime_ms: lifetime,
            reset_on_return: true,
        }
    }

    const CLEAN: Checkin = Checkin {
        reusable: true,
        ready_status: Some(b'I'),
    };

    #[tokio::test]
    async fn reuses_the_backend_socket_of_the_same_key() {
        let (port, mock) = mock_backend().await;
        let cred = tcp(port);
        let pool = ConnectionPool::new_unrestricted_for_test(
            cfg(4, 1_000, 30_000, 60_000),
            Duration::from_secs(2),
        );
        let key = PoolKey::new("team-a", &cred);

        let conn = pool.acquire(&key, &cred).await.expect("first dial");
        pool.checkin(conn, CLEAN).await;
        assert_eq!(mock.resets(), 1, "returned sessions are DISCARD ALL-ed");
        assert_eq!(mock.accepted(), 1);

        let conn = pool.acquire(&key, &cred).await.expect("reuse");
        assert_eq!(mock.accepted(), 1, "second session reused the socket");
        assert_eq!(mock.pings(), 1, "reuse is health-checked first");
        drop(conn);
    }

    #[tokio::test]
    async fn a_different_tenant_never_reuses_the_socket() {
        let (port, mock) = mock_backend().await;
        let cred = tcp(port);
        let pool = ConnectionPool::new_unrestricted_for_test(
            cfg(4, 1_000, 30_000, 60_000),
            Duration::from_secs(2),
        );
        let a = PoolKey::new("team-a", &cred);
        let b = PoolKey::new("team-b", &cred);
        let conn = pool.acquire(&a, &cred).await.expect("dial");
        pool.checkin(conn, CLEAN).await;
        let conn = pool.acquire(&b, &cred).await.expect("dial b");
        assert_eq!(mock.accepted(), 2, "tenant is part of the pool key");
        drop(conn);
    }

    #[tokio::test]
    async fn capacity_denies_after_the_acquire_timeout() {
        let (port, _mock) = mock_backend().await;
        let cred = tcp(port);
        let pool = ConnectionPool::new_unrestricted_for_test(
            cfg(1, 150, 30_000, 60_000),
            Duration::from_secs(2),
        );
        let key = PoolKey::new("team-a", &cred);
        let held = pool.acquire(&key, &cred).await.expect("first");

        let started = Instant::now();
        match pool.acquire(&key, &cred).await {
            Err(AcquireError::Timeout) => {}
            Err(other) => panic!("want timeout, got {:?}", other),
            Ok(_) => panic!("max_connections=1 must not admit a second socket"),
        }
        assert!(
            started.elapsed() >= Duration::from_millis(140),
            "the denial must be the bounded queue expiring, not an instant refusal"
        );
        drop(held);
    }

    /// #652 regression: with the defaults one binding could take every
    /// backend socket (pool 8, per-binding sessions 8) and deny other
    /// tenants for up to `max_session_ms`. The per-tenant share must
    /// stop the hog tenant before any further dial, while a victim
    /// tenant still gets its own connection, and dropping a held
    /// connection (no checkin) must free the hog's share again.
    #[tokio::test]
    async fn one_tenant_cannot_exhaust_the_shared_pool() {
        let (port, mock) = mock_backend().await;
        let cred = tcp(port);
        let mut pool_cfg = cfg(4, 200, 30_000, 60_000);
        pool_cfg.max_connections_per_tenant = Some(2);
        let pool = ConnectionPool::new_unrestricted_for_test(pool_cfg, Duration::from_secs(2));
        let hog = PoolKey::new("team-a", &cred);
        let victim_key = PoolKey::new("team-b", &cred);

        let held1 = pool.acquire(&hog, &cred).await.expect("hog 1");
        let held2 = pool.acquire(&hog, &cred).await.expect("hog 2");
        assert_eq!(mock.accepted(), 2);

        // The hog's third concurrent socket is refused after the
        // bounded queue — before any further dial happens.
        let started = Instant::now();
        match pool.acquire(&hog, &cred).await {
            Err(AcquireError::Timeout) => {}
            Err(other) => panic!("want tenant-quota timeout, got {:?}", other),
            Ok(_) => panic!("per-tenant share of 2 must not admit a third socket"),
        }
        assert!(
            started.elapsed() >= Duration::from_millis(180),
            "the denial must be the bounded queue expiring, not an instant refusal"
        );
        assert_eq!(mock.accepted(), 2, "denied acquisition must not dial");

        // The victim tenant is unaffected while the hog holds its share.
        let victim = pool.acquire(&victim_key, &cred).await.expect("victim dial");
        assert_eq!(mock.accepted(), 3);

        // Dropping a held connection without checkin frees the hog's
        // share (the socket closes), so it may dial again.
        drop(held1);
        let again = pool.acquire(&hog, &cred).await.expect("hog redial");
        assert_eq!(mock.accepted(), 4);
        drop(again);
        drop(held2);
        drop(victim);
    }

    #[tokio::test]
    async fn parked_idle_sockets_count_toward_the_tenant_share_but_reuse_is_allowed() {
        let (port, mock) = mock_backend().await;
        let cred = tcp(port);
        let mut pool_cfg = cfg(4, 200, 30_000, 60_000);
        pool_cfg.max_connections_per_tenant = Some(2);
        let pool = ConnectionPool::new_unrestricted_for_test(pool_cfg, Duration::from_secs(2));
        let key = PoolKey::new("team-a", &cred);

        // Park both share sockets idle (held concurrently first, so
        // the second acquisition dials instead of reusing the first).
        let first = pool.acquire(&key, &cred).await.expect("dial 1");
        let second = pool.acquire(&key, &cred).await.expect("dial 2");
        pool.checkin(first, CLEAN).await;
        pool.checkin(second, CLEAN).await;
        assert_eq!(mock.accepted(), 2);

        // Reusing an own idle socket needs no new share.
        let reused = pool.acquire(&key, &cred).await.expect("reuse own idle");
        assert_eq!(mock.accepted(), 2, "reuse must not dial");
        pool.checkin(reused, CLEAN).await;

        // A new pool key (other database) of the same tenant is a new
        // socket. The parked idle sockets count against the share, so
        // the tenant reclaims its own oldest idle socket instead of
        // queueing until `acquire_timeout_ms`.
        let mut other_db = cred.clone();
        other_db.database = "other".into();
        let other_key = PoolKey::new("team-a", &other_db);
        let started = Instant::now();
        let other1 = pool
            .acquire(&other_key, &other_db)
            .await
            .expect("own idle socket under another key is reclaimed");
        assert!(
            started.elapsed() < Duration::from_millis(150),
            "reclaiming an own idle socket must not wait for the deadline"
        );
        assert_eq!(mock.accepted(), 3);
        assert_eq!(pool.tenant_live_count("team-a"), 2, "the share still holds");
        let other2 = pool
            .acquire(&other_key, &other_db)
            .await
            .expect("second own idle socket is reclaimed too");
        assert_eq!(mock.accepted(), 4);
        assert_eq!(pool.tenant_live_count("team-a"), 2);

        // With nothing left idle the share is exhausted by in-use
        // sockets: the next acquisition is denied without a dial.
        match pool.acquire(&other_key, &other_db).await {
            Err(AcquireError::Timeout) => {}
            Err(other) => panic!("want tenant-quota timeout, got {:?}", other),
            Ok(_) => panic!("a tenant must never exceed its share"),
        }
        assert_eq!(mock.accepted(), 4, "denied acquisition must not dial");

        // Another tenant still dials freely.
        let victim_key = PoolKey::new("team-b", &cred);
        pool.acquire(&victim_key, &cred).await.expect("victim dial");
        assert_eq!(mock.accepted(), 5);
        drop(other1);
        drop(other2);
    }

    /// Reclaiming a capped tenant's idle socket must only ever close
    /// that tenant's sockets, never another tenant's parked ones.
    #[tokio::test]
    async fn a_capped_tenant_never_evicts_another_tenants_idle_socket() {
        let (port, mock) = mock_backend().await;
        let cred = tcp(port);
        let mut pool_cfg = cfg(4, 150, 30_000, 60_000);
        pool_cfg.max_connections_per_tenant = Some(1);
        let pool = ConnectionPool::new_unrestricted_for_test(pool_cfg, Duration::from_secs(2));
        let a = PoolKey::new("team-a", &cred);
        let b = PoolKey::new("team-b", &cred);
        let held = pool.acquire(&a, &cred).await.expect("a dial");
        pool.checkin(pool.acquire(&b, &cred).await.expect("b dial"), CLEAN)
            .await;
        assert_eq!(mock.accepted(), 2);

        let mut other_db = cred.clone();
        other_db.database = "other".into();
        let a_other = PoolKey::new("team-a", &other_db);
        match pool.acquire(&a_other, &other_db).await {
            Err(AcquireError::Timeout) => {}
            Err(other) => panic!("want tenant-quota timeout, got {:?}", other),
            Ok(_) => panic!("team-a holds its whole share in use"),
        }
        assert_eq!(mock.accepted(), 2, "denied acquisition must not dial");
        assert_eq!(
            pool.tenant_live_count("team-b"),
            1,
            "team-b's idle socket survives"
        );
        pool.acquire(&b, &cred)
            .await
            .expect("team-b reuses its parked socket");
        assert_eq!(mock.accepted(), 2);
        drop(held);
    }

    /// A tenant under its share that finds the global pool full must
    /// queue quietly. Rolling back its unused tenant reservation used
    /// to notify every queued acquisition, each of which did the same,
    /// so two or more waiters spun in a hot loop until the deadline.
    #[tokio::test]
    async fn waiters_on_a_full_pool_do_not_wake_each_other() {
        let (port, _mock) = mock_backend().await;
        let cred = tcp(port);
        let mut pool_cfg = cfg(2, 300, 30_000, 60_000);
        pool_cfg.max_connections_per_tenant = Some(2);
        let pool = ConnectionPool::new_unrestricted_for_test(pool_cfg, Duration::from_secs(2));
        let hog = PoolKey::new("team-a", &cred);
        let held1 = pool.acquire(&hog, &cred).await.expect("hog 1");
        let held2 = pool.acquire(&hog, &cred).await.expect("hog 2");
        let before = pool
            .acquire_rounds
            .load(std::sync::atomic::Ordering::Relaxed);

        // Three tenants, each far under its share, queue on the full pool.
        let waiters: Vec<_> = ["team-b", "team-c", "team-d"]
            .into_iter()
            .map(|tenant| {
                let pool = Arc::clone(&pool);
                let key = PoolKey::new(tenant, &cred);
                let cred = cred.clone();
                tokio::spawn(async move { pool.acquire(&key, &cred).await.map(|_| ()) })
            })
            .collect();
        for waiter in waiters {
            assert_eq!(waiter.await.unwrap(), Err(AcquireError::Timeout));
        }
        let rounds = pool
            .acquire_rounds
            .load(std::sync::atomic::Ordering::Relaxed)
            - before;
        assert!(
            rounds <= 9,
            "queued acquisitions must sleep until a real release, not spin: {rounds} rounds"
        );
        drop(held1);
        drop(held2);
    }

    #[test]
    fn per_tenant_share_defaults_to_half_the_pool() {
        assert_eq!(
            cfg(8, 100, 100, 1_000).effective_max_connections_per_tenant(),
            4
        );
        assert_eq!(
            cfg(4, 100, 100, 1_000).effective_max_connections_per_tenant(),
            2
        );
        assert_eq!(
            cfg(3, 100, 100, 1_000).effective_max_connections_per_tenant(),
            2
        );
        assert_eq!(
            cfg(2, 100, 100, 1_000).effective_max_connections_per_tenant(),
            1
        );
        assert_eq!(
            cfg(1, 100, 100, 1_000).effective_max_connections_per_tenant(),
            1
        );

        let mut explicit = cfg(8, 100, 100, 1_000);
        explicit.max_connections_per_tenant = Some(3);
        assert_eq!(explicit.effective_max_connections_per_tenant(), 3);
        explicit.max_connections_per_tenant = Some(8);
        explicit
            .validate()
            .expect("share equal to the pool validates");
        explicit.max_connections_per_tenant = Some(9);
        assert!(
            explicit.validate().is_err(),
            "share above the pool is a typo"
        );
        explicit.max_connections_per_tenant = Some(0);
        assert!(
            explicit.validate().is_err(),
            "zero share would deny everyone"
        );
    }

    #[tokio::test]
    async fn a_queued_acquire_is_served_when_the_socket_returns() {
        let (port, mock) = mock_backend().await;
        let cred = tcp(port);
        let pool = ConnectionPool::new_unrestricted_for_test(
            cfg(1, 2_000, 30_000, 60_000),
            Duration::from_secs(2),
        );
        let key = PoolKey::new("team-a", &cred);
        let held = pool.acquire(&key, &cred).await.expect("first");

        let waiter = {
            let pool = Arc::clone(&pool);
            let key = key.clone();
            let cred = cred.clone();
            tokio::spawn(async move { pool.acquire(&key, &cred).await.map(|_| ()) })
        };
        tokio::time::sleep(Duration::from_millis(60)).await;
        pool.checkin(held, CLEAN).await;
        waiter.await.unwrap().expect("queued acquire served");
        assert_eq!(mock.accepted(), 1, "the waiter reused the returned socket");
    }

    #[tokio::test]
    async fn acquire_budget_covers_hung_checkout_probes() {
        let (port, mock) = mock_backend().await;
        let cred = tcp(port);
        let pool = ConnectionPool::new_unrestricted_for_test(
            cfg(4, 250, 30_000, 60_000),
            Duration::from_secs(2),
        );
        let key = PoolKey::new("team-a", &cred);

        // Park two independently dialed sockets. Both probes hanging
        // must still cost one acquisition budget, not two io timeouts.
        let first = pool.acquire(&key, &cred).await.expect("dial 1");
        let second = pool.acquire(&key, &cred).await.expect("dial 2");
        pool.checkin(first, CLEAN).await;
        pool.checkin(second, CLEAN).await;
        assert_eq!(mock.accepted(), 2);

        mock.stall_probe(true);
        let started = Instant::now();
        match pool.acquire(&key, &cred).await {
            Err(AcquireError::Timeout) => {}
            Err(other) => panic!("want acquire timeout, got {other:?}"),
            Ok(_) => panic!("a hung probe must not be handed out"),
        }
        assert!(
            started.elapsed() < Duration::from_millis(900),
            "probes ran past the acquire budget: {:?}",
            started.elapsed()
        );
        assert_eq!(mock.accepted(), 2, "the spent budget never reached a redial");
    }

    #[tokio::test]
    async fn acquire_budget_covers_a_silent_upstream_dial() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    use tokio::io::AsyncReadExt;
                    let mut buf = [0u8; 1024];
                    // Read and discard without ever answering the pg
                    // startup handshake; the socket itself stays open.
                    while matches!(sock.read(&mut buf).await, Ok(n) if n > 0) {}
                });
            }
        });
        let cred = tcp(port);
        let pool = ConnectionPool::new_unrestricted_for_test(
            cfg(1, 250, 30_000, 60_000),
            Duration::from_secs(2),
        );
        let key = PoolKey::new("team-a", &cred);

        let started = Instant::now();
        match pool.acquire(&key, &cred).await {
            Err(AcquireError::Timeout) => {}
            Err(other) => panic!("want acquire timeout, got {other:?}"),
            Ok(_) => panic!("a silent upstream must not be handed out"),
        }
        assert!(
            started.elapsed() < Duration::from_millis(900),
            "the dial ran past the acquire budget: {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn a_socket_that_dies_while_idle_is_replaced() {
        let (port, mock) = mock_backend().await;
        let cred = tcp(port);
        let pool = ConnectionPool::new_unrestricted_for_test(
            cfg(4, 1_000, 30_000, 60_000),
            Duration::from_secs(2),
        );
        let key = PoolKey::new("team-a", &cred);
        pool.checkin(pool.acquire(&key, &cred).await.expect("dial"), CLEAN)
            .await;
        mock.fail_probe(true);
        // Probe fails -> the dead socket is discarded and a fresh one
        // takes its place in the same acquisition.
        let conn = pool.acquire(&key, &cred).await.expect("replacement");
        assert_eq!(mock.accepted(), 2);
        drop(conn);
    }

    #[tokio::test]
    async fn idle_and_lifetime_reclaimers_close_sockets() {
        let (port, mock) = mock_backend().await;
        let cred = tcp(port);
        let key = PoolKey::new("team-a", &cred);
        let io = Duration::from_secs(2);

        let idle_pool = ConnectionPool::new_unrestricted_for_test(cfg(4, 1_000, 120, 60_000), io);
        idle_pool
            .checkin(idle_pool.acquire(&key, &cred).await.expect("dial"), CLEAN)
            .await;
        tokio::time::sleep(Duration::from_millis(180)).await;
        idle_pool.reap();
        idle_pool.acquire(&key, &cred).await.expect("redial");
        assert_eq!(mock.accepted(), 2, "idle_timeout_ms reclaimed the socket");

        let lifetime_pool =
            ConnectionPool::new_unrestricted_for_test(cfg(4, 1_000, 60_000, 120), io);
        lifetime_pool
            .checkin(
                lifetime_pool.acquire(&key, &cred).await.expect("dial"),
                CLEAN,
            )
            .await;
        tokio::time::sleep(Duration::from_millis(180)).await;
        lifetime_pool.reap();
        lifetime_pool.acquire(&key, &cred).await.expect("redial");
        assert_eq!(mock.accepted(), 4, "max_lifetime_ms retired the socket");
    }

    #[tokio::test]
    async fn a_failed_reset_discards_the_socket() {
        let (port, mock) = mock_backend().await;
        let cred = tcp(port);
        let pool = ConnectionPool::new_unrestricted_for_test(
            cfg(4, 1_000, 30_000, 60_000),
            Duration::from_secs(2),
        );
        let key = PoolKey::new("team-a", &cred);
        let conn = pool.acquire(&key, &cred).await.expect("dial");
        mock.fail_reset(true);
        pool.checkin(conn, CLEAN).await;
        mock.fail_reset(false);
        // Nothing was parked: the next acquisition dials instead of
        // reusing a socket whose session state could not be reset.
        pool.acquire(&key, &cred).await.expect("redial");
        assert_eq!(mock.accepted(), 2);
        assert_eq!(mock.pings(), 0);
    }

    #[tokio::test]
    async fn a_dirty_boundary_is_never_pooled() {
        let (port, mock) = mock_backend().await;
        let cred = tcp(port);
        let pool = ConnectionPool::new_unrestricted_for_test(
            cfg(4, 1_000, 30_000, 60_000),
            Duration::from_secs(2),
        );
        let key = PoolKey::new("team-a", &cred);
        let conn = pool.acquire(&key, &cred).await.expect("dial");
        pool.checkin(conn, Checkin::discard()).await;
        pool.acquire(&key, &cred).await.expect("redial");
        assert_eq!(mock.accepted(), 2);
        assert_eq!(mock.resets(), 0, "a discarded socket is never reset");
    }

    #[tokio::test]
    async fn another_keys_idle_socket_is_evicted_for_capacity() {
        let (port, mock) = mock_backend().await;
        let cred = tcp(port);
        let pool = ConnectionPool::new_unrestricted_for_test(
            cfg(1, 200, 30_000, 60_000),
            Duration::from_secs(2),
        );
        let a = PoolKey::new("team-a", &cred);
        let b = PoolKey::new("team-b", &cred);
        pool.checkin(pool.acquire(&a, &cred).await.expect("dial a"), CLEAN)
            .await;
        let conn = pool.acquire(&b, &cred).await.expect("b must not starve");
        assert_eq!(mock.accepted(), 2);
        drop(conn);
    }

    #[tokio::test]
    async fn revoked_tenants_lose_their_idle_sockets() {
        let (port, mock) = mock_backend().await;
        let cred = tcp(port);
        let pool = ConnectionPool::new_unrestricted_for_test(
            cfg(4, 1_000, 30_000, 60_000),
            Duration::from_secs(2),
        );
        let key = PoolKey::new("team-a", &cred);
        pool.checkin(pool.acquire(&key, &cred).await.expect("dial"), CLEAN)
            .await;
        pool.evict_tenants(&HashSet::from(["team-b".to_string()]));
        pool.acquire(&key, &cred).await.expect("redial");
        assert_eq!(mock.accepted(), 2);
    }

    #[test]
    fn pool_key_covers_tenant_endpoint_user_and_database() {
        let a = PoolKey::new("team-a", &tcp(5432));
        let b = PoolKey::new("team-b", &tcp(5432));
        assert_ne!(a, b);
        let mut other_db = tcp(5432);
        other_db.database = "other".into();
        assert_ne!(a, PoolKey::new("team-a", &other_db));
        let mut other_user = tcp(5432);
        other_user.user = "other".into();
        assert_ne!(a, PoolKey::new("team-a", &other_user));
        assert_ne!(a, PoolKey::new("team-a", &tcp(6432)));
        assert_eq!(a.tenant(), "team-a");
    }

    #[test]
    fn pool_key_separates_read_only_grants() {
        // A read-only session's backend (transaction mode forced on)
        // must never be reused for a read-write session of the same
        // tenant/endpoint/user/database, and vice versa.
        let rw = PoolKey::new("team-a", &tcp(5432));
        let ro = PoolKey::new_for_grant("team-a", &tcp(5432), true);
        assert_ne!(rw, ro);
        assert_eq!(rw, PoolKey::new_for_grant("team-a", &tcp(5432), false));
        assert_eq!(ro, PoolKey::new_for_grant("team-a", &tcp(5432), true));
    }

    #[test]
    fn pool_key_separates_tls_postures() {
        // A verified session must never inherit the plaintext or
        // encryption-only socket another sslmode dialed against the
        // same endpoint/user/database — the TLS posture is key material.
        let a = PoolKey::new("team-a", &tcp(5432));
        let mut require = tcp(5432);
        require.sslmode = Some(crate::pg::SslMode::Require);
        assert_ne!(a, PoolKey::new("team-a", &require));
        let mut verify_full = tcp(5432);
        verify_full.sslmode = Some(crate::pg::SslMode::VerifyFull);
        assert_ne!(
            PoolKey::new("team-a", &require),
            PoolKey::new("team-a", &verify_full)
        );
        // Same mode but a different CA pin: the parked connection was
        // authenticated under a different trust decision.
        let mut pinned = verify_full.clone();
        pinned.sslrootcert = Some("pin-a".into());
        assert_ne!(
            PoolKey::new("team-a", &verify_full),
            PoolKey::new("team-a", &pinned)
        );
    }
}
