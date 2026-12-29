//! Readiness: control-fd listen events **and** a bounded probe per
//! worker socket. Both must hold before a generation is installed —
//! the task contract ("control-fd receives the ready message + every worker socket
//! is connectable").
//!
//! Real workerd 1.20261103.1 emits
//! `{"event":"listen","socket":"sock-<id>","port":0}` with NO address
//! for unix sockets (T25/M1, measured on B8). The event confirms that
//! a named socket is listening; endpoints come from the spec the host
//! itself rendered. The single exception is an ephemeral TCP bind (a
//! dev-stub-only endpoint shape), whose OS-assigned port can only be
//! learned from the event.
//! The parser is injected ([`ControlEventParser`]) so the contract
//! stays swappable.

use crate::control::ControlEventParser;
use crate::endpoint::{parse_endpoint_address, WorkerEndpoint};
use crate::launch::{terminate_child, LaunchedWorkerd};
use crate::spec::TenantLaunchSpec;
use std::collections::{BTreeMap, BTreeSet};
#[cfg(feature = "dev-stub")]
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;

/// Default per-socket connect-probe timeout.
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
/// Interval between connect retries inside the overall deadline.
const PROBE_RETRY: Duration = Duration::from_millis(50);

/// The worker a `sock-<workerId>` event refers to.
pub fn socket_worker_name(socket: &str) -> Option<&str> {
    socket.strip_prefix("sock-")
}

/// The worker a `sock-qconsumer-<workerId>` event refers to (T37b —
/// checked BEFORE `sock-` so `qconsumer-<id>` never reads as a worker).
pub fn socket_qconsumer_name(socket: &str) -> Option<&str> {
    socket.strip_prefix("sock-qconsumer-")
}

/// W3: `sock-wfops-<workerId>` — MUST be classified before `sock-`
/// (same reason as qconsumer: `wfops-<id>` is not a worker id).
pub fn socket_wfops_name(socket: &str) -> Option<&str> {
    socket.strip_prefix("sock-wfops-")
}

/// CR1: `sock-cron-<workerId>` — classified before `sock-` (same
/// reason: `cron-<id>` is not a worker id).
pub fn socket_cron_name(socket: &str) -> Option<&str> {
    socket.strip_prefix("sock-cron-")
}

/// `sock-tcp-<workerId>` — the raw TCP socket of a Worker with TCP
/// routes (spliced by `worker_tcp`, never probed here). Classified
/// before `sock-` so `tcp-<id>` never reads as a worker id.
pub fn socket_tcp_name(socket: &str) -> Option<&str> {
    socket.strip_prefix("sock-tcp-")
}

/// Resolved endpoints after a generation proves ready.
#[derive(Debug)]
pub struct ReadyEndpoints {
    /// `workerId → sock-<id>` ingress endpoints.
    pub ingress: BTreeMap<String, WorkerEndpoint>,
    /// `workerId → sock-qconsumer-<id>` dispatch endpoints (T37b).
    pub qconsumer: BTreeMap<String, WorkerEndpoint>,
    /// `workerId → sock-wfops-<id>` wfops facade endpoints (W3).
    pub wfops: BTreeMap<String, WorkerEndpoint>,
    /// `workerId → sock-cron-<id>` cron dispatcher endpoints (CR1).
    pub cron: BTreeMap<String, WorkerEndpoint>,
}

/// Readiness failures — constant payloads only.
#[derive(Debug, thiserror::Error)]
pub enum ReadyError {
    /// Overall deadline expired.
    #[error("ready deadline expired")]
    Timeout,
    /// The child exited before becoming ready.
    #[error("child exited before ready")]
    Exited,
    /// Control channel was malformed.
    #[error("control-fd: {0}")]
    Control(#[from] crate::control::ControlError),
    /// A listen event named an unexpected socket.
    #[error("unexpected socket name in control event")]
    UnexpectedSocket,
    /// An event's address conflicts with the spec endpoint.
    #[error("endpoint mismatch between spec and control event")]
    EndpointMismatch,
    /// A unix-socket event reported a non-zero port.
    #[error("unix socket event reported a non-zero port")]
    UnexpectedPort,
    /// A control channel read failed.
    #[error("control-fd read failed")]
    Io,
}

impl ReadyError {
    /// Stable reason token for structured logs/metrics.
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::Exited => "exited",
            Self::Control(_) => "control",
            Self::UnexpectedSocket => "unexpected_socket",
            Self::EndpointMismatch => "endpoint_mismatch",
            Self::UnexpectedPort => "unexpected_port",
            Self::Io => "io",
        }
    }
}

/// Resolve the endpoint to probe/connect for one worker — from the
/// spec, apart from the OS-assigned port of an ephemeral TCP bind
/// (T25/M1).
///
/// - `Unix` spec: the event's `port` MUST be 0 (measured: real workerd
///   sends 0 for unix sockets). An absent `address` resolves to the
///   spec path; a present one must equal `unix:<spec path>` exactly.
/// - `Tcp` spec (dev-stub only), port 0: the ephemeral port is learned
///   from the event. Real workerd reports only the numeric `port`; the
///   stub may also send a loopback `tcp:` `address`, which must match
///   the spec host and the numeric port.
/// - `Tcp` spec with a concrete port: use it; the numeric port must
///   match it, and a present `address` must equal it exactly.
fn resolve_endpoint(
    _worker_id: &str,
    spec_ep: &WorkerEndpoint,
    event: &crate::control::ListenEvent,
) -> Result<WorkerEndpoint, ReadyError> {
    // An address that is PRESENT but unparseable/unmatching is a
    // mismatch — it is never silently treated as "absent" (M1: only a
    // truly absent address means "trust the spec").
    match spec_ep {
        WorkerEndpoint::Unix(path) => {
            if event.port != 0 {
                return Err(ReadyError::UnexpectedPort);
            }
            match &event.address {
                None => Ok(spec_ep.clone()),
                Some(raw) => match parse_endpoint_address(raw) {
                    Some(WorkerEndpoint::Unix(rep)) if rep == *path => Ok(spec_ep.clone()),
                    _ => Err(ReadyError::EndpointMismatch),
                },
            }
        }
        #[cfg(feature = "dev-stub")]
        WorkerEndpoint::Tcp(spec_addr) => match &event.address {
            None if spec_addr.port() == 0 => {
                let ip = if spec_addr.ip().is_unspecified() {
                    if spec_addr.is_ipv4() {
                        IpAddr::V4(Ipv4Addr::LOCALHOST)
                    } else {
                        IpAddr::V6(Ipv6Addr::LOCALHOST)
                    }
                } else {
                    spec_addr.ip()
                };
                if event.port == 0 || !ip.is_loopback() {
                    Err(ReadyError::EndpointMismatch)
                } else {
                    Ok(WorkerEndpoint::Tcp(SocketAddr::new(ip, event.port)))
                }
            }
            None => {
                if event.port == spec_addr.port() {
                    Ok(spec_ep.clone())
                } else {
                    Err(ReadyError::EndpointMismatch)
                }
            }
            Some(raw) => match parse_endpoint_address(raw) {
                Some(WorkerEndpoint::Tcp(rep_addr)) => {
                    let ip_ok = if spec_addr.ip().is_unspecified() {
                        spec_addr.is_ipv4() == rep_addr.is_ipv4()
                    } else {
                        rep_addr.ip() == spec_addr.ip()
                    };
                    if event.port != rep_addr.port() {
                        Err(ReadyError::EndpointMismatch)
                    } else if spec_addr.port() == 0 {
                        // Ephemeral spec: the event reports the real
                        // port — same host and nonzero port required.
                        if rep_addr.port() != 0 && ip_ok {
                            Ok(WorkerEndpoint::Tcp(rep_addr))
                        } else {
                            Err(ReadyError::EndpointMismatch)
                        }
                    } else if rep_addr == *spec_addr {
                        Ok(spec_ep.clone())
                    } else {
                        Err(ReadyError::EndpointMismatch)
                    }
                }
                _ => Err(ReadyError::EndpointMismatch),
            },
        },
    }
}

/// Wait until every expected worker socket has reported `listen` AND
/// accepted a probe connection, bounded by `deadline`. On failure the
/// caller kills the child — `wait_ready` itself does not.
pub async fn wait_ready(
    live: &mut LaunchedWorkerd,
    spec: &TenantLaunchSpec,
    parser: &mut dyn ControlEventParser,
    deadline: Duration,
    probe_timeout: Duration,
) -> Result<ReadyEndpoints, ReadyError> {
    let expected: BTreeSet<String> = spec.worker_endpoints.keys().cloned().collect();
    let expected_q: BTreeSet<String> = spec.qconsumer_endpoints.keys().cloned().collect();
    let expected_w: BTreeSet<String> = spec.wfops_endpoints.keys().cloned().collect();
    let expected_i: BTreeSet<String> = spec.images_endpoints.keys().cloned().collect();
    let mut seen_i: BTreeMap<String, WorkerEndpoint> = BTreeMap::new();
    let expected_c: BTreeSet<String> = spec.cron_endpoints.keys().cloned().collect();
    let mut seen: BTreeMap<String, WorkerEndpoint> = BTreeMap::new();
    let mut seen_q: BTreeMap<String, WorkerEndpoint> = BTreeMap::new();
    let mut seen_w: BTreeMap<String, WorkerEndpoint> = BTreeMap::new();
    let mut seen_c: BTreeMap<String, WorkerEndpoint> = BTreeMap::new();
    let end = Instant::now() + deadline;
    let mut buf = [0u8; 4096];

    loop {
        if Instant::now() >= end {
            return Err(ReadyError::Timeout);
        }
        match live.child.try_wait() {
            Ok(Some(_)) => return Err(ReadyError::Exited),
            Ok(None) => {}
            Err(_) => return Err(ReadyError::Io),
        }
        if seen.len() == expected.len()
            && seen_q.len() == expected_q.len()
            && seen_w.len() == expected_w.len()
            && seen_c.len() == expected_c.len()
            && seen_i.len() == expected_i.len()
        {
            // All events seen — verify connectability per endpoint.
            let remain = end.saturating_duration_since(Instant::now());
            let ingress = probe_all(&seen, remain.min(probe_timeout)).await?;
            let remain = end.saturating_duration_since(Instant::now());
            let qconsumer = probe_all(&seen_q, remain.min(probe_timeout)).await?;
            let remain = end.saturating_duration_since(Instant::now());
            let wfops = probe_all(&seen_w, remain.min(probe_timeout)).await?;
            let remain = end.saturating_duration_since(Instant::now());
            let cron = probe_all(&seen_c, remain.min(probe_timeout)).await?;
            let remain = end.saturating_duration_since(Instant::now());
            probe_all(&seen_i, remain.min(probe_timeout)).await?;
            return Ok(ReadyEndpoints {
                ingress,
                qconsumer,
                wfops,
                cron,
            });
        }
        let remain = end.saturating_duration_since(Instant::now());
        if remain.is_zero() {
            return Err(ReadyError::Timeout);
        }
        match tokio::time::timeout(
            remain.min(Duration::from_millis(100)),
            live.control.read(&mut buf),
        )
        .await
        {
            Ok(Ok(0)) => {
                // Control channel closed early.
                match live.child.try_wait() {
                    Ok(Some(_)) => return Err(ReadyError::Exited),
                    _ => return Err(ReadyError::Io),
                }
            }
            Ok(Ok(n)) => {
                for event in parser.push(&buf[..n])? {
                    // T37b: `sock-qconsumer-` MUST be classified before
                    // `sock-` — the former contains the latter's payload
                    // as a suffix (`qconsumer-<id>` is not a worker).
                    if let Some(worker_id) = event.socket.strip_prefix("sock-images-") {
                        if !expected_i.contains(worker_id) {
                            return Err(ReadyError::UnexpectedSocket);
                        }
                        let resolved =
                            resolve_endpoint(worker_id, &spec.images_endpoints[worker_id], &event)?;
                        seen_i.insert(worker_id.to_string(), resolved);
                        continue;
                    }
                    if let Some(worker_id) = socket_qconsumer_name(&event.socket) {
                        if !expected_q.contains(worker_id) {
                            return Err(ReadyError::UnexpectedSocket);
                        }
                        let resolved = resolve_endpoint(
                            worker_id,
                            &spec.qconsumer_endpoints[worker_id],
                            &event,
                        )?;
                        seen_q.insert(worker_id.to_string(), resolved);
                        continue;
                    }
                    if let Some(worker_id) = socket_wfops_name(&event.socket) {
                        if !expected_w.contains(worker_id) {
                            return Err(ReadyError::UnexpectedSocket);
                        }
                        let resolved =
                            resolve_endpoint(worker_id, &spec.wfops_endpoints[worker_id], &event)?;
                        seen_w.insert(worker_id.to_string(), resolved);
                        continue;
                    }
                    if let Some(worker_id) = socket_cron_name(&event.socket) {
                        if !expected_c.contains(worker_id) {
                            return Err(ReadyError::UnexpectedSocket);
                        }
                        let resolved =
                            resolve_endpoint(worker_id, &spec.cron_endpoints[worker_id], &event)?;
                        seen_c.insert(worker_id.to_string(), resolved);
                        continue;
                    }
                    if let Some(worker_id) = socket_tcp_name(&event.socket) {
                        // Bound only for declared workers; the splice
                        // connects on demand, so nothing to record.
                        if !expected.contains(worker_id) {
                            return Err(ReadyError::UnexpectedSocket);
                        }
                        continue;
                    }
                    let Some(worker_id) = socket_worker_name(&event.socket) else {
                        // Non-tenant sockets (e.g. a diagnostic listener)
                        // are ignored; only `sock-*` names carry meaning.
                        continue;
                    };
                    if !expected.contains(worker_id) {
                        return Err(ReadyError::UnexpectedSocket);
                    }
                    let resolved =
                        resolve_endpoint(worker_id, &spec.worker_endpoints[worker_id], &event)?;
                    seen.insert(worker_id.to_string(), resolved);
                }
            }
            Ok(Err(_)) => return Err(ReadyError::Io),
            Err(_) => {} // read timeout slice — re-loop
        }
    }
}

/// Connect-probe every resolved endpoint once (with bounded retries
/// inside `budget`). Unix endpoints are additionally lstat-checked:
/// the expected path must be an actual socket inode — a symlinked or
/// regular file at the path fails the probe (T25/M1).
pub(crate) async fn probe_all(
    seen: &BTreeMap<String, WorkerEndpoint>,
    budget: Duration,
) -> Result<BTreeMap<String, WorkerEndpoint>, ReadyError> {
    let end = Instant::now() + budget;
    let mut out = BTreeMap::new();
    for (worker, endpoint) in seen.iter() {
        loop {
            // Bound every attempt by the REMAINING budget: a wedged
            // listener (accept queue full) makes connect wait
            // indefinitely, and neither this budget nor the caller's
            // ready deadline was ever consulted while it waited.
            let remain = end.saturating_duration_since(Instant::now());
            if remain.is_zero() {
                return Err(ReadyError::Timeout);
            }
            let attempt = match tokio::time::timeout(remain, probe_one(endpoint)).await {
                Ok(result) => result,
                Err(_) => Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "probe attempt exceeded its budget",
                )),
            };
            match attempt {
                Ok(()) => {
                    out.insert(worker.clone(), endpoint.clone());
                    break;
                }
                Err(_) if Instant::now() + PROBE_RETRY < end => {
                    let nap = PROBE_RETRY.min(end.saturating_duration_since(Instant::now()));
                    tokio::time::sleep(nap).await;
                }
                Err(_) => return Err(ReadyError::Timeout),
            }
        }
    }
    Ok(out)
}

/// One probe attempt: unix-socket inode check (no symlink follow)
/// then a connect.
async fn probe_one(endpoint: &WorkerEndpoint) -> std::io::Result<()> {
    match endpoint {
        WorkerEndpoint::Unix(path) => {
            use std::os::unix::fs::FileTypeExt;
            let meta = std::fs::symlink_metadata(path)?;
            if !meta.file_type().is_socket() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "endpoint path is not a socket inode",
                ));
            }
        }
        #[cfg(feature = "dev-stub")]
        WorkerEndpoint::Tcp(_) => {}
    }
    endpoint.connect().await.map(|_| ())
}

/// Convenience: wait ready with a parser factory and, on any failure,
/// terminate the child (SIGTERM → `kill_grace` → SIGKILL). Returns the
/// resolved endpoints on success.
pub async fn launch_until_ready(
    live: &mut LaunchedWorkerd,
    spec: &TenantLaunchSpec,
    parser: &mut dyn ControlEventParser,
    ready_timeout: Duration,
    probe_timeout: Duration,
    kill_grace: Duration,
) -> Result<ReadyEndpoints, ReadyError> {
    match wait_ready(live, spec, parser, ready_timeout, probe_timeout).await {
        Ok(endpoints) => Ok(endpoints),
        Err(error) => {
            terminate_child(&mut live.child, live.pid, kill_grace).await;
            Err(error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unix_spec() -> WorkerEndpoint {
        WorkerEndpoint::Unix(std::path::PathBuf::from("/gen-1/sock/w1.sock"))
    }

    fn ev(port: u16, address: Option<&str>) -> crate::control::ListenEvent {
        crate::control::ListenEvent {
            socket: "sock-w1".to_string(),
            port,
            address: address.map(|a| a.to_string()),
        }
    }

    #[test]
    fn unix_no_address_uses_spec_endpoint() {
        // The real workerd 1.20261103.1 line: port 0, no address.
        let got = resolve_endpoint("w1", &unix_spec(), &ev(0, None)).unwrap();
        assert_eq!(got, unix_spec());
    }

    #[test]
    fn unix_address_matching_spec_accepted() {
        let got =
            resolve_endpoint("w1", &unix_spec(), &ev(0, Some("unix:/gen-1/sock/w1.sock"))).unwrap();
        assert_eq!(got, unix_spec());
    }

    #[test]
    fn unix_address_mismatch_rejected() {
        for bad in [
            "unix:/gen-1/sock/w2.sock",
            "unix:/elsewhere/w1.sock",
            "unix:/gen-1/sock/w1.evil.sock",
        ] {
            let err = resolve_endpoint("w1", &unix_spec(), &ev(0, Some(bad))).unwrap_err();
            assert!(matches!(err, ReadyError::EndpointMismatch), "{bad}: {err}");
        }
    }

    #[test]
    fn unix_address_wrong_scheme_rejected() {
        // TCP address reported for a unix spec → mismatch, not accept.
        let err =
            resolve_endpoint("w1", &unix_spec(), &ev(0, Some("tcp:127.0.0.1:9000"))).unwrap_err();
        assert!(matches!(err, ReadyError::EndpointMismatch));
    }

    #[test]
    fn unix_nonzero_port_rejected() {
        for port in [1u16, 8080, u16::MAX] {
            let err = resolve_endpoint(
                "w1",
                &unix_spec(),
                &ev(port, Some("unix:/gen-1/sock/w1.sock")),
            )
            .unwrap_err();
            assert!(matches!(err, ReadyError::UnexpectedPort), "{port}");
            let err = resolve_endpoint("w1", &unix_spec(), &ev(port, None)).unwrap_err();
            assert!(matches!(err, ReadyError::UnexpectedPort), "{port}");
        }
    }

    #[test]
    fn unix_unparseable_address_rejected() {
        // A non-empty address that isn't a recognized endpoint form
        // never silently becomes "matching".
        for bad in ["unix:relative/path.sock", "bogus", "tcp:8.8.8.8:53"] {
            let err = resolve_endpoint("w1", &unix_spec(), &ev(0, Some(bad))).unwrap_err();
            assert!(matches!(err, ReadyError::EndpointMismatch), "{bad}: {err}");
        }
    }

    #[test]
    fn tcp_socket_is_not_a_worker_name() {
        // workerd reports the raw TCP socket of a Worker with TCP
        // routes as `sock-tcp-<id>`; it must never read as worker
        // `tcp-<id>` (that failed every launch as unexpected_socket).
        assert_eq!(socket_tcp_name("sock-tcp-w1"), Some("w1"));
        assert_eq!(socket_tcp_name("sock-w1"), None);
        assert_eq!(socket_tcp_name("sock-cron-w1"), None);
    }

    fn seen_with(path: &std::path::Path) -> BTreeMap<String, WorkerEndpoint> {
        BTreeMap::from([("w1".to_string(), WorkerEndpoint::Unix(path.to_path_buf()))])
    }

    #[tokio::test]
    async fn probe_all_empty_set_is_ok_even_with_zero_budget() {
        // Tenants with no endpoints of a class (e.g. no qconsumer)
        // must not fail closed on an exhausted budget.
        let out = probe_all(&BTreeMap::new(), Duration::ZERO).await.unwrap();
        assert!(out.is_empty());
    }

    #[tokio::test]
    async fn probe_all_zero_budget_times_out_immediately() {
        let dir = tempfile::tempdir().unwrap();
        let seen = seen_with(&dir.path().join("absent.sock"));
        let t0 = Instant::now();
        let err = probe_all(&seen, Duration::ZERO).await.unwrap_err();
        assert!(matches!(err, ReadyError::Timeout));
        assert!(t0.elapsed() < Duration::from_secs(1));
    }

    #[tokio::test]
    async fn probe_all_connects_to_live_listener() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("live.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let accepted_path = path.clone();
        let server = std::thread::spawn(move || {
            // Accept until the listener is dropped underneath us.
            loop {
                match listener.accept() {
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if !accepted_path.exists() {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        let seen = seen_with(&path);
        let out = probe_all(&seen, Duration::from_secs(2)).await.unwrap();
        assert_eq!(out.len(), 1);
        drop(seen);
        let _ = std::fs::remove_file(&path);
        let _ = server.join();
    }

    /// Regression: a listener that exists but never accepts (wedged
    /// generation, full accept queue) must not hang the probe past
    /// its budget. Pre-fix the connect awaited indefinitely and
    /// neither the budget nor the ready deadline ever fired.
    #[tokio::test]
    async fn probe_all_wedged_listener_fails_closed_within_budget() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wedged.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        // std listens with a large backlog (SOMAXCONN — 4096 on recent
        // Linux), which a few hundred connects never fill. Shrink it so
        // a handful of unaccepted connects saturate the queue on every
        // platform; re-calling listen(2) only updates the backlog.
        // SAFETY: the fd is a valid listening socket owned by
        // `listener`, which outlives this call.
        let rc = unsafe { libc::listen(std::os::fd::AsRawFd::as_raw_fd(&listener), 1) };
        assert_eq!(rc, 0, "listen: {}", std::io::Error::last_os_error());
        // Fill the accept queue from a detached thread and hold the
        // connections there: nobody ever accepts. The thread stops at
        // the first refused/blocked connect the platform reports (on
        // Linux it may block inside connect — detached, it is reaped
        // at process exit; the queue stays full either way).
        let fill_path = path.clone();
        std::thread::spawn(move || {
            let mut held = Vec::new();
            for _ in 0..64 {
                match std::os::unix::net::UnixStream::connect(&fill_path) {
                    Ok(s) => held.push(s),
                    Err(_) => break,
                }
            }
            // Keep the queue full for the rest of the test process.
            loop {
                std::thread::sleep(Duration::from_secs(60));
            }
        });
        // Give the filler a moment to saturate a small backlog.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let seen = seen_with(&path);
        let t0 = Instant::now();
        let err = probe_all(&seen, Duration::from_millis(300))
            .await
            .unwrap_err();
        assert!(matches!(err, ReadyError::Timeout), "{err}");
        assert!(
            t0.elapsed() < Duration::from_secs(5),
            "probe must fail closed near its budget, took {:?}",
            t0.elapsed()
        );
    }

    #[cfg(feature = "dev-stub")]
    mod tcp {
        use super::*;
        use std::net::SocketAddr;

        fn spec() -> WorkerEndpoint {
            WorkerEndpoint::Tcp("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        }

        #[test]
        fn tcp_reported_port_resolves_endpoint() {
            // Stub tcp: spec binds :0; the event's address carries the
            // real port — same host required.
            let got =
                resolve_endpoint("w1", &spec(), &ev(43210, Some("tcp:127.0.0.1:43210"))).unwrap();
            assert_eq!(got, WorkerEndpoint::Tcp("127.0.0.1:43210".parse().unwrap()));
        }

        #[test]
        fn tcp_wrong_host_rejected() {
            let err = resolve_endpoint("w1", &spec(), &ev(43210, Some("tcp:10.1.2.3:43210")))
                .unwrap_err();
            assert!(matches!(err, ReadyError::EndpointMismatch));
        }

        #[test]
        fn tcp_missing_address_uses_reported_port() {
            let got = resolve_endpoint("w1", &spec(), &ev(43210, None)).unwrap();
            assert_eq!(got, WorkerEndpoint::Tcp("127.0.0.1:43210".parse().unwrap()));
        }

        #[test]
        fn tcp_mismatched_reported_port_rejected() {
            let err = resolve_endpoint("w1", &spec(), &ev(43211, Some("tcp:127.0.0.1:43210")))
                .unwrap_err();
            assert!(matches!(err, ReadyError::EndpointMismatch));
            let err =
                resolve_endpoint("w1", &spec(), &ev(0, Some("tcp:127.0.0.1:43210"))).unwrap_err();
            assert!(matches!(err, ReadyError::EndpointMismatch));
        }

        #[test]
        fn tcp_concrete_spec_numeric_port_checked() {
            let concrete = WorkerEndpoint::Tcp("127.0.0.1:43210".parse().unwrap());
            let got = resolve_endpoint("w1", &concrete, &ev(43210, None)).unwrap();
            assert_eq!(got, concrete);
            for event in [ev(43211, None), ev(43211, Some("tcp:127.0.0.1:43210"))] {
                let err = resolve_endpoint("w1", &concrete, &event).unwrap_err();
                assert!(matches!(err, ReadyError::EndpointMismatch));
            }
        }

        #[test]
        fn tcp_missing_address_wildcard_uses_loopback() {
            let wildcard = WorkerEndpoint::Tcp("0.0.0.0:0".parse().unwrap());
            let got = resolve_endpoint("w1", &wildcard, &ev(43210, None)).unwrap();
            assert_eq!(got, WorkerEndpoint::Tcp("127.0.0.1:43210".parse().unwrap()));
        }

        #[test]
        fn tcp_wildcard_wrong_loopback_family_rejected() {
            let wildcard = WorkerEndpoint::Tcp("0.0.0.0:0".parse().unwrap());
            let err =
                resolve_endpoint("w1", &wildcard, &ev(43210, Some("tcp:[::1]:43210"))).unwrap_err();
            assert!(matches!(err, ReadyError::EndpointMismatch));
        }

        #[test]
        fn tcp_missing_address_routable_spec_rejected() {
            let routable = WorkerEndpoint::Tcp("10.1.2.3:0".parse().unwrap());
            let err = resolve_endpoint("w1", &routable, &ev(43210, None)).unwrap_err();
            assert!(matches!(err, ReadyError::EndpointMismatch));
        }

        #[test]
        fn tcp_port_zero_reported_rejected() {
            let err = resolve_endpoint("w1", &spec(), &ev(0, Some("tcp:127.0.0.1:0"))).unwrap_err();
            assert!(matches!(err, ReadyError::EndpointMismatch));
            let err = resolve_endpoint("w1", &spec(), &ev(0, None)).unwrap_err();
            assert!(matches!(err, ReadyError::EndpointMismatch));
        }
    }
}
