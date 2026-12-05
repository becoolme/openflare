//! Scale-to-zero WebSocket hibernation (P0 ingress detached sessions):
//! real supervisor + of-stub-workerd behind the real ingress.
//!
//! Pins the detached-session contract:
//! - an open websocket does not pin the tenant resident once
//!   `[ingress.websocket] hibernation` is on — the tenant hibernates and
//!   the client socket stays open across the process exit;
//! - the first client frame after sleep wakes the tenant and is replayed
//!   byte-for-byte behind a fresh replayed handshake;
//! - with hibernation off the same session pins the tenant awake
//!   (in-flight guard held for the session);
//! - a first frame beyond `replay_bytes` closes the session instead of
//!   silently truncating.

mod common;

use common::*;
use of_host::hibernate::{BlockerChain, FixedWindowPolicy, ScaleToZero, WakeCoordinator};
use of_host::ingress::IngressState;
use of_host::route::RouteTable;
use of_host::spec::TenantLaunchSpec;
use of_host::supervisor::{
    SupervisorCmd, SupervisorDeps, SupervisorHandle, TenantRegistry, TenantRuntime,
};
use of_host::TenantState;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn s2z(idle_ms: u64) -> ScaleToZero {
    ScaleToZero {
        policy: Arc::new(FixedWindowPolicy {
            idle_window: Duration::from_millis(idle_ms),
            min_residency: Duration::from_millis(50),
        }),
        auto: None,
        max_sleep: None,
        blockers: Arc::new(BlockerChain::p0()),
        coordinator: WakeCoordinator::new(4, 256),
        drain_timeout: Duration::from_millis(1_500),
        wake_deadline: Duration::from_secs(8),
        blocked_recheck: Duration::from_millis(200),
        quiesce_poll: Duration::from_millis(20),
        alarm_wake_grace: Duration::from_secs(60),
    }
}

struct WsEnv {
    rt: Arc<TenantRuntime>,
    handle: SupervisorHandle,
    ig: IngressGuard,
    rec: std::path::PathBuf,
    /// Owns the fixture tempdir — the spec's gen dirs and the record dir
    /// must outlive every relaunch the wake path performs.
    _fx: Fixture,
}

/// Supervisor + ingress over one stub worker `w1` (host app.example.com),
/// with the given detached-session policy on the ingress.
async fn spawn_ws_env(idle_ms: u64, hibernation: bool, replay_bytes: usize) -> WsEnv {
    let mut fx = Fixture::new();
    let rec = fx.dir.path().join("rec");
    std::fs::create_dir_all(&rec).unwrap();
    let rec_s = rec.to_str().unwrap().to_string();
    let spec: TenantLaunchSpec =
        fx.stub_spec("t1", &["w1"], &[("OF_STUB_RECORD_DIR", rec_s.as_str())]);
    let rt = TenantRuntime::new("t1");
    let mut p = test_params();
    p.scale_to_zero = Some(s2z(idle_ms));
    let handle =
        of_host::supervisor::spawn_supervisor(rt.clone(), spec, SupervisorDeps::default(), p);

    let registry = TenantRegistry::new();
    registry.insert("t1".to_string(), rt.clone());
    let state = IngressState::new(
        registry,
        Duration::from_millis(800),
        Duration::from_millis(500),
        1024,
    )
    .with_ws_limits(Duration::from_secs(30), Duration::from_secs(120), 64, 16)
    .with_ws_hibernation(hibernation, replay_bytes);
    let desired = snapshot_protocol::compute_desired::ComputeDesired {
        container_deletions: Vec::new(),
        schema_version: 1,
        cell_id: "cell".into(),
        revision: 1,
        tenants: vec![tenant("t1", vec![worker("w1", "app.example.com", "d1")])],
        deletions: vec![],
    };
    state.set_routes(RouteTable::from_desired(&desired));
    let ig = start_ingress(&state).await;
    WsEnv {
        rt,
        handle,
        ig,
        rec,
        _fx: fx,
    }
}

async fn stop(env: WsEnv) {
    env.handle.send(SupervisorCmd::Stop).await;
    wait_state(&env.rt, TenantState::Stopped, Duration::from_secs(10)).await;
    env.handle.join().await;
}

fn find_sub(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w == n)
}

/// ws handshake through the ingress; returns (stream, response head).
async fn ws_handshake(addr: std::net::SocketAddr) -> (tokio::net::TcpStream, String) {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(
        b"GET /chat HTTP/1.1\r\nhost: app.example.com\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\nsec-websocket-version: 13\r\n\r\n",
    )
    .await
    .unwrap();
    let mut buf = Vec::new();
    loop {
        let mut c = [0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut c))
            .await
            .expect("handshake response timed out")
            .unwrap();
        assert!(n > 0, "closed before response head");
        buf.extend_from_slice(&c[..n]);
        if let Some(i) = find_sub(&buf, b"\r\n\r\n") {
            buf.truncate(i + 4);
            break;
        }
    }
    (s, String::from_utf8_lossy(&buf).to_string())
}

/// Reads exactly `want` bytes with a hard timeout — the echo contract is
/// byte-exact, so a short read is a failure, not a partial success.
async fn read_exact_or_die(s: &mut tokio::net::TcpStream, want: usize, what: &str) -> Vec<u8> {
    let mut out = vec![0u8; want];
    tokio::time::timeout(Duration::from_secs(15), s.read_exact(&mut out))
        .await
        .unwrap_or_else(|_| panic!("{what}: timed out waiting for {want} echo bytes"))
        .unwrap_or_else(|e| panic!("{what}: echo read failed: {e}"));
    out
}

/// Count of `GET /chat` handshakes the stub recorded across all
/// generations (the record dir is per-spec, so relaunches append to the
/// same log family).
fn handshakes(rec: &std::path::Path) -> usize {
    let mut total = 0;
    if let Ok(entries) = std::fs::read_dir(rec) {
        for e in entries.flatten() {
            if e.file_name().to_string_lossy().starts_with("sock-w1")
                && e.file_name().to_string_lossy().ends_with(".log")
            {
                if let Ok(s) = std::fs::read_to_string(e.path()) {
                    total += s.lines().filter(|l| l.starts_with("GET /chat")).count();
                }
            }
        }
    }
    total
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ws_session_detaches_survives_sleep_and_replays() {
    init_logs();
    let env = spawn_ws_env(600, true, 64 * 1024).await;
    wait_state(&env.rt, TenantState::Ready, Duration::from_secs(15)).await;

    let (mut s, head) = ws_handshake(env.ig.addr).await;
    assert!(head.contains("101"), "upgrade answered 101: {head:?}");
    s.write_all(b"pre-sleep").await.unwrap();
    let echo = read_exact_or_die(&mut s, 9, "pre-sleep echo").await;
    assert_eq!(echo, b"pre-sleep", "tunnel echoes while resident");
    assert_eq!(
        handshakes(&env.rec),
        1,
        "exactly one upstream handshake so far"
    );

    // Idle out the tenant. The process exits underneath the open session.
    wait_state(&env.rt, TenantState::Hibernated, Duration::from_secs(20)).await;
    assert_eq!(env.rt.active_pid(), 0, "generation process exited");

    // The client socket must still be open: a read times out instead of
    // returning EOF.
    let mut probe = [0u8; 1];
    let probe_result = tokio::time::timeout(Duration::from_millis(400), s.read(&mut probe)).await;
    assert!(
        probe_result.is_err(),
        "client socket must survive tenant hibernation (no EOF)"
    );

    // First frame after sleep: wakes the tenant, is replayed behind a
    // fresh handshake, and echoes back byte-for-byte.
    s.write_all(b"post-sleep").await.unwrap();
    let echo = read_exact_or_die(&mut s, 10, "post-sleep echo").await;
    assert_eq!(echo, b"post-sleep", "first frame replayed byte-for-byte");
    wait_state(&env.rt, TenantState::Ready, Duration::from_secs(10)).await;
    assert_eq!(
        env.rt.stats().wakes.load(Ordering::Relaxed),
        1,
        "exactly one wake"
    );
    assert_eq!(
        handshakes(&env.rec),
        2,
        "the reattach replays the handshake upstream"
    );

    // The tunnel is fully resumed — subsequent frames flow normally.
    s.write_all(b"again").await.unwrap();
    let echo = read_exact_or_die(&mut s, 5, "resumed echo").await;
    assert_eq!(echo, b"again");
    assert_eq!(
        handshakes(&env.rec),
        2,
        "no further handshakes after reattach"
    );

    stop(env).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ws_session_pins_tenant_when_hibernation_disabled() {
    init_logs();
    let env = spawn_ws_env(600, false, 64 * 1024).await;
    wait_state(&env.rt, TenantState::Ready, Duration::from_secs(15)).await;

    let (mut s, head) = ws_handshake(env.ig.addr).await;
    assert!(head.contains("101"), "upgrade answered 101: {head:?}");
    s.write_all(b"x").await.unwrap();
    let _ = read_exact_or_die(&mut s, 1, "resident echo").await;

    // Well past the idle window, the open session must keep the tenant
    // resident: the in-flight guard is held for the whole session.
    tokio::time::sleep(Duration::from_millis(2_000)).await;
    assert_ne!(
        env.rt.state(),
        TenantState::Hibernated,
        "hibernation-disabled session pins the tenant resident"
    );

    // Once the client is gone the guard releases and the tenant may sleep.
    drop(s);
    wait_state(&env.rt, TenantState::Hibernated, Duration::from_secs(20)).await;

    stop(env).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ws_replay_overflow_closes_session() {
    init_logs();
    // Minimum legal replay budget: the first frame after sleep must fit whole.
    let env = spawn_ws_env(600, true, 1024).await;
    wait_state(&env.rt, TenantState::Ready, Duration::from_secs(15)).await;

    let (mut s, head) = ws_handshake(env.ig.addr).await;
    assert!(head.contains("101"), "upgrade answered 101: {head:?}");
    s.write_all(b"pre").await.unwrap();
    let _ = read_exact_or_die(&mut s, 3, "resident echo").await;

    wait_state(&env.rt, TenantState::Hibernated, Duration::from_secs(20)).await;

    // 2048 bytes against the 1024-byte replay budget: the session must
    // close (EOF) rather than truncate or hang. `Hibernated` is a supervisor
    // bookkeeping state, not proof that the tunnel task has detached -- the
    // old generation may still be moving through reaping -- so this write
    // also exercises the simultaneous client-input/upstream-EOF relay race.
    // The write is one burst so the whole frame is either preserved by the
    // relay or waits in the kernel buffer when the detach read runs.
    s.write_all(&vec![b'x'; 2048]).await.unwrap();
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(10), s.read(&mut buf))
        .await
        .expect("overflow close must not hang")
        .unwrap_or(0);
    assert_eq!(n, 0, "replay overflow closes the session");
    // And the tenant never woke for a frame it cannot honestly deliver.
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(
        env.rt.stats().wakes.load(Ordering::Relaxed),
        0,
        "an undeliverable first frame must not wake the tenant"
    );

    stop(env).await;
}
