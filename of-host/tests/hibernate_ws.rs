//! Scale-to-zero WebSocket pinning: real supervisor + of-stub-workerd
//! behind the real ingress.
//!
//! Pins the resident-session contract: an open websocket holds the
//! tenant's in-flight guard for its whole lifetime, so the tenant is
//! never hibernated or scaled to zero while it is open, and hibernation
//! becomes possible again once the client leaves. (The experimental
//! detached-session reattach path was removed — see
//! `docs/do-hibernation.md` stage 3.)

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
    /// Owns the fixture tempdir — the spec's gen dirs and the record dir
    /// must outlive every relaunch the wake path performs.
    _fx: Fixture,
}

/// Supervisor + ingress over one stub worker `w1` (host app.example.com).
async fn spawn_ws_env(idle_ms: u64) -> WsEnv {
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
    .with_ws_limits(Duration::from_secs(30), Duration::from_secs(120), 64, 16);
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ws_session_pins_tenant_resident() {
    init_logs();
    let env = spawn_ws_env(600).await;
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
        "an open websocket session pins the tenant resident"
    );

    // Once the client is gone the guard releases and the tenant may sleep.
    drop(s);
    wait_state(&env.rt, TenantState::Hibernated, Duration::from_secs(20)).await;

    stop(env).await;
}
