//! waitUntil drain tests (MIG-12): pending probes, grace, and the do_switch-bounded grace.

use super::*;

// ---------- MIG-12: waitUntil drain ----------

/// Pending(0) is a clean verdict — SIGTERM without waiting out grace.
#[tokio::test]
async fn waituntil_pending_zero_sigterms() {
    let dir = tmpdir("mig12-zero");
    let addr = wu_tcp_stub("{\"pending\":0,\"failed\":0}").await;
    let mut actor = test_actor(SupervisorDeps::default());
    let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
    gen.pid = DEAD_PID;
    gen.spec = Box::new(wu_spec(&dir, crate::endpoint::WorkerEndpoint::Tcp(addr)));
    let now = Instant::now();
    actor.enter_draining(gen, now, false);
    let ev = next_wu_ev(&mut actor).await;
    actor.on_ev(ev);
    assert!(
        actor.draining[0].sigterm_at.is_some(),
        "pending=0 verdict must SIGTERM immediately"
    );
}

/// Probe channel failure is a failed probe, never a drain stall:
/// SIGTERM follows the Failed verdict and the drop is counted.
#[tokio::test]
async fn waituntil_probe_failure_sigterms_and_counts_drop() {
    let dir = tmpdir("mig12-probe-fail");
    // Nothing listens → connect refused → verdict Failed.
    let ep = crate::endpoint::WorkerEndpoint::Tcp("127.0.0.1:9".parse().unwrap());
    let mut actor = test_actor(SupervisorDeps::default());
    actor.tenant_id = "t-wu-fail".into();
    let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
    gen.pid = DEAD_PID;
    gen.spec = Box::new(wu_spec(&dir, ep));
    let now = Instant::now();
    actor.enter_draining(gen, now, false);
    let ev = next_wu_ev(&mut actor).await;
    actor.on_ev(ev);
    assert!(
        actor.draining[0].sigterm_at.is_some(),
        "failed probe must SIGTERM, never stall the drain"
    );
    let rendered = crate::metrics::registry().render();
    assert!(
        rendered.contains("of_host_waituntil_dropped_total{reason=\"probe_failed\"}"),
        "probe_failed drop must be counted: {rendered}"
    );
}

/// Grace expiry while pending>0: SIGTERM + dropped metric with
/// reason grace_expired (never a hang past wait_until_grace).
#[tokio::test]
async fn waituntil_grace_expiry_sigterms_and_counts_drop() {
    let dir = tmpdir("mig12-grace");
    let addr = wu_tcp_stub("{\"pending\":3,\"failed\":0}").await;
    let mut actor = test_actor(SupervisorDeps::default());
    actor.tenant_id = "t-wu-grace".into();
    actor.wait_until_grace = Duration::from_millis(200);
    let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
    gen.pid = DEAD_PID;
    gen.spec = Box::new(wu_spec(&dir, crate::endpoint::WorkerEndpoint::Tcp(addr)));
    let now = Instant::now();
    actor.enter_draining(gen, now, false);
    let ev = next_wu_ev(&mut actor).await;
    actor.on_ev(ev); // Pending(3) recorded
    assert!(actor.draining[0].sigterm_at.is_none());
    actor.service_draining(now + Duration::from_millis(500));
    assert!(
        actor.draining[0].sigterm_at.is_some(),
        "grace expiry must SIGTERM"
    );
    let rendered = crate::metrics::registry().render();
    assert!(
        rendered.contains("of_host_waituntil_dropped_total{reason=\"grace_expired\"}"),
        "grace_expired drop must be counted: {rendered}"
    );
}

/// An in-flight probe past probe_timeout resolves to Failed — the
/// generation is SIGTERMed rather than parked on a dead channel.
#[tokio::test]
async fn waituntil_probe_timeout_is_failure_not_stall() {
    let dir = tmpdir("mig12-timeout");
    // Accept and never answer — the socket-level timeout bounds it.
    use tokio::io::AsyncReadExt;
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let mut buf = [0u8; 256];
            let _ = s.read(&mut buf).await;
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    });
    let mut actor = test_actor(SupervisorDeps::default());
    actor.probe_timeout = Duration::from_millis(80);
    let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
    gen.pid = DEAD_PID;
    gen.spec = Box::new(wu_spec(&dir, crate::endpoint::WorkerEndpoint::Tcp(addr)));
    let now = Instant::now();
    actor.enter_draining(gen, now, false);
    assert!(actor.draining[0].sigterm_at.is_none());
    actor.service_draining(now + Duration::from_millis(200));
    assert!(
        actor.draining[0].sigterm_at.is_some(),
        "expired probe resolves Failed → SIGTERM, not a hang"
    );
}

/// drain_timeout is the TOTAL cap — a generation still waiting on
/// waitUntil at the deadline is SIGKILLed, never allowed past it.
#[tokio::test]
async fn waituntil_drain_deadline_still_sigkills() {
    let dir = tmpdir("mig12-deadline");
    let ep = crate::endpoint::WorkerEndpoint::Tcp("127.0.0.1:9".parse().unwrap());
    let mut actor = test_actor(SupervisorDeps::default());
    actor.tenant_id = "t-wu-deadline".into();
    actor.wait_until_grace = Duration::from_secs(300); // grace > drain
    let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
    gen.pid = DEAD_PID;
    gen.spec = Box::new(wu_spec(&dir, ep));
    let now = Instant::now();
    actor.enter_draining(gen, now, false);
    actor.service_draining(now + actor.drain_timeout + Duration::from_secs(1));
    let g = &actor.draining[0];
    assert!(g.killed, "still-waiting gen at drain deadline → SIGKILL");
    assert!(g.sigterm_at.is_none(), "deadline kill skips SIGTERM");
    let rendered = crate::metrics::registry().render();
    assert!(
        rendered.contains("of_host_waituntil_dropped_total{reason=\"drain_deadline\"}"),
        "drain_deadline drop must be counted: {rendered}"
    );
}

/// next_wake stays bounded while a generation waits on waitUntil:
/// probe retry / probe timeout / grace — never the 5 s monitor tick.
#[tokio::test]
async fn next_wake_bounded_during_waituntil_wait() {
    let dir = tmpdir("mig12-wake");
    let addr = wu_tcp_stub("{\"pending\":1,\"failed\":0}").await;
    let mut actor = test_actor(SupervisorDeps::default());
    actor.next_monitor = Instant::now() + Duration::from_secs(3600);
    let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
    gen.pid = DEAD_PID;
    gen.spec = Box::new(wu_spec(&dir, crate::endpoint::WorkerEndpoint::Tcp(addr)));
    let now = Instant::now();
    actor.enter_draining(gen, now, false);
    let wake = actor.next_wake();
    assert!(
        wake <= now + actor.probe_timeout + Duration::from_millis(100),
        "waiting gen must wake at probe timeout at latest, got {wake:?}"
    );
}

/// wu_pending_probe: parse contract — pending counted, `failed`
/// and malformed/closed channels all fail closed to None.
#[tokio::test]
async fn wu_pending_probe_parse_contract() {
    let addr = wu_tcp_stub("{\"pending\":4,\"failed\":0}").await;
    let ep = crate::endpoint::WorkerEndpoint::Tcp(addr);
    let n = tokio::task::spawn_blocking(move || wu_pending_probe(&ep, Duration::from_secs(2)))
        .await
        .unwrap();
    assert_eq!(n, Some(4));

    // `failed` fan-out counts as a failed probe — never trusted.
    let addr = wu_tcp_stub("{\"pending\":4,\"failed\":1}").await;
    let ep = crate::endpoint::WorkerEndpoint::Tcp(addr);
    let n = tokio::task::spawn_blocking(move || wu_pending_probe(&ep, Duration::from_secs(2)))
        .await
        .unwrap();
    assert_eq!(n, None);

    // Malformed body → None. Connection refused → None.
    let addr = wu_tcp_stub("not json").await;
    let ep = crate::endpoint::WorkerEndpoint::Tcp(addr);
    let n = tokio::task::spawn_blocking(move || wu_pending_probe(&ep, Duration::from_secs(2)))
        .await
        .unwrap();
    assert_eq!(n, None);
    let ep = crate::endpoint::WorkerEndpoint::Tcp("127.0.0.1:9".parse().unwrap());
    let n = tokio::task::spawn_blocking(move || wu_pending_probe(&ep, Duration::from_millis(500)))
        .await
        .unwrap();
    assert_eq!(n, None);
}

/// Fake workerd on a unix socket: one connection, reads the request,
/// writes `response`, then holds the connection open for `hold`
/// (closes immediately when `hold` is zero).
fn wu_unix_stub(
    name: &str,
    response: &'static str,
    hold: Duration,
) -> (tempfile::TempDir, std::path::PathBuf) {
    use std::io::{Read, Write};
    let dir = tempfile::Builder::new()
        .prefix("wu")
        .tempdir_in("/tmp")
        .unwrap();
    let path = dir.path().join(format!("{name}.sock"));
    let l = std::os::unix::net::UnixListener::bind(&path).unwrap();
    std::thread::spawn(move || {
        if let Ok((mut st, _)) = l.accept() {
            let mut req = [0u8; 1024];
            let _ = st.read(&mut req);
            let _ = st.write_all(response.as_bytes());
            let _ = st.flush();
            if !hold.is_zero() {
                std::thread::sleep(hold);
            }
        }
    });
    (dir, path)
}

async fn wu_probe_unix(path: std::path::PathBuf, timeout: Duration) -> (Option<u64>, Duration) {
    let ep = crate::endpoint::WorkerEndpoint::Unix(path);
    let t0 = Instant::now();
    let n = tokio::task::spawn_blocking(move || wu_pending_probe(&ep, timeout))
        .await
        .unwrap();
    (n, t0.elapsed())
}

/// Real workerd keeps the connection open after a Content-Length
/// response: the probe must return on the body, not the 2 s timeout.
#[tokio::test]
async fn wu_probe_content_length_returns_without_eof() {
    let (_d, path) = wu_unix_stub(
        "cl",
        "HTTP/1.1 200 OK\r\nContent-Length: 24\r\n\r\n{\"pending\":3,\"failed\":0}",
        Duration::from_secs(5),
    );
    let (n, took) = wu_probe_unix(path, Duration::from_secs(2)).await;
    assert_eq!(n, Some(3));
    assert!(took < Duration::from_millis(500), "took {took:?}");
}

/// Header name matching is case-insensitive.
#[tokio::test]
async fn wu_probe_content_length_case_insensitive() {
    let (_d, path) = wu_unix_stub(
        "cli",
        "HTTP/1.1 200 OK\r\ncontent-length: 24\r\n\r\n{\"pending\":0,\"failed\":0}",
        Duration::from_secs(5),
    );
    let (n, took) = wu_probe_unix(path, Duration::from_secs(2)).await;
    assert_eq!(n, Some(0));
    assert!(took < Duration::from_millis(500), "took {took:?}");
}

#[tokio::test]
async fn wu_probe_oversized_content_length_fails_closed() {
    let (_d, path) = wu_unix_stub(
        "big",
        "HTTP/1.1 200 OK\r\nContent-Length: 99999\r\n\r\n{\"pending\":0}",
        Duration::from_secs(5),
    );
    let (n, took) = wu_probe_unix(path, Duration::from_secs(2)).await;
    assert_eq!(n, None);
    assert!(took < Duration::from_millis(500), "took {took:?}");
}

#[tokio::test]
async fn wu_probe_chunked_fails_closed() {
    let (_d, path) = wu_unix_stub(
        "chk",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n18\r\n{\"pending\":0,\"failed\":0}\r\n0\r\n\r\n",
        Duration::from_secs(5),
    );
    let (n, took) = wu_probe_unix(path, Duration::from_secs(2)).await;
    assert_eq!(n, None);
    assert!(took < Duration::from_millis(500), "took {took:?}");
}

#[tokio::test]
async fn wu_probe_invalid_content_length_fails_closed() {
    let (_d, path) = wu_unix_stub(
        "bad",
        "HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\n{\"pending\":0}",
        Duration::from_secs(5),
    );
    let (n, took) = wu_probe_unix(path, Duration::from_secs(2)).await;
    assert_eq!(n, None);
    assert!(took < Duration::from_millis(500), "took {took:?}");
}

/// No Content-Length + peer closes: EOF still delimits (old behaviour).
#[tokio::test]
async fn wu_probe_no_content_length_reads_to_eof() {
    let (_d, path) = wu_unix_stub(
        "eof",
        "HTTP/1.1 200 OK\r\n\r\n{\"pending\":7,\"failed\":0}",
        Duration::ZERO,
    );
    let (n, _) = wu_probe_unix(path, Duration::from_secs(2)).await;
    assert_eq!(n, Some(7));
}

// The probe-response framing itself is unit-tested in
// `crate::do_usage::tests::response_progress_framing` (the logic
// moved there with the shared `probe_http_get`).

/// No waitUntil endpoint on the spec (legacy launch) → the drain is
/// byte-identical to before: idle → SIGTERM in the same turn.
#[tokio::test]
async fn waituntil_absent_endpoint_sigterms_immediately() {
    let dir = tmpdir("mig12-absent");
    let mut actor = test_actor(SupervisorDeps::default());
    let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
    gen.pid = DEAD_PID;
    let now = Instant::now();
    actor.enter_draining(gen, now, false);
    assert!(
        actor.draining[0].sigterm_at.is_some(),
        "gen without waituntil endpoint keeps the MIG-11 same-turn SIGTERM"
    );
}

// ---------- MIG-12-r2: do_switch-bounded waitUntil grace ----------

/// A do_switch draining generation's waitUntil wait ends at the
/// do-switch grace — NOT the global `wait_until_grace`: its drain
/// sits inside the switch-hold window, so the SIGTERM lands at the
/// shorter bound, the drop is `do_switch_grace_expired`, and the
/// `waituntil_wait` stage records the idle→SIGTERM span.
#[tokio::test]
async fn waituntil_do_switch_grace_truncates_sigterm() {
    let dir = tmpdir("mig12r2-do-grace");
    let addr = wu_tcp_stub("{\"pending\":3,\"failed\":0}").await;
    let mut actor = test_actor(SupervisorDeps::default());
    actor.tenant_id = "t-wu-do".into();
    actor.wait_until_grace = Duration::from_secs(30);
    actor.do_switch_wait_until_grace = Duration::from_millis(200);
    let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
    gen.pid = DEAD_PID;
    gen.spec = Box::new(wu_spec(&dir, crate::endpoint::WorkerEndpoint::Tcp(addr)));
    let now = Instant::now();
    actor.enter_draining(gen, now, true);
    assert!(actor.draining[0].do_switch);
    assert!(actor.draining[0].sigterm_at.is_none());
    let ev = next_wu_ev(&mut actor).await;
    actor.on_ev(ev); // Pending(3) recorded
    assert!(
        actor.draining[0].sigterm_at.is_none(),
        "pending>0 inside the do-switch grace must still defer"
    );
    // Past the 200 ms do-switch bound but far inside the global
    // 30 s one — only the do-switch bound can explain a SIGTERM.
    actor.service_draining(now + Duration::from_millis(500));
    assert!(
        actor.draining[0].sigterm_at.is_some(),
        "do_switch gen must SIGTERM at the do-switch grace"
    );
    let rendered = crate::metrics::registry().render();
    assert!(
        rendered.contains("of_host_waituntil_dropped_total{reason=\"do_switch_grace_expired\"}"),
        "do_switch_grace_expired drop must be counted: {rendered}"
    );
    assert!(
        rendered.contains("stage=\"waituntil_wait\""),
        "waituntil_wait stage must be observed for do_switch gens: {rendered}"
    );
}

/// A NON-do_switch draining generation ignores the do-switch bound
/// entirely — it still waits out the global `wait_until_grace`.
#[tokio::test]
async fn waituntil_non_do_switch_keeps_global_grace() {
    let dir = tmpdir("mig12r2-nondo");
    let addr = wu_tcp_stub("{\"pending\":1,\"failed\":0}").await;
    let mut actor = test_actor(SupervisorDeps::default());
    actor.wait_until_grace = Duration::from_millis(600);
    actor.do_switch_wait_until_grace = Duration::from_millis(100);
    let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
    gen.pid = DEAD_PID;
    gen.spec = Box::new(wu_spec(&dir, crate::endpoint::WorkerEndpoint::Tcp(addr)));
    let now = Instant::now();
    actor.enter_draining(gen, now, false);
    let ev = next_wu_ev(&mut actor).await;
    actor.on_ev(ev); // Pending(1)
                     // Past the 100 ms do-switch bound — irrelevant here; inside
                     // the 600 ms global grace, the gen must still be waiting.
    actor.service_draining(now + Duration::from_millis(300));
    assert!(
        actor.draining[0].sigterm_at.is_none(),
        "non-do_switch gen must wait out the global grace, not the do-switch one"
    );
    actor.service_draining(now + Duration::from_millis(700));
    assert!(
        actor.draining[0].sigterm_at.is_some(),
        "global grace expiry still SIGTERMs"
    );
}

/// `do_switch_wait_until_grace = 0` disables the wait for do_switch
/// generations only — an idle one SIGTERMs in the same turn (the
/// MIG-11 zero-added-latency path), probe never consulted.
#[tokio::test]
async fn waituntil_do_switch_grace_zero_sigterms_same_turn() {
    let dir = tmpdir("mig12r2-do-zero");
    let addr = wu_tcp_stub("{\"pending\":9,\"failed\":0}").await;
    let mut actor = test_actor(SupervisorDeps::default());
    actor.wait_until_grace = Duration::from_secs(30);
    actor.do_switch_wait_until_grace = Duration::ZERO;
    let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
    gen.pid = DEAD_PID;
    gen.spec = Box::new(wu_spec(&dir, crate::endpoint::WorkerEndpoint::Tcp(addr)));
    actor.enter_draining(gen, Instant::now(), true);
    assert!(
        actor.draining[0].sigterm_at.is_some(),
        "do-switch grace = 0 → same-turn SIGTERM (no waitUntil wait)"
    );
    assert!(
        actor.draining[0].wu_probe.is_none(),
        "disabled wait must not spawn a probe"
    );
}
