//! Durable Object usage collection tests (#464).

use super::*;

// ---------- #464: DO usage collection ----------

/// Path-aware aggregate-probe stub: `/of/do-usage` answers the
/// mutable usage body, every other path the pending-0 reply.
async fn do_usage_tcp_stub(usage_body: Arc<std::sync::Mutex<String>>) -> std::net::SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let mut buf = [0u8; 8192];
            let n = s.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let body = if req.contains(of_config::waituntil::DO_USAGE_PATH) {
                usage_body.lock().unwrap().clone()
            } else {
                "{\"pending\":0,\"failed\":0}".to_string()
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = s.write_all(resp.as_bytes()).await;
        }
    });
    addr
}

/// A spec with a probe endpoint AND declared DO storage (the
/// #464 polling gate), for worker `w1`.
fn do_usage_spec(dir: &Path, ep: crate::endpoint::WorkerEndpoint) -> TenantLaunchSpec {
    let mut spec = wu_spec(dir, ep);
    spec.do_storage = Some(crate::spec::DoStorageSpec {
        tenant_dir: dir.to_path_buf(),
        worker_classes: BTreeMap::from([("w1".to_string(), vec!["a".repeat(64)])]),
        transfer_sources: BTreeMap::new(),
    });
    spec
}

/// One `{w1: {class: counters}}` probe body.
#[allow(clippy::too_many_arguments)]
fn do_usage_body(
    class: &str,
    sql_read: u64,
    sql_written: u64,
    kv_read: u64,
    kv_written: u64,
    delete_all: u64,
    alarm_rows: u64,
    http: u64,
    rpc: u64,
    alarm: u64,
    ws_upgrade: u64,
    ws_messages: u64,
) -> String {
    format!(
        "{{\"w1\":{{\"{class}\":{{\"sqlRowsRead\":{sql_read},\"sqlRowsWritten\":{sql_written},\"kvRowsReadEstimated\":{kv_read},\"kvRowsWrittenEstimated\":{kv_written},\"deleteAllCalls\":{delete_all},\"alarmRowsWritten\":{alarm_rows},\"requests\":{{\"http\":{http},\"rpc\":{rpc},\"alarm\":{alarm},\"wsUpgrade\":{ws_upgrade},\"wsMessagesIn\":{ws_messages}}}}}}}}}"
    )
}

/// Pull the next DoUsageResult the spawned probe delivers (bounded).
async fn next_do_usage_ev(actor: &mut Actor) -> Ev {
    match tokio::time::timeout(Duration::from_secs(5), actor.ev_rx.recv())
        .await
        .expect("usage probe event must land")
        .expect("ev channel open")
    {
        ev @ Ev::DoUsageResult { .. } => ev,
        _ => panic!("expected DoUsageResult"),
    }
}

fn metered(actor: &Actor, class: &str) -> crate::do_usage::DoUsageCounters {
    actor
        .runtime
        .do_usage_counters("w1", class)
        .expect("class must be metered")
}

/// End to end at the actor: periodic polls fold deltas, the
/// bundled fetch on the SIGTERM-deciding waitUntil verdict folds
/// the old generation's final tail, and the new generation folds
/// from its own zero baseline — cumulative equals gen1-final +
/// gen2, with Prometheus rows following billing composition.
#[tokio::test]
async fn do_usage_poll_switch_and_final_fold_without_double_count() {
    let dir = tmpdir("do-usage-poll");
    let body = Arc::new(std::sync::Mutex::new(do_usage_body(
        "PollCounter",
        5,
        3,
        4,
        2,
        1,
        1,
        1,
        2,
        0,
        1,
        2,
    )));
    let addr = do_usage_tcp_stub(body.clone()).await;
    let mut actor = test_actor(SupervisorDeps::default());
    let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
    gen.pid = DEAD_PID;
    gen.spec = Box::new(do_usage_spec(
        &dir,
        crate::endpoint::WorkerEndpoint::Tcp(addr),
    ));
    actor.active = Some(gen);

    // Poll 1: first snapshot of the generation folds in full.
    actor.next_do_usage_poll = Instant::now();
    actor.on_tick();
    let ev = next_do_usage_ev(&mut actor).await;
    actor.on_ev(ev);
    let c = metered(&actor, "PollCounter");
    assert_eq!((c.sql_rows_read, c.sql_rows_written), (5, 3), "{c:?}");

    // Poll 2: only the delta folds (read 5→9, written 3→6).
    *body.lock().unwrap() = do_usage_body("PollCounter", 9, 6, 4, 5, 1, 1, 3, 2, 1, 1, 2);
    actor.next_do_usage_poll = Instant::now();
    actor.on_tick();
    let ev = next_do_usage_ev(&mut actor).await;
    actor.on_ev(ev);
    let c = metered(&actor, "PollCounter");
    assert_eq!(
        (
            c.sql_rows_read,
            c.kv_rows_written_estimated,
            c.requests.http
        ),
        (9, 5, 3),
        "delta fold, not a second full add: {c:?}"
    );

    // Drain: the waitUntil verdict that SIGTERMs carries the
    // final tail (read 9→12 …) folded in the same round.
    *body.lock().unwrap() = do_usage_body("PollCounter", 12, 7, 6, 5, 1, 2, 4, 4, 1, 2, 3);
    let gen = actor.active.take().expect("gen1 live");
    actor.enter_draining(gen, Instant::now(), false);
    assert!(
        actor.draining[0].sigterm_at.is_none(),
        "unprobed gen must not SIGTERM yet"
    );
    let ev = next_wu_ev(&mut actor).await;
    actor.on_ev(ev);
    assert!(
        actor.draining[0].sigterm_at.is_some(),
        "pending-0 verdict SIGTERMs"
    );
    let c = metered(&actor, "PollCounter");
    assert_eq!(
        (c.sql_rows_read, c.sql_rows_written, c.alarm_rows_written),
        (12, 7, 2),
        "old generation's final counts survive the drain: {c:?}"
    );

    // Generation 2 (fresh process counters from zero) folds its
    // own snapshot on top — no reset, no double count.
    *body.lock().unwrap() = do_usage_body("PollCounter", 2, 1, 1, 1, 0, 0, 1, 0, 0, 0, 0);
    let mut gen2 = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
    gen2.id = 2;
    gen2.pid = DEAD_PID;
    gen2.spec = Box::new(do_usage_spec(
        &dir,
        crate::endpoint::WorkerEndpoint::Tcp(addr),
    ));
    actor.active = Some(gen2);
    actor.next_do_usage_poll = Instant::now();
    actor.on_tick();
    let ev = next_do_usage_ev(&mut actor).await;
    actor.on_ev(ev);
    let c = metered(&actor, "PollCounter");
    assert_eq!(
        (
            c.sql_rows_read,
            c.sql_rows_written,
            c.kv_rows_read_estimated,
            c.kv_rows_written_estimated,
            c.delete_all_calls,
            c.alarm_rows_written,
            c.requests.http,
            c.requests.rpc,
            c.requests.alarm,
            c.requests.ws_upgrade,
            c.requests.ws_messages_in,
        ),
        (14, 8, 7, 6, 1, 2, 5, 4, 1, 2, 3),
        "cumulative = gen1 final + gen2: {c:?}"
    );

    // Prometheus rows follow billing composition over the whole
    // sequence: read = (12+6) + (2+1) = 21;
    // written = (7+5+2) + (1+1+0) = 16.
    let needle = "class=\"PollCounter\"";
    assert_eq!(rendered_counter("of_host_do_rows_read_total", needle), 21.0);
    assert_eq!(
        rendered_counter("of_host_do_rows_written_total", needle),
        16.0
    );
    assert_eq!(
        rendered_counter("of_host_do_requests_total", needle),
        5.0 + 4.0 + 1.0 + 2.0 + 3.0,
        "request kinds sum into the one counter family"
    );
}

/// `activeSeconds` folds as a delta and `complete=false` is
/// sticky on both the cumulative view and its gauge; a later
/// complete snapshot cannot restore it.
#[tokio::test]
async fn do_usage_active_seconds_and_complete_are_folded() {
    let dir = tmpdir("do-usage-active");
    let body = Arc::new(std::sync::Mutex::new(
        "{\"w1\":{\"ActiveCounter\":{\"activeSeconds\":1.5,\"complete\":true}}}".to_string(),
    ));
    let addr = do_usage_tcp_stub(body.clone()).await;
    let mut actor = test_actor(SupervisorDeps::default());
    let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
    gen.pid = DEAD_PID;
    gen.spec = Box::new(do_usage_spec(
        &dir,
        crate::endpoint::WorkerEndpoint::Tcp(addr),
    ));
    actor.active = Some(gen);

    actor.next_do_usage_poll = Instant::now();
    actor.on_tick();
    let ev = next_do_usage_ev(&mut actor).await;
    actor.on_ev(ev);
    let c = metered(&actor, "ActiveCounter");
    assert_eq!(c.active_seconds, 1.5, "{c:?}");
    assert!(c.complete, "{c:?}");
    let needle = "class=\"ActiveCounter\"";
    assert_eq!(
        rendered_counter("of_host_do_active_seconds_total", needle),
        1.5,
        "first snapshot folds the whole duration"
    );
    assert_eq!(rendered_counter("of_host_do_usage_complete", needle), 1.0);

    // Second snapshot adds only the 0.5 s growth and overflows
    // the busy-instance cap.
    *body.lock().unwrap() =
        "{\"w1\":{\"ActiveCounter\":{\"activeSeconds\":2.0,\"complete\":false}}}".to_string();
    actor.next_do_usage_poll = Instant::now();
    actor.on_tick();
    let ev = next_do_usage_ev(&mut actor).await;
    actor.on_ev(ev);
    let c = metered(&actor, "ActiveCounter");
    assert_eq!(c.active_seconds, 2.0, "delta only, not the total twice");
    assert!(!c.complete, "{c:?}");
    assert_eq!(
        rendered_counter("of_host_do_active_seconds_total", needle),
        2.0
    );
    assert_eq!(
        rendered_counter("of_host_do_usage_complete", needle),
        0.0,
        "overflowed class is reported partial"
    );

    // A later complete snapshot (or generation) cannot undo it.
    *body.lock().unwrap() =
        "{\"w1\":{\"ActiveCounter\":{\"activeSeconds\":3.0,\"complete\":true}}}".to_string();
    actor.next_do_usage_poll = Instant::now();
    actor.on_tick();
    let ev = next_do_usage_ev(&mut actor).await;
    actor.on_ev(ev);
    let c = metered(&actor, "ActiveCounter");
    assert_eq!(c.active_seconds, 3.0, "{c:?}");
    assert!(!c.complete, "complete=false is sticky: {c:?}");
    assert_eq!(
        rendered_counter("of_host_do_active_seconds_total", needle),
        3.0
    );
    assert_eq!(
        rendered_counter("of_host_do_usage_complete", needle),
        0.0,
        "a complete flag cannot restore a partial class"
    );
}

/// With the waitUntil grace disabled there is no bundled fetch,
/// so SIGTERM defers for one standalone final probe — and only
/// for generations that declare DO storage.
#[tokio::test]
async fn do_usage_final_probe_defers_sigterm_when_grace_zero() {
    let dir = tmpdir("do-usage-final");
    let body = Arc::new(std::sync::Mutex::new(do_usage_body(
        "FinalCounter",
        5,
        3,
        0,
        0,
        0,
        0,
        1,
        0,
        0,
        0,
        0,
    )));
    let addr = do_usage_tcp_stub(body.clone()).await;
    let mut actor = test_actor(SupervisorDeps::default());
    actor.wait_until_grace = Duration::ZERO;
    let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
    gen.pid = DEAD_PID;
    gen.spec = Box::new(do_usage_spec(
        &dir,
        crate::endpoint::WorkerEndpoint::Tcp(addr),
    ));
    actor.enter_draining(gen, Instant::now(), false);
    assert!(
        actor.draining[0].sigterm_at.is_none(),
        "SIGTERM must wait for the final usage fold"
    );
    let ev = next_do_usage_ev(&mut actor).await;
    assert!(
        matches!(
            ev,
            Ev::DoUsageResult {
                final_probe: true,
                ..
            }
        ),
        "expected the final probe result"
    );
    actor.on_ev(ev);
    assert!(
        actor.draining[0].sigterm_at.is_some(),
        "SIGTERM follows the final fold in the same turn"
    );
    let c = metered(&actor, "FinalCounter");
    assert_eq!((c.sql_rows_read, c.sql_rows_written), (5, 3), "{c:?}");
}

/// A generation with DO storage but NO probe endpoint has no
/// usage surface to fold — the grace-zero drain SIGTERMs in the
/// same turn (regression: the final-fold guard must not fire
/// without an endpoint).
#[tokio::test]
async fn do_usage_final_probe_skipped_without_endpoint() {
    let dir = tmpdir("do-usage-noendpoint");
    let mut actor = test_actor(SupervisorDeps::default());
    actor.wait_until_grace = Duration::ZERO;
    let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
    gen.pid = DEAD_PID;
    let mut spec = test_spec(&dir);
    spec.do_storage = Some(crate::spec::DoStorageSpec {
        tenant_dir: dir.to_path_buf(),
        worker_classes: BTreeMap::from([("w1".to_string(), vec!["a".repeat(64)])]),
        transfer_sources: BTreeMap::new(),
    });
    gen.spec = Box::new(spec);
    actor.enter_draining(gen, Instant::now(), false);
    assert!(
        actor.draining[0].sigterm_at.is_some(),
        "no endpoint → same-turn SIGTERM, no final probe"
    );
    assert!(
        actor.draining[0].usage_final_probe.is_none(),
        "no final probe may be armed without an endpoint"
    );
}

/// Probe failure at poll time and at final-fold time keeps the
/// last-known totals, counts the failure, and never stalls the
/// drain.
#[tokio::test]
async fn do_usage_probe_failure_keeps_last_known_totals() {
    let dir = tmpdir("do-usage-fail");
    let body = Arc::new(std::sync::Mutex::new(do_usage_body(
        "FailCounter",
        5,
        3,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    )));
    let addr = do_usage_tcp_stub(body.clone()).await;
    let mut actor = test_actor(SupervisorDeps::default());
    let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
    gen.pid = DEAD_PID;
    gen.spec = Box::new(do_usage_spec(
        &dir,
        crate::endpoint::WorkerEndpoint::Tcp(addr),
    ));
    actor.active = Some(gen);
    actor.next_do_usage_poll = Instant::now();
    actor.on_tick();
    let ev = next_do_usage_ev(&mut actor).await;
    actor.on_ev(ev);
    assert_eq!(metered(&actor, "FailCounter").sql_rows_read, 5);

    // Poll failure: garbage body → totals unchanged.
    *body.lock().unwrap() = "not json".to_string();
    actor.next_do_usage_poll = Instant::now();
    actor.on_tick();
    let ev = next_do_usage_ev(&mut actor).await;
    actor.on_ev(ev);
    let c = metered(&actor, "FailCounter");
    assert_eq!(
        (c.sql_rows_read, c.sql_rows_written),
        (5, 3),
        "failed poll keeps last-known totals: {c:?}"
    );
    assert!(
        crate::metrics::registry()
            .render()
            .contains("of_host_do_usage_probe_failures_total{kind=\"poll\""),
        "poll failure must be counted"
    );

    // Final-fold failure on the grace-zero path: SIGTERM still
    // follows the failed probe, totals unchanged.
    actor.wait_until_grace = Duration::ZERO;
    let gen = actor.active.take().expect("gen live");
    actor.enter_draining(gen, Instant::now(), false);
    assert!(actor.draining[0].sigterm_at.is_none());
    let ev = next_do_usage_ev(&mut actor).await;
    assert!(
        matches!(
            ev,
            Ev::DoUsageResult {
                final_probe: true,
                ..
            }
        ),
        "expected the final probe result"
    );
    actor.on_ev(ev);
    assert!(
        actor.draining[0].sigterm_at.is_some(),
        "failed final probe SIGTERMs, never stalls"
    );
    let c = metered(&actor, "FailCounter");
    assert_eq!((c.sql_rows_read, c.sql_rows_written), (5, 3), "{c:?}");
    assert!(
        crate::metrics::registry()
            .render()
            .contains("of_host_do_usage_probe_failures_total{kind=\"final\""),
        "final probe failure must be counted"
    );
}

/// A draining generation whose probe reports pending>0 must NOT be
/// SIGTERMed — the SIGTERM waits for a Pending(0) verdict or grace.
#[tokio::test]
async fn waituntil_pending_defers_sigterm_until_zero() {
    let dir = tmpdir("mig12-pending");
    let addr = wu_tcp_stub("{\"pending\":2,\"failed\":0}").await;
    let mut actor = test_actor(SupervisorDeps::default());
    let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
    gen.pid = DEAD_PID;
    gen.spec = Box::new(wu_spec(&dir, crate::endpoint::WorkerEndpoint::Tcp(addr)));
    let now = Instant::now();
    actor.enter_draining(gen, now, false);
    assert!(
        actor.draining[0].sigterm_at.is_none(),
        "unprobed waitUntil gen must not be SIGTERMed in the same turn"
    );
    let ev = next_wu_ev(&mut actor).await;
    actor.on_ev(ev);
    assert!(
        actor.draining[0].sigterm_at.is_none(),
        "pending>0 verdict must keep deferring SIGTERM"
    );
}
