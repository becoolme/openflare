//! Pre-launch config preflight tests and switch-gate hold caps.

use super::*;

// ---- W1-r2/P0-2: pre-launch config preflight ----

/// Bounded wait for the preflight unit tests — fast, but long
/// enough for a `sh` child to print and exit.
const PREFLIGHT_TEST_TIMEOUT: Duration = Duration::from_secs(10);

/// A stand-in `workerd`: argv-compatible, prints `script` on
/// stderr, exits `code`.
fn fake_workerd(dir: &Path, script: &str, code: i32) -> PathBuf {
    let bin = dir.join("workerd");
    write_executable_script(
        &bin,
        &format!("#!/bin/sh\ncat <<'EOF' >&2\n{script}\nEOF\nexit {code}\n"),
        0o755,
    );
    bin
}

#[test]
fn preflight_passes_on_sentinel_only_stderr() {
    let dir = tmpdir("pf-ok");
    let cfg = dir.join("config.capnp");
    std::fs::write(&cfg, b"(services = [])").unwrap();
    let bin = fake_workerd(
        &dir,
        "workerd/server/server.c++:7475: error: No tests found!\nTests failed!",
        1,
    );
    preflight_workerd(
        &bin,
        &cfg,
        &[],
        &[],
        std::iter::empty(),
        PREFLIGHT_TEST_TIMEOUT,
    )
    .expect("sentinel-only stderr = loadable");
}

#[test]
fn preflight_rejects_load_errors() {
    let dir = tmpdir("pf-bad");
    let cfg = dir.join("config.capnp");
    std::fs::write(&cfg, b"(services = [])").unwrap();
    let bin = fake_workerd(
        &dir,
        "service w: Uncaught Error: No such module \"miniflare:zod\".\n  imported from \"workflows.mjs\"",
        1,
    );
    let err = preflight_workerd(
        &bin,
        &cfg,
        &[],
        &[],
        std::iter::empty(),
        PREFLIGHT_TEST_TIMEOUT,
    )
    .expect_err("load-error stderr must reject");
    assert_eq!(err.kind, of_config::check::CheckKind::Rejected, "{err:?}");
    assert!(
        err.detail.contains("miniflare:zod"),
        "tail carries the cause: {err:?}"
    );
}

#[test]
fn preflight_rejects_unexplained_exit() {
    let dir = tmpdir("pf-empty");
    let cfg = dir.join("config.capnp");
    std::fs::write(&cfg, b"(services = [])").unwrap();
    let bin = fake_workerd(&dir, "", 1);
    preflight_workerd(
        &bin,
        &cfg,
        &[],
        &[],
        std::iter::empty(),
        PREFLIGHT_TEST_TIMEOUT,
    )
    .expect_err("silent non-zero exit must not pass as 'no tests'");
}

/// The preflight child gets the live launch's identity and
/// environment allowlist (`base_env` + `env`), nothing else.
#[test]
fn preflight_isolation_mirrors_the_launch_spec() {
    let dir = tmpdir("pf-iso-spec");
    let mut spec = test_spec(&dir);
    spec.base_env.insert("PATH".into(), "/usr/bin:/bin".into());
    spec.env.insert(
        "OF_SECRET_X".into(),
        of_config::SecretValue::new("sv".to_string()),
    );
    spec.isolation = Some(crate::spec::TenantIsolation {
        uid: 4242,
        gid: 4242,
    });
    let iso = preflight_isolation(&spec, true);
    assert!(iso.required);
    assert_eq!(iso.identity, spec.isolation);
    let env = iso.env.expect("env is always an explicit allowlist");
    assert!(env.contains(&("PATH".into(), "/usr/bin:/bin".into())));
    assert!(env.contains(&("OF_SECRET_X".into(), "sv".into())));
    assert_eq!(env.len(), 2, "{env:?}");
}

/// Fail closed: a host running with isolation whose spec carries no
/// tenant identity never runs the check with host credentials.
#[test]
fn preflight_fails_closed_when_isolation_lacks_identity() {
    let dir = tmpdir("pf-iso-closed");
    let cfg = dir.join("config.capnp");
    std::fs::write(&cfg, b"(services = [])").unwrap();
    let bin = fake_workerd(&dir, "No tests found!", 1);
    let mut spec = test_spec(&dir);
    spec.base_env.insert("PATH".into(), "/usr/bin:/bin".into());
    assert!(spec.isolation.is_none());
    let err = preflight_workerd_cancellable(
        &bin,
        &cfg,
        &[],
        &[],
        std::iter::empty(),
        &preflight_isolation(&spec, true),
        PREFLIGHT_TEST_TIMEOUT,
        Arc::new(AtomicBool::new(false)),
    )
    .expect_err("isolation required without identity must reject");
    assert_eq!(err.kind, of_config::check::CheckKind::Rejected, "{err:?}");
    assert!(err.detail.contains("no tenant identity"), "{err:?}");
    // Same spec on a non-isolating host: the check runs and passes.
    preflight_workerd_cancellable(
        &bin,
        &cfg,
        &[],
        &[],
        std::iter::empty(),
        &preflight_isolation(&spec, false),
        PREFLIGHT_TEST_TIMEOUT,
        Arc::new(AtomicBool::new(false)),
    )
    .expect("no isolation policy: the check runs");
}

#[test]
fn preflight_redacts_env_values_from_tail() {
    let dir = tmpdir("pf-secret");
    let cfg = dir.join("config.capnp");
    std::fs::write(&cfg, b"(services = [])").unwrap();
    let bin = fake_workerd(
        &dir,
        "service w: Uncaught Error: leaked hunter2-value in diagnostics",
        1,
    );
    let err = preflight_workerd(
        &bin,
        &cfg,
        &[],
        &[],
        std::iter::once("hunter2-value".to_string()),
        PREFLIGHT_TEST_TIMEOUT,
    )
    .expect_err("must reject");
    assert!(
        !err.detail.contains("hunter2-value"),
        "needle leaked: {err:?}"
    );
    assert!(
        err.detail.contains("***"),
        "redaction marker expected: {err:?}"
    );
}

/// MIG-9: await the off-actor preflight verdict and feed it back
/// through `on_ev` — the async equivalent of the old synchronous
/// `start_pending_launch` return. Bounded so a wedged check fails
/// the test instead of hanging it.
async fn drive_preflight(a: &mut Actor) {
    let ev = tokio::time::timeout(Duration::from_secs(30), a.ev_rx.recv())
        .await
        .expect("preflight verdict timed out")
        .expect("ev channel closed");
    a.on_ev(ev);
}

/// MIG-8: a config workerd refuses to load must NEVER reach the
/// serialized DO drain — preflight runs before `active` is moved,
/// the serving generation survives untouched, and the tenant takes
/// the bounded switch-failure path (latching `SwitchFailed` here
/// with `max_switch_failures = 1`). Regression for the
/// 2026-11-17 incident: an unvalidated config drained the old
/// generation first, blanking the whole tenant for ~30 s.
#[tokio::test]
async fn mig8_preflight_reject_never_drains_old_generation() {
    let dir = tmpdir("mig8-pf-reject");
    let tenant_dir = dir.join("do-t");
    let tomb_dir = dir.join("wf-del");
    let leased = "e5f6".repeat(16);
    let (mut actor, _wal) = launch_actor(
        Arc::new(StubPlacement(PlacementError::Store(std::io::Error::new(
            std::io::ErrorKind::Other,
            "unused",
        )))),
        &dir,
        &tenant_dir,
        &tomb_dir,
        &leased,
    );
    // Serving generation + an unproven digest → preflight must run.
    actor.active = Some(fake_live_gen(&dir, 60_000).await);
    actor.runtime.mark_served();
    actor.preflight_ok_digest = None;
    actor.max_switch_failures = 1;
    let spec_dir = actor.desired_spec.as_ref().unwrap().work_dir.clone();
    std::fs::write(spec_dir.join("config.capnp"), b"(services = [])").unwrap();
    actor.desired_spec.as_mut().unwrap().binary =
        fake_workerd(&dir, "service w: Uncaught Error: top-level boom", 1);
    actor.start_pending_launch(false);
    // MIG-9: the verdict now lands asynchronously via
    // `Ev::PreflightDone` — the call above only DISPATCHED the
    // check (actor not pinned); drive the verdict to see the
    // failure path.
    assert!(
        actor.active.is_some() && actor.draining.is_empty(),
        "dispatch alone must not drain"
    );
    drive_preflight(&mut actor).await;
    assert!(
        actor.active.is_some(),
        "rejected preflight must keep the old generation serving"
    );
    assert!(
        actor.draining.is_empty(),
        "rejected preflight must never drain"
    );
    assert_eq!(actor.runtime.state(), TenantState::SwitchFailed);
    let err = actor.runtime.last_error().unwrap_or_default();
    assert!(err.contains("config-load"), "typed reason: {err}");
    assert!(
        actor.preflight_ok_digest.is_none(),
        "a refused digest must never be cached as proven"
    );
}

/// MIG-8: a PASSING preflight reaches the serialized switch —
/// the live DO generation moves to draining and the digest is
/// cached as proven (so a retry of the same desired skips the
/// subprocess entirely).
#[tokio::test]
async fn mig8_preflight_pass_then_serialized_drain() {
    let dir = tmpdir("mig8-pf-pass");
    let tenant_dir = dir.join("do-t");
    let tomb_dir = dir.join("wf-del");
    let leased = "e5f7".repeat(16);
    let (mut actor, _wal) = launch_actor(
        Arc::new(StubPlacement(PlacementError::Store(std::io::Error::new(
            std::io::ErrorKind::Other,
            "unused",
        )))),
        &dir,
        &tenant_dir,
        &tomb_dir,
        &leased,
    );
    actor.active = Some(fake_live_gen(&dir, 60_000).await);
    actor.runtime.mark_served();
    actor.preflight_ok_digest = None;
    let spec_dir = actor.desired_spec.as_ref().unwrap().work_dir.clone();
    std::fs::write(spec_dir.join("config.capnp"), b"(services = [])").unwrap();
    actor.desired_spec.as_mut().unwrap().binary = fake_workerd(
        &dir,
        "workerd/server/server.c++:7475: error: No tests found!\nTests failed!",
        1,
    );
    actor.start_pending_launch(false);
    assert!(
        actor.active.is_some(),
        "pre-verdict: old generation still serving"
    );
    drive_preflight(&mut actor).await;
    assert!(
        actor.active.is_none(),
        "passed preflight → old generation moves to draining"
    );
    assert_eq!(actor.draining.len(), 1, "serialized switch drains first");
    assert!(
        actor.do_wait_since.is_some(),
        "serialized switch waits for the drain"
    );
    assert_eq!(
        actor.preflight_ok_digest.as_deref(),
        Some("d"),
        "proven digest cached"
    );
}

/// MIG-8: a wedged `workerd test` must fail closed on the caller's
/// bound — killed inside `preflight_timeout`, the old generation
/// never drained, and the typed failure recorded. Covers the
/// "preflight timeout" branch end-to-end (the kill/reap mechanics
/// themselves are proven in of-config's check tests).
#[tokio::test]
async fn mig8_preflight_timeout_fails_closed_without_drain() {
    let dir = tmpdir("mig8-pf-timeout");
    let tenant_dir = dir.join("do-t");
    let tomb_dir = dir.join("wf-del");
    let leased = "e5f8".repeat(16);
    let (mut actor, _wal) = launch_actor(
        Arc::new(StubPlacement(PlacementError::Store(std::io::Error::new(
            std::io::ErrorKind::Other,
            "unused",
        )))),
        &dir,
        &tenant_dir,
        &tomb_dir,
        &leased,
    );
    actor.active = Some(fake_live_gen(&dir, 60_000).await);
    actor.runtime.mark_served();
    actor.preflight_ok_digest = None;
    actor.max_switch_failures = 1;
    actor.preflight_timeout = Duration::from_millis(300);
    let spec_dir = actor.desired_spec.as_ref().unwrap().work_dir.clone();
    std::fs::write(spec_dir.join("config.capnp"), b"(services = [])").unwrap();
    // A `workerd test` that never returns.
    let bin = dir.join("wedged-workerd");
    write_executable_script(&bin, "#!/bin/sh\nsleep 30\n", 0o755);
    actor.desired_spec.as_mut().unwrap().binary = bin;
    let t0 = Instant::now();
    actor.start_pending_launch(false);
    assert!(
        actor.preflight.is_some(),
        "MIG-9: wedged check runs off-actor — dispatch returns instantly"
    );
    drive_preflight(&mut actor).await;
    assert!(
        t0.elapsed() < Duration::from_secs(10),
        "wedged child killed, not awaited to natural exit"
    );
    assert!(actor.active.is_some(), "timeout must not drain");
    assert!(actor.draining.is_empty());
    assert_eq!(actor.runtime.state(), TenantState::SwitchFailed);
    let err = actor.runtime.last_error().unwrap_or_default();
    assert!(err.contains("timeout"), "typed timeout reason: {err}");
}

/// MIG-9: the check must never pin the actor task — on a
/// single-threaded runtime the OLD synchronous call would have
/// frozen the ONLY worker thread for the whole timeout budget.
/// Now `start_pending_launch` returns instantly and a peer task
/// still completes.
#[tokio::test(flavor = "current_thread")]
async fn mig9_preflight_does_not_pin_the_actor_task() {
    let dir = tmpdir("mig9-pf-pin");
    let tenant_dir = dir.join("do-t");
    let tomb_dir = dir.join("wf-del");
    let leased = "e5fa".repeat(16);
    let (mut actor, _wal) = launch_actor(
        Arc::new(StubPlacement(PlacementError::Store(std::io::Error::new(
            std::io::ErrorKind::Other,
            "unused",
        )))),
        &dir,
        &tenant_dir,
        &tomb_dir,
        &leased,
    );
    actor.preflight_ok_digest = None;
    actor.preflight_timeout = Duration::from_secs(5);
    let spec_dir = actor.desired_spec.as_ref().unwrap().work_dir.clone();
    std::fs::write(spec_dir.join("config.capnp"), b"(services = [])").unwrap();
    let bin = dir.join("wedged-workerd");
    write_executable_script(&bin, "#!/bin/sh\nsleep 10\n", 0o755);
    actor.desired_spec.as_mut().unwrap().binary = bin;
    let t0 = Instant::now();
    actor.start_pending_launch(false);
    assert!(
        t0.elapsed() < Duration::from_secs(1),
        "dispatch must return instantly on a 1-thread runtime: {:?}",
        t0.elapsed()
    );
    assert!(actor.preflight.is_some(), "preflight ctx registered");
    // A peer task on the same single-threaded runtime still runs —
    // the old synchronous check would have starved it for 10 s.
    let probe = tokio::spawn(async { 42 });
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), probe)
            .await
            .unwrap()
            .unwrap(),
        42,
        "peer task starved — check is still on the actor thread"
    );
    // Cancel so the 10 s child dies now, not at deadline.
    actor.abort_pending();
    drive_preflight(&mut actor).await; // drains the Cancelled ev
}

/// MIG-9: stop mid-preflight — `abort_pending` flips the cancel
/// flag, the check group-kills + reaps the child inside one tick,
/// and the late `PreflightDone` verdict lands stale (ctx already
/// taken) without reviving the launch. Proves both the prompt
/// return and a dead grandchild pid.
#[tokio::test]
async fn mig9_stop_during_preflight_reaps_child_group() {
    let dir = tmpdir("mig9-pf-stop");
    let tenant_dir = dir.join("do-t");
    let tomb_dir = dir.join("wf-del");
    let leased = "e5fb".repeat(16);
    let (mut actor, _wal) = launch_actor(
        Arc::new(StubPlacement(PlacementError::Store(std::io::Error::new(
            std::io::ErrorKind::Other,
            "unused",
        )))),
        &dir,
        &tenant_dir,
        &tomb_dir,
        &leased,
    );
    actor.active = Some(fake_live_gen(&dir, 60_000).await);
    actor.runtime.mark_served();
    actor.preflight_ok_digest = None;
    actor.preflight_timeout = Duration::from_secs(30);
    let spec_dir = actor.desired_spec.as_ref().unwrap().work_dir.clone();
    std::fs::write(spec_dir.join("config.capnp"), b"(services = [])").unwrap();
    // Same grandchild-holds-pipes shape as the check tests: the
    // group must die, not just the leader.
    let pidfile = dir.join("child.pid");
    let bin = dir.join("wedged-workerd");
    write_executable_script(
        &bin,
        &format!(
            "#!/bin/sh\nsleep 30 & echo $! > {}; wait\n",
            pidfile.display()
        ),
        0o755,
    );
    actor.desired_spec.as_mut().unwrap().binary = bin;
    actor.start_pending_launch(false);
    assert!(actor.preflight.is_some());
    // Wait for the grandchild to actually spawn.
    let deadline = Instant::now() + Duration::from_secs(10);
    while !pidfile.exists() {
        assert!(Instant::now() < deadline, "child never started");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let t0 = Instant::now();
    actor.begin_drain(false); // the Stop path
    let _ = tokio::time::timeout(Duration::from_secs(10), actor.ev_rx.recv())
        .await
        .expect("cancelled check must still report its verdict");
    assert!(
        t0.elapsed() < Duration::from_secs(10),
        "cancelled check must return promptly, not at the 30 s deadline"
    );
    // The late verdict is stale — ctx already taken by abort_pending.
    assert!(actor.preflight.is_none());
    let pid: i32 = std::fs::read_to_string(&pidfile)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let gone = {
        let mut dead = false;
        for _ in 0..50 {
            let up = std::process::Command::new("kill")
                .args(["-0", &pid.to_string()])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !up {
                dead = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        dead
    };
    assert!(gone, "cancelled preflight child pid {pid} must be dead");
    // The stale verdict must not have revived a launch.
    assert!(actor.pending.is_none());
}

/// MIG-9: two tenants' slow preflights run CONCURRENTLY on the
/// blocking pool — both dispatches return before either verdict,
/// and both verdicts land inside one deadline (serialized would
/// take 2×).
#[tokio::test]
async fn mig9_concurrent_preflights_run_in_parallel() {
    let mk = |tag: &str| {
        let dir = tmpdir(tag);
        let tenant_dir = dir.join("do-t");
        let tomb_dir = dir.join("wf-del");
        let leased = "e5fc".repeat(16);
        let (mut actor, wal) = launch_actor(
            Arc::new(StubPlacement(PlacementError::Store(std::io::Error::new(
                std::io::ErrorKind::Other,
                "unused",
            )))),
            &dir,
            &tenant_dir,
            &tomb_dir,
            &leased,
        );
        actor.active = None;
        actor.runtime.mark_served();
        actor.preflight_ok_digest = None;
        actor.max_switch_failures = 1;
        actor.preflight_timeout = Duration::from_secs(2);
        let spec_dir = actor.desired_spec.as_ref().unwrap().work_dir.clone();
        std::fs::write(spec_dir.join("config.capnp"), b"(services = [])").unwrap();
        let bin = dir.join("wedged-workerd");
        write_executable_script(&bin, "#!/bin/sh\nsleep 10\n", 0o755);
        actor.desired_spec.as_mut().unwrap().binary = bin;
        (actor, wal)
    };
    let (mut a, _wa) = mk("mig9-pf-conc-a");
    let (mut b, _wb) = mk("mig9-pf-conc-b");
    let t0 = Instant::now();
    a.start_pending_launch(false);
    b.start_pending_launch(false);
    assert!(a.preflight.is_some() && b.preflight.is_some());
    drive_preflight(&mut a).await;
    drive_preflight(&mut b).await;
    assert!(
        t0.elapsed() < Duration::from_secs(3),
        "2 s + 2 s checks must overlap on the blocking pool: {:?}",
        t0.elapsed()
    );
    let ea = a.runtime.last_error().unwrap_or_default();
    let eb = b.runtime.last_error().unwrap_or_default();
    assert!(
        ea.contains("timeout") && eb.contains("timeout"),
        "{ea} / {eb}"
    );
}

#[tokio::test]
async fn switch_gate_try_hold_cas_never_exceeds_caps() {
    // W4-r3 P0-3: 64 racing holds against a 32-slot ceiling —
    // fetch_update CAS must cap successes at exactly 32 (a
    // load-then-add pair would overshoot).
    let gate = std::sync::Arc::new(SwitchGate::default());
    let mut joins = Vec::new();
    for _ in 0..64 {
        let g = gate.clone();
        joins.push(tokio::spawn(
            async move { g.try_hold(1 << 20, 32, 32 << 20) },
        ));
    }
    let mut ok = 0usize;
    for j in joins {
        ok += j.await.unwrap() as usize;
    }
    assert_eq!(ok, 32, "req ceiling overshot under concurrency");
    assert_eq!(gate.held(), 32);
    // Byte ceiling CAS: 33rd req only fits until bytes run out —
    // bytes=1MiB against a 2MiB cap with 3 racers → exactly 2.
    let gate = SwitchGate::default();
    assert!(gate.try_hold(1 << 20, 8, 2 << 20));
    assert!(gate.try_hold(1 << 20, 8, 2 << 20));
    assert!(!gate.try_hold(1, 8, 2 << 20), "byte ceiling overshot");
    assert_eq!(gate.held(), 2);
    // Releasing one MiB admits a small hold again — but not one
    // that would push bytes back over the cap.
    gate.unhold(1 << 20);
    assert!(gate.try_hold(1, 8, 2 << 20));
    assert!(!gate.try_hold(1 << 20, 8, 2 << 20));
}

#[tokio::test]
async fn switch_gate_clear_reaches_waiters_registered_before_end() {
    // W4-r3 P0-2: `notify_waiters` stores no permit — a waiter
    // must `enable()` its Notified BEFORE checking `active()`.
    // `end()` landing between registration and await MUST still
    // wake it (this is the lost-wake window).
    let gate = SwitchGate::default();
    gate.begin();
    let n = gate.cleared();
    tokio::pin!(n);
    n.as_mut().enable();
    gate.end(); // end AFTER registration but BEFORE the await
    tokio::time::timeout(std::time::Duration::from_millis(200), n)
        .await
        .expect("registered waiter missed the clear");
    // `end()` before the check: `active()` reads false — the
    // caller skips the wait entirely (no stale registration).
    gate.begin();
    gate.end();
    let n2 = gate.cleared();
    tokio::pin!(n2);
    n2.as_mut().enable();
    assert!(!gate.active(), "ended gate must read inactive");
}
