//! Runaway watchdog wiring tests (`sample_active`, heartbeat probes, kill marks).

use super::*;

/// P0-2 regression: `Fenced` at renew must stop the writer NOW —
/// the pre-fix code only re-armed at kill_due and kept serving
/// writes for up to `lease - 2*margin` after the fence.
// ---- PT1: runaway watchdog wiring (sample_active) ----

/// Scripted cpu_seconds source — each monitor tick pops one
/// sample; `None` models a sampler failure.
struct ScriptSampler(std::sync::Mutex<std::collections::VecDeque<Option<f64>>>);
impl crate::monitor::ResourceSampler for ScriptSampler {
    fn sample(&self, _pid: u32) -> crate::monitor::ResourceUsage {
        crate::monitor::ResourceUsage {
            cpu_seconds: self.0.lock().unwrap().pop_front().flatten(),
            rss_bytes: None,
            fds: None,
        }
    }
}

struct FixedProbe(bool);
impl crate::runaway::HeartbeatProbe for FixedProbe {
    fn probe(&self, _ep: &crate::endpoint::WorkerEndpoint, _t: Duration) -> bool {
        self.0
    }
}

fn runaway_spec(dir: &Path) -> TenantLaunchSpec {
    let mut spec = test_spec(dir);
    spec.limits.runaway = Some(crate::runaway::RunawaySpec {
        window: Duration::from_millis(100),
        min_cpu_ratio: 0.5,
        heartbeat_timeout: Duration::from_millis(50),
        heartbeat_failures: 2,
    });
    spec.heartbeat_endpoint = Some(crate::endpoint::WorkerEndpoint::Tcp(
        "127.0.0.1:9".parse().unwrap(),
    ));
    spec
}

async fn runaway_actor(dir: &Path, cpus: Vec<Option<f64>>, hb_ok: bool) -> Actor {
    let deps = SupervisorDeps {
        sampler: Arc::new(ScriptSampler(std::sync::Mutex::new(cpus.into()))),
        heartbeat: Arc::new(FixedProbe(hb_ok)),
        ..Default::default()
    };
    let mut actor = test_actor(deps);
    let mut gen = fake_live_gen(dir, wall_now_ms() + 120_000).await;
    gen.pid = DEAD_PID;
    gen.spec = Box::new(runaway_spec(dir));
    actor.active = Some(gen);
    actor.runtime.test_set_state(TenantState::Ready);
    actor
}

/// Drive spawned probe tasks to completion and deliver their
/// `Ev::ProbeResult` into the actor (the actor loop would do this
/// in production; unit tests drive it explicitly).
async fn flush_probe_events(a: &mut Actor) {
    tokio::time::sleep(Duration::from_millis(10)).await;
    while let Ok(ev) = a.ev_rx.try_recv() {
        a.on_ev(ev);
    }
}

/// Probe that sleeps in the blocking pool — proves the actor
/// never waits on it (PT1-r2).
struct SlowProbe(Duration);
impl crate::runaway::HeartbeatProbe for SlowProbe {
    fn probe(&self, _ep: &crate::endpoint::WorkerEndpoint, _t: Duration) -> bool {
        std::thread::sleep(self.0);
        false
    }
}

/// Both signals held across the window → kill mark + kill
/// counted; only one signal → no kill, metrics only.
#[tokio::test]
async fn runaway_kills_only_on_dual_signal() {
    let dir = tmpdir("rw-dual");
    let base = Instant::now();
    // cpu_seconds climbing 1.0/s (ratio 1.0 ≥ 0.5) every 50ms —
    // saturated since t=50ms; probes are CPU-gated so the failure
    // streak starts at t=50, completing at t=100; window 100ms
    // earns signal1 at t=150.
    let cpus: Vec<Option<f64>> = (0..=10).map(|i| Some(i as f64 * 0.05)).collect();
    let mut a = runaway_actor(&dir, cpus, false).await;
    for i in 0..5 {
        a.sample_active(base + Duration::from_millis(i * 50));
        flush_probe_events(&mut a).await;
    }
    assert!(a.runaway_kill.is_some(), "dual signal held must kill");
    // Deduped: one verdict cycle per generation counts exactly
    // one kill (production's gen exits right after the SIGKILL;
    // without the kill marker each extra tick would re-count).
    assert_eq!(a.runtime.stats.runaway_kills.load(Ordering::Relaxed), 1);
    assert!(
        a.runtime
            .stats
            .runaway_heartbeat_failures
            .load(Ordering::Relaxed)
            >= 2
    );
    assert!(a.runtime.stats.runaway_probes.load(Ordering::Relaxed) >= 2);
}

#[tokio::test]
async fn runaway_no_kill_when_heartbeat_answers() {
    let dir = tmpdir("rw-hbok");
    let base = Instant::now();
    let cpus: Vec<Option<f64>> = (0..=10).map(|i| Some(i as f64)).collect();
    let mut a = runaway_actor(&dir, cpus, true).await;
    for i in 0..5 {
        a.sample_active(base + Duration::from_millis(i * 50));
        flush_probe_events(&mut a).await;
    }
    assert!(a.runaway_kill.is_none(), "live heartbeat must block kill");
    assert_eq!(a.runtime.stats.runaway_kills.load(Ordering::Relaxed), 0);
    // Signal1 alone is still a typed verdict, metric only.
    assert_eq!(
        a.runtime.stats.runaway_last_verdict.load(Ordering::Relaxed),
        crate::runaway::RunawayVerdict::CpuOnly.code()
    );
}

/// PT1-r2: missing CPU ⇒ never a candidate ⇒ no probes ever
/// spawn; the verdict stays CpuUnavailable (signal 1 unprovable,
/// never counted as zero).
#[tokio::test]
async fn runaway_no_kill_on_missing_cpu_sample() {
    let dir = tmpdir("rw-nocpu");
    let base = Instant::now();
    let cpus: Vec<Option<f64>> = vec![None, None, None];
    let mut a = runaway_actor(&dir, cpus, false).await;
    for i in 0..3 {
        a.sample_active(base + Duration::from_millis(i * 50));
        flush_probe_events(&mut a).await;
    }
    assert!(a.runaway_kill.is_none(), "unreadable cpu must not kill");
    assert_eq!(
        a.runtime.stats.runaway_probes.load(Ordering::Relaxed),
        0,
        "cold CPU must never spawn a probe"
    );
    assert_eq!(
        a.runtime
            .stats
            .runaway_cpu_unavailable
            .load(Ordering::Relaxed),
        3
    );
    assert_eq!(
        a.runtime.stats.runaway_last_verdict.load(Ordering::Relaxed),
        crate::runaway::RunawayVerdict::CpuUnavailable.code()
    );
}

/// fail_threshold=5 (SupervisorParams::default) → five kills
/// inside the window fuse the breaker pending flag.
#[tokio::test]
async fn runaway_streak_sets_breaker_pending() {
    let dir = tmpdir("rw-breaker");
    let base = Instant::now();
    let cpus: Vec<Option<f64>> = (0..=40).map(|i| Some(i as f64)).collect();
    let mut a = runaway_actor(&dir, cpus, false).await;
    // Each kill cycle re-seeds the detector like an exit+install
    // does; five kills ~600ms apart arm the breaker at #5.
    for kill in 1..=5 {
        a.runaway = None;
        a.runaway_kill = None;
        a.probe_in_flight = None;
        for i in 0..5 {
            a.sample_active(base + Duration::from_millis(i * 50 + kill * 600));
            flush_probe_events(&mut a).await;
        }
        assert!(a.runaway_kill.is_some(), "kill {kill} should fire");
        let want_pending = kill >= 5;
        assert_eq!(
            a.runaway_breaker_pending, want_pending,
            "breaker pending must arm only at kill #{kill}=5"
        );
    }
}

/// PT1-r2: probes are CPU-gated — a cold tenant costs zero probes
/// and never blocks on anything.
#[tokio::test]
async fn runaway_probe_gated_by_cpu() {
    let dir = tmpdir("rw-gate");
    let base = Instant::now();
    // ratio 0.2 < 0.5 — never a saturation candidate.
    let cpus: Vec<Option<f64>> = (0..=8).map(|i| Some(i as f64 * 0.01)).collect();
    let mut a = runaway_actor(&dir, cpus, false).await;
    for i in 0..6 {
        a.sample_active(base + Duration::from_millis(i * 50));
        flush_probe_events(&mut a).await;
    }
    assert_eq!(a.runtime.stats.runaway_probes.load(Ordering::Relaxed), 0);
    assert!(a.probe_in_flight.is_none());
    assert!(a.runaway_kill.is_none());
    assert_eq!(
        a.runtime.stats.runaway_last_verdict.load(Ordering::Relaxed),
        crate::runaway::RunawayVerdict::Healthy.code()
    );
}

/// PT1-r2: a slow probe cannot stall the actor — the tick returns
/// immediately, never stacks a second probe, and the result lands
/// asynchronously (timeout → fail closed).
#[tokio::test(flavor = "current_thread")]
async fn runaway_probe_off_actor_slow_probe() {
    let dir = tmpdir("rw-slow");
    let base = Instant::now();
    let cpus: Vec<Option<f64>> = (0..=20).map(|i| Some(i as f64)).collect();
    let deps = SupervisorDeps {
        sampler: Arc::new(ScriptSampler(std::sync::Mutex::new(cpus.into()))),
        heartbeat: Arc::new(SlowProbe(Duration::from_millis(300))),
        ..Default::default()
    };
    let mut a = test_actor(deps);
    let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
    gen.pid = DEAD_PID;
    gen.spec = Box::new(runaway_spec(&dir));
    a.active = Some(gen);
    a.runtime.test_set_state(TenantState::Ready);

    a.sample_active(base); // seed
    let t0 = Instant::now();
    a.sample_active(base + Duration::from_millis(50)); // sat → probe
    let elapsed = t0.elapsed();
    assert!(
        elapsed < Duration::from_millis(50),
        "tick must not wait on the 300ms probe ({elapsed:?})"
    );
    assert!(a.probe_in_flight.is_some());
    assert_eq!(a.runtime.stats.runaway_probes.load(Ordering::Relaxed), 1);
    // Actor keeps working while the probe is in flight — the next
    // tick does NOT stack a second probe.
    a.sample_active(base + Duration::from_millis(100));
    assert_eq!(a.runtime.stats.runaway_probes.load(Ordering::Relaxed), 1);
    // Probe budget 50ms < sleep 300ms → timeout → fail closed.
    tokio::time::sleep(Duration::from_millis(150)).await;
    while let Ok(ev) = a.ev_rx.try_recv() {
        a.on_ev(ev);
    }
    assert_eq!(
        a.runtime
            .stats
            .runaway_heartbeat_failures
            .load(Ordering::Relaxed),
        1
    );
    assert!(a.probe_in_flight.is_none());
}

/// PT1-r2: a probe result is only meaningful for the generation
/// it probed — a stale result must not poison the replacement
/// generation's streak; a seq-mismatched result must not free the
/// live probe slot.
#[tokio::test]
async fn runaway_probe_result_stale_gen_ignored() {
    let dir = tmpdir("rw-stale");
    let base = Instant::now();
    let cpus: Vec<Option<f64>> = (0..=10).map(|i| Some(i as f64)).collect();
    let mut a = runaway_actor(&dir, cpus, false).await;
    a.sample_active(base);
    a.sample_active(base + Duration::from_millis(50)); // sat → probe (gen 1)
    let (g, seq, _) = a.probe_in_flight.expect("probe should be in flight");
    assert_eq!(g, 1);
    // Gen-2 installs before the result lands.
    a.active.as_mut().unwrap().id = 2;
    a.runaway = None;
    a.on_ev(Ev::ProbeResult {
        gen: 1,
        seq,
        ok: false,
    });
    assert!(a.probe_in_flight.is_none(), "slot freed by its own result");
    assert_eq!(
        a.runtime
            .stats
            .runaway_heartbeat_failures
            .load(Ordering::Relaxed),
        0,
        "stale-generation result must not count"
    );
    // A seq-mismatched result for the CURRENT gen folds into the
    // streak (it is real liveness data) but must not free the live
    // probe slot.
    a.probe_in_flight = Some((2, 7, Instant::now()));
    a.on_ev(Ev::ProbeResult {
        gen: 2,
        seq: 8,
        ok: false,
    });
    assert!(a.probe_in_flight.is_some(), "seq mismatch keeps the slot");
    assert_eq!(
        a.runtime
            .stats
            .runaway_heartbeat_failures
            .load(Ordering::Relaxed),
        1
    );
}

/// PT1-r2: an unconverged kill re-sends SIGKILL (for real — the
/// target here is a live `sleep`) a bounded number of times, then
/// releases the marker so detection resumes; never signals a pid
/// the kernel could have recycled.
#[tokio::test]
async fn runaway_kill_stuck_resends_then_resumes() {
    let dir = tmpdir("rw-stuck");
    let base = Instant::now();
    let cpus: Vec<Option<f64>> = (0..=80).map(|i| Some(i as f64)).collect();
    let mut a = runaway_actor(&dir, cpus, false).await;
    for i in 0..4 {
        a.sample_active(base + Duration::from_millis(i * 50));
        flush_probe_events(&mut a).await;
    }
    assert!(a.runaway_kill.is_some());
    // Aim the mark at a REAL live process (same gen identity) so
    // resends prove signal efficacy rather than ESRCH noise.
    // Own process group — mirrors workerd's `process_group(0)`
    // spawn; kill(-pgid) otherwise hits ESRCH.
    let mut child = {
        use std::os::unix::process::CommandExt;
        std::process::Command::new("sleep")
            .arg("60")
            .process_group(0)
            .spawn()
            .unwrap()
    };
    let live_pid = child.id();
    a.runaway_kill.as_mut().unwrap().pid = live_pid;
    a.active.as_mut().unwrap().pid = live_pid;
    // Stuck limit = max(2×5s, 10s) = 10s — each eval past it resends.
    for r in 1..=3u32 {
        a.sample_active(base + Duration::from_secs(11 + 11 * (r - 1) as u64));
        let m = a.runaway_kill.expect("mark should persist during resends");
        assert_eq!(m.resends, r, "resend #{r} should be counted");
    }
    // SIGKILL is asynchronous — waitpid can observe "still
    // running" for a few ms after the signal lands.
    let mut dead = false;
    for _ in 0..50 {
        if child.try_wait().unwrap().is_some() {
            dead = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(4));
    }
    assert!(
        dead,
        "the first resend must SIGKILL the live process for real"
    );
    // A pid the kernel could recycle is never signalled: mismatch
    // on either (gen, pid) releases the marker without resending.
    a.runaway_kill = Some(RunawayKillMark {
        gen: 1,
        pid: live_pid,
        since: base,
        resends: 0,
    });
    a.active.as_mut().unwrap().pid = DEAD_PID; // gen same, pid changed
    a.sample_active(base + Duration::from_secs(50));
    assert!(a.runaway_kill.is_none(), "pid mismatch releases marker");
    // Past the resend cap the marker is released and detection
    // resumes — the next saturated ticks produce a NEW kill.
    a.runaway_kill = Some(RunawayKillMark {
        gen: 1,
        pid: DEAD_PID,
        since: base,
        resends: RUNAWAY_KILL_MAX_RESENDS,
    });
    a.active.as_mut().unwrap().pid = DEAD_PID;
    a.sample_active(base + Duration::from_secs(60));
    assert!(a.runaway_kill.is_none(), "cap reached releases marker");
    assert!(a.runtime.stats.runaway_kill_stuck.load(Ordering::Relaxed) >= 5);
    // Detection resumes: cpu still saturating 1.0/s, streak still
    // open → fresh kill after re-seed + window.
    for s in 61..=63u64 {
        a.sample_active(base + Duration::from_secs(s));
        flush_probe_events(&mut a).await;
    }
    assert_eq!(a.runtime.stats.runaway_kills.load(Ordering::Relaxed), 2);
}
