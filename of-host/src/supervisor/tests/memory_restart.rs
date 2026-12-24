//! Limit-triggered restarts: burst policy and prewarm of unchanged content.

use super::*;
use crate::memory_headroom::RssBurst;
use crate::monitor::{ResourceSampler, ResourceUsage};

const MIB: u64 = 1024 * 1024;
const DO_CONFIG: &str = concat!(
    "using Workerd = import \"/workerd/workerd.capnp\";\n",
    "const config :Workerd.Config = (\n",
    "  services = [ (name = \"do-storage-w0\", disk = (path = \"/real/do/w0\", writable = true)) ],\n",
    "  sockets = [\n",
    "    (name = \"sock-w0\", address = \"unix:/x/sock-w0.sock\", http = (), service = \"worker-w0\"),\n",
    "    (name = \"of-wu\", address = \"unix:/x/of-wu.sock\", http = (), service = \"of-wu-probe\"),\n",
    "    (name = \"of-switch\", address = \"unix:/x/of-sw.sock\", http = (), service = \"of-wu-probe\"),\n",
    "  ],\n",
    ");\n",
);

/// Fixed RSS and available memory; one shared pressure turn.
struct FakeMemory {
    rss: AtomicU64,
    available: Option<u64>,
    turn: std::sync::Mutex<Option<Instant>>,
}

impl ResourceSampler for FakeMemory {
    fn sample(&self, _pid: u32) -> ResourceUsage {
        ResourceUsage {
            rss_bytes: Some(self.rss.load(Ordering::Relaxed) * MIB),
            ..Default::default()
        }
    }
    fn available_memory(&self, _pid: u32) -> Option<u64> {
        self.available
    }
    fn claim_pressure_restart(&self, now: Instant) -> bool {
        crate::memory_headroom::claim_turn(&mut self.turn.lock().unwrap(), now)
    }
}

fn memory(rss: u64, available: Option<u64>) -> Arc<FakeMemory> {
    Arc::new(FakeMemory {
        rss: AtomicU64::new(rss),
        available: available.map(|m| m * MIB),
        turn: Default::default(),
    })
}

/// Writes a complete DO generation dir per call.
struct DirAsm {
    calls: AtomicUsize,
    root: PathBuf,
}

impl TenantAssembler for DirAsm {
    fn assemble(
        &self,
        _t: &snapshot_protocol::compute_desired::TenantDesired,
        _r: u64,
        g: u64,
    ) -> Result<TenantLaunchSpec, crate::assemble::AssembleError> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        Ok(content(&self.root.join(format!("gen-{g}"))))
    }
    fn params_fingerprint(&self) -> Result<String, crate::assemble::AssembleError> {
        Ok("fp".into())
    }
}

fn content(dir: &Path) -> TenantLaunchSpec {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join("config.capnp"), DO_CONFIG).unwrap();
    let mut spec = do_spec(dir);
    spec.limits = crate::spec::ResourceLimits {
        max_rss_bytes: Some(512 * MIB),
        rss_burst: Some(RssBurst {
            max_bytes: 2048 * MIB,
            reserve_bytes: 512 * MIB,
        }),
        ..Default::default()
    };
    spec
}

struct Rig {
    actor: Actor,
    asm: Arc<DirAsm>,
    /// The desired spec's dir, which the serving generation runs in.
    dir: PathBuf,
}

/// A tenant serving its desired content straight from the desired dir
/// (the state after a cold boot).
async fn rig(name: &str, sampler: Arc<FakeMemory>, with_assembler: bool) -> Rig {
    let dir = tmpdir(name);
    let asm = Arc::new(DirAsm {
        calls: AtomicUsize::new(0),
        root: tmpdir(&format!("{name}-fresh")),
    });
    let mut actor = test_actor(SupervisorDeps {
        sampler,
        assembler: with_assembler.then(|| asm.clone() as Arc<dyn TenantAssembler>),
        ..Default::default()
    });
    actor.runtime.test_set_state(TenantState::Ready);
    actor.preflight_ok_digest = Some("d".into());
    let mut desired = content(&dir);
    desired.relaunch = Some(crate::spec::RelaunchCtx {
        tenant: snapshot_protocol::compute_desired::TenantDesired {
            networks: Vec::new(),
            edge_security: None,
            standalone_containers: Vec::new(),
            tenant_id: "t".into(),
            workers: vec![taint_worker("w0", vec![], true)],
            flagship_apps: vec![],
        },
        revision: 9,
    });
    let mut gen = fake_live_gen(&dir, wall_now_ms() + 120_000).await;
    gen.pid = DEAD_PID;
    gen.spec = Box::new(desired.clone());
    actor.active = Some(gen);
    actor.desired_spec = Some(Box::new(desired));
    Rig { actor, asm, dir }
}

impl Rig {
    fn restarts(&self) -> u64 {
        self.actor
            .runtime
            .stats
            .over_limit_restarts
            .load(Ordering::Relaxed)
    }
    fn stop(&mut self) {
        if let Some(t) = self.actor.prewarm.take().and_then(|c| c.task) {
            t.abort();
        }
        if let Some(p) = self.actor.pending.take() {
            p.task.abort();
        }
    }
}

#[tokio::test]
async fn bursting_tenant_keeps_running_until_the_ceiling() {
    let mem = memory(600, Some(4096));
    let mut r = rig("mem-burst", mem.clone(), true).await;
    for _ in 0..3 {
        r.actor.sample_active(Instant::now());
    }
    assert_eq!(r.restarts(), 0);
    assert!(r.actor.prewarm.is_none() && r.actor.pending.is_none());
    assert_eq!(r.actor.burst_gen, Some(1));

    mem.rss.store(2049, Ordering::Relaxed);
    r.actor.sample_active(Instant::now());
    assert_eq!(r.restarts(), 1);
    r.stop();
}

#[tokio::test]
async fn unknown_available_memory_enforces_the_soft_limit() {
    let mut r = rig("mem-unknown", memory(600, None), true).await;
    r.actor.sample_active(Instant::now());
    assert_eq!(r.restarts(), 1);
    r.stop();
}

/// Short machine memory restarts one tenant at a time, and leaves no
/// room for a second process next to the serving one.
#[tokio::test]
async fn pressure_restarts_are_paced_and_not_prewarmed() {
    let mem = memory(600, Some(100));
    let mut a = rig("mem-pressure-a", mem.clone(), true).await;
    let mut b = rig("mem-pressure-b", mem, true).await;
    let now = Instant::now();
    a.actor.sample_active(now);
    b.actor.sample_active(now);
    assert_eq!((a.restarts(), b.restarts()), (1, 0));
    assert!(a.actor.prewarm.is_none(), "no second process");
    assert!(a.actor.active.is_none(), "classic serialized switch");

    b.actor
        .sample_active(now + crate::memory_headroom::PRESSURE_RESTART_INTERVAL);
    assert_eq!(b.restarts(), 1);
    a.stop();
    b.stop();
}

/// The serving process lives in the desired dir: the prewarm must get
/// its own, and further samples must not count or start it again.
#[tokio::test]
async fn limit_restart_prewarms_in_a_fresh_dir_once() {
    let mut r = rig("mem-fresh", memory(3000, Some(4096)), true).await;
    std::fs::create_dir_all(r.dir.join("sock")).unwrap();
    std::fs::write(r.dir.join("sock/w0.sock"), "").unwrap();
    for _ in 0..3 {
        r.actor.sample_active(Instant::now());
    }
    assert_eq!(r.restarts(), 1);
    assert_eq!(r.asm.calls.load(Ordering::Relaxed), 1);
    let ctx = r.actor.prewarm.as_ref().expect("prewarm in flight");
    assert!(ctx.work_dir.starts_with(&r.asm.root), "{:?}", ctx.work_dir);
    assert!(
        ctx.attempt.relaunch.is_some(),
        "next restart can re-assemble"
    );
    assert!(r.actor.active.is_some(), "old generation still serves");
    assert!(r.dir.join("sock/w0.sock").exists(), "live socket untouched");
    assert!(!r.dir.join("config.live.capnp").exists());
    r.stop();
}

#[tokio::test]
async fn without_assembler_the_live_dir_is_never_prewarmed() {
    let mut r = rig("mem-noasm", memory(3000, Some(4096)), false).await;
    r.actor.sample_active(Instant::now());
    assert_eq!(r.restarts(), 1);
    assert!(r.actor.prewarm.is_none());
    assert!(!r.dir.join("config.live.capnp").exists());
    assert!(r.actor.active.is_none(), "classic serialized switch");
    r.stop();
}

/// A new desired dir is used as is; the same dir is not used twice.
#[tokio::test]
async fn a_desired_dir_is_prewarmed_in_place_only_once() {
    let mut r = rig("mem-spent", memory(100, Some(4096)), true).await;
    let mut next = r.actor.desired_spec.clone().unwrap();
    next.work_dir = tmpdir("mem-spent-next");
    next.config_path = next.work_dir.join("config.capnp");
    std::fs::write(&next.config_path, DO_CONFIG).unwrap();
    r.actor.attempted_once = true;
    r.actor.start_prewarm_fresh(&next, &next).unwrap();
    assert_eq!(r.actor.prewarm.as_ref().unwrap().work_dir, next.work_dir);
    assert_eq!(r.asm.calls.load(Ordering::Relaxed), 0);
    r.stop();

    r.actor.start_prewarm_fresh(&next, &next).unwrap();
    assert_ne!(r.actor.prewarm.as_ref().unwrap().work_dir, next.work_dir);
    assert_eq!(r.asm.calls.load(Ordering::Relaxed), 1);
    r.stop();
}

/// A burned prewarm is skipped until a generation is installed.
#[tokio::test]
async fn installing_a_generation_rearms_prewarm() {
    let mut r = rig("mem-rearm", memory(3000, Some(4096)), true).await;
    r.actor.prewarm_burned = true;
    r.actor.sample_active(Instant::now());
    assert!(r.actor.prewarm.is_none(), "burned: classic path");
    r.stop();
    assert!(r.actor.prewarm_burned);

    let dir = tmpdir("mem-rearm-gen");
    let seq = r.actor.seq + 1;
    r.actor.pending = Some(PendingLaunch {
        seq,
        task: tokio::spawn(std::future::pending()),
        work_dir: dir.clone(),
        desired_digest: "d".into(),
        leases: vec![],
        prewarm_swap: false,
        cold_workers: BTreeSet::new(),
        child_pid: Arc::new(AtomicU32::new(0)),
        integrity_rechecks: Vec::new(),
    });
    let gen = fake_pending_gen(&dir).await;
    r.actor.on_ev(Ev::Launched {
        seq,
        result: Ok(gen),
    });
    assert!(r.actor.active.is_some(), "installed");
    assert!(!r.actor.prewarm_burned, "next restart may prewarm");
    r.stop();
}
