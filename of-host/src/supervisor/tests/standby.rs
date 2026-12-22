//! The standby switch (`supervisor.doStandbySwitch`).

use super::*;

/// A parked standby generation and the far end of its control
/// channel.
async fn fake_standby_gen(dir: &Path) -> (WarmGen, tokio::net::UnixStream) {
    let mut warm = fake_warm_gen(dir, true).await;
    let (far, near) = tokio::net::UnixStream::pair().unwrap();
    warm.standby = true;
    warm.gen.control = near;
    (warm, far)
}

async fn finalize_standby(
    warm: WarmGen,
    dir: &Path,
    timeout: Duration,
) -> Result<PendingGen, SpawnFailure> {
    swap_finalize(
        warm,
        crate::prewarm::PrewarmFiles::new(dir),
        vec![],
        timeout,
        Duration::from_millis(60),
        Duration::from_millis(100),
        Duration::from_millis(50),
        "t".into(),
    )
    .await
}

fn assert_reaped(pid: u32) {
    // SAFETY: signal 0 only checks whether the pid exists.
    let alive = unsafe { libc::kill(pid as i32, 0) } == 0;
    assert!(!alive, "process {pid} must be gone");
}

/// The process is told once, on its control channel, and installed
/// only after its answer; no config file is written.
#[tokio::test]
async fn standby_activates_over_the_control_channel() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
    let dir = tmpdir("standby-ok");
    let (warm, far) = fake_standby_gen(&dir).await;
    let pid = warm.gen.pid;
    let answered = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = answered.clone();
    let peer = tokio::spawn(async move {
        let mut far = tokio::io::BufReader::new(far);
        let mut line = String::new();
        far.read_line(&mut line).await.unwrap();
        // A late listen event, then the answer in two pieces.
        far.write_all(b"{\"event\":\"listen\",\"socket\":\"of-switch\",\"port\":0}\n")
            .await
            .unwrap();
        far.write_all(b"{\"event\":\"activ").await.unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        flag.store(true, Ordering::SeqCst);
        far.write_all(b"ated\"}\n").await.unwrap();
        (line, far)
    });
    let mut gen = finalize_standby(warm, &dir, Duration::from_secs(5))
        .await
        .expect("activated");
    assert!(
        answered.load(Ordering::SeqCst),
        "installed before the answer"
    );
    assert_eq!(gen.pid, pid, "same process");
    assert_eq!(peer.await.unwrap().0, "{\"event\":\"activate\"}\n");
    let files = crate::prewarm::PrewarmFiles::new(&dir);
    assert!(!files.live_binary.exists() && !files.reload_trigger.exists());
    assert!(gen.child.inner.try_wait().unwrap().is_none(), "still runs");
    let _ = terminate_child(&mut gen.child.inner, gen.pid, Duration::from_millis(100)).await;
}

/// Workers the standby process already serves keep their route
/// through the activation; a failed one takes it back.
#[tokio::test]
async fn standby_keeps_early_routes_until_it_fails() {
    let dir = tmpdir("standby-early");
    let mut actor = test_actor(SupervisorDeps::default());
    actor.runtime.test_set_state(TenantState::Ready);
    actor.preflight_ok_digest = Some("d".into());
    let old_dir = tmpdir("standby-early-old");
    actor.active = Some(fake_live_gen(&old_dir, wall_now_ms() + 120_000).await);
    let (mut warm, far) = fake_standby_gen(&dir).await;
    let slot = Arc::new(EndpointSlot {
        endpoint: WorkerEndpoint::Unix(dir.join("early.sock")),
        regular_in_flight: AtomicUsize::new(0),
        upgraded_in_flight: AtomicUsize::new(0),
        upgraded_close: Arc::new(UpgradedCloseSignal::new()),
        closed: AtomicBool::new(false),
        drain_notify: actor.runtime.drain_notify.clone(),
    });
    warm.early.routing = Arc::new(BTreeMap::from([("w0".to_string(), slot.clone())]));
    let mut ctx = prewarm_ctx(&dir, 6, Some(warm));
    ctx.standby = true;
    actor.prewarm = Some(ctx);
    let desired_dir = tmpdir("standby-early-desired");
    let mut desired = test_spec(&desired_dir);
    desired.do_storage = Some(crate::spec::DoStorageSpec {
        tenant_dir: desired_dir.join("do"),
        worker_classes: Default::default(),
        transfer_sources: Default::default(),
    });
    actor.desired_spec = Some(Box::new(desired.clone()));
    actor.launch_after_preflight(Box::new(desired.clone()), &desired);
    actor.on_exited(1, true);
    let seq = actor.pending.as_ref().expect("activation dispatched").seq;
    assert!(slot.acquire().is_some(), "still served");
    assert!(actor.runtime.routing.load().contains_key("w0"));
    drop(far);
    let ev = tokio::time::timeout(Duration::from_secs(10), actor.ev_rx.recv())
        .await
        .expect("activation finishes")
        .expect("event received");
    let Ev::Launched { result, .. } = ev else {
        panic!("expected Ev::Launched");
    };
    assert!(result.is_err());
    actor.on_ev(Ev::Launched {
        seq,
        result: result.map(|_| unreachable!()),
    });
    assert!(slot.is_closed() && actor.runtime.routing.load().is_empty());
    assert!(actor.prewarm_burned && actor.retry_at.is_some());
}

/// No answer, or a closed channel: the process may hold the storage
/// already, so it is dead before the failure is reported and a
/// retry can launch.
#[tokio::test]
async fn standby_that_does_not_answer_is_killed() {
    let dir = tmpdir("standby-silent");
    let (warm, _far) = fake_standby_gen(&dir).await;
    let pid = warm.gen.pid;
    let err = finalize_standby(warm, &dir, Duration::from_millis(150))
        .await
        .err()
        .expect("no answer");
    assert_eq!(err.reason, "activate-timeout");
    assert_reaped(pid);

    let (warm, far) = fake_standby_gen(&dir).await;
    let pid = warm.gen.pid;
    drop(far);
    let err = finalize_standby(warm, &dir, Duration::from_secs(60))
        .await
        .err()
        .expect("channel closed");
    assert_eq!(err.reason, "activate-control");
    assert_reaped(pid);
}

/// Records what it is asked to launch, and launches nothing.
#[derive(Default)]
struct RecordingLauncher(std::sync::Mutex<Vec<(PathBuf, Vec<String>)>>);

#[async_trait::async_trait]
impl WorkerdLauncher for RecordingLauncher {
    async fn launch(
        &self,
        spec: &TenantLaunchSpec,
    ) -> Result<crate::launch::LaunchedWorkerd, crate::launch::LaunchError> {
        self.0
            .lock()
            .unwrap()
            .push((spec.config_path.clone(), spec.extra_args.clone()));
        Err(crate::launch::LaunchError::Spec("recorded"))
    }
}

/// Standby launches the final config itself; without the option, or
/// without DO storage, the twin under `--watch` is unchanged.
#[tokio::test]
async fn start_prewarm_picks_standby_only_for_do_storage() {
    for (on, has_do, standby) in [
        (true, true, true),
        (true, false, false),
        (false, true, false),
    ] {
        let dir = tmpdir(&format!("standby-launch-{on}-{has_do}"));
        let config_path = dir.join("config.capnp");
        let text = concat!(
            "  sockets = [\n",
            "    (name = \"of-switch\", address = \"unix:/x/of-sw.sock\", http = (), service = \"p\"),\n",
            "  ],\n",
        );
        std::fs::write(&config_path, text).unwrap();
        let mut spec = test_spec(&dir);
        spec.config_path = config_path.clone();
        spec.binary = crate::prewarm::recording_compile_workerd(&dir);
        spec.do_storage = has_do.then(|| crate::spec::DoStorageSpec {
            tenant_dir: dir.join("do"),
            worker_classes: Default::default(),
            transfer_sources: Default::default(),
        });
        let launcher = Arc::new(RecordingLauncher::default());
        let mut actor = test_actor(SupervisorDeps {
            launcher: launcher.clone(),
            ..SupervisorDeps::default()
        });
        actor.do_standby = on;
        actor.start_prewarm(&spec, &spec).expect("prewarm starts");
        let mut ctx = actor.prewarm.take().expect("ctx parked");
        ctx.task.take().unwrap().await.unwrap();
        assert_eq!(ctx.standby, standby);
        let (config, args) = launcher.0.lock().unwrap().pop().expect("launched");
        let files = crate::prewarm::PrewarmFiles::new(&dir);
        if standby {
            assert_eq!(config, config_path);
            assert!(args.contains(&"--do-standby".to_string()), "{args:?}");
            assert!(!args.contains(&"--watch".to_string()), "{args:?}");
            // Nothing is compiled or twinned for a standby process.
            for f in [&files.live_text, &files.live_binary, &files.final_binary] {
                assert!(!f.exists(), "{}", f.display());
            }
            assert!(!dir.join("prewarm-disks").exists());
        } else {
            assert_eq!(config, files.live_binary);
            assert!(args.contains(&"--watch".to_string()), "{args:?}");
            assert!(!args.contains(&"--do-standby".to_string()), "{args:?}");
        }
    }
}
