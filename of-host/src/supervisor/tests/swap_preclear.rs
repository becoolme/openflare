//! Swap socket pre-clear and fast child-exit tests (MIG-13-r5).

use super::*;

// ---- MIG-13-r5: swap socket pre-clear + fast child-exit ----

/// r5: the pre-clear's scope is exactly "declared by the final
/// config's sockets block AND directly inside the generation's
/// own sock dir" — out-of-dir paths, `..` escapes and undeclared
/// entries are refused or ignored, never unlinked.
#[test]
fn swap_preclear_scope_is_declared_in_dir_only() {
    let dir = tmpdir("preclear-scope");
    let sock_dir = dir.join("sock");
    std::fs::create_dir_all(&sock_dir).unwrap();
    // Undeclared file inside the dir — never touched.
    let stray = sock_dir.join("stray.sock");
    std::fs::write(&stray, b"keep").unwrap();
    // A sibling generation's socket path, still on disk.
    let other_gen = dir.join("gen-9").join("sock");
    std::fs::create_dir_all(&other_gen).unwrap();
    let foreign = other_gen.join("w0.sock");
    std::fs::write(&foreign, b"keep").unwrap();
    // Declared only the (absent) in-dir path — succeeds and
    // touches nothing else.
    let text = format!(
        "  sockets = [\n    (name = \"w0\", address = \"unix:{}\", http = (), service = \"w0\"),\n  ],\n",
        sock_dir.join("w0.sock").display()
    );
    clear_declared_sockets(&text, &sock_dir).unwrap();
    assert!(stray.exists(), "undeclared entry in sock dir kept");
    assert!(foreign.exists(), "other generation's file kept");

    // Same call but the declared bind is the OTHER generation's
    // socket — the helper must REFUSE, never unlink it.
    let bad = format!(
        "  sockets = [\n    (name = \"w0\", address = \"unix:{}\", http = (), service = \"w0\"),\n  ],\n",
        foreign.display()
    );
    let e = clear_declared_sockets(&bad, &sock_dir).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied, "{e}");
    assert!(foreign.exists(), "out-of-dir declared path survives");

    // `..` escapes — the lexical parent can never equal sock_dir.
    let trav = format!(
        "  sockets = [\n    (name = \"w0\", address = \"unix:{}/../w0.sock\", http = (), service = \"w0\"),\n  ],\n",
        sock_dir.display()
    );
    let e = clear_declared_sockets(&trav, &sock_dir).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied, "{e}");

    // Relative declared path — same refusal.
    let e = clear_declared_sockets(
        "  sockets = [\n    (name = \"w0\", address = \"unix:sock/w0.sock\", http = (), service = \"w0\"),\n  ],\n",
        &sock_dir,
    )
    .unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied, "{e}");
}

/// r5: a declared path that exists but is NOT a socket fails the
/// pre-clear closed (remove_stale_socket's type check) — and a
/// PARTIAL pass leaves already-cleared paths unlinked while the
/// offending entry survives; the caller aborts the swap before
/// activation.
#[test]
fn swap_preclear_non_socket_fails_closed_partial() {
    let dir = tmpdir("preclear-nonsock");
    let sock_dir = dir.join("sock");
    std::fs::create_dir_all(&sock_dir).unwrap();
    let planted = sock_dir.join("w1.sock");
    std::fs::write(&planted, b"i am not a socket").unwrap();
    // w0 (absent) is processed first and "cleared", then the
    // planted regular file aborts the pass.
    let text = format!(
        "  sockets = [\n    (name = \"w0\", address = \"unix:{}\", http = (), service = \"w0\"),\n    (name = \"w1\", address = \"unix:{}\", http = (), service = \"w1\"),\n    (name = \"w2\", address = \"unix:{}\", http = (), service = \"w2\"),\n  ],\n",
        sock_dir.join("w0.sock").display(),
        planted.display(),
        sock_dir.join("w2.sock").display()
    );
    let e = clear_declared_sockets(&text, &sock_dir).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::AlreadyExists, "{e}");
    assert!(
        planted.exists(),
        "planted regular file must never be unlinked"
    );
    // A directory entry is equally non-socket — same refusal.
    let subdir = sock_dir.join("w3.sock");
    std::fs::create_dir(&subdir).unwrap();
    let text = format!(
        "  sockets = [\n    (name = \"w3\", address = \"unix:{}\", http = (), service = \"w3\"),\n  ],\n",
        subdir.display()
    );
    assert!(clear_declared_sockets(&text, &sock_dir).is_err());
    assert!(subdir.exists());
    // A symlink — even a DANGLING one — is a non-socket dirent:
    // it would still block the exec'd image's bind, so it must
    // fail closed here, and neither it nor any target is touched.
    let link = sock_dir.join("w4.sock");
    std::os::unix::fs::symlink(sock_dir.join("ghost.sock"), &link).unwrap();
    let text = format!(
        "  sockets = [\n    (name = \"w4\", address = \"unix:{}\", http = (), service = \"w4\"),\n  ],\n",
        link.display()
    );
    assert!(clear_declared_sockets(&text, &sock_dir).is_err());
    assert!(link.symlink_metadata().is_ok(), "dangling symlink kept");
}

/// r5: REAL socket inodes — declared in-dir sockets are unlinked
/// while an undeclared socket in the same dir and a declared
/// out-of-dir path are never touched. unix `bind()` is denied in
/// the dev sandbox — gate exactly like `stale_socket_cleanup_*`.
#[test]
fn clear_declared_sockets_removes_declared_sockets_only() {
    if std::env::var("OF_HOST_UNIX_TESTS").ok().as_deref() != Some("1") {
        eprintln!("skip: set OF_HOST_UNIX_TESTS=1");
        return;
    }
    let dir = tmpdir("preclear-unix");
    let sock_dir = dir.join("sock");
    std::fs::create_dir_all(&sock_dir).unwrap();
    let declared = sock_dir.join("w0.sock");
    let undeclared = sock_dir.join("w9.sock");
    let _l0 = std::os::unix::net::UnixListener::bind(&declared).unwrap();
    let _l9 = std::os::unix::net::UnixListener::bind(&undeclared).unwrap();
    // Listeners stay open — unlink must still remove the pathnames
    // (that is precisely what makes the reload's re-bind succeed).
    let text = format!(
        "  sockets = [\n    (name = \"w0\", address = \"unix:{}\", http = (), service = \"w0\"),\n    (name = \"of-switch\", address = \"unix:{}\", http = (), service = \"of-wu-probe\"),\n  ],\n",
        declared.display(),
        sock_dir.join("of-sw.sock").display()
    );
    clear_declared_sockets(&text, &sock_dir).unwrap();
    assert!(!declared.exists(), "declared socket path unlinked");
    assert!(undeclared.exists(), "undeclared socket in same dir kept");
}

/// r5: the warm child dies INSIDE the marker wait — the swap must
/// return `swap-child-exit` in well under `ready_timeout` instead
/// of draining the whole bound on a corpse.
#[tokio::test]
async fn swap_marker_wait_fails_fast_on_child_exit() {
    let dir = tmpdir("swap-child-exit");
    let sock_dir = dir.join("sock");
    std::fs::create_dir_all(&sock_dir).unwrap();
    let final_text = format!(
        "  sockets = [\n    (name = \"w0\", address = \"unix:{}\", http = (), service = \"w0\"),\n    (name = \"of-switch\", address = \"unix:{}\", http = (), service = \"of-wu-probe\"),\n  ],\n",
        sock_dir.join("w0.sock").display(),
        sock_dir.join("of-sw.sock").display()
    );
    let files = crate::prewarm::compiled_swap_files_for_test(&dir, &final_text);
    // A short-lived child stands in for the execve'd image that
    // fatals on reload — it exits ~200 ms into the marker wait.
    let (keep, b) = tokio::net::UnixStream::pair().unwrap();
    let child = {
        let mut cmd = tokio::process::Command::new("sleep");
        cmd.arg("0.2").process_group(0);
        cmd.spawn().unwrap()
    };
    let pid = child.id().expect("pid");
    let warm = WarmGen {
        swap_needed: true,
        standby: false,
        gen: PendingGen {
            spec: Box::new(test_spec(&dir)),
            pid,
            child: crate::launch::GroupChild::wrap(child, pid),
            control: b,
            endpoints: Default::default(),
            qconsumer_endpoints: Default::default(),
            wfops_endpoints: Default::default(),
            cron_endpoints: Default::default(),
            leases: vec![],
            do_usage: Default::default(),
        },
        early: EarlyFlip::default(),
        warmed_at: Instant::now(),
    };
    let t0 = Instant::now();
    let res = swap_finalize(
        warm,
        files.clone(),
        vec![],
        Duration::from_secs(60),
        Duration::from_millis(50),
        Duration::from_millis(200),
        Duration::ZERO,
        "t".into(),
    )
    .await;
    let err = res.err().expect("dead child must fail the swap");
    assert_eq!(err.reason, "swap-child-exit", "{err:?}");
    assert!(
        t0.elapsed() < Duration::from_secs(10),
        "must not drain ready_timeout on a dead child: {:?}",
        t0.elapsed()
    );
    // The compiled final artifact DID land — the failure is the
    // reload's child death, not the pre-clear or the activation.
    assert!(
        std::fs::read_to_string(&files.live_binary)
            .unwrap()
            .contains("of-switch"),
        "final artifact was installed before the marker wait"
    );
    assert!(
        std::fs::read_to_string(&files.reload_trigger)
            .unwrap()
            .contains("generation 1"),
        "reload trigger fired before the marker wait"
    );
    drop(keep);
}

/// r5: a pre-clear refusal aborts the swap BEFORE the compiled
/// final is activated — the twin bytes survive and the warm
/// child is terminated (never a reload against an unclearable
/// bind).
#[tokio::test]
async fn swap_preclear_refusal_aborts_before_write() {
    let dir = tmpdir("swap-preclear-abort");
    let sock_dir = dir.join("sock");
    std::fs::create_dir_all(&sock_dir).unwrap();
    // A declared bind that is a planted regular file — the
    // pre-clear refuses rather than unlink it.
    let planted = sock_dir.join("w0.sock");
    std::fs::write(&planted, b"not a socket").unwrap();
    let final_text = format!(
        "  sockets = [\n    (name = \"w0\", address = \"unix:{}\", http = (), service = \"w0\"),\n  ],\n",
        planted.display()
    );
    let files = crate::prewarm::compiled_swap_files_for_test(&dir, &final_text);
    let warm = fake_warm_gen(&dir, true).await;
    let warm_pid = warm.gen.pid;
    let res = swap_finalize(
        warm,
        files.clone(),
        vec![],
        Duration::from_secs(5),
        Duration::from_millis(50),
        Duration::from_millis(200),
        Duration::ZERO,
        "t".into(),
    )
    .await;
    let err = res.err().expect("unclearable bind must fail the swap");
    assert_eq!(err.reason, "swap-preclear", "{err:?}");
    assert_eq!(
        std::fs::read_to_string(&files.live_binary).unwrap(),
        "TWIN",
        "compiled config never activated on a refused pre-clear"
    );
    assert!(planted.exists(), "planted file survives");
    let deadline = Instant::now() + Duration::from_secs(3);
    while crate::launch::pid_alive(warm_pid) && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(!crate::launch::pid_alive(warm_pid), "warm child terminated");
}

/// r5: the consume path — a warm child that dies during the swap
/// fails fast AND revokes every early-flip route through the
/// shared helper (slot closed, maps empty, gate released), then
/// burns the prewarm episode for a fresh-gen serialized retry.
#[tokio::test]
async fn swap_child_exit_revokes_early_routes() {
    let dir = tmpdir("swapkill-early");
    let sock_dir = dir.join("sock");
    std::fs::create_dir_all(&sock_dir).unwrap();
    let final_text = format!(
        "  sockets = [\n    (name = \"w0\", address = \"unix:{}\", http = (), service = \"w0\"),\n    (name = \"of-switch\", address = \"unix:{}\", http = (), service = \"of-wu-probe\"),\n  ],\n",
        sock_dir.join("w0.sock").display(),
        sock_dir.join("of-sw.sock").display()
    );
    let _files = crate::prewarm::compiled_swap_files_for_test(&dir, &final_text);
    let mut actor = test_actor(SupervisorDeps::default());
    actor.tenant_id = "t-swapkill".into();
    actor.runtime.test_set_state(TenantState::Ready);
    actor.preflight_ok_digest = Some("d".into());
    let old_dir = tmpdir("swapkill-old");
    actor.active = Some(fake_live_gen(&old_dir, wall_now_ms() + 120_000).await);
    let mut warm = fake_warm_gen(&dir, true).await;
    let slot = Arc::new(EndpointSlot {
        endpoint: WorkerEndpoint::Unix(sock_dir.join("early.sock")),
        regular_in_flight: AtomicUsize::new(0),
        upgraded_in_flight: AtomicUsize::new(0),
        upgraded_close: Arc::new(UpgradedCloseSignal::new()),
        closed: AtomicBool::new(false),
        drain_notify: actor.runtime.drain_notify.clone(),
    });
    warm.early.routing = Arc::new(BTreeMap::from([("w0".to_string(), slot.clone())]));
    // The execve'd image fatals on reload — same shape, cheaper:
    // SIGKILL the warm child so the marker wait observes the exit.
    signal_process_group(warm.gen.pid, libc::SIGKILL);
    tokio::time::sleep(Duration::from_millis(60)).await;
    actor.prewarm = Some(prewarm_ctx(&dir, 4, Some(warm)));
    let desired_dir = tmpdir("swapkill-desired");
    let mut desired = test_spec(&desired_dir);
    desired.do_storage = Some(crate::spec::DoStorageSpec {
        tenant_dir: desired_dir.join("do"),
        worker_classes: Default::default(),
        transfer_sources: Default::default(),
    });
    actor.desired_spec = Some(Box::new(desired.clone()));
    actor.launch_after_preflight(Box::new(desired.clone()), &desired);
    assert!(actor.runtime.routing.load().contains_key("w0"));
    actor.on_exited(1, true);
    let p = actor.pending.as_ref().expect("swap dispatched");
    assert!(p.prewarm_swap);
    let seq = p.seq;
    let ev = tokio::time::timeout(Duration::from_secs(10), actor.ev_rx.recv())
        .await
        .expect("swap task finishes fast on the dead child")
        .expect("event received");
    let Ev::Launched {
        seq: ev_seq,
        result,
    } = ev
    else {
        panic!("expected Ev::Launched");
    };
    assert_eq!(ev_seq, seq);
    let err = result.err().expect("dead child fails the swap");
    assert_eq!(err.reason, "swap-child-exit", "{err:?}");
    actor.on_ev(Ev::Launched {
        seq,
        result: Err(err),
    });
    assert!(actor.pending.is_none());
    assert!(actor.prewarm.is_none());
    assert!(actor.prewarm_burned);
    assert!(
        actor.runtime.routing.load().is_empty(),
        "early routes revoked on the child-exit swap failure"
    );
    assert!(slot.is_closed(), "revoked slot refuses new acquisitions");
    assert!(!actor.runtime.switch_gate.active(), "gate ended");
    assert!(!actor.runtime.serving());
    assert!(actor.retry_at.is_some(), "bounded relaunch armed");
    assert!(!dir.exists(), "spent warm gen dir retired");
    assert!(
        actor
            .runtime
            .last_error()
            .unwrap_or_default()
            .contains("swap-child-exit"),
        "typed reason reaches last_error"
    );
}
