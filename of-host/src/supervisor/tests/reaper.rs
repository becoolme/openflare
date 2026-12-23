//! Startup orphan reaper, stale-socket cleanup, and generation-dir sweep tests.

use super::*;

// ---- T34f: orphan reaper ----

/// Spawn a stand-in "orphaned workerd": own process group (like
/// the real launcher's process_group(0)), alive, cmdline
/// containing `arg`. `tail -f` keeps argv literal — `sh -c` would
/// exec away the marker.
fn fake_orphan(arg: &Path) -> std::process::Child {
    use std::os::unix::process::CommandExt;
    let mut c = std::process::Command::new("tail");
    c.arg("-f").arg(arg).stdin(std::process::Stdio::null());
    c.stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    c.process_group(0);
    c.spawn().unwrap()
}

/// `ps -p` readable? (sandboxed runs deny process queries → the
/// reaper's cmdline check can never verify → Verify entries are
/// all spared and the kill assertions would be unexercisable.)
fn ps_probe() -> bool {
    std::process::Command::new("ps")
        .args(["-p", &std::process::id().to_string(), "-o", "command="])
        .output()
        .is_ok_and(|o| o.status.success())
}

/// A pid guaranteed dead: spawn, exit, reap — its pid cannot be
/// ours and is overwhelmingly unlikely to be recycled mid-test.
fn dead_pid() -> u32 {
    let mut c = std::process::Command::new("true").spawn().unwrap();
    c.wait().unwrap();
    c.id()
}

/// Poll until `pid`'s cmdline references `dir` - i.e. until the
/// just-spawned stand-in has exec'd. `spawn` returns at fork, and
/// until exec the child still shows the test binary's cmdline, so
/// the reaper's single-shot cmdline check can spuriously spare a
/// valid orphan on a loaded runner (#519). A visible cmdline also
/// proves the pre-exec `setpgid` ran, so the child's process
/// group exists by the time the reaper signals it.
fn wait_cmdline_visible(pid: u32, dir: &Path) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !cmdline_contains(pid, dir) {
        assert!(
            std::time::Instant::now() < deadline,
            "fake orphan pid {pid} cmdline never became visible in {}",
            dir.display()
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

/// Kill the spawned stand-ins and remove the test root when the
/// scope exits - including on assert unwind, where the explicit
/// cleanup at the end of a test never runs and a leaked
/// `tail -f` would outlive the test run.
struct OrphanCleanup {
    root: PathBuf,
    pids: Vec<u32>,
}
impl Drop for OrphanCleanup {
    fn drop(&mut self) {
        for pid in &self.pids {
            crate::launch::signal_process_group(*pid, libc::SIGKILL);
        }
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// R1 pure-function coverage — the kill decision without ps/proc.
#[test]
fn classify_pidfile_only_verifies_dead_owner_live_worker() {
    let me = std::process::id();
    let alive = |p: u32| p == me || p == 4242;
    // Live owner host → always spare, worker state irrelevant.
    assert_eq!(
        classify_pidfile("4242 9999", me, |p| p == 9999),
        ReapVerdict::Spare
    );
    // Owner = self → spare (live instance's own generations).
    assert_eq!(
        classify_pidfile(format!("4242 {me}").as_str(), me, alive),
        ReapVerdict::Spare
    );
    // Dead owner + live worker → Verify (cmdline still gates kill).
    assert_eq!(
        classify_pidfile("4242 7777", me, alive),
        ReapVerdict::Verify(4242)
    );
    // Dead owner + dead worker → clean the stale file.
    assert_eq!(classify_pidfile("8888 7777", me, alive), ReapVerdict::Clean);
    // Old single-field or garbage → never guess.
    for bad in ["4242", "abc def", "", "1 2 3", "-1 2"] {
        assert_eq!(
            classify_pidfile(bad, me, alive),
            ReapVerdict::Spare,
            "{bad}"
        );
    }
}

/// R1 regression — NO ps involved: a workerd whose pidfile owner
/// is THIS (live) process is never reaped, even though the file
/// and the live cmdline both match the orphan shape. This is the
/// "gen-1 survives while gen-2 launches" invariant.
#[test]
fn startup_reaper_spares_processes_owned_by_live_host() {
    let root = std::env::temp_dir().join(format!("of-reap-own-{}", std::process::id()));
    let seg = root.join("t1");
    let gen = seg.join("gen-1");
    std::fs::create_dir_all(&gen).unwrap();
    let keep = gen.join("keep");
    std::fs::write(&keep, "x").unwrap();
    let mut own = fake_orphan(&keep);
    // pidfile claims owner = US (a live host) — the R1 case.
    std::fs::write(
        gen.join("workerd.pid"),
        format!("{} {}\n", own.id(), std::process::id()),
    )
    .unwrap();
    reap_orphaned_children(&root);
    std::thread::sleep(std::time::Duration::from_millis(50));
    assert!(
        own.try_wait().unwrap().is_none(),
        "live-host-owned process was killed — the R1 bug"
    );
    assert!(gen.join("workerd.pid").exists());
    let _ = own.kill();
    let _ = own.wait();
    let _ = std::fs::remove_dir_all(&root);
}

/// Startup sweep kills a verified workerd whose owning host is
/// dead; spares anything unverifiable. ps-dependent (cmdline
/// check) — pure logic coverage lives in the classify test.
#[test]
fn startup_reaper_kills_dead_owner_verified_orphan() {
    if !ps_probe() {
        eprintln!("SKIP: ps unavailable — sandboxed run");
        return;
    }
    let root = tmpdir("reap");
    let seg = root.join("t1");
    let gen_own = seg.join("gen-1");
    let gen_foreign = seg.join("gen-2");
    let other = seg.join("other");
    for d in [&gen_own, &gen_foreign, &other] {
        std::fs::create_dir_all(d).unwrap();
    }
    // Spawn both stand-ins first, then wait for exec: the reaper
    // verifies the cmdline exactly once (#519). The verified
    // orphan runs from gen_own; the foreign one from `other`, so
    // its cmdline lacks the gen_foreign dir in its pidfile.
    let keep = gen_own.join("keep");
    std::fs::write(&keep, "x").unwrap();
    let mut own = fake_orphan(&keep);
    let keep2 = other.join("keep");
    std::fs::write(&keep2, "x").unwrap();
    let mut foreign = fake_orphan(&keep2);
    let _cleanup = OrphanCleanup {
        root: root.clone(),
        pids: vec![own.id(), foreign.id()],
    };
    wait_cmdline_visible(own.id(), &gen_own);
    wait_cmdline_visible(foreign.id(), &other);
    // Dead owners are minted just-in-time so the window in which
    // the pid could be recycled (full pid wraparound) before the
    // reaper's liveness check is as small as possible.
    let dead_owner = dead_pid();
    let dead_owner_foreign = dead_pid();
    assert!(!crate::launch::pid_alive(dead_owner));
    assert!(!crate::launch::pid_alive(dead_owner_foreign));
    std::fs::write(
        gen_own.join("workerd.pid"),
        format!("{} {}\n", own.id(), dead_owner),
    )
    .unwrap();
    std::fs::write(
        gen_foreign.join("workerd.pid"),
        format!("{} {}\n", foreign.id(), dead_owner_foreign),
    )
    .unwrap();
    // Dead-worker pidfile → cleaned. Garbage → skipped. Non-gen
    // dir pidfile → untouched.
    let gen_dead = seg.join("gen-3");
    std::fs::create_dir_all(&gen_dead).unwrap();
    std::fs::write(
        gen_dead.join("workerd.pid"),
        format!("{} {}\n", dead_pid(), dead_pid()),
    )
    .unwrap();
    let gen_garbage = seg.join("gen-4");
    std::fs::create_dir_all(&gen_garbage).unwrap();
    std::fs::write(gen_garbage.join("workerd.pid"), "not-a-pid").unwrap();
    std::fs::write(
        other.join("workerd.pid"),
        format!("{} 1\n", std::process::id()),
    )
    .unwrap();

    reap_orphaned_children(&root);

    // SIGKILL is delivered synchronously by the reaper above; the
    // generous deadline only absorbs scheduling latency on a
    // loaded runner (the poll exits as soon as the child dies).
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let exited = loop {
        match own.try_wait() {
            Ok(Some(_)) => break true,
            _ if std::time::Instant::now() > deadline => break false,
            _ => std::thread::sleep(std::time::Duration::from_millis(20)),
        }
    };
    assert!(exited, "dead-owner verified orphan not killed");
    assert!(!gen_own.join("workerd.pid").exists());
    assert!(
        foreign.try_wait().unwrap().is_none(),
        "cmdline-mismatch killed!"
    );
    assert!(gen_foreign.join("workerd.pid").exists());
    assert!(!gen_dead.join("workerd.pid").exists());
    assert!(gen_garbage.join("workerd.pid").exists());
    assert!(other.join("workerd.pid").exists());
    let _ = foreign.kill();
    let _ = foreign.wait();
    // `_cleanup` removes the root on scope exit (also on unwind).
}

// ---- L15: stale-socket cleanup ----

#[test]
fn stale_socket_cleanup_leaves_foreign_types_alone() {
    // Regular files, dirs, symlinks inside the sock dir must never
    // be removed — only socket inodes are eligible.
    let dir = tmpdir("sock");
    let sock_dir = dir.join("sock");
    std::fs::create_dir_all(&sock_dir).unwrap();
    let file = sock_dir.join("stray.txt");
    std::fs::write(&file, b"keep").unwrap();
    let nested = sock_dir.join("nested");
    std::fs::create_dir(&nested).unwrap();
    let link = sock_dir.join("link");
    std::os::unix::fs::symlink(&file, &link).unwrap();
    clean_stale_sockets(&sock_dir);
    assert!(file.exists(), "regular file kept");
    assert!(nested.exists(), "dir kept");
    assert!(
        link.exists() || link.symlink_metadata().is_ok(),
        "symlink kept"
    );
}

#[test]
fn stale_socket_cleanup_removes_real_socket() {
    // unix bind() is denied in the dev sandbox — gate exactly like
    // the unix-listener tests do.
    if std::env::var("OF_HOST_UNIX_TESTS").ok().as_deref() != Some("1") {
        eprintln!("skip: set OF_HOST_UNIX_TESTS=1");
        return;
    }
    let dir = tmpdir("sock-real");
    let sock_dir = dir.join("sock");
    std::fs::create_dir_all(&sock_dir).unwrap();
    let path = sock_dir.join("w1.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    drop(_listener);
    assert!(path.exists());
    clean_stale_sockets(&sock_dir);
    assert!(!path.exists(), "stale socket removed");
}

// ---- L17: gen-dir sweep ----

#[test]
fn sweep_keeps_newest_unreferenced_removes_rest() {
    let dir = tmpdir("sweep");
    let mut gens = Vec::new();
    for i in 1..=5 {
        let g = dir.join(format!("gen-{i}"));
        std::fs::create_dir(&g).unwrap();
        gens.push(g);
    }
    // Same-mtime fallback sorts by name desc — gen-5 is newest.
    let doomed = select_sweep_dirs(gens.clone());
    assert_eq!(doomed.len(), 4);
    assert!(!doomed.contains(&gens[4]), "newest kept for diagnostics");
    assert!(gens[1..4].iter().all(|g| doomed.contains(g)));
}

#[test]
fn sweep_single_unreferenced_is_kept() {
    let dir = tmpdir("sweep-one");
    let g = dir.join("gen-1");
    std::fs::create_dir(&g).unwrap();
    assert!(select_sweep_dirs(vec![g.clone()]).is_empty());
}
