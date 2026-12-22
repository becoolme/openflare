//! #1298: which exits let the next launch skip the DO content scan.

use super::*;

/// Retires one generation holding a still-desired class and returns
/// what `on_exited` recorded about it. A second draining generation
/// keeps the pending launch from consuming the carry.
async fn carried_after(
    tag: &str,
    success: bool,
    edit: impl FnOnce(&mut DrainingGen),
) -> (usize, usize) {
    let dir = tmpdir(tag);
    let tenant_dir = dir.join("do-t");
    let leased = "c1ea".repeat(16);
    let spy = Arc::new(PipeSpy::default());
    let (mut actor, _wal) = launch_actor(spy, &dir, &tenant_dir, &dir.join("wf-del"), &leased);
    let expiry = wall_now_ms() + 60_000;
    let live = fake_live_gen(&dir, expiry).await;
    let gen_id = live.id;
    let lease = DoLeaseEntry {
        scope: mig17_scope(&tenant_dir, "w", &leased),
        epoch: PlacementEpoch(7),
        expires_at_ms: expiry,
    };
    mig17_push_drain(&mut actor, live, true, vec![lease]);
    edit(&mut actor.draining[0]);
    let mut other = fake_live_gen(&dir, expiry).await;
    other.id = gen_id + 100;
    mig17_push_drain(&mut actor, other, true, vec![]);
    actor.do_wait_since = Some(Instant::now());
    actor.on_exited(gen_id, success);
    (actor.carried_leases.len(), actor.carried_clean.len())
}

#[tokio::test]
async fn only_a_completed_requested_stop_counts_as_clean() {
    assert_eq!(carried_after("1298-clean", true, |_| {}).await, (1, 1));
    assert_eq!(
        carried_after("1298-status", false, |_| {}).await,
        (1, 0),
        "non-zero status or signal"
    );
    assert_eq!(
        carried_after("1298-killed", true, |g| g.killed = true).await,
        (1, 0),
        "force-killed"
    );
    assert_eq!(
        carried_after("1298-unasked", true, |g| g.sigterm_at = None).await,
        (1, 0),
        "exited without being asked to"
    );
}

/// The exit watcher reports the real process status.
#[tokio::test]
async fn exit_watcher_reports_the_process_status() {
    for (script, want) in [("exit 0", true), ("exit 3", false), ("kill -9 $$", false)] {
        let child = tokio::process::Command::new("sh")
            .args(["-c", script])
            .process_group(0)
            .spawn()
            .unwrap();
        let pid = child.id().expect("fresh spawn has pid");
        let (tx, mut rx) = mpsc::channel(1);
        let _watcher = spawn_exit_watcher(1, crate::launch::GroupChild::wrap(child, pid), tx);
        match rx.recv().await {
            Some(Ev::Exited { id: 1, success }) => assert_eq!(success, want, "{script}"),
            _ => panic!("expected an exit event for {script}"),
        }
    }
}

/// Retires one draining generation with durable tenant state outside its
/// ephemeral work dir, then consumes whatever clean-exit proof it left.
async fn durable_proof_after(
    tag: &str,
    success: bool,
    edit: impl FnOnce(&mut DrainingGen),
) -> Option<crate::do_clean_exit::CleanExitProof> {
    let dir = tmpdir(tag);
    let state = tmpdir(&format!("{tag}-state"));
    let tenant_dir = state.join("do-t");
    let leased = "c1ea".repeat(16);
    let spy = Arc::new(PipeSpy::default());
    let (mut actor, _wal) = launch_actor(spy, &dir, &tenant_dir, &dir.join("wf-del"), &leased);
    let expiry = wall_now_ms() + 60_000;
    let live = fake_live_gen(&dir, expiry).await;
    let gen_id = live.id;
    let scope = mig17_scope(&tenant_dir, "w", &leased);
    std::fs::create_dir_all(&scope.class_dir).unwrap();
    mig17_push_drain(
        &mut actor,
        live,
        true,
        vec![DoLeaseEntry {
            scope: scope.clone(),
            epoch: PlacementEpoch(7),
            expires_at_ms: expiry,
        }],
    );
    edit(&mut actor.draining[0]);
    actor.on_exited(gen_id, success);
    crate::do_clean_exit::consume_clean_exit(&scope).unwrap()
}

/// #1330: the same clean-exit verdict also leaves a durable proof beside
/// the class dir; every unclean shape leaves none.
#[tokio::test]
async fn only_a_clean_exit_writes_the_durable_proof() {
    let proof = crate::do_clean_exit::CleanExitProof {
        v: 1,
        lease_epoch: 7,
        writer_epoch: 7,
    };
    assert_eq!(
        durable_proof_after("1330-clean", true, |_| {}).await,
        Some(proof)
    );
    assert_eq!(
        durable_proof_after("1330-status", false, |_| {}).await,
        None,
        "non-zero status or signal"
    );
    assert_eq!(
        durable_proof_after("1330-killed", true, |g| g.killed = true).await,
        None,
        "force-killed"
    );
    assert_eq!(
        durable_proof_after("1330-unasked", true, |g| g.sigterm_at = None).await,
        None,
        "exited without being asked to"
    );
}
