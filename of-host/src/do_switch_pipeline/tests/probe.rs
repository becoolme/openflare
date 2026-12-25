//! Probe-then-switch recovery for left-out classes: the probe does the
//! phase-1 work while the degraded generation serves, and the switch
//! that follows keeps that work instead of redoing it.

use super::redeploy::{damage_a_middle_page, launched_fixture};
use super::*;

fn one(fx: &B1Fx, carry: Carry) -> Vec<PipeIn> {
    vec![PipeIn {
        scope: fx.scope.clone(),
        carry,
        transfer_src: None,
    }]
}

/// Probes a dir whose damage only a content scan finds: the probe
/// restores it and hands back its lease with the proof of that work.
fn probed_fixture(tag: &str) -> (B1Fx, PlacementLease, ProbeProof) {
    let fx = launched_fixture(tag);
    damage_a_middle_page(&fx.scope.class_dir.join("obj1.sqlite"));
    let out = probe(&b1_deps(&fx, cfg(4)), &one(&fx, Carry::None));
    let (lease, proof) = match &out[0].result {
        Ok(Some((lease, proof))) => (lease.clone(), *proof),
        other => panic!("probe: {other:?}"),
    };
    assert_eq!(backup_dirs(&fx).len(), 1, "the probe scanned and restored");
    let db = fx.scope.class_dir.join("obj1.sqlite");
    assert_eq!(get_val(&db, "b").as_deref(), Some("2"), "tail replayed");
    (fx, lease, proof)
}

/// The switch after a passing probe reaffirms the probed lease and
/// does not read the restored dir end to end again.
#[test]
fn switch_after_probe_skips_the_second_scan() {
    let (fx, lease, proof) = probed_fixture("probe-keep");
    assert_eq!(proof.epoch, lease.epoch);
    damage_a_middle_page(&fx.scope.class_dir.join("obj1.sqlite"));
    let out = run(&b1_deps(&fx, cfg(4)), &one(&fx, Carry::Probed(proof)));
    assert!(out[0].result.is_ok(), "{:?}", out[0].result);
    assert_eq!(
        out[0].acquired.as_ref().map(|l| l.epoch),
        Some(lease.epoch),
        "the probed lease is reused"
    );
    assert_eq!(backup_dirs(&fx).len(), 1, "no second scan");
}

/// Anything that moved since the probe (writer stamp, dir epoch, a
/// replay owed) brings the scan back.
#[test]
fn switch_after_probe_rescans_when_the_proof_no_longer_holds() {
    let (fx, _, proof) = probed_fixture("probe-writer");
    let stale = ProbeProof {
        writer_epoch: proof.writer_epoch + 1,
        ..proof
    };
    damage_a_middle_page(&fx.scope.class_dir.join("obj1.sqlite"));
    let out = run(&b1_deps(&fx, cfg(4)), &one(&fx, Carry::Probed(stale)));
    assert!(out[0].result.is_ok(), "{:?}", out[0].result);
    assert_eq!(backup_dirs(&fx).len(), 2, "writer stamp moved: rescanned");

    let (fx, _, proof) = probed_fixture("probe-dir");
    let stale = ProbeProof {
        local_epoch: proof.local_epoch.map(|e| e + 1),
        ..proof
    };
    damage_a_middle_page(&fx.scope.class_dir.join("obj1.sqlite"));
    let out = run(&b1_deps(&fx, cfg(4)), &one(&fx, Carry::Probed(stale)));
    assert!(out[0].result.is_ok(), "{:?}", out[0].result);
    assert_eq!(backup_dirs(&fx).len(), 2, "dir epoch moved: rescanned");

    let (fx, _, proof) = probed_fixture("probe-pending");
    std::fs::write(
        crate::do_snapshot::sibling_replay_pending_file(&fx.scope),
        b"unreadable",
    )
    .unwrap();
    damage_a_middle_page(&fx.scope.class_dir.join("obj1.sqlite"));
    let out = run(&b1_deps(&fx, cfg(4)), &one(&fx, Carry::Probed(proof)));
    assert!(out[0].result.is_ok(), "{:?}", out[0].result);
    assert_eq!(backup_dirs(&fx).len(), 2, "replay owed: rescanned");
}

/// Each class stands alone, and a probe never claims the writer.
#[test]
fn probe_reports_each_class_and_claims_nothing() {
    let p = SpyPlacement::new(Duration::ZERO);
    p.fail_on("ck01", "fenced");
    let dir = pipe_dir("probe-mixed");
    let out = probe(&mk_deps(&p, &dir, cfg(1)), &inputs(3, Carry::None));
    assert!(matches!(out[0].result, Ok(Some(_))), "{:?}", out[0].result);
    assert!(matches!(
        out[1].result,
        Err(PipeFail::Acquire(PlacementError::Fenced { .. }))
    ));
    assert!(matches!(out[2].result, Ok(Some(_))), "{:?}", out[2].result);
    assert_eq!(p.claims.load(AOrd::SeqCst), 0);
}

/// A concurrent run on the same scope refuses the whole probe before
/// any placement work.
#[test]
fn probe_refuses_a_busy_scope() {
    let p = SpyPlacement::new(Duration::ZERO);
    let dir = pipe_dir("probe-busy");
    let deps = mk_deps(&p, &dir, cfg(2));
    let ins = inputs(2, Carry::None);
    let keys = scope_keys(&deps, &ins);
    let arcs = scope_lock_arcs(&keys);
    let _held = lock_scopes(&deps, &keys, &arcs).expect("first lock");
    let out = probe(&deps, &ins);
    assert!(out
        .iter()
        .all(|o| matches!(o.result, Err(PipeFail::ScopeBusy))));
    assert_eq!(p.acquires.load(AOrd::SeqCst), 0);
}

/// A cancelled probe stops before acquiring any lease and releases
/// every scope lock when it returns.
#[test]
fn cancelled_probe_takes_no_lease() {
    let p = SpyPlacement::new(Duration::ZERO);
    let dir = pipe_dir("probe-cancel");
    let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let out = probe_with_cancel(
        &mk_deps(&p, &dir, cfg(2)),
        &inputs(2, Carry::None),
        Some(cancel),
    );
    assert!(out.iter().all(|o| o.result.is_err()));
    assert_eq!(p.acquires.load(AOrd::SeqCst), 0);
    // The scopes are free again for a real launch.
    let out = probe(&mk_deps(&p, &dir, cfg(2)), &inputs(2, Carry::None));
    assert!(out.iter().all(|o| o.result.is_ok()));
}

/// #1352 review: the local scan budget holds only the launch. A class
/// whose scan timed out there (left out, dir untouched) passes the
/// background probe under the same config, because the probe scans
/// without the budget; a class that cannot be left out scans to the
/// end at launch too.
#[test]
fn class_that_timed_out_at_launch_passes_the_probe() {
    let fx = launched_fixture("probe-scan-budget");
    let db = fx.scope.class_dir.join("obj1.sqlite");
    let budgeted = PipeCfg {
        local_scan_budget: Some(Duration::ZERO),
        ..cfg(4)
    };
    let out = run_degrading(
        &b1_deps(&fx, budgeted),
        &one(&fx, Carry::None),
        &[true],
        &mut |_| true,
    );
    match &out[0].result {
        Err(PipeFail::Restore(msg)) => {
            assert!(msg.contains("local scan deadline"), "{msg}")
        }
        other => panic!("launch scan must time out: {other:?}"),
    }
    assert!(backup_dirs(&fx).is_empty(), "timed-out scan keeps the dir");
    assert_eq!(get_val(&db, "c").as_deref(), Some("3"));
    let held: Vec<DoLeaseEntry> = out
        .iter()
        .filter_map(|o| {
            o.acquired.as_ref().map(|l| DoLeaseEntry {
                scope: o.scope.clone(),
                epoch: l.epoch,
                expires_at_ms: l.expires_at_ms,
            })
        })
        .collect();
    release_all(&fx.placement, "t", &held, 4);

    let probed = probe(&b1_deps(&fx, budgeted), &one(&fx, Carry::None));
    assert!(
        matches!(probed[0].result, Ok(Some(_))),
        "probe scans without the launch budget: {:?}",
        probed[0].result
    );
    assert!(backup_dirs(&fx).is_empty(), "healthy newer dir kept");
    assert_eq!(get_val(&db, "c").as_deref(), Some("3"));
}

/// A class the launch cannot leave out ignores the scan budget: a
/// timeout would only fail it closed on every retry.
#[test]
fn non_degradable_class_scans_without_the_budget() {
    let fx = launched_fixture("scan-budget-critical");
    let budgeted = PipeCfg {
        local_scan_budget: Some(Duration::ZERO),
        ..cfg(4)
    };
    let out = run_degrading(
        &b1_deps(&fx, budgeted),
        &one(&fx, Carry::None),
        &[false],
        &mut |_| true,
    );
    assert!(out[0].result.is_ok(), "{:?}", out[0].result);
    let db = fx.scope.class_dir.join("obj1.sqlite");
    assert_eq!(get_val(&db, "c").as_deref(), Some("3"));
}
