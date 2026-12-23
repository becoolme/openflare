//! Degrade mode: a failed class that may be left out does not take
//! its siblings (or the launch) down with it.

use super::*;

/// Only the failed degradable class is left out: the rest are claimed
/// and launch, the failed one keeps its error, and `accept` saw it.
#[test]
fn degradable_failure_leaves_only_that_class_out() {
    let p = SpyPlacement::new(Duration::ZERO);
    p.fail_on("ck01", "fenced");
    let dir = pipe_dir("degrade-one");
    let deps = mk_deps(&p, &dir, cfg(4));
    let ins = inputs(4, Carry::None);
    let mut seen = Vec::new();
    let out = run_degrading(&deps, &ins, &[true; 4], &mut |failed| {
        seen = failed.to_vec();
        true
    });
    assert_eq!(seen, vec![1]);
    assert!(matches!(
        out[1].result,
        Err(PipeFail::Acquire(PlacementError::Fenced { .. }))
    ));
    for i in [0, 2, 3] {
        assert!(out[i].result.is_ok(), "class {i}: {:?}", out[i].result);
        assert!(out[i].acquired.is_some());
    }
    assert_eq!(p.claims.load(AOrd::SeqCst), 3, "survivors are claimed");
}

/// Declining the degraded launch is the plain fail-closed run: no
/// claim lands, and the survivors' leases come back for release.
#[test]
fn declined_degrade_claims_nothing() {
    let p = SpyPlacement::new(Duration::ZERO);
    p.fail_on("ck02", "store");
    let dir = pipe_dir("degrade-declined");
    let deps = mk_deps(&p, &dir, cfg(4));
    let ins = inputs(3, Carry::None);
    let out = run_degrading(&deps, &ins, &[true; 3], &mut |_| false);
    assert_eq!(p.claims.load(AOrd::SeqCst), 0);
    assert!(out[2].result.is_err());
    assert!(out[0].acquired.is_some() && out[1].acquired.is_some());
}

/// A failure on a class that may not be left out still aborts the
/// run and never asks `accept`, even beside degradable failures.
#[test]
fn non_degradable_failure_still_fails_closed() {
    let p = SpyPlacement::new(Duration::ZERO);
    p.fail_on("ck00", "fenced");
    p.fail_on("ck03", "reserved");
    let dir = pipe_dir("degrade-critical");
    let deps = mk_deps(&p, &dir, cfg(1));
    let ins = inputs(5, Carry::None);
    let mut asked = false;
    let out = run_degrading(&deps, &ins, &[true, true, true, false, true], &mut |_| {
        asked = true;
        true
    });
    assert!(!asked);
    assert_eq!(p.claims.load(AOrd::SeqCst), 0);
    // Serial order: ck03's real failure aborts ck04 before it starts.
    assert!(matches!(out[4].result, Err(PipeFail::Aborted(_))));
}

/// Every class failing still degrades: the launch goes ahead with no
/// class claimed.
#[test]
fn all_classes_failing_still_degrades() {
    let p = SpyPlacement::new(Duration::ZERO);
    p.fail_on("ck00", "fenced");
    p.fail_on("ck01", "store");
    let dir = pipe_dir("degrade-all");
    let deps = mk_deps(&p, &dir, cfg(2));
    let ins = inputs(2, Carry::None);
    let mut seen = Vec::new();
    let out = run_degrading(&deps, &ins, &[true; 2], &mut |failed| {
        seen = failed.to_vec();
        true
    });
    assert_eq!(seen, vec![0, 1]);
    assert!(out.iter().all(|o| o.result.is_err()));
    assert_eq!(p.claims.load(AOrd::SeqCst), 0);
}
