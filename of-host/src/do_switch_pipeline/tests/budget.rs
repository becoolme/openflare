//! Budget accounting and the pre-claim lease refresh.

use super::*;
use crate::do_switch_pipeline::budget::wall_now_ms;

/// A production tenant with a large DO class can have a cold local
/// scan outlive the total budget. Restore-unit wall time is not charged
/// to the budget, so the claim gate does not refuse the tenant for that
/// time; everything else still is.
#[test]
fn total_budget_excludes_restore_unit_wall_time() {
    let p = SpyPlacement::new(Duration::ZERO);
    let dir = pipe_dir("tb-restore");
    let deps = mk_deps(
        &p,
        &dir,
        PipeCfg {
            total_budget: Duration::from_millis(100),
            ..cfg(8)
        },
    );
    let abort = Abort::new();
    {
        // Two overlapping restore units: their union is charged
        // once, not twice.
        let _a = abort.restoring();
        std::thread::sleep(Duration::from_millis(150));
        let _b = abort.restoring();
        std::thread::sleep(Duration::from_millis(150));
        assert!(
            gate(&deps, &abort, "claim").is_ok(),
            "in-flight restore time is excluded"
        );
    }
    let excluded = abort.restore_wall();
    assert!(excluded >= Duration::from_millis(300), "{excluded:?}");
    assert!(
        excluded < deps.t0.elapsed() + Duration::from_millis(1),
        "overlapping units are not double counted: {excluded:?}"
    );
    assert!(
        gate(&deps, &abort, "claim").is_ok(),
        "a 300 ms restore does not spend a 100 ms budget"
    );
    std::thread::sleep(Duration::from_millis(150));
    assert!(
        matches!(gate(&deps, &abort, "claim"), Err(PipeFail::Budget("claim"))),
        "time outside restore units still spends the budget"
    );
}

/// A lease that fell inside the renew margin during phase 1 (a long
/// restore) is renewed before the claim; a fence (another holder took
/// the class) fails the launch closed instead of launching on it.
#[test]
fn due_lease_is_renewed_before_claim_or_fails_closed() {
    let store = std::sync::Arc::new(of_objstore::MemoryStore::new());
    let now = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(1_000_000));
    let clock = {
        let now = now.clone();
        std::sync::Arc::new(move || now.load(AOrd::SeqCst))
    };
    let placement =
        crate::do_placement_store::ManifestDoPlacement::new(store.clone(), "cell-a", 10_000, 1_000)
            .with_clock(clock);
    let sc = scope("w", "renew-cls");
    let lease = placement.acquire(&sc).unwrap();
    let ins = vec![PipeIn {
        scope: sc.clone(),
        carry: Carry::None,
        transfer_src: None,
    }];
    let dir = pipe_dir("renew-due");
    let deps = PipeDeps {
        tenant: "t",
        tenant_dir: &dir,
        placement: &placement,
        snap: None,
        cfg: cfg(1),
        t0: Instant::now(),
    };
    // Lease already past its renew margin by wall clock.
    let stale = PlacementLease {
        epoch: lease.epoch,
        expires_at_ms: wall_now_ms().saturating_sub(1),
    };
    let mk = || {
        vec![Phase1Out {
            acquired: Some(stale.clone()),
            carried: false,
            stale_tail_epoch: None,
            writer_epoch_before_claim: None,
            unfinished_integrity: Vec::new(),
            result: Ok(()),
        }]
    };
    let abort = Abort::new();
    let mut p1 = mk();
    refresh_due_leases(&deps, &ins, &mut p1, 1, &abort);
    assert!(p1[0].result.is_ok(), "same holder renews");
    assert_eq!(
        p1[0].acquired.as_ref().unwrap().expires_at_ms,
        now.load(AOrd::SeqCst) + 10_000,
        "renewed expiry is carried to the launch"
    );
    assert!(!abort.load(AOrd::SeqCst));

    // Another holder took the class while we were restoring.
    now.fetch_add(20_000, AOrd::SeqCst);
    let other = crate::do_placement_store::ManifestDoPlacement::new(store, "cell-b", 10_000, 1_000)
        .with_clock({
            let now = now.clone();
            std::sync::Arc::new(move || now.load(AOrd::SeqCst))
        });
    other.acquire(&sc).unwrap();
    let abort = Abort::new();
    let mut p1 = mk();
    refresh_due_leases(&deps, &ins, &mut p1, 1, &abort);
    assert!(
        matches!(p1[0].result, Err(PipeFail::Acquire(_))),
        "a lost lease fails the class closed"
    );
    assert!(abort.load(AOrd::SeqCst), "and aborts the run");
}

/// A transient renew failure while the lease is still outside its kill
/// margin does not block the launch (the running renewal loop retries,
/// exactly as for a live writer); inside the kill margin it fails closed.
#[test]
fn transient_renew_failure_blocks_only_inside_the_kill_margin() {
    struct StoreDown;
    impl DoPlacement for StoreDown {
        fn authoritative(&self) -> bool {
            true
        }
        fn renew_margin_ms(&self) -> u64 {
            120_000
        }
        fn kill_margin_ms(&self) -> u64 {
            60_000
        }
        fn acquire(&self, _s: &PlacementScope) -> Result<PlacementLease, PlacementError> {
            unreachable!("refresh never acquires")
        }
        fn renew(&self, _s: &PlacementScope, _e: PlacementEpoch) -> Result<u64, PlacementError> {
            Err(PlacementError::Store(std::io::Error::other("store down")))
        }
        fn fence(&self, _s: &PlacementScope, _e: PlacementEpoch) -> Result<(), PlacementError> {
            Ok(())
        }
    }
    let placement = StoreDown;
    let ins = vec![PipeIn {
        scope: scope("w", "transient-cls"),
        carry: Carry::None,
        transfer_src: None,
    }];
    let dir = pipe_dir("renew-transient");
    let deps = PipeDeps {
        tenant: "t",
        tenant_dir: &dir,
        placement: &placement,
        snap: None,
        cfg: cfg(1),
        t0: Instant::now(),
    };
    let with_expiry = |expires_at_ms: u64| {
        vec![Phase1Out {
            acquired: Some(PlacementLease {
                epoch: PlacementEpoch(1),
                expires_at_ms,
            }),
            carried: false,
            stale_tail_epoch: None,
            writer_epoch_before_claim: None,
            unfinished_integrity: Vec::new(),
            result: Ok(()),
        }]
    };
    // Due for renewal (inside 120 s) but not for the kill (60 s out).
    let abort = Abort::new();
    let mut p1 = with_expiry(wall_now_ms() + 90_000);
    refresh_due_leases(&deps, &ins, &mut p1, 1, &abort);
    assert!(
        p1[0].result.is_ok(),
        "transient failure outside the kill margin"
    );
    assert!(!abort.load(AOrd::SeqCst));

    // Inside the kill margin: fail closed.
    let mut p1 = with_expiry(wall_now_ms() + 30_000);
    refresh_due_leases(&deps, &ins, &mut p1, 1, &abort);
    assert!(matches!(p1[0].result, Err(PipeFail::Acquire(_))));
    assert!(abort.load(AOrd::SeqCst));
}

/// An externally cancelled run fails the next gate with `Aborted` and
/// still runs the budget checks independently.
#[test]
fn external_cancel_fails_the_gate() {
    let p = SpyPlacement::new(Duration::ZERO);
    let dir = pipe_dir("tb-cancel");
    let deps = mk_deps(&p, &dir, cfg(1));
    let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let abort = Abort::new_cancellable(Some(cancel.clone()));
    assert!(gate(&deps, &abort, "acquire").is_ok());
    cancel.store(true, AOrd::SeqCst);
    assert!(matches!(
        gate(&deps, &abort, "acquire"),
        Err(PipeFail::Aborted("acquire"))
    ));
    // Contained views (degrade-mode classes) see the same cancellation.
    assert!(matches!(
        gate(&deps, &abort.contained(), "restore_read"),
        Err(PipeFail::Aborted("restore_read"))
    ));
}
