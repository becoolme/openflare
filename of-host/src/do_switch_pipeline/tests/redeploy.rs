//! Same-host redeploy switches: which local data is kept, and when it
//! is verified.

use super::*;

/// The production rollback, through the REAL redeploy path: the
/// same worker is redeployed (lease carried, `Carry::Lease`), the
/// old workerd closed its DBs cleanly after the last snapshot, and
/// the switch runs the restore stage. Every commit — the one the
/// WAL chain shipped ('b') AND the one it never saw ('c') — must
/// survive, with no backup, no stage and no replay marker left.
/// Pre-fix: the sha mismatch read as Corrupt, the snapshot (only
/// 'a') replaced the dir, the replay brought back 'b', and 'c'
/// was lost for good.
#[test]
fn redeploy_switch_keeps_clean_closed_newer_dir() {
    for (tag, with_wal) in [("rd-wal", true), ("rd-nowal", false)] {
        let fx = b1_fixture_mode(tag, B1End::ClosedNewer);
        let db = fx.scope.class_dir.join("obj1.sqlite");
        assert!(
            !fx.scope.class_dir.join("obj1.sqlite-wal").exists(),
            "precondition: clean close removed -wal"
        );
        let ins = vec![PipeIn {
            scope: fx.scope.clone(),
            carry: Carry::Lease(fx.epoch),
            transfer_src: None,
        }];
        // Two consecutive deploys — the second must be a no-op too.
        for round in 0..2 {
            let deps = if with_wal {
                b1_deps(&fx, cfg(4))
            } else {
                b1_deps_no_wal(&fx, cfg(4))
            };
            let out = run(&deps, &ins);
            assert!(out[0].result.is_ok(), "{tag}#{round}: {:?}", out[0].result);
            assert_eq!(get_val(&db, "a").as_deref(), Some("1"));
            assert_eq!(get_val(&db, "b").as_deref(), Some("2"));
            assert_eq!(
                get_val(&db, "c").as_deref(),
                Some("3"),
                "{tag}#{round}: post-snapshot commit rolled back"
            );
        }
        assert!(backup_dirs(&fx).is_empty(), "{tag}: nothing replaced");
        assert!(!sib(&fx, ".restore-tmp").exists(), "{tag}: stage cleaned");
        assert!(
            !crate::do_snapshot::sibling_replay_pending_file(&fx.scope).exists(),
            "{tag}: no replay marker beside live data"
        );
    }
}

/// #448: a clean Newer dir performs no restore and owes no WAL
/// replay, so its local health classification must not be charged to
/// `restore_timeout`. The extra databases give the scan real work;
/// the 1 ms bound is far below it. Pre-fix every attempt finished the
/// scan, then failed `Budget("restore_read")` and the +5 s retry paid
/// the same scan again forever. The switch must instead launch the
/// healthy local data it has already proven.
#[test]
fn newer_local_dir_health_scan_is_not_charged_to_restore_timeout() {
    const EXTRA_DBS: usize = 16;
    let fx = b1_fixture_mode_extra_dbs(
        "rd-many-newer",
        B1End::ClosedNewer,
        EXTRA_DBS,
        64,
        16 * 1024,
    );
    let db = fx.scope.class_dir.join("obj1.sqlite");
    let ins = vec![PipeIn {
        scope: fx.scope.clone(),
        carry: Carry::Lease(fx.epoch),
        transfer_src: None,
    }];
    let small = PipeCfg {
        restore_timeout: Duration::from_millis(1),
        ..cfg(4)
    };
    let out = run(&b1_deps_no_wal(&fx, small), &ins);
    assert!(
        out[0].result.is_ok(),
        "a local-wins classification must not loop on restore_timeout: {:?}",
        out[0].result
    );
    assert_eq!(get_val(&db, "c").as_deref(), Some("3"));
    for i in 0..EXTRA_DBS {
        let extra = fx.scope.class_dir.join(format!("extra{i}.sqlite"));
        assert_eq!(get_val(&extra, "c").as_deref(), Some("3"));
    }
    assert!(backup_dirs(&fx).is_empty(), "nothing was replaced");
}

/// Same redeploy, but the DB really is damaged (garbage of the
/// same size): the switch restores the baseline, replays the
/// shipped tail ('b') on top, and keeps the damaged dir as
/// a rotated backup generation. The launch proceeds — damage never wedges a
/// deploy.
#[test]
fn redeploy_switch_restores_damaged_dir_and_keeps_backup() {
    let fx = b1_fixture_mode("rd-dmg", B1End::ClosedNewer);
    let db = fx.scope.class_dir.join("obj1.sqlite");
    let len = std::fs::metadata(&db).unwrap().len() as usize;
    std::fs::write(&db, vec![0xa5u8; len]).unwrap();
    let ins = vec![PipeIn {
        scope: fx.scope.clone(),
        carry: Carry::Lease(fx.epoch),
        transfer_src: None,
    }];
    let out = run(&b1_deps(&fx, cfg(4)), &ins);
    assert!(out[0].result.is_ok(), "damaged: {:?}", out[0].result);
    assert_eq!(get_val(&db, "a").as_deref(), Some("1"), "baseline restored");
    assert_eq!(
        get_val(&db, "b").as_deref(),
        Some("2"),
        "shipped tail replayed"
    );
    let backups = backup_dirs(&fx);
    assert_eq!(backups.len(), 1, "damaged dir kept as one generation");
    assert_eq!(
        std::fs::read(backups[0].join("obj1.sqlite")).unwrap(),
        vec![0xa5u8; len],
        "damaged dir kept verbatim"
    );
    assert!(!sib(&fx, ".restore-tmp").exists());
    assert!(
        !crate::do_snapshot::sibling_replay_pending_file(&fx.scope).exists(),
        "replay finished, marker cleared"
    );
}

/// A database page in the middle of the file is overwritten while its
/// header and length stay valid, so only a full content scan notices.
pub(super) fn damage_a_middle_page(db: &std::path::Path) {
    let mut b = std::fs::read(db).unwrap();
    let page = usize::from(u16::from_be_bytes([b[16], b[17]]));
    assert!(b.len() >= 2 * page, "fixture has a second page");
    b[page..2 * page].fill(0xa5);
    std::fs::write(db, b).unwrap();
}

/// Runs one switch over a dir whose damage only a content scan finds,
/// and reports whether the scan ran (the dir was replaced).
fn scanned(fx: &B1Fx, carry: Carry) -> bool {
    damage_a_middle_page(&fx.scope.class_dir.join("obj1.sqlite"));
    let ins = vec![PipeIn {
        scope: fx.scope.clone(),
        carry,
        transfer_src: None,
    }];
    let out = run(&b1_deps(fx, cfg(4)), &ins);
    assert!(out[0].result.is_ok(), "{:?}", out[0].result);
    !backup_dirs(fx).is_empty()
}

/// The state a generation leaves behind after a normal launch: its
/// lease epoch is recorded beside the dir.
pub(super) fn launched_fixture(tag: &str) -> B1Fx {
    let fx = b1_fixture_mode(tag, B1End::ClosedNewer);
    crate::do_snapshot::mark_local_dir_epoch(&fx.scope, fx.epoch.0).unwrap();
    fx
}

/// #1298: after a clean same-host switch the databases are not read
/// end to end, and the healthy newer data is served as it is.
#[test]
fn clean_switch_skips_the_content_scan() {
    let fx = launched_fixture("clean-keep");
    let ins = vec![PipeIn {
        scope: fx.scope.clone(),
        carry: Carry::LeaseClean(fx.epoch),
        transfer_src: None,
    }];
    let out = run(&b1_deps(&fx, cfg(4)), &ins);
    assert!(out[0].result.is_ok(), "{:?}", out[0].result);
    assert!(out[0].carried, "the lease is still carried");
    let db = fx.scope.class_dir.join("obj1.sqlite");
    assert_eq!(get_val(&db, "c").as_deref(), Some("3"));

    let fx = launched_fixture("clean-noscan");
    assert!(!scanned(&fx, Carry::LeaseClean(fx.epoch)));
}

/// #1298: every missing piece of evidence brings the full scan back.
#[test]
fn switch_without_full_evidence_still_scans_content() {
    let fx = launched_fixture("scan-unclean");
    assert!(scanned(&fx, Carry::Lease(fx.epoch)), "unclean exit");

    let fx = launched_fixture("scan-fresh");
    assert!(scanned(&fx, Carry::None), "fresh acquire");

    let fx = b1_fixture_mode("scan-nomark", B1End::ClosedNewer);
    assert!(
        scanned(&fx, Carry::LeaseClean(fx.epoch)),
        "no lease-epoch marker"
    );

    let fx = launched_fixture("scan-pending");
    std::fs::write(
        crate::do_snapshot::sibling_replay_pending_file(&fx.scope),
        b"unreadable",
    )
    .unwrap();
    assert!(
        scanned(&fx, Carry::LeaseClean(fx.epoch)),
        "replay marker present"
    );
}

/// #1298: structural damage is caught on the quick path too, and the
/// dir is restored with the shipped tail on top.
#[test]
fn clean_switch_restores_a_truncated_or_empty_database() {
    for (tag, keep) in [("clean-empty", 0usize), ("clean-short", 4096)] {
        let fx = launched_fixture(tag);
        let db = fx.scope.class_dir.join("obj1.sqlite");
        let bytes = std::fs::read(&db).unwrap();
        assert!(bytes.len() > keep);
        std::fs::write(&db, &bytes[..keep]).unwrap();
        let ins = vec![PipeIn {
            scope: fx.scope.clone(),
            carry: Carry::LeaseClean(fx.epoch),
            transfer_src: None,
        }];
        let out = run(&b1_deps(&fx, cfg(4)), &ins);
        assert!(out[0].result.is_ok(), "{tag}: {:?}", out[0].result);
        assert_eq!(get_val(&db, "a").as_deref(), Some("1"), "{tag}");
        assert_eq!(get_val(&db, "b").as_deref(), Some("2"), "{tag}");
        assert_eq!(backup_dirs(&fx).len(), 1, "{tag}: damaged dir kept");
    }
}

/// The local shape after a graceful of-host restart: the exited writer
/// left its durable clean-exit proof, then its lease was fenced, so the
/// next fresh acquire takes the successor epoch.
fn restarted_fixture(tag: &str) -> B1Fx {
    let fx = launched_fixture(tag);
    crate::do_clean_exit::mark_clean_exit(&fx.scope, fx.epoch.0, fx.epoch.0).unwrap();
    fx.placement.fence(&fx.scope, fx.epoch).unwrap();
    fx
}

/// #1330: a fresh acquire after a graceful host restart uses the durable
/// proof exactly like the in-memory clean-carry fast path: the newer local
/// data launches without the end-to-end content scan, and the one-shot
/// proof is consumed before workerd can open the dir.
#[test]
fn graceful_host_restart_skips_the_content_scan() {
    let fx = restarted_fixture("restart-clean");
    let ins = vec![PipeIn {
        scope: fx.scope.clone(),
        carry: Carry::None,
        transfer_src: None,
    }];
    let out = run(&b1_deps(&fx, cfg(4)), &ins);
    assert!(out[0].result.is_ok(), "{:?}", out[0].result);
    assert!(!out[0].carried, "a host restart carries no in-memory lease");
    assert_eq!(
        out[0].acquired.as_ref().unwrap().epoch.0,
        fx.epoch.0 + 1,
        "the fenced lease was replaced by its successor"
    );
    let db = fx.scope.class_dir.join("obj1.sqlite");
    assert_eq!(get_val(&db, "c").as_deref(), Some("3"));
    assert!(
        !crate::do_clean_exit::sibling_clean_exit_file(&fx.scope).exists(),
        "the one-shot proof was consumed"
    );

    let fx = restarted_fixture("restart-noscan");
    assert!(!scanned(&fx, Carry::None));
    assert!(
        !crate::do_clean_exit::sibling_clean_exit_file(&fx.scope).exists(),
        "even a skipped scan consumes the proof before launch"
    );
}

/// Restart proof belongs to the acquired epoch's immediate predecessor.
/// Even an internally consistent same-epoch proof is outside that contract:
/// it is not evidence about a host restart, so the launch scans and still
/// consumes the one-shot file.
#[test]
fn restart_with_same_epoch_proof_still_scans_content() {
    let fx = launched_fixture("restart-same-epoch");
    crate::do_clean_exit::mark_clean_exit(&fx.scope, fx.epoch.0, fx.epoch.0).unwrap();
    assert!(scanned(&fx, Carry::None));
    assert!(
        !crate::do_clean_exit::sibling_clean_exit_file(&fx.scope).exists(),
        "the rejected proof is still one-shot"
    );
}

/// #1330/#441: an X->Y->X lineage must not trust a proof written by X after
/// Y became the writer. Here the stale proof names epoch E, the middle
/// writer claimed E+1 and stamped the dir accordingly, and the fresh
/// acquire takes E+2; the mismatch brings back the full scan.
#[test]
fn restart_with_stale_x_y_x_proof_still_scans_content() {
    let fx = launched_fixture("restart-xyx");
    let first = fx.epoch;
    crate::do_clean_exit::mark_clean_exit(&fx.scope, first.0, first.0).unwrap();
    fx.placement.fence(&fx.scope, first).unwrap();

    let middle = fx.placement.acquire(&fx.scope).unwrap().epoch;
    assert_eq!(middle.0, first.0 + 1);
    fx.placement.claim_writer(&fx.scope, middle).unwrap();
    crate::do_snapshot::mark_local_dir_epoch(&fx.scope, middle.0).unwrap();
    fx.placement.fence(&fx.scope, middle).unwrap();

    assert!(scanned(&fx, Carry::None), "stale X proof after Y wrote");
    assert!(
        !crate::do_clean_exit::sibling_clean_exit_file(&fx.scope).exists(),
        "the stale proof is still one-shot"
    );
}

/// #1330: every missing or contradictory piece of restart evidence brings
/// the full scan back.
#[test]
fn restart_without_full_evidence_still_scans_content() {
    let fx = launched_fixture("restart-writer-mismatch");
    crate::do_clean_exit::mark_clean_exit(&fx.scope, fx.epoch.0, fx.epoch.0 + 1).unwrap();
    fx.placement.fence(&fx.scope, fx.epoch).unwrap();
    assert!(scanned(&fx, Carry::None), "proof writer != record writer");

    let fx = launched_fixture("restart-local-mismatch");
    crate::do_clean_exit::mark_clean_exit(&fx.scope, fx.epoch.0, fx.epoch.0).unwrap();
    crate::do_snapshot::mark_local_dir_epoch(&fx.scope, fx.epoch.0 + 1).unwrap();
    fx.placement.fence(&fx.scope, fx.epoch).unwrap();
    assert!(scanned(&fx, Carry::None), "dir stamp != record writer");

    let fx = b1_fixture_mode("restart-no-dir-stamp", B1End::ClosedNewer);
    crate::do_clean_exit::mark_clean_exit(&fx.scope, fx.epoch.0, fx.epoch.0).unwrap();
    fx.placement.fence(&fx.scope, fx.epoch).unwrap();
    assert!(scanned(&fx, Carry::None), "no lease-epoch stamp");

    let fx = restarted_fixture("restart-replay-pending");
    std::fs::write(
        crate::do_snapshot::sibling_replay_pending_file(&fx.scope),
        b"pending",
    )
    .unwrap();
    assert!(scanned(&fx, Carry::None), "replay marker present");
    assert!(
        !crate::do_clean_exit::sibling_clean_exit_file(&fx.scope).exists(),
        "even the full-scan/replay path consumes the one-shot proof"
    );
}

/// A same-process switch does not need the durable proof, but it must still
/// consume it before workerd opens the dir. Otherwise a crash of the new
/// generation would leave a proof describing the previous close behind.
#[test]
fn same_process_switch_consumes_the_clean_exit_proof() {
    let fx = launched_fixture("carry-consumes-proof");
    crate::do_clean_exit::mark_clean_exit(&fx.scope, fx.epoch.0, fx.epoch.0).unwrap();
    let ins = vec![PipeIn {
        scope: fx.scope.clone(),
        carry: Carry::LeaseClean(fx.epoch),
        transfer_src: None,
    }];
    let out = run(&b1_deps(&fx, cfg(4)), &ins);
    assert!(out[0].result.is_ok(), "{:?}", out[0].result);
    assert!(
        !crate::do_clean_exit::sibling_clean_exit_file(&fx.scope).exists(),
        "the proof cannot survive into the new writer generation"
    );
}

/// The durable proof is restart evidence only. A same-process switch whose
/// in-memory carry is NOT clean must scan even if a syntactically matching
/// proof is still beside the dir; consuming that proof keeps it from
/// surviving into the next generation.
#[test]
fn unclean_same_process_switch_does_not_use_the_durable_proof() {
    let fx = launched_fixture("carry-unclean-proof");
    crate::do_clean_exit::mark_clean_exit(&fx.scope, fx.epoch.0, fx.epoch.0).unwrap();
    assert!(scanned(&fx, Carry::Lease(fx.epoch)));
    assert!(
        !crate::do_clean_exit::sibling_clean_exit_file(&fx.scope).exists(),
        "the proof is still consumed before the new writer opens the dir"
    );
}

/// A proof that cannot be consumed is not just ignored: once the launch
/// proceeds, a crash could leave it beside mutated data. The launch fails
/// closed before restore touches the dir.
#[test]
fn unconsumable_clean_exit_proof_fails_closed() {
    let fx = launched_fixture("restart-proof-stuck");
    let marker = crate::do_clean_exit::sibling_clean_exit_file(&fx.scope);
    std::fs::create_dir(&marker).unwrap();
    let db = fx.scope.class_dir.join("obj1.sqlite");
    let before = std::fs::read(&db).unwrap();
    let ins = vec![PipeIn {
        scope: fx.scope.clone(),
        carry: Carry::None,
        transfer_src: None,
    }];
    let out = run(&b1_deps(&fx, cfg(4)), &ins);
    assert!(
        matches!(out[0].result, Err(PipeFail::Restore(_))),
        "{:?}",
        out[0].result
    );
    assert_eq!(std::fs::read(&db).unwrap(), before, "dir untouched");
    assert!(backup_dirs(&fx).is_empty(), "no restore replace ran");
    assert!(marker.is_dir(), "the unconsumable entry remains for retry");
}

/// Standalone placement is advisory: an acquire failure warns and the
/// launch proceeds without a lease. Even on that path the one-shot proof
/// cannot survive into workerd's first write; if it cannot be consumed,
/// the launch fails closed instead.
#[test]
fn advisory_acquire_failure_still_consumes_the_clean_exit_proof() {
    struct AdvisoryFailPlacement;
    impl DoPlacement for AdvisoryFailPlacement {
        fn acquire(&self, _scope: &PlacementScope) -> Result<PlacementLease, PlacementError> {
            Err(PlacementError::Store(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "injected advisory acquire failure",
            )))
        }

        fn fence(
            &self,
            _scope: &PlacementScope,
            _epoch: PlacementEpoch,
        ) -> Result<(), PlacementError> {
            Ok(())
        }
    }

    let placement = AdvisoryFailPlacement;
    let run_advisory = |fx: &B1Fx| {
        let ins = vec![PipeIn {
            scope: fx.scope.clone(),
            carry: Carry::None,
            transfer_src: None,
        }];
        let deps = PipeDeps {
            tenant: "t",
            tenant_dir: &fx.tenant_dir,
            placement: &placement,
            snap: None,
            cfg: cfg(1),
            t0: Instant::now(),
        };
        run(&deps, &ins)
    };

    let fx = launched_fixture("advisory-proof");
    crate::do_clean_exit::mark_clean_exit(&fx.scope, fx.epoch.0, fx.epoch.0).unwrap();
    let out = run_advisory(&fx);
    assert!(
        out[0].result.is_ok() && out[0].acquired.is_none(),
        "advisory failure keeps the launch going without a lease: {:?}",
        out[0].result
    );
    assert!(
        !crate::do_clean_exit::sibling_clean_exit_file(&fx.scope).exists(),
        "the proof cannot survive into workerd's first write"
    );

    let fx = launched_fixture("advisory-proof-stuck");
    let marker = crate::do_clean_exit::sibling_clean_exit_file(&fx.scope);
    std::fs::create_dir(&marker).unwrap();
    let out = run_advisory(&fx);
    assert!(
        matches!(out[0].result, Err(PipeFail::Restore(_))),
        "an unconsumable proof fails even the advisory launch closed: {:?}",
        out[0].result
    );
}

/// A failed parent-directory fsync when clearing the replay-pending
/// marker must fail the launch closed. The unlink already happened, so
/// the retry must sync the parent before launching and keep local data.
#[test]
fn replay_marker_clear_fsync_failure_fails_closed_until_retry() {
    let fx = b1_fixture_mode("rd-marker-clear-fsync", B1End::Live);
    let want = crate::do_snapshot::ReplayPending {
        snap_epoch: fx.epoch.0,
        snap_seq: 42,
        writer_epoch: fx.epoch.0,
    };
    crate::do_snapshot::mark_replay_pending(&fx.scope, want).unwrap();
    let marker = crate::do_snapshot::sibling_replay_pending_file(&fx.scope);
    assert!(marker.exists(), "marker planted");
    let parent = fx.scope.class_dir.parent().unwrap().to_path_buf();
    let ins = vec![PipeIn {
        scope: fx.scope.clone(),
        carry: Carry::Lease(fx.epoch),
        transfer_src: None,
    }];
    {
        let _guard = crate::do_snapshot::fsync_faults::block(&parent);
        let out = run(&b1_deps(&fx, cfg(4)), &ins);
        match &out[0].result {
            Err(PipeFail::Restore(detail)) => assert!(
                detail.contains("replay marker clear"),
                "must fail at the marker clear: {detail}"
            ),
            other => panic!("failed marker-clear fsync must fail closed: {other:?}"),
        }
        assert!(!marker.exists(), "the marker itself was unlinked");
    }
    let out = run(&b1_deps(&fx, cfg(4)), &ins);
    assert!(out[0].result.is_ok(), "retry: {:?}", out[0].result);
    assert!(!marker.exists());
    let db = fx.scope.class_dir.join("obj1.sqlite");
    assert_eq!(get_val(&db, "b").as_deref(), Some("2"), "chain kept");
    assert_eq!(
        get_val(&db, "live").as_deref(),
        Some("3"),
        "live commit kept"
    );
}

/// A failed class-dir fsync right after the WAL replay installs the
/// replayed image (`replay_for_restore`'s rename) must fail the launch
/// closed with the replay-pending marker kept: a power loss could still
/// drop that rename, so the marker must not be cleared on its strength.
/// The retry finds the replayed (newer) dir under the current lease
/// epoch, keeps it, replays again through the marker, and converges.
#[test]
fn replay_install_fsync_failure_keeps_marker_until_retry() {
    let fx = b1_fixture("rd-replay-install-fsync");
    let marker = crate::do_snapshot::sibling_replay_pending_file(&fx.scope);
    let ins = vec![PipeIn {
        scope: fx.scope.clone(),
        carry: Carry::Lease(fx.epoch),
        transfer_src: None,
    }];
    {
        // Only the replay install fsyncs the class dir itself, so this
        // fails exactly that step; the marker lives in the worker dir.
        let _guard = crate::do_snapshot::fsync_faults::block(&fx.scope.class_dir);
        let out = run(&b1_deps(&fx, cfg(4)), &ins);
        assert!(
            matches!(out[0].result, Err(PipeFail::Restore(_))),
            "failed replay install fsync must fail closed: {:?}",
            out[0].result
        );
        assert!(marker.exists(), "replay marker kept for the retry");
    }
    let out = run(&b1_deps(&fx, cfg(4)), &ins);
    assert!(out[0].result.is_ok(), "retry: {:?}", out[0].result);
    assert!(!marker.exists(), "marker cleared after the durable replay");
    let db = fx.scope.class_dir.join("obj1.sqlite");
    assert_eq!(get_val(&db, "a").as_deref(), Some("1"), "baseline kept");
    assert_eq!(
        get_val(&db, "b").as_deref(),
        Some("2"),
        "committed tail applied after the retry"
    );
}
