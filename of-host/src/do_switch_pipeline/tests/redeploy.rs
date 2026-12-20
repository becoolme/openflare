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
fn damage_a_middle_page(db: &std::path::Path) {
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
fn launched_fixture(tag: &str) -> B1Fx {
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
