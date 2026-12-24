//! P3c-2-r1: adversarial-review regressions.
//!
//! - P0-1 takeover barrier: `usable()` holds a lease until
//!   `expires + ACQUIRER margin` while the holder kills at
//!   `expires - HOLDER margin` — the 2×margin gap absorbs clock skew
//!   and kill latency. Test drives two instances on clocks skewed by
//!   `margin - 1` and proves takeover lands strictly after the old
//!   holder's kill_due.
//! - P0-3 migration reservation: a fenced+reserved dead-marker
//!   rejects ordinary source respawn (`Reserved`), admits the named
//!   target at epoch+1, auto-releases on expiry, and the explicit
//!   release path restores the source.
//! - P2 defensive validation: SnapRef epoch / manifest_key prefix,
//!   migrate `target_epoch == rec.epoch + 1`, snapshot seq
//!   independent of epoch.
//! - P1-1 trusted path resolution: `DoStorageView::class_dir`
//!   answers only desired-declared (worker, uniqueKey) pairs and
//!   `resolve_scope`/`valid_id` reject `..` and shape violations.

use of_host::do_placement::{DoPlacement, PlacementEpoch, PlacementError, PlacementScope};
use of_host::do_placement_store::{snap_manifest_key, ManifestDoPlacement, SnapRef};
use of_host::do_snapshot::upload_snapshot;
use of_host::supervisor::DoStorageView;
use of_objstore::{MemoryStore, ObjectStore};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

fn scope(dir: PathBuf) -> PlacementScope {
    PlacementScope {
        tenant: "t".into(),
        worker: "w".into(),
        class_key: "a".repeat(64),
        class_dir: dir,
    }
}

fn tmpdir(tag: &str) -> std::path::PathBuf {
    // Repository convention: target/tmp-p3c2r1/ (task constraint, cleaned up together at the end).
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../target/tmp-p3c2r1")
        .join(format!("{}-{}", tag, std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::canonicalize(&dir).unwrap()
}

fn mk_sqlite(dir: &std::path::Path, val: i64) {
    std::fs::create_dir_all(dir).unwrap();
    let db = dir.join("o1.sqlite");
    let conn = rusqlite::Connection::open(&db).unwrap();
    conn.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE t(v INTEGER);")
        .unwrap();
    conn.execute("INSERT INTO t VALUES (?)", [val]).unwrap();
}

fn clock(cell: &Arc<AtomicU64>) -> Arc<dyn Fn() -> u64 + Send + Sync> {
    let c = cell.clone();
    Arc::new(move || c.load(Ordering::SeqCst))
}

// ---------- P0-1: takeover strictly after the holder's kill_due ----------

/// Two cells, clocks skewed by `margin - 1` (acquirer fast — the
/// worst direction). The acquirer must NOT take over while the
/// holder is still inside its kill window, and MUST be able to once
/// `expires + margin` passes — takeover_real > kill_due_real.
#[test]
fn takeover_waits_expires_plus_margin_under_skew() {
    const LEASE: u64 = 10_000;
    const MARGIN: u64 = 1_000;
    let s: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let t_a = Arc::new(AtomicU64::new(0));
    let t_b = Arc::new(AtomicU64::new(MARGIN - 1)); // b's clock runs fast
    let a = ManifestDoPlacement::new(s.clone(), "cell-a", LEASE, MARGIN).with_clock(clock(&t_a));
    let b = ManifestDoPlacement::new(s, "cell-b", LEASE, MARGIN).with_clock(clock(&t_b));
    let sc = scope(tmpdir("skew").join("cls"));

    // a acquires at t_a=0 → expires = LEASE (a-written wall clock).
    let la = a.acquire(&sc).unwrap();
    assert_eq!(la.expires_at_ms, LEASE);
    let kill_due = LEASE - MARGIN; // holder kills at expires - margin

    // Just before a's kill_due: b (already at t_b = L-2) must still
    // see the lease held — expires+margin > t_b.
    t_a.store(kill_due - 1, Ordering::SeqCst);
    t_b.store(kill_due - 1 + MARGIN - 1, Ordering::SeqCst);
    assert!(
        b.acquire(&sc).is_err(),
        "pre-kill-due takeover = dual-write window"
    );

    // a killed at kill_due; b's clock advanced past expiry but the
    // barrier (expires + margin) still holds — THIS is the window
    // the old `expires - margin` check leaked a takeover into.
    t_a.store(kill_due + 100, Ordering::SeqCst); // a dead (past kill_due)
    t_b.store(LEASE + MARGIN - 1, Ordering::SeqCst);
    assert!(
        b.acquire(&sc).is_err(),
        "expiry+margin-1 must still count as held"
    );

    // Barrier reached: t_b = expires + margin → takeover at E+1.
    t_b.store(LEASE + MARGIN, Ordering::SeqCst);
    let lb = b.acquire(&sc).unwrap();
    assert_eq!(lb.epoch.0, la.epoch.0 + 1);
    // Takeover wall-clock (a-time L+1) is strictly after kill_due.
    let takeover_a_time = LEASE + MARGIN - (MARGIN - 1); // = L+1
    assert!(takeover_a_time > kill_due);
}

// ---------- P0-3: migration reservation ----------

fn mig(
    store: &Arc<dyn ObjectStore>,
    placement: &Arc<ManifestDoPlacement>,
    tmp: &std::path::Path,
) -> of_host::do_migration::Migrator {
    of_host::do_migration::Migrator {
        store: store.clone(),
        placement: placement.clone(),
        tmp_root: tmp.to_path_buf(),
        stage_timeout: Duration::from_secs(5),
        reserve_ms: 60_000,
        poll: Duration::from_millis(5),
        wal_replay_max_bytes: 1 << 30,
    }
}

/// Source fenced + reserved → its own respawn is `Reserved`; the
/// named target takes E+1. Covers the review's two races: source
/// winning E+1 before commit_snapshot_fenced, and target rejected
/// after commit.
#[test]
fn reservation_blocks_source_admits_target() {
    let tmp = tmpdir("resv");
    let class_dir = tmp.join("class");
    mk_sqlite(&class_dir, 7);
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let src = Arc::new(ManifestDoPlacement::new(
        store.clone(),
        "cell-src",
        60_000,
        5_000,
    ));
    let dst = Arc::new(ManifestDoPlacement::new(
        store.clone(),
        "cell-dst",
        60_000,
        5_000,
    ));
    let sc = scope(class_dir);
    let l1 = src.acquire(&sc).unwrap();

    let m = mig(&store, &src, &tmp);
    let fenced = m.fence(&sc, "cell-dst").unwrap();
    assert_eq!(fenced, l1.epoch.0);

    // Source respawn during the reservation → Reserved (the
    // supervisor's retry loop fails closed, never dual-writes).
    match src.acquire(&sc) {
        Err(PlacementError::Reserved { until_ms }) => assert!(until_ms > 0),
        other => panic!("source respawn must be Reserved, got {other:?}"),
    }
    // Snapshot commits on the fenced epoch while source is locked out.
    let snap = m
        .snapshot_commit(
            &sc,
            fenced,
            123,
            of_host::do_placement_store::SnapKind::Final,
        )
        .expect("commit on fenced epoch");
    assert_eq!(snap.epoch, fenced);

    // Named target takes E+1 — reservation cleared by the takeover.
    let l2 = dst.acquire(&sc).unwrap();
    assert_eq!(l2.epoch.0, fenced + 1);
    // Post-takeover the reservation is gone — live holder now.
    assert!(src.acquire(&sc).is_err());
}

/// Reservation expiry auto-releases: a crashed coordinator can never
/// wedge the class — bounded outage, source recovers.
#[test]
fn reservation_expiry_lets_source_recover() {
    let tmp = tmpdir("resv-exp");
    let class_dir = tmp.join("class");
    mk_sqlite(&class_dir, 7);
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let now = Arc::new(AtomicU64::new(1_000_000));
    let src = Arc::new(
        ManifestDoPlacement::new(store.clone(), "cell-src", 60_000, 5_000).with_clock(clock(&now)),
    );
    let sc = scope(class_dir);
    src.acquire(&sc).unwrap();

    let m = of_host::do_migration::Migrator {
        store: store.clone(),
        placement: src.clone(),
        tmp_root: tmp.clone(),
        stage_timeout: Duration::from_secs(5),
        reserve_ms: 1_000,
        poll: Duration::from_millis(5),
        wal_replay_max_bytes: 1 << 30,
    };
    let fenced = m.fence(&sc, "cell-dst").unwrap();
    assert!(matches!(
        src.acquire(&sc),
        Err(PlacementError::Reserved { .. })
    ));
    // Advance past reserve_until — source takes E+1 itself.
    now.store(1_000_000 + 1_001, Ordering::SeqCst);
    let l = src.acquire(&sc).unwrap();
    assert_eq!(l.epoch.0, fenced + 1);
}

/// Explicit release: rollback releases the reservation, source
/// re-acquires E+1 and resumes from its untouched local dir.
#[test]
fn rollback_releases_reservation() {
    let tmp = tmpdir("resv-rb");
    let class_dir = tmp.join("class");
    mk_sqlite(&class_dir, 7);
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let src = Arc::new(ManifestDoPlacement::new(
        store.clone(),
        "cell-src",
        60_000,
        5_000,
    ));
    let sc = scope(class_dir);
    src.acquire(&sc).unwrap();
    let m = mig(&store, &src, &tmp);
    let fenced = m.fence(&sc, "cell-dst").unwrap();
    assert!(matches!(
        src.acquire(&sc),
        Err(PlacementError::Reserved { .. })
    ));
    let l = m.rollback_source(&sc, fenced, "cell-dst").unwrap();
    assert_eq!(l.epoch.0, fenced + 1);
    // release_reservation is idempotent on a moved-on record.
    src.release_reservation(&sc, fenced).unwrap();
}

/// Issue #886: a migrate that fails AFTER the fence CAS lands must
/// roll the fence back itself (release + source re-acquire at
/// epoch+1) before returning — no manual `rollback_source`, no
/// waiting out `reserve_until_ms`. Writer-stop timeout variant.
#[test]
fn failed_migrate_writer_timeout_rolls_back_fence() {
    let tmp = tmpdir("mig886-timeout");
    let class_dir = tmp.join("class");
    mk_sqlite(&class_dir, 7);
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let src = Arc::new(ManifestDoPlacement::new(
        store.clone(),
        "cell-src",
        60_000,
        5_000,
    ));
    let dst = Arc::new(ManifestDoPlacement::new(
        store.clone(),
        "cell-dst",
        60_000,
        5_000,
    ));
    let sc = scope(class_dir);
    let l1 = src.acquire(&sc).unwrap();
    let m = of_host::do_migration::Migrator {
        store: store.clone(),
        placement: src.clone(),
        tmp_root: tmp.clone(),
        stage_timeout: Duration::from_millis(50),
        reserve_ms: 60_000,
        poll: Duration::from_millis(5),
        wal_replay_max_bytes: 1 << 30,
    };
    let froze = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let froze2 = froze.clone();
    let err = m
        .migrate(
            &sc,
            || true,
            l1.epoch.0 + 1,
            "cell-dst",
            move || froze2.store(true, Ordering::SeqCst),
        )
        .expect_err("live writer must time out");
    assert!(matches!(err, of_host::do_migration::MigError::Timeout(_)));
    assert!(
        froze.load(Ordering::SeqCst),
        "freeze_notify must run after the fence CAS, before the failed wait"
    );
    // No manual rollback: the source already re-acquired epoch+1 and
    // the reservation is gone. Without the #886 fix this record is
    // still the epoch-1 dead-marker reserved for cell-dst and the
    // acquire below is `Reserved`.
    let rec = src.record(&sc).unwrap().expect("placement record");
    assert_eq!(rec.epoch, l1.epoch.0 + 1);
    assert_eq!(rec.holder, "cell-src");
    assert!(rec.reserved_for.is_none());
    assert_eq!(src.acquire(&sc).unwrap().epoch.0, l1.epoch.0 + 1);
    assert!(
        dst.acquire(&sc).is_err(),
        "source owns the rolled-back class"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

/// Issue #886: snapshot/store failure after the fence (the
/// transient-error case) also rolls back before returning. The
/// failure is injected from the writer-dead probe — after the fence
/// CAS lands, before the snapshot upload — mirroring a store that
/// goes bad mid-migration.
#[test]
fn failed_migrate_snapshot_store_error_rolls_back_fence() {
    let tmp = tmpdir("mig886-snapfail");
    let class_dir = tmp.join("class");
    mk_sqlite(&class_dir, 7);
    let mem = Arc::new(MemoryStore::new());
    let store: Arc<dyn ObjectStore> = mem.clone();
    let src = Arc::new(ManifestDoPlacement::new(
        store.clone(),
        "cell-src",
        60_000,
        5_000,
    ));
    let sc = scope(class_dir);
    let l1 = src.acquire(&sc).unwrap();
    let m = mig(&store, &src, &tmp);
    let mem2 = mem.clone();
    let mut injected = false;
    let err = m
        .migrate(
            &sc,
            move || {
                if !injected {
                    injected = true;
                    mem2.inject_put_failures(vec![of_objstore::StoreError::unavailable(
                        false,
                        "injected put failure",
                    )]);
                }
                false
            },
            l1.epoch.0 + 1,
            "cell-dst",
            || {},
        )
        .expect_err("injected store failure must fail the snapshot stage");
    assert!(matches!(err, of_host::do_migration::MigError::Snap(_)));
    let rec = src.record(&sc).unwrap().expect("placement record");
    assert_eq!(rec.epoch, l1.epoch.0 + 1);
    assert_eq!(rec.holder, "cell-src");
    assert!(rec.reserved_for.is_none());
    assert_eq!(src.acquire(&sc).unwrap().epoch.0, l1.epoch.0 + 1);
    let _ = std::fs::remove_dir_all(&tmp);
}

/// Issue #886: when the rollback itself cannot land (store still
/// failing), the ORIGINAL migration error is preserved — the
/// rollback must never mask it with a placement error. The
/// reservation then remains as the expiry backstop.
#[test]
fn failed_migrate_rollback_failure_preserves_original_error() {
    let tmp = tmpdir("mig886-rbfail");
    let class_dir = tmp.join("class");
    mk_sqlite(&class_dir, 7);
    let mem = Arc::new(MemoryStore::new());
    let store: Arc<dyn ObjectStore> = mem.clone();
    let src = Arc::new(ManifestDoPlacement::new(
        store.clone(),
        "cell-src",
        60_000,
        5_000,
    ));
    let sc = scope(class_dir);
    let l1 = src.acquire(&sc).unwrap();
    let m = mig(&store, &src, &tmp);
    let mem2 = mem.clone();
    let mut injected = false;
    let err = m
        .migrate(
            &sc,
            move || {
                if !injected {
                    injected = true;
                    mem2.inject_put_failures(
                        (0..64)
                            .map(|_| {
                                of_objstore::StoreError::unavailable(false, "injected put failure")
                            })
                            .collect(),
                    );
                }
                false
            },
            l1.epoch.0 + 1,
            "cell-dst",
            || {},
        )
        .expect_err("injected store failure must fail the snapshot stage");
    assert!(
        matches!(err, of_host::do_migration::MigError::Snap(_)),
        "original snapshot error must survive a failed rollback, got {err:?}"
    );
    // Store still failing: the dead-marker reservation is untouched
    // (expiry is the backstop) — it was NOT released by a half-landed
    // rollback.
    let rec = src.record(&sc).unwrap().expect("placement record");
    assert_eq!(rec.epoch, l1.epoch.0);
    assert!(rec.holder.is_empty());
    assert_eq!(rec.reserved_for.as_deref(), Some("cell-dst"));
    let _ = std::fs::remove_dir_all(&tmp);
}

/// Issue #886 guard: if the record moved on after our fence (the
/// reserved target legitimately took epoch+1 before our snapshot
/// commit landed), the failed migration must NOT touch the foreign
/// live holder — no release, no steal-back.
#[test]
fn failed_migrate_does_not_touch_foreign_takeover() {
    let tmp = tmpdir("mig886-foreign");
    let class_dir = tmp.join("class");
    mk_sqlite(&class_dir, 7);
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let src = Arc::new(ManifestDoPlacement::new(
        store.clone(),
        "cell-src",
        60_000,
        5_000,
    ));
    let dst = Arc::new(ManifestDoPlacement::new(
        store.clone(),
        "cell-dst",
        60_000,
        5_000,
    ));
    let sc = scope(class_dir);
    let l1 = src.acquire(&sc).unwrap();
    let m = mig(&store, &src, &tmp);
    let dst2 = dst.clone();
    let sc2 = sc.clone();
    let mut took_over = false;
    // First writer-dead probe: the reserved target takes epoch+1
    // (legal — the reservation names it). Our snapshot commit on
    // the fenced epoch then fails; rollback must leave dst alone.
    let err = m
        .migrate(
            &sc,
            move || {
                if !took_over {
                    took_over = true;
                    let l = dst2.acquire(&sc2).expect("reserved target takes epoch+1");
                    assert_eq!(l.epoch.0, 2);
                }
                false
            },
            l1.epoch.0 + 1,
            "cell-dst",
            || {},
        )
        .expect_err("commit on a moved-on epoch must fail");
    assert!(matches!(err, of_host::do_migration::MigError::Placement(_)));
    let rec = src.record(&sc).unwrap().expect("placement record");
    assert_eq!(rec.epoch, l1.epoch.0 + 1);
    assert_eq!(rec.holder, "cell-dst");
    assert!(rec.reserved_for.is_none());
    assert_eq!(dst.acquire(&sc).unwrap().epoch.0, l1.epoch.0 + 1);
    assert!(
        src.acquire(&sc).is_err(),
        "foreign holder must not be stolen from"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

/// Issue #886: the guarded release clears a reservation only for
/// the named target at the fenced epoch — a wrong-target or
/// moved-on release is a no-op that reports `false`.
#[test]
fn guarded_reservation_release_only_clears_named_target() {
    let tmp = tmpdir("mig886-guard");
    let class_dir = tmp.join("class");
    mk_sqlite(&class_dir, 7);
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let src = Arc::new(ManifestDoPlacement::new(
        store.clone(),
        "cell-src",
        60_000,
        5_000,
    ));
    let sc = scope(class_dir);
    src.acquire(&sc).unwrap();
    let m = mig(&store, &src, &tmp);
    let fenced = m.fence(&sc, "cell-dst").unwrap();
    // Wrong target: nothing cleared, reservation still blocks source.
    assert!(!src
        .release_reservation_for(&sc, fenced, "cell-src")
        .unwrap());
    assert!(matches!(
        src.acquire(&sc),
        Err(PlacementError::Reserved { .. })
    ));
    // Wrong epoch: nothing cleared.
    assert!(!src
        .release_reservation_for(&sc, fenced + 9, "cell-dst")
        .unwrap());
    // Named target at the fenced epoch: cleared exactly once.
    assert!(src
        .release_reservation_for(&sc, fenced, "cell-dst")
        .unwrap());
    assert!(!src
        .release_reservation_for(&sc, fenced, "cell-dst")
        .unwrap());
    let l = src.acquire(&sc).unwrap();
    assert_eq!(l.epoch.0, fenced + 1);
    let _ = std::fs::remove_dir_all(&tmp);
}

/// Issue #886, panic path (round-1 review): a panic in the
/// post-fence drive (here the writer-dead probe) must still roll
/// the fence back before the panic propagates out of `migrate` —
/// otherwise the admin handler's join-error path wedges the class
/// until reservation expiry.
#[test]
fn failed_migrate_panic_after_fence_rolls_back_fence() {
    let tmp = tmpdir("mig886-panic");
    let class_dir = tmp.join("class");
    mk_sqlite(&class_dir, 7);
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let src = Arc::new(ManifestDoPlacement::new(
        store.clone(),
        "cell-src",
        60_000,
        5_000,
    ));
    let sc = scope(class_dir);
    let l1 = src.acquire(&sc).unwrap();
    let m = mig(&store, &src, &tmp);
    let sc2 = sc.clone();
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        m.migrate(
            &sc2,
            || panic!("writer probe panicked"),
            l1.epoch.0 + 1,
            "cell-dst",
            || {},
        )
    }));
    assert!(caught.is_err(), "the probe panic must still propagate");
    let rec = src.record(&sc).unwrap().expect("placement record");
    assert_eq!(rec.epoch, l1.epoch.0 + 1);
    assert_eq!(rec.holder, "cell-src");
    assert!(rec.reserved_for.is_none());
    assert_eq!(src.acquire(&sc).unwrap().epoch.0, l1.epoch.0 + 1);
    let _ = std::fs::remove_dir_all(&tmp);
}

/// Self-review (P0-3 follow-through): a plain `fence()` on an
/// already-reserved dead-marker must PRESERVE the reservation —
/// `release_leases` (abort/undeploy/freeze paths) calls plain
/// `fence` and would otherwise strip `reserved_for`, letting the
/// fenced source steal epoch+1 mid-migration.
#[test]
fn plain_fence_preserves_reservation() {
    let tmp = tmpdir("resv-preserve");
    let class_dir = tmp.join("class");
    mk_sqlite(&class_dir, 7);
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let src = Arc::new(ManifestDoPlacement::new(
        store.clone(),
        "cell-src",
        60_000,
        5_000,
    ));
    let sc = scope(class_dir);
    let l1 = src.acquire(&sc).unwrap();
    let m = mig(&store, &src, &tmp);
    let fenced = m.fence(&sc, "cell-dst").unwrap();
    assert_eq!(fenced, l1.epoch.0);
    // Release-path plain fence on the same epoch — must NOT strip
    // the migration reservation.
    src.fence(&sc, PlacementEpoch(fenced)).unwrap();
    match src.acquire(&sc) {
        Err(PlacementError::Reserved { .. }) => {}
        other => panic!("reservation wiped by plain fence: {other:?}"),
    }
}

// ---------- P2: defensive validation ----------

fn wellformed_snap(sc: &PlacementScope, epoch: u64, seq: u64) -> SnapRef {
    SnapRef {
        manifest_key: snap_manifest_key(&sc.class_key, epoch, seq),
        epoch,
        seq,
        files: 1,
        bytes: 10,
        at_ms: 0,
        kind: of_host::do_placement_store::SnapKind::Periodic,
    }
}

/// commit_snapshot rejects a SnapRef whose declared epoch differs
/// from the commit epoch — caller bug, not a retryable condition.
#[test]
fn snap_ref_epoch_mismatch_rejected() {
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let p = ManifestDoPlacement::new(store, "cell-a", 60_000, 5_000);
    let sc = scope(tmpdir("p2-epoch").join("c"));
    let l = p.acquire(&sc).unwrap();
    let mut snap = wellformed_snap(&sc, l.epoch.0, 1);
    snap.epoch = l.epoch.0 + 1; // lies about its epoch
    assert!(matches!(
        p.commit_snapshot(&sc, l.epoch, snap),
        Err(PlacementError::Precondition(_))
    ));
}

/// commit_snapshot rejects a manifest_key outside the class+epoch
/// snapshot prefix — a cross-epoch/cross-class key can never be
/// referenced.
#[test]
fn snap_ref_manifest_prefix_rejected() {
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let p = ManifestDoPlacement::new(store, "cell-a", 60_000, 5_000);
    let sc = scope(tmpdir("p2-key").join("c"));
    let l = p.acquire(&sc).unwrap();
    let mut snap = wellformed_snap(&sc, l.epoch.0, 1);
    snap.manifest_key = format!("do/{}/{}/snap-1", "b".repeat(64), l.epoch.0); // wrong class
    assert!(matches!(
        p.commit_snapshot(&sc, l.epoch, snap.clone()),
        Err(PlacementError::Precondition(_))
    ));
    snap.manifest_key = snap_manifest_key(&sc.class_key, l.epoch.0 + 9, 1); // wrong epoch
    assert!(matches!(
        p.commit_snapshot(&sc, l.epoch, snap),
        Err(PlacementError::Precondition(_))
    ));
}

/// migrate with target_epoch != rec.epoch + 1 → Precondition (409
/// mapping) BEFORE fencing — the live record is untouched.
#[test]
fn migrate_wrong_target_epoch_is_precondition() {
    let tmp = tmpdir("p2-te");
    let class_dir = tmp.join("class");
    mk_sqlite(&class_dir, 3);
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let src = Arc::new(ManifestDoPlacement::new(
        store.clone(),
        "cell-src",
        60_000,
        5_000,
    ));
    let sc = scope(class_dir);
    let l = src.acquire(&sc).unwrap();
    let m = mig(&store, &src, &tmp);
    let err = m
        .migrate(&sc, || false, l.epoch.0 + 5, "cell-dst", || {})
        .expect_err("wrong target_epoch");
    assert!(matches!(
        err,
        of_host::do_migration::MigError::Precondition(_)
    ));
    // Record untouched — still live under the source, no fence, no
    // reservation, and no #886 rollback of a fence that never landed.
    let rec = src.record(&sc).unwrap().expect("placement record");
    assert_eq!(rec.epoch, l.epoch.0);
    assert_eq!(rec.holder, "cell-src");
    assert!(rec.reserved_for.is_none());
    assert_eq!(src.acquire(&sc).unwrap().epoch.0, l.epoch.0);
}

/// Snapshot seq is independent of epoch numbering — caller-supplied
/// monotone seqs on one epoch commit fine; the fenced-commit path
/// takes seq from the caller, never `target_epoch`.
#[test]
fn snapshot_seq_independent_of_epoch() {
    let tmp = tmpdir("p2-seq");
    let class_dir = tmp.join("class");
    mk_sqlite(&class_dir, 3);
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let p = Arc::new(ManifestDoPlacement::new(
        store.clone(),
        "cell-src",
        60_000,
        5_000,
    ));
    let sc = scope(class_dir);
    let l = p.acquire(&sc).unwrap();
    let s1 = upload_snapshot(
        &store,
        &p,
        &sc,
        l.epoch,
        900_001,
        &tmp.join("st"),
        of_host::do_placement_store::SnapKind::Periodic,
        None,
    )
    .unwrap();
    assert_eq!(s1.seq, 900_001);
    let s2 = upload_snapshot(
        &store,
        &p,
        &sc,
        l.epoch,
        900_002,
        &tmp.join("st"),
        of_host::do_placement_store::SnapKind::Periodic,
        None,
    )
    .unwrap();
    assert_eq!(s2.seq, 900_002);
    assert_eq!(p.snapshot_ref(&sc).unwrap().unwrap().seq, 900_002);
}

// ---------- capnp disk-path → workerId (real sample) ----------

/// The emitted capnp declares `localDisk = (path =
/// "<doStorageDir>/<workerId>")` — workerd then creates
/// `<workerId>/<uniqueKey>` beneath it. This is the SAME marker
/// parse `d1_smoke.rs::render_do_cfg` runs on real rendered text,
/// exercised on the production sample from the r1 review so a
/// layout change fails here, not silently in e2e.
#[test]
fn capnp_disk_path_derives_worker_id() {
    // Real gen-2 sample: the emit writes a disk SERVICE entry
    // `(name = ..., disk = (path = "<doStorageDir>/<workerId>", ...))`
    // (capnp.rs:401); the review-observed path follows verbatim.
    let text = r#"    (name = "do-store-w_5f5f391765232dca", disk = (path = "/data/do/local/w_5f5f391765232dca", writable = true)),"#;
    let marker = "disk = (path = \"";
    let i = text.find(marker).expect("no localDisk service in cfg");
    let rest = &text[i + marker.len()..];
    let disk_dir = rest[..rest.find('"').unwrap()].to_string();
    let worker_id = std::path::Path::new(&disk_dir)
        .file_name()
        .unwrap()
        .to_str()
        .unwrap();
    assert_eq!(worker_id, "w_5f5f391765232dca");
    // And the class dir under it is workerId/uniqueKey — matching
    // DoStorageView::class_dir's trusted layout.
    let unique = "a".repeat(64);
    let view = DoStorageView {
        tenant_dir: PathBuf::from("/data/do/local"),
        worker_classes: std::collections::BTreeMap::from([(
            worker_id.to_string(),
            vec![unique.clone()],
        )]),
    };
    assert_eq!(
        view.class_dir(worker_id, &unique).unwrap(),
        PathBuf::from(&disk_dir).join(&unique)
    );
}

// ---------- P1-1: trusted class-dir resolution ----------

/// DoStorageView answers `tenant_dir/worker/uniqueKey` ONLY for
/// desired-declared pairs — unknown worker/class is a miss (404),
/// never a constructed path.
#[test]
fn do_storage_view_resolves_only_declared() {
    let tenant_dir = tmpdir("view").join("ten");
    let key = "a".repeat(64);
    let view = DoStorageView {
        tenant_dir: tenant_dir.clone(),
        worker_classes: std::collections::BTreeMap::from([(
            "w_abc".to_string(),
            vec![key.clone()],
        )]),
    };
    assert_eq!(
        view.class_dir("w_abc", &key).unwrap(),
        tenant_dir.join("w_abc").join(&key)
    );
    assert!(view.class_dir("w_other", &key).is_none());
    assert!(view.class_dir("w_abc", &"b".repeat(64)).is_none());
    // Traversal-shaped ids can never resolve — the map has no entry.
    assert!(view.class_dir("..", &key).is_none());
}

/// `resolve_scope` rejects `..`/shape violations (400), unknown
/// tenants (404), and classes absent from desired (404) — the
/// request is a lookup key only. Team-prefixed worker ids are the
/// control plane's real shape and must resolve through the same
/// desired-view lookup.
#[test]
fn resolve_scope_is_lookup_only() {
    use of_host::do_migration::admin::{resolve_scope, valid_id, valid_worker_id, AdminState};
    use of_host::supervisor::{DoStorageView, TenantRegistry};

    let tmp = tmpdir("scope");
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let plc = Arc::new(ManifestDoPlacement::new(
        store.clone(),
        "cell-a",
        60_000,
        5_000,
    ));
    let registry = TenantRegistry::new();
    let rt = registry.get_or_create("ten-1");
    let key = "a".repeat(64);
    rt.set_do_storage_view(Some(DoStorageView {
        tenant_dir: tmp.join("ten"),
        worker_classes: std::collections::BTreeMap::from([
            ("w_abc".to_string(), vec![key.clone()]),
            ("team:worker".to_string(), vec![key.clone()]),
        ]),
    }));
    let st = AdminState {
        migrator: Arc::new(of_host::do_migration::Migrator {
            store: store.clone(),
            placement: plc,
            tmp_root: tmp.join("mig"),
            stage_timeout: Duration::from_secs(5),
            reserve_ms: 60_000,
            poll: Duration::from_millis(5),
            wal_replay_max_bytes: 1 << 30,
        }),
        registry: registry.clone(),
        seen: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
    };

    // Traversal / shape violations → 400.
    assert!(!valid_id(".."));
    assert!(!valid_id("a/b"));
    assert!(!valid_id("a\\b"));
    assert!(!valid_id(""));
    assert!(!valid_id(&"x".repeat(65)));
    assert!(valid_id("w_abc-1"));
    assert!(valid_worker_id("team:worker"));
    for bad in ["a/b", "../x", ":x", "x:", "a:b:c", "a::b"] {
        assert!(!valid_worker_id(bad), "worker id {bad:?} must be invalid");
        let (code, _) = resolve_scope(&st, "ten-1", bad, &key).unwrap_err();
        assert_eq!(code, axum::http::StatusCode::BAD_REQUEST);
    }
    let (code, _) = resolve_scope(&st, "..", "w_abc", &key).unwrap_err();
    assert_eq!(code, axum::http::StatusCode::BAD_REQUEST);
    let (code, _) = resolve_scope(&st, "ten-1", "../etc", &key).unwrap_err();
    assert_eq!(code, axum::http::StatusCode::BAD_REQUEST);
    let (code, _) = resolve_scope(&st, "ten-1", "w_abc", "nothex").unwrap_err();
    assert_eq!(code, axum::http::StatusCode::BAD_REQUEST);

    // Unknown tenant / undeclared class → 404.
    let (code, _) = resolve_scope(&st, "ghost", "w_abc", &key).unwrap_err();
    assert_eq!(code, axum::http::StatusCode::NOT_FOUND);
    let (code, _) = resolve_scope(&st, "ten-1", "w_abc", &"c".repeat(64)).unwrap_err();
    assert_eq!(code, axum::http::StatusCode::NOT_FOUND);

    // Declared triples → trusted dirs from the view, not the request.
    let scope = resolve_scope(&st, "ten-1", "w_abc", &key).unwrap();
    assert_eq!(scope.class_dir, tmp.join("ten").join("w_abc").join(&key));
    let scope = resolve_scope(&st, "ten-1", "team:worker", &key).unwrap();
    assert_eq!(
        scope.class_dir,
        tmp.join("ten").join("team:worker").join(&key)
    );
}

/// `POST /v1/do/snapshot` accepts the control plane's team-prefixed
/// worker id and commits a fresh snapshot manifest into the placement
/// object store.
#[tokio::test]
async fn snapshot_route_accepts_team_prefixed_worker_id() {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use of_host::do_migration::admin::{router, AdminState};
    use of_host::supervisor::{DoStorageView, TenantRegistry};
    use tower::ServiceExt;

    let tmp = tmpdir("snapshot-team");
    let key = "a".repeat(64);
    let tenant_dir = tmp.join("ten");
    let class_dir = tenant_dir.join("team:worker").join(&key);
    mk_sqlite(&class_dir, 11);
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let plc = Arc::new(ManifestDoPlacement::new(
        store.clone(),
        "cell-a",
        60_000,
        5_000,
    ));
    let scope = PlacementScope {
        tenant: "ten-1".into(),
        worker: "team:worker".into(),
        class_key: key.clone(),
        class_dir,
    };
    let lease = plc.acquire(&scope).unwrap();
    assert_eq!(lease.epoch.0, 1);

    let registry = TenantRegistry::new();
    registry
        .get_or_create("ten-1")
        .set_do_storage_view(Some(DoStorageView {
            tenant_dir,
            worker_classes: std::collections::BTreeMap::from([(
                "team:worker".to_string(),
                vec![key.clone()],
            )]),
        }));
    let app = router(AdminState {
        migrator: Arc::new(of_host::do_migration::Migrator {
            store: store.clone(),
            placement: plc,
            tmp_root: tmp.join("mig"),
            stage_timeout: Duration::from_secs(5),
            reserve_ms: 60_000,
            poll: Duration::from_millis(5),
            wal_replay_max_bytes: 1 << 30,
        }),
        registry,
        seen: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
    });
    let body = serde_json::json!({
        "tenantId": "ten-1",
        "workerId": "team:worker",
        "uniqueKey": key,
    });
    let resp = app
        .oneshot(
            Request::post("/v1/do/snapshot")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let code = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    assert_eq!(
        code,
        StatusCode::OK,
        "snapshot response body: {}",
        String::from_utf8_lossy(&bytes)
    );
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let manifest = json["manifest"].as_str().unwrap();
    assert!(manifest.starts_with(&format!("do/{key}/1/snap-")));
    assert!(manifest.ends_with(".json"));
    assert!(store.get(manifest).await.unwrap().is_some());
}

/// Issue #886 at the admin handler (the reported site): a
/// `POST /v1/do/migrate` whose snapshot stage fails after the
/// fence must return 409 AND leave the source already re-acquired
/// at epoch+1 — the handler's error branch must not wedge the
/// class behind the dead-marker reservation. The class dir is a
/// regular file (not a directory), so `snapshot_dir` fails
/// deterministically after fence+freeze notified the writer.
#[tokio::test]
async fn migrate_route_failure_rolls_back_fence() {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use of_host::do_migration::admin::{router, AdminState};
    use of_host::supervisor::{DoStorageView, TenantRegistry};
    use tower::ServiceExt;

    let tmp = tmpdir("mig886-route");
    let key = "a".repeat(64);
    let tenant_dir = tmp.join("ten");
    let class_dir = tenant_dir.join("team:worker").join(&key);
    std::fs::create_dir_all(class_dir.parent().unwrap()).unwrap();
    std::fs::write(&class_dir, b"not a directory").unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
    let plc = Arc::new(ManifestDoPlacement::new(
        store.clone(),
        "cell-a",
        60_000,
        5_000,
    ));
    let scope = PlacementScope {
        tenant: "ten-1".into(),
        worker: "team:worker".into(),
        class_key: key.clone(),
        class_dir,
    };
    let lease = plc.acquire(&scope).unwrap();
    assert_eq!(lease.epoch.0, 1);

    let registry = TenantRegistry::new();
    registry
        .get_or_create("ten-1")
        .set_do_storage_view(Some(DoStorageView {
            tenant_dir,
            worker_classes: std::collections::BTreeMap::from([(
                "team:worker".to_string(),
                vec![key.clone()],
            )]),
        }));
    let app = router(AdminState {
        migrator: Arc::new(of_host::do_migration::Migrator {
            store: store.clone(),
            placement: plc.clone(),
            tmp_root: tmp.join("mig"),
            stage_timeout: Duration::from_secs(5),
            reserve_ms: 60_000,
            poll: Duration::from_millis(5),
            wal_replay_max_bytes: 1 << 30,
        }),
        registry,
        seen: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
    });
    let body = serde_json::json!({
        "tenantId": "ten-1",
        "workerId": "team:worker",
        "uniqueKey": key,
        "targetEpoch": 2,
        "reservedFor": "cell-dst",
        "resume": false,
    });
    let idem = format!("ten-1:team:worker:{key}:2");
    let resp = app
        .oneshot(
            Request::post("/v1/do/migrate")
                .header("content-type", "application/json")
                .header("x-of-do-migrate-key", idem)
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let code = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    assert_eq!(
        code,
        StatusCode::CONFLICT,
        "failed migrate response body: {}",
        String::from_utf8_lossy(&bytes)
    );
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["stage"], "snapshot");
    // The fence was rolled back before the 409 returned: source
    // holds epoch+1, no reservation remains.
    let rec = plc.record(&scope).unwrap().expect("placement record");
    assert_eq!(rec.epoch, 2);
    assert_eq!(rec.holder, "cell-a");
    assert!(rec.reserved_for.is_none());
    assert_eq!(plc.acquire(&scope).unwrap().epoch.0, 2);
    let _ = std::fs::remove_dir_all(&tmp);
}
