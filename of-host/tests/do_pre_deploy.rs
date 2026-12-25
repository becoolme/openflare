//! Issue #1307: pre-deploy DO snapshot pins, rapid-deploy reuse,
//! bounded/expiring pins, and the authenticated admin restore path.

use of_host::do_migration::{
    admin::{router, AdminState},
    Migrator,
};
use of_host::do_placement::{DoPlacement, PlacementEpoch, PlacementError, PlacementScope};
use of_host::do_placement_store::{
    pin_matches, ManifestDoPlacement, PreDeployPinPolicy, SnapKind, SnapRef,
};
use of_host::do_pre_deploy::{
    list_pre_deploy_snapshots, restore_pre_deploy_snapshot, run_pre_deploy_snapshots,
    PreDeployClassOutcome, PreDeployClassPlan,
};
use of_host::do_snapshot::{restore_snapshot, upload_snapshot, upload_snapshot_pre_deploy};
use of_host::supervisor::{DoSnapCtx, DoStorageView, TenantRegistry};
use of_objstore::{MemoryStore, ObjectStore};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const KEY: &str = "abababababababababababababababababababababababababababababababab";

fn wall_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn make_db(path: &Path, value: &str) {
    if let Some(p) = path.parent() {
        std::fs::create_dir_all(p).unwrap();
    }
    let c = rusqlite::Connection::open(path).unwrap();
    c.execute_batch(&format!(
        "PRAGMA journal_mode=WAL; CREATE TABLE IF NOT EXISTS t(v TEXT); DELETE FROM t; INSERT INTO t VALUES ('{value}');"
    ))
    .unwrap();
    c.close().unwrap();
}

fn read_value(path: &Path) -> String {
    let c = rusqlite::Connection::open(path).unwrap();
    c.query_row("SELECT v FROM t", [], |r| r.get(0)).unwrap()
}

struct Fx {
    dir: tempfile::TempDir,
    store: Arc<dyn ObjectStore>,
    clock: Arc<AtomicU64>,
    plc: Arc<ManifestDoPlacement>,
    scope: PlacementScope,
    db: PathBuf,
    tenant_dir: PathBuf,
}

impl Fx {
    fn new(tag: &str) -> Fx {
        let dir = tempfile::tempdir().unwrap();
        let key = KEY.to_string();
        let tenant_dir = dir.path().join("do-t");
        let class_dir = tenant_dir.join("w").join(&key);
        let db = class_dir.join("obj1.sqlite");
        make_db(&db, "original");
        let store: Arc<dyn ObjectStore> = Arc::new(MemoryStore::new());
        let clock = Arc::new(AtomicU64::new(wall_ms()));
        let clk = clock.clone();
        let plc = Arc::new(
            ManifestDoPlacement::new(store.clone(), "cell-test", 60_000, 5_000)
                .with_clock(Arc::new(move || clk.load(Ordering::SeqCst))),
        );
        let scope = PlacementScope {
            tenant: format!("ten-{tag}"),
            worker: "w".into(),
            class_key: key,
            class_dir,
        };
        Fx {
            dir,
            store,
            clock,
            plc,
            scope,
            db,
            tenant_dir,
        }
    }

    fn snap_ctx(&self, strict: bool, timeout_ms: u64, reuse_ms: u64) -> DoSnapCtx {
        DoSnapCtx {
            store: self.store.clone(),
            placement: self.plc.clone(),
            tmp_root: self.dir.path().join("snap-tmp"),
            interval_ms: 3_600_000,
            jitter_ms: 0,
            departing_max_ms: 60_000,
            xfer_quarantine_ms: 3_600_000,
            departing_retry_base_ms: 10,
            departing_retry_cap_ms: 100,
            pre_deploy_timeout_ms: timeout_ms,
            pre_deploy_strict: strict,
            pre_deploy_keep: 3,
            pre_deploy_retention_ms: 24 * 3600 * 1000,
            pre_deploy_reuse_ms: reuse_ms,
            pre_deploy_free_floor_bytes: 0,
            wal: None,
        }
    }
}

fn gauge_value(metric: &str, tenant: &str, class: &str) -> Option<f64> {
    let tenant = format!("tenant=\"{tenant}\"");
    let class = format!("class=\"{class}\"");
    of_host::metrics::registry()
        .render()
        .lines()
        .find_map(|line| {
            if line.starts_with(metric) && line.contains(&tenant) && line.contains(&class) {
                line.rsplit_once(' ')?.1.parse().ok()
            } else {
                None
            }
        })
}

async fn object_keys(store: &Arc<dyn ObjectStore>, prefix: &str) -> Vec<String> {
    let mut keys: Vec<String> = store
        .list(prefix)
        .await
        .unwrap()
        .entries
        .into_iter()
        .map(|e| e.key)
        .collect();
    keys.sort();
    keys
}

async fn predeploy_upload(
    fx: &Fx,
    epoch: PlacementEpoch,
    seq: u64,
    replaced: &str,
    version: &str,
    keep: usize,
    retention_ms: u64,
) -> SnapRef {
    upload_snapshot_pre_deploy(
        &fx.store,
        &fx.plc,
        &fx.scope,
        epoch,
        seq,
        &fx.dir.path().join("snap-tmp"),
        Instant::now() + Duration::from_secs(30),
        &AtomicBool::new(false),
        replaced,
        version,
        PreDeployPinPolicy { keep, retention_ms },
        None,
    )
    .unwrap()
}

#[tokio::test]
async fn pre_deploy_pin_is_kept_past_normal_snapshot_gc_and_restores_original_data() {
    let fx = Fx::new("restore-original");
    let lease = fx.plc.acquire(&fx.scope).unwrap();
    let original = predeploy_upload(
        &fx,
        lease.epoch,
        1_000,
        "version-v1",
        "version-v2",
        3,
        24 * 3600 * 1000,
    )
    .await;
    let rec = fx.plc.record(&fx.scope).unwrap().unwrap();
    assert_eq!(rec.pre_deploy_pins.len(), 1);
    assert_eq!(rec.pre_deploy_pins[0].replaced_version, "version-v1");
    assert_eq!(rec.pre_deploy_pins[0].version, "version-v2");
    assert!(pin_matches(
        &rec.pre_deploy_pins[0],
        &original.manifest_key,
        original.epoch,
        original.seq
    ));
    assert!(fx
        .store
        .get(&original.manifest_key)
        .await
        .unwrap()
        .is_some());

    fx.clock.store(wall_ms() + 5_000, Ordering::SeqCst);
    // A bad deploy destroys the rows and writes new ones.
    make_db(&fx.db, "destroyed-by-bad-deploy");
    let mut last = original.clone();
    // More periodic snapshots than the normal two-snapshot retention.
    for i in 1..=4u64 {
        last = upload_snapshot(
            &fx.store,
            &fx.plc,
            &fx.scope,
            lease.epoch,
            2_000 + i,
            &fx.dir.path().join("snap-tmp"),
            SnapKind::Periodic,
            None,
        )
        .unwrap();
    }
    assert_ne!(
        last.seq, original.seq,
        "new snapshots advanced the baseline"
    );
    assert!(
        fx.store
            .get(&original.manifest_key)
            .await
            .unwrap()
            .is_some(),
        "pinned pre-deploy snapshot survived normal GC"
    );
    let rec = fx.plc.record(&fx.scope).unwrap().unwrap();
    assert!(rec.pre_deploy_pins.iter().any(|p| pin_matches(
        p,
        &original.manifest_key,
        original.epoch,
        original.seq
    )));

    // Admin restore is an explicit operation under the placement fence.
    let mig = Migrator {
        store: fx.store.clone(),
        placement: fx.plc.clone(),
        tmp_root: fx.dir.path().join("mig-tmp"),
        stage_timeout: Duration::from_secs(10),
        reserve_ms: 60_000,
        poll: Duration::from_millis(5),
        wal_replay_max_bytes: 1 << 30,
    };
    let out = restore_pre_deploy_snapshot(
        &mig,
        &fx.scope,
        original.epoch,
        original.seq,
        "cell-test:restore",
        || false,
        || {},
    )
    .unwrap();
    assert_eq!(out.restored.manifest_key, original.manifest_key);
    assert_eq!(out.replaced_version, "version-v1");
    assert!(out.writes_lost_ms > 0);
    assert_eq!(
        read_value(&fx.db),
        "original",
        "restored class reads the original pre-deploy rows"
    );
    assert!(
        !fx.scope.class_dir.join("obj1.sqlite-wal").exists(),
        "restored state carries no replaced-data WAL sidecar"
    );
    let backups: Vec<PathBuf> = std::fs::read_dir(fx.scope.class_dir.parent().unwrap())
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(&format!("{KEY}.replaced-bak")))
        })
        .collect();
    assert!(
        !backups.is_empty(),
        "replaced files kept as backup generation"
    );
    let backup_db = backups
        .iter()
        .map(|b| b.join("obj1.sqlite"))
        .find(|p| p.exists())
        .expect("backup retains replaced database");
    assert_eq!(
        read_value(&backup_db),
        "destroyed-by-bad-deploy",
        "backup generation keeps the replaced data"
    );
    let rec = fx.plc.record(&fx.scope).unwrap().unwrap();
    assert_eq!(
        rec.snapshot.as_ref().unwrap().manifest_key,
        original.manifest_key
    );
    assert_eq!(
        rec.writer_epoch, 0,
        "old WAL chain detached from restored state"
    );
    assert!(
        !rec.holder.is_empty(),
        "fence released and next epoch re-acquired"
    );
    assert!(rec.epoch > lease.epoch.0);
}

#[tokio::test]
async fn pre_deploy_pins_are_bounded_expire_and_survive_restart_and_lease_change() {
    let fx = Fx::new("pins");
    let lease = fx.plc.acquire(&fx.scope).unwrap();
    let epoch = lease.epoch;
    let mut snaps = Vec::new();
    for seq in 1..=4u64 {
        snaps.push(predeploy_upload(&fx, epoch, 1_000 + seq, "old", "new", 3, 10_000).await);
        // Keep objects around to observe GC deletion.
        let manifest = snaps.last().unwrap().manifest_key.clone();
        if fx.store.get(&manifest).await.unwrap().is_none() {
            fx.store.put(&manifest, b"{}").await.unwrap();
        }
    }
    let rec = fx.plc.record(&fx.scope).unwrap().unwrap();
    assert_eq!(rec.pre_deploy_pins.len(), 3, "pin count bounded by keep=3");
    assert!(rec
        .pre_deploy_pins
        .iter()
        .any(|p| p.snapshot.seq == snaps[1].seq));
    assert!(rec
        .pre_deploy_pins
        .iter()
        .any(|p| p.snapshot.seq == snaps[3].seq));
    assert!(!rec
        .pre_deploy_pins
        .iter()
        .any(|p| p.snapshot.seq == snaps[0].seq));
    let retained_bytes = rec
        .pre_deploy_pins
        .iter()
        .map(|p| p.snapshot.bytes)
        .sum::<u64>();
    assert_eq!(
        gauge_value(
            "of_host_do_pre_deploy_pin_bytes",
            &fx.scope.tenant,
            &fx.scope.class_key
        ),
        Some(retained_bytes as f64),
        "post-commit GC publishes the retained pin bytes"
    );

    // Recreate the placement client (host restart) with a new clock and
    // then fence/acquire under a different holder/epoch: pins survive.
    let clk = fx.clock.clone();
    let restarted = Arc::new(
        ManifestDoPlacement::new(fx.store.clone(), "cell-test", 60_000, 5_000)
            .with_clock(Arc::new(move || clk.load(Ordering::SeqCst))),
    );
    let rec2 = restarted.record(&fx.scope).unwrap().unwrap();
    assert_eq!(rec2.pre_deploy_pins.len(), 3);
    restarted.fence(&fx.scope, epoch).unwrap();
    let clk2 = fx.clock.clone();
    let other = ManifestDoPlacement::new(fx.store.clone(), "cell-other", 60_000, 5_000)
        .with_clock(Arc::new(move || clk2.load(Ordering::SeqCst)));
    let lease2 = other.acquire(&fx.scope).unwrap();
    assert_eq!(lease2.epoch.0, epoch.0 + 1);
    let rec3 = other.record(&fx.scope).unwrap().unwrap();
    assert_eq!(rec3.pre_deploy_pins.len(), 3, "pins survive lease change");

    // Advance past retention: pins disappear from listings, and a later
    // commit's GC strips them from the record and deletes old objects.
    fx.clock.fetch_add(20_000, Ordering::SeqCst);
    assert!(list_pre_deploy_snapshots(&other, &fx.scope)
        .unwrap()
        .is_empty());
    // Advance again and commit under the current lease epoch: the old
    // pins are expired and stripped by the commit's GC. Existing
    // manifest objects for the expired pins were deleted with them.
    fx.clock.fetch_add(20_000, Ordering::SeqCst);
    let newer = upload_snapshot_pre_deploy(
        &fx.store,
        &other,
        &fx.scope,
        lease2.epoch,
        snaps[3].seq + 10,
        &fx.dir.path().join("snap-tmp"),
        Instant::now() + Duration::from_secs(30),
        &AtomicBool::new(false),
        "old2",
        "new2",
        PreDeployPinPolicy {
            keep: 3,
            retention_ms: 10_000,
        },
        None,
    )
    .unwrap();
    let rec4 = other.record(&fx.scope).unwrap().unwrap();
    assert!(
        rec4.pre_deploy_pins
            .iter()
            .all(|p| p.expires_at_ms > fx.clock.load(Ordering::SeqCst)),
        "expired pins were pruned from the record"
    );
    assert!(rec4
        .pre_deploy_pins
        .iter()
        .any(|p| p.snapshot.manifest_key == newer.manifest_key));
    assert_eq!(
        gauge_value(
            "of_host_do_snapshot_class_bytes",
            &fx.scope.tenant,
            &fx.scope.class_key
        ),
        Some(newer.bytes as f64),
        "a direct snapshot commit publishes the latest baseline bytes"
    );
    let retained_bytes = rec4
        .pre_deploy_pins
        .iter()
        .map(|p| p.snapshot.bytes)
        .sum::<u64>();
    assert_eq!(
        gauge_value(
            "of_host_do_pre_deploy_pin_bytes",
            &fx.scope.tenant,
            &fx.scope.class_key
        ),
        Some(retained_bytes as f64),
        "expiry pruning refreshes the pin-bytes gauge"
    );
    assert!(
        fx.store
            .get(&snaps[0].manifest_key)
            .await
            .unwrap()
            .is_none(),
        "expired pinned snapshot object was reclaimed by GC"
    );

    // Purging the class removes the placement record (and its pins) and
    // every snapshot object under the class prefix.
    let cleanup = of_host::do_snapshot::cleanup_class_objects(&fx.store, KEY, 100_000).unwrap();
    assert!(cleanup.complete);
    assert!(
        fx.plc.record(&fx.scope).unwrap().is_none(),
        "class purge removes the placement record with its pins"
    );
    assert!(list_pre_deploy_snapshots(&other, &fx.scope)
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn recent_verified_snapshot_is_reused_by_pinning_instead_of_copying() {
    let fx = Fx::new("reuse");
    let lease = fx.plc.acquire(&fx.scope).unwrap();
    let recent = upload_snapshot(
        &fx.store,
        &fx.plc,
        &fx.scope,
        lease.epoch,
        wall_ms(),
        &fx.dir.path().join("snap-tmp"),
        SnapKind::Periodic,
        None,
    )
    .unwrap();
    let before_keys = object_keys(&fx.store, &format!("do/{KEY}/")).await;
    let ctx = fx.snap_ctx(false, 60_000, 60_000);
    let plan = PreDeployClassPlan {
        scope: fx.scope.clone(),
        epoch: lease.epoch,
        replaced_version: "v-old".into(),
        version: "v-new".into(),
    };
    let results = run_pre_deploy_snapshots(
        &ctx,
        &[plan],
        Instant::now() + Duration::from_secs(30),
        &AtomicBool::new(false),
    );
    assert_eq!(results.len(), 1);
    match &results[0].outcome {
        PreDeployClassOutcome::Reused { snap } => {
            assert_eq!(snap.manifest_key, recent.manifest_key)
        }
        other => panic!("expected reuse, got {other:?}"),
    }
    let rec = fx.plc.record(&fx.scope).unwrap().unwrap();
    assert_eq!(
        rec.snapshot.as_ref().unwrap().manifest_key,
        recent.manifest_key,
        "reuse does not commit a new snapshot"
    );
    assert_eq!(rec.pre_deploy_pins.len(), 1);
    assert_eq!(
        rec.pre_deploy_pins[0].snapshot.manifest_key,
        recent.manifest_key
    );
    let after_keys = object_keys(&fx.store, &format!("do/{KEY}/")).await;
    assert_eq!(
        before_keys, after_keys,
        "rapid reuse must not write any new snapshot object"
    );
    // The restored reuse pin is a real snapshot and restores.
    let mut target = fx.scope.clone();
    target.class_dir = fx.dir.path().join("restored-reuse");
    assert!(restore_snapshot(&fx.store, &recent, &target, false, None).unwrap());
}

#[tokio::test]
async fn unchanged_class_reuses_pin_beyond_reuse_window_without_copying() {
    let fx = Fx::new("unchanged-reuse");
    let lease = fx.plc.acquire(&fx.scope).unwrap();
    let first = predeploy_upload(
        &fx,
        lease.epoch,
        1_000,
        "version-v1",
        "version-v2",
        3,
        24 * 3600 * 1000,
    )
    .await;
    let before_keys = object_keys(&fx.store, &format!("do/{KEY}/")).await;
    fx.clock.fetch_add(120_000, Ordering::SeqCst);
    let mut reuse_ctx = fx.snap_ctx(false, 60_000, 60_000);
    // Reuse is deliberately attempted before the floor: it needs no local
    // full copy, so even a volume below the floor must not multiply pins.
    reuse_ctx.pre_deploy_free_floor_bytes = u64::MAX;
    let plan = PreDeployClassPlan {
        scope: fx.scope.clone(),
        epoch: lease.epoch,
        replaced_version: "version-v2".into(),
        version: "version-v3".into(),
    };
    let results = run_pre_deploy_snapshots(
        &reuse_ctx,
        &[plan.clone()],
        Instant::now() + Duration::from_secs(30),
        &AtomicBool::new(false),
    );
    match &results[0].outcome {
        PreDeployClassOutcome::Reused { snap } => {
            assert_eq!(snap.manifest_key, first.manifest_key);
        }
        other => panic!("unchanged class must reuse its pin: {other:?}"),
    }
    let rec = fx.plc.record(&fx.scope).unwrap().unwrap();
    assert_eq!(
        rec.pre_deploy_pins.len(),
        1,
        "reuse refreshes the pin in place"
    );
    assert_eq!(
        gauge_value(
            "of_host_do_pre_deploy_pin_bytes",
            &fx.scope.tenant,
            &fx.scope.class_key
        ),
        Some(first.bytes as f64),
        "the retained-pin bytes gauge is published for this class"
    );
    let after_keys = object_keys(&fx.store, &format!("do/{KEY}/")).await;
    assert_eq!(
        before_keys, after_keys,
        "unchanged reuse must not write any new snapshot object"
    );

    // A second unchanged deploy reuses the refreshed pin in place as well:
    // back-to-back deploys still converge on the one original copy.
    fx.clock.fetch_add(120_000, Ordering::SeqCst);
    let second_plan = PreDeployClassPlan {
        scope: fx.scope.clone(),
        epoch: lease.epoch,
        replaced_version: "version-v3".into(),
        version: "version-v4".into(),
    };
    let results = run_pre_deploy_snapshots(
        &reuse_ctx,
        &[second_plan],
        Instant::now() + Duration::from_secs(30),
        &AtomicBool::new(false),
    );
    match &results[0].outcome {
        PreDeployClassOutcome::Reused { snap } => {
            assert_eq!(snap.manifest_key, first.manifest_key);
        }
        other => panic!("repeated unchanged deploy must reuse its pin: {other:?}"),
    }
    let rec = fx.plc.record(&fx.scope).unwrap().unwrap();
    assert_eq!(
        rec.pre_deploy_pins.len(),
        1,
        "repeated reuse still refreshes the one pin in place"
    );
    assert_eq!(
        object_keys(&fx.store, &format!("do/{KEY}/")).await,
        before_keys,
        "repeated unchanged reuse must not write any new snapshot object"
    );

    // A real write invalidates the physical source fingerprint, so the next
    // deploy falls back to a fresh full snapshot rather than over-reusing.
    make_db(&fx.db, "changed-after-first-pin");
    fx.clock.fetch_add(120_000, Ordering::SeqCst);
    let mut fresh_ctx = fx.snap_ctx(false, 60_000, 60_000);
    // A positive but satisfied floor still permits the needed fresh copy.
    fresh_ctx.pre_deploy_free_floor_bytes = 1;
    let results = run_pre_deploy_snapshots(
        &fresh_ctx,
        &[plan],
        Instant::now() + Duration::from_secs(30),
        &AtomicBool::new(false),
    );
    let fresh_bytes = match &results[0].outcome {
        PreDeployClassOutcome::Committed { snap } => {
            assert_ne!(snap.manifest_key, first.manifest_key);
            snap.bytes
        }
        other => panic!("changed class must take a fresh snapshot: {other:?}"),
    };
    assert_eq!(
        gauge_value(
            "of_host_do_snapshot_class_bytes",
            &fx.scope.tenant,
            &fx.scope.class_key
        ),
        Some(fresh_bytes as f64),
        "a fresh pre-deploy commit updates the per-class baseline bytes gauge"
    );
    assert_eq!(
        gauge_value(
            "of_host_do_pre_deploy_pin_bytes",
            &fx.scope.tenant,
            &fx.scope.class_key
        ),
        Some((first.bytes + fresh_bytes) as f64),
        "the pin bytes gauge counts every retained pin"
    );
}

#[test]
fn stale_predeploy_pin_cas_is_refused_after_lease_moves() {
    let fx = Fx::new("stale-pin-cas");
    let lease = fx.plc.acquire(&fx.scope).unwrap();
    let snap = upload_snapshot(
        &fx.store,
        &fx.plc,
        &fx.scope,
        lease.epoch,
        9_999,
        &fx.dir.path().join("snap-tmp"),
        SnapKind::Periodic,
        None,
    )
    .unwrap();
    fx.clock.fetch_add(70_000, Ordering::SeqCst);
    let clk2 = fx.clock.clone();
    let other = ManifestDoPlacement::new(fx.store.clone(), "cell-other", 60_000, 5_000)
        .with_clock(Arc::new(move || clk2.load(Ordering::SeqCst)));
    let lease2 = other.acquire(&fx.scope).unwrap();
    assert!(lease2.epoch > lease.epoch);
    let err = fx
        .plc
        .pin_committed_pre_deploy_snapshot(
            &fx.scope,
            lease.epoch,
            &snap,
            "v-old",
            "v-new",
            PreDeployPinPolicy {
                keep: 3,
                retention_ms: 60_000,
            },
        )
        .unwrap_err();
    assert!(matches!(
        err,
        PlacementError::Fenced { current, .. } if current == lease2.epoch.0
    ));
    assert!(
        other
            .record(&fx.scope)
            .unwrap()
            .unwrap()
            .pre_deploy_pins
            .is_empty(),
        "a stale deploy must not pin onto the successor's record"
    );
}

#[tokio::test]
async fn low_free_space_skips_new_predeploy_pin_without_copying() {
    let fx = Fx::new("low-disk");
    let lease = fx.plc.acquire(&fx.scope).unwrap();
    let mut ctx = fx.snap_ctx(false, 60_000, 60_000);
    ctx.pre_deploy_free_floor_bytes = u64::MAX;
    let plan = PreDeployClassPlan {
        scope: fx.scope.clone(),
        epoch: lease.epoch,
        replaced_version: "v-old".into(),
        version: "v-new".into(),
    };
    let results = run_pre_deploy_snapshots(
        &ctx,
        &[plan],
        Instant::now() + Duration::from_secs(30),
        &AtomicBool::new(false),
    );
    match &results[0].outcome {
        PreDeployClassOutcome::SkippedLowDisk {
            free_bytes,
            floor_bytes,
        } => {
            assert_eq!(*floor_bytes, u64::MAX);
            assert!(free_bytes.is_some(), "unix test volume must be measurable");
        }
        other => panic!("expected a low-disk skip, got {other:?}"),
    }
    assert!(
        results[0].is_failure(),
        "strict mode treats the skip as failed"
    );
    let rec = fx.plc.record(&fx.scope).unwrap().unwrap();
    assert!(rec.snapshot.is_none(), "the skipped copy must not commit");
    assert!(rec.pre_deploy_pins.is_empty());
}

#[tokio::test]
async fn failed_predeploy_midstage_leaves_no_staging_entry() {
    let fx = Fx::new("predeploy-midstage-fail");
    let lease = fx.plc.acquire(&fx.scope).unwrap();
    let tmp_root = fx.dir.path().join("predeploy-stage");
    std::fs::create_dir_all(&tmp_root).unwrap();
    // A file named like a database that SQLite cannot open fails during the
    // local backup itself, after the staging directory has been created.
    std::fs::write(&fx.db, b"not a sqlite database").unwrap();
    let result = upload_snapshot_pre_deploy(
        &fx.store,
        &fx.plc,
        &fx.scope,
        lease.epoch,
        7_777,
        &tmp_root,
        Instant::now() + Duration::from_secs(30),
        &AtomicBool::new(false),
        "v-old",
        "v-new",
        PreDeployPinPolicy {
            keep: 3,
            retention_ms: 60_000,
        },
        None,
    );
    assert!(result.is_err(), "mid-stage backup failure must surface");
    let left: Vec<_> = std::fs::read_dir(&tmp_root).unwrap().collect();
    assert!(
        left.is_empty(),
        "failed pre-deploy upload leaked staging: {left:?}"
    );
}

#[test]
fn panicking_snapshot_attempt_still_removes_staging() {
    let fx = Fx::new("predeploy-panic-cleanup");
    let lease = fx.plc.acquire(&fx.scope).unwrap();
    let tmp_root = fx.dir.path().join("panic-stage");
    std::fs::create_dir_all(&tmp_root).unwrap();
    let panic_hook = || panic!("forced panic after the image was staged");
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = upload_snapshot(
            &fx.store,
            &fx.plc,
            &fx.scope,
            lease.epoch,
            8_888,
            &tmp_root,
            SnapKind::Periodic,
            Some(&panic_hook),
        );
    }));
    assert!(caught.is_err(), "the injected hook must panic");
    let left: Vec<_> = std::fs::read_dir(&tmp_root).unwrap().collect();
    assert!(
        left.is_empty(),
        "panic during snapshot upload leaked staging: {left:?}"
    );
}

#[tokio::test]
async fn admin_routes_list_require_confirmation_and_restore_chosen_pin() {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    let fx = Fx::new("admin-route");
    let lease = fx.plc.acquire(&fx.scope).unwrap();
    let snap = predeploy_upload(&fx, lease.epoch, 42, "v1", "v2", 3, 24 * 3600 * 1000).await;
    make_db(&fx.db, "changed-after-snapshot");
    let registry = TenantRegistry::new();
    let tenant = fx.scope.tenant.clone();
    let rt = registry.get_or_create(&tenant);
    rt.set_do_storage_view(Some(DoStorageView {
        tenant_dir: fx.tenant_dir.clone(),
        worker_classes: BTreeMap::from([("w".to_string(), vec![KEY.to_string()])]),
    }));
    let state = AdminState {
        migrator: Arc::new(Migrator {
            store: fx.store.clone(),
            placement: fx.plc.clone(),
            tmp_root: fx.dir.path().join("mig-tmp"),
            stage_timeout: Duration::from_secs(5),
            reserve_ms: 60_000,
            poll: Duration::from_millis(5),
            wal_replay_max_bytes: 1 << 30,
        }),
        registry,
        seen: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
    };
    let app = router(state);
    let list_req = || {
        Request::post("/v1/do/pre-deploy-snapshots")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({"tenantId":tenant.clone(),"workerId":"w","uniqueKey":KEY})
                    .to_string(),
            ))
            .unwrap()
    };
    let resp = app.clone().oneshot(list_req()).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let snaps = json["snapshots"].as_array().unwrap();
    assert_eq!(snaps.len(), 1);
    assert_eq!(snaps[0]["epoch"], snap.epoch);
    assert_eq!(snaps[0]["seq"], snap.seq);
    assert_eq!(snaps[0]["replacedVersion"], "v1");
    assert_eq!(snaps[0]["version"], "v2");
    assert!(snaps[0]["writesLostMs"].as_u64().is_some());

    let restore_body = |confirm: bool| {
        Body::from(
            serde_json::json!({
                "tenantId":tenant.clone(),"workerId":"w","uniqueKey":KEY,
                "epoch": snap.epoch, "seq": snap.seq, "confirm": confirm,
            })
            .to_string(),
        )
    };
    let resp = app
        .clone()
        .oneshot(
            Request::post("/v1/do/pre-deploy-restore")
                .header("content-type", "application/json")
                .body(restore_body(false))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["confirmationRequired"], true);
    assert!(json["writesLostMs"].as_u64().is_some());
    assert_eq!(read_value(&fx.db), "changed-after-snapshot");

    let resp = app
        .oneshot(
            Request::post("/v1/do/pre-deploy-restore")
                .header("content-type", "application/json")
                .body(restore_body(true))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    assert_eq!(
        status,
        StatusCode::OK,
        "restore response: {}",
        String::from_utf8_lossy(&bytes)
    );
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["ok"], true);
    assert_eq!(json["backupKept"], true);
    assert_eq!(read_value(&fx.db), "original");
}

#[tokio::test]
async fn recent_snapshot_with_missing_manifest_is_not_reused() {
    let fx = Fx::new("reuse-missing");
    let lease = fx.plc.acquire(&fx.scope).unwrap();
    let recent = upload_snapshot(
        &fx.store,
        &fx.plc,
        &fx.scope,
        lease.epoch,
        wall_ms(),
        &fx.dir.path().join("snap-tmp"),
        SnapKind::Periodic,
        None,
    )
    .unwrap();
    fx.store.delete(&recent.manifest_key).await.unwrap();
    let ctx = fx.snap_ctx(false, 60_000, 60_000);
    let plan = PreDeployClassPlan {
        scope: fx.scope.clone(),
        epoch: lease.epoch,
        replaced_version: "v-old".into(),
        version: "v-new".into(),
    };
    let results = run_pre_deploy_snapshots(
        &ctx,
        &[plan],
        Instant::now() + Duration::from_secs(30),
        &AtomicBool::new(false),
    );
    match &results[0].outcome {
        PreDeployClassOutcome::Committed { snap } => {
            assert!(snap.seq > recent.seq, "a fresh snapshot was copied");
        }
        other => panic!("missing manifest must not be reused: {other:?}"),
    }
    assert!(fx
        .store
        .get(
            &fx.plc.record(&fx.scope).unwrap().unwrap().pre_deploy_pins[0]
                .snapshot
                .manifest_key
        )
        .await
        .unwrap()
        .is_some());
}

#[tokio::test]
async fn restore_precondition_refuses_reservation_for_another_operation() {
    let fx = Fx::new("restore-reserved");
    let lease = fx.plc.acquire(&fx.scope).unwrap();
    let _snap = predeploy_upload(&fx, lease.epoch, 77, "v-old", "v-new", 3, 60_000).await;
    fx.plc
        .fence_for_migration(&fx.scope, lease.epoch, "other-op", 60_000)
        .unwrap();
    let mig = Migrator {
        store: fx.store.clone(),
        placement: fx.plc.clone(),
        tmp_root: fx.dir.path().join("mig-tmp"),
        stage_timeout: Duration::from_secs(5),
        reserve_ms: 60_000,
        poll: Duration::from_millis(5),
        wal_replay_max_bytes: 1 << 30,
    };
    let err = restore_pre_deploy_snapshot(
        &mig,
        &fx.scope,
        lease.epoch.0,
        77,
        "cell-test:restore",
        || false,
        || {},
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("reserved for another operation"),
        "unexpected error: {err}"
    );
    // The other reservation is untouched.
    let rec = fx.plc.record(&fx.scope).unwrap().unwrap();
    assert_eq!(rec.reserved_for.as_deref(), Some("other-op"));
    assert_eq!(read_value(&fx.db), "original");
}

/// Measurement acceptance for issue #1307. Ignored by default because it
/// creates and copies a database of about 1 GB. Run with:
/// `cargo test -p of-host --test do_pre_deploy measure_pre_deploy_snapshot_one_gb -- --ignored --nocapture`
#[tokio::test]
#[ignore = "benchmark: creates a ~1 GiB class database"]
async fn measure_pre_deploy_snapshot_one_gb() {
    let dir = tempfile::tempdir().unwrap();
    let tenant_dir = dir.path().join("do-t");
    let class_dir = tenant_dir.join("w").join(KEY);
    std::fs::create_dir_all(&class_dir).unwrap();
    let db = class_dir.join("obj.sqlite");
    {
        let c = rusqlite::Connection::open(&db).unwrap();
        c.execute_batch("CREATE TABLE t(a BLOB); INSERT INTO t VALUES (zeroblob(900000000));")
            .unwrap();
        c.close().unwrap();
    }
    let store: Arc<dyn ObjectStore> =
        Arc::new(of_objstore::FsStore::new(dir.path().join("objects")).unwrap());
    let plc = Arc::new(ManifestDoPlacement::new(
        store.clone(),
        "cell-test",
        600_000,
        30_000,
    ));
    let scope = PlacementScope {
        tenant: "ten".into(),
        worker: "w".into(),
        class_key: KEY.into(),
        class_dir,
    };
    let lease = plc.acquire(&scope).unwrap();
    let src_bytes = std::fs::metadata(&db).unwrap().len();
    let started = Instant::now();
    let snap = upload_snapshot_pre_deploy(
        &store,
        &plc,
        &scope,
        lease.epoch,
        wall_ms(),
        &dir.path().join("snap-tmp"),
        Instant::now() + Duration::from_secs(600),
        &AtomicBool::new(false),
        "v-old",
        "v-new",
        PreDeployPinPolicy {
            keep: 3,
            retention_ms: 24 * 3600 * 1000,
        },
        None,
    )
    .unwrap();
    println!(
        "pre-deploy snapshot: class_bytes={src_bytes} snapshot_bytes={} elapsed_ms={}",
        snap.bytes,
        started.elapsed().as_millis()
    );
    assert!(snap.bytes >= 900_000_000);
}
