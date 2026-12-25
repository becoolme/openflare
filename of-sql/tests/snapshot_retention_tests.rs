//! Issue #1392: timer-driven snapshot retention for idle databases, the
//! per-database retained-baseline byte budget, and retained snapshot metrics.

use of_objstore::{MemoryStore, ObjectStore};
use of_sql::clock::{Clock, TestClock};
use of_sql::engine::{EngineRegistry, PersisterPair, ResultsFormat, SqlStmt, TxnCtx};
use of_sql::paths::queue_root_for;
use of_sql::paths::ResourceKind::{self, D1};
use of_sql::persist::{EpochSpan, Manifest, PersistConfig, Persister, SnapshotMeta, SnapshotRef};
use of_sql::seg;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

const DB_IDLE: &str = "abcdefghijklmnopqrstuvwxyz";
const DB_BUDGET: &str = "bbcdefghijklmnopqrstuvwxyz";

fn stmt(sql: &str) -> SqlStmt {
    SqlStmt {
        sql: sql.into(),
        params: None,
    }
}

fn ctx() -> TxnCtx {
    TxnCtx {
        epoch: 1,
        deadline: Instant::now() + Duration::from_secs(30),
        dedup: None,
        query_source: of_sql::qstats::QuerySource::Worker,
    }
}

fn write(e: &of_sql::engine::RusqliteEngine, sql: &str) {
    e.query_batch_sync(&[stmt(sql)], &ctx(), ResultsFormat::ArrayOfObjects)
        .unwrap();
}

fn config(checkpoint_every_commits: u64) -> PersistConfig {
    PersistConfig {
        lease_ms: 10_000,
        clock_skew_margin_ms: 500,
        holder: "writer".into(),
        checkpoint_every_commits,
        retention_ms: 60_000,
        snapshot_max_bytes: 1 << 30,
    }
}

fn registry(root: PathBuf, p: Arc<Persister>) -> EngineRegistry {
    let queue = Arc::new(Persister::new(
        p.store().clone(),
        p.config().clone(),
        p.clock().clone(),
        queue_root_for(&root),
        ResourceKind::Queue,
    ));
    let k2 = Arc::new(Persister::new(
        p.store().clone(),
        p.config().clone(),
        p.clock().clone(),
        of_sql::paths::k2_root_for(&root),
        ResourceKind::K2,
    ));
    EngineRegistry::new(root).with_persisters(PersisterPair { d1: p, queue, k2 })
}

fn snapshot_keys(store: &MemoryStore, db: &str) -> Vec<String> {
    of_objstore::block_on_store(store.list(&format!("db/{db}/")))
        .unwrap()
        .entries
        .into_iter()
        .filter(|e| e.key.ends_with(".snap"))
        .map(|e| e.key)
        .collect()
}

/// A burst of checkpoints followed by an idle period must converge to the
/// documented keep set on the timer alone once the Time Travel window expires.
#[test]
fn idle_database_expires_time_travel_snapshots_on_timer_round() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let root = tmp.path().join("writer");
    let p = Arc::new(
        Persister::new(
            store.clone() as Arc<dyn ObjectStore>,
            config(1),
            clock.clone(),
            root.clone(),
            D1,
        )
        .with_time_travel_retention(1_000)
        .with_retained_snapshot_max_bytes(1 << 30),
    );
    let reg = registry(root, p.clone());
    let e = reg.get(D1, DB_IDLE).unwrap();
    write(&e, "CREATE TABLE t(v INTEGER)");
    for i in 1..=5 {
        clock.advance(100);
        write(&e, &format!("INSERT INTO t VALUES ({i})"));
    }
    assert_eq!(snapshot_keys(&store, DB_IDLE).len(), 7);

    // First timer round drains the post-checkpoint queue while every snapshot
    // is still inside the Time Travel window.
    let first = reg.gc_orphans_round();
    assert_eq!(first.databases, 1);
    assert_eq!(snapshot_keys(&store, DB_IDLE).len(), 7);

    // No further commit happens. Advancing past the window leaves the queue
    // empty; the timer still discovers the idle database and expires snapshots.
    clock.advance(5_000);
    let second = reg.gc_orphans_round();
    assert_eq!(second.databases, 1);
    assert!(second.deleted > 0);
    let mut kept = snapshot_keys(&store, DB_IDLE);
    kept.sort();
    let expect_old = seg::snap_key(D1, DB_IDLE, 1, 5);
    let expect_head = seg::snap_key(D1, DB_IDLE, 1, 6);
    assert_eq!(kept, vec![expect_old, expect_head]);

    // Retained snapshot gauges report the post-GC keep set.
    let page = of_objstore::block_on_store(store.list(&format!("db/{DB_IDLE}/"))).unwrap();
    let retained_bytes: u64 = page
        .entries
        .iter()
        .filter(|e| e.key.ends_with(".snap"))
        .map(|e| e.size)
        .sum();
    let text = of_sql::metrics::registry().render();
    assert!(
        text.contains(&format!(
            "of_sql_retained_snapshots{{database_id=\"{DB_IDLE}\",kind=\"db\"}} 2"
        )),
        "{text}"
    );
    assert!(
        text.contains(&format!(
            "of_sql_retained_snapshot_bytes{{database_id=\"{DB_IDLE}\",kind=\"db\"}} {retained_bytes}"
        )),
        "{text}"
    );
}

fn put_snapshot_with_meta(
    store: &MemoryStore,
    db: &str,
    lsn: u64,
    size: usize,
    committed_at_ms: u64,
) {
    let key = seg::snap_key(D1, db, 1, lsn);
    let body = vec![b'x'; size];
    of_objstore::block_on_store(store.put(&key, &body)).unwrap();
    let meta = SnapshotMeta {
        v: 1,
        database_id: db.into(),
        epoch: 1,
        lsn,
        sha256: "aa".repeat(32),
        size: size as u64,
        committed_at_ms,
    };
    of_objstore::block_on_store(store.put(
        &seg::snap_meta_key(D1, db, 1, lsn),
        &serde_json::to_vec(&meta).unwrap(),
    ))
    .unwrap();
}

fn put_manifest(store: &MemoryStore, db: &str, head_lsn: u64, snapshot_lsn: u64, snap_size: u64) {
    let manifest = Manifest {
        v: 1,
        epoch: 1,
        lsn: head_lsn,
        holder: "writer".into(),
        expires_at_ms: u64::MAX,
        tombstone: false,
        snapshot: Some(SnapshotRef {
            key: seg::snap_key(D1, db, 1, snapshot_lsn),
            lsn: snapshot_lsn,
            sha256: "aa".repeat(32),
            size: snap_size,
            committed_at_ms: 1_000_000,
        }),
        chain: vec![EpochSpan {
            epoch: 1,
            first_lsn: 1,
        }],
        promotion: None,
    };
    of_objstore::block_on_store(store.put(
        &seg::manifest_key(D1, db),
        &serde_json::to_vec(&manifest).unwrap(),
    ))
    .unwrap();
}

fn has(store: &MemoryStore, key: &str) -> bool {
    store.keys().iter().any(|k| k == key)
}

/// Within the Time Travel window, the retained-baseline byte budget drops the
/// oldest eligible baselines first while keeping the anchor and manifest head.
#[test]
fn byte_budget_bounds_time_travel_baselines() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let p = Persister::new(
        store.clone(),
        config(0),
        clock.clone(),
        tmp.path().join("writer"),
        D1,
    )
    .with_time_travel_retention(10_000)
    .with_retained_snapshot_max_bytes(3_000);
    for lsn in 1..=6 {
        put_snapshot_with_meta(&store, DB_BUDGET, lsn, 1_000, clock.now_ms());
    }
    put_manifest(&store, DB_BUDGET, 6, 6, 1_000);

    let rep = p.gc_orphans(
        DB_BUDGET,
        6,
        &[EpochSpan {
            epoch: 1,
            first_lsn: 1,
        }],
        6,
    );
    assert_eq!(
        rep.deleted, 6,
        "three snapshots and three metadata sidecars"
    );
    for lsn in [1u64, 5, 6] {
        assert!(
            has(&store, &seg::snap_key(D1, DB_BUDGET, 1, lsn)),
            "snapshot {lsn} should be retained"
        );
        assert!(
            has(&store, &seg::snap_meta_key(D1, DB_BUDGET, 1, lsn)),
            "metadata {lsn} should be retained"
        );
    }
    for lsn in [2u64, 3, 4] {
        assert!(
            !has(&store, &seg::snap_key(D1, DB_BUDGET, 1, lsn)),
            "oldest eligible snapshot {lsn} should be dropped"
        );
        assert!(
            !has(&store, &seg::snap_meta_key(D1, DB_BUDGET, 1, lsn)),
            "dropped snapshot metadata {lsn} should be removed"
        );
    }
    let text = of_sql::metrics::registry().render();
    assert!(
        text.contains(&format!(
            "of_sql_retained_snapshots{{database_id=\"{DB_BUDGET}\",kind=\"db\"}} 3"
        )),
        "{text}"
    );
    assert!(
        text.contains(&format!(
            "of_sql_retained_snapshot_bytes{{database_id=\"{DB_BUDGET}\",kind=\"db\"}} 3000"
        )),
        "{text}"
    );
    assert!(
        text.contains(&format!(
            "of_sql_snapshot_budget_drops_total{{database_id=\"{DB_BUDGET}\",kind=\"db\"}} 3"
        )),
        "{text}"
    );
}

/// The byte budget also bounds the legacy two-snapshot retention policy.
#[test]
fn byte_budget_bounds_legacy_retained_baselines() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(1_000_000));
    let db = "cbcdefghijklmnopqrstuvwxyz";
    let p = Persister::new(
        store.clone(),
        config(0),
        clock,
        tmp.path().join("writer"),
        D1,
    )
    .with_retained_snapshot_max_bytes(1_000);
    for lsn in 1..=3u64 {
        of_objstore::block_on_store(store.put(&seg::snap_key(D1, db, 1, lsn), &vec![b'x'; 1_000]))
            .unwrap();
    }
    put_manifest(&store, db, 3, 3, 1_000);

    let rep = p.gc_orphans(
        db,
        3,
        &[EpochSpan {
            epoch: 1,
            first_lsn: 1,
        }],
        3,
    );
    assert_eq!(
        rep.deleted, 2,
        "legacy orphans plus the older budgeted baseline"
    );
    assert!(has(&store, &seg::snap_key(D1, db, 1, 3)));
    assert!(!has(&store, &seg::snap_key(D1, db, 1, 2)));
    assert!(!has(&store, &seg::snap_key(D1, db, 1, 1)));
}

/// The new service config key defaults to the documented budget and accepts an override.
#[test]
fn persistence_config_exposes_retained_snapshot_budget() {
    let default_cfg: of_sql::service::PersistenceConfig =
        serde_json::from_str(r#"{"backend":"none","allowDevBackend":true}"#).unwrap();
    assert_eq!(
        default_cfg.retained_snapshot_max_bytes,
        of_sql::persist::DEFAULT_RETAINED_SNAPSHOT_MAX_BYTES
    );
    let override_cfg: of_sql::service::PersistenceConfig = serde_json::from_str(
        r#"{"backend":"none","allowDevBackend":true,"retainedSnapshotMaxBytes":123456}"#,
    )
    .unwrap();
    assert_eq!(override_cfg.retained_snapshot_max_bytes, 123_456);
}
