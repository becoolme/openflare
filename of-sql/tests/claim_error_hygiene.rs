//! Persistence failures during open/drop must return fixed client messages,
//! never internal object-store keys or error text.

use of_objstore::{MemoryStore, ObjectStore, StoreError};
use of_sql::clock::{Clock, TestClock};
use of_sql::engine::{EngineError, EngineRegistry, PersisterPair};
use of_sql::paths::queue_root_for;
use of_sql::paths::ResourceKind::{self, D1};
use of_sql::persist::{PersistConfig, Persister};
use of_sql::seg;
use std::path::{Path, PathBuf};
use std::sync::Arc;

const DB: &str = "abcdefghijklmnopqrstuvwxyz";

fn persister(
    store: Arc<dyn ObjectStore>,
    holder: &str,
    clock: Arc<dyn Clock>,
    db_root: PathBuf,
) -> Arc<Persister> {
    Arc::new(
        Persister::new(
            store,
            PersistConfig {
                lease_ms: 10_000,
                clock_skew_margin_ms: 500,
                holder: holder.into(),
                checkpoint_every_commits: 0,
                retention_ms: 60_000,
                snapshot_max_bytes: 1 << 30,
            },
            clock,
            db_root,
            D1,
        )
        .with_max_segment_bytes(seg::SEG_MAX_BYTES),
    )
}

fn pair(root: &Path, d1: Arc<Persister>) -> PersisterPair {
    PersisterPair {
        d1: d1.clone(),
        queue: Arc::new(Persister::new(
            d1.store().clone(),
            d1.config().clone(),
            d1.clock().clone(),
            queue_root_for(root),
            ResourceKind::Queue,
        )),
        k2: Arc::new(Persister::new(
            d1.store().clone(),
            d1.config().clone(),
            d1.clock().clone(),
            of_sql::paths::k2_root_for(root),
            ResourceKind::K2,
        )),
    }
}

fn registry(root: PathBuf, p: Arc<Persister>) -> EngineRegistry {
    EngineRegistry::new(root.clone()).with_persisters(pair(&root, p))
}

#[test]
fn non_unavailable_claim_error_hides_store_detail_from_the_client() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(0));
    let pa = persister(store.clone(), "A", clock.clone(), tmp.path().join("a"));
    let reg_a = registry(tmp.path().join("a"), pa);
    let internal = "tenant-bucket/db-manifest/internal-key-xyz";
    store.inject_get_failures(vec![StoreError::Corrupt(internal.into())]);
    let err = reg_a.get(D1, DB).err().unwrap();
    assert!(matches!(err, EngineError::Message(_)), "{err:?}");
    let wire = err.wire_message();
    assert_eq!(wire, "database claim failed");
    assert!(!wire.contains("internal-key-xyz"), "{wire}");
    assert!(!wire.contains("tenant-bucket"), "{wire}");
}

#[test]
fn non_unavailable_tombstone_error_hides_store_detail_from_the_client() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(MemoryStore::new());
    let clock = Arc::new(TestClock::new(0));
    let pa = persister(store.clone(), "A", clock.clone(), tmp.path().join("a"));
    let reg_a = registry(tmp.path().join("a"), pa);
    let internal = "tenant-bucket/db-manifest/internal-key-xyz";
    store.inject_get_failures(vec![StoreError::Corrupt(internal.into())]);
    let err = reg_a.drop_db(D1, DB).unwrap_err();
    assert!(matches!(err, EngineError::Message(_)), "{err:?}");
    let wire = err.wire_message();
    assert_eq!(wire, "manifest tombstone failed");
    assert!(!wire.contains("internal-key-xyz"), "{wire}");
    assert!(!wire.contains("tenant-bucket"), "{wire}");
}
