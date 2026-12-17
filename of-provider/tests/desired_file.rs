//! `FileDesiredStore` and the periodic reload task: verification gates,
//! monotonicity, keep-last-good on reload failure, and shutdown exit.

mod support;

use chrono::Duration;
use of_provider::desired::DesiredStore;
use of_provider::desired_file::{spawn_reload_task, FileDesiredStore};
use support::*;

fn write_snapshot(
    path: &std::path::Path,
    fixture: &Fixture,
    payload: &snapshot_protocol::compute_desired::ComputeDesired,
    revision: u64,
) {
    std::fs::write(path, sign_desired(fixture, payload, revision)).unwrap();
}

fn file_store(path: &std::path::Path, fixture: &Fixture) -> FileDesiredStore {
    FileDesiredStore::new(path, CELL, fixture.trusted.clone(), 1)
}

#[test]
fn load_verify_monotonic_and_expiry() {
    let dir = TestDir::new();
    let path = dir.path().join("desired.bin");
    let fixture = fixture();
    let payload = desired(
        5,
        vec![tenant(
            TENANT,
            vec![worker(WORKER, VERSION, DIGEST, vec![])],
        )],
    );
    write_snapshot(&path, &fixture, &payload, 5);

    let store = file_store(&path, &fixture);
    assert_eq!(store.reload(test_now()).unwrap(), 5);
    assert!(store.tenant_view(TENANT, test_now()).is_ok());
    // Identical bytes re-verify idempotently (periodic reload relies on it).
    assert_eq!(store.reload(test_now()).unwrap(), 5);
    // Same revision but different signed content -> revision conflict.
    let changed = desired(
        5,
        vec![tenant(
            TENANT,
            vec![worker(WORKER, VERSION, DIGEST2, vec![])],
        )],
    );
    write_snapshot(&path, &fixture, &changed, 5);
    assert!(store.reload(test_now()).is_err());
    // A lower revision is rejected; the good snapshot still serves.
    write_snapshot(&path, &fixture, &payload, 4);
    assert!(store.reload(test_now()).is_err());
    assert!(store.tenant_view(TENANT, test_now()).is_ok());
}

#[test]
fn reload_keeps_previous_on_corrupt_file() {
    let dir = TestDir::new();
    let path = dir.path().join("desired.bin");
    let fixture = fixture();
    let payload = desired(
        5,
        vec![tenant(
            TENANT,
            vec![worker(WORKER, VERSION, DIGEST, vec![])],
        )],
    );
    write_snapshot(&path, &fixture, &payload, 5);
    let store = file_store(&path, &fixture);
    store.reload(test_now()).unwrap();

    std::fs::write(&path, b"not-a-snapshot").unwrap();
    assert!(store.reload(test_now()).is_err());
    // Last good snapshot keeps serving until its own expiry.
    assert!(store.tenant_view(TENANT, test_now()).is_ok());
    // ... but it fails closed once expired.
    assert!(store
        .tenant_view(TENANT, test_now() + Duration::minutes(20))
        .is_err());
}

/// Regression (#882): an unchanged snapshot reloaded on the next tick
/// must not rebuild the tenant views — the serving `Arc<TenantView>`
/// is the identical allocation, so authorizations never queue behind
/// a redundant rebuild under the state lock.
#[test]
fn unchanged_snapshot_reload_reuses_serving_views() {
    let dir = TestDir::new();
    let path = dir.path().join("desired.bin");
    let fixture = fixture();
    let payload = desired(
        5,
        vec![tenant(
            TENANT,
            vec![worker(WORKER, VERSION, DIGEST, vec![])],
        )],
    );
    write_snapshot(&path, &fixture, &payload, 5);
    let store = file_store(&path, &fixture);
    store.reload(test_now()).unwrap();
    let first = store.tenant_view(TENANT, test_now()).unwrap();

    assert_eq!(store.reload(test_now()).unwrap(), 5);
    let second = store.tenant_view(TENANT, test_now()).unwrap();
    assert!(
        std::sync::Arc::ptr_eq(&first, &second),
        "unchanged snapshot rebuilt its tenant views"
    );
}

/// Regression (#883): the reload read is capped at
/// MAX_SNAPSHOT_BYTES + 1, so an oversized file is rejected on length
/// (Io/InvalidData) before verification ever sees it — and the last
/// good snapshot keeps serving.
#[test]
fn oversized_snapshot_file_is_rejected_on_length_and_keeps_previous() {
    use of_provider::desired_file::FileLoadError;

    let dir = TestDir::new();
    let path = dir.path().join("desired.bin");
    let fixture = fixture();
    let payload = desired(
        5,
        vec![tenant(
            TENANT,
            vec![worker(WORKER, VERSION, DIGEST, vec![])],
        )],
    );
    write_snapshot(&path, &fixture, &payload, 5);
    let store = file_store(&path, &fixture);
    store.reload(test_now()).unwrap();

    let oversized = vec![b'x'; snapshot_protocol::envelope::MAX_SNAPSHOT_BYTES + 1];
    std::fs::write(&path, &oversized).unwrap();
    let err = store.reload(test_now()).unwrap_err();
    assert!(
        matches!(err, FileLoadError::Io(ref e) if e.kind() == std::io::ErrorKind::InvalidData),
        "oversized file must fail on length before verification: {err:?}"
    );
    assert!(store.tenant_view(TENANT, test_now()).is_ok());
}

#[tokio::test]
async fn reload_task_reloads_then_exits_on_shutdown() {
    let dir = TestDir::new();
    let path = dir.path().join("desired.bin");
    let fixture = fixture();
    let payload = desired(
        5,
        vec![tenant(
            TENANT,
            vec![worker(WORKER, VERSION, DIGEST, vec![])],
        )],
    );
    write_snapshot(&path, &fixture, &payload, 5);
    let store = std::sync::Arc::new(file_store(&path, &fixture));
    store.reload(test_now()).unwrap();

    let (tx, rx) = tokio::sync::watch::channel(false);
    let task = spawn_reload_task(store.clone(), std::time::Duration::from_millis(110), rx);

    // Bump the on-disk snapshot; the task must pick it up on a tick.
    let newer = desired(
        6,
        vec![tenant(
            TENANT,
            vec![worker(WORKER, VERSION, DIGEST, vec![])],
        )],
    );
    // revision guard: the new envelope must carry a higher revision.
    write_snapshot(&path, &fixture, &newer, 6);
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            if store.revision() == Some(6) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("reload task picked up the newer snapshot");

    // The task must terminate promptly once shutdown is signalled —
    // regression test for the drain-blocking reload loop.
    tx.send(true).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), task)
        .await
        .expect("reload task exited within the bound")
        .expect("reload task did not panic");
}

/// An empty (zero-tenant) verified snapshot is a legal standby state:
/// it loads, lists no tenants, hot-reloads empty -> non-empty -> empty,
/// and a tenant lookup is `Missing` (the "no route" path), never a panic.
#[test]
fn empty_snapshot_is_standby_and_hot_reloads_both_ways() {
    let dir = TestDir::new();
    let path = dir.path().join("desired.bin");
    let fixture = fixture();
    write_snapshot(&path, &fixture, &desired(1, vec![]), 1);
    let store = file_store(&path, &fixture);
    assert_eq!(store.reload(test_now()).unwrap(), 1);
    assert_eq!(store.tenant_ids(), Some(vec![]));
    assert!(store.tenant_view(TENANT, test_now()).is_err());

    // empty -> non-empty
    let one = desired(
        2,
        vec![tenant(
            TENANT,
            vec![worker(WORKER, VERSION, DIGEST, vec![])],
        )],
    );
    write_snapshot(&path, &fixture, &one, 2);
    assert_eq!(store.reload(test_now()).unwrap(), 2);
    assert_eq!(store.tenant_ids(), Some(vec![TENANT.to_string()]));
    assert!(store.tenant_view(TENANT, test_now()).is_ok());

    // non-empty -> empty
    write_snapshot(&path, &fixture, &desired(3, vec![]), 3);
    assert_eq!(store.reload(test_now()).unwrap(), 3);
    assert_eq!(store.tenant_ids(), Some(vec![]));
}

/// Empty is NOT a back door: a tampered/untrusted empty snapshot still
/// fails verification (fail closed), distinct from a legit empty one.
#[test]
fn tampered_empty_snapshot_still_fails_closed() {
    let dir = TestDir::new();
    let path = dir.path().join("desired.bin");
    let fixture = fixture();
    let mut raw = sign_desired(&fixture, &desired(1, vec![]), 1);
    let last = raw.len() - 1;
    raw[last] ^= 0x01;
    std::fs::write(&path, raw).unwrap();
    let store = file_store(&path, &fixture);
    assert!(store.reload(test_now()).is_err());
    assert_eq!(store.tenant_ids(), None);
}

// ---- Issue #1125: durable revision fence across restarts ----

use of_provider::desired_file::FileLoadError;
use snapshot_protocol::compute_desired::ComputeDesiredError;
use snapshot_protocol::fence::{FenceStore, FileFenceStore};
use snapshot_protocol::SnapshotError;

#[test]
fn fence_file_persists_watermark_and_rejects_rollback_after_restart() {
    let dir = TestDir::new();
    let path = dir.path().join("desired.bin");
    let fence_path = dir.path().join("state").join("fence.json");
    let fixture = fixture();
    let payload = desired(
        5,
        vec![tenant(
            TENANT,
            vec![worker(WORKER, VERSION, DIGEST, vec![])],
        )],
    );
    write_snapshot(&path, &fixture, &payload, 5);

    let store = file_store(&path, &fixture)
        .with_fence_file(&fence_path)
        .unwrap();
    assert_eq!(store.reload(test_now()).unwrap(), 5);
    let persisted = FileFenceStore::new(&fence_path).load().unwrap().unwrap();
    assert_eq!(persisted.0, 5);
    assert_eq!(persisted.1.len(), 64);

    // Simulate a restart with an older signed snapshot at the desired path.
    drop(store);
    let older = desired(
        4,
        vec![tenant(
            TENANT,
            vec![worker(WORKER, VERSION, DIGEST, vec![])],
        )],
    );
    write_snapshot(&path, &fixture, &older, 4);
    let restarted = file_store(&path, &fixture)
        .with_fence_file(&fence_path)
        .unwrap();
    let err = restarted.reload(test_now()).unwrap_err();
    assert!(
        matches!(
            err,
            FileLoadError::Verify(ComputeDesiredError::Snapshot(
                SnapshotError::RevisionRollback
            ))
        ),
        "older revision must be rejected after restart: {err:?}"
    );
    assert!(restarted.snapshot(test_now()).is_err());
}

#[test]
fn fence_file_rejects_same_revision_different_digest_after_restart() {
    let dir = TestDir::new();
    let path = dir.path().join("desired.bin");
    let fence_path = dir.path().join("fence.json");
    let fixture = fixture();
    let first = desired(
        5,
        vec![tenant(
            TENANT,
            vec![worker(WORKER, VERSION, DIGEST, vec![])],
        )],
    );
    write_snapshot(&path, &fixture, &first, 5);
    let store = file_store(&path, &fixture)
        .with_fence_file(&fence_path)
        .unwrap();
    assert_eq!(store.reload(test_now()).unwrap(), 5);

    drop(store);
    let changed = desired(
        5,
        vec![tenant(
            TENANT,
            vec![worker(WORKER, VERSION, DIGEST2, vec![])],
        )],
    );
    write_snapshot(&path, &fixture, &changed, 5);
    let restarted = file_store(&path, &fixture)
        .with_fence_file(&fence_path)
        .unwrap();
    let err = restarted.reload(test_now()).unwrap_err();
    assert!(
        matches!(
            err,
            FileLoadError::Verify(ComputeDesiredError::Snapshot(
                SnapshotError::RevisionConflict
            ))
        ),
        "same revision with a different digest must be rejected after restart: {err:?}"
    );
    assert!(restarted.snapshot(test_now()).is_err());
}

#[test]
fn fence_file_advances_and_rewrites_atomically_on_new_revision() {
    let dir = TestDir::new();
    let path = dir.path().join("desired.bin");
    let fence_path = dir.path().join("nested").join("fence.json");
    let fixture = fixture();
    let first = desired(
        5,
        vec![tenant(
            TENANT,
            vec![worker(WORKER, VERSION, DIGEST, vec![])],
        )],
    );
    write_snapshot(&path, &fixture, &first, 5);
    let store = file_store(&path, &fixture)
        .with_fence_file(&fence_path)
        .unwrap();
    assert_eq!(store.reload(test_now()).unwrap(), 5);
    let (first_rev, first_digest) = FileFenceStore::new(&fence_path).load().unwrap().unwrap();
    assert_eq!(first_rev, 5);

    let next = desired(
        6,
        vec![tenant(
            TENANT,
            vec![worker(WORKER, VERSION, DIGEST, vec![])],
        )],
    );
    write_snapshot(&path, &fixture, &next, 6);
    assert_eq!(store.reload(test_now()).unwrap(), 6);
    let (second_rev, second_digest) = FileFenceStore::new(&fence_path).load().unwrap().unwrap();
    assert_eq!(second_rev, 6);
    assert_ne!(first_digest, second_digest);
}

#[test]
fn corrupt_fence_file_fails_closed_on_restore() {
    let dir = TestDir::new();
    let path = dir.path().join("desired.bin");
    let fence_path = dir.path().join("fence.json");
    let fixture = fixture();
    write_snapshot(
        &path,
        &fixture,
        &desired(
            5,
            vec![tenant(
                TENANT,
                vec![worker(WORKER, VERSION, DIGEST, vec![])],
            )],
        ),
        5,
    );
    std::fs::write(&fence_path, b"{not json").unwrap();
    let err = file_store(&path, &fixture)
        .with_fence_file(&fence_path)
        .err()
        .expect("corrupt fence must refuse restore");
    assert!(
        err.to_string().contains("corrupt"),
        "error should name corruption: {err}"
    );
    // A fence file that parses but fails validation is also rejected.
    std::fs::write(
        &fence_path,
        serde_json::to_vec(&serde_json::json!({
            "schema_version": 1,
            "revision": 0,
            "envelope_digest": "a".repeat(64)
        }))
        .unwrap(),
    )
    .unwrap();
    assert!(file_store(&path, &fixture)
        .with_fence_file(&fence_path)
        .is_err());
}

#[test]
fn fence_persist_failure_keeps_previous_snapshot_unapplied() {
    let dir = TestDir::new();
    let path = dir.path().join("desired.bin");
    let fence_path = dir.path().join("blocker").join("fence.json");
    let fixture = fixture();
    write_snapshot(
        &path,
        &fixture,
        &desired(
            5,
            vec![tenant(
                TENANT,
                vec![worker(WORKER, VERSION, DIGEST, vec![])],
            )],
        ),
        5,
    );
    let store = file_store(&path, &fixture)
        .with_fence_file(&fence_path)
        .unwrap();
    // Replace the not-yet-existing parent directory with a regular file so
    // the fence write fails after verification succeeds.
    std::fs::write(dir.path().join("blocker"), b"not a directory").unwrap();
    let err = store.reload(test_now()).unwrap_err();
    assert!(
        matches!(err, FileLoadError::Fence(_)),
        "fence persist failure must surface as Fence error: {err:?}"
    );
    assert!(store.snapshot(test_now()).is_err());

    // Once the disk path recovers, retrying the same snapshot persists the
    // watermark (the guard advanced in memory) and applies it.
    std::fs::remove_file(dir.path().join("blocker")).unwrap();
    assert_eq!(store.reload(test_now()).unwrap(), 5);
    assert_eq!(
        FileFenceStore::new(&fence_path).load().unwrap().unwrap().0,
        5
    );
    assert!(store.snapshot(test_now()).is_ok());
}

#[test]
fn without_fence_file_behaviour_is_unchanged() {
    let dir = TestDir::new();
    let path = dir.path().join("desired.bin");
    let fixture = fixture();
    let payload = desired(
        5,
        vec![tenant(
            TENANT,
            vec![worker(WORKER, VERSION, DIGEST, vec![])],
        )],
    );
    write_snapshot(&path, &fixture, &payload, 5);
    let first = file_store(&path, &fixture);
    assert_eq!(first.reload(test_now()).unwrap(), 5);

    // No configured fence: a fresh store starts with an empty in-memory
    // guard and accepts an older revision, preserving legacy behaviour.
    let older = desired(
        4,
        vec![tenant(
            TENANT,
            vec![worker(WORKER, VERSION, DIGEST, vec![])],
        )],
    );
    write_snapshot(&path, &fixture, &older, 4);
    let second = file_store(&path, &fixture);
    assert_eq!(second.reload(test_now()).unwrap(), 4);
}
