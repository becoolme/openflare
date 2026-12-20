//! Namespace write-gate reclamation regression tests.

use super::{get_blocking, ns_dir_for, put_blocking, FsKvProvider};
use crate::kv::{KvDataBackend, KvPutOptions};

fn gates_are_empty(provider: &FsKvProvider) -> bool {
    provider
        .ns_gates
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .is_empty()
}

/// #1261: a completed write must not leave its idle namespace gate in
/// the provider map — otherwise every namespace ever written is retained
/// for the life of the provider.
#[tokio::test]
async fn completed_data_put_drops_idle_namespace_gate() {
    let tmp = tempfile::tempdir().unwrap();
    let provider = FsKvProvider::new(tmp.path().join("kv")).unwrap();
    provider
        .data_put(
            "tenant",
            "ofkv_ns",
            b"key",
            b"value",
            &KvPutOptions::default(),
        )
        .await
        .unwrap();
    assert!(
        gates_are_empty(&provider),
        "an idle write gate must be dropped when the write completes"
    );
}

/// Cleanup belongs to the registration rather than the caller's future:
/// a blocking write whose join handle was dropped still removes its idle
/// gate after the write itself finishes.
#[tokio::test]
async fn detached_blocking_write_still_drops_idle_namespace_gate() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kv");
    let provider = FsKvProvider::new(root.clone()).unwrap();
    let dir = ns_dir_for(&root, "tenant", "ofkv_ns");
    let write_guard = provider.begin_ns_write(&dir).unwrap();
    let write_dir = dir.clone();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let task = tokio::task::spawn_blocking(move || {
        let _write_guard = write_guard;
        release_rx.recv().unwrap();
        put_blocking(&write_dir, b"key", b"value", &KvPutOptions::default(), None).unwrap();
    });
    drop(task);
    release_tx.send(()).unwrap();

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if gates_are_empty(&provider) {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "detached write never dropped its idle namespace gate"
        );
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    assert_eq!(
        get_blocking(&dir, b"key").unwrap().unwrap().value,
        b"value",
        "the detached write itself must still commit"
    );
}

/// An overlapping registration keeps the gate in the map; the last
/// writer to release removes it.
#[test]
fn idle_namespace_gate_survives_until_last_writer_releases() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("kv");
    let provider = FsKvProvider::new(root.clone()).unwrap();
    let dir = ns_dir_for(&root, "tenant", "ofkv_ns");
    let first = provider.begin_ns_write(&dir).unwrap();
    let second = provider.begin_ns_write(&dir).unwrap();

    drop(second);
    assert!(
        !gates_are_empty(&provider),
        "an active writer's gate must not be removed as idle"
    );
    drop(first);
    assert!(
        gates_are_empty(&provider),
        "the last writer must remove the idle gate"
    );
}

/// The purge path keeps its pre-existing reclamation behaviour now that
/// cleanup runs inside the blocking closure.
#[tokio::test]
async fn completed_purge_drops_idle_namespace_gate() {
    let tmp = tempfile::tempdir().unwrap();
    let provider = FsKvProvider::new(tmp.path().join("kv")).unwrap();
    provider
        .data_put(
            "tenant",
            "ofkv_ns",
            b"key",
            b"value",
            &KvPutOptions::default(),
        )
        .await
        .unwrap();
    let outcome = provider
        .purge_namespace("tenant", "ofkv_ns", 100)
        .await
        .unwrap();
    assert!(outcome.complete);
    assert!(
        gates_are_empty(&provider),
        "a completed purge must drop the idle namespace gate"
    );
}
