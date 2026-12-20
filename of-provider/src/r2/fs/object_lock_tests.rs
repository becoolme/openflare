//! Per-object lock-map lifecycle regression tests.

use super::*;

/// Issue #620: the per-object lock map has a hard ceiling while
/// every entry is referenced by an in-flight writer; a new
/// distinct key is refused before allocating an entry, an
/// already-locked key still resolves, and once the held clones
/// drop the idle entries are reclaimed and the map drains.
#[test]
fn object_lock_map_is_capped_and_drains_when_idle() {
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crate dir has a workspace parent")
        .join("target/tmp-issue620-object-lock-cap")
        .join(uuid::Uuid::now_v7().hyphenated().to_string());
    std::fs::create_dir_all(&base).unwrap();
    let root = base.join("r2");
    let provider = FsR2Provider::new(root.clone(), 64 * 1024 * 1024).unwrap();
    let inner = &provider.inner;
    let bdir = root
        .join(of_securefs::segment_encode("t1"))
        .join(of_securefs::segment_encode("b1"));
    let mut held = Vec::new();
    for i in 0..MAX_OBJECT_LOCKS {
        held.push(
            inner
                .object_lock(&object_path(&bdir, &format!("key-{i}")))
                .unwrap(),
        );
    }

    let existing = inner.object_lock(&object_path(&bdir, "key-0")).unwrap();
    assert!(Arc::ptr_eq(&existing, &held[0]));
    drop(existing);

    let new_path = object_path(&bdir, "one-too-many");
    assert!(
        matches!(
            inner.object_lock(&new_path),
            Err(ProviderError::R2Overloaded)
        ),
        "saturated object-lock map must refuse a new distinct key"
    );
    assert!(
        !inner
            .object_locks
            .lock()
            .unwrap()
            .contains_key(&format!("{}", new_path.display())),
        "refused key must not allocate a lock entry"
    );

    // Idle entries are reclaimed before the ceiling is enforced,
    // and a completed locked section drops its own entry.
    drop(held);
    inner
        .with_object_lock(&new_path, || Ok::<(), ProviderError>(()))
        .unwrap();
    assert!(
        inner.object_locks.lock().unwrap().is_empty(),
        "idle object-lock entries must drain"
    );
    let _ = std::fs::remove_dir_all(&base);
}

/// Issue #1228 regression: when two operations finish back to
/// back, each one still owns its lock clone at entry-drop time.
/// The last finisher, not neither finisher, must remove the map
/// entry once both clones are gone.
#[test]
fn concurrent_object_lock_finishers_remove_entry() {
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crate dir has a workspace parent")
        .join("target/tmp-issue1228-object-lock-finishers")
        .join(uuid::Uuid::now_v7().hyphenated().to_string());
    std::fs::create_dir_all(&base).unwrap();
    let root = base.join("r2");
    let provider = FsR2Provider::new(root.clone(), 64 * 1024 * 1024).unwrap();
    let inner = &provider.inner;
    let bdir = root
        .join(of_securefs::segment_encode("t1"))
        .join(of_securefs::segment_encode("b1"));
    let path = object_path(&bdir, "shared-key");
    let first = inner.object_lock(&path).unwrap();
    let second = first.clone();

    inner.drop_object_lock_if_last(&path, first);
    assert!(
        inner
            .object_locks
            .lock()
            .unwrap()
            .get(&format!("{}", path.display()))
            .is_some_and(|held| Arc::ptr_eq(held, &second)),
        "first finisher must keep the entry while another reference lives"
    );
    inner.drop_object_lock_if_last(&path, second);

    assert!(
        inner.object_locks.lock().unwrap().is_empty(),
        "last object-lock finisher must remove the idle map entry"
    );
    let _ = std::fs::remove_dir_all(&base);
}
