//! T36b: FsStore::list longest-directory-prefix walk + prefix validity.

use of_objstore::{FsStore, ObjectStore};

fn store_with(keys: &[&str]) -> (tempfile::TempDir, FsStore) {
    let dir = tempfile::tempdir().unwrap();
    let s = FsStore::new(dir.path().to_path_buf()).unwrap();
    for k in keys {
        let p = dir.path().join(k);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, b"x").unwrap();
    }
    (dir, s)
}

fn block<T: Send>(f: impl std::future::Future<Output = T> + Send) -> T {
    of_objstore::block_on_store(async move { Ok::<T, ()>(f.await) }).unwrap()
}

#[test]
fn list_scopes_to_deepest_dir_prefix() {
    let (_d, s) = store_with(&[
        "db/a/seg1",
        "db/a/seg2",
        "db/ab/x", // mid-boundary of the `db/a` prefix -- must not match
        "db/b/seg1",
        "other/z",
    ]);
    let out = block(s.list("db/a/")).unwrap().entries;
    let keys: Vec<_> = out.iter().map(|e| e.key.as_str()).collect();
    assert_eq!(keys, ["db/a/seg1", "db/a/seg2"]);
}

#[test]
fn list_mid_boundary_prefix_matches_siblings() {
    let (_d, s) = store_with(&["db/abc-1/k", "db/abc-2/k", "db/abd/k", "db/b/k"]);
    // The prefix lands mid directory name: `db/abc` matches abc-1/abc-2, not abd/b.
    let out = block(s.list("db/abc")).unwrap().entries;
    let keys: Vec<_> = out.iter().map(|e| e.key.as_str()).collect();
    assert_eq!(keys, ["db/abc-1/k", "db/abc-2/k"]);
}

#[test]
fn list_nonexistent_prefix_is_empty_not_error() {
    let (_d, s) = store_with(&["db/a/x"]);
    let out = block(s.list("db/zzz/")).unwrap().entries;
    assert!(out.is_empty());
    // A prefix passing through a nonexistent subdirectory is also empty.
    let out = block(s.list("nope/deep/")).unwrap().entries;
    assert!(out.is_empty());
}

#[test]
fn list_rejects_traversal_and_absolute_prefix() {
    let (_d, s) = store_with(&["db/a/x"]);
    for bad in ["../etc", "a/../../x", "/abs/path", "a//b"] {
        let r = block(s.list(bad));
        match bad {
            // the "a//b" segment contains an empty part -- an fs path join produces no traversal, but the key shape is illegal;
            // no legal key can ever exist under that prefix -> an empty result is acceptable, the point is not reading outside the tree.
            "a//b" => assert!(r.unwrap().entries.is_empty()),
            _ => assert!(r.is_err(), "prefix {bad} must be rejected"),
        }
    }
}

#[test]
fn list_ignores_lock_and_tmp_artifacts() {
    let dir = tempfile::tempdir().unwrap();
    let s = FsStore::new(dir.path().to_path_buf()).unwrap();
    std::fs::create_dir_all(dir.path().join("db/a")).unwrap();
    std::fs::write(dir.path().join("db/a/k"), b"x").unwrap();
    std::fs::write(dir.path().join("db/a/k.lock"), b"").unwrap();
    std::fs::write(dir.path().join("db/a/.k.tmp-1-1"), b"").unwrap();
    let out = block(s.list("db/a/")).unwrap().entries;
    let keys: Vec<_> = out.iter().map(|e| e.key.as_str()).collect();
    assert_eq!(keys, ["db/a/k"]);
}

/// Keys shaped like the fs backend's own lock/temp files are rejected before
/// any filesystem write. Otherwise they can replace or remove another key's
/// lock file, or be stored but never appear in listings.
#[test]
fn reserved_lock_and_tmp_keys_are_rejected_before_writing() {
    let dir = tempfile::tempdir().unwrap();
    let s = FsStore::new(dir.path().to_path_buf()).unwrap();
    for key in [
        "victim.lock",
        "dir/victim.lock",
        "victim.lock/child",
        ".victim.tmp-1-0",
        "dir/.victim.tmp-1-0",
        "dir.tmp-incoming/object",
    ] {
        let err = block(s.put(key, b"x")).expect_err(key);
        assert!(
            matches!(
                err,
                of_objstore::StoreError::Unavailable {
                    retryable: false,
                    ..
                }
            ),
            "{key}: {err}"
        );
        assert!(!dir.path().join(key).exists(), "{key} must not be written");
    }

    block(s.put("victim", b"ok")).unwrap();
    let lock = dir.path().join("victim.lock");
    assert!(lock.exists(), "the write creates victim's lock artifact");
    let err = block(s.delete("victim.lock")).expect_err("victim.lock");
    assert!(
        matches!(
            err,
            of_objstore::StoreError::Unavailable {
                retryable: false,
                ..
            }
        ),
        "victim.lock delete: {err}"
    );
    assert!(
        lock.exists(),
        "a reserved key cannot remove the lock artifact"
    );

    let out = block(s.list("")).unwrap().entries;
    let keys: Vec<_> = out.iter().map(|e| e.key.as_str()).collect();
    assert_eq!(keys, ["victim"]);
}

/// The complete delimiter listing is checked against the caller's bound during
/// the walk: it errors at the limit instead of first materializing every
/// object below the prefix.
#[test]
fn list_children_complete_enforces_the_caller_bound() {
    let keys = [
        "do/class-0/wal/stem/1/1/1.seg",
        "do/class-0/snap/1.json",
        "do/class-1/wal/stem/1/1/1.seg",
        "do/class-2/wal/stem/1/1/1.seg",
        "do/class-3/wal/stem/1/1/1.seg",
        "do/class-4/wal/stem/1/1/1.seg",
        "do/class-5/placement",
    ];
    let (_d, s) = store_with(&keys);

    let err = block(s.list_children_complete("do/", "/", 5)).unwrap_err();
    assert!(err.to_string().contains("more than 5 items"), "{err}");
    let page = block(s.list_children_complete("do/", "/", 6)).unwrap();
    assert!(!page.truncated);
    assert!(page.entries.is_empty());
    assert_eq!(
        page.common_prefixes,
        [
            "do/class-0/",
            "do/class-1/",
            "do/class-2/",
            "do/class-3/",
            "do/class-4/",
            "do/class-5/",
        ]
    );
}

/// A delimiter listing reports first-level "directories" without reading the
/// objects below them, so an unreadable subtree cannot fail or bloat it.
#[cfg(unix)]
#[test]
fn list_children_does_not_descend_past_the_delimiter() {
    use std::os::unix::fs::PermissionsExt;
    let (dir, s) = store_with(&[
        "do/tenant/placement",
        "do/tenant/wal/stem/1/1/1.seg",
        "do/tenant/snap/1.json",
    ]);
    let nested = dir.path().join("do/tenant");
    let restore = std::fs::metadata(&nested).unwrap().permissions();
    std::fs::set_permissions(&nested, std::fs::Permissions::from_mode(0o000)).unwrap();
    let page = block(s.list_children_complete("do/", "/", 100_000));
    std::fs::set_permissions(&nested, restore).unwrap();
    let page = page.expect("descent past the delimiter must not happen");
    assert_eq!(page.common_prefixes, ["do/tenant/"]);
    assert!(!page.truncated);
}

/// Cursor listings resume strictly past the cursor, including keys that live
/// below a directory whose name sorts around the cursor.
#[test]
fn list_after_resumes_past_the_cursor() {
    let (_d, s) = store_with(&["w/a/x", "w/b", "w/c/x", "d/other"]);
    let keys = |page: of_objstore::ListPage| -> Vec<String> {
        page.entries.into_iter().map(|e| e.key).collect()
    };
    assert_eq!(
        keys(block(s.list_after("w/", None)).unwrap()),
        ["w/a/x", "w/b", "w/c/x"]
    );
    assert_eq!(
        keys(block(s.list_after("w/", Some("w/a/x"))).unwrap()),
        ["w/b", "w/c/x"]
    );
    assert_eq!(
        keys(block(s.list_after("w/", Some("w/b"))).unwrap()),
        ["w/c/x"]
    );
    assert!(keys(block(s.list_after("w/", Some("w/c/x"))).unwrap()).is_empty());
}

/// The issue #646 path: `list` (and everything built on it) stops at the
/// bounded-listing cap and reports `truncated` instead of materializing the
/// whole subtree.
///
/// The cap is not exported, so the fixture holds `cap + 1` keys; a listing
/// that returns them all (or that reports no truncation) fails here.
#[test]
fn list_stops_at_the_bounded_cap() {
    const CAP: usize = 65_536;
    let dir = tempfile::tempdir().unwrap();
    let s = FsStore::new(dir.path().to_path_buf()).unwrap();
    // One extra key past the cap, spread over subdirectories. Empty files,
    // not hard links: one inode cannot hold `cap + 1` links on ext4 (the
    // per-inode link limit is 65,000).
    for i in 0..=CAP {
        let p = dir.path().join(format!("big/{:03}/k{i:06}", i % 64));
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::File::create(&p).unwrap();
    }
    let page = block(s.list("big/")).unwrap();
    assert!(
        page.truncated,
        "listing past the cap must report truncation"
    );
    assert_eq!(page.entries.len(), CAP, "the page holds at most the cap");
    let keys: Vec<&str> = page.entries.iter().map(|e| e.key.as_str()).collect();
    assert!(
        keys.windows(2).all(|w| w[0] < w[1]),
        "entries stay in key order"
    );
    assert_eq!(keys[0], "big/000/k000000");
}

/// Directories that hold only lock/temp artifacts (or nothing) are not
/// visible common prefixes, even when their count would exceed the caller's
/// complete-listing bound.
#[test]
fn list_excludes_lock_only_and_empty_directories() {
    let dir = tempfile::tempdir().unwrap();
    let s = FsStore::new(dir.path().to_path_buf()).unwrap();
    for i in 0..32 {
        let p = dir.path().join(format!("do/test-{i}/placement.lock"));
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, b"").unwrap();
    }
    std::fs::create_dir_all(dir.path().join("do/empty")).unwrap();
    std::fs::create_dir_all(dir.path().join("do/nested/a/b")).unwrap();
    std::fs::write(dir.path().join("do/nested/a/b/.placement.tmp-1-0"), b"").unwrap();

    let out = block(s.list("do/")).unwrap();
    assert!(out.entries.is_empty());
    assert!(!out.truncated);

    let out = block(s.list_children("do/", "/")).unwrap();
    assert!(out.entries.is_empty());
    assert!(out.common_prefixes.is_empty());
    assert!(!out.truncated);

    let out = block(s.list_children_complete("do/", "/", 16)).unwrap();
    assert!(out.entries.is_empty());
    assert!(out.common_prefixes.is_empty());
    assert!(!out.truncated);
}

/// A mix of live groups, deleted groups, and pre-existing lock-only groups:
/// only live groups become common prefixes and consume the listing bound.
#[test]
fn list_children_mixed_live_deleted_and_lock_only_groups() {
    let dir = tempfile::tempdir().unwrap();
    let s = FsStore::new(dir.path().to_path_buf()).unwrap();
    for i in 0..32 {
        block(s.put(&format!("do/class-{i}/placement"), b"x")).unwrap();
    }
    for i in 0..16 {
        block(s.delete(&format!("do/class-{i}/placement"))).unwrap();
    }
    // Stale lock-only groups left by an older delete implementation.
    for i in 32..48 {
        let p = dir.path().join(format!("do/class-{i}/placement.lock"));
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, b"").unwrap();
    }

    let out = block(s.list("do/")).unwrap();
    let keys: Vec<String> = out.entries.into_iter().map(|e| e.key).collect();
    let expected: Vec<String> = (16..32)
        .map(|i| format!("do/class-{i}/placement"))
        .collect();
    assert_eq!(keys, expected);
    assert!(!out.truncated);

    let out = block(s.list_children("do/", "/")).unwrap();
    let expected_prefixes: Vec<String> = (16..32).map(|i| format!("do/class-{i}/")).collect();
    assert_eq!(out.common_prefixes, expected_prefixes);
    assert!(out.entries.is_empty());
    assert!(!out.truncated);

    assert!(block(s.list_children_complete("do/", "/", 15)).is_err());
    let out = block(s.list_children_complete("do/", "/", 16)).unwrap();
    assert_eq!(out.common_prefixes, expected_prefixes);
    assert!(out.entries.is_empty());
}

/// Repeated create/delete cycles with more classes than the listing bound
/// prune lock files and empty directories, so all three listings stay empty
/// and complete.
#[test]
fn repeated_create_delete_cycles_stay_empty_above_a_small_bound() {
    let dir = tempfile::tempdir().unwrap();
    let s = FsStore::new(dir.path().to_path_buf()).unwrap();
    for _ in 0..2 {
        for i in 0..32 {
            block(s.put(&format!("do/test-{i}/placement"), b"x")).unwrap();
        }
        for i in 0..32 {
            block(s.delete(&format!("do/test-{i}/placement"))).unwrap();
        }

        let out = block(s.list("do/")).unwrap();
        assert!(out.entries.is_empty());
        assert!(!out.truncated);

        let out = block(s.list_children("do/", "/")).unwrap();
        assert!(out.entries.is_empty());
        assert!(out.common_prefixes.is_empty());
        assert!(!out.truncated);

        let out = block(s.list_children_complete("do/", "/", 16)).unwrap();
        assert!(out.entries.is_empty());
        assert!(out.common_prefixes.is_empty());
        assert!(!out.truncated);
    }
    assert!(
        std::fs::read_dir(dir.path()).unwrap().next().is_none(),
        "delete must remove lock files and empty directories"
    );
}
