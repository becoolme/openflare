//! T17 filesystem backends — trigger-condition coverage: path
//! traversal impossibility, size caps, tenant/namespace isolation,
//! pagination + stale cursors, expiry, and filesystem failures.

mod support;

use of_provider::context::ResourceKind;
use of_provider::error::ProviderError;
use of_provider::kv::{fs::FsKvProvider, KvProvider, KvPutOptions};
use of_provider::r2::{
    fs::FsR2Provider,
    wire::{R2MultipartCreateOptions, R2PutOptions, R2SsecKey},
    R2Provider,
};
use support::*;

fn root() -> support::TestDir {
    support::TestDir::new()
}

/// ctx for `tenant` — both tenants share the desired doc so the
/// backend sees distinct directory namespaces.
fn ctx(tid: &str, ns: &str) -> of_provider::BindingContext {
    ctx_with_timeout(tid, ns, 30_000)
}

fn ctx_with_timeout(tid: &str, ns: &str, timeout_ms: u64) -> of_provider::BindingContext {
    let f = fixture();
    let store = store_with(
        &f,
        &desired(
            7,
            vec![
                tenant(
                    TENANT,
                    vec![worker(WORKER, VERSION, DIGEST, vec![kv_binding("KV", ns)])],
                ),
                tenant(
                    OTHER_TENANT,
                    vec![worker(
                        "w-other",
                        VERSION,
                        DIGEST,
                        vec![kv_binding("KV", ns)],
                    )],
                ),
            ],
        ),
        7,
    );
    let auth = authorizer(store, timeout_ms);
    let id = identity(
        if tid == TENANT { WORKER } else { "w-other" },
        "KV",
        if tid == TENANT { WORKER } else { "w-other" },
        VERSION,
        DIGEST,
        ns,
        7,
    );
    authorize(&auth, tid, &id, ResourceKind::Kv).unwrap()
}

fn r2_ctx(tid: &str, bucket: &str) -> of_provider::BindingContext {
    let f = fixture();
    let store = store_with(
        &f,
        &desired(
            7,
            vec![
                tenant(
                    TENANT,
                    vec![worker(
                        WORKER,
                        VERSION,
                        DIGEST,
                        vec![r2_binding("B", bucket)],
                    )],
                ),
                tenant(
                    OTHER_TENANT,
                    vec![worker(
                        "w-other",
                        VERSION,
                        DIGEST,
                        vec![r2_binding("B", bucket)],
                    )],
                ),
            ],
        ),
        7,
    );
    let auth = authorizer(store, 30_000);
    let id = identity(
        if tid == TENANT { WORKER } else { "w-other" },
        "B",
        if tid == TENANT { WORKER } else { "w-other" },
        VERSION,
        DIGEST,
        bucket,
        7,
    );
    authorize(&auth, tid, &id, ResourceKind::R2).unwrap()
}

#[tokio::test]
async fn kv_put_get_list_delete_and_tenant_isolation() {
    let dir = root();
    let p = FsKvProvider::new(dir.path().join("kv")).unwrap();
    let a = ctx(TENANT, NS_ID);
    let b = ctx(OTHER_TENANT, NS_ID);
    let opt = KvPutOptions {
        expires_at_ms: None,
        metadata_json: None,
    };
    p.put(&a, b"key/../escape", b"va", &opt).await.unwrap();
    p.put(&b, b"key/../escape", b"vb", &opt).await.unwrap();
    // Traversal-shaped keys are data, never paths — each tenant sees
    // only its own value.
    assert_eq!(
        p.get(&a, b"key/../escape").await.unwrap().unwrap().value,
        b"va"
    );
    assert_eq!(
        p.get(&b, b"key/../escape").await.unwrap().unwrap().value,
        b"vb"
    );
    // And nothing escaped onto disk outside the namespace dir.
    let ns_dir = dir.path().join("kv").join("team-1").join("ns-9f8e7d6c");
    assert!(ns_dir.is_dir());
    assert!(!dir.path().join("kv/team-1/key").exists());
}

#[tokio::test]
async fn kv_value_cap_and_expiry_and_stale_cursor() {
    let dir = root();
    let p = FsKvProvider::new(dir.path().join("kv")).unwrap();
    let c = ctx(TENANT, NS_ID);
    let opt = KvPutOptions {
        expires_at_ms: None,
        metadata_json: None,
    };
    // Oversized value fails closed.
    let big = vec![0u8; of_provider::limits::KV_MAX_VALUE_BYTES + 1];
    let err = p.put(&c, b"big", &big, &opt).await.unwrap_err();
    assert!(matches!(err, ProviderError::KvValueTooLarge));
    // Expiry: past deadline reads as absent.
    let past = KvPutOptions {
        expires_at_ms: Some(chrono::Utc::now().timestamp_millis() - 1),
        metadata_json: None,
    };
    p.put(&c, b"exp", b"x", &past).await.unwrap();
    assert!(p.get(&c, b"exp").await.unwrap().is_none());
    // Pagination + stale cursor: after the last key → empty page.
    for k in ["k1", "k2", "k3"] {
        p.put(&c, k.as_bytes(), b"v", &opt).await.unwrap();
    }
    let page1 = p.list(&c, "", None, 2).await.unwrap();
    assert_eq!(page1.rows.len(), 2);
    assert!(!page1.complete);
    let last = page1.rows.last().unwrap().key.clone();
    let page2 = p.list(&c, "", Some(&last), 100).await.unwrap();
    assert_eq!(page2.rows.len(), 1);
    assert!(page2.complete);
    let stale = p.list(&c, "", Some(b"zzzz"), 100).await.unwrap();
    assert!(stale.rows.is_empty());
}

#[tokio::test]
async fn kv_get_rejects_an_oversized_corrupt_entry_instead_of_truncating() {
    let dir = root();
    let p = FsKvProvider::new(dir.path().join("kv")).unwrap();
    let c = ctx(TENANT, NS_ID);
    let opt = KvPutOptions {
        expires_at_ms: None,
        metadata_json: None,
    };
    p.put(&c, b"oversized", b"v", &opt).await.unwrap();
    let ns_dir = dir.path().join("kv").join("team-1").join("ns-9f8e7d6c");
    let entry = std::fs::read_dir(&ns_dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|path| {
            path.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.len() == 64 && n.bytes().all(|b| b.is_ascii_hexdigit()))
        })
        .expect("entry file");
    let mut head = [0u8; 4];
    use std::io::Read;
    std::fs::File::open(&entry)
        .unwrap()
        .read_exact(&mut head)
        .unwrap();
    let header_len = u32::from_le_bytes(head) as u64;
    // Corruption or a restore can leave bytes past the format cap. Make
    // the file sparse but oversized; the read must fail closed rather
    // than return only the first capped slice as if it were complete.
    std::fs::File::options()
        .write(true)
        .open(&entry)
        .unwrap()
        .set_len(4 + header_len + of_provider::limits::KV_MAX_VALUE_BYTES as u64 + 1)
        .unwrap();
    let err = p.get(&c, b"oversized").await.unwrap_err();
    assert!(matches!(err, ProviderError::KvUnavailable), "{err:?}");
}

#[tokio::test]
async fn kv_filesystem_failure_maps_typed() {
    let dir = root();
    let kv_root = dir.path().join("kv");
    let p = FsKvProvider::new(kv_root.clone()).unwrap();
    let c = ctx(TENANT, NS_ID);
    // Make the backend root unreadable → ops fail typed, not panic.
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&kv_root, std::fs::Permissions::from_mode(0o000)).unwrap();
    let opt = KvPutOptions {
        expires_at_ms: None,
        metadata_json: None,
    };
    let err = p.put(&c, b"k", b"v", &opt).await.unwrap_err();
    assert!(matches!(
        err,
        ProviderError::KvUnavailable | ProviderError::KvInternalProtocolError
    ));
    std::fs::set_permissions(&kv_root, std::fs::Permissions::from_mode(0o700)).unwrap();
}

/// Soak scale: `OF_SOAK_OPS` overrides the default iteration count
/// (clamped by the caller to its meaningful range).
fn soak_ops(default: usize) -> usize {
    std::env::var("OF_SOAK_OPS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// Count entry files under the KV root (one file per key, flat layout).
/// Entry files are named by the 64-hex-char SHA-256 of their key. The
/// backend's index, journal and temp files never take that shape, so they
/// are not counted as entries (mirrors `key_index::is_entry_file_name`).
fn is_kv_entry_file_name(name: &std::ffi::OsStr) -> bool {
    name.to_str()
        .is_some_and(|n| n.len() == 64 && n.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn kv_entry_file_count(root: &std::path::Path) -> usize {
    let mut count = 0;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if is_kv_entry_file_name(&entry.file_name()) {
                count += 1;
            }
        }
    }
    count
}

/// Growth soak (#402, KV churn bound): repeated put/overwrite/delete
/// rounds over the same key set must return the on-disk entry-file count
/// to baseline after every round -- churn must not accumulate files.
/// Expired entries are sampled separately: they already read and list as
/// absent, but reclaiming their files is not yet bounded (tracked in
/// docs/soak.md), so the expired file count is reported, not asserted.
#[tokio::test]
#[ignore = "soak growth test; run with --ignored via scripts/soak.sh"]
async fn growth_soak_kv_fs_churn_returns_to_baseline() {
    let keys_per_round = soak_ops(200).clamp(50, 5_000);
    let dir = root();
    let kv_root = dir.path().join("kv");
    let p = FsKvProvider::new(kv_root.clone()).unwrap();
    let c = ctx(TENANT, NS_ID);
    let opt = KvPutOptions {
        expires_at_ms: None,
        metadata_json: None,
    };
    let key = |i: usize| format!("soak-key-{i:05}");

    for round in 0..3u32 {
        for i in 0..keys_per_round {
            p.put(&c, key(i).as_bytes(), b"v1", &opt).await.unwrap();
        }
        // Overwriting the same set replaces files, never adds new ones.
        for i in 0..keys_per_round {
            p.put(&c, key(i).as_bytes(), b"v2-longer", &opt)
                .await
                .unwrap();
        }
        assert_eq!(
            kv_entry_file_count(&kv_root),
            keys_per_round,
            "round {round}: overwrite grew the file count"
        );
        let page = p.list(&c, "", None, 1_000).await.unwrap();
        // keys_per_round may exceed one page at large soak scales; the
        // first page must still be full and complete only at the end.
        assert_eq!(page.rows.len(), keys_per_round.min(1_000));
        for i in 0..keys_per_round {
            p.delete(&c, key(i).as_bytes()).await.unwrap();
        }
        let files = kv_entry_file_count(&kv_root);
        assert_eq!(
            files, 0,
            "round {round}: delete churn left {files} files behind"
        );
        println!(
            "OF_SOAK_SAMPLE {{\"metric\":\"of_provider_kv_files_after_delete_churn\",\"value\":{files},\"max\":0,\"round\":{round},\"constant\":true,\"max_growth\":0}}"
        );
    }

    // Expired entries: reads and lists already treat them as absent.
    let expired = KvPutOptions {
        expires_at_ms: Some(chrono::Utc::now().timestamp_millis() - 1_000),
        metadata_json: None,
    };
    let expired_count = keys_per_round / 2;
    for i in 0..expired_count {
        p.put(
            &c,
            format!("soak-expired-{i:05}").as_bytes(),
            b"x",
            &expired,
        )
        .await
        .unwrap();
    }
    assert!(
        p.get(&c, b"soak-expired-00000").await.unwrap().is_none(),
        "expired entry must read as absent"
    );
    let page = p.list(&c, "", None, 1_000).await.unwrap();
    assert!(page.rows.is_empty(), "expired entries must not list");
    assert!(page.complete);
    let files_after_expiry = kv_entry_file_count(&kv_root);
    println!(
        "OF_SOAK_SAMPLE {{\"metric\":\"of_provider_kv_live_rows_after_expiry\",\"value\":{},\"max\":0,\"round\":3}}",
        page.rows.len()
    );
    println!(
        "OF_SOAK_SAMPLE {{\"metric\":\"of_provider_kv_expired_files_on_disk\",\"value\":{files_after_expiry},\"max\":{expired_count},\"round\":3}}"
    );
    // Explicit deletes still reclaim expired files.
    for i in 0..expired_count {
        p.delete(&c, format!("soak-expired-{i:05}").as_bytes())
            .await
            .unwrap();
    }
    assert_eq!(kv_entry_file_count(&kv_root), 0);
}

#[tokio::test]
async fn r2_put_head_get_range_list_and_isolation() {
    let dir = root();
    let p = FsR2Provider::new(dir.path().join("r2"), 8 * 1024).unwrap();
    let a = r2_ctx(TENANT, "bucket-1");
    let b = r2_ctx(OTHER_TENANT, "bucket-1");
    let opt = R2PutOptions::default();
    p.put(&a, "dir/../obj", b"hello-a", &opt).await.unwrap();
    p.put(&b, "dir/../obj", b"hello-b", &opt).await.unwrap();
    // Same key, different tenant → isolated bodies (digest-named files).
    let ga = p.get(&a, "dir/../obj", None, None, None).await.unwrap();
    let gb = p.get(&b, "dir/../obj", None, None, None).await.unwrap();
    match (ga, gb) {
        (of_provider::r2::R2GetResult::Body(_, ba), of_provider::r2::R2GetResult::Body(_, bb)) => {
            assert_eq!(ba, b"hello-a");
            assert_eq!(bb, b"hello-b");
        }
        _ => panic!("both gets must return bodies"),
    }
    // head sees metadata without body read.
    let meta = p.head(&a, "dir/../obj").await.unwrap().unwrap();
    assert_eq!(meta.size, 7);
    assert_eq!(meta.key, "dir/../obj");
    // Range.
    let g = p
        .get(
            &a,
            "dir/../obj",
            Some(of_provider::r2::wire::R2Range {
                offset: Some(0),
                length: Some(5),
                suffix: None,
            }),
            None,
            None,
        )
        .await
        .unwrap();
    match g {
        of_provider::r2::R2GetResult::Body(m, body) => {
            assert_eq!(body, b"hello");
            assert!(m.range.is_some());
        }
        _ => panic!("ranged get"),
    }
    // List with delimiter collapse.
    p.put(&a, "a/x", b"1", &opt).await.unwrap();
    p.put(&a, "a/y", b"2", &opt).await.unwrap();
    p.put(&a, "b/z", b"3", &opt).await.unwrap();
    let page = p.list(&a, "", Some("/"), None, false, 100).await.unwrap();
    assert!(page.delimited_prefixes.contains(&"a/".to_string()));
    assert!(page.delimited_prefixes.contains(&"b/".to_string()));
    assert!(page.delimited_prefixes.contains(&"dir/".to_string()));
    // Oversized put fails closed.
    let err = p
        .put(&a, "huge", &vec![0u8; 9 * 1024], &opt)
        .await
        .unwrap_err();
    assert!(matches!(err, ProviderError::R2ObjectTooLarge));
    // delete.
    p.delete(&a, &["dir/../obj".to_string()]).await.unwrap();
    assert!(p.head(&a, "dir/../obj").await.unwrap().is_none());
}

/// A symlink planted at an object's digest path inside the bucket must
/// not be followed to a valid object outside the backend layout.
#[tokio::test]
async fn r2_object_symlink_is_not_followed() {
    use sha2::Digest;
    let dir = root();
    let r2_root = dir.path().join("r2");
    let p = FsR2Provider::new(r2_root.clone(), 8 * 1024).unwrap();
    let c = r2_ctx(TENANT, "bucket-1");
    p.put(&c, "obj", b"body", &R2PutOptions::default())
        .await
        .unwrap();
    let bdir = r2_root
        .join(of_securefs::segment_encode(TENANT))
        .join(of_securefs::segment_encode("bucket-1"));
    let entry = bdir.join(hex::encode(sha2::Sha256::digest(b"obj")));
    let escaped = dir.path().join("escaped-object");
    std::fs::rename(&entry, &escaped).unwrap();
    std::os::unix::fs::symlink(&escaped, &entry).unwrap();

    let err = p.get(&c, "obj", None, None, None).await.unwrap_err();
    assert!(
        matches!(err, ProviderError::R2ProviderUnavailable(_)),
        "{err:?}"
    );
    let err = p.head(&c, "obj").await.unwrap_err();
    assert!(
        matches!(err, ProviderError::R2ProviderUnavailable(_)),
        "{err:?}"
    );
}

/// #649: `list(limit=1)` must return after the first entry instead of
/// reading every object header in the bucket. Corrupt every header past
/// the first key: the previous full-bucket scan failed on the first
/// corrupt file, while the ordered index seek never touches them.
#[tokio::test]
async fn r2_list_limit_does_not_read_every_object_header() {
    use sha2::Digest;
    let dir = root();
    let r2_root = dir.path().join("r2");
    let p = FsR2Provider::new(r2_root.clone(), 8 * 1024).unwrap();
    let c = r2_ctx(TENANT, "bucket-1");
    let opt = R2PutOptions::default();
    for i in 0..64 {
        p.put(&c, &format!("obj/{i:03}"), b"v", &opt).await.unwrap();
    }
    let bdir = r2_root
        .join(of_securefs::segment_encode(TENANT))
        .join(of_securefs::segment_encode("bucket-1"));
    for i in 1..64 {
        let key = format!("obj/{i:03}");
        let path = bdir.join(hex::encode(sha2::Sha256::digest(key.as_bytes())));
        std::fs::write(&path, b"").unwrap();
    }

    let page = p.list(&c, "obj/", None, None, false, 1).await.unwrap();
    assert_eq!(page.objects.len(), 1);
    assert_eq!(page.objects[0].key, "obj/000");
    assert!(page.next_after.is_some(), "more keys remain");
}

/// A bucket written before the index existed (or whose index was
/// deleted) is rebuilt once and then listed in keyset order.
#[tokio::test]
async fn r2_list_rebuilds_missing_index() {
    let dir = root();
    let r2_root = dir.path().join("r2");
    let p = FsR2Provider::new(r2_root.clone(), 8 * 1024).unwrap();
    let c = r2_ctx(TENANT, "bucket-1");
    let opt = R2PutOptions::default();
    for key in ["a", "b", "c"] {
        p.put(&c, key, b"v", &opt).await.unwrap();
    }
    let bdir = r2_root
        .join(of_securefs::segment_encode(TENANT))
        .join(of_securefs::segment_encode("bucket-1"));
    std::fs::remove_file(bdir.join(".index")).unwrap();

    let page = p.list(&c, "", None, None, false, 10).await.unwrap();
    let keys: Vec<&str> = page.objects.iter().map(|o| o.key.as_str()).collect();
    assert_eq!(keys, ["a", "b", "c"]);
    assert!(bdir.join(".index").exists(), "list must rebuild the index");
}

/// Concurrent first writes to a bucket written before the index existed
/// all race to rebuild it (off the async runtime); exactly one rebuild
/// wins and every legacy and new key ends up listed once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_concurrent_first_put_on_legacy_bucket_converges() {
    let dir = root();
    let r2_root = dir.path().join("r2");
    let p = std::sync::Arc::new(FsR2Provider::new(r2_root.clone(), 8 * 1024).unwrap());
    let c = r2_ctx(TENANT, "bucket-1");
    let opt = R2PutOptions::default();
    for i in 0..32 {
        p.put(&c, &format!("old/{i:02}"), b"v", &opt).await.unwrap();
    }
    let bdir = r2_root
        .join(of_securefs::segment_encode(TENANT))
        .join(of_securefs::segment_encode("bucket-1"));
    std::fs::remove_file(bdir.join(".index")).unwrap();

    let mut tasks = Vec::new();
    for i in 0..8 {
        let p = p.clone();
        tasks.push(tokio::spawn(async move {
            let c = r2_ctx(TENANT, "bucket-1");
            p.put(&c, &format!("new/{i}"), b"v", &R2PutOptions::default())
                .await
                .unwrap()
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    p.delete(&c, &["old/00".to_string(), "new/0".to_string()])
        .await
        .unwrap();

    let page = p.list(&c, "", None, None, false, 100).await.unwrap();
    let keys: Vec<&str> = page.objects.iter().map(|o| o.key.as_str()).collect();
    let mut expected: Vec<String> = (1..8).map(|i| format!("new/{i}")).collect();
    expected.extend((1..32).map(|i| format!("old/{i:02}")));
    assert_eq!(keys, expected);
    assert!(page.next_after.is_none());
}

/// Delimiter pages jump over a whole common-prefix group: the cursor
/// resumes after the group's last raw key, so a prefix is never
/// returned twice across pages.
#[tokio::test]
async fn r2_list_delimiter_pages_skip_whole_groups() {
    let dir = root();
    let p = FsR2Provider::new(dir.path().join("r2"), 8 * 1024).unwrap();
    let c = r2_ctx(TENANT, "bucket-1");
    let opt = R2PutOptions::default();
    for key in ["a/1", "a/2", "a/3", "b/1", "c/1"] {
        p.put(&c, key, b"v", &opt).await.unwrap();
    }

    let first = p.list(&c, "", Some("/"), None, false, 2).await.unwrap();
    assert_eq!(first.delimited_prefixes, ["a/", "b/"]);
    let after = first.next_after.expect("more groups remain");

    let second = p
        .list(&c, "", Some("/"), Some(&after), true, 2)
        .await
        .unwrap();
    assert_eq!(second.delimited_prefixes, ["c/"]);
    assert!(second.next_after.is_none());
}

/// The per-call scan ceiling refuses a list that would otherwise walk
/// an unbounded index range.
#[tokio::test]
async fn r2_list_scan_budget_refuses_unbounded_scan() {
    let dir = root();
    let p = FsR2Provider::new(dir.path().join("r2"), 8 * 1024)
        .unwrap()
        .with_max_list_scan_keys(2);
    let c = r2_ctx(TENANT, "bucket-1");
    let opt = R2PutOptions::default();
    for i in 0..5 {
        p.put(&c, &format!("k{i}"), b"v", &opt).await.unwrap();
    }
    let err = p.list(&c, "", None, None, false, 100).await.unwrap_err();
    assert!(matches!(err, ProviderError::R2Overloaded), "{err:?}");
}

/// RV-R8 #4: an entry whose DECLARED on-disk size already overflows the
/// aggregate budget must abort the whole `get_many` — the budget trips
/// on the header stage, before value bytes are pulled.
#[tokio::test]
async fn kv_get_many_declared_size_trips_budget_on_header() {
    use base64::Engine;
    use sha2::Digest;
    let dir = root();
    let kv_root = dir.path().join("kv");
    let p = FsKvProvider::new(kv_root.clone()).unwrap();
    let c = ctx(TENANT, NS_ID);

    p.put(&c, b"ok", b"small", &KvPutOptions::default())
        .await
        .unwrap();

    // Hand-craft a valid entry header, then sparse-extend the file so
    // its value region declares ~28MiB — over the 25MiB aggregate cap
    // without writing those bytes.
    let b64 = base64::engine::general_purpose::STANDARD;
    let header = serde_json::json!({
        "key": b64.encode(b"huge"),
        "metadata": serde_json::Value::Null,
        "expiresAtMs": serde_json::Value::Null,
    });
    let hb = serde_json::to_vec(&header).unwrap();
    let ns_dir = kv_root
        .join(of_securefs::segment_encode(TENANT))
        .join(of_securefs::segment_encode(NS_ID));
    let entry = ns_dir.join(hex::encode(sha2::Sha256::digest(b"huge")));
    std::fs::create_dir_all(&ns_dir).unwrap();
    {
        let mut f = std::fs::File::create(&entry).unwrap();
        use std::io::Write;
        f.write_all(&(hb.len() as u32).to_le_bytes()).unwrap();
        f.write_all(&hb).unwrap();
        f.set_len(28 * 1024 * 1024).unwrap();
    }

    let err = p
        .get_many(&c, &[b"ok".to_vec(), b"huge".to_vec()])
        .await
        .unwrap_err();
    assert!(
        matches!(err, of_provider::error::ProviderError::KvResponseTooLarge),
        "declared oversize must trip the aggregate budget: {err:?}"
    );
}

/// SSE-C needs a remote encrypted store: the filesystem backend must
/// reject every key-bearing operation rather than pretend to encrypt.
#[tokio::test]
async fn r2_ssec_fails_closed_on_fs() {
    let dir = root();
    let p = FsR2Provider::new(dir.path().join("r2"), 8 * 1024).unwrap();
    let c = r2_ctx(TENANT, "bucket-1");
    let key = R2SsecKey::parse(&"cd".repeat(32)).unwrap();
    let put = R2PutOptions {
        ssec_key: Some(key.clone()),
        ..Default::default()
    };
    assert_eq!(
        p.put(&c, "k", b"v", &put).await,
        Err(ProviderError::R2SsecInvalid)
    );
    assert!(matches!(
        p.get(&c, "k", None, None, Some(&key)).await,
        Err(ProviderError::R2SsecInvalid)
    ));
    let create = R2MultipartCreateOptions {
        ssec_key: Some(key.clone()),
        ..Default::default()
    };
    assert!(matches!(
        p.create_multipart(&c, "k", &create).await,
        Err(ProviderError::R2SsecInvalid)
    ));
    assert_eq!(
        p.upload_part(&c, "k", "upload", 1, b"x", Some(&key)).await,
        Err(ProviderError::R2SsecInvalid)
    );
    // Plain requests still work on the same provider.
    assert!(p
        .put(&c, "k", b"v", &R2PutOptions::default())
        .await
        .unwrap()
        .is_some());
}

fn kv_ns_dir(kv_root: &std::path::Path) -> std::path::PathBuf {
    kv_root
        .join(of_securefs::segment_encode(TENANT))
        .join(of_securefs::segment_encode(NS_ID))
}

fn entry_file_count(dir: &std::path::Path) -> usize {
    std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_str().is_some_and(|n| n.len() == 64))
        .count()
}

/// #399: list pages must follow keyset order across the whole key space
/// (not just a prefix), report `complete` exactly when no further live
/// row exists, and keep working past the index chunk size.
#[tokio::test]
async fn kv_list_keyset_pages_and_completeness() {
    let dir = root();
    let p = FsKvProvider::new(dir.path().join("kv")).unwrap();
    let c = ctx(TENANT, NS_ID);
    for key in ["a/1", "a/2", "a/3", "b/1", "c"] {
        p.put(&c, key.as_bytes(), b"v", &KvPutOptions::default())
            .await
            .unwrap();
    }
    let keys = |page: of_provider::kv::KvListPage| {
        page.rows
            .into_iter()
            .map(|r| String::from_utf8(r.key).unwrap())
            .collect::<Vec<_>>()
    };
    // Prefix filter, complete.
    let page = p.list(&c, "a/", None, 10).await.unwrap();
    assert_eq!(keys(page), ["a/1", "a/2", "a/3"]);
    // Keyset resume.
    let page = p.list(&c, "a/", Some(b"a/2"), 10).await.unwrap();
    assert_eq!(keys(page), ["a/3"]);
    // Exactly `limit` live rows is a complete page.
    let page = p.list(&c, "a/", None, 3).await.unwrap();
    assert_eq!(page.rows.len(), 3);
    assert!(page.complete);
    // One live row past `limit` makes the page incomplete.
    let page = p.list(&c, "", None, 4).await.unwrap();
    assert!(!page.complete);
    assert_eq!(keys(page), ["a/1", "a/2", "a/3", "b/1"]);
    // Invalid cursors/limits are typed, matching the memory backend.
    assert!(matches!(
        p.list(&c, "", Some(&[0xffu8][..]), 10).await,
        Err(ProviderError::KvCursorInvalid)
    ));
    assert!(matches!(
        p.list(&c, "", None, 0).await,
        Err(ProviderError::KvInvalidOptions)
    ));
}

/// #399: a full pagination larger than one index scan chunk still sees
/// every key once, in ascending order, and the last page is complete.
#[tokio::test]
async fn kv_list_pagination_across_scan_chunks() {
    let dir = root();
    let p = FsKvProvider::new(dir.path().join("kv")).unwrap();
    // Hundreds of backend calls share this test request context; use a
    // longer budget so a heavily loaded CI machine cannot expire the
    // fixture before the behavior under test runs.
    let c = ctx_with_timeout(TENANT, NS_ID, 120_000);
    for i in 0..300u32 {
        let key = format!("k/{i:04}");
        p.put(&c, key.as_bytes(), b"v", &KvPutOptions::default())
            .await
            .unwrap();
    }
    let mut seen = Vec::new();
    let mut after: Option<Vec<u8>> = None;
    loop {
        let page = p.list(&c, "k/", after.as_deref(), 100).await.unwrap();
        assert!(!page.rows.is_empty());
        seen.extend(page.rows.iter().map(|r| r.key.clone()));
        if page.complete {
            break;
        }
        after = page.rows.last().map(|r| r.key.clone());
    }
    assert_eq!(seen.len(), 300);
    let expected: Vec<Vec<u8>> = (0..300u32)
        .map(|i| format!("k/{i:04}").into_bytes())
        .collect();
    assert_eq!(seen, expected);
}

/// #399: expired entries are hidden by `list` (bounded pages never scan
/// their headers), reclaimed by `get` when it touches one, and drained
/// in bounded batches by the sweep so disk usage stops growing.
#[tokio::test]
async fn kv_expired_entries_are_hidden_and_reclaimed() {
    let dir = root();
    let kv_root = dir.path().join("kv");
    let p = FsKvProvider::new(kv_root.clone()).unwrap();
    let c = ctx(TENANT, NS_ID);
    let past = KvPutOptions {
        expires_at_ms: Some(chrono::Utc::now().timestamp_millis() - 1_000),
        metadata_json: None,
    };
    for i in 0..40u32 {
        let key = format!("stale/{i:03}");
        p.put(&c, key.as_bytes(), b"x", &past).await.unwrap();
    }
    for i in 0..3u32 {
        let key = format!("live/{i}");
        p.put(&c, key.as_bytes(), b"v", &KvPutOptions::default())
            .await
            .unwrap();
    }
    let ns_dir = kv_ns_dir(&kv_root);
    assert_eq!(entry_file_count(&ns_dir), 43);

    // Expired rows are filtered by the index, so a small page is
    // complete and only live keys are returned.
    let page = p.list(&c, "", None, 10).await.unwrap();
    assert_eq!(
        page.rows
            .iter()
            .map(|r| String::from_utf8(r.key.clone()).unwrap())
            .collect::<Vec<_>>(),
        ["live/0", "live/1", "live/2"]
    );
    assert!(page.complete);

    // A `get` that finds an expired entry reclaims it in place.
    assert!(p.get(&c, b"stale/000").await.unwrap().is_none());
    assert_eq!(entry_file_count(&ns_dir), 42);

    // The sweep is bounded per namespace per pass.
    let report = p.sweep_expired(10).unwrap();
    assert_eq!(report.entries, 10);
    assert_eq!(entry_file_count(&ns_dir), 32);

    // Draining the rest reclaims exactly the remaining 29 entries.
    let mut total = 10;
    loop {
        let report = p.sweep_expired(1_000).unwrap();
        if report.entries == 0 {
            break;
        }
        total += report.entries;
    }
    assert_eq!(total, 39);
    assert_eq!(entry_file_count(&ns_dir), 3);
    // Live keys are untouched.
    let page = p.list(&c, "", None, 10).await.unwrap();
    assert_eq!(page.rows.len(), 3);
    assert!(page.complete);
}

/// #399: an overwrite must replace the index expiry too, or a key
/// updated from a TTL to persistent would disappear from `list` (and be
/// swept) at the old deadline.
#[tokio::test]
async fn kv_overwrite_replaces_index_expiry() {
    let dir = root();
    let p = FsKvProvider::new(dir.path().join("kv")).unwrap();
    let c = ctx(TENANT, NS_ID);
    let past = KvPutOptions {
        expires_at_ms: Some(chrono::Utc::now().timestamp_millis() - 1_000),
        metadata_json: None,
    };
    p.put(&c, b"k", b"old", &past).await.unwrap();
    p.put(&c, b"k", b"new", &KvPutOptions::default())
        .await
        .unwrap();
    let page = p.list(&c, "", None, 10).await.unwrap();
    assert_eq!(page.rows.len(), 1);
    assert!(page.complete);
    assert_eq!(p.sweep_expired(1_000).unwrap().entries, 0);
    assert_eq!(p.get(&c, b"k").await.unwrap().unwrap().value, b"new");
}

/// #399: a namespace written by an older release has entry files but no
/// index; the first list rebuilds the index, and a row whose entry file
/// vanished is hidden and dropped instead of resurfacing forever.
#[tokio::test]
async fn kv_list_rebuilds_missing_index_and_drops_dead_rows() {
    use std::os::unix::fs::PermissionsExt;
    let dir = root();
    let kv_root = dir.path().join("kv");
    let p = FsKvProvider::new(kv_root.clone()).unwrap();
    let c = ctx(TENANT, NS_ID);
    for key in ["k1", "k2", "k3"] {
        p.put(&c, key.as_bytes(), b"v", &KvPutOptions::default())
            .await
            .unwrap();
    }
    let ns_dir = kv_ns_dir(&kv_root);
    let index_path = ns_dir.join(".index");
    assert_eq!(
        std::fs::metadata(&index_path).unwrap().permissions().mode() & 0o777,
        0o600,
        "the index holds keys and must stay owner-only"
    );

    // Pre-index namespace: files remain, the index is gone.
    std::fs::remove_file(&index_path).unwrap();
    let page = p.list(&c, "", None, 10).await.unwrap();
    assert_eq!(
        page.rows
            .iter()
            .map(|r| String::from_utf8(r.key.clone()).unwrap())
            .collect::<Vec<_>>(),
        ["k1", "k2", "k3"]
    );
    assert!(page.complete);
    assert!(index_path.exists(), "list must rebuild the index");
    // The orphan scan must not mistake files a rebuild just indexed for
    // files with no row.
    let report = p.sweep_expired(1_000).unwrap();
    assert_eq!(report.orphans, 0);
    assert_eq!(report.entries, 0);

    // An entry removed behind the backend's back is hidden, and its
    // stale index row is dropped (no phantom on the next page).
    use sha2::Digest;
    let entry = ns_dir.join(hex::encode(sha2::Sha256::digest(b"k2")));
    std::fs::remove_file(&entry).unwrap();
    for _ in 0..2 {
        let page = p.list(&c, "", None, 10).await.unwrap();
        assert_eq!(
            page.rows
                .iter()
                .map(|r| String::from_utf8(r.key.clone()).unwrap())
                .collect::<Vec<_>>(),
            ["k1", "k3"]
        );
    }
}

/// #399: `delete` and `put` of the same key must serialize on the index
/// lock. An unlink outside the lock could land before a concurrent put's
/// write while the row delete landed after its commit, leaving an entry
/// `get` returns but `list` never shows again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kv_delete_racing_put_keeps_get_and_list_consistent() {
    let dir = root();
    let p = std::sync::Arc::new(FsKvProvider::new(dir.path().join("kv")).unwrap());
    // The repeated race iterations share this test request context too.
    let c = ctx_with_timeout(TENANT, NS_ID, 120_000);
    // Create the index first so every delete takes the indexed path.
    p.put(&c, b"seed", b"v", &KvPutOptions::default())
        .await
        .unwrap();
    for i in 0..200u32 {
        let (pp, pd) = (p.clone(), p.clone());
        let (cp, cd) = (ctx(TENANT, NS_ID), ctx(TENANT, NS_ID));
        let put = tokio::spawn(async move {
            pp.put(&cp, b"race", b"v", &KvPutOptions::default())
                .await
                .unwrap()
        });
        let del = tokio::spawn(async move { pd.delete(&cd, b"race").await.unwrap() });
        put.await.unwrap();
        del.await.unwrap();
        let present = p.get(&c, b"race").await.unwrap().is_some();
        let listed = p
            .list(&c, "race", None, 10)
            .await
            .unwrap()
            .rows
            .iter()
            .any(|r| r.key == b"race");
        assert_eq!(present, listed, "iteration {i}: get/list disagree");
    }
}

/// #607: a `list` that observes a stale row (entry file externally
/// removed, index row left behind) must not drop that row when a
/// concurrent `put` rewrote the same key -- with the same `None`
/// expiry every persistent rewrite carries -- between the scan and
/// the cleanup. The rewrite is live by the time both operations
/// finish, so `get` and `list` must both see it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kv_list_stale_cleanup_racing_put_keeps_live_row() {
    use sha2::Digest;
    let dir = root();
    let kv_root = dir.path().join("kv");
    let p = std::sync::Arc::new(FsKvProvider::new(kv_root.clone()).unwrap());
    let c = ctx(TENANT, NS_ID);
    // Create the index first so the stale row below is an index row
    // the cleanup can (wrongly) delete.
    p.put(&c, b"seed", b"v", &KvPutOptions::default())
        .await
        .unwrap();
    let ns_dir = kv_ns_dir(&kv_root);
    let entry = ns_dir.join(hex::encode(sha2::Sha256::digest(b"race")));
    for i in 0..100u32 {
        // Live persistent row, then its file vanishes behind the
        // backend's back: the exact stale state `list` collects for
        // cleanup.
        p.put(&c, b"race", b"old", &KvPutOptions::default())
            .await
            .unwrap();
        std::fs::remove_file(&entry).unwrap();

        let (pl, pp) = (p.clone(), p.clone());
        let (cl, cp) = (ctx(TENANT, NS_ID), ctx(TENANT, NS_ID));
        let list = tokio::spawn(async move { pl.list(&cl, "race", None, 10).await });
        let put =
            tokio::spawn(
                async move { pp.put(&cp, b"race", b"new", &KvPutOptions::default()).await },
            );
        list.await.unwrap().unwrap();
        put.await.unwrap().unwrap();

        // The put completed, so the key is live: `list` must still
        // see it, exactly as `get` does.
        assert_eq!(
            p.get(&c, b"race").await.unwrap().unwrap().value,
            b"new",
            "iteration {i}: rewritten value must stay readable"
        );
        let page = p.list(&c, "race", None, 10).await.unwrap();
        assert!(
            page.rows.iter().any(|r| r.key == b"race"),
            "iteration {i}: live key vanished from list after stale cleanup raced its rewrite"
        );
    }
}

/// #399: one corrupt entry file must neither make the namespace
/// unindexable (failing every later `put`/`list`) nor pin the head of
/// the expired range so the sweep stalls on it forever.
#[tokio::test]
async fn kv_corrupt_entry_does_not_break_rebuild_or_sweep() {
    use sha2::Digest;
    let dir = root();
    let kv_root = dir.path().join("kv");
    let p = FsKvProvider::new(kv_root.clone()).unwrap();
    let c = ctx(TENANT, NS_ID);
    let past = KvPutOptions {
        expires_at_ms: Some(chrono::Utc::now().timestamp_millis() - 1_000),
        metadata_json: None,
    };
    p.put(&c, b"live", b"v", &KvPutOptions::default())
        .await
        .unwrap();
    p.put(&c, b"stale/bad", b"x", &past).await.unwrap();
    p.put(&c, b"stale/ok", b"x", &past).await.unwrap();
    let ns_dir = kv_ns_dir(&kv_root);
    let bad = ns_dir.join(hex::encode(sha2::Sha256::digest(b"stale/bad")));
    let ok = ns_dir.join(hex::encode(sha2::Sha256::digest(b"stale/ok")));
    // Truncated header: unreadable, whatever the sweep order.
    std::fs::write(&bad, b"\x01").unwrap();

    // One-entry passes: the corrupt row must not be retried forever
    // ahead of the healthy expired entry.
    for _ in 0..2 {
        let report = p.sweep_expired(1).unwrap();
        assert_eq!(report.failed, 0);
    }
    assert!(!ok.exists(), "healthy expired entry reclaimed");
    assert_eq!(p.sweep_expired(1_000).unwrap().failed, 0);

    // A rebuild over the corrupt file still indexes everything else,
    // and writes keep working.
    std::fs::remove_file(ns_dir.join(".index")).unwrap();
    p.put(&c, b"after", b"v", &KvPutOptions::default())
        .await
        .unwrap();
    let page = p.list(&c, "", None, 10).await.unwrap();
    assert_eq!(
        page.rows
            .iter()
            .map(|r| String::from_utf8(r.key.clone()).unwrap())
            .collect::<Vec<_>>(),
        ["after", "live"]
    );
    assert!(page.complete);
}

/// Write one entry file directly, bypassing the index, so a test can
/// create the file/row expiry drift a put leaves when it writes the
/// file but its index row commit fails.
fn write_raw_entry(ns_dir: &std::path::Path, key: &[u8], value: &[u8], expires_at_ms: Option<i64>) {
    use base64::Engine;
    use sha2::Digest;
    let b64 = base64::engine::general_purpose::STANDARD;
    let header = serde_json::json!({
        "key": b64.encode(key),
        "metadata": serde_json::Value::Null,
        "expiresAtMs": expires_at_ms,
    });
    let hb = serde_json::to_vec(&header).unwrap();
    let mut body = Vec::new();
    body.extend_from_slice(&(hb.len() as u32).to_le_bytes());
    body.extend_from_slice(&hb);
    body.extend_from_slice(value);
    std::fs::create_dir_all(ns_dir).unwrap();
    std::fs::write(ns_dir.join(hex::encode(sha2::Sha256::digest(key))), body).unwrap();
}

/// #631: an entry file that expired under an index row still saying it
/// was live is dropped by `list`. The row must not go alone: the file
/// stays readable by `get` and is never visited by `list` or the expiry
/// sweep (both walk index rows), so it would sit on disk forever.
#[tokio::test]
async fn kv_list_unlinks_expired_entry_file_with_its_row() {
    let dir = root();
    let kv_root = dir.path().join("kv");
    let p = FsKvProvider::new(kv_root.clone()).unwrap();
    let c = ctx(TENANT, NS_ID);
    p.put(&c, b"stale", b"v", &KvPutOptions::default())
        .await
        .unwrap();
    let ns_dir = kv_ns_dir(&kv_root);
    assert_eq!(entry_file_count(&ns_dir), 1);

    // The index row still says persistent; only the file says expired.
    write_raw_entry(
        &ns_dir,
        b"stale",
        b"v",
        Some(chrono::Utc::now().timestamp_millis() - 1_000),
    );

    let page = p.list(&c, "", None, 10).await.unwrap();
    assert!(page.rows.is_empty());
    assert!(page.complete);
    assert_eq!(
        entry_file_count(&ns_dir),
        0,
        "the expired value file must be unlinked with its row"
    );
    assert!(p.get(&c, b"stale").await.unwrap().is_none());
    // Both are gone: nothing resurfaces on a later page.
    let page = p.list(&c, "", None, 10).await.unwrap();
    assert!(page.rows.is_empty());
    assert!(page.complete);
}

/// #631: the sweep also reclaims entry files that no index row names.
/// A failed put can leave one (the file is written inside the index
/// transaction, before the row commits), and nothing else ever reaches
/// it: `get` can read it, but `list` and the expiry sweep walk rows.
/// The pass is bounded per call and resumes where it stopped.
#[tokio::test]
async fn kv_sweep_reclaims_entry_files_without_an_index_row() {
    use sha2::Digest;
    let dir = root();
    let kv_root = dir.path().join("kv");
    let p = FsKvProvider::new(kv_root.clone()).unwrap();
    let c = ctx(TENANT, NS_ID);
    p.put(&c, b"live", b"v", &KvPutOptions::default())
        .await
        .unwrap();
    let ns_dir = kv_ns_dir(&kv_root);

    // Three files the index never saw: one live-shaped, one expired and
    // one whose header is corrupt.
    write_raw_entry(&ns_dir, b"ghost-live", b"g", None);
    write_raw_entry(
        &ns_dir,
        b"ghost-stale",
        b"g",
        Some(chrono::Utc::now().timestamp_millis() - 1_000),
    );
    let corrupt = ns_dir.join(hex::encode(sha2::Sha256::digest(b"ghost-corrupt")));
    std::fs::write(&corrupt, b"\x01").unwrap();
    assert_eq!(entry_file_count(&ns_dir), 4);

    // One directory entry consumed per call: the resumable scan also
    // steps over the index's own files, so a full cycle takes at most one
    // pass per directory entry (plus the lookahead). No pass may remove
    // more than one file, and none may remove the live entry.
    let max_passes = std::fs::read_dir(&ns_dir).unwrap().count() + 1;
    let mut orphans = 0;
    let mut passes = 0;
    while orphans < 3 {
        assert!(
            passes < max_passes,
            "orphan scan did not finish within {max_passes} passes"
        );
        let report = p.sweep_expired(1).unwrap();
        assert_eq!(report.failed, 0);
        assert!(report.orphans <= 1, "one file examined per pass");
        orphans += report.orphans;
        passes += 1;
    }
    assert_eq!(orphans, 3);
    assert_eq!(entry_file_count(&ns_dir), 1);
    for key in [&b"ghost-live"[..], b"ghost-stale", b"ghost-corrupt"] {
        assert!(
            !ns_dir.join(hex::encode(sha2::Sha256::digest(key))).exists(),
            "{:?} was left on disk",
            String::from_utf8_lossy(key)
        );
    }
    assert!(p.get(&c, b"live").await.unwrap().is_some());
    let page = p.list(&c, "", None, 10).await.unwrap();
    assert_eq!(
        page.rows
            .iter()
            .map(|r| String::from_utf8(r.key.clone()).unwrap())
            .collect::<Vec<_>>(),
        ["live"]
    );
    assert!(page.complete);
}

/// #830: the orphan scan exposes the cost metrics operators need to
/// separate directory enumeration, header reads, batch latency and full
/// cursor-cycle time.
#[tokio::test]
async fn kv_orphan_sweep_reports_scan_cost_metrics() {
    let dir = root();
    let kv_root = dir.path().join("kv");
    let p = FsKvProvider::new(kv_root.clone()).unwrap();
    let c = ctx(TENANT, NS_ID);
    p.put(&c, b"live", b"v", &KvPutOptions::default())
        .await
        .unwrap();
    write_raw_entry(&kv_ns_dir(&kv_root), b"ghost", b"g", None);

    let report = p.sweep_expired(10).unwrap();
    assert_eq!(report.orphans, 1);

    let rendered = of_provider::metrics::registry().render();
    let has_series = |name: &str| {
        rendered.lines().any(|line| {
            line.starts_with(name)
                && line
                    .as_bytes()
                    .get(name.len())
                    .is_some_and(|c| matches!(c, b' ' | b'{'))
        })
    };
    for name in [
        "of_provider_kv_orphan_scan_entries_enumerated_total",
        "of_provider_kv_orphan_scan_headers_read_total",
        "of_provider_kv_orphan_scan_last_cursor_wrap_time_seconds",
        "of_provider_kv_orphan_scan_retained_streams",
    ] {
        assert!(has_series(name), "missing series for {name}\n{rendered}");
    }
    for name in [
        "of_provider_kv_orphan_sweep_duration_ms",
        "of_provider_kv_orphan_scan_cursor_wrap_seconds",
    ] {
        let count = format!("{name}_count");
        assert!(has_series(&count), "missing series for {count}\n{rendered}");
    }
}

/// #623: a missing index must not let a list or put scan the whole
/// legacy namespace after the binding deadline is already spent. The
/// refused put must not write its entry, and the rebuild must stay
/// incomplete so a later in-deadline request can finish it.
#[tokio::test]
async fn kv_index_rebuild_honors_the_binding_deadline() {
    let dir = root();
    let kv_root = dir.path().join("kv");
    let p = FsKvProvider::new(kv_root.clone()).unwrap();
    let c = ctx(TENANT, NS_ID);
    for key in ["k1", "k2", "k3"] {
        p.put(&c, key.as_bytes(), b"v", &KvPutOptions::default())
            .await
            .unwrap();
    }
    let ns_dir = kv_ns_dir(&kv_root);
    let index_path = ns_dir.join(".index");
    std::fs::remove_file(&index_path).unwrap();

    let expired = ctx_with_timeout(TENANT, NS_ID, 0);
    let err = p
        .put(&expired, b"late", b"v", &KvPutOptions::default())
        .await
        .unwrap_err();
    assert!(matches!(err, ProviderError::KvBusy), "got {err:?}");
    assert!(
        p.get(&c, b"late").await.unwrap().is_none(),
        "an out-of-deadline put must be refused before writing the entry"
    );

    let err = p.list(&expired, "", None, 10).await.unwrap_err();
    assert!(matches!(err, ProviderError::KvBusy), "got {err:?}");
    if index_path.exists() {
        let conn = rusqlite::Connection::open(&index_path).unwrap();
        let version: i64 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();
        assert_eq!(version, 0, "the rebuild must not complete out of deadline");
    }

    let page = p.list(&c, "", None, 10).await.unwrap();
    assert_eq!(
        page.rows
            .iter()
            .map(|r| String::from_utf8(r.key.clone()).unwrap())
            .collect::<Vec<_>>(),
        ["k1", "k2", "k3"]
    );
    assert!(page.complete);
}
