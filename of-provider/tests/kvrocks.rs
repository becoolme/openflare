//! Kvrocks integration tests — `#[ignore]` by default; only run when
//! `OF_TEST_KVROCKS_URL` points at a scratch Kvrocks/Redis instance.
//! These never run in local `cargo test`.

mod support;

use of_provider::context::ResourceKind;
use of_provider::kv::{KvProvider, KvPutOptions, KvrocksKvProvider};
use support::*;

fn ctx() -> of_provider::BindingContext {
    let f = fixture();
    let store = store_with(
        &f,
        &desired(
            7,
            vec![tenant(
                TENANT,
                vec![worker(
                    WORKER,
                    VERSION,
                    DIGEST,
                    vec![kv_binding("KV", NS_ID)],
                )],
            )],
        ),
        7,
    );
    let auth = authorizer(store, 30_000);
    authorize(
        &auth,
        TENANT,
        &identity(WORKER, "KV", WORKER, VERSION, DIGEST, NS_ID, 7),
        ResourceKind::Kv,
    )
    .unwrap()
}

#[tokio::test]
#[ignore = "requires OF_TEST_KVROCKS_URL"]
async fn kvrocks_round_trip() {
    let Ok(url) = std::env::var("OF_TEST_KVROCKS_URL") else {
        eprintln!("skip: OF_TEST_KVROCKS_URL not set");
        return;
    };
    let client = redis::Client::open(url).unwrap();
    let conn = client.get_multiplexed_tokio_connection().await.unwrap();
    let provider = KvrocksKvProvider::new(conn);
    let ctx = ctx();
    let options = KvPutOptions {
        expires_at_ms: Some(chrono::Utc::now().timestamp_millis() + 60_000),
        metadata_json: Some(b"{\"m\":1}".to_vec()),
    };
    provider
        .put(&ctx, b"it-key", b"it-value", &options)
        .await
        .unwrap();
    let entry = provider.get(&ctx, b"it-key").await.unwrap().unwrap();
    assert_eq!(entry.value, b"it-value");
    assert_eq!(
        entry.metadata_json.as_deref(),
        Some(b"{\"m\":1}".as_slice())
    );
    let page = provider.list(&ctx, "it-", None, 10).await.unwrap();
    assert_eq!(page.rows.len(), 1);
    provider.delete(&ctx, b"it-key").await.unwrap();
    assert!(provider.get(&ctx, b"it-key").await.unwrap().is_none());
}

/// #673: purge drains only the namespace's authoritative lex index — it
/// never scans the shared keyspace — and a sibling namespace under the
/// same tenant is untouched.
#[tokio::test]
#[ignore = "requires OF_TEST_KVROCKS_URL"]
async fn kvrocks_purge_is_index_bounded_and_scoped() {
    use of_provider::kv::KvDataBackend;

    let Ok(url) = std::env::var("OF_TEST_KVROCKS_URL") else {
        eprintln!("skip: OF_TEST_KVROCKS_URL not set");
        return;
    };
    let client = redis::Client::open(url).unwrap();
    let conn = client.get_multiplexed_tokio_connection().await.unwrap();
    let provider = KvrocksKvProvider::new(conn);

    let uniq = chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default();
    let ns = format!("ofkv_purge{uniq}");
    let sibling = format!("ofkv_purge{uniq}sib");
    let options = KvPutOptions {
        expires_at_ms: None,
        metadata_json: None,
    };
    for i in 0..5 {
        provider
            .data_put(TENANT, &ns, format!("k{i}").as_bytes(), b"v", &options)
            .await
            .unwrap();
    }
    provider
        .data_put(TENANT, &sibling, b"keep", b"v", &options)
        .await
        .unwrap();

    // Budget 3 of 5: the first pass drains three index members, the
    // second drains the rest.
    let first = provider.purge_namespace(TENANT, &ns, 3).await.unwrap();
    assert!(!first.complete);
    assert_eq!(first.deleted, 3);
    let second = provider.purge_namespace(TENANT, &ns, 3).await.unwrap();
    assert!(second.complete);
    assert_eq!(second.deleted, 2);

    for i in 0..5 {
        assert!(provider
            .data_get(TENANT, &ns, format!("k{i}").as_bytes())
            .await
            .unwrap()
            .is_none());
    }
    assert!(
        provider
            .data_get(TENANT, &sibling, b"keep")
            .await
            .unwrap()
            .is_some(),
        "sibling namespace survived the purge"
    );

    let sibling_purge = provider
        .purge_namespace(TENANT, &sibling, 10)
        .await
        .unwrap();
    assert!(sibling_purge.complete);
    assert_eq!(sibling_purge.deleted, 1);
}

/// #637: the sweep removes expired expiry-index members together with
/// their lex-index row, keeps persistent keys out of the expiry index,
/// and adopts members written by older releases (which kept the expiry
/// only in the hash) while dropping legacy rows whose hash is gone.
#[tokio::test]
#[ignore = "requires OF_TEST_KVROCKS_URL"]
async fn kvrocks_sweep_reaps_expired_index_members() {
    use of_provider::encoding::segment_encode;
    use redis::AsyncCommands;

    let Ok(url) = std::env::var("OF_TEST_KVROCKS_URL") else {
        eprintln!("skip: OF_TEST_KVROCKS_URL not set");
        return;
    };
    let client = redis::Client::open(url).unwrap();
    let mut conn = client.get_multiplexed_tokio_connection().await.unwrap();
    let provider = KvrocksKvProvider::new(conn.clone());
    let ctx = ctx();
    let uniq = format!(
        "sweep-{}-",
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
    );
    let now = chrono::Utc::now().timestamp_millis();
    let expired = format!("{uniq}expired");
    let persistent = format!("{uniq}persistent");
    let legacy_live = format!("{uniq}legacy-live");
    let legacy_expired = format!("{uniq}legacy-expired");
    provider
        .put(
            &ctx,
            expired.as_bytes(),
            b"v",
            &KvPutOptions {
                expires_at_ms: Some(now + 50),
                metadata_json: None,
            },
        )
        .await
        .unwrap();
    provider
        .put(
            &ctx,
            persistent.as_bytes(),
            b"v",
            &KvPutOptions {
                expires_at_ms: None,
                metadata_json: None,
            },
        )
        .await
        .unwrap();
    // Pre-upgrade layout: lex-index score 0 and the expiry only in the
    // hash. One row is still live, one already expired.
    let t = segment_encode(TENANT);
    let n = segment_encode(NS_ID);
    let ikey = format!("of:kx:{t}:{n}");
    let eikey = format!("of:ke:{t}:{n}");
    for (key, expires, value) in [
        (&legacy_live, now + 60_000, b"live".as_slice()),
        (&legacy_expired, now - 1_000, b"dead".as_slice()),
    ] {
        let ekey = format!("of:kv:{t}:{n}:{key}");
        conn.hset::<_, _, _, ()>(&ekey, "v", value).await.unwrap();
        conn.hset::<_, _, _, ()>(&ekey, "e", expires.to_string())
            .await
            .unwrap();
        conn.zadd::<_, _, _, ()>(&ikey, key.as_bytes(), 0.0)
            .await
            .unwrap();
    }

    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    let report = provider.sweep_expired(64).await.unwrap();
    assert!(report.reaped >= 2, "expired rows are reaped: {report:?}");

    let expired_lex: Option<f64> = conn.zscore(&ikey, expired.as_bytes()).await.unwrap();
    let expired_score: Option<f64> = conn.zscore(&eikey, expired.as_bytes()).await.unwrap();
    assert!(
        expired_lex.is_none() && expired_score.is_none(),
        "expired key leaves both indexes"
    );
    let persistent_lex: Option<f64> = conn.zscore(&ikey, persistent.as_bytes()).await.unwrap();
    let persistent_score: Option<f64> = conn.zscore(&eikey, persistent.as_bytes()).await.unwrap();
    assert!(
        persistent_lex.is_some() && persistent_score.is_none(),
        "persistent key stays in the lex index only"
    );
    let legacy_lex: Option<f64> = conn.zscore(&ikey, legacy_live.as_bytes()).await.unwrap();
    let legacy_score: Option<f64> = conn.zscore(&eikey, legacy_live.as_bytes()).await.unwrap();
    assert!(legacy_lex.is_some(), "live legacy row stays indexed");
    assert!(
        legacy_score.is_some_and(|s| s > now as f64),
        "live legacy row gains an expiry score: {legacy_score:?}"
    );
    let dead_lex: Option<f64> = conn.zscore(&ikey, legacy_expired.as_bytes()).await.unwrap();
    assert!(dead_lex.is_none(), "expired legacy row is dropped");

    provider.delete(&ctx, persistent.as_bytes()).await.unwrap();
    provider.delete(&ctx, legacy_live.as_bytes()).await.unwrap();
    let deleted_lex: Option<f64> = conn.zscore(&ikey, legacy_live.as_bytes()).await.unwrap();
    let deleted_expiry: Option<f64> = conn.zscore(&eikey, legacy_live.as_bytes()).await.unwrap();
    assert!(
        deleted_lex.is_none() && deleted_expiry.is_none(),
        "delete removes both index entries"
    );
}
