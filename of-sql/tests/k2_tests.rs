//! K2 stream adversarial tests: CF produce/consume/ack/nack/extend semantics,
//! subscription lifecycle, wire endpoint validation, drop/tombstone, and
//! lease-expiry recovery — mirroring queue_tests.rs coverage.

use of_sql::clock::Clock;
use of_sql::engine::EngineRegistry;
use of_sql::k2::{
    K2Error, K2Reaper, K2Record, SqliteK2Backend, StreamId, BATCH_MAX_RECORDS, LEASE_MS,
    RECORD_MAX_BYTES,
};
use of_sql::wire::{self, AppState};
use std::sync::Arc;
use tempfile::TempDir;

fn sid() -> StreamId {
    StreamId::parse(&"ab".repeat(16)).unwrap()
}

fn backend(tmp: &TempDir) -> (Arc<EngineRegistry>, SqliteK2Backend) {
    let reg = Arc::new(EngineRegistry::new(tmp.path().join("dbs")));
    let be = SqliteK2Backend::new(reg.clone());
    (reg, be)
}

fn lease_count(tmp: &TempDir, stream: &StreamId, sub_id: &str) -> i64 {
    let db_root = tmp.path().join("dbs");
    let k2_root = of_sql::paths::k2_root_for(&db_root);
    let leaf = of_sql::paths::derive_db_dir_readonly(&k2_root, stream.as_str())
        .unwrap()
        .expect("stream database directory");
    let conn = rusqlite::Connection::open(leaf.join("db.sqlite")).unwrap();
    conn.query_row(
        "SELECT COUNT(*) FROM _of_k2_leases WHERE sub_id=?1",
        rusqlite::params![sub_id],
        |r| r.get(0),
    )
    .unwrap()
}

fn k2_record(content: &[u8]) -> K2Record {
    K2Record {
        content: content.to_vec(),
        headers: "{}".into(),
    }
}

async fn oneshot(
    app: axum::Router,
    method: &str,
    uri: &str,
    body: serde_json::Value,
) -> (u16, serde_json::Value) {
    use tower::ServiceExt;
    let req = axum::http::Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .body(axum::body::Body::from(body.to_string()))
        .unwrap();
    let res = app.oneshot(req).await.unwrap();
    let status = res.status().as_u16();
    let bytes = axum::body::to_bytes(res.into_body(), 16 << 20)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::json!({})),
    )
}

// ---------- wire endpoints ----------

#[tokio::test]
async fn wire_full_cycle_produce_consume_ack_nack() {
    let tmp = TempDir::new().unwrap();
    let app = wire::app(AppState::new(tmp.path().join("dbs"), [7u8; 32]));
    let s = "ab".repeat(16);

    // subscribe (earliest)
    let (code, body) = oneshot(
        app.clone(),
        "POST",
        &format!("/streams/{s}/subscribe"),
        serde_json::json!({"name":"c","startAt":"earliest"}),
    )
    .await;
    assert_eq!(
        (code, body["success"].as_bool()),
        (200, Some(true)),
        "{body}"
    );
    let sub = body["subscription"]["id"].as_str().unwrap().to_string();

    // produce 3 records (hex content + headers)
    let (code, body) = oneshot(
        app.clone(),
        "POST",
        &format!("/streams/{s}/produce"),
        serde_json::json!({"records":[
            {"content":hex::encode(b"r1"),"headers":{"k":"v"}},
            {"content":hex::encode(b"r2")},
            {"content":hex::encode(b"r3"),"headers":{"a":"b","c":"d"}},
        ]}),
    )
    .await;
    assert_eq!((code, body["produced"].as_u64()), (200, Some(3)), "{body}");

    // consume 2 → leased batch w1
    let (code, body) = oneshot(
        app.clone(),
        "POST",
        &format!("/streams/{s}/consume"),
        serde_json::json!({"subscriptionId":sub,"workerId":"w1","maxRecords":2}),
    )
    .await;
    assert_eq!(
        (code, body["success"].as_bool()),
        (200, Some(true)),
        "{body}"
    );
    let batch = &body["batch"];
    let bid = batch["batchId"].as_str().unwrap().to_string();
    assert_eq!(batch["records"].as_array().unwrap().len(), 2);
    assert_eq!(
        hex::decode(batch["records"][0]["content"].as_str().unwrap()).unwrap(),
        b"r1"
    );
    assert_eq!(batch["records"][0]["headers"]["k"], "v");
    assert!(batch["leasedUntilMs"].as_i64().unwrap() > 0);

    // w1 re-consume replays the same batch (CF recovery)
    let (_, body) = oneshot(
        app.clone(),
        "POST",
        &format!("/streams/{s}/consume"),
        serde_json::json!({"subscriptionId":sub,"workerId":"w1","maxRecords":10}),
    )
    .await;
    assert_eq!(body["batch"]["batchId"].as_str().unwrap(), bid);

    // w2 gets the next record only
    let (_, body) = oneshot(
        app.clone(),
        "POST",
        &format!("/streams/{s}/consume"),
        serde_json::json!({"subscriptionId":sub,"workerId":"w2","maxRecords":10}),
    )
    .await;
    let bid2 = body["batch"]["batchId"].as_str().unwrap().to_string();
    assert_eq!(body["batch"]["records"].as_array().unwrap().len(), 1);
    assert_eq!(
        hex::decode(body["batch"]["records"][0]["content"].as_str().unwrap()).unwrap(),
        b"r3"
    );

    // ack w1; nack w2 → r3 redelivers to w3
    let (code, _) = oneshot(
        app.clone(),
        "POST",
        &format!("/streams/{s}/ack"),
        serde_json::json!({"subscriptionId":sub,"batchId":bid}),
    )
    .await;
    assert_eq!(code, 200);
    let (code, _) = oneshot(
        app.clone(),
        "POST",
        &format!("/streams/{s}/nack"),
        serde_json::json!({"subscriptionId":sub,"batchId":bid2}),
    )
    .await;
    assert_eq!(code, 200);
    let (_, body) = oneshot(
        app.clone(),
        "POST",
        &format!("/streams/{s}/consume"),
        serde_json::json!({"subscriptionId":sub,"workerId":"w3","maxRecords":10}),
    )
    .await;
    assert_eq!(body["batch"]["records"].as_array().unwrap().len(), 1);
    assert_eq!(
        hex::decode(body["batch"]["records"][0]["content"].as_str().unwrap()).unwrap(),
        b"r3"
    );

    // ack is idempotent: same batch, unknown batch → success
    let bid3 = body["batch"]["batchId"].as_str().unwrap().to_string();
    let (code, _) = oneshot(
        app.clone(),
        "POST",
        &format!("/streams/{s}/ack"),
        serde_json::json!({"subscriptionId":sub,"batchId":bid3}),
    )
    .await;
    assert_eq!(code, 200);
    let (code, _) = oneshot(
        app.clone(),
        "POST",
        &format!("/streams/{s}/ack"),
        serde_json::json!({"subscriptionId":sub,"batchId":bid3}),
    )
    .await;
    assert_eq!(code, 200);
    let (code, _) = oneshot(
        app.clone(),
        "POST",
        &format!("/streams/{s}/ack"),
        serde_json::json!({"subscriptionId":sub,"batchId":"nonexistent"}),
    )
    .await;
    assert_eq!(code, 200);

    // all acked → empty batch
    let (_, body) = oneshot(
        app.clone(),
        "POST",
        &format!("/streams/{s}/consume"),
        serde_json::json!({"subscriptionId":sub,"workerId":"w4","maxRecords":10}),
    )
    .await;
    assert!(body["batch"]["batchId"].is_null());
    assert_eq!(body["batch"]["records"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn wire_consume_delivers_100kib_record_with_batch_id() {
    let tmp = TempDir::new().unwrap();
    let app = wire::app(AppState::new(tmp.path().join("dbs"), [7u8; 32]));
    let s = "cd".repeat(16);

    let (_, body) = oneshot(
        app.clone(),
        "POST",
        &format!("/streams/{s}/subscribe"),
        serde_json::json!({"name":"c","startAt":"earliest"}),
    )
    .await;
    let sub = body["subscription"]["id"].as_str().unwrap().to_string();
    let (code, body) = oneshot(
        app.clone(),
        "POST",
        &format!("/streams/{s}/consume"),
        serde_json::json!({"subscriptionId":sub,"workerId":"empty","maxRecords":1}),
    )
    .await;
    assert_eq!(
        (code, body["success"].as_bool()),
        (200, Some(true)),
        "{body}"
    );
    assert!(body["batch"]["batchId"].is_null(), "{body}");
    assert!(body["batch"]["leasedUntilMs"].is_null(), "{body}");
    assert_eq!(body["batch"]["records"].as_array().unwrap().len(), 0);

    let content = vec![b'x'; 100 * 1024];
    let (code, body) = oneshot(
        app.clone(),
        "POST",
        &format!("/streams/{s}/produce"),
        serde_json::json!({"records":[{"content":hex::encode(&content)}]}),
    )
    .await;
    assert_eq!(
        (code, body["success"].as_bool()),
        (200, Some(true)),
        "{body}"
    );

    let (code, body) = oneshot(
        app,
        "POST",
        &format!("/streams/{s}/consume"),
        serde_json::json!({"subscriptionId":sub,"workerId":"w","maxRecords":1}),
    )
    .await;
    assert_eq!(
        (code, body["success"].as_bool()),
        (200, Some(true)),
        "{body}"
    );
    assert!(body["batch"]["batchId"].is_string(), "{body}");
    assert_eq!(
        hex::decode(body["batch"]["records"][0]["content"].as_str().unwrap()).unwrap(),
        content
    );
}

#[tokio::test]
async fn wire_consume_trims_multi_record_response_before_leasing() {
    let tmp = TempDir::new().unwrap();
    let app =
        wire::app(AppState::new(tmp.path().join("dbs"), [7u8; 32]).with_body_max(12 * 1024 * 1024));
    let s = "ef".repeat(16);

    let (_, body) = oneshot(
        app.clone(),
        "POST",
        &format!("/streams/{s}/subscribe"),
        serde_json::json!({"name":"c","startAt":"earliest"}),
    )
    .await;
    let sub = body["subscription"]["id"].as_str().unwrap().to_string();
    let content = vec![b'x'; 600_000];
    let hex_content = hex::encode(&content);
    let (code, body) = oneshot(
        app.clone(),
        "POST",
        &format!("/streams/{s}/produce"),
        serde_json::json!({"records":[
            {"content":hex_content},
            {"content":hex_content},
            {"content":hex_content}
        ]}),
    )
    .await;
    assert_eq!(
        (code, body["success"].as_bool()),
        (200, Some(true)),
        "{body}"
    );

    let (code, body) = oneshot(
        app.clone(),
        "POST",
        &format!("/streams/{s}/consume"),
        serde_json::json!({"subscriptionId":sub,"workerId":"w","maxRecords":3}),
    )
    .await;
    assert_eq!(
        (code, body["success"].as_bool()),
        (200, Some(true)),
        "{body}"
    );
    assert!(body["batch"]["batchId"].is_string(), "{body}");
    assert_eq!(
        body["batch"]["records"].as_array().unwrap().len(),
        1,
        "the first transport-sized prefix must be leased instead of losing the batch id"
    );
    assert_eq!(body["batch"]["records"][0]["seq"].as_i64(), Some(1));

    let batch = body["batch"]["batchId"].as_str().unwrap().to_string();
    let (code, _) = oneshot(
        app.clone(),
        "POST",
        &format!("/streams/{s}/ack"),
        serde_json::json!({"subscriptionId":sub,"batchId":batch}),
    )
    .await;
    assert_eq!(code, 200);
    let (_, body) = oneshot(
        app,
        "POST",
        &format!("/streams/{s}/consume"),
        serde_json::json!({"subscriptionId":sub,"workerId":"w","maxRecords":3}),
    )
    .await;
    assert_eq!(body["batch"]["records"].as_array().unwrap().len(), 1);
    assert_eq!(body["batch"]["records"][0]["seq"].as_i64(), Some(2));
}

#[tokio::test]
async fn wire_oversized_legacy_record_returns_actionable_error_details() {
    let tmp = TempDir::new().unwrap();
    let app = wire::app(AppState::new(tmp.path().join("dbs"), [7u8; 32]));
    let s = "ab".repeat(16);
    let (code, body) = oneshot(
        app.clone(),
        "POST",
        &format!("/streams/{s}/configure"),
        serde_json::json!({"name":"orders","retentionSeconds":3600}),
    )
    .await;
    assert_eq!(
        (code, body["success"].as_bool()),
        (200, Some(true)),
        "{body}"
    );
    let (_, body) = oneshot(
        app.clone(),
        "POST",
        &format!("/streams/{s}/subscribe"),
        serde_json::json!({"name":"c","startAt":"earliest"}),
    )
    .await;
    let sub = body["subscription"]["id"].as_str().unwrap().to_string();

    // Current produce validation cannot create this row, but a corrupted or
    // pre-validation legacy row must still fail as a typed, recoverable error
    // rather than as a truncated success body.
    let db_root = of_sql::paths::k2_root_for(&tmp.path().join("dbs"));
    let db_file = of_sql::paths::derive_db_file(&db_root, &s).unwrap();
    let conn = rusqlite::Connection::open(db_file).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    conn.execute(
        "INSERT INTO _of_k2_records(ts_ms,content,headers) VALUES(?1,?2,'{}')",
        rusqlite::params![now, vec![b'x'; RECORD_MAX_BYTES + 100_000]],
    )
    .unwrap();
    drop(conn);

    let (code, body) = oneshot(
        app,
        "POST",
        &format!("/streams/{s}/consume"),
        serde_json::json!({"subscriptionId":sub,"workerId":"w","maxRecords":1}),
    )
    .await;
    assert_eq!(code, 413, "{body}");
    assert_eq!(body["success"].as_bool(), Some(false));
    assert_eq!(body["code"].as_str(), Some("OF_K2_TOO_LARGE"));
    assert!(body["batchId"].is_string(), "{body}");
    assert!(body["leasedUntilMs"].is_number(), "{body}");
    let error = body["error"].as_str().unwrap();
    assert!(error.contains("ack the batch"), "{error}");
    assert!(error.contains("nack it"), "{error}");
}

#[tokio::test]
async fn wire_id_and_body_validation() {
    let tmp = TempDir::new().unwrap();
    let app = wire::app(AppState::new(tmp.path().join("dbs"), [7u8; 32]));
    let s = "ab".repeat(16);

    // illegal stream ids rejected at the entry
    for bad in [
        "UPPERCASEUPPERCASEUPPERCASEUPPERCA",
        "ab/../x",
        "short",
        &"ab".repeat(17),
    ] {
        let (c, _) = oneshot(
            app.clone(),
            "POST",
            &format!("/streams/{bad}/produce"),
            serde_json::json!({"records":[{"content":"61"}]}),
        )
        .await;
        assert!(c == 400 || c == 404, "{bad} -> {c}");
    }

    // malformed produce bodies
    for (label, body) in [
        ("not-array", serde_json::json!({"records":{}})),
        ("no-content", serde_json::json!({"records":[{}]})),
        ("bad-hex", serde_json::json!({"records":[{"content":"zz"}]})),
        (
            "headers-nonobject",
            serde_json::json!({"records":[{"content":"61","headers":[1]}]}),
        ),
        (
            "headers-nonstring",
            serde_json::json!({"records":[{"content":"61","headers":{"k":1}}]}),
        ),
        ("empty-records", serde_json::json!({"records":[]})),
    ] {
        let (c, b) = oneshot(app.clone(), "POST", &format!("/streams/{s}/produce"), body).await;
        assert_eq!(
            (c, b["success"].as_bool()),
            (400, Some(false)),
            "{label}: {b}"
        );
    }

    // headers >64 entries
    let headers: serde_json::Map<String, serde_json::Value> = (0..65)
        .map(|i| (format!("h{i}"), serde_json::json!("v")))
        .collect();
    let (c, b) = oneshot(
        app.clone(),
        "POST",
        &format!("/streams/{s}/produce"),
        serde_json::json!({"records":[{"content":"61","headers":headers}]}),
    )
    .await;
    assert_eq!((c, b["success"].as_bool()), (400, Some(false)), "{b}");

    // bad subscription shapes
    let (c, _) = oneshot(
        app.clone(),
        "POST",
        &format!("/streams/{s}/subscribe"),
        serde_json::json!({"name":"n","startAt":"middle"}),
    )
    .await;
    assert_eq!(c, 400);
    let (c, _) = oneshot(
        app.clone(),
        "POST",
        &format!("/streams/{s}/subscribe"),
        serde_json::json!({"name":"bad name!","startAt":"earliest"}),
    )
    .await;
    assert_eq!(c, 400);

    // unknown op → error, not panic
    let (c, _) = oneshot(
        app.clone(),
        "POST",
        &format!("/streams/{s}/frobnicate"),
        serde_json::json!({}),
    )
    .await;
    assert!(c == 400 || c == 404);
}

#[tokio::test]
async fn wire_produce_rejects_record_count_before_record_validation() {
    let tmp = TempDir::new().unwrap();
    let app = wire::app(AppState::new(tmp.path().join("dbs"), [7u8; 32]));
    let s = "ac".repeat(16);

    // Every element is invalid on its own (no content field). The count
    // check must win, proving the batch is refused before the parser
    // sizes the record vector or decodes any element.
    let records = vec![serde_json::json!({}); BATCH_MAX_RECORDS + 1];
    let (code, body) = oneshot(
        app,
        "POST",
        &format!("/streams/{s}/produce"),
        serde_json::json!({"records": records}),
    )
    .await;
    assert_eq!(code, 413, "{body}");
    assert_eq!(body["success"].as_bool(), Some(false), "{body}");
    assert_eq!(body["code"].as_str(), Some("OF_K2_TOO_LARGE"), "{body}");
}

#[tokio::test]
async fn wire_subscription_lifecycle_and_config() {
    let tmp = TempDir::new().unwrap();
    let app = wire::app(AppState::new(tmp.path().join("dbs"), [7u8; 32]));
    let s = "cd".repeat(16);

    // configure + read back
    let (code, _) = oneshot(
        app.clone(),
        "POST",
        &format!("/streams/{s}/configure"),
        serde_json::json!({"name":"orders","retentionSeconds":86400}),
    )
    .await;
    assert_eq!(code, 200);
    let (_, body) = oneshot(
        app.clone(),
        "POST",
        &format!("/streams/{s}/config"),
        serde_json::json!({}),
    )
    .await;
    assert_eq!(body["config"]["name"], "orders");
    assert_eq!(body["config"]["retentionSeconds"], 86400);

    // retention bounds (CF 3600..2592000)
    let (code, _) = oneshot(
        app.clone(),
        "POST",
        &format!("/streams/{s}/configure"),
        serde_json::json!({"name":"orders","retentionSeconds":59}),
    )
    .await;
    assert_eq!(code, 400);

    // subscribe twice idempotent; conflicting start_at → 422
    let (_, a) = oneshot(
        app.clone(),
        "POST",
        &format!("/streams/{s}/subscribe"),
        serde_json::json!({"name":"c","startAt":"latest"}),
    )
    .await;
    let (_, b) = oneshot(
        app.clone(),
        "POST",
        &format!("/streams/{s}/subscribe"),
        serde_json::json!({"name":"c","startAt":"latest"}),
    )
    .await;
    assert_eq!(a["subscription"]["id"], b["subscription"]["id"]);
    let (code, b) = oneshot(
        app.clone(),
        "POST",
        &format!("/streams/{s}/subscribe"),
        serde_json::json!({"name":"C","startAt":"earliest"}),
    )
    .await;
    assert_eq!(
        (code, b["code"].as_str()),
        (422, Some("OF_K2_CONFLICT")),
        "{b}"
    );

    // list → one; delete → gone; unknown delete → deleted:false
    let sub = a["subscription"]["id"].as_str().unwrap();
    let (_, body) = oneshot(
        app.clone(),
        "POST",
        &format!("/streams/{s}/subscriptions"),
        serde_json::json!({}),
    )
    .await;
    assert_eq!(body["subscriptions"].as_array().unwrap().len(), 1);
    let (_, body) = oneshot(
        app.clone(),
        "POST",
        &format!("/streams/{s}/unsubscribe"),
        serde_json::json!({"subscriptionId":sub}),
    )
    .await;
    assert_eq!(body["deleted"].as_bool(), Some(true));
    let (_, body) = oneshot(
        app.clone(),
        "POST",
        &format!("/streams/{s}/unsubscribe"),
        serde_json::json!({"subscriptionId":sub}),
    )
    .await;
    assert_eq!(body["deleted"].as_bool(), Some(false));
}

#[tokio::test]
async fn wire_drop_tombstones_stream() {
    let tmp = TempDir::new().unwrap();
    let app = wire::app(AppState::new(tmp.path().join("dbs"), [7u8; 32]));
    let s = "ef".repeat(16);

    let (code, _) = oneshot(
        app.clone(),
        "POST",
        &format!("/streams/{s}/produce"),
        serde_json::json!({"records":[{"content":hex::encode(b"x")}]}),
    )
    .await;
    assert_eq!(code, 200);

    let (code, body) = oneshot(
        app.clone(),
        "POST",
        &format!("/streams/{s}/drop"),
        serde_json::json!({}),
    )
    .await;
    assert_eq!(
        (code, body["dropped"].as_bool()),
        (200, Some(true)),
        "{body}"
    );
    // idempotent
    let (_, body) = oneshot(
        app.clone(),
        "POST",
        &format!("/streams/{s}/drop"),
        serde_json::json!({}),
    )
    .await;
    assert_eq!(body["dropped"].as_bool(), Some(false));

    // ops after drop fail closed
    let (code, body) = oneshot(
        app.clone(),
        "POST",
        &format!("/streams/{s}/produce"),
        serde_json::json!({"records":[{"content":hex::encode(b"x")}]}),
    )
    .await;
    assert_eq!(code, 410);
    assert_eq!(body["code"].as_str(), Some("OF_K2_DROPPED"), "{body}");
}

#[tokio::test]
async fn wire_extend_and_lease_conflict() {
    let tmp = TempDir::new().unwrap();
    let app = wire::app(AppState::new(tmp.path().join("dbs"), [7u8; 32]));
    let s = "12".repeat(16);
    oneshot(
        app.clone(),
        "POST",
        &format!("/streams/{s}/produce"),
        serde_json::json!({"records":[{"content":"61"}]}),
    )
    .await;
    let (_, body) = oneshot(
        app.clone(),
        "POST",
        &format!("/streams/{s}/subscribe"),
        serde_json::json!({"name":"c","startAt":"earliest"}),
    )
    .await;
    let sub = body["subscription"]["id"].as_str().unwrap().to_string();
    let (_, body) = oneshot(
        app.clone(),
        "POST",
        &format!("/streams/{s}/consume"),
        serde_json::json!({"subscriptionId":sub,"workerId":"w1","maxRecords":10}),
    )
    .await;
    let bid = body["batch"]["batchId"].as_str().unwrap().to_string();

    // extend by non-holder → 409 lease lost; by holder → new expiry
    let (code, b) = oneshot(
        app.clone(),
        "POST",
        &format!("/streams/{s}/extend"),
        serde_json::json!({"subscriptionId":sub,"batchId":bid,"workerId":"w2"}),
    )
    .await;
    assert_eq!(
        (code, b["code"].as_str()),
        (409, Some("OF_K2_LEASE_LOST")),
        "{b}"
    );
    let (code, b) = oneshot(
        app.clone(),
        "POST",
        &format!("/streams/{s}/extend"),
        serde_json::json!({"subscriptionId":sub,"batchId":bid,"workerId":"w1"}),
    )
    .await;
    assert_eq!((code, b["success"].as_bool()), (200, Some(true)), "{b}");
    assert!(b["leasedUntilMs"].as_i64().unwrap() > 0);
}

// ---------- storage-level: expiry, caps, persistence ----------

#[tokio::test]
async fn lease_expiry_redelivers_to_any_worker() {
    let tmp = TempDir::new().unwrap();
    let reg = Arc::new(EngineRegistry::new(tmp.path().join("dbs")));
    let clock = Arc::new(of_sql::clock::TestClock::new(1_700_000_000_000));
    let be = SqliteK2Backend::new(reg.clone()).with_clock(clock.clone());
    let s = sid();
    be.produce(
        &s,
        &[of_sql::k2::K2Record {
            content: b"r".to_vec(),
            headers: "{}".into(),
        }],
    )
    .await
    .unwrap();
    let sub = be.create_subscription(&s, "c", "earliest").await.unwrap();
    let b1 = be.consume(&s, &sub.id, "w1", 10).await.unwrap();
    assert!(b1.batch_id.is_some());
    // Past the 5-minute lease → expired.
    clock.advance(LEASE_MS as u64 + 1);

    // w2 picks the record up — the expired lease's coverage is reclaimed.
    let b2 = be.consume(&s, &sub.id, "w2", 10).await.unwrap();
    assert_eq!(b2.records.len(), 1);
    assert_eq!(b2.records[0].content, b"r");

    // Stale w1 extend on the live batch → LeaseLost.
    assert!(matches!(
        be.extend(&s, &sub.id, b2.batch_id.as_deref().unwrap(), "w1")
            .await,
        Err(K2Error::LeaseLost)
    ));
}

#[tokio::test]
async fn slots_full_at_128_leases() {
    let tmp = TempDir::new().unwrap();
    let (_r, be) = backend(&tmp);
    let s = sid();
    for i in 0..130 {
        be.produce(
            &s,
            &[of_sql::k2::K2Record {
                content: format!("r{i}").into_bytes(),
                headers: "{}".into(),
            }],
        )
        .await
        .unwrap();
    }
    let sub = be.create_subscription(&s, "c", "earliest").await.unwrap();
    for i in 0..128 {
        be.consume(&s, &sub.id, &format!("w{i}"), 1).await.unwrap();
    }
    assert!(matches!(
        be.consume(&s, &sub.id, "w128", 1).await,
        Err(K2Error::SlotsFull)
    ));
    // a different subscription is unaffected
    let sub2 = be.create_subscription(&s, "c2", "earliest").await.unwrap();
    assert!(be.consume(&s, &sub2.id, "w", 1).await.is_ok());
}

#[tokio::test]
async fn subscription_cap_100() {
    let tmp = TempDir::new().unwrap();
    let (_r, be) = backend(&tmp);
    let s = sid();
    for i in 0..100 {
        be.create_subscription(&s, &format!("s{i}"), "earliest")
            .await
            .unwrap();
    }
    assert!(matches!(
        be.create_subscription(&s, "overflow", "earliest").await,
        Err(K2Error::Conflict(_))
    ));
}

#[tokio::test]
async fn data_survives_registry_restart() {
    let tmp = TempDir::new().unwrap();
    let s = sid();
    let sub_id;
    {
        let (_r, be) = backend(&tmp);
        be.produce(
            &s,
            &[of_sql::k2::K2Record {
                content: b"persist".to_vec(),
                headers: "{}".into(),
            }],
        )
        .await
        .unwrap();
        sub_id = be
            .create_subscription(&s, "c", "earliest")
            .await
            .unwrap()
            .id;
    }
    // Fresh registry over the same root (process restart).
    let (_r, be) = backend(&tmp);
    let batch = be.consume(&s, &sub_id, "w", 10).await.unwrap();
    assert_eq!(batch.records.len(), 1);
    assert_eq!(batch.records[0].content, b"persist");
    assert_eq!(
        be.create_subscription(&s, "c", "earliest")
            .await
            .unwrap()
            .id,
        sub_id,
        "subscription idempotence survives restart"
    );
}

#[tokio::test]
async fn ack_and_nack_on_expired_lease_are_harmless() {
    let tmp = TempDir::new().unwrap();
    let reg = Arc::new(EngineRegistry::new(tmp.path().join("dbs")));
    let clock = Arc::new(of_sql::clock::TestClock::new(1_700_000_000_000));
    let be = SqliteK2Backend::new(reg.clone()).with_clock(clock.clone());
    let s = sid();
    be.produce(
        &s,
        &[of_sql::k2::K2Record {
            content: b"r".to_vec(),
            headers: "{}".into(),
        }],
    )
    .await
    .unwrap();
    let sub = be.create_subscription(&s, "c", "earliest").await.unwrap();
    let b1 = be.consume(&s, &sub.id, "w1", 10).await.unwrap();
    let bid = b1.batch_id.unwrap();
    clock.advance(LEASE_MS as u64 + 1);

    // Stale ack on an expired lease must NOT tombstone the record — it owes a
    // redelivery. Both stale ack and stale nack are idempotent no-ops.
    be.ack(&s, &sub.id, &bid).await.unwrap();
    be.nack(&s, &sub.id, &bid).await.unwrap();
    let b2 = be.consume(&s, &sub.id, "w2", 10).await.unwrap();
    assert_eq!(b2.records.len(), 1);
    assert_eq!(b2.records[0].content, b"r");
}

#[tokio::test]
async fn retention_reap_removes_expired_records() {
    let tmp = TempDir::new().unwrap();
    let reg = Arc::new(EngineRegistry::new(tmp.path().join("dbs")));
    let clock = Arc::new(of_sql::clock::TestClock::new(1_700_000_000_000));
    let be = SqliteK2Backend::new(reg.clone()).with_clock(clock.clone());
    let s = sid();
    be.configure(&s, "orders", of_sql::k2::RETENTION_MIN_MS)
        .await
        .unwrap();
    be.produce(
        &s,
        &[of_sql::k2::K2Record {
            content: b"old".to_vec(),
            headers: "{}".into(),
        }],
    )
    .await
    .unwrap();

    // Advance past retention → the record is expired.
    clock.advance(of_sql::k2::RETENTION_MIN_MS as u64 + 1);

    // Read-time TTL: consume must not deliver the expired record even before
    // the reaper physically removes it.
    let sub = be.create_subscription(&s, "c", "earliest").await.unwrap();
    let batch = be.consume(&s, &sub.id, "w", 10).await.unwrap();
    assert!(
        batch.records.is_empty(),
        "expired record delivered: {:?}",
        batch.records.len()
    );

    let (records, _coverage) = be.reap(&s).await.unwrap();
    assert_eq!(records, 1);
}

#[tokio::test]
async fn reap_releases_empty_live_lease_and_holder_consumes_new_records() {
    let tmp = TempDir::new().unwrap();
    let reg = Arc::new(EngineRegistry::new(tmp.path().join("dbs")));
    let clock = Arc::new(of_sql::clock::TestClock::new(0));
    let be = SqliteK2Backend::new(reg.clone()).with_clock(clock.clone());
    let s = sid();
    be.configure(&s, "orders", of_sql::k2::RETENTION_MIN_MS)
        .await
        .unwrap();
    be.produce(&s, &[k2_record(b"expired")]).await.unwrap();
    let sub = be.create_subscription(&s, "c", "earliest").await.unwrap();

    // Lease the record just before its retention expiry. The lease remains
    // live when the next sweep deletes the record underneath it.
    clock.set(of_sql::k2::RETENTION_MIN_MS as u64 - 1);
    let leased = be.consume(&s, &sub.id, "w", 10).await.unwrap();
    assert_eq!(leased.records.len(), 1);
    let empty_batch = leased.batch_id.clone().unwrap();
    clock.advance(2);
    assert!((clock.now_ms() as i64) < leased.leased_until_ms.unwrap());

    be.produce(&s, &[k2_record(b"new")]).await.unwrap();
    let reaped = be.reap(&s).await.unwrap();
    assert_eq!(reaped, (1, 1));

    // The holder must not be pinned to a replay of zero records. Releasing
    // the empty lease in the same consume transaction lets ordinary selection
    // lease the newer record immediately.
    let next = be.consume(&s, &sub.id, "w", 10).await.unwrap();
    assert_eq!(next.records.len(), 1);
    assert_eq!(next.records[0].content, b"new");
    assert_ne!(next.batch_id.as_deref(), Some(empty_batch.as_str()));
    assert!(matches!(
        be.extend(&s, &sub.id, &empty_batch, "w").await,
        Err(K2Error::LeaseLost)
    ));
}

#[tokio::test]
async fn reap_preserves_surviving_records_in_partially_expired_batch() {
    let tmp = TempDir::new().unwrap();
    let reg = Arc::new(EngineRegistry::new(tmp.path().join("dbs")));
    let clock = Arc::new(of_sql::clock::TestClock::new(0));
    let be = SqliteK2Backend::new(reg.clone()).with_clock(clock.clone());
    let s = sid();
    be.configure(&s, "orders", of_sql::k2::RETENTION_MIN_MS)
        .await
        .unwrap();
    be.produce(&s, &[k2_record(b"old")]).await.unwrap();
    clock.set(200_000);
    be.produce(&s, &[k2_record(b"surviving")]).await.unwrap();
    let sub = be.create_subscription(&s, "c", "earliest").await.unwrap();
    let leased = be.consume(&s, &sub.id, "w", 10).await.unwrap();
    assert_eq!(leased.records.len(), 2);
    let batch_id = leased.batch_id.clone().unwrap();

    // Keep the lease live by polling it, as a worker does while processing a
    // batch. At 100 seconds past the first hour mark, the first record is past
    // retention while the second is still inside it.
    let target = 3_700_000;
    while clock.now_ms() < target {
        let step = (target - clock.now_ms()).min((LEASE_MS / 2) as u64);
        clock.advance(step);
        let replay = be.consume(&s, &sub.id, "w", 10).await.unwrap();
        assert_eq!(replay.batch_id.as_deref(), Some(batch_id.as_str()));
        assert_eq!(replay.records.len(), 2);
    }

    let reaped = be.reap(&s).await.unwrap();
    assert_eq!(reaped, (1, 1));
    let replay = be.consume(&s, &sub.id, "w", 10).await.unwrap();
    assert_eq!(replay.batch_id.as_deref(), Some(batch_id.as_str()));
    assert_eq!(replay.records.len(), 1);
    assert_eq!(replay.records[0].content, b"surviving");
}

#[tokio::test]
async fn empty_reaped_leases_release_per_subscription_without_accumulating() {
    let tmp = TempDir::new().unwrap();
    let reg = Arc::new(EngineRegistry::new(tmp.path().join("dbs")));
    let clock = Arc::new(of_sql::clock::TestClock::new(0));
    let be = SqliteK2Backend::new(reg.clone()).with_clock(clock.clone());
    let s = sid();
    be.configure(&s, "orders", of_sql::k2::RETENTION_MIN_MS)
        .await
        .unwrap();
    be.produce(&s, &[k2_record(b"expired")]).await.unwrap();
    let sub_a = be.create_subscription(&s, "a", "earliest").await.unwrap();
    let sub_b = be.create_subscription(&s, "b", "earliest").await.unwrap();

    clock.set(of_sql::k2::RETENTION_MIN_MS as u64 - 1);
    let leased_a = be.consume(&s, &sub_a.id, "wa", 10).await.unwrap();
    let leased_b = be.consume(&s, &sub_b.id, "wb", 10).await.unwrap();
    assert_eq!(lease_count(&tmp, &s, &sub_a.id), 1);
    assert_eq!(lease_count(&tmp, &s, &sub_b.id), 1);
    clock.advance(2);
    assert!((clock.now_ms() as i64) < leased_a.leased_until_ms.unwrap());
    assert!((clock.now_ms() as i64) < leased_b.leased_until_ms.unwrap());

    let reaped = be.reap(&s).await.unwrap();
    assert_eq!(reaped, (1, 2));

    // With no pending records, repeated holder polls return the empty
    // no-batch response and leave no lease rows behind in either subscription.
    for _ in 0..3 {
        let a = be.consume(&s, &sub_a.id, "wa", 10).await.unwrap();
        assert!(a.batch_id.is_none());
        assert!(a.records.is_empty());
        let b = be.consume(&s, &sub_b.id, "wb", 10).await.unwrap();
        assert!(b.batch_id.is_none());
        assert!(b.records.is_empty());
    }
    assert_eq!(lease_count(&tmp, &s, &sub_a.id), 0);
    assert_eq!(lease_count(&tmp, &s, &sub_b.id), 0);

    // Coverage remains subscription-scoped after the cleanup: both holders can
    // independently lease a record produced after the reap.
    be.produce(&s, &[k2_record(b"new")]).await.unwrap();
    let a = be.consume(&s, &sub_a.id, "wa", 10).await.unwrap();
    let b = be.consume(&s, &sub_b.id, "wb", 10).await.unwrap();
    assert_eq!(a.records.len(), 1);
    assert_eq!(a.records[0].content, b"new");
    assert_eq!(b.records.len(), 1);
    assert_eq!(b.records[0].content, b"new");
    assert_ne!(a.batch_id, b.batch_id);
}

// Issue #625: no scheduler used to call `reap`, so expired records stayed on
// disk forever. The periodic reaper must delete them for every stream the
// registry owns, without any produce/consume request.
#[tokio::test]
async fn periodic_reaper_deletes_expired_records() {
    let tmp = TempDir::new().unwrap();
    let reg = Arc::new(EngineRegistry::new(tmp.path().join("dbs")));
    let clock = Arc::new(of_sql::clock::TestClock::new(1_700_000_000_000));
    let be = SqliteK2Backend::new(reg.clone()).with_clock(clock.clone());
    let s = sid();
    be.configure(&s, "orders", of_sql::k2::RETENTION_MIN_MS)
        .await
        .unwrap();
    be.produce(
        &s,
        &[K2Record {
            content: b"expired".to_vec(),
            headers: "{}".into(),
        }],
    )
    .await
    .unwrap();
    assert_eq!(reg.k2_ids(), vec![s.as_str().to_string()]);
    clock.advance(of_sql::k2::RETENTION_MIN_MS as u64 + 1);

    let mut reaper = K2Reaper::new(be, reg);
    let first = reaper.round().await;
    assert_eq!(first.streams, 1);
    assert_eq!(first.records, 1, "expired record was not reaped: {first:?}");
    assert_eq!(first.failures, 0);

    // A second round must find nothing left: the first round physically
    // deleted the record, so repeated production cannot accumulate it.
    let second = reaper.round().await;
    assert_eq!(second.records, 0, "record survived the reap round");
}

// Issue #625: a round is bounded, so the rotating cursor must cover every
// registered stream over successive rounds.
#[tokio::test]
async fn reaper_rotates_over_streams_beyond_one_round() {
    let tmp = TempDir::new().unwrap();
    let reg = Arc::new(EngineRegistry::new(tmp.path().join("dbs")));
    let clock = Arc::new(of_sql::clock::TestClock::new(1_700_000_000_000));
    let be = SqliteK2Backend::new(reg.clone()).with_clock(clock.clone());
    let stream = |i: u64| StreamId::parse(&format!("{i:032x}")).unwrap();
    for i in 0..3u64 {
        let s = stream(i);
        be.configure(&s, "orders", of_sql::k2::RETENTION_MIN_MS)
            .await
            .unwrap();
        be.produce(
            &s,
            &[K2Record {
                content: b"old".to_vec(),
                headers: "{}".into(),
            }],
        )
        .await
        .unwrap();
    }
    clock.advance(of_sql::k2::RETENTION_MIN_MS as u64 + 1);

    let mut reaper = K2Reaper::new(be, reg).with_max_streams_per_round(2);
    let first = reaper.round().await;
    assert_eq!((first.streams, first.records), (2, 2), "{first:?}");
    let second = reaper.round().await;
    assert_eq!(
        (second.streams, second.records),
        (2, 1),
        "the third stream was not reached: {second:?}"
    );
    let third = reaper.round().await;
    assert_eq!(third.records, 0, "reaped records came back: {third:?}");
}

// Issue #625 (residual gap): the reaper used to enumerate only engines open
// in memory, so a stream persisted before a restart and never reopened was
// never reaped. The sweep must cover persisted streams too.
#[tokio::test]
async fn periodic_reaper_deletes_expired_records_after_restart_without_reopen() {
    let tmp = TempDir::new().unwrap();
    let clock = Arc::new(of_sql::clock::TestClock::new(1_700_000_000_000));
    let s = sid();
    {
        let reg = Arc::new(EngineRegistry::new(tmp.path().join("dbs")));
        let be = SqliteK2Backend::new(reg.clone()).with_clock(clock.clone());
        be.configure(&s, "orders", of_sql::k2::RETENTION_MIN_MS)
            .await
            .unwrap();
        be.produce(
            &s,
            &[K2Record {
                content: b"expired".to_vec(),
                headers: "{}".into(),
            }],
        )
        .await
        .unwrap();
    }
    clock.advance(of_sql::k2::RETENTION_MIN_MS as u64 + 1);

    // Fresh registry over the same root (process restart): no engine is
    // open, and nothing in this test reopens the stream before the sweep.
    let reg = Arc::new(EngineRegistry::new(tmp.path().join("dbs")));
    assert!(
        reg.k2_ids().is_empty(),
        "stream must not be open before the sweep"
    );
    assert!(
        reg.persisted_ids(of_sql::paths::ResourceKind::K2)
            .contains(&s.as_str().to_string()),
        "stream leaf must be reported as persisted"
    );
    let be = SqliteK2Backend::new(reg.clone()).with_clock(clock.clone());
    let mut reaper = K2Reaper::new(be, reg);
    let first = reaper.round().await;
    assert_eq!(first.streams, 1, "{first:?}");
    assert_eq!(
        first.records, 1,
        "persisted stream was not reaped after restart: {first:?}"
    );
    assert_eq!(first.failures, 0);

    let second = reaper.round().await;
    assert_eq!(second.records, 0, "record survived the reap round");
}

#[tokio::test]
async fn coverage_is_per_subscription() {
    let tmp = TempDir::new().unwrap();
    let (_r, be) = backend(&tmp);
    let s = sid();
    let rec = |content: &[u8]| of_sql::k2::K2Record {
        content: content.to_vec(),
        headers: "{}".into(),
    };
    be.produce(&s, &[rec(b"r1"), rec(b"r2")]).await.unwrap();
    let sub_a = be.create_subscription(&s, "a", "earliest").await.unwrap();
    let sub_b = be.create_subscription(&s, "b", "earliest").await.unwrap();

    // A leases both records (does not ack) — B must still receive them:
    // delivery coverage is per subscription, not global to the stream.
    let a1 = be.consume(&s, &sub_a.id, "wa", 10).await.unwrap();
    assert_eq!(a1.records.len(), 2);
    let batch_a = a1.batch_id.clone().unwrap();
    let b1 = be.consume(&s, &sub_b.id, "wb", 10).await.unwrap();
    assert_eq!(b1.records.len(), 2, "B hidden by A's leased coverage");
    let batch_b = b1.batch_id.clone().unwrap();
    assert_ne!(batch_a, batch_b);

    // Cross-subscription ack/nack of A's batch under B are no-ops: A's
    // lease and coverage stay intact (holder replay returns the same batch).
    be.ack(&s, &sub_b.id, &batch_a).await.unwrap();
    be.nack(&s, &sub_b.id, &batch_a).await.unwrap();
    let replay_a = be.consume(&s, &sub_a.id, "wa", 10).await.unwrap();
    assert_eq!(replay_a.batch_id.as_deref(), Some(batch_a.as_str()));

    // B acks its own batch — B drains, A is unaffected.
    be.ack(&s, &sub_b.id, &batch_b).await.unwrap();
    let b_empty = be.consume(&s, &sub_b.id, "wb2", 10).await.unwrap();
    assert!(b_empty.records.is_empty());
    let replay_a = be.consume(&s, &sub_a.id, "wa", 10).await.unwrap();
    assert_eq!(replay_a.batch_id.as_deref(), Some(batch_a.as_str()));
    assert_eq!(replay_a.records.len(), 2);

    // A acks its own batch — A drains too.
    be.ack(&s, &sub_a.id, &batch_a).await.unwrap();
    let a_empty = be.consume(&s, &sub_a.id, "wa2", 10).await.unwrap();
    assert!(a_empty.records.is_empty());

    // Unsubscribe isolation: deleting B must not remove A's leased
    // coverage (which would cause duplicate delivery to A).
    be.produce(&s, &[rec(b"r3")]).await.unwrap();
    let a2 = be.consume(&s, &sub_a.id, "wa3", 10).await.unwrap();
    let batch_a2 = a2.batch_id.clone().unwrap();
    let b2 = be.consume(&s, &sub_b.id, "wb3", 10).await.unwrap();
    assert_eq!(b2.records.len(), 1);
    assert!(be.delete_subscription(&s, &sub_b.id).await.unwrap());
    let replay_a2 = be.consume(&s, &sub_a.id, "wa3", 10).await.unwrap();
    assert_eq!(replay_a2.batch_id.as_deref(), Some(batch_a2.as_str()));
    assert_eq!(replay_a2.records.len(), 1);
    assert_eq!(replay_a2.records[0].content, b"r3");

    // Nack releases only A's coverage: the record redelivers to A.
    be.nack(&s, &sub_a.id, &batch_a2).await.unwrap();
    let a3 = be.consume(&s, &sub_a.id, "wa4", 10).await.unwrap();
    assert_eq!(a3.records.len(), 1);
    assert_eq!(a3.records[0].content, b"r3");
}

#[tokio::test]
async fn reap_chunks_large_backlogs_and_cleans_coverage() {
    let tmp = TempDir::new().unwrap();
    let reg = Arc::new(EngineRegistry::new(tmp.path().join("dbs")));
    let clock = Arc::new(of_sql::clock::TestClock::new(1_700_000_000_000));
    let be = SqliteK2Backend::new(reg.clone()).with_clock(clock.clone());
    let s = sid();
    be.configure(&s, "orders", of_sql::k2::RETENTION_MIN_MS)
        .await
        .unwrap();

    // One more record than one reap's fixed chunk budget. The rows are small,
    // but the count is enough to prove the DELETE is chunked and capped rather
    // than unbounded.
    let total = of_sql::k2::K2_REAP_DELETE_CHUNK * of_sql::k2::K2_REAP_MAX_CHUNKS_PER_TABLE + 1;
    let mut remaining = total;
    while remaining > 0 {
        let n = remaining.min(of_sql::k2::BATCH_MAX_RECORDS);
        let records: Vec<K2Record> = (0..n)
            .map(|_| K2Record {
                content: b"x".to_vec(),
                headers: "{}".into(),
            })
            .collect();
        be.produce(&s, &records).await.unwrap();
        remaining -= n;
    }

    // Lease a few records so the reap must also remove per-subscription
    // coverage rows whose records disappeared.
    let sub = be.create_subscription(&s, "c", "earliest").await.unwrap();
    let leased = be.consume(&s, &sub.id, "w", 100).await.unwrap();
    assert_eq!(leased.records.len(), 100);

    clock.advance(of_sql::k2::RETENTION_MIN_MS as u64 + 1);
    let first = be.reap(&s).await.unwrap();
    assert_eq!(
        first,
        (
            (of_sql::k2::K2_REAP_DELETE_CHUNK * of_sql::k2::K2_REAP_MAX_CHUNKS_PER_TABLE) as u64,
            100
        ),
        "first reap must stop at its bounded chunk budget"
    );
    let second = be.reap(&s).await.unwrap();
    assert_eq!(
        second,
        (1, 0),
        "the leftover record must converge next round"
    );
}

#[tokio::test]
async fn lease_ms_matches_cf_five_minutes() {
    assert_eq!(LEASE_MS, 300_000);
}
