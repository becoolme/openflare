//! Regression coverage for HTTP dead-letter outbox rows whose source message
//! expires while the target is unavailable (issue #1411). Expiry must retire
//! the staged outbox state atomically, legacy orphan rows must recover in
//! bounded batches, and configuration must not be blocked once no live
//! staged transfer remains.

use of_sql::engine::EngineRegistry;
use of_sql::paths::{derive_db_file, queue_root_for};
use of_sql::queue::{
    IncomingMsg, QueueBackend, QueueId, SqliteQueueBackend, MESSAGE_RETENTION_DEFAULT_MS,
};
use serde_json::json;
use std::path::Path;
use std::sync::Arc;
use tempfile::TempDir;

const NOW: i64 = 1_700_000_000_000;

fn qid(ch: &str) -> QueueId {
    QueueId::parse(&ch.repeat(26)).unwrap()
}

fn msg(body: &[u8], ct: &str) -> IncomingMsg {
    IncomingMsg {
        id: None,
        body: body.to_vec(),
        content_type: ct.into(),
        delay_secs: 0,
        timestamp_ms: None,
    }
}

fn backend(tmp: &TempDir) -> (Arc<EngineRegistry>, SqliteQueueBackend) {
    let reg = Arc::new(EngineRegistry::new(tmp.path().join("dbs")));
    let be = SqliteQueueBackend::new(reg.clone());
    (reg, be)
}

fn source_file(tmp: &TempDir, source: &QueueId) -> std::path::PathBuf {
    derive_db_file(&queue_root_for(&tmp.path().join("dbs")), source.as_str()).unwrap()
}

fn row_count(path: &Path, table: &str) -> i64 {
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
        .unwrap()
}

#[tokio::test]
async fn http_dlq_outage_through_source_expiry_retires_outbox_and_allows_config() {
    let tmp = TempDir::new().unwrap();
    let (reg, be) = backend(&tmp);
    let be = be.with_op_budget_ms(100);
    let source = qid("s");
    let target = qid("d");

    be.send(&source, &[msg(b"failed-body", "text")], NOW)
        .await
        .unwrap();
    be.http_operation(
        &source,
        "http-config",
        json!({"requestId":"config","enabled":true,"max_retries":0,"deadLetterQueueId":target.as_str()}),
        NOW,
    )
    .await
    .unwrap();
    be.http_operation(
        &target,
        "http-config",
        json!({"requestId":"target-config","enabled":true}),
        NOW,
    )
    .await
    .unwrap();

    let first = be
        .http_operation(
            &source,
            "http-pull",
            json!({"requestId":"first","visibility_timeout_ms":1}),
            NOW,
        )
        .await
        .unwrap();
    assert_eq!(first["messages"][0]["attempts"], 1);

    let target_file =
        derive_db_file(&queue_root_for(&tmp.path().join("dbs")), target.as_str()).unwrap();
    let locked = rusqlite::Connection::open(target_file).unwrap();
    locked.execute_batch("BEGIN IMMEDIATE").unwrap();

    let staged = be
        .http_operation(&source, "http-pull", json!({"requestId":"stage"}), NOW + 1)
        .await
        .unwrap();
    assert!(staged["messages"].as_array().unwrap().is_empty());
    let source_path = source_file(&tmp, &source);
    assert_eq!(row_count(&source_path, "_of_q_http_outbox"), 1);

    // A live staged transfer still protects configuration changes.
    let blocked = be
        .http_operation(
            &source,
            "http-config",
            json!({"requestId":"blocked","enabled":false}),
            NOW + 1,
        )
        .await
        .unwrap_err();
    assert!(
        blocked
            .to_string()
            .contains("dead-letter transfers pending"),
        "{blocked}"
    );
    assert!(
        !blocked.retryable(),
        "pending-transfer refusal is non-retryable"
    );

    let after_expiry = NOW + MESSAGE_RETENTION_DEFAULT_MS + 1;
    let metrics = be.metrics(&source, after_expiry).await.unwrap();
    assert_eq!(metrics.backlog_count, 0);
    assert_eq!(
        row_count(&source_path, "_of_q_http_outbox"),
        0,
        "expiry must retire the matching outbox row atomically"
    );

    locked.execute_batch("ROLLBACK").unwrap();
    drop(locked);
    drop(be);
    drop(reg);

    let (_, be) = backend(&tmp);
    be.sweep_http_dead_letters(&source, after_expiry)
        .await
        .unwrap();
    let pull = be
        .http_operation(
            &source,
            "http-pull",
            json!({"requestId":"after-restart"}),
            after_expiry,
        )
        .await
        .unwrap();
    assert!(pull["messages"].as_array().unwrap().is_empty());
    let repeated = be
        .http_operation(
            &source,
            "http-pull",
            json!({"requestId":"after-restart-2"}),
            after_expiry + 1,
        )
        .await
        .unwrap();
    assert!(repeated["messages"].as_array().unwrap().is_empty());
    let config = be
        .http_operation(
            &source,
            "http-config",
            json!({"requestId":"disable","enabled":false}),
            after_expiry,
        )
        .await
        .unwrap();
    assert_eq!(config["enabled"], false);
    assert_eq!(
        be.metrics(&source, after_expiry)
            .await
            .unwrap()
            .backlog_count,
        0
    );
    let dlq = be
        .http_operation(
            &target,
            "http-pull",
            json!({"requestId":"read-target"}),
            after_expiry,
        )
        .await
        .unwrap();
    assert!(
        dlq["messages"].as_array().unwrap().is_empty(),
        "an expired source message must not be forwarded after restart"
    );
    assert_eq!(row_count(&source_path, "_of_q_http_outbox"), 0);
}

#[tokio::test]
async fn sweep_retires_expired_staged_outbox_without_forwarding() {
    let tmp = TempDir::new().unwrap();
    let (reg, be) = backend(&tmp);
    let be = be.with_op_budget_ms(100);
    let source = qid("x");
    let target = qid("y");

    be.send(&source, &[msg(b"expired", "text")], NOW)
        .await
        .unwrap();
    be.http_operation(
        &source,
        "http-config",
        json!({"requestId":"config","enabled":true,"max_retries":0,"deadLetterQueueId":target.as_str()}),
        NOW,
    )
    .await
    .unwrap();
    be.http_operation(
        &target,
        "http-config",
        json!({"requestId":"target-config","enabled":true}),
        NOW,
    )
    .await
    .unwrap();
    be.http_operation(
        &source,
        "http-pull",
        json!({"requestId":"first","visibility_timeout_ms":1}),
        NOW,
    )
    .await
    .unwrap();
    let target_file =
        derive_db_file(&queue_root_for(&tmp.path().join("dbs")), target.as_str()).unwrap();
    let locked = rusqlite::Connection::open(target_file).unwrap();
    locked.execute_batch("BEGIN IMMEDIATE").unwrap();
    be.http_operation(&source, "http-pull", json!({"requestId":"stage"}), NOW + 1)
        .await
        .unwrap();
    locked.execute_batch("ROLLBACK").unwrap();
    drop(locked);
    drop(be);
    drop(reg);

    let (_, be) = backend(&tmp);
    let after_expiry = NOW + MESSAGE_RETENTION_DEFAULT_MS;
    be.sweep_http_dead_letters(&source, after_expiry)
        .await
        .unwrap();

    let source_path = source_file(&tmp, &source);
    assert_eq!(
        be.metrics(&source, after_expiry)
            .await
            .unwrap()
            .backlog_count,
        0
    );
    assert_eq!(row_count(&source_path, "_of_q_http_outbox"), 0);
    let dlq = be
        .http_operation(
            &target,
            "http-pull",
            json!({"requestId":"read-target"}),
            after_expiry,
        )
        .await
        .unwrap();
    assert!(
        dlq["messages"].as_array().unwrap().is_empty(),
        "sweep must not forward a message whose source retention elapsed"
    );
    be.http_operation(
        &source,
        "http-config",
        json!({"requestId":"disable","enabled":false}),
        after_expiry,
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn expired_staged_message_id_is_reusable_without_inheriting_outbox() {
    let tmp = TempDir::new().unwrap();
    let (reg, be) = backend(&tmp);
    let be = be.with_op_budget_ms(100);
    let source = qid("r");
    let target = qid("t");

    let explicit = |body: &[u8]| IncomingMsg {
        id: Some("reuse-me".into()),
        body: body.to_vec(),
        content_type: "text".into(),
        delay_secs: 0,
        timestamp_ms: None,
    };
    be.send(&source, &[explicit(b"old-body")], NOW)
        .await
        .unwrap();
    be.http_operation(
        &source,
        "http-config",
        json!({"requestId":"config","enabled":true,"max_retries":0,"deadLetterQueueId":target.as_str()}),
        NOW,
    )
    .await
    .unwrap();
    be.http_operation(
        &source,
        "http-pull",
        json!({"requestId":"first","visibility_timeout_ms":1}),
        NOW,
    )
    .await
    .unwrap();
    let target_file =
        derive_db_file(&queue_root_for(&tmp.path().join("dbs")), target.as_str()).unwrap();
    let locked = rusqlite::Connection::open(target_file).unwrap();
    locked.execute_batch("BEGIN IMMEDIATE").unwrap();
    be.http_operation(&source, "http-pull", json!({"requestId":"stage"}), NOW + 1)
        .await
        .unwrap();
    locked.execute_batch("ROLLBACK").unwrap();
    drop(locked);
    drop(be);
    drop(reg);

    let (_, be) = backend(&tmp);
    let after_expiry = NOW + MESSAGE_RETENTION_DEFAULT_MS + 1;
    assert_eq!(
        be.metrics(&source, after_expiry)
            .await
            .unwrap()
            .backlog_count,
        0
    );
    let sent = be
        .send(&source, &[explicit(b"new-body")], after_expiry + 1)
        .await
        .unwrap();
    assert_eq!(sent.inserted, 1);
    let pull = be
        .http_operation(
            &source,
            "http-pull",
            json!({"requestId":"reuse","visibility_timeout_ms":1000}),
            after_expiry + 1,
        )
        .await
        .unwrap();
    let messages = pull["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0]["id"], "reuse-me");
    assert_eq!(messages[0]["body"], hex::encode(b"new-body"));
    assert_eq!(messages[0]["attempts"], 1);
    assert_eq!(
        row_count(&source_file(&tmp, &source), "_of_q_http_outbox"),
        0
    );
}

#[tokio::test]
async fn legacy_orphan_http_outbox_rows_are_recovered_in_bounded_batches() {
    let tmp = TempDir::new().unwrap();
    let source = qid("o");

    {
        let (reg, be) = backend(&tmp);
        be.send(&source, &[msg(b"seed", "text")], NOW)
            .await
            .unwrap();
        drop(be);
        drop(reg);
    }

    let source_path = source_file(&tmp, &source);
    {
        let conn = rusqlite::Connection::open(&source_path).unwrap();
        conn.execute_batch("BEGIN IMMEDIATE").unwrap();
        for i in 0..2_005 {
            conn.execute(
                "INSERT INTO _of_q_http_outbox VALUES(?1,?2)",
                rusqlite::params![format!("orphan-{i:05}"), "t".repeat(26)],
            )
            .unwrap();
        }
        conn.execute_batch("COMMIT").unwrap();
    }

    let (_, be) = backend(&tmp);
    let config = be
        .http_operation(
            &source,
            "http-config",
            json!({"requestId":"disable","enabled":false}),
            NOW,
        )
        .await
        .unwrap();
    assert_eq!(config["enabled"], false);
    let remaining = row_count(&source_path, "_of_q_http_outbox");
    assert_eq!(
        remaining, 5,
        "one operation must retire only one bounded batch of orphan rows"
    );

    be.sweep_http_dead_letters(&source, NOW).await.unwrap();
    assert_eq!(
        row_count(&source_path, "_of_q_http_outbox"),
        0,
        "later sweeper ticks must finish the legacy orphan backlog"
    );
}
