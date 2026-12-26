//! Configurable queue retention: the persisted per-queue policy is shared by
//! claims, read probes, metrics and lazy expiry. Time is injected explicitly
//! so the multi-day boundaries run deterministically.

use of_sql::engine::EngineRegistry;
use of_sql::queue::{
    IncomingMsg, QueueBackend, QueueError, QueueId, SqliteQueueBackend,
    MESSAGE_RETENTION_DEFAULT_MS, MESSAGE_RETENTION_MAX_MS, MESSAGE_RETENTION_MIN_MS,
};
use of_sql::wire::{self, AppState};
use std::sync::Arc;
use tempfile::TempDir;

const NOW: i64 = 1_700_000_000_000;
const DAY_MS: i64 = 24 * 60 * 60 * 1000;

fn qid(ch: &str) -> QueueId {
    QueueId::parse(&ch.repeat(26)).unwrap()
}

fn msg(id: &str) -> IncomingMsg {
    IncomingMsg {
        id: Some(id.into()),
        body: b"retention".to_vec(),
        content_type: "text".into(),
        delay_secs: 0,
        timestamp_ms: None,
    }
}

fn backend(tmp: &TempDir) -> SqliteQueueBackend {
    SqliteQueueBackend::new(Arc::new(EngineRegistry::new(tmp.path().join("dbs"))))
}

#[tokio::test]
async fn retention_defaults_to_four_days_and_validates_bounds() {
    let tmp = TempDir::new().unwrap();
    let be = backend(&tmp);
    let q = qid("q");

    assert_eq!(
        be.message_retention(&q).await.unwrap(),
        MESSAGE_RETENTION_DEFAULT_MS
    );
    for invalid in [
        MESSAGE_RETENTION_MIN_MS - 1,
        MESSAGE_RETENTION_MIN_MS + 500,
        MESSAGE_RETENTION_MAX_MS + 1,
    ] {
        assert!(matches!(
            be.configure_message_retention(&q, invalid, NOW).await,
            Err(QueueError::InvalidInput(_))
        ));
    }
    be.configure_message_retention(&q, MESSAGE_RETENTION_MIN_MS, NOW)
        .await
        .unwrap();
    assert_eq!(
        be.message_retention(&q).await.unwrap(),
        MESSAGE_RETENTION_MIN_MS
    );
}

#[tokio::test]
async fn configured_fourteen_day_retention_delivers_on_day_five_and_expires_at_boundary() {
    let tmp = TempDir::new().unwrap();
    let be = backend(&tmp);
    let deliver = qid("d");
    let expire = qid("e");
    be.configure_message_retention(&deliver, MESSAGE_RETENTION_MAX_MS, NOW)
        .await
        .unwrap();
    be.configure_message_retention(&expire, MESSAGE_RETENTION_MAX_MS, NOW)
        .await
        .unwrap();

    be.send(&deliver, &[msg("day-five")], NOW).await.unwrap();
    let day_five = NOW + 5 * DAY_MS;
    assert_eq!(be.backlog(&deliver, day_five).await.unwrap(), 1);
    let claimed = be
        .claim(&deliver, "test", 300_000, 10, None, 60_000, day_five)
        .await
        .unwrap();
    assert_eq!(claimed.messages.len(), 1, "day-five message must deliver");
    assert_eq!(claimed.messages[0].id, "day-five");

    be.send(&expire, &[msg("boundary")], NOW).await.unwrap();
    let before = NOW + MESSAGE_RETENTION_MAX_MS - 1;
    let metrics = be.metrics(&expire, before).await.unwrap();
    assert_eq!(metrics.backlog_count, 1);
    assert_eq!(metrics.message_retention_ms, MESSAGE_RETENTION_MAX_MS);
    let boundary = NOW + MESSAGE_RETENTION_MAX_MS;
    assert_eq!(be.backlog(&expire, boundary).await.unwrap(), 0);
    assert_eq!(
        be.metrics(&expire, boundary).await.unwrap().backlog_count,
        0
    );
    let expired = be
        .claim(&expire, "test", 300_000, 10, None, 60_000, boundary)
        .await
        .unwrap();
    assert!(
        expired.messages.is_empty(),
        "the boundary itself is expired"
    );
}

#[tokio::test]
async fn configured_retention_applies_to_http_pull_reads() {
    let tmp = TempDir::new().unwrap();
    let be = backend(&tmp);
    let q = qid("h");
    be.configure_message_retention(&q, MESSAGE_RETENTION_MAX_MS, NOW)
        .await
        .unwrap();
    be.http_operation(
        &q,
        "http-config",
        serde_json::json!({"requestId": "config-1", "enabled": true}),
        NOW,
    )
    .await
    .unwrap();
    be.send(&q, &[msg("pull-me")], NOW).await.unwrap();
    let pulled = be
        .http_operation(
            &q,
            "http-pull",
            serde_json::json!({
                "requestId": "pull-1",
                "batch_size": 10,
                "visibility_timeout_ms": 30_000
            }),
            NOW + 5 * DAY_MS,
        )
        .await
        .unwrap();
    assert_eq!(pulled["messages"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn delivery_delay_does_not_extend_configured_retention() {
    let tmp = TempDir::new().unwrap();
    let be = backend(&tmp);
    let q = qid("l");
    be.configure_message_retention(&q, MESSAGE_RETENTION_MIN_MS, NOW)
        .await
        .unwrap();
    let mut delayed = msg("delayed");
    delayed.delay_secs = 120;
    be.send(&q, &[delayed], NOW).await.unwrap();

    let boundary = NOW + MESSAGE_RETENTION_MIN_MS;
    assert_eq!(be.backlog(&q, boundary).await.unwrap(), 0);
    assert_eq!(be.metrics(&q, boundary).await.unwrap().backlog_count, 0);
    let claimed = be
        .claim(&q, "test", 300_000, 10, None, 60_000, boundary)
        .await
        .unwrap();
    assert!(
        claimed.messages.is_empty(),
        "the row expires from enqueue time even while its delivery delay is still pending"
    );
}

#[tokio::test]
async fn reducing_retention_hides_newly_expired_rows_immediately() {
    let tmp = TempDir::new().unwrap();
    let be = backend(&tmp);
    let q = qid("s");
    be.configure_message_retention(&q, MESSAGE_RETENTION_MAX_MS, NOW)
        .await
        .unwrap();
    be.send(&q, &[msg("short-lived")], NOW).await.unwrap();
    let day_five = NOW + 5 * DAY_MS;
    assert_eq!(be.backlog(&q, day_five).await.unwrap(), 1);
    be.configure_message_retention(&q, MESSAGE_RETENTION_MIN_MS, day_five)
        .await
        .unwrap();
    assert_eq!(
        be.backlog(&q, day_five).await.unwrap(),
        0,
        "read cutoffs apply the reduced policy before lazy physical deletion"
    );
    assert_eq!(be.metrics(&q, day_five).await.unwrap().backlog_count, 0);
}

#[tokio::test]
async fn reducing_then_increasing_retention_does_not_revive_expired_rows() {
    let tmp = TempDir::new().unwrap();
    let be = backend(&tmp);
    let q = qid("v");
    be.configure_message_retention(&q, MESSAGE_RETENTION_MAX_MS, NOW)
        .await
        .unwrap();
    be.send(&q, &[msg("expired-by-reduction")], NOW)
        .await
        .unwrap();

    let reduced_at = NOW + 5 * DAY_MS;
    be.configure_message_retention(&q, MESSAGE_RETENTION_MIN_MS, reduced_at)
        .await
        .unwrap();
    assert_eq!(be.backlog(&q, reduced_at).await.unwrap(), 0);

    let extended_at = reduced_at + 1;
    be.configure_message_retention(&q, MESSAGE_RETENTION_MAX_MS, extended_at)
        .await
        .unwrap();
    assert_eq!(be.backlog(&q, extended_at).await.unwrap(), 0);
    assert_eq!(be.metrics(&q, extended_at).await.unwrap().backlog_count, 0);
    let claimed = be
        .claim(&q, "test", 300_000, 10, None, 60_000, extended_at)
        .await
        .unwrap();
    assert!(
        claimed.messages.is_empty(),
        "a row expired by the intermediate shorter policy must stay expired"
    );
}

async fn send_numbered(
    be: &SqliteQueueBackend,
    q: &QueueId,
    prefix: &str,
    count: usize,
    now_ms: i64,
) {
    let mut sent = 0;
    while sent < count {
        let end = (sent + 100).min(count);
        let batch: Vec<_> = (sent..end).map(|i| msg(&format!("{prefix}-{i}"))).collect();
        be.send(q, &batch, now_ms).await.unwrap();
        sent = end;
    }
}

#[tokio::test]
async fn expired_messages_do_not_return_when_retention_increases() {
    for (ch, expired_count) in [("a", 1_999), ("b", 2_000), ("c", 2_001)] {
        let tmp = TempDir::new().unwrap();
        let dbs = tmp.path().join("dbs");
        let q = qid(ch);
        let expired_at = NOW + MESSAGE_RETENTION_MIN_MS + 1;
        {
            let be = SqliteQueueBackend::new(Arc::new(EngineRegistry::new(dbs.clone())));
            be.configure_message_retention(&q, MESSAGE_RETENTION_MIN_MS, NOW)
                .await
                .unwrap();
            send_numbered(&be, &q, "expired", expired_count, NOW).await;
            let metrics = be.metrics(&q, expired_at).await.unwrap();
            assert_eq!(
                metrics.backlog_count, 0,
                "{expired_count} expired messages must be hidden before the restart"
            );
        }

        let reopened = SqliteQueueBackend::new(Arc::new(EngineRegistry::new(dbs)));
        let extended_at = expired_at + 1;
        reopened
            .configure_message_retention(&q, MESSAGE_RETENTION_MAX_MS, extended_at)
            .await
            .unwrap();
        assert_eq!(
            reopened.backlog(&q, extended_at).await.unwrap(),
            0,
            "{expired_count} expired messages must not return after retention increases"
        );
        assert_eq!(
            reopened
                .metrics(&q, extended_at)
                .await
                .unwrap()
                .backlog_count,
            0
        );
        let claimed = reopened
            .claim(&q, "test", 300_000, 10, None, 60_000, extended_at)
            .await
            .unwrap();
        assert!(
            claimed.messages.is_empty(),
            "{expired_count} expired messages must not be claimable after retention increases"
        );
    }
}

#[tokio::test]
async fn retention_increase_preserves_expiration_without_cleanup() {
    let tmp = TempDir::new().unwrap();
    let dbs = tmp.path().join("dbs");
    let q = qid("u");
    {
        let be = SqliteQueueBackend::new(Arc::new(EngineRegistry::new(dbs.clone())));
        be.configure_message_retention(&q, MESSAGE_RETENTION_MIN_MS, NOW)
            .await
            .unwrap();
        be.send(&q, &[msg("expired-without-cleanup")], NOW)
            .await
            .unwrap();
    }

    let reopened = SqliteQueueBackend::new(Arc::new(EngineRegistry::new(dbs)));
    let expired_at = NOW + MESSAGE_RETENTION_MIN_MS + 1;
    reopened
        .configure_message_retention(&q, MESSAGE_RETENTION_MAX_MS, expired_at)
        .await
        .unwrap();
    let read_at = expired_at + 1;
    assert_eq!(reopened.backlog(&q, read_at).await.unwrap(), 0);
    assert_eq!(
        reopened.metrics(&q, read_at).await.unwrap().backlog_count,
        0
    );
    let claimed = reopened
        .claim(&q, "test", 300_000, 10, None, 60_000, read_at)
        .await
        .unwrap();
    assert!(
        claimed.messages.is_empty(),
        "expiration must not depend on a cleanup operation having observed it"
    );
}

#[tokio::test]
async fn live_and_new_messages_survive_retention_increase() {
    let tmp = TempDir::new().unwrap();
    let be = backend(&tmp);
    let q = qid("n");
    be.configure_message_retention(&q, MESSAGE_RETENTION_MIN_MS, NOW)
        .await
        .unwrap();
    send_numbered(&be, &q, "expired", 2_001, NOW).await;
    be.send(&q, &[msg("live")], NOW + 30_000).await.unwrap();

    let expired_at = NOW + MESSAGE_RETENTION_MIN_MS + 1;
    assert_eq!(be.metrics(&q, expired_at).await.unwrap().backlog_count, 1);
    let extended_at = expired_at + 1;
    be.configure_message_retention(&q, MESSAGE_RETENTION_MAX_MS, extended_at)
        .await
        .unwrap();
    assert_eq!(be.backlog(&q, extended_at).await.unwrap(), 1);

    let first = be
        .claim(&q, "test", 300_000, 10, None, 60_000, extended_at)
        .await
        .unwrap();
    assert_eq!(first.messages.len(), 1);
    assert_eq!(first.messages[0].id, "live");

    be.send(&q, &[msg("new-send")], extended_at + 1)
        .await
        .unwrap();
    let second = be
        .claim(&q, "test", 300_000, 10, None, 60_000, extended_at + 2)
        .await
        .unwrap();
    assert_eq!(second.messages.len(), 1);
    assert_eq!(second.messages[0].id, "new-send");
    assert_eq!(
        be.metrics(&q, extended_at + 2).await.unwrap().backlog_count,
        2,
        "only the still-live message and the new send remain in the backlog"
    );
}

#[tokio::test]
async fn http_pull_uses_same_expiration_boundary_after_retention_increase() {
    let tmp = TempDir::new().unwrap();
    let be = backend(&tmp);
    let q = qid("p");
    be.configure_message_retention(&q, MESSAGE_RETENTION_MIN_MS, NOW)
        .await
        .unwrap();
    be.http_operation(
        &q,
        "http-config",
        serde_json::json!({"requestId": "config-boundary", "enabled": true}),
        NOW,
    )
    .await
    .unwrap();
    send_numbered(&be, &q, "expired", 2_001, NOW).await;
    be.send(&q, &[msg("live")], NOW + 30_000).await.unwrap();

    let expired_at = NOW + MESSAGE_RETENTION_MIN_MS + 1;
    assert_eq!(be.metrics(&q, expired_at).await.unwrap().backlog_count, 1);
    let extended_at = expired_at + 1;
    be.configure_message_retention(&q, MESSAGE_RETENTION_MAX_MS, extended_at)
        .await
        .unwrap();

    let first = be
        .http_operation(
            &q,
            "http-pull",
            serde_json::json!({
                "requestId": "pull-boundary-1",
                "batch_size": 10,
                "visibility_timeout_ms": 30_000
            }),
            extended_at,
        )
        .await
        .unwrap();
    let first_ids: Vec<_> = first["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["id"].as_str().unwrap())
        .collect();
    assert_eq!(first_ids, ["live"]);
    assert_eq!(first["message_backlog_count"], 1);

    be.send(&q, &[msg("new-send")], extended_at + 1)
        .await
        .unwrap();
    let second = be
        .http_operation(
            &q,
            "http-pull",
            serde_json::json!({
                "requestId": "pull-boundary-2",
                "batch_size": 10,
                "visibility_timeout_ms": 30_000
            }),
            extended_at + 2,
        )
        .await
        .unwrap();
    let second_ids: Vec<_> = second["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["id"].as_str().unwrap())
        .collect();
    assert_eq!(second_ids, ["new-send"]);
}

#[tokio::test]
async fn dead_letter_retention_starts_at_dead_time() {
    let tmp = TempDir::new().unwrap();
    let be = backend(&tmp);
    let q = qid("x");
    be.configure_message_retention(&q, MESSAGE_RETENTION_MAX_MS, NOW)
        .await
        .unwrap();
    be.send(&q, &[msg("dead")], NOW).await.unwrap();

    let dead_at = NOW + 6 * DAY_MS;
    let claimed = be
        .claim(&q, "test", 300_000, 10, None, 60_000, dead_at)
        .await
        .unwrap();
    be.dead_letter(
        &q,
        &claimed.lease_id,
        &[claimed.messages[0].id.clone()],
        "test",
        dead_at,
    )
    .await
    .unwrap();

    // Fourteen days after the original send is only eight dead-letter days:
    // the audit row must still be retained because its clock started at dead_at.
    assert_eq!(
        be.metrics(&q, NOW + MESSAGE_RETENTION_MAX_MS)
            .await
            .unwrap()
            .dead_count,
        1
    );
    assert_eq!(
        be.metrics(&q, dead_at + MESSAGE_RETENTION_MAX_MS - 1)
            .await
            .unwrap()
            .dead_count,
        1
    );
    assert_eq!(
        be.metrics(&q, dead_at + MESSAGE_RETENTION_MAX_MS)
            .await
            .unwrap()
            .dead_count,
        0
    );
}

#[tokio::test]
async fn tenant_attested_configuration_binds_queue_owner() {
    let tmp = TempDir::new().unwrap();
    let be = backend(&tmp);
    let q = qid("o");
    be.configure_message_retention_for_tenant(&q, MESSAGE_RETENTION_MIN_MS, Some("tenant-a"), NOW)
        .await
        .unwrap();
    be.send_for_tenant(&q, &[msg("owned")], Some("tenant-a"), NOW)
        .await
        .unwrap();
    for result in [
        be.send_for_tenant(&q, &[msg("intruder")], Some("tenant-b"), NOW)
            .await
            .map(|_| ()),
        be.configure_message_retention_for_tenant(
            &q,
            MESSAGE_RETENTION_MAX_MS,
            Some("tenant-b"),
            NOW,
        )
        .await,
    ] {
        let err = result.unwrap_err();
        assert!(
            matches!(&err, QueueError::InvalidInput(message) if message.contains("owner tenant mismatch")),
            "{err:?}"
        );
    }
    assert_eq!(
        be.message_retention(&q).await.unwrap(),
        MESSAGE_RETENTION_MIN_MS,
        "a rejected cross-tenant update must not alter the policy"
    );
}

#[tokio::test]
async fn malformed_stored_retention_fails_closed_until_reconfigured() {
    let tmp = TempDir::new().unwrap();
    let dbs = tmp.path().join("dbs");
    let q = qid("m");
    {
        let be = SqliteQueueBackend::new(Arc::new(EngineRegistry::new(dbs.clone())));
        be.configure_message_retention(&q, MESSAGE_RETENTION_MIN_MS, NOW)
            .await
            .unwrap();
    }
    let file =
        of_sql::paths::derive_db_file(&of_sql::paths::queue_root_for(&dbs), q.as_str()).unwrap();
    {
        let conn = rusqlite::Connection::open(file).unwrap();
        conn.execute(
            "UPDATE _of_q_meta SET v='not-a-number' WHERE k='message_retention_ms'",
            [],
        )
        .unwrap();
    }
    let be = SqliteQueueBackend::new(Arc::new(EngineRegistry::new(dbs)));
    assert!(be.message_retention(&q).await.is_err());
    assert!(be.backlog(&q, NOW).await.is_err());
    be.configure_message_retention(&q, MESSAGE_RETENTION_MAX_MS, NOW)
        .await
        .unwrap();
    assert_eq!(
        be.message_retention(&q).await.unwrap(),
        MESSAGE_RETENTION_MAX_MS,
        "an explicit valid update is the recovery path for bad metadata"
    );
}

#[tokio::test]
async fn configured_retention_survives_registry_restart() {
    let tmp = TempDir::new().unwrap();
    let dbs = tmp.path().join("dbs");
    let q = qid("r");
    {
        let be = SqliteQueueBackend::new(Arc::new(EngineRegistry::new(dbs.clone())));
        be.configure_message_retention(&q, MESSAGE_RETENTION_MAX_MS, NOW)
            .await
            .unwrap();
    }
    let reopened = SqliteQueueBackend::new(Arc::new(EngineRegistry::new(dbs)));
    assert_eq!(
        reopened.message_retention(&q).await.unwrap(),
        MESSAGE_RETENTION_MAX_MS
    );
}

#[tokio::test]
async fn dropped_queue_rejects_retention_configuration() {
    let tmp = TempDir::new().unwrap();
    let be = backend(&tmp);
    let q = qid("t");
    be.send(&q, &[msg("gone")], NOW).await.unwrap();
    assert!(be.drop_queue(&q).unwrap());
    assert!(matches!(
        be.configure_message_retention(&q, MESSAGE_RETENTION_MIN_MS, NOW)
            .await,
        Err(QueueError::Dropped)
    ));
}

async fn oneshot(
    app: axum::Router,
    uri: &str,
    body: serde_json::Value,
) -> (u16, serde_json::Value) {
    use tower::ServiceExt;
    let req = axum::http::Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json")
        .body(axum::body::Body::from(body.to_string()))
        .unwrap();
    let res = app.oneshot(req).await.unwrap();
    let status = res.status().as_u16();
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::json!({})),
    )
}

async fn metrics_body(app: axum::Router, id: &str) -> serde_json::Value {
    use tower::ServiceExt;
    let req = axum::http::Request::builder()
        .method("GET")
        .uri(format!("/queues/{id}/metrics"))
        .body(axum::body::Body::empty())
        .unwrap();
    let res = app.oneshot(req).await.unwrap();
    assert_eq!(res.status(), 200);
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn wire_config_round_trip_and_metrics_expose_effective_retention() {
    let tmp = TempDir::new().unwrap();
    let app = wire::app(AppState::new(tmp.path().join("dbs"), [7u8; 32]));
    let id = "w".repeat(26);

    let body = metrics_body(app.clone(), &id).await;
    assert_eq!(body["metrics"]["messageRetentionMs"], 345_600_000);

    let (code, body) = oneshot(
        app.clone(),
        &format!("/queues/{id}/configure"),
        serde_json::json!({
            "tenantId": "team",
            "queueId": id,
            "requestId": "op-1",
            "messageRetentionPeriodSeconds": 1_209_600
        }),
    )
    .await;
    assert_eq!(code, 200, "{body}");
    assert_eq!(body["config"]["messageRetentionPeriodSeconds"], 1_209_600);

    for value in [
        serde_json::json!(59),
        serde_json::json!(60.5),
        serde_json::json!("60"),
        serde_json::json!(1_209_601),
    ] {
        let (code, _) = oneshot(
            app.clone(),
            &format!("/queues/{id}/configure"),
            serde_json::json!({
                "tenantId": "team",
                "queueId": id,
                "requestId": "op-invalid-value",
                "messageRetentionPeriodSeconds": value
            }),
        )
        .await;
        assert_eq!(code, 400);
    }
    for body in [
        serde_json::json!({
            "tenantId": "team",
            "queueId": id,
            "requestId": "op-extra",
            "messageRetentionPeriodSeconds": 1_209_600,
            "extra": true
        }),
        serde_json::json!({
            "tenantId": "team",
            "queueId": "z".repeat(26),
            "requestId": "op-wrong-queue",
            "messageRetentionPeriodSeconds": 1_209_600
        }),
        serde_json::json!({
            "tenantId": "other-team",
            "queueId": id,
            "requestId": "op-cross-tenant",
            "messageRetentionPeriodSeconds": 60
        }),
        serde_json::json!({
            "queueId": id,
            "requestId": "op-no-tenant",
            "messageRetentionPeriodSeconds": 60
        }),
        serde_json::json!({
            "tenantId": "team",
            "requestId": "op-no-queue",
            "messageRetentionPeriodSeconds": 60
        }),
        serde_json::json!({
            "tenantId": "team",
            "queueId": id,
            "messageRetentionPeriodSeconds": 60
        }),
        serde_json::json!({
            "tenantId": "team",
            "queueId": id,
            "requestId": "spaces are not valid",
            "messageRetentionPeriodSeconds": 60
        }),
    ] {
        let (code, _) = oneshot(app.clone(), &format!("/queues/{id}/configure"), body).await;
        assert_eq!(code, 400);
    }

    let body = metrics_body(app, &id).await;
    assert_eq!(body["metrics"]["messageRetentionMs"], 1_209_600_000);
}
