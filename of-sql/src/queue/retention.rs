//! Per-queue message retention policy and bounded lazy expiry.
//!
//! The policy lives in the queue database itself because reads, claims,
//! metrics and expiry must all use the same value even when a queue is
//! opened on a different cell after recovery. Databases written before
//! retention was configurable have no metadata row and keep the original
//! four-day default.

use rusqlite::{params, OptionalExtension};

use super::{
    enforce_owner, ensure_queue_db, queue_table_exists, run_internal, run_internal_read,
    valid_owner, EngineError, QueueError, QueueId, SqliteQueueBackend, HTTP_PURGE_ROUNDS_PER_OP,
    MESSAGE_RETENTION_DEFAULT_MS, MESSAGE_RETENTION_MAX_MS, MESSAGE_RETENTION_MIN_MS, PURGE_BATCH,
};

pub(super) fn valid_message_retention_ms(retention_ms: i64) -> bool {
    (MESSAGE_RETENTION_MIN_MS..=MESSAGE_RETENTION_MAX_MS).contains(&retention_ms)
        && retention_ms % 1_000 == 0
}

pub(crate) fn validate_message_retention_ms(retention_ms: i64) -> Result<(), QueueError> {
    if valid_message_retention_ms(retention_ms) {
        return Ok(());
    }
    Err(QueueError::InvalidInput(format!(
        "message retention must be a whole number of seconds in {}..={} ms",
        MESSAGE_RETENTION_MIN_MS, MESSAGE_RETENTION_MAX_MS
    )))
}

/// Effective retention for one queue database. Absent metadata means the
/// pre-configuration default; malformed or out-of-range metadata is treated
/// as corruption and fails the operation rather than silently changing the
/// expiry policy.
pub(super) fn message_retention_ms_of(tx: &rusqlite::Transaction<'_>) -> Result<i64, EngineError> {
    if !queue_table_exists(tx, "_of_q_meta")? {
        return Ok(MESSAGE_RETENTION_DEFAULT_MS);
    }
    let raw: Option<String> = tx
        .query_row(
            "SELECT v FROM _of_q_meta WHERE k='message_retention_ms'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    let Some(raw) = raw else {
        return Ok(MESSAGE_RETENTION_DEFAULT_MS);
    };
    let retention_ms = raw
        .parse::<i64>()
        .map_err(|_| EngineError::Message("invalid queue retention metadata".into()))?;
    if !valid_message_retention_ms(retention_ms) {
        return Err(EngineError::Message(
            "queue retention metadata out of range".into(),
        ));
    }
    Ok(retention_ms)
}

pub(super) fn retention_cutoff_for(now_ms: i64, retention_ms: i64) -> i64 {
    now_ms.saturating_sub(retention_ms)
}

/// Metadata key for the newest retention cutoff that has already taken
/// effect. Rows whose retention timestamp is at or before this boundary stay
/// expired even if the policy is later extended; otherwise the bounded lazy
/// purge would decide which subset of an expired backlog could reappear.
const EXPIRED_THROUGH_META: &str = "retention_expired_through_ms";

fn expired_through_ms_of(tx: &rusqlite::Transaction<'_>) -> Result<i64, EngineError> {
    if !queue_table_exists(tx, "_of_q_meta")? {
        return Ok(i64::MIN);
    }
    let raw: Option<String> = tx
        .query_row(
            "SELECT v FROM _of_q_meta WHERE k=?1",
            [EXPIRED_THROUGH_META],
            |r| r.get(0),
        )
        .optional()?;
    let Some(raw) = raw else {
        return Ok(i64::MIN);
    };
    raw.parse::<i64>()
        .map_err(|_| EngineError::Message("invalid queue expiration boundary metadata".into()))
}

fn remember_expiration_boundary(
    tx: &rusqlite::Transaction<'_>,
    cutoff: i64,
) -> Result<(), EngineError> {
    if cutoff <= expired_through_ms_of(tx)? {
        return Ok(());
    }
    tx.execute(
        "INSERT OR REPLACE INTO _of_q_meta(k,v) VALUES(?1,?2)",
        params![EXPIRED_THROUGH_META, cutoff.to_string()],
    )
    .map_err(EngineError::Sqlite)?;
    Ok(())
}

pub(super) fn retention_cutoff(
    tx: &rusqlite::Transaction<'_>,
    now_ms: i64,
) -> Result<i64, EngineError> {
    let policy_cutoff = retention_cutoff_for(now_ms, message_retention_ms_of(tx)?);
    Ok(policy_cutoff.max(expired_through_ms_of(tx)?))
}

pub(super) fn purge_expired(
    tx: &rusqlite::Transaction<'_>,
    now_ms: i64,
) -> Result<(), EngineError> {
    let policy_cutoff = retention_cutoff_for(now_ms, message_retention_ms_of(tx)?);
    let expired_through = expired_through_ms_of(tx)?;
    let cutoff = policy_cutoff.max(expired_through);
    let has_outbox = queue_table_exists(tx, "_of_q_http_outbox")?;
    if has_outbox {
        // Retire staged DLQ outbox state in the same transaction as the
        // source message it references. Without this an unavailable target
        // plus source retention leaves an orphan row that blocks
        // configuration forever (issue #1411). The selection is the exact
        // bounded batch deleted from `_of_q_messages` below; live staged
        // transfers are untouched.
        tx.execute(
            "DELETE FROM _of_q_http_outbox WHERE message_id IN \
               (SELECT id FROM _of_q_messages WHERE created_at <= ?1 \
                ORDER BY created_at,id LIMIT ?2)",
            params![cutoff, PURGE_BATCH as i64],
        )
        .map_err(EngineError::Sqlite)?;
    }
    let deleted_messages = tx
        .execute(
            "DELETE FROM _of_q_messages WHERE id IN \
           (SELECT id FROM _of_q_messages WHERE created_at <= ?1 \
            ORDER BY created_at,id LIMIT ?2)",
            params![cutoff, PURGE_BATCH as i64],
        )
        .map_err(EngineError::Sqlite)?;
    let deleted_dead = tx
        .execute(
            "DELETE FROM _of_q_dead WHERE id IN \
           (SELECT id FROM _of_q_dead WHERE dead_at <= ?1 \
            ORDER BY dead_at LIMIT ?2)",
            params![cutoff, PURGE_BATCH as i64],
        )
        .map_err(EngineError::Sqlite)?;
    if deleted_messages > 0 || deleted_dead > 0 {
        remember_expiration_boundary(tx, policy_cutoff)?;
    }
    if has_outbox {
        // Recover orphan rows left by older builds or crash windows where
        // the source message was already gone. One bounded batch per call
        // drains any legacy backlog over repeated operations.
        tx.execute(
            "DELETE FROM _of_q_http_outbox WHERE message_id IN \
               (SELECT o.message_id FROM _of_q_http_outbox o \
                WHERE NOT EXISTS(SELECT 1 FROM _of_q_messages m WHERE m.id=o.message_id) \
                ORDER BY o.message_id LIMIT ?1)",
            params![PURGE_BATCH as i64],
        )
        .map_err(EngineError::Sqlite)?;
    }
    purge_http_transfers(tx, now_ms)?;
    Ok(())
}

/// Bounded expiry of DLQ transfer receipts (issue #972). Receipts live on
/// the *target* queue and were previously purged only when the target
/// itself ran an HTTP pull operation; a target consumed through the normal
/// dispatcher claim path accumulated one permanent receipt per forwarded
/// message. `purge_expired` (send/claim/metrics) and the settlement paths
/// now run this batch alongside message retention, using the same retention
/// cutoff and batch bound. The receipt must outlive the forwarded message's
/// retention window so a racing duplicate forwarder cannot re-enqueue a
/// consumed message (see `forward_http_dead_letters`).
pub(super) fn purge_http_transfers(
    tx: &rusqlite::Transaction<'_>,
    now_ms: i64,
) -> Result<(), EngineError> {
    if !queue_table_exists(tx, "_of_q_http_transfers")? {
        return Ok(());
    }
    tx.execute(
        "DELETE FROM _of_q_http_transfers WHERE id IN \
           (SELECT id FROM _of_q_http_transfers WHERE created_at <= ?1 \
            ORDER BY created_at,id LIMIT ?2)",
        params![retention_cutoff(tx, now_ms)?, PURGE_BATCH as i64],
    )
    .map_err(EngineError::Sqlite)?;
    Ok(())
}

/// HTTP replay state uses the same lazy retention rule as messages. Every
/// delete statement selects at most `PURGE_BATCH` rows through the retention
/// indexes, and the fixed round count keeps the total work of one request
/// bounded. A larger expired backlog is removed over later operations instead
/// of turning one request into a table-wide scan/delete.
pub(super) fn purge_http_retention(
    tx: &rusqlite::Transaction<'_>,
    now_ms: i64,
) -> Result<(), EngineError> {
    let cutoff = retention_cutoff(tx, now_ms)?;
    for delete in [
        "DELETE FROM _of_q_http_results WHERE id IN \
           (SELECT id FROM _of_q_http_results WHERE created_at <= ?1 \
            ORDER BY created_at,id LIMIT ?2)",
        "DELETE FROM _of_q_http_receipts WHERE receipt IN \
           (SELECT receipt FROM _of_q_http_receipts WHERE expires_at <= ?1 \
            ORDER BY expires_at,receipt LIMIT ?2)",
        "DELETE FROM _of_q_http_transfers WHERE id IN \
           (SELECT id FROM _of_q_http_transfers WHERE created_at <= ?1 \
            ORDER BY created_at,id LIMIT ?2)",
    ] {
        for _ in 0..HTTP_PURGE_ROUNDS_PER_OP {
            let deleted = tx
                .execute(delete, params![cutoff, PURGE_BATCH as i64])
                .map_err(EngineError::Sqlite)?;
            if deleted < PURGE_BATCH {
                break;
            }
        }
    }
    Ok(())
}

impl SqliteQueueBackend {
    /// Persist the queue's retention policy at the caller's queue clock. The
    /// update is one ordinary internal transaction, so it survives restart and
    /// carries the same fencing/persistence guarantees as every other queue
    /// mutation. The clock also fixes the expiration boundary in effect
    /// before and immediately after the policy change.
    pub async fn configure_message_retention(
        &self,
        queue: &QueueId,
        retention_ms: i64,
        now_ms: i64,
    ) -> Result<(), QueueError> {
        self.configure_message_retention_for_tenant(queue, retention_ms, None, now_ms)
            .await
    }

    /// Tenant-attested configuration. Like send and claim, the first
    /// authenticated write binds an unowned queue so a later tenant cannot
    /// claim a control-plane-created queue merely by writing first.
    pub async fn configure_message_retention_for_tenant(
        &self,
        queue: &QueueId,
        retention_ms: i64,
        owner_tenant: Option<&str>,
        now_ms: i64,
    ) -> Result<(), QueueError> {
        validate_message_retention_ms(retention_ms)?;
        if owner_tenant.is_some_and(|owner| !valid_owner(owner)) {
            return Err(QueueError::InvalidInput("invalid owner tenant".into()));
        }
        let owner = owner_tenant.map(str::to_owned);
        let engine = self.engine(queue).await?;
        let ctx = self.ctx(&engine);
        run_internal(engine, ctx, move |tx| {
            ensure_queue_db(tx)?;
            enforce_owner(tx, owner.as_deref())?;
            // Replacing the policy is the last moment an expiration boundary
            // under the old policy can be captured. A reduction also makes
            // the new policy's later cutoff effective immediately, so retain
            // the newer of the two. Malformed policy metadata has no meaningful
            // old cutoff; a valid update is its documented recovery path.
            let mut boundary = retention_cutoff_for(now_ms, retention_ms);
            match message_retention_ms_of(tx) {
                Ok(old_retention) => {
                    boundary = boundary.max(retention_cutoff_for(now_ms, old_retention));
                }
                Err(EngineError::Message(_)) => {}
                Err(error) => return Err(error),
            }
            remember_expiration_boundary(tx, boundary)?;
            tx.execute(
                "INSERT OR REPLACE INTO _of_q_meta(k,v) VALUES('message_retention_ms',?1)",
                params![retention_ms.to_string()],
            )
            .map_err(EngineError::Sqlite)?;
            Ok(())
        })
        .await
    }

    /// Effective persisted retention, or the four-day default for a queue
    /// database written before this setting existed.
    pub async fn message_retention(&self, queue: &QueueId) -> Result<i64, QueueError> {
        let engine = self.engine(queue).await?;
        let ctx = self.ctx(&engine);
        run_internal_read(engine, ctx, message_retention_ms_of).await
    }
}
