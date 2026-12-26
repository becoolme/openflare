//! Manual cron trigger (`CRON_RUN`) cell-op executor.
//!
//! The control plane cannot call into a pull-based cell, so "Run now"
//! rides the generic cell-op queue. Its payload carries ONLY the caller
//! selector — exactly one of `scheduleId` or `expression`. Identity is
//! resolved here from the installed signed `compute.desired`; payload or
//! row fields are never authority for tenant/version material.
//!
//! Execution is deliberately independent from automatic cron:
//!
//! - only the current cron lease holder dispatches, and the trigger
//!   carries that lease epoch into of-host's existing fence;
//! - the host idempotency identity uses a manual schedule slot derived
//!   from the op id (`manual!sha256(op.id)`), a namespace impossible for
//!   a configured schedule id. A manual run therefore neither consumes
//!   nor is shadowed by the automatic `(worker, version, schedule,
//!   minute)` slot, and two manual runs never dedupe each other;
//! - the generic executed-op journal (persist-before-ack in
//!   `wfops_tick`) is the durable at-most-once boundary for redelivered
//!   ops. Ambiguous delivery failures are terminal rather than blindly
//!   retried; only host-typed PROVABLY-undelivered responses are left
//!   PENDING for a later tick;
//! - a throwing tenant `scheduled()` handler is still an executed
//!   manual trigger. The ack is `DONE` with `outcome:"exception"` —
//!   truthful execution, not a transport failure.

use crate::cron::{CronTrigger, CronTriggerWireError, HttpCronInvoker};
use crate::execset::{truncate_utf16, CellOp, CellOpAck};
use crate::lease::{LeaseOutcome, LeaseScope, LeaseStore};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use snapshot_protocol::compute_desired::{
    valid_cron_expression, ComputeDesired, MAX_CRON_EXPR_LEN, MAX_IDENTIFIER_LEN,
};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

/// Cell-op kind minted by the control plane's manual cron endpoint.
pub const CRON_RUN_KIND: &str = "CRON_RUN";
/// Control-plane default manual-run TTL. The op row carries no creation
/// time and the payload is contractually selector-only, so
/// `expiresAt - TTL` is the stable op-minting instant for the default
/// path. Using it (rather than each attempt's clock) keeps the host
/// idempotency key stable for one op across crash/redelivery windows.
const CRON_RUN_DEFAULT_TTL_SECS: i64 = 600;
/// Bounded outcome text echoed in the ack result.
const MAX_OUTCOME_CHARS: usize = 128;
/// Bounded executor error text (same budget as wfops).
const MAX_ERROR_CHARS: usize = 2 * 1024;
/// A manual trigger begins only while the claim still has this margin.
const LEASE_DISPATCH_MARGIN_SECS: i64 = 1;

fn done(op: &CellOp, result: serde_json::Value) -> CellOpAck {
    CellOpAck {
        bookmark: None,
        seq: op.seq,
        status: "DONE",
        result: Some(result),
        error: None,
    }
}

fn fail(op: &CellOp, error: &str) -> CellOpAck {
    CellOpAck {
        bookmark: None,
        seq: op.seq,
        status: "FAILED",
        result: None,
        error: Some(truncate_utf16(error, MAX_ERROR_CHARS).0),
    }
}

fn expired(op: &CellOp) -> CellOpAck {
    CellOpAck {
        bookmark: None,
        seq: op.seq,
        status: "EXPIRED",
        result: None,
        error: Some("dispatch deadline passed".into()),
    }
}

/// Executor result. `Defer` means nothing was consumed and the op must
/// stay PENDING — either this cell is not the lease holder or of-host
/// typed-proved that no dispatch was attempted.
#[derive(Debug, PartialEq)]
pub enum CronRunExecution {
    /// A terminal ack the generic op loop may journal and POST.
    Terminal(CellOpAck),
    /// No terminal outcome; retry on a later pull until `expiresAt`.
    Defer,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CronRunPayload {
    #[serde(default)]
    schedule_id: Option<String>,
    #[serde(default)]
    expression: Option<String>,
}

enum Selector {
    Schedule {
        schedule_id: String,
        expression: String,
    },
    Adhoc {
        expression: String,
    },
}

fn valid_worker_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_IDENTIFIER_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b':' | b'.'))
}

fn valid_schedule_id(id: &str) -> bool {
    valid_worker_id(id)
}

/// The host idempotency schedule slot for one manual op. `!` is outside
/// the signed-desired schedule-id charset (`[A-Za-z0-9_.:-]`), so no
/// configured trigger can ever share this namespace; hashing keeps the
/// value fixed-width and header-safe even though op ids are opaque text.
pub fn manual_schedule_slot(op_id: &str) -> String {
    format!("manual!{}", hex::encode(Sha256::digest(op_id.as_bytes())))
}

/// Lease key slot shared by all ad hoc manual runs of one worker/tenant.
/// It stays outside the configured schedule-id charset and avoids creating
/// a permanent per-op lease object in the shared store.
const MANUAL_LEASE_SLOT: &str = "manual!";

/// Build the exact bounded terminal result contract documented for
/// CRON_RUN (`{delivered,outcome,cron,scheduledTime}`). Exposed for wire
/// fixture generation so the pinned JSON is real serializer output, not
/// a hand-written approximation.
pub fn manual_run_result(
    delivered: bool,
    outcome: &str,
    cron: &str,
    scheduled_time: &str,
) -> serde_json::Value {
    let (outcome, _) = truncate_utf16(outcome, MAX_OUTCOME_CHARS);
    serde_json::json!({
        "delivered": delivered,
        "outcome": outcome,
        "cron": cron,
        "scheduledTime": scheduled_time,
    })
}

fn error_code(body: Option<&serde_json::Value>) -> Option<&str> {
    body.and_then(|j| j.pointer("/error/code"))
        .and_then(|c| c.as_str())
}

/// These typed rejections happen before of-host consumes the dedupe
/// slot or attempts the facade dispatch. Leaving the op PENDING is
/// therefore safe and preserves at-most-once while allowing generation
/// switches, wakeups, pod convergence lag and leader handoff to finish.
fn provably_undelivered(code: &str) -> bool {
    matches!(
        code,
        "OF_CRON_SWITCHING"
            | "OF_CRON_WORKER_NOT_READY"
            | "OF_CRON_STALE_EPOCH"
            | "OF_CRON_EPOCH_JUMP"
            | "OF_CRON_UNKNOWN_WORKER"
    )
}

/// Lease-gated manual cron executor over of-host's real
/// `POST /v1/cron/trigger` surface.
pub struct CronRunExecutor {
    invoker: HttpCronInvoker,
    pods: BTreeMap<String, String>,
    lease: Arc<dyn LeaseStore>,
    holder: String,
    ttl: chrono::Duration,
    exclusions: Option<Arc<crate::pod_exclusion::PodExclusions>>,
    clock: Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>,
}

impl CronRunExecutor {
    /// Build the executor from the same loopback `[[pods]]` bases as
    /// automatic cron. `lease` must be the SAME lease implementation the
    /// automatic runner uses so both share holder/epoch authority.
    pub fn new(
        pods: &[(String, String)],
        timeout: Duration,
        lease: Arc<dyn LeaseStore>,
        holder: impl Into<String>,
        ttl: chrono::Duration,
    ) -> Result<Self, String> {
        let invoker = HttpCronInvoker::new(pods, timeout)?;
        let mut map = BTreeMap::new();
        for (id, base) in pods {
            map.insert(id.clone(), base.trim_end_matches('/').to_string());
        }
        Ok(Self {
            invoker,
            pods: map,
            lease,
            holder: holder.into(),
            ttl,
            exclusions: None,
            clock: Arc::new(Utc::now),
        })
    }

    /// Use the live pod-exclusion view, matching delivery assignment.
    pub fn with_exclusions(mut self, exclusions: Arc<crate::pod_exclusion::PodExclusions>) -> Self {
        self.exclusions = Some(exclusions);
        self
    }

    fn now(&self) -> DateTime<Utc> {
        (self.clock)()
    }

    fn pod_for(&self, tenant_id: &str, worker_id: &str) -> Option<String> {
        let excluded = self
            .exclusions
            .as_ref()
            .map(|e| e.excluded())
            .unwrap_or_default();
        let ids: Vec<String> = self
            .pods
            .keys()
            .filter(|p| !excluded.contains(*p))
            .cloned()
            .collect();
        crate::assign::rendezvous_pick(tenant_id, worker_id, &ids).map(str::to_string)
    }

    fn selector(
        op: &CellOp,
        worker: &snapshot_protocol::compute_desired::WorkerDesired,
    ) -> Result<Selector, CellOpAck> {
        let payload = serde_json::from_value::<CronRunPayload>(op.payload.clone())
            .map_err(|_| fail(op, "malformed payload"))?;
        match (payload.schedule_id, payload.expression) {
            (Some(schedule_id), None) => {
                if !valid_schedule_id(&schedule_id) {
                    return Err(fail(op, "invalid scheduleId"));
                }
                let Some(cron) = worker
                    .crons
                    .iter()
                    .find(|cron| cron.schedule_id == schedule_id)
                else {
                    return Err(fail(op, "schedule.not-configured"));
                };
                Ok(Selector::Schedule {
                    schedule_id,
                    expression: cron.expression.clone(),
                })
            }
            (None, Some(expression)) => {
                if expression.len() > MAX_CRON_EXPR_LEN || !valid_cron_expression(&expression) {
                    return Err(fail(op, "invalid cron expression"));
                }
                Ok(Selector::Adhoc { expression })
            }
            _ => Err(fail(op, "exactly one selector required")),
        }
    }

    /// Execute one op, or defer it untouched. `desired` and
    /// `desired_expires_at` must come from the controller's installed
    /// signed snapshot under one lock.
    pub async fn execute(
        &self,
        op: &CellOp,
        desired: Option<&ComputeDesired>,
        desired_expires_at: Option<DateTime<Utc>>,
    ) -> CronRunExecution {
        if !valid_worker_id(&op.worker_id) {
            return CronRunExecution::Terminal(fail(op, "invalid workerId"));
        }
        let now_epoch = self.now().timestamp();
        let Some(deadline) = op.expires_at else {
            return CronRunExecution::Terminal(fail(op, "missing expiresAt"));
        };
        if now_epoch >= deadline {
            return CronRunExecution::Terminal(expired(op));
        }
        let Some(desired) = desired else {
            return CronRunExecution::Terminal(fail(op, "no desired installed"));
        };
        let now = self.now();
        if desired_expires_at.map_or(true, |expires| now >= expires) {
            return CronRunExecution::Terminal(fail(op, "desired.expired"));
        }
        let Some((tenant_id, worker)) = desired
            .tenants
            .iter()
            .flat_map(|t| t.workers.iter().map(move |w| (t.tenant_id.as_str(), w)))
            .find(|(_, w)| w.worker_id == op.worker_id)
        else {
            return CronRunExecution::Terminal(fail(op, "worker.undeployed"));
        };
        let selector = match Self::selector(op, worker) {
            Ok(s) => s,
            Err(ack) => return CronRunExecution::Terminal(ack),
        };
        let (expression, lease_schedule_id) = match &selector {
            Selector::Schedule {
                schedule_id,
                expression,
            } => (expression.clone(), schedule_id.clone()),
            Selector::Adhoc { expression } => (expression.clone(), MANUAL_LEASE_SLOT.to_string()),
        };
        let scope = LeaseScope {
            tenant_id: tenant_id.to_string(),
            worker_id: op.worker_id.clone(),
            schedule_id: lease_schedule_id,
            generation: worker.placement_generation,
        };

        // Lease gate: losing or failing to renew means THIS cell does
        // nothing. The op is not journaled or acked — the leader (now or
        // after handoff) owns execution. Validation above is side-effect
        // free, so doing it before renewal is safe.
        self.lease.sweep_expired(now);
        let claim = match self
            .lease
            .claim_scoped(&scope, &self.holder, self.ttl, now)
            .await
        {
            Ok(LeaseOutcome::Held(claim)) => claim,
            _ => return CronRunExecution::Defer,
        };
        if !self.lease.held_scoped(
            &scope,
            &claim,
            now + chrono::Duration::seconds(LEASE_DISPATCH_MARGIN_SECS),
        ) {
            return CronRunExecution::Defer;
        }
        let Some(pod_id) = self.pod_for(tenant_id, &op.worker_id) else {
            return CronRunExecution::Terminal(fail(op, "no pod available"));
        };
        // A manual run is a NOW event, not the canonical minute — but
        // its idempotency identity must be stable FOR THIS OP. The row's
        // expiry is minted as click-time + CRON_RUN_DEFAULT_TTL_SECS on
        // the control plane's default path; subtracting that TTL gives a
        // deterministic op-minting instant (`.000Z`, matching the public
        // contract examples). A custom expiry still yields a deterministic
        // per-op instant even when it is not exactly the click second.
        // Crash-before-journal redelivery therefore replays the exact host
        // idempotency key and hits of-host dedupe instead of refiring.
        let Some(minted) = deadline
            .checked_sub(CRON_RUN_DEFAULT_TTL_SECS)
            .and_then(|secs| DateTime::from_timestamp(secs, 0))
        else {
            return CronRunExecution::Terminal(fail(op, "invalid expiresAt"));
        };
        let scheduled_time = minted.to_rfc3339_opts(SecondsFormat::Millis, true);
        // The op-id-derived schedule slot is the crucial independence
        // boundary: it cannot equal any configured automatic schedule id.
        let slot = manual_schedule_slot(&op.id);
        let trigger = CronTrigger {
            tenant_id: tenant_id.to_string(),
            worker_id: op.worker_id.clone(),
            version_id: worker.active_version.version_id.clone(),
            schedule_id: slot,
            scheduled_time: scheduled_time.clone(),
            expression: expression.clone(),
            lease_epoch: claim.epoch,
        };
        // Re-check immediately before the only side effect. Both deadlines
        // can pass while the lease claim is awaited; keep their terminal
        // outcomes, while lease loss is still pre-dispatch and therefore
        // leaves the op honestly PENDING.
        let dispatch_now = self.now();
        if dispatch_now.timestamp() >= deadline {
            return CronRunExecution::Terminal(expired(op));
        }
        if desired_expires_at.map_or(true, |expires| dispatch_now >= expires) {
            return CronRunExecution::Terminal(fail(op, "desired.expired"));
        }
        if !self.lease.held_scoped(
            &scope,
            &claim,
            dispatch_now + chrono::Duration::seconds(LEASE_DISPATCH_MARGIN_SECS),
        ) {
            return CronRunExecution::Defer;
        }
        let wire = match self.invoker.trigger_wire(&pod_id, &trigger).await {
            Ok(w) => w,
            Err(CronTriggerWireError::Unassigned) => {
                return CronRunExecution::Terminal(fail(op, "worker unassigned"));
            }
            Err(CronTriggerWireError::Transport) => {
                // Connect/read/timeout is ambiguous: the request may have
                // landed. Never retry it implicitly; the consumed op is a
                // truthful delivery failure (the same at-most-once choice
                // automatic cron makes after its durable claim).
                return CronRunExecution::Terminal(fail(op, "cron delivery transport"));
            }
        };
        if wire.status.is_success() {
            let body = wire.body.as_ref();
            if body
                .and_then(|j| j.get("duplicate"))
                .and_then(|d| d.as_bool())
                == Some(true)
            {
                // A duplicate proves this exact op-key was already consumed,
                // but not whether that consumed attempt entered scheduled().
                // Do not fire again and do not invent a workerd outcome.
                return CronRunExecution::Terminal(fail(op, "duplicate trigger outcome unknown"));
            }
            if body
                .and_then(|j| j.get("delivered"))
                .and_then(|d| d.as_bool())
                == Some(true)
            {
                let outcome = body
                    .and_then(|j| j.get("outcome"))
                    .and_then(|o| o.as_str())
                    .unwrap_or("unknown");
                return CronRunExecution::Terminal(done(
                    op,
                    manual_run_result(true, outcome, &expression, &scheduled_time),
                ));
            }
            return CronRunExecution::Terminal(fail(op, "cron delivery malformed response"));
        }

        let code = error_code(wire.body.as_ref());
        // A facade-produced outcome — especially `exception` — proves
        // the scheduled invocation happened. That is a DONE manual run,
        // even though of-host uses HTTP 502 to keep automatic dispatch
        // honest about non-ok outcomes.
        if code == Some("OF_CRON_DELIVERY_FAILED") {
            if let Some(outcome) = wire
                .body
                .as_ref()
                .and_then(|j| j.get("outcome"))
                .and_then(|o| o.as_str())
            {
                return CronRunExecution::Terminal(done(
                    op,
                    manual_run_result(true, outcome, &expression, &scheduled_time),
                ));
            }
        }
        if code.is_some_and(provably_undelivered) {
            return CronRunExecution::Defer;
        }
        let message = code
            .map(str::to_string)
            .unwrap_or_else(|| format!("cron delivery status {}", wire.status));
        CronRunExecution::Terminal(fail(op, &message))
    }
}

#[cfg(test)]
mod tests;
