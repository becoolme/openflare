//! Per-worker-schedule scoped Cron tick (shared object-store lease store).
//!
//! Every configured schedule is claimed or renewed first so a stale cell
//! notices a newer placement generation within one renewal interval. The
//! claims run with bounded concurrency so unrelated schedules cannot
//! consume the dispatch deadline serially; each due trigger then dispatches
//! under its own schedule claim and epoch.

use super::*;
use futures::stream::{self, StreamExt};

type HeldScope = BTreeMap<ScheduleKey, (LeaseClaim, DateTime<Utc>, LeaseScope)>;

impl<L: LeaseStore> CronRunner<L> {
    /// Per-worker-schedule tick for stores with `per_worker_schedule()`
    /// (shared object store). Every configured schedule is claimed or
    /// renewed first so a stale cell notices a newer placement generation
    /// within one renewal interval; each due trigger then dispatches under
    /// its own schedule claim and epoch.
    pub(super) async fn tick_scoped_inner(
        &mut self,
        desired: Option<&ComputeDesired>,
        desired_expires_at: Option<DateTime<Utc>>,
        assignments: &BTreeMap<String, PodAssignment>,
        now: DateTime<Utc>,
    ) -> CronTickOutcome {
        let mut outcome = CronTickOutcome::default();
        let tick_started = std::time::Instant::now();
        // Whole-map cleanup happens once per tick, never inside each claim.
        self.lease.sweep_expired(now);
        let Some(desired) = desired else {
            return outcome;
        };
        let Some(expires_at) = desired_expires_at else {
            return outcome;
        };
        if now >= expires_at {
            return outcome;
        }
        let minute = now
            .with_second(0)
            .unwrap_or(now)
            .with_nanosecond(0)
            .unwrap_or(now);
        let scheduled_time = minute.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

        let mut scopes: BTreeMap<ScheduleKey, LeaseScope> = BTreeMap::new();
        for tenant in &desired.tenants {
            for worker in &tenant.workers {
                for cron in &worker.crons {
                    let key = ScheduleKey {
                        tenant_id: tenant.tenant_id.clone(),
                        worker_id: worker.worker_id.clone(),
                        schedule_id: cron.schedule_id.clone(),
                    };
                    let scope = LeaseScope {
                        tenant_id: tenant.tenant_id.clone(),
                        worker_id: worker.worker_id.clone(),
                        schedule_id: cron.schedule_id.clone(),
                        generation: worker.placement_generation,
                    };
                    scopes.insert(key, scope);
                }
            }
        }
        self.schedule_tenures
            .retain(|key, _| scopes.contains_key(key));
        if scopes.is_empty() {
            return outcome;
        }

        let mut held_scopes: HeldScope = BTreeMap::new();
        {
            let lease = &self.lease;
            let holder = self.holder.as_str();
            let ttl = self.ttl;
            let results: Vec<(
                ScheduleKey,
                LeaseScope,
                Result<LeaseOutcome, crate::lease::LeaseError>,
            )> = stream::iter(
                scopes
                    .iter()
                    .map(|(key, scope)| (key.clone(), scope.clone())),
            )
            .map(|(key, scope)| async move {
                let result = lease.claim_scoped(&scope, holder, ttl, now).await;
                (key, scope, result)
            })
            .buffer_unordered(SCOPED_LEASE_CONCURRENCY)
            .collect()
            .await;
            for (key, scope, result) in results {
                match result {
                    Ok(LeaseOutcome::Held(claim)) => {
                        let since = self
                            .schedule_tenures
                            .get(&key)
                            .filter(|tenure| tenure.claim.epoch == claim.epoch)
                            .map(|tenure| tenure.leader_since)
                            .unwrap_or(now);
                        self.schedule_tenures.insert(
                            key.clone(),
                            ScheduleTenure {
                                claim: claim.clone(),
                                leader_since: since,
                            },
                        );
                        held_scopes.insert(key, (claim, since, scope));
                    }
                    _ => {
                        self.schedule_tenures.remove(&key);
                    }
                }
            }
        }
        if held_scopes.is_empty() {
            outcome.not_leader = true;
            crate::metrics::lease(false, 0);
            return outcome;
        }
        let max_epoch = held_scopes
            .values()
            .map(|(claim, _, _)| claim.epoch)
            .max()
            .unwrap_or(0);
        crate::metrics::lease(true, max_epoch);

        let mut pod_of: BTreeMap<(&str, &str), &str> = BTreeMap::new();
        for (pod, assignment) in assignments {
            for AssignedWorker {
                tenant_id,
                worker_id,
            } in &assignment.workers
            {
                pod_of.insert((tenant_id.as_str(), worker_id.as_str()), pod.as_str());
            }
        }
        for tenant in &desired.tenants {
            for worker in &tenant.workers {
                for cron in &worker.crons {
                    if !cron_matches(&cron.expression, minute) {
                        continue;
                    }
                    let key = ScheduleKey {
                        tenant_id: tenant.tenant_id.clone(),
                        worker_id: worker.worker_id.clone(),
                        schedule_id: cron.schedule_id.clone(),
                    };
                    let Some((claim, leader_since, scope)) = held_scopes.get(&key) else {
                        outcome.skipped_lease_lost += 1;
                        continue;
                    };
                    let takeover_minute = leader_since
                        .with_second(0)
                        .unwrap_or(*leader_since)
                        .with_nanosecond(0)
                        .unwrap_or(*leader_since);
                    if minute < takeover_minute + Duration::minutes(1) {
                        outcome.post_takeover_blackout = true;
                        continue;
                    }
                    let trigger_key = TriggerKey {
                        worker_id: worker.worker_id.clone(),
                        version_id: worker.active_version.version_id.clone(),
                        schedule_id: cron.schedule_id.clone(),
                        scheduled_time: scheduled_time.clone(),
                    };
                    if self
                        .log
                        .watermark(
                            &trigger_key.worker_id,
                            &trigger_key.version_id,
                            &trigger_key.schedule_id,
                        )
                        .is_some_and(|w| trigger_key.scheduled_time <= w)
                    {
                        continue;
                    }
                    let dispatch = CronDispatchContext {
                        claim,
                        scope: Some(scope),
                        tick_now: now,
                        desired_expires_at: expires_at,
                        tick_started,
                    };
                    if let Err(reason) = self.dispatch_gate(&dispatch) {
                        outcome.record_skip(reason);
                        continue;
                    }
                    if let Err(error) = self.log.claim(&trigger_key) {
                        tracing::error!(
                            tenant = %tenant.tenant_id,
                            worker = %worker.worker_id,
                            schedule_id = %cron.schedule_id,
                            scheduled_time = %trigger_key.scheduled_time,
                            error = %error,
                            "cron claim persist failed; skipping dispatch to preserve at-most-once"
                        );
                        outcome.skipped_claim_persist += 1;
                        continue;
                    }
                    let trigger = CronTrigger {
                        tenant_id: tenant.tenant_id.clone(),
                        worker_id: worker.worker_id.clone(),
                        version_id: worker.active_version.version_id.clone(),
                        schedule_id: cron.schedule_id.clone(),
                        scheduled_time: scheduled_time.clone(),
                        expression: cron.expression.clone(),
                        lease_epoch: claim.epoch,
                    };
                    let Some(pod) =
                        pod_of.get(&(tenant.tenant_id.as_str(), worker.worker_id.as_str()))
                    else {
                        outcome.failed.push(trigger_key);
                        continue;
                    };
                    match self
                        .dispatch_bounded(pod, &trigger, &dispatch, &mut outcome)
                        .await
                    {
                        Ok(()) => outcome.fired.push(trigger_key),
                        Err(CronDispatchError::Skipped(reason)) => {
                            outcome.record_skip(reason);
                        }
                        Err(CronDispatchError::Invoke) => {
                            outcome.failed.push(trigger_key);
                        }
                    }
                }
            }
        }
        outcome
    }
}
