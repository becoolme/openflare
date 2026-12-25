//! Issue #1307: pre-deploy snapshot gate for the supervisor actor.
//!
//! Runs before the serialized DO switch opens so the old generation
//! keeps serving while the copy is taken and the switch hold does not
//! grow. The task runs off-actor through `spawn_blocking`; completion
//! arrives as `Ev::PreDeploySnapDone`.

use super::*;
use crate::do_pre_deploy::{
    run_pre_deploy_snapshots, PreDeployClassOutcome, PreDeployClassPlan, PreDeployClassResult,
};
use std::sync::atomic::AtomicBool;

pub(super) struct PreDeployCtx {
    pub(super) seq: u64,
    pub(super) old_gen_id: u64,
    pub(super) desired_digest: String,
    pub(super) attempt: Box<TenantLaunchSpec>,
    pub(super) full_desired: Box<TenantLaunchSpec>,
    pub(super) plans: Vec<PreDeployClassPlan>,
    pub(super) deadline: Instant,
    pub(super) cancel: Arc<AtomicBool>,
    pub(super) task: Option<JoinHandle<()>>,
    pub(super) started: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct PreDeployDoneKey {
    pub(super) old_gen_id: u64,
    pub(super) desired_digest: String,
}

fn worker_version<'a>(spec: &'a TenantLaunchSpec, worker_id: &str) -> Option<&'a str> {
    spec.relaunch
        .as_ref()?
        .tenant
        .workers
        .iter()
        .find(|w| w.worker_id == worker_id)
        .map(|w| w.active_version.version_id.as_str())
}

fn version_changed(old: &TenantLaunchSpec, new: &TenantLaunchSpec, worker_id: &str) -> bool {
    match (
        worker_version(old, worker_id),
        worker_version(new, worker_id),
    ) {
        (Some(a), Some(b)) => a != b,
        _ => old.config_digest != new.config_digest,
    }
}

impl Actor {
    fn pre_deploy_plans(
        &self,
        old: &LiveGen,
        new_spec: &TenantLaunchSpec,
    ) -> Vec<PreDeployClassPlan> {
        let Some(new_do) = &new_spec.do_storage else {
            return Vec::new();
        };
        if old.spec.do_storage.is_none() {
            return Vec::new();
        }
        let mut plans = Vec::new();
        for (worker_id, keys) in &new_do.worker_classes {
            if !version_changed(&old.spec, new_spec, worker_id) {
                continue;
            }
            let old_version = worker_version(&old.spec, worker_id)
                .unwrap_or("")
                .to_string();
            let new_version = worker_version(new_spec, worker_id)
                .unwrap_or("")
                .to_string();
            for key in keys {
                let Some(lease) = old
                    .leases
                    .iter()
                    .find(|l| l.scope.worker == *worker_id && l.scope.class_key == *key)
                else {
                    continue;
                };
                let class_dir = new_do.tenant_dir.join(worker_id).join(key);
                plans.push(PreDeployClassPlan {
                    scope: crate::do_placement::PlacementScope {
                        tenant: self.tenant_id.clone(),
                        worker: worker_id.clone(),
                        class_key: key.clone(),
                        class_dir,
                    },
                    epoch: lease.epoch,
                    replaced_version: old_version.clone(),
                    version: new_version.clone(),
                });
            }
        }
        plans
    }

    fn abort_pre_deploy_task(&mut self) {
        if let Some(mut ctx) = self.pre_deploy.take() {
            ctx.cancel.store(true, Ordering::SeqCst);
            if ctx.started {
                if let Some(wal) = self.deps.do_snap.as_ref().and_then(|c| c.wal.as_ref()) {
                    for p in &ctx.plans {
                        wal.on_snapshot_failed(&p.scope.class_key);
                    }
                }
            }
            if let Some(t) = ctx.task.take() {
                t.abort();
            }
        }
    }

    pub(super) fn cancel_stale_pre_deploy(&mut self, desired_digest: &str) {
        if self
            .pre_deploy
            .as_ref()
            .is_some_and(|c| c.desired_digest != desired_digest)
        {
            self.abort_pre_deploy_task();
        }
    }

    pub(super) fn cancel_pre_deploy(&mut self) {
        self.abort_pre_deploy_task();
    }

    /// Gate at the top of `launch_after_preflight`. Returns `true` when
    /// the launch must return to the actor loop while snapshots run (or
    /// while a strict-mode failure has stopped the deploy); returns
    /// `false` when the normal switch path may proceed immediately.
    pub(super) fn pre_deploy_gate(
        &mut self,
        desired: &TenantLaunchSpec,
        full_desired: &TenantLaunchSpec,
    ) -> bool {
        let Some(snap) = self.deps.do_snap.clone() else {
            return false;
        };
        let Some(active) = &self.active else {
            return false;
        };
        let old_gen_id = active.id;
        let desired_digest = full_desired.config_digest.clone();
        if self
            .pre_deploy_done
            .as_ref()
            .is_some_and(|k| k.old_gen_id == old_gen_id && k.desired_digest == desired_digest)
        {
            return false;
        }
        let plans = self.pre_deploy_plans(active, desired);
        if plans.is_empty() {
            return false;
        }
        let same = self.pre_deploy.as_ref().is_some_and(|c| {
            c.old_gen_id == old_gen_id
                && c.desired_digest == desired_digest
                && c.attempt.config_digest == desired.config_digest
        });
        if !same {
            self.abort_pre_deploy_task();
            self.pre_deploy_seq += 1;
            let seq = self.pre_deploy_seq;
            let cancel = Arc::new(AtomicBool::new(false));
            let timeout = Duration::from_millis(snap.pre_deploy_timeout_ms);
            self.pre_deploy = Some(PreDeployCtx {
                seq,
                old_gen_id,
                desired_digest,
                attempt: Box::new(desired.clone()),
                full_desired: Box::new(full_desired.clone()),
                plans,
                deadline: Instant::now() + timeout,
                cancel,
                task: None,
                started: false,
            });
        }
        let _ = self.drive_pre_deploy();
        true
    }

    fn drive_pre_deploy(&mut self) -> bool {
        let Some(ctx) = self.pre_deploy.as_ref() else {
            return true;
        };
        if ctx.started {
            return true;
        }
        if Instant::now() >= ctx.deadline {
            let seq = ctx.seq;
            let results: Vec<PreDeployClassResult> = ctx
                .plans
                .iter()
                .map(|p| PreDeployClassResult {
                    scope: p.scope.clone(),
                    outcome: PreDeployClassOutcome::Timeout,
                    elapsed_ms: 0,
                    wal_touched: false,
                })
                .collect();
            self.on_pre_deploy_snap_done(seq, results);
            return true;
        }
        if self.do_snap_in_flight.is_some() {
            // A periodic snapshot flight owns the WAL label for now;
            // it completes through `on_do_snap_done` and re-drives us.
            return true;
        }
        let Some(ctx) = self.pre_deploy.as_mut() else {
            return true;
        };
        ctx.started = true;
        let seq = ctx.seq;
        let plans = ctx.plans.clone();
        let plans_timeout = ctx.plans.clone();
        let deadline = ctx.deadline;
        let cancel = ctx.cancel.clone();
        let snap = self.deps.do_snap.clone().expect("gate checked do_snap");
        let wal_present = snap.wal.is_some();
        let ev_tx = self.ev_tx.clone();
        let task = tokio::spawn(async move {
            let cancel_block = cancel.clone();
            let join = tokio::task::spawn_blocking(move || {
                run_pre_deploy_snapshots(&snap, &plans, deadline, &cancel_block)
            });
            let results =
                match tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), join).await
                {
                    Ok(Ok(r)) => r,
                    Ok(Err(e)) => plans_timeout
                        .iter()
                        .map(|p| PreDeployClassResult {
                            scope: p.scope.clone(),
                            outcome: PreDeployClassOutcome::Failed(format!("snapshot task: {e}")),
                            elapsed_ms: 0,
                            wal_touched: wal_present,
                        })
                        .collect(),
                    Err(_) => {
                        cancel.store(true, Ordering::SeqCst);
                        plans_timeout
                            .iter()
                            .map(|p| PreDeployClassResult {
                                scope: p.scope.clone(),
                                outcome: PreDeployClassOutcome::Timeout,
                                elapsed_ms: 0,
                                wal_touched: wal_present,
                            })
                            .collect()
                    }
                };
            let _ = ev_tx.send(Ev::PreDeploySnapDone { seq, results }).await;
        });
        if let Some(ctx) = self.pre_deploy.as_mut() {
            ctx.task = Some(task);
        }
        true
    }

    pub(super) fn service_pre_deploy(&mut self) {
        if self.pre_deploy.is_some() {
            self.drive_pre_deploy();
        }
    }

    pub(super) fn pre_deploy_wake(&self) -> Option<Instant> {
        self.pre_deploy.as_ref().map(|c| c.deadline)
    }

    pub(super) fn on_pre_deploy_snap_done(&mut self, seq: u64, results: Vec<PreDeployClassResult>) {
        if !self.pre_deploy.as_ref().is_some_and(|c| c.seq == seq) {
            return;
        }
        let ctx = self.pre_deploy.take().expect("seq matched");
        let mut any_failure = false;
        let mut failure_detail: Option<String> = None;
        for r in &results {
            let (outcome, bytes, snap_seq, snap_epoch) = match &r.outcome {
                PreDeployClassOutcome::Committed { snap } => {
                    ("ok", Some(snap.bytes), Some(snap.seq), Some(snap.epoch))
                }
                PreDeployClassOutcome::Reused { snap } => {
                    ("reused", Some(snap.bytes), Some(snap.seq), Some(snap.epoch))
                }
                PreDeployClassOutcome::Empty => ("empty", None, None, None),
                PreDeployClassOutcome::SkippedLowDisk { .. } => {
                    ("skipped_low_disk", None, None, None)
                }
                PreDeployClassOutcome::Failed(_) => ("failed", None, None, None),
                PreDeployClassOutcome::Timeout => ("timeout", None, None, None),
            };
            let m = crate::metrics::registry();
            m.inc(
                "of_host_do_pre_deploy_snapshots_total",
                &[("tenant", &self.tenant_id), ("outcome", outcome)],
                1.0,
            );
            m.observe(
                "of_host_do_pre_deploy_snapshot_seconds",
                &[("tenant", &self.tenant_id)],
                r.elapsed_ms as f64 / 1000.0,
            );
            if r.wal_touched {
                if let Some(wal) = self.deps.do_snap.as_ref().and_then(|c| c.wal.as_ref()) {
                    match &r.outcome {
                        PreDeployClassOutcome::Committed { snap } => {
                            wal.on_snapshot_committed(&r.scope.class_key, snap.seq)
                        }
                        _ => wal.on_snapshot_failed(&r.scope.class_key),
                    }
                }
            }
            match &r.outcome {
                PreDeployClassOutcome::Committed { .. } => {
                    tracing::info!(
                        tenant = %self.tenant_id,
                        worker = %r.scope.worker,
                        class = %r.scope.class_key,
                        epoch = snap_epoch,
                        seq = snap_seq,
                        bytes,
                        elapsed_ms = r.elapsed_ms,
                        "do pre-deploy snapshot committed"
                    );
                }
                PreDeployClassOutcome::Reused { .. } => {
                    tracing::info!(
                        tenant = %self.tenant_id,
                        worker = %r.scope.worker,
                        class = %r.scope.class_key,
                        epoch = snap_epoch,
                        seq = snap_seq,
                        bytes,
                        elapsed_ms = r.elapsed_ms,
                        "do pre-deploy snapshot reused a recent committed snapshot"
                    );
                }
                PreDeployClassOutcome::Empty => {
                    tracing::info!(
                        tenant = %self.tenant_id,
                        worker = %r.scope.worker,
                        class = %r.scope.class_key,
                        "do pre-deploy snapshot skipped; the class has no data yet"
                    );
                }
                PreDeployClassOutcome::SkippedLowDisk {
                    free_bytes,
                    floor_bytes,
                } => {
                    any_failure = true;
                    failure_detail.get_or_insert_with(|| {
                        format!("{}: snapshot staging free-space floor", r.scope.class_key)
                    });
                    tracing::warn!(
                        tenant = %self.tenant_id,
                        worker = %r.scope.worker,
                        class = %r.scope.class_key,
                        elapsed_ms = r.elapsed_ms,
                        strict = self
                            .deps
                            .do_snap
                            .as_ref()
                            .is_some_and(|c| c.pre_deploy_strict),
                        ?free_bytes,
                        floor_bytes,
                        "do pre-deploy snapshot skipped; staging free space is below the floor or unavailable"
                    );
                }
                PreDeployClassOutcome::Failed(err) => {
                    any_failure = true;
                    failure_detail.get_or_insert_with(|| format!("{}: {err}", r.scope.class_key));
                    tracing::warn!(
                        tenant = %self.tenant_id,
                        worker = %r.scope.worker,
                        class = %r.scope.class_key,
                        elapsed_ms = r.elapsed_ms,
                        strict = self
                            .deps
                            .do_snap
                            .as_ref()
                            .is_some_and(|c| c.pre_deploy_strict),
                        error = %err,
                        "do pre-deploy snapshot failed; continuing unless strict"
                    );
                }
                PreDeployClassOutcome::Timeout => {
                    any_failure = true;
                    failure_detail.get_or_insert_with(|| format!("{}: timeout", r.scope.class_key));
                    tracing::warn!(
                        tenant = %self.tenant_id,
                        worker = %r.scope.worker,
                        class = %r.scope.class_key,
                        elapsed_ms = r.elapsed_ms,
                        strict = self
                            .deps
                            .do_snap
                            .as_ref()
                            .is_some_and(|c| c.pre_deploy_strict),
                        "do pre-deploy snapshot timed out; continuing unless strict"
                    );
                }
            }
        }
        let strict = self
            .deps
            .do_snap
            .as_ref()
            .is_some_and(|c| c.pre_deploy_strict);
        if any_failure && strict {
            self.on_launch_failed(SpawnFailure {
                reason: "pre-deploy-snapshot",
                detail: failure_detail,
            });
            return;
        }
        // Default-mode failures continue the deploy, and strict-mode
        // failures returned above. Either way this step is spent for this
        // (old generation, desired) pair so a prewarm retry does not copy
        // a second time.
        self.pre_deploy_done = Some(PreDeployDoneKey {
            old_gen_id: ctx.old_gen_id,
            desired_digest: ctx.desired_digest.clone(),
        });
        if matches!(
            self.state,
            TenantState::Draining
                | TenantState::Stopped
                | TenantState::Hibernating
                | TenantState::Hibernated
        ) {
            return;
        }
        let same_gen = self.active.as_ref().is_some_and(|g| g.id == ctx.old_gen_id);
        let same_desired = self
            .desired_spec
            .as_ref()
            .is_some_and(|d| d.config_digest == ctx.desired_digest);
        if !same_gen || !same_desired {
            self.start_pending_launch(false);
            return;
        }
        self.launch_after_predeploy(ctx.attempt, ctx.full_desired.as_ref());
    }
}
