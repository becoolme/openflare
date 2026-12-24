//! Degraded DO launch: a user DO class whose placement or restore
//! failed is left out of the generation instead of holding every other
//! class, and every worker, of the tenant down.
//!
//! A left-out class is never opened: it holds no lease, its dir is not
//! touched (the spec's `worker_classes` stays full, so the post-switch
//! sweep keeps it), and its bindings are stand-ins that reject every
//! call as retryable.

use super::*;

impl Actor {
    /// User DO classes (unique keys) this launch may leave out. Only a
    /// spec that can be rebuilt qualifies. Workflow Engine classes never
    /// do: a failure there keeps the whole-tenant fail-closed path.
    pub(super) fn degradable_do_classes(&self, desired: &TenantLaunchSpec) -> BTreeSet<String> {
        let Some(rl) = desired
            .relaunch
            .as_ref()
            .filter(|_| self.deps.assembler.is_some())
        else {
            return BTreeSet::new();
        };
        let engines: BTreeSet<&str> = rl
            .tenant
            .workers
            .iter()
            .flat_map(|w| w.workflows.iter().map(|wf| wf.unique_key.as_str()))
            .collect();
        rl.tenant
            .workers
            .iter()
            .flat_map(|w| w.durable_object_classes.iter())
            .map(|c| c.unique_key.as_str())
            .filter(|k| !engines.contains(k))
            .map(str::to_string)
            .collect()
    }

    /// Record the classes this launch leaves out and hand back the
    /// leases they took before failing: they never open, so the next
    /// attempt (here or on another cell) may take them.
    pub(super) fn leave_out_do_classes(
        &mut self,
        outcomes: &[crate::do_switch_pipeline::PipeOutcome],
        degraded: &BTreeSet<String>,
        left_out: &[DoLeaseEntry],
    ) {
        for o in outcomes {
            if let Err(e) = &o.result {
                tracing::error!(
                    tenant = %self.tenant_id,
                    worker = %o.scope.worker,
                    class = %o.scope.class_key,
                    stage = ?e.stage(),
                    err = %e.detail(),
                    "do class left out of the generation; its calls fail as retryable"
                );
            }
        }
        crate::do_switch_pipeline::release_all(
            &*self.deps.placement,
            &self.tenant_id,
            left_out,
            self.do_pipeline.concurrency,
        );
        let was_recovering = self.degrade_probe.recovering;
        if self.degrade_probe.note_redegrade(Instant::now()) {
            let streak = self.degrade_probe.re_degrade_streak;
            let backoff_secs = self.degrade_probe.backoff.as_secs();
            self.publish_degrade_streak();
            tracing::warn!(
                tenant = %self.tenant_id,
                streak,
                backoff_secs,
                "do classes left out again after probe recovery; escalating probe backoff"
            );
        } else if was_recovering {
            // The previous full generation had been stable long
            // enough: this re-degrade starts a fresh episode.
            self.publish_degrade_streak();
        }
        self.degraded_do = degraded.clone();
    }

    /// The warm process loaded every class, the left-out ones too, so a
    /// degraded launch cannot swap into it. Same teardown as an expired
    /// prewarm; the serialized spawn takes over.
    pub(super) fn discard_prewarm_for_degraded(&mut self) {
        let Some(mut ctx) = self.prewarm.take() else {
            return;
        };
        if let Some(t) = ctx.task.take() {
            t.abort();
        }
        let work_dir = ctx.work_dir.clone();
        // `ctx.warm` drops here: the GroupChild guard SIGKILLs the
        // parked process group.
        drop(ctx);
        self.prewarm_burned = true;
        crate::metrics::registry().inc(
            "of_host_prewarm_total",
            &[("tenant", &self.tenant_id), ("outcome", "degraded")],
            1.0,
        );
        self.revoke_early_routes("aborted");
        self.retire_prewarm_dir(&work_dir);
    }
}
