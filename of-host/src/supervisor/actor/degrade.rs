//! Degraded DO launch: a user DO class whose placement or restore
//! failed is left out of the generation instead of holding every other
//! class, and every worker, of the tenant down.
//!
//! A left-out class is never opened: it holds no lease, its dir is not
//! touched (the spec's `worker_classes` stays full, so the post-switch
//! sweep keeps it), and its bindings are stand-ins that reject every
//! call as retryable.

use super::*;

/// How many immediate relaunch attempts the last good degraded
/// generation gets after the probe-recovered full generation fails
/// to spawn/ready before the normal crash backoff takes over.
pub(in crate::supervisor) const DEGRADE_FALLBACK_ATTEMPTS: u8 = 3;

/// The last good degraded class set kept while the full generation
/// switches in; installed only as a fallback if that launch fails.
#[derive(Debug)]
pub(in crate::supervisor) struct DegradeFallback {
    pub(in crate::supervisor) classes: BTreeSet<String>,
    pub(in crate::supervisor) remaining: u8,
}

impl Actor {
    /// A probe-recovered full generation failed to launch. Fall back
    /// to the last good degraded class set: keep the old degraded
    /// generation serving when it never drained, otherwise relaunch
    /// the degraded spec for a few bounded attempts instead of taking
    /// the tenant down for the crash backoff. Returns true when the
    /// failure was handled here.
    pub(super) fn try_degrade_fallback(&mut self, now: Instant) -> bool {
        let Some(fb) = self.degrade_fallback.as_ref() else {
            return false;
        };
        let serving_degraded = self.active.as_ref().is_some_and(|g| {
            self.desired_spec
                .as_ref()
                .is_some_and(|d| g.spec.config_digest == d.config_digest)
        });
        if serving_degraded {
            let classes = fb.classes.clone();
            self.degrade_fallback = None;
            self.degraded_do = classes;
            self.release_probed();
            self.note_redegrade(now);
            self.publish_degraded_do();
            self.set_retry_at(None);
            tracing::warn!(
                tenant = %self.tenant_id,
                classes = ?self.degraded_do,
                "full generation failed before the switch; keeping the last good degraded generation serving"
            );
            return true;
        }
        let classes = {
            let Some(fb) = self.degrade_fallback.as_mut() else {
                return false;
            };
            if fb.remaining == 0 {
                self.degrade_fallback = None;
                return false;
            }
            fb.remaining -= 1;
            fb.classes.clone()
        };
        self.degraded_do = classes;
        self.release_probed();
        self.note_redegrade(now);
        self.publish_degraded_do();
        self.set_retry_at(Some(now));
        tracing::warn!(
            tenant = %self.tenant_id,
            classes = ?self.degraded_do,
            "full generation failed to launch; retrying the last good degraded generation"
        );
        true
    }

    /// Record a recover-to-re-degrade cycle and escalate the probe
    /// backoff, publishing the streak gauge.
    fn note_redegrade(&mut self, now: Instant) {
        if self.degrade_probe.note_redegrade(now) {
            self.publish_degrade_streak();
            let streak = self.degrade_probe.re_degrade_streak;
            let backoff_secs = self.degrade_probe.backoff.as_secs();
            tracing::warn!(
                tenant = %self.tenant_id,
                streak,
                backoff_secs,
                "full generation failed after probe recovery; escalating probe backoff"
            );
        }
    }

    /// Drop the fallback context once the installed generation (full or
    /// degraded) ends the switch-back episode.
    pub(super) fn clear_degrade_fallback(&mut self) {
        self.degrade_fallback = None;
    }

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
        if let Some(fb) = self.degrade_fallback.as_mut() {
            fb.classes = degraded.clone();
        }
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
