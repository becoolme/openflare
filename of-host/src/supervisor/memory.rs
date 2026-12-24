//! Limit-triggered restarts and the fresh-directory rule their prewarm
//! depends on (policy: `crate::memory_headroom`).

use super::*;
use crate::memory_headroom::{admits_prewarm, judge, LimitVerdict};

impl Actor {
    /// Act on one monitor sample of the active generation.
    pub(super) fn enforce_limits(&mut self, now: Instant, usage: &crate::monitor::ResourceUsage) {
        let Some((gen, pid, limits)) = self.active.as_ref().map(|g| (g.id, g.pid, g.spec.limits))
        else {
            return;
        };
        let rss_bytes = usage.rss_bytes.unwrap_or(0);
        let verdict = judge(usage, &limits, || self.deps.sampler.available_memory(pid));
        let bursting = matches!(
            verdict,
            LimitVerdict::Burst { .. } | LimitVerdict::Pressure { .. }
        );
        if bursting && self.burst_gen != Some(gen) {
            tracing::info!(
                tenant = %self.tenant_id,
                gen,
                rss_bytes,
                "rss above the soft limit; running on free machine memory"
            );
        }
        self.burst_gen = bursting.then_some(gen);
        let (reason, available) = match verdict {
            LimitVerdict::Within | LimitVerdict::Burst { .. } => return,
            LimitVerdict::Restart(reason) => (reason, None),
            LimitVerdict::Pressure { available } => ("memory_pressure", Some(available)),
        };
        // A launch is already on its way (or queued) and replaces this
        // generation, or an aborted child must be reaped first.
        if self.pending.is_some()
            || self.preflight.is_some()
            || self.prewarm.is_some()
            || self.launch_waiting
            || !self.dying_pending.is_empty()
        {
            return;
        }
        if available.is_some() && !self.deps.sampler.claim_pressure_restart(now) {
            return;
        }
        self.runtime
            .stats
            .over_limit_restarts
            .fetch_add(1, Ordering::Relaxed);
        crate::metrics::registry().inc(
            "of_host_limit_restarts_total",
            &[("tenant", &self.tenant_id), ("reason", reason)],
            1.0,
        );
        tracing::warn!(
            tenant = %self.tenant_id,
            gen,
            reason,
            rss_bytes,
            fds = usage.fds.unwrap_or(0),
            available_bytes = ?available,
            "resource limit exceeded; starting graceful restart"
        );
        self.start_pending_launch(false);
    }

    /// Whether memory allows a second process. Judged from the host
    /// process: the new generation gets its own cgroup leaf, so the
    /// serving generation's leaf limit does not apply to it.
    pub(super) fn memory_admits_prewarm(&self, limits: &crate::spec::ResourceLimits) -> bool {
        admits_prewarm(
            limits,
            self.deps.sampler.available_memory(std::process::id()),
        )
    }

    /// Assemble `desired` into a new `gen-<n>` dir. `None` when there is
    /// no assembler or the spec carries nothing to re-assemble from.
    pub(super) fn reassemble_fresh(
        &self,
        desired: &TenantLaunchSpec,
    ) -> Option<Result<Box<TenantLaunchSpec>, crate::assemble::AssembleError>> {
        self.reassemble_without(desired, &self.degraded_do)
    }

    /// [`Self::reassemble_fresh`] launching without the DO classes in
    /// `degraded` instead of the recorded `degraded_do`.
    pub(super) fn reassemble_without(
        &self,
        desired: &TenantLaunchSpec,
        degraded: &std::collections::BTreeSet<String>,
    ) -> Option<Result<Box<TenantLaunchSpec>, crate::assemble::AssembleError>> {
        let asm = self.deps.assembler.as_ref()?;
        let rl = desired.relaunch.as_ref()?;
        let gen = self.deps.gen_counter.fetch_add(1, Ordering::Relaxed) + 1;
        // MIG-4: `rl.tenant` is always the FULL desired tenant —
        // `self.excluded` filters it on every rebuild so a reduced
        // generation stays reduced across retries.
        let tenant = crate::exclusion::filtered_tenant(&rl.tenant, &self.excluded)
            .unwrap_or_else(|| rl.tenant.clone());
        Some(
            off_worker(|| assemble_without(asm.as_ref(), &tenant, rl.revision, gen, degraded)).map(
                |mut s| {
                    if !self.excluded.is_empty() || !degraded.is_empty() {
                        s.config_digest = desired.config_digest.clone();
                    }
                    // Only the converger sets this; the next restart needs it.
                    s.relaunch = desired.relaunch.clone();
                    Box::new(s)
                },
            ),
        )
    }

    /// Prewarm `attempt`, first moving it to a fresh dir when its own was
    /// already used. A restart of unchanged content starts from the dir
    /// the serving process runs in; spawning there would delete its
    /// sockets.
    pub(super) fn start_prewarm_fresh(
        &mut self,
        attempt: &TenantLaunchSpec,
        desired: &TenantLaunchSpec,
    ) -> Result<(), String> {
        if !self.memory_admits_prewarm(&attempt.limits) {
            return Err("not enough free memory for a second process".into());
        }
        let spent = self.spent_dir.as_ref() == Some(&attempt.work_dir);
        if !spent && !self.dir_referenced(&attempt.work_dir) {
            self.spent_dir = Some(attempt.work_dir.clone());
            return self.start_prewarm(attempt, desired);
        }
        let fresh = self
            .reassemble_fresh(attempt)
            .ok_or("generation dir already used and cannot be re-assembled")?
            .map_err(|e| format!("reassembly: {e}"))?;
        let started = self.start_prewarm(&fresh, desired);
        if started.is_err() && !self.dir_referenced(&fresh.work_dir) {
            let _ = std::fs::remove_dir_all(&fresh.work_dir);
        }
        started
    }
}

/// One rebuild of `tenant`: the DO classes in `degraded` render as
/// stand-ins until a full generation is back.
pub(super) fn assemble_without(
    asm: &dyn TenantAssembler,
    tenant: &snapshot_protocol::compute_desired::TenantDesired,
    revision: u64,
    gen: u64,
    degraded: &std::collections::BTreeSet<String>,
) -> Result<TenantLaunchSpec, crate::assemble::AssembleError> {
    if degraded.is_empty() {
        asm.assemble(tenant, revision, gen)
    } else {
        asm.assemble_degraded(tenant, revision, gen, degraded)
    }
}

/// Run blocking work from the actor without holding a runtime worker.
/// An assemble re-reads and hashes every embedded module (tens of MB);
/// done in place it stalled every task queued behind that worker,
/// ingress included, for about a second on each limit restart.
pub(super) fn off_worker<T>(work: impl FnOnce() -> T) -> T {
    match tokio::runtime::Handle::try_current() {
        Ok(h) if h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(work)
        }
        _ => work(),
    }
}
