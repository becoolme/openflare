//! Bounds of `[[workflows]]` options, checked at pack time.

use super::{LocalError, WorkflowToml};

/// Longest `default_retention` (30 days), as in the signed declaration.
pub(crate) const MAX_WORKFLOW_RETENTION_MS: u64 = 30 * 24 * 60 * 60 * 1000;
/// Highest per-Workflow `concurrency.limit`.
pub(crate) const MAX_WORKFLOW_CONCURRENCY: u64 = 4_500;

impl WorkflowToml {
    /// `cross_worker` is true when `script_name` names another Worker. That
    /// Worker owns the instances, so retention has to be set there.
    pub(super) fn check_options(&self, cross_worker: bool) -> Result<(), LocalError> {
        if self
            .limits_steps
            .is_some_and(|n| !(1..=100_000).contains(&n))
        {
            return Err(LocalError::Worker("workflow limits.steps bounds"));
        }
        if let Some(mode) = &self.admission_mode {
            if mode != "reject" && mode != "queue" {
                return Err(LocalError::Worker(
                    "workflow admissionMode must be reject or queue",
                ));
            }
        }
        if self
            .queue_depth_limit
            .is_some_and(|n| !(1..=100_000).contains(&n))
        {
            return Err(LocalError::Worker("workflow queueDepthLimit bounds"));
        }
        if self
            .concurrency_limit
            .is_some_and(|n| !(1..=MAX_WORKFLOW_CONCURRENCY).contains(&u64::from(n)))
        {
            return Err(LocalError::Worker("workflow concurrencyLimit bounds"));
        }
        for (ms, code) in [
            (
                self.success_retention_ms,
                "workflow successRetentionMs bounds",
            ),
            (self.error_retention_ms, "workflow errorRetentionMs bounds"),
        ] {
            if ms.is_some_and(|ms| ms > MAX_WORKFLOW_RETENTION_MS) {
                return Err(LocalError::Worker(code));
            }
            if ms.is_some() && cross_worker {
                return Err(LocalError::Worker(
                    "workflow default_retention cannot be combined with a script_name of another worker",
                ));
            }
        }
        Ok(())
    }
}
