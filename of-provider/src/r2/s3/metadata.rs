//! Bounded concurrent metadata lookups for S3 list pages.
//!
//! A full R2 list page can carry 1,000 objects. Resolving each object's
//! metadata with a serial HEAD loop takes one round trip per key and
//! misses the shared operation deadline on a high-latency endpoint.
//! Lookups therefore run through a bounded fanout with provider-wide
//! per-tenant and global permit pools. Permits cover only one HEAD and
//! are released when the request completes, errors, expires or is
//! cancelled.

use super::S3R2Provider;
use crate::context::BindingContext;
use crate::error::{ProviderError, UpstreamDetail};
use crate::r2::wire::{R2ListEntry, R2ObjectMetadata};
use futures_util::stream::{self, StreamExt};
use reqwest::header::HeaderMap;
use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, Weak};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

/// Maximum metadata HEADs one list call keeps in flight.
pub const R2_LIST_METADATA_CONCURRENCY: usize = 32;

/// Default per-tenant metadata HEAD concurrency for a standalone provider.
const DEFAULT_METADATA_PER_TENANT: usize = 32;

/// Default global metadata HEAD concurrency for a standalone provider.
const DEFAULT_METADATA_GLOBAL: usize = 64;

/// Prune dead tenant entries once the weak map reaches this many entries.
const TENANT_MAP_PRUNE_AT: usize = 64;

/// Provider-wide metadata HEAD concurrency limiter.
///
/// One limiter is shared by every S3 provider client in a process
/// (including mounted buckets), so concurrent list calls stay within the
/// configured per-tenant and global ceilings. Permits belong to the
/// individual HEAD futures: completing, failing, timing out or dropping
/// a list future releases them immediately.
pub struct MetadataLimiter {
    per_tenant: usize,
    global: Arc<Semaphore>,
    tenants: Mutex<HashMap<String, Weak<Semaphore>>>,
}

impl fmt::Debug for MetadataLimiter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MetadataLimiter")
            .field("per_tenant", &self.per_tenant)
            .field("global", &self.global)
            .finish()
    }
}

impl MetadataLimiter {
    /// Create a limiter with per-tenant and global HEAD ceilings. Zero is
    /// clamped to one and the per-tenant ceiling never exceeds the global
    /// ceiling.
    pub fn new(per_tenant: usize, global: usize) -> Self {
        let global = global.max(1);
        let per_tenant = per_tenant.max(1).min(global);
        Self {
            per_tenant,
            global: Arc::new(Semaphore::new(global)),
            tenants: Mutex::default(),
        }
    }

    fn tenant_semaphore(&self, tenant: &str) -> Arc<Semaphore> {
        let mut tenants = self.tenants.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(sem) = tenants.get(tenant).and_then(Weak::upgrade) {
            return sem;
        }
        if tenants.len() >= TENANT_MAP_PRUNE_AT {
            tenants.retain(|_, weak| weak.strong_count() > 0);
        }
        let sem = Arc::new(Semaphore::new(self.per_tenant));
        tenants.insert(tenant.to_string(), Arc::downgrade(&sem));
        sem
    }

    async fn acquire(
        &self,
        ctx: &BindingContext,
    ) -> Result<(OwnedSemaphorePermit, OwnedSemaphorePermit), ProviderError> {
        let deadline = ctx.deadline();
        let tenant_sem = self.tenant_semaphore(ctx.tenant_id());
        let tenant = acquire_before(&tenant_sem, deadline).await?;
        let global = acquire_before(&self.global, deadline).await?;
        Ok((tenant, global))
    }
}

impl Default for MetadataLimiter {
    fn default() -> Self {
        Self::new(DEFAULT_METADATA_PER_TENANT, DEFAULT_METADATA_GLOBAL)
    }
}

fn list_timeout() -> ProviderError {
    ProviderError::R2ProviderUnavailable(Some(UpstreamDetail::transport("timeout")))
}

async fn acquire_before(
    sem: &Arc<Semaphore>,
    deadline: Instant,
) -> Result<OwnedSemaphorePermit, ProviderError> {
    if Instant::now() >= deadline {
        return Err(list_timeout());
    }
    tokio::time::timeout_at(deadline, sem.clone().acquire_owned())
        .await
        .map_err(|_| list_timeout())?
        .map_err(|_| ProviderError::R2ProviderUnavailable(None))
}

impl S3R2Provider {
    /// Replace the metadata limiter with fresh per-tenant and global
    /// ceilings.
    pub fn with_metadata_limits(mut self, per_tenant: usize, global: usize) -> Self {
        self.metadata_limiter = Arc::new(MetadataLimiter::new(per_tenant, global));
        self
    }

    /// Share one metadata limiter across providers (mounted buckets).
    pub fn with_metadata_limiter(mut self, limiter: Arc<MetadataLimiter>) -> Self {
        self.metadata_limiter = limiter;
        self
    }

    async fn head_for_list(
        &self,
        ctx: &BindingContext,
        physical: &str,
    ) -> Result<Option<HeaderMap>, ProviderError> {
        if Instant::now() >= ctx.deadline() {
            return Err(list_timeout());
        }
        let (_tenant_permit, _global_permit) = self.metadata_limiter.acquire(ctx).await?;
        let remaining = ctx.remaining();
        if remaining.is_zero() {
            return Err(list_timeout());
        }
        self.s3_head(physical, None, remaining).await
    }

    /// Resolve object metadata for the selected list entries with a
    /// bounded concurrent HEAD fanout, preserving entry order and
    /// skipping objects that vanished between listing and HEAD.
    pub(super) async fn resolve_list_metadata(
        &self,
        ctx: &BindingContext,
        selected: &[(R2ListEntry, String)],
    ) -> Result<(Vec<R2ObjectMetadata>, Vec<String>), ProviderError> {
        let mut delimited_prefixes = Vec::new();
        let mut tasks = Vec::with_capacity(selected.len());
        for (entry, _) in selected {
            match entry {
                R2ListEntry::DelimitedPrefix(prefix) => delimited_prefixes.push(prefix.clone()),
                R2ListEntry::Object(meta) => tasks.push(meta.key.clone()),
            }
        }
        let this = self;
        let heads = stream::iter(tasks)
            .map(move |logical| async move {
                let result = async {
                    let physical = this.checked_physical_key(ctx, &logical)?;
                    this.head_for_list(ctx, &physical).await
                }
                .await;
                (logical, result)
            })
            .buffered(R2_LIST_METADATA_CONCURRENCY);
        tokio::pin!(heads);
        let mut objects = Vec::new();
        while let Some((logical, result)) = heads.next().await {
            let Some(headers) = result? else {
                // The object vanished between ListObjects and this HEAD.
                // That is ordinary delete churn, not a backend failure of
                // the whole page (the fs backend hides the same race).
                continue;
            };
            objects.push(self.decode_head(&logical, &headers, None)?);
        }
        Ok((objects, delimited_prefixes))
    }
}
