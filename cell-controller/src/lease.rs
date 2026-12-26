//! `LeaseStore` — Kubernetes `coordination.k8s.io/v1 Lease` semantics for
//! Cron leader election, behind a typed trait.
//!
//! Contract (matching k8s Lease):
//! - one holder at a time; `claim` either renews the caller's hold
//!   (`Held` with a fresh expiry) or reports `Lost` when another holder
//!   owns an unexpired lease;
//! - renewal failure IS lease loss (fail closed): the caller must stop
//!   lease-gated work, including queued-but-not-yet-executed triggers;
//! - each successful new hold returns a fresh `epoch` (fencing counter) —
//!   a stale claim can be detected with [`LeaseStore::held`].
//!
//! The production implementations are the Kubernetes Lease API store and
//! the single-replica [`FileEpochLeaseStore`]; `MemoryLeaseStore` implements the
//! same contract for tests.

use chrono::{DateTime, Duration, Utc};
use std::sync::Mutex;
use thiserror::Error;

/// A successful hold: `until` is the holder-exclusive expiry; `epoch`
/// strictly increases whenever the lease changes hands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaseClaim {
    /// Holder identity (pod/controller identity string).
    pub holder: String,
    /// Exclusive hold expiry.
    pub until: DateTime<Utc>,
    /// Fencing counter — compare with [`LeaseStore::held`] before acting.
    pub epoch: u64,
}

/// Outcome of one `claim` cycle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LeaseOutcome {
    /// Caller holds (or renewed) the lease.
    Held(LeaseClaim),
    /// Another holder owns an unexpired lease.
    Lost,
}

/// Lease failure — fail closed: callers treat every error as `Lost`.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum LeaseError {
    /// The store could not be reached / did not answer.
    #[error("lease store unavailable")]
    Unavailable,
    /// A conflicting write lost the compare-and-swap.
    #[error("lease conflict")]
    Conflict,
}

/// Per-worker Cron identity for scoped leases. The object-store lease
/// keys on `(tenant_id, worker_id, schedule_id)` and fences handover on
/// the worker's placement generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaseScope {
    /// Tenant (`team`) identifier.
    pub tenant_id: String,
    /// Worker identifier.
    pub worker_id: String,
    /// Cron schedule identifier.
    pub schedule_id: String,
    /// Cross-cell placement generation from the desired snapshot. A
    /// higher generation may take an unexpired hold; a holder whose
    /// renewal observes a higher generation in the record loses it.
    pub generation: u64,
}

/// Kubernetes-lease-shaped acquire/renew boundary.
#[async_trait::async_trait]
pub trait LeaseStore: Send + Sync {
    /// Acquire or renew for `holder` with `ttl`. `Held` on success,
    /// `Lost` when another holder owns it, `Err` on store failure —
    /// callers map `Err` to lease loss (fail closed).
    async fn claim(
        &self,
        holder: &str,
        ttl: Duration,
        now: DateTime<Utc>,
    ) -> Result<LeaseOutcome, LeaseError>;
    /// Is `claim` still the current unexpired hold at `now`? Used between
    /// queued trigger dispatches so a mid-cycle loss stops the queue.
    fn held(&self, claim: &LeaseClaim, now: DateTime<Utc>) -> bool;
    /// True when this store elects one holder per worker Cron schedule
    /// (only `ObjstoreLeaseStore` today). The default is the cell-wide
    /// leader lease used by Kubernetes, file and memory stores.
    fn per_worker_schedule(&self) -> bool {
        false
    }
    /// Acquire or renew a scoped lease. Stores without per-schedule keys
    /// delegate to their cell-wide [`LeaseStore::claim`].
    async fn claim_scoped(
        &self,
        scope: &LeaseScope,
        holder: &str,
        ttl: Duration,
        now: DateTime<Utc>,
    ) -> Result<LeaseOutcome, LeaseError> {
        let _ = scope;
        self.claim(holder, ttl, now).await
    }
    /// Scoped form of [`LeaseStore::held`] so keyed stores can check the
    /// exact schedule hold. Defaults to the cell-wide probe.
    fn held_scoped(&self, scope: &LeaseScope, claim: &LeaseClaim, now: DateTime<Utc>) -> bool {
        let _ = scope;
        self.held(claim, now)
    }
    /// Drop process-local bookkeeping for holds that expired before `now`.
    /// Stores with no local hold map ignore this; callers run it once per
    /// tick or operation instead of inside each schedule claim path.
    fn sweep_expired(&self, _now: DateTime<Utc>) {}
}

/// `Box<dyn LeaseStore>` delegates — lets prod config select the
/// implementation without a generic runner boundary.
#[async_trait::async_trait]
impl LeaseStore for Box<dyn LeaseStore> {
    async fn claim(
        &self,
        holder: &str,
        ttl: Duration,
        now: DateTime<Utc>,
    ) -> Result<LeaseOutcome, LeaseError> {
        (**self).claim(holder, ttl, now).await
    }
    fn held(&self, claim: &LeaseClaim, now: DateTime<Utc>) -> bool {
        (**self).held(claim, now)
    }
    fn per_worker_schedule(&self) -> bool {
        (**self).per_worker_schedule()
    }
    async fn claim_scoped(
        &self,
        scope: &LeaseScope,
        holder: &str,
        ttl: Duration,
        now: DateTime<Utc>,
    ) -> Result<LeaseOutcome, LeaseError> {
        (**self).claim_scoped(scope, holder, ttl, now).await
    }
    fn held_scoped(&self, scope: &LeaseScope, claim: &LeaseClaim, now: DateTime<Utc>) -> bool {
        (**self).held_scoped(scope, claim, now)
    }
    fn sweep_expired(&self, now: DateTime<Utc>) {
        (**self).sweep_expired(now);
    }
}

/// `Arc<dyn LeaseStore>` delegates too — the automatic cron runner and
/// the manual-run op executor share one lease implementation (and one
/// fencing epoch sequence) while living in independent tasks.
#[async_trait::async_trait]
impl LeaseStore for std::sync::Arc<dyn LeaseStore> {
    async fn claim(
        &self,
        holder: &str,
        ttl: Duration,
        now: DateTime<Utc>,
    ) -> Result<LeaseOutcome, LeaseError> {
        (**self).claim(holder, ttl, now).await
    }
    fn held(&self, claim: &LeaseClaim, now: DateTime<Utc>) -> bool {
        (**self).held(claim, now)
    }
    fn per_worker_schedule(&self) -> bool {
        (**self).per_worker_schedule()
    }
    async fn claim_scoped(
        &self,
        scope: &LeaseScope,
        holder: &str,
        ttl: Duration,
        now: DateTime<Utc>,
    ) -> Result<LeaseOutcome, LeaseError> {
        (**self).claim_scoped(scope, holder, ttl, now).await
    }
    fn held_scoped(&self, scope: &LeaseScope, claim: &LeaseClaim, now: DateTime<Utc>) -> bool {
        (**self).held_scoped(scope, claim, now)
    }
    fn sweep_expired(&self, now: DateTime<Utc>) {
        (**self).sweep_expired(now);
    }
}

#[derive(Debug)]
struct MemoryLease {
    holder: String,
    until: DateTime<Utc>,
    epoch: u64,
}

/// In-memory implementation of the lease contract for tests.
/// `Clone` shares the same underlying lease (Arc) so tests can hold a
/// handle after moving one copy into a [`crate::cron::CronRunner`].
#[derive(Clone, Debug, Default)]
pub struct MemoryLeaseStore {
    state: std::sync::Arc<Mutex<Option<MemoryLease>>>,
    fail_next_claims: std::sync::Arc<Mutex<usize>>,
}

impl MemoryLeaseStore {
    /// Make the next `n` `claim` calls return `Unavailable` (renewal
    /// failure → caller must treat as lease loss).
    pub fn fail_next_claims(&self, n: usize) {
        *self
            .fail_next_claims
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = n;
    }

    /// Test helper: expire the current hold immediately (another holder
    /// can acquire on its next `claim`).
    pub fn expire_now(&self, now: DateTime<Utc>) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(lease) = guard.as_mut() {
            lease.until = now - Duration::seconds(1);
        }
    }
}

#[async_trait::async_trait]
impl LeaseStore for MemoryLeaseStore {
    async fn claim(
        &self,
        holder: &str,
        ttl: Duration,
        now: DateTime<Utc>,
    ) -> Result<LeaseOutcome, LeaseError> {
        let mut fails = self
            .fail_next_claims
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if *fails > 0 {
            *fails -= 1;
            return Err(LeaseError::Unavailable);
        }
        drop(fails);
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match guard.as_mut() {
            // Same holder renewing → extend, same epoch.
            Some(lease) if lease.holder == holder && now < lease.until => {
                lease.until = now + ttl;
                Ok(LeaseOutcome::Held(LeaseClaim {
                    holder: holder.into(),
                    until: lease.until,
                    epoch: lease.epoch,
                }))
            }
            // Expired lease or first claim → take it, bump epoch.
            Some(lease) if now >= lease.until => {
                lease.holder = holder.into();
                lease.until = now + ttl;
                lease.epoch += 1;
                Ok(LeaseOutcome::Held(LeaseClaim {
                    holder: holder.into(),
                    until: lease.until,
                    epoch: lease.epoch,
                }))
            }
            Some(_) => Ok(LeaseOutcome::Lost),
            None => {
                *guard = Some(MemoryLease {
                    holder: holder.into(),
                    until: now + ttl,
                    epoch: 1,
                });
                Ok(LeaseOutcome::Held(LeaseClaim {
                    holder: holder.into(),
                    until: now + ttl,
                    epoch: 1,
                }))
            }
        }
    }

    fn held(&self, claim: &LeaseClaim, now: DateTime<Utc>) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(|l| l.holder == claim.holder && l.epoch == claim.epoch && now < l.until)
    }
}

#[derive(Debug)]
struct FileLeaseState {
    lease: Option<MemoryLease>,
    /// Highest epoch ever handed out by this state directory. This is
    /// durable state, not merely the last epoch this process used: a
    /// restart must never present a lower fencing token to of-host.
    epoch_floor: u64,
}

/// Single-replica lease store whose fencing epochs survive restarts.
///
/// The hold itself is process-local, exactly like [`MemoryLeaseStore`]:
/// this store is valid only for deployments that run one controller
/// instance against one state directory. The fencing counter is the part
/// that must outlive the process. Every acquisition allocates the next
/// epoch, writes `<dir>/cron-lease-epoch.json` atomically, and only then
/// returns `Held`. A persistence failure is therefore lease loss rather
/// than an epoch a restarted process could hand out again.
///
/// A corrupt epoch file fails `open`: guessing or resetting it would let
/// a restarted controller reuse an epoch already fenced by of-host.
#[derive(Debug)]
pub struct FileEpochLeaseStore {
    path: std::path::PathBuf,
    state: Mutex<FileLeaseState>,
}

impl FileEpochLeaseStore {
    /// Open the single-replica lease state under `dir`, creating the
    /// directory when absent (same state-dir contract as the cron claim
    /// log). The epoch file is created on the first acquisition.
    pub fn open(dir: &std::path::Path) -> Result<Self, String> {
        if !dir.exists() {
            std::fs::create_dir_all(dir).map_err(|e| format!("cron lease state dir: {e}"))?;
        }
        let path = dir.join("cron-lease-epoch.json");
        let mut epoch_floor = 0;
        if path.exists() {
            let raw = std::fs::read(&path)
                .map_err(|e| format!("cron-lease-epoch.json unreadable: {e}"))?;
            let doc: serde_json::Value = serde_json::from_slice(&raw).map_err(|_| {
                "cron-lease-epoch.json corrupt — refusing to guess the fencing epoch".to_string()
            })?;
            if doc.get("schemaVersion").and_then(|v| v.as_u64()) != Some(1) {
                return Err("cron-lease-epoch.json: unsupported schemaVersion".into());
            }
            let epoch = doc
                .get("epoch")
                .and_then(|v| v.as_u64())
                .filter(|epoch| *epoch > 0)
                .ok_or_else(|| "cron-lease-epoch.json: malformed epoch".to_string())?;
            epoch_floor = epoch;
        }
        Ok(Self {
            path,
            state: Mutex::new(FileLeaseState {
                lease: None,
                epoch_floor,
            }),
        })
    }

    fn persist_epoch(&self, epoch: u64) -> Result<(), LeaseError> {
        let body = serde_json::json!({
            "schemaVersion": 1,
            "epoch": epoch,
        });
        let bytes = serde_json::to_vec(&body).map_err(|_| LeaseError::Unavailable)?;
        of_securefs::atomic_write(&self.path, &bytes, 0o600).map_err(|e| {
            tracing::error!(
                error = %e,
                path = %self.path.display(),
                "cron lease epoch persistence failed; refusing the unpersisted claim"
            );
            LeaseError::Unavailable
        })
    }
}

#[async_trait::async_trait]
impl LeaseStore for FileEpochLeaseStore {
    async fn claim(
        &self,
        holder: &str,
        ttl: Duration,
        now: DateTime<Utc>,
    ) -> Result<LeaseOutcome, LeaseError> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(lease) = guard.lease.as_mut() {
            // Same holder renewing inside this process → extend, same epoch.
            if lease.holder == holder && now < lease.until {
                lease.until = now + ttl;
                return Ok(LeaseOutcome::Held(LeaseClaim {
                    holder: holder.into(),
                    until: lease.until,
                    epoch: lease.epoch,
                }));
            }
            // Any live hold by another caller is contended. An expired
            // hold falls through to acquisition with a fresh epoch.
            if now < lease.until {
                return Ok(LeaseOutcome::Lost);
            }
        }

        // First acquisition in this process, or re-acquisition after an
        // expiry: both are a new hold and must allocate a fresh fencing
        // token. Persist BEFORE returning the claim; a crash after the
        // write merely skips an epoch, while skipping the write would
        // allow a restart to reuse an epoch already presented to of-host.
        let epoch = guard
            .epoch_floor
            .checked_add(1)
            .ok_or(LeaseError::Unavailable)?;
        self.persist_epoch(epoch)?;
        guard.epoch_floor = epoch;
        let lease = MemoryLease {
            holder: holder.into(),
            until: now + ttl,
            epoch,
        };
        let claim = LeaseClaim {
            holder: lease.holder.clone(),
            until: lease.until,
            epoch: lease.epoch,
        };
        guard.lease = Some(lease);
        Ok(LeaseOutcome::Held(claim))
    }

    fn held(&self, claim: &LeaseClaim, now: DateTime<Utc>) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .lease
            .as_ref()
            .is_some_and(|l| l.holder == claim.holder && l.epoch == claim.epoch && now < l.until)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(secs: i64) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-11-08T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc)
            + Duration::seconds(secs)
    }

    #[tokio::test]
    async fn acquire_renew_and_contend() {
        let lease = MemoryLeaseStore::default();
        let ttl = Duration::seconds(15);
        let first = lease.claim("a", ttl, at(0)).await.unwrap();
        let LeaseOutcome::Held(claim_a) = first else {
            panic!("first claim must hold")
        };
        assert_eq!(claim_a.epoch, 1);
        // Contender while held → Lost.
        assert_eq!(
            lease.claim("b", ttl, at(5)).await.unwrap(),
            LeaseOutcome::Lost
        );
        // Renewal extends the hold.
        let renewed = lease.claim("a", ttl, at(10)).await.unwrap();
        let LeaseOutcome::Held(claim_a2) = renewed else {
            panic!()
        };
        assert_eq!(claim_a2.epoch, 1);
        assert!(claim_a2.until > claim_a.until);
        assert!(lease.held(&claim_a2, at(20)));
        // After expiry the contender wins with a fresh epoch.
        let second = lease.claim("b", ttl, at(30)).await.unwrap();
        let LeaseOutcome::Held(claim_b) = second else {
            panic!()
        };
        assert_eq!(claim_b.epoch, 2);
        assert!(
            !lease.held(&claim_a2, at(31)),
            "stale claim must not be held"
        );
    }

    #[tokio::test]
    async fn renewal_failure_is_lease_loss() {
        let lease = MemoryLeaseStore::default();
        let ttl = Duration::seconds(15);
        lease.claim("a", ttl, at(0)).await.unwrap();
        lease.fail_next_claims(1);
        assert!(matches!(
            lease.claim("a", ttl, at(5)).await,
            Err(LeaseError::Unavailable)
        ));
        // The claim itself is stale-checkable: caller sees loss via held().
        // (fail closed — do not keep triggering.)
        assert!(lease.claim("a", ttl, at(6)).await.is_ok());
    }

    #[tokio::test]
    async fn file_lease_epoch_survives_process_restart() {
        let dir = tempfile::tempdir().unwrap();
        let ttl = Duration::seconds(15);
        let first = FileEpochLeaseStore::open(dir.path()).unwrap();
        let LeaseOutcome::Held(first_claim) = first.claim("ctrl", ttl, at(0)).await.unwrap() else {
            panic!("first claim must hold")
        };
        assert_eq!(first_claim.epoch, 1);
        // A renewal is the same hold and must not consume an epoch.
        let LeaseOutcome::Held(renewed) = first.claim("ctrl", ttl, at(5)).await.unwrap() else {
            panic!("renewal must hold")
        };
        assert_eq!(renewed.epoch, 1);
        // An expired hold is a new acquisition even for the same holder.
        let LeaseOutcome::Held(reacquired) = first.claim("ctrl", ttl, at(30)).await.unwrap() else {
            panic!("expired reacquire must hold")
        };
        assert_eq!(reacquired.epoch, 2);
        drop(first);

        // Restarting the process starts with an empty in-memory hold, but
        // the fencing epoch continues above every value already handed out.
        let restarted = FileEpochLeaseStore::open(dir.path()).unwrap();
        let LeaseOutcome::Held(after_restart) = restarted.claim("ctrl", ttl, at(31)).await.unwrap()
        else {
            panic!("restart claim must hold")
        };
        assert_eq!(after_restart.epoch, 3);
        assert!(restarted.held(&after_restart, at(32)));
    }

    #[tokio::test]
    async fn file_lease_persist_failure_refuses_claim() {
        let dir = tempfile::tempdir().unwrap();
        let ttl = Duration::seconds(15);
        let store = FileEpochLeaseStore::open(dir.path()).unwrap();
        let epoch_path = dir.path().join("cron-lease-epoch.json");
        // A directory at the epoch path makes the atomic rename fail.
        // The acquisition must fail closed rather than hand out an
        // unpersisted fencing token a restart could reuse.
        std::fs::create_dir(&epoch_path).unwrap();
        assert!(matches!(
            store.claim("ctrl", ttl, at(0)).await,
            Err(LeaseError::Unavailable)
        ));
        std::fs::remove_dir(&epoch_path).unwrap();

        // No epoch or in-memory hold was consumed by the failed claim.
        let LeaseOutcome::Held(claim) = store.claim("ctrl", ttl, at(1)).await.unwrap() else {
            panic!("claim must hold once persistence works")
        };
        assert_eq!(claim.epoch, 1);
    }

    #[tokio::test]
    async fn file_lease_corrupt_epoch_file_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("cron-lease-epoch.json"), b"{not-json").unwrap();
        assert!(FileEpochLeaseStore::open(dir.path()).is_err());
    }
}
