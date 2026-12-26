//! `ObjstoreLeaseStore` — per-worker-Cron lease over the shared
//! [`of_objstore::ObjectStore`].
//!
//! Cells that share a storage domain (the same S3-compatible bucket and
//! prefix) use this store so only one cell owns a given worker Cron
//! schedule at a time:
//! - the key is derived from `(tenant, worker, schedule)`, never the cell;
//! - the holder is `<cellId>/<replica holder>/<lease instance>`;
//! - acquire and renew are conditional writes (`If-None-Match: *` on
//!   create, `If-Match` with the observed ETag on takeover/renewal);
//! - every store error or corrupt record maps to `LeaseError::Unavailable`
//!   (callers fail closed and treat it as lease loss);
//! - the record carries the worker's placement generation. A cell whose
//!   desired state shows a newer generation may take an unexpired hold,
//!   and the previous holder loses when its next renewal reads the newer
//!   record. Every holder change increments the epoch, so of-host's
//!   `leaseEpoch` fence rejects a delayed trigger from the old holder.
//!
//! The lease instance suffix is unique to one `ObjstoreLeaseStore`
//! instance (wall-clock nanos, a process-local sequence and per-process
//! OS randomness). Two overlapping controllers may therefore share their
//! configured replica holder string without becoming interchangeable: a
//! peer's write is a foreign holder, while this instance's own writes
//! still renew normally. A restart is a new instance and cannot renew
//! the old process's unexpired record; it takes over after expiry (or
//! immediately through a newer placement generation) instead of risking
//! two live owners.
//!
//! The cell-wide `claim` path uses a separate per-cell key (replica
//! leader election for callers such as browser ops that have no worker
//! schedule scope).

use crate::lease::{LeaseClaim, LeaseError, LeaseOutcome, LeaseScope, LeaseStore};
use chrono::{DateTime, Duration, Utc};
use of_objstore::{ObjectStore, StoreError};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Root key prefix for cron lease records. Object-store backends apply
/// their configured store prefix underneath this.
const LEASE_ROOT: &str = "cron-lease";
/// Readable keys switch to the hashed shape past this length so a key
/// always stays below the store's 1024-byte bound.
const MAX_READABLE_KEY_LEN: usize = 900;

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LeaseRecord {
    schema_version: u8,
    holder: String,
    epoch: u64,
    until_unix_ms: i64,
    generation: u64,
}

/// Conditional-write lease store backed by a shared object store.
pub struct ObjstoreLeaseStore {
    store: Arc<dyn ObjectStore>,
    cell_id: String,
    /// Instance identity appended to every stored holder. This is what
    /// keeps two overlapping controllers that reuse one configured
    /// `cron_holder` from being able to renew each other's writes.
    instance_id: String,
    /// Local view of the holds this process last won, keyed by object key.
    /// `held()`/`held_scoped()` never round-trip to the store.
    last: Mutex<BTreeMap<String, LeaseClaim>>,
}

impl std::fmt::Debug for ObjstoreLeaseStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ObjstoreLeaseStore")
            .field("cell_id", &self.cell_id)
            .finish_non_exhaustive()
    }
}

impl ObjstoreLeaseStore {
    /// Build a store for `cell_id` over `store`. The cell id is prefixed
    /// to every holder identity stored in the bucket.
    pub fn new(store: Arc<dyn ObjectStore>, cell_id: impl Into<String>) -> Self {
        Self {
            store,
            cell_id: cell_id.into(),
            instance_id: new_instance_id(),
            last: Mutex::new(BTreeMap::new()),
        }
    }

    fn effective_holder(&self, holder: &str) -> String {
        format!("{}/{}/{}", self.cell_id, holder, self.instance_id)
    }

    fn cell_key(&self) -> String {
        format!("{LEASE_ROOT}/cell/{}.json", encode_component(&self.cell_id))
    }

    fn scope_key(&self, scope: &LeaseScope) -> String {
        let readable = format!(
            "{LEASE_ROOT}/schedule/{}/{}/{}.json",
            encode_component(&scope.tenant_id),
            encode_component(&scope.worker_id),
            encode_component(&scope.schedule_id)
        );
        if readable.len() <= MAX_READABLE_KEY_LEN {
            return readable;
        }
        let mut hasher = Sha256::new();
        hasher.update(scope.tenant_id.as_bytes());
        hasher.update([0]);
        hasher.update(scope.worker_id.as_bytes());
        hasher.update([0]);
        hasher.update(scope.schedule_id.as_bytes());
        format!(
            "{LEASE_ROOT}/schedule/hashed/{}.json",
            hex::encode(hasher.finalize())
        )
    }

    fn record_claim(&self, key: &str, claim: LeaseClaim) {
        self.last
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key.to_string(), claim);
    }

    fn forget(&self, key: &str) {
        self.last
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(key);
    }

    async fn claim_in_key(
        &self,
        key: &str,
        holder: &str,
        generation: u64,
        ttl: Duration,
        now: DateTime<Utc>,
    ) -> Result<LeaseOutcome, LeaseError> {
        let effective = self.effective_holder(holder);
        let now_ms = now.timestamp_millis();
        let until_ms = (now + ttl).timestamp_millis();
        let current = match self.store.get(key).await {
            Ok(current) => current,
            Err(error) => {
                self.forget(key);
                tracing::warn!(
                    error = %error,
                    "cron lease store read failed; failing closed"
                );
                return Err(LeaseError::Unavailable);
            }
        };
        let (existing, etag) = match current {
            None => (None, None),
            Some(object) => {
                let record = match serde_json::from_slice::<LeaseRecord>(&object.body) {
                    Ok(record)
                        if record.schema_version == 1
                            && record.epoch > 0
                            && record.until_unix_ms > 0
                            && !record.holder.is_empty() =>
                    {
                        record
                    }
                    _ => {
                        self.forget(key);
                        tracing::warn!("cron lease record is corrupt; failing closed");
                        return Err(LeaseError::Unavailable);
                    }
                };
                (Some(record), Some(object.meta.etag))
            }
        };

        let epoch = match existing {
            None => 1,
            Some(record) => {
                if record.generation > generation {
                    // A newer placement generation is already recorded:
                    // this (stale) cell must not renew or take the hold.
                    self.forget(key);
                    return Ok(LeaseOutcome::Lost);
                }
                if record.generation == generation
                    && record.holder == effective
                    && now_ms < record.until_unix_ms
                {
                    // Same holder, same placement, unexpired: renew.
                    record.epoch
                } else if record.generation == generation && now_ms < record.until_unix_ms {
                    // Live foreign holder at the same generation.
                    self.forget(key);
                    return Ok(LeaseOutcome::Lost);
                } else {
                    // Expired takeover, or a newer placement generation
                    // taking over an unexpired hold: fresh fencing epoch.
                    record.epoch.checked_add(1).ok_or(LeaseError::Unavailable)?
                }
            }
        };

        let record = LeaseRecord {
            schema_version: 1,
            holder: effective.clone(),
            epoch,
            until_unix_ms: until_ms,
            generation,
        };
        let body = serde_json::to_vec(&record).map_err(|_| LeaseError::Unavailable)?;
        let written = match etag {
            None => self.store.put_if_none_match(key, &body).await,
            Some(expected) => self.store.put_if_match(key, &expected, &body).await,
        };
        match written {
            Ok(_) => {
                let claim = LeaseClaim {
                    holder: effective,
                    until: now + ttl,
                    epoch,
                };
                self.record_claim(key, claim.clone());
                Ok(LeaseOutcome::Held(claim))
            }
            Err(StoreError::PreconditionFailed) => {
                // Lost the CAS race to another cell/replica.
                self.forget(key);
                Ok(LeaseOutcome::Lost)
            }
            Err(error) => {
                self.forget(key);
                tracing::warn!(
                    error = %error,
                    "cron lease store write failed; failing closed"
                );
                Err(LeaseError::Unavailable)
            }
        }
    }
}

static INSTANCE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Unique identity for one lease-store instance. The PID is deliberately
/// not enough (it is commonly 1 in every container); the process-local
/// sequence distinguishes stores created in one process, nanos plus
/// `RandomState`'s OS-seeded keys distinguish overlapping processes and
/// restarts. This identity is not a secret: it only has to be unique.
fn new_instance_id() -> String {
    use std::hash::{BuildHasher, Hasher};

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = INSTANCE_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u128(nanos);
    h.write_u64(seq);
    h.write_u32(std::process::id());
    format!("{nanos:x}-{seq:x}-{:016x}", h.finish())
}

/// Injective key-safe encoding: ASCII letters/digits, `-` and `=` stay,
/// every other byte (including `_`, `.` and `/`) becomes `_xx`. This
/// keeps tenant/worker/schedule ids from escaping their key segment and
/// never emits `.`/`..` or the reserved `.lock` / `.tmp-` forms.
fn encode_component(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'=' {
            out.push(byte as char);
        } else {
            out.push('_');
            out.push_str(&format!("{byte:02x}"));
        }
    }
    out
}

#[async_trait::async_trait]
impl LeaseStore for ObjstoreLeaseStore {
    async fn claim(
        &self,
        holder: &str,
        ttl: Duration,
        now: DateTime<Utc>,
    ) -> Result<LeaseOutcome, LeaseError> {
        let key = self.cell_key();
        self.claim_in_key(&key, holder, 0, ttl, now).await
    }

    fn held(&self, claim: &LeaseClaim, now: DateTime<Utc>) -> bool {
        let key = self.cell_key();
        self.last
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .is_some_and(|current| current == claim && now < current.until)
    }

    fn per_worker_schedule(&self) -> bool {
        true
    }

    async fn claim_scoped(
        &self,
        scope: &LeaseScope,
        holder: &str,
        ttl: Duration,
        now: DateTime<Utc>,
    ) -> Result<LeaseOutcome, LeaseError> {
        let key = self.scope_key(scope);
        self.claim_in_key(&key, holder, scope.generation, ttl, now)
            .await
    }

    fn held_scoped(&self, scope: &LeaseScope, claim: &LeaseClaim, now: DateTime<Utc>) -> bool {
        let key = self.scope_key(scope);
        self.last
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .is_some_and(|current| current == claim && now < current.until)
    }

    fn sweep_expired(&self, now: DateTime<Utc>) {
        // Whole-map cleanup runs once per tick or manual run, never from
        // the per-schedule claim path.
        self.last
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|_, claim| now < claim.until);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_encoding_is_injective_and_key_safe() {
        let encoded = encode_component("team:a/b_c.d");
        assert_eq!(encoded, "team_3aa_2fb_5fc_2ed");
        assert!(encoded
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'=' || b == b'_'));
        assert_ne!(encode_component("a_b"), encode_component("a-b"));
        assert_ne!(encode_component("a/b"), encode_component("a_b"));
    }

    #[test]
    fn independent_stores_bind_the_same_configured_holder_to_distinct_instances() {
        let store_a = ObjstoreLeaseStore::new(Arc::new(of_objstore::MemoryStore::new()), "cell-a");
        let store_b = ObjstoreLeaseStore::new(Arc::new(of_objstore::MemoryStore::new()), "cell-a");
        let holder_a = store_a.effective_holder("of-cell-controller");
        let holder_b = store_b.effective_holder("of-cell-controller");
        assert!(holder_a.starts_with("cell-a/of-cell-controller/"));
        assert!(holder_b.starts_with("cell-a/of-cell-controller/"));
        assert_ne!(holder_a, holder_b);
    }

    #[tokio::test]
    async fn scope_keys_are_per_tenant_worker_schedule() {
        let store = ObjstoreLeaseStore::new(Arc::new(of_objstore::MemoryStore::new()), "cell-a");
        let base = LeaseScope {
            tenant_id: "team-a".into(),
            worker_id: "w1".into(),
            schedule_id: "c1".into(),
            generation: 1,
        };
        let key = store.scope_key(&base);
        assert!(key.contains("team-a"));
        assert!(key.contains("w1"));
        assert!(key.contains("c1"));
        let other_schedule = LeaseScope {
            schedule_id: "c2".into(),
            ..base.clone()
        };
        assert_ne!(key, store.scope_key(&other_schedule));
    }

    #[tokio::test]
    async fn cell_wide_claim_tracks_its_own_key() {
        let shared = Arc::new(of_objstore::MemoryStore::new());
        let replica_a = ObjstoreLeaseStore::new(shared.clone(), "cell-a");
        let replica_b = ObjstoreLeaseStore::new(shared, "cell-a");
        let now = DateTime::parse_from_rfc3339("2026-11-08T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let ttl = Duration::seconds(30);
        let claim = match replica_a.claim("replica-0", ttl, now).await.unwrap() {
            LeaseOutcome::Held(claim) => claim,
            LeaseOutcome::Lost => panic!("cell-wide claim must hold"),
        };
        assert!(claim.holder.starts_with("cell-a/replica-0/"));
        assert!(replica_a.held(&claim, now));
        assert_eq!(
            replica_b.claim("replica-1", ttl, now).await.unwrap(),
            LeaseOutcome::Lost
        );
        assert!(!replica_a.held(&claim, now + Duration::seconds(31)));
    }

    #[tokio::test]
    async fn different_schedules_hold_independently() {
        let shared = Arc::new(of_objstore::MemoryStore::new());
        let cell_a = ObjstoreLeaseStore::new(shared.clone(), "cell-a");
        let cell_b = ObjstoreLeaseStore::new(shared, "cell-b");
        let s1 = LeaseScope {
            tenant_id: "team-a".into(),
            worker_id: "w1".into(),
            schedule_id: "c1".into(),
            generation: 1,
        };
        let s2 = LeaseScope {
            schedule_id: "c2".into(),
            ..s1.clone()
        };
        let now = DateTime::parse_from_rfc3339("2026-11-08T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        assert!(matches!(
            cell_a
                .claim_scoped(&s1, "replica-0", Duration::seconds(30), now)
                .await,
            Ok(LeaseOutcome::Held(_))
        ));
        assert!(matches!(
            cell_b
                .claim_scoped(&s2, "replica-0", Duration::seconds(30), now)
                .await,
            Ok(LeaseOutcome::Held(_))
        ));
        // Each cell still loses a live foreign hold on the other schedule.
        assert_eq!(
            cell_a
                .claim_scoped(&s2, "replica-0", Duration::seconds(30), now)
                .await
                .unwrap(),
            LeaseOutcome::Lost
        );
        assert_eq!(
            cell_b
                .claim_scoped(&s1, "replica-0", Duration::seconds(30), now)
                .await
                .unwrap(),
            LeaseOutcome::Lost
        );
    }

    #[tokio::test]
    async fn expired_local_claims_are_swept_outside_the_claim_path() {
        let shared = Arc::new(of_objstore::MemoryStore::new());
        let store = ObjstoreLeaseStore::new(shared, "cell-a");
        let s1 = LeaseScope {
            tenant_id: "team-a".into(),
            worker_id: "w1".into(),
            schedule_id: "c1".into(),
            generation: 1,
        };
        let s2 = LeaseScope {
            schedule_id: "c2".into(),
            ..s1.clone()
        };
        let s3 = LeaseScope {
            schedule_id: "c3".into(),
            ..s1.clone()
        };
        let now = DateTime::parse_from_rfc3339("2026-11-08T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let ttl = Duration::seconds(15);
        for scope in [&s1, &s2] {
            assert!(matches!(
                store
                    .claim_scoped(scope, "replica-0", ttl, now)
                    .await
                    .unwrap(),
                LeaseOutcome::Held(_)
            ));
        }
        // A later claim must not scan the whole local map; expiry cleanup
        // happens in the explicit sweep.
        assert!(matches!(
            store
                .claim_scoped(&s3, "replica-0", ttl, now + Duration::seconds(20))
                .await
                .unwrap(),
            LeaseOutcome::Held(_)
        ));
        assert_eq!(store.last.lock().unwrap().len(), 3);
        store.sweep_expired(now + Duration::seconds(20));
        let remaining = store.last.lock().unwrap();
        assert_eq!(remaining.len(), 1);
        assert!(remaining.keys().all(|key| key.contains("c3")));
    }
}
