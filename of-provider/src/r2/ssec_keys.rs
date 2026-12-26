//! Process-local SSE-C keys for unfinished S3 multipart uploads.

use crate::r2::R2SsecKey;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::Mutex;

/// Default number of SSE-C multipart keys remembered per bucket owner.
pub const DEFAULT_SSEC_UPLOADS_PER_OWNER: usize = 1024;

/// How often a remember call also drops expired keys of every owner,
/// so owners that stop sending requests do not keep stale entries.
pub(crate) const SSEC_SWEEP_INTERVAL_MS: i64 = 60_000;

/// Remembered SSE-C keys for unfinished multipart uploads, partitioned
/// by bucket owner (tenant id).
///
/// Each owner has its own cap; when an owner is at the cap, its own
/// oldest upload key is dropped, never another owner's. A key is
/// released when its upload completes or is aborted, and is dropped
/// once the upload's multipart horizon has passed (the backend
/// lifecycle rule reaps the upload itself at that point). The store is
/// independent of any one client, so a cached client can be replaced
/// or dropped without losing keys for uploads still in flight.
pub struct SsecUploadKeys {
    per_owner_cap: usize,
    state: Mutex<SsecUploadKeysState>,
}

#[derive(Default)]
struct SsecUploadKeysState {
    /// owner -> (bucket, upload id) -> key.
    owners: HashMap<String, BTreeMap<(String, String), RememberedKey>>,
    next_sweep_ms: i64,
}

struct RememberedKey {
    key: R2SsecKey,
    expires_at_ms: i64,
}

impl fmt::Debug for SsecUploadKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SsecUploadKeys")
            .field("per_owner_cap", &self.per_owner_cap)
            .field("len", &self.len())
            .finish()
    }
}

impl Default for SsecUploadKeys {
    fn default() -> Self {
        Self::new(DEFAULT_SSEC_UPLOADS_PER_OWNER)
    }
}

impl SsecUploadKeys {
    /// Store that remembers at most `per_owner_cap` keys per owner.
    pub fn new(per_owner_cap: usize) -> Self {
        Self {
            per_owner_cap: per_owner_cap.max(1),
            state: Mutex::default(),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, SsecUploadKeysState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Remember `key` for `upload_id` until `expires_at_ms`.
    pub fn remember(
        &self,
        owner: &str,
        bucket: &str,
        upload_id: &str,
        key: R2SsecKey,
        expires_at_ms: i64,
        now_ms: i64,
    ) {
        let mut state = self.state();
        if now_ms >= state.next_sweep_ms {
            state.owners.retain(|_, uploads| {
                uploads.retain(|_, k| k.expires_at_ms > now_ms);
                !uploads.is_empty()
            });
            state.next_sweep_ms = now_ms.saturating_add(SSEC_SWEEP_INTERVAL_MS);
        }
        let uploads = state.owners.entry(owner.to_string()).or_default();
        uploads.retain(|_, k| k.expires_at_ms > now_ms);
        let id = (bucket.to_string(), upload_id.to_string());
        while uploads.len() >= self.per_owner_cap && !uploads.contains_key(&id) {
            let oldest = uploads
                .iter()
                .min_by_key(|(_, k)| k.expires_at_ms)
                .map(|(id, _)| id.clone());
            match oldest {
                Some(oldest) => uploads.remove(&oldest),
                None => break,
            };
        }
        uploads.insert(id, RememberedKey { key, expires_at_ms });
    }

    /// The key remembered for `upload_id`, unless it has expired.
    pub fn get(
        &self,
        owner: &str,
        bucket: &str,
        upload_id: &str,
        now_ms: i64,
    ) -> Option<R2SsecKey> {
        let mut state = self.state();
        let uploads = state.owners.get_mut(owner)?;
        let id = (bucket.to_string(), upload_id.to_string());
        let remembered = uploads.get(&id)?;
        if remembered.expires_at_ms > now_ms {
            return Some(remembered.key.clone());
        }
        uploads.remove(&id);
        if uploads.is_empty() {
            state.owners.remove(owner);
        }
        None
    }

    /// Release the key for a completed or aborted upload.
    pub fn forget(&self, owner: &str, bucket: &str, upload_id: &str) {
        let mut state = self.state();
        let Some(uploads) = state.owners.get_mut(owner) else {
            return;
        };
        uploads.remove(&(bucket.to_string(), upload_id.to_string()));
        if uploads.is_empty() {
            state.owners.remove(owner);
        }
    }

    /// Number of remembered keys across all owners.
    pub fn len(&self) -> usize {
        self.state().owners.values().map(BTreeMap::len).sum()
    }

    /// Number of remembered keys for one owner.
    pub fn owner_len(&self, owner: &str) -> usize {
        self.state().owners.get(owner).map_or(0, BTreeMap::len)
    }

    /// True when no key is remembered.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
