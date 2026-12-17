//! `FileDesiredStore` — loads and periodically reloads a signed
//! `compute.desired` envelope from disk through `snapshot-protocol`
//! verification. Reload failures keep the previous snapshot until it
//! expires; lookups then fail closed.
//!
//! When a durable fence file is configured (see
//! [`FileDesiredStore::with_fence_file`]), the accepted revision watermark
//! survives restarts: an older signed snapshot is rejected after a
//! restart just as it is within one process.

use crate::desired::{build_views, DesiredStore, DesiredUnavailable, StoreState, TenantView};
use chrono::{DateTime, Utc};
use snapshot_protocol::compute_desired::{
    verify_compute_desired, ComputeDesired, ComputeDesiredError,
};
use snapshot_protocol::envelope::{RevisionGuard, TrustedKey, MAX_SNAPSHOT_BYTES};
use snapshot_protocol::fence::{FenceError, FenceStore, FileFenceStore};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Revision fence plus the last watermark durably persisted to the optional
/// fence file. Both live under one lock so persistence order matches
/// verification order.
#[derive(Debug)]
struct FenceState {
    guard: RevisionGuard,
    persisted: Option<(u64, String)>,
}

/// Desired-store backed by a signed snapshot file.
///
/// - [`load_bytes`](Self::load_bytes) verifies kind/scope/signature/
///   time-window/monotonicity through [`verify_compute_desired`] before
///   swapping views.
/// - A failed reload leaves the last good snapshot serving until its own
///   expiry, after which every lookup returns
///   [`DesiredUnavailable::Expired`].
#[derive(Debug)]
pub struct FileDesiredStore {
    path: PathBuf,
    cell_id: String,
    trusted_keys: Vec<TrustedKey>,
    guard: Mutex<FenceState>,
    fence: Option<FileFenceStore>,
    state: Mutex<Option<StoreState>>,
    grace_cap: usize,
}

impl FileDesiredStore {
    /// Create a store bound to `path`, the expected cell id and the
    /// verifier's trusted-key set.
    pub fn new(
        path: impl Into<PathBuf>,
        cell_id: impl Into<String>,
        trusted_keys: Vec<TrustedKey>,
        grace_cap: usize,
    ) -> Self {
        Self {
            path: path.into(),
            cell_id: cell_id.into(),
            trusted_keys,
            guard: Mutex::new(FenceState {
                guard: RevisionGuard::new(),
                persisted: None,
            }),
            fence: None,
            state: Mutex::new(None),
            grace_cap,
        }
    }

    /// Restore the revision fence from `fence_file` and persist every later
    /// accepted watermark there atomically.
    ///
    /// A missing file is a first boot (empty fence). An existing file that
    /// cannot be read, parsed or validated fails closed with [`FenceError`]
    /// so a corrupt watermark never silently resets the fence.
    pub fn with_fence_file(mut self, fence_file: impl Into<PathBuf>) -> Result<Self, FenceError> {
        let fence = FileFenceStore::new(fence_file);
        let restored = match fence.load()? {
            Some((revision, envelope_digest)) => {
                let guard = RevisionGuard::restore(revision, &envelope_digest)
                    .ok_or_else(|| FenceError("revision fence restore rejected".into()))?;
                Some((guard, (revision, envelope_digest)))
            }
            None => None,
        };
        let mut state = self.guard.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((guard, persisted)) = restored {
            state.guard = guard;
            state.persisted = Some(persisted);
        } else {
            state.guard = RevisionGuard::new();
            state.persisted = None;
        }
        drop(state);
        self.fence = Some(fence);
        Ok(self)
    }

    /// Verify and install one snapshot document. Fails closed: any
    /// verification or fence-persistence error leaves the previous snapshot
    /// in place.
    pub fn load_bytes(&self, raw: &[u8], now: DateTime<Utc>) -> Result<u64, FileLoadError> {
        // The guard lock serializes loaders (revision fencing order);
        // tenant authorizations only need the state lock, so the
        // expensive view build below must not hold it.
        let mut guard = self.guard.lock().unwrap_or_else(|e| e.into_inner());
        let verified = verify_compute_desired(
            raw,
            &self.cell_id,
            &self.trusted_keys,
            &mut guard.guard,
            now,
        )
        .map_err(FileLoadError::Verify)?;
        let revision = verified.payload.revision;
        if let Some(fence) = &self.fence {
            let current = (
                guard.guard.last_accepted(),
                guard.guard.last_envelope_digest().to_string(),
            );
            if guard.persisted.as_ref() != Some(&current) {
                fence
                    .store(current.0, &current.1)
                    .map_err(FileLoadError::Fence)?;
                guard.persisted = Some(current);
            }
        }
        // Unchanged snapshot (the steady-state reload tick): the
        // verified revision, payload digest, and expiry match what is
        // already serving, so the views are identical by construction
        // — skip the rebuild and the state swap entirely. Otherwise
        // clone the previous views (Arc-valued map) and build outside
        // the state lock; the guard lock still held here guarantees
        // no other loader swaps state between the clone and the swap.
        let previous_views = {
            let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            match state.as_ref() {
                Some(current)
                    if current.revision == revision
                        && current.payload_digest == verified.payload_digest
                        && current.expires_at == verified.expires_at =>
                {
                    return Ok(revision);
                }
                Some(current) => Some(current.views.clone()),
                None => None,
            }
        };
        let views = build_views(
            &verified.payload,
            verified.expires_at,
            previous_views.as_ref(),
            self.grace_cap,
        );
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        *state = Some(StoreState {
            views,
            expires_at: verified.expires_at,
            revision,
            desired: Arc::new(verified.payload),
            payload_digest: verified.payload_digest,
        });
        Ok(revision)
    }

    /// Read the configured file and attempt [`load_bytes`](Self::load_bytes).
    /// Errors are returned for logging; the old snapshot is kept.
    pub fn reload(&self, now: DateTime<Utc>) -> Result<u64, FileLoadError> {
        // Read with a hard cap (MAX_SNAPSHOT_BYTES + 1, like the
        // assets store): an oversized or still-growing file at the
        // snapshot path must be rejected on length before it can
        // allocate unbounded memory on every reload tick — the
        // verification cap would only apply after a whole-file read.
        let file = std::fs::File::open(&self.path).map_err(FileLoadError::Io)?;
        let mut raw = Vec::new();
        file.take(MAX_SNAPSHOT_BYTES as u64 + 1)
            .read_to_end(&mut raw)
            .map_err(FileLoadError::Io)?;
        if raw.len() > MAX_SNAPSHOT_BYTES {
            return Err(FileLoadError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "snapshot file exceeds the maximum size",
            )));
        }
        self.load_bytes(&raw, now)
    }

    /// Path this store watches.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Tenant ids present in the current snapshot (for listener setup).
    pub fn tenant_ids(&self) -> Option<Vec<String>> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.as_ref().map(|s| s.views.keys().cloned().collect())
    }

    /// The last verified snapshot payload, fail-closed on expiry — for
    /// consumers (of-host) that need the full desired state rather than
    /// the per-tenant authorization view. Verification is not repeated:
    /// this returns the payload stored by [`load_bytes`](Self::load_bytes).
    pub fn snapshot(&self, now: DateTime<Utc>) -> Result<Arc<ComputeDesired>, DesiredUnavailable> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let state = guard.as_ref().ok_or(DesiredUnavailable::Missing)?;
        if now >= state.expires_at {
            return Err(DesiredUnavailable::Expired);
        }
        Ok(state.desired.clone())
    }

    /// `payloadDigest` of the last verified envelope (T14/B1) — the
    /// host binds its assignment to this, never to unverified bytes.
    pub fn payload_digest(&self) -> Option<String> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|s| s.payload_digest.clone())
    }

    /// Current snapshot revision, if any.
    pub fn revision(&self) -> Option<u64> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|s| s.revision)
    }
}

impl DesiredStore for FileDesiredStore {
    fn tenant_view(
        &self,
        tenant_id: &str,
        now: DateTime<Utc>,
    ) -> Result<Arc<TenantView>, DesiredUnavailable> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let state = guard.as_ref().ok_or(DesiredUnavailable::Missing)?;
        if now >= state.expires_at {
            return Err(DesiredUnavailable::Expired);
        }
        state
            .views
            .get(tenant_id)
            .cloned()
            .ok_or(DesiredUnavailable::Missing)
    }
}

/// [`FileDesiredStore::load_bytes`] / [`FileDesiredStore::reload`] failure
/// modes.
#[derive(Debug, thiserror::Error)]
pub enum FileLoadError {
    /// Snapshot file could not be read, or exceeds the size cap.
    #[error("read snapshot file: {0}")]
    Io(#[source] std::io::Error),
    /// Snapshot verification failed.
    #[error("verify snapshot: {0}")]
    Verify(#[source] ComputeDesiredError),
    /// Verified snapshot could not be persisted to the revision-fence file.
    #[error("persist revision fence: {0}")]
    Fence(#[source] FenceError),
}

/// Minimum spacing between repeated warnings for the same reload
/// failure. A persistently broken snapshot file otherwise emits one
/// identical warning on every reload tick forever, burying every
/// other log line.
const RELOAD_WARN_THROTTLE: std::time::Duration = std::time::Duration::from_secs(60);

/// Decides when a repeated reload failure is worth another warning:
/// the first occurrence always warns, repeats of the same error are
/// suppressed until the throttle window elapses (the next warning
/// reports how many were suppressed), and a different error or a
/// success resets the state immediately.
#[derive(Debug, Default)]
struct ReloadWarnThrottle {
    last_error: Option<String>,
    last_warned: Option<std::time::Instant>,
    suppressed: u64,
}

impl ReloadWarnThrottle {
    /// Record one failure; returns `Some(suppressed)` when the caller
    /// should log a warning now, `None` when it is throttled.
    fn record_failure(&mut self, error: &str, now: std::time::Instant) -> Option<u64> {
        let throttled = self.last_error.as_deref() == Some(error)
            && self
                .last_warned
                .is_some_and(|t| now.saturating_duration_since(t) < RELOAD_WARN_THROTTLE);
        if throttled {
            self.suppressed += 1;
            return None;
        }
        self.last_error = Some(error.to_string());
        self.last_warned = Some(now);
        let suppressed = std::mem::take(&mut self.suppressed);
        Some(suppressed)
    }

    fn record_success(&mut self) {
        self.last_error = None;
        self.last_warned = None;
        self.suppressed = 0;
    }
}

/// Spawn the periodic snapshot-reload loop used by the binary.
///
/// Ticks `store.reload` every `interval` (failures keep the last good
/// snapshot — logged throttled, never fatal) and exits as soon as
/// `shutdown` resolves, so listener draining is never blocked by
/// this task.
pub fn spawn_reload_task(
    store: Arc<FileDesiredStore>,
    interval: std::time::Duration,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    let interval = interval.max(std::time::Duration::from_millis(100));
    tokio::spawn(async move {
        let mut ticks = tokio::time::interval(interval);
        let mut throttle = ReloadWarnThrottle::default();
        loop {
            tokio::select! {
                _ = ticks.tick() => {
                    match store.reload(chrono::Utc::now()) {
                        Ok(revision) => {
                            throttle.record_success();
                            tracing::debug!(revision, "desired snapshot reloaded")
                        }
                        Err(error) => {
                            if let Some(suppressed) =
                                throttle.record_failure(&error.to_string(), std::time::Instant::now())
                            {
                                tracing::warn!(%error, suppressed, "desired snapshot reload failed; keeping previous")
                            }
                        }
                    }
                }
                _ = shutdown.changed() => break,
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reload_warn_throttle_suppresses_repeats_and_reports_them_later() {
        let t0 = std::time::Instant::now();
        let mut throttle = ReloadWarnThrottle::default();
        // First occurrence always warns, nothing suppressed yet.
        assert_eq!(throttle.record_failure("boom", t0), Some(0));
        // Identical repeats inside the window are suppressed.
        assert_eq!(throttle.record_failure("boom", t0), None);
        assert_eq!(
            throttle.record_failure("boom", t0 + RELOAD_WARN_THROTTLE / 2),
            None
        );
        // After the window the warning fires again and reports the
        // two suppressed repeats.
        assert_eq!(
            throttle.record_failure("boom", t0 + RELOAD_WARN_THROTTLE),
            Some(2)
        );
        // A different error warns immediately.
        assert_eq!(throttle.record_failure("other", t0), Some(0));
        // Success resets: the next failure of either error warns.
        throttle.record_success();
        assert_eq!(throttle.record_failure("boom", t0), Some(0));
    }
}
