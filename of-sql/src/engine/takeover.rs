//! Helpers for replacing a live writer with an object-store image.

use std::sync::Arc;

use super::{EngineKey, EngineRegistry, RusqliteEngine};

impl RusqliteEngine {
    /// Snapshot the lease state an evicted writer takeover must release later.
    /// The caller drains every other Arc first, so the final timeline flush and
    /// the handle copy observe the last committed state. The engine itself is
    /// then dropped to close its flock before the takeover rebuild begins.
    ///
    /// Closing the last SQLite handle folds and removes the WAL. Do that fold
    /// explicitly here and update the local lsn marker while the writer lock is
    /// still held, so a takeover that fails before promotion can cold-open the
    /// untouched local image instead of requiring an object-store restore.
    pub(crate) fn prepare_takeover_lease(
        &self,
    ) -> Result<
        Option<(
            Arc<crate::persist::Persister>,
            crate::persist::ManifestHandle,
        )>,
        super::EngineError,
    > {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        self.flush_timeline_final(&mut inner);
        let Some(slot) = inner.persist.as_ref() else {
            return Ok(None);
        };
        let persister = slot.persister.clone();
        let lsn = slot.handle.lsn;
        let trusted_marker = persister.local_file_trusted(&self.database_id, lsn);
        // A brand-new empty database has no committed bytes and therefore may
        // have no lsn marker at all. It does not need the local file as
        // recovery evidence, but it must not receive a fresh trusted marker
        // either: any frames in its WAL are by definition unacked.
        let empty_baseline = lsn == 0 && slot.handle.snapshot.is_none();
        if !trusted_marker && !empty_baseline {
            return Err(super::EngineError::Message(
                "local writer image is not trusted before takeover shutdown".into(),
            ));
        }
        inner.internal.clone().set(true);
        let checkpoint = inner
            .conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                r.get::<_, i64>(0)
            });
        inner.internal.clone().set(false);
        match checkpoint {
            Ok(0) => {
                inner.wal_frames = 0;
                inner.wal_salt = None;
                inner.wal_cksum = (0, 0);
            }
            Ok(_) => {
                return Err(super::EngineError::Message(
                    "wal checkpoint busy before writer takeover".into(),
                ));
            }
            Err(e) => return Err(super::EngineError::Sqlite(e)),
        }
        if trusted_marker {
            persister
                .mark_wal_truncated(&self.database_id, lsn)
                .map_err(|e| {
                    super::EngineError::Message(format!("takeover shutdown sidecar: {e}"))
                })?;
        }
        Ok(inner
            .persist
            .as_ref()
            .map(|slot| (slot.persister.clone(), slot.handle.clone())))
    }
}

impl EngineRegistry {
    /// Put back a writer whose takeover was abandoned before the engine was
    /// fenced or closed. The takeover gate is still held here, so no cold open
    /// can have replaced it; a concurrent DROP wins and the evicted Arc is not
    /// resurrected.
    pub(crate) fn restore_writer_takeover_engine(
        &self,
        kind: crate::paths::ResourceKind,
        database_id: &str,
        engine: Arc<RusqliteEngine>,
    ) {
        let key: EngineKey = (kind, database_id.into());
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.restoring.contains(&key)
            && !state.tombstones.contains(&key)
            && !state.engines.contains_key(&key)
        {
            state.engines.insert(key, engine);
        }
    }
}
