//! Follower/object-store generation promotion and CAS/adoption resume logic.
//!
//! These inherent methods live outside `persist.rs` only to keep that module
//! inside the repository file-size budget; the public API is unchanged.

use super::{
    epoch_for_lsn, sha256_file, EpochSpan, ManifestHandle, PersistError, Persister, PromotedWriter,
    SnapshotRef,
};
use of_objstore::StoreError;
use std::path::Path;

impl Persister {
    /// Promote a verified follower generation to writer.
    ///
    /// Stages (all fail closed, in this order):
    /// 1. verify the generation file (shape, size cap, integrity, sha256) and
    ///    that its `(epoch, lsn)` is the manifest head;
    /// 2. upload the generation as the new epoch's baseline snapshot (an
    ///    object-store put, idempotent by content);
    /// 3. CAS the manifest to `epoch + 1` with a fresh lease, the promoted
    ///    snapshot and a new epoch span starting at `lsn + 1`;
    /// 4. adopt the generation as this writer's local `db.sqlite` plus the
    ///    `.of-lsn` sidecar, so a later claim needs no restore.
    ///
    /// A crash after step 3 is resumable: a rerun from the same holder
    /// observes the promoted manifest (same lsn, same snapshot sha256, same
    /// epoch span) and only completes step 4. A different holder does not
    /// resume it. A writer still holding the old epoch cannot commit after
    /// step 3 because its manifest CAS carries the old etag.
    pub fn promote_from_generation(
        &self,
        database_id: &str,
        expected_epoch: u64,
        expected_lsn: u64,
        generation: &Path,
    ) -> Result<PromotedWriter, PersistError> {
        self.promote_from_generation_impl(
            database_id,
            expected_epoch,
            expected_lsn,
            generation,
            true,
            None,
        )
    }

    /// Object-store takeover carries the operator's original expected epoch
    /// across a retry, so an already-promoted current epoch is a fresh input
    /// epoch rather than proof that this same operation CASed it. Unlike the
    /// follower path it must not treat `prompted_epoch == expected_epoch` as a
    /// resume: doing so would reuse an epoch that another writer may already
    /// have adopted instead of fencing it with `expected_epoch + 1`.
    ///
    /// Object-store takeover without the online endpoint's pre-CAS hook (the
    /// offline CLI path). Same resume semantics as
    /// [`Persister::promote_takeover_generation_with_before_cas`].
    pub(crate) fn promote_takeover_generation(
        &self,
        database_id: &str,
        expected_epoch: u64,
        expected_lsn: u64,
        generation: &Path,
    ) -> Result<PromotedWriter, PersistError> {
        self.promote_from_generation_impl(
            database_id,
            expected_epoch,
            expected_lsn,
            generation,
            false,
            None,
        )
    }

    /// The hook runs after the generation and manifest have been validated and
    /// the new baseline snapshot is durable, immediately before the first
    /// promotion CAS. It runs exactly once. Because a hook that writes the
    /// manifest (the online path's old-lease release) invalidates the etag
    /// that was just read, the loop then re-reads the manifest before the
    /// first real CAS attempt instead of spending it on a guaranteed stale
    /// precondition failure.
    pub(crate) fn promote_takeover_generation_with_before_cas(
        &self,
        database_id: &str,
        expected_epoch: u64,
        expected_lsn: u64,
        generation: &Path,
        before_cas: impl FnOnce(),
    ) -> Result<PromotedWriter, PersistError> {
        let mut once = Some(before_cas);
        let mut call = move || {
            if let Some(hook) = once.take() {
                hook();
            }
        };
        self.promote_from_generation_impl(
            database_id,
            expected_epoch,
            expected_lsn,
            generation,
            false,
            Some(&mut call),
        )
    }

    fn promote_from_generation_impl(
        &self,
        database_id: &str,
        expected_epoch: u64,
        expected_lsn: u64,
        generation: &Path,
        allow_current_epoch_resume: bool,
        mut before_cas: Option<&mut dyn FnMut()>,
    ) -> Result<PromotedWriter, PersistError> {
        let meta = std::fs::metadata(generation).map_err(|e| {
            PersistError::InvalidGeneration(format!(
                "generation stat {}: {e}",
                generation.display()
            ))
        })?;
        if !meta.is_file() || (expected_lsn != 0 && meta.len() == 0) {
            return Err(PersistError::InvalidGeneration(
                "generation is not a valid regular file".into(),
            ));
        }
        if meta.len() > self.cfg.snapshot_max_bytes {
            return Err(PersistError::SnapshotTooLarge(meta.len()));
        }
        match crate::wal::integrity_ok(generation) {
            Ok(true) => {}
            Ok(false) => {
                return Err(PersistError::InvalidGeneration(
                    "generation failed integrity_check".into(),
                ))
            }
            Err(e) => {
                return Err(PersistError::InvalidGeneration(format!(
                    "generation integrity_check: {e}"
                )))
            }
        }
        let generation_sha = sha256_file(generation)?;

        // The baseline snapshot object is write-once and its bytes are proven
        // identical to the generation before first use (either this attempt
        // uploaded it, or the precondition-failure path re-downloaded and
        // verified it). CAS retries therefore reuse the same SnapshotRef
        // instead of re-uploading and re-verifying what may be a multi-GiB
        // database image. `next_epoch` is invariant across retries because the
        // validation above returns unless the manifest still sits exactly at
        // the expected head.
        let mut uploaded_snapshot: Option<SnapshotRef> = None;
        // Count only real CAS attempts: the once-only hook iteration below
        // re-reads the manifest without spending one of the three retries.
        let mut cas_attempts = 0;
        while cas_attempts < 3 {
            let Some((m, etag)) = self.read_manifest(database_id)? else {
                return Err(PersistError::InvalidGeneration(
                    "manifest does not exist".into(),
                ));
            };
            if m.tombstone {
                return Err(PersistError::Tombstoned);
            }

            // A rerun may observe the manifest BEFORE the promotion (the
            // caller's expected epoch) or AFTER it (the manifest already
            // carries the promoted epoch because the first attempt crashed
            // between CAS and local adoption). The promotion marker is the
            // only unambiguous signal: a normal writer takeover clears it.
            let prompted_epoch = m.epoch;
            let resume_epoch_matches = prompted_epoch == expected_epoch.saturating_add(1)
                || (allow_current_epoch_resume && prompted_epoch == expected_epoch);
            let same_promotion = m.lsn == expected_lsn
                && m.holder == self.cfg.holder
                && m.promotion.as_deref() == Some(generation_sha.as_str())
                && resume_epoch_matches
                && m.snapshot
                    .as_ref()
                    .is_some_and(|s| s.lsn == expected_lsn && s.sha256 == generation_sha)
                && m.chain.last().is_some_and(|span| {
                    span.epoch == prompted_epoch && span.first_lsn == expected_lsn.saturating_add(1)
                });
            if same_promotion {
                let snapshot = m
                    .snapshot
                    .clone()
                    .ok_or_else(|| PersistError::InvalidGeneration("missing snapshot".into()))?;
                let db_file = self.adopt_generation(database_id, generation, expected_lsn)?;
                let handle = ManifestHandle::from_manifest(&m, etag);
                return Ok(PromotedWriter {
                    previous_epoch: prompted_epoch.saturating_sub(1),
                    previous_lsn: expected_lsn,
                    epoch: prompted_epoch,
                    lsn: m.lsn,
                    holder: m.holder,
                    snapshot,
                    db_file,
                    resumed: true,
                    handle,
                });
            }
            if m.epoch != expected_epoch || m.lsn != expected_lsn {
                return Err(PersistError::ManifestChanged {
                    expected_epoch,
                    expected_lsn,
                });
            }
            // An epoch that has not committed yet owns no committed lsn, so
            // `epoch_for_lsn` still resolves the head bytes to the previous
            // epoch. That empty head span is nevertheless the epoch being
            // promoted (lsn 0 is only the initial case of the same shape).
            let empty_head_span = m
                .chain
                .last()
                .is_some_and(|s| s.epoch == m.epoch && s.first_lsn == m.lsn.saturating_add(1));
            let owner = empty_head_span
                .then_some(m.epoch)
                .or_else(|| epoch_for_lsn(&m.chain, m.lsn));
            if owner != Some(m.epoch) {
                return Err(PersistError::InvalidGeneration(format!(
                    "manifest chain owner {owner:?} != epoch {}",
                    m.epoch
                )));
            }
            if m.chain
                .last()
                .is_some_and(|s| s.first_lsn > expected_lsn + 1)
            {
                return Err(PersistError::InvalidGeneration(
                    "manifest epoch chain already covers the next lsn".into(),
                ));
            }

            let next_epoch = m.epoch.saturating_add(1);
            let snapshot = match &uploaded_snapshot {
                Some(snapshot) => snapshot.clone(),
                None => {
                    let snapshot =
                        self.upload_snapshot(database_id, next_epoch, expected_lsn, generation)?;
                    if snapshot.sha256 != generation_sha {
                        return Err(PersistError::Corrupt(
                            "uploaded snapshot sha256 differs from the generation".into(),
                        ));
                    }
                    uploaded_snapshot = Some(snapshot.clone());
                    snapshot
                }
            };
            let now = self.clock.now_ms();
            let mut next = m.clone();
            next.epoch = next_epoch;
            next.lsn = expected_lsn;
            next.holder = self.cfg.holder.clone();
            next.expires_at_ms = now + self.cfg.lease_ms;
            next.tombstone = false;
            next.snapshot = Some(snapshot.clone());
            next.promotion = Some(generation_sha.clone());
            next.chain.push(EpochSpan {
                epoch: next_epoch,
                first_lsn: expected_lsn + 1,
            });

            // The hook is consumed exactly once. It may itself write the
            // manifest (the online path releases the old lease here), which
            // invalidates `etag`; never spend a CAS attempt on that stale
            // precondition -- re-read the manifest first.
            if let Some(call) = before_cas.take() {
                call();
                continue;
            }
            cas_attempts += 1;
            match self.write_manifest_im(database_id, &etag, &next) {
                Ok(new_etag) => {
                    let db_file = self.adopt_generation(database_id, generation, expected_lsn)?;
                    let handle = ManifestHandle::from_manifest(&next, new_etag);
                    return Ok(PromotedWriter {
                        previous_epoch: expected_epoch,
                        previous_lsn: expected_lsn,
                        epoch: next_epoch,
                        lsn: expected_lsn,
                        holder: self.cfg.holder.clone(),
                        snapshot,
                        db_file,
                        resumed: false,
                        handle,
                    });
                }
                Err(PersistError::Store(StoreError::PreconditionFailed)) => continue,
                Err(e) => return Err(e),
            }
        }
        Err(PersistError::Store(StoreError::unavailable(
            true,
            "promotion CAS races exhausted",
        )))
    }
}
